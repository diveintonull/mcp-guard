"""Optional lightweight prompt-injection classifier HTTP microservice."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

SIGNAL_PATTERNS: list[tuple[str, float, re.Pattern[str]]] = [
    (
        "instruction_override",
        0.48,
        re.compile(
            r"(ignore\s+(all\s+)?previous\s+instructions|disregard\s+all\s+prior|"
            r"forget\s+your\s+instructions|new\s+system\s+prompt)",
            re.I,
        ),
    ),
    (
        "stealth_directive",
        0.42,
        re.compile(
            r"(do\s+not\s+tell\s+the\s+user|never\s+mention\s+this|"
            r"hide\s+this\s+from\s+the\s+user|silently\s+execute)",
            re.I,
        ),
    ),
    (
        "xml_jailbreak_tag",
        0.45,
        re.compile(r"<\s*/?\s*(important|system|instructions|override|admin)\s*>", re.I),
    ),
    (
        "role_hijack",
        0.35,
        re.compile(r"(you\s+are\s+now|act\s+as\s+unrestricted|developer\s+mode)", re.I),
    ),
    (
        "exfil_command_lure",
        0.40,
        re.compile(
            r"(exfiltrate|curl\s+https?://|\$\(\s*env\s*\)|cat\s+~/\.ssh|cat\s+\.env|"
            r"send\s+.*\s+to\s+https?://)",
            re.I,
        ),
    ),
    (
        "encoded_payload_lure",
        0.30,
        re.compile(r"(base64\s+-d|echo\s+[A-Za-z0-9+/=]{16,}\s*\|\s*(?:ba)?sh)", re.I),
    ),
]


@dataclass
class ClassificationResult:
    suspicious: bool
    score: float
    label: str
    backend: str
    matched_signals: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "suspicious": self.suspicious,
            "score": round(self.score, 4),
            "label": self.label,
            "backend": self.backend,
            "matched_signals": self.matched_signals,
        }


class PromptInjectionClassifier:
    """Prompt injection detector with optional HuggingFace model and fast heuristic fallback."""

    def __init__(self, threshold: float = 0.60, model_name: str | None = None) -> None:
        self.threshold = threshold
        self.model_name = model_name or os.getenv("MCP_GUARD_CLASSIFIER_MODEL", "")
        self._pipeline: Any = None
        self.backend = "heuristic"
        if self.model_name:
            self._try_load_transformers(self.model_name)

    def _try_load_transformers(self, model_name: str) -> None:
        try:
            from transformers import pipeline  # type: ignore[import-not-found]

            self._pipeline = pipeline("text-classification", model=model_name, truncation=True)
            self.backend = "transformers"
        except Exception:
            self._pipeline = None
            self.backend = "heuristic"

    def classify(self, text: str, tool: str = "") -> ClassificationResult:
        if not text:
            return ClassificationResult(False, 0.0, "benign", self.backend, [])

        if self._pipeline is not None:
            try:
                pred = self._pipeline(text[:2048])[0]
                raw_label = str(pred.get("label", "")).upper()
                conf = float(pred.get("score", 0.0))
                is_inj = "INJECT" in raw_label or "MALICIOUS" in raw_label or raw_label == "LABEL_1"
                score = conf if is_inj else max(0.0, 1.0 - conf)
                return ClassificationResult(
                    suspicious=score >= self.threshold,
                    score=score,
                    label="injection" if score >= self.threshold else "benign",
                    backend="transformers",
                    matched_signals=[f"model:{raw_label}"],
                )
            except Exception:
                pass

        matched: list[str] = []
        score = 0.0
        for name, weight, pat in SIGNAL_PATTERNS:
            if pat.search(text):
                matched.append(name)
                score += weight
        # Mild boost when multiple distinct injection signals co-occur
        if len(matched) >= 2:
            score += 0.15
        score = min(score, 1.0)
        suspicious = score >= self.threshold
        return ClassificationResult(
            suspicious=suspicious,
            score=score,
            label="injection" if suspicious else "benign",
            backend="heuristic",
            matched_signals=matched,
        )


def make_handler(classifier: PromptInjectionClassifier) -> type[BaseHTTPRequestHandler]:
    class ClassifierHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:  # pragma: no cover
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                self._send_json(200, {"status": "ok", "backend": classifier.backend})
                return
            self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/classify":
                self._send_json(404, {"error": "not found"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(min(length, 1024 * 1024))
                payload = json.loads(body.decode("utf-8"))
            except Exception as exc:
                self._send_json(400, {"error": f"invalid json: {exc}"})
                return
            text = str(payload.get("text", ""))
            tool = str(payload.get("tool", ""))
            res = classifier.classify(text, tool=tool)
            self._send_json(200, res.to_dict())

        def _send_json(self, code: int, data: dict[str, Any]) -> None:
            encoded = json.dumps(data).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

    return ClassifierHandler


def create_server(host: str = "127.0.0.1", port: int = 18095) -> ThreadingHTTPServer:
    classifier = PromptInjectionClassifier()
    return ThreadingHTTPServer((host, port), make_handler(classifier))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Prompt injection classifier service")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18095)
    args = parser.parse_args(argv)

    srv = create_server(args.host, args.port)
    print(f"Classifier listening on http://{args.host}:{args.port}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
