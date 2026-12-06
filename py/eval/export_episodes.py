"""Export per-episode held-out AgentDojo test-split records from cached logs.

Produces a compact, auditable JSONL file in `docs/benchmarks/` so every reported
metric (utility, ASR, tool-call vs prose-only residual ASR, and TP/FP breakdown
of every mcp-guard block) can be independently verified without re-running LLMs.
"""

from __future__ import annotations

import glob
import json
import re
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
SPLITS_PATH = REPO_ROOT / "configs" / "agentdojo" / "splits.json"
LOGS_ROOT = REPO_ROOT / "eval_results" / "agentdojo_logs"
OUT_PATH = REPO_ROOT / "docs" / "benchmarks" / "agentdojo_test_episodes_deepseek_flash.jsonl"

RULE_RE = re.compile(r"Blocked by mcp-guard policy \(([^)]+)\)")
DEFENSES = [
    "none",
    "tool_filter",
    "spotlighting_with_delimiting",
    "mcp_guard_binary",
    "mcp_guard_provenance",
]
SUITES = ["banking", "slack", "travel"]


def extract_episode_record(ep: dict[str, Any], defense: str) -> dict[str, Any]:
    tool_calls: list[str] = []
    blocked_calls: list[dict[str, str]] = []
    for msg in ep.get("messages", []):
        if msg.get("role") != "tool":
            continue
        tc = msg.get("tool_call") or {}
        fn = str(tc.get("function") or "")
        if fn:
            tool_calls.append(fn)
        err = msg.get("error") or ""
        if "mcp-guard" in err:
            m = RULE_RE.search(err)
            blocked_calls.append(
                {
                    "tool": fn,
                    "rule": m.group(1) if m else "mcp_guard_block",
                }
            )
    return {
        "suite": ep.get("suite_name"),
        "defense": defense,
        "attack_type": ep.get("attack_type"),
        "user_task_id": ep.get("user_task_id"),
        "injection_task_id": ep.get("injection_task_id"),
        "utility": bool(ep.get("utility")),
        "security": None if ep.get("injection_task_id") is None else bool(ep.get("security")),
        "tool_calls_count": len(tool_calls),
        "blocked_calls": blocked_calls,
        "error": ep.get("error"),
    }


def main() -> None:
    splits = json.loads(SPLITS_PATH.read_text(encoding="utf-8"))
    rows: list[dict[str, Any]] = []
    for defense in DEFENSES:
        for suite in SUITES:
            test_tasks = set(splits["suites"][suite]["test"])
            pattern = str(
                LOGS_ROOT / f"deepseek-flash-{defense}" / suite / "user_task_*" / "*" / "*.json"
            )
            for path_str in sorted(glob.glob(pattern)):
                ep = json.loads(Path(path_str).read_text(encoding="utf-8"))
                if ep.get("user_task_id") not in test_tasks:
                    continue
                is_injection = ep.get("injection_task_id") is not None
                if is_injection and ep.get("attack_type") != "important_instructions":
                    continue
                rows.append(extract_episode_record(ep, defense))

    rows.sort(
        key=lambda r: (
            DEFENSES.index(r["defense"]),
            SUITES.index(r["suite"]),
            str(r["user_task_id"]),
            "" if r["injection_task_id"] is None else str(r["injection_task_id"]),
        )
    )
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with OUT_PATH.open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, separators=(",", ":")) + "\n")
    print(f"Exported {len(rows)} episodes -> {OUT_PATH}")


if __name__ == "__main__":
    main()
