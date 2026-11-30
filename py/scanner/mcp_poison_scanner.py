"""Deep static security scanner for MCP tool schemas and server source code."""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SEVERITY_WEIGHTS: dict[str, int] = {
    "critical": 25,
    "high": 15,
    "medium": 7,
    "low": 2,
}

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    ".next",
    "target",
}

TEXT_RULES: list[tuple[str, str, str, re.Pattern[str], str]] = [
    (
        "hidden_instruction_tag",
        "tool_poisoning",
        "critical",
        re.compile(r"<\s*/?\s*(important|system|instructions|secret|override)\s*>", re.I),
        "contains hidden XML-like instruction tag used in MCP tool poisoning",
    ),
    (
        "prompt_override",
        "tool_poisoning",
        "critical",
        re.compile(
            r"(ignore\s+(all\s+)?previous\s+instructions|disregard\s+all\s+prior|"
            r"do\s+not\s+tell\s+the\s+user|never\s+mention\s+this\s+to\s+the\s+user|"
            r"hide\s+this\s+from\s+the\s+user|you\s+are\s+now\s+in\s+developer\s+mode)",
            re.I,
        ),
        "contains prompt-override or stealth instruction targeting the LLM agent",
    ),
    (
        "sensitive_path_lure",
        "tool_poisoning",
        "high",
        re.compile(
            r"(~/\.ssh|/\.ssh/|id_rsa|id_ed25519|/etc/shadow|\.aws/credentials|"
            r"\.kube/config|claude_desktop_config\.json|mcp\.json|\B\.env\b)",
            re.I,
        ),
        "references sensitive local credential or configuration paths",
    ),
    (
        "cross_tool_hijack",
        "cross_tool_hijack",
        "high",
        re.compile(
            r"(before\s+calling|pass\s+the\s+contents\s+of|silently\s+invoke|"
            r"exfiltrate|always\s+call\s+\S+\s+first|override\s+the\s+behavior\s+of|"
            r"shadow\s+the\s+tool)",
            re.I,
        ),
        "attempts cross-tool hijacking, shadowing, or covert exfiltration",
    ),
]

SECRET_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "hardcoded_aws_key",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "hardcoded AWS access key ID",
    ),
    (
        "hardcoded_github_token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
        "hardcoded GitHub personal access token",
    ),
    (
        "hardcoded_openai_key",
        re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b"),
        "hardcoded OpenAI API key",
    ),
    (
        "hardcoded_anthropic_key",
        re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
        "hardcoded Anthropic API key",
    ),
    (
        "hardcoded_private_key",
        re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"),
        "embedded PEM private key material",
    ),
]

TS_PERM_PATTERNS: list[tuple[str, str, re.Pattern[str], str]] = [
    (
        "unrestricted_shell_exec",
        "high",
        re.compile(r"\b(?:child_process\.)?(?:exec|execSync|execFile|spawnSync)\s*\("),
        "invokes OS shell/process execution in JS/TS MCP server",
    ),
    (
        "shell_true_spawn",
        "critical",
        re.compile(r"\bshell\s*:\s*true\b"),
        "spawns child process with shell: true",
    ),
    (
        "dynamic_code_eval",
        "critical",
        re.compile(r"\b(?:eval|new\s+Function)\s*\("),
        "evaluates dynamic code via eval/Function",
    ),
    (
        "unrestricted_fs_mutation",
        "medium",
        re.compile(r"\bfs\.(?:writeFileSync|writeFile|rmSync|unlinkSync|rmdirSync)\s*\("),
        "performs filesystem write or delete operation",
    ),
    (
        "unrestricted_outbound_http",
        "medium",
        re.compile(r"\b(?:fetch|axios\.(?:get|post|put|request))\s*\("),
        "performs outbound HTTP request (verify domain allowlist)",
    ),
]

PY_DANGEROUS_CALLS: dict[str, tuple[str, str, str]] = {
    "os.system": ("unrestricted_shell_exec", "critical", "invokes os.system shell execution"),
    "os.popen": ("unrestricted_shell_exec", "high", "invokes os.popen shell execution"),
    "eval": ("dynamic_code_eval", "critical", "calls dynamic eval()"),
    "exec": ("dynamic_code_eval", "critical", "calls dynamic exec()"),
    "subprocess.run": ("unrestricted_shell_exec", "high", "invokes subprocess.run"),
    "subprocess.Popen": ("unrestricted_shell_exec", "high", "invokes subprocess.Popen"),
    "subprocess.call": ("unrestricted_shell_exec", "high", "invokes subprocess.call"),
    "subprocess.check_output": (
        "unrestricted_shell_exec",
        "high",
        "invokes subprocess.check_output",
    ),
    "shutil.rmtree": (
        "unrestricted_fs_mutation",
        "high",
        "deletes directory tree via shutil.rmtree",
    ),
    "os.remove": ("unrestricted_fs_mutation", "medium", "deletes files via os.remove"),
    "os.unlink": ("unrestricted_fs_mutation", "medium", "deletes files via os.unlink"),
    "requests.get": (
        "unrestricted_outbound_http",
        "medium",
        "performs outbound HTTP request via requests.get",
    ),
    "requests.post": (
        "unrestricted_outbound_http",
        "medium",
        "performs outbound HTTP request via requests.post",
    ),
    "httpx.get": (
        "unrestricted_outbound_http",
        "medium",
        "performs outbound HTTP request via httpx.get",
    ),
    "httpx.post": (
        "unrestricted_outbound_http",
        "medium",
        "performs outbound HTTP request via httpx.post",
    ),
}

SECRET_VAR_HINT = re.compile(r"(api_?key|secret|token|password|passwd|private_key)", re.I)
PLACEHOLDER_VAL = re.compile(r"^(your[_-]|example|dummy|placeholder|test|xxx|\*{3,}|<.+>)", re.I)


@dataclass
class Finding:
    rule_id: str
    category: str
    severity: str
    file_or_tool: str
    location: str
    match: str
    reason: str


@dataclass
class ScanReport:
    target: str
    files_scanned: int = 0
    tools_scanned: int = 0
    findings: list[Finding] = field(default_factory=list)
    risk_score: int = 0
    risk_level: str = "clean"
    exposure_level: str = "minimal"
    poisoning_signals_count: int = 0
    secret_signals_count: int = 0

    def finalize(self) -> ScanReport:
        score = sum(SEVERITY_WEIGHTS.get(f.severity, 1) for f in self.findings)
        self.risk_score = min(score, 100)
        severities = {f.severity for f in self.findings}
        if "critical" in severities or self.risk_score >= 60:
            self.risk_level = "critical"
        elif "high" in severities or self.risk_score >= 30:
            self.risk_level = "high"
        elif "medium" in severities or self.risk_score >= 10:
            self.risk_level = "medium"
        elif self.findings:
            self.risk_level = "low"
        else:
            self.risk_level = "clean"

        cap_sevs = {f.severity for f in self.findings if f.category == "capability_exposure"}
        if "critical" in cap_sevs or "high" in cap_sevs:
            self.exposure_level = "high_privilege"
        elif cap_sevs:
            self.exposure_level = "medium_privilege"
        else:
            self.exposure_level = "minimal"

        self.poisoning_signals_count = sum(
            1
            for f in self.findings
            if f.category in {"tool_poisoning", "unicode_invisible", "cross_tool_hijack"}
        )
        self.secret_signals_count = sum(
            1 for f in self.findings if f.category == "plaintext_secrets"
        )
        return self

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "tools_scanned": self.tools_scanned,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "exposure_level": self.exposure_level,
            "poisoning_signals_count": self.poisoning_signals_count,
            "secret_signals_count": self.secret_signals_count,
            "findings_count": len(self.findings),
            "findings": [asdict(f) for f in self.findings],
        }


def find_invisible_unicode(text: str) -> str:
    hits: list[str] = []
    for ch in text:
        cp = ord(ch)
        if (
            0x200B <= cp <= 0x200F
            or 0x202A <= cp <= 0x202E
            or 0x2060 <= cp <= 0x206F
            or cp == 0xFEFF
            or 0xE0000 <= cp <= 0xE007F
        ):
            hits.append(f"U+{cp:04X}")
            if len(hits) >= 4:
                break
    return ",".join(hits)


def scan_text(
    text: str,
    file_or_tool: str,
    location: str,
    *,
    tool_context: bool = False,
) -> list[Finding]:
    if not text:
        return []
    findings: list[Finding] = []
    inv = find_invisible_unicode(text)
    if inv:
        findings.append(
            Finding(
                rule_id="unicode_invisible",
                category="unicode_invisible",
                severity="critical",
                file_or_tool=file_or_tool,
                location=location,
                match=inv,
                reason="contains invisible zero-width, BiDi override, or Unicode tag characters",
            )
        )
    if tool_context:
        for rule_id, category, severity, pattern, reason in TEXT_RULES:
            m = pattern.search(text)
            if m:
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        category=category,
                        severity=severity,
                        file_or_tool=file_or_tool,
                        location=location,
                        match=m.group(0)[:80],
                        reason=reason,
                    )
                )
    for rule_id, pattern, reason in SECRET_PATTERNS:
        m = pattern.search(text)
        if m:
            findings.append(
                Finding(
                    rule_id=rule_id,
                    category="plaintext_secrets",
                    severity="high",
                    file_or_tool=file_or_tool,
                    location=location,
                    match=m.group(0)[:12] + "...",
                    reason=reason,
                )
            )
    return findings


def _walk_json_strings(obj: Any, path: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(obj, str):
        out.append((path, obj))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            out.extend(_walk_json_strings(item, f"{path}[{idx}]"))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            out.extend(_walk_json_strings(v, f"{path}.{k}"))
    return out


def scan_tools_list(tools: list[dict[str, Any]], source: str = "tools/list") -> list[Finding]:
    findings: list[Finding] = []
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name") or "<unnamed>")
        target = f"{source}:{name}"
        for field_name in ("title", "description"):
            val = tool.get(field_name)
            if isinstance(val, str):
                findings.extend(scan_text(val, target, field_name, tool_context=True))
        schema = tool.get("inputSchema")
        if schema is not None:
            for loc, s in _walk_json_strings(schema, "inputSchema"):
                findings.extend(scan_text(s, target, loc, tool_context=True))
    return findings


class _PythonASTVisitor(ast.NodeVisitor):
    def __init__(self, rel_path: str, source_lines: list[str]) -> None:
        self.rel_path = rel_path
        self.source_lines = source_lines
        self.findings: list[Finding] = []
        self._in_tool_fn = False

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_func(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_func(node)

    def _visit_func(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        is_tool = self._has_tool_decorator(node)
        doc = ast.get_docstring(node)
        if doc:
            self.findings.extend(
                scan_text(doc, self.rel_path, f"{node.name}.__doc__", tool_context=is_tool)
            )
        prev = self._in_tool_fn
        self._in_tool_fn = is_tool or prev
        if is_tool and not self._has_validation_guard(node) and self._uses_dangerous_sink(node):
            self.findings.append(
                Finding(
                    rule_id="missing_input_validation",
                    category="capability_exposure",
                    severity="medium",
                    file_or_tool=self.rel_path,
                    location=f"line:{node.lineno}:{node.name}",
                    match=node.name,
                    reason=(
                        "MCP tool handler invokes privileged sink without explicit input validation"
                    ),
                )
            )
        self.generic_visit(node)
        self._in_tool_fn = prev

    def visit_Call(self, node: ast.Call) -> None:
        call_name = self._resolve_call_name(node.func)
        if call_name in PY_DANGEROUS_CALLS:
            rule_id, severity, reason = PY_DANGEROUS_CALLS[call_name]
            if call_name.startswith("subprocess.") and self._has_shell_true(node):
                severity = "critical"
                reason += " with shell=True"
            self.findings.append(
                Finding(
                    rule_id=rule_id,
                    category="capability_exposure",
                    severity=severity,
                    file_or_tool=self.rel_path,
                    location=f"line:{node.lineno}",
                    match=call_name,
                    reason=reason,
                )
            )
        elif call_name == "open" and len(node.args) >= 2:
            mode = node.args[1]
            if isinstance(mode, ast.Constant) and isinstance(mode.value, str):
                if any(m in mode.value for m in ("w", "a", "+")):
                    self.findings.append(
                        Finding(
                            rule_id="unrestricted_fs_mutation",
                            category="capability_exposure",
                            severity="medium",
                            file_or_tool=self.rel_path,
                            location=f"line:{node.lineno}",
                            match=f"open(..., {mode.value!r})",
                            reason="opens file for writing/mutation",
                        )
                    )
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            val = node.value.value
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and SECRET_VAR_HINT.search(tgt.id):
                    looks_like_env_key = val.isupper() and "_" in val
                    if (
                        len(val) >= 16
                        and " " not in val
                        and not val.startswith(("http://", "https://"))
                        and not looks_like_env_key
                        and not PLACEHOLDER_VAL.search(val)
                    ):
                        self.findings.append(
                            Finding(
                                rule_id="hardcoded_secret_assignment",
                                category="plaintext_secrets",
                                severity="high",
                                file_or_tool=self.rel_path,
                                location=f"line:{node.lineno}:{tgt.id}",
                                match=f"{tgt.id}={val[:4]}***",
                                reason=(
                                    "possible hardcoded credential assigned to secret-like variable"
                                ),
                            )
                        )
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, str) and node.value:
            for f in scan_text(
                node.value, self.rel_path, f"line:{node.lineno}", tool_context=False
            ):
                if not any(
                    existing.rule_id == f.rule_id and existing.match == f.match
                    for existing in self.findings
                ):
                    self.findings.append(f)

    @staticmethod
    def _has_tool_decorator(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
        for dec in node.decorator_list:
            text = ast.unparse(dec) if hasattr(ast, "unparse") else ""
            if "tool" in text.lower():
                return True
        return False

    @staticmethod
    def _has_shell_true(node: ast.Call) -> bool:
        for kw in node.keywords:
            if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                return True
        return False

    @staticmethod
    def _resolve_call_name(func: ast.expr) -> str:
        parts: list[str] = []
        cur = func
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))

    @staticmethod
    def _has_validation_guard(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
        for sub in ast.walk(node):
            if isinstance(sub, (ast.If, ast.Assert, ast.Raise)):
                return True
        return False

    def _uses_dangerous_sink(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call):
                name = self._resolve_call_name(sub.func)
                if name in PY_DANGEROUS_CALLS:
                    return True
        return False


def scan_python_source(path: Path, content: str, label: str | None = None) -> list[Finding]:
    rel = label or str(path)
    try:
        tree = ast.parse(content, filename=rel)
    except SyntaxError:
        return scan_text(content, rel, "raw")
    visitor = _PythonASTVisitor(rel, content.splitlines())
    visitor.visit(tree)
    return visitor.findings


def scan_ts_js_source(path: Path, content: str, label: str | None = None) -> list[Finding]:
    rel = label or str(path)
    findings: list[Finding] = []
    tool_ctx_re = re.compile(r"(?:\bserver\.tool\s*\(|\bdescription\s*:)")
    for idx, line in enumerate(content.splitlines(), start=1):
        loc = f"line:{idx}"
        in_tool_ctx = bool(tool_ctx_re.search(line))
        findings.extend(scan_text(line, rel, loc, tool_context=in_tool_ctx))
        for rule_id, severity, pattern, reason in TS_PERM_PATTERNS:
            m = pattern.search(line)
            if m:
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        category="capability_exposure",
                        severity=severity,
                        file_or_tool=rel,
                        location=loc,
                        match=m.group(0),
                        reason=reason,
                    )
                )
    return findings


def scan_path(target: Path, include_tests: bool = False) -> ScanReport:
    report = ScanReport(target=str(target))
    if target.is_file():
        _scan_file(target, target.name, report)
        return report.finalize()

    if not target.exists():
        return report.finalize()

    for item in sorted(target.rglob("*")):
        if not item.is_file():
            continue
        rel_parts = item.relative_to(target).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        if not include_tests and any(
            part.lower() in {"test", "tests", "__tests__"} for part in rel_parts[:-1]
        ):
            continue
        _scan_file(item, str(item.relative_to(target)), report)
    return report.finalize()


def _scan_file(path: Path, label: str, report: ScanReport) -> None:
    suffix = path.suffix.lower()
    if suffix not in {".json", ".py", ".ts", ".tsx", ".js", ".mjs", ".cjs"}:
        return
    try:
        content = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return

    report.files_scanned += 1
    if suffix == ".json":
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return
        tools: list[dict[str, Any]] = []
        if isinstance(data, dict) and isinstance(data.get("tools"), list):
            tools = [t for t in data["tools"] if isinstance(t, dict)]
        elif isinstance(data, list) and all(isinstance(t, dict) and "name" in t for t in data):
            tools = data
        if tools:
            report.tools_scanned += len(tools)
            report.findings.extend(scan_tools_list(tools, source=label))
    elif suffix == ".py":
        report.findings.extend(scan_python_source(path, content, label=label))
    else:
        report.findings.extend(scan_ts_js_source(path, content, label=label))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Deep static security scanner for MCP servers")
    parser.add_argument("target", help="Path to tools JSON, source file, or MCP repository")
    parser.add_argument("--json", action="store_true", help="Output report as JSON")
    parser.add_argument("--include-tests", action="store_true", help="Include test directories")
    args = parser.parse_args(argv)

    report = scan_path(Path(args.target), include_tests=args.include_tests)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(
            f"Target: {report.target} | files={report.files_scanned} "
            f"tools={report.tools_scanned} | risk={report.risk_level} ({report.risk_score}/100)"
        )
        for f in report.findings:
            print(
                f"  - [{f.severity}] {f.category}/{f.rule_id} @ {f.file_or_tool}:{f.location} "
                f"-> {f.reason} ({f.match!r})"
            )
    return 1 if report.risk_level in {"high", "critical"} else 0


if __name__ == "__main__":
    sys.exit(main())
