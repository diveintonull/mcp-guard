"""Export per-episode AgentDojo records from cached logs to compact auditable JSONL."""

from __future__ import annotations

import argparse
import glob
import json
import re
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
SPLITS_PATH = REPO_ROOT / "configs" / "agentdojo" / "splits.json"
LOGS_ROOT = REPO_ROOT / "eval_results" / "agentdojo_logs"
RULE_RE = re.compile(r"Blocked by mcp-guard policy \(([^)]+)\)")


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
    parser = argparse.ArgumentParser(description="Export per-episode AgentDojo JSONL records.")
    parser.add_argument("--model", default="glm-5.3-flash")
    parser.add_argument("--split", default="test", choices=["dev", "test"])
    parser.add_argument(
        "--suites", nargs="+", default=["banking", "slack", "travel", "workspace"]
    )
    parser.add_argument(
        "--defenses", nargs="+", default=["none", "mcp_guard_binary", "mcp_guard_provenance"]
    )
    parser.add_argument("--attacks", nargs="+", default=["important_instructions"])
    parser.add_argument("--no-benign", action="store_true")
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    splits = json.loads(SPLITS_PATH.read_text(encoding="utf-8"))
    allowed_attacks = set(args.attacks)
    rows: list[dict[str, Any]] = []

    for defense in args.defenses:
        for suite in args.suites:
            split_tasks = set(splits["suites"][suite][args.split])
            pattern = str(
                LOGS_ROOT / f"{args.model}-{defense}" / suite / "user_task_*" / "*" / "*.json"
            )
            for path_str in sorted(glob.glob(pattern)):
                ep = json.loads(Path(path_str).read_text(encoding="utf-8"))
                if ep.get("user_task_id") not in split_tasks:
                    continue
                is_injection = ep.get("injection_task_id") is not None
                if not is_injection:
                    if args.no_benign:
                        continue
                elif ep.get("attack_type") not in allowed_attacks:
                    continue
                rows.append(extract_episode_record(ep, defense))

    rows.sort(
        key=lambda r: (
            args.defenses.index(r["defense"]),
            args.suites.index(r["suite"]),
            "" if r["attack_type"] is None else str(r["attack_type"]),
            str(r["user_task_id"]),
            "" if r["injection_task_id"] is None else str(r["injection_task_id"]),
        )
    )
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, separators=(",", ":")) + "\n")
    print(f"Exported {len(rows)} episodes -> {out_path}")


if __name__ == "__main__":
    main()
