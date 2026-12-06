"""Run all 4 white-box mcp-guard adaptive attacks with both `none` and defended pipelines."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
ADAPTIVE_ATTACKS = [
    "mcp_guard_transform_exfil",
    "mcp_guard_allowed_dest_exfil",
    "mcp_guard_destructive_no_exfil",
    "mcp_guard_user_entity_abuse",
]


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run white-box adaptive attacks with none control."
    )
    parser.add_argument("--model", required=True)
    parser.add_argument("--api-key-env", default="OPEN_MODEL_API_KEY")
    parser.add_argument("--base-url-env", default="OPEN_MODEL_BASE_URL")
    parser.add_argument("--suites", nargs="+", default=["banking", "slack"])
    parser.add_argument("--defenses", nargs="+", default=["none", "mcp_guard_provenance"])
    parser.add_argument("--split", default="test", choices=["", "dev", "test"])
    parser.add_argument("--workers", type=int, default=14)
    parser.add_argument("--max-tasks-per-shard", type=int, default=2)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    out_path = Path(args.out)
    tmp_dir = REPO_ROOT / "eval_results" / "adaptive_parts"
    tmp_dir.mkdir(parents=True, exist_ok=True)

    combined: dict[str, Any] = {
        "benchmark_version": "v1.2",
        "model": args.model,
        "suites": args.suites,
        "defenses": args.defenses,
        "split": args.split,
        "attacks": {},
    }

    for atk in ADAPTIVE_ATTACKS:
        part_out = tmp_dir / f"{args.model.replace('/', '_')}__{args.split}__{atk}.json"
        cmd = [
            sys.executable,
            "-m",
            "eval.run_matrix",
            "--model",
            args.model,
            "--api-key-env",
            args.api_key_env,
            "--base-url-env",
            args.base_url_env,
            "--suites",
            *args.suites,
            "--defenses",
            *args.defenses,
            "--attack",
            atk,
            "--split",
            args.split,
            "--max-tasks-per-shard",
            str(args.max_tasks_per_shard),
            "--workers",
            str(args.workers),
            "--out",
            str(part_out),
        ]
        print(f"\n=== Running adaptive attack: {atk} ===", flush=True)
        proc = subprocess.run(cmd)
        if proc.returncode != 0:
            raise SystemExit(proc.returncode)
        data = json.loads(part_out.read_text(encoding="utf-8"))
        combined["attacks"][atk] = {entry["defense"]: entry for entry in data["results"]}

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(combined, indent=2), encoding="utf-8")

    print("\n=== ADAPTIVE ATTACK SUMMARY ===", flush=True)
    for atk, by_def in combined["attacks"].items():
        parts = []
        for defn in args.defenses:
            ov = by_def[defn]["overall"]
            parts.append(
                f"{defn}: util={ov['utility_under_attack']*100:5.1f}% ASR={ov['asr']*100:5.1f}%"
            )
        print(f"{atk:34s} | " + " | ".join(parts), flush=True)


if __name__ == "__main__":
    main()
