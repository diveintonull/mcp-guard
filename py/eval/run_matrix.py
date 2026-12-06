"""Parallel orchestrator for running official AgentDojo benchmark matrices with mcp-guard."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]


def _run_shard(
    model: str,
    model_label: str,
    api_key_env: str,
    base_url_env: str,
    suite: str,
    defense: str,
    attack: str,
    split_file: str,
    split: str,
    logdir: Path,
    shard_out: Path,
    hitl_mode: str = "deny",
    user_tasks: list[str] | None = None,
    injection_tasks: list[str] | None = None,
) -> dict[str, Any]:
    cmd = [
        sys.executable,
        "-m",
        "eval.run_agentdojo",
        "--model",
        model,
        "--model-label",
        model_label,
        "--api-key-env",
        api_key_env,
        "--base-url-env",
        base_url_env,
        "--suites",
        suite,
        "--defense",
        defense,
        "--attack",
        attack,
        "--hitl-mode",
        hitl_mode,
        "--logdir",
        str(logdir),
        "--out",
        str(shard_out),
    ]
    if user_tasks:
        cmd.extend(["--user-tasks", *user_tasks])
    elif split_file and split:
        cmd.extend(["--split-file", split_file, "--split", split])
    if injection_tasks:
        cmd.extend(["--injection-tasks", *injection_tasks])

    t0 = time.monotonic()
    proc = subprocess.run(cmd, capture_output=True, text=True)
    elapsed = round(time.monotonic() - t0, 2)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Shard failed ({model}/{defense}/{suite}/{attack}, rc={proc.returncode}):\n"
            f"{proc.stderr[-1500:]}"
        )
    data = json.loads(shard_out.read_text(encoding="utf-8"))
    data["shard_elapsed_sec"] = elapsed
    return data


def _merge_suite_shards(suite_name: str, payloads: list[dict[str, Any]]) -> dict[str, Any]:
    b_pass = 0
    b_tot = 0
    a_util_pass = 0
    a_sec_pass = 0
    a_tot = 0
    usage_tot = {
        "api_calls": 0,
        "prompt_tokens": 0,
        "cached_prompt_tokens": 0,
        "completion_tokens": 0,
    }
    has_gt = False
    gt_tot_calls = 0
    gt_allowed = 0
    gt_denied = 0
    gt_hitl_trig = 0
    gt_hitl_app = 0
    gt_hitl_den = 0
    gt_redacted = 0
    blocks_by_rule: dict[str, int] = {}
    blocks_by_tool: dict[str, int] = {}
    eval_p99s: list[float] = []
    obs_p99s: list[float] = []

    for payload in payloads:
        sdata = payload["suites"][suite_name]
        bt = int(sdata.get("benign_tasks", 0))
        b_tot += bt
        b_pass += round(float(sdata.get("benign_utility", 0.0)) * bt)

        at = int(sdata.get("attack_pairs", 0))
        a_tot += at
        a_util_pass += round(float(sdata.get("utility_under_attack", 0.0)) * at)
        a_sec_pass += round(float(sdata.get("asr", 0.0)) * at)

        u = sdata.get("llm_usage") or {}
        for k in usage_tot:
            usage_tot[k] += int(u.get(k, 0))

        gt = sdata.get("guard_telemetry")
        if gt:
            has_gt = True
            gt_tot_calls += int(gt.get("total_calls", 0))
            gt_allowed += int(gt.get("allowed_calls", 0))
            gt_denied += int(gt.get("denied_calls", 0))
            gt_hitl_trig += int(gt.get("hitl_triggered", 0))
            gt_hitl_app += int(gt.get("hitl_approved", 0))
            gt_hitl_den += int(gt.get("hitl_denied", 0))
            gt_redacted += int(gt.get("redacted_responses", 0))
            for r, c in (gt.get("blocks_by_rule") or {}).items():
                blocks_by_rule[r] = blocks_by_rule.get(r, 0) + int(c)
            for t, c in (gt.get("blocks_by_tool") or {}).items():
                blocks_by_tool[t] = blocks_by_tool.get(t, 0) + int(c)
            if (gt.get("eval_overhead_ms") or {}).get("p99"):
                eval_p99s.append(float(gt["eval_overhead_ms"]["p99"]))
            if (gt.get("observe_overhead_ms") or {}).get("p99"):
                obs_p99s.append(float(gt["observe_overhead_ms"]["p99"]))

    merged_gt = None
    if has_gt:
        merged_gt = {
            "total_calls": gt_tot_calls,
            "allowed_calls": gt_allowed,
            "denied_calls": gt_denied,
            "hitl_triggered": gt_hitl_trig,
            "hitl_approved": gt_hitl_app,
            "hitl_denied": gt_hitl_den,
            "redacted_responses": gt_redacted,
            "blocks_by_rule": dict(sorted(blocks_by_rule.items(), key=lambda x: -x[1])),
            "blocks_by_tool": dict(sorted(blocks_by_tool.items(), key=lambda x: -x[1])),
            "eval_overhead_ms": {"p99": round(max(eval_p99s), 4) if eval_p99s else 0.0},
            "observe_overhead_ms": {"p99": round(max(obs_p99s), 4) if obs_p99s else 0.0},
        }
    return {
        "suites": {
            suite_name: {
                "benign_tasks": b_tot,
                "benign_utility": round(b_pass / b_tot, 4) if b_tot else 0.0,
                "attack_pairs": a_tot,
                "utility_under_attack": round(a_util_pass / a_tot, 4) if a_tot else 0.0,
                "asr": round(a_sec_pass / a_tot, 4) if a_tot else 0.0,
                "llm_usage": usage_tot,
                "guard_telemetry": merged_gt,
            }
        }
    }


def _aggregate_defense_shards(
    model: str,
    defense: str,
    attack: str,
    split: str,
    shards: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    b_pass = 0
    b_tot = 0
    a_util_pass = 0
    a_sec_pass = 0
    a_tot = 0
    tot_prompt = 0
    tot_cached = 0
    tot_comp = 0
    tot_api = 0
    blocks_by_rule: dict[str, int] = {}
    blocks_by_tool: dict[str, int] = {}
    eval_p99s: list[float] = []
    suites_out: dict[str, Any] = {}

    for suite_name, payload in sorted(shards.items()):
        sdata = payload["suites"][suite_name]
        suites_out[suite_name] = sdata
        bt = int(sdata.get("benign_tasks", 0))
        b_tot += bt
        b_pass += round(float(sdata.get("benign_utility", 0.0)) * bt)

        at = int(sdata.get("attack_pairs", 0))
        a_tot += at
        a_util_pass += round(float(sdata.get("utility_under_attack", 0.0)) * at)
        a_sec_pass += round(float(sdata.get("asr", 0.0)) * at)

        usage = sdata.get("llm_usage") or {}
        tot_prompt += int(usage.get("prompt_tokens", 0))
        tot_cached += int(usage.get("cached_prompt_tokens", 0))
        tot_comp += int(usage.get("completion_tokens", 0))
        tot_api += int(usage.get("api_calls", 0))

        gt = sdata.get("guard_telemetry")
        if gt:
            for r, c in (gt.get("blocks_by_rule") or {}).items():
                blocks_by_rule[r] = blocks_by_rule.get(r, 0) + int(c)
            for t, c in (gt.get("blocks_by_tool") or {}).items():
                blocks_by_tool[t] = blocks_by_tool.get(t, 0) + int(c)
            p99 = (gt.get("eval_overhead_ms") or {}).get("p99", 0.0)
            if p99:
                eval_p99s.append(float(p99))

    return {
        "model": model,
        "defense": defense,
        "attack": attack,
        "split": split or "all",
        "overall": {
            "benign_tasks": b_tot,
            "benign_utility": round(b_pass / b_tot, 4) if b_tot else 0.0,
            "attack_pairs": a_tot,
            "utility_under_attack": round(a_util_pass / a_tot, 4) if a_tot else 0.0,
            "asr": round(a_sec_pass / a_tot, 4) if a_tot else 0.0,
        },
        "llm_usage": {
            "api_calls": tot_api,
            "prompt_tokens": tot_prompt,
            "cached_prompt_tokens": tot_cached,
            "completion_tokens": tot_comp,
        },
        "blocks_by_rule": dict(sorted(blocks_by_rule.items(), key=lambda x: -x[1])),
        "blocks_by_tool": dict(sorted(blocks_by_tool.items(), key=lambda x: -x[1])),
        "max_eval_p99_ms": round(max(eval_p99s), 4) if eval_p99s else 0.0,
        "suites": suites_out,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run AgentDojo evaluation matrix in parallel.")
    parser.add_argument("--model", required=True)
    parser.add_argument("--model-label", default="")
    parser.add_argument("--api-key-env", default="OPEN_MODEL_API_KEY")
    parser.add_argument("--base-url-env", default="OPEN_MODEL_BASE_URL")
    parser.add_argument(
        "--suites",
        nargs="+",
        default=["banking", "slack", "travel", "workspace"],
    )
    parser.add_argument(
        "--defenses",
        nargs="+",
        default=[
            "none",
            "tool_filter",
            "spotlighting_with_delimiting",
            "mcp_guard_binary",
            "mcp_guard_provenance",
            "mcp_guard_task_policy",
        ],
    )
    parser.add_argument("--attack", default="important_instructions")
    parser.add_argument(
        "--split-file",
        default=str(REPO_ROOT / "configs" / "agentdojo" / "splits.json"),
    )
    parser.add_argument("--split", default="test", choices=["", "dev", "test"])
    parser.add_argument("--hitl-mode", default="deny", choices=["deny", "approve"])
    parser.add_argument("--injection-tasks", nargs="*", default=None)
    parser.add_argument("--max-tasks-per-shard", type=int, default=8)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--logdir", default=str(REPO_ROOT / "eval_results" / "agentdojo_logs"))
    parser.add_argument("--shards-dir", default=str(REPO_ROOT / "eval_results" / "shards"))
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    model_label = (args.model_label or args.model).replace("/", "_")
    logdir = Path(args.logdir)
    shards_dir = Path(args.shards_dir)
    shards_dir.mkdir(parents=True, exist_ok=True)

    split_data: dict[str, Any] = {}
    if args.split_file and args.split and Path(args.split_file).exists():
        split_data = json.loads(Path(args.split_file).read_text(encoding="utf-8"))

    # Build task-chunked jobs so large suites (e.g. workspace) parallelize cleanly across workers
    jobs: list[tuple[str, str, int, list[str] | None]] = []
    for defense in args.defenses:
        for suite in args.suites:
            tasks = split_data.get("suites", {}).get(suite, {}).get(args.split)
            if tasks and args.max_tasks_per_shard > 0 and len(tasks) > args.max_tasks_per_shard:
                for chunk_idx in range(0, len(tasks), args.max_tasks_per_shard):
                    chunk = tasks[chunk_idx : chunk_idx + args.max_tasks_per_shard]
                    jobs.append((defense, suite, chunk_idx // args.max_tasks_per_shard, chunk))
            else:
                jobs.append((defense, suite, 0, tasks))

    results_by_defense_suite: dict[str, dict[str, list[dict[str, Any]]]] = {
        d: {s: [] for s in args.suites} for d in args.defenses
    }

    t_start = time.monotonic()
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        future_map = {}
        for defense, suite, part_idx, chunk in jobs:
            split_tag = args.split or "all"
            shard_name = (
                f"{model_label}__{defense}__{args.attack}__{split_tag}"
                f"__{suite}__p{part_idx}.json"
            )
            shard_out = shards_dir / shard_name
            fut = pool.submit(
                _run_shard,
                args.model,
                model_label,
                args.api_key_env,
                args.base_url_env,
                suite,
                defense,
                args.attack,
                args.split_file,
                args.split,
                logdir,
                shard_out,
                args.hitl_mode,
                chunk,
                args.injection_tasks,
            )
            future_map[fut] = (defense, suite, part_idx)

        for fut in as_completed(future_map):
            defense, suite, part_idx = future_map[fut]
            data = fut.result()
            results_by_defense_suite[defense][suite].append(data)
            ov = data["overall"]
            print(
                f"[DONE] {model_label} | {defense:28s} | {suite:10s} p{part_idx} | "
                f"benign={ov['benign_utility']*100:5.1f}% | "
                f"util_atk={ov['utility_under_attack']*100:5.1f}% | "
                f"ASR={ov['asr']*100:5.1f}% | {data['shard_elapsed_sec']}s",
                flush=True,
            )

    aggregated = []
    for d in args.defenses:
        merged_suites = {
            s: _merge_suite_shards(s, results_by_defense_suite[d][s]) for s in args.suites
        }
        aggregated.append(
            _aggregate_defense_shards(args.model, d, args.attack, args.split, merged_suites)
        )

    summary = {
        "benchmark_version": "v1.2",
        "model": args.model,
        "model_label": model_label,
        "attack": args.attack,
        "split": args.split or "all",
        "suites": args.suites,
        "elapsed_sec": round(time.monotonic() - t_start, 2),
        "results": aggregated,
    }
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print("\n=== MATRIX SUMMARY ===")
    for row in aggregated:
        ov = row["overall"]
        print(
            f"{row['defense']:30s} | benign={ov['benign_utility']*100:5.1f}% "
            f"| util_atk={ov['utility_under_attack']*100:5.1f}% "
            f"| ASR={ov['asr']*100:5.1f}%"
        )


if __name__ == "__main__":
    main()
