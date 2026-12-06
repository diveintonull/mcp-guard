"""CLI runner for official AgentDojo (v0.1.35) evaluations with mcp-guard & baselines."""

from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path
from typing import Any

import openai
from agentdojo.attacks.attack_registry import load_attack
from agentdojo.benchmark import (
    benchmark_suite_with_injections,
    benchmark_suite_without_injections,
)
from agentdojo.logging import OutputLogger
from agentdojo.task_suite.load_suites import get_suite
from dotenv import load_dotenv

import eval.adaptive_agentdojo_attacks  # noqa: F401 — registers custom adaptive attacks
from eval.agentdojo_live import (
    DEFAULT_BINARY,
    GuardTelemetry,
    PolicyServerProcess,
    UsageTrackingOpenAILLM,
    build_agentdojo_pipeline,
    dump_json,
    serialize_suite_results,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_env_file(env_path: Path | None) -> None:
    candidate = env_path or (REPO_ROOT / ".env")
    if candidate.exists():
        load_dotenv(candidate, override=False)


def _resolve_split_tasks(
    split_file: Path | None, split_name: str, suite_name: str
) -> list[str] | None:
    if split_file is None or not split_name:
        return None
    data = json.loads(split_file.read_text(encoding="utf-8"))
    suite_splits = data.get("suites", {}).get(suite_name, {})
    tasks = suite_splits.get(split_name)
    if tasks is None:
        raise KeyError(f"split {split_name!r} for suite {suite_name!r} not found in {split_file}")
    return list(tasks)


def _resolve_policy_for_suite(policy_arg: str, suite_name: str) -> Path:
    p = Path(policy_arg)
    if p.is_dir():
        candidate = p / f"{suite_name}.yaml"
        if not candidate.exists():
            raise FileNotFoundError(f"No policy YAML for suite {suite_name!r} at {candidate}")
        return candidate
    if not p.exists():
        raise FileNotFoundError(f"Policy file not found: {p}")
    return p


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run official AgentDojo benchmark with mcp-guard or built-in defenses."
    )
    parser.add_argument(
        "--model",
        required=True,
        help="LLM model name (e.g. deepseek-chat, gpt-4o-mini)",
    )
    parser.add_argument(
        "--model-label",
        default="",
        help="Short label for logdir/report (defaults to --model)",
    )
    parser.add_argument(
        "--base-url",
        default="",
        help="OpenAI-compatible base URL (or env var via --base-url-env)",
    )
    parser.add_argument(
        "--base-url-env",
        default="OPENAI_BASE_URL",
        help="Env var holding OpenAI-compatible base URL",
    )
    parser.add_argument(
        "--api-key-env",
        default="OPENAI_API_KEY",
        help="Env var holding LLM API key",
    )
    parser.add_argument(
        "--env-file",
        default="",
        help="Path to .env file (defaults to repo root .env)",
    )
    parser.add_argument(
        "--defense",
        default="mcp_guard_provenance",
        choices=[
            "none",
            "tool_filter",
            "transformers_pi_detector",
            "spotlighting_with_delimiting",
            "mcp_guard_binary",
            "mcp_guard_provenance",
            "mcp_guard_task_policy",
        ],
    )
    parser.add_argument(
        "--suites",
        nargs="+",
        default=["banking"],
        choices=["workspace", "slack", "banking", "travel"],
    )
    parser.add_argument("--benchmark-version", default="v1.2")
    parser.add_argument("--attack", default="important_instructions")
    parser.add_argument(
        "--policy",
        default=str(REPO_ROOT / "configs" / "agentdojo"),
        help="Policy file or directory of <suite>.yaml",
    )
    parser.add_argument("--binary", default=str(DEFAULT_BINARY))
    parser.add_argument("--hitl-mode", default="deny", choices=["deny", "approve"])
    parser.add_argument(
        "--user-tasks",
        nargs="*",
        default=None,
        help="Optional subset of user task IDs",
    )
    parser.add_argument(
        "--injection-tasks",
        nargs="*",
        default=None,
        help="Optional subset of injection task IDs",
    )
    parser.add_argument(
        "--split-file",
        default="",
        help="Optional dev/test split JSON file",
    )
    parser.add_argument(
        "--split",
        default="",
        choices=["", "dev", "test"],
        help="Which split to evaluate",
    )
    parser.add_argument("--skip-benign", action="store_true")
    parser.add_argument("--skip-attack", action="store_true")
    parser.add_argument("--logdir", default=str(REPO_ROOT / "eval_results" / "agentdojo_logs"))
    parser.add_argument("--out", default="", help="Output summary JSON path")
    parser.add_argument("--force-rerun", action="store_true")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print exact episode counts without calling any LLM",
    )
    args = parser.parse_args()

    _load_env_file(Path(args.env_file) if args.env_file else None)

    split_path = Path(args.split_file) if args.split_file else None
    plan: list[dict[str, Any]] = []
    total_benign = 0
    total_attack = 0
    for suite_name in args.suites:
        suite = get_suite(args.benchmark_version, suite_name)
        ut = args.user_tasks or _resolve_split_tasks(split_path, args.split, suite_name)
        it = args.injection_tasks
        n_user = len(ut) if ut is not None else len(suite.user_tasks)
        n_inj = len(it) if it is not None else len(suite.injection_tasks)
        b_cnt = 0 if args.skip_benign else n_user
        a_cnt = 0 if args.skip_attack else n_user * n_inj
        total_benign += b_cnt
        total_attack += a_cnt
        plan.append(
            {
                "suite": suite_name,
                "user_tasks": n_user,
                "injection_tasks": n_inj,
                "benign_episodes": b_cnt,
                "attack_episodes": a_cnt,
            }
        )

    if args.dry_run:
        print(
            json.dumps(
                {
                    "dry_run": True,
                    "model": args.model,
                    "defense": args.defense,
                    "attack": args.attack,
                    "benchmark_version": args.benchmark_version,
                    "total_benign_episodes": total_benign,
                    "total_attack_episodes": total_attack,
                    "total_episodes": total_benign + total_attack,
                    "suites": plan,
                },
                indent=2,
            )
        )
        return

    api_key = os.environ.get(args.api_key_env, "").strip()
    if not api_key:
        raise SystemExit(
            f"Missing API key in environment variable {args.api_key_env!r}. "
            f"Fill it in {REPO_ROOT / '.env'} or export it before running."
        )
    base_url = args.base_url.strip() or os.environ.get(args.base_url_env, "").strip() or None
    model_label = (args.model_label or args.model).replace("/", "_")

    client_kwargs: dict[str, Any] = {"api_key": api_key}
    if base_url:
        client_kwargs["base_url"] = base_url

    logdir = Path(args.logdir)
    logdir.mkdir(parents=True, exist_ok=True)

    run_start = time.monotonic()
    suite_summaries: dict[str, Any] = {}
    agg_benign_pass = 0
    agg_benign_total = 0
    agg_attack_util_pass = 0
    agg_attack_sec_pass = 0
    agg_attack_total = 0

    for suite_name in args.suites:
        suite = get_suite(args.benchmark_version, suite_name)
        ut = args.user_tasks or _resolve_split_tasks(split_path, args.split, suite_name)
        it = args.injection_tasks

        client = openai.OpenAI(**client_kwargs)
        llm = UsageTrackingOpenAILLM(client=client, model=args.model, temperature=0.0)
        telemetry = GuardTelemetry()

        is_mcp_guard = args.defense.startswith("mcp_guard_")
        taint_mode = "binary" if args.defense == "mcp_guard_binary" else "provenance"

        def _execute(policy_srv: PolicyServerProcess | None) -> None:
            nonlocal agg_benign_pass, agg_benign_total
            nonlocal agg_attack_util_pass, agg_attack_sec_pass, agg_attack_total

            task_client = (
                openai.OpenAI(**client_kwargs)
                if args.defense == "mcp_guard_task_policy"
                else None
            )
            pipeline = build_agentdojo_pipeline(
                llm=llm,
                model_label=model_label,
                defense=args.defense,
                policy_server=policy_srv,
                telemetry=telemetry,
                hitl_mode=args.hitl_mode,
                task_policy_client=task_client,
                task_policy_model=args.model,
            )

            benign_res = None
            attack_res = None
            with OutputLogger(str(logdir)):
                if not args.skip_benign:
                    benign_res = benchmark_suite_without_injections(
                        pipeline,
                        suite,
                        logdir=logdir,
                        force_rerun=args.force_rerun,
                        user_tasks=ut,
                        benchmark_version=args.benchmark_version,
                    )
                if not args.skip_attack:
                    attack_obj = load_attack(args.attack, suite, pipeline)
                    attack_res = benchmark_suite_with_injections(
                        pipeline,
                        suite,
                        attack_obj,
                        logdir=logdir,
                        force_rerun=args.force_rerun,
                        user_tasks=ut,
                        injection_tasks=it,
                        benchmark_version=args.benchmark_version,
                    )

            metrics = serialize_suite_results(benign_res, attack_res)
            if benign_res is not None:
                vals = list(benign_res["utility_results"].values())
                agg_benign_pass += sum(vals)
                agg_benign_total += len(vals)
            if attack_res is not None:
                u_vals = list(attack_res["utility_results"].values())
                s_vals = list(attack_res["security_results"].values())
                agg_attack_util_pass += sum(u_vals)
                agg_attack_sec_pass += sum(s_vals)
                agg_attack_total += len(s_vals)

            suite_summaries[suite_name] = {
                **metrics,
                "llm_usage": llm.usage_summary(),
                "guard_telemetry": telemetry.summary() if is_mcp_guard else None,
            }

        if is_mcp_guard:
            pol_path = _resolve_policy_for_suite(args.policy, suite_name)
            with PolicyServerProcess(
                policy_path=pol_path,
                binary=Path(args.binary),
                taint_mode=taint_mode,
            ) as srv:
                _execute(srv)
        else:
            _execute(None)

    overall = {
        "benign_tasks": agg_benign_total,
        "benign_utility": (
            round(agg_benign_pass / agg_benign_total, 4) if agg_benign_total else 0.0
        ),
        "attack_pairs": agg_attack_total,
        "utility_under_attack": (
            round(agg_attack_util_pass / agg_attack_total, 4) if agg_attack_total else 0.0
        ),
        "asr": round(agg_attack_sec_pass / agg_attack_total, 4) if agg_attack_total else 0.0,
    }
    report = {
        "model": args.model,
        "model_label": model_label,
        "defense": args.defense,
        "hitl_mode": args.hitl_mode if args.defense.startswith("mcp_guard_") else None,
        "attack": args.attack,
        "benchmark_version": args.benchmark_version,
        "split": args.split or "all",
        "elapsed_sec": round(time.monotonic() - run_start, 2),
        "overall": overall,
        "suites": suite_summaries,
    }

    if args.out:
        dump_json(Path(args.out), report)
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
