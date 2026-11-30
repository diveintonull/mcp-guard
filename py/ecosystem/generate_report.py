"""Batch security scanner and report/chart generator for cached GitHub MCP servers."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from ecosystem.crawl_top_mcp import DEFAULT_CACHE_DIR, load_cached_repos  # noqa: E402
from scanner.mcp_poison_scanner import ScanReport, scan_path  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_REPORT_MD = REPO_ROOT / "docs" / "ecosystem-report.md"
DEFAULT_ASSETS_DIR = REPO_ROOT / "docs" / "assets"
DEFAULT_JSON_OUT = REPO_ROOT / "docs" / "benchmarks" / "ecosystem_scan.json"

RISK_ORDER = ["critical", "high", "medium", "low", "clean"]
RISK_COLORS = {
    "critical": "#c92a2a",
    "high": "#e67700",
    "medium": "#f08c00",
    "low": "#2b8a3e",
    "clean": "#1864ab",
}

MITIGATION_BY_RULE = {
    "unrestricted_shell_exec": "配置 `shell_exec` 的 `deny_patterns` + `on_tainted: deny` 硬阻断",
    "shell_true_spawn": "强制禁用 `shell=True` 并在网关策略启用命令白名单与参数脱敏",
    "dynamic_code_eval": "在网关策略将动态代码执行工具标记为 `risk: critical` 并启用 `HITL`",
    "unrestricted_fs_mutation": "配置 `allowed_paths` 工作区沙箱与 `deny_paths`（`.env`/`~/.ssh`）",
    "unrestricted_outbound_http": "配置 `allowed_domains` 出站白名单与 `on_tainted: hitl`",
    "missing_input_validation": "启用网关参数长度、路径穿越（含多重 URL 解码）与正则校验",
    "hidden_instruction_tag": "接入前运行 `mcp-guard scan` 并启用 `mcp-lock.json` 防投毒/Rug Pull",
    "prompt_override": "开启运行时 `GuardInterceptor` + `PromptInjectionClassifier` 水位联动",
    "sensitive_path_lure": "启用 `sensitive_path_lure` 静态阻断与路径黑名单规则",
    "cross_tool_hijack": "启用 `mcp-lock.json` 哈希锁定与 `BlockOnPoison`",
    "hardcoded_secret_assignment": "移除硬编码密钥并改由 `vault.Broker` 短期注入 + 响应脱敏",
}


STAR_TIER_ORDER = (">= 30k★", "15k–30k★", "< 15k★")


def _star_tier(stars: int) -> str:
    if stars >= 30000:
        return ">= 30k★"
    if stars >= 15000:
        return "15k–30k★"
    return "< 15k★"


def _anonymize_cases(
    repo_results: list[tuple[dict[str, Any], ScanReport]], limit: int = 5
) -> list[dict[str, Any]]:
    ranked = sorted(
        (
            (repo, rep)
            for repo, rep in repo_results
            if rep.findings and rep.risk_level in {"critical", "high", "medium"}
        ),
        key=lambda item: (-item[1].risk_score, -int(item[0].get("stargazers_count") or 0)),
    )
    cases: list[dict[str, Any]] = []
    seen_rules: set[str] = set()
    for repo, rep in ranked:
        if len(cases) >= limit:
            break
        # Prefer diverse top rules across anonymized cases
        ordered = sorted(
            rep.findings,
            key=lambda f: (
                0 if f.rule_id not in seen_rules else 1,
                {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(f.severity, 4),
            ),
        )
        top_f = ordered[0]
        seen_rules.add(top_f.rule_id)
        alias = f"Server-{chr(ord('A') + len(cases))}"
        unique_rules = sorted({f.rule_id for f in rep.findings})
        cases.append(
            {
                "alias": alias,
                "language": repo.get("language") or "Unknown",
                "stars": int(repo.get("stargazers_count") or 0),
                "risk_level": rep.risk_level,
                "risk_score": rep.risk_score,
                "top_rule": top_f.rule_id,
                "top_severity": top_f.severity,
                "finding_summary": top_f.reason,
                "rules_triggered": unique_rules[:5],
                "mitigation": MITIGATION_BY_RULE.get(
                    top_f.rule_id, "配置最小权限工具策略并锁定 `mcp-lock.json`"
                ),
            }
        )
    return cases


def _render_charts(summary: dict[str, Any], assets_dir: Path) -> None:
    assets_dir.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update({"font.size": 10, "axes.edgecolor": "#cccccc", "axes.linewidth": 0.8})

    # 1. Risk level distribution
    risk_counts = summary["risk_distribution"]
    labels = [lvl.upper() for lvl in RISK_ORDER]
    vals = [risk_counts.get(lvl, 0) for lvl in RISK_ORDER]
    colors = [RISK_COLORS[lvl] for lvl in RISK_ORDER]

    fig, ax = plt.subplots(figsize=(7.5, 4.2), dpi=150)
    bars = ax.bar(labels, vals, color=colors, width=0.58)
    ax.set_title(
        f"Risk Level Distribution Across {summary['repos_scanned']} Open-Source MCP Servers"
    )
    ax.set_ylabel("Number of Repositories")
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.set_axisbelow(True)
    for bar, v in zip(bars, vals, strict=True):
        pct = (v / max(summary["repos_scanned"], 1)) * 100.0
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            v + 0.3,
            f"{v} ({pct:.1f}%)",
            ha="center",
            va="bottom",
            fontsize=9,
        )
    ax.set_ylim(0, max(vals + [1]) * 1.18)
    fig.tight_layout()
    fig.savefig(assets_dir / "risk_distribution.png")
    plt.close(fig)

    # 2. Top finding rules prevalence (% of repositories)
    top_rules = summary["rule_prevalence"][:8]
    if top_rules:
        r_names = [r["rule_id"] for r in reversed(top_rules)]
        r_pcts = [r["repo_pct"] for r in reversed(top_rules)]
        r_counts = [r["repo_count"] for r in reversed(top_rules)]

        fig, ax = plt.subplots(figsize=(8.2, 4.6), dpi=150)
        bars = ax.barh(r_names, r_pcts, color="#3b5bdb", height=0.6)
        ax.set_title("Top Security Finding Patterns (% of Scanned MCP Servers)")
        ax.set_xlabel("Affected Repositories (%)")
        ax.grid(axis="x", linestyle="--", alpha=0.35)
        ax.set_axisbelow(True)
        for bar, pct, cnt in zip(bars, r_pcts, r_counts, strict=True):
            ax.text(
                pct + 1.0,
                bar.get_y() + bar.get_height() / 2,
                f"{pct:.1f}% ({cnt} repos)",
                va="center",
                fontsize=8.5,
            )
        ax.set_xlim(0, max(r_pcts + [10]) * 1.28)
        fig.tight_layout()
        fig.savefig(assets_dir / "finding_categories.png")
        plt.close(fig)

    # 3. Star tiers vs High-Privilege Exposure rate & Avg Score
    tiers = [t for t in STAR_TIER_ORDER if t in summary["star_tiers"]]
    if tiers:
        tier_labels = [t.replace("★", " stars") for t in tiers]
        high_rates = [summary["star_tiers"][t]["high_or_critical_pct"] for t in tiers]
        avg_scores = [summary["star_tiers"][t]["avg_risk_score"] for t in tiers]

        x = list(range(len(tiers)))
        width = 0.35
        fig, ax1 = plt.subplots(figsize=(7.5, 4.2), dpi=150)
        b1 = ax1.bar(
            [i - width / 2 for i in x],
            high_rates,
            width=width,
            color="#e67700",
            label="High-Privilege / High Signal Rate (%)",
        )
        b2 = ax1.bar(
            [i + width / 2 for i in x],
            avg_scores,
            width=width,
            color="#1c7ed6",
            label="Avg Static Signal Score (0-100)",
        )
        ax1.set_xticks(x)
        ax1.set_xticklabels(tier_labels)
        ax1.set_title("Capability Exposure & Static Signals by Repository Stars")
        ax1.set_ylabel("Percentage / Score")
        ax1.grid(axis="y", linestyle="--", alpha=0.35)
        ax1.set_axisbelow(True)
        ax1.legend(loc="upper right")
        for bar in list(b1) + list(b2):
            h = bar.get_height()
            ax1.text(
                bar.get_x() + bar.get_width() / 2,
                h + 1.0,
                f"{h:.1f}",
                ha="center",
                va="bottom",
                fontsize=8.5,
            )
        ax1.set_ylim(0, max(high_rates + avg_scores + [10]) * 1.22)
        fig.tight_layout()
        fig.savefig(assets_dir / "stars_vs_risk.png")
        plt.close(fig)


def _render_markdown(summary: dict[str, Any]) -> str:
    n = summary["repos_scanned"]
    risk = summary["risk_distribution"]
    high_priv = summary.get("high_privilege_repos", risk.get("critical", 0) + risk.get("high", 0))
    high_priv_pct = (high_priv / max(n, 1)) * 100.0
    poison_repos = summary.get("poisoning_signal_repos", 0)
    secret_repos = summary.get("secret_signal_repos", 0)

    lines: list[str] = [
        "# 开源 MCP Server 权限暴露面与静态风险特征分析报告",
        "",
        f"> **扫描样本**：基于 GitHub 开源生态抓取的 **{n} 个**热门 MCP Server 仓库"
        f"（累计 **{summary['total_stars']:,}★**，共扫描 **{summary['total_files_scanned']}** "
        "个核心源码/Schema 文件），使用 `mcp-guard` 静态分析器"
        "（[`mcp_poison_scanner.py`](../py/scanner/mcp_poison_scanner.py)）批量检测。  ",
        "> **方法论说明**：本报告严格区分**特权能力暴露面（Capability Exposure）**与"
        "**静态投毒/密钥信号（Static Signals）**。合法 MCP Server 因业务需要调用 "
        "`subprocess`、`fs` 或 `fetch` 属于高权限能力暴露（需网关沙箱与策略约束），"
        "而非已确认的安全漏洞；静态命中信号均需结合上下文人工复核。",
        "",
        "## 1. 核心观察摘要",
        "",
        f"- **高权限能力暴露比例达 {high_priv_pct:.1f}%（{high_priv}/{n}）**："
        "大量热门 MCP Server 在实现层直接调用 Shell 执行、文件写删或外网请求原语，"
        "若直接裸连 Agent 且无网关参数校验与 Taint 约束，将面临较大的二次利用面。",
        f"- **静态投毒与密钥信号分布**：检出静态投毒类信号涉及 **{poison_repos}/{n}** 个仓库、"
        f"疑似硬编码密钥信号涉及 **{secret_repos}/{n}** 个仓库"
        f"（总计 **{summary['total_findings']}** 条静态信号）。",
        "- **跨 Star 量级普遍存在权限暴露**：覆盖 `>= 30k★`、`15k–30k★` 与 `< 15k★` 三档样本，"
        "表明高人气仓库同样需要运行时最小权限策略与响应凭据脱敏。",
        "",
        "## 2. 综合静态风险等级分布",
        "",
        "![Risk Level Distribution](./assets/risk_distribution.png)",
        "",
        "| 风险等级 | 仓库数量 | 占比 |",
        "| :--- | :---: | :---: |",
    ]
    for lvl in RISK_ORDER:
        cnt = risk.get(lvl, 0)
        lines.append(f"| `{lvl.upper()}` | {cnt} | {cnt / max(n, 1) * 100:.1f}% |")

    lines.extend(
        [
            "",
            "## 3. 高频安全隐患与规则命中统计",
            "",
            "![Top Finding Patterns](./assets/finding_categories.png)",
            "",
            "| 风险类别 | 受影响仓库数 | 仓库覆盖率 | 累计命中次数 |",
            "| :--- | :---: | :---: | :---: |",
        ]
    )
    for item in summary["category_prevalence"]:
        lines.append(
            f"| `{item['category']}` | {item['repo_count']} | {item['repo_pct']:.1f}% | "
            f"{item['total_hits']} |"
        )

    lines.extend(
        [
            "",
            "| 具体检测规则 (`rule_id`) | 受影响仓库数 | 仓库覆盖率 | 累计命中次数 |",
            "| :--- | :---: | :---: | :---: |",
        ]
    )
    for item in summary["rule_prevalence"]:
        lines.append(
            f"| `{item['rule_id']}` | {item['repo_count']} | {item['repo_pct']:.1f}% | "
            f"{item['total_hits']} |"
        )

    lines.extend(
        [
            "",
            "## 4. 语言分布与 Star 量级相关性",
            "",
            "![Stars vs Risk](./assets/stars_vs_risk.png)",
            "",
            "| Star 分层 | 仓库数 | 高危/严重占比 | 平均风险分 (0-100) |",
            "| :--- | :---: | :---: | :---: |",
        ]
    )
    for tier in STAR_TIER_ORDER:
        if tier in summary["star_tiers"]:
            t = summary["star_tiers"][tier]
            lines.append(
                f"| {tier} | {t['repos']} | {t['high_or_critical_pct']:.1f}% | "
                f"{t['avg_risk_score']:.1f} |"
            )

    lines.extend(
        [
            "",
            "| 主要语言 | 仓库数 | 高危/严重占比 | 平均风险分 |",
            "| :--- | :---: | :---: | :---: |",
        ]
    )
    for lang, info in summary["language_breakdown"].items():
        lines.append(
            f"| {lang} | {info['repos']} | {info['high_or_critical_pct']:.1f}% | "
            f"{info['avg_risk_score']:.1f} |"
        )

    lines.extend(
        [
            "",
            "## 5. 脱敏典型案例与 `mcp-guard` 缓解建议",
            "",
            (
                "| 脱敏代号 | 语言 / Star | 风险评级 (分) | 核心触发规则 | "
                "`mcp-guard` 运行时缓解方案 |"
            ),
            "| :--- | :--- | :---: | :--- | :--- |",
        ]
    )
    for c in summary["anonymized_cases"]:
        lines.append(
            f"| **{c['alias']}** | {c['language']} / {c['stars']:,}★ | "
            f"`{c['risk_level'].upper()}` ({c['risk_score']}) | `{c['top_rule']}` | "
            f"{c['mitigation']} |"
        )

    lines.extend(
        [
            "",
            "## 6. 复现方法",
            "",
            "```bash",
            "cd py",
            "uv run python -m ecosystem.crawl_top_mcp --limit 65",
            "uv run python -m ecosystem.generate_report",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def generate_ecosystem_report(
    cache_dir: Path = DEFAULT_CACHE_DIR,
    report_md_path: Path = DEFAULT_REPORT_MD,
    assets_dir: Path = DEFAULT_ASSETS_DIR,
    json_out_path: Path = DEFAULT_JSON_OUT,
) -> dict[str, Any]:
    repos = load_cached_repos(cache_dir)
    if not repos:
        raise FileNotFoundError(f"No cached repositories found in {cache_dir}")

    files_root = cache_dir / "files"
    repo_results: list[tuple[dict[str, Any], ScanReport]] = []
    for repo in repos:
        repo_dir = files_root / repo["full_name"].replace("/", "__")
        rep = scan_path(repo_dir, include_tests=False)
        repo_results.append((repo, rep))

    n = len(repo_results)
    risk_counts: Counter[str] = Counter()
    cat_repos: dict[str, set[str]] = defaultdict(set)
    cat_hits: Counter[str] = Counter()
    rule_repos: dict[str, set[str]] = defaultdict(set)
    rule_hits: Counter[str] = Counter()
    lang_groups: dict[str, list[ScanReport]] = defaultdict(list)
    tier_groups: dict[str, list[ScanReport]] = defaultdict(list)

    total_files = 0
    total_tools = 0
    total_stars = 0
    total_findings = 0
    high_privilege_repos = 0
    poisoning_signal_repos = 0
    secret_signal_repos = 0

    for repo, rep in repo_results:
        full_name = repo["full_name"]
        stars = int(repo.get("stargazers_count") or 0)
        lang = str(repo.get("language") or "Unknown")

        total_stars += stars
        total_files += rep.files_scanned
        total_tools += rep.tools_scanned
        total_findings += len(rep.findings)
        if rep.exposure_level == "high_privilege":
            high_privilege_repos += 1
        if rep.poisoning_signals_count > 0:
            poisoning_signal_repos += 1
        if rep.secret_signals_count > 0:
            secret_signal_repos += 1
        risk_counts[rep.risk_level] += 1
        lang_groups[lang].append(rep)
        tier_groups[_star_tier(stars)].append(rep)

        for f in rep.findings:
            cat_repos[f.category].add(full_name)
            cat_hits[f.category] += 1
            rule_repos[f.rule_id].add(full_name)
            rule_hits[f.rule_id] += 1

    category_prevalence = [
        {
            "category": cat,
            "repo_count": len(rset),
            "repo_pct": round(len(rset) / n * 100.0, 2),
            "total_hits": cat_hits[cat],
        }
        for cat, rset in sorted(cat_repos.items(), key=lambda kv: (-len(kv[1]), -cat_hits[kv[0]]))
    ]
    rule_prevalence = [
        {
            "rule_id": rid,
            "repo_count": len(rset),
            "repo_pct": round(len(rset) / n * 100.0, 2),
            "total_hits": rule_hits[rid],
        }
        for rid, rset in sorted(rule_repos.items(), key=lambda kv: (-len(kv[1]), -rule_hits[kv[0]]))
    ]

    def summarize_group(reps: list[ScanReport]) -> dict[str, Any]:
        hc = sum(1 for r in reps if r.risk_level in {"high", "critical"})
        avg = sum(r.risk_score for r in reps) / max(len(reps), 1)
        return {
            "repos": len(reps),
            "high_or_critical_count": hc,
            "high_or_critical_pct": round(hc / max(len(reps), 1) * 100.0, 2),
            "avg_risk_score": round(avg, 2),
        }

    language_breakdown = {
        lang: summarize_group(reps)
        for lang, reps in sorted(lang_groups.items(), key=lambda kv: -len(kv[1]))
    }
    star_tiers = {tier: summarize_group(reps) for tier, reps in tier_groups.items()}

    summary: dict[str, Any] = {
        "repos_scanned": n,
        "total_stars": total_stars,
        "total_files_scanned": total_files,
        "total_tools_scanned": total_tools,
        "total_findings": total_findings,
        "high_privilege_repos": high_privilege_repos,
        "poisoning_signal_repos": poisoning_signal_repos,
        "secret_signal_repos": secret_signal_repos,
        "risk_distribution": {lvl: risk_counts.get(lvl, 0) for lvl in RISK_ORDER},
        "category_prevalence": category_prevalence,
        "rule_prevalence": rule_prevalence,
        "language_breakdown": language_breakdown,
        "star_tiers": star_tiers,
        "anonymized_cases": _anonymize_cases(repo_results, limit=5),
    }

    _render_charts(summary, assets_dir)
    md_text = _render_markdown(summary)

    report_md_path.parent.mkdir(parents=True, exist_ok=True)
    report_md_path.write_text(md_text, encoding="utf-8")

    json_out_path.parent.mkdir(parents=True, exist_ok=True)
    json_out_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate MCP ecosystem security report")
    parser.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR)
    parser.add_argument("--report-out", type=Path, default=DEFAULT_REPORT_MD)
    parser.add_argument("--assets-dir", type=Path, default=DEFAULT_ASSETS_DIR)
    parser.add_argument("--json-out", type=Path, default=DEFAULT_JSON_OUT)
    args = parser.parse_args(argv)

    summary = generate_ecosystem_report(
        cache_dir=args.cache_dir,
        report_md_path=args.report_out,
        assets_dir=args.assets_dir,
        json_out_path=args.json_out,
    )
    print(
        f"Scanned {summary['repos_scanned']} repos ({summary['total_files_scanned']} files) | "
        f"findings={summary['total_findings']} | report -> {args.report_out}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
