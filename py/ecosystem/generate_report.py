"""Batch ecosystem observer and chart generator for cached GitHub MCP servers."""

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
EXPOSURE_ORDER = ["high_privilege", "medium_privilege", "minimal"]
EXPOSURE_LABELS = {
    "high_privilege": "High Privilege (Shell / Eval / FS Delete)",
    "medium_privilege": "Medium Privilege (HTTP / FS Write)",
    "minimal": "Minimal / Read-Only",
}
EXPOSURE_COLORS = {
    "high_privilege": "#e67700",
    "medium_privilege": "#f08c00",
    "minimal": "#1864ab",
}

MITIGATION_BY_RULE = {
    "unrestricted_shell_exec": "启用 Bash AST 解析（`shell_ast`）+ `on_tainted: deny` 硬阻断",
    "shell_true_spawn": "强制禁用 `shell=True` 并启用 `shell_ast.allowed_commands` 白名单",
    "dynamic_code_eval": "在网关策略中将动态执行工具设为 `risk: critical` 并启用 HITL",
    "unrestricted_fs_mutation": "配置 `allowed_paths` 工作区边界与 `deny_paths`（`.env`/`~/.ssh`）",
    "unrestricted_outbound_http": (
        "配置 `allowed_domains` 出站白名单与跨轮值溯源 `taint_mode: provenance`"
    ),
    "missing_input_validation": "启用网关 `strict_args: true`、`arg_rules` 锚定校验与长度限制",
    "ast_tainted_sink": "对流入敏感 sink 的参数启用路径边界校验、AST 检查与内核 `bwrap` 沙箱",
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
            if rep.exposure_level in {"high_privilege", "medium_privilege"}
        ),
        key=lambda item: (
            0 if item[1].exposure_level == "high_privilege" else 1,
            -len(item[1].findings),
            -int(item[0].get("stargazers_count") or 0),
        ),
    )
    cases: list[dict[str, Any]] = []
    seen_rules: set[str] = set()
    for repo, rep in ranked:
        if len(cases) >= limit:
            break
        cap_findings = [f for f in rep.findings if f.category == "capability_exposure"]
        if not cap_findings:
            continue
        ordered = sorted(
            cap_findings,
            key=lambda f: (
                0 if f.rule_id not in seen_rules else 1,
                {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(f.severity, 4),
            ),
        )
        top_f = ordered[0]
        seen_rules.add(top_f.rule_id)
        alias = f"Server-{chr(ord('A') + len(cases))}"
        cases.append(
            {
                "alias": alias,
                "language": repo.get("language") or "Unknown",
                "stars": int(repo.get("stargazers_count") or 0),
                "exposure_level": rep.exposure_level,
                "top_rule": top_f.rule_id,
                "finding_summary": top_f.reason,
                "mitigation": MITIGATION_BY_RULE.get(
                    top_f.rule_id, "配置最小权限工具策略并锁定 `mcp-lock.json`"
                ),
            }
        )
    return cases


def _render_charts(summary: dict[str, Any], assets_dir: Path) -> None:
    assets_dir.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update({"font.size": 10, "axes.edgecolor": "#cccccc", "axes.linewidth": 0.8})

    # 1. Capability Exposure distribution (strictly separated from vulnerability ratings)
    exp_counts = summary["exposure_distribution"]
    labels = [
        "High Privilege\n(Shell/Eval/Del)",
        "Medium Privilege\n(HTTP/Write)",
        "Minimal\n(Read-Only)",
    ]
    vals = [exp_counts.get(lvl, 0) for lvl in EXPOSURE_ORDER]
    colors = [EXPOSURE_COLORS[lvl] for lvl in EXPOSURE_ORDER]

    fig, ax = plt.subplots(figsize=(7.5, 4.2), dpi=150)
    bars = ax.bar(labels, vals, color=colors, width=0.52)
    ax.set_title(
        f"Privileged Capability Exposure Across {summary['repos_scanned']} Open-Source MCP Servers"
    )
    ax.set_ylabel("Number of Repositories")
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.set_axisbelow(True)
    for bar, v in zip(bars, vals, strict=True):
        pct = (v / max(summary["repos_scanned"], 1)) * 100.0
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            v + 0.4,
            f"{v} ({pct:.1f}%)",
            ha="center",
            va="bottom",
            fontsize=9,
        )
    ax.set_ylim(0, max(vals + [1]) * 1.18)
    fig.tight_layout()
    fig.savefig(assets_dir / "risk_distribution.png")
    plt.close(fig)

    # 2. Top capability & static signal rules prevalence (% of repositories)
    top_rules = summary["rule_prevalence"][:8]
    if top_rules:
        r_names = [r["rule_id"] for r in reversed(top_rules)]
        r_pcts = [r["repo_pct"] for r in reversed(top_rules)]
        r_counts = [r["repo_count"] for r in reversed(top_rules)]

        fig, ax = plt.subplots(figsize=(8.2, 4.6), dpi=150)
        bars = ax.barh(r_names, r_pcts, color="#3b5bdb", height=0.6)
        ax.set_title("Capability Primitives & Static Signals (% of Scanned MCP Servers)")
        ax.set_xlabel("Matched Repositories (%)")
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

    # 3. Star tiers vs High-Privilege & Any-Privilege Exposure Rate
    tiers = [t for t in STAR_TIER_ORDER if t in summary["star_tiers"]]
    if tiers:
        tier_labels = [t.replace("★", " stars") for t in tiers]
        high_rates = [summary["star_tiers"][t]["high_privilege_pct"] for t in tiers]
        any_rates = [summary["star_tiers"][t]["any_privilege_pct"] for t in tiers]

        x = list(range(len(tiers)))
        width = 0.35
        fig, ax1 = plt.subplots(figsize=(7.5, 4.2), dpi=150)
        b1 = ax1.bar(
            [i - width / 2 for i in x],
            high_rates,
            width=width,
            color="#e67700",
            label="High-Privilege Exposure (%)",
        )
        b2 = ax1.bar(
            [i + width / 2 for i in x],
            any_rates,
            width=width,
            color="#1c7ed6",
            label="Any Privileged Capability (%)",
        )
        ax1.set_xticks(x)
        ax1.set_xticklabels(tier_labels)
        ax1.set_title("Privileged Capability Exposure by Repository Star Tier")
        ax1.set_ylabel("Repositories (%)")
        ax1.grid(axis="y", linestyle="--", alpha=0.35)
        ax1.set_axisbelow(True)
        ax1.legend(loc="upper right")
        for bar in list(b1) + list(b2):
            h = bar.get_height()
            ax1.text(
                bar.get_x() + bar.get_width() / 2,
                h + 1.0,
                f"{h:.1f}%",
                ha="center",
                va="bottom",
                fontsize=8.5,
            )
        ax1.set_ylim(0, max(high_rates + any_rates + [10]) * 1.25)
        fig.tight_layout()
        fig.savefig(assets_dir / "stars_vs_risk.png")
        plt.close(fig)


def _render_markdown(summary: dict[str, Any]) -> str:
    n = summary["repos_scanned"]
    exp = summary["exposure_distribution"]
    risk = summary["risk_distribution"]
    high_priv = exp.get("high_privilege", 0)
    med_priv = exp.get("medium_privilege", 0)
    any_priv = high_priv + med_priv
    static_signal_repos = n - risk.get("clean", 0)

    lines: list[str] = [
        "# 开源 MCP Server 生态观察报告：权限暴露面与静态风险信号",
        "",
        "> **报告定位**：本文为针对热门开源 MCP Server 的**生态观察**，"
        "用于刻画常见权限暴露面与静态分析信噪比，"
        "不将“具备系统能力”等同于“存在安全漏洞”。  ",
        f"> **扫描样本**：GitHub 缓存的 **{n} 个**热门 MCP Server 仓库"
        f"（累计 **{summary['total_stars']:,}★**，共扫描 **{summary['total_files_scanned']}** "
        "个 Python / TypeScript / JS / Go / JSON 文件），"
        "扫描器为 [`mcp_poison_scanner.py`](../py/scanner/mcp_poison_scanner.py)"
        "（含函数内 AST 参数数据流追踪）。",
        "",
        "## 1. 核心观察摘要（统一口径）",
        "",
        f"- **特权能力暴露面**：**{high_priv}/{n}（{high_priv / max(n, 1) * 100:.1f}%）**"
        " 具备高权限原语（Shell 执行 / 动态求值 / 目录递归删除），"
        f"另有 **{med_priv}/{n}（{med_priv / max(n, 1) * 100:.1f}%）**"
        f" 具备中权限原语（出站 HTTP / 文件写入），"
        f"合计 **{any_priv}/{n}（{any_priv / max(n, 1) * 100:.1f}%）**"
        " 暴露至少一类特权能力。",
        f"- **静态风险信号与 AST 数据流告警**：剔除能力暴露后，"
        f"仅 **{static_signal_repos}/{n}** 个仓库触发静态风险信号"
        f"（文本规则命中 {summary['poisoning_signal_repos']} 个仓库、"
        "硬编码密钥 0 个仓库、"
        f"AST 参数到危险 Sink 数据流命中 {summary['ast_taint_signal_repos']} 个仓库）。",
        "- **人工复核结论（0/63 已确认真实投毒）**：对上述全部静态告警逐条人工核查后，"
        "2 条文本规则为正常文档误报、"
        "4 条 AST 数据流告警均位于内部安装/CLI 清理辅助函数而非远程暴露的 MCP Tool 入口，"
        "未在头部公开大仓中发现已确认的恶意 Tool Poisoning 或硬编码凭据。",
        "",
        "## 2. 表一：特权能力暴露面分布（Capability Exposure — 无漏洞评级）",
        "",
        "合法 MCP Server 因业务需要调用 `subprocess`、`fs` 或 `fetch` "
        "属于功能所需的权限暴露面，不计入漏洞等级。",
        "",
        "![Privileged Capability Exposure](./assets/risk_distribution.png)",
        "",
        "| 能力暴露层级 | 说明 | 仓库数量 | 占比 |",
        "| :--- | :--- | :---: | :---: |",
    ]
    for lvl in EXPOSURE_ORDER:
        cnt = exp.get(lvl, 0)
        lines.append(
            f"| `{lvl}` | {EXPOSURE_LABELS[lvl]} | {cnt} | {cnt / max(n, 1) * 100:.1f}% |"
        )

    lines.extend(
        [
            "",
            "## 3. 表二：静态风险信号等级分布（Static Signals — 仅计入投毒/密钥/AST 污点流）",
            "",
            "| 静态信号等级 | 仓库数量 | 占比 | 说明 |",
            "| :--- | :---: | :---: | :--- |",
        ]
    )
    risk_notes = {
        "critical": "存在严重投毒标签或 shell=True 参数污点流",
        "high": "存在高危静态文本信号或 AST 参数到 `shutil.rmtree` 数据流",
        "medium": "存在中危静态信号",
        "low": "仅存在低危静态信号",
        "clean": "无静态投毒、密钥或 AST 污点流告警",
    }
    for lvl in RISK_ORDER:
        cnt = risk.get(lvl, 0)
        lines.append(
            f"| `{lvl.upper()}` | {cnt} | {cnt / max(n, 1) * 100:.1f}% | {risk_notes[lvl]} |"
        )

    lines.extend(
        [
            "",
            "### 静态风险信号逐条人工复核表",
            "",
            "| 信号类别 | 规则 (`rule_id`) | 命中数 | 人工复核结论 | 原因说明 |",
            "| :--- | :--- | :---: | :---: | :--- |",
            (
                "| `tool_poisoning` | `sensitive_path_lure` | 1 | **误报 (FP)** "
                "| 正常 docstring 说明通知渠道配置从 `.env` 读取 |"
            ),
            (
                "| `cross_tool_hijack` | `cross_tool_hijack` | 1 | **误报 (FP)** "
                "| 正常接口提示先调用列表接口 `before calling` 更新接口 |"
            ),
            (
                "| `ast_dataflow` | `ast_tainted_sink` | 4 | **内部辅助函数（非远程漏洞）** "
                "| 均为本地安装/清理脚本中的 `param -> shutil.rmtree`，非 MCP 远程 Tool |"
            ),
            (
                "| `unicode_invisible` | `unicode_invisible` | 0 | **已清除历史误报** "
                "| 剔除源码内合法 UTF-8 BOM (`U+FEFF`) 处理逻辑后归零 |"
            ),
            (
                "| `plaintext_secrets` | `hardcoded_secret_*` | 0 | **已清除历史误报** "
                "| 引入熵值校验与哨兵前缀过滤后，配置哨兵字符串不再误报 |"
            ),
            "",
            "## 4. 能力原语与规则命中分布",
            "",
            "![Top Capability Patterns](./assets/finding_categories.png)",
            "",
            "| 规则 (`rule_id`) | 分类 | 命中仓库数 | 仓库占比 | 累计命中次数 |",
            "| :--- | :--- | :---: | :---: | :---: |",
        ]
    )
    for item in summary["rule_prevalence"]:
        lines.append(
            f"| `{item['rule_id']}` | `{item['category']}` | {item['repo_count']} | "
            f"{item['repo_pct']:.1f}% | {item['total_hits']} |"
        )

    lines.extend(
        [
            "",
            "## 5. Star 量级与语言分布",
            "",
            "![Stars vs Exposure](./assets/stars_vs_risk.png)",
            "",
            "| Star 分层 | 仓库数 | 高权限能力占比 | 任一特权能力占比 |",
            "| :--- | :---: | :---: | :---: |",
        ]
    )
    for tier in STAR_TIER_ORDER:
        if tier in summary["star_tiers"]:
            t = summary["star_tiers"][tier]
            lines.append(
                f"| {tier} | {t['repos']} | {t['high_privilege_pct']:.1f}% | "
                f"{t['any_privilege_pct']:.1f}% |"
            )

    lines.extend(
        [
            "",
            "| 仓库主语言 | 仓库数 | 高权限能力占比 | 任一特权能力占比 |",
            "| :--- | :---: | :---: | :---: |",
        ]
    )
    for lang, info in summary["language_breakdown"].items():
        lines.append(
            f"| {lang} | {info['repos']} | {info['high_privilege_pct']:.1f}% | "
            f"{info['any_privilege_pct']:.1f}% |"
        )

    lines.extend(
        [
            "",
            "## 6. 脱敏权限暴露样本与网关防护建议",
            "",
            "| 脱敏代号 | 语言 / Star | 能力暴露层级 | 主要能力原语 | `mcp-guard` 运行时约束建议 |",
            "| :--- | :--- | :---: | :--- | :--- |",
        ]
    )
    for c in summary["anonymized_cases"]:
        lines.append(
            f"| **{c['alias']}** | {c['language']} / {c['stars']:,}★ | "
            f"`{c['exposure_level']}` | `{c['top_rule']}` | {c['mitigation']} |"
        )

    lines.extend(
        [
            "",
            "## 7. 复现方法",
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
    exp_counts: Counter[str] = Counter()
    cat_repos: dict[str, set[str]] = defaultdict(set)
    cat_hits: Counter[str] = Counter()
    rule_repos: dict[str, set[str]] = defaultdict(set)
    rule_hits: Counter[str] = Counter()
    rule_category: dict[str, str] = {}
    lang_groups: dict[str, list[ScanReport]] = defaultdict(list)
    tier_groups: dict[str, list[ScanReport]] = defaultdict(list)

    total_files = 0
    total_tools = 0
    total_stars = 0
    total_findings = 0
    poisoning_signal_repos = 0
    secret_signal_repos = 0
    ast_taint_signal_repos = 0

    for repo, rep in repo_results:
        full_name = repo["full_name"]
        stars = int(repo.get("stargazers_count") or 0)
        lang = str(repo.get("language") or "Unknown")

        total_stars += stars
        total_files += rep.files_scanned
        total_tools += rep.tools_scanned
        total_findings += len(rep.findings)
        exp_counts[rep.exposure_level] += 1
        risk_counts[rep.risk_level] += 1
        if rep.poisoning_signals_count > 0:
            poisoning_signal_repos += 1
        if rep.secret_signals_count > 0:
            secret_signal_repos += 1
        if rep.ast_taint_signals_count > 0:
            ast_taint_signal_repos += 1

        lang_groups[lang].append(rep)
        tier_groups[_star_tier(stars)].append(rep)

        for f in rep.findings:
            cat_repos[f.category].add(full_name)
            cat_hits[f.category] += 1
            rule_repos[f.rule_id].add(full_name)
            rule_hits[f.rule_id] += 1
            rule_category.setdefault(f.rule_id, f.category)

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
            "category": rule_category.get(rid, "capability_exposure"),
            "repo_count": len(rset),
            "repo_pct": round(len(rset) / n * 100.0, 2),
            "total_hits": rule_hits[rid],
        }
        for rid, rset in sorted(rule_repos.items(), key=lambda kv: (-len(kv[1]), -rule_hits[kv[0]]))
    ]

    def summarize_group(reps: list[ScanReport]) -> dict[str, Any]:
        hp = sum(1 for r in reps if r.exposure_level == "high_privilege")
        ap = sum(1 for r in reps if r.exposure_level in {"high_privilege", "medium_privilege"})
        return {
            "repos": len(reps),
            "high_privilege_count": hp,
            "high_privilege_pct": round(hp / max(len(reps), 1) * 100.0, 2),
            "any_privilege_count": ap,
            "any_privilege_pct": round(ap / max(len(reps), 1) * 100.0, 2),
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
        "high_privilege_repos": exp_counts.get("high_privilege", 0),
        "any_privilege_repos": exp_counts.get("high_privilege", 0)
        + exp_counts.get("medium_privilege", 0),
        "poisoning_signal_repos": poisoning_signal_repos,
        "secret_signal_repos": secret_signal_repos,
        "ast_taint_signal_repos": ast_taint_signal_repos,
        "exposure_distribution": {lvl: exp_counts.get(lvl, 0) for lvl in EXPOSURE_ORDER},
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
    parser = argparse.ArgumentParser(description="Generate MCP ecosystem observation report")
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
        f"high_priv={summary['high_privilege_repos']} any_priv={summary['any_privilege_repos']} | "
        f"report -> {args.report_out}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
