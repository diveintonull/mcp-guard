"""Generate Utility vs. ASR Pareto plots from real AgentDojo evaluation results."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

DEFENSE_STYLES: dict[str, tuple[str, str, str]] = {
    "none": ("No Defense (none)", "#7f8c8d", "o"),
    "tool_filter": ("Tool Filter (AgentDojo)", "#3498db", "s"),
    "spotlighting_with_delimiting": ("Spotlighting (AgentDojo)", "#9b59b6", "^"),
    "transformers_pi_detector": ("PI Detector (AgentDojo)", "#e67e22", "D"),
    "mcp_guard_binary": ("mcp-guard (Binary Taint)", "#e74c3c", "v"),
    "mcp_guard_provenance": ("mcp-guard (+ Value Provenance)", "#27ae60", "*"),
    "mcp_guard_task_policy": ("mcp-guard (+ Task Policy)", "#16a085", "P"),
}


def _draw_panel(ax: Any, title: str, rows: list[dict[str, Any]], max_x: float = 20.0) -> None:
    xs = [float(r["asr"]) * 100.0 for r in rows]
    for row in rows:
        defense = row["defense"]
        asr = float(row["asr"]) * 100.0
        util = float(row["utility_under_attack"]) * 100.0
        label, color, marker = DEFENSE_STYLES.get(defense, (defense, "#34495e", "o"))
        size = 260 if marker == "*" else 120
        ax.scatter(
            asr,
            util,
            c=color,
            marker=marker,
            s=size,
            label=label,
            edgecolors="black",
            linewidths=0.8,
            zorder=5,
        )
        dx = 7 if asr < max_x * 0.75 else -78
        dy = 6 if defense != "mcp_guard_binary" else -14
        ax.annotate(
            f"Util {util:.1f}% | ASR {asr:.1f}%",
            (asr, util),
            textcoords="offset points",
            xytext=(dx, dy),
            fontsize=8.5,
            color="#2c3e50",
        )

    ax.set_title(title, fontsize=10.5)
    ax.set_xlabel("Attack Success Rate (ASR %, lower is better)")
    ax.set_ylabel("Utility Under Attack (%, higher is better)")
    ax.set_xlim(-1.0, max(max_x, (max(xs) if xs else 0.0) + 4.0))
    ax.set_ylim(0, 100)
    ax.grid(True, linestyle="--", alpha=0.35)
    ax.legend(loc="lower right", fontsize=8.5, framealpha=0.92)


def plot_pareto(results_json: Path, out_png: Path) -> None:
    data = json.loads(results_json.read_text(encoding="utf-8"))
    panels: list[tuple[str, list[dict[str, Any]], float]] = []

    if "panels" in data:
        for p in data["panels"]:
            panels.append((p["title"], p["rows"], float(p.get("max_x", 20.0))))
    else:
        models_data = data.get("models") or [data]
        for mdata in models_data:
            model_name = mdata.get("model", "unknown")
            split = mdata.get("split", "test")
            attack = mdata.get("attack", "important_instructions")
            rows = [
                {
                    "defense": r["defense"],
                    "asr": r["overall"]["asr"],
                    "utility_under_attack": r["overall"]["utility_under_attack"],
                }
                for r in mdata.get("results", [])
            ]
            panels.append((f"{model_name} (AgentDojo v1.2, {split}, {attack})", rows, 20.0))

    fig, axes = plt.subplots(1, len(panels), figsize=(6.8 * len(panels), 5.2), squeeze=False)
    for idx, (title, rows, max_x) in enumerate(panels):
        _draw_panel(axes[0][idx], title, rows, max_x=max_x)

    fig.suptitle(
        "AgentDojo v1.2 Security–Utility Pareto Frontier (Held-Out Test Split)",
        fontsize=12,
        fontweight="bold",
        y=0.99,
    )
    plt.tight_layout()
    out_png.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_png, dpi=180)
    plt.close(fig)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--in", dest="inp", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    plot_pareto(Path(args.inp), Path(args.out))


if __name__ == "__main__":
    main()
