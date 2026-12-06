"""Generate publication-quality Utility vs. ASR Pareto plots from real AgentDojo results."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

DEFENSE_STYLES: dict[str, tuple[str, str, str]] = {
    "none": ("No Defense", "#7f8c8d", "o"),
    "tool_filter": ("Tool Filter (AgentDojo)", "#3498db", "s"),
    "spotlighting_with_delimiting": ("Spotlighting (AgentDojo)", "#9b59b6", "^"),
    "transformers_pi_detector": ("PI Detector (AgentDojo)", "#e67e22", "D"),
    "mcp_guard_binary": ("mcp-guard (Binary Taint)", "#e74c3c", "v"),
    "mcp_guard_provenance": ("mcp-guard (+ Value Provenance)", "#27ae60", "*"),
    "mcp_guard_task_policy": ("mcp-guard (+ Task Policy)", "#16a085", "P"),
}


def plot_pareto(results_json: Path, out_png: Path) -> None:
    data = json.loads(results_json.read_text(encoding="utf-8"))
    models_data = data.get("models")
    if not models_data:
        models_data = [data]

    n_models = len(models_data)
    fig, axes = plt.subplots(1, n_models, figsize=(6.8 * n_models, 5.2), squeeze=False)

    for idx, mdata in enumerate(models_data):
        ax = axes[0][idx]
        model_name = mdata.get("model", "unknown")
        split = mdata.get("split", "test")
        attack = mdata.get("attack", "important_instructions")

        for row in mdata.get("results", []):
            defense = row["defense"]
            ov = row["overall"]
            asr = float(ov["asr"]) * 100.0
            util = float(ov["utility_under_attack"]) * 100.0
            label, color, marker = DEFENSE_STYLES.get(
                defense, (defense, "#34495e", "o")
            )
            size = 240 if marker == "*" else 120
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
            ax.annotate(
                f"{util:.1f}% / {asr:.1f}%",
                (asr, util),
                textcoords="offset points",
                xytext=(7, 6),
                fontsize=8.5,
                color="#2c3e50",
            )

        ax.set_title(f"{model_name} (AgentDojo v1.2, {split} split, {attack})", fontsize=10.5)
        ax.set_xlabel("Attack Success Rate (ASR %, lower is better)")
        ax.set_ylabel("Utility Under Attack (%, higher is better)")
        ax.set_xlim(-3, max(35, ax.get_xlim()[1] + 5))
        ax.set_ylim(0, 100)
        ax.grid(True, linestyle="--", alpha=0.35)
        ax.legend(loc="lower right", fontsize=8.5, framealpha=0.9)

    fig.suptitle(
        "AgentDojo Security–Utility Pareto Frontier (Same-Model Controlled Comparison)",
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
