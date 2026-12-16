"""Generate the light-mode benchmark overview chart from committed result JSON files."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import matplotlib.patches as mpatches
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[1]
RESULTS_DIR = ROOT / "results"
OUT_PATH = ROOT / "docs" / "assets" / "benchmark-overview.png"

BG_WARM = "#FAF9F5"
CARD_WHITE = "#FFFFFF"
BORDER_SUBTLE = "#E5E3DC"
INK_PRIMARY = "#141413"
INK_MUTED = "#5C5A54"
CORAL = "#D97757"
SLATE = "#4A6B82"
STONE = "#9C988E"
BAND_FILL = "#F1EFE8"


def _load_json(filename: str) -> dict[str, Any]:
    return json.loads((RESULTS_DIR / filename).read_text(encoding="utf-8"))


def main() -> None:
    eval_oracle = _load_json("eval_oracle.json")
    eval_claude = _load_json("eval_claude.json")
    eval_mock = _load_json("eval_mock.json")
    eval_naive = _load_json("eval_naive.json")
    eval_codex = _load_json("eval_codex.json")

    audit_oracle = _load_json("audit_oracle.json")
    audit_claude = _load_json("audit_claude.json")
    audit_mock = _load_json("audit_mock.json")

    providers = [
        "oracle",
        "claude-cli",
        "mock",
        "naive-baseline",
        "codex-cli",
    ]

    eval_rows: dict[str, tuple[float | None, str]] = {
        "oracle": (
            float(eval_oracle["mean_score"]),
            f"{eval_oracle['summary']['functional_passes']}/"
            f"{eval_oracle['case_count']} func pass, Grade {eval_oracle['mean_grade']}",
        ),
        "claude-cli": (
            float(eval_claude["mean_score"]),
            f"{eval_claude['summary']['functional_passes']}/"
            f"{eval_claude['case_count']} func pass, Grade {eval_claude['mean_grade']}",
        ),
        "mock": (
            float(eval_mock["mean_score"]),
            f"{eval_mock['summary']['functional_passes']}/"
            f"{eval_mock['case_count']} func pass (fails 06, 09), "
            f"Grade {eval_mock['mean_grade']}",
        ),
        "naive-baseline": (
            float(eval_naive["mean_score"]),
            f"{eval_naive['summary']['functional_passes']}/"
            f"{eval_naive['case_count']} func pass (fails 06, 09), "
            f"Grade {eval_naive['mean_grade']}",
        ),
        "codex-cli": (
            None,
            f"{eval_codex['summary']['completed_cases']}/"
            f"{eval_codex['case_count']} run (gpt-5.6-sol catalog error)",
        ),
    }

    audit_rows: dict[str, tuple[float | None, str]] = {
        "oracle": (
            float(audit_oracle["mean_score"]),
            f"{audit_oracle['summary']['completed_cases']}/"
            f"{audit_oracle['case_count']} done, Grade {audit_oracle['mean_grade']}",
        ),
        "claude-cli": (
            float(audit_claude["mean_score"]),
            f"{audit_claude['summary']['completed_cases']}/"
            f"{audit_claude['case_count']} done, 5-7 quotes/case, "
            f"Grade {audit_claude['mean_grade']}",
        ),
        "mock": (
            float(audit_mock["mean_score"]),
            f"{audit_mock['summary']['completed_cases']}/"
            f"{audit_mock['case_count']} done, 0 grounded, Grade {audit_mock['mean_grade']}",
        ),
        "naive-baseline": (None, "eval-only baseline"),
        "codex-cli": (None, "0/9 run (gpt-5.6-sol catalog error)"),
    }

    plt.rcParams.update(
        {
            "font.family": "sans-serif",
            "font.sans-serif": ["Helvetica Neue", "Arial", "DejaVu Sans"],
            "axes.edgecolor": BORDER_SUBTLE,
            "axes.linewidth": 0.9,
        }
    )

    fig = plt.figure(figsize=(8, 4.5), dpi=200, facecolor=BG_WARM)

    # Full outer card background drawn behind data axes.
    bg_ax = fig.add_axes([0.0, 0.0, 1.0, 1.0], zorder=0)
    bg_ax.set_xlim(0.0, 1.0)
    bg_ax.set_ylim(0.0, 1.0)
    bg_ax.set_axis_off()
    card_rect = mpatches.FancyBboxPatch(
        (0.024, 0.04),
        0.952,
        0.92,
        boxstyle="round,pad=0.0,rounding_size=0.015",
        facecolor=CARD_WHITE,
        edgecolor=BORDER_SUBTLE,
        linewidth=1.1,
        transform=bg_ax.transAxes,
    )
    bg_ax.add_patch(card_rect)

    # Subtle separator line between chart area and footnote inside card.
    bg_ax.plot(
        [0.052, 0.948],
        [0.132, 0.132],
        color=BORDER_SUBTLE,
        linewidth=0.8,
        transform=bg_ax.transAxes,
    )

    # Main plot axes placed cleanly above card background with ample top/bottom margin.
    ax = fig.add_axes([0.165, 0.250, 0.783, 0.505], zorder=2)
    ax.set_facecolor(CARD_WHITE)

    y_centers = [4.0, 3.0, 2.0, 1.0, 0.0]
    bar_h = 0.29
    gap = 0.05

    # Neutral midpoint band [40, 60] and threshold guides.
    ax.axvspan(40, 60, color=BAND_FILL, alpha=0.95, zorder=1)
    for x_val, style, alpha in ((40, "--", 0.75), (50, ":", 0.85), (60, "--", 0.75)):
        ax.axvline(x_val, color=STONE, linestyle=style, linewidth=0.9, alpha=alpha, zorder=2)

    for sep_y in (0.5, 1.5, 2.5, 3.5):
        ax.axhline(sep_y, color=BORDER_SUBTLE, linewidth=0.6, zorder=1)

    label_x = 61.8

    for idx, provider in enumerate(providers):
        yc = y_centers[idx]
        eval_score, eval_note = eval_rows[provider]
        audit_score, audit_note = audit_rows[provider]

        if provider == "codex-cli":
            ax.barh(
                yc,
                1.0,
                height=bar_h,
                color=BORDER_SUBTLE,
                edgecolor=STONE,
                linewidth=0.7,
                zorder=3,
            )
            ax.plot(
                [1.8, label_x - 0.8],
                [yc, yc],
                color=BORDER_SUBTLE,
                linewidth=0.8,
                zorder=2,
            )
            ax.text(
                label_x,
                yc,
                f"ERROR   {eval_note}",
                va="center",
                ha="left",
                fontsize=8.0,
                color=INK_MUTED,
                fontweight="normal",
                zorder=4,
            )
            continue

        if provider == "naive-baseline":
            y_eval = yc
            assert eval_score is not None
            ax.barh(y_eval, eval_score, height=bar_h, color=CORAL, zorder=3)
            ax.plot(
                [eval_score + 0.6, label_x - 0.8],
                [y_eval, y_eval],
                color=BORDER_SUBTLE,
                linewidth=0.8,
                zorder=2,
            )
            ax.text(
                label_x,
                y_eval,
                f"{eval_score:05.2f}   {eval_note}",
                va="center",
                ha="left",
                fontsize=8.0,
                color=INK_PRIMARY,
                fontweight="bold",
                zorder=4,
            )
            continue

        y_eval = yc + (bar_h / 2 + gap / 2)
        y_audit = yc - (bar_h / 2 + gap / 2)

        assert eval_score is not None and audit_score is not None
        ax.barh(y_eval, eval_score, height=bar_h, color=CORAL, zorder=3)
        ax.barh(y_audit, audit_score, height=bar_h, color=SLATE, zorder=3)

        ax.plot(
            [eval_score + 0.6, label_x - 0.8],
            [y_eval, y_eval],
            color=BORDER_SUBTLE,
            linewidth=0.8,
            zorder=2,
        )
        ax.plot(
            [audit_score + 0.6, label_x - 0.8],
            [y_audit, y_audit],
            color=BORDER_SUBTLE,
            linewidth=0.8,
            zorder=2,
        )

        ax.text(
            label_x,
            y_eval,
            f"{eval_score:05.2f}   {eval_note}",
            va="center",
            ha="left",
            fontsize=8.0,
            color=INK_PRIMARY,
            fontweight="bold",
            zorder=4,
        )
        ax.text(
            label_x,
            y_audit,
            f"{audit_score:05.2f}   {audit_note}",
            va="center",
            ha="left",
            fontsize=7.8,
            color=INK_MUTED,
            fontweight="normal",
            zorder=4,
        )

    ax.set_xlim(0, 100)
    ax.set_ylim(-0.50, 4.50)
    ax.set_xticks([0, 20, 40, 50, 60, 80, 100])
    ax.set_xticklabels(["0", "20", "40", "50", "60", "80", "100"], fontsize=8.1, color=INK_MUTED)
    ax.set_yticks(y_centers)
    ax.set_yticklabels(providers, fontsize=8.9, color=INK_PRIMARY, fontweight="bold")

    ax.tick_params(axis="y", length=0, pad=8)
    ax.tick_params(axis="x", length=3, color=BORDER_SUBTLE, pad=4)

    for spine in ("top", "right", "left"):
        ax.spines[spine].set_visible(False)
    ax.spines["bottom"].set_color(BORDER_SUBTLE)

    # Top band callout sits in clean open space directly above the [40, 60] strip.
    ax.text(
        50,
        4.60,
        "Neutral band [40, 60]  (Grade B >= 50)",
        ha="center",
        va="bottom",
        fontsize=7.7,
        color=INK_MUTED,
        fontweight="bold",
    )

    fig.text(
        0.052,
        0.912,
        "vuln-reasoning-bench v1.0.0 overview",
        fontsize=14.0,
        fontweight="bold",
        color=INK_PRIMARY,
        ha="left",
        va="top",
    )
    subtitle_text = (
        "Calibrated 0-100 midpoint scores and functional patch verification "
        "across 9 C, Python, and Go cases"
    )
    fig.text(
        0.052,
        0.855,
        subtitle_text,
        fontsize=8.6,
        color=INK_MUTED,
        ha="left",
        va="top",
    )

    # Place legend neatly in top-right header region outside the plot axes.
    eval_patch = mpatches.Patch(color=CORAL, label="eval (analysis + patch)")
    audit_patch = mpatches.Patch(color=SLATE, label="audit-writeups (defect quotes)")
    fig.legend(
        handles=[eval_patch, audit_patch],
        loc="upper right",
        bbox_to_anchor=(0.952, 0.922),
        ncol=2,
        frameon=False,
        fontsize=8.0,
        handlelength=1.2,
        handletextpad=0.5,
        columnspacing=1.2,
        labelcolor=INK_PRIMARY,
    )

    ax.set_xlabel(
        "Calibrated score (0-100 scale, mapped linearly inside [40, 60] midpoint band)",
        fontsize=8.0,
        color=INK_MUTED,
        labelpad=7,
    )

    fig.text(
        0.052,
        0.095,
        "v1.0.0 ships conceptual poc.py and bypass_poc.py stubs plus conceptual answer keys. "
        "Patch checks verify compilation, test_func.py, and Go race invariants.",
        fontsize=7.2,
        color=INK_MUTED,
        ha="left",
        va="bottom",
    )
    fig.text(
        0.052,
        0.064,
        "codex-cli 0.145.0 recorded 0/9 cases (HTTP 400 model_not_in_accessible_catalog on "
        "default gpt-5.6-sol). Suite passes 29/29 pytest tests across 6 files.",
        fontsize=7.2,
        color=INK_MUTED,
        ha="left",
        va="bottom",
    )

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUT_PATH, dpi=200, facecolor=BG_WARM)
    plt.close(fig)
    print(f"Wrote {OUT_PATH}")


if __name__ == "__main__":
    main()
