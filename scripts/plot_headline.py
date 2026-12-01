"""Headline figure: privacy vs executable utility, one panel per split (results/figures/privacy_utility.{png,svg}).

    python scripts/plot_headline.py
x = critical leakage (secrets + direct identifiers with any surviving surface form), y = company tests passing.
Reads only stored matrix JSONs. Colors: reference categorical palette (slots 1-5, fixed order).
"""

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SPLITS = [("dev", "dev\n(development)"), ("test", "test\nunseen formats (exposed)"),
          ("test_c", "test_c\nblind C (now exposed)"), ("test_d", "test_d\nblind D (now exposed)"),
          ("test_e", "test_e\nblind E (fresh, frozen method)")]
METHODS = [  # label, color, {split: config} (dev v3 output is byte-identical to v2, see RESEARCH_LOG E17)
    ("B1 regex + validators", "#257de0", "B1__pseudo__rewrite"),
    ("B2 union of 4 tools", "#f47230", "B2-union__pseudo__rewrite"),
    ("RepoShield v4 + redaction", "#00b894", "B3-LLM-v4+base__redact__rewrite"),
    ("RepoShield v3 (before sprint 2)", "#f2a600", "B3-LLM-v3+base__pseudo__rewrite"),
    ("RepoShield v4 (final)", "#6a4ce2", "B3-LLM-v4+base__pseudo__rewrite"),
]
MARKERS = ["o", "s", "D", "^", "*"]


def load(split: str, cfg: str):
    if split == "dev" and cfg.startswith("B3-LLM-v3"):
        cfg = "B3-LLM+base__pseudo__rewrite"
    f = ROOT / "results" / "matrix" / split / f"{cfg}.json"
    return json.loads(f.read_text()) if f.exists() else None


def main() -> None:
    plt.rcParams.update({"font.size": 9, "axes.spines.top": False, "axes.spines.right": False,
                         "axes.edgecolor": "#666666", "axes.labelcolor": "#191919", "xtick.color": "#666666",
                         "ytick.color": "#666666", "figure.facecolor": "#ffffff", "axes.facecolor": "#ffffff"})
    fig, axes = plt.subplots(1, len(SPLITS), figsize=(15, 3.9), sharey=True)
    rows = []
    for ax, (split, title) in zip(axes, SPLITS):
        exp = 26 if split == "test" else 22  # company tests per split (family B adds 4 in "test")
        for (label, color, cfg), mk in zip(METHODS, MARKERS):
            m = load(split, cfg)
            if m is None:
                continue
            p, c = m["privacy"], m["company_tests"]
            total = c["passed"] + c["failed"]
            x = 100 * p["critical_leakage_rate"]
            y = 100 * c["passed"] / exp
            ax.scatter([x], [y], s=190 if mk == "*" else 70, marker=mk, color=color, edgecolor="#ffffff",
                       linewidth=1.5, zorder=3, label=label)
            rows.append((split, label, f'{p["critical_leaked"]}/{p["critical_total"]}', f'{c["passed"]}/{exp}', total))
        ax.set_xscale("symlog", linthresh=1)
        ax.set_xlim(-0.3, 100)
        ax.set_xticks([0, 1, 10, 100])
        ax.set_xticklabels(["0", "1", "10", "100"])
        ax.axvline(1, color="#9c9c9c", linewidth=1, linestyle=(0, (3, 3)), zorder=1)
        ax.set_ylim(-5, 105)
        ax.grid(True, color="#ececec", linewidth=0.8, zorder=0)
        fresh = split == "test_e"
        ax.set_title(title, fontsize=9, color="#191919", fontweight="bold" if fresh else "normal")
        if fresh:
            ax.set_facecolor("#f4f2fd")
        ax.set_xlabel("critical leakage, % (log)")
    axes[0].set_ylabel("company tests passing, %")
    axes[0].text(1.15, 8, "1% target", fontsize=7, color="#666666")
    axes[0].text(0.05, 88, "v3 = v4 on dev", fontsize=7, color="#666666")
    h, lab = axes[-1].get_legend_handles_labels()
    fig.legend(h, lab, loc="upper center", ncol=5, frameon=False, bbox_to_anchor=(0.5, 1.07))
    fig.suptitle("Privacy vs executable utility (better = top-left). Pseudonymization unless noted; history rewritten.",
                 y=1.13, fontsize=10, color="#191919")
    out = ROOT / "results" / "figures"
    for ext in ("png", "svg"):
        fig.savefig(out / f"privacy_utility.{ext}", bbox_inches="tight", dpi=160)
    for r in rows:
        print(*r, sep="\t")


if __name__ == "__main__":
    main()
