"""Generate report figures from results/ (matplotlib, static PNG + SVG).

    python scripts/make_plots.py --split dev
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
# Reference categorical palette (fixed order, never cycled) + text inks.
S = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"]
TEXT, TEXT2, GRID = "#191919", "#666666", "#e6e6e6"
POLICY_COLOR = {"redact": S[1], "typed": S[3], "pseudo": S[0], "context": S[2]}
DET_ORDER = ["B1", "B2-secrets", "B2-presidio", "B2-gliner", "B2-union", "B3", "B3-LLM"]
DET_LABEL = {"B1": "B1 regex+validators", "B2-secrets": "B2 gitleaks+detect-secrets", "B2-presidio": "B2 Presidio",
             "B2-gliner": "B2 GLiNER-PII", "B2-union": "B2 union of tools", "B3": "B3 hybrid (CPU)",
             "B3-LLM": "B3-LLM hybrid + LLM adjudication"}

plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "axes.edgecolor": GRID, "axes.labelcolor": TEXT,
                     "xtick.color": TEXT2, "ytick.color": TEXT2, "axes.grid": True, "grid.color": GRID,
                     "grid.linewidth": 0.8, "axes.axisbelow": True, "axes.spines.top": False,
                     "axes.spines.right": False, "figure.dpi": 150, "savefig.bbox": "tight"})


def load_matrix(split: str) -> list[dict]:
    return [json.loads(p.read_text()) for p in sorted((ROOT / "results" / "matrix" / split).glob("*.json"))]


def utility(m: dict, expected: int) -> float:
    """Executable utility = company tests passed / tests in the unsanitized repo (collection failure = 0)."""
    return m["company_tests"]["passed"] / expected


def save(fig, name: str, split: str) -> None:
    out = ROOT / "results" / "figures"
    out.mkdir(parents=True, exist_ok=True)
    for ext in ("png", "svg"):
        fig.savefig(out / f"{name}_{split}.{ext}")
    plt.close(fig)


def pareto(ms: list[dict], split: str, expected: int) -> None:
    fig, ax = plt.subplots(figsize=(7.2, 4.6))
    pts = []
    for m in ms:
        if m["history"] != "rewrite" or m["detector"] not in DET_ORDER or (m["policy"] == "context" and m["k_anon"] != 5):
            continue
        x = 1 - m["privacy"]["critical_leakage_rate"]
        y = utility(m, expected)
        pts.append((x, y, m))
        ax.scatter(x, y, s=46, color=POLICY_COLOR[m["policy"]], edgecolor="white", linewidth=1.5, zorder=3)
    front = []
    for x, y, m in sorted(pts, key=lambda p: (-p[0], -p[1])):
        if not front or y > front[-1][1]:
            front.append((x, y, m))
    ax.plot([p[0] for p in front], [p[1] for p in front], color=TEXT2, lw=1.2, ls="--", zorder=2)
    for x, y, m in front:
        ax.annotate(f"{m['detector']}·{m['policy']}", (x, y), xytext=(6, -12), textcoords="offset points",
                    fontsize=8, color=TEXT)
    for x, y, m in pts:
        tag = {("none", "pseudo"): "no sanitization", ("B1", "pseudo"): "B1·pseudo", ("B1", "redact"): "B1·redact",
               ("B2-union", "pseudo"): "B2 union·pseudo (code broken)", ("B3-LLM", "redact"): "B3-LLM·redact"}.get((m["detector"], m["policy"]))
        if tag:
            ax.annotate(tag, (x, y), xytext=(6, 4), textcoords="offset points", fontsize=7.5, color=TEXT2)
    for pol, c in POLICY_COLOR.items():
        ax.scatter([], [], color=c, s=40, label={"redact": "redaction", "typed": "typed placeholders",
                                                 "pseudo": "consistent pseudonymization",
                                                 "context": "context-aware (pseudo + k=5)"}[pol])
    ax.set_xlabel("Privacy: 1 − critical leakage rate (tree + git history + report)")
    ax.set_ylabel("Utility: company tests passing (fraction)")
    ax.set_xlim(-0.02, 1.04)
    ax.set_ylim(-0.04, 1.06)
    ax.legend(loc="lower left", frameon=False, fontsize=8)
    ax.set_title(f"Privacy–utility frontier ({split} split; dashed = Pareto frontier)", color=TEXT, fontsize=11, loc="left")
    save(fig, "pareto", split)


def baseline_detection(ms: list[dict], split: str) -> None:
    rows = {m["detector"]: m for m in ms if m["policy"] == "pseudo" and m["history"] == "rewrite"}
    dets = [d for d in DET_ORDER if d in rows]
    fig, ax = plt.subplots(figsize=(7.2, 3.8))
    w = 0.26
    for i, (key, lab) in enumerate([("mention_recall", "recall"), ("precision_injected_files", "precision"),
                                    ("hard_negative_fpr", "hard-negative FPR")]):
        vals = [rows[d]["detection"][key] for d in dets]
        xs = [j + (i - 1) * w for j in range(len(dets))]
        ax.bar(xs, vals, width=w - 0.03, color=S[i], label=lab)
    short = {"B1": "B1\nregex", "B2-secrets": "B2\nsecret scanners", "B2-presidio": "B2\nPresidio",
             "B2-gliner": "B2\nGLiNER", "B2-union": "B2\nunion", "B3": "B3\nhybrid", "B3-LLM": "B3-LLM\nhybrid+LLM"}
    ax.set_xticks(range(len(dets)), [short[d] for d in dets], fontsize=8)
    ax.set_ylim(0, 1.05)
    ax.legend(frameon=False, ncol=3, loc="upper left", fontsize=8)
    ax.set_title(f"Detection quality by detector ({split}; span-level vs. ground truth)", color=TEXT, fontsize=11, loc="left")
    save(fig, "baselines", split)


def leakage_by_category(ms: list[dict], split: str) -> None:
    rows = {m["detector"]: m for m in ms if m["policy"] == "pseudo" and m["history"] == "rewrite"}
    dets = [d for d in ["none"] + DET_ORDER if d in rows]
    cats = ["DIRECT", "SECRET", "QUASI", "ORG"]
    fig, ax = plt.subplots(figsize=(7.2, 3.8))
    w = 0.2
    for i, c in enumerate(cats):
        vals = [rows[d]["privacy"]["leakage_by_category"][c] for d in dets]
        ax.bar([j + (i - 1.5) * w for j in range(len(dets))], vals, width=w - 0.03, color=S[i], label=c.lower())
    ax.set_xticks(range(len(dets)), [d for d in dets], fontsize=8)
    ax.set_ylabel("entities leaked (fraction)")
    ax.set_ylim(0, 1.05)
    ax.legend(frameon=False, ncol=4, fontsize=8)
    ax.set_title(f"Leakage by category after pseudonymization ({split})", color=TEXT, fontsize=11, loc="left")
    save(fig, "leakage_by_category", split)


def transform_comparison(ms: list[dict], split: str, expected: int, tasks: dict | None) -> None:
    rows = {m["policy"]: m for m in ms if m["detector"] == "B3-LLM" and m["history"] == "rewrite"
            and (m["policy"] != "context" or m["k_anon"] == 2)}
    pols = [p for p in ["redact", "typed", "pseudo", "context"] if p in rows]
    metrics = [("company tests", lambda m: utility(m, expected)),
               ("python files valid", lambda m: m["static"]["validity"].get("python", 1.0)),
               ("entity consistency", lambda m: m["consistency"]["consistency_rate"])]
    if tasks:
        tkey = {"context": "B3-LLM:context@2"}
        metrics.append(("valid agent tasks", lambda m: tasks.get(tkey.get(m["policy"], f"B3-LLM:{m['policy']}"), {}).get("valid_tasks", 0) / 4))
    fig, ax = plt.subplots(figsize=(7.2, 3.8))
    w = 0.8 / len(pols)
    for i, p in enumerate(pols):
        vals = [f(rows[p]) for _, f in metrics]
        xs = [j + (i - (len(pols) - 1) / 2) * w for j in range(len(metrics))]
        ax.bar(xs, vals, width=w - 0.03, color=POLICY_COLOR[p], label=p if p != "context" else "context (k=2)")
        for x, v in zip(xs, vals):
            ax.text(x, v + 0.015, f"{v:.2f}".rstrip("0").rstrip(".") if v else "0", ha="center", fontsize=7, color=TEXT2)
    ax.set_xticks(range(len(metrics)), [n for n, _ in metrics])
    ax.set_ylim(0, 1.18)
    ax.legend(frameon=False, ncol=4, fontsize=8, loc="upper left")
    ax.set_title(f"Same detector (B3-LLM), different transformations ({split})", color=TEXT, fontsize=11, loc="left")
    save(fig, "transformations", split)


def reid_plot(split: str) -> None:
    f = ROOT / "results" / f"reid_{split}.json"
    if not f.exists():
        return
    r = json.loads(f.read_text())
    order = [k for k in ["original", "B3-LLM__redact__rewrite", "B3-LLM__pseudo__rewrite",
                         "B3-LLM__context__rewrite__k2", "B3-LLM__context__rewrite__k5",
                         "B3-LLM__context__rewrite__k10"] if k in r]
    lab = {"original": "original", "B3-LLM__redact__rewrite": "redact", "B3-LLM__pseudo__rewrite": "pseudo",
           "B3-LLM__context__rewrite__k2": "ctx k=2", "B3-LLM__context__rewrite__k5": "ctx k=5",
           "B3-LLM__context__rewrite__k10": "ctx k=10"}
    fig, ax = plt.subplots(figsize=(7.2, 3.6))
    w = 0.27
    series = [("naive linkage", lambda x: x["naive"]["reidentified_unique"]),
              ("scheme-aware linkage", lambda x: x["scheme_aware"]["reidentified_unique"]),
              ("expected (random in candidate set)", lambda x: x["scheme_aware"]["expected_linkage"])]
    for i, (name, fn) in enumerate(series):
        ax.bar([j + (i - 1) * w for j in range(len(order))], [fn(r[k]) for k in order], width=w - 0.03,
               color=S[[7, 1, 6][i]], label=name)
    ax.set_xticks(range(len(order)), [lab[k] for k in order])
    ax.set_ylabel("released rows re-identified")
    ax.set_ylim(0, 1.05)
    ax.legend(frameon=False, fontsize=8)
    ax.set_title(f"Re-identification of the analytics export (N=2,500 synthetic population; {split})", color=TEXT,
                 fontsize=11, loc="left")
    save(fig, "reidentification", split)


def llm_plot(split: str) -> None:
    f = ROOT / "results" / f"llm_routing_{split}.json"
    if not f.exists():
        return
    r = json.loads(f.read_text())
    names = list(r)
    fig, ax = plt.subplots(figsize=(7.2, 3.4))
    ax.barh(range(len(names)), [r[n]["upstream_collateral"] for n in names], color=S[0], height=0.55)
    for i, n in enumerate(names):
        ax.text(r[n]["upstream_collateral"] + 40, i, f"{r[n]['llm_calls']} LLM calls · HN FPR {r[n]['hn_fpr']:.3f} · "
                f"recall {r[n]['recall']:.4f}", va="center", fontsize=8, color=TEXT2)
    ax.set_yticks(range(len(names)), names, fontsize=8)
    ax.invert_yaxis()
    ax.set_xlabel("spans modified in upstream (non-injected) files — lower is better")
    ax.set_xlim(0, max(r[n]["upstream_collateral"] for n in names) * 1.9)
    ax.set_title(f"LLM fallback routing: collateral vs. cost ({split})", color=TEXT, fontsize=11, loc="left")
    save(fig, "llm_routing", split)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="dev")
    a = ap.parse_args()
    ms = load_matrix(a.split)
    expected = next(m["company_tests"]["passed"] for m in ms if m["detector"] == "none" and m["policy"] == "pseudo")
    tf = ROOT / "results" / "tasks" / f"{a.split}.json"
    tasks = json.loads(tf.read_text()) if tf.exists() else None
    pareto(ms, a.split, expected)
    baseline_detection(ms, a.split)
    leakage_by_category(ms, a.split)
    transform_comparison(ms, a.split, expected, tasks)
    reid_plot(a.split)
    llm_plot(a.split)
    print("figures written to results/figures/")
