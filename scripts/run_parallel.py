"""Run many matrix configurations in parallel (used on the 64-core pod).

    python scripts/run_parallel.py --jobs 12 --split dev --grid main
"""
from __future__ import annotations

import argparse
import json
import multiprocessing as mp
import sys
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

GRIDS = {
    "main": [(d, p, "rewrite", 5) for d in ["none", "B1", "B2-presidio", "B2-secrets", "B2-gliner", "B2-union", "B3", "B3-LLM"]
             for p in ["redact", "typed", "pseudo", "context"]],
    "extra": [("B3-LLM", "context", "rewrite", 2), ("B3-LLM", "context", "rewrite", 10)]
             + [("B3-LLM", "pseudo", h, 5) for h in ["keep", "squash", "none"]]
             + [(f"B3-no-{a}", "pseudo", "rewrite", 5) for a in ["gliner", "propagation", "context", "allowlist"]]
             + [("B3-LLM+base", "pseudo", "rewrite", 5), ("B3-LLM+base", "context", "rewrite", 2),
                ("B3-LLM+base", "redact", "rewrite", 5)],
}


def one(args):
    split, det, pol, hist, k = args
    from run_matrix import run, summary
    name = f"{det}__{pol}__{hist}" + (f"__k{k}" if pol == "context" else "")
    f = ROOT / "results" / "matrix" / split / f"{name}.json"
    if f.exists():
        return summary(json.loads(f.read_text())) + " (cached)"
    try:
        return summary(run(split, det, pol, hist, k))
    except Exception:  # noqa: BLE001
        return f"{name} FAILED\n{traceback.format_exc()}"


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="dev")
    ap.add_argument("--grid", default="main")
    ap.add_argument("--jobs", type=int, default=12)
    a = ap.parse_args()
    jobs = [(a.split, *g) for name in a.grid.split(",") for g in GRIDS[name]]
    with mp.get_context("fork").Pool(a.jobs) as pool:
        for line in pool.imap_unordered(one, jobs):
            print(line, flush=True)
