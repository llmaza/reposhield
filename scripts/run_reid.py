"""Re-identification experiment over released variants of the dev (or test) split.

    python scripts/run_reid.py --split dev
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from reposhield.eval.reid import attack, export_utility  # noqa: E402

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="dev")
    a = ap.parse_args()
    bench = ROOT / "benchmarks" / "build" / a.split
    outs = ROOT / "benchmarks" / "out" / a.split
    variants = {"original": bench / "repo"}
    for p in sorted(outs.glob("B3-LLM__*")):
        variants[p.name] = p
    res = {}
    for name, repo in variants.items():
        if not (repo / "storefront_ext/data/customer_export_2026q3.csv").exists():
            continue
        res[name] = {"naive": attack(bench, repo, False), "scheme_aware": attack(bench, repo, True),
                     "utility": export_utility(bench / "repo", repo)}
        print(f"{name:<36} naive={res[name]['naive']['reidentified_unique']:.2f} "
              f"aware={res[name]['scheme_aware']['reidentified_unique']:.2f} "
              f"expected={res[name]['scheme_aware']['expected_linkage']:.2f} "
              f"medC={res[name]['scheme_aware']['median_candidates']} util={res[name]['utility']}")
    (ROOT / "results" / f"reid_{a.split}.json").write_text(json.dumps(res, indent=1))
