"""Recompute leakage (incl. blind-family breakdown) for kept output dirs: python scripts/posthoc_leak.py <split>"""
import json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from reposhield.eval.privacy import leakage  # noqa: E402
split = sys.argv[1]
man = json.loads((ROOT / "benchmarks/build" / split / "manifest.json").read_text())
res = {}
for d in sorted((ROOT / "benchmarks/out" / split).iterdir()):
    p = leakage(man, d)
    res[d.name] = {k: p[k] for k in ("critical_leakage_rate", "critical_leaked", "critical_total", "blind_family_c_critical", "leakage_by_subtype")}
    print(d.name, res[d.name]["critical_leaked"], "/", res[d.name]["critical_total"], "familyC:", res[d.name]["blind_family_c_critical"])
(ROOT / "results" / f"posthoc_leak_{split}.json").write_text(json.dumps(res, indent=1))
