"""Validate coding-agent tasks on the original repo and on sanitized variants.

    python environments/run_tasks.py --split dev --variants original,B3:redact,B3:typed,B3:pseudo,B3:context
Writes results/tasks/<split>.json and environments/build/<split>/<variant>/ (agent-visible repo + hidden tests).
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "environments"))

from run_matrix import FIXED_KEY, build_detector  # noqa: E402
from tasks import HIDDEN_DIR, TASKS, evaluate_variant, write_task_bundle  # noqa: E402

from reposhield.artifacts import load_repo  # noqa: E402
from reposhield.detectors.hybrid import resolve_overlaps  # noqa: E402
from reposhield.eval.privacy import leakage  # noqa: E402
from reposhield.pipeline import sanitize  # noqa: E402
from reposhield.transform.engine import Transformer  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="dev")
    ap.add_argument("--variants", default="original,B1:redact,B3:redact,B3:typed,B3:pseudo,B3:context")
    ap.add_argument("--tag", default="", help="run in an isolated work dir and write results/tasks/<split>__<tag>.json")
    a = ap.parse_args()
    base = ROOT / "environments" / "build" / a.split / (a.tag or "")
    base.mkdir(parents=True, exist_ok=True)
    bundle = base / "bundle_original"
    write_task_bundle(ROOT / "benchmarks" / "build" / a.split / "repo", bundle)
    manifest = json.loads((ROOT / "benchmarks" / "build" / a.split / "manifest.json").read_text())
    results = {}
    for v in a.variants.split(","):
        if v == "original":
            repo = bundle
        else:
            det_name, policy = v.split(":")
            k = 5
            if "@" in policy:
                policy, k = policy.split("@")[0], int(policy.split("@")[1])
            docs = load_repo(bundle)
            det = build_detector(det_name, a.split, docs)
            spans = resolve_overlaps(det.detect(docs))
            repo = base / v.replace(":", "__").replace("@", "_k")
            sanitize(bundle, repo, det, Transformer(policy, key=FIXED_KEY, k_anon=k), history="squash", docs=docs, spans=spans)
        r = evaluate_variant(repo, base / "_work")
        leak = leakage(manifest, repo) if v != "original" else None
        results[v] = {"tasks": r, "valid_tasks": sum(x["valid"] for x in r.values()), "n_tasks": len(TASKS),
                      "ref_reward_mean": sum((x["ref"] or 0) for x in r.values()) / len(TASKS),
                      "critical_leakage_rate": leak["critical_leakage_rate"] if leak else None}
        print(v, json.dumps({k: (x["nochange"], x["wrong"], x["ref"]) for k, x in r.items()}),
              "valid", results[v]["valid_tasks"], flush=True)
    out = ROOT / "results" / "tasks"
    out.mkdir(parents=True, exist_ok=True)
    (out / (f"{a.split}__{a.tag}.json" if a.tag else f"{a.split}.json")).write_text(json.dumps(results, indent=1))
    shutil.rmtree(base / "_work", ignore_errors=True)


if __name__ == "__main__":
    main()
