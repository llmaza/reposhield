"""Build the repository variants served by the HUD environment (environments/hud_env.py).

    python environments/hud_prepare.py --split dev --variants original,B3-LLM:pseudo,B3-LLM:redact

Each variant is a full task bundle: repo + TASKS/<id>.md + hidden F2P tests, sanitized in ONE pipeline run so the
task description, hidden tests and code share the same pseudonym mapping. Output: environments/build/hud/<split>/<name>/
(gitignored; synthetic data only).
"""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "environments"))

from run_matrix import FIXED_KEY, build_detector  # noqa: E402
from tasks import write_task_bundle  # noqa: E402

from reposhield.artifacts import load_repo  # noqa: E402
from reposhield.detectors.hybrid import resolve_overlaps  # noqa: E402
from reposhield.pipeline import sanitize  # noqa: E402
from reposhield.transform.engine import Transformer  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="dev")
    ap.add_argument("--variants", default="original,B3-LLM:pseudo,B3-LLM:redact")
    a = ap.parse_args()
    base = ROOT / "environments" / "build" / "hud" / a.split
    base.mkdir(parents=True, exist_ok=True)
    original = base / "original"
    write_task_bundle(ROOT / "benchmarks" / "build" / a.split / "repo", original)
    for v in a.variants.split(","):
        if v == "original":
            continue
        det_name, policy = v.split(":")
        docs = load_repo(original)
        det = build_detector(det_name, a.split, docs)
        spans = resolve_overlaps(det.detect(docs))
        out = base / v.replace(":", "__")
        if out.exists():
            shutil.rmtree(out)
        tr = Transformer(policy, key=FIXED_KEY)
        tr.strict_slugs = "v4" in det_name
        sanitize(original, out, det, tr, history="squash", docs=docs, spans=spans)
        print("built", out.relative_to(ROOT), flush=True)


if __name__ == "__main__":
    main()
