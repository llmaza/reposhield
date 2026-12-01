"""Export validated task variants as HUD coding-task specs (one JSON per task x variant).

The field names follow the public `coding_task(...)` template of the hud-python coding environment
(description, test_command, test_patch, test_path, base_ref, fail_to_pass, pass_to_pass); see
research/LITERATURE_REVIEW.md §1. This script only writes data; it does not import or call the `hud` SDK,
and wiring the specs into `hud eval` has NOT been executed in this project.

    python environments/export_hud.py --split dev --variant B3-LLM__pseudo
"""

from __future__ import annotations

import argparse
import difflib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "environments"))
from tasks import HIDDEN_DIR, TASKS, apply_patch  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="dev")
    ap.add_argument("--variant", default="B3-LLM__pseudo")
    ap.add_argument("--tag", default="B3-LLM_pseudo", help="work-dir tag used by run_tasks.py --tag")
    a = ap.parse_args()
    src = ROOT / "environments" / "build" / a.split / a.tag / a.variant
    out = ROOT / "environments" / "hud_export" / a.split / a.variant
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    results = json.loads((ROOT / "results" / "tasks" / f"{a.split}.json").read_text())
    key = a.variant.replace("__", ":")
    for t in TASKS:
        if not results.get(key, {}).get("tasks", {}).get(t.id, {}).get("valid"):
            continue  # only export variants whose reward function was validated
        base = out / t.id / "repo"
        shutil.copytree(src, base, ignore=shutil.ignore_patterns(".git", "__pycache__", "TASKS", "hidden"))
        apply_patch(base, t, "bug")
        hidden_rel = f"{HIDDEN_DIR}/test_{t.id.replace('-', '_')}.py"
        hidden = (src / hidden_rel).read_text()
        patch = "".join(difflib.unified_diff([], hidden.splitlines(True), "/dev/null", f"b/{hidden_rel}"))
        subprocess.run(["git", "init", "-q", "-b", "main", str(base)], check=True)
        subprocess.run(["git", "-C", str(base), "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(base), "-c", "user.name=RepoShield", "-c", "user.email=sanitizer@reposhield.invalid",
                        "commit", "-q", "-m", "task base (sanitized)"], check=True)
        ids = [line.split("def ")[1].split("(")[0] for line in hidden.splitlines() if line.startswith("def test_")]
        spec = {
            "description": (src / "TASKS" / f"{t.id}.md").read_text().split("\n", 2)[-1].strip(),
            "base_ref": "main",
            "test_path": HIDDEN_DIR,
            "test_patch": patch,
            "test_command": ("PYTHONPATH=src:. DATABASE_ENGINE=django.db.backends.sqlite3 DATABASE_NAME=:memory: "
                             "python -m pytest -q -p no:cacheprovider tests/integration/storefront_ext "
                             "--junitxml={junit_path}"),
            "fail_to_pass": [f"{hidden_rel}::{i}" for i in ids],
            "pass_to_pass": "tests/integration/storefront_ext (excluding test_stored_address_hashes_are_current)",
            "provenance": {"sanitizer": "RepoShield", "variant": a.variant, "split": a.split,
                           "reward_validated": True},
        }
        (out / t.id / "task.json").write_text(json.dumps(spec, indent=1))
    print(f"exported to {out}")


if __name__ == "__main__":
    main()
