"""Merge per-variant task-validation results (results/tasks/<split>__<tag>.json) into results/tasks/<split>.json."""
import json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
for split in sys.argv[1:]:
    merged = {}
    for f in sorted((ROOT / "results" / "tasks").glob(f"{split}__*.json")):
        merged.update(json.loads(f.read_text()))
    (ROOT / "results" / "tasks" / f"{split}.json").write_text(json.dumps(merged, indent=1))
    for v, r in merged.items():
        print(split, f"{v:<20}", "valid", r["valid_tasks"], "/", r["n_tasks"],
              {k: (x["nochange"], x["wrong"], x["ref"]) for k, x in r["tasks"].items()})
