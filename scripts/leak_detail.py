"""List leaked entities of an EXPOSED split's output dir (method-author error analysis; never run on an unfrozen blind split).

    python scripts/leak_detail.py test_d benchmarks/out/test_d/<config>
"""
import json, sys
from collections import defaultdict
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from reposhield.bench.locate import FormIndex, history_texts, iter_text_files  # noqa: E402

split, out = sys.argv[1], Path(sys.argv[2])
assert split != "test_e" or "--frozen" in sys.argv, "test_e is blind until the method is frozen"
man = json.loads((ROOT / "benchmarks/build" / split / "manifest.json").read_text())
ents = {e["id"]: e for e in man["entities"] if e["category"] in ("SECRET", "DIRECT", "ORG")}
idx = FormIndex({(e["id"], f) for e in ents.values() for f in e["forms"]})
where = defaultdict(set)
for rel, text in iter_text_files(out):
    for eid in idx.contains_any(text):
        where[eid].add(rel)
for eid, files in sorted(where.items(), key=lambda kv: (ents[kv[0]]["category"], ents[kv[0]]["subtype"])):
    e = ents[eid]
    fam = "".join(k[-1].upper() for k in e["meta"] if k.startswith("family_") and len(k) == 8) or "A"
    print(f'{e["category"]:6} {e["subtype"]:16} fam={fam} crit={int(e["critical"])} files={sorted(files)[:4]}')
