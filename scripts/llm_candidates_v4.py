"""Neural PERSON/ORG candidates admitted by the v4 shape filter that have no LLM decision yet.

    python scripts/llm_candidates_v4.py <split>   -> results/spans/<split>/llm_candidates_v4.jsonl
Adjudicate them on the GPU host with llm_runner.py into results/spans/<split>/llm_decisions_v4.jsonl;
build_detector("B3-LLM", ...) merges both decision files (v1-v3 never produce these candidates).
"""
import json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from reposhield.artifacts import load_repo  # noqa: E402
from reposhield.detectors.external import CachedSpans  # noqa: E402
from reposhield.detectors.hybrid import HybridConfig, HybridDetector  # noqa: E402
from reposhield.detectors.llm_runner import make_candidates  # noqa: E402

split = sys.argv[1]
sp = ROOT / "results" / "spans" / split
docs = load_repo(ROOT / "benchmarks" / "build" / split / "repo")
by = {d.path: d for d in docs}
gl = CachedSpans(sp / "gliner.jsonl", "gliner", 0.3).detect(docs)
cfg = HybridConfig(dict_filter=False, adjudicator=lambda b, _: [True] * len(b), adjudicate_band=(0.0, 1.01), generalize=True)
cands = HybridDetector(cfg, gl)._shape_filter(by)
known = set()
for f in ("llm_decisions.jsonl", "llm_decisions_v4.jsonl"):
    if (sp / f).exists():
        known |= {(d["file"], d["start"], d["end"]) for d in map(json.loads, open(sp / f))}
new = [c for c in cands if (c.file, c.start, c.end) not in known]
print(split, "v4 candidates", len(cands), "without decision", make_candidates(new, by, str(sp / "llm_candidates_v4.jsonl")))
