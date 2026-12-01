"""LLM routing comparison on a split: python scripts/llm_routing_eval.py <split>"""
import json, sys
from pathlib import Path
from reposhield.artifacts import load_repo
from reposhield.detectors.external import CachedSpans
from reposhield.detectors.hybrid import HybridDetector, HybridConfig
from reposhield.eval.detection import evaluate_detection, load_manifest
split=sys.argv[1]
root=Path(f"benchmarks/build/{split}"); docs=load_repo(root/"repo"); man=load_manifest(root/"manifest.json")
gl=CachedSpans(Path(f"results/spans/{split}/gliner.jsonl"),"gliner",0.3).detect(docs)
dec={(d["file"],d["start"],d["end"]):d["p_yes"] for d in map(json.loads,open(f"results/spans/{split}/llm_decisions.jsonl"))}
class Adj:
    def __init__(s,th=0.5): s.th=th; s.calls=0
    def __call__(s,band,_):
        s.calls+=len(band); return [dec.get((x.file,x.start,x.end),1.0)>=s.th for x in band]
inj=set(man["injected_files"]); res={}
cfgs={"B3 (dict filter)":dict(),
      "no filter":dict(dict_filter=False),
      "LLM selective [0.3,0.9)":dict(dict_filter=False,adj=(0.3,0.9)),
      "LLM all candidates":dict(dict_filter=False,adj=(0.0,1.01)),
      "dict + LLM selective":dict(adj=(0.3,0.9))}
for name,c in cfgs.items():
    adj=Adj() if "adj" in c else None
    cfg=HybridConfig(dict_filter=c.get("dict_filter",True), adjudicator=adj, adjudicate_band=c.get("adj",(0.3,0.9)))
    sp=HybridDetector(cfg,gl).detect(docs)
    r=evaluate_detection(man,sp)
    res[name]={"recall":round(r["mention_recall"],4),"precision":round(r["precision_injected_files"],4),"hn_fpr":round(r["hard_negative_fpr"],3),
               "upstream_collateral":r["collateral_spans_upstream"],"crit_entity_recall":round(r["critical_entity_recall"],4),
               "person_recall":r["recall_by_subtype"].get("PERSON_NAME"),"llm_calls":adj.calls if adj else 0}
    print(f"{name:<26}", res[name], flush=True)
json.dump(res, open(f"results/llm_routing_{split}.json","w"), indent=1)
