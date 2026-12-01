"""Precompute baseline-tool spans (gitleaks, detect-secrets, Presidio) for a split: python scripts/precompute_tool_spans.py <split> gitleaks,detect-secrets,presidio"""
import sys, time, pickle, json
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from reposhield.artifacts import load_repo
from reposhield.detectors.external import DetectSecretsDetector, GitleaksDetector, PresidioDetector
from reposhield.eval.detection import evaluate_detection, load_manifest
split=sys.argv[1]; which=sys.argv[2].split(",")
ROOT=Path(__file__).resolve().parents[1]
root=ROOT/f"benchmarks/build/{split}"; docs=load_repo(root/"repo"); man=load_manifest(root/"manifest.json")
out=ROOT/f"results/spans/{split}"; out.mkdir(parents=True, exist_ok=True)
timing={}
for name in which:
    det={"detect-secrets":DetectSecretsDetector,"gitleaks":GitleaksDetector,"presidio":PresidioDetector}[name]()
    t=time.time(); sp=det.detect(docs, root/"repo") if name!="presidio" else det.detect(docs); dt=time.time()-t
    pickle.dump(sp, open(out/f"{name}.pkl","wb")); timing[name]=round(dt,1)
    if split=="dev":
        r=evaluate_detection(man,sp); print(name, round(dt,1), {k:(round(v,3) if isinstance(v,float) else v) for k,v in r.items() if k not in("recall_by_subtype",)}, flush=True)
    else: print(name, "done", round(dt,1), flush=True)
json.dump(timing, open(out/f"timing_{'_'.join(which)}.json","w"))
