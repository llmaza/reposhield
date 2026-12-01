"""Run detector x transformation x history configurations on a benchmark split and record all metrics.

    python scripts/run_matrix.py --split dev --configs all
Results: results/matrix/<split>/<config>.json (metrics only; no sensitive values) and sanitized repos under
benchmarks/out/<split>/<config>/ (synthetic data only).
"""

from __future__ import annotations

import argparse
import json
import os
import pickle
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from reposhield.artifacts import load_repo  # noqa: E402
from reposhield.detectors.external import CachedSpans  # noqa: E402
from reposhield.detectors.hybrid import HybridConfig, HybridDetector, resolve_overlaps  # noqa: E402
from reposhield.detectors.rules import RuleConfig, RuleDetector  # noqa: E402
from reposhield.eval.detection import evaluate_detection, load_manifest  # noqa: E402
from reposhield.eval.privacy import consistency, leakage  # noqa: E402
from reposhield.eval.utility import run_company_tests, static_validity  # noqa: E402
from reposhield.pipeline import sanitize  # noqa: E402
from reposhield.transform.engine import Transformer  # noqa: E402

FIXED_KEY = bytes.fromhex("5f" * 32)  # fixed for reproducible experiments; production runs use a random key


class Precomputed:
    def __init__(self, name, spans):
        self.name, self.spans = name, spans

    def detect(self, docs):
        return self.spans


def build_detector(name: str, split: str, docs, gliner_th: float = 0.5):
    sp = ROOT / "results" / "spans" / split
    load = lambda n: pickle.load(open(sp / f"{n}.pkl", "rb")) if (sp / f"{n}.pkl").exists() else []  # noqa: E731
    gl = CachedSpans(sp / "gliner.jsonl", "gliner", 0.3).detect(docs) if (sp / "gliner.jsonl").exists() else []
    if name.endswith("+guard"):  # fairness control: give a baseline the same Python code guard B3 uses
        from reposhield.detectors.hybrid import code_guard
        inner = build_detector(name[: -len("+guard")], split, docs, gliner_th)
        return Precomputed(name, code_guard(inner.detect(docs), {d.path: d for d in docs}))
    if name == "none":
        return Precomputed("none", [])
    if name == "B1":
        return RuleDetector(RuleConfig(patterns=True, key_context=False, entropy=False, internal_hosts=False), "B1")
    if name == "B2-presidio":
        return Precomputed(name, resolve_overlaps(load("presidio")))
    if name == "B2-secrets":
        return Precomputed(name, resolve_overlaps(load("gitleaks") + load("detect-secrets")))
    if name == "B2-gliner":
        return Precomputed(name, resolve_overlaps([s for s in gl if s.score >= gliner_th]))
    if name == "B2-union":
        return Precomputed(name, resolve_overlaps(load("presidio") + load("gitleaks") + load("detect-secrets")
                                                  + [s for s in gl if s.score >= gliner_th]))
    if name == "B3":
        return HybridDetector(HybridConfig(), gl)
    if name == "B3-LLM-v3":  # v3 = v2 + encoding-aware detection/transformation
        det = build_detector("B3-LLM", split, docs, gliner_th)
        det.cfg.encodings = True
        return det
    if name == "B3-LLM-v4":  # v4 = v3 + format-agnostic generalization (approach A, sprint 2)
        det = build_detector("B3-LLM-v3", split, docs, gliner_th)
        det.cfg.generalize = True
        det.cfg.rules = RuleConfig(generalized=True)
        return det
    if name == "B3-v4":  # CPU-only v4
        return HybridDetector(HybridConfig(rules=RuleConfig(generalized=True), encodings=True, generalize=True), gl)
    if name == "B3-v3":  # CPU-only v3 (no LLM)
        return HybridDetector(HybridConfig(encodings=True), gl)
    if name == "B3-LLM":  # frozen primary method: LLM adjudicates every neural PERSON/ORG candidate
        dec_path = sp / "llm_decisions.jsonl"
        dec = {(d["file"], d["start"], d["end"]): d["p_yes"] for d in map(json.loads, open(dec_path))}
        if (sp / "llm_decisions_v4.jsonl").exists():  # extra candidates admitted only by the v4 shape filter
            dec.update({(d["file"], d["start"], d["end"]): d["p_yes"] for d in map(json.loads, open(sp / "llm_decisions_v4.jsonl"))})
        adj = lambda band, _by: [dec.get((x.file, x.start, x.end), 1.0) >= 0.5 for x in band]  # noqa: E731
        return HybridDetector(HybridConfig(dict_filter=False, adjudicator=adj, adjudicate_band=(0.0, 1.01)), gl)
    if name.startswith("B3-no-"):
        ablate = name[len("B3-no-"):]
        cfg = HybridConfig()
        if ablate == "gliner":
            cfg.use_gliner = False
        elif ablate == "propagation":
            cfg.propagate = False
            cfg.shape_induction = False
        elif ablate == "context":
            cfg.rules = RuleConfig(key_context=False, entropy=False)
        elif ablate == "allowlist":
            cfg.attribution_allowlist = False
        elif ablate == "guard":
            cfg.code_guard = False
        return HybridDetector(cfg, gl)
    raise ValueError(name)


PUBLIC_BASE = Path(os.environ.get("REPOSHIELD_PUBLIC_BASE", str(ROOT / "third_party" / "django-oscar")))


def run(split: str, det_name: str, policy: str, history: str, k_anon: int = 5, tag: str = "", gate: str = "") -> dict:
    bench = ROOT / "benchmarks" / "build" / split
    man = load_manifest(bench / "manifest.json")
    docs = load_repo(bench / "repo")
    base = PUBLIC_BASE if det_name.endswith("+base") else None
    det = build_detector(det_name.replace("+base", ""), split, docs)
    t0 = time.time()
    spans = resolve_overlaps(det.detect(docs))
    t_det = time.time() - t0
    cfg_name = tag or f"{det_name}__{policy}__{history}" + (f"__k{k_anon}" if policy == "context" else "") \
        + (f"__gate-{gate}" if gate else "")
    out = ROOT / "benchmarks" / "out" / split / cfg_name
    tr = Transformer(policy, key=FIXED_KEY, k_anon=k_anon)
    tr.strict_slugs = "v4" in det_name  # v4: dictionary-word org names are renamed too
    if base is not None:
        from reposhield.pipeline import scope_to_changes
        spans = scope_to_changes(docs, spans, base)
    res = sanitize(bench / "repo", out, det, tr, history=history, docs=docs, spans=spans)
    gate_res = None
    if gate:  # approach B: independent verification / repair / quarantine of the release
        from reposhield.gate import ReleaseGate
        tg = time.time()
        gate_res = ReleaseGate(docs, tr, PUBLIC_BASE).apply(out, gate)
        gate_res["seconds"] = round(time.time() - tg, 2)
    m = {"config": cfg_name, "split": split, "detector": det_name, "policy": policy, "history": history,
         "k_anon": k_anon if policy == "context" else None, "detect_seconds": round(t_det, 2),
         "pipeline_seconds": round(res.seconds, 2), "n_spans": len(spans), "files_changed": res.n_changed_files}
    if gate_res is not None:
        m["gate"] = gate_res
    m["detection"] = evaluate_detection(man, spans)
    m["privacy"] = leakage(man, out)
    m["consistency"] = consistency(man, tr, {d.path: d for d in docs})
    m["static"] = static_validity(out)
    m["company_tests"] = run_company_tests(out, man["company_test_files"])
    dest = ROOT / "results" / "matrix" / split
    dest.mkdir(parents=True, exist_ok=True)
    (dest / f"{cfg_name}.json").write_text(json.dumps(m, indent=1, default=str))
    if os.environ.get("REPOSHIELD_CLEANUP") and not det_name.startswith("B3-LLM"):
        import shutil
        shutil.rmtree(out, ignore_errors=True)
    return m


def summary(m: dict) -> str:
    d, p, c, s = m["detection"], m["privacy"], m["company_tests"], m["static"]
    return (f"{m['config']:<40} R={d['mention_recall']:.3f} P={d['precision_injected_files']:.3f} "
            f"HN={d['hard_negative_fpr']:.2f} CLR={p['critical_leakage_rate']:.3f} hist={p['leak_channels']['history']} "
            f"py={s['validity'].get('python', 1):.4f} json={s['validity'].get('json', 1):.3f} "
            f"tests={c['passed']}/{c['passed'] + c['failed']} cons={m['consistency']['consistency_rate']:.2f} "
            f"t={m['pipeline_seconds']}s")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="dev")
    ap.add_argument("--detectors", default="none,B1,B2-presidio,B2-secrets,B2-gliner,B2-union,B3")
    ap.add_argument("--policies", default="redact,typed,pseudo,context")
    ap.add_argument("--history", default="rewrite")
    ap.add_argument("--k", type=int, default=5)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--gate", default="", help="approach B release gate: verify | repair | quarantine | repair+quarantine")
    a = ap.parse_args()
    for det in a.detectors.split(","):
        for pol in a.policies.split(","):
            for hist in a.history.split(","):
                name = f"{det}__{pol}__{hist}" + (f"__k{a.k}" if pol == "context" else "") \
                    + (f"__gate-{a.gate}" if a.gate else "")
                f = ROOT / "results" / "matrix" / a.split / f"{name}.json"
                if f.exists() and not a.force:
                    print(summary(json.loads(f.read_text())), "(cached)", flush=True)
                    continue
                m = run(a.split, det, pol, hist, a.k, gate=a.gate)
                print(summary(m) + (f" gate: quarantined={len(m['gate']['quarantined'])} flagged={m['gate']['flagged_files']}"
                                    f" repaired={m['gate']['repaired_files']}" if a.gate else ""), flush=True)
