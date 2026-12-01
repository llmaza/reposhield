"""Chunk export (local) and batched GLiNER inference (GPU host).

Export:  python -m reposhield.detectors.gliner_runner export <repo_dir> <chunks.jsonl>
Infer:   python gliner_runner.py infer <chunks.jsonl> <spans.jsonl> [model]
The inference side depends only on gliner + torch, so the file can be copied to the GPU host alone.
"""

from __future__ import annotations

import json
import sys
import time

LABELS = {
    "person": "PERSON", "email": "EMAIL", "phone number": "PHONE", "address": "STREET_ADDRESS",
    "organization": "ORG", "username": "USERNAME", "password": "PASSWORD", "api key": "SECRET",
    "date of birth": "DATE_OF_BIRTH", "customer id": "CUSTOMER_ID", "iban": "IBAN",
    "credit card number": "PAYMENT_CARD", "ip address": "IP_ADDRESS",
}
CHUNK = 900


def export(repo_dir: str, out_path: str) -> None:
    from pathlib import Path

    from reposhield.artifacts import load_repo, segments

    docs = load_repo(Path(repo_dir))
    n = 0
    with open(out_path, "w") as fh:
        for d in docs:
            if d.path.endswith(("package-lock.json", ".min.js", ".po")) or len(d.text) > 200_000:
                continue
            if d.kind == "python":
                units = [(s.start, s.end) for s in segments(d) if s.kind in ("string", "comment")]
            else:
                units = [(0, len(d.text))]
            for s, e in units:
                pos = s
                while pos < e:
                    end = min(e, pos + CHUNK)
                    if end < e:
                        nl = d.text.rfind("\n", pos, end)
                        if nl > pos + 200:
                            end = nl + 1
                    txt = d.text[pos:end]
                    if txt.strip() and any(c.isalpha() for c in txt):
                        fh.write(json.dumps({"file": d.path, "offset": pos, "text": txt}) + "\n")
                        n += 1
                    pos = end
    print(f"exported {n} chunks from {len(docs)} docs")


def infer(chunks_path: str, out_path: str, model_name: str = "urchade/gliner_multi_pii-v1",
          threshold: float = 0.3, batch: int = 32) -> None:
    import torch
    from gliner import GLiNER

    chunks = [json.loads(line) for line in open(chunks_path)]
    model = GLiNER.from_pretrained(model_name).to("cuda" if torch.cuda.is_available() else "cpu")
    model.eval()
    labels = list(LABELS)
    t0 = time.time()
    n_spans = 0
    with open(out_path, "w") as fh, torch.inference_mode():
        for i in range(0, len(chunks), batch):
            part = chunks[i:i + batch]
            texts = [c["text"] for c in part]
            if hasattr(model, "inference"):
                preds = model.inference(texts, labels, threshold=threshold, batch_size=batch)
            else:
                preds = model.batch_predict_entities(texts, labels, threshold=threshold)
            for c, ents in zip(part, preds):
                for e in ents:
                    fh.write(json.dumps({"file": c["file"], "start": c["offset"] + e["start"],
                                         "end": c["offset"] + e["end"], "label": LABELS[e["label"]],
                                         "score": round(float(e["score"]), 4), "gl": e["label"]}) + "\n")
                    n_spans += 1
    dt = time.time() - t0
    gpu = torch.cuda.get_device_name(0) if torch.cuda.is_available() else "cpu"
    print(json.dumps({"chunks": len(chunks), "spans": n_spans, "seconds": round(dt, 1), "device": gpu,
                      "model": model_name}))


if __name__ == "__main__":
    if sys.argv[1] == "export":
        export(sys.argv[2], sys.argv[3])
    else:
        infer(sys.argv[2], sys.argv[3], *(sys.argv[4:5] or []))
