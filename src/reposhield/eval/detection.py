"""Span-level detection evaluation against the ground-truth manifest (independent of the pipeline)."""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

from ..types import Span

COVER_THRESHOLD = 0.8  # fraction of a mention's characters that predicted spans must cover


def load_manifest(path: Path) -> dict:
    return json.loads(Path(path).read_text())


def _merge(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for s, e in sorted(intervals):
        if out and s <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], e))
        else:
            out.append((s, e))
    return out


def _covered(merged: list[tuple[int, int]], s: int, e: int) -> int:
    tot = 0
    for a, b in merged:
        if b <= s:
            continue
        if a >= e:
            break
        tot += min(b, e) - max(a, s)
    return tot


def _texts_for(manifest: dict, spans: list[Span]) -> dict[str, str]:
    """Reconstruct file texts around spans from the spans themselves (no file access needed)."""
    out: dict[str, dict[int, str]] = defaultdict(dict)
    for sp in spans:
        out[sp.file][sp.start] = sp.text
    return {f: _SpanText(d) for f, d in out.items()}


class _SpanText:
    def __init__(self, by_start: dict[int, str]) -> None:
        self.by_start = by_start

    def __getitem__(self, sl: slice) -> str:
        t = self.by_start.get(sl.start, "")
        return t if len(t) == sl.stop - sl.start else ""


def evaluate_detection(manifest: dict, spans: list[Span]) -> dict:
    ents = {e["id"]: e for e in manifest["entities"]}
    texts = {sp.file: None for sp in spans}
    texts = _texts_for(manifest, spans)
    injected = set(manifest["injected_files"])
    by_file: dict[str, list[tuple[int, int]]] = defaultdict(list)
    for sp in spans:
        by_file[sp.file].append((sp.start, sp.end))
    merged = {f: _merge(v) for f, v in by_file.items()}

    gt_by_file: dict[str, list[dict]] = defaultdict(list)
    for m in manifest["mentions"]:
        gt_by_file[m["file"]].append(m)

    cat_tot: dict[str, int] = defaultdict(int)
    cat_hit: dict[str, int] = defaultdict(int)
    sub_tot: dict[str, int] = defaultdict(int)
    sub_hit: dict[str, int] = defaultdict(int)
    ent_all_hit: dict[str, bool] = {}
    hn_tot = hn_fp = 0
    for m in manifest["mentions"]:
        e = ents[m["entity"]]
        cov = _covered(merged.get(m["file"], []), m["start"], m["end"]) / max(1, m["end"] - m["start"])
        if e["category"] == "HARD_NEGATIVE":
            hn_tot += 1
            hn_fp += cov > 0
            continue
        hit = cov >= COVER_THRESHOLD
        cat_tot[e["category"]] += 1
        cat_hit[e["category"]] += hit
        sub_tot[e["subtype"]] += 1
        sub_hit[e["subtype"]] += hit
        ent_all_hit[e["id"]] = ent_all_hit.get(e["id"], True) and hit

    # precision: a predicted span is correct if it overlaps a sensitive GT mention. Spans that exactly equal a
    # GT person's first name are neutral (first names alone are not registered as leak forms).
    first_names = {e["value"].split()[0] for e in ents.values() if e["subtype"] == "PERSON_NAME"}
    tp = fp_inj = fp_up = 0
    for f, ivs in merged.items():
        gts = [(m["start"], m["end"]) for m in gt_by_file.get(f, []) if ents[m["entity"]]["category"] != "HARD_NEGATIVE"]
        for s, e in ivs:
            if any(s < ge and gs < e for gs, ge in gts):
                tp += 1
            elif f in injected and texts.get(f, "")[s:e] in first_names:
                continue
            elif f in injected:
                fp_inj += 1
            else:
                fp_up += 1
    n_mentions = sum(cat_tot.values())
    hits = sum(cat_hit.values())
    recall = hits / max(1, n_mentions)
    prec_inj = tp / max(1, tp + fp_inj)
    crit_ids = [i for i, e in ents.items() if e["critical"] and i in ent_all_hit]
    return {
        "mention_recall": recall,
        "precision_injected_files": prec_inj,
        "f1_injected_files": 2 * prec_inj * recall / max(1e-9, prec_inj + recall),
        "precision_all_files": tp / max(1, tp + fp_inj + fp_up),
        "entity_recall": sum(ent_all_hit.values()) / max(1, len(ent_all_hit)),
        "critical_entity_recall": sum(ent_all_hit[i] for i in crit_ids) / max(1, len(crit_ids)),
        "recall_by_category": {c: cat_hit[c] / cat_tot[c] for c in sorted(cat_tot)},
        "recall_by_subtype": {s: round(sub_hit[s] / sub_tot[s], 3) for s in sorted(sub_tot)},
        "hard_negative_fpr": hn_fp / max(1, hn_tot),
        "spans": len(spans), "merged_spans": sum(len(v) for v in merged.values()),
        "fp_spans_injected": fp_inj, "collateral_spans_upstream": fp_up, "tp_spans": tp,
    }


def missed_mentions(manifest: dict, spans: list[Span], limit: int = 50) -> list[dict]:
    ents = {e["id"]: e for e in manifest["entities"]}
    by_file: dict[str, list[tuple[int, int]]] = defaultdict(list)
    for sp in spans:
        by_file[sp.file].append((sp.start, sp.end))
    merged = {f: _merge(v) for f, v in by_file.items()}
    out = []
    for m in manifest["mentions"]:
        e = ents[m["entity"]]
        if e["category"] == "HARD_NEGATIVE":
            continue
        cov = _covered(merged.get(m["file"], []), m["start"], m["end"]) / max(1, m["end"] - m["start"])
        if cov < COVER_THRESHOLD:
            out.append({"file": m["file"], "subtype": e["subtype"], "form": m["form"], "cov": round(cov, 2)})
    return out[:limit] if limit else out
