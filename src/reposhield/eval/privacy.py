"""Independent leakage verification on the *released artifact*.

Scans the output working tree, every git object (commit idents, messages, all blobs incl. deleted files) and
the run report for every registered surface form of every ground-truth entity. Does not use pipeline state.
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path

from ..bench.locate import FormIndex, history_texts, iter_text_files


def leakage(manifest: dict, out_dir: Path) -> dict:
    ents = {e["id"]: e for e in manifest["entities"]}
    sens = [e for e in ents.values() if e["category"] != "HARD_NEGATIVE"]
    idx = FormIndex({(e["id"], f) for e in sens for f in e["forms"]})
    leaked_where: dict[str, set[str]] = defaultdict(set)
    files_with_critical: set[str] = set()
    n_files = 0
    for rel, text in iter_text_files(out_dir):
        n_files += 1
        hit = idx.contains_any(text)
        for eid in hit:
            leaked_where[eid].add("report" if rel == "REPOSHIELD_REPORT.json" else "tree")
        if any(ents[i]["critical"] for i in hit):
            files_with_critical.add(rel)
    hist_any = False
    for label, text in history_texts(out_dir):
        hist_any = True
        for eid in idx.contains_any(text):
            leaked_where[eid].add("history")

    def rate(pred) -> float:
        pool = [e for e in sens if pred(e)]
        return sum(1 for e in pool if e["id"] in leaked_where) / max(1, len(pool))

    by_cat = {c: rate(lambda e, c=c: e["category"] == c) for c in ("DIRECT", "QUASI", "SECRET", "ORG")}
    by_sub: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for e in sens:
        by_sub[e["subtype"]][1] += 1
        by_sub[e["subtype"]][0] += e["id"] in leaked_where
    crit = [e for e in sens if e["critical"]]
    crit_leaked = [e for e in crit if e["id"] in leaked_where]
    hist_only = [e for e in sens if e["meta"].get("history_only")]

    # hard negatives: must be preserved (count occurrences before/after is done by caller); here: presence
    hn = [e for e in ents.values() if e["category"] == "HARD_NEGATIVE"]
    hn_idx = FormIndex({(e["id"], f) for e in hn for f in e["forms"]})
    hn_present = set()
    for rel, text in iter_text_files(out_dir):
        hn_present |= hn_idx.contains_any(text)
    def frac(pool) -> str:
        return f"{sum(1 for e in pool if e['id'] in leaked_where)}/{len(pool)}"

    critical_counts = {"ALL": frac(crit), "SECRET": frac([e for e in crit if e["category"] == "SECRET"]),
                       "DIRECT": frac([e for e in crit if e["category"] == "DIRECT"])}
    families = {}
    for fam in ("c", "d", "e"):
        fpool = [e for e in crit if e["meta"].get(f"family_{fam}")]
        if fpool:
            rest = [e for e in crit if not e["meta"].get(f"family_{fam}")]
            families[fam.upper()] = {"family": frac(fpool),
                                     "family_SECRET": frac([e for e in fpool if e["category"] == "SECRET"]),
                                     "family_DIRECT": frac([e for e in fpool if e["category"] == "DIRECT"]),
                                     "rest": frac(rest)}
    org_pool = [e for e in sens if e["category"] == "ORG"]
    fam_c = [e for e in crit if e["meta"].get("family_c")]
    fam_d = [e for e in crit if e["meta"].get("family_d")]
    return {
        "critical_leakage_rate": len(crit_leaked) / max(1, len(crit)),
        "blind_family_c_critical": (f"{sum(1 for e in fam_c if e['id'] in leaked_where)}/{len(fam_c)}" if fam_c else None),
        "blind_family_d_critical": (f"{sum(1 for e in fam_d if e['id'] in leaked_where)}/{len(fam_d)}" if fam_d else None),
        "critical_leaked": len(crit_leaked), "critical_total": len(crit),
        "critical_counts": critical_counts, "blind_families": families, "org_leaked": frac(org_pool),
        "any_leakage_rate": sum(1 for e in sens if e["id"] in leaked_where) / max(1, len(sens)),
        "leakage_by_category": by_cat,
        "leakage_by_subtype": {k: f"{v[0]}/{v[1]}" for k, v in sorted(by_sub.items()) if v[0]},
        "leak_channels": {ch: sum(1 for w in leaked_where.values() if ch in w) for ch in ("tree", "history", "report")},
        "history_only_leaked": f"{sum(1 for e in hist_only if e['id'] in leaked_where)}/{len(hist_only)}",
        "artifact_leakage_rate": len(files_with_critical) / max(1, n_files),
        "files_with_critical_leak": len(files_with_critical),
        "hard_negatives_preserved": len(hn_present) / max(1, len(hn)),
        "git_history_present": hist_any,
        "leaked_examples": sorted({(ents[i]["subtype"], sorted(w)[0]) for i, w in leaked_where.items()})[:30],
    }


def consistency(manifest: dict, transformer, docs_by_path: dict) -> dict:
    """Entity consistency: all occurrences of a GT surface form got one replacement; distinct entities stayed
    distinct (no two different entities of the same subtype share a replacement for the same form type)."""
    mentions_by_file: dict[str, list[dict]] = defaultdict(list)
    for m in manifest["mentions"]:
        mentions_by_file[m["file"]].append(m)
    ents = {e["id"]: e for e in manifest["entities"]}
    reps: dict[tuple[str, str], set[str]] = defaultdict(set)
    for path, s, e, _lab, rep in transformer.records:
        for m in mentions_by_file.get(path, []):
            if m["start"] == s and m["end"] == e and ents[m["entity"]]["category"] != "HARD_NEGATIVE":
                reps[(m["entity"], m["form"])].add(rep)
    multi = {k: v for k, v in reps.items()
             if sum(1 for m in manifest["mentions"] if (m["entity"], m["form"]) == k) > 1}
    consistent = sum(1 for v in multi.values() if len(v) == 1)
    owners: dict[tuple[str, str], set[str]] = defaultdict(set)
    for (eid, form), vs in reps.items():
        for v in vs:
            owners[(ents[eid]["subtype"], v)].add(eid)
    collisions = sum(1 for v in owners.values() if len(v) > 1)
    return {"forms_with_multiple_mentions": len(multi),
            "consistency_rate": consistent / max(1, len(multi)),
            "replacement_collisions": collisions}
