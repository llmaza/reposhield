"""Controlled re-identification (record linkage) experiment on entirely synthetic population records.

Threat model: the attacker holds an auxiliary population table (name, DOB, gender, postcode district, region,
occupation) for N=2,500 synthetic residents — a stand-in for a voter roll / data-broker file — and the released
customer export from the sanitized repository. They try to attach a name to each released row.

Attack A (naive): exact equality on the released quasi-identifiers (DOB, gender, postcode district).
Attack B (scheme-aware, Kerckhoffs): the attacker knows the sanitizer's transformations: shifted-within-year
dates -> match on birth year; 'YYYY-01-01' -> birth year; 'YYY0-01-01' -> decade; postcode area -> prefix match;
empty -> wildcard. Direct identifiers still present (name/email) are used when available.

Success = the candidate set has exactly one record and it is the true person.
We also report the expected success of guessing uniformly within the candidate set (sum over rows of
1/|C| when the truth is in C) — a less optimistic, more realistic linkage risk.
"""

from __future__ import annotations

import csv
import io
import re
from collections import Counter
from pathlib import Path

EXPORT_REL = "storefront_ext/data/customer_export_2026q3.csv"


def _read(path: Path) -> list[dict]:
    with open(path, newline="") as fh:
        return list(csv.DictReader(fh))


def attack(bench_dir: Path, released_repo: Path, scheme_aware: bool) -> dict:
    pop = _read(bench_dir / "population.csv")
    truth = {int(r["row"]): r["person_id"] for r in _read(bench_dir / "export_truth.csv")}
    text = (released_repo / EXPORT_REL).read_text()
    rows = list(csv.DictReader(io.StringIO(text)))
    names = {p["full_name"].lower(): p["person_id"] for p in pop}
    unique_correct = 0
    expected = 0.0
    cand_sizes = []
    for i, r in enumerate(rows):
        true_pid = truth.get(i)
        nm = (r.get("full_name") or "").lower()
        if nm in names:  # direct identifier survived
            cands = [names[nm]]
        else:
            dob, g, dist = r.get("date_of_birth", ""), r.get("gender", ""), r.get("postcode_district", "")
            dob = dob if re.fullmatch(r"\d{4}-\d{2}-\d{2}", dob or "") else ""  # redacted/placeholder = unknown
            dist = dist if re.fullmatch(r"[A-Z]{1,2}\d{0,2}[A-Z]?", dist or "") else ""
            g = g if g in ("F", "M") else ""
            cands = []
            for p in pop:
                if g and p["gender"] != g:
                    continue
                if dob:
                    if not scheme_aware:
                        if p["date_of_birth"] != dob:
                            continue
                    else:
                        y = dob[:4]
                        if dob.endswith("0-01-01") and dob[3] == "0":  # decade generalization
                            if p["date_of_birth"][:3] != dob[:3]:
                                continue
                        elif p["date_of_birth"][:4] != y:
                            continue
                if dist:
                    if not scheme_aware:
                        if p["postcode_district"] != dist:
                            continue
                    elif not re.match(re.escape(dist) + r"(\d|$)", p["postcode_district"]):
                        continue
                cands.append(p["person_id"])
        cand_sizes.append(len(cands))
        if true_pid in cands:
            expected += 1 / len(cands)
            if len(cands) == 1:
                unique_correct += 1
    n = len(rows)
    return {"rows": n, "reidentified_unique": unique_correct / max(1, n), "expected_linkage": expected / max(1, n),
            "median_candidates": sorted(cand_sizes)[n // 2] if n else 0,
            "rows_with_k_lt_5": sum(1 for c in cand_sizes if 0 < c < 5) / max(1, n)}


def export_utility(original_repo: Path, released_repo: Path) -> dict:
    """Analytic utility of the export: spend-by-region preserved, age-band histogram distance, suppression."""
    import datetime as dt

    def bands(rows):
        c = Counter()
        for r in rows:
            d = r.get("date_of_birth", "")
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", d or ""):
                c["suppressed"] += 1
                continue
            born = dt.date.fromisoformat(d)
            age = 2026 - born.year - ((9, 30) < (born.month, born.day))
            c[f"{age // 10 * 10}s"] += 1
        return c

    o = _read(original_repo / EXPORT_REL)
    r = list(csv.DictReader(io.StringIO((released_repo / EXPORT_REL).read_text())))
    bo, br = bands(o), bands(r)
    keys = set(bo) | set(br)
    l1 = sum(abs(bo[k] - br[k]) for k in keys) / max(1, len(o))

    def spend(rows):
        t = Counter()
        for x in rows:
            try:
                t[x["region"]] += float(x["lifetime_spend_gbp"])
            except (KeyError, ValueError):
                pass
        return t

    so, sr = spend(o), spend(r)
    spend_err = sum(abs(so[k] - sr[k]) for k in so) / max(1e-9, sum(so.values()))
    return {"age_band_l1": round(l1, 4), "suppressed_rows": br["suppressed"] / max(1, len(r)),
            "spend_by_region_rel_error": round(spend_err, 6)}
