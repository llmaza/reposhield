"""Build a benchmark split: pristine upstream copy + synthetic sensitive layer + git history + ground truth.

    python -m reposhield.bench.build --upstream third_party/django-oscar --split dev --out benchmarks/build/dev

Outputs (ground truth is written OUTSIDE the repo directory):
    <out>/repo/                 the "sensitive" repository (git repo with synthetic history)
    <out>/manifest.json         entities, surface forms, mentions (file, start, end), relations, hard negatives
    <out>/population.csv        synthetic auxiliary population for the re-identification attack
    <out>/export_truth.csv      true identity of every exported analytics row
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .entities import Registry, World
from .locate import FormIndex, history_texts, iter_text_files
from .templates_a import build_family_a
from .templates_b import build_family_b
from .templates_c import build_family_c
from .templates_d import build_family_d
from .templates_e import build_family_e

SPLITS = {"dev": {"seed": 11, "families": ["A"]}, "test": {"seed": 23, "families": ["A", "B"]},
          "test_c": {"seed": 31, "families": ["A", "C"]},
          "test_d": {"seed": 47, "families": ["A", "D"]},
          "test_e": {"seed": 59, "families": ["A", "E"]}}

UPSTREAM_HARD_NEGATIVES = [
    ("UPSTREAM_AUTHOR", "David Winterbottom"), ("UPSTREAM_AUTHOR", "Maik Hoepfel"),
    ("UPSTREAM_AUTHOR", "Michael van Tellingen"), ("UPSTREAM_LICENSOR", "Tangent Communications PLC"),
    ("UPSTREAM_AUTHOR_EMAIL", "david.winterbottom@gmail.com"), ("BOOK_AUTHOR", "Andrew Hunt"),
    ("ISBN", "9780131103627"),
]
INJECTED_HARD_NEGATIVES = [
    ("DOC_EXAMPLE_KEY", "AKIAIOSFODNN7EXAMPLE"), ("TEST_KEY_PLACEHOLDER", "sk_test_XXXXXXXXXXXXXXXXXXXXXXXX"),
    ("RESERVED_EMAIL", "support@example.com"),
    ("HASH", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    ("UUID", "6f1c2a8e-3b7d-4c55-9a0e-2d4b8f9e1a77"), ("PUBLIC_TEST_CARD", "4111 1111 1111 1111"),
]
HELDOUT_HARD_NEGATIVES = [
    ("DOC_EXAMPLE_SECRET", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"), ("RESERVED_EMAIL", "jane.doe@example.org"),
    ("PLACEHOLDER_NAME", "Jane Doe"), ("RFC_SAMPLE_JWT", "eyJhbGciOiJIUzI1NiJ9.e30.ZRrHA1JJJW8opsbCGfG_HACGpVUMN_a9IV7pAx_Zmeo"),
    ("HASH", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"),
]


def copy_upstream(upstream: Path, dest: Path) -> None:
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    # git archive of HEAD == pinned commit, no upstream .git, no untracked files
    p1 = subprocess.Popen(["git", "-C", str(upstream), "archive", "HEAD"], stdout=subprocess.PIPE)
    subprocess.run(["tar", "-x", "-C", str(dest)], stdin=p1.stdout, check=True)
    p1.wait()


def git(repo: Path, *args: str, env: dict | None = None) -> str:
    e = dict(os.environ)
    e.update({"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"})
    if env:
        e.update(env)
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True, env=e).stdout


def write_history(repo: Path, staged: Path, files: dict[str, str], history: list[dict]) -> None:
    """Re-create the working tree commit by commit so that git history carries the synthetic metadata."""
    upstream_paths = sorted(p.relative_to(staged).as_posix() for p in staged.rglob("*") if p.is_file())
    injected = set(files)
    remaining = set(files)
    git(repo, "init", "-q", "-b", "main")
    t0 = datetime(2026, 6, 1, 9, 0, tzinfo=timezone.utc)
    for i, step in enumerate(history):
        a = step["author"]
        if step.get("paths") == "upstream":
            for rel in upstream_paths:
                if rel in injected:
                    continue
                (repo / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(staged / rel, repo / rel)
            # upstream files that receive injected comments start pristine and are modified in the last commit
            for rel in injected:
                if (staged / rel).exists() and rel in files and rel.startswith("src/oscar"):
                    shutil.copy2(staged / rel, repo / rel)
        else:
            sel: list[str] = []
            if step.get("paths") == "rest":
                sel = sorted(remaining)
            elif isinstance(step.get("paths"), list):
                for pref in step["paths"]:
                    sel += [f for f in remaining if f == pref or f.startswith(pref + "/")]
            for rel in sel:
                (repo / rel).parent.mkdir(parents=True, exist_ok=True)
                (repo / rel).write_text(files[rel], encoding="utf-8")
                remaining.discard(rel)
            for rel, content in step.get("add_extra", {}).items():
                (repo / rel).parent.mkdir(parents=True, exist_ok=True)
                (repo / rel).write_text(content, encoding="utf-8")
            for rel in step.get("remove", []):
                (repo / rel).unlink()
        when = (t0 + timedelta(days=3 * i, hours=i)).isoformat()
        env = {"GIT_AUTHOR_NAME": a.full, "GIT_AUTHOR_EMAIL": a.email, "GIT_COMMITTER_NAME": a.full,
               "GIT_COMMITTER_EMAIL": a.email, "GIT_AUTHOR_DATE": when, "GIT_COMMITTER_DATE": when}
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "--no-verify", "-m", step["msg"], env=env)
    assert not remaining, remaining


def build(upstream: Path, split: str, out: Path) -> dict:
    cfg = SPLITS[split]
    out.mkdir(parents=True, exist_ok=True)
    staged = out / "_upstream"
    copy_upstream(upstream, staged)

    reg = Registry()
    w = World(cfg["seed"], reg, tag=split)
    w.setup()
    population = [w.person("population", register=False) for _ in range(2500)]
    ctx: dict = {"population": population}
    files: dict[str, str] = {}
    build_family_a(w, files, ctx)
    if "B" in cfg["families"]:
        build_family_b(w, files, ctx)
    if "C" in cfg["families"]:
        build_family_c(w, files, ctx)
    if "D" in cfg["families"]:
        build_family_d(w, files, ctx)
    if "E" in cfg["families"]:
        build_family_e(w, files, ctx)
    for rel, comment in ctx["upstream_injections"]:
        src = (staged / rel).read_text(encoding="utf-8")
        files[rel] = comment + src

    hn = list(UPSTREAM_HARD_NEGATIVES) + list(INJECTED_HARD_NEGATIVES)
    if "B" in cfg["families"]:
        hn += HELDOUT_HARD_NEGATIVES
    for sub, val in hn:
        reg.add("HARD_NEGATIVE", sub, val, [val])

    repo = out / "repo"
    if repo.exists():
        shutil.rmtree(repo)
    repo.mkdir()
    write_history(repo, staged, files, ctx["history"])
    shutil.rmtree(staged)

    # ---- drop surface forms that collide with pristine upstream text (cannot be attributed to injection)
    pristine = out / "_pristine"
    copy_upstream(upstream, pristine)
    sensitive = [e for e in reg.entities.values() if e.category != "HARD_NEGATIVE"]
    idx = FormIndex({(e.id, f) for e in sensitive for f in e.forms})
    collisions: set[tuple[str, str]] = set()
    for rel, text in iter_text_files(pristine):
        for ent_id, form, _s, _e in idx.find(text):
            collisions.add((ent_id, form))
    shutil.rmtree(pristine)
    for ent_id, form in collisions:
        e = reg.entities[ent_id]
        if form in e.forms:
            e.forms.remove(form)
            e.meta.setdefault("dropped_forms", []).append(form)

    # ---- locate mentions in the final working tree
    all_ents = list(reg.entities.values())
    idx = FormIndex({(e.id, f) for e in all_ents for f in e.forms})
    mentions = []
    for rel, text in iter_text_files(repo):
        for ent_id, form, s, e_ in idx.find(text):
            mentions.append({"entity": ent_id, "file": rel, "start": s, "end": e_, "form": form})
    hist_hits: dict[str, int] = {}
    for label, text in history_texts(repo):
        for ent_id, _form, _s, _e in idx.find(text):
            hist_hits[ent_id] = hist_hits.get(ent_id, 0) + 1
    in_tree = {m["entity"] for m in mentions}
    # entities generated but never written anywhere are not part of the artifact: drop them
    all_ents = [e for e in all_ents if e.id in in_tree or e.id in hist_hits]
    keep = {e.id for e in all_ents}
    reg.relations = [r for r in reg.relations if r["from"] in keep and r["to"] in keep]
    for e in all_ents:
        e.meta["history_only"] = e.id not in in_tree
    injected_files = sorted(set(files) | {"deploy/staging_credentials.env"})
    manifest = {
        "split": split, "seed": cfg["seed"], "families": cfg["families"], "company": w.company,
        "entities": [e.to_json() for e in all_ents], "relations": reg.relations, "mentions": mentions,
        "injected_files": injected_files,
        "company_test_files": sorted(f for f in files if f.startswith("tests/integration/storefront_ext/test_")),
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1, ensure_ascii=False))

    with open(out / "population.csv", "w", newline="") as fh:
        wr = csv.writer(fh)
        wr.writerow(["person_id", "full_name", "date_of_birth", "gender", "postcode_district", "region", "occupation"])
        for p in population:
            wr.writerow([p.pid, p.full, p.dob.isoformat(), p.gender, p.postcode.split()[0], p.region, p.occupation])
    with open(out / "export_truth.csv", "w", newline="") as fh:
        wr = csv.writer(fh)
        wr.writerow(["row", "person_id", "customer_id"])
        for i, p in enumerate(ctx["export_people"]):
            wr.writerow([i, p.pid, p.customer_id])
    stats = {
        "entities": len(all_ents),
        "by_category": {c: sum(1 for e in all_ents if e.category == c) for c in
                        ["DIRECT", "QUASI", "SECRET", "ORG", "HARD_NEGATIVE"]},
        "critical": sum(1 for e in all_ents if e.critical),
        "mentions": len(mentions), "injected_files": len(injected_files),
        "dropped_forms": sum(len(e.meta.get("dropped_forms", [])) for e in all_ents),
        "history_only_entities": sum(1 for e in all_ents if e.meta["history_only"]),
    }
    (out / "stats.json").write_text(json.dumps(stats, indent=1))
    return stats


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--upstream", type=Path, required=True)
    ap.add_argument("--split", choices=sorted(SPLITS), required=True)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    stats = build(a.upstream, a.split, a.out)
    print(json.dumps(stats, indent=1))


if __name__ == "__main__":
    main()
