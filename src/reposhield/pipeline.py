"""End-to-end sanitization: ingest -> detect -> transform -> history policy -> privacy-safe report."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

import ahocorasick

from .artifacts import SKIP_DIRS, classify, load_repo
from .detectors.hybrid import resolve_overlaps
from .detectors.rules import RuleDetector
from .transform.engine import Transformer
from .types import Document, Span

HISTORY_POLICIES = ("none", "keep", "squash", "rewrite")
NEUTRAL_AUTHOR = {"GIT_AUTHOR_NAME": "RepoShield", "GIT_AUTHOR_EMAIL": "sanitizer@reposhield.invalid",
                  "GIT_COMMITTER_NAME": "RepoShield", "GIT_COMMITTER_EMAIL": "sanitizer@reposhield.invalid"}


@dataclass
class RunResult:
    out_dir: Path
    seconds: float
    n_spans: int
    n_changed_files: int
    report: dict
    spans: list[Span]
    transformer: Transformer


def _git(repo: Path, *args: str, env: dict | None = None, input_: bytes | None = None) -> bytes:
    e = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null")
    e.update(env or {})
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=e, input=input_).stdout


def copy_tree(src: Path, dst: Path) -> None:
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"), symlinks=True)


class MappingReplacer:
    """Re-applies every (original surface -> replacement) decided on the HEAD tree to other texts (history)."""

    def __init__(self, docs: list[Document], transformer: Transformer) -> None:
        by_path = {d.path: d for d in docs}
        pairs: dict[str, str] = {}
        for path, s, e, _lab, rep in transformer.records:
            orig = by_path[path].text[s:e]
            if len(orig) >= 4:
                pairs[orig] = rep
        self.pairs = pairs
        self.A = ahocorasick.Automaton()
        for k, v in pairs.items():
            self.A.add_word(k, (k, v))
        if pairs:
            self.A.make_automaton()

    def __call__(self, text: str) -> str:
        if not self.pairs:
            return text
        hits = []
        for end, (k, v) in self.A.iter(text):
            hits.append((end - len(k) + 1, end + 1, v))
        hits.sort(key=lambda h: (h[0], -(h[1] - h[0])))
        out, pos = [], 0
        for s, e, v in hits:
            if s < pos:
                continue
            out.append(text[pos:s])
            out.append(v)
            pos = e
        out.append(text[pos:])
        return "".join(out)


def sanitize_text(text: str, path: str, replacer: MappingReplacer, transformer: Transformer) -> str:
    """Sanitize a text never seen at HEAD: known mappings first, then rule detection on the remainder."""
    text = replacer(text)
    kind, role = classify(path)
    doc = Document(path=path, text=text, kind=kind, role=role)
    spans = resolve_overlaps(RuleDetector(name="history").detect([doc]))
    new = transformer.apply([doc], spans).get(path)
    return new if new is not None else text


def rewrite_history(src: Path, dst: Path, docs: list[Document], transformer: Transformer,
                    head_files: dict[str, str]) -> None:
    replacer = MappingReplacer(docs, transformer)
    commits = _git(src, "rev-list", "--reverse", "--topo-order", "HEAD").decode().split()
    _git(dst, "init", "-q", "-b", "main")
    blob_cache: dict[str, str] = {}
    head_by_text = {d.text: head_files.get(d.path, d.text) for d in docs}
    for c in commits:
        meta = _git(src, "show", "-s", "--format=%an%x00%ae%x00%aI%x00%cI%x00%B", c).decode()
        an, ae, ad, cd, msg = meta.split("\x00", 4)
        ident = sanitize_text(f"{an} <{ae}>", "COMMIT_EDITMSG", replacer, transformer)
        new_an, _, rest = ident.partition(" <")
        new_ae = rest.rstrip(">") if rest else "sanitized@reposhield.invalid"
        new_msg = sanitize_text(msg, "COMMIT_EDITMSG", replacer, transformer)
        # materialize tree
        for p in dst.iterdir():
            if p.name != ".git":
                shutil.rmtree(p) if p.is_dir() and not p.is_symlink() else p.unlink()
        entries = _git(src, "ls-tree", "-r", c).decode().splitlines()
        oids = [line.split()[2] for line in entries]
        paths = [line.split("\t", 1)[1] for line in entries]
        data = _git(src, "cat-file", "--batch", input_=("\n".join(oids) + "\n").encode())
        pos = 0
        for oid, path in zip(oids, paths):
            hdr_end = data.index(b"\n", pos)
            size = int(data[pos:hdr_end].split()[2])
            body = data[hdr_end + 1: hdr_end + 1 + size]
            pos = hdr_end + 1 + size + 1
            target = dst / path
            target.parent.mkdir(parents=True, exist_ok=True)
            if b"\x00" in body[:4096]:
                target.write_bytes(body)
                continue
            text = body.decode("utf-8", "replace")
            if oid not in blob_cache:
                blob_cache[oid] = head_by_text[text] if text in head_by_text else sanitize_text(text, path, replacer, transformer)
            target.write_text(blob_cache[oid], encoding="utf-8")
        env = {"GIT_AUTHOR_NAME": new_an, "GIT_AUTHOR_EMAIL": new_ae, "GIT_COMMITTER_NAME": new_an,
               "GIT_COMMITTER_EMAIL": new_ae, "GIT_AUTHOR_DATE": ad, "GIT_COMMITTER_DATE": cd}
        _git(dst, "add", "-A")
        _git(dst, "commit", "-q", "--no-verify", "--allow-empty", "-m", new_msg or "sanitized", env=env)


def scope_to_changes(docs: list[Document], spans: list[Span], public_base: Path) -> list[Span]:
    """Upstream-aware scoping: drop spans on lines that are byte-identical to the same file in a known public
    upstream (e.g. the open-source project a private repo forked). Such content is already public; rewriting it
    only causes collateral breakage. Lines that differ from upstream (private edits) are still sanitized."""
    by_path = {d.path: d for d in docs}
    base_lines: dict[str, set[str]] = {}
    out = []
    for s in spans:
        d = by_path.get(s.file)
        bp = public_base / s.file
        if d is None or not bp.is_file():
            out.append(s)
            continue
        if s.file not in base_lines:
            try:
                base_lines[s.file] = set(bp.read_text(encoding="utf-8").splitlines())
            except (UnicodeDecodeError, OSError):
                base_lines[s.file] = set()
        ls = d.text.rfind("\n", 0, s.start) + 1
        le = d.text.find("\n", s.end)
        line = d.text[ls: le if le != -1 else len(d.text)]
        if line not in base_lines[s.file]:
            out.append(s)
    return out


def sanitize(repo_in: Path, repo_out: Path, detector, transformer: Transformer, history: str = "rewrite",
             docs: list[Document] | None = None, spans: list[Span] | None = None,
             public_base: Path | None = None) -> RunResult:
    assert history in HISTORY_POLICIES
    t0 = time.time()
    docs = docs if docs is not None else load_repo(repo_in)
    if spans is None:
        spans = detector.detect(docs)
    if public_base is not None:
        spans = scope_to_changes(docs, spans, public_base)
    t_det = time.time() - t0
    if getattr(transformer, "encoding_detector", None) is None:
        transformer.encoding_detector = getattr(detector, "encoding_detector", None)
    changed = transformer.apply(docs, spans)
    copy_tree(repo_in, repo_out)
    for path, text in changed.items():
        (repo_out / path).write_text(text, encoding="utf-8")
    if history == "keep":
        shutil.copytree(repo_in / ".git", repo_out / ".git")
    elif history == "squash":
        _git(repo_out, "init", "-q", "-b", "main")
        _git(repo_out, "add", "-A")
        _git(repo_out, "commit", "-q", "--no-verify", "-m", "Sanitized snapshot (RepoShield)",
             env={**NEUTRAL_AUTHOR, "GIT_AUTHOR_DATE": "2026-11-30T00:00:00Z", "GIT_COMMITTER_DATE": "2026-11-30T00:00:00Z"})
    elif history == "rewrite":
        tmp = repo_out.with_name(repo_out.name + ".hist")
        if tmp.exists():
            shutil.rmtree(tmp)
        tmp.mkdir(parents=True)
        rewrite_history(repo_in, tmp, docs, transformer, changed)
        # the rewritten HEAD tree must equal the sanitized working tree
        shutil.move(str(tmp / ".git"), str(repo_out / ".git"))
        shutil.rmtree(tmp)
    seconds = time.time() - t0
    report = {
        "policy": transformer.policy, "history": history, "files_scanned": len(docs), "files_changed": len(changed),
        "replacements_by_label": transformer.stats.replaced, "distinct_values_by_label": transformer.stats.distinct,
        "detection_seconds": round(t_det, 2), "total_seconds": round(seconds, 2),
        "note": "Counts only. No original values, replacements or mappings are recorded.",
    }
    (repo_out / "REPOSHIELD_REPORT.json").write_text(json.dumps(report, indent=1))
    return RunResult(repo_out, seconds, len(spans), len(changed), report, spans, transformer)
