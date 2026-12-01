"""Case-insensitive multi-pattern search (Aho-Corasick) used by ground truth and the independent leak scanner."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable, Iterator

import ahocorasick

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".tox", ".venv"}
MAX_BYTES = 3_000_000


def iter_text_files(root: Path) -> Iterator[tuple[str, str]]:
    for p in sorted(root.rglob("*")):
        if not p.is_file() or any(part in SKIP_DIRS for part in p.relative_to(root).parts):
            continue
        if p.stat().st_size > MAX_BYTES:
            continue
        raw = p.read_bytes()
        if b"\x00" in raw[:4096]:
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        yield p.relative_to(root).as_posix(), text


class FormIndex:
    """Finds every occurrence of every (entity_id, form). Matching is case-insensitive."""

    def __init__(self, pairs: Iterable[tuple[str, str]]) -> None:
        self.A = ahocorasick.Automaton()
        table: dict[str, list[tuple[str, str]]] = {}
        for ent_id, form in pairs:
            key = form.lower()
            if len(key) != len(form):  # lowercasing changed length; keep exact
                key = form
            table.setdefault(key, []).append((ent_id, form))
        for key, vals in table.items():
            self.A.add_word(key, (key, vals))
        self.empty = not table
        if not self.empty:
            self.A.make_automaton()

    def find(self, text: str) -> Iterator[tuple[str, str, int, int]]:
        if self.empty:
            return
        low = text.lower()
        if len(low) != len(text):
            low = text
        for end, (key, vals) in self.A.iter(low):
            start = end - len(key) + 1
            for ent_id, form in vals:
                yield ent_id, form, start, end + 1

    def contains_any(self, text: str) -> set[str]:
        return {ent_id for ent_id, _f, _s, _e in self.find(text)}


def history_texts(repo: Path) -> Iterator[tuple[str, str]]:
    """Every text an adversary can read from git: commit idents + messages, and every blob of every commit."""
    import subprocess

    def run(*args: str) -> bytes:
        return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True).stdout

    if not (repo / ".git").exists():
        return
    log = run("log", "--all", "--format=%H%x00%an <%ae>%x00%cn <%ce>%x00%B%x1e").decode("utf-8", "replace")
    for rec in log.split("\x1e"):
        rec = rec.strip("\n")
        if not rec:
            continue
        sha, author, committer, msg = (rec.split("\x00") + ["", "", ""])[:4]
        yield f"git:commit:{sha[:10]}", f"{author}\n{committer}\n{msg}"
    # all reachable blobs (dedup by object id); includes deleted files
    objs = run("rev-list", "--all", "--objects").decode().splitlines()
    seen: set[str] = set()
    blob_ids = []
    for line in objs:
        parts = line.split(" ", 1)
        if len(parts) == 2 and parts[0] not in seen:
            seen.add(parts[0])
            blob_ids.append((parts[0], parts[1]))
    if not blob_ids:
        return
    proc = subprocess.run(["git", "-C", str(repo), "cat-file", "--batch"],
                          input=("\n".join(b for b, _ in blob_ids) + "\n").encode(), capture_output=True, check=True)
    data = proc.stdout
    pos = 0
    for oid, path in blob_ids:
        header_end = data.index(b"\n", pos)
        header = data[pos:header_end].split()
        size = int(header[2]) if len(header) == 3 else 0
        body = data[header_end + 1: header_end + 1 + size]
        pos = header_end + 1 + size + 1
        if len(header) == 3 and header[1] == b"blob" and size <= MAX_BYTES and b"\x00" not in body[:4096]:
            yield f"git:blob:{oid[:10]}:{path}", body.decode("utf-8", "replace")
