"""Repository ingestion, artifact classification and structure-aware segmentation."""

from __future__ import annotations

import csv
import io
import re
import tokenize
from pathlib import Path

from .types import Document, Segment

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".tox", ".venv", ".mypy_cache"}
MAX_BYTES = 3_000_000

EXT_KIND = {
    ".py": "python", ".json": "json", ".yaml": "yaml", ".yml": "yaml", ".toml": "toml", ".ini": "ini",
    ".cfg": "ini", ".env": "env", ".csv": "csv", ".tsv": "csv", ".sql": "sql", ".md": "markdown", ".rst": "markdown",
    ".txt": "text", ".sh": "shell", ".bash": "shell", ".js": "js", ".ts": "js", ".xml": "xml", ".html": "xml",
    ".ipynb": "notebook", ".jsonl": "jsonl", ".log": "text",
}


def classify(rel: str) -> tuple[str, str]:
    p = Path(rel)
    name = p.name.lower()
    kind = EXT_KIND.get(p.suffix.lower(), "text")
    if name.endswith(".env") or name.startswith(".env") or name.endswith("credentials.env"):
        kind = "env"
    parts = [x.lower() for x in p.parts]
    if "tests" in parts or name.startswith("test_"):
        role = "test"
    elif "fixtures" in parts:
        role = "fixture"
    elif kind in {"env", "yaml", "toml", "ini"} or "deploy" in parts or "config" in name or "settings" in name:
        role = "config"
    elif "data" in parts or kind in {"csv", "sql", "jsonl"}:
        role = "data"
    elif kind == "markdown" or "docs" in parts:
        role = "docs"
    elif ".github" in parts or "ci" in parts:
        role = "ci"
    else:
        role = "source"
    return kind, role


def load_repo(root: Path) -> list[Document]:
    docs = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts):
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
        kind, role = classify(rel.as_posix())
        docs.append(Document(path=rel.as_posix(), text=text, kind=kind, role=role))
    return docs


# --------------------------------------------------------------------------------------------- segmentation

KV_RE = re.compile(
    r"""(?P<key>["']?[A-Za-z_][\w.\-]*["']?)\s*(?::|=|=>)\s*(?P<q>["']?)(?P<val>[^"'\n#;,]{1,400}?|[^"'\n]{1,400}?)(?P=q)\s*(?:[,;#}\]]|$)""",
    re.MULTILINE,
)


def _line_offsets(text: str) -> list[int]:
    offs = [0]
    for i, ch in enumerate(text):
        if ch == "\n":
            offs.append(i + 1)
    return offs


def python_segments(doc: Document) -> list[Segment]:
    segs: list[Segment] = []
    offs = _line_offsets(doc.text)
    try:
        toks = list(tokenize.generate_tokens(io.StringIO(doc.text).readline))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return [Segment(doc, 0, len(doc.text), "text")]
    prev_sig: list[tokenize.TokenInfo] = []
    for tok in toks:
        if tok.type in (tokenize.STRING, tokenize.COMMENT) or (
                hasattr(tokenize, "FSTRING_MIDDLE") and tok.type == tokenize.FSTRING_MIDDLE):
            s = offs[tok.start[0] - 1] + tok.start[1]
            e = offs[tok.end[0] - 1] + tok.end[1]
            key = ""
            # context: NAME = "...", "key": "...", key="..."
            if len(prev_sig) >= 2 and prev_sig[-1].string in ("=", ":") and prev_sig[-2].type in (tokenize.NAME, tokenize.STRING):
                key = prev_sig[-2].string.strip("\"'")
            elif len(prev_sig) >= 1 and prev_sig[-1].type == tokenize.STRING and prev_sig[-1].string[0] in "\"'":
                key = "__concat__"
            kind = "comment" if tok.type == tokenize.COMMENT else "string"
            segs.append(Segment(doc, s, e, kind, key=key))
        if tok.type not in (tokenize.NL, tokenize.NEWLINE, tokenize.COMMENT, tokenize.INDENT, tokenize.DEDENT):
            prev_sig.append(tok)
            prev_sig = prev_sig[-4:]
    return segs


def csv_segments(doc: Document) -> list[Segment]:
    text = doc.text
    first = text.split("\n", 1)[0]
    delim = ";" if first.count(";") > first.count(",") else ("\t" if "\t" in first else ",")
    segs: list[Segment] = []
    offs = _line_offsets(text)
    try:
        rows = list(csv.reader(io.StringIO(text), delimiter=delim))
    except csv.Error:
        return [Segment(doc, 0, len(text), "text")]
    if not rows:
        return segs
    header = rows[0]
    # locate cells by scanning each physical line (sufficient for the unquoted / simply quoted exports we target)
    for li, line_start in enumerate(offs[1:], start=1):
        line_end = text.find("\n", line_start)
        line_end = len(text) if line_end == -1 else line_end
        pos = line_start
        col = 0
        line = text[line_start:line_end]
        for cell in next(csv.reader([line], delimiter=delim), []):
            idx = text.find(cell, pos, line_end + 1) if cell else -1
            if idx >= 0:
                segs.append(Segment(doc, idx, idx + len(cell), "cell", key=header[col] if col < len(header) else ""))
                pos = idx + len(cell)
            col += 1
    return segs


def kv_segments(doc: Document) -> list[Segment]:
    segs = []
    for m in KV_RE.finditer(doc.text):
        val = m.group("val").strip()
        if not val:
            continue
        if doc.kind in ("python", "js") and not m.group("q"):
            continue  # unquoted values in code are expressions, not literals
        s = m.start("val") + (len(m.group("val")) - len(m.group("val").lstrip()))
        segs.append(Segment(doc, s, s + len(val), "value", key=m.group("key").strip("\"'")))
    return segs


CREATE_RE = re.compile(r"CREATE TABLE\s+[\w.\"]+\s*\((?P<body>[^;]+?)\)\s*;", re.I | re.S)
INSERT_RE = re.compile(r"INSERT INTO\s+[\w.\"]+\s*(?:\((?P<cols>[^)]*)\))?\s*VALUES\s*\((?P<vals>.*?)\)\s*;", re.I | re.S)
SQL_VAL_RE = re.compile(r"'((?:[^']|'')*)'|(-?[\d.]+)|NULL", re.I)


def sql_segments(doc: Document) -> list[Segment]:
    """Map INSERT values to column names (from the INSERT column list or the CREATE TABLE statement)."""
    segs: list[Segment] = []
    table_cols: list[str] = []
    m = CREATE_RE.search(doc.text)
    if m:
        table_cols = [c.strip().split()[0].strip('"') for c in m.group("body").split(",") if c.strip()]
    for im in INSERT_RE.finditer(doc.text):
        cols = [c.strip().strip('"') for c in im.group("cols").split(",")] if im.group("cols") else table_cols
        base = im.start("vals")
        for i, vm in enumerate(SQL_VAL_RE.finditer(im.group("vals"))):
            if vm.group(1) is not None:
                s, e = base + vm.start(1), base + vm.end(1)
            else:
                s, e = base + vm.start(), base + vm.end()
            segs.append(Segment(doc, s, e, "cell", key=cols[i] if i < len(cols) else ""))
    return segs


def segments(doc: Document) -> list[Segment]:
    """Structure-aware detection units. A whole-text 'line' pass is always added for free text."""
    out: list[Segment] = []
    if doc.kind == "python":
        out += python_segments(doc)
    elif doc.kind == "csv":
        out += csv_segments(doc)
    elif doc.kind == "sql":
        out += sql_segments(doc)
    if doc.kind in {"json", "yaml", "toml", "ini", "env", "jsonl", "notebook", "shell", "js", "python", "sql", "xml"}:
        out += kv_segments(doc)
    out.append(Segment(doc, 0, len(doc.text), "text"))
    return out
