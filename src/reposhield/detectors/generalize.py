"""Method v4, approach A: format-agnostic generalization of the rule layer.

The v1-v3 rule layer knew *where* to look only in formats with a dedicated segmenter (Python tokens, CSV, SQL,
quoted key/values). Unfamiliar artifacts (crontabs, Dockerfiles, HAR captures, k8s env lists, OpenAPI examples,
EU-locale exports, plain-text letters) hide the same key/value structure in other syntaxes. This module adds
generic, format-independent views and feeds them to the SAME key-context rules (no new value-specific rules):

1. Key/value traversal for any non-code text:
   - line-level assignments: ``KEY=VALUE``, ``export KEY=VALUE``, ``ENV KEY=VALUE``, ``KEY: VALUE`` (unquoted);
   - inline pairs ``k=v`` inside URLs, cookies, connection strings and header values;
   - name/value pair objects (``name: X`` followed within 3 lines by ``value:``/``example:``/``default:``),
     the generic shape of k8s env lists, HAR headers/cookies and OpenAPI parameters.
   Keys are normalized (session/cookie/signing/salt/passphrase/webhook/dsn count as credential keys).
2. Normalized validators: IBANs in any letter case without spaces; uppercase street-address lines.
3. Person names in name-keyed fields with generalized shapes (hyphenated parts, "LAST, First").
4. Secret fragments: string literals that start with a known credential prefix even when split/truncated.
Encoded forms (HTML numeric entities, JSON-escaped slashes, integer byte arrays) are handled by extra codecs in
encodings.py (EncodingDetector(extra_codecs=True)).
"""

from __future__ import annotations

import re

from ..artifacts import segments
from ..types import Document, Segment, Span
from .rules import NAME_KEY_RE, STREET_RE, RuleConfig, RuleDetector, iban_ok, looks_like_person

EXTRA_SECRET_KEY = re.compile(r"session|cookie|sid$|signing|salt|passphrase|webhook|dsn|_hex$|_b64$|key_?data", re.I)
LINE_KV_RE = re.compile(
    r"^[ \t]*(?:export[ \t]+|ENV[ \t]+|ARG[ \t]+|set[ \t]+|-[ \t]+)?(?P<key>[A-Za-z_][\w.\-]*)[ \t]*(?:=|:)[ \t]*"
    r"(?P<val>[^\s\"'#{\[][^\s#;\"']*)[ \t]*\\?[ \t]*(?:#.*)?$", re.M)
INLINE_KV_RE = re.compile(r"(?<![\w.\-])(?P<key>[A-Za-z_][\w.\-]{1,40})=(?P<val>[^\s\"'&;,<>\\]{4,400})")
PAIR_RE = re.compile(
    r"[\"']?name[\"']?[ \t]*:[ \t]*[\"']?(?P<key>[\w.\-]{1,60})[\"']?[ \t]*(?:,[ \t]*\n?|\n)"
    r"(?:[^\n]*\n){0,3}?[^\n]*?[\"']?(?:value|example|default)[\"']?[ \t]*:[ \t]*[\"']?(?P<val>[^\"'\n]{1,400}?)[\"']?[ \t]*(?:,|\n|\}|$)")
IBAN_ANYCASE_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]{2}\d{2}[A-Za-z0-9]{11,30}(?![A-Za-z0-9])")
SECRET_PREFIX_RE = re.compile(r"(?<![\w-])(?:sk_live_|rk_live_|sk_test_|xox[abprs]-|gh[pousr]_|AKIA|ASIA|SG\.|AIza)[A-Za-z0-9_\-]{4,}")
UPPER_LINE_RE = re.compile(r"^[ \t]*[0-9A-Z][0-9A-Z ,.'\-]{6,}$", re.M)


def _key_alias(key: str) -> str:
    """Map credential-like keys the base vocabulary misses onto it (so the unchanged rule applies)."""
    return key + "_token" if EXTRA_SECRET_KEY.search(key) else key


def _kv_segments(doc: Document) -> list[Segment]:
    segs: list[Segment] = []
    if doc.kind not in ("python", "js"):  # code has its own tokenizer-based segmentation
        for m in LINE_KV_RE.finditer(doc.text):
            segs.append(Segment(doc, m.start("val"), m.end("val"), "value", key=_key_alias(m.group("key"))))
    for m in INLINE_KV_RE.finditer(doc.text):
        segs.append(Segment(doc, m.start("val"), m.end("val"), "value", key=_key_alias(m.group("key"))))
    for m in PAIR_RE.finditer(doc.text):
        key = m.group("key").strip().replace(" ", "_").replace("-", "_")
        val = m.group("val")
        s = m.start("val") + (len(val) - len(val.lstrip()))
        e = m.end("val") - (len(val) - len(val.rstrip()))
        if e > s:
            segs.append(Segment(doc, s, e, "value", key=_key_alias(key)))
            # a pair value may itself hold inline pairs (Cookie: "sid=...; consent=1")
            for im in INLINE_KV_RE.finditer(doc.text, s, e):
                segs.append(Segment(doc, im.start("val"), min(im.end("val"), e), "value", key=_key_alias(im.group("key"))))
    return segs


LIT = r"\"([^\"\n]{1,200})\"|'([^'\n]{1,200})'"
LIT_CHAIN_RE = re.compile(r"(?:(?:" + LIT + r")[ \t]*(?:\+|\\)?[ \t]*\n?[ \t]*){2,8}")
LIT_RE = re.compile(LIT)
ASSIGN_LIT_RE = re.compile(r"(?:\b(?:val|var|let|const|static|final|private|public|String|str)\s+)*\b(?P<id>[A-Za-z_]\w*)\s*(?::\s*\w+\s*)?=\s*(?:" + LIT + ")")
IDENT_CHAIN_RE = re.compile(r"\b[A-Za-z_]\w*(?:\s*\+\s*[A-Za-z_]\w*){1,7}\b")


def _strong(text: str) -> bool:
    from .rules import SECRET_PATTERNS
    return any(rx.search(text) for _n, rx in SECRET_PATTERNS) or bool(SECRET_PREFIX_RE.match(text) and len(text) >= 20)


def reassembled_secret_spans(doc: Document) -> list[Span]:
    """String reassembly: a credential split into literal chains ("a" "b", "a" + "b") or into constants that are
    concatenated by name (A + B + C) is joined; if the joined string is a strong credential, every piece is a SECRET."""
    out: list[Span] = []
    t = doc.text
    for m in LIT_CHAIN_RE.finditer(t):
        pieces = [(lm.start(1) if lm.group(1) is not None else lm.start(2), lm.group(1) if lm.group(1) is not None else lm.group(2))
                  for lm in LIT_RE.finditer(m.group(0))]
        if len(pieces) >= 2 and _strong("".join(p for _, p in pieces)):
            for off, p in pieces:
                if len(p) >= 4:
                    out.append(Span(doc.path, m.start() + off, m.start() + off + len(p), "SECRET", 0.9, "gen:reassembled", p))
    lits = {}
    for am in ASSIGN_LIT_RE.finditer(t):
        val, start = (am.group(2), am.start(2)) if am.group(2) is not None else (am.group(3), am.start(3))
        if val is not None:
            lits.setdefault(am.group("id"), (start, val))
    for cm in IDENT_CHAIN_RE.finditer(t):
        ids = [x.strip() for x in cm.group(0).split("+")]
        if len(ids) >= 2 and all(i in lits for i in ids) and _strong("".join(lits[i][1] for i in ids)):
            for i in ids:
                s, v = lits[i]
                out.append(Span(doc.path, s, s + len(v), "SECRET", 0.9, "gen:reassembled", v))
    return out


def generalized_spans(docs: list[Document], rule_cfg: RuleConfig | None = None) -> list[Span]:
    rd = RuleDetector(rule_cfg or RuleConfig(), "gen")
    out: list[Span] = []
    for doc in docs:
        t = doc.text
        # 1. structural key/value traversal through the unchanged key-context rules
        for seg in _kv_segments(doc):
            out.extend(rd._context(doc, seg))
        # 3. generalized person shapes in name-keyed fields of every segmenter (CSV headers, KV, SQL columns)
        for seg in segments(doc) + _kv_segments(doc):
            if seg.key and NAME_KEY_RE.search(seg.key.strip("\"'")) or (seg.key and re.search(r"(^|_)(name|holder|customer)$", seg.key, re.I)):
                v = seg.text.strip().strip("\"'")
                if v and looks_like_person(v, True) and not looks_like_person(v):
                    s = seg.start + seg.text.find(v)
                    out.append(Span(doc.path, s, s + len(v), "PERSON", 0.75, "gen:key_name", v))
        # 2. normalized validators
        for m in IBAN_ANYCASE_RE.finditer(t):
            v = m.group(0)
            if v != v.upper() and iban_ok(v.upper()):
                out.append(Span(doc.path, m.start(), m.end(), "IBAN", 0.95, "gen:iban_anycase", v))
        for m in UPPER_LINE_RE.finditer(t):
            line = m.group(0)
            titled = line.title()
            if len(titled) == len(line):
                for sm in STREET_RE.finditer(titled):
                    out.append(Span(doc.path, m.start() + sm.start(), m.start() + sm.end(), "STREET_ADDRESS", 0.8,
                                    "gen:street_upper", line[sm.start():sm.end()]))
        out.extend(reassembled_secret_spans(doc))
        # 4. credential fragments with a known prefix (split or truncated literals)
        for m in SECRET_PREFIX_RE.finditer(t):
            v = m.group(0)
            if len(v) >= 12 and "EXAMPLE" not in v and not re.search(r"X{6,}", v):
                out.append(Span(doc.path, m.start(), m.end(), "SECRET", 0.85, "gen:secret_prefix", v))
    return out
