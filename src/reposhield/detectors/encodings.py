"""Encoding-aware detection and transformation (method v3).

Sensitive values are often stored *encoded*: base64 in Kubernetes Secrets, percent-encoding in URLs, `\\uXXXX`
escapes in JSON/.properties, RFC 2047 encoded-words in mail headers, hex/base32 in configs, or trivially
obfuscated (ROT13, reversed). A text-level detector never sees them.

Approach (generic, verification-by-detection):
1. Generate candidate tokens per codec with cheap syntactic filters.
2. Decode; keep candidates whose decoded text is printable.
3. **Accept** a decoding only if the decoded text triggers a high-precision detector (validated patterns,
   prefixed key formats, emails, URL credentials) or contains a confidently resolved repository entity
   (the hybrid detector's dictionary). For ROT13/reversed (no syntactic signature) only strong secret
   patterns count, to keep precision.
4. Transformation: decode -> detect inside -> pseudonymize with the shared keyed mapping -> re-encode with the
   same codec. Encoded and plain occurrences of one value therefore map consistently, and the encoded value
   stays valid (a base64 API key still decodes to a well-formed key).
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
from email.header import decode_header
from urllib.parse import quote, unquote

from ..types import Document, Span
from .rules import RuleConfig, RuleDetector

B64_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=_-])")
B64URL_RE = re.compile(r"(?<![A-Za-z0-9_=-])[A-Za-z0-9_-]{20,}={0,2}(?![A-Za-z0-9_=-])")
B32_RE = re.compile(r"(?<![A-Z2-7=])[A-Z2-7]{16,}={0,6}(?![A-Z2-7=])")
HEX_RE = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){8,}(?![0-9A-Fa-f])")
PCT_RE = re.compile(r"[A-Za-z0-9._~+-]*(?:%[0-9A-Fa-f]{2}[A-Za-z0-9._~+-]*)+")
UESC_RE = re.compile(r"(?:[^\"'\n\\]|\\u[0-9A-Fa-f]{4})*\\u[0-9A-Fa-f]{4}(?:[^\"'\n\\]|\\u[0-9A-Fa-f]{4})*")
RFC2047_RE = re.compile(r"=\?[\w-]+\?[BbQq]\?[^?\s]+\?=")
TOKEN_RE = re.compile(r"(?<![\w/+=-])[\w/+=.!#$%*@-]{12,}(?![\w/+=-])")

QUICK_SECRET = re.compile(r"sk_live_|sk_test_|rk_live_|AKIA|ASIA|gh[pousr]_|xox[abprs]-|SG\.|AIza|eyJ|-----BEGIN|://[^/\s]*:")
STRONG = RuleDetector(RuleConfig(patterns=True, key_context=False, entropy=False, internal_hosts=False), "enc")
STRONG_SECRET_SOURCES = ("aws_key_id", "stripe", "github", "slack_token", "slack_webhook", "sendgrid", "google",
                         "jwt", "pem", "url_cred")  # emails excluded: ROT13/reversal preserve email *shape*


def _printable(s: str) -> bool:
    return bool(s) and sum(ch.isprintable() or ch in "\n\t" for ch in s) / len(s) > 0.95


def _dec_b64(t: str) -> str | None:
    try:
        raw = base64.b64decode(t + "=" * (-len(t) % 4), validate=True)
        s = raw.decode("utf-8")
        return s if _printable(s) and len(s) >= 6 else None
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None


def _dec_b64url(t: str) -> str | None:
    try:
        s = base64.urlsafe_b64decode(t + "=" * (-len(t) % 4)).decode("utf-8")
        return s if _printable(s) and len(s) >= 6 else None
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None


def _dec_b32(t: str) -> str | None:
    try:
        s = base64.b32decode(t + "=" * (-len(t) % 8)).decode("utf-8")
        return s if _printable(s) and len(s) >= 6 else None
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None


def _dec_hex(t: str) -> str | None:
    try:
        s = bytes.fromhex(t).decode("utf-8")
        return s if _printable(s) and len(s) >= 6 else None
    except (ValueError, UnicodeDecodeError):
        return None


def _dec_pct(t: str) -> str | None:
    s = unquote(t)
    return s if s != t else None


def _dec_uesc(t: str) -> str | None:
    s = re.sub(r"\\u([0-9A-Fa-f]{4})", lambda m: chr(int(m.group(1), 16)), t)
    return s if s != t else None


def _dec_rfc2047(t: str) -> str | None:
    try:
        parts = decode_header(t)
        return "".join(p.decode(c or "utf-8") if isinstance(p, bytes) else p for p, c in parts)
    except (UnicodeDecodeError, LookupError, ValueError):
        return None


def _dec_rot13(t: str) -> str | None:
    return codecs.decode(t, "rot13")


def _dec_rev(t: str) -> str | None:
    return t[::-1]


HTMLENT_RE = re.compile(r"(?:&#(?:\d{2,4}|x[0-9A-Fa-f]{2,4});){6,}")
JSONSLASH_RE = re.compile(r"https?:\\/\\/[^\s\"'<>]+")
INTLIST_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\s*,\s*){7,}\d{1,3}(?![\w.])")


def _dec_htmlent(t: str) -> str | None:
    s = re.sub(r"&#(x[0-9A-Fa-f]+|\d+);", lambda m: chr(int(m.group(1)[1:], 16) if m.group(1)[0] == "x" else int(m.group(1))), t)
    return s if s != t and _printable(s) else None


def _dec_jsonslash(t: str) -> str | None:
    return t.replace("\\/", "/")


def _dec_intlist(t: str) -> str | None:
    nums = [int(x) for x in re.findall(r"\d+", t)]
    if not all(32 <= n < 127 for n in nums):
        return None
    s = "".join(map(chr, nums))
    return s if _printable(s) and len(s) >= 8 else None


def _enc(codec: str, s: str, original: str) -> str:
    if codec == "htmlent":
        hexy = "&#x" in original
        return "".join(f"&#x{ord(c):x};" if hexy else f"&#{ord(c)};" for c in s)
    if codec == "jsonslash":
        return s.replace("/", "\\/")
    if codec == "intlist":
        sep = re.search(r"\d(\s*,\s*)\d", original).group(1)
        return sep.join(str(ord(c)) for c in s)
    if codec == "b64":
        out = base64.b64encode(s.encode()).decode()
        return out if original.endswith("=") else out.rstrip("=")
    if codec == "b64url":
        out = base64.urlsafe_b64encode(s.encode()).decode()
        return out if original.endswith("=") else out.rstrip("=")
    if codec == "b32":
        out = base64.b32encode(s.encode()).decode()
        return out if original.endswith("=") else out.rstrip("=")
    if codec == "hex":
        out = s.encode().hex()
        return out.upper() if original.isupper() else out
    if codec == "pct":
        return quote(s, safe="._~+-")
    if codec == "uesc":
        return "".join(ch if ord(ch) < 128 else f"\\u{ord(ch):04x}" for ch in s)
    if codec == "rfc2047":
        m = re.match(r"=\?([\w-]+)\?([BbQq])\?", original)
        charset, kind = (m.group(1), m.group(2).upper()) if m else ("utf-8", "B")
        if kind == "B":
            return f"=?{charset}?B?{base64.b64encode(s.encode(charset, 'replace')).decode()}?="
        q = "".join(c if c.isalnum() and ord(c) < 128 else ("_" if c == " " else "".join(f"={b:02X}" for b in c.encode(charset, "replace"))) for c in s)
        return f"=?{charset}?Q?{q}?="
    if codec == "rot13":
        return codecs.encode(s, "rot13")
    if codec == "rev":
        return s[::-1]
    raise ValueError(codec)


CODECS = [  # (name, candidate regex, decoder, needs_strong_secret)
    ("rfc2047", RFC2047_RE, _dec_rfc2047, False),
    ("uesc", UESC_RE, _dec_uesc, False),
    ("pct", PCT_RE, _dec_pct, False),
    ("b64", B64_RE, _dec_b64, False),
    ("b64url", B64URL_RE, _dec_b64url, False),
    ("b32", B32_RE, _dec_b32, False),
    ("hex", HEX_RE, _dec_hex, False),
    ("rot13", TOKEN_RE, _dec_rot13, True),
    ("rev", TOKEN_RE, _dec_rev, True),
]
EXTRA_CODECS = [  # v4 (generalize): further generic encodings
    ("htmlent", HTMLENT_RE, _dec_htmlent, False),
    ("jsonslash", JSONSLASH_RE, _dec_jsonslash, False),
    ("intlist", INTLIST_RE, _dec_intlist, False),
]


class EncodingDetector:
    """Finds encoded/obfuscated values whose decoding contains sensitive content."""

    def __init__(self, dictionary: dict[str, str] | None = None, extra_codecs: bool = False) -> None:
        self.dictionary = {k.lower(): v for k, v in (dictionary or {}).items() if len(k) >= 5}
        self.codecs = EXTRA_CODECS + CODECS if extra_codecs else CODECS

    def inner_spans(self, text: str, strong_only: bool = False) -> list[Span]:
        doc = Document(path="<decoded>", text=text, kind="text", role="other")
        found = [s for s in STRONG.detect([doc])
                 if not strong_only or s.source.split(":")[-1] in STRONG_SECRET_SOURCES]
        if not strong_only:
            low = text.lower()
            for k, lab in self.dictionary.items():
                i = low.find(k)
                while i >= 0:
                    found.append(Span("<decoded>", i, i + len(k), lab, 0.8, "enc:dict", text[i:i + len(k)]))
                    i = low.find(k, i + 1)
        return found

    def detect(self, docs: list[Document]) -> list[Span]:
        out: list[Span] = []
        for d in docs:
            taken: list[tuple[int, int]] = []
            for name, rx, dec, strong in self.codecs:
                for m in rx.finditer(d.text):
                    s, e = m.start(), m.end()
                    if any(s < b and a < e for a, b in taken):
                        continue
                    tok = m.group(0)
                    decoded = dec(tok)
                    if not decoded or decoded == tok:
                        continue
                    if strong and not QUICK_SECRET.search(decoded):
                        continue  # cheap prefilter for signature-less obfuscations
                    if strong and self.inner_spans(tok, strong_only=True):
                        continue  # the token already matches as-is: not an obfuscated value
                    inner = self.inner_spans(decoded, strong_only=strong)
                    if not inner:
                        continue
                    taken.append((s, e))
                    out.append(Span(d.path, s, e, "ENCODED", 0.9, f"encoded:{name}", tok))
        return out


def transform_encoded(value: str, codec: str, transformer, detector: EncodingDetector) -> str:
    """decode -> pseudonymize inner sensitive spans with the shared mapping -> re-encode (same codec)."""
    dec = dict((n, d) for n, _rx, d, _s in CODECS + EXTRA_CODECS)[codec]
    decoded = dec(value)
    if decoded is None:
        return transformer._p_secret(value)
    inner = sorted(detector.inner_spans(decoded, strong_only=codec in ("rot13", "rev")), key=lambda s: (s.start, -(s.end - s.start)))
    pieces, pos = [], 0
    for sp in inner:
        if sp.start < pos:
            continue
        pieces.append(decoded[pos:sp.start])
        pieces.append(transformer.replace(sp.label, decoded[sp.start:sp.end]))
        pos = sp.end
    pieces.append(decoded[pos:])
    return _enc(codec, "".join(pieces), value)
