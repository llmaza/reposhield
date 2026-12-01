"""Deterministic detection: patterns + validators (B1), plus optional structural-context and entropy rules.

Design constraint (see RESEARCH_LOG): rules are derived from the dev split and general domain knowledge;
no rule targets a held-out family-B format specifically.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

import phonenumbers

from ..artifacts import segments
from ..types import Document, Segment, Span

# Publicly documented placeholders / test values that must never be treated as sensitive.
PUBLIC_TEST_CARDS = {"4111111111111111", "4242424242424242", "5555555555554444", "4000056655665556",
                     "378282246310005", "6011111111111117"}
RESERVED_EMAIL_DOMAINS = re.compile(r"(^|\.)(example\.(com|org|net)|example|test|invalid|localhost)$", re.I)
PLACEHOLDER_RE = re.compile(r"^(x+|\*+|changeme|change-me|password|secret|dummy|placeholder|todo|none|null|<[^>]+>|\$\{[^}]+\}|\{\{[^}]+\}\})$", re.I)


def luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def iban_ok(iban: str) -> bool:
    s = iban.replace(" ", "").upper()
    if not (15 <= len(s) <= 34):
        return False
    try:
        return int("".join(str(int(c, 36)) for c in s[4:] + s[:4])) % 97 == 1
    except ValueError:
        return False


def shannon(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values())


def is_hex_digest(s: str) -> bool:
    return bool(re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128}", s))


def is_uuid(s: str) -> bool:
    return bool(re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", s, re.I))


EMAIL_RE = re.compile(r"(?<![\w.%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![\w-])")
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?\b")
CARD_RE = re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])")
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
POSTCODE_RE = re.compile(r"\b(?:[A-Z]{1,2}\d[A-Z\d]?) ?\d[ABD-HJLNP-UW-Z]{2}\b")
STREET_RE = re.compile(r"\b\d{1,4} (?:[A-Z][a-z]+ ){1,2}(?:Road|Lane|Street|Avenue|Crescent|Terrace|Close|Gardens|Way|Drive|Place|Grove|Row|Mews)\b")
URL_CRED_RE = re.compile(r"\b[a-z][a-z0-9+.-]*://(?P<user>[^:\s/@'\"]+):(?P<pw>[^@\s/'\"]+)@")
HOST_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:internal|local|corp|lan|intranet)\b", re.I)
URL_RE = re.compile(r"https?://[^\s'\"<>)\]]+")
NAME_EMAIL_RE = re.compile(r"(?P<name>[A-Z][\w'\-]+(?: [A-Z][\w'\-]+){1,2}) <[^>@\s]+@[^>\s]+>")

SECRET_PATTERNS = [
    ("aws_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("stripe", re.compile(r"\b[rs]k_(?:live|test)_[0-9A-Za-z]{16,}\b")),
    ("github", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("slack_webhook", re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+")),
    ("sendgrid", re.compile(r"\bSG\.[\w-]{16,}\.[\w-]{16,}\b")),
    ("google", re.compile(r"\bAIza[\w-]{35}\b")),
    ("jwt", re.compile(r"\beyJ[\w-]{8,}\.[\w-]{2,}\.[\w-]{16,}\b")),
    ("pem", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----")),
]
SECRET_KEY_RE = re.compile(r"(pass(word|wd)?|pwd|secret|token|api[_-]?key|apikey|private[_-]?key|credential|auth|bearer|access[_-]?key)", re.I)
NAME_KEY_RE = re.compile(r"^(name|full_?name|holder|contact|assignee|reviewer|owner|maintainer|author|primary|secondary)$", re.I)
EMAIL_KEY_RE = re.compile(r"email|e-mail|mail", re.I)
DOB_KEY_RE = re.compile(r"dob|birth", re.I)
CUSTOMER_KEY_RE = re.compile(r"customer_?id|account_?(id|no|number)|client_?id", re.I)
ORG_KEY_RE = re.compile(r"^(org|organi[sz]ation|company|employer)$", re.I)
TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_\-.!#$%*]{16,}")


def looks_like_person(v: str, generalized: bool = False) -> bool:
    """2-3 tokens, each an uppercase letter followed by lowercase letters (Unicode-aware).

    generalized (v4): each hyphen/apostrophe part is checked separately ("Hans-Werner", "O'Neill"), and the
    inverted forms "Last, First" / "LAST, First" are accepted."""
    if generalized and v.count(",") == 1:
        last, first = (x.strip() for x in v.split(","))
        if " " not in last and last.replace("-", "").isalpha() and len(last) >= 2 and last[0].isupper():
            return looks_like_person(f"{first} {last.capitalize() if last.isupper() else last}", True)
        return False
    toks = v.split(" ")
    if not 2 <= len(toks) <= 3:
        return False
    for t in toks:
        parts = re.split(r"[-']", t) if generalized else [t.replace("-", "").replace("'", "")]
        for core in parts:
            if len(core) < 2 or not core.isalpha() or not core[0].isupper() or not core[1:].islower():
                return False
    return True


IDENT_CALL_RE = re.compile(r"^[A-Za-z_][\w]*(\.[A-Za-z_]\w*)*\(?$")
FIRST_KEY_RE = re.compile(r"^(first_?name|given_?name|forename)$", re.I)
LAST_KEY_RE = re.compile(r"^(last_?name|surname|family_?name)$", re.I)
PROJECT_KEY_RE = re.compile(r"^(project|project_?code|programme|initiative)$", re.I)


@dataclass
class RuleConfig:
    patterns: bool = True        # regex + validators (B1)
    key_context: bool = True     # structure-aware key/column context
    entropy: bool = True         # entropy candidates with line context
    internal_hosts: bool = True  # *.internal / *.corp hostnames and URLs
    generalized: bool = False    # v4: a quoted high-entropy value with digits is a value, not an identifier;
                                 # URLs stop before the query string (query values are fields of their own)


class RuleDetector:
    def __init__(self, cfg: RuleConfig | None = None, name: str = "rules") -> None:
        self.cfg = cfg or RuleConfig()
        self.name = name

    # ------------------------------------------------------------------ helpers
    def _span(self, doc: Document, s: int, e: int, label: str, score: float, src: str) -> Span:
        return Span(doc.path, s, e, label, score, f"{self.name}:{src}", doc.text[s:e])

    def detect(self, docs: list[Document]) -> list[Span]:
        out: list[Span] = []
        for doc in docs:
            out.extend(self.detect_doc(doc))
        return out

    def detect_doc(self, doc: Document) -> list[Span]:
        out: list[Span] = []
        t = doc.text
        c = self.cfg
        if c.patterns:
            for m in EMAIL_RE.finditer(t):
                dom = m.group(0).rsplit("@", 1)[1]
                if re.search(r"\w://[^\s/@'\"]*:$", t[max(0, m.start() - 120):m.start()]):
                    continue  # password@host inside URL userinfo, not an email address
                if not RESERVED_EMAIL_DOMAINS.search(dom):
                    out.append(self._span(doc, m.start(), m.end(), "EMAIL", 0.95, "email"))
            for m in IBAN_RE.finditer(t):
                if iban_ok(m.group(0)):
                    out.append(self._span(doc, m.start(), m.end(), "IBAN", 0.99, "iban"))
            for m in CARD_RE.finditer(t):
                digits = re.sub(r"\D", "", m.group(0))
                if 13 <= len(digits) <= 19 and luhn_ok(digits) and digits not in PUBLIC_TEST_CARDS \
                        and not digits.startswith("978") and not digits.startswith("979"):
                    out.append(self._span(doc, m.start(), m.end(), "PAYMENT_CARD", 0.9, "luhn"))
            for m in phonenumbers.PhoneNumberMatcher(t, "GB", leniency=phonenumbers.Leniency.POSSIBLE):
                raw = m.raw_string
                digits = re.sub(r"\D", "", raw)
                if digits in "01234567890123456789" or digits in "98765432109876543210" or len(set(digits)) <= 2:
                    continue  # digit runs such as "0123456789" (alphabets, test strings), not phone numbers
                if len(digits) >= 10 and (raw.startswith("+") or raw.startswith("0") or raw.startswith("(")):
                    out.append(self._span(doc, m.start, m.end, "PHONE", 0.85, "phone"))
            for m in IPV4_RE.finditer(t):
                parts = [int(x) for x in m.group(0).split(".")]
                if all(p <= 255 for p in parts) and parts[0] in (10, 172, 192) and m.group(0) != "192.168.0.1":
                    out.append(self._span(doc, m.start(), m.end(), "IP_ADDRESS", 0.8, "ip"))
            for m in POSTCODE_RE.finditer(t):
                out.append(self._span(doc, m.start(), m.end(), "POSTCODE", 0.6, "postcode"))
            for m in STREET_RE.finditer(t):
                out.append(self._span(doc, m.start(), m.end(), "STREET_ADDRESS", 0.8, "street"))
            for m in URL_CRED_RE.finditer(t):
                pw = m.group("pw")
                if not PLACEHOLDER_RE.match(pw) and not pw.startswith("$"):
                    out.append(self._span(doc, m.start("pw"), m.end("pw"), "URL_CREDENTIAL", 0.95, "url_cred"))
            for name, rx in SECRET_PATTERNS:
                for m in rx.finditer(t):
                    v = m.group(0)
                    if "EXAMPLE" in v or re.search(r"X{8,}", v):
                        continue
                    out.append(self._span(doc, m.start(), m.end(), "PRIVATE_KEY" if name == "pem" else "SECRET",
                                          0.97, name))
            for m in NAME_EMAIL_RE.finditer(t):
                out.append(self._span(doc, m.start("name"), m.end("name"), "PERSON", 0.75, "name_email"))
        if c.internal_hosts:
            for m in URL_RE.finditer(t):
                host = re.sub(r"^https?://", "", m.group(0)).split("/")[0].split(":")[0]
                if re.search(r"\.(internal|local|corp|lan|intranet)$", host, re.I):
                    q = m.group(0).find("?")
                    end = m.start() + q if self.cfg.generalized and q > 0 else m.end()
                    out.append(self._span(doc, m.start(), end, "INTERNAL_URL", 0.8, "internal_url"))
            for m in HOST_RE.finditer(t):
                out.append(self._span(doc, m.start(), m.end(), "INTERNAL_HOST", 0.8, "internal_host"))
        if c.key_context or c.entropy:
            for seg in segments(doc):
                out.extend(self._context(doc, seg))
        return out

    # ------------------------------------------------------------------ structural context
    def _context(self, doc: Document, seg: Segment) -> list[Span]:
        out: list[Span] = []
        if seg.kind == "text":
            if self.cfg.entropy:
                out.extend(self._entropy_lines(doc, seg))
            return out
        if not self.cfg.key_context:
            return out
        raw = seg.text
        inner_s, inner_e = seg.start, seg.end
        if seg.kind == "string":
            m = re.match(r"^[rbufRBUF]*(\"\"\"|'''|\"|')", raw)
            if m:
                q = m.group(1)
                inner_s = seg.start + m.end()
                inner_e = seg.end - len(q) if raw.endswith(q) else seg.end
        val = doc.text[inner_s:inner_e]
        key = seg.key
        if not key or not val.strip():
            return out
        v = val.strip()
        if SECRET_KEY_RE.search(key) and not re.search(r"(_url|_endpoint|_host|_file|_path|_name)$", key, re.I):
            identlike = bool(IDENT_CALL_RE.match(v)) and not (self.cfg.generalized and re.search(r"\d", v)
                                                                and "." not in v and shannon(v) >= 3.0)
            codey = identlike or bool(re.match(r"^[A-Za-z_][\w.]*\(", v)) or " " in v \
                or v in ("True", "False", "None")
            if EMAIL_RE.fullmatch(v):
                codey = True  # an email address used as a value is not a credential
            if not codey and len(v) >= 8 and not PLACEHOLDER_RE.match(v) and not v.startswith(("os.", "env(", "$")) \
                    and (not is_hex_digest(v.lower()) or "token" in key.lower()):
                if "EXAMPLE" not in v and not re.search(r"X{8,}", v) and not v.startswith(("http://", "https://")):
                    out.append(self._span(doc, inner_s, inner_e, "SECRET", 0.85, "key_secret"))
        elif FIRST_KEY_RE.search(key) and re.fullmatch(r"[^\W\d_][^\W\d_'\-]+", v) and v[0].isupper():
            out.append(self._span(doc, inner_s, inner_e, "PERSON_FIRST", 0.8, "key_first"))
        elif LAST_KEY_RE.search(key) and re.fullmatch(r"[^\W\d_][^\W\d_'\-]+", v) and v[0].isupper():
            out.append(self._span(doc, inner_s, inner_e, "PERSON_LAST", 0.8, "key_last"))
        elif NAME_KEY_RE.search(key) and looks_like_person(v):
            out.append(self._span(doc, inner_s, inner_e, "PERSON", 0.7, "key_name"))
        elif DOB_KEY_RE.search(key) and re.fullmatch(r"\d{4}-\d{2}-\d{2}|\d{2}[/.]\d{2}[/.]\d{4}", v):
            out.append(self._span(doc, inner_s, inner_e, "DATE_OF_BIRTH", 0.9, "key_dob"))
        elif CUSTOMER_KEY_RE.search(key) and re.fullmatch(r"[A-Z0-9][A-Z0-9\-]{4,}", v):
            out.append(self._span(doc, inner_s, inner_e, "CUSTOMER_ID", 0.85, "key_customer"))
        elif PROJECT_KEY_RE.search(key) and re.fullmatch(r"[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+", v):
            out.append(self._span(doc, inner_s, inner_e, "PROJECT_CODE", 0.85, "key_project"))
        elif ORG_KEY_RE.search(key) and re.match(r"^[A-Z]", v):
            out.append(self._span(doc, inner_s, inner_e, "ORG", 0.6, "key_org"))
        return out

    def _entropy_lines(self, doc: Document, seg: Segment) -> list[Span]:
        out: list[Span] = []
        t = doc.text
        for m in TOKEN_RE.finditer(t, seg.start, seg.end):
            tok = m.group(0).strip(".-_")
            if len(tok) < 16 or is_uuid(tok) or tok.lower().startswith(("http", "www")):
                continue
            if re.search(r"sha(1|256|384|512)-$", t[max(0, m.start() - 7):m.start()]) or tok.startswith(("sha1-", "sha256-", "sha384-", "sha512-")):
                continue  # subresource-integrity digests (lockfiles)
            classes = sum(bool(re.search(p, tok)) for p in (r"[a-z]", r"[A-Z]", r"\d"))
            ent = shannon(tok)
            line_start = t.rfind("\n", 0, m.start()) + 1
            prefix = t[max(line_start, m.start() - 60):m.start()]
            ctx = bool(SECRET_KEY_RE.search(prefix))
            hexy = is_hex_digest(tok.lower())
            if hexy and not ctx:
                continue
            identlike = bool(IDENT_CALL_RE.match(tok)) and not (self.cfg.generalized and hexy)
            codey = identlike or "=" in tok or not re.search(r"\d", tok)
            if ctx and not codey and (ent >= 3.0 or hexy) and len(tok) >= 16:
                out.append(Span(doc.path, m.start(), m.start() + len(tok), "SECRET", 0.7, f"{self.name}:entropy_ctx", tok))
            elif classes == 3 and ent >= 4.3 and len(tok) >= 24 and "/" not in tok[:1]:
                out.append(Span(doc.path, m.start(), m.start() + len(tok), "SECRET", 0.5, f"{self.name}:entropy", tok))
        return out
