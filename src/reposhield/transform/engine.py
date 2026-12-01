"""Transformation policies: redaction, typed placeholders, format-preserving consistent pseudonymization,
and context-aware transformation (pseudonymization + quasi-identifier generalization in data exports).

Terminology (used precisely in the report):
- *redaction/masking*: the value is removed; nothing about it is retained.
- *pseudonymization*: the value is replaced by a surrogate through a keyed mapping. The mapping is held in
  memory only and is never written out; the key is random per run unless supplied. Pseudonymized data can
  still be personal data (GDPR Art. 4(5), Recital 26); it is NOT anonymization.
- *generalization*: precision is reduced (date -> year), used against linkage on quasi-identifiers.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import random
import re
import string
from dataclasses import dataclass, field
from urllib.parse import quote, unquote

from faker import Faker

from ..detectors.hybrid import ENGLISH, fold
from ..types import Document, Span

POLICIES = ("redact", "typed", "pseudo", "context")
PUBLIC_SUFFIXES = ("co.uk", "org.uk", "ac.uk", "com", "net", "org", "io", "internal", "local", "corp", "de", "eu")
SECRET_PREFIXES = ("sk_live_", "sk_test_", "rk_live_", "AKIA", "ASIA", "ghp_", "gho_", "ghs_", "xoxb-", "xoxp-",
                   "xoxa-", "SG.", "AIza", "https://hooks.slack.com/services/")
SYLLABLES = ["bar", "ven", "tor", "lin", "mar", "dun", "sel", "ka", "ro", "fen", "wick", "ash", "bel", "cor", "dal",
             "har", "kel", "lom", "nor", "pel", "quin", "ras", "sto", "tam", "vel", "wyn", "zel", "brin", "cal", "mor"]
STREETS = ["Elm", "Rowan", "Beech", "Alder", "Juniper", "Hazel", "Willow", "Linden", "Sorrel", "Bracken"]


def _pools(seed: int = 7) -> tuple[list[str], list[str]]:
    fk = Faker("en_US")
    fk.seed_instance(seed)
    firsts = sorted({fk.first_name() for _ in range(6000)})
    lasts = sorted({fk.last_name() for _ in range(9000)})
    return firsts, lasts


FIRSTS, LASTS = _pools()


@dataclass
class TransformStats:
    replaced: dict[str, int] = field(default_factory=dict)
    distinct: dict[str, int] = field(default_factory=dict)


class Transformer:
    def __init__(self, policy: str = "pseudo", key: bytes | None = None, k_anon: int = 5) -> None:
        assert policy in POLICIES, policy
        self.policy = policy
        self.key = key or os.urandom(32)
        self.k_anon = k_anon
        self.memo: dict[tuple[str, str], str] = {}
        self.used: dict[str, set[str]] = {}
        self.counters: dict[str, int] = {}
        self.stats = TransformStats()
        self.records: list[tuple[str, int, int, str, str]] = []  # (file, start, end, label, replacement) — in memory only
        self.persons: dict[tuple[str, str], tuple[str, str]] = {}  # folded (first,last) -> pseudonym, for username parsing
        self.originals: dict[str, set[str]] = {}  # surrogates must never alias another detected original
        self.encoding_detector = None  # set by the pipeline when the detector found encoded values (v3)

    # ------------------------------------------------------------------ keyed randomness
    def _rng(self, *parts: str) -> random.Random:
        h = hmac.new(self.key, "\x1f".join(parts).encode(), hashlib.sha256).digest()
        return random.Random(int.from_bytes(h[:16], "big"))

    def _unique(self, label: str, canon: str, gen) -> str:
        """Injective keyed mapping: canonical value -> surrogate, re-drawing on collision."""
        k = (label, canon)
        if k in self.memo:
            return self.memo[k]
        used = self.used.setdefault(label, set())
        forbidden = self.originals.get(label, set())
        for attempt in range(200):
            cand = gen(self._rng(label, canon, str(attempt)))
            if cand not in used and cand.lower() != canon.lower() and cand.lower() not in forbidden:
                break
        used.add(cand)
        self.memo[k] = cand
        return cand

    # ------------------------------------------------------------------ public API
    def apply(self, docs: list[Document], spans: list[Span]) -> dict[str, str]:
        """Returns {path: new_text} for changed documents."""
        if self.policy in ("pseudo", "context"):
            self._learn_persons(spans)
            for sp in spans:
                ns = {"PERSON_FIRST": "FIRST", "PERSON_LAST": "LAST", "DATE_OF_BIRTH": "DOB"}.get(sp.label, sp.label)
                self.originals.setdefault(ns, set()).add(sp.text.strip().lower())
                if sp.label == "PERSON":
                    toks = sp.text.replace(",", " ").split()
                    if len(toks) >= 2:
                        self.originals.setdefault("FIRST", set()).add(fold(toks[0]).lower())
                        self.originals.setdefault("LAST", set()).add(fold(toks[-1]).lower())
        by_file: dict[str, list[Span]] = {}
        for s in spans:
            by_file.setdefault(s.file, []).append(s)
        out: dict[str, str] = {}
        for d in docs:
            ss = sorted(by_file.get(d.path, []), key=lambda s: s.start)
            text = d.text
            if ss:
                pieces, pos = [], 0
                for s in ss:
                    if s.start < pos:
                        continue
                    orig = text[s.start:s.end]
                    if s.label == "ENCODED" and self.policy in ("pseudo", "context") and self.encoding_detector:
                        from ..detectors.encodings import transform_encoded
                        try:
                            rep = transform_encoded(orig, s.source.split(":", 1)[1], self, self.encoding_detector)
                        except Exception:  # noqa: BLE001 — never leave an accepted encoded value untouched
                            rep = self._p_secret(orig)
                    else:
                        rep = self.replace(s.label, orig, d)
                    pieces.append(text[pos:s.start])
                    pieces.append(rep)
                    self.records.append((d.path, s.start, s.end, s.label, rep))
                    self.stats.replaced[s.label] = self.stats.replaced.get(s.label, 0) + 1
                    pos = s.end
                pieces.append(text[pos:])
                text = "".join(pieces)
            if self.policy == "context" and d.kind == "csv" and d.role in ("data",):
                text = generalize_csv(text, self.k_anon)
            if text != d.text:
                out[d.path] = text
        for (lab, _c) in self.memo:
            self.stats.distinct[lab] = self.stats.distinct.get(lab, 0) + 1
        return out

    def replace(self, label: str, value: str, doc: Document | None = None) -> str:
        if self.policy == "redact":
            return "[REDACTED]"
        if self.policy == "typed":
            canon = self._canon(label, value)
            k = ("typed", label + "\x1f" + canon)
            if k not in self.memo:
                self.counters[label] = self.counters.get(label, 0) + 1
                self.memo[k] = f"<{label}_{self.counters[label]}>"
            return self.memo[k]
        fn = getattr(self, f"_p_{label.lower()}", None)
        try:
            rep = fn(value) if fn else self._p_secret(value)
        except Exception:  # noqa: BLE001 — malformed span for its label: fall back to a generic surrogate
            rep = self._p_secret(value)
        if self.policy == "context" and label == "DATE_OF_BIRTH" and doc is not None and doc.role in ("data",):
            rep = generalize_date(value)
        return rep

    # ------------------------------------------------------------------ canonicalization
    @staticmethod
    def _canon(label: str, v: str) -> str:
        v = v.strip()
        if label == "EMAIL":
            return unquote(v).lower()
        if label in ("PHONE",):
            d = re.sub(r"\D", "", v.replace("(0)", ""))
            return "0" + d[2:] if d.startswith("44") else d
        if label in ("IBAN", "PAYMENT_CARD", "POSTCODE"):
            return re.sub(r"[\s-]", "", v).upper()
        if label in ("PERSON", "USERNAME", "ORG", "DOMAIN", "INTERNAL_HOST"):
            return fold(v).lower()
        if label == "URL_CREDENTIAL":
            return unquote(v)
        return v

    # ------------------------------------------------------------------ names
    def _first(self, first: str) -> str:
        return self._unique("FIRST", fold(first).lower(), lambda r: r.choice(FIRSTS))

    def _last(self, last: str) -> str:
        return self._unique("LAST", fold(last).lower(), lambda r: r.choice(LASTS))

    def _learn_persons(self, spans: list[Span]) -> None:
        for s in spans:
            if s.label == "PERSON":
                v = s.text.strip()
                if "," in v:
                    last, _, first = v.partition(",")
                    parts = [first.strip(), last.strip()]
                else:
                    parts = v.split()
                if len(parts) >= 2 and parts[0][:1].isupper() and "." not in parts[0]:
                    f, l = parts[0], parts[-1]
                    self.persons[(fold(f).lower(), fold(l).lower())] = (self._first(f), self._last(l))

    @staticmethod
    def _case_like(src: str, rep: str) -> str:
        if src.isupper():
            return rep.upper()
        if src.islower():
            return rep.lower()
        return rep

    def _p_person(self, v: str) -> str:
        s = v.strip()
        if "," in s:  # "Last, First" / "LAST, First"
            last, _, first = s.partition(",")
            first = first.strip()
            return f"{self._case_like(last.strip(), self._last(last.strip()))}, {self._case_like(first, self._first(first))}"
        parts = s.split()
        if len(parts) == 1:
            tok = parts[0]
            as_user = self._parse_username(tok)
            if as_user is not None:
                return as_user
            if tok[:1].isupper():
                return self._case_like(tok, self._last(tok))
            return self._p_username(tok)
        if re.fullmatch(r"[A-Z]\.", parts[0]):  # "J. Last"
            first_full = next((p for (f, l), p in self.persons.items() if l == fold(parts[-1]).lower() and f[:1] == parts[0][0].lower()), None)
            init = (first_full[0][0] if first_full else self._first(parts[0])[0])
            return f"{init}. {self._case_like(parts[-1], self._last(parts[-1]))}"
        out = [self._case_like(parts[0], self._first(parts[0]))]
        for mid in parts[1:-1]:
            out.append(self._case_like(mid, self._first(mid)))
        out.append(self._case_like(parts[-1], self._last(parts[-1])))
        return " ".join(out)

    def _p_username(self, v: str) -> str:
        parsed = self._parse_username(v)
        if parsed is not None:
            return parsed
        low = fold(v).lower()
        return self._case_like(v, self._unique("USERNAME", low, lambda r: "".join(r.choice(string.ascii_lowercase) for _ in range(max(5, len(low))))))

    def _parse_username(self, v: str) -> str | None:
        low = fold(v).lower()
        for (f, l), (pf, pl) in self.persons.items():
            pf_, pl_ = fold(pf).lower(), fold(pl).lower()
            styles = {f"{f[0]}{l}": f"{pf_[0]}{pl_}", f"{f}.{l}": f"{pf_}.{pl_}", f"{f}_{l}": f"{pf_}_{pl_}",
                      f"{l}{f[0]}": f"{pl_}{pf_[0]}", f"{f}{l}": f"{pf_}{pl_}"}
            for src, rep in styles.items():
                if low == src:
                    return self._case_like(v, rep)
                if low.startswith(src) and low[len(src):].isdigit():  # jdoe2
                    return self._case_like(v, rep + low[len(src):])
        return None

    _p_username_ = _p_username

    # ------------------------------------------------------------------ org / domains
    def _word(self, w: str) -> str:
        if w.lower() in ENGLISH or len(w) <= 3:
            return w
        rep = self._unique("SLUG", w.lower(), lambda r: "".join(r.choice(SYLLABLES) for _ in range(3)))
        return self._case_like(w, rep.capitalize() if w[:1].isupper() else rep)

    def _word_forced(self, w: str) -> str:
        rep = self._unique("SLUG", w.lower(), lambda r: "".join(r.choice(SYLLABLES) for _ in range(3)))
        return self._case_like(w, rep.capitalize() if w[:1].isupper() else rep)

    def _tokens(self, toks: list[str]) -> list[str]:
        out = [self._word(t) for t in toks]
        if getattr(self, "strict_slugs", False) and out == toks:  # v4: a name made only of dictionary words
            i = next((j for j, t in enumerate(toks) if t.isalpha() and len(t) >= 4), None)  # still loses its head
            if i is not None:
                out[i] = self._word_forced(toks[i])
        return out

    def _slug(self, label: str) -> str:
        return "-".join(self._tokens(label.split("-")))

    def _p_domain(self, v: str) -> str:
        host = v.strip().lower()
        for suf in sorted(PUBLIC_SUFFIXES, key=len, reverse=True):
            if host.endswith("." + suf):
                head = host[: -len(suf) - 1].split(".")
                head[-1] = self._slug(head[-1])
                return ".".join(head) + "." + suf
        parts = host.split(".")
        if len(parts) >= 2:
            parts[-2] = self._slug(parts[-2])
        return ".".join(parts)

    _p_internal_host = _p_domain

    def _p_internal_url(self, v: str) -> str:
        m = re.match(r"^(\w+://)([^/:]+)(.*)$", v)
        if not m:
            return self._p_domain(v)
        return m.group(1) + self._p_domain(m.group(2)) + m.group(3)

    def _p_org(self, v: str) -> str:
        return " ".join(self._tokens(v.split(" ")))

    def _p_project_code(self, v: str) -> str:
        def tok(t: str) -> str:
            if not (t.isalpha() and len(t) >= 4):
                return t
            rep = self._unique("CODEWORD", t.lower(), lambda r: "".join(r.choice(SYLLABLES) for _ in range(3)))
            return self._case_like(t, rep)
        return "-".join(tok(t) for t in v.split("-"))

    # ------------------------------------------------------------------ contact data
    def _p_email(self, v: str) -> str:
        enc = "%40" in v
        raw = unquote(v)
        if "@" not in raw:
            return self._p_secret(v)
        local, _, dom = raw.partition("@")
        new = f"{self._p_username(local)}@{self._p_domain(dom)}"
        new = self._case_like(raw, new)
        return quote(new, safe="") if enc else new

    def _p_phone(self, v: str) -> str:
        """Numbering-plan-preserving surrogate.

        UK numbers (+44 / national 0) -> Ofcom London drama range 020 7946 0xxx (fictional *and* valid per
        libphonenumber). Other countries keep country code and leading digits; only the last 4 digits change.
        The original separator layout is kept whenever the digit count matches.
        """
        digits = re.sub(r"\D", "", v)
        intl = v.strip().startswith("+")
        canon = self._canon("PHONE", v)
        if (intl and digits.startswith("44")) or (not intl and digits.startswith("0")):
            n = self._unique("PHONE_UK", canon, lambda r: f"{r.randint(0, 999):03d}")
            new_digits = ("4420794 60" if intl else "02079460").replace(" ", "") + n
        else:
            tail = self._unique("PHONE_X", canon, lambda r: f"{r.randint(0, 9999):04d}")
            new_digits = digits[:-4] + tail
        if len(new_digits) != len(digits):
            return ("+" if intl else "") + new_digits
        it = iter(new_digits)
        return "".join(next(it) if ch.isdigit() else ch for ch in v)

    def _p_street_address(self, v: str) -> str:
        r = self._rng("STREET", v.lower())
        m = re.match(r"^(\d+)\s+(.*?)(\s+\S+)?$", v.strip())
        typ = m.group(3) if m and m.group(3) else " Road"
        return f"{r.randint(1, 199)} {r.choice(STREETS)}{typ}"

    def _p_postcode(self, v: str) -> str:
        compact = re.sub(r"\s", "", v).upper()
        outward = compact[:-3]
        inward = self._unique("POSTCODE", compact, lambda r: f"{r.randint(0, 9)}{r.choice('ABDEFGHJLNPQRSTUWXYZ')}{r.choice('ABDEFGHJLNPQRSTUWXYZ')}")
        return f"{outward} {inward}" if " " in v else f"{outward}{inward}"

    def _p_date_of_birth(self, v: str) -> str:
        dt, fmt = _parse(v)
        if dt is None:
            return v
        iso = self._unique("DOB", dt.date().isoformat(), lambda r: shift_date(dt.date().isoformat(), r))
        from datetime import date as _d
        return _d.fromisoformat(iso).strftime(fmt)

    def _p_date(self, v: str) -> str:
        return v

    def _p_ip_address(self, v: str) -> str:
        parts = v.split(".")
        r = self._rng("IP", v)
        return ".".join([parts[0]] + [str(r.randint(0, 254)) for _ in parts[1:]])

    # ------------------------------------------------------------------ identifiers / financial
    def _p_customer_id(self, v: str) -> str:
        return self._unique("CUSTOMER_ID", v, lambda r: "".join(str(r.randint(0, 9)) if c.isdigit() else c for c in v))

    def _p_iban(self, v: str) -> str:
        compact = re.sub(r"\s", "", v).upper()

        def gen(r):
            bank = compact[4:8]
            rest = "".join(r.choice(string.digits) if c.isdigit() else c for c in compact[8:])
            bban = bank + rest
            num = "".join(str(int(c, 36)) for c in bban + compact[:2] + "00")
            return f"{compact[:2]}{98 - int(num) % 97:02d}{bban}"

        new = self._unique("IBAN", compact, gen)
        it = iter(new)
        return "".join(next(it) if not c.isspace() else c for c in v)

    def _p_payment_card(self, v: str) -> str:
        digits = re.sub(r"\D", "", v)

        def gen(r):  # keep the 6-digit issuer identification number (IIN/BIN): card-type logic depends on it
            body = digits[:6] + "".join(r.choice(string.digits) for _ in range(len(digits) - 7))
            total = 0
            for i, ch in enumerate(reversed(body)):
                d = int(ch)
                if i % 2 == 0:
                    d *= 2
                    if d > 9:
                        d -= 9
                total += d
            return body + str((10 - total % 10) % 10)

        new = self._unique("CARD", digits, gen)
        it = iter(new)
        return "".join(next(it) if c.isdigit() else c for c in v)

    # ------------------------------------------------------------------ secrets
    def _p_url_credential(self, v: str) -> str:
        """Userinfo passwords are percent-encoded: canonicalize by decoding, re-encode the surrogate."""
        raw = unquote(v)
        new = self._p_secret(raw)
        return quote(new, safe="") if raw != v else new

    def _p_secret(self, v: str) -> str:
        if v.startswith("-----BEGIN"):
            hdr = v.splitlines()[0]
            return f"{hdr}\nREPOSHIELD-SYNTHETIC-KEY\n{hdr.replace('BEGIN', 'END')}"
        raw = v

        def gen(r):
            pref = next((p for p in SECRET_PREFIXES if raw.startswith(p)), "")
            body = raw[len(pref):]
            if raw.startswith("eyJ") and raw.count(".") == 2:  # JWT: keep header, randomize payload/signature
                h, _p, _s = raw.split(".")
                payload = base64.urlsafe_b64encode(b'{"sub":"synthetic"}').decode().rstrip("=")
                sig = "".join(r.choice(string.ascii_letters + string.digits + "-_") for _ in range(len(_s)))
                return f"{h}.{payload}.{sig}"
            out = []
            for c in body:
                if c.isdigit():
                    out.append(r.choice(string.digits))
                elif c.isupper():
                    out.append(r.choice(string.ascii_uppercase))
                elif c.islower():
                    out.append(r.choice(string.ascii_lowercase))
                else:
                    out.append(c)
            return pref + "".join(out)

        return self._unique("SECRET", raw, gen)

    _p_password = _p_secret
    _p_private_key = _p_secret

    def _p_person_first(self, v: str) -> str:
        return self._case_like(v, self._first(v))

    def _p_person_last(self, v: str) -> str:
        return self._case_like(v, self._last(v))


# ---------------------------------------------------------------------------------------- dates / generalization
DATE_FORMATS = [("%Y-%m-%d", r"\d{4}-\d{2}-\d{2}"), ("%d/%m/%Y", r"\d{2}/\d{2}/\d{4}"), ("%d.%m.%Y", r"\d{2}\.\d{2}\.\d{4}")]


def _parse(v: str):
    from datetime import datetime

    for fmt, rx in DATE_FORMATS:
        if re.fullmatch(rx, v.strip()):
            try:
                return datetime.strptime(v.strip(), fmt), fmt
            except ValueError:
                return None, None
    return None, None


def shift_date(v: str, r: random.Random) -> str:
    from datetime import timedelta

    dt, fmt = _parse(v)
    if dt is None:
        return v
    start = dt.replace(month=1, day=1)
    new = start + timedelta(days=r.randint(0, 364))
    return new.strftime(fmt)


def generalize_date(v: str) -> str:
    dt, fmt = _parse(v)
    if dt is None:
        return v
    return dt.replace(month=1, day=1).strftime(fmt)


QI_HEADER = {
    "dob": re.compile(r"dob|birth", re.I),
    "district": re.compile(r"postcode|district|zip|postal", re.I),
    "gender": re.compile(r"^(gender|sex)$", re.I),
}


def generalize_csv(text: str, k: int, max_suppression: float = 0.10) -> str:
    """k-anonymity over the quasi-identifier columns of a data export, via a global generalization ladder.

    Rungs (tried in order, applied column-wide): DOB -> year | decade; district -> postcode area | suppressed;
    gender kept | suppressed. The first rung whose remaining small classes (< k) cover at most
    ``max_suppression`` of rows is used, and only those rows' QI cells are suppressed. Values stay
    format-preserving (YYYY-01-01) so downstream parsers keep working.
    """
    import csv
    import io
    from collections import Counter

    if k <= 1:
        return text
    rows = list(csv.reader(io.StringIO(text)))
    if len(rows) < 2:
        return text
    hdr = rows[0]
    cols = {name: next((i for i, h in enumerate(hdr) if rx.search(h)), None) for name, rx in QI_HEADER.items()}
    if cols["dob"] is None and cols["district"] is None:
        return text
    body = rows[1:]

    def g_dob(v: str, level: str) -> str:
        dt, fmt = _parse(v)
        if dt is None:
            return v
        y = dt.year if level == "year" else dt.year - dt.year % 10
        return dt.replace(year=y, month=1, day=1).strftime(fmt)

    def g_dist(v: str, level: str) -> str:
        if level == "suppress":
            return ""
        m = re.match(r"[A-Z]+", v.upper())
        return m.group(0) if m else v

    ladder = [("year", "area", "keep"), ("decade", "area", "keep"), ("year", "suppress", "keep"),
              ("decade", "suppress", "keep"), ("decade", "suppress", "suppress")]
    chosen = None
    for dob_l, dist_l, gen_l in ladder:
        cand = []
        for row in body:
            r = list(row)
            if cols["dob"] is not None and cols["dob"] < len(r):
                r[cols["dob"]] = g_dob(r[cols["dob"]], dob_l)
            if cols["district"] is not None and cols["district"] < len(r):
                r[cols["district"]] = g_dist(r[cols["district"]], dist_l)
            if cols["gender"] is not None and cols["gender"] < len(r) and gen_l == "suppress":
                r[cols["gender"]] = ""
            cand.append(r)
        key = lambda r: tuple(r[i] for i in cols.values() if i is not None and i < len(r))  # noqa: E731
        sizes = Counter(key(r) for r in cand)
        small = sum(1 for r in cand if sizes[key(r)] < k)
        chosen = (cand, sizes, key)
        if small <= max_suppression * len(cand):
            break
    cand, sizes, key = chosen
    for r in cand:
        if sizes[key(r)] < k:
            for i in cols.values():
                if i is not None and i < len(r):
                    r[i] = ""
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(hdr)
    w.writerows(cand)
    return buf.getvalue()
