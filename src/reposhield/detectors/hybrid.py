"""Hybrid detection (B3): rules + structural context + filtered neural NER + repository-level entity resolution.

Key idea: detection is a *repository-level* problem. A value detected confidently once (e.g. an email in a
fixture) is resolved into an entity with derived variants (name forms, usernames, local parts, domains,
identifier shapes), and every occurrence of those variants is marked anywhere in the repository —
including places where no detector would fire on its own (bare domains in config lists, usernames in tests,
surnames in commit-style comments). This raises recall and is the prerequisite for consistent replacement.
"""

from __future__ import annotations

import re
import unicodedata
from collections import defaultdict
from dataclasses import dataclass, field

import ahocorasick

from ..types import Document, Span
from .rules import RESERVED_EMAIL_DOMAINS, RuleConfig, RuleDetector

ATTRIBUTION_FILES = re.compile(r"(^|/)(AUTHORS|CONTRIBUTORS|LICENSE|LICENCE|NOTICE|COPYING)(\.[a-z]+)?$|(^|/)pyproject\.toml$|(^|/)setup\.py$", re.I)
PUBLIC_DOMAINS = {"github.com", "gitlab.com", "djangoproject.com", "python.org", "readthedocs.io", "pypi.org",
                  "hooks.slack.com", "slack.com", "api.github.com", "googleapis.com", "w3.org", "schema.org"}
LABEL_PRIORITY = ["PRIVATE_KEY", "ENCODED", "SECRET", "PASSWORD", "URL_CREDENTIAL", "EMAIL", "IBAN", "PAYMENT_CARD", "PHONE",
                  "CUSTOMER_ID", "INTERNAL_URL", "INTERNAL_HOST", "DOMAIN", "PERSON", "PERSON_FIRST", "PERSON_LAST", "USERNAME", "STREET_ADDRESS",
                  "ORG", "PROJECT_CODE", "DATE_OF_BIRTH", "POSTCODE", "IP_ADDRESS", "DATE"]
PRIO = {lab: i for i, lab in enumerate(LABEL_PRIORITY)}
NAME_TOKEN = r"[A-ZÀ-Ý][a-zà-ÿ'\-]+"
from .rules import looks_like_person, shannon


class _Shape:
    @staticmethod
    def match(v: str) -> bool:
        return looks_like_person(v)


PERSON_SHAPE = _Shape()


def _dictionary_words() -> set[str]:
    bundled = str(__import__("pathlib").Path(__file__).resolve().parents[1] / "data" / "words.txt")
    for p in (bundled, "/usr/share/dict/words", "/usr/dict/words"):
        try:
            with open(p) as fh:
                return {w.strip().lower() for w in fh if w.strip().islower()}
        except OSError:
            continue
    return set()


ENGLISH = _dictionary_words()
ORG_SUFFIX = re.compile(r"\b(Ltd|Limited|LLC|Inc|GmbH|plc|PLC|Group|Holdings|Partners|Logistics|Freight|Pharmacy|"
                        r"Engineering|Wholesale|Architects|Distilling|Lettings|Joinery|Veterinary|Dental|Goods)\b")


def is_dictionary_phrase(v: str) -> bool:
    toks = [t.lower().strip(".,'") for t in v.split()]
    def known(t: str) -> bool:
        return t in ENGLISH or any(t.endswith(suf) and t[: -len(suf)] in ENGLISH for suf in ("s", "ed", "d", "ing", "es"))
    return bool(toks) and all(known(t) for t in toks)


def fold(s: str) -> str:
    for a, b in {"ß": "ss", "ł": "l", "Ł": "L", "ø": "o", "Ø": "O", "æ": "ae", "Æ": "Ae"}.items():
        s = s.replace(a, b)
    s2 = s.replace("ä", "ae").replace("ö", "oe").replace("ü", "ue").replace("Ä", "Ae").replace("Ö", "Oe").replace("Ü", "Ue")
    return unicodedata.normalize("NFKD", s2).encode("ascii", "ignore").decode()


def fold_simple(s: str) -> str:
    return unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode()


@dataclass
class HybridConfig:
    rules: RuleConfig = field(default_factory=RuleConfig)
    use_gliner: bool = True
    gliner_person_th: float = 0.5
    gliner_org_th: float = 0.7
    use_secret_tools: bool = False  # union with gitleaks / detect-secrets spans when provided
    propagate: bool = True
    shape_induction: bool = True
    attribution_allowlist: bool = True
    code_guard: bool = True  # never rewrite Python code tokens except consistent identifier-prefix renames
    dict_filter: bool = True  # reject neural PERSON/ORG spans made only of dictionary words ("Order Placed")
    link_name_parts: bool = True  # keep standalone first/last-name spans only when linked to a resolved person
    encodings: bool = False  # v3: encoding-aware detection (decode -> verify -> transform -> re-encode)
    generalize: bool = False  # v4: structural KV traversal, normalized validators, name shapes, extra codecs
    adjudicator: object = None  # optional callable(list[Span], by_path) -> list[bool] (LLM fallback)
    adjudicate_band: tuple = (0.3, 0.9)
    name: str = "hybrid"


def code_guard(spans: list[Span], by_path: dict[str, Document]) -> list[Span]:
    """Drop spans that touch Python code tokens (outside string literals / comments). Identifier-prefix org
    renames produced by repository-wide propagation are kept because they are applied consistently."""
    from ..artifacts import python_segments

    lit: dict[str, list[tuple[int, int]]] = {}
    out = []
    for s in spans:
        d = by_path.get(s.file)
        if d is None or d.kind != "python":
            out.append(s)
            continue
        if s.file not in lit:
            lit[s.file] = [(g.start, g.end) for g in python_segments(d) if g.kind in ("string", "comment")]
        inside = any(a <= s.start and s.end <= b for a, b in lit[s.file])
        if inside or (s.source == "propagate" and s.label == "ORG" and s.text.isupper()):
            out.append(s)
    return out


def resolve_overlaps(spans: list[Span]) -> list[Span]:
    """Keep a non-overlapping set: longer spans first, then label priority, then score."""
    by_file: dict[str, list[Span]] = defaultdict(list)
    for s in spans:
        if s.end > s.start:
            by_file[s.file].append(s)
    out: list[Span] = []
    for f, ss in by_file.items():
        ss.sort(key=lambda s: (-(s.end - s.start), PRIO.get(s.label, 99), -s.score))
        taken: list[tuple[int, int]] = []
        for s in ss:
            if any(s.start < b and a < s.end for a, b in taken):
                continue
            taken.append((s.start, s.end))
            out.append(s)
    return out


class HybridDetector:
    def __init__(self, cfg: HybridConfig | None = None, gliner_spans: list[Span] | None = None,
                 secret_tool_spans: list[Span] | None = None) -> None:
        self.cfg = cfg or HybridConfig()
        self.name = self.cfg.name
        self.gliner_spans = gliner_spans or []
        self.secret_tool_spans = secret_tool_spans or []
        self.dictionary: dict[str, str] = {}  # variant -> label (exposed for analysis; never written to disk)

    # ------------------------------------------------------------------ main
    def detect(self, docs: list[Document]) -> list[Span]:
        cfg = self.cfg
        by_path = {d.path: d for d in docs}
        spans: list[Span] = RuleDetector(cfg.rules, "rules").detect(docs)
        if cfg.use_secret_tools:
            spans += self.secret_tool_spans
        if cfg.use_gliner:
            spans += self._filter_gliner(by_path)
        allow = self._attribution_allowlist(docs) if cfg.attribution_allowlist else set()
        if cfg.attribution_allowlist:
            spans = [s for s in spans if not ATTRIBUTION_FILES.search(s.file) or s.category == "SECRET"]
        spans = [s for s in spans if s.text.strip().lower() not in allow]
        if cfg.generalize:
            from .generalize import generalized_spans
            spans += [s for s in generalized_spans(docs, cfg.rules) if s.text.strip().lower() not in allow
                      and not ATTRIBUTION_FILES.search(s.file)]
        if cfg.propagate:
            spans += self._propagate(docs, spans, allow)
        if cfg.shape_induction:
            spans += self._shape_induction(docs, spans)
        if cfg.propagate:
            spans += self._org_urls(docs)
        spans = [s for s in spans if s.text.strip().lower() not in allow]
        if cfg.code_guard:
            spans = code_guard(spans, by_path)
        if cfg.link_name_parts:
            spans = self._link_name_parts(spans)
        if cfg.encodings:
            from .encodings import EncodingDetector
            if not self.dictionary:
                self._variants(spans)
            self.encoding_detector = EncodingDetector(self.dictionary, extra_codecs=cfg.generalize)
            enc = self.encoding_detector.detect(docs)
            # an encoded token replaces any plain-text partial detections inside it
            spans = [s for s in spans if not any(e.file == s.file and e.start <= s.start and s.end <= e.end
                                                  for e in enc)] + enc
        return resolve_overlaps(spans)

    def _link_name_parts(self, spans: list[Span]) -> list[Span]:
        """A standalone first/last-name value is identifying only if it belongs to a resolved person entity
        (a confidently detected full name elsewhere in the repo); unlinked ones (e.g. 'Barry' in upstream test
        factories) are left alone, which avoids rewriting fictional test data inconsistently."""
        firsts, lasts = set(), set()
        for s in spans:
            if s.label == "PERSON" and s.score >= 0.7:
                toks = s.text.replace(",", " ").split()
                if len(toks) >= 2:
                    if "," in s.text:
                        lasts.add(fold(toks[0]).lower()); firsts.add(fold(toks[-1]).lower())
                    else:
                        firsts.add(fold(toks[0]).lower()); lasts.add(fold(toks[-1]).lower())
        out = []
        for s in spans:
            v = fold(s.text.strip()).lower()
            if s.label == "PERSON_FIRST" and v not in firsts:
                continue
            if s.label == "PERSON_LAST" and v not in lasts:
                continue
            out.append(s)
        return out

    # ------------------------------------------------------------------ neural NER filtering
    def _filter_gliner(self, by_path: dict[str, Document]) -> list[Span]:
        out = self._shape_filter(by_path)
        if self.cfg.dict_filter:
            out = [s for s in out if not is_dictionary_phrase(s.text)]
        if self.cfg.adjudicator is not None:
            lo, hi = self.cfg.adjudicate_band
            band = [s for s in out if lo <= s.score < hi]
            keep_band = self.cfg.adjudicator(band, by_path) if band else []
            rejected = {(s.file, s.start, s.end) for s, k in zip(band, keep_band) if not k}
            self.adjudicated = len(band)
            out = [s for s in out if (s.file, s.start, s.end) not in rejected]
        return out

    def _shape_filter(self, by_path: dict[str, Document]) -> list[Span]:
        out = []
        lo = min(self.cfg.gliner_person_th, self.cfg.adjudicate_band[0]) if self.cfg.adjudicator else self.cfg.gliner_person_th
        lo_org = min(self.cfg.gliner_org_th, self.cfg.adjudicate_band[0]) if self.cfg.adjudicator else self.cfg.gliner_org_th
        for s in self.gliner_spans:
            d = by_path.get(s.file)
            if d is None:
                continue
            txt = s.text.strip()
            if s.label == "PERSON" and s.score >= lo:
                if looks_like_person(txt, self.cfg.generalize) and not re.search(r"[_\d]", txt):
                    out.append(Span(s.file, s.start, s.end, "PERSON", s.score, "gliner:person", txt))
            elif s.label == "ORG" and s.score >= lo_org:
                if " " in txt and txt[0].isupper() and ORG_SUFFIX.search(txt) and not re.search(r"[_\d(){}\[\]=]", txt):
                    out.append(Span(s.file, s.start, s.end, "ORG", s.score, "gliner:org", txt))
            elif s.label == "STREET_ADDRESS" and s.score >= 0.8 and re.match(r"^\d{1,4} \w", txt):
                out.append(Span(s.file, s.start, s.end, "STREET_ADDRESS", s.score, "gliner:address", txt))
        return out

    def _attribution_allowlist(self, docs: list[Document]) -> set[str]:
        """Names/emails in licence and attribution files must be preserved (licence compliance)."""
        allow: set[str] = set()
        for d in docs:
            if ATTRIBUTION_FILES.search(d.path):
                for m in re.finditer(rf"{NAME_TOKEN}(?: (?:van |de |von )?{NAME_TOKEN}){{1,2}}", d.text):
                    allow.add(m.group(0).lower())
                for m in re.finditer(r"[\w.+-]+@[\w.-]+\.\w+", d.text):
                    allow.add(m.group(0).lower())
        return allow

    # ------------------------------------------------------------------ entity resolution + propagation
    def _variants(self, spans: list[Span]) -> dict[str, str]:
        var: dict[str, str] = {}
        for s in spans:
            v = s.text.strip()
            if s.score < 0.7 or not v:
                continue
            if s.label == "EMAIL":
                var[v] = "EMAIL"
                local, _, dom = v.partition("@")
                dom_l = dom.lower()
                if not RESERVED_EMAIL_DOMAINS.search(dom_l) and dom_l not in PUBLIC_DOMAINS:
                    var[dom_l] = "DOMAIN"
                if len(local) >= 7 and re.search(r"[._]", local):
                    var[local] = "USERNAME"
            elif s.label == "PERSON" and looks_like_person(v, self.cfg.generalize):
                if self.cfg.generalize and "," in v:  # canonicalize "Last, First" / "LAST, First"
                    last_, first_ = (x.strip() for x in v.split(","))
                    v = f"{first_} {last_.capitalize() if last_.isupper() else last_}"
                parts = v.split()
                first, last = parts[0], parts[-1]
                forms = {v, fold(v), fold_simple(v), f"{last}, {first}", f"{last.upper()}, {first}", f"{first[0]}. {last}"}
                if self.cfg.generalize:  # short and inverted forms used in notes, tickets and exports
                    forms |= {f"{first} {last[0]}.", f"{last}, {first[0]}.", f"{last.upper()} {first}", f"{last.upper()}, {first}"}
                for fl, ll in {(fold(first).lower(), fold(last).lower()), (fold_simple(first).lower(), fold_simple(last).lower())}:
                    forms |= {f"{fl[0]}{ll}", f"{fl}.{ll}", f"{fl}_{ll}", f"{ll}{fl[0]}"}
                if len(last) >= 6 and last.lower() not in ENGLISH and fold(last).lower() not in ENGLISH:
                    forms |= {last, fold(last), fold_simple(last)}
                for f in forms:
                    if len(f) >= 5:
                        var.setdefault(f, "PERSON")
            elif s.label in ("INTERNAL_HOST",):
                labels = v.lower().split(".")
                if len(labels) >= 2:
                    var[".".join(labels[-2:])] = "DOMAIN"
            elif s.label in ("ORG",) and s.score >= 0.75:
                var[v] = "ORG"
                head = v.split()[0]
                if len(head) >= 6 and head.lower() not in ENGLISH:
                    var[head.upper() + "_"] = "ORG"  # identifier prefix (e.g. ACME_ACCOUNT)
            elif s.label in ("CUSTOMER_ID", "IBAN", "PAYMENT_CARD", "PHONE", "PROJECT_CODE"):
                if len(v) >= 6:
                    var[v] = s.label
            elif s.label in ("SECRET", "PASSWORD", "URL_CREDENTIAL"):
                if s.score >= 0.85 and len(v) >= 10 and shannon(v) >= 3.0 and not re.search(r"[()\[\]{} ]", v):
                    var[v] = s.label
        # Vendor/org slug: a corporate domain "acme.com" also yields hosts like "jira.acme.com" (handled by
        # boundary matching on the domain string) and the bare word "Acme" when capitalized.
        for v, lab in list(var.items()):
            if lab == "DOMAIN":
                slug = v.split(".")[0]
                if len(slug) >= 6 and "-" not in slug and slug not in ENGLISH:
                    var.setdefault(slug.capitalize(), "ORG")
        self.dictionary = var
        return var

    def _propagate(self, docs: list[Document], spans: list[Span], allow: set[str]) -> list[Span]:
        var = {k: v for k, v in self._variants(spans).items() if k.lower() not in allow}
        if not var:
            return []
        A = ahocorasick.Automaton()
        for k, lab in var.items():
            key = k.lower()
            A.add_word(key, (key, k, lab))
        A.make_automaton()
        out = []
        for d in docs:
            if ATTRIBUTION_FILES.search(d.path):
                continue
            low = d.text.lower()
            if len(low) != len(d.text):
                continue
            for end, (key, orig, lab) in A.iter(low):
                s = end - len(key) + 1
                e = end + 1
                before = d.text[s - 1] if s > 0 else " "
                after = d.text[e] if e < len(d.text) else " "
                if key.endswith("_"):  # identifier prefix
                    if before.isalnum() or before == "_":
                        continue
                    e -= 1
                elif before.isalnum() or (lab != "DOMAIN" and (before == "_" or after == "_")):
                    continue
                elif after.isalnum() and not (self.cfg.generalize and lab == "PERSON" and after.isdigit()
                                              and " " not in orig and orig.islower()):
                    continue  # v4: usernames may carry a numeric suffix ("jdoe7")
                if lab == "DOMAIN" and before not in " .@/'\"`=:,([\n\t":
                    continue
                if lab == "PERSON" and " " not in orig and orig[:1].isupper() and not d.text[s:e][:1].isupper():
                    continue  # bare surname only when capitalized in text
                out.append(Span(d.path, s, e, lab, 0.8, "propagate", d.text[s:e]))
        return out

    def _org_urls(self, docs: list[Document]) -> list[Span]:
        doms = [k for k, v in self.dictionary.items() if v == "DOMAIN"]
        if not doms:
            return []
        path_chars = r"[^\s'\"<>)\]?]*" if self.cfg.generalize else r"[^\s'\"<>)\]]*"  # v4: stop before the query
        rx = re.compile(r"https?://(?:[\w-]+\.)*(?:" + "|".join(re.escape(d) for d in doms) + r")(?::\d+)?(?:/" + path_chars + ")?", re.I)
        out = []
        for d in docs:
            for m in rx.finditer(d.text):
                out.append(Span(d.path, m.start(), m.end(), "INTERNAL_URL", 0.8, "org_url", m.group(0)))
        return out

    def _shape_induction(self, docs: list[Document], spans: list[Span]) -> list[Span]:
        """Learn identifier shapes from confidently detected IDs (e.g. 'KM-C123456' -> [A-Z]{2}-C\\d{6})."""
        shapes: set[str] = set()
        for s in spans:
            if s.label == "CUSTOMER_ID" and s.score >= 0.8:
                v = s.text.strip()
                m = re.fullmatch(r"([A-Z]+)([-_/]?)([A-Z]*)(\d{4,})", v)
                if m:
                    shapes.add(rf"\b{m.group(1)}{re.escape(m.group(2))}{m.group(3)}\d{{{len(m.group(4))}}}\b")
        out = []
        for sh in shapes:
            rx = re.compile(sh)
            for d in docs:
                for m in rx.finditer(d.text):
                    out.append(Span(d.path, m.start(), m.end(), "CUSTOMER_ID", 0.8, "shape", m.group(0)))
        return out
