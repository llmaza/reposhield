"""Method v4, approach B: independent post-transformation verification, repair and risk-based quarantine.

Runs on the RELEASE (the sanitized output directory), not on the detector's spans, so it can catch what the
detector never saw. Signals per released file (lines byte-identical to the public upstream are ignored):

  residual  - an original value the pipeline replaced elsewhere still occurs here, also after normalization
              (case-folding, separator stripping), i.e. a missed surface form of a known entity;
  validator - an independent validator fires on a value that is not a surrogate the pipeline produced:
              e-mail (non-reserved), IBAN in any case/spacing, Luhn card, strong credential formats;
  decoded   - a token decodes (base64/hex/percent/escapes/entities/byte lists) to a residual or validator hit.

Modes:
  repair      - replace residual originals (exact, case-insensitive, separator-normalized) by their surrogates;
  quarantine  - drop every flagged NON-CODE artifact from the release. Flagged code files are kept (dropping them
                breaks the build) and reported as `flagged_kept`. History is squashed to the gated tree, so the
                quarantined content cannot survive in git objects.
Rejected artifacts are always listed (count + path) in the result; they are never counted as sanitized.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

from .bench.locate import iter_text_files
from .detectors.encodings import CODECS, EXTRA_CODECS
from .detectors.rules import (CARD_RE, EMAIL_RE, PUBLIC_TEST_CARDS, RESERVED_EMAIL_DOMAINS, SECRET_PATTERNS, iban_ok,
                              luhn_ok)

CODE_SUFFIXES = (".py", ".js", ".ts", ".kt", ".swift", ".go", ".java", ".rb", ".php", ".html", ".txt")
IBAN_LOOSE_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]{2}\d{2}(?:[ ]?[A-Za-z0-9]{4}){2,7}(?:[ ]?[A-Za-z0-9]{1,3})?(?![A-Za-z0-9])")
SENSITIVE_LABELS = {"SECRET", "PASSWORD", "URL_CREDENTIAL", "PRIVATE_KEY", "ENCODED", "EMAIL", "IBAN", "PAYMENT_CARD",
                    "PHONE", "PERSON", "PERSON_FIRST", "PERSON_LAST", "CUSTOMER_ID", "STREET_ADDRESS", "USERNAME"}


def _skeleton(s: str) -> tuple[str, list[int]]:
    keep = [(i, c.lower()) for i, c in enumerate(s) if c.isalnum()]
    return "".join(c for _, c in keep), [i for i, _ in keep]


class ReleaseGate:
    def __init__(self, docs, transformer, public_base: Path | None = None) -> None:
        by_path = {d.path: d for d in docs}
        self.pairs: dict[str, str] = {}
        for path, s, e, lab, rep in transformer.records:
            if lab not in SENSITIVE_LABELS or path not in by_path:  # history-only records carry pseudo-paths
                continue
            orig = by_path[path].text[s:e].strip()
            if len(orig) >= 6 and orig != rep:
                self.pairs.setdefault(orig, rep)
        self.surrogates = {r.lower() for r in self.pairs.values()}
        self.skel = {}
        for o, r in self.pairs.items():
            sk, _ = _skeleton(o)
            if len(sk) >= 8:
                self.skel.setdefault(sk, (o, r))
        self.public_base = public_base

    # ---------------------------------------------------------------- signals
    def _upstream_lines(self, rel: str) -> set[str]:
        if not self.public_base:
            return set()
        p = self.public_base / rel
        try:
            return set(p.read_text(encoding="utf-8").splitlines()) if p.is_file() else set()
        except (UnicodeDecodeError, OSError):
            return set()

    def _hits(self, text: str) -> list[tuple[str, str]]:
        out = []
        low = text.lower()
        for o in self.pairs:
            if o.lower() in low:
                out.append(("residual", o[:3] + "…"))
        sk, _ = _skeleton(text)
        for k in self.skel:
            if k in sk:
                out.append(("residual_norm", k[:3] + "…"))
        for m in EMAIL_RE.finditer(text):
            v = m.group(0).lower()
            if not RESERVED_EMAIL_DOMAINS.search(v.rsplit("@", 1)[1]) and v not in self.surrogates \
                    and not any(v in s or s in v for s in self.surrogates):
                out.append(("validator:email", ""))
        for m in IBAN_LOOSE_RE.finditer(text):
            v = m.group(0)
            if iban_ok(v.replace(" ", "").upper()) and v.lower() not in self.surrogates \
                    and v.replace(" ", "").lower() not in {s.replace(" ", "") for s in self.surrogates}:
                out.append(("validator:iban", ""))
        for m in CARD_RE.finditer(text):
            digits = re.sub(r"\D", "", m.group(0))
            if 13 <= len(digits) <= 19 and luhn_ok(digits) and digits not in PUBLIC_TEST_CARDS \
                    and not digits.startswith(("978", "979")) and m.group(0).lower() not in self.surrogates:
                out.append(("validator:card", ""))
        for name, rx in SECRET_PATTERNS:
            for m in rx.finditer(text):
                v = m.group(0)
                if "EXAMPLE" not in v and not re.search(r"X{8,}", v) and v.lower() not in self.surrogates:
                    out.append((f"validator:{name}", ""))
        return out

    def scan_text(self, text: str, upstream: set[str]) -> list[tuple[str, str]]:
        own = "\n".join(ln for ln in text.splitlines() if ln not in upstream)
        hits = self._hits(own)
        for name, rx, dec, _strong in CODECS[:7] + EXTRA_CODECS:  # signature-bearing codecs only
            for m in rx.finditer(own):
                d = dec(m.group(0))
                if d and d != m.group(0):
                    hits += [(f"decoded:{name}:{h}", x) for h, x in self._hits(d)]
        return hits

    # ---------------------------------------------------------------- repair
    def repair_text(self, text: str) -> str:
        for o, r in sorted(self.pairs.items(), key=lambda kv: -len(kv[0])):
            if o.lower() in text.lower():
                text = re.sub(r"(?<![\w])" + re.escape(o) + r"(?![\w])", lambda _m, r=r: r, text, flags=re.I)
        sk, idx = _skeleton(text)
        for k, (o, r) in sorted(self.skel.items(), key=lambda kv: -len(kv[0])):
            i = sk.find(k)
            while i >= 0:
                s, e = idx[i], idx[i + len(k) - 1] + 1
                if (s == 0 or not text[s - 1].isalnum()) and (e >= len(text) or not text[e].isalnum()):
                    text = text[:s] + r + text[e:]
                    sk, idx = _skeleton(text)
                    i = sk.find(k)
                else:
                    i = sk.find(k, i + 1)
        return text

    # ---------------------------------------------------------------- apply to a release
    def apply(self, out: Path, mode: str) -> dict:
        repaired, flagged, quarantined, kept = [], [], [], []
        for rel, text in list(iter_text_files(out)):
            if rel == "REPOSHIELD_REPORT.json":
                continue
            up = self._upstream_lines(rel)
            if "repair" in mode:
                new = self.repair_text(text)
                if new != text:
                    (out / rel).write_text(new, encoding="utf-8")
                    repaired.append(rel)
                    text = new
            hits = self.scan_text(text, up)
            if not hits:
                continue
            flagged.append((rel, sorted({h for h, _ in hits})))
            if "quarantine" in mode:
                if rel.endswith(CODE_SUFFIXES) or rel.startswith("tests/"):
                    kept.append(rel)
                else:
                    (out / rel).unlink()
                    quarantined.append(rel)
        if quarantined and (out / ".git").exists():  # squash history to the gated tree
            shutil.rmtree(out / ".git")
            g = ["git", "-C", str(out), "-c", "user.name=reposhield", "-c", "user.email=release@reposhield.invalid"]
            subprocess.run([*g[:3], "init", "-q"], check=True)
            subprocess.run([*g, "add", "-A"], check=True)
            subprocess.run([*g, "commit", "-qm", "Sanitized release"], check=True)
        return {"mode": mode, "repaired_files": len(repaired), "flagged_files": len(flagged),
                "quarantined": sorted(quarantined), "flagged_kept": sorted(kept),
                "signals": {r: h for r, h in flagged}, "history_squashed": bool(quarantined)}
