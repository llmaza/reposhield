"""Wrappers around established open-source detectors (baseline B2).

- Microsoft Presidio (MIT): spaCy NER + pattern recognizers for PII.
- detect-secrets (Apache-2.0): Yelp's plugin-based secret scanner.
- gitleaks (MIT): regex + entropy secret scanner (Go binary, invoked as a subprocess).
- GLiNER (Apache-2.0): span-based zero-shot NER; run through ``gliner_runner`` (GPU on the pod).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

from ..types import Document, Span

PRESIDIO_MAP = {
    "PERSON": "PERSON", "EMAIL_ADDRESS": "EMAIL", "PHONE_NUMBER": "PHONE", "CREDIT_CARD": "PAYMENT_CARD",
    "IBAN_CODE": "IBAN", "IP_ADDRESS": "IP_ADDRESS", "DATE_TIME": "DATE", "LOCATION": "STREET_ADDRESS",
    "UK_NHS": "CUSTOMER_ID", "US_SSN": "CUSTOMER_ID", "CRYPTO": "SECRET", "URL": "INTERNAL_URL",
}


def _line_starts(text: str) -> list[int]:
    starts = [0]
    for i, ch in enumerate(text):
        if ch == "\n":
            starts.append(i + 1)
    return starts


class PresidioDetector:
    name = "presidio"

    def __init__(self, threshold: float = 0.5, max_chars: int = 200_000, entities: list[str] | None = None) -> None:
        from presidio_analyzer import AnalyzerEngine

        self.engine = AnalyzerEngine()
        self.engine.nlp_engine.nlp["en"].max_length = 2_000_000
        self.threshold = threshold
        self.max_chars = max_chars
        self.entities = entities or [k for k in PRESIDIO_MAP if k not in ("URL",)]

    def detect(self, docs: list[Document]) -> list[Span]:
        out: list[Span] = []
        for d in docs:
            if len(d.text) > self.max_chars:
                continue
            for r in self.engine.analyze(text=d.text, language="en", entities=self.entities,
                                         score_threshold=self.threshold):
                label = PRESIDIO_MAP.get(r.entity_type)
                if label:
                    out.append(Span(d.path, r.start, r.end, label, float(r.score), f"presidio:{r.entity_type}",
                                    d.text[r.start:r.end]))
        return out


class DetectSecretsDetector:
    """Uses detect-secrets' own file scanning (default plugins + default heuristic filters)."""

    name = "detect-secrets"

    def detect(self, docs: list[Document], root: Path | None = None) -> list[Span]:
        from detect_secrets.core.scan import scan_file
        from detect_secrets.settings import default_settings

        by_path = {d.path: d for d in docs}
        with tempfile.TemporaryDirectory() as td:
            if root is None:
                root = Path(td) / "src"
                for d in docs:
                    p = root / d.path
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_text(d.text, encoding="utf-8")
            found = []
            with default_settings():
                for d in docs:  # sequential per-file scan (the pooled scan_files hangs on macOS spawn)
                    try:
                        for sec in scan_file(str(root / d.path)):
                            found.append((d.path, sec))
                    except Exception:  # noqa: BLE001
                        continue
        out: list[Span] = []
        for rel, sec in found:
            d = by_path.get(rel)
            val = getattr(sec, "secret_value", None)
            if d is None or not val:
                continue
            starts = _line_starts(d.text)
            ln = max(0, sec.line_number - 1)
            base = starts[ln] if ln < len(starts) else 0
            j = d.text.find(val, base)
            if j < 0:
                continue
            out.append(Span(d.path, j, j + len(val), "SECRET", 0.9, f"detect-secrets:{sec.type}", val))
        return out


class GitleaksDetector:
    name = "gitleaks"

    def __init__(self, binary: str = "gitleaks") -> None:
        self.binary = binary

    def detect(self, docs: list[Document], root: Path | None = None) -> list[Span]:
        by_path = {d.path: d for d in docs}
        with tempfile.TemporaryDirectory() as td:
            if root is None:  # materialize docs
                root = Path(td) / "src"
                for d in docs:
                    p = root / d.path
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_text(d.text, encoding="utf-8")
            rep = Path(td) / "report.json"
            subprocess.run([self.binary, "dir", str(root), "--report-format", "json", "--report-path", str(rep),
                            "--no-banner", "--exit-code", "0", "--log-level", "error", "--max-target-megabytes", "3"],
                           check=True, capture_output=True)
            findings = json.loads(rep.read_text() or "[]")
        out: list[Span] = []
        for f in findings:
            rel = os.path.relpath(f["File"], root) if os.path.isabs(f["File"]) else f["File"]
            rel = rel.replace(str(root) + "/", "")
            d = by_path.get(rel)
            if d is None:
                continue
            secret = f.get("Secret") or ""
            starts = _line_starts(d.text)
            ln = max(0, int(f.get("StartLine", 1)) - 1)
            base = starts[ln] if ln < len(starts) else 0
            first = secret.split("\n")[0]
            j = d.text.find(first, base) if first else -1
            if j < 0:
                continue
            end = j + len(secret) if d.text.startswith(secret, j) else j + len(first)
            out.append(Span(d.path, j, end, "SECRET", 0.9, f"gitleaks:{f.get('RuleID')}", d.text[j:end]))
        return out


class CachedSpans:
    """Spans produced offline (e.g. GLiNER on the GPU pod) loaded from JSONL."""

    def __init__(self, path: Path, name: str, threshold: float = 0.0) -> None:
        self.path, self.name, self.threshold = Path(path), name, threshold

    def detect(self, docs: list[Document]) -> list[Span]:
        valid = {d.path: d for d in docs}
        out = []
        for line in self.path.read_text().splitlines():
            r = json.loads(line)
            d = valid.get(r["file"])
            if d is None or r["score"] < self.threshold:
                continue
            out.append(Span(r["file"], r["start"], r["end"], r["label"], r["score"], self.name,
                            d.text[r["start"]:r["end"]]))
        return out
