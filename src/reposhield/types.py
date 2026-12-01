"""Core data types shared by detectors, transformers and the pipeline."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

# Labels emitted by detectors. Category mapping is used for reporting and policy selection.
LABEL_CATEGORY = {
    "PERSON": "DIRECT", "PERSON_FIRST": "DIRECT", "PERSON_LAST": "DIRECT", "EMAIL": "DIRECT", "PHONE": "DIRECT", "STREET_ADDRESS": "DIRECT", "CUSTOMER_ID": "DIRECT",
    "IBAN": "DIRECT", "PAYMENT_CARD": "DIRECT", "USERNAME": "DIRECT",
    "DATE_OF_BIRTH": "QUASI", "POSTCODE": "QUASI", "DATE": "QUASI",
    "SECRET": "SECRET", "PASSWORD": "SECRET", "PRIVATE_KEY": "SECRET", "URL_CREDENTIAL": "SECRET",
    "ORG": "ORG", "DOMAIN": "ORG", "INTERNAL_HOST": "ORG", "INTERNAL_URL": "ORG", "IP_ADDRESS": "ORG",
    "PROJECT_CODE": "ORG", "ENCODED": "SECRET",
}


@dataclass(frozen=True)
class Span:
    file: str
    start: int
    end: int
    label: str
    score: float = 1.0
    source: str = ""
    text: str = ""

    @property
    def category(self) -> str:
        return LABEL_CATEGORY.get(self.label, "OTHER")


@dataclass
class Document:
    path: str
    text: str
    kind: str  # python | json | yaml | toml | ini | env | csv | sql | markdown | shell | js | xml | notebook | text
    role: str  # source | test | fixture | config | data | docs | ci | other
    upstream_hint: bool = False  # not used for decisions; only for reporting


@dataclass
class Segment:
    """A detection unit with structural context (key name / column header / comment / string literal)."""

    doc: Document
    start: int
    end: int
    kind: str  # string | comment | value | cell | text | line
    key: str = ""  # assignment target, mapping key, or column header
    extra: dict = field(default_factory=dict)

    @property
    def text(self) -> str:
        return self.doc.text[self.start:self.end]


class Detector(Protocol):
    name: str

    def detect(self, docs: list[Document]) -> list[Span]:
        ...
