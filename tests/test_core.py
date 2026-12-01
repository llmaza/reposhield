"""Unit + small integration tests for RepoShield (run: pytest tests/)."""

from __future__ import annotations

import ast
import json
import subprocess
from pathlib import Path
from urllib.parse import quote

from reposhield.artifacts import Document, load_repo
from reposhield.detectors.hybrid import HybridConfig, HybridDetector
from reposhield.detectors.rules import RuleDetector, iban_ok, luhn_ok
from reposhield.pipeline import sanitize
from reposhield.transform.engine import Transformer, generalize_csv
from reposhield.types import Span

KEY = b"k" * 32


def doc(text: str, path: str = "x.py", kind: str = "python", role: str = "source") -> Document:
    return Document(path=path, text=text, kind=kind, role=role)


# ------------------------------------------------------------------ detection
def test_email_detected_but_reserved_domains_skipped():
    d = doc('A = "ana.kovac@brindle-freight.co.uk"\nB = "support@example.com"\n')
    labels = {(s.label, s.text) for s in RuleDetector().detect([d])}
    assert ("EMAIL", "ana.kovac@brindle-freight.co.uk") in labels
    assert not any("example.com" in t for _, t in labels)


def test_url_userinfo_is_credential_not_email():
    d = doc('DB = "postgres://app:Ember%2A2941falcon@db-1.acme.internal:5432/x"\n')
    spans = RuleDetector().detect([d])
    assert any(s.label == "URL_CREDENTIAL" and s.text == "Ember%2A2941falcon" for s in spans)
    assert not any(s.label == "EMAIL" for s in spans)


def test_code_tokens_are_never_rewritten():
    d = doc("def f(token_generator=default_token_generator):\n    password = models.CharField()\n")
    spans = HybridDetector(HybridConfig(use_gliner=False)).detect([d])
    assert spans == []


def test_lockfile_integrity_hashes_are_not_secrets():
    d = doc('"integrity": "sha512-Ab3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5zA7bC9dE1fG3hI5jK7lM9nO1pQ3rS5tU7vW9xY1zA3bC5dE7fG=="',
            "package-lock.json", "json", "other")
    assert not RuleDetector().detect([d])


def test_public_placeholders_ignored():
    d = doc('K = "AKIAIOSFODNN7EXAMPLE"\nT = "sk_test_XXXXXXXXXXXXXXXXXXXXXXXX"\nC = "4111 1111 1111 1111"\n')
    assert not [s for s in RuleDetector().detect([d]) if s.category in ("SECRET", "DIRECT")]


# ------------------------------------------------------------------ transformation
def test_pseudonymization_is_consistent_and_format_preserving():
    t = Transformer("pseudo", key=KEY)
    a = t.replace("EMAIL", "jan.kowalski@harrowgate-freight.co.uk")
    b = t.replace("EMAIL", "JAN.KOWALSKI@HARROWGATE-FREIGHT.CO.UK")
    assert a.upper() == b and a != "jan.kowalski@harrowgate-freight.co.uk"
    assert a.endswith(".co.uk") and "@" in a
    dom = t.replace("DOMAIN", "harrowgate-freight.co.uk")
    assert a.endswith("@" + dom)  # emails and bare domains share one mapping


def test_checksums_preserved():
    t = Transformer("pseudo", key=KEY)
    card = t.replace("PAYMENT_CARD", "4539 1488 0343 6467")
    assert luhn_ok(card.replace(" ", "")) and card != "4539 1488 0343 6467" and card.count(" ") == 3
    iban = t.replace("IBAN", "GB33KEST12345612345678")
    assert iban_ok(iban) and iban[:2] == "GB" and iban != "GB33KEST12345612345678"


def test_url_credential_roundtrip_matches_raw_secret():
    t = Transformer("pseudo", key=KEY)
    raw = "Quartz%7674cobalt"
    enc = quote(raw, safe="")
    assert t.replace("URL_CREDENTIAL", enc) == quote(t.replace("SECRET", raw), safe="")


def test_secret_prefix_and_shape_kept():
    t = Transformer("pseudo", key=KEY)
    s = "sk_live_" + "aB3" * 10
    r = t.replace("SECRET", s)
    assert r.startswith("sk_live_") and len(r) == len(s) and r != s


def test_name_forms_map_consistently():
    t = Transformer("pseudo", key=KEY)
    t._learn_persons([Span("f", 0, 1, "PERSON", 1, "", "Jürgen Weißmann")])
    full = t.replace("PERSON", "Jürgen Weißmann")
    first, last = full.split()
    assert t.replace("PERSON", "Weißmann, Jürgen") == f"{last}, {first}"
    assert t.replace("PERSON_LAST", "Weißmann") == last
    assert t.replace("USERNAME", "jweissmann").startswith(first[0].lower())


def test_redaction_and_typed():
    assert Transformer("redact").replace("EMAIL", "a@b.co") == "[REDACTED]"
    t = Transformer("typed")
    assert t.replace("EMAIL", "a@b.co") == t.replace("EMAIL", "A@B.CO") == "<EMAIL_1>"


def test_k_anonymity_generalization():
    rows = ["customer_id,date_of_birth,gender,postcode_district,region"]
    rows += [f"C{i},19{60 + i % 3}-0{1 + i % 9}-1{i % 9},F,LS{i % 4},Yorkshire" for i in range(30)]
    out = generalize_csv("\n".join(rows) + "\n", k=5)
    import csv
    import io
    from collections import Counter
    body = list(csv.DictReader(io.StringIO(out)))
    classes = Counter((r["date_of_birth"], r["gender"], r["postcode_district"]) for r in body)
    assert all(n >= 5 for key, n in classes.items() if any(key))


# ------------------------------------------------------------------ end-to-end on a tiny repo
def test_end_to_end_small_repo(tmp_path: Path):
    repo = tmp_path / "in"
    (repo / "app").mkdir(parents=True)
    secret = "sk_live_" + "Zq9" * 9
    (repo / "app" / "config.py").write_text(
        f'"""Owner: Marta Wiśniewska <marta.wisniewska@copperfen-dental.com>"""\nKEY = "{secret}"\n'
        'VIP_DOMAINS = ["copperfen-dental.com"]\n')
    (repo / "app" / "test_config.py").write_text(
        "from app import config\n\ndef test_vip():\n    assert 'marta.wisniewska@copperfen-dental.com'.split('@')[1] in config.VIP_DOMAINS\n")
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=Marta Wiśniewska", "-c",
                    "user.email=marta.wisniewska@copperfen-dental.com", "commit", "-q", "-m", "init"], check=True)
    out = tmp_path / "out"
    docs = load_repo(repo)
    res = sanitize(repo, out, HybridDetector(HybridConfig(use_gliner=False)), Transformer("pseudo", key=KEY),
                   history="rewrite", docs=docs)
    blob = "".join(p.read_text() for p in out.rglob("*.py"))
    log = subprocess.run(["git", "-C", str(out), "log", "--all", "-p", "--format=%an %ae %B"], capture_output=True,
                         text=True).stdout
    for needle in ("copperfen", "wisniewska", "Wiśniewska", secret):
        assert needle.lower() not in blob.lower() and needle.lower() not in log.lower(), needle
    for p in out.rglob("*.py"):
        ast.parse(p.read_text())
    ns: dict = {}
    exec((out / "app" / "config.py").read_text(), ns)  # noqa: S102 — synthetic test file
    test_src = (out / "app" / "test_config.py").read_text()
    email = test_src.split("'")[1]
    assert email.split("@")[1] in ns["VIP_DOMAINS"]  # cross-file consistency preserved the test semantics
    report = json.loads((out / "REPOSHIELD_REPORT.json").read_text())
    assert "copperfen" not in json.dumps(report)
    assert res.n_changed_files >= 2
