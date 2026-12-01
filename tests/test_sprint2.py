"""Unit tests for sprint-2 components: v4 generalization (approach A) and the release gate (approach B).
All values are synthetic and non-functional."""

from reposhield.detectors.encodings import EncodingDetector, _dec_htmlent, _dec_intlist, _enc
from reposhield.detectors.generalize import generalized_spans, reassembled_secret_spans
from reposhield.detectors.rules import RuleConfig, RuleDetector, looks_like_person
from reposhield.types import Document


def doc(text, path="x.txt", kind="text"):
    return Document(path=path, text=text, kind=kind, role="other")


def test_generalized_person_shapes():
    assert not looks_like_person("Anna-Lena Testperson")          # v1-v3 behaviour kept by default
    assert looks_like_person("Anna-Lena Testperson", True)
    assert looks_like_person("TESTPERSON, Mia", True)
    assert not looks_like_person("Order Placed, Today", True)


def test_structural_kv_and_pairs():
    text = "PGPASSWORD=Nf4kZ8unitPw\n- name: EXAMPLE_SERVICE_TOKEN\n  value: \"c0ffee0123456789abcdef0123456789\"\n"
    labels = {(s.label, s.text) for s in generalized_spans([doc(text, "ops/cron.crontab")], RuleConfig(generalized=True))}
    assert ("SECRET", "Nf4kZ8unitPw") in labels
    assert ("SECRET", "c0ffee0123456789abcdef0123456789") in labels


def test_hex_value_is_not_an_identifier_in_v4():
    d = doc('TOKEN = "c0ffee0123456789abcdef0123456789"\n', "cfg.py", "python")
    assert not [s for s in RuleDetector(RuleConfig()).detect([d]) if s.label == "SECRET"]       # v3 miss, kept
    assert [s for s in RuleDetector(RuleConfig(generalized=True)).detect([d]) if s.label == "SECRET"]


def test_lowercase_iban_and_reassembly():
    spans = generalized_spans([doc("refund to gb82west12345698765432 please")])
    assert any(s.label == "IBAN" for s in spans)
    kt = 'val A = "sk_live_Zq0wUnit"\nval B = "Tz9pFakeVal01"\nval C = "Qr7mFakeVal02"\nfun k() = A + B + C\n'
    assert len(reassembled_secret_spans(doc(kt, "a.kt"))) == 3


def test_extra_codecs_roundtrip():
    s = "xoxb-123456789012-abcdefABCDEF"
    ints = ", ".join(str(ord(c)) for c in s)
    assert _dec_intlist(ints) == s and _enc("intlist", s, ints) == ints
    ent = "".join(f"&#{ord(c)};" for c in "ops@corp-mail.example")
    assert _dec_htmlent(ent) == "ops@corp-mail.example"
    found = EncodingDetector({}, extra_codecs=True).detect([doc(f"let t: [UInt8] = [{ints}]")])
    assert found and found[0].source == "encoded:intlist"


def test_gate_repairs_residual_original(tmp_path):
    from reposhield.gate import ReleaseGate

    class Tr:  # minimal transformer stand-in: one recorded replacement
        records = [("a.txt", 0, 22, "IBAN", "GB33BUKB20201555555555")]
    d = doc("GB82WEST12345698765432", "a.txt")
    g = ReleaseGate([d], Tr())
    (tmp_path / "notes.md").write_text("account gb82 west 1234 5698 7654 32\n")
    res = g.apply(tmp_path, "repair")
    assert res["repaired_files"] == 1
    assert "west" not in (tmp_path / "notes.md").read_text().lower()
