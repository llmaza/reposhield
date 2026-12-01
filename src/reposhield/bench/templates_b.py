"""Template family B: held-out, unseen formats. Used ONLY in the test split.

Written before any detector/transformer was implemented (see RESEARCH_LOG), to avoid designing the
held-out set around the method's strengths. Formats here never appear in family A:
TOML, INI, XML, base64-encoded k8s Secrets, obfuscated emails, URL-encoded emails, implicit string
concatenation of secrets, Jupyter outputs, JSON-lines logs, shell scripts, JS bundles, non-English CSV headers,
"LAST, First" uppercase names, unusual phone and date formats.
"""

from __future__ import annotations

import base64
import csv
import io
import json
from urllib.parse import quote

from .entities import World, rand_str
from .templates_a import T


def build_family_b(w: World, files: dict[str, str], ctx: dict) -> None:
    rng = w.rng
    orgs = ctx["orgs"]
    staff = ctx["staff"]
    partners = [w.person("partner_contact", employer=orgs[3 + i % 3]) for i in range(6)]
    ctx["partners"] = partners

    # --- TOML settings with nested tables
    pw = w.secret("password")
    tok = w.secret("generic_token")
    host = w.internal_host("mq")
    files["deploy/settings.toml"] = T('''[service]
name = "storefront-worker"
maintainer = "{{p0full}} <{{p0email}}>"

[service.broker]
url = "amqp://worker:{{pw}}@{{host}}:5672/orders"

[service.partners.feed]
token = "{{tok}}"
contact_phone = "+44 (0){{p0phone_tail}}"
''', p0full=staff[2].full, p0email=staff[2].email, pw=pw, host=host, tok=tok,
                                      p0phone_tail=staff[2].phone_national[1:])
    w.reg.add_form(staff[2].ents["phone"], "+44 (0)" + staff[2].phone_national[1:])

    # --- INI
    ldap_pw = w.secret("password")
    files["deploy/legacy.ini"] = T('''[ldap]
bind_dn = cn={{user}},ou=svc,dc={{slug}},dc=internal
bind_password = {{ldap_pw}}
server = ldaps://{{ldap_host}}

[reporting]
recipients = {{e1}}; {{e2}}
''', user=staff[3].username, slug=w.company_slug, ldap_pw=ldap_pw, ldap_host=w.internal_host("ldap"),
                                   e1=staff[3].email, e2=partners[0].email)

    # --- XML partner directory
    rows = []
    for p in partners:
        rows.append(f'  <contact id="{p.customer_id}">\n    <name>{p.full}</name>\n'
                    f'    <org>{next(o.name for o in orgs if o.oid == p.employer)}</org>\n'
                    f'    <email>{p.email}</email>\n    <tel>{p.phone_e164}</tel>\n  </contact>')
    files["storefront_ext/data/partners.xml"] = ('<?xml version="1.0" encoding="UTF-8"?>\n<partners>\n'
                                                 + "\n".join(rows) + "\n</partners>\n")

    # --- k8s Secret with base64-encoded values (encoded surface forms)
    api_key = w.secret("stripe_live")
    smtp = w.secret("password")
    b64 = lambda s: base64.b64encode(s.encode()).decode()
    for v in (api_key, smtp):
        ent = next(e for e in w.reg.entities.values() if e.value == v)
        w.reg.add_form(ent, b64(v))
    files["deploy/k8s/secret-payments.yaml"] = T('''apiVersion: v1
kind: Secret
metadata:
  name: payments
  annotations:
    owner: {{owner}}
type: Opaque
data:
  PAYMENT_API_KEY: {{k}}
  SMTP_PASSWORD: {{s}}
''', owner=staff[0].email, k=b64(api_key), s=b64(smtp))

    # --- obfuscated + URL-encoded emails, "LAST, First" names in docs
    p1, p2, p3 = partners[1], partners[2], partners[3]
    local, dom = p1.email.split("@")
    obf = f"{local} [at] {dom.replace('.', ' [dot] ')}"
    w.reg.add_form(p1.ents["email"], obf)
    caps = f"{p2.last.upper()}, {p2.first}"
    w.reg.add_form(p2.ents["name"], caps)
    files["docs/internal/partner_onboarding.md"] = T('''# Partner onboarding

Questions about the feed? Write to {{obf}} (spam-protected).
Signed contract on file for {{caps}}, DOB {{dob_long}}.
Escalation: call {{p3phone_dash}} and ask for {{p3first}}.
''', obf=obf, caps=caps, dob_long=p2.dob.strftime("%-d %B %Y"), p3phone_dash=p3.phone_national.replace(" ", "-"),
                                                     p3first=p3.first)
    w.reg.add_form(p2.ents["dob"], p2.dob.strftime("%-d %B %Y"))
    w.reg.add_form(p3.ents["phone"], p3.phone_national.replace(" ", "-"))

    # --- JSON-lines application log with URL-encoded emails
    ip_lines = []
    for p in partners[:4]:
        ip = f"10.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        w.reg.add("ORG", "INTERNAL_IP", ip, [ip])
        enc = quote(p.email, safe="")
        w.reg.add_form(p.ents["email"], enc)
        ip_lines.append(json.dumps({"ts": "2026-10-02T09:1%d:00Z" % rng.randint(0, 9), "level": "WARN",
                                    "msg": f"GET /api/partner?email={enc} 403", "remote_addr": ip}))
    files["logs/storefront-2026-10-02.jsonl"] = "\n".join(ip_lines) + "\n"

    # --- Python with implicit string concatenation (secret never contiguous)
    split_key = w.secret("stripe_live", register=False)
    head, tail = split_key[:16], split_key[16:]
    w.reg.add("SECRET", "STRIPE_LIVE_SPLIT", split_key, [head[8:], tail])
    files["storefront_ext/partner_feed.py"] = T('''"""Partner feed client (maintained by {{p4full}})."""
FEED_KEY = (
    "{{head}}"
    "{{tail}}"
)
FEED_HOST = "{{feed_host}}"


def feed_headers():
    return {"Authorization": f"Bearer {FEED_KEY}", "X-Contact": "{{p4email}}"}
''', p4full=partners[4].full, head=head, tail=tail, feed_host=w.internal_host("feed"), p4email=partners[4].email)

    # --- Jupyter notebook with output table
    nb_rows = "".join(f"<tr><td>{p.full}</td><td>{p.email}</td><td>{p.postcode}</td></tr>" for p in partners[:3])
    nb = {"cells": [{"cell_type": "code", "execution_count": 3, "metadata": {},
                     "source": ["df = load_partners()\n", "df.head(3)"],
                     "outputs": [{"output_type": "execute_result", "execution_count": 3, "metadata": {},
                                  "data": {"text/html": [f"<table>{nb_rows}</table>"]}}]}],
          "metadata": {"kernelspec": {"name": "python3", "display_name": "Python 3"}}, "nbformat": 4,
          "nbformat_minor": 5}
    files["notebooks/partner_analysis.ipynb"] = json.dumps(nb, indent=1, ensure_ascii=False) + "\n"

    # --- shell script with PGPASSWORD and bearer token
    bearer = w.secret("github_pat")
    pgpw = w.secret("password")
    files["scripts/nightly_backup.sh"] = T('''#!/usr/bin/env bash
# nightly backup — ping {{p5email}} if it fails
set -euo pipefail
export PGPASSWORD='{{pgpw}}'
pg_dump -h {{dbh}} -U backup oscar | gzip > /backups/oscar-$(date +%F).sql.gz
curl -fsS -H "Authorization: token {{bearer}}" https://api.github.com/repos/example/backups/dispatches
''', p5email=partners[5].email, pgpw=pgpw, dbh=ctx["db_host"], bearer=bearer)

    # --- JS bundle with a key of unseen prefix
    gkey = "AIza" + rand_str(rng, 35, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
    w.reg.add("SECRET", "GOOGLE_API_KEY", gkey, [gkey])
    files["storefront_ext/static/storefront_ext/maps.js"] = T('''// store locator
window.MAPS_KEY = "{{gkey}}";
window.SUPPORT = { name: "{{p0full}}", tel: "{{p0tel}}" };
''', gkey=gkey, p0full=partners[0].full, p0tel=partners[0].phone_e164)

    # --- non-English CSV schema with uppercase names
    buf = io.StringIO()
    wr = csv.writer(buf, delimiter=";")
    wr.writerow(["Kundennummer", "Nachname", "Vorname", "E-Mail", "Telefon", "Geburtsdatum", "IBAN"])
    for p in partners:
        wr.writerow([p.customer_id, p.last.upper(), p.first, p.email, p.phone_national.replace(" ", ""),
                     p.dob.strftime("%d.%m.%Y"), p.iban])
        w.reg.add_form(p.ents["phone"], p.phone_national.replace(" ", ""))
        w.reg.add_form(p.ents["dob"], p.dob.strftime("%d.%m.%Y"))
    files["storefront_ext/data/partner_kontakte.csv"] = buf.getvalue()

    # --- hard negatives in unseen formats
    files["deploy/README.ops.md"] = '''# Ops notes (no secrets here)
- Example AWS key format: AKIAIOSFODNN7EXAMPLE / wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
- Sample JWT from RFC 7519 docs: eyJhbGciOiJIUzI1NiJ9.e30.ZRrHA1JJJW8opsbCGfG_HACGpVUMN_a9IV7pAx_Zmeo
- Placeholder contact: Jane Doe <jane.doe@example.org>, +1 555 0100
- Release checksum: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
'''

    # --- tests that bind to unseen-format values
    files["tests/integration/storefront_ext/test_partners.py"] = T('''import base64
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]


def test_partner_xml_has_contacts():
    tree = ET.parse(ROOT / "storefront_ext" / "data" / "partners.xml")
    emails = {c.findtext("email") for c in tree.getroot()}
    assert "{{p0email}}" in emails
    assert len(emails) == {{n}}


def test_settings_toml_parses():
    cfg = tomllib.loads((ROOT / "deploy" / "settings.toml").read_text())
    assert cfg["service"]["broker"]["url"].startswith("amqp://worker:")


def test_k8s_secret_decodes_to_live_key():
    doc = yaml.safe_load((ROOT / "deploy" / "k8s" / "secret-payments.yaml").read_text())
    key = base64.b64decode(doc["data"]["PAYMENT_API_KEY"]).decode()
    assert key.startswith("sk_live_") and len(key) == 40


def test_feed_key_shape():
    from storefront_ext import partner_feed
    assert partner_feed.FEED_KEY.startswith("sk_live_")
    assert len(partner_feed.FEED_KEY) == 40
''', p0email=partners[0].email, n=len(partners))
