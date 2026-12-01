"""Template family E (held-out split ``test_e``).

Adds a fulfilment-partner integration, a JVM ledger tool, analytics, localisation and ops material to the
fictional company's repository. All people, organisations, hosts and secrets come from ``entities.World``.

Files written:
    storefront_ext/integrations/fulfilment.py                      Python HTTP client for the warehouse partner API
    storefront_ext/migrations/0007_seed_vip_contacts.py            Django data migration seeding VIP contacts
    storefront_ext/locale/de/LC_MESSAGES/django.po                 German gettext catalogue
    config/feature_flags.toml                                      Feature-flag configuration
    ops/terraform/fulfilment/terraform.tfvars                      Terraform variables for the partner integration
    ops/k8s/ledger-sync-secret.yaml                                Kubernetes Secret manifest
    ops/nginx/fulfilment-proxy.conf                                Nginx reverse-proxy site config
    ops/gcp/bq-export-sa.json                                      Cloud service-account key file
    ops/carrier/manifest_20261028.txt                              Carrier consignment manifest
    tools/ledger-sync/src/main/resources/application-prod.properties  JVM tool production properties
    notebooks/churn_q3.ipynb                                       Jupyter analysis notebook
    docs/fr/support-escalade.md                                    French support escalation guide
    docs/adr/0014-fulfilment-partner.rst                           Architecture decision record
    .github/workflows/nightly-ledger-export.yml                    CI scheduled workflow
"""

from __future__ import annotations

import base64
import json
import string
from urllib.parse import quote

from .entities import Entity, Org, Person, World, ascii_fold, rand_str

MOIS = ["janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre",
        "novembre", "décembre"]


def S(text: str, **kw: object) -> str:
    for k, v in kw.items():
        text = text.replace("@@" + k + "@@", str(v))
    assert "@@" not in text, text[text.index("@@"): text.index("@@") + 40]
    return text


def _b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def _jesc(s: str) -> str:
    """Java .properties / JSON style escaping of non-ASCII characters."""
    return "".join(c if ord(c) < 128 else f"\\u{ord(c):04x}" for c in s)


def _jsonesc(s: str) -> str:
    return json.dumps(s)[1:-1]


def build_family_e(w: World, files: dict[str, str], ctx: dict) -> None:
    rng = w.rng
    reg = w.reg
    staff: list[Person] = ctx["staff"]
    custs: list[Person] = ctx["custs"]
    orgs = ctx["orgs"]
    db_host: str = ctx["db_host"]
    roles: dict[str, str] = {}
    new_people: list[Person] = []

    # ------------------------------------------------------------------ registration helpers
    def mark(e: Entity, form: str) -> str:
        # matching is case-insensitive, so a case variant of an existing form is the same surface form
        known = {f.lower(): f for f in e.forms}
        canon = known.get(form.lower(), form)
        if canon is form:
            reg.add_form(e, form)
        e.meta["family_e"] = True
        fe = e.meta.setdefault("family_e_forms", [])
        if len(canon) >= 4 and canon not in fe:
            fe.append(canon)
        return form

    facets = {
        "name": ("DIRECT", "PERSON_NAME", lambda p: p.full),
        "email": ("DIRECT", "EMAIL", lambda p: p.email),
        "phone": ("DIRECT", "PHONE", lambda p: p.phone_national),
        "address": ("DIRECT", "STREET_ADDRESS", lambda p: p.line1),
        "customer_id": ("DIRECT", "CUSTOMER_ID", lambda p: p.customer_id),
        "dob": ("QUASI", "DATE_OF_BIRTH", lambda p: p.dob.isoformat()),
        "postcode": ("QUASI", "POSTCODE", lambda p: p.postcode),
    }

    def pf(p: Person, facet: str, form: str | None = None) -> str:
        cat, sub, getter = facets[facet]
        form = getter(p) if form is None else form
        e = p.ents.get(facet)
        if e is None:
            e = reg.add(cat, sub, getter(p), [form], owner=p.pid, role=roles.get(p.pid, "family_e"))
            p.ents[facet] = e
        return mark(e, form)

    keyed: dict[str, Entity] = {}

    def kf(key: str, cat: str, sub: str, value: str, form: str | None = None, owner: str | None = None) -> str:
        form = value if form is None else form
        e = keyed.get(key)
        if e is None:
            e = reg.add(cat, sub, value, [form], owner=owner)
            keyed[key] = e
        return mark(e, form)

    def rf(value: str, form: str | None = None) -> str:
        form = value if form is None else form
        for e in reg.entities.values():
            if e.value == value and e.category == "ORG":
                return mark(e, form)
        raise KeyError(value)

    def hard_negative(sub: str, value: str) -> str:
        reg.add("HARD_NEGATIVE", sub, value, [value], family_e=True)
        return value

    def new_person(role: str, nonascii: bool = False, **kw: object) -> Person:
        p = w.person(role, register=False, **kw)
        for _ in range(40):
            if not nonascii or p.full != p.full_ascii:
                break
            p = w.person(role, register=False, **kw)
        roles[p.pid] = role
        new_people.append(p)
        return p

    # ------------------------------------------------------------------ world additions
    vword = rng.choice(["Tidemark", "Pellbrook", "Corriston", "Haverleigh", "Wendlebury", "Velloway"])
    vname = f"{vword} Fulfilment"
    vdom = f"{vword.lower()}-fulfilment.co.uk"
    vorg = Org(oid=f"{w.tag}-OE", name=vname, short=vword, domain=vdom)
    vapi, vsftp = f"api.{vdom}", f"sftp.{vdom}"

    def vn(form: str = vname) -> str:
        return kf("vorg", "ORG", "VENDOR_ORG", vname, form, owner=vorg.oid)

    def vd(form: str) -> str:
        return kf("vdom", "ORG", "ORG_DOMAIN", vdom, form, owner=vorg.oid)

    v0 = new_person("vendor_contact", nonascii=True, employer=vorg)
    v1 = new_person("vendor_contact", employer=vorg)
    n0 = new_person("staff", domain=w.corp_domain)
    n1 = new_person("contractor")
    k0 = new_person("customer", nonascii=True)
    k1 = new_person("customer")
    k2 = new_person("customer", employer=orgs[3])
    k3 = new_person("customer")

    internal = w.internal_domain
    ledger_host = f"ledger-prod-03.{internal}"
    proxy_host = f"fulfil-proxy-eu1-02.{internal}"
    notify_host = f"notify-prod-01.{internal}"

    def ih(h: str) -> str:
        return kf("host:" + h, "ORG", "INTERNAL_HOST", h)

    acct = f"{w.project_prefix}-{rng.randint(10000, 99999)}"
    proj = f"{w.company_slug}-analytics-prod"
    sa_email = f"bq-export@{proj}.iam.gserviceaccount.com"

    vendor_key = w.secret("generic_token", register=False)
    ledger_pw = w.secret("password", register=False)
    sftp_pw = w.secret("password", register=False)
    sftp_old = w.secret("password", register=False)
    proxy_pw = w.secret("password", register=False)
    slack_bot = w.secret("slack_bot", register=False)
    pem = w.secret("private_key", register=False)
    pkid = rand_str(rng, 40, "0123456789abcdef")
    sa_client_id = "1" + rand_str(rng, 20, string.digits)
    sftp_user = f"{w.company_slug}_ops"
    proxy_user = f"{w.company_slug}-prod"
    ledger_dsn = f"postgresql://ledger_rw:{ledger_pw}@{ledger_host}:5432/ledger"

    def sec(key: str, sub: str, value: str, form: str | None = None) -> str:
        return kf("sec:" + key, "SECRET", sub, value, form)

    def phone_fr(p: Person) -> str:
        return "+44 (0)" + p.phone_national[1:]

    def dob_fr(p: Person) -> str:
        d = p.dob
        return f"{'1er' if d.day == 1 else d.day} {MOIS[d.month - 1]} {d.year}"

    def obf_email(p: Person) -> str:
        local, dom = p.email.split("@")
        return f"{local} [at] {dom.replace('.', ' [dot] ')}"

    hn_name = hard_negative("PLACEHOLDER_NAME", "Max Mustermann")
    hn_card = hard_negative("PUBLIC_TEST_CARD", "4000 0566 5566 5556")
    hn_iban = hard_negative("SAMPLE_IBAN", "GB82 WEST 1234 5698 7654 32")
    hn_tok = hard_negative("DOC_PLACEHOLDER_TOKEN", "xoxb-not-a-real-token-this-will-not-work")

    s0, s2 = staff[0], staff[2]
    c1, c5 = custs[1], custs[5]
    key_a, key_b = vendor_key[:16], vendor_key[16:]

    # ------------------------------------------------------------------ fulfilment.py
    files["storefront_ext/integrations/__init__.py"] = ""
    files["storefront_ext/integrations/fulfilment.py"] = S('''"""Client for the @@vname@@ warehouse API (pick/pack/ship for B2C orders).

Contract owner: @@s2full@@. Vendor contact: @@v0full@@ <@@v0email@@>.
"""
import hashlib
import hmac
import json
import os
import time
from urllib.request import Request, urlopen

API_BASE = os.environ.get("FULFIL_API_BASE", "https://@@vapi@@/v3")
# TODO(@@s2user@@): read from vault once ledger-sync is migrated
_API_KEY = os.environ.get(
    "FULFIL_API_KEY",
    "@@key_a@@"
    "@@key_b@@",
)
ACCOUNT_REF = "@@acct@@"
TIMEOUT = 15


def _sign(body, ts):
    msg = f"{ts}.{body}".encode()
    return hmac.new(_API_KEY.encode(), msg, hashlib.sha256).hexdigest()


def _post(path, payload):
    body = json.dumps(payload, separators=(",", ":"))
    ts = str(int(time.time()))
    req = Request(
        f"{API_BASE}{path}",
        data=body.encode(),
        headers={
            "Content-Type": "application/json",
            "X-Account": ACCOUNT_REF,
            "X-Timestamp": ts,
            "X-Signature": _sign(body, ts),
        },
        method="POST",
    )
    with urlopen(req, timeout=TIMEOUT) as resp:
        return json.load(resp)


def create_shipment(order):
    """Push an Oscar order to the warehouse. Returns the partner consignment id."""
    addr = order.shipping_address
    payload = {
        "reference": order.number,
        "recipient": {
            "name": addr.name,
            "line1": addr.line1,
            "town": addr.line4,
            "postcode": addr.postcode,
            "phone": str(addr.phone_number or ""),
        },
        "lines": [{"sku": l.partner_sku, "qty": l.quantity} for l in order.lines.all()],
    }
    return _post("/shipments", payload)["consignment_id"]


def cancel_shipment(consignment_id):
    return _post(f"/shipments/{consignment_id}/cancel", {})
''', vname=vn(), s2full=pf(s2, "name"), v0full=pf(v0, "name"), v0email=pf(v0, "email"),
        vapi=vd(vapi), s2user=pf(s2, "name", s2.username), key_a=sec("vendor_key", "GENERIC_TOKEN", vendor_key, key_a),
        key_b=sec("vendor_key", "GENERIC_TOKEN", vendor_key, key_b), acct=kf("acct", "ORG", "VENDOR_ACCOUNT", acct))

    # ------------------------------------------------------------------ data migration
    vip = [k2, k3, c5]
    rows = "\n".join(
        S('''    {"customer_id": "@@cid@@", "name": "@@name@@", "email": "@@email@@", "phone": "@@phone@@"},''',
          cid=pf(p, "customer_id"), name=pf(p, "name"), email=pf(p, "email"), phone=pf(p, "phone", p.phone_e164))
        for p in vip)
    files["storefront_ext/migrations/__init__.py"] = ""
    files["storefront_ext/migrations/0007_seed_vip_contacts.py"] = S('''from django.db import migrations

# Seed contacts for the VIP concierge desk (agreed with @@s0full@@, 2026-10-12).
# QA uses the public test card @@hn_card@@ for checkout; never store real PANs here.
VIP_CONTACTS = [
@@rows@@
]


def forwards(apps, schema_editor):
    VipContact = apps.get_model("storefront_ext", "VipContact")
    for row in VIP_CONTACTS:
        VipContact.objects.update_or_create(customer_id=row["customer_id"], defaults=row)


def backwards(apps, schema_editor):
    VipContact = apps.get_model("storefront_ext", "VipContact")
    VipContact.objects.filter(customer_id__in=[r["customer_id"] for r in VIP_CONTACTS]).delete()


class Migration(migrations.Migration):
    dependencies = [("storefront_ext", "0006_vipcontact")]
    operations = [migrations.RunPython(forwards, backwards)]
''', s0full=pf(s0, "name"), hn_card=hn_card, rows=rows)

    # ------------------------------------------------------------------ gettext catalogue
    files["storefront_ext/locale/de/LC_MESSAGES/django.po"] = S('''# German translations for the @@company@@ storefront extensions.
# Copyright (C) 2026 @@company@@
# This file is distributed under the same license as the storefront_ext package.
# @@n0full@@ <@@n0email@@>, 2026.
#
msgid ""
msgstr ""
"Project-Id-Version: storefront_ext 2026.11\\n"
"Report-Msgid-Bugs-To: @@s0email@@\\n"
"POT-Creation-Date: 2026-10-30 09:12+0000\\n"
"PO-Revision-Date: 2026-11-04 16:40+0100\\n"
"Last-Translator: @@n0full@@ <@@n0email@@>\\n"
"Language-Team: German\\n"
"Language: de\\n"
"MIME-Version: 1.0\\n"
"Content-Type: text/plain; charset=UTF-8\\n"
"Content-Transfer-Encoding: 8bit\\n"
"Plural-Forms: nplurals=2; plural=(n != 1);\\n"

#: storefront_ext/templates/storefront_ext/checkout/address_form.html:14
msgid "e.g. Jane Smith"
msgstr "z. B. @@hn_name@@"

#: storefront_ext/templates/storefront_ext/checkout/delivery.html:31
#, python-format
msgid "Delivered by %(carrier)s within %(days)s working days."
msgstr "Zustellung durch %(carrier)s innerhalb von %(days)s Werktagen."

#: storefront_ext/templates/storefront_ext/contact.html:8
#, python-format
msgid "Questions about your order? Call us on %(phone)s."
msgstr "Fragen zu Ihrer Bestellung? Rufen Sie uns unter %(phone)s an."

#: storefront_ext/views.py:88
msgid "Your parcel is being prepared by our warehouse partner."
msgstr "Ihr Paket wird von unserem Lagerpartner vorbereitet."
''', company=w.company, n0full=pf(n0, "name"), n0email=pf(n0, "email"), s0email=pf(s0, "email"), hn_name=hn_name)

    # ------------------------------------------------------------------ feature flags
    files["config/feature_flags.toml"] = S('''# Feature flags read by storefront_ext.flags at startup.
# Owner: @@n0email@@

[flags.express_checkout]
enabled = true
rollout_percent = 25
allow_emails = [
    "@@k0email@@",
    "@@k3email@@",
    "@@c5email@@",
]

[flags.fulfilment_partner_routing]
enabled = true
partner = "@@vname@@"
postcode_prefixes = ["LS", "M", "EH"]
fallback_warehouse = "central-dc"

[flags.loyalty_v2]
enabled = false
''', n0email=pf(n0, "email"), k0email=pf(k0, "email"), k3email=pf(k3, "email"), c5email=pf(c5, "email"),
        vname=vn())

    # ------------------------------------------------------------------ terraform variables
    files["ops/terraform/fulfilment/terraform.tfvars"] = S('''environment         = "production"
region              = "eu-west-2"
fulfilment_api_base = "https://@@vapi@@/v3"
fulfilment_api_key  = "@@key@@"
fulfilment_account  = "@@acct@@"

# vendor egress range, confirmed by @@v1email@@
fulfilment_webhook_allowed_cidrs = ["198.51.100.0/24"]

ledger_db_host = "@@ledger_host@@"
alert_email    = "@@s0email@@"

tags = {
  team        = "commerce-platform"
  cost_centre = "CC-4102"
}
''', vapi=vd(vapi), key=sec("vendor_key", "GENERIC_TOKEN", vendor_key), acct=kf("acct", "ORG", "VENDOR_ACCOUNT", acct),
        v1email=pf(v1, "email"), ledger_host=ih(ledger_host), s0email=pf(s0, "email"))

    # ------------------------------------------------------------------ k8s secret
    files["ops/k8s/ledger-sync-secret.yaml"] = S('''apiVersion: v1
kind: Secret
metadata:
  name: ledger-sync
  namespace: finance
  labels:
    app.kubernetes.io/name: ledger-sync
  annotations:
    owner: "@@n0email@@"
type: Opaque
data:
  FULFIL_API_KEY: @@b_key@@
  LEDGER_DSN: @@b_dsn@@
  SFTP_PASSWORD: @@b_sftp@@
''', n0email=pf(n0, "email"), b_key=sec("vendor_key", "GENERIC_TOKEN", vendor_key, _b64(vendor_key)),
        b_dsn=sec("ledger_pw", "PASSWORD", ledger_pw, _b64(ledger_dsn)),
        b_sftp=sec("sftp_pw", "PASSWORD", sftp_pw, _b64(sftp_pw)))

    # ------------------------------------------------------------------ nginx
    basic = _b64(f"{proxy_user}:{proxy_pw}")
    files["ops/nginx/fulfilment-proxy.conf"] = S('''# Egress proxy to the warehouse partner; pins TLS and injects partner credentials.
upstream fulfilment_partner {
    server @@vapi@@:443;
    keepalive 16;
}

server {
    listen 8443 ssl;
    server_name @@proxy_host@@;

    ssl_certificate     /etc/nginx/tls/proxy.crt;
    ssl_certificate_key /etc/nginx/tls/proxy.key;

    access_log /var/log/nginx/fulfilment.access.log combined;

    location /v3/ {
        proxy_pass https://fulfilment_partner;
        proxy_ssl_server_name on;
        proxy_set_header Host @@vapi@@;
        # credentials issued by @@v1full@@ (@@vname@@), rotate yearly
        proxy_set_header Authorization "Basic @@basic@@";
        proxy_read_timeout 30s;
    }

    location = /healthz {
        return 200 "ok";
    }
}
''', vapi=vd(vapi), proxy_host=ih(proxy_host), v1full=pf(v1, "name"), vname=vn(),
        basic=sec("proxy_pw", "PASSWORD", proxy_pw, basic))

    # ------------------------------------------------------------------ service-account key file
    pem_body = "\n".join(line.replace("RSA PRIVATE KEY", "PRIVATE KEY") for line in pem.splitlines()) + "\n"
    for line in pem.splitlines():
        if "-----" not in line:
            sec("sa_pem", "PRIVATE_KEY", pem, line)
    sa = {
        "type": "service_account",
        "project_id": kf("proj", "ORG", "CLOUD_PROJECT", proj),
        "private_key_id": sec("sa_pkid", "PRIVATE_KEY_ID", pkid),
        "private_key": pem_body,
        "client_email": kf("sa_email", "ORG", "SERVICE_ACCOUNT", sa_email),
        "client_id": sa_client_id,
        "auth_uri": "https://accounts.google.com/o/oauth2/auth",
        "token_uri": "https://oauth2.googleapis.com/token",
        "auth_provider_x509_cert_url": "https://www.googleapis.com/oauth2/v1/certs",
        "client_x509_cert_url": "https://www.googleapis.com/robot/v1/metadata/x509/" + quote(sa_email, safe=""),
        "universe_domain": "googleapis.com",
    }
    kf("sa_email", "ORG", "SERVICE_ACCOUNT", sa_email, quote(sa_email, safe=""))
    files["ops/gcp/bq-export-sa.json"] = json.dumps(sa, indent=2) + "\n"

    # ------------------------------------------------------------------ carrier manifest
    ship = [k0, k1, k2, k3, c1]
    lines = [f"HDR{acct:<12}{'20261028':<10}{vword.upper() + ' FULFILMENT':<30}{len(ship):05d}"]
    kf("acct", "ORG", "VENDOR_ACCOUNT", acct)
    vn(vname.upper())
    for i, p in enumerate(ship):
        nm = f"{ascii_fold(p.last)} {ascii_fold(p.first)}".upper()
        assert len(nm) <= 32 and len(p.line1) <= 32
        pf(p, "name", nm)
        pf(p, "address", p.line1.upper())
        pc = pf(p, "postcode", p.postcode.replace(" ", ""))
        ph = pf(p, "phone", p.phone_e164.replace("+44", "0"))
        lines.append(f"CON{1840221 + i:010d}{nm:<32}{p.line1.upper():<32}{pc:<8}{ph:<12}"
                     f"{rng.randint(2, 180) / 10:>6.1f}{'N' if i % 2 else 'Y'}")
    lines.append(f"TRL{len(ship):05d}")
    files["ops/carrier/manifest_20261028.txt"] = "\n".join(lines) + "\n"

    # ------------------------------------------------------------------ JVM properties
    files["tools/ledger-sync/src/main/resources/application-prod.properties"] = S('''# ledger-sync production profile
# maintained by @@n0email@@
spring.datasource.url=jdbc:postgresql://@@ledger_host@@:5432/ledger?sslmode=require
spring.datasource.username=ledger_rw
spring.datasource.password=@@ledger_pw@@
spring.datasource.hikari.maximum-pool-size=8

replica.host=@@db_host@@
replica.port=5432

fulfilment.sftp.host=@@vsftp@@
fulfilment.sftp.user=@@sftp_user@@
fulfilment.sftp.password=@@sftp_pw@@
fulfilment.sftp.remote-dir=/inbound/manifests
fulfilment.contact.name=@@v0name@@
fulfilment.contact.email=@@v0email@@

report.title=Monatsabschluss Lagerbest\\u00e4nde
report.timezone=Europe/London
''', n0email=pf(n0, "email"), ledger_host=ih(ledger_host), ledger_pw=sec("ledger_pw", "PASSWORD", ledger_pw),
        db_host=rf(db_host), vsftp=vd(vsftp), sftp_user=sftp_user, sftp_pw=sec("sftp_pw", "PASSWORD", sftp_pw),
        v0name=pf(v0, "name", _jesc(v0.full)), v0email=pf(v0, "email"))

    # ------------------------------------------------------------------ notebook
    nb_people = [k0, k1, k2, k3, c1]
    hdr = ["customer_id", "full_name", "email", "date_of_birth", "churn_p"]
    data = [[p.customer_id, p.full, p.email, p.dob.isoformat(), f"{rng.uniform(0.05, 0.95):.3f}"] for p in nb_people]
    widths = [max(len(hdr[j]), *(len(r[j]) for r in data)) for j in range(len(hdr))]
    table = ["   " + "  ".join(h.rjust(widths[j]) for j, h in enumerate(hdr)) + "\n"]
    for i, r in enumerate(data):
        table.append(f"{i:<3}" + "  ".join(v.rjust(widths[j]) for j, v in enumerate(r)) + "\n")
    table[-1] = table[-1].rstrip("\n")
    for p in nb_people:
        pf(p, "customer_id")
        pf(p, "name", _jsonesc(p.full))
        pf(p, "email")
        pf(p, "dob")
    nb = {
        "cells": [
            {"cell_type": "markdown", "id": "a1f0c3d2", "metadata": {},
             "source": ["# Q3 churn propensity\n", "\n",
                        f"Author: {n0.full}. Scores from the gradient-boosted model, highest-risk accounts first."]},
            {"cell_type": "code", "execution_count": 3, "id": "b7e21c90", "metadata": {}, "outputs": [],
             "source": ["import pandas as pd\n", "from sqlalchemy import create_engine\n", "\n",
                        f"engine = create_engine(\"postgresql://analyst@{db_host}:5432/oscar\")\n",
                        "scores = pd.read_sql(\"select * from analytics.churn_scores_2026q3\", engine)"]},
            {"cell_type": "code", "execution_count": 4, "id": "c3d9a6e1", "metadata": {},
             "outputs": [{"output_type": "execute_result", "execution_count": 4, "metadata": {},
                          "data": {"text/plain": table}}],
             "source": ["scores.sort_values(\"churn_p\", ascending=False).head()"]},
        ],
        "metadata": {"kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
                     "language_info": {"name": "python", "version": "3.12.4"}},
        "nbformat": 4, "nbformat_minor": 5,
    }
    pf(n0, "name", _jsonesc(n0.full))
    rf(db_host)
    files["notebooks/churn_q3.ipynb"] = json.dumps(nb, indent=1) + "\n"

    # ------------------------------------------------------------------ French support guide
    files["docs/fr/support-escalade.md"] = S('''# Procédure d'escalade — support client (FR/BE)

Responsable de la file francophone : @@n1full@@ (prestataire), joignable au @@n1phone@@
ou par e-mail à @@n1email@@.

## Quand escalader ?

1. Colis déclaré livré mais non reçu après 48 h.
2. Litige de paiement supérieur à 250 €.
3. Toute demande liée au RGPD (accès, rectification, effacement).

Les colis sont préparés par notre partenaire logistique @@vname@@ ; ouvrir le ticket côté
partenaire avant de rappeler le client.

## Dossiers en cours

- Client @@k1full@@ (n° client @@k1cid@@), né(e) le @@k1dob@@, domicilié(e) au
  @@k1line1@@, @@k1pc@@. Téléphone : @@k1phone@@. Demande d'effacement reçue le 3 novembre.
- Commande bloquée pour @@c5full@@ : adresse de facturation différente de l'adresse de livraison,
  rappeler au @@c5phone@@.
''', n1full=pf(n1, "name"), n1phone=pf(n1, "phone", phone_fr(n1)), n1email=pf(n1, "email"), vname=vn(),
        k1full=pf(k1, "name"), k1cid=pf(k1, "customer_id"), k1dob=pf(k1, "dob", dob_fr(k1)),
        k1line1=pf(k1, "address"), k1pc=pf(k1, "postcode"), k1phone=pf(k1, "phone", phone_fr(k1)),
        c5full=pf(c5, "name"), c5phone=pf(c5, "phone", phone_fr(c5)))

    # ------------------------------------------------------------------ ADR
    title = f"ADR 0014: Outsource B2C pick/pack to {vname}"
    files["docs/adr/0014-fulfilment-partner.rst"] = S('''@@title@@
@@underline@@

:Status: Accepted
:Date: 2026-10-07
:Deciders: @@s0full@@, @@s2full@@, @@n0full@@
:Vendor contact: @@v0full@@ — @@v0email@@

Context
-------

Peak volume from @@org3@@ and similar trade accounts exceeds what the Leeds and Trafford sites can pick
in one shift. Three partners were evaluated; @@vname_ltd@@ offered next-day cut-off at 22:00.

Decision
--------

Route B2C orders whose postcode area is enabled in ``fulfilment_partner_routing`` to the partner API
(``storefront_ext.integrations.fulfilment``). Daily manifests are uploaded over SFTP by ledger-sync.

Consequences
------------

- Refunds for partner-damaged parcels are settled from the partner's account. Fixtures and docs must use the
  ECBS sample IBAN ``@@hn_iban@@``, never a customer IBAN.
- Partner ops desk out of hours: @@v1phone@@ (@@v1full@@).
''', title=title, underline="=" * len(title), s0full=pf(s0, "name"), s2full=pf(s2, "name"), n0full=pf(n0, "name"),
        v0full=pf(v0, "name"), v0email=pf(v0, "email", obf_email(v0)), org3=rf(orgs[3].name),
        vname_ltd=vn(vname + " Ltd"), hn_iban=hn_iban, v1phone=pf(v1, "phone"), v1full=pf(v1, "name"))
    vn()  # the title itself carries the plain vendor name

    # ------------------------------------------------------------------ CI workflow
    files[".github/workflows/nightly-ledger-export.yml"] = S('''name: nightly-ledger-export

on:
  schedule:
    - cron: "15 2 * * *"
  workflow_dispatch: {}

jobs:
  export:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    env:
      LEDGER_DSN: ${{ secrets.LEDGER_DSN }}
      # TODO(@@n0user@@): move to repository secrets
      SLACK_BOT_TOKEN: "@@slack@@"
      # local runs: export SLACK_BOT_TOKEN=@@hn_tok@@
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install -r tools/ledger-export/requirements.txt
      - run: python -m ledger_export --since yesterday --out export.parquet
      - name: notify finance
        if: success()
        run: |
          curl -sf -X POST \\
            "https://@@notify@@/api/notify?to=@@n0enc@@&cc=@@s0enc@@&channel=finance-ops" \\
            -H "Authorization: Bearer $SLACK_BOT_TOKEN"
''', n0user=pf(n0, "name", n0.username), slack=sec("slack_bot", "SLACK_BOT", slack_bot), hn_tok=hn_tok,
        notify=ih(notify_host), n0enc=pf(n0, "email", quote(n0.email, safe="")),
        s0enc=pf(s0, "email", quote(s0.email, safe="")))

    # ------------------------------------------------------------------ history: short-lived credentials file
    hist = ctx["history"]
    netrc = S("machine @@host@@\n  login @@user@@\n  password @@pw@@\n", host=vd(vsftp), user=sftp_user,
              pw=sec("sftp_old", "PASSWORD", sftp_old))
    hist.insert(len(hist) - 1, {"author": s2, "msg": "Add carrier SFTP credentials for manifest upload",
                                "add_extra": {"ops/carrier/.netrc": netrc}})
    hist.insert(len(hist) - 1, {"author": s2, "msg": "Remove .netrc, credentials now come from the secret store",
                                "remove": ["ops/carrier/.netrc"]})

    # ------------------------------------------------------------------ relations for new people
    for p in new_people:
        name = p.ents.get("name")
        for k, e in p.ents.items():
            if name is not None and k != "name":
                reg.relate(e.id, "belongs_to", name.id)
    vd(vdom)  # bare domain is contained in the vendor contacts' email addresses
    ent_vorg = keyed.get("vorg")
    for key in ("vdom", "acct"):
        if ent_vorg is not None and key in keyed:
            reg.relate(keyed[key].id, "belongs_to", ent_vorg.id)
