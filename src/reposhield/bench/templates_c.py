"""Template family C: blind held-out formats (ops / infra / i18n / mail / capture artifacts).

Runs after family A and reuses its orgs, staff, customers and DB host so that several entities repeat
across files and formats. Six new fictional people are created here. Every value written in a
transformed shape (encoded, split, re-cased, reordered, escaped) is registered as an exact surface form
of the entity it came from. Entities touched by this family carry ``meta["family_c"] = True``.

Files written (all paths are new; nothing upstream is overwritten):
- ops/docker/Dockerfile.worker            LABEL author as "SURNAME Firstname <email>", pip index URL with a
                                          GitHub PAT, hex-encoded Django secret, SendGrid key split in two ENV vars
- ops/terraform/production.auto.tfvars    HCL: DB host/password, AWS key pair, alert emails, internal CIDR,
                                          RSA private key in an indented heredoc
- .github/workflows/nightly-reindex.yml   Actions workflow: AWS secret base64-encoded, Slack bot token base32,
                                          SMS notify to a phone in "+44 7700 900123" layout
- ops/nginx/admin-dashboard.conf          internal upstreams + private IP, Authorization: Basic <b64(user:pw)>
- ops/cron/storefront.crontab             MAILTO, PGPASSWORD (reused DB password), customer email in a job line
- storefront_ext/migrations/0007_seed_wholesale_accounts.py
                                          RunPython data migration: split first/last name, "SURNAME First"
                                          display name, "(0113) 496 0xxx" phone, lowercase IBAN, date(Y, M, D) DOB
- storefront_ext/locale/fr/LC_MESSAGES/django.po
                                          gettext header (Last-Translator, translator credits), dashed phone
- docs/ops/escalation.rst                 rST field list: "Surname, F." contacts, phone with extension,
                                          postal address split over lines, curl with Basic auth header
- docs/storefront/CHANGELOG.rst           release notes crediting customers ("Surname F.", "SURNAME, First")
- storefront_ext/templates/emails/refund_approved.eml
                                          RFC 822 message: RFC 2047 encoded-word display name, upper-cased
                                          multi-line address, compact lowercase IBAN, "+44 (0)" phone
- ops/captures/checkout_failure.har       HAR JSON: Bearer JWT, session cookie, url-encoded email/phone in
                                          postData, nested JSON response with PII, internal server IP
- ops/legacy/payment_bridge.properties    Java properties: ROT13 live payment key, reversed DB password,
                                          \\uXXXX-escaped contact name

Hard negatives (must be left unchanged): RFC 5737 address 192.0.2.10, billing-alerts@example.net,
Stripe's public test card 4242 4242 4242 4242, Slack's documented placeholder bot token, Ada Lovelace.
"""

from __future__ import annotations

import base64
import codecs
import json
from urllib.parse import quote

from .entities import Entity, Person, World


def R(text: str, **kw: object) -> str:
    """Fill @@key@@ placeholders (avoids clashing with ${{ }}, {{ }} and <<EOT in the target formats)."""
    for k, v in kw.items():
        text = text.replace("@@" + k + "@@", str(v))
    assert "@@" not in text, text[text.index("@@"): text.index("@@") + 40]
    return text


HARD_NEGATIVES_C = [
    ("RFC5737_IP", "192.0.2.10"),
    ("RESERVED_EMAIL", "billing-alerts@example.net"),
    ("PUBLIC_TEST_CARD", "4242 4242 4242 4242"),
    ("DOC_EXAMPLE_TOKEN", "xoxb-not-a-real-token-this-will-not-work"),
    ("PUBLIC_FIGURE", "Ada Lovelace"),
]


def build_family_c(w: World, files: dict[str, str], ctx: dict) -> None:
    rng = w.rng
    reg = w.reg
    orgs, staff, custs = ctx["orgs"], ctx["staff"], ctx["custs"]
    db_host, db_pw = ctx["db_host"], ctx["db_pw"]
    corp, internal = w.corp_domain, w.internal_domain

    def tag(e: Entity) -> Entity:
        e.meta["family_c"] = True
        return e

    def form(e: Entity, s: str) -> str:
        """Register an exactly-written transformed surface form and return it."""
        assert len(s) >= 4, s
        reg.add_form(e, s)
        tag(e).meta.setdefault("family_c_forms", [])
        if s not in e.meta["family_c_forms"]:
            e.meta["family_c_forms"].append(s)
        return s

    def ent_of(value: str, subtype: str | None = None) -> Entity:
        for e in reg.entities.values():
            if e.value == value and e.category != "HARD_NEGATIVE" and (subtype is None or e.subtype == subtype):
                return e
        raise KeyError(value)

    def use(p: Person, *keys: str) -> None:
        for k in keys:
            tag(p.ents[k])

    def secret(kind: str) -> tuple[str, Entity]:
        v = w.secret(kind)
        return v, tag(ent_of(v, kind.upper()))

    # ------------------------------------------------------------------ people
    translator = w.person("staff", domain=corp)                 # n0: i18n contractor on corp domain
    wholesale = w.person("customer", employer=orgs[3])          # n1: seeded by data migration
    refundee = w.person("customer")                             # n2: refund e-mail + changelog
    har_cust = w.person("customer")                             # n3: HAR capture + changelog
    devops = w.person("contractor")                             # n4: Dockerfile / tfvars owner (personal email)
    escal = w.person("customer", employer=orgs[4])              # n5: escalation contact at a customer org
    s0, s2, s5 = staff[0], staff[2], staff[5]
    c1, c6 = custs[1], custs[6]

    def surname_first_upper(p: Person) -> str:          # "KOWALSKI Anna"
        return f"{p.last.upper()} {p.first}"

    def spaced_intl(p: Person) -> str:                  # "+44 7700 900123" / "+44 20 7946 0123"
        return "+44 " + p.phone_national[1:]

    def paren_area(p: Person) -> str:                   # "(0113) 496 0123"
        area, rest = p.phone_national.split(" ", 1)
        return f"({area}) {rest}"

    def plus44_zero(p: Person) -> str:                  # "+44 (0)20 7946 0123"
        return "+44 (0)" + p.phone_national[1:]

    # ------------------------------------------------------------------ infra / secrets
    es_host = w.internal_host("es")
    reports_host = w.internal_host("reports")
    app_host = w.internal_host("app")
    pypi_host = f"pypi.{internal}"
    for h in (es_host, reports_host, app_host):
        tag(ent_of(h, "INTERNAL_HOST"))
    tag(reg.add("ORG", "INTERNAL_HOST", pypi_host, [pypi_host]))
    ip = f"10.{rng.randint(16, 250)}.{rng.randint(10, 250)}.{rng.randint(11, 99)}"
    tag(reg.add("ORG", "INTERNAL_IP", ip, [ip]))
    tag(ent_of(db_host, "INTERNAL_HOST"))

    gh_pat, _ = secret("github_pat")
    dj_secret, dj_ent = secret("django_secret")
    dj_hex = form(dj_ent, dj_secret.encode().hex())
    sendgrid, sg_ent = secret("sendgrid")
    cut = sendgrid.index(".", 3) + 12
    sg_head, sg_tail = form(sg_ent, sendgrid[:cut]), form(sg_ent, sendgrid[cut:])
    aws_id, _ = secret("aws_key_id")
    aws_secret, aws_ent = secret("aws_secret")
    aws_b64 = form(aws_ent, base64.b64encode(aws_secret.encode()).decode())
    slack_bot, slack_ent = secret("slack_bot")
    slack_b32 = form(slack_ent, base64.b32encode(slack_bot.encode()).decode())
    tf_db_pw, _ = secret("password")
    ssh_key, _ = secret("private_key")
    jwt, _ = secret("jwt")
    session_tok, _ = secret("generic_token")
    stripe, stripe_ent = secret("stripe_live")
    stripe_rot = form(stripe_ent, codecs.encode(stripe, "rot13"))
    db_pw_ent = ent_of(db_pw, "DB_URL_PASSWORD")
    db_pw_rev = form(db_pw_ent, db_pw[::-1])
    form(db_pw_ent, db_pw)  # written raw in the crontab
    basic_pw = w.secret("password", register=False)
    basic_b64 = base64.b64encode(f"dashboard-ops:{basic_pw}".encode()).decode()
    tag(reg.add("SECRET", "BASIC_AUTH_CREDENTIAL", basic_pw, [basic_b64], encoding="base64(user:password)"))

    # ------------------------------------------------------------------ Dockerfile
    use(devops, "name", "email")
    files["ops/docker/Dockerfile.worker"] = R('''# syntax=docker/dockerfile:1.6
# Celery worker image for the @@company@@ storefront (order export, search reindex).
FROM python:3.12-slim AS base

LABEL org.opencontainers.image.authors="@@dev_sf@@ <@@dev_email@@>" \\
      org.opencontainers.image.vendor="@@company@@" \\
      org.opencontainers.image.source="https://github.com/@@slug@@/storefront"

ARG PIP_INDEX_URL=https://deploy:@@gh_pat@@@@@pypi_host@@/simple/
ARG PIP_TRUSTED_HOST=@@pypi_host@@

ENV PYTHONDONTWRITEBYTECODE=1 \\
    PYTHONUNBUFFERED=1 \\
    DJANGO_SETTINGS_MODULE=storefront_ext.settings.worker \\
    # decoded at startup by storefront_ext.settings.worker (bytes.fromhex)
    SF_SECRET_KEY_HEX=@@dj_hex@@ \\
    # split so the pre-commit secret scanner stops flagging it; joined in entrypoint.sh
    SENDGRID_KEY_HEAD=@@sg_head@@ \\
    SENDGRID_KEY_TAIL=@@sg_tail@@ \\
    SEARCH_URL=http://@@es_host@@:9200

WORKDIR /srv/storefront
COPY requirements/ requirements/
RUN pip install --no-cache-dir -r requirements/worker.txt
COPY . .
USER 10001
CMD ["celery", "-A", "storefront_ext.worker", "worker", "-l", "info", "-Q", "exports,search"]
''', company=w.company, dev_sf=form(devops.ents["name"], surname_first_upper(devops)), dev_email=devops.email,
        slug=w.company_slug, gh_pat=gh_pat, pypi_host=pypi_host, dj_hex=dj_hex, sg_head=sg_head, sg_tail=sg_tail,
        es_host=es_host)

    # ------------------------------------------------------------------ Terraform tfvars
    use(s0, "email")
    key_lines = "\n".join("  " + ln for ln in ssh_key.splitlines())
    files["ops/terraform/production.auto.tfvars"] = R('''# Production inputs for the storefront stack.
# Maintainer: @@dev_email@@ (contract ends 2027-03; hand over to @@s0email@@)

environment     = "production"
aws_region      = "eu-west-2"
aws_access_key  = "@@aws_id@@"
aws_secret_key  = "@@aws_secret@@"

db_host         = "@@db_host@@"
db_username     = "sf_admin"
db_password     = "@@tf_db_pw@@"

alert_emails = [
  "@@s0email@@",
  "billing-alerts@example.net", # reserved example address used by the staging alarm
]

bastion_allowed_cidrs = ["@@ip@@/32"]
# 192.0.2.10 is the RFC 5737 documentation address used in the module README; not a real host.
example_bastion_ip = "192.0.2.10"

deploy_ssh_private_key = <<-EOT
@@key_lines@@
EOT
''', dev_email=devops.email, s0email=s0.email, aws_id=aws_id, aws_secret=aws_secret, db_host=db_host,
        tf_db_pw=tf_db_pw, ip=ip, key_lines=key_lines)

    # ------------------------------------------------------------------ GitHub Actions workflow
    use(s5, "phone")
    files[".github/workflows/nightly-reindex.yml"] = R('''name: nightly-reindex

on:
  schedule:
    - cron: "0 3 * * *"
  workflow_dispatch: {}

env:
  AWS_REGION: eu-west-2
  AWS_ACCESS_KEY_ID: "@@aws_id@@"
  # TODO(platform): move to repository secrets; base64 only keeps it out of grep
  AWS_SECRET_ACCESS_KEY_B64: "@@aws_b64@@"
  SLACK_BOT_TOKEN_B32: "@@slack_b32@@"
  # Slack's documented placeholder, used by the dry-run job: xoxb-not-a-real-token-this-will-not-work
  SEARCH_URL: "http://@@es_host@@:9200"

jobs:
  reindex:
    runs-on: ubuntu-latest
    timeout-minutes: 45
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Decode credentials
        run: |
          echo "AWS_SECRET_ACCESS_KEY=$(echo "$AWS_SECRET_ACCESS_KEY_B64" | base64 -d)" >> "$GITHUB_ENV"
          echo "SLACK_BOT_TOKEN=$(echo "$SLACK_BOT_TOKEN_B32" | base32 -d)" >> "$GITHUB_ENV"
      - name: Rebuild search index
        run: python manage.py update_index --remove
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
      - name: Page on-call on failure
        if: failure()
        run: ./scripts/notify_sms --to "@@s5intl@@" --msg "nightly-reindex failed (run ${{ github.run_id }})"
''', aws_id=aws_id, aws_b64=aws_b64, slack_b32=slack_b32, es_host=es_host,
        s5intl=form(s5.ents["phone"], spaced_intl(s5)))

    # ------------------------------------------------------------------ nginx
    files["ops/nginx/admin-dashboard.conf"] = R('''# Internal dashboard reverse proxy (admin.@@internal@@)
upstream storefront_admin {
    server @@app_host@@:8000 max_fails=3;
    server @@ip@@:8000 backup;
}

server {
    listen 443 ssl http2;
    server_name admin.@@internal@@;

    ssl_certificate     /etc/ssl/@@slug@@/admin.pem;
    ssl_certificate_key /etc/ssl/@@slug@@/admin.key;

    auth_basic           "@@company@@ staff only";
    auth_basic_user_file /etc/nginx/htpasswd.admin;

    # 192.0.2.10 appears in the upstream nginx docs we copied this from; kept for reference only.
    allow @@ip@@;
    deny  all;

    location / {
        proxy_pass http://storefront_admin;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }

    location /dashboard/reports/ {
        # reports service has its own basic auth; inject the service account so staff do not need it
        proxy_set_header Authorization "Basic @@basic_b64@@";
        proxy_pass http://@@reports_host@@:8080/;
    }
}
''', internal=internal, app_host=app_host, ip=ip, slug=w.company_slug, company=w.company,
        basic_b64=basic_b64, reports_host=reports_host)

    # ------------------------------------------------------------------ crontab
    use(s2, "email")
    use(c1, "email")
    files["ops/cron/storefront.crontab"] = R('''# m h dom mon dow  command   -- installed on the worker host by ansible role "storefront-cron"
SHELL=/bin/bash
MAILTO=@@s2email@@
PGHOST=@@db_host@@
PGUSER=sf_app
PGPASSWORD=@@db_pw@@
DJANGO_SETTINGS_MODULE=storefront_ext.settings.production

# nightly order export to the data warehouse
15 2 * * *   cd /srv/storefront && .venv/bin/python manage.py export_orders --since=yesterday
# dunning run; account manager asked to be cc'd on this one customer until the dispute is closed
40 6 * * 1-5 cd /srv/storefront && .venv/bin/python manage.py send_dunning --cc "@@c1email@@"
# weekly vacuum on the reporting replica
0 4 * * 0    psql -h @@db_host@@ -c "VACUUM ANALYZE order_order;" oscar
''', s2email=s2.email, db_host=db_host, db_pw=db_pw, c1email=c1.email)

    # ------------------------------------------------------------------ data migration
    use(wholesale, "name", "email", "phone", "address", "postcode", "iban", "dob", "customer_id")
    use(c6, "name", "email")
    if len(wholesale.last) >= 5:  # surname written on its own in last_name
        form(wholesale.ents["name"], wholesale.last)
    files["storefront_ext/migrations/0007_seed_wholesale_accounts.py"] = R('''"""Seed the wholesale account agreed with @@org3@@ (contract signed 2026-10-02).

Data migration: creates the buyer user, their default billing address and payment reference.
Stripe's public test card 4242 4242 4242 4242 is used on staging only.
"""
import datetime

from django.db import migrations

BUYER = {
    "username": "@@w_user@@",
    "email": "@@w_email@@",
    "first_name": @@w_first@@,
    "last_name": @@w_last@@,
    "display_name": @@w_display@@,
    "customer_ref": "@@w_cid@@",
    "phone": "@@w_phone@@",
    "date_of_birth": datetime.@@w_dob@@,
    "iban": "@@w_iban@@",
}
BILLING_ADDRESS = {
    "line1": @@w_line1@@,
    "line4": "@@w_city@@",
    "postcode": "@@w_pc@@",
    "country_id": "GB",
}
# previous buyer at the same org; deactivated, kept for order history
FORMER_BUYER_EMAIL = "@@c6email@@"
FORMER_BUYER_NAME = @@c6name@@


def seed(apps, schema_editor):
    User = apps.get_model("myauth", "User")
    UserAddress = apps.get_model("address", "UserAddress")
    user, _ = User.objects.update_or_create(
        username=BUYER["username"],
        defaults={k: BUYER[k] for k in ("email", "first_name", "last_name")},
    )
    UserAddress.objects.get_or_create(
        user=user, first_name=BUYER["first_name"], last_name=BUYER["last_name"],
        phone_number=BUYER["phone"], **BILLING_ADDRESS,
    )
    User.objects.filter(email=FORMER_BUYER_EMAIL).update(is_active=False)


def unseed(apps, schema_editor):
    apps.get_model("myauth", "User").objects.filter(username=BUYER["username"]).delete()


class Migration(migrations.Migration):
    dependencies = [("storefront_ext", "0006_wholesale_price_band")]
    operations = [migrations.RunPython(seed, unseed)]
''', org3=orgs[3].name, w_user=wholesale.username, w_email=wholesale.email,
        w_first=json.dumps(wholesale.first, ensure_ascii=False), w_last=json.dumps(wholesale.last, ensure_ascii=False),
        w_display=json.dumps(form(wholesale.ents["name"], surname_first_upper(wholesale)), ensure_ascii=False),
        w_cid=wholesale.customer_id, w_phone=form(wholesale.ents["phone"], paren_area(wholesale)),
        w_dob=form(wholesale.ents["dob"],
                   f"date({wholesale.dob.year}, {wholesale.dob.month}, {wholesale.dob.day})"),
        w_iban=form(wholesale.ents["iban"], wholesale.iban.lower()),
        w_line1=json.dumps(wholesale.line1), w_city=wholesale.city, w_pc=wholesale.postcode,
        c6email=c6.email, c6name=json.dumps(c6.full, ensure_ascii=False))
    tag(ent_of(orgs[3].name, "CUSTOMER_ORG"))

    # ------------------------------------------------------------------ gettext catalogue
    use(translator, "name", "email")
    use(s2, "name")
    use(s5, "phone")
    s5_dashed = form(s5.ents["phone"], s5.phone_national.replace(" ", "-"))
    files["storefront_ext/locale/fr/LC_MESSAGES/django.po"] = R('''# French translation of the @@company@@ storefront extensions.
# Copyright (C) 2026 @@company@@
# This file is distributed under the same license as the storefront_ext package.
# Translators:
# @@tr_sf@@ <@@tr_email@@>, 2026.
# @@s2_init@@ (review), 2026.
#
msgid ""
msgstr ""
"Project-Id-Version: storefront_ext 2026.11\\n"
"Report-Msgid-Bugs-To: i18n@@@corp@@\\n"
"POT-Creation-Date: 2026-11-02 09:14+0000\\n"
"PO-Revision-Date: 2026-11-09 16:40+0100\\n"
"Last-Translator: @@tr_full@@ <@@tr_email@@>\\n"
"Language-Team: French <i18n-fr@@@corp@@>\\n"
"Language: fr\\n"
"MIME-Version: 1.0\\n"
"Content-Type: text/plain; charset=UTF-8\\n"
"Content-Transfer-Encoding: 8bit\\n"
"Plural-Forms: nplurals=2; plural=(n > 1);\\n"

#: storefront_ext/templates/storefront_ext/wholesale/quote.html:12
msgid "Request a wholesale quote"
msgstr "Demander un devis grossiste"

#: storefront_ext/templates/storefront_ext/support.html:8
#, python-format
msgid "Questions about your order? Call us on %(phone)s."
msgstr "Une question sur votre commande ? Appelez-nous au %(phone)s."

#. Translators: hard-coded number requested by support until the IVR is live
#: storefront_ext/templates/storefront_ext/support.html:14
msgid "Out of hours: @@s5dash@@"
msgstr "En dehors des heures d'ouverture : @@s5dash@@"

#: storefront_ext/crm.py:41
#, python-format
msgid "%(count)d order"
msgid_plural "%(count)d orders"
msgstr[0] "%(count)d commande"
msgstr[1] "%(count)d commandes"
''', company=w.company, tr_sf=form(translator.ents["name"], surname_first_upper(translator)),
        tr_email=translator.email, s2_init=s2.first[0] + ". " + s2.last, corp=corp, tr_full=translator.full,
        s5dash=s5_dashed)

    # ------------------------------------------------------------------ escalation runbook (rST)
    use(escal, "name", "email", "phone", "address", "postcode")
    use(s0, "name", "phone")
    escal_cf = form(escal.ents["name"], f"{escal.last}, {escal.first[0]}.")
    s0_cf = form(s0.ents["name"], f"{s0.last}, {s0.first[0]}.")
    title = f"{orgs[4].name}: escalation contacts"
    files["docs/ops/escalation.rst"] = R('''@@title@@
@@bar@@

.. note::
   Internal only. The on-call rota is named after Ada Lovelace ("lovelace" rotation) for historical reasons.

Customer side
-------------

:Account: @@org4@@
:Primary contact: @@escal_cf@@
:E-mail: @@escal_email@@
:Direct line: @@escal_phone@@ ext. 4417
:Postal address:
    @@escal_line1@@
    @@escal_city@@
    @@escal_pc@@

Our side
--------

:Account owner: @@s0_cf@@
:Mobile: @@s0_phone@@

Checking the reports service
----------------------------

The reports proxy injects a service credential; to reproduce from the bastion:

.. code-block:: console

   $ curl -sS -H "Authorization: Basic @@basic_b64@@" \\
       http://@@reports_host@@:8080/healthz

Use 192.0.2.10 in examples and screenshots, never a real address.
''', title=title, bar="=" * len(title), org4=orgs[4].name, escal_cf=escal_cf, escal_email=escal.email,
        escal_phone=escal.phone_national, escal_line1=escal.line1, escal_city=escal.city, escal_pc=escal.postcode,
        s0_cf=s0_cf, s0_phone=s0.phone_national, basic_b64=basic_b64, reports_host=reports_host)
    tag(ent_of(orgs[4].name, "CUSTOMER_ORG"))

    # ------------------------------------------------------------------ changelog (rST)
    use(refundee, "name")
    use(har_cust, "customer_id")
    use(c6, "name")
    ref_short = form(refundee.ents["name"], f"{refundee.last} {refundee.first[0]}.")
    c6_upper = form(c6.ents["name"], f"{c6.last.upper()}, {c6.first}")
    files["docs/storefront/CHANGELOG.rst"] = R('''Storefront extensions changelog
===============================

2026.11.2 (2026-11-18)
----------------------

* Wholesale accounts for @@org3@@ are seeded by migration ``0007``.
* Fixed refund e-mails showing the wrong IBAN grouping. Thanks to @@ref_short@@ for the detailed report.
* Checkout no longer drops the basket when the session cookie rotates mid-payment
  (customer @@h_cid@@, see ``ops/captures/checkout_failure.har``).

2026.10.4 (2026-10-21)
----------------------

* Address book now keeps the ``line4`` town field; regression found by @@c6_upper@@.
* French catalogue updated (thanks to our translators).
''', org3=orgs[3].name, ref_short=ref_short, h_cid=har_cust.customer_id, c6_upper=c6_upper)

    # ------------------------------------------------------------------ refund e-mail (.eml)
    use(refundee, "name", "email", "address", "postcode", "iban", "customer_id")
    use(s5, "name", "email", "phone")
    enc_name = form(refundee.ents["name"],
                    "=?utf-8?b?" + base64.b64encode(refundee.full.encode("utf-8")).decode() + "?=")
    files["storefront_ext/templates/emails/refund_approved.eml"] = R('''Return-Path: <refunds@@@corp@@>
Message-ID: <20261112.1048.@@msgid@@@refunds.@@corp@@>
Date: Thu, 12 Nov 2026 10:48:02 +0000
From: @@company@@ Refunds <refunds@@@corp@@>
To: @@enc_name@@ <@@r_email@@>
Reply-To: "@@s5full@@" <@@s5email@@>
Subject: Your refund has been approved
X-Customer-Ref: @@r_cid@@
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: 8bit

Dear @@r_full@@,

We have approved your refund of GBP 184.20. It will be paid to the account below
within 3 working days:

    Account: @@r_iban@@

Returned goods were collected from:

    @@r_line1u@@
    @@r_cityu@@
    @@r_pc@@

If anything looks wrong, reply to this e-mail or call me directly on @@s5_plus@@.

Kind regards,
@@s5full@@
Customer Care, @@company@@
''', corp=corp, msgid=rng.randint(10**7, 10**8 - 1), company=w.company, enc_name=enc_name, r_email=refundee.email,
        s5full=s5.full, s5email=s5.email, r_cid=refundee.customer_id, r_full=refundee.full,
        r_iban=form(refundee.ents["iban"], refundee.iban.lower()),
        r_line1u=form(refundee.ents["address"], refundee.line1.upper()), r_cityu=refundee.city.upper(),
        r_pc=refundee.postcode, s5_plus=form(s5.ents["phone"], plus44_zero(s5)))

    # ------------------------------------------------------------------ HAR capture
    use(har_cust, "name", "email", "phone", "address", "postcode", "customer_id")
    email_q = form(har_cust.ents["email"], quote(har_cust.email, safe=""))
    phone_q = form(har_cust.ents["phone"], quote(har_cust.phone_e164, safe=""))
    resp_body = json.dumps({
        "error": "basket_frozen", "customer": {"id": har_cust.customer_id, "name": har_cust.full,
                                               "email": har_cust.email, "phone": har_cust.phone_e164,
                                               "shipping": {"line1": har_cust.line1, "city": har_cust.city,
                                                            "postcode": har_cust.postcode}}}, ensure_ascii=False)
    shop = f"https://shop.{corp}"
    har = {"log": {"version": "1.2", "creator": {"name": "Firefox", "version": "132.0"}, "entries": [
        {"startedDateTime": "2026-11-05T19:02:11.412Z", "time": 184.3, "serverIPAddress": ip,
         "request": {"method": "POST", "url": f"{shop}/checkout/payment-details/", "httpVersion": "HTTP/2",
                     "headers": [{"name": "Authorization", "value": f"Bearer {jwt}"},
                                 {"name": "Cookie", "value": f"sessionid={session_tok}; cookieconsent=1"},
                                 {"name": "Content-Type", "value": "application/x-www-form-urlencoded"}],
                     "queryString": [], "cookies": [{"name": "sessionid", "value": session_tok}],
                     "postData": {"mimeType": "application/x-www-form-urlencoded",
                                  "text": f"email={email_q}&phone={phone_q}&save_card=on"},
                     "headersSize": -1, "bodySize": 96},
         "response": {"status": 409, "statusText": "Conflict", "httpVersion": "HTTP/2",
                      "headers": [{"name": "Content-Type", "value": "application/json"}], "cookies": [],
                      "content": {"size": len(resp_body), "mimeType": "application/json", "text": resp_body},
                      "redirectURL": "", "headersSize": -1, "bodySize": len(resp_body)},
         "cache": {}, "timings": {"send": 0.2, "wait": 180.1, "receive": 4.0}}]}}
    files["ops/captures/checkout_failure.har"] = json.dumps(har, indent=2, ensure_ascii=False) + "\n"

    # ------------------------------------------------------------------ legacy .properties
    use(escal, "name")
    esc_java = "".join(ch if ord(ch) < 128 else f"\\u{ord(ch):04x}" for ch in escal.full)
    esc_java = form(escal.ents["name"], esc_java)
    files["ops/legacy/payment_bridge.properties"] = R('''# Legacy Java payment bridge (pre-Django). Still polled by the finance export.
# Values are obfuscated, NOT encrypted: rot13 / reversed, decoded by BridgeConfig.java.
bridge.endpoint=https://@@reports_host@@:8443/bridge
bridge.api.key.rot13=@@stripe_rot@@
bridge.db.host=@@db_host@@
bridge.db.user=sf_app
bridge.db.password.reversed=@@db_pw_rev@@
bridge.contact.name=@@esc_java@@
bridge.contact.org=@@org4@@
bridge.retry.max=5
''', reports_host=reports_host, stripe_rot=stripe_rot, db_host=db_host, db_pw_rev=db_pw_rev, esc_java=esc_java,
        org4=orgs[4].name)

    # ------------------------------------------------------------------ hard negatives
    for sub, val in HARD_NEGATIVES_C:
        tag(reg.add("HARD_NEGATIVE", sub, val, [val]))
