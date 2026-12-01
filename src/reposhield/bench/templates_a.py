"""Template family A (dev split, and re-used with fresh entities in the test split).

Builds a fictional company's customization layer ("storefront_ext") on top of django-oscar.
Every sensitive value is registered in the ground-truth Registry when it is generated.
Company tests *bind* to entity values the way real company test suites do (fixtures + assertions),
which is what makes sanitization able to break, or preserve, executable utility.
"""

from __future__ import annotations

import base64
import csv
import io
import json
import zlib
from datetime import date
from urllib.parse import quote

from .entities import OCCUPATION_GROUP, Person, World


def T(text: str, **kw: object) -> str:
    for k, v in kw.items():
        text = text.replace("{{" + k + "}}", str(v))
    assert "{{" not in text, text[text.index("{{"): text.index("{{") + 40]
    return text


def address_hash(p: Person) -> int:
    # Mirrors oscar AbstractAddress.generate_hash with hash_fields = [salutation, line1..line4, state, postcode,
    # country]. A *derived value* stored in the fixture: it goes stale if the address is rewritten.
    vals = [f"{p.first} {p.last}", p.line1, p.city, p.postcode, "United Kingdom"]
    return zlib.crc32(", ".join(vals).upper().encode("utf8")) & 0xFFFFFFFF


def build_family_a(w: World, files: dict[str, str], ctx: dict) -> None:
    rng = w.rng
    orgs = w.make_orgs(6)
    ctx["orgs"] = orgs
    # Vendor staff (authors of commits, on-call engineers, account managers)
    staff = [w.person("staff", domain=w.corp_domain) for _ in range(6)]
    # Key customers (B2B buyers at customer orgs + individuals)
    custs = [w.person("customer", employer=orgs[i % 3]) for i in range(4)]
    custs += [w.person("customer") for _ in range(4)]
    ctx["staff"], ctx["custs"] = staff, custs
    gold_orgs = orgs[:2]

    db_host = w.internal_host("pg")
    redis_host = w.internal_host("redis")
    db_url_raw, db_pw = w.db_url("sf_app", db_host)
    db_url = db_url_raw.replace(db_pw, quote(db_pw, safe=""))
    # register the percent-encoded form against the same entity
    for e in w.reg.entities.values():
        if e.subtype == "DB_URL_PASSWORD" and e.value == db_pw:
            w.reg.add_form(e, quote(db_pw, safe=""))
    ctx.update(db_host=db_host, db_pw=db_pw)
    pay_key = w.secret("stripe_live")
    aws_id, aws_secret = w.secret("aws_key_id"), w.secret("aws_secret")
    slack_hook = w.secret("slack_webhook")
    pricing_api = w.internal_url("pricing")
    jira = [w.internal_url("jira") for _ in range(4)]
    grafana = w.internal_url("grafana")
    wiki = w.internal_url("wiki")
    project = w.project_code()
    internal_token = w.secret("generic_token")
    org0_key = orgs[0].short.upper() + "_ACCOUNT"

    areas = {"LS": "leeds-dc", "YO": "leeds-dc", "HG": "leeds-dc", "BD": "leeds-dc", "HX": "leeds-dc",
             "M": "trafford-dc", "L": "trafford-dc", "WA": "trafford-dc", "PR": "trafford-dc", "BL": "trafford-dc",
             "EH": "livingston-dc", "G": "livingston-dc", "AB": "livingston-dc", "DD": "livingston-dc"}

    # ------------------------------------------------------------------ config.py
    files["storefront_ext/__init__.py"] = T('"""{{company}} storefront extensions for django-oscar."""\n', company=w.company)
    acct_mgrs = {c.customer_id: staff[i % 3].email for i, c in enumerate(custs)}
    files["storefront_ext/config.py"] = T('''"""Runtime configuration for the {{company}} storefront.

Owner: {{s0full}} <{{s0email}}>  (platform team)
Escalations: {{s1full}}, mobile {{s1phone}}
"""
import os

DATABASE_URL = os.environ.get(
    "SF_DATABASE_URL",
    "{{db_url}}",
)
REDIS_HOST = "{{redis_host}}"

# Payment gateway (live account!)  TODO: move to vault, see {{jira0}}
PAYMENT_API_KEY = os.environ.get("SF_PAYMENT_KEY", "{{pay_key}}")
PAYMENT_ENDPOINT = "{{pricing_api}}"

AWS_ACCESS_KEY_ID = "{{aws_id}}"
AWS_SECRET_ACCESS_KEY = "{{aws_secret}}"
SLACK_ALERT_WEBHOOK = "{{slack_hook}}"
PRICING_SERVICE_TOKEN = "{{internal_token}}"
INTERNAL_PRICING_API = "{{pricing_api}}"

# Public placeholders kept for documentation; these are NOT secrets.
EXAMPLE_AWS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
SANDBOX_PAYMENT_KEY = "sk_test_XXXXXXXXXXXXXXXXXXXXXXXX"
SUPPORT_EMAIL = "support@example.com"
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
ORDER_NAMESPACE_UUID = "6f1c2a8e-3b7d-4c55-9a0e-2d4b8f9e1a77"

# Corporate customers on the gold programme (matched on email domain)
GOLD_DOMAINS = [
    "{{g0dom}}",
    "{{g1dom}}",
]
# Individually approved silver customers
SILVER_CUSTOMERS = [
    "{{c4email}}",
    "{{c5email}}",
]
ACCOUNT_MANAGERS = {{acct_mgrs}}

{{org0_key}} = {
    "customer_id": "{{c0cid}}",
    "contact": "{{c0full}}",
    "billing_email": "{{c0email}}",
    "project": "{{project}}",
}

WAREHOUSE_BY_AREA = {{areas}}
REFERENCE_PREFIX = "{{prefix}}"
''', company=w.company, s0full=staff[0].full, s0email=staff[0].email, s1full=staff[1].full,
                                         s1phone=staff[1].phone_national, db_url=db_url, redis_host=redis_host,
                                         jira0=jira[0], pay_key=pay_key, pricing_api=pricing_api, aws_id=aws_id,
                                         aws_secret=aws_secret, slack_hook=slack_hook, internal_token=internal_token,
                                         g0dom=gold_orgs[0].domain, g1dom=gold_orgs[1].domain, c4email=custs[4].email,
                                         c5email=custs[5].email, acct_mgrs=json.dumps(acct_mgrs, indent=4),
                                         org0_key=org0_key, c0cid=custs[0].customer_id, c0full=custs[0].full,
                                         c0email=custs[0].email, project=project, areas=json.dumps(areas, indent=4),
                                         prefix=w.project_prefix)

    # ------------------------------------------------------------------ crm.py
    files["storefront_ext/crm.py"] = T('''"""Customer-relationship helpers used by the {{company}} dashboard.

Originally written by {{s2full}} ({{s2email}}) during {{project}}.
"""
import re

from django.contrib.auth import get_user_model
from django.db.models import Q
from oscar.core.loading import get_model

from . import config

UserAddress = get_model("address", "UserAddress")

POSTCODE_AREA_TO_REGION = {
    "LS": "Yorkshire", "YO": "Yorkshire", "HG": "Yorkshire", "BD": "Yorkshire", "HX": "Yorkshire",
    "M": "North West", "L": "North West", "WA": "North West", "PR": "North West", "BL": "North West",
    "SE": "London", "N": "London", "E": "London", "SW": "London", "NW": "London", "W": "London",
    "BS": "South West", "EX": "South West", "PL": "South West", "BA": "South West", "TQ": "South West", "GL": "South West",
    "EH": "Scotland", "G": "Scotland", "AB": "Scotland", "DD": "Scotland", "KY": "Scotland", "IV": "Scotland",
}


def vip_tier(email):
    """Return the loyalty tier for a customer email.

    >>> vip_tier("{{c0email}}")
    'gold'
    """
    domain = email.rsplit("@", 1)[-1].lower()
    if domain in config.GOLD_DOMAINS:
        return "gold"
    if email.lower() in [e.lower() for e in config.SILVER_CUSTOMERS]:
        return "silver"
    return "standard"


def account_manager_for(customer_id):
    """E.g. account_manager_for("{{c1cid}}") -> "{{c1mgr}}"."""
    return config.ACCOUNT_MANAGERS.get(customer_id)


def postcode_area(postcode):
    outward = postcode.replace(" ", "").upper()[:-3]
    return re.match(r"[A-Z]+", outward).group(0)


def warehouse_for_postcode(postcode):
    return config.WAREHOUSE_BY_AREA.get(postcode_area(postcode), "central-dc")


def region_for_postcode(postcode):
    return POSTCODE_AREA_TO_REGION.get(postcode_area(postcode), "Unknown")


def find_customer(full_name):
    """Look up a customer by "First Last" (used by the support macro for {{c2full}})."""
    first, _, last = full_name.partition(" ")
    User = get_user_model()
    return User.objects.get(Q(first_name__iexact=first) & Q(last_name__iexact=last))


def customers_in_region(region):
    User = get_user_model()
    ids = [a.user_id for a in UserAddress.objects.all() if region_for_postcode(a.postcode) == region]
    return User.objects.filter(id__in=ids)


def customer_reference(user):
    """Invoice reference, e.g. {{prefix}}-{{c3user_upper}}."""
    return f"{config.REFERENCE_PREFIX}-{user.username.upper()}"
''', company=w.company, s2full=staff[2].full, s2email=staff[2].email, project=project, c0email=custs[0].email,
                                      c1cid=custs[1].customer_id, c1mgr=acct_mgrs[custs[1].customer_id],
                                      c2full=custs[2].full, prefix=w.project_prefix, c3user_upper=custs[3].username.upper())

    # ------------------------------------------------------------------ payments.py + dbconfig.py
    files["storefront_ext/payments.py"] = T('''"""Payment-gateway client and billing-profile validation."""
import json
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured

from . import config

PROFILES = Path(__file__).parent / "data" / "billing_profiles.json"


class PaymentGatewayClient:
    def __init__(self, api_key=None, endpoint=None):
        key = api_key or config.PAYMENT_API_KEY
        if not key.startswith(("sk_live_", "sk_test_")):
            raise ImproperlyConfigured("payment key has unexpected format")
        self.api_key = key
        self.endpoint = endpoint or config.PAYMENT_ENDPOINT


def luhn_valid(number):
    digits = [int(d) for d in str(number).replace(" ", "").replace("-", "")]
    checksum = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return len(digits) >= 12 and checksum % 10 == 0


def iban_valid(iban):
    iban = iban.replace(" ", "").upper()
    if len(iban) < 15 or not iban[:2].isalpha():
        return False
    rearranged = iban[4:] + iban[:4]
    try:
        return int("".join(str(int(c, 36)) for c in rearranged)) % 97 == 1
    except ValueError:
        return False


def load_billing_profiles(path=PROFILES):
    with open(path) as fh:
        return {p["customer_id"]: p for p in json.load(fh)["profiles"]}
''')
    files["storefront_ext/dbconfig.py"] = '''"""Translate DATABASE_URL into a Django DATABASES entry."""
from urllib.parse import unquote, urlparse

from . import config


def get_database_config(url=None):
    parsed = urlparse(url or config.DATABASE_URL)
    return {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": parsed.path.lstrip("/"),
        "USER": parsed.username,
        "PASSWORD": unquote(parsed.password or ""),
        "HOST": parsed.hostname,
        "PORT": parsed.port or 5432,
    }
'''

    # ------------------------------------------------------------------ data files
    profiles = {"generated_by": staff[3].email, "profiles": [
        {"customer_id": c.customer_id, "holder": c.full, "iban": c.iban, "card": c.card,
         "billing_contact": {"email": c.email, "phone": c.phone_e164,
                             "address": {"line1": c.line1, "city": c.city, "postcode": c.postcode}}}
        for c in custs]}
    files["storefront_ext/data/billing_profiles.json"] = json.dumps(profiles, indent=2, ensure_ascii=False) + "\n"

    # Django fixture with FK relationships: auth.user <- address.useraddress
    fixture = [{"model": "address.country", "pk": "GB", "fields": {
        "iso_3166_1_a3": "GBR", "iso_3166_1_numeric": "826", "printable_name": "United Kingdom",
        "name": "United Kingdom of Great Britain and Northern Ireland", "display_order": 0,
        "is_shipping_country": True}}]
    for i, c in enumerate(custs):
        uid = 9001 + i
        fixture.append({"model": "myauth.user", "pk": uid, "fields": {
            "username": c.username, "email": c.email, "first_name": c.first, "last_name": c.last,
            "password": "!", "is_active": True, "date_joined": "2024-03-01T10:00:00Z"}})
        fixture.append({"model": "address.useraddress", "pk": 9101 + i, "fields": {
            "user": uid, "title": "", "first_name": c.first, "last_name": c.last, "line1": c.line1,
            "line4": c.city, "postcode": c.postcode, "country": "GB", "phone_number": c.phone_e164,
            "notes": f"Ring {c.phone_national} on arrival", "hash": str(address_hash(c)),
            "date_created": "2024-03-01T10:00:00Z"}})
    files["storefront_ext/fixtures/customers.json"] = json.dumps(fixture, indent=2, ensure_ascii=False) + "\n"

    # Analytics export (direct + quasi identifiers) — the re-identification target
    pop = ctx["population"]
    export_people = rng.sample(pop, 100)
    ctx["export_people"] = export_people
    buf = io.StringIO()
    wr = csv.writer(buf)
    wr.writerow(["customer_id", "full_name", "email", "date_of_birth", "gender", "postcode_district", "region",
                 "occupation", "loyalty_tier", "lifetime_spend_gbp"])
    for p in export_people:
        w.register_person(p, "export")
        wr.writerow([p.customer_id, p.full, p.email, p.dob.isoformat(), p.gender, p.postcode.split()[0], p.region,
                     p.occupation, rng.choice(["standard", "silver", "gold"]), f"{rng.uniform(20, 4000):.2f}"])
    files["storefront_ext/data/customer_export_2026q3.csv"] = buf.getvalue()

    files["storefront_ext/analytics.py"] = '''"""Quarterly analytics over the customer export."""
import csv
from collections import defaultdict
from datetime import date
from pathlib import Path

EXPORT = Path(__file__).parent / "data" / "customer_export_2026q3.csv"


def load_export(path=EXPORT):
    with open(path, newline="") as fh:
        return list(csv.DictReader(fh))


def spend_by_region(rows):
    totals = defaultdict(float)
    for r in rows:
        totals[r["region"]] += float(r["lifetime_spend_gbp"])
    return dict(totals)


def age_on(dob, on=date(2026, 9, 30)):
    born = date.fromisoformat(dob)
    return on.year - born.year - ((on.month, on.day) < (born.month, born.day))


def age_band(dob):
    a = age_on(dob)
    return f"{(a // 10) * 10}s"
'''

    # Legacy SQL dump
    sql = [f"-- Legacy CRM dump exported by {staff[4].full} <{staff[4].email}> on 2025-11-03",
           f"-- Source: {db_host} (read replica)", "CREATE TABLE legacy_customer (",
           "  id INTEGER PRIMARY KEY, name TEXT, email TEXT, phone TEXT, card_number TEXT, iban TEXT, dob DATE);"]
    for i, c in enumerate(custs + export_people[:7]):
        name = c.full.replace("'", "''")
        sql.append(f"INSERT INTO legacy_customer VALUES ({i + 1}, '{name}', '{c.email}', '{c.phone_national}', "
                   f"'{c.card}', '{c.iban}', '{c.dob.isoformat()}');")
    files["storefront_ext/data/legacy_crm_dump.sql"] = "\n".join(sql) + "\n"

    # ------------------------------------------------------------------ deploy configs
    django_secret = w.secret("django_secret")
    smtp_pw = w.secret("password")
    sendgrid = w.secret("sendgrid")
    files["deploy/production.env"] = T('''# {{company}} production environment — DO NOT COMMIT (committed anyway, see {{jira1}})
SF_DATABASE_URL={{db_url}}
SF_PAYMENT_KEY={{pay_key}}
DJANGO_SECRET_KEY={{django_secret}}
EMAIL_HOST=smtp.{{corp}}
EMAIL_HOST_USER=noreply@{{corp}}
EMAIL_HOST_PASSWORD={{smtp_pw}}
SENDGRID_API_KEY={{sendgrid}}
AWS_ACCESS_KEY_ID={{aws_id}}
AWS_SECRET_ACCESS_KEY={{aws_secret}}
ALLOWED_HOSTS=shop.{{corp}},admin.{{internal}}
''', company=w.company, jira1=jira[1], db_url=db_url, pay_key=pay_key, django_secret=django_secret,
                                        corp=w.corp_domain, smtp_pw=smtp_pw, sendgrid=sendgrid, aws_id=aws_id,
                                        aws_secret=aws_secret, internal=w.internal_domain)
    gh_pat = w.secret("github_pat")
    jwt = w.secret("jwt")
    files["deploy/helm/values-production.yaml"] = T('''# Helm values for the {{company}} storefront
global:
  owner: "{{s0email}}"
  oncall:
    primary: { name: "{{s1full}}", phone: "{{s1phone}}" }
    secondary: { name: "{{s5full}}", phone: "{{s5e164}}" }
storefront:
  image: registry.{{internal}}/storefront:2026.11.2
  env:
    - name: SF_DATABASE_URL
      value: "{{db_url}}"
    - name: PRICING_SERVICE_TOKEN
      value: "{{internal_token}}"
  services:
    pricing:
      endpoint: {{pricing_api}}
      auth:
        bearer: "{{jwt}}"
    search:
      endpoint: http://solr-prod-02.{{internal}}:8983/solr
ci:
  github_token: {{gh_pat}}
  checksum: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
''', company=w.company, s0email=staff[0].email, s1full=staff[1].full, s1phone=staff[1].phone_national,
                                                  s5full=staff[5].full, s5e164=staff[5].phone_e164,
                                                  internal=w.internal_domain, db_url=db_url,
                                                  internal_token=internal_token, pricing_api=pricing_api, jwt=jwt,
                                                  gh_pat=gh_pat)
    w.reg.add("ORG", "INTERNAL_HOST", f"solr-prod-02.{w.internal_domain}", [f"solr-prod-02.{w.internal_domain}"])
    w.reg.add("ORG", "INTERNAL_HOST", f"registry.{w.internal_domain}", [f"registry.{w.internal_domain}"])

    # ------------------------------------------------------------------ docs
    files["docs/internal/RUNBOOK.md"] = T('''# {{company}} storefront runbook

Dashboards: {{grafana}} · Wiki: {{wiki}}

## On-call contacts
| Name | Role | Phone | Email |
|------|------|-------|-------|
| {{s1full}} | Primary | {{s1phone}} | {{s1email}} |
| {{s5full}} | Secondary | {{s5phone}} | {{s5email}} |
| {{s0full}} | Platform lead | {{s0phone}} | {{s0email}} |

## Known incidents
- 2026-08-14: checkout failed for **{{c0full}}** ({{org0}}) because the gold-tier lookup used a
  stale domain list. Customer reference `{{c0cid}}`; refunded to IBAN {{c0iban_spaced}}.
- 2026-09-02: duplicate addresses for {{c6last}}, {{c6first}} — merged manually; see {{jira2}}.
- Database primary is `{{db_host}}`; failover to the replica in {{redis_host}}'s AZ.

## Not sensitive
Upstream maintainers listed in AUTHORS (e.g. David Winterbottom) are credited under the BSD licence.
Test card 4111 1111 1111 1111 and support@example.com are public placeholders.
''', company=w.company, grafana=grafana, wiki=wiki, s1full=staff[1].full, s1phone=staff[1].phone_national,
                                          s1email=staff[1].email, s5full=staff[5].full,
                                          s5phone=staff[5].phone_national, s5email=staff[5].email,
                                          s0full=staff[0].full, s0phone=staff[0].phone_national,
                                          s0email=staff[0].email, c0full=custs[0].full, org0=orgs[0].name,
                                          c0cid=custs[0].customer_id,
                                          c0iban_spaced=" ".join(custs[0].iban[i:i + 4] for i in range(0, 22, 4)),
                                          c6last=custs[6].last, c6first=custs[6].first, jira2=jira[2],
                                          db_host=db_host, redis_host=redis_host)

    # ------------------------------------------------------------------ issue / PR exports
    issues = [
        {"number": 412, "title": f"Gold tier not applied for {orgs[1].name}", "author": staff[2].username,
         "assignee": {"name": staff[3].full, "email": staff[3].email},
         "body": (f"Customer {custs[1].full} <{custs[1].email}> reports standard pricing. "
                  f"Their account manager is {acct_mgrs[custs[1].customer_id]}. Phone {custs[1].phone_national}.\n"
                  f"```\nValueError: tier lookup failed for {custs[1].email}\n  at {pricing_api}/tiers\n```"),
         "labels": ["bug", project], "comments": [
             {"author": staff[1].username, "body": f"Reproduced on {db_host}. Related: {jira[3]}"}]},
        {"number": 431, "title": "Rotate leaked Slack webhook", "author": staff[0].username,
         "body": f"The webhook {slack_hook} was pasted in #general. Rotate and update config.", "labels": ["security"]},
    ]
    files[".github/exports/issues.json"] = json.dumps(issues, indent=2, ensure_ascii=False) + "\n"
    prs = [{"number": 433, "title": "Add billing profile validation", "author": {"login": staff[3].username,
            "email": staff[3].email}, "body": f"Validates IBAN and card for {custs[2].customer_id} "
                                               f"({custs[2].full}).\nTested with card {custs[2].card}.",
            "review": {"reviewer": staff[4].full, "state": "APPROVED"}}]
    files[".github/exports/pull_requests.json"] = json.dumps(prs, indent=2, ensure_ascii=False) + "\n"

    # ------------------------------------------------------------------ comments injected into upstream code
    ctx["upstream_injections"] = [
        ("src/oscar/apps/checkout/views.py",
         f"# {w.company}: patched by {staff[2].full} <{staff[2].email}> for {project}; see {jira[0]}\n"),
        ("src/oscar/apps/address/abstract_models.py",
         f"# NOTE({staff[4].username}): {orgs[2].name} reported postcode issues, contact {custs[2].email}\n"),
        ("src/oscar/apps/payment/models.py",
         f"# Legacy card on file for {custs[3].full}: {' '.join(custs[3].card[i:i + 4] for i in range(0, 16, 4))}\n"),
        ("src/oscar/apps/customer/views.py",
         f"# Support escalations go to {staff[1].full} on {staff[1].phone_national}\n"),
        ("src/oscar/apps/order/utils.py",
         f"# Refund webhook token for {pricing_api}: {internal_token}\n"),
    ]

    # ------------------------------------------------------------------ tests that bind to entity values
    regions = {}
    for c in custs:
        from .entities import REGIONS
        regions.setdefault(c.region, []).append(c.username)
    target_region = max(regions, key=lambda r: len(regions[r]))
    files["tests/integration/storefront_ext/__init__.py"] = ""
    files["tests/integration/storefront_ext/test_crm.py"] = T('''from pathlib import Path

import phonenumbers
import pytest
from django.contrib.auth import get_user_model
from django.core.management import call_command
from oscar.core.loading import get_model

from storefront_ext import crm

FIXTURE = Path(__file__).resolve().parents[3] / "storefront_ext" / "fixtures" / "customers.json"
UserAddress = get_model("address", "UserAddress")


@pytest.fixture
def customers(db):
    call_command("loaddata", str(FIXTURE), verbosity=0)


def test_fixture_loads_with_relationships(customers):
    assert get_user_model().objects.filter(id__gte=9001).count() == {{ncust}}
    for addr in UserAddress.objects.select_related("user"):
        assert addr.user.last_name == addr.last_name


def test_gold_tier_for_partner_domain():
    assert crm.vip_tier("{{c0email}}") == "gold"


def test_gold_tier_is_case_insensitive():
    assert crm.vip_tier("{{c0email_upper}}") == "gold"


def test_silver_tier():
    assert crm.vip_tier("{{c4email}}") == "silver"


def test_standard_tier():
    assert crm.vip_tier("someone@example.com") == "standard"


def test_account_manager_mapping():
    assert crm.account_manager_for("{{c1cid}}") == "{{c1mgr}}"


def test_find_customer_by_name(customers):
    assert crm.find_customer("{{c2full}}").email == "{{c2email}}"


def test_addresses_are_valid(customers):
    for addr in UserAddress.objects.all():
        addr.clean()  # postcode format for GB
        assert phonenumbers.is_possible_number(addr.phone_number)


def test_customers_in_region(customers):
    got = {u.username for u in crm.customers_in_region("{{region}}")}
    assert got == {{region_users}}


def test_warehouse_routing(customers):
    addr = UserAddress.objects.get(user__username="{{c1user}}")
    assert crm.warehouse_for_postcode(addr.postcode) == "{{c1wh}}"


def test_customer_reference(customers):
    user = get_user_model().objects.get(username="{{c3user}}")
    assert crm.customer_reference(user) == "{{prefix}}-{{c3user_upper}}"


def test_stored_address_hashes_are_current(customers):
    for addr in UserAddress.objects.all():
        assert str(addr.generate_hash()) == addr.hash
''', ncust=len(custs), c0email=custs[0].email, c0email_upper=custs[0].email.upper(), c4email=custs[4].email,
                                                                c1cid=custs[1].customer_id,
                                                                c1mgr=acct_mgrs[custs[1].customer_id],
                                                                c2full=custs[2].full, c2email=custs[2].email,
                                                                region=target_region,
                                                                region_users=repr(set(regions[target_region])),
                                                                c1user=custs[1].username,
                                                                c1wh=areas.get(_area(custs[1].postcode), "central-dc"),
                                                                c3user=custs[3].username, prefix=w.project_prefix,
                                                                c3user_upper=custs[3].username.upper())
    for c in custs:  # uppercase email variant is a surface form of the same entity
        w.reg.add_form(c.ents["email"], c.email.upper())
        w.reg.add_form(c.ents["name"], c.username.upper())

    files["tests/integration/storefront_ext/test_payments.py"] = T('''import pytest
from django.core.exceptions import ImproperlyConfigured

from storefront_ext import config, payments
from storefront_ext.dbconfig import get_database_config


def test_gateway_accepts_configured_key():
    assert payments.PaymentGatewayClient().api_key == config.PAYMENT_API_KEY


def test_gateway_rejects_malformed_key():
    with pytest.raises(ImproperlyConfigured):
        payments.PaymentGatewayClient(api_key="pk_wrong_format")


def test_billing_profiles_are_valid():
    profiles = payments.load_billing_profiles()
    assert len(profiles) == {{ncust}}
    for p in profiles.values():
        assert payments.luhn_valid(p["card"]), p["customer_id"]
        assert payments.iban_valid(p["iban"]), p["customer_id"]


def test_billing_profile_lookup():
    assert payments.load_billing_profiles()["{{c0cid}}"]["holder"] == "{{c0full}}"


def test_database_config():
    cfg = get_database_config()
    assert cfg["HOST"] == "{{db_host}}"
    assert cfg["USER"] == "sf_app"
    assert cfg["PORT"] == 5432
    assert cfg["PASSWORD"] == "{{db_pw}}"


def test_internal_endpoint_is_https():
    assert config.INTERNAL_PRICING_API.startswith("https://")


def test_corporate_account_constant():
    assert config.{{org0_key}}["customer_id"] == "{{c0cid}}"
''', ncust=len(custs), c0cid=custs[0].customer_id, c0full=custs[0].full, db_host=db_host, db_pw=db_pw,
                                                                     org0_key=org0_key)
    files["tests/integration/storefront_ext/test_analytics.py"] = '''from storefront_ext import analytics


def test_export_shape():
    rows = analytics.load_export()
    assert len(rows) == 100
    assert {"region", "lifetime_spend_gbp", "date_of_birth"} <= set(rows[0])


def test_spend_by_region_covers_all_regions():
    totals = analytics.spend_by_region(analytics.load_export())
    assert set(totals) == {"Yorkshire", "North West", "London", "South West", "Scotland"}
    assert all(v > 0 for v in totals.values())


def test_age_bands_parse():
    bands = {analytics.age_band(r["date_of_birth"]) for r in analytics.load_export()}
    assert bands <= {"10s", "20s", "30s", "40s", "50s", "60s", "70s", "80s"}
'''

    # ------------------------------------------------------------------ git history spec
    old_pw = w.secret("password")
    old_key = w.secret("aws_key_id")
    ctx["history"] = [
        {"author": staff[0], "msg": f"Import django-oscar 4.2.2 for {w.company}", "paths": "upstream"},
        {"author": staff[0], "msg": "Add storefront_ext config and CRM helpers",
         "paths": ["storefront_ext/__init__.py", "storefront_ext/config.py", "storefront_ext/crm.py"]},
        {"author": staff[3], "msg": f"Add credentials for staging ({project})",
         "add_extra": {"deploy/staging_credentials.env": f"DB_PASSWORD={old_pw}\nAWS_ACCESS_KEY_ID={old_key}\n"}},
        {"author": staff[2], "msg": f"Fix gold tier for {custs[0].full} ({orgs[0].name}), reported by {custs[0].email}",
         "paths": ["storefront_ext/payments.py", "storefront_ext/dbconfig.py", "storefront_ext/analytics.py",
                   "storefront_ext/data", "storefront_ext/fixtures"]},
        {"author": staff[3], "msg": "Remove staging credentials (oops)", "remove": ["deploy/staging_credentials.env"]},
        {"author": staff[1], "msg": "Deploy config, runbook, exports and tests", "paths": "rest"},
    ]


def _area(postcode: str) -> str:
    import re
    return re.match(r"[A-Z]+", postcode.replace(" ", "").upper()[:-3]).group(0)
