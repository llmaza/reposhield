"""Synthetic sensitive-entity generation for the RepoShield benchmark.

Everything produced here is fictional and non-functional:
- person names come from non-English Faker locales; replacement pools elsewhere use en_US,
  which keeps accidental overlap between originals and pseudonyms rare;
- phone numbers use Ofcom ranges reserved for TV/drama (07700 900xxx, 020 7946 0xxx, 0113 496 0xxx);
- card numbers / IBANs are random but checksum-valid, so validators accept them (this matters for utility);
- secrets are random strings in the *shape* of real credential formats; they authenticate nothing.

This module is benchmark-side only. The sanitization pipeline (``reposhield.pipeline``) must never import it.
"""

from __future__ import annotations

import base64
import hashlib
import json
import random
import string
import unicodedata
from dataclasses import dataclass, field
from datetime import date, timedelta
from typing import Any

from faker import Faker

CRITICAL_CATEGORIES = {"DIRECT", "SECRET"}

ORIGINAL_LOCALES = ["de_DE", "nl_NL", "pl_PL", "it_IT", "fr_FR", "sv_SE", "cs_CZ", "da_DK", "fi_FI"]

OCCUPATIONS = [
    "Dental hygienist", "Structural engineer", "Primary school teacher", "Pharmacist", "Air traffic controller",
    "Veterinary surgeon", "Tax adviser", "Paramedic", "Software developer", "Florist", "Barrister",
    "Midwife", "Quantity surveyor", "Radiographer", "Sommelier", "Locksmith", "Actuary", "Glassblower",
]
OCCUPATION_GROUP = {
    "Dental hygienist": "Health", "Pharmacist": "Health", "Veterinary surgeon": "Health", "Paramedic": "Health",
    "Midwife": "Health", "Radiographer": "Health", "Structural engineer": "Professional",
    "Tax adviser": "Professional", "Barrister": "Professional", "Quantity surveyor": "Professional",
    "Actuary": "Professional", "Software developer": "Professional", "Air traffic controller": "Technical",
    "Primary school teacher": "Education", "Florist": "Trades", "Sommelier": "Trades", "Locksmith": "Trades",
    "Glassblower": "Trades",
}
# Postcode districts per region (structurally valid UK outward codes).
REGIONS = {
    "Yorkshire": ["LS6", "LS11", "YO10", "HG2", "BD9", "HX3"],
    "North West": ["M14", "M20", "L17", "WA4", "PR1", "BL1"],
    "London": ["SE15", "N16", "E8", "SW9", "NW5", "W12"],
    "South West": ["BS6", "EX4", "PL4", "BA2", "TQ1", "GL50"],
    "Scotland": ["EH6", "G12", "AB10", "DD1", "KY16", "IV2"],
}


def ascii_fold(s: str) -> str:
    repl = {"ß": "ss", "ł": "l", "Ł": "L", "ø": "o", "Ø": "O", "æ": "ae", "Æ": "Ae", "đ": "d"}
    for a, b in repl.items():
        s = s.replace(a, b)
    s = s.replace("ä", "ae").replace("ö", "oe").replace("ü", "ue").replace("Ä", "Ae").replace("Ö", "Oe").replace("Ü", "Ue")
    return unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode()


def luhn_checksum_digit(payload: str) -> str:
    total = 0
    for i, ch in enumerate(reversed(payload)):
        d = int(ch)
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return str((10 - total % 10) % 10)


def make_iban(rng: random.Random, bank: str = "KEST") -> str:
    sort_code = "".join(rng.choice(string.digits) for _ in range(6))
    account = "".join(rng.choice(string.digits) for _ in range(8))
    bban = bank + sort_code + account
    rearranged = bban + "GB00"
    numeric = "".join(str(int(c, 36)) for c in rearranged)
    check = 98 - int(numeric) % 97
    return f"GB{check:02d}{bban}"


def make_card(rng: random.Random) -> str:
    payload = "4" + "".join(rng.choice(string.digits) for _ in range(14))
    return payload + luhn_checksum_digit(payload)


def rand_str(rng: random.Random, n: int, alphabet: str = string.ascii_letters + string.digits) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


@dataclass
class Entity:
    id: str
    category: str  # DIRECT | QUASI | SECRET | ORG | HARD_NEGATIVE
    subtype: str
    value: str
    forms: list[str]
    critical: bool
    owner: str | None = None  # person/org id this entity belongs to (relationship)
    meta: dict[str, Any] = field(default_factory=dict)

    def to_json(self) -> dict[str, Any]:
        return {
            "id": self.id, "category": self.category, "subtype": self.subtype, "value": self.value,
            "forms": self.forms, "critical": self.critical, "owner": self.owner, "meta": self.meta,
        }


class Registry:
    """Collects ground-truth entities as templates consume them."""

    def __init__(self) -> None:
        self.entities: dict[str, Entity] = {}
        self._counter = 0
        self.relations: list[dict[str, str]] = []

    def add(self, category: str, subtype: str, value: str, forms: list[str] | None = None,
            owner: str | None = None, **meta: Any) -> Entity:
        self._counter += 1
        forms = [f for f in dict.fromkeys(forms or [value]) if len(f) >= 4]
        ent = Entity(
            id=f"E{self._counter:05d}", category=category, subtype=subtype, value=value, forms=forms,
            critical=category in CRITICAL_CATEGORIES, owner=owner, meta=dict(meta),
        )
        self.entities[ent.id] = ent
        return ent

    def relate(self, a: str, rel: str, b: str) -> None:
        self.relations.append({"from": a, "rel": rel, "to": b})

    def add_form(self, ent: Entity, form: str) -> str:
        if len(form) >= 4 and form not in ent.forms:
            ent.forms.append(form)
        return form


@dataclass
class Person:
    pid: str
    first: str
    last: str
    email: str
    username: str
    phone_national: str
    phone_e164: str
    line1: str
    city: str
    postcode: str
    region: str
    dob: date
    occupation: str
    gender: str
    customer_id: str
    iban: str
    card: str
    employer: str | None = None
    ents: dict[str, Entity] = field(default_factory=dict)

    @property
    def full(self) -> str:
        return f"{self.first} {self.last}"

    @property
    def full_ascii(self) -> str:
        return ascii_fold(self.full)

    def age(self, on: date = date(2026, 11, 1)) -> int:
        return on.year - self.dob.year - ((on.month, on.day) < (self.dob.month, self.dob.day))


@dataclass
class Org:
    oid: str
    name: str
    short: str
    domain: str
    ent: Entity | None = None
    domain_ent: Entity | None = None


ORG_WORDS_A = ["Brindlewood", "Harrowgate", "Copperfen", "Ashcombe", "Wexmoor", "Quillstone", "Marrowby",
               "Thistledown", "Larkspur", "Ravensworth", "Fennimore", "Oakhollow", "Saltmarsh", "Duncairn"]
ORG_WORDS_B = ["Freight", "Dental Group", "Holdings", "Logistics", "Pharmacy", "Joinery", "Veterinary Partners",
               "Engineering", "Wholesale", "Architects", "Distilling", "Lettings"]
STREET_TYPES = ["Road", "Lane", "Street", "Avenue", "Crescent", "Terrace", "Close", "Gardens"]
STREET_NAMES = ["Wyvern", "Marlowe", "Cinderhill", "Bramblegate", "Foxholme", "Pennine View", "Larchfield",
                "Kingsmead", "Ottercliffe", "Hawthorn", "Sedgemoor", "Gorsefield"]


class World:
    """A seeded synthetic world: persons, organizations, internal infrastructure, secrets."""

    def __init__(self, seed: int, registry: Registry, tag: str) -> None:
        self.rng = random.Random(seed)
        self.reg = registry
        self.tag = tag  # e.g. "dev" / "test" — namespaced IDs and entity pools
        self.fakers = [Faker(loc) for loc in ORIGINAL_LOCALES]
        for i, f in enumerate(self.fakers):
            f.seed_instance(seed * 100 + i)
        self._used_names: set[str] = set()
        self._used_users: set[str] = set()
        self._phone_pool = [(k, n) for k in range(3) for n in range(1000)]
        self.rng.shuffle(self._phone_pool)

    # ---------- persons ----------
    def _name(self) -> tuple[str, str]:
        while True:
            f = self.rng.choice(self.fakers)
            first, last = f.first_name(), f.last_name()
            if " " in last or "-" in last or len(last) < 4:
                continue
            key = (first + last).lower()
            if key not in self._used_names:
                self._used_names.add(key)
                return first, last

    def _phone(self) -> tuple[str, str]:
        kind, n = self._phone_pool.pop()
        if kind == 0:
            return f"07700 900{n:03d}", f"+447700900{n:03d}"
        if kind == 1:
            return f"020 7946 0{n:03d}", f"+442079460{n:03d}"
        return f"0113 496 0{n:03d}", f"+441134960{n:03d}"

    def person(self, role: str, register: bool = True, employer: Org | None = None,
               domain: str | None = None) -> Person:
        first, last = self._name()
        fa, la = ascii_fold(first).lower(), ascii_fold(last).lower()
        style = self.rng.choice(["dot", "initial", "under", "plain"])
        local = {"dot": f"{fa}.{la}", "initial": f"{fa[0]}{la}", "under": f"{fa}_{la}", "plain": f"{la}{fa[0]}"}[style]
        dom = domain or (employer.domain if employer else self.rng.choice(self.personal_domains))
        email = f"{local}@{dom}"
        username = f"{fa[0]}{la}"
        while username in self._used_users:
            username += str(self.rng.randint(1, 9))
        self._used_users.add(username)
        phone_national, phone_e164 = self._phone()
        region = self.rng.choice(list(REGIONS))
        district = self.rng.choice(REGIONS[region])
        postcode = f"{district} {self.rng.randint(1, 9)}{self.rng.choice('ABDEFGHJLNPQRSTUWXYZ')}{self.rng.choice('ABDEFGHJLNPQRSTUWXYZ')}"
        line1 = f"{self.rng.randint(2, 198)} {self.rng.choice(STREET_NAMES)} {self.rng.choice(STREET_TYPES)}"
        city = {"Yorkshire": "Leeds", "North West": "Manchester", "London": "London",
                "South West": "Bristol", "Scotland": "Edinburgh"}[region]
        dob = date(1950, 1, 1) + timedelta(days=self.rng.randint(0, 365 * 52))
        p = Person(
            pid=f"{self.tag}-P{len(self._used_users):04d}", first=first, last=last, email=email, username=username,
            phone_national=phone_national, phone_e164=phone_e164, line1=line1, city=city, postcode=postcode,
            region=region, dob=dob, occupation=self.rng.choice(OCCUPATIONS), gender=self.rng.choice("FM"),
            customer_id=f"KM-C{self.rng.randint(100000, 999999)}", iban=make_iban(self.rng), card=make_card(self.rng),
            employer=employer.oid if employer else None,
        )
        if register:
            self.register_person(p, role)
        return p

    def register_person(self, p: Person, role: str) -> None:
        r = self.reg
        name_forms = [p.full, p.full_ascii, f"{p.last}, {p.first}", f"{p.first[0]}. {p.last}", p.username]
        if len(p.last) >= 6:
            name_forms.append(p.last)
            if p.full_ascii != p.full:
                name_forms.append(ascii_fold(p.last))
        p.ents["name"] = r.add("DIRECT", "PERSON_NAME", p.full, name_forms, owner=p.pid, role=role)
        local = p.email.split("@")[0]
        p.ents["email"] = r.add("DIRECT", "EMAIL", p.email, [p.email] + ([local] if len(local) >= 7 else []),
                                owner=p.pid, role=role)
        digits = p.phone_e164.replace("+44", "0")
        p.ents["phone"] = r.add("DIRECT", "PHONE", p.phone_national, [p.phone_national, p.phone_e164, digits],
                                owner=p.pid, role=role)
        p.ents["address"] = r.add("DIRECT", "STREET_ADDRESS", p.line1, [p.line1], owner=p.pid, role=role)
        p.ents["customer_id"] = r.add("DIRECT", "CUSTOMER_ID", p.customer_id, owner=p.pid, role=role)
        p.ents["iban"] = r.add("DIRECT", "IBAN", p.iban, [p.iban, " ".join(p.iban[i:i + 4] for i in range(0, len(p.iban), 4))],
                               owner=p.pid, role=role)
        p.ents["card"] = r.add("DIRECT", "PAYMENT_CARD", p.card,
                               [p.card, " ".join(p.card[i:i + 4] for i in range(0, 16, 4)),
                                "-".join(p.card[i:i + 4] for i in range(0, 16, 4))], owner=p.pid, role=role)
        p.ents["dob"] = r.add("QUASI", "DATE_OF_BIRTH", p.dob.isoformat(),
                              [p.dob.isoformat(), p.dob.strftime("%d/%m/%Y")], owner=p.pid, role=role)
        p.ents["postcode"] = r.add("QUASI", "POSTCODE", p.postcode, [p.postcode, p.postcode.replace(" ", "")],
                                   owner=p.pid, role=role)
        for k, e in p.ents.items():
            if k != "name":
                r.relate(e.id, "belongs_to", p.ents["name"].id)

    # ---------- organizations ----------
    def make_orgs(self, n: int) -> list[Org]:
        a = self.rng.sample(ORG_WORDS_A, n)
        orgs = []
        for i, w in enumerate(a):
            b = self.rng.choice(ORG_WORDS_B)
            name = f"{w} {b}"
            slug = w.lower() + "-" + b.split()[0].lower()
            dom = slug + self.rng.choice([".co.uk", ".com", ".io"])
            o = Org(oid=f"{self.tag}-O{i}", name=name, short=w, domain=dom)
            o.ent = self.reg.add("ORG", "CUSTOMER_ORG", name, [name, name + " Ltd", w.upper() + "_ACCOUNT"], owner=o.oid)
            o.domain_ent = self.reg.add("ORG", "ORG_DOMAIN", dom, [dom], owner=o.oid)
            orgs.append(o)
        return orgs

    def setup(self) -> None:
        self.personal_domains = [
            f"{w}mail.co.uk" for w in self.rng.sample(["fenwick", "lumen", "brook", "corvid", "tallow", "quay"], 3)
        ]
        self.company = self.rng.choice(["Kestrelmart", "Wrenfield Goods", "Marlin & Pike"])
        self.company_slug = self.company.split()[0].lower().replace("&", "")
        self.corp_domain = f"{self.company_slug}.com"
        self.internal_domain = f"{self.company_slug}.internal"
        self.project_prefix = self.company_slug[:3].upper()
        reg = self.reg
        self.company_ent = reg.add("ORG", "VENDOR_ORG", self.company, [self.company])
        self.corp_domain_ent = reg.add("ORG", "ORG_DOMAIN", self.corp_domain, [self.corp_domain])
        self.internal_domain_ent = reg.add("ORG", "INTERNAL_DOMAIN", self.internal_domain, [self.internal_domain])

    # ---------- internal infrastructure ----------
    def internal_host(self, role: str) -> str:
        h = f"{role}-{self.rng.choice(['prod', 'stg', 'eu1'])}-{self.rng.randint(1, 9):02d}.{self.internal_domain}"
        self.reg.add("ORG", "INTERNAL_HOST", h, [h])
        return h

    def internal_url(self, kind: str) -> str:
        code = self.project_prefix
        if kind == "jira":
            u = f"https://jira.{self.corp_domain}/browse/{code}-{self.rng.randint(100, 4999)}"
        elif kind == "grafana":
            u = f"https://grafana.{self.internal_domain}/d/{rand_str(self.rng, 8).lower()}/checkout-latency"
        elif kind == "wiki":
            u = f"https://wiki.{self.corp_domain}/spaces/OPS/pages/{self.rng.randint(10000, 99999)}"
        else:
            u = f"https://{kind}.{self.internal_domain}/api/v2"
        self.reg.add("ORG", "INTERNAL_URL", u, [u])
        return u

    def project_code(self) -> str:
        name = self.rng.choice(["ORION", "BASILISK", "TAMARIND", "HALCYON", "OSPREY", "ZEPHYRINE"])
        code = f"PRJ-{name}-{self.rng.randint(2, 9)}"
        self.reg.add("ORG", "PROJECT_CODE", code, [code, f"Project {name.title()}"])
        return code

    # ---------- secrets ----------
    def secret(self, kind: str, register: bool = True) -> str:
        rng = self.rng
        if kind == "aws_key_id":
            v = "AKIA" + rand_str(rng, 16, string.ascii_uppercase + "234567")
        elif kind == "aws_secret":
            v = rand_str(rng, 40, string.ascii_letters + string.digits + "/+")
        elif kind == "stripe_live":
            v = "sk_live_" + rand_str(rng, 32)
        elif kind == "github_pat":
            v = "ghp_" + rand_str(rng, 36)
        elif kind == "slack_bot":
            v = f"xoxb-{rng.randint(10**11, 10**12 - 1)}-{rng.randint(10**11, 10**12 - 1)}-{rand_str(rng, 24)}"
        elif kind == "slack_webhook":
            v = (f"https://hooks.slack.com/services/T{rand_str(rng, 8, string.ascii_uppercase + string.digits)}/"
                 f"B{rand_str(rng, 10, string.ascii_uppercase + string.digits)}/{rand_str(rng, 24)}")
        elif kind == "sendgrid":
            v = f"SG.{rand_str(rng, 22, string.ascii_letters + string.digits + '-_')}.{rand_str(rng, 43, string.ascii_letters + string.digits + '-_')}"
        elif kind == "jwt":
            hdr = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).decode().rstrip("=")
            body = base64.urlsafe_b64encode(json.dumps({"sub": f"svc-{rand_str(rng, 6).lower()}", "iat": rng.randint(1_600_000_000, 1_800_000_000)}).encode()).decode().rstrip("=")
            v = f"{hdr}.{body}.{rand_str(rng, 43, string.ascii_letters + string.digits + '-_')}"
        elif kind == "password":
            words = ["Harbour", "Falcon", "Quartz", "Meadow", "Cobalt", "Juniper", "Summit", "Ember"]
            v = f"{rng.choice(words)}{rng.choice('!#$%*')}{rng.randint(1000, 9999)}{rng.choice(words).lower()}"
        elif kind == "django_secret":
            v = rand_str(rng, 50, string.ascii_lowercase + string.digits + "!@#%^&*(-_=+)")
        elif kind == "generic_token":  # no recognizable prefix: only context can find it
            v = rand_str(rng, 32, "0123456789abcdef")
        elif kind == "private_key":
            body = "\n".join(rand_str(rng, 64, string.ascii_letters + string.digits + "+/") for _ in range(6))
            v = f"-----BEGIN RSA PRIVATE KEY-----\n{body}\n-----END RSA PRIVATE KEY-----"
        else:
            raise ValueError(kind)
        if register:
            forms = [v]
            if kind == "private_key":
                forms = [line for line in v.splitlines() if "-----" not in line]
            self.reg.add("SECRET", kind.upper(), v, forms)
        return v

    def db_url(self, user: str, host: str, db: str = "oscar") -> tuple[str, str]:
        pw = self.secret("password", register=False)
        url = f"postgres://{user}:{pw}@{host}:5432/{db}"
        self.reg.add("SECRET", "DB_URL_PASSWORD", pw, [pw], url=url)
        return url, pw


def stable_hash(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()
