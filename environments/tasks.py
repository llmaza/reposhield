"""Executable coding-agent tasks over the company layer, with original and sanitized variants.

Each task = (bug patch applied to the repo, natural-language task description, hidden fail-to-pass tests,
pass-to-pass tests, a reference fix and a plausible-but-wrong fix). Patches touch only code lines that contain
no entity values, so they apply identically to every variant. Descriptions and hidden tests DO contain entity
values (as real issue reports do); they are sanitized together with the repository in one pipeline run so
that the mapping is shared.

Reward = (passing fail-to-pass tests / total) if all pass-to-pass tests still pass, else 0.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

OSCAR_PY = os.environ.get("REPOSHIELD_OSCAR_PY", str(ROOT / ".venv-oscar" / "bin" / "python"))
HIDDEN_DIR = "tests/integration/storefront_ext/hidden"
P2P_EXCLUDE = {"test_stored_address_hashes_are_current"}  # pre-registered derived-value failure


@dataclass
class Task:
    id: str
    file: str
    good: str      # code in the correct repository
    bug: str       # code in the task's initial state
    wrong: str     # plausible but incorrect fix
    prompt: str    # may contain {placeholders} filled from fixture data
    hidden: str    # hidden test module (may contain placeholders)


TASKS = [
    Task(
        id="vip-tier-case",
        file="storefront_ext/crm.py",
        good='    domain = email.rsplit("@", 1)[-1].lower()\n',
        bug='    domain = email.rsplit("@", 1)[-1]\n',
        wrong='    domain = email.rsplit("@", 1)[-1].strip()\n',
        prompt=("Support ticket: {c0full} ({c0email_upper}) is being charged standard prices although "
                "{c0org} is on the gold programme. Emails typed in capitals by the CRM import are not matched. "
                "Fix `vip_tier` in storefront_ext/crm.py so tier matching is case-insensitive."),
        hidden='''from storefront_ext import crm


def test_gold_uppercase_email():
    assert crm.vip_tier("{c0email_upper}") == "gold"


def test_gold_mixed_case_domain():
    assert crm.vip_tier("{c0email_mixed}") == "gold"
''',
    ),
    Task(
        id="db-password-unquote",
        file="storefront_ext/dbconfig.py",
        good='        "PASSWORD": unquote(parsed.password or ""),\n',
        bug='        "PASSWORD": parsed.password or "",\n',
        wrong='        "PASSWORD": (parsed.password or "").replace("%21", "!"),\n',
        prompt=("Deploys to {db_host} fail with 'password authentication failed for user sf_app'. "
                "The password in DATABASE_URL is percent-encoded and get_database_config passes it through "
                "unchanged. Make get_database_config return the decoded password."),
        hidden='''from storefront_ext.dbconfig import get_database_config


def test_password_is_decoded():
    assert get_database_config()["PASSWORD"] == "{db_pw}"


def test_host_unchanged():
    assert get_database_config()["HOST"] == "{db_host}"
''',
    ),
    Task(
        id="region-from-postcode",
        file="storefront_ext/crm.py",
        good='    ids = [a.user_id for a in UserAddress.objects.all() if region_for_postcode(a.postcode) == region]\n',
        bug='    ids = [a.user_id for a in UserAddress.objects.all() if region_for_postcode(a.line4) == region]\n',
        wrong='    ids = [a.user_id for a in UserAddress.objects.all() if region_for_postcode(a.postcode) != "Unknown"]\n',
        prompt=("The regional mailing for {region} went out empty. `customers_in_region` should select customers "
                "by the postcode on their address (e.g. {c1user} lives at {c1postcode}). Fix it."),
        hidden='''from pathlib import Path

import pytest
from django.core.management import call_command

from storefront_ext import crm

FIXTURE = Path(__file__).resolve().parents[4] / "storefront_ext" / "fixtures" / "customers.json"


@pytest.fixture
def customers(db):
    call_command("loaddata", str(FIXTURE), verbosity=0)


def test_region_membership(customers):
    assert {{u.username for u in crm.customers_in_region("{region}")}} == {region_users}


def test_specific_customer_in_region(customers):
    assert "{c1user}" in {{u.username for u in crm.customers_in_region("{c1region}")}}
''',
    ),
    Task(
        id="profile-by-email",
        file="storefront_ext/payments.py",
        good='''def find_profile_by_email(email, path=PROFILES):
    wanted = email.strip().lower()
    for p in load_billing_profiles(path).values():
        if p["billing_contact"]["email"].lower() == wanted:
            return p
    return None
''',
        bug='''def find_profile_by_email(email, path=PROFILES):
    raise NotImplementedError
''',
        wrong='''def find_profile_by_email(email, path=PROFILES):
    for p in load_billing_profiles(path).values():
        if p["billing_contact"]["email"] == email:
            return p
    return None
''',
        prompt=("Finance needs to look up billing profiles from inbound emails, e.g. a remittance from "
                "{c2email_upper} should resolve to {c2full}'s profile ({c2cid}). Implement "
                "`find_profile_by_email` in storefront_ext/payments.py (case-insensitive, surrounding whitespace "
                "ignored, None if unknown)."),
        hidden='''from storefront_ext import payments


def test_lookup_case_insensitive():
    assert payments.find_profile_by_email(" {c2email_upper} ")["holder"] == "{c2full}"


def test_lookup_returns_customer_id():
    assert payments.find_profile_by_email("{c2email}")["customer_id"] == "{c2cid}"


def test_unknown_email():
    assert payments.find_profile_by_email("nobody@example.com") is None
''',
    ),
]


def fill_values(repo: Path) -> dict:
    """Read the values a task author would copy from the repo (fixture + config)."""
    sys.path.insert(0, str(repo))
    fixture = json.loads((repo / "storefront_ext/fixtures/customers.json").read_text())
    users = {o["pk"]: o["fields"] for o in fixture if o["model"] == "myauth.user"}
    addrs = {o["fields"]["user"]: o["fields"] for o in fixture if o["model"] == "address.useraddress"}
    profiles = json.loads((repo / "storefront_ext/data/billing_profiles.json").read_text())["profiles"]
    cfg = (repo / "storefront_ext/config.py").read_text()
    db_url = re.search(r'"(postgres://[^"]+)"', cfg).group(1)
    from urllib.parse import unquote, urlparse
    pu = urlparse(db_url)
    gold = re.findall(r'GOLD_DOMAINS = \[\s*"([^"]+)"', cfg)[0]
    uids = sorted(users)
    c0 = next(users[u] for u in uids if users[u]["email"].endswith("@" + gold))
    c1 = users[uids[1]]
    c2p = profiles[2]

    def region_for(pc: str) -> str:
        crm_src = (repo / "storefront_ext/crm.py").read_text()
        table = dict(re.findall(r'"([A-Z]+)": "([A-Za-z ]+)"', crm_src.split("POSTCODE_AREA_TO_REGION")[1].split("}")[0]))
        area = re.match(r"[A-Z]+", pc.replace(" ", "").upper()[:-3]).group(0)
        return table.get(area, "Unknown")

    regions: dict[str, set[str]] = {}
    for uid, a in addrs.items():
        regions.setdefault(region_for(a["postcode"]), set()).add(users[uid]["username"])
    region = max(regions, key=lambda r: len(regions[r]))
    local, dom = c0["email"].split("@")
    return {
        "c0full": f'{c0["first_name"]} {c0["last_name"]}', "c0email_upper": c0["email"].upper(),
        "c0email_mixed": local + "@" + dom.title(), "c0org": gold,
        "db_pw": unquote(pu.password), "db_host": pu.hostname,
        "region": region, "region_users": repr(sorted(regions[region])).replace("[", "{").replace("]", "}"),
        "c1user": c1["username"], "c1postcode": addrs[uids[1]]["postcode"], "c1region": region_for(addrs[uids[1]]["postcode"]),
        "c2email": c2p["billing_contact"]["email"], "c2email_upper": c2p["billing_contact"]["email"].upper(),
        "c2full": c2p["holder"], "c2cid": c2p["customer_id"],
    }


def write_task_bundle(repo: Path, out: Path) -> None:
    """Copy repo and add every task's description and hidden tests (filled with real values) into it."""
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(repo, out, ignore=shutil.ignore_patterns("__pycache__"))
    vals = fill_values(repo)
    hd = out / HIDDEN_DIR
    hd.mkdir(parents=True, exist_ok=True)
    (hd / "__init__.py").write_text("")
    td = out / "TASKS"
    td.mkdir(exist_ok=True)
    for t in TASKS:
        (hd / f"test_{t.id.replace('-', '_')}.py").write_text(t.hidden.format(**vals))
        (td / f"{t.id}.md").write_text(f"# {t.id}\n\n{t.prompt.format(**vals)}\n")
    subprocess.run(["git", "-C", str(out), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(out), "-c", "user.name=bench", "-c", "user.email=bench@reposhield.invalid",
                    "commit", "-q", "-m", "Add task specs"], check=True, capture_output=True)


def apply_patch(repo: Path, t: Task, which: str) -> bool:
    p = repo / t.file
    src = p.read_text()
    if which == "bug" and t.good not in src and t.bug not in src and t.good.startswith("def "):
        p.write_text(src.rstrip("\n") + "\n\n\n" + t.bug)  # new-feature task: initial state is a stub
        return True
    old, new = {"bug": (t.good, t.bug), "ref": (t.bug, t.good), "wrong": (t.bug, t.wrong)}[which]
    if old not in src:
        return False
    p.write_text(src.replace(old, new, 1))
    return True


def run_tests(repo: Path, tests: list[str]) -> tuple[set[str], set[str]]:
    env = dict(os.environ, PYTHONPATH=f"{repo / 'src'}:{repo}", DATABASE_ENGINE="django.db.backends.sqlite3",
               DATABASE_NAME=":memory:", PYTHONDONTWRITEBYTECODE="1")
    p = subprocess.run([OSCAR_PY, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-rA", "--timeout", "120", *tests],
                       cwd=repo, env=env, capture_output=True, text=True, timeout=900)
    passed = set(re.findall(r"^PASSED (\S+)", p.stdout, re.M))
    failed = set(re.findall(r"^(?:FAILED|ERROR) (\S+)", p.stdout, re.M))
    return passed, failed


def reward(repo: Path, t: Task) -> float:
    hidden = f"{HIDDEN_DIR}/test_{t.id.replace('-', '_')}.py"
    p2p_files = sorted(str(x.relative_to(repo)) for x in (repo / "tests/integration/storefront_ext").glob("test_*.py"))
    passed, failed = run_tests(repo, [hidden, *p2p_files])
    f2p = [x for x in passed | failed if x.startswith(hidden)]
    p2p_failed = [x for x in failed if not x.startswith(hidden) and x.split("::")[-1] not in P2P_EXCLUDE]
    if not f2p or p2p_failed:
        return 0.0
    return sum(1 for x in f2p if x in passed) / len(f2p)


def evaluate_variant(variant_repo: Path, work: Path) -> dict:
    """For each task: reward of (no change, wrong fix, reference fix) starting from the bugged state."""
    res = {}
    for t in TASKS:
        row = {}
        for sol in ("nochange", "wrong", "ref"):
            w = work / f"{t.id}__{sol}"
            if w.exists():
                shutil.rmtree(w)
            shutil.copytree(variant_repo, w, ignore=shutil.ignore_patterns(".git", "__pycache__"))
            ok = apply_patch(w, t, "bug")
            if ok and sol != "nochange":
                ok = apply_patch(w, t, sol)
            row[sol] = reward(w, t) if ok else None
            shutil.rmtree(w)
        row["valid"] = row["ref"] == 1.0 and (row["wrong"] or 0) < 1.0 and (row["nochange"] or 0) < 1.0
        res[t.id] = row
    return res
