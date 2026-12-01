"""Create a tiny synthetic 'sensitive' repository with git history (all values fictional)."""
import json
import os
import subprocess
import sys
from pathlib import Path

out = Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
SECRET = "sk_live_" + "Qm7tR2vX9pL4wK8nB3cF6hJ1"
files = {
    "shop/config.py": (
        '"""Billing config. Owner: Marta Wiśniewska <marta.wisniewska@copperfen-dental.com>"""\n'
        f'PAYMENT_KEY = "{SECRET}"\n'
        'GOLD_DOMAINS = ["copperfen-dental.com"]\n'
        'DATABASE_URL = "postgres://shop:Ember%2A2941falcon@pg-prod-02.kestrelmart.internal:5432/shop"\n'),
    "shop/customers.json": json.dumps([
        {"customer_id": "KM-C481516", "name": "Jürgen Weißmann", "email": "j.weissmann@copperfen-dental.com",
         "phone": "+44 7700 900417", "iban": "GB82WEST12345698765432", "card": "4539 1488 0343 6467"}], indent=1) + "\n",
    "shop/tiers.py": (
        "import json\nfrom pathlib import Path\nfrom urllib.parse import unquote, urlparse\nfrom . import config\n\n"
        "def tier(email):\n    return 'gold' if email.split('@')[1].lower() in config.GOLD_DOMAINS else 'standard'\n\n"
        "def customers():\n    return json.loads((Path(__file__).parent / 'customers.json').read_text())\n\n"
        "def db_password():\n    return unquote(urlparse(config.DATABASE_URL).password)\n"),
    "shop/__init__.py": "",
    "tests/test_shop.py": (
        "from shop import tiers, config\n\n"
        "def test_gold_customer():\n    assert tiers.tier('J.WEISSMANN@copperfen-dental.com') == 'gold'\n\n"
        "def test_lookup_by_name():\n    c = [c for c in tiers.customers() if c['name'] == 'Jürgen Weißmann'][0]\n"
        "    assert c['customer_id'] == 'KM-C481516'\n\n"
        "def test_key_format():\n    assert config.PAYMENT_KEY.startswith('sk_live_') and len(config.PAYMENT_KEY) == 32\n\n"
        "def test_db_password_decodes():\n    assert tiers.db_password() == 'Ember*2941falcon'\n"),
}
for p, t in files.items():
    (out / p).parent.mkdir(parents=True, exist_ok=True)
    (out / p).write_text(t, encoding="utf-8")
env = dict(os.environ, GIT_AUTHOR_NAME="Marta Wiśniewska", GIT_AUTHOR_EMAIL="marta.wisniewska@copperfen-dental.com",
           GIT_COMMITTER_NAME="Marta Wiśniewska", GIT_COMMITTER_EMAIL="marta.wisniewska@copperfen-dental.com",
           GIT_CONFIG_GLOBAL="/dev/null")
run = lambda *a: subprocess.run(["git", "-C", str(out), *a], check=True, env=env, capture_output=True)  # noqa: E731
run("init", "-q", "-b", "main")
(out / "staging.env").write_text("AWS_ACCESS_KEY_ID=AKIAQ7XKZ2M4PL9TRW3N\n")
run("add", "-A"); run("commit", "-q", "-m", "Initial import incl. staging creds")
(out / "staging.env").unlink()
run("add", "-A"); run("commit", "-q", "-m", "Remove staging creds (still in history!)")
json.dump({"must_not_survive": [SECRET, "Wiśniewska", "wisniewska", "Weißmann", "weissmann", "copperfen",
                                "kestrelmart", "Ember%2A2941falcon", "Ember*2941falcon", "900417",
                                "GB82WEST12345698765432", "4539 1488 0343 6467", "KM-C481516", "AKIAQ7XKZ2M4PL9TRW3N"]},
          open(out.parent / "demo_truth.json", "w"), indent=1)
print(f"demo repo at {out}")
