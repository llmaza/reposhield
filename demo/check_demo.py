"""Independent check of a sanitized demo repo: leak scan over tree + all git objects, then its tests."""
import json
import subprocess
import sys
from pathlib import Path

out = Path(sys.argv[1])
truth = json.load(open(out.parent / "demo_truth.json"))["must_not_survive"]
texts = [p.read_text(errors="replace") for p in out.rglob("*") if p.is_file() and ".git" not in p.parts]
if (out / ".git").exists():
    texts.append(subprocess.run(["git", "-C", str(out), "log", "--all", "-p", "--format=%an %ae %B"],
                                capture_output=True, text=True).stdout)
blob = "\n".join(texts).lower()
leaks = [t for t in truth if t.lower() in blob]
r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests"], cwd=out,
                   capture_output=True, text=True)
print(f"{out.name:<12} leaked {len(leaks)}/{len(truth)} sensitive values {leaks if leaks else ''}| tests: {r.stdout.strip().splitlines()[-1]}")
