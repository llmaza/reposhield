"""Run the full upstream test suite of sanitized variants on the remote CPU host (RunPod pod) in parallel.

    python scripts/remote_tests.py --split dev --variants B3__pseudo__rewrite,B1__redact__rewrite
Only synthetic benchmark repositories are transferred. Results: results/upstream_tests/<split>/<variant>.json
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HOST = "rspod"
REMOTE = "/dev/shm/rs/variants"
VENV = "/root/rs-venv/bin/python"


def run_local(local: Path, py: str, workers: int = 8) -> dict:
    """Same protocol as run_remote, executed on this machine (sharded serial pytest + serial confirmation)."""
    import shutil
    import tempfile
    tmp = Path(tempfile.mkdtemp(prefix="rs_up_"))
    shutil.copytree(local, tmp / "repo", ignore=shutil.ignore_patterns(".git", "__pycache__"))
    out = subprocess.run(["bash", str(ROOT / "scripts/sharded_pytest.sh"), str(tmp / "repo"), py, str(workers)],
                         capture_output=True, text=True).stdout
    failed = sorted(set(re.findall(r"^(?:FAILED|ERROR) (\S+)", out, re.M)))
    summ = next((ln for ln in out.splitlines() if ln.startswith("SUMMARY")), "")
    nums = {k: int(v) for v, k in re.findall(r"(\d+) (passed|failed|errors|skipped)", summ)}
    confirmed = []
    if failed:
        env = {"PYTHONPATH": "src:.", "DATABASE_ENGINE": "django.db.backends.sqlite3", "DATABASE_NAME": ":memory:",
               "PATH": "/usr/bin:/bin"}
        out2 = subprocess.run([py, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--timeout", "180", "-rfE",
                               *[t.split(" ")[0] for t in failed[:200]]], cwd=tmp / "repo", env=env,
                              capture_output=True, text=True).stdout
        confirmed = sorted(set(re.findall(r"^(?:FAILED|ERROR) (\S+)", out2, re.M)))
    shutil.rmtree(tmp, ignore_errors=True)
    return {"summary": summ, "passed": nums.get("passed", 0),
            "failed": nums.get("failed", 0) + nums.get("errors", 0),
            "failed_tests": failed, "confirmed_failures": confirmed, "host": "local"}


def run_remote(local: Path, name: str, workers: int = 24, pod_path: str | None = None) -> dict:
    if pod_path:  # variant already lives on the pod: copy it into the scratch area there
        subprocess.run(["ssh", HOST, f"rm -rf {REMOTE}/{name} && mkdir -p {REMOTE} && cp -r {pod_path} {REMOTE}/{name} "
                        f"&& rm -rf {REMOTE}/{name}/.git"], check=True)
    else:
        subprocess.run(["rsync", "-a", "--delete", "--exclude", ".git", "--exclude", "__pycache__",
                        f"{local}/", f"{HOST}:{REMOTE}/{name}/"], check=True)
    cmd = f"bash /dev/shm/rs/proj/scripts/sharded_pytest.sh {REMOTE}/{name} {VENV} {workers}"
    out = subprocess.run(["ssh", HOST, cmd], capture_output=True, text=True).stdout
    failed = sorted(set(re.findall(r"^(?:FAILED|ERROR) (\S+)", out, re.M)))
    summ = next((ln for ln in out.splitlines() if ln.startswith("SUMMARY")), "")
    nums = {k: int(v) for v, k in re.findall(r"(\d+) (passed|failed|errors|skipped)", summ)}
    confirmed = []
    if failed:  # serial rerun: only failures that reproduce count (parallel suite is flaky under contention)
        ids = " ".join(f"'{t.split(' ')[0]}'" for t in failed[:200])
        cmd2 = (f"cd {REMOTE}/{name} && PYTHONPATH=src:. DATABASE_ENGINE=django.db.backends.sqlite3 "
                f"DATABASE_NAME=:memory: timeout 1200 {VENV} -m pytest -q -p no:cacheprovider --timeout 180 -rfE "
                f"{ids} 2>&1 | tail -300")
        out2 = subprocess.run(["ssh", HOST, cmd2], capture_output=True, text=True).stdout
        confirmed = sorted(set(re.findall(r"^(?:FAILED|ERROR) (\S+)", out2, re.M)))
    subprocess.run(["ssh", HOST, f"rm -rf {REMOTE}/{name}"], capture_output=True)
    return {"summary": summ, "passed": nums.get("passed", 0),
            "failed": nums.get("failed", 0) + nums.get("errors", 0),
            "failed_tests": failed, "confirmed_failures": confirmed}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="dev")
    ap.add_argument("--variants", required=True)
    ap.add_argument("--base", default="out", help="out (matrix outputs) or build (unsanitized)")
    ap.add_argument("--on-pod", action="store_true", help="variant directories already exist on the pod")
    ap.add_argument("--local", metavar="PYTHON", help="run on this machine with the given Oscar-test interpreter")
    ap.add_argument("--tag", default="", help="suffix for the result file name")
    a = ap.parse_args()
    baseline = set((ROOT / "results/b0/baseline_failures_pod.txt").read_text().replace("FAILED ", "").split())
    # union with the Mac B0 run: pre-existing SQLite/treebeard failures differ slightly between hosts
    baseline |= {ln.split()[1] for ln in (ROOT / "results/b0/oscar_original_tests.txt").read_text().splitlines()
                 if ln.startswith("FAILED ")}
    dest = ROOT / "results" / "upstream_tests" / a.split
    dest.mkdir(parents=True, exist_ok=True)
    for v in a.variants.split(","):
        local = ROOT / "benchmarks" / a.base / a.split / v if a.base == "out" else ROOT / "benchmarks/build" / a.split / "repo"
        pod = f"/dev/shm/rs/proj/benchmarks/{a.base}/{a.split}/{v}" if a.on_pod else None
        r = run_local(local, a.local) if a.local else run_remote(local, f"{a.split}_{v}", pod_path=pod)
        if not r["summary"]:
            r["note"] = "no pytest summary: suite failed to run (counted as total failure)"
        upstream_failed = [t for t in r["confirmed_failures"] if "storefront_ext" not in t]
        r["new_upstream_failures"] = sorted(set(upstream_failed) - baseline)
        r["company_failures"] = [t for t in r["confirmed_failures"] if "storefront_ext" in t]
        (dest / f"{v}{a.tag}.json").write_text(json.dumps(r, indent=1))
        print(f"{v:<40} {r['summary'][:90]}  confirmed={len(r['confirmed_failures'])} new_upstream={len(r['new_upstream_failures'])}", flush=True)
