"""Executable utility verification of a sanitized repository.

Static: Python syntax, structured-file validity. Dynamic: company test suite (local) and the full upstream
suite (run remotely on the GPU pod's CPUs via ``scripts/remote_tests.sh``), compared to the B0 failure set.
"""

from __future__ import annotations

import ast
import csv
import io
import json
import os
import re
import subprocess
import tomllib
from pathlib import Path

import yaml

from ..bench.locate import iter_text_files

OSCAR_PY = os.environ.get("REPOSHIELD_OSCAR_PY", str(Path(__file__).resolve().parents[3] / ".venv-oscar" / "bin" / "python"))


def static_validity(out_dir: Path, only: set[str] | None = None) -> dict:
    tot: dict[str, list[int]] = {}

    def rec(kind: str, ok: bool) -> None:
        tot.setdefault(kind, [0, 0])
        tot[kind][0] += ok
        tot[kind][1] += 1

    broken = []
    for rel, text in iter_text_files(out_dir):
        if only is not None and rel not in only:
            continue
        suf = Path(rel).suffix.lower()
        try:
            if suf == ".py":
                kind = "python"
                ast.parse(text)
            elif suf in (".json", ".ipynb"):
                kind = "json"
                json.loads(text)
            elif suf in (".yaml", ".yml"):
                kind = "yaml"
                list(yaml.safe_load_all(text))
            elif suf == ".toml":
                kind = "toml"
                tomllib.loads(text)
            elif suf == ".csv":
                kind = "csv"
                rows = list(csv.reader(io.StringIO(text), delimiter=";" if text.split("\n")[0].count(";") > 1 else ","))
                assert len({len(r) for r in rows if r}) <= 1
            elif suf == ".jsonl":
                kind = "json"
                [json.loads(line) for line in text.splitlines() if line.strip()]
            else:
                continue
            rec(kind, True)
        except Exception:  # noqa: BLE001 — any parse failure counts as broken
            rec(kind, False)
            broken.append(rel)
    return {"validity": {k: v[0] / v[1] for k, v in tot.items()}, "broken_files": broken[:20],
            "n_broken": len(broken)}


def run_company_tests(out_dir: Path, test_files: list[str], timeout: int = 600) -> dict:
    env = dict(os.environ, PYTHONPATH=f"{out_dir / 'src'}:{out_dir}", DATABASE_ENGINE="django.db.backends.sqlite3",
               DATABASE_NAME=":memory:", PYTHONDONTWRITEBYTECODE="1")
    existing = [t for t in test_files if (out_dir / t).exists()]
    cmd = [OSCAR_PY, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--timeout", "120", "-rA", *existing]
    p = subprocess.run(cmd, cwd=out_dir, env=env, capture_output=True, text=True, timeout=timeout)
    passed = sorted(set(re.findall(r"^PASSED (\S+)", p.stdout, re.M)))
    failed = sorted(set(re.findall(r"^(?:FAILED|ERROR) (\S+)", p.stdout, re.M)))
    collect_err = "error" in p.stdout.splitlines()[-1].lower() if p.stdout.strip() else True
    return {"passed": len(passed), "failed": len(failed), "failed_tests": failed,
            "pass_rate": len(passed) / max(1, len(passed) + len(failed)), "collect_error": collect_err and not passed}
