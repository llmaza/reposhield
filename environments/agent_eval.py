"""Matched coding-agent evaluation: same model, prompt template, sampling seed and budget on original vs
sanitized variants of each task. Single-turn, single-file agent (task description + target file -> full file).

    python environments/agent_eval.py prompts --split dev      # writes results/agent/<split>_prompts.jsonl
    (run llm_runner.py generate on the GPU host)
    python environments/agent_eval.py score --split dev        # applies completions, runs executable rewards
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "environments"))
from tasks import TASKS, apply_patch, reward  # noqa: E402

VARIANTS = ["original", "B3-LLM__pseudo", "B3-LLM__redact", "B3-LLM__context_k2"]
TEMPLATE = ("You are a software engineer working in a Django e-commerce repository.\n\n## Task\n{task}\n\n"
            "## File `{path}`\n```python\n{code}\n```\n\nReturn the complete updated content of `{path}` in a "
            "single ```python code block. Change only what the task requires.")


def variant_dir(split: str, v: str) -> Path:
    base = ROOT / "environments" / "build" / split
    return base / ("bundle_original" if v == "original" else v)


def prompts(split: str) -> None:
    out = ROOT / "results" / "agent"
    out.mkdir(parents=True, exist_ok=True)
    with open(out / f"{split}_prompts.jsonl", "w") as fh:
        for v in VARIANTS:
            repo = variant_dir(split, v)
            for t in TASKS:
                tmp = ROOT / "environments" / "build" / "_agent_tmp"
                if tmp.exists():
                    shutil.rmtree(tmp)
                tmp.mkdir(parents=True)
                (tmp / Path(t.file).parent).mkdir(parents=True, exist_ok=True)
                shutil.copy(repo / t.file, tmp / t.file)
                ok = apply_patch(tmp, t, "bug")
                task_md = (repo / "TASKS" / f"{t.id}.md").read_text().split("\n", 2)[-1].strip()
                code = (tmp / t.file).read_text()
                fh.write(json.dumps({"key": f"{v}|{t.id}", "bug_applied": ok,
                                     "prompt": TEMPLATE.format(task=task_md, path=t.file, code=code)}) + "\n")
                shutil.rmtree(tmp)


def score(split: str) -> None:
    comps = [json.loads(line) for line in open(ROOT / "results" / "agent" / f"{split}_completions.jsonl")]
    res: dict = {}
    work = ROOT / "environments" / "build" / "_agent_work"
    for c in comps:
        v, tid = c["key"].split("|")
        t = next(x for x in TASKS if x.id == tid)
        m = re.findall(r"```(?:python)?\n(.*?)```", c["completion"], re.S)
        r = 0.0
        if m:
            if work.exists():
                shutil.rmtree(work)
            shutil.copytree(variant_dir(split, v), work, ignore=shutil.ignore_patterns(".git", "__pycache__"))
            (work / t.file).write_text(max(m, key=len))
            r = reward(work, t)
        res.setdefault(v, {}).setdefault(tid, []).append(r)
        print(v, tid, c["sample"], r, flush=True)
    shutil.rmtree(work, ignore_errors=True)
    summary = {v: {"per_task_mean_reward": {k: sum(x) / len(x) for k, x in d.items()},
                   "mean_reward": sum(sum(x) for x in d.values()) / sum(len(x) for x in d.values()),
                   "success_rate": sum(sum(1 for y in x if y == 1.0) for x in d.values()) / sum(len(x) for x in d.values())}
               for v, d in res.items()}
    (ROOT / "results" / "agent" / f"{split}_scores.json").write_text(json.dumps({"raw": res, "summary": summary}, indent=1))
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["prompts", "score"])
    ap.add_argument("--split", default="dev")
    a = ap.parse_args()
    prompts(a.split) if a.mode == "prompts" else score(a.split)
