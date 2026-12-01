"""Run every (variant x task x solution) through the HUD SDK locally and write results/hud/<split>.json.

    REPOSHIELD_OSCAR_PY=/path/to/oscar-test-python HUD_CLI_ANALYTICS_ENABLED=0 \
        python environments/hud_run.py --split dev --variants original,B3-LLM__pseudo,B3-LLM__redact

Uses the SDK's real rollout path: Task.run(agent, runtime=LocalRuntime(env)) -> template setup -> agent -> grade.
No HUD API key, no cloud, no LLM: a scripted agent edits the repo only through the env's `ssh` capability and
applies one of three solutions: the reference fix, a plausible wrong fix, or nothing.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import time
from pathlib import Path

from hud import Run
from hud.agents import Agent
from hud.capabilities import SSHClient
from hud.runtime import LocalRuntime

import hud_env
from hud_env import TASK_BY_ID, WORKSPACE, env, oscar_task

ROOT = Path(__file__).resolve().parents[1]


class ScriptedAgent(Agent):
    """Deterministic agent: replaces the bugged code with the reference/wrong code via the ssh capability."""

    def __init__(self, task_id: str, solution: str) -> None:
        super().__init__()
        self.task, self.solution = TASK_BY_ID[task_id], solution

    async def __call__(self, run: Run) -> None:
        ssh = await SSHClient.connect(run.client.binding("ssh"))
        try:
            if self.solution != "nochange":
                path = str(WORKSPACE / self.task.file)
                src = await ssh.read_text(path)
                new = self.task.good if self.solution == "ref" else self.task.wrong
                await ssh.write_text(path, src.replace(self.task.bug, new, 1))
            run.trace.content = f"applied {self.solution}"
        finally:
            await ssh.close()


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="dev")
    ap.add_argument("--variants", default="original,B3-LLM__pseudo,B3-LLM__redact")
    a = ap.parse_args()
    assert not os.environ.get("HUD_API_KEY"), "run without a HUD API key (local only, nothing uploaded)"
    results: dict = {"sdk": "hud==0.6.24", "runtime": "hud.runtime.LocalRuntime", "split": a.split, "variants": {}}
    for variant in a.variants.split(","):
        rows = {}
        for task_id in TASK_BY_ID:
            task = oscar_task(split=a.split, variant=variant, task_id=task_id)
            row = {"task_row": {k: v for k, v in task.model_dump().items() if k in ("env", "id", "args", "slug")}}
            for sol in ("ref", "wrong", "nochange"):
                t0 = time.time()
                job = await task.run(ScriptedAgent(task_id, sol), runtime=LocalRuntime(env))
                (trace,) = job.traces
                row[sol] = {"reward": job.reward, "status": str(trace.status), "seconds": round(time.time() - t0, 1)}
            row["valid"] = row["ref"]["reward"] == 1.0 and row["wrong"]["reward"] < 1.0 and row["nochange"]["reward"] < 1.0
            rows[task_id] = row
            print(variant, task_id, {s: row[s]["reward"] for s in ("ref", "wrong", "nochange")}, "valid" if row["valid"] else "INVALID", flush=True)
        results["variants"][variant] = {"tasks": rows, "valid_tasks": sum(r["valid"] for r in rows.values())}
    out = ROOT / "results" / "hud"
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{a.split}.json").write_text(json.dumps(results, indent=1))
    print("workspace", hud_env.WORKSPACE)


if __name__ == "__main__":
    asyncio.run(main())
