"""RepoShield coding tasks as a HUD environment (hud SDK v6, pinned hud==0.6.24; see configs/hud-requirements.txt).

One template, `oscar_task(variant, task_id)`, serves the SAME four coding tasks over an original or a
RepoShield-sanitized repository variant (built by environments/hud_prepare.py):

  setup   : copy the variant repo into the agent workspace, apply the task's bug, WITHHOLD the hidden
            fail-to-pass test module (kept env-side only), make a one-commit git repo.
  yield 1 : the prompt = the variant's own task description (TASKS/<id>.md). For a sanitized variant the
            description was sanitized in the same pipeline run as the code, so its values match the repo.
  yield 2 : grade = restore the hidden F2P module, run F2P + the company suite as pass-to-pass with the
            unchanged reward function from environments/tasks.py (fraction of F2P passing, 0 if any P2P fails).

The agent acts only through HUD's `ssh` workspace capability. Run with environments/hud_run.py.
Requires REPOSHIELD_OSCAR_PY = an interpreter with the django-oscar test dependencies.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from hud import Environment, Grade

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from tasks import HIDDEN_DIR, TASKS, apply_patch, reward  # noqa: E402

BUILD = HERE / "build" / "hud"
WORKSPACE = Path(tempfile.mkdtemp(prefix="reposhield-hud-ws-"))
TASK_BY_ID = {t.id: t for t in TASKS}

env = Environment(name="reposhield-oscar", version="0.1.0")
workspace = env.workspace(WORKSPACE, guest_path=str(WORKSPACE))  # no bwrap on macOS: unisolated local sessions


def _reset_workspace(variant_dir: Path, task_id: str) -> Path:
    for child in WORKSPACE.iterdir():
        shutil.rmtree(child) if child.is_dir() else child.unlink()
    shutil.copytree(variant_dir, WORKSPACE, dirs_exist_ok=True, ignore=shutil.ignore_patterns(".git", "__pycache__"))
    hidden_src = WORKSPACE / HIDDEN_DIR
    stash = Path(tempfile.mkdtemp(prefix="reposhield-hud-hidden-"))
    shutil.move(str(hidden_src), stash / "hidden")  # the agent never sees the hidden tests
    shutil.rmtree(WORKSPACE / "TASKS")  # nor other tasks' specs
    if not apply_patch(WORKSPACE, TASK_BY_ID[task_id], "bug"):
        raise RuntimeError(f"bug patch does not apply for {task_id}")
    git = ["git", "-C", str(WORKSPACE), "-c", "user.name=env", "-c", "user.email=env@reposhield.invalid"]
    subprocess.run([*git[:3], "init", "-q"], check=True)
    subprocess.run([*git, "add", "-A"], check=True)
    subprocess.run([*git, "commit", "-qm", "task start"], check=True)
    return stash


@env.template(id="oscar-task", description="Fix a bug in a (possibly sanitized) django-oscar company repo.")
async def oscar_task(split: str = "dev", variant: str = "original", task_id: str = "vip-tier-case"):
    variant_dir = BUILD / split / variant
    prompt = (variant_dir / "TASKS" / f"{task_id}.md").read_text()
    stash = _reset_workspace(variant_dir, task_id)
    try:
        answer = yield prompt
        # grade: put the hidden F2P module back (overwriting anything the agent wrote there) and run the tests
        shutil.rmtree(WORKSPACE / HIDDEN_DIR, ignore_errors=True)
        shutil.copytree(stash / "hidden", WORKSPACE / HIDDEN_DIR)
        r = reward(WORKSPACE, TASK_BY_ID[task_id])
        yield Grade(score=r, content=f"{variant}/{task_id}: reward={r:.3f} answer={str(answer)[:80]!r}")
    finally:
        shutil.rmtree(stash, ignore_errors=True)
