# Final status: RepoShield (after sprint 2, 2026-12-01)

## Completed this sprint
1. **Integrity audit.** Every number in the docs was traced to raw outputs (`research/AUDIT.md`). Corrections:
   - "3,630 broken tests" was pytest's error count; in fact only 352 of 1,834 tests passed.
   - "Blind leaks are mostly encoded secrets" was wrong: most were direct identifiers.
   - "~0–1% in familiar formats" was wrong: test_d was 2.0%.
   - The 1% target was pre-registered for dev only (timing verified).
   - Two upstream rows are transcript-only.
   - Baselines lacked the code guard, now controlled for.
   - The agent result is reported as inconclusive.
   - All docs were rewritten with absolute counts and SECRET/DIRECT/subgroup splits. Superseded sprint-1 documents are kept privately; every correction is listed in `research/AUDIT.md`.
2. **Upstream suite for v3 on the held-out splits** (local Mac runner, same protocol): 0 new failures on test, test_c and test_d.
3. **HUD SDK integration, executed.** `hud==0.6.24` (renamed from `hud-python`). One template over the original vs sanitized repo, hidden F2P restored at grade time, scripted reference/wrong/no-op agent through the SDK's `ssh` capability, `LocalRuntime`.
   - The original and pseudonymized variants give 4/4 valid tasks with identical rewards on dev, test and test_e (final v4 on dev and test_e).
   - Redaction gives 0/4.
   - Results: `results/hud/`.
4. **Generalization research.** Two approaches were developed on the exposed splits:
   - **A**, a format-agnostic rule layer (v4): chosen.
   - **B**, independent verification plus quarantine: rejected. It deleted clean files, because format-preserving surrogates look real.
   - A fairness control (B2 union plus code guard) was also run.
5. **Freeze → fresh blind split E** (independent author, protocol pre-registered, code hashes recorded) → one evaluation.
6. **Publication materials.** README, one headline figure (`results/figures/privacy_utility.png`), concise report and limitations.

## Final verified results (v4 = `B3-LLM-v4+base`, pseudonymization, history rewrite)

| split | status | critical leaked | SECRET | DIRECT | novel-family subgroup | company tests | upstream new failures | HUD valid tasks |
|---|---|---|---|---|---|---|---|---|
| dev | development | 0/405 | 0/13 | 0/392 | – | 21/22 | 0 | 4/4 (redaction 0/4) |
| test | exposed | 2/445 | 0/22 | 2/423 | – | 25/26 | 0 | 4/4 (v3) |
| test_c | exposed (was blind) | 1/441 | 0/25 | 1/416 | 1/48 | 21/22 | 0 | – |
| test_d | exposed (was blind) | 2/447 | 1/27 | 1/420 | 1/49 | 21/22 | 0 | – |
| **test_e** | **fresh blind** | **9/444 (2.0%)** | 2/21 | 7/423 | **8/50 (16%)** | 21/22 | **0** | **4/4** |

- **Baselines on test_e:** B1 255/444; B2 union 162/444 with 0/22 tests; v3 21/444.
- **Pre-registered hypothesis (CLR ≤ 1% on test_e): rejected.**

## Incomplete / not done
- **HUD:** the official `coding` template (Docker or Linux bubblewrap) and the HUD platform were not exercised, and no real LLM agent was run through the SDK.
- **No training-utility experiment.** The 7B-agent comparison (10/20 vs 9/20) is inconclusive and was not extended.
- **The test_e failure classes are not fixed:** fixed-width records, escaped PEM keys in JSON (which also break JSON validity), unformatted split secrets, notebook outputs. E is now exposed, so fixes would need a new blind split.
- **The surrogate pool overlaps the benchmark name generator.** Collisions are counted as leaks.
- **No real or organically sensitive repository was tested, and only one upstream project was used.**
- **The demo's known gap** (a `\u`-escaped name with no key context, CPU path) is still open.

## Compute and cost
- **Sprint 2:** about 1.5 min of GPU inference on the existing pod (GLiNER 65 s; LLM 20 s on test_e, plus 3 s for extra candidates on the other splits), plus model download and loading.
- **Sprint 1:** about 20 min of GPU time (journal).
- **Everything else ran on the laptop CPU.** No new billable resources were created. The pod was left as found: sprint files removed, root disk 1.2 GB free, `/dev/shm` empty, GPU idle.
- **Costs are estimates; billing was not checked.**

## Exact reproduction commands

```bash
source .venv/bin/activate
pytest tests/                                   # 19 tests
bash demo/run_demo.sh                           # core demo: redaction 1/4 tests, pseudonymization 4/4

# blind-E evaluation of the frozen method (span caches are not published: regenerate GLiNER and LLM spans on a GPU host first, see README)
python -m reposhield.bench.build --upstream third_party/django-oscar --split test_e --out benchmarks/build/test_e
python scripts/run_matrix.py --split test_e --detectors B3-LLM-v4+base,B3-LLM-v3+base,B1,B2-union --policies pseudo
python scripts/remote_tests.py --split test_e --variants B3-LLM-v4+base__pseudo__rewrite --local .venv-oscar/bin/python
python scripts/plot_headline.py

# HUD SDK environment (Python 3.11/3.12 venv with configs/hud-requirements.txt)
python environments/hud_prepare.py --split test_e --variants original,B3-LLM-v4:pseudo
REPOSHIELD_OSCAR_PY=.venv-oscar/bin/python HUD_CLI_ANALYTICS_ENABLED=0 python environments/hud_run.py --split test_e --variants original,B3-LLM-v4__pseudo
```

## Where things are
- `README.md`: overview.
- `research/`:
  - `REPORT.md`, `LIMITATIONS.md`;
  - `RESEARCH_LOG.md` (E0–E24, full journal);
  - `AUDIT.md`, `PREREG_TEST_E.md`, `FREEZE_SPRINT2.md`.
- `results/`:
  - `matrix/<split>/` (metrics for every run);
  - `upstream_tests/`, `hud/`, `figures/privacy_utility.png`;
  - `sprint2/` (run logs).
