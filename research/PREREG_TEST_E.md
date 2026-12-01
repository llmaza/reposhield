# Pre-registration: blind split test_e (sprint 2)

Written 2026-12-01, before the final configuration was frozen and before test_e was built or inspected by the
method author. Any later change to this protocol is reported as a deviation.

## Benchmark authoring
- **Who wrote family E.** A separate agent, given only the benchmark API: `bench/entities.py`,
  `templates_a.py`, `build.py` and `locate.py`. It was barred from:
  - the detectors, transforms, pipeline, eval code, results, research notes, application notes, scripts, README;
  - earlier families B, C and D.
- **What family E contains.** 14 files, 8 new fictional people, one new vendor organization, and reuse of
  family-A entities. Split `test_e` = family A + family E, seed 59.
- **What the author reported back.** Counts only: entities by category, number of hard negatives and build
  statistics. File formats and value transformations were not reported.
- **Verification.** The author built the split into the scratchpad to verify it, then deleted that build. The
  method author has not opened `templates_e.py` or any test_e build.

## Freeze rule
- **The final configuration is frozen first**: detector, transformation, history policy and gate are fixed
  in `research/FREEZE_SPRINT2.md`, with code hashes, before `test_e` is built.
- **No changes after the first test_e run.** No code change after it may be reported as a blind result. Any
  later fix is labelled *post-hoc*.

## Metrics, all reported regardless of outcome

| metric | definition |
|---|---|
| CLR, all critical entities | SECRET + DIRECT. Leaked / total, with absolute counts. |
| SECRET leakage | Leaked / total, reported separately. |
| DIRECT leakage | Leaked / total, reported separately. |
| Family-E subgroup | Critical leakage on family-E entities only (the novel-format subgroup), with SECRET/DIRECT split. |
| Family-A subgroup | Critical leakage on the rest of the split. |
| ORG / internal-host leakage | Not critical; reported separately. |
| Hard negatives preserved | Must remain unchanged. |
| Utility | Company tests passed / total; Python/JSON/YAML validity; upstream suite new failures (serial-confirmed, local run). |
| Quarantine | If the frozen configuration uses quarantine: number and paths of rejected artifacts, artifact acceptance rate, and the utility consequences. Rejected files are not counted as sanitized. |
| Cost | Pipeline wall time. No additional GPU: LLM decisions for test_e are computed only if the frozen config needs them. |

**Primary hypothesis:** the frozen configuration reaches CLR ≤ 1% on test_e. This 1% target was originally
pre-registered for dev only, and applying it to a blind split is stated here in advance.

**Secondary comparison:** the frozen configuration vs v3 (`B3-LLM-v3+base`, pseudo, rewrite) on test_e. v3 is
the configuration that existed before this sprint's generalization work.

**Baselines on test_e:** B1, and the union of the established tools (B2-union) if its tool spans can be
computed locally.
