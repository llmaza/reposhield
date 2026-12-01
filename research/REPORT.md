# RepoShield: privacy-preserving codebases for coding-agent environments

*Technical report, revised after the sprint-2 integrity audit (2026-12-01).*
- Every number is traceable to `results/`. Absolute counts are given with every rate.
- The full lab journal, including failed approaches, is `RESEARCH_LOG.md`.
- The audit of earlier claims is `AUDIT.md`.
- Superseded sprint-1 claims and their corrections are listed in `AUDIT.md`.

## 1. Summary

**Question.** Can sensitive information be removed from a real repository, including its git history, while keeping it executable and keeping its coding-agent reward functions valid?

**Setting.** A controlled benchmark built on django-oscar (BSD-3):
- synthetic secrets and personal data are injected into a fictional company layer;
- a company test suite binds to those values;
- four fail-to-pass coding tasks run on top;
- five splits, three of them first evaluated blind.

**Answer on this benchmark.**

| | final method (v4) | strongest baseline (union of Presidio, gitleaks, detect-secrets, GLiNER) |
|---|---|---|
| critical leakage, fresh blind split E | **9/444 = 2.0%** (target ≤1%: **missed**) | 162/444 = 36.5% |
| critical leakage in E's novel-format files | 8/50 = 16% | – |
| company tests passing, split E | 21/22 | 0/22 (edits break test collection) |
| new upstream test failures, split E | 0 | – |
| coding tasks with valid reward through the HUD SDK | 4/4 on dev and on E, rewards identical to the original (redaction: 0/4) | – |

- **Transformation decides utility.** With the same detector, redaction leaves 0/22 tests runnable and 0/4 valid tasks. Consistent format-preserving pseudonymization keeps 21/22 tests and 4/4 tasks with rewards identical to the original.
- **Pseudonymization is not anonymization.** 44–50% of pseudonymized export rows are re-identifiable from quasi-identifiers until they are generalized (k=2: 0–2%).

## 2. Threat model and metrics

**Adversary.** The licensee, or anyone who obtains the release.
- They read every file, every git object, commit metadata and the run report.
- They hold public auxiliary data: a synthetic 2,500-person population with DOB, gender and postcode.
- They do not hold the sanitizer key.

**Out of scope:** extraction from models trained on the release, and side channels in unshipped build artifacts.

**Critical entities** are of two kinds:
- **SECRET:** keys, tokens, passwords, DB credentials, private keys, webhooks.
- **DIRECT identifiers:** names, emails, phones, street addresses, customer IDs, IBANs, cards.

An entity **leaks** if *any* registered surface form survives, case-insensitively, in the working tree, any git blob, commit message or ident, or the report. Surface forms include casing variants, reformattings and encodings.

**CLR** = leaked critical / critical, always with SECRET and DIRECT counts and the novel-format subgroup. Organization names and internal hosts are reported separately as ORG leakage; they are not critical.

**Utility:**
- company tests passing;
- Python/JSON/YAML validity;
- new upstream failures (django-oscar's 1,812 tests: reproduced serially and absent from the unsanitized baseline);
- coding-task reward validity: the reference fix scores 1.0, the wrong fix and no-op score below 1.0.

**Pre-registration (timing verified from the transcript).**
- CLR ≤ 1% on **dev** was fixed at 17:07Z, before the first evaluation at 17:25Z (2026-11-30).
- Its extension to blind split E, and the full E protocol, were written before E was built (`PREREG_TEST_E.md`).

## 3. Benchmark

django-oscar @ `a5ed3c9` plus a fictional company layer (`storefront_ext/`):
- config, CRM logic, payment validation;
- a Django fixture, analytics export, SQL dump, deploy files, runbook, issue/PR exports;
- comments injected into 5 upstream files;
- a 6-commit synthetic history including a deleted credentials file.

Each split = the company layer (family A, new entities per seed) + one extra family of artifacts:

| split | extra family | written by | blind status | critical entities (SECRET / DIRECT) | family subgroup |
|---|---|---|---|---|---|
| dev | – | method author | development | 405 (13 / 392) | – |
| test | B: TOML/INI/XML, k8s base64, notebooks, JSONL, … | method author, before any detector | never blind | 445 (22 / 423) | – |
| test_c | C: Terraform, HAR, .eml, .properties, base32/hex/ROT13, … | independent agent | blind once; **exposed** (v4 developed on it) | 441 (25 / 416) | 48 (13 / 35) |
| test_d | D: Kotlin/Swift, kubeconfig, Sentry, Slack export, OpenAPI, … | independent agent | blind once; **exposed** | 447 (27 / 420) | 49 (14 / 35) |
| **test_e** | E: 14 files; formats unknown to the method author until after the freeze | independent agent with no access to method, results or earlier families | **fresh blind** | 444 (21 / 423) | 50 (8 / 42) |

Every split also contains **hard negatives** that must stay unchanged (licence authors, documentation example keys, reserved emails, public test cards, hashes, UUIDs) and a re-identification export of 100 rows.

## 4. Method (final = v4)

```
repo ─► classify & segment ─► detect ─────────────────────────────► resolve overlaps ─► transform ─► history ─► report
         (Python tokens,      ├ rules: validated formats, key context, entropy          keyed, injective,   rewrite every   counts
          CSV/SQL columns,    ├ v4: format-agnostic key/value views, normalized          format-preserving   blob, ident and  only
          quoted KV)          │     validators, generalized name shapes, string          pseudonyms; Luhn/   message with
                              │     reassembly                                           IBAN recomputed;    the same mapping
                              ├ GLiNER-PII (PERSON/ORG) → every candidate adjudicated     encoded values
                              │     by Qwen2.5-Coder-7B (p(YES) ≥ 0.5)                    re-encoded
                              ├ v3/v4: decode → verify → (re-encode) for base64/32, hex, percent, \u, RFC 2047,
                              │     HTML entities, JSON-escaped slashes, byte lists, verified ROT13/reversal
                              ├ repository-level entity resolution: confident entities → variants → propagate
                              └ guards: attribution allowlist, Python code guard, upstream-aware scoping
```

Version history: v1 (frozen before held-out evaluation) → v2 (execution-driven utility fixes, dev evidence only) → v3 (encoding layer) → **v4** (sprint 2: approach A below; frozen in `FREEZE_SPRINT2.md` with code hashes before test_e existed).

## 5. Results

### 5.1 Fresh blind split E (frozen v4, evaluated once)

| method | critical | SECRET | DIRECT | family E | rest of split | ORG | company tests | Python / JSON valid | upstream new failures |
|---|---|---|---|---|---|---|---|---|---|
| B1 regex + validators | 255/444 | 11/21 | 244/423 | 32/50 | 223/394 | 29/31 | 18/22 | 1.00 / 0.96 | – |
| B2 union of 4 tools | 162/444 | – | – | – | – | – | 0/22 | 0.62 / 0.87 | – |
| v3 (before sprint 2) | 21/444 (4.7%) | 3/21 | 18/423 | 17/50 | 4/394 | 5/31 | 21/22 | 1.00 / 0.96 | – |
| v4 + redaction | 7/444 | – | – | – | – | – | 0/22 | 1.00 / 1.00 | – |
| **v4 (final)** | **9/444 (2.0%)** | **2/21** | **7/423** | **8/50** | **1/394** | 4/31 | **21/22** | 1.00 / 0.96 | **0** (1,823 passed) |

Detection on E: mention recall 0.982, precision 0.986, hard-negative FPR 0.048. Pipeline time 99 s on a laptop CPU. GPU time: GLiNER 65 s, LLM adjudication 20 s.

**Post-hoc analysis** (after the blind run; no fixes reported as blind). The 9 leaks:
- **6 names** in a fixed-width carrier manifest: positional columns, "SURNAME FIRST", no keys or delimiters.
- **1 PEM private key** stored with escaped `\n` inside a GCP service-account JSON string. The transformation wrote a raw control character there, which made that JSON file invalid. This is the JSON 0.96, and it also occurs with B1.
- **1 token** split into two hex literals whose joined value has no recognizable format.
- **1 customer ID** inside notebook DataFrame text output.

Redaction leaks 2 fewer than pseudonymization: the PEM surrogate keeps fragments, and a notebook ID is kept as-is.

### 5.2 All splits, final method vs earlier versions

| split | v3 critical | **v4 critical** | v4 SECRET / DIRECT | v4 family subgroup | v4 ORG | v4 tests | v4 upstream new failures | status |
|---|---|---|---|---|---|---|---|---|
| dev | 0/405 | **0/405** | 0/13, 0/392 | – | 0/21 | 21/22 | 0 (1,812 passed) | development |
| test | 4/445 | **2/445**\* | 0/22, 2/423 | – | 0/34 | 25/26 | 0 (1,818 passed) | exposed |
| test_c | 12/441 | **1/441** | 0/25, 1/416 | C 1/48 | 0/30 | 21/22 | 0 (1,805 passed) | exposed |
| test_d | 21/447 | **2/447** | 1/27, 1/420 | D 1/49 | 1/28 | 21/22 | 0 (1,821 passed) | exposed |
| test_e | 21/444 | **9/444** | 2/21, 7/423 | E 8/50 | 4/31 | 21/22 | 0 | **blind** |

\* One of the two is a surrogate collision. A pseudonym drawn for another person equals the name of an undetected real entity. The conservative evaluator counts it as a leak.

The only company-test failure on every split is a stored hash over an address, which any address rewrite makes stale. It was anticipated before the first sanitized run.

### 5.3 Transformation decides executable utility (detector fixed)

| transform | CLR (dev) | company tests (dev) | valid coding tasks (dev, HUD SDK) | export re-identification (scheme-aware; dev / test / test_c / test_d) |
|---|---|---|---|---|
| redaction | 0/405 | 0/22 (identifiers become `[REDACTED]_ACCOUNT`; collection fails) | **0/4** | 0.00 (DOB destroyed) |
| typed placeholders | 0/405 | 0/22 | 0/4 | 0.00 |
| **consistent pseudonymization** | 0/405 | **21/22** | **4/4, rewards identical to original** | **0.44 / 0.50 / 0.48 / 0.48** |
| pseudo + k=2 generalization of quasi-identifiers | 0/405 | 21/22 | 4/4 | 0.00 / 0.01 / 0.02 / – (no rows suppressed) |
| pseudo + k=5 | 0/405 | 20/22 | 0/4 (3 suppressed rows break a P2P test) | 0.00 / 0.01 / 0.02 / – |

Redaction and placeholder rows are sprint-1 (B3-LLM) measurements; v4 + redaction reproduces them on all five splits (0/22 tests). Under pseudonymization, naive exact-match linkage is 0.00 / 0.01 / 0.02 / 0.00.

### 5.4 HUD SDK integration (executed locally)

`environments/hud_env.py` and `environments/hud_run.py` target **`hud==0.6.24`** (the PyPI package renamed from `hud-python`).
- **Template:** one `@env.template`, `oscar-task(split, variant, task_id)`, over the original or a sanitized variant.
- **Setup:** applies the bug and withholds the hidden fail-to-pass tests.
- **Prompt:** the variant's own task description.
- **Grade:** restores the hidden tests and runs F2P + the company suite as P2P with the unchanged reward function.
- **Agent:** a deterministic scripted agent edits only through HUD's `ssh` workspace capability, via `Task.run(agent, runtime=LocalRuntime(env))`, with no API key, no cloud and no LLM.

| split | variant | valid tasks | reference / wrong / no-op rewards |
|---|---|---|---|
| dev | original | 4/4 | 1.0 / (0, 0, 0, 0.67) / 0 |
| dev | v2 pseudo | 4/4 | identical to original |
| dev | v2 redaction | 0/4 | 0 / 0 / 0 |
| test | original; v3 pseudo | 4/4; 4/4 | identical |
| dev | **v4 (final) pseudo** | **4/4** | identical to original |
| dev | v4 redaction | 0/4 | 0 / 0 / 0 |
| **test_e (blind)** | original; **v4 (final) pseudo** | 4/4; **4/4** | identical |

The wrong fix for `profile-by-email` scores 0.67: it passes 2 of 3 hidden tests. Rewards are partial credit unless every P2P test passes.

**Not exercised:** HUD's official `coding` template (needs Docker or Linux bubblewrap), the HUD platform, and any real LLM agent through the SDK.

### 5.5 Upstream test suite (django-oscar, 1,812 tests)

Failures are counted only if they reproduce in a serial rerun and are absent from the unsanitized baseline.

| variant | result |
|---|---|
| v1, B3-LLM + pseudo (first frozen version) | only **352** of 1,834 tests passed. pytest reported 3,630 setup/teardown *errors*: invalid phone surrogates broke Oscar's factories. *(transcript only; the raw file was overwritten)* |
| v2 generic | 1,797 passed, 23 confirmed new failures (card IINs, rewritten public test data) |
| v2 + upstream-aware scoping | dev, test, test_c: 0 new failures |
| v3 + scoping (sprint 2, local) | test 1,827 / test_c 1,822 / test_d 1,812 passed: **0 new** on each |
| **v4 final + scoping** | **0 new on every split**: dev 1,812 / test 1,818 / test_c 1,805 / test_d 1,821 / **test_e 1,823** passed |

### 5.6 Generalization research (sprint 2)

Two materially different approaches were developed on the exposed splits (dev, test, test_c, test_d) before the freeze.

| approach | idea | test_c critical | test_d critical | test_d company tests | cost |
|---|---|---|---|---|---|
| v3 (start) | – | 12/441 | 21/447 | 21/22 | – |
| **A: format-agnostic rule layer (v4)** | generic key/value views for any syntax fed to the *unchanged* key-context rules; normalized validators; generalized name shapes; string reassembly; 3 extra codecs; URL spans stop at the query | **1/441** | **2/447** | 21/22 | +5–15 s detection |
| B: independent verification + quarantine (on v3) | scan the *release* (residual originals, validators, decoded views); repair; drop flagged non-code artifacts; squash history | 10/441 | 14/447 | **13/22** (quarantined a fixture and data files) | 30–70 s |
| A + B | – | 1/441 | 2/447 | 19/22 | – |

**Decision:** A. Approach B lowered leakage only by deleting artifacts, which are rejected data, not sanitized data. On top of A it removed nothing that was leaking, yet quarantined clean files.

**Why B quarantined clean files:** the format-preserving surrogates (checksum-valid cards, PEM-shaped keys) are indistinguishable from real values to any verifier that lacks the mapping.

**Fair reading of A:**
- It cut exposed-split leakage 8–12×, but blind E improved only 2.3× (21 → 9).
- About half of A's gains were on failure classes that recur in E (KV syntaxes, name shapes, org names).
- The rest were closer to the specific formats studied.

### 5.7 Baselines and fairness

| baseline | configuration |
|---|---|
| B1 | own validated patterns only |
| B2-presidio | presidio-analyzer 2.2.366, en_core_web_lg, threshold 0.5 |
| B2-secrets | gitleaks 8.30.1 default rules + detect-secrets 1.5.0 default plugins |
| B2-gliner | gliner 0.2.21 inference, `urchade/gliner_multi_pii-v1`, all 13 labels ≥ 0.5 |
| B2-union | all of the above |

All baselines get the same transformation, history rewrite and evaluation as RepoShield.

**Fairness control (sprint 2):** the union was given RepoShield's Python code guard. Python validity rose from 0.62 to 0.92, but tests still fail to collect (0/22) and CLR is unchanged (dev 0.358, test_d 0.320). The union's leakage comes from recall on organization-specific identifiers. Its breakage comes from edits outside Python code tokens.

### 5.8 Other findings (sprint 1, unchanged by the audit except where noted)

**Git history.** Keeping the original history leaks **100%** of critical entities on every split. `rewrite` leaks exactly what the tree leaks and keeps the commit structure. Rule-based history rewriting removes history-only secrets for every detector, including `none`; this is not specific to RepoShield's detector.

**LLM routing.** The damaging NER errors were *confident*: "Attribute Option Group" was scored as an organization at ≥0.9 and rewritten about 2,300 times (journal). Routing only GLiNER scores in [0.3, 0.9) to the LLM changed nothing. Adjudicating every candidate (~530 per split, about 18 s on one GPU) cut collateral edits from about 4,000 to about 1,600 and lowered hard-negative FPR, at −0.2 pp critical recall. **It did not reduce held-out leakage.**

**Agent evaluation.**

| | original | pseudonymized |
|---|---|---|
| solved, Qwen2.5-Coder-7B, single turn, 5 samples per task | 10/20 | 9/20 |
| mean reward | 0.55 | 0.50 |

**This is inconclusive.** With 20 samples per arm and one task never solved, the difference is far inside sampling noise, and the experiment cannot show equivalence. Training utility was not measured.

## 6. Ablations (B3 + pseudo, v2 era; CLR dev / test / test_c)

| removed component | CLR | dev tests | note |
|---|---|---|---|
| none (full B3) | 0.000 / 0.007 / 0.032 | 21/22 | |
| key-context rules | 0.279 / 0.292 / 0.302 | 19/22 | largest single contribution |
| repository-level propagation | 0.067 / 0.088 / 0.098 | 17/22 | inconsistency breaks tests |
| GLiNER | 0.000 / 0.018 / 0.039 | 21/22 | matters more on held-out than dev |
| attribution allowlist | 0.000 / 0.007 / 0.036 | 21/22 | hard-negative FPR rises to about 0.5 |

## 7. Rejected hypotheses and negative results

1. **"The pre-registered 1% critical-leakage bound transfers to unseen artifacts."** Rejected on every blind evaluation: C 3.4% (v2), D 4.7% (v3), E 2.0% (v4).
2. **"Encoding-aware decoding fixes blind leakage" (v3).** Rejected on blind D (4.7% → 4.7%). Most blind leaks were direct identifiers in unfamiliar layouts, not encoded secrets. An earlier version of this report said the opposite; the audit corrected it.
3. **"A release gate (verify + quarantine) is a cheap safety net."** Rejected (§5.6). It deletes clean artifacts because format-preserving surrogates look real.
4. **"Selective LLM routing on uncertain cases helps."** Rejected (§5.8).
5. **"The first frozen version preserves upstream utility."** Rejected by execution (§5.5), then fixed using dev evidence only.
6. **"A dictionary-word org-slug filter is harmless."** Rejected by blind D, where the vendor name is a dictionary word. Fixed in v4 (D org leakage 21/28 → 1/28).
7. **"A code guard makes the tool union usable."** Rejected (§5.7).

## 8. Limitations

See `LIMITATIONS.md`. The most important:
- one synthetic, injected benchmark on one upstream repository;
- LLM-authored blind families (small; 50 critical entities each);
- the ≤1% target missed on fresh blind data;
- pseudonymization ≠ anonymization;
- derived values not recomputed;
- four small tasks and no training-utility experiment;
- HUD integration run locally with a scripted agent only.

## 9. Reproduction

See the README "Reproduce" section. Core demonstration: `bash demo/run_demo.sh`. Full blind-E evaluation:

```bash
python scripts/run_matrix.py --split test_e --detectors B3-LLM-v4+base --policies pseudo
```

This needs the cached GLiNER/LLM spans in `results/spans/test_e/`.
