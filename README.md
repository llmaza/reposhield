# RepoShield

**Privacy-preserving codebase sanitization for AI agent training, verified by execution.**

> **Research question.** Can secrets and personal data be removed from an *entire* software repository (code, configs, data files, docs, issue exports and **git history**) while the result still runs its tests and its coding-agent reward functions stay valid?

RepoShield is a research prototype. It combines hybrid detection (rules, encodings, GLiNER-PII and an LLM adjudicator) with repository-level entity resolution and keyed, format-preserving pseudonymization. Every claim is checked by **executing** the sanitized repository: a leak scan of the tree and every git object, the company test suite, the full upstream test suite and coding-task rewards run through the HUD SDK.

## Headline results (blind split E, evaluated once after a code-hash freeze)

- **18× fewer leaked critical entities than the combined standard-tool baseline:** 9/444 vs 162/444 for the union of Presidio, gitleaks, detect-secrets and GLiNER. The baseline also broke the code (0/22 tests collect).
- **2.0% critical leakage (9/444).** The pre-registered target of ≤1% was **not met**. Inside E's novel file formats, leakage is 16% (8/50).
- **4/4 executable coding-task rewards preserved**, identical to the original repository, through a local HUD SDK integration (`hud==0.6.24`). Redaction preserves 0/4.
- **Zero new failures in django-oscar's 1,812-test upstream suite**, relative to the unsanitized repository, on all five benchmark splits.

![Privacy vs executable utility across five splits](results/figures/privacy_utility.png)

> **Scope.** All results come from a controlled benchmark: synthetic, non-functional sensitive data injected into [django-oscar](https://github.com/django-oscar/django-oscar), plus a company test suite and four fail-to-pass coding tasks. No real sensitive repository was tested. Pseudonymized output is still personal data under GDPR; this is **not** anonymization.

## Architecture

```mermaid
flowchart LR
  R[repository + git history] --> S[classify & segment<br/>Python tokens, CSV/SQL columns,<br/>key/value views for any syntax]
  S --> D{detect}
  D --> D1[rules: validated formats,<br/>key context, entropy,<br/>string reassembly]
  D --> D2[GLiNER-PII PERSON/ORG<br/>→ Qwen2.5-Coder-7B adjudicates]
  D --> D3[decode → verify:<br/>base64/32, hex, %, \u, HTML,<br/>byte lists, RFC 2047]
  D1 & D2 & D3 --> E[repository-level entity resolution<br/>variants → propagate everywhere]
  E --> G[guards: licence allowlist,<br/>code guard, upstream scoping]
  G --> T[keyed format-preserving pseudonyms<br/>checksums recomputed, re-encoded;<br/>optional k-anonymity for exports]
  T --> H[history rewrite<br/>every blob, ident, message]
  H --> O[release + counts-only report]
  O --> V[verification: leak scan of tree + all git objects,<br/>syntax, company + upstream tests,<br/>HUD task rewards]
```

## Blind benchmark results

**Split E** was written by an independent author (a separate LLM agent instance) that had no access to the method, the results or the earlier splits. The protocol was pre-registered ([`research/PREREG_TEST_E.md`](research/PREREG_TEST_E.md)). Code hashes were frozen before E was built ([`research/FREEZE_SPRINT2.md`](research/FREEZE_SPRINT2.md)), and E was evaluated once.

| method | critical leakage¹ | secrets | direct identifiers | company tests | task rewards valid² |
|---|---|---|---|---|---|
| B1: regex + validators | 255/444 (57%) | 11/21 | 244/423 | 18/22 | – |
| B2: Presidio + gitleaks + detect-secrets + GLiNER (union) | 162/444 (36%) | – | – | 0/22 (code broken) | – |
| RepoShield detector + **redaction** | 7/444 (1.6%) | – | – | **0/22** | **0/4** (dev) |
| RepoShield v3 (earlier version) | 21/444 (4.7%) | 3/21 | 18/423 | 21/22 | 4/4 (test) |
| **RepoShield v4 (final)** | **9/444 (2.0%)** | **2/21** | **7/423** | **21/22** | **4/4** |

¹ **Critical** = secrets plus direct identifiers. An entity leaks if any registered surface form survives anywhere in the working tree, any git object or the run report. Org names and internal hosts are reported separately.
² Through the HUD SDK, run locally. The reference fix scores 1.0; wrong and no-op fixes score below 1.0. Rewards are identical to the original repository.

**All splits, final method** (v4, pseudonymization, history rewrite):

| split | status | critical leaked | company tests | upstream new failures |
|---|---|---|---|---|
| dev | development | 0/405 | 21/22 | 0 |
| test | exposed | 2/445 | 25/26 | 0 |
| test_c | exposed (formerly blind) | 1/441 | 21/22 | 0 |
| test_d | exposed (formerly blind) | 2/447 | 21/22 | 0 |
| **test_e** | **fresh blind** | **9/444** | **21/22** | **0** |

Splits C and D were blind when first evaluated but informed v4's development, so their low v4 numbers are development numbers. The one failing company test on every split checks a hash over sensitive fields, which RepoShield does not recompute. That failure was anticipated.

## The privacy–utility trade-off

1. **The transformation, not the detector, decides whether the repository stays usable.**
   - With identical detection, redaction turns `ACME_ACCOUNT` into `[REDACTED]_ACCOUNT`, tests stop collecting, and **0/4** tasks keep a valid reward.
   - Keyed, consistent, format-preserving pseudonymization keeps **21/22** tests and **4/4** tasks.
2. **Repository-level entity resolution carries both recall and consistency.** A confidently detected entity is expanded into its variants (name forms, usernames, email local parts, org domains and slugs, ID shapes) and replaced everywhere with one mapping. Removing this step raises dev leakage from 0 to 6.7% and drops tests from 21 to 17.
3. **Git history is its own channel.** Sanitizing only the working tree leaks **100%** of critical entities through history.
4. **Pseudonymization is not anonymization.** A scheme-aware linkage attack re-identifies **44–50%** of pseudonymized export rows. Generalizing quasi-identifiers (k=2) reduces this to 0–2% without dropping rows.
5. **Mapping-free verification fails against good surrogates.** A rejected alternative, an independent release verifier with quarantine, quarantined *clean* files, because format-preserving surrogates look exactly like real secrets.
6. **Execution catches what span metrics miss.** An early frozen version let only 352 of 1,834 tests pass, because invalid phone surrogates broke Oscar's factories. Span-level metrics did not reveal this.

**Known failure classes on blind E:** fixed-width records, escaped PEM keys inside JSON strings, split secrets with no recognizable format, and notebook outputs. Details are in [`research/REPORT.md`](research/REPORT.md).

## HUD SDK integration (verified locally)

[`environments/hud_env.py`](environments/hud_env.py) defines **one** environment template, `oscar-task(split, variant, task_id)`. It serves the same four tasks over the original or a sanitized repository:
- **Setup** applies the bug and withholds the hidden tests.
- **Prompt** is the variant's own task text, sanitized with the same mapping as the code.
- **Grade** restores the hidden fail-to-pass tests and runs them, with the company suite as pass-to-pass.

[`environments/hud_run.py`](environments/hud_run.py) drives it through the SDK's rollout path, `Task.run(agent, runtime=LocalRuntime(env))`. A deterministic scripted agent edits the repository only through the environment's `ssh` capability. The run uses no API key, no cloud and no LLM. Results are in [`results/hud/`](results/hud/).

| split | variant | valid tasks | reference / wrong / no-op reward |
|---|---|---|---|
| dev | original | 4/4 | 1.0 / ≤0.67 / 0 |
| dev | v4 pseudonymized | 4/4 | identical to original |
| dev | redacted | 0/4 | 0 / 0 / 0 |
| test | v3 pseudonymized | 4/4 | identical to original |
| blind E | original | 4/4 | 1.0 / ≤0.67 / 0 |
| **blind E** | **v4 pseudonymized** | **4/4** | **identical to original** |

Not exercised: HUD's official Docker/bubblewrap `coding` template, the hosted HUD platform, and a real LLM agent through the SDK.

## Quick start

Requires Python ≥ 3.11 and git.

```bash
git clone https://github.com/llmaza/reposhield && cd reposhield
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

pytest tests/            # unit and integration tests
bash demo/run_demo.sh    # core demo, CPU, ~10 s
```

The demo sanitizes a tiny synthetic repository twice, once with redaction and once with pseudonymization, and runs its tests. Expected output:
- redaction: 1/4 tests pass;
- pseudonymization: 4/4 tests pass;
- 13/14 sensitive values removed.

The remaining value is a known gap: a name stored only as JSON `\u` escapes and in a test literal, with no key context, and no NER on the CPU path.

## Reproducing the experiments

<details>
<summary>Full pipeline: benchmark build, neural spans, method grid, upstream tests, HUD environment</summary>

```bash
# pinned upstream + Oscar test environment
git clone https://github.com/django-oscar/django-oscar third_party/django-oscar
git -C third_party/django-oscar checkout a5ed3c9c17d4cf6ee18aa9795b493172416ab68b
python3.11 -m venv .venv-oscar && .venv-oscar/bin/pip install -r configs/oscar-test-requirements.txt ./third_party/django-oscar \
  && .venv-oscar/bin/pip uninstall -y django-oscar

# build a split (dev | test | test_c | test_d | test_e)
python -m reposhield.bench.build --upstream third_party/django-oscar --split test_e --out benchmarks/build/test_e

# neural spans on a GPU host (span caches are not distributed; setup notes in scripts/pod_setup.sh)
python -m reposhield.detectors.gliner_runner export benchmarks/build/test_e/repo chunks.jsonl
python -m reposhield.detectors.gliner_runner infer chunks.jsonl results/spans/test_e/gliner.jsonl
# LLM adjudication of neural PERSON/ORG candidates (Qwen2.5-Coder-7B-Instruct); candidate files are written by
# the hybrid detector / scripts/llm_candidates_v4.py, see research/RESEARCH_LOG.md
python -m reposhield.detectors.llm_runner adjudicate results/spans/test_e/llm_candidates.jsonl results/spans/test_e/llm_decisions.jsonl

# frozen final method and baselines; metrics land in results/matrix/<split>/
python scripts/run_matrix.py --split test_e --detectors B3-LLM-v4+base,B3-LLM-v3+base,B1,B2-union --policies pseudo
python scripts/remote_tests.py --split test_e --variants B3-LLM-v4+base__pseudo__rewrite --local .venv-oscar/bin/python
python scripts/plot_headline.py

# HUD environment (Python 3.11/3.12, separate venv: pip install -r configs/hud-requirements.txt)
python environments/hud_prepare.py --split dev --variants original,B3-LLM-v4:pseudo,B3-LLM-v4:redact
REPOSHIELD_OSCAR_PY=.venv-oscar/bin/python HUD_CLI_ANALYTICS_ENABLED=0 \
  python environments/hud_run.py --split dev --variants original,B3-LLM-v4__pseudo,B3-LLM-v4__redact
```

Per-run metrics for every reported number are under [`results/`](results/). Run logs from the final evaluation are in [`results/sprint2/`](results/sprint2/). Exact commands per experiment are listed in [`FINAL_STATUS.md`](FINAL_STATUS.md) and [`research/RESEARCH_LOG.md`](research/RESEARCH_LOG.md).
</details>

## Methodology and documentation

| document | contents |
|---|---|
| [`research/REPORT.md`](research/REPORT.md) | technical report: benchmark, methods, baselines, results, ablations |
| [`research/RESEARCH_LOG.md`](research/RESEARCH_LOG.md) | full lab journal (E0–E24), including failed approaches |
| [`research/AUDIT.md`](research/AUDIT.md) | integrity audit: every number traced to raw outputs, earlier claims corrected |
| [`research/PREREG_TEST_E.md`](research/PREREG_TEST_E.md), [`research/FREEZE_SPRINT2.md`](research/FREEZE_SPRINT2.md) | blind-split protocol and code-hash freeze |
| [`research/LIMITATIONS.md`](research/LIMITATIONS.md) | limitations and threats to validity |
| [`research/LITERATURE_REVIEW.md`](research/LITERATURE_REVIEW.md) | related work and tool notes |

**Evaluation design:**
- five benchmark splits, three of them blind when first evaluated;
- critical leakage counted over every surface form in the tree, all git objects and the report;
- the company test suite and the full upstream suite, where only failures that reproduce serially and are absent from the unsanitized baseline count as new;
- fail-to-pass coding tasks graded before and after sanitization;
- a scheme-aware re-identification attack on exports.

## Limitations

- **Benchmark scope.** One upstream project with synthetic, template-injected data. The blind families are LLM-authored and small (about 50 critical entities each). No real sensitive repository was tested.
- **Blind leakage misses the target.** Critical leakage is 2.0% overall and 16% in novel-format files.
- **Surrogate collisions.** The surrogate pool overlaps the benchmark's name generator; collisions are counted as leaks.
- **Derived values.** Hashes computed over sensitive fields are not recomputed.
- **Agent and training utility.** A matched 7B-agent comparison (10/20 vs 9/20 tasks solved) is **inconclusive**. Training utility was not measured.
- **HUD integration.** Local only, with a scripted agent.

## How this project was built

This is an AI-assisted research project. The author defined the research question, constraints and acceptance criteria and reviewed the results. An AI coding agent (Claude Code) did most of the implementation, ran the experiments and drafted the documentation under that direction. The blind evaluation families were authored by separate LLM agent instances that had no access to the method or results. Because AI-generated claims need checking, every number in this repository was re-traced to stored raw outputs in a dedicated audit ([`research/AUDIT.md`](research/AUDIT.md)), and the claims found to be wrong were corrected.

**No affiliation.** This project is independent and is not affiliated with or endorsed by HUD, django-oscar, or any tool or model vendor named here. It uses the public, open-source HUD SDK.

## Safety and data handling

- **Synthetic data only.** All sensitive values are synthetic and non-functional: fictional names, phone numbers from Ofcom's drama range, random keys in real formats, and checksum-valid fictitious IBANs and cards. No real personal data or credentials were used.
- **No stored mappings.** The pseudonymization key is random per run, the mapping lives only in memory and is never written, and run reports contain counts only. Experiments use a fixed key for reproducibility.
- **Secret scanning.** The repository is scanned with gitleaks. Intentional fake fixtures in the tests are allowlisted per finding; see [`SECURITY.md`](SECURITY.md).

## License and attribution

- **RepoShield** is released under the MIT License ([`LICENSE`](LICENSE)).
- **Benchmark upstream:** django-oscar (BSD-3-Clause), pinned at `a5ed3c9`. It is not vendored; it is cloned at build time, and its license and AUTHORS files are preserved unmodified in every generated repository.
- **Third-party tools, models and the bundled word list:** see [`NOTICE.md`](NOTICE.md).

## Citation

```bibtex
@software{reposhield2026,
  title  = {RepoShield: Privacy-Preserving Codebase Sanitization for AI Agent Training},
  year   = {2026},
  url    = {https://github.com/llmaza/reposhield},
  note   = {Research prototype}
}
```
