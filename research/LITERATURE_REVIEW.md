# RepoShield: Literature and Landscape Review

Public sources only, accessed 2026-11-30. Each claim is followed by its source. Items marked **(unverified)** could not be confirmed against a primary source in this time-boxed pass; items marked **(secondary)** come from a secondary account, not the original paper. Nothing here describes HUD internals.

## 1. HUD and DataVendor

**Platform.** HUD describes itself as "the platform for building RL environments"; products are environments (coding, browser, computer use, deep research, robotics), trace inspection, team review, QA agents (reward hacking, grader errors) and DataVendor. https://www.hud.ai · https://docs.hud.ai

**SDK.** `hud` on PyPI (formerly `hud-python`), version 0.6.24, MIT, docs labelled "v6". https://github.com/hud-evals/hud-python · https://pypi.org/project/hud/

- An **environment** is `Environment(name=...)`. A **task template** is an async generator registered with `@env.template()` that has exactly two yields: the first yields the prompt (and receives the agent's answer), the second yields the reward, a `float` or a `Grade`. Calling the template mints a `Task` without running it. https://docs.hud.ai/v6/reference/tasks.md
- README example (verbatim):

```python
from hud import Environment

env = Environment(name="letter-count")

@env.template()
async def count_letter(word: str = "strawberry", letter: str = "r"):
    answer = yield f"How many '{letter}'s are in '{word}'? Reply with just the number."
    yield 1.0 if (answer or "").strip() == str(word.count(letter)) else 0.0

tasks = [count_letter(word=w) for w in ("strawberry", "raspberry", "blueberry")]
```

- The current README and v6 docs use "template"; the terms `@env.scenario`, `@env.tool` and `hud.eval(...)` did not appear in the v6 pages read. Whether they are still supported is **unverified**.
- **Verified in sprint 2 (2026-12-01), against the installed package `hud==0.6.24`:**
  - `Environment` has no `tool` or `scenario` attribute; `@env.tool`, `@env.scenario` and `hud.eval(task)` are the older v0.5 API. The `hud-evals/skills` repository and the hud.ai RL guide still document the older API.
  - Local execution path: `Task.run(agent, runtime=LocalRuntime(env))`, with an `hud.agents.Agent` subclass.
  - `hud-python` on PyPI is now a stub that fails to build and points to `hud`.
  - GitHub main is already ahead of 0.6.24 (for example, `Capability[SSHClient]` annotations fail on 0.6.24), so docs should be read at the `v0.6.24` tag.
- **Capabilities** (per README: shell/ssh, MCP tools, browser/cdp, VNC/rfb) are declared by the environment; harnesses (Claude Code, Codex, Pi) attach their own tools. README describes a wire protocol where `tasks.setup` returns prompt and capabilities and `tasks.grade` returns the reward. https://github.com/hud-evals/hud-python
- **Graders**: `BashGrader.grade(weight, command, cwd, timeout_seconds)` (1.0 on exit code 0), `LLMJudgeGrader.grade(...)`, `combine(*items)` returning a weighted `Grade`, `SubScore`. https://docs.hud.ai/v6/reference/graders.md
- **Coding environment** (the direct target format for RepoShield). The template signature in `environments/coding/env.py` is `coding_task(description, test_command, test_patch, test_path, base_ref, fail_to_pass=None, pass_to_pass=None, binary=False)`. Setup clones `base_ref` to a baseline outside the workspace and re-initialises the workspace as a single-commit repo, so history and the reference fix are not exposed. Grading restores `test_path`, applies the hidden `test_patch`, runs `test_command` (which must write JUnit XML to `{junit_path}`), and scores the fraction of selected fail-to-pass / pass-to-pass test IDs that pass (all must pass if `binary=True`). https://docs.hud.ai/v6/cookbooks/coding-agent.md · https://github.com/hud-evals/hud-python/tree/main/environments/coding
- CLI: `hud init`, `hud eval tasks.py claude --group 3`, `hud deploy`, `hud sync tasks <taskset>`. `group` repeats a task N times for GRPO; a graded rollout is "a `trace_id` and a `reward`". https://docs.hud.ai/platform/use-cases/sdk.md · https://docs.hud.ai/v6/more/faq.md

**DataVendor: found.** https://datavendor.ai calls itself "HUD's marketplace for licensing private code, data, and tasks to AI companies"; asset categories are codebases, tasks, corpora data and raw data.

- Terms: seller sets the price, "You retain ownership by default and license the agreed uses", platform fee 20% of earnings on withdrawal. https://datavendor.ai/
- Sanitization: "Our team can perform PII removal and secrets cleanup" as assisted preparation, with scope agreed per asset. **No method, metrics or tooling is published.** https://datavendor.ai/ · https://docs.datavendor.ai/overview/faq.md
- Codebase intake: forge imports mirror branches, tags, history, issues and PRs; buyers see history, commits, PRs, **contributors**, languages and LOC. The `dv` CLI "stops before anything is created when the folder holds files that look like secrets", and "A secret committed once and removed since must come out of the history too." Pre-purchase preview is a redacted file tree (file names replaced with placeholders such as `redacted-3.py`). Pseudonymization rules are documented for Confluence only. https://docs.datavendor.ai/sell/inventory/add-assets
- Public beta reportedly opened 22 Oct 2026; example codebase cards ($68k–$220k) are illustrative, not confirmed sales **(secondary)**. https://fourweekmba.com/ai-hud-opens-datavendor-so-companies-can-sell-private-ai-data/
- A HUD job posting for a privacy/anonymization research engineer surfaced in search but the page returned 403 **(unverified)**.

## 2. Repository-based coding-agent benchmarks

- **SWE-bench**: 2,294 instances from 12 Python repos, filtered from ~90k PRs; a PR must resolve an issue and touch tests. FAIL_TO_PASS = tests that flip from fail to pass with the PR; PASS_TO_PASS = tests passing before and after. Each instance has a Docker image at the base commit. https://arxiv.org/abs/2310.06770 · https://huggingface.co/datasets/princeton-nlp/SWE-bench
- **SWE-bench Verified**: 500 instances screened by 93 developers (from 1,699 annotated) for problem clarity and test validity. https://openai.com/index/introducing-swe-bench-verified/
- **SWE-Gym**: 2,438 real-issue Python tasks with executable runtime and unit tests, built for training. https://arxiv.org/abs/2412.21139
- **R2E-Gym**: more than 8.7K procedurally curated tasks; commits are turned into tasks by back-translation (issue text) and test generation, reducing reliance on human issues/tests. https://arxiv.org/abs/2504.07164
- **SWE-smith**: builds one environment per repo, then synthesises "100s to 1,000s of task instances that break existing test(s)"; 50k instances from 128 repos. https://arxiv.org/abs/2504.21798
- **SWE-rebench**: automated pipeline, 21,336 tasks from 3,468 repos, aimed at decontaminated evaluation. https://arxiv.org/abs/2505.20411
- Nemotron-CORTEXA: no source found **(unverified)**.

Common denominator: reward is a set of test IDs evaluated in a pinned container. Any sanitizer must leave those test outcomes unchanged.

## 3. Secret detection

- **gitleaks**: MIT, regex rules plus entropy thresholds, scans git history. https://github.com/gitleaks/gitleaks
- **detect-secrets** (Yelp): Apache-2.0, plugin-based with a baseline file of accepted findings. https://github.com/Yelp/detect-secrets
- **TruffleHog**: AGPL-3.0 (matters for bundling), detectors with live credential verification; "800+ detectors" is a secondary figure. https://github.com/trufflesecurity/trufflehog
- **SecretBench**: 97,479 labelled candidate secrets from 818 public repos. Basak et al. (2023) compared nine tools: best precision GitHub Secret Scanner 75%, Gitleaks 46%; best recall Gitleaks 88%, SpectralOps 67%, TruffleHog 52%. https://arxiv.org/abs/2307.00714
- Recall is corpus-dependent: AssetHarvester re-ran baselines on 188 repos / 2,114 secrets and reports Gitleaks precision 0.21 / recall 0.02, TruffleHog 0.19 / 0.40. https://arxiv.org/abs/2403.19072
- Meli et al. (NDSS 2019): leakage affects over 100,000 public repos; secrets removed by history rewriting were still recoverable. https://www.ndss-symposium.org/ndss-paper/how-bad-can-it-git-characterizing-secret-leakage-in-public-github-repositories/
- "What are the practices for secret management" (Basak et al.): not retrieved **(unverified)**.

## 4. PII detection

- **Microsoft Presidio**: MIT; regex, checksum, context and NER recognizers plus anonymizer operators. Its FAQ states there is no guarantee it finds all sensitive information. https://github.com/microsoft/presidio · https://microsoft.github.io/presidio/faq/
- **GLiNER**: Apache-2.0 zero-shot span NER with arbitrary labels. https://github.com/urchade/GLiNER · https://arxiv.org/abs/2311.08526
- **urchade/gliner_multi_pii-v1**: Apache-2.0, fine-tuned from `gliner_multi-v2.1` on synthetic PII; no metrics on its card. https://huggingface.co/urchade/gliner_multi_pii-v1
- **knowledgator/gliner-pii-{edge,small,base,large}-v1.0**: Apache-2.0, 60+ categories. Self-reported F1 on `synthetic-multi-pii-ner-v1`: edge 75.50, small 76.84, base 80.99 (P 79.28 / R 82.78), large 83.25; `urchade/gliner_multi_pii-v1` 76.86 on the same set. Base ONNX is ~330 MB FP16 / 197 MB UINT8. https://huggingface.co/knowledgator/gliner-pii-base-v1.0
- **nvidia/gliner-PII**: strict F1 0.70 (Argilla PII), 0.64 (AI4Privacy), 0.87 (Nemotron-PII). License is stated as NVIDIA Open Model License on Hugging Face but Apache-2.0 on a NIM page; treat as **unverified**. https://huggingface.co/nvidia/gliner-PII
- **PII in code: StarPII / bigcode-pii-dataset**: encoder NER with six classes (names, emails, keys, passwords, IP addresses, usernames); the StarCoder paper reports about 90% F1 from 22,950 annotated entities in 12,000 files, annotated by 1,399 crowd-workers. Usernames were dropped from redaction because of error rates. Model card per-class F1 (NER vs regex): email 89 vs 82, IP 59 vs 72, key 73 vs 5 (column alignment **secondary**). Gated; licence restricts use to PII removal and bars redistribution. https://huggingface.co/bigcode/starpii · https://arxiv.org/abs/2305.06161

All of these numbers are on natural language or isolated code files; none covers commit metadata, git history or cross-file consistency.

## 5. Privacy theory

- **GDPR Art. 4(5) / Recital 26**: pseudonymised data that can be attributed to a person with additional information remains personal data; identifiability is judged by "all the means reasonably likely to be used" (cost, time, technology). Only anonymous information falls outside the regulation. https://gdpr-info.eu/recitals/no-26/ · https://gdpr-info.eu/art-4-gdpr/
- **Quasi-identifiers**: Sweeney estimated 87% of the US population is unique on {5-digit ZIP, gender, date of birth} **(secondary)**; k-anonymity (Sweeney 2002) requires each record to be indistinguishable from at least k−1 others on quasi-identifiers (not re-fetched). https://www.eff.org/deeplinks/2009/09/what-information-personally-identifiable
- **Narayanan and Shmatikov**: with 8 ratings (2 possibly wrong, dates within 14 days) 99% of Netflix Prize records were unique; removing direct identifiers did not prevent linkage. https://arxiv.org/abs/cs/0610105
- **TAB** (Pilán et al. 2022): 1,268 ECHR cases annotated with direct vs quasi-identifiers. Metrics: entity-level recall on direct identifiers (ER_di) and on quasi-identifiers (ER_qi), plus a utility-oriented precision weighted by token informativeness (exact weighting not re-checked). https://arxiv.org/abs/2202.00443 · https://github.com/NorskRegnesentral/text-anonymization-benchmark
- **Format-preserving encryption**: NIST SP 800-38G approved FF1 and FF3; after cryptanalysis FF3 was revised to FF3-1 and then removed in the Rev. 1 second public draft (Feb 2025). Keyed FPE or HMAC gives deterministic, format-valid pseudonyms. https://csrc.nist.gov/pubs/sp/800/38/g/r1/2pd

## 6. Code privacy, memorization and anonymization

- Carlini et al. (2021): over 600 verbatim training sequences extracted from GPT-2, including PII. https://arxiv.org/abs/2012.07805
- Carlini et al. (2023): extractable memorization grows log-linearly with model size and data duplication. https://arxiv.org/abs/2202.07646
- CodexLeaks (Niu et al., USENIX Security 2023): about 8% (43) of constructed prompts to Copilot yielded privacy leaks, including indirect leaks about related people. https://www.usenix.org/conference/usenixsecurity23/presentation/niu
- Huang et al. (FSE 2024): 2,702 valid-format secrets from 8,127 Copilot suggestions; at least 3.6% (Copilot) and 5.4% (CodeWhisperer) were real strings from GitHub. https://arxiv.org/abs/2309.07639
- Mitigation at training time: PrivCode (DP synthetic code) https://arxiv.org/abs/2512.05459; Surprise Masking (likelihood-based filtering, notes that coding style can attribute code to a user and is missed by PII scrubbers) https://arxiv.org/abs/2610.22988; a study of PII leakage by type in code models https://arxiv.org/abs/2512.07814. These three were seen only as search summaries **(secondary)**.
- StarCoder and Granite Code redact with StarPII by replacing entities with placeholder tokens (synthetic values for IPs). https://arxiv.org/abs/2405.04324
- No paper was found that anonymizes a whole repository (code, history, metadata) while verifying that executable task rewards are preserved.

## Implications for RepoShield design

- Emit HUD-native artifacts: a `coding_task(...)`-style template with `base_ref`, `test_patch`, `test_command`, `fail_to_pass`, `pass_to_pass`, so a sanitized repo is directly runnable with `hud eval`.
- Define utility as reward invariance: the same F2P/P2P test IDs must have the same outcomes before and after sanitization, on both the base commit and the reference fix.
- Ensemble secret detectors and add entropy and context rules; published recall ranges from 2% to 88% depending on corpus, so no single scanner is sufficient. Prefer MIT/Apache tools; TruffleHog's AGPL affects bundling.
- Treat git history and metadata (author names, emails, commit messages, issues, PRs) as first-class surfaces; deleted secrets persist in history, and DataVendor exposes contributors and history to buyers.
- Use deterministic keyed pseudonyms (HMAC or FPE-style, format-preserving) so one entity maps to one surrogate across files, history and tests; this keeps tests and imports consistent.
- Report the result as pseudonymization, not anonymization, unless the mapping key is destroyed and quasi-identifier risk is assessed; Recital 26 sets the bar.
- Measure privacy TAB-style: separate recall for direct identifiers and quasi-identifiers, plus a residual-leak scan and a re-identification probe.
- Handle organizational identifiers (internal hostnames, package namespaces, project codenames) with custom dictionaries; generic PII models do not cover them.
- Run NER on comments, docs and string literals, not identifiers, to limit false positives that break builds (StarPII dropped usernames for this reason).

## Gaps this project addresses

- DataVendor states that PII removal and secrets cleanup are available but publishes no method or metrics; there is no open, measurable reference pipeline.
- Existing detectors are evaluated on isolated files or prose, not on whole repositories with history, and never jointly with task utility.
- No public benchmark pairs privacy metrics (direct/quasi-identifier recall) with reward preservation (F2P/P2P invariance) for coding-agent environments.
- Organizational identifiers and stylistic or structural quasi-identifiers in code are largely unaddressed by current PII tooling.
