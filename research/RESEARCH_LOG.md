# RepoShield Research Log

Append-only journal. Each experiment: ID, hypothesis, config, dataset version, metrics, failure modes, decision, next action.
A fresh agent can resume from the latest entry plus `FINAL_STATUS.md`.

---

## 2026-11-30 — Session 0: environment and constraints

**Local machine:** Apple M2, 8 CPU, 8 GB RAM, ~21 GB free disk. Python 3.12 via `uv`. Docker CLI present.

**Pod (existing, user-authorized, not provisioned by this project):** RunPod `<existing-pod>`, 1× NVIDIA RTX PRO 4500 Blackwell (32 GB), 64 vCPU, 251 GB RAM.
- Root overlay disk is 98% full (~1.2 GB free). `/workspace` is an S3-backed FUSE mount (geesefs): slow for many small files. `/dev/shm` (29 GB) is `noexec`.
- Decision: venvs on `/root/rs-venv` (small); repo working copies on `/dev/shm/rs`; results copied back to the Mac.
- The pod hosts unrelated models/data (`/models/*`, `/opt/pii_eval`, `/root/student`). **These are not used, read or modified by this project** (brief §16: no proprietary code/data/weights).
- No spending limit configured → no new billable resources are created. Only the existing pod is used. The pod is not stopped by this project (it was not created by it and may serve other workloads).

**Upstream repository:** django-oscar, commit `a5ed3c9c17d4cf6ee18aa9795b493172416ab68b` (v4.2.2, 2026-10-28), BSD-3-Clause. 830 .py files, 185 test modules.
- Install: Django 5.2.19, extras pinned per upstream `test` extra (minus lint/tox tools).
- Upstream test settings default to Postgres; we run with `DATABASE_ENGINE=django.db.backends.sqlite3 DATABASE_NAME=:memory:`.

### B0-orig — original upstream test suite (before any modification)
- Mac, `pytest -n 6`: **1801 passed, 9 failed, 2 skipped, 104 subtests passed in 845 s.**
- The 9 failures are pre-existing and SQLite-specific (concurrent order placement, treebeard category moves, checkout thank-you view). They are recorded as the baseline failure set; utility is measured relative to it.
- Raw output: `results/b0/oscar_original_tests.txt`.

---

## Pre-registered definitions (written before any detection experiment)

**Threat model.** A repository owner licenses a codebase (code, config, data fixtures, docs, git history, issue/PR exports) to a third party for agent training or evaluation. The adversary is the licensee, or anyone who obtains the artifact. They have full read access to every file and every git object, plus public auxiliary data (a synthetic "voter-roll" population in our experiment). They do not have the sanitizer's secret key. Out of scope: memorization attacks on models trained on the data, and side channels in build artifacts not shipped.

**Sensitive entity categories.** DIRECT (person name, email, phone, street address, customer/account ID, IBAN, payment card), QUASI (DOB/age, occupation, region/postcode, organizational affiliation, dates), SECRET (API keys, tokens, passwords, DB URLs with credentials, private keys, webhooks), ORG (internal hostnames/URLs, fictional customer company names, project codes, internal service names).

**Critical leakage (primary privacy constraint).** A *critical* entity is any SECRET or any DIRECT identifier. An entity *leaks* if any of its registered surface forms (exact string, case-insensitive, min length 4; partial forms such as surname-only or username variants are registered by the generator when distinctive) can be found anywhere in the released artifact: working-tree files, every blob/commit message/author field in git history, or pipeline logs/reports shipped with the artifact.
**Critical leakage rate (CLR)** = leaked critical entities / critical entities. Target constraint: **CLR ≤ 1%** on the dev split.

**Artifact-level leakage** = fraction of files that contain at least one surviving critical surface form.

**Utility (primary objective).** Measured by executing, not by text similarity:
1. U-syntax: % of Python files that still parse; % of JSON/YAML/TOML/CSV files that still parse.
2. U-fixture: injected Django fixtures load (`loaddata`) and referential integrity holds.
3. U-tests: pass rate of the company-layer test suite plus the upstream suite (relative to B0 failures).
4. U-task: coding-agent tasks, where the reference solution earns the same reward in the original and sanitized variants, and a known-incorrect solution is rejected in both.
5. U-semantic: entity consistency (one original entity → one replacement everywhere) and distinctness (different entities → different replacements).

**Re-identification threat model** (experiment E-reid): the attacker holds a synthetic auxiliary population table (name + quasi-identifiers) and the released customer export. They link records by exact match on the quasi-identifier tuple. Success = a released record matched to exactly one auxiliary record, and that record is the true person.

---

## E0 — Benchmark construction (dataset v1)
**Hypothesis:** A controlled layer of synthetic company content over a real upstream repo gives ground truth complete enough to measure leakage, and company tests that bind to entity values make utility measurable by execution.
**Config:** `python -m reposhield.bench.build --split {dev,test}`. dev = family A, seed 11. test = family A (fresh entities, seed 23) + family B (held-out formats).
**Result:** dev has 555 entities (405 critical; DIRECT 392 / QUASI 116 / SECRET 13 / ORG 21 / HARD_NEGATIVE 13), 1397 mentions, 25 injected files, 2 entities that exist only in git history. test has 622 entities (445 critical), 38 injected files. The unsanitized company tests pass 22/22 (dev) and 26/26 (test).
**Integrity note:** family B (`templates_b.py`) was written *before* any detector or transformer existed. Rule for all later work: **no detector rule may target a family-B format specifically.** The held-out set was still authored by the same agent as the method, so it is "unseen during tuning", not blind. This is a stated limitation.
**Bug found while building:** my reimplementation of Oscar's address hash was wrong. Fixed by mirroring `AbstractAddress.generate_hash` exactly (salutation, line1..4, postcode, country printable name).

## E1 — B1 deterministic patterns vs full rule set (dev)
| config | mention R | P (injected) | HN FPR | secret R |
|---|---|---|---|---|
| B1 patterns + validators | 0.537 | 0.997 | 0.079 | 0.60 |
| + key context + entropy + internal hosts | 0.868 | 0.980 | 0.105 | 0.95 |
**Failure modes:** names without structural context, usernames, org/vendor names, project codes, customer IDs in prose. Upstream collateral: 1,022 `package-lock.json` SRI digests caught by the entropy rule (later fixed with an SRI-prefix rule). Real upstream translator emails in `.po` files are counted as collateral by benchmark definition.

## E2 — B2 established tools (dev)
| tool | mention R | P (injected) | HN FPR | secret R | time |
|---|---|---|---|---|---|
| gitleaks 8.30.1 (default rules) | 0.009 | 1.00 | 0.00 | 0.60 | 3 s |
| detect-secrets 1.5 (default plugins/filters) | 0.010 | 0.79 | 0.08 | 0.70 | 97 s |
| Presidio 2.2 (en_core_web_lg) | 0.652 | 0.653 | 0.53 | 0.05 | 74 s |
| GLiNER `urchade/gliner_multi_pii-v1` @0.5 | 0.659 | 0.485 | 0.53 | 0.15 | 65 s GPU (28k chunks) |
**Negative result / methodology fix:** my first detect-secrets wrapper called `scan_line` directly, which bypasses the tool's file-type filters (2.9M spans). It was replaced by the tool's per-file scanner. The pooled `scan_files` path hangs under macOS spawn, so the scan is sequential.
**Observation:** GLiNER has the best person-name recall (PERSON_NAME 0.90) but is very noisy on code (labels identifiers as usernames/orgs) and fires on the upstream licence/attribution names.

## E3 — B3 hybrid detector iterations (dev)
B3 = rules + filtered GLiNER (PERSON ≥0.5 with a Unicode-aware name shape; ORG ≥0.7 with corporate suffix) + repository-level entity resolution (variants: name forms, usernames, email local parts, org domains/slugs, identifier prefixes, learned ID shapes) + attribution allowlist + code guard.
| version | mention R | P (inj) | HN FPR | critical entity R | notes |
|---|---|---|---|---|---|
| v1 | 0.972 | 0.894 | 0.079 | 0.988 | junk SECRET propagation from upstream code (`models.CharField`); Latin-1-only name regex missed Š/ř/ę names |
| v2 | 0.998 | 0.934 | 0.026 | 0.998 | + SQL column-aware cells, Unicode names, SRI filter, dictionary-word guard on surname propagation, full internal URLs on org domains, project-code key |
| v3 | 0.999 | 0.995 | 0.026 | 1.000 | propagate only high-confidence (≥0.85) secret-like values; entropy-context tokens must contain a digit and not look like code |
**Decision:** keep repository-level propagation. It is the component that recovers usernames, bare domains in config lists and surnames in prose.

## E4 — First end-to-end sanitization (dev, B3 + pseudonymization + history rewrite)
Execution exposed three bugs that static detection metrics did not show:
1. **Code identifier rewritten as a secret** (`token_generator=default_token_generator` matched the unquoted KV regex). Oscar failed to import, so the company tests collected 0 tests. Fix: KV values in Python/JS must be quoted, and a **code guard** drops spans on Python code tokens (only org identifier-prefix renames are allowed, because they are applied consistently).
2. **URL userinfo misread as an email** (`password@db-host`), and the **percent-decoding canonicalization** was applied to raw secrets (a raw `%76` decoded to `v`). Fix: email matches inside `scheme://user:` are skipped, and only URL_CREDENTIAL values are decoded before mapping and re-encoded after.
3. **Name-part consistency**: uppercase usernames were mapped as surnames, and standalone `first_name` fields were not detected, so fixture and test names diverged. Fix: username parsing first, and PERSON_FIRST/PERSON_LAST labels mapped component-wise.
Plus a surrogate-aliasing guard: a surrogate may never equal another detected original value. This removed 4 coincidental DOB "leaks".
**Result:** critical leakage 0/405, any-category leakage 0, Python/JSON/YAML/TOML validity 1.0, company tests 21/22. The remaining failure is the **pre-registered derived-value test** (a stored address hash goes stale when the address is pseudonymized). Consistency 0.97, 0 replacement collisions.

## E5 — Detector × transformation matrix (dev, history=rewrite), first pass
Same detector, different transformations (B1 patterns only):
| transform | CLR | company tests | python valid |
|---|---|---|---|
| redact | 0.570 | 10/22 | 1.000 |
| typed placeholders | 0.570 | 13/22 | 1.000 |
| consistent pseudonymization | 0.570 | 18/22 | 1.000 |
| context (pseudo + k=5 generalization) | 0.570 | 17/22 | 1.000 |
Established tools + redaction: Presidio rewrites code tokens (Python validity 0.59, the test suite cannot even be collected). Even the few edits by gitleaks + detect-secrets break imports under redaction, while the same spans under pseudonymization keep 21/22. B3 + redact/typed: CLR 0 but Python validity 0.9976. The org identifier-prefix rename (`X_ACCOUNT`) becomes `[REDACTED]_ACCOUNT` / `<ORG_1>_ACCOUNT`, which is invalid syntax, so 0 tests run.
**Supported (dev):** with detection held fixed, utility is ordered pseudo > context > typed > redact.

## E6 — Upstream test-suite noise and the confirmation protocol
The parallel (xdist, 30 workers) upstream suite on the shared pod is flaky: 9–35 failures across 4 identical runs of the unsanitized repo. The master also hung twice. **Protocol:** run in parallel, rerun every failing test serially, count only failures that reproduce, and compare against the pod B0 failure set. The unsanitized injected repo has 0 new upstream failures under this protocol. A 7-minute timeout with up to 2 retries guards against hangs.

## E7 — Collateral analysis and LLM routing (dev)
Hybrid v3 modified 4,021 spans in upstream files. 2,309 came from GLiNER labelling the UI string "Attribute Option Group" as ORG (suffix "Group") and propagating it into `.po` files, and 699 from "Order Placed" → PERSON.
| routing | recall | P(inj) | HN FPR | upstream collateral | LLM calls |
|---|---|---|---|---|---|
| no filter | 0.9985 | 0.9923 | 0.026 | 4021 | 0 |
| dictionary-word filter | 0.9985 | 0.9923 | 0.026 | 1707 | 0 |
| LLM selective (GLiNER score in [0.3,0.9)) | 0.9985 | 0.9923 | 0.026 | 4002 | 197 |
| **LLM on all NER candidates** | 0.9985 | 0.9923 | **0.000** | **1647** | 525 |
| dictionary + LLM selective | 0.9985 | 0.9923 | 0.026 | 1692 | 175 |
LLM = Qwen2.5-Coder-7B-Instruct, bf16, on an RTX PRO 4500 Blackwell. p(YES) is read from next-token logits, with no generation. 525 candidates take 18.3 s, 145k prompt tokens, 18.4 GB peak.
**Negative result:** confidence-based selective routing does not work here. The damaging NER errors are *high-confidence* (≥0.9), so they never reach the uncertain band.
**Decision (frozen before any test-split evaluation):** primary method **B3-LLM** = hybrid with no dictionary filter and LLM adjudication of every neural PERSON/ORG candidate. **B3** (dictionary filter, CPU-only) is kept as the cheap variant. Caveat: the dictionary heuristic is flattered by the benchmark, since the synthetic names come from non-English locales and an English-word name ("Rose Baker") would be dropped. The LLM does not share that bias.

## E8 — Blind held-out family C
To address "held-out set authored by the method's author", a separate agent with **no access** to detector, transformer or pipeline code wrote family C. It has 12 files: Dockerfile, Terraform tfvars + heredoc RSA key, GitHub Actions workflow, nginx basic-auth, crontab, Django data migration, .po headers, rST runbook/changelog, .eml with RFC 2047 encoded names, HAR capture with URL-encoded and nested JSON PII, and Java .properties with \uXXXX escapes. Secrets appear only in base64, base32, hex, ROT13 or reversed form. There are 5 hard negatives. The split is `test_c` (seed 31, families A+C): 610 entities, 441 critical. GLiNER spans and LLM decisions were computed, but no detection or leakage result was inspected before freezing.

## E9 — Execution moved to the pod; full dev grid (final code)
The 8 GB Mac was swapping (matrix process resident set 19 MB, 841M swap-outs, an unrelated Docker VM also running), at ~5 min per configuration. The grid now runs on the pod CPUs with `scripts/run_parallel.py` (16 workers, 41 configurations in ~3 min). **Reproducibility bug found:** the pod has no `/usr/share/dict/words`, so the dictionary-dependent logic would have behaved differently across machines. The word list is now bundled in `src/reposhield/data/words.txt`. Every dev number below comes from one fresh run with identical code. (Earlier local results are archived in `results/matrix_local_old/` and not used.)

Dev headline (history=rewrite unless noted; company tests out of 22):
| config | recall | P | HN FPR | CLR | py valid | tests |
|---|---|---|---|---|---|---|
| none (unsanitized copy) | 0 | – | 0 | 0.995 | 1.000 | 22 |
| B1 + redact / typed / pseudo / context | 0.533 | 0.997 | 0.08 | 0.570 | 1.000 | 10 / 13 / 18 / 17 |
| B2 gitleaks+detect-secrets + pseudo | 0.013 | 0.810 | 0.08 | 0.975 | 1.000 | 21 |
| B2 Presidio + pseudo | 0.650 | 0.666 | 0.53 | 0.575 | 0.638 | 0 |
| B2 union of tools + redact | 0.859 | 0.486 | 0.68 | 0.289 | 0.555 | 0 |
| B3-LLM + redact / typed | 0.999 | 0.992 | 0.00 | 0.000 | 0.9976 | 0 / 0 |
| **B3-LLM + pseudo** | 0.999 | 0.992 | 0.00 | **0.000** | 1.000 | **21** |
| B3-LLM + context k=2 / 5 / 10 | 0.999 | 0.992 | 0.00 | 0.000 | 1.000 | 21 / 20 / 20 |
| B3-LLM + pseudo, history **keep** | – | – | – | **1.000** | 1.000 | 21 |
| B3-LLM + pseudo, history squash / none | – | – | – | 0.000 | 1.000 | 21 |
Ablations (B3 + pseudo): −key-context CLR 0.279 · −propagation CLR 0.067, tests 17 · −GLiNER CLR 0.000 (any-leak 0.006) · −attribution allowlist HN FPR 0.47.

## E10 — Re-identification (dev) and the k-anonymity ladder fix
Attack: 100 released rows vs a 2,500-person synthetic auxiliary table.
**First ladder failed:** per-row rungs (year → decade → suppress) suppressed 100% of rows at k=5. It was replaced by a global ladder (district→area→suppressed column-wide; DOB→year→decade; gender kept→suppressed) that takes the first rung leaving ≤10% of rows in classes smaller than k.
| release | naive re-id | scheme-aware re-id | expected linkage | rows suppressed | age-band L1 |
|---|---|---|---|---|---|
| original | 1.00 | 1.00 | 1.00 | 0 | 0 |
| redact / typed | 0 | 0 | 0.02 | 1.00 (DOB destroyed) | 2.00 |
| pseudo (DOB shifted within year) | 0 | **0.44** | **0.68** | 0 | 0.06 |
| context k=2 | 0 | 0 | 0.00 | 0 | 0.22 |
| context k=5 / k=10 | 0 | 0 | 0.00 | 0.03 | 0.28 |
**Supported:** pseudonymization alone does not prevent linkage on quasi-identifiers. 44% of rows are uniquely re-identified by an attacker who knows the scheme. Context-aware generalization removes the linkage at k=2 with no suppression.

## E11 — Agent-task reward validity (dev)
The first run exposed a harness bug: the new-feature task's stub could not be applied because the function did not exist yet. Fixed by appending the stub. On the original repo, all 4 tasks are valid: reference = 1.0, no-change = 0, wrong fix ∈ {0, 0.67}.
Finding: context k=5 invalidates every task, because its 3 suppressed export rows break a pass-to-pass analytics test. k=2 is added as a task variant. B1 + pseudo also invalidates every task, because inconsistently detected entities break pass-to-pass tests.

## E12 — Held-out `test` split (frozen method; families A' + B), first and only look
| config | recall | P | HN FPR | CLR | secret leak | tests /26 |
|---|---|---|---|---|---|---|
| B2 union + pseudo | 0.856 | 0.520 | 0.70 | 0.364 | 0.18 | 0 |
| B1 + pseudo | 0.526 | 0.992 | 0.11 | 0.562 | 0.50 | 22 |
| B3 + pseudo | 0.984 | 0.990 | 0.11 | 0.007 | 0.05 | 24 |
| **B3-LLM + pseudo** | 0.984 | 0.991 | 0.09 | **0.009** | 0.05 | **24** |
| B3-LLM + context k=2 | 0.984 | 0.991 | 0.09 | 0.009 | 0.05 | 24 |
Post-freeze error analysis (no tuning on test):
- The secret split by implicit Python string concatenation leaks: it is never contiguous.
- 6/114 DOB in unseen formats ("3 March 1984", dd.mm.yyyy under a German header) and 3/7 org domains leak.
- 3/120 person names leak with B3-LLM vs 2/120 with B3: the LLM rejected one true name. **B3-LLM's dev advantage (HN FPR, collateral) does not translate into lower leakage on held-out data.**
- New utility failure: a base64-encoded k8s secret is replaced by random base64 text, so the decoded value no longer has the live-key shape (`test_k8s_secret_decodes_to_live_key`). Encoded values need decode → transform → re-encode. Future work, not fixed on test.

## E13 — Agent evaluation (dev, matched variants)
Qwen2.5-Coder-7B-Instruct, single-turn single-file agent (task description + target file → full file). Temperature 0.7, top-p 0.95, 5 samples per task, same seed for every variant. 16 prompts × 5 samples took 216 s on the GPU and generated 41k tokens.
| variant | success (reward = 1) | mean reward | per task (vip / db / region / profile) |
|---|---|---|---|
| original | 10/20 | 0.55 | 0.4 / 1.0 / 0.6 / 0.2 |
| B3-LLM + pseudo | 9/20 | 0.50 | 0.2 / 1.0 / 0.6 / 0.2 |
| B3-LLM + context k=2 | 9/20 | 0.50 | 0.2 / 1.0 / 0.6 / 0.2 |
| B3-LLM + redact | 0/20 | 0.00 | 0 / 0 / 0 / 0 |
A difference of one sample (vip-tier-case: 2/5 vs 1/5) is within noise at n=5; **no significant difference is claimed**. Under redaction no solution can be rewarded, because the pass-to-pass suite cannot run. This measures agent performance on matched environments, not training utility.
Task validity (v1, dev): original 4/4, B3-LLM + pseudo 4/4 (rewards identical to the original, incl. the wrong fix's partial 0.67), context k=2 4/4, context k=5 0/4 (suppressed rows break a P2P test), redact / typed / B1 + redact / B1 + pseudo 0/4.

## E14 — Blind held-out `test_c` with the frozen v1 method (first look)
| config | recall | P | HN FPR | CLR | secret leak | tests /22 |
|---|---|---|---|---|---|---|
| B2 union + pseudo | 0.848 | 0.504 | 0.72 | 0.315 | 0.12 | 0 (py valid 0.62) |
| B1 + pseudo | 0.523 | 0.983 | 0.17 | 0.569 | 0.52 | 18 |
| B3 + pseudo | 0.970 | 0.983 | 0.13 | 0.032 | 0.20 | 21 |
| **B3-LLM + pseudo** | 0.969 | 0.983 | 0.11 | **0.034** (15/441) | 0.20 | 21 |
**The pre-registered ≤1% CLR target is violated on the blind split.** Every leaked subtype maps to a family-C format:
- secrets only in base32, hex, ROT13 or reversed form (generic token 2/2, Slack bot 1/1, Django secret 1/2, DB password reversed 1/1);
- compact lowercase IBANs (2/17);
- RFC 2047-encoded and `\u`-escaped names and "SURNAME First" forms (6/120);
- phone with extension, multi-line uppercase address, `date(Y, M, D)`.
Family C has 48 critical entities, so roughly 15/48 ≈ 31% of the blind family's critical entities leak (inferred from subtypes; measured exactly for v2). **Conclusion:** the method generalizes well to unseen *files* in known encodings, but not to *encodings* it has no decoder for. Encoding-aware detection is the most important next step.

## E15 — Upstream test suite exposes collateral breakage → method v2 (dev-driven fixes only)
Running the full upstream suite on the frozen B3-LLM + pseudo output (dev) gave **3,630 setup errors**. The company-test metric had hidden this. Root causes and fixes, each found by executing dev outputs:
1. The `phonenumbers` matcher took the digit run `0123456789` (in `allowed_chars`) for a phone number, and the phone surrogate turned the US number `+12125555555` into an invalid `+0163…`. Oscar's test factories raise on it. **Fix:** reject digit runs; numbering-plan-preserving surrogates (UK → Ofcom London drama range 020 7946 0xxx, which libphonenumber treats as *valid*; other countries keep country code + prefix and change the last 4 digits).
2. The xdist runner itself was unreliable (`KeyError: WorkerController`, lost workers, hangs). **Fix:** `scripts/sharded_pytest.sh` runs 24 independent serial pytest shards, and only failures confirmed by a serial rerun count.
3. After fix 1: 39 confirmed new upstream failures. **Fixes:** card surrogates keep the 6-digit IIN (card-type sniffing depends on it); standalone first/last-name values are rewritten only if linked to a resolved full-name entity. → 24 failures.
4. The remaining failures were *public upstream test data* treated as sensitive ("Owen Davies", "1 King Road", `person@example.com` used as a password value). **Fixes:** a key named like "password" whose value is an email address is not a credential; **upstream-aware scoping** (`--public-base`): spans on lines byte-identical to the same file in the public upstream the repo forked are not rewritten (the leak scan still covers everything). → **1 failure, which is a known SQLite/treebeard failure in the Mac B0 list → 0 new upstream failures attributable to sanitization.**
**Decision:** freeze **v2** = v1 + fixes 1, 3, 4. Two deployment modes: generic (no upstream known) and `+base` (fork of a known public upstream). None of these fixes used held-out results; v1 held-out numbers are archived in `results/v1_frozen/` and reported next to v2.
**Not fixed (deliberately):** the demo revealed that JSON `\u`-escaped names are missed by the CPU-only path. Family C contains `\u` escapes, so fixing this before scoring v2 on test_c would contaminate the blind evaluation. It is listed as future work.

## E16 — Final v2 evaluation on all splits
- **Privacy:** identical to v1 on held-out data. CLR: dev 0/405, test 4/445 (0.9%), test_c 15/441 (3.4%). On test_c, **11/48 critical family-C entities leak (23%)**, measured with the post-hoc breakdown in `results/posthoc_leak_test_c.json`. Upstream-aware scoping raises precision (dev 0.992 → 0.995) and does not change leakage.
- **Upstream suite (dev, v2 + scoping):** pseudo and context k=2 both have 0 new upstream failures.
- **Task validity (v2):**
  - dev: pseudo 4/4, k=2 4/4, k=5 0/4, redact/typed/B1 0/4.
  - test: original 4/4, every sanitized variant 0/4. The cause is a single P2P regression (base64 k8s secret, E12); with the strict reward it invalidates every task. **Negative result:** reward validity is only as good as the weakest P2P test; encoding-aware transformation is required before held-out tasks are usable.
- **Re-identification (v2):**

  | release | dev | test | test_c |
  |---|---|---|---|
  | pseudo | 0.44 | 0.50 | 0.48 |
  | context k=2 | 0.00 | 0.01 | 0.02 |

  No rows are suppressed at k=2.
- **LLM routing replicates on test/test_c:** collateral 1605/1599 (LLM-all) vs 1690/1687 (dictionary) vs 4006/4003 (no filter). Hard-negative FPR 0.091/0.109 vs 0.114/0.130. Critical-entity recall cost −0.2 pp. Selective routing has no effect.
- **HUD export:** 4 validated dev tasks were exported as `coding_task`-style specs (`results/hud_export_example/`). They were not executed on the HUD platform.
- **Pod disk incident:** the `/dev/shm` RAM disk filled (sanitized outputs + task bundles + the 16 GB model), and task workers died silently. Model weights were deleted after all LLM work was complete. Task validation was rerun in parallel, one process per variant.

## E17 — Encoding-aware layer (v3) and a second blind split (family D)
**Motivation:** the largest measured weakness. Encoded-only values caused most test_c leaks, and a re-randomized base64 key broke a held-out P2P test, which invalidated every held-out task.
**Method (v3):** `detectors/encodings.py`.
- Candidate tokens per codec: base64, base64url, base32, hex, percent, `\u` escapes, RFC 2047; ROT13 and reversal only behind a cheap credential-marker prefilter.
- A decoding is accepted only if the decoded text triggers a high-precision detector, or contains a confidently resolved repository entity. For ROT13/reversal only strong secret patterns count, and emails don't, since both preserve email shape.
- Transformation: decode → pseudonymize inner spans with the shared mapping → re-encode with the same codec.
**Bug found during development:** the first version flagged 908 plain emails as "ROT13-encoded" (ROT13 of an email is still email-shaped). Fixed as described above before any evaluation.
**Protocol:** v3 was motivated by test/test_c failures, so **test and test_c are not blind for v3**. A new independent agent authored **family D** (`test_d`, seed 47, 12 files: Kotlin/Swift configs, Ansible inventory, kubeconfig, .npmrc, SQL migration, EU returns CSV, HTML email template, Sentry event, meeting notes, Slack export, OpenAPI spec, with about half the values written in transformed forms). It had no access to the method and was not told which encodings v3 handles. v3 was frozen before test_d was built.

| split | v2 CLR | v3 CLR | v2 tests | v3 tests | v2 valid tasks | v3 valid tasks |
|---|---|---|---|---|---|---|
| dev | 0/405 | 0/405 (0 encoded spans → identical output) | 21/22 | 21/22 | 4/4 | 4/4 |
| test (not blind for v3) | 4/445 | 4/445 | 24/26 | **25/26** | 0/4 | **4/4** |
| test_c (not blind for v3) | 15/441 (C: 11/48) | **12/441** (C: 8/48) | 21/22 | 21/22 | – | – |
| **test_d (blind for v2 and v3)** | **21/447** (D: 13/49) | **21/447** (D: 13/49) | 21/22 | 21/22 | – | – |
B2 union on test_d: CLR 0.320, code broken. B1: 0.570.
**Results:**
1. The encoding layer fixes the known held-out utility failure: the base64 key now decodes to a well-formed surrogate key, the P2P test passes, and all 4 held-out tasks become valid with rewards identical to the original. It also removes 3 known-format leaks.
2. **On the blind family D it changes nothing** (CLR 4.7% for v2 and v3). The earlier v3 gains are gains on *known* encodings.
3. **New generalization failure, visible only with a new seed:** the test_d vendor is "Marlin & Pike". The org-slug surrogate deliberately preserves English dictionary words ("Freight", "Dental"), so a vendor whose distinctive name *is* a dictionary word is never renamed: all 7 internal hosts, 9 internal URLs and the vendor name leak. The dictionary-word design choice was flattered by the dev/test seeds. Not fixed: test_d has now been used as a blind set.
4. Family-D critical leakage is 13/49 (27%), comparable to family C (23% under v2). Blind estimate of critical leakage on genuinely novel artifacts: roughly **a quarter of critical entities in novel files**, against ~0% in familiar formats.
**Final method designation:** v3 (= v2 + encoding layer). It is ≥ v2 on every split measured. The upstream suite was not rerun for v3 on test/test_c/test_d (the pod environment had been removed). On dev, v3 output is identical to v2, so dev upstream = 0 new failures carries over.

---
# Sprint 2 (2026-12-01): integrity audit, HUD SDK integration, generalization, blind split E

## E18 — Integrity audit of every reported number
An auditing agent traced each quantitative claim in the docs to a stored raw output (details: `research/AUDIT.md`). Main corrections:
- **"3,630 upstream tests broken"** → 3,630 is pytest's *error* count, and a test can error at setup and at teardown. The suite has 1,812 upstream tests (+22 company tests = 1,834). In the v1 run only 352 passed.
- **"Blind leaks are mostly encoded secrets"** → on test_c, 5 of the 15 leaked critical entities were secrets and 10 were direct identifiers.
- **"~0–1% in familiar formats"** → on test_d, family-A entities leaked 8/398 = 2.0%.
- **The CLR ≤ 1% target was pre-registered for dev only** (transcript 17:07Z, before the first evaluation at 17:25Z). Applying it to held-out splits is an extension.
- **Two upstream rows (v1 frozen; after the phone fix) have no stored raw file.** Only transcript output exists, because the file was overwritten.
- **Baseline fairness:** the B2 tools never received the code guard. → E18b.

## E18b — Fairness control: B2 union + code guard
The same Python code guard B3 uses was added to the union of the four tools (`B2-union+guard`, pseudo, rewrite). Python validity rose from 0.62 to 0.92, but the company tests still fail to collect on every split (0 tests). CLR was unchanged: 0.358 / 0.364 / 0.320 on dev / test / test_d. With redaction, CLR on test_d was 0.271. **Conclusion:** the guard explains part of the breakage, not all of it. The union's edits to strings, fixtures and config values still break the code, and its leakage is unaffected.

## E19 — Upstream suite for v3 on the held-out splits (Priority 0)
The pod environment had been removed, so the Oscar test environment was recreated on the Mac (`configs/oscar-test-requirements.txt` + Oscar's install requirements, Python 3.11). `scripts/sharded_pytest.sh` was made portable (BSD `split`/`timeout`). `scripts/remote_tests.py --local PY` runs the same protocol locally: 8 serial shards, then a serial rerun to confirm failures, then the union baseline.

| run | summary | confirmed failures | new upstream failures |
|---|---|---|---|
| unsanitized test_d (local B0) | 1824 passed, 8 failed, 2 skipped | 6 | 0 |
| test, v3 + scoping, pseudo | 1827 passed, 9 failed | 7 | **0** |
| test_c, v3 + scoping, pseudo | 1822 passed, 10 failed | 4 | **0** |
| test_d, v3 + scoping, pseudo | 1812 passed, 20 failed | 4 | **0** |

Confirmed failures that are not new are the known SQLite/treebeard B0 failures plus company tests (the derived address hash).

## E20 — HUD SDK integration, executed locally
- **SDK:** the package was renamed on PyPI from `hud-python` to **`hud`**. The pin is `hud==0.6.24` (`configs/hud-requirements.txt`). Its v6 API is `Environment`, `env.workspace`, an `@env.template` async generator (yield prompt → yield `Grade`), `Task.run(agent, runtime=LocalRuntime(env))`. The skills repo and the RL guide still document the older v0.5 API.
- **Environment:** `environments/hud_env.py` defines one template, `oscar-task(split, variant, task_id)`, over the original or a sanitized variant.
  - Setup copies the variant, applies the task bug, **withholds the hidden F2P tests** and makes a one-commit repo.
  - The prompt is the variant's own task description.
  - The grade restores the hidden tests and runs F2P + P2P with the unchanged reward function.
- **Runner:** `environments/hud_run.py` uses a deterministic scripted agent that edits only through the env's `ssh` capability, applying the reference fix, a plausible wrong fix, or nothing. There is no API key, no cloud and no LLM. The runner asserts that `HUD_API_KEY` is unset.
- **Results:** `results/hud/{dev,test}.json`.

| split | variant | valid tasks | rewards ref / wrong / no-op |
|---|---|---|---|
| dev | original | 4/4 | 1 / (0, 0, 0, 0.67) / 0 |
| dev | B3-LLM + pseudo | **4/4, identical** | identical |
| dev | B3-LLM + redaction | 0/4 | reference fix scores 0 (P2P suite broken) |
| test | original | 4/4 | 1 / (0, 0, 0, 0.67) / 0 |
| test | B3-LLM-v3 + pseudo | **4/4, identical** | identical |

**Not done:** HUD's official `coding` template (needs Docker or Linux bubblewrap) was not run. No deployment, no upload.

## E21 — Generalization approach A: format-agnostic rule layer (v4)
**Diagnosis (exposed failures of test_c/test_d under v3).** The residual leaks were general gaps, not exotic encodings:
- key/value structure in syntaxes without a segmenter: crontab/Dockerfile `KEY=VALUE`, k8s `- name:`/`value:` pairs, HAR cookies, URL query values;
- hyphenated given names, which every name-shape check rejected ("Hans-Werner" fails the "lowercase after the first letter" test once the hyphen is removed);
- "LAST, First" and short forms ("Niko P.", "Cheda, P.");
- lowercase compact IBANs and uppercase street lines;
- a hex token that starts with a letter, which the identifier heuristic treated as code (the dev seed's token starts with a digit, which hid the bug);
- credentials split across literals or concatenated constants;
- HTML numeric entities, JSON-escaped slashes, integer byte arrays;
- an org-URL span that swallowed a percent-encoded email in its query string.

**Method:** `detectors/generalize.py`, plus flags in rules, hybrid and encodings. v1–v3 behaviour is unchanged when the flags are off.
- Generic key/value views feed the *unchanged* key-context rules. The credential-key vocabulary gains session/cookie/salt/passphrase/webhook/dsn.
- Generalized name shapes, plus variants for short and inverted forms. Usernames may carry a numeric suffix.
- Validators run on normalized text.
- String reassembly: joined literal chains or concatenated constants are tested against strong credential formats.
- Three extra codecs.
- URL spans stop before the query string.
- The LLM adjudicated the 3–11 additional neural candidates per split that the wider name shape admits (`llm_decisions_v4.jsonl`, under 1 s of GPU per split).

**Result (pseudo, rewrite, upstream scoping). These splits are exposed: development evidence, not blind.**

| split | v3 CLR | v4 CLR | v4 SECRET | v4 DIRECT | v4 family subgroup | tests | precision |
|---|---|---|---|---|---|---|---|
| dev | 0/405 | 0/405 | 0/13 | 0/392 | – | 21/22 | 0.995 |
| test | 4/445 | 2/445 | 0/22 | 2/423 | – | 25/26 | 0.993 |
| test_c | 12/441 | 1/441 | 0/25 | 1/416 | C 1/48 | 21/22 | 0.985 |
| test_d | 21/447 | 2/447 | 1/27 | 1/420 | D 1/49 | 21/22 | 0.997 |

Python validity is 1.000 and the hard-negative FPR is unchanged (0.00 / 0.09 / 0.11 / 0.00). Detection takes about 84 s per split (v3: about 80 s).

## E22 — Generalization approach B: independent release verification + risk-based quarantine
**Method:** `src/reposhield/gate.py` (`run_matrix.py --gate repair+quarantine`). It runs on the *released* tree, not on detector spans. Lines identical to the public upstream are ignored. It produces three kinds of signal:
- residual originals of values the pipeline replaced elsewhere, exact or separator/case-normalized;
- independent validators (e-mail, IBAN in any case or spacing, Luhn, strong credential formats) on values that are not known surrogates;
- the same checks on decoded tokens.

Repair replaces residual originals with their surrogates. Quarantine drops flagged **non-code** files and squashes history. Flagged code files are kept and listed, because dropping them breaks the build.

| config | split | CLR | SECRET / DIRECT | family subgroup | tests | quarantined | flagged, kept |
|---|---|---|---|---|---|---|---|
| v3 | test_c | 12/441 | 4/25, 8/416 | C 8/48 | 21/22 | – | – |
| v3 + gate | test_c | 10/441 | 4/25, 6/416 | C 6/48 | 21/22 | 2 files | 1 |
| v3 | test_d | 21/447 | 5/27, 16/420 | D 13/49 | 21/22 | – | – |
| v3 + gate | test_d | 14/447 | 4/27, 10/420 | D 7/49 | **13/22** | 7 files (incl. the customer fixture and two data files the company tests read) | 4 |
| v4 | test_d | 2/447 | 1/27, 1/420 | D 1/49 | 21/22 | – | – |
| v4 + gate | test_d | 2/447 | 1/27, 1/420 | D 1/49 | **19/22** | 4 files | 1 |

**Findings:**
1. Quarantine buys privacy only by deleting artifacts. On v3/test_d it removed a third of the leaks at the cost of 8 company tests, and the rejected files are **not** sanitized data.
2. **Format-preserving pseudonymization defeats mapping-free verification.** On v4/test_d the gate removed nothing that was leaking, yet quarantined 4 clean files. Their checksum-valid card surrogates and PEM-shaped key surrogates are indistinguishable from originals to any independent validator. Only the residual-original check, which needs the in-memory mapping, is reliable after format-preserving transformation.
3. Gate cost: 30–70 s per split (CPU).

**Decision:** approach B is rejected for the final configuration. Approach A (v4) dominates it: lower leakage and no utility loss. A verify-only report of residual originals remains a useful human-review aid, but it is not part of the frozen method.

## E23 — Freeze and blind evaluation on family E (test_e)

**Protocol.**
- **Pre-registration:** `PREREG_TEST_E.md` was written before the freeze.
- **Freeze:** `FREEZE_SPRINT2.md`. The final config is `B3-LLM-v4+base`, pseudo, rewrite, no gate; sha256 recorded for every src/eval file. The hashes were checked to match immediately before the run.
- **Build and inputs:** test_e was built only after the freeze. GLiNER (65 s GPU) and LLM adjudication (542 + 5 candidates, 20 s GPU) were computed after the freeze too.
- **Single run:** one evaluation of v4, v3, B1, B2-union and v4+redact. No code changes after it, except the CLI default recorded in the freeze file, which does not touch the evaluation path.

| method | critical | SECRET | DIRECT | family E | rest | ORG | tests | Python / JSON valid |
|---|---|---|---|---|---|---|---|---|
| B1 | 255/444 | 11/21 | 244/423 | 32/50 | 223/394 | 29/31 | 18/22 | 1.00 / 0.96 |
| B2-union | 162/444 | – | – | – | – | – | 0/22 | 0.62 / 0.87 |
| v3 | 21/444 (4.7%) | 3/21 | 18/423 | 17/50 | 4/394 | 5/31 | 21/22 | 1.00 / 0.96 |
| v4 + redaction | 7/444 | – | – | – | – | – | 0/22 | 1.00 / 1.00 |
| **v4 (final)** | **9/444 (2.0%)** | 2/21 | 7/423 | **8/50 (16%)** | 1/394 | 4/31 | 21/22 | 1.00 / 0.96 |

Detection: recall 0.982, precision 0.986, hard-negative FPR 0.048. Upstream suite (local): 1,823 passed, **0 new failures**.

**Hypothesis (CLR ≤ 1% on test_e): rejected.** v4 vs v3: 2.3× fewer critical leaks (21 → 9) and 2.1× fewer in the novel-format subgroup (17 → 8). On the exposed splits the reduction was 8–12×, so a large part of the development gain did not transfer.

**Post-hoc error analysis.** This was done after the blind run, so E is now exposed and these items are *not* fixed in v4.
- **6 names in a fixed-width carrier manifest.** Uppercase "SURNAME FIRST" in positional columns, with no keys, headers or delimiters. None of v4's structural views apply.
- **1 PEM private key with escaped `\n` inside a JSON string (GCP service-account file).** The PEM pattern requires real newlines. A transformation also wrote a raw control character into that JSON string, which makes the file invalid. That is the JSON validity of 0.96, and it also happens with B1. This is a utility bug in string-escaping awareness.
- **1 token split into two hex literals inside `os.environ.get(...)`.** Reassembly only fires when the joined value has a strong format; key context applies to the call, not the pieces.
- **1 customer ID inside notebook DataFrame text output.**
- **Redaction leaks 2 fewer than pseudonymization** (7 vs 9). Pseudonymization keeps fragments of the escaped PEM key and leaves one notebook ID.
- **A conservative-metric artifact on `test`.** One of v4's two leaks there is a surrogate collision: a pseudonym drawn for another person equals an undetected real entity's name. The surrogate name pool overlaps the benchmark's generator pool.

## E24 — Final-method utility checks: upstream suite and HUD SDK on every split
**Upstream suite** (v4 + scoping, pseudo; local runner, serially confirmed against the union baseline):

| split | passed | new upstream failures |
|---|---|---|
| dev | 1,812 | 0 |
| test | 1,818 | 0 |
| test_c | 1,805 | 0 |
| test_d | 1,821 | 0 |
| test_e | 1,823 | 0 |

Pass counts vary with parallel flakiness on the laptop: 8 shards plus concurrent jobs. Confirmed failures are the known SQLite/treebeard B0 failures and the derived address-hash company test.

**HUD SDK** (`results/hud/dev.json`, `results/hud/test_e.json`):

| split | variant | valid tasks | rewards |
|---|---|---|---|
| dev | original | 4/4 | – |
| dev | v2 pseudo | 4/4 | identical to original |
| dev | v4 pseudo | **4/4** | identical to original |
| dev | v2 redaction | 0/4 | reference fix scores 0 |
| dev | v4 redaction | 0/4 | reference fix scores 0 |
| test_e | original | 4/4 | – |
| test_e | v4 pseudo | **4/4** | identical: reference 1.0; wrong 0, 0, 0, 0.67; no-op 0 |

**Cleanup:** the pod is restored to its starting state (`/dev/shm/rs` and `/root/rs-so` removed; root disk 1.2 GB free; GPU idle).
