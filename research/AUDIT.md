# Integrity audit (sprint 2, 2026-12-01)

Every quantitative claim in REPORT, README, FINAL_STATUS, LIMITATIONS and the author's private notes was traced to a stored
raw output in `results/`. The audit was done by an agent that read only the stored outputs, the code and the
session transcript. This file records what was wrong and how each item was corrected.

## Absolute critical-leakage counts (leaked / total)

S = SECRET, D = DIRECT. "Family" = the blind family's own entities. "Rest" = the family-A entities in the
same split. These are the denominators behind every CLR in the docs.

| split | totals (S / D) | config | critical | S | D | family (S / D) | rest (S / D) |
|---|---|---|---|---|---|---|---|
| dev | 405 (13 / 392) | B3-LLM (+base) pseudo | 0 | 0 | 0 | – | – |
| dev | | B2-union pseudo | 145 | 1 | 144 | – | – |
| dev | | B1 pseudo | 231 | 5 | 226 | – | – |
| test | 445 (22 / 423) | B3-LLM+base, B3-LLM-v3 | 4 | 1 | 3 | – | – |
| test | | B2-union | 162 | 4 | 158 | – | – |
| test | | B1 | 250 | 11 | 239 | – | – |
| test_c | 441 (25 / 416); family C 48 (13 / 35) | B3-LLM+base (v2) | 15 | 5 | 10 | 11/48 (≈4 / 7)* | 4/393 |
| test_c | | B3-LLM-v3 | 12 | 4 | 8 | 8/48 (3 / 5) | 4/393 (1 / 3) |
| test_c | | B2-union | 139 | 3 | 136 | 6/48 | 133/393 |
| test_c | | B1 | 251 | 13 | 238 | 25/48 | 226/393 |
| test_d | 447 (27 / 420); family D 49 (14 / 35) | B3-LLM (v2) = B3-LLM-v3 | 21 | 5 | 16 | 13/49 (4 / 9) | 8/398 (1 / 7) |
| test_d | | B2-union | 143 | 4 | 139 | 16/49 (2 / 14) | 127/398 |
| test_d | | B1 | 255 | 14 | 241 | 29/49 (9 / 20) | 226/398 |

\* The v2 test_c output directory was not kept. Its family split is inferred from v3 plus the three subtypes v3 fixed.

Organization entities (internal hosts, URLs, vendor names) are **not** critical, so they are not in CLR. On
test_d, INTERNAL_HOST (7/7), INTERNAL_URL (9/9) and VENDOR_ORG (1/1) all leaked. They are reported separately.

## Corrections made to the documents

1. **"3,630 upstream tests broken" was wrong.** 3,630 is pytest's *error* count, and one test can error more
   than once (setup and teardown). The suite has 1,812 upstream tests (1,834 with the 22 company tests). In that
   v1 run only 352 tests passed (B1 runs show the same 3,630 errors, so the cause is shared rule/phone code). The
   docs now say: "only 352 of 1,834 tests passed (pytest reported 3,630 setup/teardown errors)".
2. **"Leaks are concentrated in encoded secrets" was wrong.** On test_c, 5 of 15 leaked critical entities are
   secrets and 10 are direct identifiers; inside family C it is about 4 secrets and 7 direct identifiers. Most
   leaks are direct identifiers in unfamiliar layouts.
3. **"~0–1% in familiar formats" was wrong.** On test_d the non-family entities leak at 8/398 = 2.0%. On
   test_c they leak at 4/393 = 1.0%.
4. **The 1% CLR target was pre-registered for the dev split only.** The transcript shows it was written at
   2026-11-30T17:07Z, before the first evaluation at 17:25Z. Applying it to the held-out splits is an extension,
   and the docs now say so. The "expected address-hash failure" was stated in a code comment before the first
   sanitized test run, but not in the pre-registration section. It is now called "anticipated in advance", not
   "pre-registered".
5. **"Naive linkage = 0 under pseudonymization" holds only on dev and test_d.** It is 0.01 on test and 0.02
   on test_c.
6. **v1 numbers in v2 tables.** The test_c recall for B3 in REPORT §7.1 was the v1 value (0.970). The v2 value is
   0.968. GLiNER Python validity is 0.92, not 0.93. B1 precision ranges 0.98–1.00, not 0.99–1.00.
7. **Two §7.3 upstream rows have no raw file:** "v1 frozen 352 + 3,630 errors / 44 new" and "after phone fix
   1,734 / 39". The only record is transcript tool output (2026-11-30T19:08Z and 19:40Z), because the raw file
   was overwritten by later runs. They are now marked *transcript only*.
8. **The "0 new failures" dev row** stores `new_upstream_failures = 1`. That one is a category-move test that
   fails in all four unsanitized runs and in the Mac B0 run. The JSON field is now quoted and explained.
9. **History-only secrets** were removed under `rewrite` for every detector, including `none`, because
   history rewriting always applies the rule detector. This is not a B3-specific result.
10. **Smaller corrections:**
    - experiment count: E0–E17, not 15;
    - flaky unsanitized failures: 10–35, not 9–35;
    - FINAL_STATUS H1 delta: +0.07–0.08, not +0.08–0.09.
11. **Agent result (10/20 vs 9/20).** Five samples per task cannot distinguish the two variants. The result is
    now reported as **inconclusive**, not as evidence of equivalence. One of the four tasks is never solved by
    the agent in any variant.

## Claims supported only by the journal or the transcript

These are still mentioned, but the docs now mark them as *(journal)*:
- LLM adjudication time (about 18 s);
- GLiNER time (about 65 s);
- total GPU time and cost (about 20 min, under $1, estimated rather than billed);
- "Attribute Option Group" collateral count (about 2,300);
- the 100% suppression of the first k-anonymity ladder;
- 908 ROT13 false positives;
- demo outcomes (redaction 1/4, pseudo 4/4). The demo can be re-run with `bash demo/run_demo.sh`.

## Baseline fairness

The baselines were run as follows:
- **B1:** the project's own rules, with patterns only (no key context, entropy or internal hosts).
- **B2-presidio:** presidio-analyzer 2.2.366 with en_core_web_lg 3.8.0. Default engine, threshold 0.5, URL
  excluded.
- **B2-secrets:** gitleaks 8.30.1 with default rules, plus detect-secrets 1.5.0 with default plugins.
- **B2-gliner:** gliner 0.2.30 with `urchade/gliner_multi_pii-v1`. All 13 labels at score ≥ 0.5, run in
  900-character chunks.
- **B2-union:** all of the above combined.

All baselines get the same transformation, history rewrite, leak scan and tests as B3. They do **not** get
structure-aware segmentation, propagation, the attribution allowlist or the **code guard**.

The code guard is a post-filter that could be applied to any detector's spans. So "the tool union breaks
the code" mixed detector quality with a missing guard. Sprint 2 adds `B2-union+guard` to separate the two
(REPORT §7.1).
