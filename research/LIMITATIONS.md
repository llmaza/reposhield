# Limitations

Ordered roughly by importance. Each limitation bounds how far the results in `REPORT.md` generalize.

## Privacy result
1. **The ≤1% critical-leakage target is not met on a fresh blind split.**
   - The frozen final method (v4) leaks **9/444 critical entities (2.0%)** on blind split E.
   - In E's own novel-format files it leaks **8/50 (16%)**.
   - The target was pre-registered for dev only. It was extended to blind splits in advance of test_e (`PREREG_TEST_E.md`).
   - v4's much lower numbers on test_c (0.2%) and test_d (0.4%) are *development* results: those splits were exposed and studied while v4 was built.
2. **Known failure classes from blind split E** (post-hoc analysis, not fixed):
   - names in fixed-width positional records with no keys or delimiters;
   - a PEM key stored with escaped `\n` inside a JSON string. The transformation also wrote a raw control character into it, so that JSON file became invalid;
   - a secret split into two literals whose joined value has no recognizable format;
   - identifiers inside notebook DataFrame text output.
3. **Pseudonymization is not anonymization.**
   - Consistent, format-preserving replacement keeps the structure that enables linkage. A scheme-aware attacker re-identifies 44–50% of pseudonymized export rows unless quasi-identifiers are generalized (k=2 brings this to 0–2%).
   - No formal guarantee (e.g. differential privacy) is claimed.
   - The mapping lives only in memory. Reusing a key across releases makes them linkable.
4. **Format-preserving surrogates cannot be verified without the mapping** (E22). Checksum-valid surrogate cards and PEM-shaped surrogate keys look exactly like real ones to any independent scanner. A downstream auditor without the key cannot tell sanitized from unsanitized values by format.

## Benchmark validity
5. **Synthetic, injected ground truth in one upstream repository** (django-oscar). Real repositories contain sensitive data in forms, densities and contexts no template set covers. No real or organically sensitive repository was tested.
6. **Authorship and exposure of held-out sets.**

   | split | authored by | status |
   |---|---|---|
   | B (`test`) | the method author | never blind |
   | C, D | independent agents | blind when first used; now exposed (v4 was developed on their failures) |
   | E | an independent agent | the only fresh blind result |

   All families are LLM-authored, small (12–14 files, 48–50 critical entities each), and share the family-A company layer.
7. **Leakage is string presence of registered surface forms.**
   - A value leaked in an unregistered form (paraphrase, unregistered encoding) is invisible to the evaluator.
   - Standalone first names are not registered.
   - Organization names and internal hosts are measured but not counted as critical.
8. **Name-population bias.** Names come from non-English Faker locales, which flatters dictionary-based heuristics. The final method keeps English words in multi-word org names; single-word dictionary names are renamed since v4.
9. **Upstream content is treated as public.** Upstream contributors' names (e.g. in `.po` headers) are not in the ground truth, although they are personal data.

## Method
10. **Derived values are not recomputed.** A stored hash over an address goes stale. This is the one company-test failure on every split, anticipated before the first sanitized run. Value checksums (Luhn, IBAN) are recomputed.
11. **Python-centric code protection.** The code guard uses Python's tokenizer. Other languages rely on key/value heuristics.
12. **LLM use is narrow.** One 7B model adjudicates neural PERSON/ORG candidates only. It does not search for missed entities. Routing only uncertain cases to it failed (sprint 1).
13. **History rewrite** uses HEAD mappings plus rules. Content that exists only in history never sees the neural detector.

## Utility evaluation
14. **Company tests were written by the benchmark author.** They demonstrate the mechanism (tests bind to values); they are not a sample of real test suites.
15. **Four small coding tasks.** Reward validity is measured: the reference scores 1 and wrong/no-op score below 1, through the HUD SDK.
    - The matched-agent result (10/20 original vs 9/20 sanitized, one 7B model, 5 samples per task) is **inconclusive**. It is too small to show equivalence or difference.
    - **Training utility was not measured.**
16. **Upstream suite noise.** Parallel runs are flaky (10–35 failures across identical unsanitized pod runs). Only failures that reproduce serially and are absent from the baseline are counted. The sprint-2 runs were done locally on macOS; sprint-1 runs on the pod.
17. **HUD integration is local.** The environment and rewards run through the real SDK rollout path (`hud==0.6.24`, `LocalRuntime`, scripted agent). HUD's official `coding` template (Docker or Linux bubblewrap) and the HUD platform were not exercised.

## Compute and cost
18. **Hardware and cost.**
    - All GPU work ran on one pre-existing pod (RTX PRO 4500 Blackwell) that this project did not provision.
    - GPU time is logged per job: sprint 2 used about 2 min of inference plus model loading and setup. Sprint 1's total of about 20 min is from the journal.
    - Costs are estimates from wall-clock time, not billing data.
