# Security and data handling

## No real sensitive data
Every name, email, phone number, IBAN, card number, key and token in this repository, in its generated benchmarks and in its results is **synthetic and non-functional**. The values are produced by `src/reposhield/bench/` (Faker plus format generators) or written by hand for unit tests. No real personal data, real credentials or confidential company data were used.

## Intentional synthetic fixtures and secret scanning
The repository is scanned with [gitleaks](https://github.com/gitleaks/gitleaks). Detector unit tests need inputs that *look like* secrets. These intentional, non-functional fixtures are allowlisted **per finding** in [`.gitleaksignore`](.gitleaksignore) (file, rule and line):

| file | line | value | why it is safe |
|---|---|---|---|
| `tests/test_sprint2.py` | 25 | `c0ffee0123456789abcdef0123456789` | hand-written hex placeholder; not a key for any service |
| `tests/test_sprint2.py` | 29 | same placeholder | same |

Secret scanning is **not** disabled globally. Any other finding, including a new one in the same file, still fails the scan.

```bash
gitleaks git . --no-banner   # scan the full git history
```

**GitHub push protection** flags one more value: a Stripe-style test-key placeholder made of `sk_test_` followed only by `X` characters. It appears in `src/reposhield/bench/build.py`, `src/reposhield/bench/templates_a.py` and `tests/test_core.py`. It is a public documentation-style placeholder that the benchmark injects on purpose as a *hard negative*: a value the sanitizer must **not** treat as a secret. It is not a valid key. Its push was allowed by a recorded, per-secret bypass with reason "used in tests". Push protection remains enabled for everything else.

Other test fixtures (for example `sk_live_Zq0wUnit`, `xoxb-123456789012-abcdefABCDEF`) are deliberately malformed or obviously fake, and gitleaks does not flag them.

## What is not distributed
- **Generated benchmark repositories** (`benchmarks/build/`), sanitized outputs and span caches (`results/spans/`). They are regenerated from code.
- **Pseudonymization mappings.** These are never written to disk by design.

## Reporting
If you find something in this repository that looks like a real credential or real personal data, please open an issue without quoting the value.
