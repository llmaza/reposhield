# Frozen configuration — sprint 2 (written 2026-12-01 12:40 +05, before test_e was built)

**Final method v4:** `B3-LLM-v4+base`, policy `pseudo`, history `rewrite`, no release gate.

- Detector: B3-LLM (rules, GLiNER-PII PERSON/ORG, LLM adjudication of every neural candidate, repository-level entity resolution, code guard, attribution allowlist) + v3 encoding layer + **v4 generalization** (`HybridConfig(generalize=True)`, `RuleConfig(generalized=True)`).
- Transformation: keyed format-preserving pseudonymization, `strict_slugs=True` (dictionary-word org names renamed).
- Upstream-aware scoping against the public django-oscar @ a5ed3c9.
- Release gate (approach B): **not used** (E22).
- Command: `python scripts/run_matrix.py --split test_e --detectors B3-LLM-v4+base --policies pseudo --history rewrite`
- Comparison (pre-registered): v3 = `B3-LLM-v3+base`; baselines B1, B2-union.

## Code hashes (sha256)
```
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  src/reposhield/__init__.py
2cbe8b6381f20311019368d1833a1e8dc3c904e2b4d379e40924b0af16542315  src/reposhield/artifacts.py
a129866e7f693dc4e0977e680f1d48a7c874976403ac29794f7cdc344b454671  src/reposhield/cli.py
0371dfd266a437d06518a401b974b19cafefb1679ee99f70b36655a7d363c440  src/reposhield/gate.py
63486e493d55173a00136af8e109d6f78ec8608fa0e4dd7f15c657be4959a9d5  src/reposhield/pipeline.py
60ff5e832c65c6db30f057b12af9ff62e5fc37ae1747ed20172aa92cc7be4a6d  src/reposhield/types.py
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  src/reposhield/detectors/__init__.py
1d4dfee460455df4d582ffc33e94d9bdba10221d57a51d2e6c714757d701b720  src/reposhield/detectors/encodings.py
7c22b2db4111dbb3f829969b1853adccba6dc309d4f35917c391824d4047816e  src/reposhield/detectors/external.py
f3e556fa0f4c014fe7373541632e9886c05387757533dece0e98d7b5b24dd309  src/reposhield/detectors/generalize.py
1c6a84c2139c1e8b11a007d69c5c437bc2446b6b27b3fd8ed68986775262d116  src/reposhield/detectors/gliner_runner.py
5382c9b3ea1b5cf03bd2165f4da804307f242b08453f25c120c4a749cff3dbfc  src/reposhield/detectors/hybrid.py
b76292b8a3fd34f8192a8e5c203d0be07ac272bfad35a673f01f366f87143597  src/reposhield/detectors/llm_runner.py
c5fd3ef12578a96a167b3316ef2d87440ad8d4bf9f7f2a26cd99f9c9375c2ca4  src/reposhield/detectors/rules.py
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  src/reposhield/transform/__init__.py
c187b7ecd9eabf7cebbdc58db5ba5238adedaed077ea5393314a55a7f65e2289  src/reposhield/transform/engine.py
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  src/reposhield/eval/__init__.py
80754eebe46ccaa67e832dd674321445dd300bbe6d9ce8da2a09def8564cbaf7  src/reposhield/eval/detection.py
6985d26623312bc2a107bbf457d8dac618cc3dc7ffeeba6556f029acd9d050a4  src/reposhield/eval/privacy.py
03f1177aed16d1d5c7fa9acb30c4d4cd9583f69838f7ba372085ef6e5f813ee0  src/reposhield/eval/reid.py
a45fef2633cff7528de435595d787c8bdf2d0eb7b56fc60ad027ba80d3dac62f  src/reposhield/eval/utility.py
318b546ea625cc4f9eb01f2ba3dd24b0898ed4341138db203e91596df1c9f98e  scripts/run_matrix.py
```

## Post-evaluation changes (after the single test_e run)
- `src/reposhield/cli.py`: the `reposhield sanitize|scan` CLI now defaults to the final v4 flags on the CPU path (`--method v4`; `--method v2` restores the previous default). The evaluation path (`scripts/run_matrix.py` → `build_detector`) is unaffected; the detector, transform and eval hashes above are unchanged. New hash: 6b804bc927835b95268c7cdb02a9d0ec31b30cdb217e9a7a88360eb135cbbee6.
- No detector, transformation or evaluation code was changed after the test_e run.
