#!/usr/bin/env bash
# Frozen-method evaluation on held-out splits. Run once, after the dev freeze (see RESEARCH_LOG E7).
set -u
cd "$(dirname "$0")/.."
source .venv/bin/activate
python scripts/precompute_tool_spans.py test_c gitleaks,detect-secrets,presidio
for S in test test_c; do
  python scripts/run_matrix.py --split $S --detectors none,B1,B2-presidio,B2-secrets,B2-gliner,B2-union,B3,B3-LLM --policies redact,typed,pseudo,context
  python scripts/run_reid.py --split $S
done
python environments/run_tasks.py --split test --variants original,B1:redact,B1:pseudo,B3-LLM:redact,B3-LLM:typed,B3-LLM:pseudo,B3-LLM:context
