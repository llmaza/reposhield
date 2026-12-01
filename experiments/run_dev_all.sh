#!/usr/bin/env bash
# Dev-split experiment batch (frozen detector code). Usage: bash experiments/run_dev_all.sh
set -u
cd "$(dirname "$0")/.."
source .venv/bin/activate
S=${SPLIT:-dev}
python scripts/run_matrix.py --split $S --detectors B3,B3-LLM --policies redact,typed,pseudo,context --force
python scripts/run_matrix.py --split $S --detectors B3-LLM --policies context --k 2
python scripts/run_matrix.py --split $S --detectors B3-LLM --policies context --k 10
python scripts/run_matrix.py --split $S --detectors B3-LLM --policies pseudo --history keep,squash,none
python scripts/run_matrix.py --split $S --detectors B3-no-gliner,B3-no-propagation,B3-no-context,B3-no-allowlist --policies pseudo
python scripts/run_reid.py --split $S
python environments/run_tasks.py --split $S --variants original,B1:redact,B1:pseudo,B3-LLM:redact,B3-LLM:typed,B3-LLM:pseudo,B3-LLM:context
