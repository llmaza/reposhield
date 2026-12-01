#!/usr/bin/env bash
# Minimal GPU-host setup for GLiNER inference and LLM adjudication (RunPod pod: root disk nearly full, /dev/shm is
# noexec, /workspace rejects renames). Pure-Python packages go to /dev/shm/rs/pylib, compiled ones to /root/rs-so.
# Uses the host's system torch. Remove afterwards with: rm -rf /dev/shm/rs /root/rs-so
set -e
mkdir -p /dev/shm/rs/gl /dev/shm/rs/tmp /dev/shm/rs/hf
export TMPDIR=/dev/shm/rs/tmp PIP_CACHE_DIR=/dev/shm/rs/pipcache PIP_ROOT_USER_ACTION=ignore
python3 -m pip install -q --no-deps --target /dev/shm/rs/pylib "gliner==0.2.21" "transformers==4.57.1" "huggingface_hub==0.36.0" tqdm filelock requests urllib3 idna certifi packaging fsspec typing_extensions pyyaml charset_normalizer 2>&1 | grep -v WARN | tail -1
python3 -m pip install -q --no-deps --target /root/rs-so "tokenizers==0.22.1" "safetensors==0.6.2" "sentencepiece==0.2.1" "regex==2025.11.3" "protobuf==6.33.0" 2>&1 | grep -v WARN | tail -1
printf "class InferenceSession: pass\nclass SessionOptions: pass\n" > /dev/shm/rs/pylib/onnxruntime.py  # gliner imports it; unused
echo setup-ok
