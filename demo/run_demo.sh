#!/usr/bin/env bash
# End-to-end RepoShield demo on a tiny synthetic repository (CPU only, ~10 s).
set -euo pipefail
cd "$(dirname "$0")"
W=$(mktemp -d)
python make_demo_repo.py "$W/original"
echo "--- original repository"
python check_demo.py "$W/original"
for P in redact pseudo; do
  reposhield sanitize "$W/original" "$W/$P" --policy "$P" --history rewrite > "$W/$P.report.json"
  echo "--- sanitized with --policy $P (history rewritten)"
  python check_demo.py "$W/$P"
done
echo "--- example: sanitized config.py (pseudo)"; head -4 "$W/pseudo/shop/config.py"
echo "--- run report (counts only)"; cat "$W/pseudo/REPOSHIELD_REPORT.json"
