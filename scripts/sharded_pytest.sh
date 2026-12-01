#!/usr/bin/env bash
# Run a repo's test suite as N independent serial pytest shards (no xdist master to hang or lose workers).
# usage: sharded_pytest.sh <repo_dir> <python> <n_shards>
set -u
cd "$1"; PY="$2"; N="${3:-24}"
OUT=$(mktemp -d)
find tests -name "test_*.py" | sort > "$OUT/all"
awk -v n="$N" -v o="$OUT" '{print > (o "/shard_" (NR % n))}' "$OUT/all"  # round-robin (portable)
TO=""; command -v timeout >/dev/null && TO="timeout -k 5 900"
for f in "$OUT"/shard_*; do
  ( PYTHONPATH=src:. DATABASE_ENGINE=django.db.backends.sqlite3 DATABASE_NAME=:memory: PYTHONDONTWRITEBYTECODE=1 \
    $TO "$PY" -m pytest -q -p no:cacheprovider --timeout 120 -rfE $(cat "$f") > "$f.log" 2>&1 ) &
done
wait
cat "$OUT"/shard_*.log | grep -E "^(FAILED|ERROR) " | sort -u
for f in "$OUT"/shard_*.log; do tail -1 "$f"; done | python3 -c "
import re,sys
t={}
for line in sys.stdin:
    for v,k in re.findall(r'(\d+) (passed|failed|errors?|skipped)', line):
        k='errors' if k.startswith('error') else k; t[k]=t.get(k,0)+int(v)
print('SUMMARY', ', '.join(f'{v} {k}' for k,v in t.items()))"
rm -rf "$OUT"
