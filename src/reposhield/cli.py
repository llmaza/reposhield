"""RepoShield command-line interface.

    reposhield sanitize <repo> <out> [--policy pseudo|context|typed|redact] [--history rewrite|squash|none]
                                     [--gliner-spans spans.jsonl] [--key-file KEY] [--method v4|v2]
    reposhield scan <repo>                       # detection summary only (counts, no values)

The pseudonymization key is random per run unless --key-file is given. The key and the value mapping are
never written to the output; reusing a key across releases makes replacements linkable across releases.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from pathlib import Path

from .artifacts import load_repo
from .detectors.external import CachedSpans
from .detectors.hybrid import HybridConfig, HybridDetector
from .detectors.rules import RuleConfig
from .pipeline import HISTORY_POLICIES, sanitize
from .transform.engine import POLICIES, Transformer


def _detector(args, docs):
    gl = CachedSpans(Path(args.gliner_spans), "gliner", 0.3).detect(docs) if args.gliner_spans else []
    if args.method == "v2":
        return HybridDetector(HybridConfig(use_gliner=bool(gl)), gl)
    # final method v4 on the CPU path (no LLM adjudication; GLiNER only if spans are supplied)
    cfg = HybridConfig(use_gliner=bool(gl), rules=RuleConfig(generalized=True), encodings=True, generalize=True)
    return HybridDetector(cfg, gl)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="reposhield")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sanitize")
    s.add_argument("repo", type=Path)
    s.add_argument("out", type=Path)
    s.add_argument("--policy", choices=POLICIES, default="pseudo")
    s.add_argument("--history", choices=HISTORY_POLICIES, default="rewrite")
    s.add_argument("--k-anon", type=int, default=5)
    s.add_argument("--gliner-spans", default=None, help="precomputed GLiNER spans (JSONL) for the input repo")
    s.add_argument("--key-file", default=None)
    s.add_argument("--public-base", type=Path, default=None,
                   help="checkout of the public upstream this repo forked; identical lines are left untouched")
    s.add_argument("--method", choices=["v4", "v2"], default="v4", help="detector generation (default: final v4)")
    c = sub.add_parser("scan")
    c.add_argument("repo", type=Path)
    c.add_argument("--gliner-spans", default=None)
    c.add_argument("--method", choices=["v4", "v2"], default="v4")
    args = ap.parse_args(argv)

    docs = load_repo(args.repo)
    det = _detector(args, docs)
    if args.cmd == "scan":
        spans = det.detect(docs)
        by_label = Counter(sp.label for sp in spans)
        by_file = Counter(sp.file for sp in spans)
        print(json.dumps({"files": len(docs), "spans": len(spans), "by_label": dict(by_label.most_common()),
                          "top_files": dict(by_file.most_common(10))}, indent=1))
        return 0
    key = Path(args.key_file).read_bytes() if args.key_file else os.urandom(32)
    if args.history in ("rewrite", "keep") and not (args.repo / ".git").exists():
        args.history = "squash"
    tr = Transformer(args.policy, key=key, k_anon=args.k_anon)
    tr.strict_slugs = args.method == "v4"
    res = sanitize(args.repo, args.out, det, tr, history=args.history, docs=docs, public_base=args.public_base)
    print(json.dumps(res.report, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
