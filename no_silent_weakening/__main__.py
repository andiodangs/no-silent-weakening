"""CLI: python -m no_silent_weakening (--base DIR --head DIR | --repo DIR --base-ref REF)"""
from __future__ import annotations

import argparse
import json
import sys

from .scanner import SEVERITIES, scan_git, scan_trees


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="no-silent-weakening",
        description="Fail a change that silently weakens an existing protection.")
    ap.add_argument("--base", help="base directory tree")
    ap.add_argument("--head", help="head directory tree")
    ap.add_argument("--repo", default=".", help="git repository (default: .)")
    ap.add_argument("--base-ref", help="git ref to compare HEAD/worktree against, "
                                       "e.g. origin/main")
    ap.add_argument("--format", choices=("text", "json"), default="text")
    ap.add_argument("--fail-on", choices=SEVERITIES, default="low",
                    help="minimum severity that fails (default: low = any finding)")
    args = ap.parse_args(argv)

    try:
        if args.base and args.head:
            findings = scan_trees(args.base, args.head)
        elif args.base_ref:
            findings = scan_git(args.repo, args.base_ref)
        else:
            ap.error("give --base/--head, or --base-ref")
    except (RuntimeError, OSError) as exc:
        print(f"no-silent-weakening: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        print(json.dumps({"findings": [f.to_dict() for f in findings],
                          "count": len(findings)}, indent=2))
    elif findings:
        print(f"No Silent Weakening: {len(findings)} weakening(s) found\n")
        for f in findings:
            loc = f"{f.path}:{f.line}" if f.line else f.path
            print(f"[{f.severity.upper()}] {f.rule}  {loc}")
            print(f"  {f.message}")
            if f.evidence:
                print(f"  > {f.evidence}")
        print("\nIf a weakening is intentional, say so in the PR description and "
              "get a reviewer to approve that specific line — do not merge it silently.")
    else:
        print("No Silent Weakening: OK — no protection was weakened.")

    threshold = SEVERITIES.index(args.fail_on)
    return 1 if any(SEVERITIES.index(f.severity) >= threshold for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
