"""CLI for sec-path-jail."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .core import audit_archive, safe_extract_tar, safe_extract_zip


def build_parser():
    p = argparse.ArgumentParser(
        prog="sec-path-jail", description="Safely audit and extract zip/tar archives."
    )
    sub = p.add_subparsers(dest="command", required=True)
    audit = sub.add_parser("audit", help="list unsafe archive members")
    audit.add_argument("archive", type=Path)
    audit.add_argument("--json", action="store_true")
    extract = sub.add_parser("extract", help="extract an archive into a jail directory")
    extract.add_argument("archive", type=Path)
    extract.add_argument("--destination", "-d", type=Path, required=True)
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.command == "audit":
            issues = audit_archive(args.archive)
            if args.json:
                print(json.dumps({"issues": issues}, indent=2))
            else:
                for issue in issues:
                    print(issue)
                print(f"issues: {len(issues)}")
            return 1 if issues else 0
        extracted = (
            safe_extract_zip(args.archive, args.destination)
            if str(args.archive).endswith(".zip")
            else safe_extract_tar(args.archive, args.destination)
        )
        print(json.dumps({"extracted": extracted}))
        return 0
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
