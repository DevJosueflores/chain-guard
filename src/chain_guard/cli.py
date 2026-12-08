"""Command-line interface.

Usage: ``chain-guard scan <path> [--format text|json]
[--fail-on high|medium|low|never] [--exclude <glob>]``

Exit codes: 0 = no findings at or above the --fail-on threshold;
1 = findings at or above the threshold; 2 = usage error (argparse).
"""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from chain_guard import __version__
from chain_guard.model import SEVERITY_RANK
from chain_guard.report import render_json, render_text
from chain_guard.scanner import scan_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="chain-guard",
        description="Heuristic security scanner for Scrypto (Radix) and Move (Supra/Aptos) contracts.",
    )
    parser.add_argument("--version", action="version", version=f"chain-guard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan a file or directory")
    scan.add_argument("path", help="Contract file or directory to scan")
    scan.add_argument("--format", choices=("text", "json"), default="text",
                      help="Output format (default: text)")
    scan.add_argument("--fail-on", choices=("high", "medium", "low", "never"),
                      default="high",
                      help="Minimum severity that makes the exit code 1 (default: high)")
    scan.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                      help="Glob of files to skip; may be repeated")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "scan":
        try:
            findings = scan_path(args.path, excludes=args.exclude)
        except (FileNotFoundError, ValueError) as exc:
            print(f"chain-guard: error: {exc}", file=sys.stderr)
            return 2
        out = render_json(findings) if args.format == "json" else render_text(findings)
        sys.stdout.write(out if out.endswith("\n") else out + "\n")
        if args.fail_on == "never":
            return 0
        threshold = SEVERITY_RANK[args.fail_on]
        return 1 if any(f.rank >= threshold for f in findings) else 0
    return 2  # pragma: no cover - argparse enforces a subcommand


def entrypoint() -> None:
    sys.exit(main())


if __name__ == "__main__":
    entrypoint()
