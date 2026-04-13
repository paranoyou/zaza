#!/usr/bin/env python3
"""
zaza — Automated Secret & Credential Leak Scanner
Usage: python zaza.py [options] [path]
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path
from typing import List

from scanner.engine import Finding
from scanner.file_scanner import scan_directory, scan_file
from scanner.git_scanner import get_repo_root, scan_git_history, scan_staged
from scanner.reporter import (
    print_json,
    print_sarif,
    print_terminal,
    summary_stats,
)


# ── Exit codes ─────────────────────────────────────────────────────────────
EXIT_OK            = 0
EXIT_SECRETS_FOUND = 1
EXIT_ERROR         = 2


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="zaza",
        description="Automated secret & credential leak scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Scan modes:
  (default)   Scan working directory files
  --git       Scan full git commit history
  --staged    Scan only staged (pre-commit) files
  --file FILE Scan a single file

Output formats:
  terminal    Human-readable with ANSI colours (default)
  json        Machine-readable JSON array
  sarif       SARIF 2.1.0 for GitHub / VS Code integration

Examples:
  zaza                          # scan current directory
  zaza /path/to/repo            # scan a specific directory
  zaza --git                    # scan full git history
  zaza --staged                 # pre-commit hook mode
  zaza --git --format json      # history scan → JSON
  zaza --file secrets.yaml      # single file
  zaza --no-redact              # show full secret values (caution!)
  zaza --severity critical      # only show critical findings
  zaza --ignore "tests/*"       # skip a path pattern
        """,
    )

    p.add_argument(
        "path",
        nargs="?",
        default=".",
        metavar="PATH",
        help="Directory or file to scan (default: current directory)",
    )

    # Scan mode
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--git",    action="store_true", help="Scan full git history")
    mode.add_argument("--staged", action="store_true", help="Scan staged files only (pre-commit)")
    mode.add_argument("--file",   metavar="FILE",      help="Scan a single file")

    # Git options
    p.add_argument("--branch",      metavar="BRANCH",  help="Git branch to scan (default: all)")
    p.add_argument("--max-commits", type=int, default=0, metavar="N",
                   help="Limit git history scan to last N commits")

    # Output
    p.add_argument("--format", choices=["terminal", "json", "sarif"],
                   default="terminal", dest="output_format",
                   help="Output format (default: terminal)")
    p.add_argument("--output", "-o", metavar="FILE",
                   help="Write output to FILE instead of stdout")
    p.add_argument("--no-color",  action="store_true", help="Disable ANSI colors")
    p.add_argument("--no-redact", action="store_true",
                   help="Show full secret values (use carefully!)")
    p.add_argument("--quiet",  "-q", action="store_true",
                   help="Suppress progress output; only print findings")
    p.add_argument("--verbose", "-v", action="store_true",
                   help="Show every file being scanned")

    # Filtering
    p.add_argument("--severity", choices=["critical", "high", "medium", "low", "info"],
                   help="Only report findings at or above this severity level")
    p.add_argument("--ignore", action="append", default=[], metavar="PATTERN",
                   help="Skip paths matching this glob pattern (repeatable)")
    p.add_argument("--rule", action="append", default=[], metavar="RULE_ID",
                   help="Only run these rule IDs (repeatable)")
    p.add_argument("--exclude-rule", action="append", default=[], metavar="RULE_ID",
                   help="Skip these rule IDs (repeatable)")

    # Misc
    p.add_argument("--version", action="version", version="zaza 1.0.0")
    p.add_argument("--fail-on-findings", action="store_true",
                   help="Exit with code 1 if any findings (default: always)")

    return p


def _filter_findings(
    findings: List[Finding],
    severity: str | None,
    only_rules: List[str],
    exclude_rules: List[str],
) -> List[Finding]:
    from scanner.engine import SEVERITY_ORDER
    filtered = findings

    if severity:
        max_rank = SEVERITY_ORDER.get(severity, 99)
        filtered = [f for f in filtered if f.severity_rank <= max_rank]

    if only_rules:
        filtered = [f for f in filtered if f.rule_id in only_rules]

    if exclude_rules:
        filtered = [f for f in filtered if f.rule_id not in exclude_rules]

    return filtered


def _print_progress(msg: str, quiet: bool) -> None:
    if not quiet:
        print(f"\r\033[K  {msg}", end="", file=sys.stderr, flush=True)


def _clear_progress(quiet: bool) -> None:
    if not quiet:
        print("\r\033[K", end="", file=sys.stderr, flush=True)


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    target = Path(args.path).resolve()
    t0 = time.monotonic()

    findings: List[Finding] = []

    # ── Run the appropriate scanner ────────────────────────────────────────
    try:
        if args.file:
            # Single file mode
            fpath = Path(args.file).resolve()
            if not fpath.is_file():
                print(f"[!] File not found: {fpath}", file=sys.stderr)
                return EXIT_ERROR
            if not args.quiet:
                print(f"[*] Scanning file: {fpath}", file=sys.stderr)
            findings = scan_file(fpath)

        elif args.staged:
            # Pre-commit / staging area mode
            repo_root = get_repo_root(target if target.is_dir() else target.parent)
            if not repo_root:
                print("[!] Not inside a git repository.", file=sys.stderr)
                return EXIT_ERROR
            if not args.quiet:
                print(f"[*] Scanning staged files in: {repo_root}", file=sys.stderr)
            findings = scan_staged(repo_root)

        elif args.git:
            # Full git history mode
            repo_root = get_repo_root(target if target.is_dir() else target.parent)
            if not repo_root:
                print("[!] Not inside a git repository.", file=sys.stderr)
                return EXIT_ERROR

            def git_progress(commit_hash: str, message: str) -> None:
                _print_progress(
                    f"commit {commit_hash} — {message[:60]}",
                    args.quiet,
                )

            if not args.quiet:
                print(f"[*] Scanning git history: {repo_root}", file=sys.stderr)
            findings = scan_git_history(
                repo_root,
                branch=args.branch,
                max_commits=args.max_commits,
                progress_cb=git_progress if not args.quiet else None,
            )
            _clear_progress(args.quiet)

        else:
            # Directory scan mode (default)
            if not target.is_dir():
                print(f"[!] Path is not a directory: {target}", file=sys.stderr)
                return EXIT_ERROR

            def file_progress(path: str) -> None:
                if args.verbose:
                    _print_progress(path, args.quiet)

            if not args.quiet:
                print(f"[*] Scanning directory: {target}", file=sys.stderr)
            findings = scan_directory(
                target,
                extra_ignores=args.ignore,
                progress_cb=file_progress,
            )
            _clear_progress(args.quiet)

    except KeyboardInterrupt:
        print("\n[!] Interrupted.", file=sys.stderr)
        return EXIT_ERROR

    elapsed = time.monotonic() - t0

    # ── Apply filters ──────────────────────────────────────────────────────
    findings = _filter_findings(
        findings,
        severity=args.severity,
        only_rules=args.rule,
        exclude_rules=args.exclude_rule,
    )

    # Sort: severity desc, then file, then line
    findings.sort(key=lambda f: (f.severity_rank, f.file, f.line_number))

    # ── Write output ───────────────────────────────────────────────────────
    out_stream = sys.stdout
    out_file = None
    if args.output:
        try:
            out_file = open(args.output, "w", encoding="utf-8")
            out_stream = out_file
        except OSError as e:
            print(f"[!] Cannot open output file: {e}", file=sys.stderr)
            return EXIT_ERROR

    try:
        if args.output_format == "json":
            print_json(findings, out_stream)
        elif args.output_format == "sarif":
            print_sarif(findings, out_stream)
        else:
            print_terminal(
                findings,
                stream=out_stream,
                redact=not args.no_redact,
                no_color=args.no_color,
            )
    finally:
        if out_file:
            out_file.close()

    # ── Print timing / stats to stderr ────────────────────────────────────
    if not args.quiet and args.output_format == "terminal":
        stats = summary_stats(findings)
        print(
            f"Scan completed in {elapsed:.2f}s — "
            f"{stats['total']} finding(s) | "
            f"critical: {stats['critical']} | "
            f"high: {stats['high']} | "
            f"medium: {stats['medium']} | "
            f"low: {stats['low']}",
            file=sys.stderr,
        )

    return EXIT_SECRETS_FOUND if findings else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
