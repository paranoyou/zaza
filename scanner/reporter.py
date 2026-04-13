"""
Output formatters: terminal (ANSI color), JSON, and SARIF 2.1.0
(for GitHub Advanced Security / VS Code integration).
"""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from typing import List, TextIO

from .engine import Finding, SEVERITY_ORDER

# ── ANSI colour helpers ────────────────────────────────────────────────────

_RESET  = "\033[0m"
_BOLD   = "\033[1m"
_DIM    = "\033[2m"
_RED    = "\033[91m"
_ORANGE = "\033[33m"
_YELLOW = "\033[93m"
_CYAN   = "\033[96m"
_GREEN  = "\033[92m"
_GREY   = "\033[90m"

_SEVERITY_COLOR = {
    "critical": _RED + _BOLD,
    "high":     _ORANGE,
    "medium":   _YELLOW,
    "low":      _CYAN,
    "info":     _GREEN,
}

_SEVERITY_ICON = {
    "critical": "CRITICAL",
    "high":     "HIGH    ",
    "medium":   "MEDIUM  ",
    "low":      "LOW     ",
    "info":     "INFO    ",
}


def _color_severity(severity: str, no_color: bool = False) -> str:
    label = _SEVERITY_ICON.get(severity, severity.upper().ljust(8))
    if no_color:
        return f"[{label}]"
    color = _SEVERITY_COLOR.get(severity, "")
    return f"{color}[{label}]{_RESET}"


def _supports_color(stream: TextIO) -> bool:
    return hasattr(stream, "isatty") and stream.isatty()


# ── Terminal reporter ──────────────────────────────────────────────────────

def print_terminal(
    findings: List[Finding],
    stream: TextIO = sys.stdout,
    show_entropy: bool = True,
    redact: bool = True,
    no_color: bool = False,
) -> None:
    """Pretty-print findings to the terminal with colour coding."""
    if not no_color and not _supports_color(stream):
        no_color = True

    if not findings:
        msg = f"{_GREEN}No secrets found.{_RESET}" if not no_color else "No secrets found."
        print(msg, file=stream)
        return

    # Group by severity
    by_severity: dict[str, List[Finding]] = defaultdict(list)
    for f in sorted(findings, key=lambda x: (x.severity_rank, x.file, x.line_number)):
        by_severity[f.severity].append(f)

    print(file=stream)
    total = len(findings)
    header = f"{'Zaza Secret Scanner':=<60}"
    print(f"{_BOLD}{header}{_RESET}" if not no_color else header, file=stream)
    print(f"  {total} finding(s) across {len({f.file for f in findings})} file(s)\n", file=stream)

    for severity in sorted(SEVERITY_ORDER, key=lambda s: SEVERITY_ORDER[s]):
        group = by_severity.get(severity, [])
        if not group:
            continue

        for f in group:
            sev_label = _color_severity(f.severity, no_color)
            rule_part = f"{_DIM}[{f.rule_id}]{_RESET}" if not no_color else f"[{f.rule_id}]"
            print(f"{sev_label} {rule_part} {f.description}", file=stream)
            print(f"  File   : {f.file}", file=stream)

            if f.line_number:
                print(f"  Line   : {f.line_number}", file=stream)

            secret_display = f.redacted_match() if redact else f.match
            if not no_color:
                secret_display = f"{_RED}{secret_display}{_RESET}"
            print(f"  Secret : {secret_display}", file=stream)

            if f.entropy is not None and show_entropy:
                print(f"  Entropy: {f.entropy:.3f} bits/char", file=stream)

            if f.commit:
                print(f"  Commit : {f.commit[:8]} by {f.author} on {f.date[:10]}", file=stream)
                print(f"  Message: {f.commit_message}", file=stream)

            # Show context line (with secret highlighted)
            ctx = f.line_content.strip()
            if ctx:
                if not no_color and redact:
                    ctx = ctx.replace(f.match, f"{_RED}{f.redacted_match()}{_RESET}")
                print(f"  Context: {_DIM}{ctx}{_RESET}" if not no_color else f"  Context: {ctx}", file=stream)

            print(file=stream)

    # Summary table
    print(f"{'Summary':─<60}", file=stream)
    for severity in sorted(SEVERITY_ORDER, key=lambda s: SEVERITY_ORDER[s]):
        count = len(by_severity.get(severity, []))
        if count:
            label = _color_severity(severity, no_color)
            print(f"  {label}  {count}", file=stream)
    print(file=stream)


# ── JSON reporter ──────────────────────────────────────────────────────────

def _finding_to_dict(f: Finding) -> dict:
    return {
        "rule_id": f.rule_id,
        "description": f.description,
        "severity": f.severity,
        "file": f.file,
        "line": f.line_number,
        "match": f.match,
        "redacted": f.redacted_match(),
        "entropy": f.entropy,
        "commit": f.commit,
        "commit_message": f.commit_message,
        "author": f.author,
        "date": f.date,
    }


def print_json(findings: List[Finding], stream: TextIO = sys.stdout) -> None:
    """Output findings as a JSON array."""
    data = {
        "total": len(findings),
        "findings": [_finding_to_dict(f) for f in findings],
    }
    json.dump(data, stream, indent=2, default=str)
    print(file=stream)


# ── SARIF 2.1.0 reporter ───────────────────────────────────────────────────

_SARIF_SEVERITY = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "none",
}


def print_sarif(findings: List[Finding], stream: TextIO = sys.stdout) -> None:
    """
    Output findings in SARIF 2.1.0 format.
    Compatible with GitHub Advanced Security code scanning and VS Code.
    """
    from .patterns import PATTERNS

    # Build rule list
    rule_ids_seen = {}
    rules = []
    for p in PATTERNS:
        rid = p["id"]
        if rid not in rule_ids_seen:
            rule_ids_seen[rid] = True
            rules.append({
                "id": rid,
                "name": rid.replace("-", " ").title().replace(" ", ""),
                "shortDescription": {"text": p["description"]},
                "defaultConfiguration": {"level": _SARIF_SEVERITY.get(p["severity"], "warning")},
                "properties": {"tags": ["secret", "security", p["severity"]]},
            })
    # Add entropy rule
    if "high-entropy-secret" not in rule_ids_seen:
        rules.append({
            "id": "high-entropy-secret",
            "name": "HighEntropySecret",
            "shortDescription": {"text": "High-entropy string on a secret assignment line"},
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["secret", "security", "entropy"]},
        })

    results = []
    for f in findings:
        loc = {
            "physicalLocation": {
                "artifactLocation": {"uri": f.file, "uriBaseId": "%SRCROOT%"},
            }
        }
        if f.line_number:
            loc["physicalLocation"]["region"] = {"startLine": f.line_number}

        result = {
            "ruleId": f.rule_id,
            "level": _SARIF_SEVERITY.get(f.severity, "warning"),
            "message": {
                "text": (
                    f"{f.description}. "
                    f"Redacted value: {f.redacted_match()}. "
                    + (f"Entropy: {f.entropy:.3f} bits/char. " if f.entropy else "")
                    + (f"Commit: {f.commit[:8]}" if f.commit else "")
                )
            },
            "locations": [loc],
            "properties": {"severity": f.severity},
        }
        results.append(result)

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "zaza",
                        "version": "1.0.0",
                        "informationUri": "https://github.com/paranoyou/zaza",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    json.dump(sarif, stream, indent=2)
    print(file=stream)


# ── Summary stats ──────────────────────────────────────────────────────────

def summary_stats(findings: List[Finding]) -> dict:
    """Return a dict with counts per severity and unique files affected."""
    counts = defaultdict(int)
    for f in findings:
        counts[f.severity] += 1
    return {
        "total": len(findings),
        "critical": counts["critical"],
        "high": counts["high"],
        "medium": counts["medium"],
        "low": counts["low"],
        "files_affected": len({f.file for f in findings}),
        "rules_triggered": len({f.rule_id for f in findings}),
    }
