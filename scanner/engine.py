"""
Core scanning engine: applies pattern and entropy checks to lines of text,
returning structured Finding objects.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

from .entropy import scan_line_for_entropy
from .patterns import ALLOWLIST_PATTERNS, PATTERNS


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Finding:
    rule_id: str
    description: str
    severity: str
    # Source location
    file: str
    line_number: int          # 0 when from git blob (unknown line)
    line_content: str
    match: str
    # Git context (populated by git scanner)
    commit: Optional[str] = None
    commit_message: Optional[str] = None
    author: Optional[str] = None
    date: Optional[str] = None
    # Entropy info (populated for entropy findings)
    entropy: Optional[float] = None

    @property
    def severity_rank(self) -> int:
        return SEVERITY_ORDER.get(self.severity, 99)

    def redacted_match(self, keep: int = 4) -> str:
        """Return the secret partially redacted for safe display."""
        if len(self.match) <= keep * 2:
            return "*" * len(self.match)
        return self.match[:keep] + "*" * (len(self.match) - keep * 2) + self.match[-keep:]


def _is_allowlisted(text: str) -> bool:
    """Return True if the text matches any known-safe pattern."""
    for pat in ALLOWLIST_PATTERNS:
        if pat.search(text):
            return True
    return False


def scan_lines(lines: List[str], file_path: str) -> List[Finding]:
    """
    Scan a list of text lines and return all findings.

    Args:
        lines: List of strings (the file or blob content split by line).
        file_path: Used for reporting (may be a real path or a git blob ref).
    """
    findings: List[Finding] = []

    for lineno, raw_line in enumerate(lines, start=1):
        line = raw_line.rstrip("\n\r")

        # Skip comment-only lines to reduce noise
        stripped = line.lstrip()
        if stripped.startswith("#") or stripped.startswith("//"):
            continue

        # ── Pattern-based detection ────────────────────────────────────────
        for rule in PATTERNS:
            regex: re.Pattern = rule["regex"]
            group = rule.get("group", 0)

            for m in regex.finditer(line):
                try:
                    matched_text = m.group(group) if group else m.group(0)
                except IndexError:
                    matched_text = m.group(0)

                if not matched_text or _is_allowlisted(matched_text) or _is_allowlisted(line):
                    continue

                findings.append(
                    Finding(
                        rule_id=rule["id"],
                        description=rule["description"],
                        severity=rule["severity"],
                        file=file_path,
                        line_number=lineno,
                        line_content=line[:200],  # cap line length
                        match=matched_text,
                    )
                )

        # ── Entropy-based detection ────────────────────────────────────────
        for hit in scan_line_for_entropy(line):
            if _is_allowlisted(hit["match"]) or _is_allowlisted(line):
                continue
            # Avoid duplicating a match already caught by a named rule
            already_caught = any(
                f.line_number == lineno and hit["match"] in f.match
                for f in findings
            )
            if already_caught:
                continue

            findings.append(
                Finding(
                    rule_id="high-entropy-secret",
                    description=f"High-entropy {hit['charset']} string on secret assignment",
                    severity="medium",
                    file=file_path,
                    line_number=lineno,
                    line_content=line[:200],
                    match=hit["match"],
                    entropy=hit["entropy"],
                )
            )

    # Deduplicate: same rule + same file + same match
    seen = set()
    unique: List[Finding] = []
    for f in findings:
        key = (f.rule_id, f.file, f.match, f.line_number)
        if key not in seen:
            seen.add(key)
            unique.append(f)

    return unique


def scan_content(content: str, file_path: str) -> List[Finding]:
    """Convenience wrapper: scan a string blob."""
    return scan_lines(content.splitlines(keepends=False), file_path)
