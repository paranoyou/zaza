"""
File system scanner: walks directories and scans files for secrets.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Callable, Iterator, List, Optional, Set

from .engine import Finding, scan_content
from .patterns import HIGH_RISK_FILENAMES, SKIP_EXTENSIONS, SKIP_PATH_PATTERNS

# Binary detection: read first 8KB and check for null bytes
_BINARY_CHUNK = 8192
_MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MB


def _is_binary(path: Path) -> bool:
    try:
        with open(path, "rb") as f:
            chunk = f.read(_BINARY_CHUNK)
        return b"\x00" in chunk
    except OSError:
        return True


def _should_skip_path(path: Path, extra_ignores: List[str]) -> bool:
    """Return True if this path should be skipped entirely."""
    path_str = str(path)

    # Check built-in skip patterns
    for pat in SKIP_PATH_PATTERNS:
        if pat.search(path_str):
            return True

    # Check file extension
    suffixes = "".join(path.suffixes).lower()
    if suffixes in SKIP_EXTENSIONS:
        return True
    if path.suffix.lower() in SKIP_EXTENSIONS:
        return True

    # User-supplied ignore patterns
    for ignore in extra_ignores:
        if Path(path).match(ignore):
            return True

    return False


def _read_file(path: Path) -> Optional[str]:
    """Read a file as text, trying common encodings. Returns None on failure."""
    for encoding in ("utf-8", "latin-1"):
        try:
            with open(path, "r", encoding=encoding, errors="replace") as f:
                return f.read()
        except OSError:
            return None
    return None


def is_high_risk(path: Path) -> bool:
    """Return True if the file name is in the high-risk list."""
    return path.name in HIGH_RISK_FILENAMES or path.name.startswith(".env")


def scan_file(path: Path, base_dir: Optional[Path] = None) -> List[Finding]:
    """Scan a single file and return findings."""
    if path.stat().st_size > _MAX_FILE_SIZE:
        return []
    if _is_binary(path):
        return []

    content = _read_file(path)
    if content is None:
        return []

    display_path = str(path.relative_to(base_dir)) if base_dir else str(path)
    return scan_content(content, display_path)


def scan_directory(
    root: Path,
    extra_ignores: Optional[List[str]] = None,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> List[Finding]:
    """
    Recursively scan all files under `root`, skipping binary / ignored paths.

    Args:
        root: Directory to scan.
        extra_ignores: Additional glob patterns to skip (e.g. ["*.min.js"]).
        progress_cb: Optional callback called with each file path before scanning.
    """
    ignores = extra_ignores or []
    findings: List[Finding] = []

    # Read .gitignore and .zaignore if present for path skipping hints
    for ignore_file in [root / ".gitignore", root / ".zaignore"]:
        if ignore_file.exists():
            try:
                patterns = ignore_file.read_text(encoding="utf-8").splitlines()
                ignores += [p.strip() for p in patterns if p.strip() and not p.startswith("#")]
            except OSError:
                pass

    # Prioritise high-risk files first
    high_risk: List[Path] = []
    normal: List[Path] = []

    for dirpath, dirnames, filenames in os.walk(root, topdown=True):
        dir_path = Path(dirpath)

        # Prune directories in-place
        dirnames[:] = [
            d for d in dirnames
            if not _should_skip_path(dir_path / d, ignores)
        ]

        for fname in filenames:
            fpath = dir_path / fname
            if _should_skip_path(fpath, ignores):
                continue
            if is_high_risk(fpath):
                high_risk.append(fpath)
            else:
                normal.append(fpath)

    for fpath in high_risk + normal:
        if progress_cb:
            progress_cb(str(fpath))
        findings.extend(scan_file(fpath, base_dir=root))

    return findings
