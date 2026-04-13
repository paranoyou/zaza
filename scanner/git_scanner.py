"""
Git history scanner: walks all commits and diffs to detect secrets that were
ever committed, even if later removed. Also handles staged changes.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Callable, Iterator, List, Optional, Tuple

from .engine import Finding, scan_content
from .patterns import SKIP_EXTENSIONS, SKIP_PATH_PATTERNS


def _run(cmd: List[str], cwd: Path) -> Tuple[str, int]:
    """Run a command, return (stdout, returncode). stderr is suppressed."""
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=str(cwd),
            timeout=120,
        )
        return result.stdout, result.returncode
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return "", 1


def _is_git_repo(path: Path) -> bool:
    _, rc = _run(["git", "rev-parse", "--is-inside-work-tree"], path)
    return rc == 0


def _skip_blob_path(path_str: str) -> bool:
    from pathlib import PurePosixPath
    p = PurePosixPath(path_str)
    suffixes = "".join(p.suffixes).lower()
    if suffixes in SKIP_EXTENSIONS or p.suffix.lower() in SKIP_EXTENSIONS:
        return True
    for pat in SKIP_PATH_PATTERNS:
        if pat.search(path_str):
            return True
    return False


def _get_blob_content(blob_hash: str, cwd: Path) -> Optional[str]:
    """Read a git blob by its SHA."""
    out, rc = _run(["git", "cat-file", "blob", blob_hash], cwd)
    if rc != 0:
        return None
    return out


def _iter_commits(cwd: Path, branch: Optional[str] = None) -> Iterator[dict]:
    """
    Yield commit metadata dicts: {hash, author, date, message}.
    Walks all commits reachable from HEAD (or the specified branch).
    """
    ref = branch or "HEAD"
    # Use %x00 as field separator since commit messages can contain newlines
    fmt = "%H%x00%an%x00%ae%x00%ai%x00%s"
    out, rc = _run(["git", "log", "--all", f"--format={fmt}", ref], cwd)
    if rc != 0:
        return

    for line in out.splitlines():
        if not line.strip():
            continue
        parts = line.split("\x00")
        if len(parts) < 5:
            continue
        yield {
            "hash": parts[0],
            "author": f"{parts[1]} <{parts[2]}>",
            "date": parts[3],
            "message": parts[4],
        }


def _iter_commit_diff_blobs(commit_hash: str, cwd: Path) -> Iterator[Tuple[str, str]]:
    """
    Yield (blob_hash, file_path) for all NEW/modified blobs introduced in this commit.
    We only scan blobs that were *added* (not the removed side).
    """
    # --diff-filter=AM: Added or Modified
    out, rc = _run(
        ["git", "diff-tree", "--no-commit-id", "-r", "--diff-filter=AM",
         "--name-only", "--format=", commit_hash],
        cwd,
    )
    if rc != 0:
        return

    for path_str in out.splitlines():
        path_str = path_str.strip()
        if not path_str or _skip_blob_path(path_str):
            continue
        # Get the blob hash for this path at this commit
        blob_out, blob_rc = _run(
            ["git", "ls-tree", commit_hash, path_str], cwd
        )
        if blob_rc != 0 or not blob_out.strip():
            continue
        parts = blob_out.split()
        if len(parts) < 3:
            continue
        obj_type = parts[1]
        if obj_type != "blob":
            continue
        blob_hash = parts[2]
        yield blob_hash, path_str


def scan_git_history(
    repo_path: Path,
    branch: Optional[str] = None,
    max_commits: int = 0,
    progress_cb: Optional[Callable[[str, str], None]] = None,
) -> List[Finding]:
    """
    Scan the full git history for secrets in every committed blob.

    Args:
        repo_path: Path to the git repository root.
        branch: Optional branch name; defaults to all reachable commits.
        max_commits: Stop after this many commits (0 = unlimited).
        progress_cb: Called with (commit_hash, commit_message) for each commit.
    """
    if not _is_git_repo(repo_path):
        print(f"[!] Not a git repository: {repo_path}", file=sys.stderr)
        return []

    findings: List[Finding] = []
    seen_blobs: set = set()   # Skip re-scanning identical blobs
    commit_count = 0

    for commit in _iter_commits(repo_path, branch):
        if max_commits and commit_count >= max_commits:
            break
        commit_count += 1

        if progress_cb:
            progress_cb(commit["hash"][:8], commit["message"])

        for blob_hash, file_path in _iter_commit_diff_blobs(commit["hash"], repo_path):
            if blob_hash in seen_blobs:
                continue
            seen_blobs.add(blob_hash)

            content = _get_blob_content(blob_hash, repo_path)
            if not content:
                continue

            blob_ref = f"{commit['hash'][:8]}:{file_path}"
            blob_findings = scan_content(content, blob_ref)

            for f in blob_findings:
                f.commit = commit["hash"]
                f.commit_message = commit["message"]
                f.author = commit["author"]
                f.date = commit["date"]

            findings.extend(blob_findings)

    return findings


def scan_staged(repo_path: Path) -> List[Finding]:
    """Scan only the git staging area (index) — useful as a pre-commit hook."""
    if not _is_git_repo(repo_path):
        return []

    findings: List[Finding] = []

    # Get all staged blobs
    out, rc = _run(["git", "diff", "--cached", "--name-only", "--diff-filter=AM"], repo_path)
    if rc != 0:
        return []

    for path_str in out.splitlines():
        path_str = path_str.strip()
        if not path_str or _skip_blob_path(path_str):
            continue

        # Read the staged version of the file
        content, rc2 = _run(["git", "show", f":{path_str}"], repo_path)
        if rc2 != 0:
            continue

        staged_findings = scan_content(content, f"staged:{path_str}")
        findings.extend(staged_findings)

    return findings


def get_repo_root(path: Path) -> Optional[Path]:
    """Return the git repository root for any path inside the repo."""
    out, rc = _run(["git", "rev-parse", "--show-toplevel"], path)
    if rc != 0:
        return None
    return Path(out.strip())
