#!/usr/bin/env python3
"""
Install zaza as a git pre-commit hook in any repository.
Usage: python install_hook.py [repo_path]
"""

import os
import stat
import sys
from pathlib import Path

HOOK_CONTENT = """\
#!/bin/sh
# zaza pre-commit hook — blocks commits containing secrets
# Installed by: install_hook.py

ZAZA_PATH="{zaza_path}"

if ! python3 "$ZAZA_PATH" --staged --quiet --no-color; then
    echo ""
    echo "  *** COMMIT BLOCKED: secrets detected by zaza ***"
    echo "  Review the findings above and remove the secrets before committing."
    echo "  To bypass (NOT recommended): git commit --no-verify"
    echo ""
    exit 1
fi
exit 0
"""


def install(repo_path: Path) -> int:
    git_dir = repo_path / ".git"
    if not git_dir.is_dir():
        print(f"[!] Not a git repository: {repo_path}")
        return 1

    hooks_dir = git_dir / "hooks"
    hooks_dir.mkdir(exist_ok=True)
    hook_path = hooks_dir / "pre-commit"

    zaza_path = (Path(__file__).parent / "zaza.py").resolve()
    content = HOOK_CONTENT.format(zaza_path=zaza_path)

    if hook_path.exists():
        existing = hook_path.read_text()
        if "zaza" in existing:
            print(f"[*] zaza hook already installed at: {hook_path}")
            return 0
        # Append to existing hook
        with open(hook_path, "a") as f:
            f.write("\n# zaza secret scanner\n")
            f.write(f'python3 "{zaza_path}" --staged --quiet --no-color || exit 1\n')
        print(f"[+] Appended zaza to existing hook: {hook_path}")
    else:
        hook_path.write_text(content)

    # Make executable
    hook_path.chmod(hook_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    print(f"[+] Installed pre-commit hook: {hook_path}")
    return 0


if __name__ == "__main__":
    repo = Path(sys.argv[1]) if len(sys.argv) > 1 else Path.cwd()
    sys.exit(install(repo.resolve()))
