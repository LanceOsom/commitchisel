"""Local Git root validation for manual checks and commit hooks."""

from __future__ import annotations

import os
from pathlib import Path

from .runner import _execute

_GIT_OVERRIDE_VARS = frozenset(
    {
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    }
)


def git(root: Path, *args: str, timeout: float = 15) -> tuple[int, str]:
    env = {k: v for k, v in os.environ.items() if k.upper() not in _GIT_OVERRIDE_VARS}
    env.update(GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0", GCM_INTERACTIVE="Never")
    code, output = _execute(
        ["git", "-C", str(root), *args], raw=True, env=env, timeout=timeout
    )
    return code, output.partition("\n")[2]


def _warn_no_remote_enabled(root: Path, warn_no_remote: bool | None) -> bool:
    if warn_no_remote is not None:
        return bool(warn_no_remote)
    code, val = git(root, "config", "--bool", "--get", "commitchisel.warnNoRemote")
    return code == 0 and val.strip().lower() == "true"


def guard(root: Path, *, warn_no_remote: bool | None = None) -> tuple[bool, str]:
    """Verify ``root`` is a valid Git repository root.

    Local-first by default: a repo without remotes passes quietly unless
    ``warn_no_remote=True`` or ``git config commitchisel.warnNoRemote true``.
    """
    try:
        marker = root / ".git"
        if not (marker.is_dir() or marker.is_file()):
            return False, "FAIL: missing .git at project root"
        code, top = git(root, "rev-parse", "--show-toplevel")
        if code or not top or Path(top).resolve() != root.resolve():
            return False, "FAIL: invalid Git root"
        if _warn_no_remote_enabled(root, warn_no_remote):
            code, remotes = git(root, "remote")
            if code:
                return False, "FAIL: cannot inspect remotes"
            if not remotes.strip():
                return True, "WARN: no Git remote (local only)"
        return True, ""
    except OSError:
        return False, "FAIL: cannot inspect repository"
