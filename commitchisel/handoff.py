"""Compact (<= 1200 char) local-only cold-start git repository handoff snapshot."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

MAX_CHARS = 1200


def _git(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        check=False,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def _truncate_lines(text: str, max_lines: int) -> str:
    lines = [line.rstrip() for line in text.splitlines() if line.strip()]
    if not lines:
        return "(none)"
    if len(lines) <= max_lines:
        return "\n".join(lines)
    omitted = len(lines) - max_lines
    return "\n".join(lines[:max_lines] + [f"... (+{omitted} more)"])


def handoff(path: str | os.PathLike[str] = ".") -> str:
    """Return a compact local-only cold-start snapshot of repository state."""
    root = Path(path).expanduser().resolve()
    if not root.exists():
        return f"error: path not found: {path}"

    top_proc = _git(["rev-parse", "--show-toplevel"], root)
    if top_proc.returncode != 0:
        return f"repo: {root.name}\nbranch: (not a git repository)"

    repo_root = Path(top_proc.stdout.strip()).resolve()
    repo_name = repo_root.name

    branch_proc = _git(["rev-parse", "--abbrev-ref", "HEAD"], repo_root)
    branch = branch_proc.stdout.strip() if branch_proc.returncode == 0 else "unknown"

    status_proc = _git(["status", "--short"], repo_root)
    status = (
        _truncate_lines(status_proc.stdout, max_lines=10)
        if status_proc.returncode == 0
        else "(error)"
    )

    log_proc = _git(["log", "-n", "5", "--oneline"], repo_root)
    commits = (
        _truncate_lines(log_proc.stdout, max_lines=5)
        if log_proc.returncode == 0
        else "(no commits)"
    )

    diff_proc = _git(["diff", "HEAD", "--stat"], repo_root)
    if diff_proc.returncode != 0:
        diff_proc = _git(["diff", "--stat"], repo_root)
    diff_stat = _truncate_lines(diff_proc.stdout, max_lines=8)

    output = (
        f"repo: {repo_name}\n"
        f"branch: {branch}\n"
        f"status:\n{status}\n"
        f"commits:\n{commits}\n"
        f"diff:\n{diff_stat}"
    )

    if len(output) > MAX_CHARS:
        output = output[: MAX_CHARS - 20].rstrip() + "\n... (truncated)"

    return output
