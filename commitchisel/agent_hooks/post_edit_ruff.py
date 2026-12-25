"""Opt-in PostToolUse hook: silent, diff-scoped ruff fix + format.

Invoke as ``python -m commitchisel.agent_hooks.post_edit_ruff``.
Reads hook JSON from stdin and acts on ``tool_input.file_path`` when it is an
existing ``.py`` file:

1. ``ruff check --fix`` (safe fixes only).
2. ``ruff format``: whole file when untracked/newly added; otherwise only the
   lines changed versus HEAD, bottom-to-top, so untouched legacy code is never
   reformatted. Outside a git repo, formatting is skipped.
3. Remaining (unfixable) lint errors go to stderr with exit code 2. A clean edit
   produces no output and exits 0.

Stdlib only.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

TIMEOUT = 60
_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def _run(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        capture_output=True,
        check=False,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=TIMEOUT,
    )


def _target_path(raw: str) -> Path | None:
    try:
        payload = json.loads(raw or "{}")
    except ValueError:
        return None
    tool_input = payload.get("tool_input") if isinstance(payload, dict) else None
    file_path = tool_input.get("file_path") if isinstance(tool_input, dict) else None
    if not isinstance(file_path, str) or not file_path.lower().endswith(".py"):
        return None
    path = Path(file_path).expanduser()
    return path.resolve() if path.is_file() else None


def _changed_ranges(diff_text: str) -> list[tuple[int, int]]:
    """Return ``(start, end_exclusive)`` line ranges of added/modified lines."""
    ranges: list[tuple[int, int]] = []
    for line in diff_text.splitlines():
        match = _HUNK_RE.match(line)
        if not match:
            continue
        start = int(match.group(1))
        count = int(match.group(2)) if match.group(2) is not None else 1
        if count > 0:
            ranges.append((start, start + count))
    return ranges


def _ruff_root(path: Path) -> Path:
    """Run ruff from the repo root so first-party imports sort like the gate."""
    top = _run(["git", "rev-parse", "--show-toplevel"], path.parent)
    return Path(top.stdout.strip()) if top.returncode == 0 else path.parent


def _format(ruff: str, path: Path, root: Path) -> None:
    cwd = path.parent
    status = _run(["git", "status", "--porcelain", "--", path.name], cwd)
    if status.returncode != 0:
        return
    code = status.stdout[:2]
    if code == "??" or code[:1] == "A":
        _run([ruff, "format", "--quiet", str(path)], root)
        return
    diff = _run(
        ["git", "diff", "-U0", "--no-color", "--no-ext-diff", "HEAD", "--", path.name],
        cwd,
    )
    if diff.returncode != 0:
        return
    for start, end in sorted(_changed_ranges(diff.stdout), reverse=True):
        _run([ruff, "format", "--quiet", f"--range={start}-{end}", str(path)], root)


def main() -> int:
    path = _target_path(sys.stdin.read())
    if path is None:
        return 0
    ruff = shutil.which("ruff")
    if ruff is None:
        return 0

    lint = [ruff, "check", "--quiet", "--output-format=concise"]
    root = _ruff_root(path)
    first = _run([*lint, "--fix", str(path)], root)
    _format(ruff, path, root)
    if first.returncode == 0:
        return 0
    final = _run([*lint, str(path)], root)
    if final.returncode == 0:
        return 0
    report = (final.stdout + final.stderr).strip()
    if not report:
        return 0
    sys.stderr.write(f"ruff: unfixed lint errors in {path.name}\n{report}\n")
    return 2


if __name__ == "__main__":
    sys.exit(main())
