"""Opt-in Stop hook: block finishing while ``commitchisel.audit()`` reports FAIL.

Invoke as ``python -m commitchisel.agent_hooks.stop_audit``.
* Not a git repo, or clean working tree: silent, exit 0.
* Audit PASS/WARN: silent, exit 0 (WARN is left to the commit gate).
* Audit FAIL: report on stderr, exit 2, so the agent fixes it before finishing.
* ``stop_hook_active``: exit 0 to prevent infinite loops.

Stdlib only.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from ..auditor import _run_audit


def _dirty(cwd: str) -> bool:
    proc = subprocess.run(
        ["git", "status", "--porcelain"],
        cwd=cwd,
        capture_output=True,
        check=False,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return proc.returncode == 0 and bool(proc.stdout.strip())


def main() -> int:
    try:
        payload = json.loads(sys.stdin.read() or "{}")
    except ValueError:
        return 0
    if not isinstance(payload, dict) or payload.get("stop_hook_active"):
        return 0
    cwd = payload.get("cwd") or "."
    if not Path(cwd).is_dir() or not _dirty(cwd):
        return 0
    status, report = _run_audit(cwd)
    if status != "FAIL":
        return 0
    sys.stderr.write(
        f"{report}\ncommitchisel Stop gate: fix the FAIL findings above before finishing "
        "(or add 'commitchisel: allow' on an intended line).\n"
    )
    return 2


if __name__ == "__main__":
    sys.exit(main())
