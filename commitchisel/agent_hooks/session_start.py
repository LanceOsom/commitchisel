"""Opt-in SessionStart hook: inject ``commitchisel.handoff()`` as session context.

Invoke as ``python -m commitchisel.agent_hooks.session_start``.
Silent (no output, exit 0) outside a git repository. Stdlib only.
"""

from __future__ import annotations

import json
import sys

from ..handoff import handoff


def main() -> int:
    try:
        payload = json.loads(sys.stdin.read() or "{}")
    except ValueError:
        return 0
    cwd = payload.get("cwd") if isinstance(payload, dict) else None
    snapshot = handoff(cwd or ".")
    if "(not a git repository)" in snapshot or "error: path not found:" in snapshot:
        return 0
    context = f"commitchisel.handoff() snapshot (auto, SessionStart):\n{snapshot}"
    output = {
        "hookSpecificOutput": {
            "hookEventName": "SessionStart",
            "additionalContext": context,
        }
    }
    sys.stdout.write(json.dumps(output))
    return 0


if __name__ == "__main__":
    sys.exit(main())
