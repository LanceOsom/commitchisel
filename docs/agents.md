# Multi-agent parity

Codex, Claude Code, OpenCode, Antigravity, and plain CLI workflows share the
same repo-local Git pre-commit gate (`commitchisel hooks install .`).

## Shared Git gate

- Every agent and human commits through the exact same `commitchisel.gate`
  checks (staged `ruff`, scoped `pytest` / `node --test`, and staged `audit`).
- The agent label is metadata for optional local reporting only. It never
  grants access, changes checks, skips rules, or approves a merge.
- No global Git config or global agent hook registration is performed by
  CommitChisel.

Check a repository setup:

```bash
python -I -B -c "import commitchisel; print(commitchisel.__file__)"
commitchisel hooks status .
```

## Opt-in gate telemetry and agent attribution

Gate logging is **disabled by default**. To enable local JSONL reporting for a
repository or shell session:

```bash
git config --local commitchisel.gateLog /path/to/gate.jsonl
# Or per session:
# COMMITCHISEL_GATE_LOG=/path/to/gate.jsonl
```

Then inspect multi-agent outcomes (blocked runs over total runs per agent):

```bash
commitchisel gate --summary --days 7
```

Agent attribution uses inherited session environment markers in precedence order:

1. `CLAUDECODE` -> `claude`
2. `OPENCODE*` -> `opencode`
3. `*ANTIGRAVITY*` -> `antigravity`
4. Nonblank `CODEX_THREAD_ID` or `CODEX_SESSION_ID` -> `codex`
5. Otherwise -> `unknown`

Only the short label is written to the opt-in log; raw session or thread IDs
are never recorded.

## Optional JSON hook adapters (opt-in)

Harnesses that support JSON stdin/stdout hooks (such as Claude Code) can
optionally invoke CommitChisel's stdlib adapters directly via module execution:

- **SessionStart** (injects compact `commitchisel.handoff()` snapshot):
  `python -m commitchisel.agent_hooks.session_start`
- **PostToolUse** (diff-scoped `ruff check --fix` + changed-hunk `ruff format` on `.py` edits):
  `python -m commitchisel.agent_hooks.post_edit_ruff`
- **Stop** (blocks finishing while working tree has `audit` `FAIL` findings,
  respecting `stop_hook_active`):
  `python -m commitchisel.agent_hooks.stop_audit`

None of these adapters are installed or enabled automatically.
