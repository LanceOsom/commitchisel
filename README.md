# CommitChisel

Portable, local-first, stdlib-only verification and Code Mode toolkit for AI
coding agents.

- **Zero runtime or build dependencies** (Python 3.11+ standard library only).
- **Local-first and opt-in**: never modifies global Git configuration, never
  creates home-directory files by default, and never phones home.
- **Core commands**: `map`, `run`, `check`, `audit`, `handoff`, `gate`,
  `hooks`, and `receipt` (`commitchisel-receipt`).
- **Multi-agent parity**: one repo-local Git pre-commit gate shared across
  Codex, Claude Code, OpenCode, Antigravity, and plain CLI workflows.

![CommitChisel audit flags a staged breakpoint, the repo-local hook is installed, and the commit is blocked](assets/commitchisel-demo.gif)

## Quickstart

Install into an isolated virtual environment (works offline; no build
dependencies are downloaded):

```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

python -m pip install .
commitchisel --version
```

Run core commands from any Git repository:

```bash
# 1. Compact symbol map for Python and JS/TS
commitchisel map . -q gate

# 2. Run noisy commands with stdlib output compression
commitchisel run -- pytest -q

# 3. Pre-flight check (branch guard, diff stat, optional ruff, scoped pytest/node)
commitchisel check .

# 4. Diff-scoped audit (secrets, hardcoded user paths, debug leftovers, size, branch)
commitchisel audit .

# 5. Compact local-only cold-start snapshot (<= 1200 chars)
commitchisel handoff .
```

## Opt-in repo-local pre-commit gate

CommitChisel never changes your global Git hooks. Opt in per repository:

```bash
commitchisel hooks install .
commitchisel hooks status .
```

- Refuses to overwrite an existing unrelated local `core.hooksPath`.
- Chains any existing repo-local `.git/hooks/<name>` hooks (e.g. `git-lfs`).
- Blocks commits on staged `FAIL` findings (secrets, hardcoded personal paths,
  `breakpoint()`, `pdb.set_trace()`, lint errors, failing scoped tests).
- Append `# commitchisel: allow` on an intended line to suppress a single
  audit finding.
- Remove cleanly at any time:

```bash
commitchisel hooks uninstall .
```

Uninstall the package itself with:

```bash
python -m pip uninstall -y commitchisel
```

## Deterministic verification receipts

Generate a verifiable local proof bundle outside the repository (only
`receipt.json` is intended for sharing; keep raw logs and `changes.patch`
private):

```bash
commitchisel-receipt --base main --proof /tmp/my-proof
# Or audit a clean root commit from Git's empty tree:
commitchisel-receipt --base EMPTY --proof /tmp/root-proof
```

Optional local policy scanner (explicit opt-in):

```bash
commitchisel-receipt --base main --proof /tmp/my-proof --custom-scan /path/to/scanner.py
```

## Explicit opt-in configuration

All configuration is opt-in and local:

| Feature | Opt-in control | Default |
| --- | --- | --- |
| Scoped test map / shards / `slow_for` | `[tool.commitchisel.gate]` in `pyproject.toml` | Convention matching |
| Skip tests in pre-commit gate (keep ruff + audit) | `COMMITCHISEL_GATE_TESTS=0` or `git config commitchisel.gateTests false` | Enabled (`true`) |
| Per-command gate timeout (seconds) | `COMMITCHISEL_GATE_TIMEOUT` or `git config commitchisel.gateTimeout` | `60` |
| Pytest marker filter in gate | `COMMITCHISEL_GATE_PYTEST_MARK` or `git config commitchisel.gatePytestMark` | `"not slow"` if `slow` marker used |
| PASS-only stage cache | `COMMITCHISEL_GATE_CACHE=0` or `git config commitchisel.gateCache false` | Enabled (`true`) |
| Local JSONL gate telemetry log | `COMMITCHISEL_GATE_LOG=<path>` or `git config commitchisel.gateLog <path>` | Disabled (`off`) |
| Local-only repo warning (no Git remote) | `git config commitchisel.warnNoRemote true` | Disabled (`false`) |
| External RTK output wrapper in `run` | `--rtk` or `COMMITCHISEL_RTK=1` | Disabled (uses stdlib compressor) |

Summarize an opt-in gate log across agents:

```bash
commitchisel gate --summary --log /path/to/gate.jsonl --days 7
```

## Fictional demo and docs

- Try the self-contained fictional demo in [`examples/fictional_demo/README.md`](examples/fictional_demo/README.md).
- Multi-agent setup and optional JSON hook adapters: [`docs/agents.md`](docs/agents.md).
- Third-party dependency audit and license review: [`docs/third-party-and-license-audit.md`](docs/third-party-and-license-audit.md).

## Support

CommitChisel is free and open source. If it saves you time, [support its development](https://buymeacoffee.com/lanceosom) voluntarily. No paid features are required.

## License

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) and
[third-party rights and license audit](docs/third-party-and-license-audit.md).
