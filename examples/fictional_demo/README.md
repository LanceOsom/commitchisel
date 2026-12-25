# Fictional Demo: `lantern_ledger`

A tiny, self-contained, 100% fictional project (camping lantern battery runtime
calculator in Python + formatter in Node.js) for trying CommitChisel safely in a
temporary directory.

## Try it in isolation

Copy this folder to a temporary directory, initialize a local Git repository,
and run CommitChisel:

```bash
# Copy to a fresh temp folder (Linux/macOS example; use $env:TEMP on Windows)
cp -r examples/fictional_demo /tmp/lantern_demo
cd /tmp/lantern_demo
git init -b feat/demo
git config user.name "Demo User"
git config user.email "demo@example.invalid"
git add .
git commit -m "initial demo"

# Explore symbols, state, checks, and audit
commitchisel map .
commitchisel handoff .
commitchisel check .
commitchisel audit .

# Enable repo-local pre-commit gate
commitchisel hooks install .
commitchisel hooks status .

# Verify passing edit commits cleanly, while a secret or failing test is blocked
commitchisel hooks uninstall .
```
