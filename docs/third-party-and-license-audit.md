# Third-Party Rights & License Audit

This document records the dependency, rights, and license audit for the
**CommitChisel** public-edition candidate snapshot.

## 1. Runtime & build dependencies

| Scope | Dependencies | Notes |
| --- | --- | --- |
| Runtime (`[project].dependencies`) | **None** | Pure Python 3.11+ standard library only (`ast`, `argparse`, `concurrent.futures`, `ctypes`, `hashlib`, `importlib`, `json`, `os`, `pathlib`, `re`, `shlex`, `shutil`, `stat`, `subprocess`, `sys`, `tempfile`, `time`, `tomllib`, `xml.etree.ElementTree`). |
| Build backend (`[build-system]`) | **None** | In-tree PEP 517 / PEP 660 stdlib backend (`_build_backend.py`) using `tomllib`, `zipfile`, `tarfile`, `hashlib`, `base64`, `csv`. |
| Optional dev extra (`[project.optional-dependencies].dev`) | `pytest>=7` | Used only for running the test suite; not bundled or redistributed. |
| Vendored / copied third-party code | **None** | Zero third-party source files, binaries, assets, or datasets are bundled in this tree. |

## 2. Optional external CLI tools (subprocess boundaries)

CommitChisel optionally invokes user-installed CLI tools strictly as separate
subprocesses (`subprocess.run` / `subprocess.Popen`). None are bundled,
statically/dynamically linked, or redistributed:

| Tool | Typical License | Invocation & Scope |
| --- | --- | --- |
| `git` | GPL-2.0 | Standard CLI subprocess for repo state, diffs, and local hook config. Separate process invocation imposes no copyleft obligation on CommitChisel. |
| `ruff` | MIT | Optional CLI linter/formatter; skipped cleanly when absent (except receipt stage reporting `MISSING`). |
| `pytest` | MIT | Optional test runner; skipped cleanly in `check`/`gate` when absent. |
| `node` / `npm` | MIT / Artistic-2.0 | Optional JS test/lint runner (`node --test`, `npm test`, `npm run lint`); invoked only for JS/TS projects. |
| `gitleaks` | MIT | Optional secret scanner invoked by `commitchisel-receipt`; fails closed (`MISSING`) if absent so receipts never falsely pass. |
| `rtk` | External CLI | Disabled by default; invoked only when the user explicitly opts in via `--rtk` or `COMMITCHISEL_RTK=1`. |

## 3. Clean-room & privacy hygiene check

- Private personal workflow integrations (personal registries, cross-repo
  fleet/sweeper scripts, private PR queue helpers, media/NLE inspection tools,
  local VLM wrappers, and agent memory repos) were removed prior to staging the
  public candidate.
- Personal paths, usernames, private repository slugs, private credentials,
  client material, and private session logs are excluded from code, tests, docs,
  and the fictional demo.
- Third-party product names (`Git`, `Python`, `Ruff`, `pytest`, `Node.js`,
  `Gitleaks`, `Codex`, `Claude Code`, `OpenCode`, `Antigravity`) are used
  strictly for nominative compatibility descriptions.
- The final public repository must be initialized as a clean root commit with
  no private git ancestors.

## 4. License

The owner selected Apache License 2.0 for the original CommitChisel code on
December 25, 2026. The local release candidate contains the standard LICENSE
and NOTICE, and declares the SPDX expression Apache-2.0. External CLI tools
remain separately licensed and are not redistributed. Public release is
subject to separate owner approval.
