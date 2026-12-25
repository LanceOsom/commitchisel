"""Diff-scoped audit: change size, debug leftovers, hardcoded paths/secrets, branch.

Findings carry a severity: ``FAIL`` (hardcoded secrets/paths, breakpoint and
pdb set_trace calls) or ``WARN`` (print and console.log calls, oversized diff,
protected branch). Labels omit call parentheses so this module never flags itself.
Append ``commitchisel: allow`` in a comment on a line to skip it.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

PROTECTED_BRANCHES = frozenset({"main", "master"})
ALLOW_MARKER = "commitchisel: allow"
MAX_FINDINGS_SHOWN = 40
MAX_UNTRACKED_BYTES = 1_000_000
# Entry points where print is the intended output, not a leftover.
CLI_FILES = frozenset({"cli.py", "__main__.py"})

CODE_EXTS = frozenset(
    {".py", ".pyw", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"}
)

# (severity, label, pattern) applied to added lines of code files only.
_DEBUG_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("FAIL", "debug: breakpoint", re.compile(r"\bbreakpoint\(\s*\)")),
    ("FAIL", "debug: pdb.set_trace", re.compile(r"\b(?:i?pdb|pudb)\.set_trace\(")),
    ("WARN", "debug: print", re.compile(r"(?<![\w.])print\(")),
    ("WARN", "debug: console.log", re.compile(r"\bconsole\.log\(")),
)

# Applied to added lines of every text file. Matched values are never echoed.
_SECRET_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "FAIL",
        "hardcoded path",
        re.compile(
            r"\b[A-Za-z]:(?:\\\\|\\|/)+(?:Users|Documents)(?:\\\\|\\|/)"
            r"|(?<![\w./])/(?:Users|home)/[A-Za-z0-9._-]+/",
            re.IGNORECASE,
        ),
    ),
    (
        "FAIL",
        "secret: private key",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    ("FAIL", "secret: AWS access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    (
        "FAIL",
        "secret: GitHub token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})"),
    ),
    ("FAIL", "secret: API key (sk-)", re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}")),
    ("FAIL", "secret: Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("FAIL", "secret: Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    (
        "FAIL",
        "secret: credential assignment",
        re.compile(
            r"\b(?:api[_-]?key|secret(?:[_-]?key)?|access[_-]?token|auth[_-]?token"
            r"|token|passw(?:or)?d)\b[\"']?\s*[:=]\s*[\"'](?![<${])[^\"'\s]{8,}[\"']",
            re.IGNORECASE,
        ),
    ),
)

_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def _git(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-c", "core.quotePath=false", *args],
        cwd=str(cwd),
        capture_output=True,
        check=False,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def _unquote(path: str) -> str:
    path = path.strip()
    if len(path) >= 2 and path[0] == path[-1] == '"':
        path = path[1:-1]
    return path


def _added_lines(diff_text: str) -> list[tuple[str, int, str]]:
    """Parse ``git diff -U0`` output into ``(file, new_lineno, text)`` added lines."""
    added: list[tuple[str, int, str]] = []
    current: str | None = None
    lineno = 0
    for line in diff_text.splitlines():
        if line.startswith("+++ "):
            target = _unquote(line[4:])
            current = None if target == "/dev/null" else target.removeprefix("b/")
        elif line.startswith("@@"):
            match = _HUNK_RE.match(line)
            lineno = int(match.group(1)) if match else 0
        elif line.startswith("+") and current is not None:
            added.append((current, lineno, line[1:]))
            lineno += 1
    return added


def _numstat_total(text: str) -> int:
    total = 0
    for line in text.splitlines():
        parts = line.split("\t", 2)
        if len(parts) == 3:
            total += sum(int(p) for p in parts[:2] if p.isdigit())
    return total


def _untracked(repo_root: Path) -> list[str]:
    proc = _git(["status", "--porcelain", "-uall"], repo_root)
    if proc.returncode != 0:
        return []
    return [_unquote(line[3:]) for line in proc.stdout.splitlines() if line.startswith("??")]


def _read_text(path: Path) -> list[str] | None:
    try:
        if not path.is_file() or path.stat().st_size > MAX_UNTRACKED_BYTES:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace").splitlines()


def _scan_line(rel: str, lineno: int, text: str) -> list[tuple[str, str, str]]:
    if ALLOW_MARKER in text:
        return []
    found: list[tuple[str, str, str]] = []
    loc = f"{rel}:{lineno}"
    name = Path(rel).name.lower()
    if Path(rel).suffix.lower() in CODE_EXTS:
        found.extend(
            (sev, loc, label)
            for sev, label, rx in _DEBUG_RULES
            if rx.search(text) and not (label == "debug: print" and name in CLI_FILES)
        )
    found.extend((sev, loc, label) for sev, label, rx in _SECRET_RULES if rx.search(text))
    return found


def _branch(repo_root: Path) -> str:
    proc = _git(["symbolic-ref", "--quiet", "--short", "HEAD"], repo_root)
    if proc.returncode == 0 and proc.stdout.strip():
        return proc.stdout.strip()
    proc = _git(["rev-parse", "--short", "HEAD"], repo_root)
    return f"(detached {proc.stdout.strip()})" if proc.returncode == 0 else "unknown"


def _run_audit(
    path: str | os.PathLike[str] = ".",
    max_lines: int = 300,
    staged_only: bool = False,
) -> tuple[str, str]:
    """Return ``(status, report)`` where status is ``PASS``, ``WARN`` or ``FAIL``."""
    root = Path(path).expanduser().resolve()
    if not root.exists():
        return "FAIL", f"AUDIT: FAIL\nerror: path not found: {path}"
    top = _git(["rev-parse", "--show-toplevel"], root)
    if top.returncode != 0:
        return "WARN", "AUDIT: WARN\nWARN not a git repository"
    repo_root = Path(top.stdout.strip()).resolve()

    diff_cmds = [["diff", "--cached", "-U0", "--no-color", "--no-ext-diff"]]
    if not staged_only:
        diff_cmds.append(["diff", "-U0", "--no-color", "--no-ext-diff"])

    added: list[tuple[str, int, str]] = []
    for cmd in diff_cmds:
        added.extend(_added_lines(_git(cmd, repo_root).stdout))

    if staged_only:
        changed = _numstat_total(_git(["diff", "--cached", "--numstat"], repo_root).stdout)
    elif _git(["rev-parse", "--verify", "--quiet", "HEAD"], repo_root).returncode == 0:
        changed = _numstat_total(_git(["diff", "HEAD", "--numstat"], repo_root).stdout)
    else:
        changed = _numstat_total(_git(["diff", "--cached", "--numstat"], repo_root).stdout)
        changed += _numstat_total(_git(["diff", "--numstat"], repo_root).stdout)

    if not staged_only:
        for rel in _untracked(repo_root):
            lines = _read_text(repo_root / rel)
            if lines is None:
                continue
            changed += len(lines)
            added.extend((rel, i, text) for i, text in enumerate(lines, start=1))

    scope = "staged" if staged_only else "staged+unstaged+untracked"
    return _audit_report(repo_root, added, changed, max_lines, scope)


def _audit_report(
    repo_root: Path,
    added: list[tuple[str, int, str]],
    changed: int,
    max_lines: int,
    scope: str,
) -> tuple[str, str]:
    findings: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for rel, lineno, text in added:
        for finding in _scan_line(rel, lineno, text):
            if finding not in seen:
                seen.add(finding)
                findings.append(finding)

    branch = _branch(repo_root)
    if branch in PROTECTED_BRANCHES:
        findings.append(("WARN", "branch", f"on {branch} (use a feature branch)"))
    if changed > max_lines:
        findings.append(("WARN", "scope", f"{changed} changed lines > {max_lines}"))

    findings.sort(key=lambda f: f[0] != "FAIL")
    if any(sev == "FAIL" for sev, _, _ in findings):
        status = "FAIL"
    elif findings:
        status = "WARN"
    else:
        status = "PASS"

    lines_out = [
        f"AUDIT: {status}",
        f"branch: {branch} | changed: {changed} lines (limit {max_lines}) | {scope}",
    ]
    for sev, loc, label in findings[:MAX_FINDINGS_SHOWN]:
        lines_out.append(f"{sev} {loc} {label}")
    if len(findings) > MAX_FINDINGS_SHOWN:
        lines_out.append(f"... (+{len(findings) - MAX_FINDINGS_SHOWN} more findings)")
    return status, "\n".join(lines_out)


def audit(
    path: str | os.PathLike[str] = ".",
    max_lines: int = 300,
    staged: bool = False,
) -> str:
    """Audit the working-tree (or staged) diff of a git repository.

    Returns a compact block starting with ``AUDIT: PASS``, ``AUDIT: WARN`` or
    ``AUDIT: FAIL`` followed by ``SEVERITY file:line label`` findings.
    """
    return _run_audit(path, max_lines=max_lines, staged_only=staged)[1]
