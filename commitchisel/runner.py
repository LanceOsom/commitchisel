"""Command runner with stdlib noise compression and opt-in RTK routing."""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import sys
import tomllib
from collections.abc import Mapping, Sequence
from pathlib import Path

RTK_COMMANDS = frozenset({"git", "pytest", "npm", "pnpm", "cargo"})

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_SHELL_META_RE = re.compile(r"[|&><;]")

_BOILERPLATE_PATTERNS = (
    re.compile(r"^=+\s*test session starts\s*=+$", re.IGNORECASE),
    re.compile(r"^platform\s+.*python\s+", re.IGNORECASE),
    re.compile(r"^(?:cachedir|rootdir|configfile|plugins|inifile):", re.IGNORECASE),
    re.compile(r"^collecting\s*\.\.\.", re.IGNORECASE),
    re.compile(r"^collected\s+\d+\s+items?", re.IGNORECASE),
    re.compile(r"^\s*\.+\s*\[\s*\d+%\]\s*$"),
    re.compile(r"^\s*\S+\.py\s+\.+\s*\[\s*\d+%\]\s*$"),
    re.compile(r"^\s*\S+::\S+\s+PASSED(?:\s+\[\s*\d+%\])?\s*$"),
    re.compile(r"^\s*(?:PASS|✓|✔)\s+"),
    re.compile(r"^\s*ok\s+\S+"),
    re.compile(r"^\s*#\s*Subtest:"),
)

_SUMMARY_PATTERNS = (
    re.compile(
        r"(?:\d+\s+(?:passed|failed|error|errors|skipped|xfailed|xpassed|warnings?))",
        re.IGNORECASE,
    ),
    re.compile(r"^=+\s*.*\s*=+$"),
    re.compile(r"^(?:FAILED|ERROR)\s+"),
    re.compile(r"^Tests?:\s+"),
    re.compile(r"^test result:\s+"),
    re.compile(
        r"^\s*(?:ℹ|#)\s*(?:tests|suites|pass|fail|cancelled|skipped|todo|duration_ms)\s+\d"
    ),
)

_FAILURE_PATTERNS = (
    re.compile(r"^(?:FAILED|ERROR)\s+"),
    re.compile(r"^=+\s*(?:FAILURES|ERRORS|short test summary info)\s*=+$", re.IGNORECASE),
    re.compile(r"^_{3,}\s+.+\s+_{3,}$"),
    re.compile(r"^E\s+"),
    re.compile(r"^>\s+"),
    re.compile(r"^Traceback \(most recent call last\):"),
    re.compile(r'^\s*File ".*", line \d+'),
    re.compile(r"^[\w./\\-]+:\d+:(?:\d+:)?\s+"),
    re.compile(
        r"^(?:AssertionError|Error|Exception|TypeError|ValueError|RuntimeError|"
        r"KeyError|ImportError|SyntaxError)\b"
    ),
    re.compile(r"^\s*(?:Expected|Received|Actual|assert\s)"),
    re.compile(r"^\s*(?:not ok\b|✖)"),
    re.compile(r"^\s*(?:error|expected|actual|operator|code):\s"),
)


def _leading_command_name(token: str) -> str:
    cleaned = token.strip().strip('"').strip("'")
    return Path(cleaned).stem.lower()


def _parse_str_cmd(cmd: str) -> tuple[str, bool]:
    """Return (leading_cmd_name, has_shell_meta)."""
    has_meta = bool(_SHELL_META_RE.search(cmd))
    stripped = cmd.strip()
    if not stripped:
        return "", has_meta
    try:
        tokens = shlex.split(stripped, posix=False)
        first = tokens[0] if tokens else ""
    except ValueError:
        first = stripped.split()[0]
    return _leading_command_name(first), has_meta


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def _is_boilerplate(line: str) -> bool:
    return any(pat.match(line) for pat in _BOILERPLATE_PATTERNS)


def _is_summary(line: str) -> bool:
    return any(pat.search(line) for pat in _SUMMARY_PATTERNS)


def _is_failure_line(line: str) -> bool:
    return any(pat.match(line) for pat in _FAILURE_PATTERNS)


def _compress_output(output: str, returncode: int, max_lines: int = 80) -> str:
    cleaned = _strip_ansi(output).replace("\r\n", "\n").replace("\r", "\n")
    raw_lines = [line.rstrip() for line in cleaned.splitlines()]
    non_empty = [line for line in raw_lines if line.strip()]
    if not non_empty:
        return ""

    looks_like_test_output = any(_is_boilerplate(line) for line in non_empty)

    if returncode == 0:
        kept = [line for line in non_empty if not _is_boilerplate(line)]
        if not kept:
            kept = non_empty[-3:]
        elif looks_like_test_output and len(kept) > 20:
            summary = [line for line in kept if _is_summary(line)]
            kept = summary[-10:] if summary else kept[-10:]
        elif len(kept) > max_lines:
            omitted = len(kept) - max_lines
            kept = kept[: max_lines - 10] + [f"... (+{omitted} omitted lines)"] + kept[-10:]
        return "\n".join(kept)

    # Non-zero exit: retain failure assertions, concise tracebacks, and summary lines.
    kept: list[str] = []
    in_traceback = False
    traceback_budget = 0

    for line in non_empty:
        if _is_boilerplate(line):
            continue
        if _is_failure_line(line) or _is_summary(line):
            kept.append(line)
            if line.startswith(("Traceback (", "___")):
                in_traceback = True
                traceback_budget = 12
            elif in_traceback:
                traceback_budget = max(traceback_budget - 1, 0)
        elif in_traceback and traceback_budget > 0:
            kept.append(line)
            traceback_budget -= 1
            if traceback_budget == 0:
                in_traceback = False

    if not kept:
        kept = [line for line in non_empty if not _is_boilerplate(line)][-25:]
        if not kept:
            kept = non_empty[-25:]

    if len(kept) > max_lines:
        omitted = len(kept) - max_lines
        kept = kept[: max_lines - 12] + [f"... (+{omitted} omitted lines)"] + kept[-12:]

    return "\n".join(kept)


def _kill_tree(proc: subprocess.Popen[str]) -> None:
    """Kill a process and its children (pytest may spawn workers holding pipes)."""
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
            capture_output=True,
            check=False,
        )
    else:
        proc.kill()
    try:
        proc.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()


def _child_home(env: Mapping[str, str]) -> str:
    """Home directory of a process started with ``env``; empty when there is none."""
    if os.name == "nt":
        return env.get("USERPROFILE") or env.get("HOMEDRIVE", "") + env.get("HOMEPATH", "")
    if env.get("HOME"):
        return env["HOME"]
    import pwd  # POSIX only

    try:
        return pwd.getpwuid(os.getuid()).pw_dir
    except KeyError:
        return ""


def _child_temp(env: Mapping[str, str]) -> Path:
    """Temp directory of a process started with ``env``; never a relative path."""
    names = ("TEMP", "TMP") if os.name == "nt" else ("TMPDIR", "TEMP", "TMP")
    for name in names:
        base = Path(env.get(name) or "")
        if base.is_absolute():
            return base
    if os.name == "nt":
        return Path(env.get("SYSTEMROOT") or r"C:\Windows") / "Temp"
    return Path("/tmp")


def _rtk_dirs(env: Mapping[str, str]) -> tuple[Path | None, Path | None]:
    """RTK's (data, config) directories for a child with ``env``, as RTK picks them."""
    if os.name == "nt":
        data, config = ("LOCALAPPDATA", "AppData/Local"), ("APPDATA", "AppData/Roaming")
    elif sys.platform == "darwin":
        data = config = ("", "Library/Application Support")
    else:
        data, config = ("XDG_DATA_HOME", ".local/share"), ("XDG_CONFIG_HOME", ".config")
    home = _child_home(env)

    def resolve(name: str, under_home: str) -> Path | None:
        for base in (Path(env.get(name) or ""), Path(home) / under_home):
            if base.is_absolute():
                return base / "rtk"
        return None

    return resolve(*data), resolve(*config)


def _rtk_configured_db(config_dir: Path | None) -> str | None:
    """Absolute ``[tracking] database_path`` from RTK's own config file, if any."""
    if config_dir is None:
        return None
    try:
        config = tomllib.loads((config_dir / "config.toml").read_text(encoding="utf-8"))
        path = config["tracking"]["database_path"]
        return path if Path(path).is_absolute() else None
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _rtk_env(env: Mapping[str, str] | None) -> dict[str, str]:
    """Child environment that keeps RTK's history database out of the repo.

    When RTK cannot find the user's data directory it writes ``rtk/history.db``
    under the working directory. That untracked file changes on every run, so the
    gate never reused a cached PASS. Name the location outright instead:

    1. an ``RTK_DB_PATH`` that is already set;
    2. an absolute ``[tracking] database_path`` in RTK's config. A relative one is
       overridden on purpose, because it would land in the repo;
    3. RTK's normal per-user location, for the child's home and not the caller's;
    4. the child's temp directory, when it has no home.
    """
    child = dict(os.environ if env is None else env)
    names = {k.upper(): v for k, v in child.items()} if os.name == "nt" else child
    if names.get("RTK_DB_PATH"):
        return child
    data_dir, config_dir = _rtk_dirs(names)
    default = (data_dir or _child_temp(names) / "rtk") / "history.db"
    child["RTK_DB_PATH"] = _rtk_configured_db(config_dir) or str(default)
    return child


def _rtk_enabled(use_rtk: bool | None) -> bool:
    """External RTK routing is explicit opt-in via ``use_rtk=True`` or ``COMMITCHISEL_RTK=1``."""
    if use_rtk is not None:
        return bool(use_rtk)
    return os.environ.get("COMMITCHISEL_RTK", "").strip().lower() in {"1", "true", "yes", "on"}


def _execute(
    cmd: str | Sequence[str],
    raw: bool = False,
    cwd: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
    timeout: float | None = None,
    use_rtk: bool | None = None,
) -> tuple[int, str]:
    rtk_path = shutil.which("rtk") if (not raw and _rtk_enabled(use_rtk)) else None
    used_rtk = False
    work_dir = str(Path(cwd).expanduser().resolve()) if cwd is not None else None
    proc_env = dict(env) if env is not None else None

    if isinstance(cmd, str):
        lead, has_meta = _parse_str_cmd(cmd)
        actual_cmd: str | list[str] = cmd
        if rtk_path and lead in RTK_COMMANDS and not has_meta:
            actual_cmd = f'"{rtk_path}" {cmd}'
            used_rtk = True
        popen_args: str | list[str] = actual_cmd
        use_shell = True
    else:
        argv = [str(part) for part in cmd]
        if not argv:
            return 2, "exit: 2\nerror: empty command"
        lead = _leading_command_name(argv[0])
        if rtk_path and lead in RTK_COMMANDS:
            argv = [rtk_path, *argv]
            used_rtk = True
        else:
            resolved = shutil.which(argv[0])
            if resolved:
                argv = [resolved, *argv[1:]]
        popen_args = argv
        use_shell = False

    if used_rtk:
        proc_env = _rtk_env(proc_env)
    common = {
        "shell": use_shell,
        "cwd": work_dir,
        "env": proc_env,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
    }
    if timeout is None:
        proc = subprocess.run(popen_args, capture_output=True, check=False, **common)
        stdout, stderr = proc.stdout, proc.stderr
    else:
        proc = subprocess.Popen(
            popen_args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **common
        )
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            _kill_tree(proc)
            return 124, f"exit: 124\nerror: timed out after {timeout:g}s"

    parts = [part for part in (stdout, stderr) if part]
    combined = "\n".join(parts)

    if raw or used_rtk:
        body = combined.strip()
    else:
        body = _compress_output(combined, proc.returncode)

    header = f"exit: {proc.returncode}"
    text = f"{header}\n{body}" if body else header
    return proc.returncode, text


def run(
    cmd: str | Sequence[str],
    raw: bool = False,
    cwd: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
    use_rtk: bool | None = None,
) -> str:
    """Execute a command with stdlib noise compression or explicit opt-in RTK routing."""
    _, output = _execute(cmd, raw=raw, cwd=cwd, env=env, use_rtk=use_rtk)
    return output
