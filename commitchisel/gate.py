"""Pre-commit gate engine (invoked by ``commitchisel gate`` or installed Git hooks).

* Runs ``commitchisel`` check on staged code files (ruff + scoped pytest /
  ``node --test``, preferring repo venv) in parallel with staged ``audit``.
* Skips test/lint stages on docs-only commits (unless ``fallback = "full"``
  detects a config/source deletion), while still auditing staged diffs for
  secrets and hardcoded personal paths.
* Per-repo and env overrides:
  - ``COMMITCHISEL_GATE_TESTS`` / ``git config commitchisel.gateTests``
  - ``COMMITCHISEL_GATE_TIMEOUT`` / ``git config commitchisel.gateTimeout``
  - ``COMMITCHISEL_GATE_PYTEST_MARK`` / ``git config commitchisel.gatePytestMark``
  - ``COMMITCHISEL_GATE_CACHE`` / ``git config commitchisel.gateCache``
  - ``COMMITCHISEL_GATE_LOG`` / ``git config commitchisel.gateLog`` (explicit
    opt-in; disabled by default so no home-directory files are created)
* PASS-only stage cache stored in ``<git-common-dir>/commitchisel-gate-cache.json``.
  Failures are never cached; ruff always runs.
* Metadata-only multi-agent attribution (claude, codex, opencode, antigravity,
  unknown) recorded only when gate logging is explicitly enabled.

Stdlib only.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections import Counter
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

from .auditor import _run_audit
from .checks import (
    JS_EXTS,
    _all_test_files,
    _find_scoped_js_tests,
    _find_scoped_tests,
    _gate_table,
    _mapped_tests,
    _needs_full_suite,
    _pytest_env,
    _repo_venv_python,
    _run_check,
)
from .repo_guard import guard

GATE_TIMEOUT = 60.0
CODE_EXTS = (".py", *JS_EXTS)
CACHE_VERSION = 2
MAX_CACHE_ENTRIES = 32
MAX_HASH_BYTES = 1_000_000
_FALSEY = frozenset({"0", "false", "off", "no"})
_IGNORE_TREE_PARTS = frozenset(
    {".pytest_cache", ".ruff_cache", "__pycache__", ".mypy_cache"}
)
_SLOW_CONFIG_RE = re.compile(r"(?m)^\s*[\"']?slow\b\s*[:=]")
_SLOW_MARK_RE = re.compile(r"\bmark\.slow\b")


def _git(args: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        check=False,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def _read_gate_configs(repo_root: Path) -> dict[str, str]:
    """Read all ``commitchisel.gate*`` git config keys in a single subprocess call."""
    proc = _git(["config", "--get-regexp", r"^commitchisel\.gate"], repo_root)
    cfg: dict[str, str] = {}
    if proc.returncode != 0:
        return cfg
    for line in proc.stdout.splitlines():
        key, _, val = line.partition(" ")
        if key:
            cfg[key.lower()] = val.strip()
    return cfg


def gate_log_path(cfg: dict[str, str] | None = None) -> Path | None:
    """Opt-in gate telemetry path from ``$COMMITCHISEL_GATE_LOG`` or ``commitchisel.gateLog``.

    Returns ``None`` (logging disabled) when neither is explicitly configured.
    """
    raw = os.environ.get("COMMITCHISEL_GATE_LOG")
    if raw is None and cfg is not None:
        raw = cfg.get("commitchisel.gatelog")
    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned or cleaned.lower() in _FALSEY:
        return None
    return Path(cleaned).expanduser()


def gate_summary(
    path: str | os.PathLike[str] | None = None,
    days: int | None = None,
) -> list[str]:
    """Return three summary lines on pre-commit gate runs, or ``[]`` if no log."""
    log_path = Path(path).expanduser() if path is not None else gate_log_path()
    if log_path is None:
        return []
    cutoff = time.time() - days * 86400 if days else None
    runs = blocked = 0
    by_agent: Counter[str] = Counter()
    blocked_agent: Counter[str] = Counter()
    stages: Counter[str] = Counter()
    repos: Counter[str] = Counter()
    try:
        lines = log_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    for line in lines:
        try:
            entry = json.loads(line)
            if not isinstance(entry, dict):
                continue
            if cutoff and datetime.fromisoformat(entry["ts"]).timestamp() < cutoff:
                continue
        except (ValueError, KeyError, TypeError):
            continue
        runs += 1
        agent = str(entry.get("agent", "unknown"))
        by_agent[agent] += 1
        if entry.get("status") == "FAIL":
            blocked += 1
            blocked_agent[agent] += 1
            stages.update(entry.get("failed") or ["?"])
            repos[str(entry.get("repo", "?"))] += 1
    if not runs:
        return []
    agents = ", ".join(f"{a} {blocked_agent[a]}/{n}" for a, n in by_agent.most_common())
    pct = round(100 * blocked / runs)
    return [
        f"GATE: {runs} run(s) | {blocked} blocked ({pct}%) | blocked/runs: {agents}",
        "gate stages failed: "
        + (", ".join(f"{k} {n}" for k, n in stages.most_common(4)) or "-"),
        "gate repos blocked: "
        + (", ".join(f"{k} {n}" for k, n in repos.most_common(4)) or "-"),
    ]


def _staged_code(repo_root: Path) -> list[Path]:
    proc = _git(
        ["diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"], repo_root
    )
    if proc.returncode != 0:
        return []
    mapped = _mapped_tests(_gate_table(repo_root))
    return [
        repo_root / name
        for name in proc.stdout.split("\0")
        if name
        and (
            name in mapped
            or (name.lower().endswith(CODE_EXTS) and "node_modules" not in name)
        )
    ]


def _timeout(cfg: dict[str, str]) -> float:
    """``$COMMITCHISEL_GATE_TIMEOUT`` > ``git config commitchisel.gateTimeout`` > 60 s."""
    raw = os.environ.get("COMMITCHISEL_GATE_TIMEOUT")
    if raw is None or raw == "":
        raw = cfg.get("commitchisel.gatetimeout", "")
    try:
        return float(raw) if raw else GATE_TIMEOUT
    except ValueError:
        return GATE_TIMEOUT


def _bool_setting(
    cfg: dict[str, str], env_key: str, git_key: str, default: bool = True
) -> bool:
    raw = os.environ.get(env_key)
    if raw is None or raw == "":
        raw = cfg.get(git_key.lower())
    if raw is None or raw == "":
        return default
    return raw.strip().lower() not in _FALSEY


def _repo_uses_slow_marker(repo_root: Path, test_targets: list[str]) -> bool:
    for name in ("pyproject.toml", "pytest.ini", "setup.cfg", "tox.ini"):
        cfg_file = repo_root / name
        if cfg_file.is_file():
            try:
                if _SLOW_CONFIG_RE.search(cfg_file.read_text(encoding="utf-8", errors="replace")):
                    return True
            except OSError:
                pass
    for rel in test_targets:
        path = repo_root / rel
        if path.is_file():
            try:
                if _SLOW_MARK_RE.search(path.read_text(encoding="utf-8", errors="replace")):
                    return True
            except OSError:
                pass
    return False


def _pytest_mark(
    repo_root: Path, test_targets: list[str], cfg: dict[str, str], sources: list[Path]
) -> str | None:
    """``$COMMITCHISEL_GATE_PYTEST_MARK`` > ``git config commitchisel.gatePytestMark`` > auto."""
    if "COMMITCHISEL_GATE_PYTEST_MARK" in os.environ:
        raw = os.environ["COMMITCHISEL_GATE_PYTEST_MARK"].strip()
        return None if not raw or raw.lower() == "none" else raw
    if "commitchisel.gatepytestmark" in cfg:
        raw = cfg["commitchisel.gatepytestmark"].strip()
        return None if not raw or raw.lower() == "none" else raw
    slow_for = _gate_table(repo_root).get("slow_for")
    if isinstance(slow_for, list) and any(
        p.relative_to(repo_root).as_posix() in slow_for for p in sources
    ):
        return None
    return "not slow" if _repo_uses_slow_marker(repo_root, test_targets) else None


def _agent() -> str:
    """Metadata-only agent label from inherited session markers; never grants access."""
    if os.environ.get("CLAUDECODE"):
        return "claude"
    if any(k.startswith("OPENCODE") for k in os.environ):
        return "opencode"
    if any("ANTIGRAVITY" in k for k in os.environ):
        return "antigravity"
    if any(os.environ.get(key, "").strip() for key in ("CODEX_THREAD_ID", "CODEX_SESSION_ID")):
        return "codex"
    return "unknown"


def _log(path: Path | None, entry: dict) -> None:
    if path is None:
        return
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(entry, separators=(",", ":")) + "\n")
    except OSError:
        pass


def _failed_stages(report: str) -> list[str]:
    stages = []
    for line in report.splitlines():
        name, _, rest = line.partition(": ")
        if name in {"ruff", "pytest", "node"} and rest.startswith("FAIL"):
            stages.append("timeout" if "exit 124" in rest else name)
    return stages


# --- PASS-only stage cache ---


def _cache_path(repo_root: Path) -> Path | None:
    override = os.environ.get("COMMITCHISEL_GATE_CACHE_PATH")
    if override:
        return Path(override)
    proc = _git(["rev-parse", "--git-common-dir"], repo_root)
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    common = Path(proc.stdout.strip())
    if not common.is_absolute():
        common = (repo_root / common).resolve()
    return common / "commitchisel-gate-cache.json"


def _load_cache(path: Path | None) -> dict:
    empty = {"version": CACHE_VERSION, "tools": {}, "stages": {}}
    if path is None or not path.is_file():
        return empty
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if (
            isinstance(data, dict)
            and data.get("version") == CACHE_VERSION
            and isinstance(data.get("tools"), dict)
            and isinstance(data.get("stages"), dict)
        ):
            return data
    except (OSError, ValueError):
        pass
    return empty


def _save_cache(path: Path | None, data: dict) -> None:
    if path is None:
        return
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
        tmp.replace(path)
    except OSError:
        pass


def _file_digest(path: Path) -> str:
    try:
        st = path.stat()
        if not path.is_file():
            return "missing"
        if st.st_size > MAX_HASH_BYTES:
            return f"stat:{st.st_size}:{st.st_mtime_ns}"
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return "unreadable"


def _bin_fingerprint(binary: str) -> str:
    try:
        p = Path(binary).resolve()
        st = p.stat()
        return f"{p}|{st.st_mtime_ns}|{st.st_size}"
    except OSError:
        return binary


def _tool_version(cache: dict, binary: str, cmd: list[str], cwd: Path) -> tuple[str, bool]:
    """Return ``(version_string, cache_mutated)`` using binary stat memoization."""
    fp = _bin_fingerprint(binary)
    cached = cache["tools"].get(fp)
    if isinstance(cached, str) and cached:
        return cached, False
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            check=False,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        raw = (proc.stdout or proc.stderr).strip()
        ver = raw.splitlines()[0] if raw else "unknown"
    except (OSError, subprocess.SubprocessError):
        ver = "unknown"
    cache["tools"][fp] = ver
    return ver, True


def _venv_pytest_version(venv_python: str) -> str | None:
    """Fast stdlib lookup of pytest version from a repo venv's dist-info."""
    venv_dir = Path(venv_python).resolve().parents[1]
    candidates = [
        venv_dir / "Lib" / "site-packages",
        *venv_dir.glob("lib/python*/site-packages"),
    ]
    for site in candidates:
        if not site.is_dir():
            continue
        for dist in sorted(site.glob("pytest-*.dist-info")):
            meta = dist / "METADATA"
            if meta.is_file():
                try:
                    for line in meta.read_text(encoding="utf-8", errors="replace").splitlines():
                        if line.startswith("Version:"):
                            return line.split(":", 1)[1].strip()
                except OSError:
                    pass
    return None


def _pytest_version(cache: dict, repo_root: Path) -> tuple[str, bool]:
    venv_py = _repo_venv_python(repo_root)
    if venv_py:
        ver = _venv_pytest_version(venv_py)
        if ver:
            return f"venv:{_bin_fingerprint(venv_py)}|pytest:{ver}", False
        raw, dirty = _tool_version(
            cache, f"pytest:{venv_py}", [venv_py, "-m", "pytest", "--version"], repo_root
        )
        return f"venv:{_bin_fingerprint(venv_py)}|{raw}", dirty
    try:
        ver = importlib.metadata.version("pytest")
        return f"sys:{sys.version_info[:3]}|pytest:{ver}", False
    except importlib.metadata.PackageNotFoundError:
        pytest_bin = shutil.which("pytest")
        if pytest_bin:
            return _tool_version(cache, pytest_bin, [pytest_bin, "--version"], repo_root)
        return "missing", False


def _repo_tree_fingerprint(repo_root: Path) -> dict[str, object]:
    """Snapshot HEAD + all dirty/untracked files so any repo edit invalidates test caches."""
    head = _git(["rev-parse", "HEAD"], repo_root)
    head_sha = head.stdout.strip() if head.returncode == 0 else "NO_HEAD"
    status = _git(["status", "--porcelain", "-uall", "-z"], repo_root)
    dirty: list[tuple[str, str, str]] = []
    if status.returncode == 0:
        tokens = status.stdout.split("\0")
        i = 0
        while i < len(tokens):
            entry = tokens[i]
            i += 1
            if len(entry) < 4:
                continue
            code, rel = entry[:2], entry[3:]
            if code[0] in ("R", "C") or code[1] in ("R", "C"):
                i += 1
            rel_parts = Path(rel).parts
            if any(part in _IGNORE_TREE_PARTS for part in rel_parts) or rel.endswith(".pyc"):
                continue
            dirty.append((rel, code, _file_digest(repo_root / rel)))
    dirty.sort()
    return {"head": head_sha, "dirty": dirty}


def _config_hashes(repo_root: Path, names: tuple[str, ...]) -> dict[str, str]:
    return {
        name: _file_digest(repo_root / name) for name in names if (repo_root / name).is_file()
    }


def _hash_payload(payload: object) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _checker_digest() -> str:
    """Hash of the gate's own code, so changed checks never reuse an old PASS."""
    pkg = Path(__file__).resolve().parent
    code = [
        pkg / "gate.py",
        pkg / "checks.py",
        pkg / "runner.py",
        pkg / "auditor.py",
        pkg / "repo_guard.py",
    ]
    return _hash_payload([_file_digest(p) for p in code])


def _build_cache_keys(
    repo_root: Path,
    changed_js: list[Path],
    test_targets: list[str],
    js_targets: list[str],
    timeout: float,
    tests_on: bool,
    pytest_mark: str | None,
    cache: dict,
) -> tuple[dict[str, str], bool]:
    keys: dict[str, str] = {}
    mutated = False
    tree_fp: dict[str, object] | None = None
    checker = _checker_digest()

    if tests_on and test_targets:
        tree_fp = _repo_tree_fingerprint(repo_root)
        pytest_ver, d = _pytest_version(cache, repo_root)
        mutated = mutated or d
        keys["pytest"] = _hash_payload(
            {
                "stage": "pytest",
                "checker": checker,
                "version": pytest_ver,
                "gate": {
                    "timeout": timeout,
                    "pytest_mark": pytest_mark,
                    "qt": _pytest_env().get("QT_QPA_PLATFORM"),
                },
                "configs": _config_hashes(
                    repo_root,
                    (
                        "pyproject.toml",
                        "pytest.ini",
                        "setup.cfg",
                        "tox.ini",
                        "conftest.py",
                        "tests/conftest.py",
                    ),
                ),
                "targets": [(t, _file_digest(repo_root / t)) for t in test_targets],
                "tree": tree_fp,
            }
        )

    if tests_on and changed_js and js_targets:
        node_bin = shutil.which("node")
        if node_bin:
            tree_fp = tree_fp or _repo_tree_fingerprint(repo_root)
            node_ver, d = _tool_version(cache, node_bin, [node_bin, "--version"], repo_root)
            mutated = mutated or d
            keys["node"] = _hash_payload(
                {
                    "stage": "node",
                    "checker": checker,
                    "version": node_ver,
                    "gate": {"timeout": timeout},
                    "configs": _config_hashes(repo_root, ("package.json",)),
                    "targets": [(t, _file_digest(repo_root / t)) for t in js_targets],
                    "tree": tree_fp,
                }
            )

    return keys, mutated


def _lookup_cached_passes(cache: dict, keys: dict[str, str]) -> dict[str, str]:
    hits: dict[str, str] = {}
    stages_map = cache.get("stages", {})
    for stage, key in keys.items():
        saved = stages_map.get(stage, {}).get(key)
        if isinstance(saved, str) and saved.startswith("PASS"):
            hits[stage] = f"{saved} [cached]"
    return hits


def _record_passes(
    cache: dict, keys: dict[str, str], stage_info: dict[str, dict[str, object]]
) -> bool:
    mutated = False
    stages_map = cache.setdefault("stages", {})
    for stage, key in keys.items():
        info = stage_info.get(stage)
        if not info or info.get("status") != "PASS" or info.get("cached"):
            continue
        summary = info.get("summary")
        if not isinstance(summary, str) or not summary.startswith("PASS"):
            continue
        bucket = stages_map.setdefault(stage, {})
        bucket[key] = summary
        while len(bucket) > MAX_CACHE_ENTRIES:
            bucket.pop(next(iter(bucket)))
        mutated = True
    return mutated


def _timed_audit(repo_root: Path) -> tuple[str, str, float]:
    t0 = time.monotonic()
    status, report = _run_audit(repo_root, staged_only=True)
    return status, report, round(time.monotonic() - t0, 2)


def run_gate(repo_path: str | os.PathLike[str] = ".") -> int:
    """Execute the pre-commit gate against ``repo_path``; return 0 on pass, 1 on block."""
    repo_root = Path(repo_path).expanduser().resolve()
    valid, notice = guard(repo_root)
    if notice:
        sys.stderr.write(notice + "\n")
    if not valid:
        return 1
    started = time.monotonic()
    failed: list[str] = []
    cfg = _read_gate_configs(repo_root)
    tests_on = _bool_setting(
        cfg, "COMMITCHISEL_GATE_TESTS", "commitchisel.gateTests", default=True
    )
    cache_on = _bool_setting(
        cfg, "COMMITCHISEL_GATE_CACHE", "commitchisel.gateCache", default=True
    )
    timeout = _timeout(cfg)
    log_path = gate_log_path(cfg)

    staged = _staged_code(repo_root)
    full_suite = _needs_full_suite(repo_root, staged=True)
    stage_info: dict[str, dict[str, object]] = {}
    cache_path = _cache_path(repo_root) if ((staged or full_suite) and cache_on) else None
    cache_data = _load_cache(cache_path) if cache_path else {}
    cache_keys: dict[str, str] = {}
    cache_mutated = False

    if staged or full_suite:
        mapped = _mapped_tests(_gate_table(repo_root))
        test_sources = [
            p.resolve()
            for p in staged
            if p.is_file()
            and (p.suffix.lower() == ".py" or p.relative_to(repo_root).as_posix() in mapped)
        ]
        if full_suite:
            test_sources += _all_test_files(repo_root)
        changed_js = [
            p.resolve()
            for p in staged
            if p.is_file() and p.suffix.lower() in JS_EXTS and "node_modules" not in p.parts
        ]
        test_targets = _find_scoped_tests(repo_root, test_sources) if tests_on else []
        js_targets = (
            _find_scoped_js_tests(repo_root, changed_js) if (tests_on and changed_js) else []
        )
        mark = (
            _pytest_mark(repo_root, test_targets, cfg, test_sources)
            if (tests_on and test_targets)
            else None
        )

        cached_stages: dict[str, str] = {}
        if cache_path:
            cache_keys, cache_mutated = _build_cache_keys(
                repo_root,
                changed_js,
                test_targets,
                js_targets,
                timeout,
                tests_on,
                mark,
                cache_data,
            )
            cached_stages = _lookup_cached_passes(cache_data, cache_keys)

        with ThreadPoolExecutor(max_workers=2) as pool:
            check_fut = pool.submit(
                _run_check,
                repo_root,
                files=staged,
                timeout=timeout,
                tests=tests_on,
                pytest_mark=mark,
                cached_stages=cached_stages,
                stage_info=stage_info,
                full_suite=full_suite,
            )
            audit_fut = pool.submit(_timed_audit, repo_root)
            ok, report = check_fut.result()
            audit_status, audit_report, audit_secs = audit_fut.result()

        if cache_path and (_record_passes(cache_data, cache_keys, stage_info) or cache_mutated):
            _save_cache(cache_path, cache_data)

        if not ok:
            failed.extend(_failed_stages(report) or ["check"])
            sys.stderr.write(report + "\n")
        tests = "on" if tests_on else "disabled"
    else:
        audit_status, audit_report, audit_secs = _timed_audit(repo_root)
        tests = "skipped (no code staged)"

    if audit_status != "PASS":
        sys.stderr.write(audit_report + "\n")
    if audit_status == "FAIL":
        failed.append("audit")

    branch = _git(["symbolic-ref", "--short", "-q", "HEAD"], repo_root).stdout.strip()
    status = "FAIL" if failed else ("WARN" if notice or audit_status == "WARN" else "PASS")
    stage_secs = {
        name: float(stage_info[name]["secs"])
        for name in ("ruff", "pytest", "node")
        if name in stage_info
    }
    stage_secs["audit"] = audit_secs
    cached_list = [
        name for name in ("ruff", "pytest", "node") if stage_info.get(name, {}).get("cached")
    ]
    _log(
        log_path,
        {
            "ts": datetime.now(UTC).isoformat(timespec="seconds"),
            "repo": repo_root.name,
            "branch": branch or "detached",
            "agent": _agent(),
            "status": status,
            "failed": failed,
            "tests": tests,
            "files": len(staged),
            "secs": round(time.monotonic() - started, 2),
            "stages": stage_secs,
            "cached": cached_list,
        },
    )

    if failed:
        sys.stderr.write(
            f"commitchisel pre-commit: commit blocked ({', '.join(failed)}); fix the "
            "findings, or add 'commitchisel: allow' on an intended line\n"
        )
        return 1
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="commitchisel gate",
        description="Run the staged pre-commit gate, or summarize an opt-in gate log.",
    )
    parser.add_argument("path", nargs="?", default=".", help="Repository path (default: .).")
    parser.add_argument(
        "--summary",
        action="store_true",
        help="Summarize multi-agent outcomes from an opt-in gate JSONL log.",
    )
    parser.add_argument("--log", default=None, help="Gate JSONL log file for --summary.")
    parser.add_argument("--days", type=int, default=None, help="Only include the last N days.")
    args = parser.parse_args(argv)

    if args.summary:
        cfg = _read_gate_configs(Path(args.path).expanduser().resolve())
        target = Path(args.log).expanduser() if args.log else gate_log_path(cfg)
        if target is None:
            sys.stdout.write(
                "GATE: logging disabled (set COMMITCHISEL_GATE_LOG or git config "
                "commitchisel.gateLog, or pass --log PATH)\n"
            )
            return 0
        lines = gate_summary(target, days=args.days)
        if not lines:
            sys.stdout.write(f"GATE: no gate entries found at {target}\n")
        else:
            sys.stdout.write("\n".join(lines) + "\n")
        return 0

    return run_gate(args.path)


if __name__ == "__main__":
    sys.exit(main())
