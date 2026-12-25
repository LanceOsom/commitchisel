"""Pre-flight verification checks (branch guard, diff stat, ruff, scoped pytest/node)."""

from __future__ import annotations

import contextlib
import importlib.util
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import runner
from .repo_guard import guard

PROTECTED_BRANCHES = frozenset({"main", "master"})

JS_EXTS = (".js", ".mjs", ".cjs")
_NODE_COUNT_RE = re.compile(r"^\s*(?:ℹ|#)\s*(pass|fail)\s+(\d+)")
_COLLECTED_RE = re.compile(r"^(\d+)(?:/\d+)? tests? collected\b")
MAX_SHARDS = 8
# <source>.<python tag>[.opt-N].pyc, or pytest's <source>.<python tag>-pytest-<version>.pyc.
_CACHE_FILE_RE = re.compile(
    r"(.+?)\.[A-Za-z]+-?\d\w*(?:-\d\w*)?(?:\.opt-\w+|-pytest-[\w.+!]+)?\.py[co]"
)


def _gate_table(root: Path) -> dict:
    """Optional ``[tool.commitchisel.gate]`` table of the repo's ``pyproject.toml``.

    * ``tests``: map of source path -> test files, preferred over name matching.
    * ``fallback = "full"``: a source without a mapping or same-name test runs
      every test file instead of the package-level guess. So do the changes in
      ``_needs_full_suite``.
    * ``shards``: split the selected tests over N parallel pytest processes.
      Only for suites whose tests do not depend on each other.
    * ``slow_for``: source paths whose commits also run the ``slow`` tests.
    """
    try:
        return _parse_gate((root / "pyproject.toml").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _parse_gate(text: str) -> dict:
    try:
        gate = tomllib.loads(text).get("tool", {}).get("commitchisel", {}).get("gate", {})
    except (ValueError, AttributeError):
        return {}
    return gate if isinstance(gate, dict) else {}


def _mapped_tests(gate: dict) -> dict[str, list[str]]:
    raw = gate.get("tests")
    if not isinstance(raw, dict):
        return {}
    return {
        src: [t for t in ([val] if isinstance(val, str) else val) if isinstance(t, str)]
        for src, val in raw.items()
        if isinstance(val, (str, list))
    }


def _needs_full_suite(root: Path, staged: bool = False) -> bool:
    """Whether a ``fallback = "full"`` repo has a change that no file mapping covers.

    That is any change to ``pyproject.toml`` (it holds the map and the pytest
    config), or a deleted or renamed source. The setting also counts when only
    HEAD has it, so a commit that breaks or removes it still runs the tests.
    """
    diff = ["diff", "--cached" if staged else "HEAD", "--name-status", "--no-renames", "-z"]
    proc = _git(diff, root)
    if proc.returncode != 0:
        return False
    fields = proc.stdout.split("\0")
    changes = list(zip(fields[::2], fields[1::2], strict=False))
    config = any(name == "pyproject.toml" for _, name in changes)
    deleted = {name for status, name in changes if status == "D"}
    if not config and not deleted:
        return False
    head = _git(["show", "HEAD:./pyproject.toml"], root)
    gates = [_gate_table(root), _parse_gate(head.stdout) if head.returncode == 0 else {}]
    if not any(gate.get("fallback") == "full" for gate in gates):
        return False
    return config or any(
        name.endswith(".py") or any(name in _mapped_tests(gate) for gate in gates)
        for name in deleted
    )


def _all_test_files(root: Path) -> list[Path]:
    tests_dir = root / "tests"
    if not tests_dir.is_dir():
        return []
    return sorted(p for p in tests_dir.rglob("*.py") if _is_test_file(p))


# Git exports these to hooks (GIT_DIR when committing in a linked worktree). Tests
# that inherit them would run their own git commands against the real repo.
GIT_LOCATION_VARS = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_IMPLICIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_PREFIX",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_CONFIG_PARAMETERS",
)


def _test_env() -> dict[str, str]:
    """os.environ without git's hook-time repo location."""
    return {k: v for k, v in os.environ.items() if k.upper() not in GIT_LOCATION_VARS}


def _pytest_env() -> dict[str, str]:
    """Test environment that defaults Qt to headless unless explicitly overridden."""
    env = _test_env()
    env.setdefault("QT_QPA_PLATFORM", "offscreen")
    return env


def _is_js_test_file(path: Path, root: Path) -> bool:
    if path.suffix.lower() not in JS_EXTS:
        return False
    stem = path.stem.lower()
    if stem.endswith((".test", "_test")):
        return True
    try:
        parts = path.relative_to(root).parts
    except ValueError:
        return False
    return len(parts) >= 2 and parts[0].lower() == "tests"


def _find_scoped_js_tests(root: Path, changed_js: list[Path]) -> list[str]:
    targets: list[str] = []
    seen: set[Path] = set()

    def add_target(p: Path) -> None:
        resolved = p.resolve()
        if resolved.is_file() and resolved not in seen:
            seen.add(resolved)
            targets.append(resolved.relative_to(root).as_posix())

    source_changed_without_match = False
    for js_file in changed_js:
        if _is_js_test_file(js_file, root):
            add_target(js_file)
            continue
        stem = js_file.stem
        matched = False
        for ext in JS_EXTS:
            for cand in (
                root / "tests" / f"{stem}_test{ext}",
                root / "tests" / f"{stem}.test{ext}",
                js_file.parent / f"{stem}_test{ext}",
                js_file.parent / f"{stem}.test{ext}",
            ):
                if cand.is_file():
                    add_target(cand)
                    matched = True
        if not matched:
            source_changed_without_match = True

    tests_dir = root / "tests"
    if source_changed_without_match and tests_dir.is_dir():
        all_js = sorted(
            p for p in tests_dir.iterdir() if p.is_file() and p.suffix.lower() in JS_EXTS
        )
        named = [p for p in all_js if p.stem.lower().endswith(("_test", ".test"))]
        for p in named or all_js:
            add_target(p)

    return targets


def _node_summary(out: str) -> str:
    counts: dict[str, str] = {}
    for line in out.splitlines():
        match = _NODE_COUNT_RE.match(line)
        if match:
            counts[match.group(1)] = match.group(2)
    if counts:
        return ", ".join(f"{k} {counts[k]}" for k in ("pass", "fail") if k in counts)
    return next(
        (
            line.strip()
            for line in reversed(out.splitlines())
            if line.strip() and not line.startswith("exit:")
        ),
        "",
    )


def _git(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        check=False,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def _changed_files(root: Path) -> list[Path]:
    proc = _git(["status", "--porcelain", "-uall"], root)
    if proc.returncode != 0:
        return []
    files: list[Path] = []
    seen: set[Path] = set()
    for line in proc.stdout.splitlines():
        if len(line) < 4:
            continue
        rel = line[3:].strip()
        if " -> " in rel:
            rel = rel.split(" -> ", 1)[1].strip()
        rel = rel.strip('"')
        candidate = (root / rel).resolve()
        if candidate.is_file() and candidate not in seen:
            seen.add(candidate)
            files.append(candidate)
    return files


def _repo_venv_python(repo_root: Path) -> str | None:
    """The repo's ``.venv``/``venv`` interpreter, if one exists."""
    for name in (".venv", "venv"):
        for rel in ("Scripts/python.exe", "bin/python"):
            candidate = repo_root / name / rel
            if candidate.is_file():
                return str(candidate)
    return None


def _is_test_file(path: Path) -> bool:
    name = path.name
    return path.suffix.lower() == ".py" and (
        name.startswith("test_") or name.endswith("_test.py")
    )


def _find_scoped_tests(root: Path, changed_py: list[Path]) -> list[str]:
    targets: list[str] = []
    seen: set[Path] = set()

    def add_target(p: Path) -> None:
        resolved = p.resolve()
        if resolved.is_file() and resolved not in seen:
            seen.add(resolved)
            try:
                targets.append(resolved.relative_to(root).as_posix())
            except ValueError:
                targets.append(str(resolved))

    gate = _gate_table(root)
    mapping = _mapped_tests(gate)
    full = gate.get("fallback") == "full"

    for py_file in changed_py:
        if _is_test_file(py_file):
            add_target(py_file)
            continue
        try:
            rel = py_file.relative_to(root).as_posix()
        except ValueError:
            rel = ""
        mapped = [root / t for t in mapping.get(rel, [])]
        if mapped and all(p.is_file() for p in mapped):
            for p in mapped:
                add_target(p)
            continue
        stem = py_file.stem
        direct = [
            root / "tests" / f"test_{stem}.py",
            root / "tests" / f"{stem}_test.py",
            py_file.parent / f"test_{stem}.py",
            py_file.parent / f"{stem}_test.py",
        ]
        matched_direct = False
        for cand in direct:
            if cand.is_file():
                add_target(cand)
                matched_direct = True
        if not matched_direct and full:
            for p in _all_test_files(root):
                add_target(p)
            continue
        if not matched_direct:
            try:
                rel_parts = py_file.relative_to(root).parts
                if len(rel_parts) >= 2:
                    pkg_test = root / "tests" / f"test_{rel_parts[0]}.py"
                    if pkg_test.is_file():
                        add_target(pkg_test)
            except ValueError:
                pass

    return targets


def _diff_stat(root: Path) -> str:
    proc = _git(["diff", "HEAD", "--stat"], root)
    if proc.returncode != 0:
        proc = _git(["diff", "--stat"], root)
    text = proc.stdout.strip()
    return text if text else "(no diff)"


def _run_ruff_stage(
    repo_root: Path,
    changed_py: list[Path],
    timeout: float | None,
    cached_status: str | None,
) -> tuple[bool, str, str | None, dict[str, object]]:
    t0 = time.monotonic()
    if not changed_py:
        return (
            True,
            "skipped (no changed .py files)",
            None,
            {"status": "SKIP", "secs": 0.0, "cached": False},
        )
    if cached_status is not None:
        return (
            True,
            cached_status,
            None,
            {"status": "PASS", "summary": cached_status, "secs": 0.0, "cached": True},
        )
    ruff_bin = shutil.which("ruff")
    if not ruff_bin:
        return (
            True,
            "skipped (not installed)",
            None,
            {"status": "SKIP", "secs": 0.0, "cached": False},
        )
    rel_py = [p.relative_to(repo_root).as_posix() for p in changed_py]
    rc, out = runner._execute(
        [ruff_bin, "check", "--output-format=concise", *rel_py],
        raw=False,
        cwd=repo_root,
        timeout=timeout,
    )
    elapsed = round(time.monotonic() - t0, 2)
    if rc == 0:
        status = f"PASS ({len(rel_py)} file(s))"
        return (
            True,
            status,
            None,
            {"status": "PASS", "summary": status, "secs": elapsed, "cached": False},
        )
    status = f"FAIL (exit {rc})"
    return (
        False,
        status,
        f"[ruff]\n{out}",
        {"status": "FAIL", "summary": status, "secs": elapsed, "cached": False},
    )


def _run_pytest_chunk(
    base_cmd: list[str],
    targets: list[str],
    repo_root: Path,
    env: dict[str, str],
    timeout: float | None,
    pytest_mark: str | None,
    cache_dir: str | None = None,
) -> tuple[bool, int, str, str]:
    cmd = [*base_cmd]
    if cache_dir:
        cmd.extend(["-o", f"cache_dir={cache_dir}"])
    cmd.extend(targets)
    rc, out = runner._execute(cmd, raw=False, cwd=repo_root, env=env, timeout=timeout)
    summary_line = next(
        (
            line
            for line in reversed(out.splitlines())
            if line.strip() and not line.startswith("exit:")
        ),
        "",
    )
    if rc == 0:
        return True, rc, summary_line, out
    if rc == 5 and pytest_mark and ("deselected" in out.lower() or "no tests ran" in out.lower()):
        return True, 0, f"0 selected; -m {pytest_mark!r}", out
    return False, rc, summary_line, out


def _shard_count(repo_root: Path) -> int:
    raw = _gate_table(repo_root).get("shards")
    return min(raw, MAX_SHARDS) if type(raw) is int and raw > 1 else 1


def _collect_node_ids(
    base_cmd: list[str],
    targets: list[str],
    repo_root: Path,
    env: dict[str, str],
    timeout: float | None,
) -> list[str]:
    """Selected test ids, or ``[]`` when they cannot be listed with certainty."""
    rc, out = runner._execute(
        [*base_cmd, "--collect-only", "-p", "no:cacheprovider", *targets],
        raw=True,
        cwd=repo_root,
        env=env,
        timeout=timeout,
    )
    if rc != 0:
        return []
    lines = out.splitlines()
    ids = [line for line in lines if "::" in line]
    count = next((int(m.group(1)) for m in map(_COLLECTED_RE.match, reversed(lines)) if m), -1)
    return ids if len(ids) == len(set(ids)) == count else []


def _is_link(path: Path) -> bool:
    """Symlink or Windows junction (``Path.is_junction`` needs Python 3.12)."""
    st = os.lstat(path)
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_reparse_tag", 0) & 0x20000000)


def _drop_bytecode(repo_root: Path) -> bool:
    """Delete the ``__pycache__`` files of tracked sources; False if any must stay.

    Python reuses a ``.pyc`` when the source has the same size and the same mtime
    in whole seconds. So after a quick same-size edit (``+`` to ``-``) the tests
    could run the old code and pass.

    Only the exact cache files of tracked sources are deleted, and never through a
    link. On False the caller must keep the tests away from the repo's caches.
    """
    if os.environ.get("PYTHONPYCACHEPREFIX"):
        return False
    listed = ["ls-files", "-z", "-t", "-co", "--exclude-standard", "--", "*.py", "*.py[co]"]
    proc = _git(listed, repo_root)
    if proc.returncode != 0 or "\ufffd" in proc.stdout:
        return False
    sources: dict[Path, dict[str, bool]] = {}
    tracked_caches: set[str] = set()
    for entry in proc.stdout.split("\0"):
        tag, _, name = entry.partition(" ")
        path, tracked = Path(name), tag != "?"
        if path.suffix == ".py":
            names = sources.setdefault(path.parent, {})
            stem = os.path.normcase(path.stem)
            names[stem] = names.get(stem, False) or tracked
        elif name and tracked:
            tracked_caches.add(os.path.normcase(path))
    links: dict[Path, bool] = {}
    try:
        for folder, names in sources.items():
            cache = folder / "__pycache__"
            try:
                for part in (cache, *cache.parents[:-1]):
                    if part not in links:
                        links[part] = _is_link(repo_root / part)
                    if links[part]:
                        return False
                found = os.listdir(repo_root / cache)
            except FileNotFoundError:
                continue
            for file in found:
                match = _CACHE_FILE_RE.fullmatch(file)
                tracked = names.get(os.path.normcase(match.group(1))) if match else None
                if tracked is None:
                    continue
                if not tracked or os.path.normcase(cache / file) in tracked_caches:
                    return False
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(repo_root / cache / file)
    except OSError:
        return False
    return True


def _run_pytest_stage(
    repo_root: Path,
    changed_py: list[Path],
    timeout: float | None,
    tests: bool,
    pytest_mark: str | None,
    cached_status: str | None,
) -> tuple[bool, str, str | None, dict[str, object]]:
    t0 = time.monotonic()
    if not tests:
        return True, "skipped (disabled)", None, {"status": "SKIP", "secs": 0.0, "cached": False}
    test_targets = _find_scoped_tests(repo_root, changed_py)
    if not test_targets:
        return (
            True,
            "skipped (no matching changed tests)",
            None,
            {"status": "SKIP", "secs": 0.0, "cached": False},
        )
    if cached_status is not None:
        return (
            True,
            cached_status,
            None,
            {"status": "PASS", "summary": cached_status, "secs": 0.0, "cached": True},
        )
    venv_python = _repo_venv_python(repo_root)
    pytest_bin = shutil.which("pytest")
    has_pytest_mod = importlib.util.find_spec("pytest") is not None
    if not venv_python and not pytest_bin and not has_pytest_mod:
        return (
            True,
            "skipped (pytest not installed)",
            None,
            {"status": "SKIP", "secs": 0.0, "cached": False},
        )

    env = _pytest_env()
    if _drop_bytecode(repo_root):
        return _run_pytest_targets(repo_root, test_targets, timeout, pytest_mark, env, t0)
    with tempfile.TemporaryDirectory(
        prefix="commitchisel-pyc-", ignore_cleanup_errors=True
    ) as fresh:
        env["PYTHONPYCACHEPREFIX"] = fresh
        return _run_pytest_targets(repo_root, test_targets, timeout, pytest_mark, env, t0)


def _run_pytest_targets(
    repo_root: Path,
    test_targets: list[str],
    timeout: float | None,
    pytest_mark: str | None,
    env: dict[str, str],
    t0: float,
) -> tuple[bool, str, str | None, dict[str, object]]:
    venv_python = _repo_venv_python(repo_root)
    pytest_bin = shutil.which("pytest")

    mark_args = ["-m", pytest_mark] if pytest_mark else []
    base_cmd: list[str] = (
        [venv_python, "-m", "pytest", "-q", *mark_args]
        if venv_python
        else ["pytest", "-q", *mark_args]
        if pytest_bin
        else [sys.executable, "-m", "pytest", "-q", *mark_args]
    )

    shards = _shard_count(repo_root)
    units = (
        _collect_node_ids(base_cmd, test_targets, repo_root, env, timeout) if shards > 1 else []
    )
    if not units:
        units, shards = test_targets, 3

    if len(units) == 1:
        ok, rc, summary_line, out = _run_pytest_chunk(
            base_cmd, units, repo_root, env, timeout, pytest_mark
        )
        elapsed = round(time.monotonic() - t0, 2)
        if ok:
            status = f"PASS ({summary_line})" if summary_line else "PASS"
            return (
                True,
                status,
                None,
                {"status": "PASS", "summary": status, "secs": elapsed, "cached": False},
            )
        status = f"FAIL (exit {rc})"
        return (
            False,
            status,
            f"[pytest]\n{out}",
            {"status": "FAIL", "summary": status, "secs": elapsed, "cached": False},
        )

    workers = min(len(units), shards)
    chunks = [units[i::workers] for i in range(workers)]

    with (
        tempfile.TemporaryDirectory(prefix="commitchisel-pytest-") as tmp_cache,
        ThreadPoolExecutor(max_workers=workers) as pool,
    ):
        futs = [
            pool.submit(
                _run_pytest_chunk,
                base_cmd,
                chunk,
                repo_root,
                env,
                timeout,
                pytest_mark,
                str(Path(tmp_cache) / f"c{i}"),
            )
            for i, chunk in enumerate(chunks)
        ]
        chunk_results = [f.result() for f in futs]

    elapsed = round(time.monotonic() - t0, 2)
    failed_outs: list[str] = []
    fail_rc = 0
    summaries: list[str] = []
    for ok, rc, summary_line, out in chunk_results:
        if summary_line:
            summaries.append(summary_line)
        if not ok:
            failed_outs.append(out)
            fail_rc = 124 if (fail_rc == 124 or rc == 124) else (fail_rc or rc)

    if not failed_outs:
        joined = "; ".join(summaries)
        status = f"PASS ({joined})" if joined else "PASS"
        return (
            True,
            status,
            None,
            {"status": "PASS", "summary": status, "secs": elapsed, "cached": False},
        )
    status = f"FAIL (exit {fail_rc})"
    return (
        False,
        status,
        "[pytest]\n" + "\n---\n".join(failed_outs),
        {"status": "FAIL", "summary": status, "secs": elapsed, "cached": False},
    )


def _run_node_stage(
    repo_root: Path,
    changed_js: list[Path],
    timeout: float | None,
    tests: bool,
    cached_status: str | None,
) -> tuple[bool, str, str | None, dict[str, object]]:
    t0 = time.monotonic()
    if not tests:
        return True, "skipped (disabled)", None, {"status": "SKIP", "secs": 0.0, "cached": False}
    if not changed_js:
        return (
            True,
            "skipped (no changed JS files)",
            None,
            {"status": "SKIP", "secs": 0.0, "cached": False},
        )
    js_targets = _find_scoped_js_tests(repo_root, changed_js)
    if not js_targets:
        return (
            True,
            "skipped (no matching changed JS tests)",
            None,
            {"status": "SKIP", "secs": 0.0, "cached": False},
        )
    if cached_status is not None:
        return (
            True,
            cached_status,
            None,
            {"status": "PASS", "summary": cached_status, "secs": 0.0, "cached": True},
        )
    node_bin = shutil.which("node")
    if not node_bin:
        return (
            True,
            "skipped (node not installed)",
            None,
            {"status": "SKIP", "secs": 0.0, "cached": False},
        )
    rc, out = runner._execute(
        [node_bin, "--test", *js_targets],
        raw=False,
        cwd=repo_root,
        env=_test_env(),
        timeout=timeout,
    )
    elapsed = round(time.monotonic() - t0, 2)
    summary = _node_summary(out)
    if rc == 0:
        status = f"PASS ({summary})" if summary else "PASS"
        return (
            True,
            status,
            None,
            {"status": "PASS", "summary": status, "secs": elapsed, "cached": False},
        )
    status = f"FAIL (exit {rc})"
    return (
        False,
        status,
        f"[node]\n{out}",
        {"status": "FAIL", "summary": status, "secs": elapsed, "cached": False},
    )


def _run_check(
    path: str | os.PathLike[str] = ".",
    files: list[Path] | None = None,
    timeout: float | None = None,
    tests: bool = True,
    pytest_mark: str | None = None,
    cached_stages: dict[str, str] | None = None,
    stage_info: dict[str, dict[str, object]] | None = None,
    full_suite: bool | None = None,
) -> tuple[bool, str]:
    """Core of ``check()``; ``files`` overrides the changed-file scan (e.g. staged).

    With ``files``, ``path`` must be the repo root, and the diff stat is only
    computed for a failing report. ``full_suite`` adds every test file (default:
    decided from the uncommitted changes).

    ``timeout`` caps each subprocess (exit 124 = FAIL); ``tests=False`` runs ruff only.
    Independent stages run in parallel with isolated outputs assembled in fixed order.
    """
    root = Path(path).expanduser().resolve()
    if not root.exists():
        return False, f"CHECK: FAIL\nerror: path not found: {path}"

    repo_root = root
    ok, git_notice = guard(root)
    if not ok:
        return False, f"CHECK: FAIL\n{git_notice}"
    branch_proc = _git(["rev-parse", "--abbrev-ref", "HEAD"], repo_root)
    branch = branch_proc.stdout.strip() if branch_proc.returncode == 0 else "unknown"
    branch_warn = f" [WARN: on {branch}]" if branch in PROTECTED_BRANCHES else ""

    changed_all = (
        [p.resolve() for p in files if p.is_file()]
        if files is not None
        else _changed_files(repo_root)
    )
    changed_py = [p for p in changed_all if p.suffix.lower() == ".py"]
    mapping = _mapped_tests(_gate_table(repo_root))
    test_sources = [
        p
        for p in changed_all
        if p.suffix.lower() == ".py"
        or (p.is_relative_to(repo_root) and p.relative_to(repo_root).as_posix() in mapping)
    ]
    if _needs_full_suite(repo_root) if full_suite is None else full_suite:
        test_sources += _all_test_files(repo_root)
    changed_js = [
        p for p in changed_all if p.suffix.lower() in JS_EXTS and "node_modules" not in p.parts
    ]
    cached = cached_stages or {}

    stage_jobs = [
        ("ruff", lambda: _run_ruff_stage(repo_root, changed_py, timeout, cached.get("ruff"))),
        (
            "pytest",
            lambda: _run_pytest_stage(
                repo_root, test_sources, timeout, tests, pytest_mark, cached.get("pytest")
            ),
        ),
        (
            "node",
            lambda: _run_node_stage(repo_root, changed_js, timeout, tests, cached.get("node")),
        ),
    ]

    results: dict[str, tuple[bool, str, str | None, dict[str, object]]] = {}
    with ThreadPoolExecutor(max_workers=len(stage_jobs)) as pool:
        futures = {name: pool.submit(fn) for name, fn in stage_jobs}
        for name in ("ruff", "pytest", "node"):
            results[name] = futures[name].result()

    passed = True
    details: list[str] = []
    statuses: dict[str, str] = {}
    for name in ("ruff", "pytest", "node"):
        stage_ok, status, detail, info = results[name]
        statuses[name] = status
        if not stage_ok:
            passed = False
        if detail:
            details.append(detail)
        if stage_info is not None:
            stage_info[name] = info

    overall = "PASS" if passed else "FAIL"
    diff = _diff_stat(repo_root) if files is None or not passed else "(not computed)"
    lines = [
        f"CHECK: {overall}",
        f"branch: {branch}{branch_warn}",
        *([git_notice] if git_notice else []),
        f"diff:\n{diff}",
        f"ruff: {statuses['ruff']}",
        f"pytest: {statuses['pytest']}",
        f"node: {statuses['node']}",
    ]
    if details:
        lines.append("\n".join(details))
    return passed, "\n".join(lines)


def check(path: str | os.PathLike[str] = ".") -> str:
    """Run branch guard, diff stat, optional ruff, scoped pytest, and scoped node --test."""
    _, summary = _run_check(path)
    return summary
