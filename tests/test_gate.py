"""Pre-commit gate: scoped tests, opt-in telemetry, caching, bytecode guard, multi-agent parity."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from commitchisel import checks, cli, gate

REPO_ROOT = Path(__file__).resolve().parents[1]


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    _git(repo, "init", "-q", "-b", "feat/x")
    (repo / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (repo / "pyproject.toml").write_text(
        '[tool.pytest.ini_options]\npythonpath = ["."]\n\n'
        '[tool.ruff.lint]\nselect = ["F"]\n',
        encoding="utf-8",
    )
    return repo


def _gate(
    repo: Path, log: Path | None = None, **env: str
) -> subprocess.CompletedProcess[str]:
    full_env = {**os.environ, "PYTHONPATH": str(REPO_ROOT), **env}
    if log is not None:
        full_env["COMMITCHISEL_GATE_LOG"] = str(log)
    else:
        full_env.pop("COMMITCHISEL_GATE_LOG", None)
    for key in (
        "COMMITCHISEL_GATE_TESTS",
        "COMMITCHISEL_GATE_TIMEOUT",
        "COMMITCHISEL_GATE_PYTEST_MARK",
        "COMMITCHISEL_GATE_CACHE",
        "COMMITCHISEL_GATE_CACHE_PATH",
    ):
        if key not in env:
            full_env.pop(key, None)
    return subprocess.run(
        [sys.executable, "-m", "commitchisel.gate"],
        cwd=repo,
        env=full_env,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )


def _entries(log: Path) -> list[dict]:
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]


def _write_test(repo: Path, body: str) -> None:
    (repo / "tests" / "test_calc.py").write_text(
        f"from calc import add\n\n\ndef test_add():\n{body}\n", encoding="utf-8"
    )


def _gate_toml(repo: Path, table: str) -> None:
    with (repo / "pyproject.toml").open("a", encoding="utf-8") as fh:
        fh.write(f"\n[tool.commitchisel.gate]\n{table}\n")


def _touch(root: Path, *names: str) -> None:
    for name in names:
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text("def test_x(): pass\n", encoding="utf-8")


def test_gate_pass_is_silent_and_writes_no_log_by_default(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write_test(repo, "    assert add(2, 3) == 5")
    _git(repo, "add", "-A")
    fake_home = tmp_path / "isolated_home"
    proc = _gate(repo, log=None, HOME=str(fake_home), USERPROFILE=str(fake_home))
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == "" and proc.stderr == ""
    assert not fake_home.exists()


def test_gate_opt_in_logging_via_env_and_git_config(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo, log = _repo(tmp_path), tmp_path / "gate.jsonl"
    _write_test(repo, "    assert add(2, 3) == 5")
    _git(repo, "add", "-A")
    proc = _gate(repo, log)
    assert proc.returncode == 0, proc.stderr
    (entry,) = _entries(log)
    assert entry["status"] == "PASS" and entry["failed"] == []
    assert entry["repo"] == "repo" and entry["branch"] == "feat/x"
    assert entry["tests"] == "on" and entry["files"] == 2

    # Per-repo opt-in git config log path also works without env var.
    cfg_log = tmp_path / "cfg_gate.jsonl"
    _git(repo, "config", "--local", "commitchisel.gateLog", str(cfg_log))
    proc2 = _gate(repo, log=None)
    assert proc2.returncode == 0, proc2.stderr
    assert len(_entries(cfg_log)) == 1

    # Summary CLI reads the configured repo log cleanly.
    assert cli.main(["gate", "--summary", str(repo)]) == 0
    assert "GATE: 1 run(s) | 0 blocked (0%)" in capsys.readouterr().out


def test_gate_blocks_failing_test_and_docs_only_skips_checks(tmp_path: Path) -> None:
    repo, log = _repo(tmp_path), tmp_path / "gate.jsonl"
    _write_test(repo, "    assert add(2, 3) == 6")
    _git(repo, "add", "-A")
    proc = _gate(repo, log)
    assert proc.returncode == 1
    assert "CHECK: FAIL" in proc.stderr and "pytest: FAIL" in proc.stderr
    assert "commit blocked (pytest)" in proc.stderr
    assert _entries(log)[0]["failed"] == ["pytest"]

    # Docs-only commit skips pytest/ruff while keeping audit active.
    _git(repo, "reset")
    (repo / "README.md").write_text("# docs\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    proc_docs = _gate(repo, log)
    assert proc_docs.returncode == 0, proc_docs.stderr
    assert "CHECK" not in proc_docs.stderr
    assert _entries(log)[-1]["tests"] == "skipped (no code staged)"


def test_gate_escape_hatch_skips_tests_but_keeps_ruff(tmp_path: Path) -> None:
    repo, log = _repo(tmp_path), tmp_path / "gate.jsonl"
    _write_test(repo, "    assert add(2, 3) == 6")
    _git(repo, "add", "-A")
    proc = _gate(repo, log, COMMITCHISEL_GATE_TESTS="0")
    assert proc.returncode == 0, proc.stderr
    assert _entries(log)[0]["tests"] == "disabled"

    (repo / "calc.py").write_text("import os\n", encoding="utf-8")
    _git(repo, "add", "-A")
    proc = _gate(repo, log, COMMITCHISEL_GATE_TESTS="0")
    assert proc.returncode == 1 and "ruff: FAIL" in proc.stderr
    assert [e["failed"] for e in _entries(log)] == [[], ["ruff"]]


@pytest.mark.slow
def test_gate_times_out_hung_test(tmp_path: Path) -> None:
    repo, log = _repo(tmp_path), tmp_path / "gate.jsonl"
    _write_test(
        repo, "    import time\n\n    time.sleep(60)\n    assert add(1, 1) == 2"
    )
    _git(repo, "add", "-A")
    started = time.monotonic()
    _git(repo, "config", "commitchisel.gateTimeout", "3")
    proc = _gate(repo, log)
    assert time.monotonic() - started < 30
    assert proc.returncode == 1 and "timed out after 3s" in proc.stderr
    assert _entries(log)[0]["failed"] == ["timeout"]


def test_gate_skips_slow_marked_tests_and_honors_overrides(tmp_path: Path) -> None:
    repo, log = _repo(tmp_path), tmp_path / "gate.jsonl"
    (repo / "tests" / "test_calc.py").write_text(
        "import pytest\nfrom calc import add\n\n\n"
        "def test_fast():\n    assert add(2, 3) == 5\n\n\n"
        "@pytest.mark.slow\ndef test_slow_only():\n    assert False\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    assert _gate(repo, log).returncode == 0

    _git(repo, "config", "commitchisel.gatePytestMark", "")
    proc = _gate(repo, log)
    assert proc.returncode == 1 and "pytest: FAIL" in proc.stderr

    _git(repo, "config", "commitchisel.gateTests", "false")
    assert _gate(repo, log).returncode == 0
    assert _entries(log)[-1]["tests"] == "disabled"


def test_gate_strict_markers_repo_without_slow_passes(tmp_path: Path) -> None:
    repo, log = _repo(tmp_path), tmp_path / "gate.jsonl"
    (repo / "pyproject.toml").write_text(
        '[tool.pytest.ini_options]\npythonpath = ["."]\naddopts = "--strict-markers"\n\n'
        '[tool.ruff.lint]\nselect = ["F"]\n',
        encoding="utf-8",
    )
    _write_test(repo, "    assert add(1, 2) == 3")
    _git(repo, "add", "-A")
    assert _gate(repo, log).returncode == 0


def test_gate_cache_reuses_pass_invalidates_on_edit_and_never_caches_fail(
    tmp_path: Path,
) -> None:
    repo, log = _repo(tmp_path), tmp_path / "gate.jsonl"
    _write_test(repo, "    assert add(2, 3) == 5")
    _git(repo, "add", "-A")

    assert _gate(repo, log).returncode == 0
    assert _entries(log)[-1]["cached"] == []

    assert _gate(repo, log).returncode == 0
    assert _entries(log)[-1]["cached"] == ["pytest"]

    _git(repo, "config", "commitchisel.gateTimeout", "45")
    assert _gate(repo, log).returncode == 0
    assert _entries(log)[-1]["cached"] == []

    (repo / "calc.py").write_text("def add(a, b):\n    return a - b\n", encoding="utf-8")
    _git(repo, "add", "calc.py")
    assert _gate(repo, log).returncode == 1
    assert _entries(log)[-1]["cached"] == []
    assert _gate(repo, log).returncode == 1
    assert "pytest" not in _entries(log)[-1]["cached"]
    assert _entries(log)[-1]["failed"] == ["pytest"]


@pytest.mark.parametrize("own_prefix", [False, True])
def test_gate_blocks_same_size_edit_in_same_second(
    tmp_path: Path, own_prefix: bool
) -> None:
    repo, log = _repo(tmp_path), tmp_path / "gate.jsonl"
    env = {"PYTHONPYCACHEPREFIX": str(tmp_path / "pyc")} if own_prefix else {}
    _write_test(repo, "    assert add(2, 3) == 5")
    calc = repo / "calc.py"
    os.utime(calc, (1_700_000_000, 1_700_000_000))
    _git(repo, "add", "-A")
    assert _gate(repo, log, **env).returncode == 0
    size = calc.stat().st_size

    calc.write_text("def add(a, b):\n    return a - b\n", encoding="utf-8")
    os.utime(calc, (1_700_000_000, 1_700_000_000))
    assert calc.stat().st_size == size
    _git(repo, "add", "calc.py")
    proc = _gate(repo, log, **env)
    assert proc.returncode == 1 and "commit blocked (pytest)" in proc.stderr


@pytest.fixture
def caches_in_repo(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PYTHONPYCACHEPREFIX", raising=False)
    monkeypatch.delenv("PYTHONDONTWRITEBYTECODE", raising=False)


def _cache_files(folder: Path, *names: str) -> list[Path]:
    paths = [folder / "__pycache__" / name for name in names]
    for path in paths:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"x")
    return paths


@pytest.mark.usefixtures("caches_in_repo")
def test_only_exact_cache_files_of_tracked_sources_deleted(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / ".gitignore").write_text("*secret*\n.venv/\n__pycache__/\n", encoding="utf-8")
    _touch(repo, "secret.py", "calc.secret.py", ".venv/calc.py", "pkg/new é.py")
    _git(repo, "add", "-A")
    own = _cache_files(
        repo,
        "calc.cpython-313.pyc",
        "calc.cpython-313.opt-2.pyc",
        "calc.cpython-313-pytest-9.1.1.pyc",
    )
    own += _cache_files(repo / "pkg", "new é.cpython-313.pyc")
    kept = _cache_files(
        repo,
        "secret.cpython-313.pyc",
        "calc.secret.cpython-313.pyc",
        "calculator.cpython-313.pyc",
        "calc.notes.txt",
    )
    kept += _cache_files(repo / ".venv", "calc.cpython-313.pyc")
    assert checks._drop_bytecode(repo) is True
    assert [p.name for p in own if p.exists()] == []
    assert [p.name for p in kept if not p.exists()] == []


def _link_dir(link: Path, target: Path) -> None:
    if os.name == "nt":
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link), str(target)],
            check=True,
            capture_output=True,
        )
    else:
        link.symlink_to(target, target_is_directory=True)


@pytest.mark.usefixtures("caches_in_repo")
def test_bytecode_behind_link_never_deleted_and_fresh_code_tested(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write_test(repo, "    assert add(2, 3) == 5")
    calc = repo / "calc.py"
    os.utime(calc, (1_700_000_000, 1_700_000_000))
    outside = tmp_path / "outside"
    outside.mkdir()
    _link_dir(repo / "__pycache__", outside)
    subprocess.run([sys.executable, "-c", "import calc"], cwd=repo, check=True)
    (pyc,) = (repo / "__pycache__").glob("calc.*.pyc")
    _git(repo, "add", "calc.py")
    calc.write_text("def add(a, b):\n    return a - b\n", encoding="utf-8")
    os.utime(calc, (1_700_000_000, 1_700_000_000))
    before = pyc.read_bytes()
    assert checks._drop_bytecode(repo) is False
    ok, status, detail, _ = checks._run_pytest_stage(repo, [calc], 60, True, None, None)
    assert not ok and status == "FAIL (exit 1)" and "assert -1 == 5" in (detail or "")
    assert pyc.read_bytes() == before


def test_windows_junction_counts_as_link(monkeypatch: pytest.MonkeyPatch) -> None:
    def tagged(tag: int):
        return lambda _: SimpleNamespace(st_mode=stat.S_IFDIR, st_reparse_tag=tag)

    for tag, expected in ((0xA0000003, True), (0x9000001A, False), (0, False)):
        monkeypatch.setattr(checks.os, "lstat", tagged(tag))
        assert checks._is_link(Path("x")) is expected


def test_parallel_stages_keep_failure_outputs_ordered(tmp_path: Path) -> None:
    repo, log = _repo(tmp_path), tmp_path / "gate.jsonl"
    (repo / "calc.py").write_text(
        "import os\n\n\ndef add(a, b):\n    return a - b\n", encoding="utf-8"
    )
    _write_test(repo, "    assert add(2, 3) == 5")
    _git(repo, "add", "-A")
    proc = _gate(repo, log)
    assert proc.returncode == 1
    assert "ruff: FAIL" in proc.stderr and "pytest: FAIL" in proc.stderr
    assert proc.stderr.index("[ruff]") < proc.stderr.index("[pytest]")
    assert _entries(log)[-1]["failed"] == ["ruff", "pytest"]


def test_scoped_tests_and_repo_gate_map_integrity(tmp_path: Path) -> None:
    _touch(tmp_path, "pkg/a.py", "pkg/b.py", "pkg/gone.py", "tests/conftest.py")
    _touch(tmp_path, "tests/test_pkg.py", "tests/test_b.py", "tests/sub/test_deep.py")
    (tmp_path / "pyproject.toml").write_text(
        '[tool.commitchisel.gate]\nfallback = "full"\n[tool.commitchisel.gate.tests]\n'
        '"pkg/a.py" = ["tests/test_b.py"]\n"pkg/gone.py" = ["tests/test_missing.py"]\n',
        encoding="utf-8",
    )
    every = ["tests/sub/test_deep.py", "tests/test_b.py", "tests/test_pkg.py"]
    assert checks._find_scoped_tests(tmp_path, [tmp_path / "pkg/a.py"]) == ["tests/test_b.py"]
    assert checks._find_scoped_tests(tmp_path, [tmp_path / "pkg/b.py"]) == ["tests/test_b.py"]
    assert checks._find_scoped_tests(tmp_path, [tmp_path / "tests/conftest.py"]) == every
    assert checks._find_scoped_tests(tmp_path, [tmp_path / "pkg/gone.py"]) == every

    # Verify CommitChisel's own [tool.commitchisel.gate] map points to real files.
    own_gate = checks._gate_table(REPO_ROOT)
    assert own_gate["fallback"] == "full"
    paths = [*own_gate["slow_for"], *checks._mapped_tests(own_gate)]
    paths += [t for tests in checks._mapped_tests(own_gate).values() for t in tests]
    assert [p for p in paths if not (REPO_ROOT / p).is_file()] == []
    for src in [
        *REPO_ROOT.glob("commitchisel/*.py"),
        *REPO_ROOT.glob("commitchisel/agent_hooks/*.py"),
        REPO_ROOT / "tests/conftest.py",
    ]:
        assert checks._find_scoped_tests(REPO_ROOT, [src]), src


def test_gate_shards_and_slow_for_non_python(tmp_path: Path) -> None:
    repo, log = _repo(tmp_path), tmp_path / "gate.jsonl"
    _gate_toml(repo, "shards = 3")
    ran = tmp_path / "ran"
    ran.mkdir()
    (repo / "tests" / "test_calc.py").write_text(
        "import uuid\nfrom pathlib import Path\nimport pytest\nfrom calc import add\n\n\n"
        '@pytest.mark.parametrize("n", ["a b", "c", "d", "e", "f"])\n'
        "def test_add(n):\n"
        f"    Path({str(ran)!r}, n + '-' + uuid.uuid4().hex).touch()\n"
        "    assert add(1, 1) == 2\n    assert n != 'e'\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    proc = _gate(repo, log)
    assert proc.returncode == 1 and "test_add[e]" in proc.stderr
    assert sorted(p.name.split("-")[0] for p in ran.iterdir()) == ["a b", "c", "d", "e", "f"]

    # slow_for triggers slow tests on mapped non-Python file.
    repo2, log2 = _repo(tmp_path / "r2"), tmp_path / "g2.jsonl"
    _gate_toml(
        repo2,
        'slow_for = ["run.sh"]\n[tool.commitchisel.gate.tests]\n'
        '"run.sh" = ["tests/test_calc.py"]',
    )
    (repo2 / "tests" / "test_calc.py").write_text(
        "import pytest\n\n\n@pytest.mark.slow\ndef test_slow():\n    assert False\n",
        encoding="utf-8",
    )
    (repo2 / "run.sh").write_text("exit 0\n", encoding="utf-8")
    _git(repo2, "add", "run.sh")
    proc2 = _gate(repo2, log2)
    assert proc2.returncode == 1 and "commit blocked (pytest)" in proc2.stderr


def test_cache_key_changes_with_checker_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path)
    _write_test(repo, "    assert add(1, 1) == 2")

    def key() -> str:
        cache = {"tools": {}, "stages": {}}
        return gate._build_cache_keys(
            repo, [], ["tests/test_calc.py"], [], 60.0, True, None, cache
        )[0]["pytest"]

    before = key()
    assert key() == before
    monkeypatch.setattr(gate, "_checker_digest", lambda: "changed")
    assert key() != before


def test_gate_hides_hook_git_location_and_handles_config_deletes(tmp_path: Path) -> None:
    repo, log = _repo(tmp_path), tmp_path / "gate.jsonl"
    (repo / "tests" / "test_calc.py").write_text(
        "import subprocess\n\n\ndef test_git(tmp_path):\n"
        "    for args in (['init'], ['config', 'leak.key', '1']):\n"
        "        subprocess.run(['git', *args], cwd=tmp_path, check=True)\n"
        "    assert (tmp_path / '.git' / 'config').is_file()\n"
        "    cmd = ['git', 'config', 'leak.param']\n"
        "    assert subprocess.run(cmd, cwd=tmp_path).returncode == 1\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    before = (repo / ".git" / "config").read_text(encoding="utf-8")
    git_dir = repo / ".git"
    proc = _gate(
        repo,
        log,
        GIT_DIR=str(git_dir),
        GIT_INDEX_FILE=str(git_dir / "index"),
        GIT_CONFIG_PARAMETERS="'leak.param'='1'",
    )
    assert proc.returncode == 0, proc.stderr
    assert (git_dir / "config").read_text(encoding="utf-8") == before


@pytest.mark.parametrize(
    "change", ["broken", "fallback_dropped", "config_deleted", "source_deleted"]
)
def test_gate_full_fallback_blocks_when_config_or_source_changes(
    tmp_path: Path, change: str
) -> None:
    repo, log = _repo(tmp_path), tmp_path / "gate.jsonl"
    _write_test(repo, "    assert add(2, 3) == 6")
    _gate_toml(repo, 'fallback = "full"')
    (repo / "old.py").write_text("X = 1\n", encoding="utf-8")
    _git(repo, "add", "-A")
    ident = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    _git(repo, *ident, "-c", "core.hooksPath=.nohooks", "commit", "-qm", "base")

    toml = repo / "pyproject.toml"
    text = toml.read_text(encoding="utf-8")
    if change == "broken":
        toml.write_text(text + "not [valid\n", encoding="utf-8")
    elif change == "fallback_dropped":
        toml.write_text(text.replace('fallback = "full"', ""), encoding="utf-8")
    elif change == "config_deleted":
        toml.unlink()
    else:
        (repo / "old.py").unlink()
    _git(repo, "add", "-A")
    proc = _gate(repo, log)
    assert proc.returncode == 1 and "commit blocked (pytest)" in proc.stderr


@pytest.mark.parametrize(
    ("markers", "expected"),
    [
        ({"CODEX_THREAD_ID": "private-marker"}, "codex"),
        ({"CODEX_SESSION_ID": "private-marker"}, "codex"),
        ({"CODEX_THREAD_ID": "", "CODEX_SESSION_ID": "  ", "CODEX_CI": "1"}, "unknown"),
        ({"CODEX_THREAD_ID": "private-marker", "CLAUDECODE": "1"}, "claude"),
        ({"CODEX_THREAD_ID": "private-marker", "OPENCODE": "1"}, "opencode"),
        ({"CODEX_THREAD_ID": "private-marker", "ANTIGRAVITY": "1"}, "antigravity"),
        ({}, "unknown"),
    ],
)
def test_agent_attribution_is_metadata_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, markers: dict[str, str], expected: str
) -> None:
    for name in list(os.environ):
        if (
            name.startswith(("OPENCODE", "CODEX_"))
            or name == "CLAUDECODE"
            or "ANTIGRAVITY" in name
        ):
            monkeypatch.delenv(name)
    repo, log = _repo(tmp_path), tmp_path / "gate.jsonl"
    (repo / "README.md").write_text("fixture\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    result = _gate(repo, log, **markers)
    assert result.returncode == 0, result.stderr
    (entry,) = _entries(log)
    assert entry["agent"] == expected and not entry["failed"]
    assert "private-marker" not in log.read_text(encoding="utf-8")


def test_gate_summary_counts_agents_without_external_sessions(tmp_path: Path) -> None:
    log = tmp_path / "gate.jsonl"
    rows = [
        {
            "ts": "2026-12-20T00:00:00+00:00",
            "repo": "alpha",
            "agent": "codex",
            "status": "FAIL",
            "failed": ["pytest"],
        },
        {
            "ts": "2026-12-20T00:01:00+00:00",
            "repo": "alpha",
            "agent": "codex",
            "status": "PASS",
            "failed": [],
        },
        {
            "ts": "2026-12-20T00:02:00+00:00",
            "repo": "beta",
            "agent": "claude",
            "status": "WARN",
            "failed": [],
        },
    ]
    log.write_text("\n".join(map(json.dumps, rows)) + "\nnot json\n", encoding="utf-8")
    assert gate.gate_summary(log) == [
        "GATE: 3 run(s) | 1 blocked (33%) | blocked/runs: codex 1/2, claude 0/1",
        "gate stages failed: pytest 1",
        "gate repos blocked: alpha 1",
    ]
    assert gate.gate_summary(tmp_path / "missing.jsonl") == []


def test_no_verify_never_suggested_outside_tests() -> None:
    needle = "--" + "no-verify"
    offenders: list[str] = []
    for base, dirs, files in os.walk(REPO_ROOT):
        folder = Path(base)
        if folder == REPO_ROOT:
            excluded = {".git", ".pytest_cache", ".ruff_cache", "tests", "__pycache__"}
            dirs[:] = [d for d in dirs if d not in excluded]
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        for name in files:
            path = folder / name
            if path.is_file() and needle in path.read_text(encoding="utf-8", errors="ignore"):
                offenders.append(path.relative_to(REPO_ROOT).as_posix())
    assert offenders == []
