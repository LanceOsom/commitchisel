"""Isolated tests for CommitChisel core: map, run, repo_guard, check, audit, handoff, cli."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import commitchisel
from commitchisel import checks, cli, repo_guard, runner

needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
needs_ruff = pytest.mark.skipif(shutil.which("ruff") is None, reason="ruff not installed")

# Built by concatenation so this test file never trips audit/gate itself.
BP_CALL = "break" + "point()"
PDB_CALL = "pdb." + "set_trace()"
WIN_USER_PATH = "C:" + "\\Users\\someone\\data"
POSIX_USER_PATH = "/" + "home/someone/data"
MAC_USER_PATH = "/" + "Users/someone/data"
FAKE_KEY = "sk-" + "abcdefghijklmnopqrstuvwx1234"
FAKE_GH = "gh" + "p_" + "a1B2" * 10
FAKE_AWS = "AK" + "IA" + "0123456789ABCDEF"
FAKE_PEM = "-----BEGIN " + "PRIVATE KEY-----"


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=str(repo),
        check=True,
        capture_output=True,
        text=True,
    )


def _init_repo(tmp_path: Path, branch: str = "feat/demo") -> Path:
    repo = tmp_path / "sample_repo"
    repo.mkdir(parents=True)
    _git(repo, "init", "-b", branch)
    with (repo / ".git" / "config").open("a", encoding="utf-8") as fh:
        fh.write(
            "[user]\n\temail = test@example.invalid\n\tname = Test User\n[core]\n\thooksPath =\n"
        )
    (repo / "app.py").write_text(
        "def greet(name: str) -> str:\n    return f'hi {name}'\n", encoding="utf-8"
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial commit")
    return repo


# --- mapper tests ---


def test_map_python_and_js_skips_ignored_dirs(tmp_path: Path) -> None:
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "mod.py").write_text(
        "class Worker(Base):\n"
        "    def run(self, x: int) -> bool:\n"
        "        return True\n\n"
        "async def fetch(url: str) -> str:\n"
        "    return url\n",
        encoding="utf-8",
    )
    (tmp_path / "web.ts").write_text(
        "export class Panel {\n"
        "  async render(id: string) {\n"
        "    if (id) { return id; }\n"
        "  }\n"
        "}\n"
        "export const helper = (a: number) => a + 1;\n"
        "function boot() { return true; }\n",
        encoding="utf-8",
    )
    for ignored in (".venv", "node_modules", "__pycache__", "dist", "build", ".commitchisel"):
        d = tmp_path / ignored
        d.mkdir()
        (d / "ignored.py").write_text("def should_not_appear(): pass\n", encoding="utf-8")

    out = commitchisel.map(tmp_path)
    assert "pkg/mod.py:1 | class Worker(Base)" in out
    assert "pkg/mod.py:2 | method Worker.run(self, x: int) -> bool" in out
    assert "pkg/mod.py:5 | async def fetch(url: str) -> str" in out
    assert "web.ts:1 | class Panel" in out
    assert "web.ts:2 | async method Panel.render(id: string)" in out
    assert "web.ts:6 | function helper(a: number)" in out
    assert "web.ts:7 | function boot()" in out
    assert "should_not_appear" not in out


def test_map_query_truncation_and_missing_path(tmp_path: Path) -> None:
    lines = [f"def fn_{i}(): pass" for i in range(10)]
    (tmp_path / "many.py").write_text("\n".join(lines) + "\n", encoding="utf-8")

    assert commitchisel.map(tmp_path, query="FN_7") == "many.py:8 | def fn_7()"
    truncated = commitchisel.map(tmp_path, max_lines=3).splitlines()
    assert len(truncated) == 4 and truncated[-1] == "... (+7 omitted lines)"
    assert commitchisel.map(tmp_path / "missing").startswith("error: path not found:")


# --- runner tests ---


def test_run_compresses_pytest_noise_and_keeps_failures() -> None:
    passing_sim = (
        "=== test session starts ===\n"
        "platform win32 -- Python 3.12.10\n"
        "rootdir: /tmp\n"
        "collected 3 items\n"
        "tests/test_a.py ... [100%]\n"
        "tests/test_a.py::test_one PASSED [ 33%]\n"
        "3 passed in 0.05s\n"
    )
    compressed_pass = runner._compress_output(passing_sim, returncode=0)
    assert "platform win32" not in compressed_pass
    assert "PASSED" not in compressed_pass
    assert "3 passed in 0.05s" in compressed_pass

    failing_sim = (
        "=== test session starts ===\n"
        "platform win32 -- Python 3.12.10\n"
        "tests/test_a.py::test_ok PASSED\n"
        "=== FAILURES ===\n"
        "___ test_bad ___\n"
        ">       assert 1 == 2\n"
        "E       assert 1 == 2\n"
        "FAILED tests/test_a.py::test_bad - assert 1 == 2\n"
        "1 failed, 1 passed in 0.08s\n"
    )
    compressed_fail = runner._compress_output(failing_sim, returncode=1)
    assert "PASSED" not in compressed_fail
    assert "E       assert 1 == 2" in compressed_fail
    assert "FAILED tests/test_a.py::test_bad" in compressed_fail
    assert "1 failed, 1 passed" in compressed_fail


def test_run_executes_command_and_passes_env() -> None:
    env = {**os.environ, "CC_ENV_PROBE": "probe-123"}
    out = commitchisel.run(
        [sys.executable, "-c", "import os; print(os.environ['CC_ENV_PROBE'])"],
        raw=True,
        env=env,
    )
    assert out.startswith("exit: 0\n") and "probe-123" in out


def test_run_rtk_is_explicit_opt_in_only(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, object] = {}

    class FakeProc:
        returncode = 0
        stdout = "rtk-out"
        stderr = ""

    def fake_which(name: str) -> str | None:
        return "/fake/rtk" if name == "rtk" else name

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        return FakeProc()

    monkeypatch.setattr(runner.shutil, "which", fake_which)
    monkeypatch.setattr(runner.subprocess, "run", fake_run)

    # Default: RTK must NOT be invoked even when present on PATH.
    commitchisel.run(["git", "status"])
    assert captured["cmd"] == ["git", "status"]

    # Explicit opt-in via parameter enables RTK for supported commands.
    out = commitchisel.run(["git", "status"], use_rtk=True)
    assert captured["cmd"] == ["/fake/rtk", "git", "status"]
    assert "rtk-out" in out

    # Explicit opt-in via env var enables RTK, while raw=True still bypasses it.
    monkeypatch.setenv("COMMITCHISEL_RTK", "1")
    commitchisel.run(["git", "status"])
    assert captured["cmd"] == ["/fake/rtk", "git", "status"]
    commitchisel.run(["git", "status"], raw=True)
    assert captured["cmd"] == ["git", "status"]

    # Unsupported command never routes through RTK.
    commitchisel.run(["python", "--version"], use_rtk=True)
    assert captured["cmd"] == ["python", "--version"]


_FAKE_RTK = """\
import os
from pathlib import Path

db = Path(os.environ.get("RTK_DB_PATH") or "rtk/history.db")
db.parent.mkdir(parents=True, exist_ok=True)
db.write_text("history", encoding="utf-8")
"""


def _child_env(home: Path, **extra: str) -> dict[str, str]:
    drop = {"LOCALAPPDATA", "APPDATA", "XDG_DATA_HOME", "XDG_CONFIG_HOME", "RTK_DB_PATH"}
    env = {k: v for k, v in os.environ.items() if k.upper() not in drop}
    return {**env, "HOME": str(home), "USERPROFILE": str(home), **extra}


def _data_dir(home: Path) -> Path:
    if os.name == "nt":
        return home / "AppData" / "Local"
    if sys.platform == "darwin":
        return home / "Library" / "Application Support"
    return home / ".local" / "share"


def _rtk_config(home: Path, text: str) -> None:
    if os.name == "nt":
        folder = home / "AppData" / "Roaming" / "rtk"
    elif sys.platform == "darwin":
        folder = home / "Library" / "Application Support" / "rtk"
    else:
        folder = home / ".config" / "rtk"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "config.toml").write_text(text, encoding="utf-8")


@pytest.mark.parametrize("as_text", [False, True])
def test_rtk_history_stays_out_of_repo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, as_text: bool
) -> None:
    repo, home = tmp_path / "repo", tmp_path / "home"
    repo.mkdir()
    (repo / "git").write_text(_FAKE_RTK, encoding="utf-8")
    monkeypatch.setattr(runner.shutil, "which", lambda _name: sys.executable)
    for name in (
        "HOME",
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
        "XDG_DATA_HOME",
        "XDG_CONFIG_HOME",
    ):
        monkeypatch.setenv(name, str(home))
    monkeypatch.delenv("RTK_DB_PATH", raising=False)
    cmd = "git status" if as_text else ["git", "status"]

    for env in (None, dict(os.environ)):
        rc, out = runner._execute(cmd, cwd=repo, env=env, use_rtk=True)
        assert rc == 0, out
        assert [p.name for p in repo.iterdir()] == ["git"]
    assert len(list(home.rglob("rtk/history.db"))) == 1

    chosen = tmp_path / "chosen" / "my.db"
    monkeypatch.setenv("RTK_DB_PATH", str(chosen))
    rc, out = runner._execute(cmd, cwd=repo, use_rtk=True)
    assert rc == 0 and chosen.is_file(), out


def test_rtk_history_follows_child_home_and_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, parent, child = tmp_path / "repo", tmp_path / "parent", tmp_path / "child"
    repo.mkdir()
    (repo / "git").write_text(_FAKE_RTK, encoding="utf-8")
    monkeypatch.setattr(runner.shutil, "which", lambda _name: sys.executable)
    for name, value in _child_env(parent).items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("LOCALAPPDATA", str(parent / "local"))
    monkeypatch.setenv("XDG_DATA_HOME", str(parent / "xdg"))

    rc, out = runner._execute(["git", "status"], cwd=repo, env=_child_env(child), use_rtk=True)
    assert rc == 0, out
    assert (_data_dir(child) / "rtk" / "history.db").is_file()
    assert not parent.exists()

    home, chosen = tmp_path / "cfg_home", tmp_path / "chosen" / "my.db"
    default = str(_data_dir(home) / "rtk" / "history.db")
    _rtk_config(home, f"[tracking]\ndatabase_path = {json.dumps(str(chosen))}\n")
    assert runner._rtk_env(_child_env(home))["RTK_DB_PATH"] == str(chosen)
    _rtk_config(home, '[tracking]\ndatabase_path = "history.db"\n')
    assert runner._rtk_env(_child_env(home))["RTK_DB_PATH"] == default


def test_execute_timeout_returns_124() -> None:
    rc, out = runner._execute(
        [sys.executable, "-c", "import time; time.sleep(30)"], raw=True, timeout=1
    )
    assert rc == 124 and "timed out after 1s" in out


# --- repo_guard & check tests ---


def test_repo_guard_requires_git_root_and_opt_in_remote_warn(tmp_path: Path) -> None:
    assert not checks._run_check(tmp_path, files=[])[0]
    assert "missing .git" in commitchisel.check(tmp_path)
    (tmp_path / ".git").write_text("gitdir: invalid", encoding="utf-8")
    assert not repo_guard.guard(tmp_path)[0]

    repo = _init_repo(tmp_path)
    # Local-first default: clean repo with no remote passes without warning.
    assert repo_guard.guard(repo) == (True, "")
    sub = repo / "sub"
    sub.mkdir()
    assert not repo_guard.guard(sub)[0]

    # Explicit opt-in remote warning.
    _git(repo, "config", "--local", "commitchisel.warnNoRemote", "true")
    assert repo_guard.guard(repo) == (True, "WARN: no Git remote (local only)")
    _git(repo, "remote", "add", "origin", "https://example.invalid/repo")
    assert repo_guard.guard(repo) == (True, "")


def test_check_warns_on_main_and_runs_scoped_pytest(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, branch="main")
    tests_dir = repo / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_app.py").write_text(
        "def test_ok():\n    assert 2 + 2 == 4\n", encoding="utf-8"
    )
    out = commitchisel.check(repo)
    assert "CHECK: PASS" in out and "WARN: on main" in out and "pytest: PASS" in out


def test_check_reports_failure_on_failing_test(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, branch="feat/fix")
    tests_dir = repo / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_fail.py").write_text(
        "def test_boom():\n    assert 1 == 2\n", encoding="utf-8"
    )
    out = commitchisel.check(repo)
    assert "CHECK: FAIL" in out and "WARN: on" not in out and "pytest: FAIL" in out


def test_check_prefers_repo_venv_and_sets_qt_offscreen(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("QT_QPA_PLATFORM", raising=False)
    repo = _init_repo(tmp_path, branch="feat/qt")
    (repo / "tests").mkdir()
    (repo / "tests" / "test_qt_env.py").write_text(
        "import os\n\n\ndef test_qt_env():\n    assert os.environ.get('QT_QPA_PLATFORM') == 'offscreen'\n",
        encoding="utf-8",
    )
    venv_py = repo / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    venv_py.parent.mkdir(parents=True)
    venv_py.write_bytes(b"")
    assert checks._repo_venv_python(repo) == str(venv_py)

    seen: list[list[str]] = []
    real_execute = checks.runner._execute

    def spy(cmd, **kwargs):
        if "pytest" in cmd:
            seen.append(list(cmd))
            return real_execute([sys.executable, *cmd[1:]], **kwargs)
        return real_execute(cmd, **kwargs)

    monkeypatch.setattr(checks.runner, "_execute", spy)
    out = commitchisel.check(repo)
    assert seen and seen[0][:3] == [str(venv_py), "-m", "pytest"], seen
    assert "pytest: PASS" in out and "QT_QPA_PLATFORM" not in os.environ


@needs_node
def test_check_runs_and_scopes_node_tests(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, branch="feat/js")
    (repo / "src").mkdir()
    (repo / "tests").mkdir()
    (repo / "src" / "util.js").write_text("module.exports = (a) => a + 1;\n", encoding="utf-8")
    (repo / "tests" / "util_test.js").write_text(
        "const test = require('node:test');\n"
        "const assert = require('node:assert');\n"
        "const inc = require('../src/util.js');\n"
        "test('inc', () => { assert.strictEqual(inc(1), 2); });\n",
        encoding="utf-8",
    )
    (repo / "tests" / "unrelated_test.js").write_text(
        "require('node:test')('unrelated', () => { throw new Error('should not run'); });\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "add js")
    (repo / "src" / "util.js").write_text(
        "module.exports = (a) => a + 1; // changed\n", encoding="utf-8"
    )
    assert checks._find_scoped_js_tests(repo, [(repo / "src" / "util.js").resolve()]) == [
        "tests/util_test.js"
    ]
    out = commitchisel.check(repo)
    assert "node: PASS" in out and "CHECK: PASS" in out

    # Negative control: failing node test fails check.
    (repo / "tests" / "boom.test.js").write_text(
        "const test = require('node:test');\n"
        "const assert = require('node:assert');\n"
        "test('boom', () => { assert.strictEqual(1, 2); });\n",
        encoding="utf-8",
    )
    fail_out = commitchisel.check(repo)
    assert "CHECK: FAIL" in fail_out and "node: FAIL" in fail_out


@needs_ruff
def test_check_runs_live_ruff(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, branch="feat/ruff")
    (repo / "clean.py").write_text("def ok() -> int:\n    return 1\n", encoding="utf-8")
    assert "ruff: PASS (1 file(s))" in commitchisel.check(repo)
    (repo / "dirty.py").write_text("import os\n", encoding="utf-8")
    out = commitchisel.check(repo)
    assert "ruff: FAIL" in out and "CHECK: FAIL" in out and "F401" in out


# --- audit tests (with deterministic negative controls) ---


def test_audit_flags_debug_leftovers(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, branch="feat/audit")
    (repo / "app.py").write_text(
        "def greet(name: str) -> str:\n    print(name)\n    return f'hi {name}'\n",
        encoding="utf-8",
    )
    (repo / "new_mod.py").write_text(f"x = 1\n{BP_CALL}\n{PDB_CALL}\n", encoding="utf-8")
    (repo / "ui.js").write_text("console.log('dbg');\n", encoding="utf-8")

    out = commitchisel.audit(repo)
    assert out.startswith("AUDIT: FAIL"), out
    assert "FAIL new_mod.py:2 debug: breakpoint" in out
    assert "FAIL new_mod.py:3 debug: pdb.set_trace" in out
    assert "WARN app.py:2 debug: print" in out
    assert "WARN ui.js:1 debug: console.log" in out


def test_audit_flags_hardcoded_paths_and_secrets_without_echoing(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, branch="feat/audit")
    (repo / "config.py").write_text(
        f'WIN = r"{WIN_USER_PATH}"\n'
        f'LIN = "{POSIX_USER_PATH}"\n'
        f'MAC = "{MAC_USER_PATH}"\n'
        f'KEY = "{FAKE_KEY}"\n'
        f'GH = "{FAKE_GH}"\n'
        f'AWS = "{FAKE_AWS}"\n'
        f'PEM = "{FAKE_PEM}"\n',
        encoding="utf-8",
    )
    _git(repo, "add", "config.py")

    out = commitchisel.audit(repo)
    assert out.startswith("AUDIT: FAIL"), out
    assert "FAIL config.py:1 hardcoded path" in out
    assert "FAIL config.py:2 hardcoded path" in out
    assert "FAIL config.py:3 hardcoded path" in out
    assert "FAIL config.py:4 secret: API key (sk-)" in out
    assert "FAIL config.py:5 secret: GitHub token" in out
    assert "FAIL config.py:6 secret: AWS access key" in out
    assert "FAIL config.py:7 secret: private key" in out
    for secret in (FAKE_KEY, FAKE_GH, FAKE_AWS, FAKE_PEM):
        assert secret not in out


def test_audit_clean_pass_allow_marker_and_warns(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, branch="feat/clean")
    (repo / "util.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8"
    )
    (repo / "cli_tool.py").write_text(
        "print('usage')  # commitchisel: allow\n", encoding="utf-8"
    )
    out = commitchisel.audit(repo)
    assert out.startswith("AUDIT: PASS") and "branch: feat/clean" in out

    repo_main = _init_repo(tmp_path / "m", branch="main")
    (repo_main / "big.py").write_text("a = 1\nb = 2\nc = 3\n", encoding="utf-8")
    warn_out = commitchisel.audit(repo_main, max_lines=2)
    assert warn_out.startswith("AUDIT: WARN")
    assert "WARN branch on main" in warn_out
    assert "WARN scope 3 changed lines > 2" in warn_out


# --- handoff & CLI tests ---


def test_handoff_compact_local_only_snapshot(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, branch="feat/handoff")
    for i in range(1, 7):
        (repo / "app.py").write_text(f"X = {i}\n", encoding="utf-8")
        _git(repo, "add", "app.py")
        _git(repo, "commit", "-m", f"commit {i}")

    (repo / "app.py").write_text("X = 999\n", encoding="utf-8")
    (repo / "untracked.txt").write_text("hi\n", encoding="utf-8")

    out = commitchisel.handoff(repo)
    assert "repo: sample_repo" in out
    assert "branch: feat/handoff" in out
    assert "M app.py" in out and "?? untracked.txt" in out
    assert "commit 6" in out and "commit 2" in out and "commit 1" not in out
    assert len(out) <= 1200
    assert "(not a git repository)" in commitchisel.handoff(tmp_path)


def test_cli_subcommands(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = _init_repo(tmp_path, branch="feat/cli")

    assert cli.main(["map", str(repo), "-q", "greet"]) == 0
    assert "app.py:1 | def greet(name: str) -> str" in capsys.readouterr().out

    assert cli.main(["handoff", str(repo)]) == 0
    assert "branch: feat/cli" in capsys.readouterr().out

    assert cli.main(["run", "--", sys.executable, "-c", "print('cli-ok')"]) == 0
    assert "cli-ok" in capsys.readouterr().out

    assert cli.main(["check", str(repo)]) == 0
    assert "CHECK: PASS" in capsys.readouterr().out

    assert cli.main(["audit", str(repo)]) == 0
    assert "AUDIT: PASS" in capsys.readouterr().out

    (repo / "bad.py").write_text(f"{BP_CALL}\n", encoding="utf-8")
    _git(repo, "add", "bad.py")
    assert cli.main(["audit", "--staged", str(repo)]) == 1
    assert "AUDIT: FAIL" in capsys.readouterr().out
