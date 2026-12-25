"""Isolated tests for opt-in JSON agent hooks: session_start, stop_audit, post_edit_ruff."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
BP_CALL = "break" + "point()"
RUFF_TOML = '[lint]\nselect = ["E9", "F"]\n'
needs_ruff = pytest.mark.skipif(shutil.which("ruff") is None, reason="ruff not installed")


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=str(repo), check=True, capture_output=True)


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "proj"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "feat/x")
    _git(repo, "config", "user.email", "test@example.invalid")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "core.hooksPath", str(tmp_path / "no-hooks"))
    (repo / "ruff.toml").write_text(RUFF_TOML, encoding="utf-8")
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "first commit")
    return repo


def _hook(module: str, payload: dict | str) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PYTHONPATH": str(REPO_ROOT)}
    raw = payload if isinstance(payload, str) else json.dumps(payload)
    return subprocess.run(
        [sys.executable, "-m", f"commitchisel.agent_hooks.{module}"],
        input=raw,
        env=env,
        capture_output=True,
        check=False,
        text=True,
        timeout=60,
    )


def test_session_start_injects_handoff_and_is_silent_outside_git(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    proc = _hook("session_start", {"cwd": str(repo), "source": "startup"})
    assert proc.returncode == 0 and proc.stderr == ""
    out = json.loads(proc.stdout)["hookSpecificOutput"]
    assert out["hookEventName"] == "SessionStart"
    assert "commitchisel.handoff()" in out["additionalContext"]
    assert "branch: feat/x" in out["additionalContext"]
    assert "first commit" in out["additionalContext"]

    outside = _hook("session_start", {"cwd": str(tmp_path)})
    assert (outside.returncode, outside.stdout, outside.stderr) == (0, "", "")


def test_stop_audit_blocks_fail_respects_active_and_ignores_clean_or_warn(
    tmp_path: Path,
) -> None:
    repo = _repo(tmp_path)
    assert _hook("stop_audit", {"cwd": str(repo)}).returncode == 0
    (repo / "app.py").write_text("x = 1\nprint(x)\n", encoding="utf-8")
    assert _hook("stop_audit", {"cwd": str(repo)}).returncode == 0

    (repo / "app.py").write_text(f"x = 1\n{BP_CALL}\n", encoding="utf-8")
    blocked = _hook("stop_audit", {"cwd": str(repo), "stop_hook_active": False})
    assert blocked.returncode == 2
    assert "FAIL app.py:2 debug: breakpoint" in blocked.stderr
    assert "commitchisel Stop gate" in blocked.stderr

    again = _hook("stop_audit", {"cwd": str(repo), "stop_hook_active": True})
    assert (again.returncode, again.stdout, again.stderr) == (0, "", "")

    bad_json = _hook("stop_audit", "not json")
    assert (bad_json.returncode, bad_json.stdout, bad_json.stderr) == (0, "", "")


@needs_ruff
def test_post_edit_ruff_formats_only_modified_hunks_and_reports_unfixable(
    tmp_path: Path,
) -> None:
    repo = _repo(tmp_path)
    legacy = repo / "legacy.py"
    legacy.write_text("x=[1,2,3]\ny=(1,2)\nz={'a':1}\n", encoding="utf-8")
    _git(repo, "add", "legacy.py")
    _git(repo, "commit", "-q", "-m", "messy legacy")

    legacy.write_text(
        "x=[1,2,3]\nnew_val=x+[4]\ny=(1,2)\nz={'a':1}\nlast=len( x )\n",
        encoding="utf-8",
    )
    p = _hook("post_edit_ruff", {"tool_input": {"file_path": str(legacy)}})
    assert (p.returncode, p.stdout, p.stderr) == (0, "", "")
    assert legacy.read_text(encoding="utf-8").splitlines() == [
        "x=[1,2,3]",
        "new_val = x + [4]",
        "y=(1,2)",
        "z={'a':1}",
        "last = len(x)",
    ]

    # Untracked file gets formatted completely.
    fresh = repo / "fresh.py"
    fresh.write_text("def f( a,b ):\n    return a+b\n", encoding="utf-8")
    p2 = _hook("post_edit_ruff", {"tool_input": {"file_path": str(fresh)}})
    assert (p2.returncode, p2.stdout, p2.stderr) == (0, "", "")
    assert fresh.read_text(encoding="utf-8") == "def f(a, b):\n    return a + b\n"

    # Unfixable lint error exits 2 after auto-fixing F401.
    broken = repo / "broken.py"
    broken.write_text("import os\nvalue = undefined_name\n", encoding="utf-8")
    p3 = _hook("post_edit_ruff", {"tool_input": {"file_path": str(broken)}})
    assert p3.returncode == 2 and "F821" in p3.stderr
    assert "import os" not in broken.read_text(encoding="utf-8")
