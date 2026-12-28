"""End-to-end tests for repo-local CommitChisel Git hooks (install, live git commit, uninstall)."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from commitchisel import cli, hooks

needs_ruff = pytest.mark.skipif(shutil.which("ruff") is None, reason="ruff not installed")
BP_CALL = "break" + "point()"
FAKE_KEY = "sk-" + "abcdefghijklmnopqrstuvwx1234"
RUFF_TOML = '[lint]\nselect = ["E9", "F"]\n'


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        check=False,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )


def _init_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "hook_repo"
    repo.mkdir()
    assert _git(repo, "init", "-q", "-b", "feat/hooks").returncode == 0
    assert _git(repo, "config", "--local", "user.name", "Test User").returncode == 0
    assert _git(repo, "config", "--local", "user.email", "test@example.invalid").returncode == 0
    (repo / "ruff.toml").write_text(RUFF_TOML, encoding="utf-8")
    assert _git(repo, "add", "ruff.toml").returncode == 0
    assert _git(repo, "commit", "-q", "-m", "init").returncode == 0
    return repo


def _commit(repo: Path, name: str, content: str) -> subprocess.CompletedProcess[str]:
    (repo / name).write_text(content, encoding="utf-8")
    assert _git(repo, "add", name).returncode == 0
    return _git(repo, "commit", "-m", f"add {name}")


def test_hooks_install_lf_endings_status_and_uninstall(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _init_repo(tmp_path)
    assert cli.main(["hooks", "status", str(repo)]) == 0
    assert "HOOKS: NOT INSTALLED" in capsys.readouterr().out

    assert cli.main(["hooks", "install", str(repo)]) == 0
    out = capsys.readouterr().out
    assert "HOOKS: INSTALLED (repo-local)" in out

    managed = repo / ".git" / hooks.MANAGED_DIRNAME
    assert (managed / hooks.MARKER_FILE).is_file()
    hook_files = [p for p in managed.iterdir() if p.is_file() and p.name != hooks.MARKER_FILE]
    assert any(p.name == "pre-commit" for p in hook_files)
    for hf in hook_files:
        data = hf.read_bytes()
        assert b"\r" not in data, hf.name
        assert data.startswith(b"#!"), hf.name

    assert cli.main(["hooks", "status", str(repo)]) == 0
    assert "HOOKS: INSTALLED (repo-local)" in capsys.readouterr().out

    assert cli.main(["hooks", "uninstall", str(repo)]) == 0
    assert "HOOKS: UNINSTALLED" in capsys.readouterr().out
    assert not managed.exists()
    assert _git(repo, "config", "--local", "--get", "core.hooksPath").returncode != 0


def test_hooks_refuse_to_overwrite_or_remove_unrelated_hooks_path(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path)
    custom = tmp_path / "custom-hooks"
    custom.mkdir()
    assert _git(repo, "config", "--local", "core.hooksPath", custom.as_posix()).returncode == 0

    ok_install, msg_install = hooks.install_hooks(repo)
    assert not ok_install and "refusing to overwrite" in msg_install

    ok_status, msg_status = hooks.hooks_status(repo)
    assert ok_status and "HOOKS: CUSTOM" in msg_status

    ok_uninstall, msg_uninstall = hooks.uninstall_hooks(repo)
    assert not ok_uninstall and "refusing to modify" in msg_uninstall
    assert (
        _git(repo, "config", "--local", "--get", "core.hooksPath").stdout.strip()
        == custom.as_posix()
    )


@pytest.mark.slow
@needs_ruff
def test_live_git_commit_blocks_breakpoint_secret_and_lint_and_passes_clean(
    tmp_path: Path,
) -> None:
    repo = _init_repo(tmp_path)
    ok, msg = hooks.install_hooks(repo)
    assert ok, msg

    # Negative control 1: the intentional debug call is blocked.
    p_bp = _commit(repo, "dbg.py", f"def f() -> None:\n    {BP_CALL}\n")
    assert p_bp.returncode != 0
    assert "debug: breakpoint" in p_bp.stderr and "commit blocked" in p_bp.stderr
    _git(repo, "reset", "-q", "HEAD", "dbg.py")
    (repo / "dbg.py").unlink()

    # Negative control 2: secret blocked without echoing secret value.
    p_sec = _commit(repo, "cfg.txt", f'API = "{FAKE_KEY}"\n')
    assert p_sec.returncode != 0
    assert "secret: API key (sk-)" in p_sec.stderr and FAKE_KEY not in p_sec.stderr
    _git(repo, "reset", "-q", "HEAD", "cfg.txt")
    (repo / "cfg.txt").unlink()

    # Negative control 3: ruff F401 blocked.
    p_lint = _commit(repo, "lint.py", "import os\n")
    assert p_lint.returncode != 0 and "F401" in p_lint.stderr
    _git(repo, "reset", "-q", "HEAD", "lint.py")
    (repo / "lint.py").unlink()

    # Positive control: clean commit passes silently.
    p_ok = _commit(repo, "ok.py", "def ok() -> int:\n    return 1\n")
    assert p_ok.returncode == 0, p_ok.stdout + p_ok.stderr
    assert "commitchisel" not in p_ok.stderr and "AUDIT" not in p_ok.stderr
    assert _git(repo, "log", "-1", "--format=%s").stdout.strip() == "add ok.py"


@pytest.mark.slow
@needs_ruff
def test_live_git_commit_chains_repo_local_pre_commit_and_post_commit(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path)
    ok, msg = hooks.install_hooks(repo)
    assert ok, msg

    shebang = hooks._python_shebang(sys.executable)

    # Repo-local pre-commit hook runs after CommitChisel passes and can block.
    local_pre = repo / ".git" / "hooks" / "pre-commit"
    local_pre.write_bytes(
        (f"{shebang}\nimport sys\nsys.stderr.write('local-pre-ran\\n')\nsys.exit(1)\n").encode(
            "utf-8"
        )
    )
    local_pre.chmod(0o755)
    p_blocked = _commit(repo, "ok.py", "def ok() -> int:\n    return 1\n")
    assert p_blocked.returncode != 0 and "local-pre-ran" in p_blocked.stderr

    # Remove blocking local pre-commit, add local post-commit to verify pass-through.
    local_pre.unlink()
    local_post = repo / ".git" / "hooks" / "post-commit"
    marker = repo / "post_ran.txt"
    local_post.write_bytes(
        (
            f"{shebang}\nfrom pathlib import Path\n"
            f"Path({str(marker)!r}).write_text('chained', encoding='utf-8')\n"
        ).encode("utf-8")
    )
    local_post.chmod(0o755)
    p_ok = _commit(repo, "ok.py", "def ok() -> int:\n    return 2\n")
    assert p_ok.returncode == 0, p_ok.stdout + p_ok.stderr
    assert marker.read_text(encoding="utf-8") == "chained"



def test_unmarked_managed_directory_preserves_hooks_and_config(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path)
    managed = repo / ".git" / hooks.MANAGED_DIRNAME
    managed.mkdir()
    user_hook = managed / "pre-commit"
    user_hook.write_bytes(b"synthetic user hook")
    ok, msg = hooks.install_hooks(repo)
    assert not ok and "ownership" in msg
    assert user_hook.read_bytes() == b"synthetic user hook"
    assert not (managed / hooks.MARKER_FILE).exists()
    assert _git(repo, "config", "--local", "--get", "core.hooksPath").returncode != 0

    assert _git(repo, "config", "--local", "core.hooksPath", managed.as_posix()).returncode == 0
    ok, msg = hooks.uninstall_hooks(repo)
    assert not ok and "ownership" in msg
    assert user_hook.read_bytes() == b"synthetic user hook"
    assert _git(repo, "config", "--local", "--get", "core.hooksPath").stdout.strip() == managed.as_posix()


def test_managed_reinstall_and_uninstall_refuse_extra_user_file(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path)
    managed = repo / ".git" / hooks.MANAGED_DIRNAME
    assert hooks.install_hooks(repo)[0]
    before = {p.name: p.read_bytes() for p in managed.iterdir()}
    assert hooks.install_hooks(repo)[0]
    assert {p.name: p.read_bytes() for p in managed.iterdir()} == before
    user_file = managed / "personal.txt"
    user_file.write_bytes(b"synthetic user data")
    assert not hooks.install_hooks(repo)[0]
    assert not hooks.uninstall_hooks(repo)[0]
    assert user_file.read_bytes() == b"synthetic user data"
    assert {p.name: p.read_bytes() for p in managed.iterdir() if p != user_file} == before
    assert _git(repo, "config", "--local", "--get", "core.hooksPath").stdout.strip() == managed.as_posix()
    user_file.unlink()
    assert hooks.uninstall_hooks(repo)[0]
    assert not managed.exists()


def test_managed_directory_symlink_refuses_before_writes(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path)
    managed = repo / ".git" / hooks.MANAGED_DIRNAME
    custom = tmp_path / "custom"
    custom.mkdir()
    protected = custom / "pre-commit"
    protected.write_bytes(b"synthetic linked user hook")
    try:
        managed.symlink_to(custom, target_is_directory=True)
    except OSError:
        pytest.skip("directory symlinks unavailable on this runner")
    assert not hooks.install_hooks(repo)[0]
    assert not hooks.uninstall_hooks(repo)[0]
    assert protected.read_bytes() == b"synthetic linked user hook"
    assert not (custom / hooks.MARKER_FILE).exists()
    assert _git(repo, "config", "--local", "--get", "core.hooksPath").returncode != 0


def test_marked_directory_rejects_hardlinked_and_unrecognized_hook(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path)
    assert hooks.install_hooks(repo)[0]
    managed = repo / ".git" / hooks.MANAGED_DIRNAME
    pre = managed / "pre-commit"
    original = pre.read_bytes()
    protected = tmp_path / "personal-hook"
    protected.write_bytes(b"synthetic protected bytes")
    pre.unlink()
    try:
        os.link(protected, pre)
    except OSError:
        pytest.skip("hardlinks unavailable on this runner")
    assert not hooks.install_hooks(repo)[0]
    assert not hooks.uninstall_hooks(repo)[0]
    assert protected.read_bytes() == b"synthetic protected bytes"
    pre.unlink()
    pre.write_bytes(b"synthetic unrecognized hook")
    assert not hooks.install_hooks(repo)[0]
    assert not hooks.uninstall_hooks(repo)[0]
    assert pre.read_bytes() == b"synthetic unrecognized hook"
    assert _git(repo, "config", "--local", "--get", "core.hooksPath").stdout.strip() == managed.as_posix()
    pre.write_bytes(original)
    assert hooks.uninstall_hooks(repo)[0]


def test_reparse_attribute_is_rejected_even_without_symlink():
    class Reparse:
        st_mode = stat.S_IFDIR
        st_file_attributes = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)

    assert hooks._linked(Reparse())
