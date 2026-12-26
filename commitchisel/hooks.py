"""Opt-in, reversible repo-local Git hook installer for CommitChisel.

Installs lightweight, LF-only Python-shebang hook shims inside
``<git-common-dir>/commitchisel-hooks`` and configures ``git config --local
core.hooksPath``. Never touches global Git configuration, never overwrites an
existing unrelated ``core.hooksPath``, and chains any pre-existing repo-local
``.git/hooks/<name>`` hooks.
"""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

from .repo_guard import git, guard

MANAGED_DIRNAME = "commitchisel-hooks"
MARKER_FILE = ".commitchisel-managed"

PASSTHROUGH_HOOKS = (
    "applypatch-msg",
    "commit-msg",
    "post-applypatch",
    "post-checkout",
    "post-commit",
    "post-merge",
    "post-rewrite",
    "pre-applypatch",
    "pre-auto-gc",
    "pre-merge-commit",
    "pre-push",
    "pre-rebase",
    "prepare-commit-msg",
    "push-to-checkout",
)

_CHAIN_HELPER = '''\
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path


def _chain_local_hook(hook_name: str, args: list[str]) -> int:
    proc = subprocess.run(
        ["git", "rev-parse", "--git-common-dir"],
        capture_output=True,
        check=False,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return 0
    common = Path(proc.stdout.strip())
    if not common.is_absolute():
        common = (Path.cwd() / common).resolve()
    local_hook = common / "hooks" / hook_name
    if not local_hook.is_file():
        return 0
    if os.name != "nt" and not os.access(local_hook, os.X_OK):
        return 0

    cmd: list[str] = [str(local_hook), *args]
    if os.name == "nt":
        try:
            first = local_hook.read_bytes().splitlines()[0].decode("utf-8", errors="replace")
        except (OSError, IndexError):
            first = ""
        if first.startswith("#!"):
            spec = shlex.split(first[2:].strip(), posix=True)
            if spec:
                interp = spec[0]
                rest = spec[1:]
                if Path(interp).name == "env" and rest:
                    target = rest[0]
                    extra = rest[1:]
                    if target in ("python", "python3", "py"):
                        exe = sys.executable
                    else:
                        exe = shutil.which(target) or target
                    cmd = [exe, *extra, str(local_hook), *args]
                elif Path(interp).name in ("sh", "bash"):
                    exe = shutil.which(Path(interp).name)
                    if not exe:
                        git_bin = shutil.which("git")
                        if git_bin:
                            cand = Path(git_bin).resolve().parents[1] / "usr" / "bin" / "sh.exe"
                            if cand.is_file():
                                exe = str(cand)
                    cmd = [exe or interp, *rest, str(local_hook), *args]
                else:
                    cmd = [interp, *rest, str(local_hook), *args]

    result = subprocess.run(cmd, check=False)
    return int(result.returncode)
'''


def _short_windows_path(path: str) -> str | None:
    if os.name != "nt":
        return None
    try:
        import ctypes

        buf = ctypes.create_unicode_buffer(32768)
        length = ctypes.windll.kernel32.GetShortPathNameW(path, buf, len(buf))
        if 0 < length < len(buf) and " " not in buf.value:
            return buf.value
    except (AttributeError, OSError):
        return None
    return None


def _python_shebang(python_exe: str | None = None) -> str:
    """Return a portable LF shebang pointing to ``python_exe`` (no MSYS sh dependency)."""
    exe = str(Path(python_exe or sys.executable).resolve())
    if os.name == "nt":
        if " " in exe:
            short = _short_windows_path(exe)
            exe = short or exe
        if " " not in exe:
            return "#!" + Path(exe).as_posix()
        return "#!/usr/bin/env python"
    if " " not in exe:
        return "#!" + exe
    return "#!/usr/bin/env python3"


def _package_parent() -> str:
    return str(Path(__file__).resolve().parents[1])


def _render_pre_commit(shebang: str, fallback_sys_path: str) -> bytes:
    script = (
        f"{shebang}\n"
        "# CommitChisel repo-local pre-commit hook (LF-only, managed).\n"
        "from __future__ import annotations\n\n"
        f"{_CHAIN_HELPER}\n"
        f"_FALLBACK_PATH = {fallback_sys_path!r}\n\n"
        "def main() -> int:\n"
        "    try:\n"
        "        from commitchisel.gate import run_gate\n"
        "    except ImportError:\n"
        "        if _FALLBACK_PATH and _FALLBACK_PATH not in sys.path:\n"
        "            sys.path.insert(0, _FALLBACK_PATH)\n"
        "        from commitchisel.gate import run_gate\n"
        "    rc = run_gate()\n"
        "    if rc != 0:\n"
        "        return rc\n"
        '    return _chain_local_hook("pre-commit", sys.argv[1:])\n\n\n'
        'if __name__ == "__main__":\n'
        "    sys.exit(main())\n"
    )
    return script.replace("\r\n", "\n").encode("utf-8")


def _render_passthrough(shebang: str, hook_name: str) -> bytes:
    script = (
        f"{shebang}\n"
        f"# CommitChisel pass-through for {hook_name} (chains .git/hooks/{hook_name}).\n"
        "from __future__ import annotations\n\n"
        f"{_CHAIN_HELPER}\n"
        'if __name__ == "__main__":\n'
        f"    sys.exit(_chain_local_hook({hook_name!r}, sys.argv[1:]))\n"
    )
    return script.replace("\r\n", "\n").encode("utf-8")


def _git_common_dir(repo_root: Path) -> Path | None:
    rc, out = git(repo_root, "rev-parse", "--git-common-dir")
    if rc != 0 or not out.strip():
        return None
    common = Path(out.strip())
    return common.resolve() if common.is_absolute() else (repo_root / common).resolve()


def _local_hooks_path(repo_root: Path) -> str | None:
    rc, out = git(repo_root, "config", "--local", "--get", "core.hooksPath")
    if rc != 0:
        return None
    return out.strip()


def _same_path(a: Path, b: Path) -> bool:
    try:
        return os.path.normcase(str(a.resolve())) == os.path.normcase(str(b.resolve()))
    except OSError:
        return False


def _make_executable(path: Path) -> None:
    try:
        mode = path.stat().st_mode
        path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    except OSError:
        pass


def _linked(st: os.stat_result) -> bool:
    return stat.S_ISLNK(st.st_mode) or bool(
        getattr(st, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    )


def _managed_state(path: Path) -> tuple[bool, str]:
    """Inspect existing ownership before any operation can write or remove files."""
    try:
        directory = path.lstat()
    except FileNotFoundError:
        return False, ""
    except OSError:
        return False, "cannot inspect managed hooks directory"
    if _linked(directory) or not stat.S_ISDIR(directory.st_mode):
        return True, "managed hooks path is not a regular directory"

    allowed = {MARKER_FILE, "pre-commit", *PASSTHROUGH_HOOKS}
    try:
        marker = path / MARKER_FILE
        info = marker.lstat()
        if (_linked(info) or not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1 or info.st_size != len(b"commitchisel\n")
                or marker.read_bytes() != b"commitchisel\n"):
            return True, "managed hooks directory has no valid ownership marker"
        for child in path.iterdir():
            info = child.lstat()
            if (child.name not in allowed or _linked(info)
                    or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1):
                return True, "managed hooks directory contains unrelated or linked content"
            if child.name != MARKER_FILE:
                # Recognize our generated shims, not arbitrary files with familiar names.
                with child.open("rb") as handle:
                    handle.readline(512)
                    label = handle.readline(512)
                expected = (
                    b"# CommitChisel repo-local pre-commit hook (LF-only, managed).\n"
                    if child.name == "pre-commit"
                    else f"# CommitChisel pass-through for {child.name} ".encode()
                )
                if not label.startswith(expected):
                    return True, "managed hooks directory contains an unrecognized hook"
    except OSError:
        return True, "managed hooks directory has no verifiable ownership or contents"
    return True, ""


def install_hooks(
    repo_path: str | os.PathLike[str] = ".",
    *,
    python_exe: str | None = None,
) -> tuple[bool, str]:
    """Install repo-local CommitChisel Git hooks into ``repo_path``."""
    repo_root = Path(repo_path).expanduser().resolve()
    ok, notice = guard(repo_root)
    if not ok:
        return False, f"HOOKS: FAIL\n{notice}"
    common = _git_common_dir(repo_root)
    if common is None:
        return False, "HOOKS: FAIL\ncannot resolve git common dir"

    managed_dir = common / MANAGED_DIRNAME
    existing = _local_hooks_path(repo_root)
    if existing:
        existing_path = Path(existing)
        if not existing_path.is_absolute():
            existing_path = (repo_root / existing_path).resolve()
        if not _same_path(existing_path, managed_dir):
            return (
                False,
                "HOOKS: FAIL\n"
                f"repo-local core.hooksPath is already set to {existing!r}; "
                "refusing to overwrite unrelated hooks configuration",
            )

    shebang = _python_shebang(python_exe)
    fallback = _package_parent()

    present, problem = _managed_state(managed_dir)
    if problem:
        return False, f"HOOKS: FAIL\n{problem}; refusing to overwrite"
    if not present:
        # A concurrent creator must not be silently adopted.
        try:
            managed_dir.mkdir()
        except OSError:
            return False, "HOOKS: FAIL\ncannot create owned hooks directory"
        (managed_dir / MARKER_FILE).write_text("commitchisel\n", encoding="utf-8", newline="\n")

    pre_commit = managed_dir / "pre-commit"
    pre_commit.write_bytes(_render_pre_commit(shebang, fallback))
    _make_executable(pre_commit)

    for hook_name in PASSTHROUGH_HOOKS:
        hook_file = managed_dir / hook_name
        hook_file.write_bytes(_render_passthrough(shebang, hook_name))
        _make_executable(hook_file)

    rc, err = git(repo_root, "config", "--local", "core.hooksPath", managed_dir.as_posix())
    if rc != 0:
        return False, f"HOOKS: FAIL\ncannot set repo-local core.hooksPath: {err}"

    return True, f"HOOKS: INSTALLED (repo-local)\nhooksPath: {managed_dir.as_posix()}"


def uninstall_hooks(repo_path: str | os.PathLike[str] = ".") -> tuple[bool, str]:
    """Remove repo-local CommitChisel Git hooks from ``repo_path`` without touching other hooks."""
    repo_root = Path(repo_path).expanduser().resolve()
    ok, notice = guard(repo_root)
    if not ok:
        return False, f"HOOKS: FAIL\n{notice}"
    common = _git_common_dir(repo_root)
    if common is None:
        return False, "HOOKS: FAIL\ncannot resolve git common dir"

    managed_dir = common / MANAGED_DIRNAME
    existing = _local_hooks_path(repo_root)
    if existing:
        existing_path = Path(existing)
        if not existing_path.is_absolute():
            existing_path = (repo_root / existing_path).resolve()
        if not _same_path(existing_path, managed_dir):
            return (
                False,
                "HOOKS: FAIL\n"
                f"repo-local core.hooksPath points to {existing!r}, not CommitChisel; "
                "refusing to modify unrelated hooks configuration",
            )
    present, problem = _managed_state(managed_dir)
    if problem:
        return False, f"HOOKS: FAIL\n{problem}; refusing to remove"
    if existing:
        if not present:
            return False, "HOOKS: FAIL\nmanaged hooks directory is missing; ownership unverified"
        rc, err = git(repo_root, "config", "--local", "--unset", "core.hooksPath")
        if rc != 0:
            return False, f"HOOKS: FAIL\ncannot unset repo-local core.hooksPath: {err}"

    removed_dir = False
    if present:
        # Never recursively delete the directory: an unexpected concurrent file stays intact.
        try:
            for name in ("pre-commit", *PASSTHROUGH_HOOKS, MARKER_FILE):
                (managed_dir / name).unlink(missing_ok=True)
            managed_dir.rmdir()
        except OSError:
            return False, "HOOKS: FAIL\nmanaged hooks removal incomplete; unrelated content preserved"
        removed_dir = True

    if not existing and not removed_dir:
        return True, "HOOKS: NOT INSTALLED (nothing to remove)"
    return True, f"HOOKS: UNINSTALLED (repo-local)\nremoved: {managed_dir.as_posix()}"


def hooks_status(repo_path: str | os.PathLike[str] = ".") -> tuple[bool, str]:
    """Report repo-local CommitChisel hook installation status."""
    repo_root = Path(repo_path).expanduser().resolve()
    ok, notice = guard(repo_root)
    if not ok:
        return False, f"HOOKS: FAIL\n{notice}"
    common = _git_common_dir(repo_root)
    if common is None:
        return False, "HOOKS: FAIL\ncannot resolve git common dir"

    managed_dir = common / MANAGED_DIRNAME
    existing = _local_hooks_path(repo_root)
    local_pre = common / "hooks" / "pre-commit"
    chain_note = f"local .git/hooks/pre-commit: {'present (chained)' if local_pre.is_file() else 'none'}"

    if existing:
        existing_path = Path(existing)
        if not existing_path.is_absolute():
            existing_path = (repo_root / existing_path).resolve()
        if _same_path(existing_path, managed_dir) and (managed_dir / MARKER_FILE).is_file():
            return (
                True,
                f"HOOKS: INSTALLED (repo-local)\nhooksPath: {existing}\n{chain_note}",
            )
        return (
            True,
            f"HOOKS: CUSTOM (not CommitChisel)\nhooksPath: {existing}\n{chain_note}",
        )
    return True, f"HOOKS: NOT INSTALLED\n{chain_note}"
