"""Tests for stdlib packaging, fictional demo, license gate, and privacy hygiene."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tarfile
import tomllib
import zipfile
from pathlib import Path

import _build_backend
import commitchisel
from commitchisel import hooks

REPO_ROOT = Path(__file__).resolve().parents[1]

# Fictional negative controls only; actual organization/client identifiers are
# checked locally against the owner's private list, never shipped in this repo.
_PRIVATE_INDICATORS = (
    "synthetic-" + "client-private-9f0b",
    "synthetic-" + "repo-internal-9f0b",
    "synthetic-" + "credential-never-ship-9f0b",
)


def _private_hits(text: str) -> list[str]:
    return [indicator for indicator in _PRIVATE_INDICATORS if indicator.casefold() in text.casefold()]


def test_stdlib_backend_builds_valid_wheel_editable_and_sdist(tmp_path: Path) -> None:
    wheel_dir = tmp_path / "wheel"
    edit_dir = tmp_path / "editable"
    sdist_dir = tmp_path / "sdist"
    for d in (wheel_dir, edit_dir, sdist_dir):
        d.mkdir()

    assert _build_backend.get_requires_for_build_wheel() == []
    assert _build_backend.get_requires_for_build_editable() == []
    assert _build_backend.get_requires_for_build_sdist() == []

    whl_name = _build_backend.build_wheel(str(wheel_dir))
    assert whl_name == f"commitchisel-{commitchisel.__version__}-py3-none-any.whl"
    with zipfile.ZipFile(wheel_dir / whl_name) as zf:
        names = set(zf.namelist())
        assert "commitchisel/__init__.py" in names
        assert "commitchisel/cli.py" in names
        assert "commitchisel/gate.py" in names
        assert "commitchisel/hooks.py" in names
        assert "commitchisel/receipt.py" in names
        assert "commitchisel/agent_hooks/session_start.py" in names
        dist_info = f"commitchisel-{commitchisel.__version__}.dist-info"
        meta = zf.read(f"{dist_info}/METADATA").decode("utf-8")
        assert "Name: commitchisel\n" in meta
        assert "Metadata-Version: 2.4\n" in meta
        assert "License-Expression: Apache-2.0\n" in meta
        for filename in ("LICENSE", "NOTICE"):
            assert f"License-File: {filename}\n" in meta
            assert zf.read(f"{dist_info}/licenses/{filename}") == (REPO_ROOT / filename).read_bytes()
        assert "Requires-Dist:" not in meta.split("Provides-Extra:", 1)[0]
        ep = zf.read(f"{dist_info}/entry_points.txt").decode("utf-8")
        assert "commitchisel = commitchisel.cli:main" in ep
        assert "commitchisel-receipt = commitchisel.receipt:main" in ep
        assert f"{dist_info}/RECORD" in names

    edit_whl = _build_backend.build_editable(str(edit_dir))
    with zipfile.ZipFile(edit_dir / edit_whl) as zf:
        assert "commitchisel.pth" in zf.namelist()
        for filename in ("LICENSE", "NOTICE"):
            assert zf.read(f"{dist_info}/licenses/{filename}") == (REPO_ROOT / filename).read_bytes()
        assert Path(zf.read("commitchisel.pth").decode("utf-8").strip()) == REPO_ROOT

    sdist_name = _build_backend.build_sdist(str(sdist_dir))
    with tarfile.open(sdist_dir / sdist_name, "r:gz") as tf:
        members = set(tf.getnames())
        stem = f"commitchisel-{commitchisel.__version__}"
        assert f"{stem}/PKG-INFO" in members
        for filename in ("LICENSE", "NOTICE"):
            assert tf.extractfile(f"{stem}/{filename}").read() == (REPO_ROOT / filename).read_bytes()
        assert f"{stem}/pyproject.toml" in members
        assert f"{stem}/commitchisel/cli.py" in members
        assert f"{stem}/examples/fictional_demo/README.md" in members


def test_owner_approved_license_is_packaged() -> None:
    project = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert project["license"] == "Apache-2.0"
    assert project["license-files"] == ["LICENSE", "NOTICE"]
    license_text = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "Apache License" in license_text and "Version 2.0, January 2004" in license_text
    assert "END OF TERMS AND CONDITIONS" in license_text
    expected_notice = "CommitChisel\nCopyright 2026 Lance" + "Osom\n"
    assert (REPO_ROOT / "NOTICE").read_text(encoding="utf-8") == expected_notice
    assert "owner selected Apache License 2.0" in (
        REPO_ROOT / "docs/third-party-and-license-audit.md"
    ).read_text(encoding="utf-8")


def test_fictional_demo_works_end_to_end_in_isolation(tmp_path: Path) -> None:
    demo = tmp_path / "lantern_demo"
    shutil.copytree(REPO_ROOT / "examples" / "fictional_demo", demo)

    def git(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", *args], cwd=demo, capture_output=True, text=True, check=False
        )

    assert git("init", "-q", "-b", "feat/demo").returncode == 0
    assert git("config", "--local", "user.name", "Demo User").returncode == 0
    assert git("config", "--local", "user.email", "demo@example.invalid").returncode == 0
    assert git("add", ".").returncode == 0
    assert git("commit", "-q", "-m", "initial fictional demo").returncode == 0

    mapped = commitchisel.map(demo)
    assert "lantern_ledger/calc.py" in mapped and "estimate_hours" in mapped
    assert "lantern_ledger/format.js" in mapped and "formatBadge" in mapped

    snap = commitchisel.handoff(demo)
    assert "branch: feat/demo" in snap and "initial fictional demo" in snap

    assert "CHECK: PASS" in commitchisel.check(demo)
    assert commitchisel.audit(demo).startswith("AUDIT: PASS")

    ok, _ = hooks.install_hooks(demo)
    assert ok
    (demo / "notes.md").write_text("demo note\n", encoding="utf-8")
    assert git("add", "notes.md").returncode == 0
    assert git("commit", "-q", "-m", "add note").returncode == 0
    ok_u, _ = hooks.uninstall_hooks(demo)
    assert ok_u


def test_repository_contains_no_known_private_indicators_or_real_secrets() -> None:
    secret_re = re.compile(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
        r"|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"
        r"|\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})"
        r"|\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}"
        r"|\bAIza[0-9A-Za-z_-]{35}\b"
        r"|\bxox[abprs]-[A-Za-z0-9-]{10,}"
    )
    assert _private_hits(" ".join(_PRIVATE_INDICATORS).upper()) == list(_PRIVATE_INDICATORS)
    assert _private_hits("ordinary fictional example") == []
    assert secret_re.search("ghp_" + "a" * 36)
    assert not secret_re.search("ordinary fictional example")
    skip = {".git", ".pytest_cache", ".ruff_cache", ".mypy_cache", "__pycache__", "build", "dist"}
    hits: list[str] = []
    for base, dirs, files in os.walk(REPO_ROOT):
        dirs[:] = [d for d in dirs if d not in skip]
        for fname in files:
            path = Path(base) / fname
            rel = path.relative_to(REPO_ROOT).as_posix()
            text = path.read_text(encoding="utf-8", errors="replace")
            if rel != "tests/test_packaging.py":
                for indicator in _private_hits(text):
                    hits.append(f"{rel}: indicator {indicator!r}")
            if secret_re.search(text):
                hits.append(f"{rel}: secret pattern match")
    assert hits == [], "\n".join(hits)
