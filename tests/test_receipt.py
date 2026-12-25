"""End-to-end tests and negative controls for deterministic verification receipts."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from commitchisel.receipt import EMPTY_TREE_SHA, _counts

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def sample(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    env = dict(
        os.environ,
        PYTHONPATH=str(REPO_ROOT),
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM="1",
    )
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "PYTEST_ADDOPTS"):
        env.pop(name, None)

    def git(*args: str) -> None:
        subprocess.run(["git", *args], cwd=repo, env=env, check=True, capture_output=True)

    git("init", "-q", "-b", "feat/sample")
    (repo / "test_sample.py").write_text("def test_ok():\n    assert True\n", encoding="utf8")
    (repo / ".gitignore").write_text(
        "__pycache__/\n.pytest_cache/\n.ruff_cache/\n", encoding="utf8"
    )
    git("add", ".")
    git(
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-qm",
        "fixture",
    )

    def invoke(label: str, *extra: str, base: str = "HEAD", gitleaks: str | None = None):
        proof = tmp_path / label
        gl = gitleaks if gitleaks is not None else str(tmp_path / "absent-gitleaks")
        cmd = [
            sys.executable,
            "-m",
            "commitchisel.receipt",
            "--base",
            base,
            "--proof",
            str(proof),
            "--gitleaks",
            gl,
            *extra,
        ]
        proc = subprocess.run(
            cmd, cwd=repo, env=env, capture_output=True, text=True, check=False
        )
        assert "PRIVATE_MARKER" not in proc.stdout and str(tmp_path) not in proc.stdout
        assert proc.stdout == (proof / "receipt.json").read_text(encoding="utf8")
        return proc.returncode, json.loads(proc.stdout)

    return repo, invoke, git


def _fake_gitleaks(tmp_path: Path) -> str:
    """Deterministic local stub mimicking a clean gitleaks scan without network."""
    if os.name == "nt":
        script = tmp_path / "fake_gitleaks.cmd"
        script.write_text("@echo off\necho 1 commits scanned ~10 bytes\nexit /b 0\n", encoding="ascii")
        return str(script)
    script = tmp_path / "fake_gitleaks.sh"
    script.write_text("#!/bin/sh\necho '1 commits scanned ~10 bytes'\nexit 0\n", encoding="ascii")
    script.chmod(0o755)
    return str(script)


def test_dirty_stops_before_commands(sample) -> None:
    repo, invoke, _ = sample
    (repo / "PRIVATE_MARKER").touch()
    rc, result = invoke("dirty")
    assert rc == 1 and result["status"] == "DIRTY" and result["before"]["dirty"]
    assert not result["stages"]


def test_missing_gitleaks_fails_closed_while_custom_scan_is_opt_in(sample) -> None:
    _, invoke, _ = sample
    rc, result = invoke("missing")
    assert rc == 1 and result["status"] == "FAIL"
    stages = result["stages"]
    assert stages["gitleaks_dir"]["status"] == "MISSING"
    assert "custom_scan" not in stages
    assert stages["pytest"]["counts"] == {"passed": 1, "failed": 0, "skipped": 0}


def test_clean_pass_with_opt_in_custom_scan_and_base_empty(sample, tmp_path: Path) -> None:
    _, invoke, _ = sample
    gl = _fake_gitleaks(tmp_path)
    scanner = tmp_path / "ok_scan.py"
    scanner.write_text("import sys\nsys.exit(0)\n", encoding="utf8")

    rc, result = invoke("clean_root", "--custom-scan", str(scanner), base="EMPTY", gitleaks=gl)
    assert rc == 0 and result["status"] == "PASS", result
    assert result["base"] == EMPTY_TREE_SHA
    assert result["stages"]["custom_scan"] == {"exit": 0, "status": "PASS"}
    assert result["stages"]["gitleaks_dir"]["status"] == "PASS"
    assert "scanner_sha256" in result


def test_missing_explicit_custom_scan_fails_closed(sample, tmp_path: Path) -> None:
    _, invoke, _ = sample
    gl = _fake_gitleaks(tmp_path)
    rc, result = invoke(
        "missing_scanner", "--custom-scan", str(tmp_path / "nope.py"), gitleaks=gl
    )
    assert rc == 1 and result["status"] == "FAIL"
    assert result["stages"]["custom_scan"] == {"status": "MISSING", "exit": None}


def test_scan_failure_and_mutation_are_visible(sample, tmp_path: Path) -> None:
    _, invoke, _ = sample
    script = tmp_path / "scan.py"
    script.write_text(
        "from pathlib import Path\nPath('PRIVATE_MARKER').touch()\n"
        "raise SystemExit('PRIVATE_MARKER')\n",
        encoding="utf8",
    )
    rc, result = invoke("changed", "--custom-scan", str(script))
    assert rc == 1 and result["status"] == "CHANGED" and result["after"]["dirty"]
    assert result["stages"]["custom_scan"]["exit"] == 1
    assert "PRIVATE_MARKER" in (tmp_path / "changed/custom_scan.log").read_text(encoding="utf8")


def test_clean_committed_violation_fails_audit(sample, tmp_path: Path) -> None:
    repo, invoke, git = sample
    (repo / "bad.txt").write_text("fixture\nX:" + "/Users/Example\n", encoding="utf8")
    git("add", "bad.txt")
    git(
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-qm",
        "bad",
    )
    rc, receipt = invoke("violation", base="HEAD^")
    assert rc == 1 and not receipt["before"]["dirty"] and receipt["before"] == receipt["after"]
    assert receipt["status"] == "FAIL"
    assert receipt["stages"]["audit"] == {"scope": "base..HEAD", "added": 2, "status": "FAIL"}
    assert "bad.txt:2" in (tmp_path / "violation/audit.log").read_text(encoding="utf8")


def test_proof_inside_repo_is_refused(sample) -> None:
    repo, _, _ = sample
    env = dict(os.environ, PYTHONPATH=str(REPO_ROOT), GIT_CONFIG_GLOBAL=os.devnull)
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "commitchisel.receipt",
            "--base",
            "HEAD",
            "--proof",
            str(repo / "proof_inside"),
        ],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 2
    assert json.loads(proc.stdout)["reason"] == "proof unavailable"


def test_tap_requires_one_complete_summary() -> None:
    tap = "# tests 2\n# pass 1\n# fail 0\n# cancelled 0\n# skipped 1\n# todo 0\n"
    assert _counts(None, tap) == {"passed": 1, "failed": 0, "skipped": 1}
    assert _counts(None, tap + tap) is None
    assert _counts(None, "unknown") is None
