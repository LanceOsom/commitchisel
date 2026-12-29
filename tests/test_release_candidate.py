"""Deterministic positive and negative tests for CommitChisel release-candidate workflow."""

from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import textwrap
import zipfile
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_DIR = REPO_ROOT / ".github" / "workflows"
WORKFLOW = WORKFLOW_DIR / "release-candidate.yml"
WORKFLOW_TEXT = WORKFLOW.read_text(encoding="utf-8")


def _extract_heredoc(marker: str) -> str:
    start_token = f"<<'{marker}'\n"
    end_token = f"\n          {marker}"
    assert start_token in WORKFLOW_TEXT, f"Missing script marker {marker}"
    body = WORKFLOW_TEXT.split(start_token, 1)[1].split(end_token, 1)[0]
    return textwrap.dedent(body)


def _load_script(marker: str) -> dict[str, Any]:
    src = _extract_heredoc(marker)
    ns: dict[str, Any] = {"__name__": f"offline_test_{marker.lower()}"}
    exec(compile(src, f"{WORKFLOW}#{marker}", "exec"), ns)
    return ns


BUILD_NS = _load_script("PY_BUILD")
MANIFEST_NS = _load_script("PY_MANIFEST")
ATTEST_NS = _load_script("PY_ATTEST")

SHA_OK = "a" * 40
SHA_OTHER = "b" * 40
DIST_DIGEST = "1" * 64
MANIFEST_DIGEST = "2" * 64
REPO = "LanceOsom/commitchisel"
REPO_ID = 1511121075
OWNER = "LanceOsom"


def _section(header: str, next_header: str | None = None) -> str:
    body = WORKFLOW_TEXT.split(header, 1)[1]
    return body.split(next_header, 1)[0] if next_header else body


def test_workflow_structure_permissions_and_pinning() -> None:
    release_workflows = sorted(p.name for p in WORKFLOW_DIR.glob("*release*.yml"))
    assert release_workflows == ["release-candidate.yml"]

    assert "\npermissions: {}\n" in WORKFLOW_TEXT
    assert "pull_request:\n    branches: [main]\n" in WORKFLOW_TEXT
    assert "workflow_dispatch:\n" in WORKFLOW_TEXT
    assert "'v[0-9]*.[0-9]*.[0-9]*'" in WORKFLOW_TEXT
    assert "v[0-9]+.[0-9]+.[0-9]+" not in WORKFLOW_TEXT

    verify_block = _section("\n  verify:\n", "\n  candidate:\n")
    assert "uses: ./.github/workflows/commitchisel-ci.yml" in verify_block
    assert "contents: read" in verify_block

    candidate_block = _section("\n  candidate:\n", "\n  attest:\n")
    assert "needs: verify" in candidate_block
    assert "ref: ${{ github.event.pull_request.head.sha || github.sha }}" in candidate_block
    assert "HEAD_SHA: ${{ github.event.pull_request.head.sha || github.sha }}" in candidate_block
    assert "contents: read" in candidate_block
    for forbidden in ("id-token:", "attestations:", "contents: write", "packages: write"):
        assert forbidden not in candidate_block

    attest_block = _section("\n  attest:\n")
    assert "needs: [verify, candidate]" in attest_block
    for required in (
        "vars.COMMITCHISEL_ENABLE_TAG_ATTESTATION == 'true'",
        "github.event_name == 'push'",
        "github.ref_type == 'tag'",
        "github.repository == 'LanceOsom/commitchisel'",
        "github.repository_id == '1511121075'",
        "github.event.repository.id == 1511121075",
        "github.event.repository.private == false",
        "github.actor == github.repository_owner",
        "github.triggering_actor == github.repository_owner",
        "vars.COMMITCHISEL_APPROVED_RELEASE_TAG != ''",
        "github.ref_name == vars.COMMITCHISEL_APPROVED_RELEASE_TAG",
        "vars.COMMITCHISEL_APPROVED_RELEASE_SHA != ''",
        "github.sha == vars.COMMITCHISEL_APPROVED_RELEASE_SHA",
        "actions: read",
        "contents: read",
        "id-token: write",
        "attestations: write",
        "digest-mismatch: error",
        "push-to-registry: false",
        "create-storage-record: false",
    ):
        assert required in attest_block

    for forbidden in (
        "actions/checkout",
        "actions/setup-python",
        "pip install",
        "git checkout",
        "_build_backend",
        "contents: write",
        "actions: write",
        "packages: write",
        "artifact-metadata: write",
        "pull-requests: write",
        "shell=True",
    ):
        assert forbidden not in attest_block

    # Every external action must be pinned to a 40-char lowercase commit SHA.
    for match in re.finditer(r"^\s*-?\s*uses:\s*([^\s#]+)", WORKFLOW_TEXT, re.MULTILINE):
        target = match.group(1)
        if target.startswith("./"):
            assert target == "./.github/workflows/commitchisel-ci.yml"
        else:
            assert re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}", target), target

    # No script injection, no publication/tagging, no model calls.
    for marker in ("PY_BUILD", "PY_MANIFEST", "PY_ATTEST"):
        script = _extract_heredoc(marker)
        assert "${{" not in script
        assert "shell=True" not in script

    lowered = WORKFLOW_TEXT.lower()
    for banned in (
        "gh release",
        "twine",
        "pypi",
        "git tag",
        "git push",
        "generativelanguage",
        "gemini",
        "openai",
        "anthropic",
        "ai-review",
    ):
        assert banned not in lowered


def test_release_preview_does_not_cancel_or_duplicate_native_pr_ci() -> None:
    ci = (WORKFLOW_DIR / "commitchisel-ci.yml").read_text(encoding="utf-8")
    assert "group: commitchisel-ci-${{ github.workflow }}-${{ github.repository }}-" in ci
    assert "group: commitchisel-release-candidate-${{ github.repository }}-" in WORKFLOW_TEXT
    verify = _section("\n  verify:\n", "\n  candidate:\n")
    assert "if: ${{ github.event_name != 'pull_request' }}" in verify
    assert "workflow_call:" in ci and "pull_request:" in ci
    candidate = _section("\n  candidate:\n", "\n  attest:\n")
    condition = " ".join(candidate.split("if: >-", 1)[1].split("runs-on:", 1)[0].split())
    assert condition == (
        "${{ !cancelled() && ((github.event_name == 'pull_request' && needs.verify.result == 'skipped') || "
        "(github.event_name != 'pull_request' && needs.verify.result == 'success')) }}"
    )
    attest = _section("\n  attest:\n").split("runs-on:", 1)[0]
    assert "needs.verify.result == 'success' &&" in attest
    assert "needs.candidate.result == 'success' &&" in attest
    assert "github.event_name == 'push' &&" in attest


def _stage_minimal_repo(dst: Path) -> Path:
    """Copy minimal public repo tree for fast deterministic packaging tests."""
    dst.mkdir(parents=True, exist_ok=True)
    for fname in (
        "pyproject.toml",
        "_build_backend.py",
        "README.md",
        "LICENSE",
        "NOTICE",
        ".gitignore",
        ".gitattributes",
    ):
        src = REPO_ROOT / fname
        if src.is_file():
            shutil.copy2(src, dst / fname)
    for folder in ("commitchisel", "docs", "examples", "tests"):
        shutil.copytree(
            REPO_ROOT / folder,
            dst / folder,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
        )
    return dst


def _build_pair(repo: Path, dist: Path) -> tuple[Path, Path, str, Any]:
    backend = BUILD_NS["_load_backend"](repo)
    dist.mkdir(parents=True, exist_ok=True)
    whl = dist / backend.build_wheel(str(dist))
    sdist = dist / backend.build_sdist(str(dist))
    return whl, sdist, "0.1.0", backend


def test_wheel_record_and_sdist_and_sha256sums_positive_and_negative(tmp_path: Path) -> None:
    repo = _stage_minimal_repo(tmp_path / "repo")
    whl, sdist, version, backend = _build_pair(repo, tmp_path / "dist")

    # Positive baseline checks pass.
    BUILD_NS["verify_wheel_record"](whl, version, repo, backend._SKIP_DIRS)
    BUILD_NS["verify_sdist_membership"](
        sdist,
        version,
        repo,
        backend._SDIST_ROOT_FILES,
        backend._SDIST_DIRS,
        backend._SKIP_DIRS,
    )
    sums_path, verified, _ = BUILD_NS["write_and_verify_sha256sums"](
        tmp_path / "dist", (whl.name, sdist.name)
    )
    assert set(verified) == {whl.name, sdist.name}

    # Negative wheel RECORD: tampered file byte breaks digest check.
    bad_whl_digest = tmp_path / "bad_digest.whl"
    with zipfile.ZipFile(whl, "r") as zin, zipfile.ZipFile(bad_whl_digest, "w") as zout:
        for info in zin.infolist():
            data = zin.read(info.filename)
            if info.filename == "commitchisel/__init__.py":
                data = data + b"\n"
            zout.writestr(info, data)
    with pytest.raises(ValueError, match="RECORD"):
        BUILD_NS["verify_wheel_record"](bad_whl_digest, version, repo, backend._SKIP_DIRS)

    # Negative wheel RECORD: missing RECORD entry for a member fails closed.
    bad_whl_missing = tmp_path / "bad_missing_rec.whl"
    rec_name = f"commitchisel-{version}.dist-info/RECORD"
    with zipfile.ZipFile(whl, "r") as zin, zipfile.ZipFile(bad_whl_missing, "w") as zout:
        for info in zin.infolist():
            data = zin.read(info.filename)
            if info.filename == rec_name:
                lines = [
                    line
                    for line in data.decode("utf-8").splitlines()
                    if not line.startswith("commitchisel/cli.py,")
                ]
                data = ("\n".join(lines) + "\n").encode("utf-8")
            zout.writestr(info, data)
    with pytest.raises(ValueError, match="coverage"):
        BUILD_NS["verify_wheel_record"](bad_whl_missing, version, repo, backend._SKIP_DIRS)

    # Negative wheel: extra unlisted file fails closed.
    bad_whl_extra = tmp_path / "bad_extra.whl"
    shutil.copy2(whl, bad_whl_extra)
    with zipfile.ZipFile(bad_whl_extra, "a") as zf:
        zf.writestr("commitchisel/stray.py", b"x = 1\n")
    with pytest.raises(ValueError, match="membership"):
        BUILD_NS["verify_wheel_record"](bad_whl_extra, version, repo, backend._SKIP_DIRS)

    # Negative sdist: missing required file fails closed.
    bad_sdist_missing = tmp_path / "bad_missing.tar.gz"
    with tarfile.open(sdist, "r:gz") as tin, tarfile.open(bad_sdist_missing, "w:gz") as tout:
        for m in tin.getmembers():
            if m.name.endswith("/NOTICE"):
                continue
            fh = tin.extractfile(m)
            assert fh is not None
            tout.addfile(m, fh)
    with pytest.raises(ValueError, match="missing required"):
        BUILD_NS["verify_sdist_membership"](
            bad_sdist_missing,
            version,
            repo,
            backend._SDIST_ROOT_FILES,
            backend._SDIST_DIRS,
            backend._SKIP_DIRS,
        )

    # Negative sdist: symlink member fails closed.
    bad_sdist_link = tmp_path / "bad_link.tar.gz"
    with tarfile.open(sdist, "r:gz") as tin, tarfile.open(bad_sdist_link, "w:gz") as tout:
        for m in tin.getmembers():
            fh = tin.extractfile(m)
            assert fh is not None
            tout.addfile(m, fh)
        link = tarfile.TarInfo(f"commitchisel-{version}/evil_link")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        tout.addfile(link)
    with pytest.raises(ValueError, match="Non-regular"):
        BUILD_NS["verify_sdist_membership"](
            bad_sdist_link,
            version,
            repo,
            backend._SDIST_ROOT_FILES,
            backend._SDIST_DIRS,
            backend._SKIP_DIRS,
        )

    # Negative sdist: unexpected extra regular file fails closed.
    bad_sdist_extra = tmp_path / "bad_extra.tar.gz"
    with tarfile.open(sdist, "r:gz") as tin, tarfile.open(bad_sdist_extra, "w:gz") as tout:
        for m in tin.getmembers():
            fh = tin.extractfile(m)
            assert fh is not None
            tout.addfile(m, fh)
        extra = tarfile.TarInfo(f"commitchisel-{version}/untracked.txt")
        payload = b"extra\n"
        extra.size = len(payload)
        tout.addfile(extra, io.BytesIO(payload))
    with pytest.raises(ValueError, match="membership"):
        BUILD_NS["verify_sdist_membership"](
            bad_sdist_extra,
            version,
            repo,
            backend._SDIST_ROOT_FILES,
            backend._SDIST_DIRS,
            backend._SKIP_DIRS,
        )

    # Negative SHA256SUMS: tampered digest and CRLF line endings both fail closed.
    original_sums = sums_path.read_text(encoding="utf-8")
    sums_path.write_text(original_sums.replace(original_sums[0], "f" if original_sums[0] != "f" else "0", 1), encoding="utf-8", newline="\n")
    with pytest.raises(ValueError, match="SHA256 mismatch"):
        BUILD_NS["verify_sha256sums"](tmp_path / "dist", sums_path, (whl.name, sdist.name))

    sums_path.write_bytes(original_sums.replace("\n", "\r\n").encode("utf-8"))
    with pytest.raises(ValueError, match="LF line endings"):
        BUILD_NS["verify_sha256sums"](tmp_path / "dist", sums_path, (whl.name, sdist.name))


def test_exact_version_stdout_and_tag_mismatch_guards(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = _stage_minimal_repo(tmp_path / "repo")
    temp_root = tmp_path / "temp"
    temp_root.mkdir()

    # Tag mismatch must fail closed before building.
    bad_env = {
        "EVENT_NAME": "push",
        "REF": "refs/tags/v9.9.9",
        "REF_NAME": "v9.9.9",
        "REF_TYPE": "tag",
        "HEAD_SHA": SHA_OK,
        "REPOSITORY": REPO,
        "REPOSITORY_ID": str(REPO_ID),
        "RUN_ID": "42",
        "RUN_ATTEMPT": "1",
    }
    with pytest.raises(ValueError, match="Tag mismatch"):
        BUILD_NS["run_candidate_build"](bad_env, repo, temp_root)

    # Exact version stdout check must reject extra text or non-empty stderr.
    whl, _, version, _ = _build_pair(repo, tmp_path / "dist")
    real_run = subprocess.run

    def fake_run(cmd: list[str], *args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if len(cmd) >= 2 and cmd[1] == "--version":
            return subprocess.CompletedProcess(cmd, 0, stdout=f"commitchisel {version} extra\n", stderr="")
        if len(cmd) >= 3 and cmd[1] == "-m" and cmd[2] == "venv":
            venv_path = Path(cmd[3])
            (venv_path / ("Scripts" if os.name == "nt" else "bin")).mkdir(parents=True, exist_ok=True)
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if len(cmd) >= 3 and cmd[1] == "-m" and cmd[2] == "pip":
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr(BUILD_NS["subprocess"], "run", fake_run)
    with pytest.raises(ValueError, match="Exact version stdout mismatch"):
        BUILD_NS["verify_smoke_install"](whl, version, temp_root)


def test_bounded_manifest_positive_and_negative(tmp_path: Path) -> None:
    meta_path = tmp_path / "candidate-build.json"
    meta = {
        "mode": "pull_request",
        "dry_run": True,
        "repository": REPO,
        "repository_id": REPO_ID,
        "run_id": 500,
        "run_attempt": 1,
        "event_name": "pull_request",
        "ref": "refs/pull/3/merge",
        "ref_type": "branch",
        "ref_name": "3/merge",
        "commit": SHA_OK,
        "version": "0.1.0",
        "expected_tag": "v0.1.0",
        "dist_artifact_name": "commitchisel-release-candidate-pr-3-aaaaaaaaaa",
        "files": [
            {"name": "SHA256SUMS.txt", "sha256": "3" * 64, "size": 180},
            {"name": "commitchisel-0.1.0-py3-none-any.whl", "sha256": "4" * 64, "size": 20000},
            {"name": "commitchisel-0.1.0.tar.gz", "sha256": "5" * 64, "size": 30000},
        ],
    }
    meta_path.write_text(json.dumps(meta), encoding="utf-8")

    # Positive bounded manifest.
    m_path, manifest, m_sha = MANIFEST_NS["write_bounded_manifest"](
        {"DIST_ARTIFACT_ID": "9001", "DIST_ARTIFACT_DIGEST": DIST_DIGEST},
        meta_path,
        tmp_path / "out",
    )
    assert m_path.stat().st_size <= 4096
    assert hashlib.sha256(m_path.read_bytes()).hexdigest() == m_sha
    assert manifest["commit"] == SHA_OK
    assert manifest["version"] == "0.1.0"
    assert manifest["dry_run"] is True
    assert manifest["publication"] is False
    assert manifest["tag_created"] is False
    assert manifest["dist_artifact"] == {
        "id": 9001,
        "name": "commitchisel-release-candidate-pr-3-aaaaaaaaaa",
        "digest": f"sha256:{DIST_DIGEST}",
    }

    # Negative artifact ID / digest / size bound.
    for bad_env in (
        {"DIST_ARTIFACT_ID": "0", "DIST_ARTIFACT_DIGEST": DIST_DIGEST},
        {"DIST_ARTIFACT_ID": "012", "DIST_ARTIFACT_DIGEST": DIST_DIGEST},
        {"DIST_ARTIFACT_ID": "9001", "DIST_ARTIFACT_DIGEST": "not-a-digest"},
    ):
        with pytest.raises(ValueError):
            MANIFEST_NS["write_bounded_manifest"](bad_env, meta_path, tmp_path / "out_bad")

    huge = dict(meta, ref_name="x" * 5000)
    huge_path = tmp_path / "huge.json"
    huge_path.write_text(json.dumps(huge), encoding="utf-8")
    with pytest.raises(ValueError, match="exceeds bound"):
        MANIFEST_NS["write_bounded_manifest"](
            {"DIST_ARTIFACT_ID": "9001", "DIST_ARTIFACT_DIGEST": DIST_DIGEST},
            huge_path,
            tmp_path / "out_huge",
        )


class AttestFixture:
    def __init__(self, tmp_path: Path, annotated_tag: bool = False) -> None:
        self.version = "0.1.0"
        self.tag = "v0.1.0"
        self.sha = SHA_OK
        self.run_id = 777
        self.run_attempt = 1
        self.dist_art_id = 1001
        self.manifest_art_id = 1002
        self.wheel_name = f"commitchisel-{self.version}-py3-none-any.whl"
        self.sdist_name = f"commitchisel-{self.version}.tar.gz"
        self.dist_dir = tmp_path / "attest-dist"
        self.manifest_dir = tmp_path / "attest-manifest"
        self.dist_dir.mkdir()
        self.manifest_dir.mkdir()

        wheel_bytes = b"synthetic-wheel-bytes"
        sdist_bytes = b"synthetic-sdist-bytes"
        self.wheel_sha = hashlib.sha256(wheel_bytes).hexdigest()
        self.sdist_sha = hashlib.sha256(sdist_bytes).hexdigest()
        (self.dist_dir / self.wheel_name).write_bytes(wheel_bytes)
        (self.dist_dir / self.sdist_name).write_bytes(sdist_bytes)
        sums_bytes = (
            f"{self.wheel_sha}  {self.wheel_name}\n"
            f"{self.sdist_sha}  {self.sdist_name}\n"
        ).encode("utf-8")
        (self.dist_dir / "SHA256SUMS.txt").write_bytes(sums_bytes)
        self.sums_sha = hashlib.sha256(sums_bytes).hexdigest()

        self.dist_art_name = f"commitchisel-release-candidate-{self.tag}"
        self.manifest_art_name = f"commitchisel-release-candidate-manifest-{self.tag}"
        self.manifest = {
            "schema": "commitchisel-release-candidate-manifest/v1",
            "mode": "tag",
            "dry_run": False,
            "publication": False,
            "tag_created": False,
            "repository": REPO,
            "repository_id": REPO_ID,
            "run_id": self.run_id,
            "run_attempt": self.run_attempt,
            "event_name": "push",
            "ref": f"refs/tags/{self.tag}",
            "ref_type": "tag",
            "ref_name": self.tag,
            "commit": self.sha,
            "version": self.version,
            "expected_tag": self.tag,
            "dist_artifact": {
                "id": self.dist_art_id,
                "name": self.dist_art_name,
                "digest": f"sha256:{DIST_DIGEST}",
            },
            "files": sorted(
                [
                    {"name": "SHA256SUMS.txt", "sha256": self.sums_sha, "size": len(sums_bytes)},
                    {"name": self.wheel_name, "sha256": self.wheel_sha, "size": len(wheel_bytes)},
                    {"name": self.sdist_name, "sha256": self.sdist_sha, "size": len(sdist_bytes)},
                ],
                key=lambda item: item["name"],
            ),
        }
        self._write_manifest()

        self.env = {
            "ENABLE_TAG_ATTESTATION": "true",
            "APPROVED_TAG": self.tag,
            "APPROVED_SHA": self.sha,
            "EVENT_NAME": "push",
            "REF": f"refs/tags/{self.tag}",
            "REF_TYPE": "tag",
            "REF_NAME": self.tag,
            "HEAD_SHA": self.sha,
            "REPOSITORY": REPO,
            "REPOSITORY_ID": str(REPO_ID),
            "ACTOR": OWNER,
            "TRIGGERING_ACTOR": OWNER,
            "RUN_ID": str(self.run_id),
            "RUN_ATTEMPT": str(self.run_attempt),
            "CANDIDATE_VERSION": self.version,
            "CANDIDATE_COMMIT": self.sha,
            "CANDIDATE_EXPECTED_TAG": self.tag,
            "WHEEL_NAME": self.wheel_name,
            "WHEEL_SHA256": self.wheel_sha,
            "SDIST_NAME": self.sdist_name,
            "SDIST_SHA256": self.sdist_sha,
            "SHA256SUMS_SHA256": self.sums_sha,
            "DIST_ARTIFACT_NAME": self.dist_art_name,
            "DIST_ARTIFACT_ID": str(self.dist_art_id),
            "DIST_ARTIFACT_DIGEST": DIST_DIGEST,
            "MANIFEST_ARTIFACT_NAME": self.manifest_art_name,
            "MANIFEST_ARTIFACT_ID": str(self.manifest_art_id),
            "MANIFEST_ARTIFACT_DIGEST": f"sha256:{MANIFEST_DIGEST}",
            "MANIFEST_SHA256": self.manifest_sha,
        }

        self.repo_resp: dict[str, Any] = {
            "id": REPO_ID,
            "full_name": REPO,
            "private": False,
            "default_branch": "main",
        }
        tag_obj_sha = "c" * 40
        if annotated_tag:
            self.tag_ref_resp: dict[str, Any] = {
                "ref": f"refs/tags/{self.tag}",
                "object": {"type": "tag", "sha": tag_obj_sha},
            }
            self.tag_obj_resp: dict[str, Any] = {
                "object": {"type": "commit", "sha": self.sha},
            }
        else:
            self.tag_ref_resp = {
                "ref": f"refs/tags/{self.tag}",
                "object": {"type": "commit", "sha": self.sha},
            }
            self.tag_obj_resp = {}
        self.compare_resp: dict[str, Any] = {
            "status": "ahead" if annotated_tag else "identical",
            "ahead_by": 2 if annotated_tag else 0,
            "behind_by": 0,
            "merge_base_commit": {"sha": self.sha},
        }
        wf_run = {
            "id": self.run_id,
            "repository_id": REPO_ID,
            "head_repository_id": REPO_ID,
            "head_sha": self.sha,
        }
        self.artifacts_resp: dict[str, Any] = {
            "total_count": 2,
            "artifacts": [
                {
                    "id": self.dist_art_id,
                    "name": self.dist_art_name,
                    "digest": f"sha256:{DIST_DIGEST}",
                    "expired": False,
                    "workflow_run": copy.deepcopy(wf_run),
                },
                {
                    "id": self.manifest_art_id,
                    "name": self.manifest_art_name,
                    "digest": f"sha256:{MANIFEST_DIGEST}",
                    "expired": False,
                    "workflow_run": copy.deepcopy(wf_run),
                },
            ],
        }
        self.api_calls: list[str] = []

    def _write_manifest(self) -> None:
        raw = (json.dumps(self.manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
        (self.manifest_dir / "candidate-manifest.json").write_bytes(raw)
        self.manifest_sha = hashlib.sha256(raw).hexdigest()

    def sync_manifest(self) -> None:
        self._write_manifest()
        self.env["MANIFEST_SHA256"] = self.manifest_sha

    def api(self, path: str) -> Any:
        self.api_calls.append(path)
        if path == f"repos/{REPO}":
            return self.repo_resp
        if path == f"repos/{REPO}/git/ref/tags/{self.tag}":
            return self.tag_ref_resp
        if path.startswith(f"repos/{REPO}/git/tags/"):
            return self.tag_obj_resp
        if path == f"repos/{REPO}/compare/{self.sha}...main":
            return self.compare_resp
        if path == f"repos/{REPO}/actions/runs/{self.run_id}/artifacts?per_page=100":
            return self.artifacts_resp
        raise AssertionError(f"Unexpected API path: {path}")


@pytest.mark.parametrize("annotated", [False, True])
def test_attest_verifier_positive_lightweight_and_annotated_tags(
    tmp_path: Path, annotated: bool
) -> None:
    fx = AttestFixture(tmp_path, annotated_tag=annotated)
    out = ATTEST_NS["verify_attestation"](fx.env, fx.api, fx.dist_dir, fx.manifest_dir)
    assert Path(out["wheel_path"]).name == fx.wheel_name
    assert Path(out["sdist_path"]).name == fx.sdist_name
    assert Path(out["sha256sums_path"]).name == "SHA256SUMS.txt"


@pytest.mark.parametrize(
    "mutator,expect_no_api",
    [
        (lambda fx: fx.env.update(ENABLE_TAG_ATTESTATION="false"), True),
        (lambda fx: fx.env.pop("ENABLE_TAG_ATTESTATION"), True),
        (lambda fx: fx.env.update(EVENT_NAME="pull_request"), True),
        (lambda fx: fx.env.update(EVENT_NAME="workflow_dispatch"), True),
        (lambda fx: fx.env.update(REF_TYPE="branch"), True),
        (lambda fx: fx.env.update(REPOSITORY="other/commitchisel"), True),
        (lambda fx: fx.env.update(REPOSITORY_ID="999999"), True),
        (lambda fx: fx.env.update(ACTOR="other"), True),
        (lambda fx: fx.env.update(TRIGGERING_ACTOR="other"), True),
        (lambda fx: fx.env.update(APPROVED_TAG="v0.1.1"), True),
        (lambda fx: fx.env.update(APPROVED_SHA=SHA_OTHER), True),
        (lambda fx: fx.env.update(CANDIDATE_COMMIT=SHA_OTHER), True),
        (lambda fx: fx.env.update(MANIFEST_ARTIFACT_ID=fx.env["DIST_ARTIFACT_ID"]), True),
        (lambda fx: fx.repo_resp.update(id=999999), False),
        (lambda fx: fx.repo_resp.update(private=True), False),
        (lambda fx: fx.repo_resp.update(default_branch="trunk"), False),
        (lambda fx: fx.tag_ref_resp["object"].update(sha=SHA_OTHER), False),
        (lambda fx: fx.compare_resp.update(status="diverged", behind_by=1), False),
        (lambda fx: fx.compare_resp.update(status="behind", behind_by=1), False),
        (lambda fx: fx.compare_resp["merge_base_commit"].update(sha=SHA_OTHER), False),
        (lambda fx: fx.artifacts_resp.update(total_count=101), False),
        (lambda fx: fx.artifacts_resp["artifacts"][0].update(expired=True), False),
        (lambda fx: fx.artifacts_resp["artifacts"][0].update(digest=f"sha256:{'9' * 64}"), False),
        (lambda fx: fx.artifacts_resp["artifacts"][0]["workflow_run"].update(id=888), False),
        (lambda fx: fx.artifacts_resp["artifacts"][0]["workflow_run"].update(repository_id=99), False),
        (lambda fx: fx.artifacts_resp["artifacts"][0]["workflow_run"].update(head_sha=SHA_OTHER), False),
        (lambda fx: (fx.dist_dir / fx.wheel_name).write_bytes(b"tampered-wheel-bytes!"), False),
        (lambda fx: (fx.dist_dir / "extra.txt").write_bytes(b"stray"), False),
        (lambda fx: (fx.manifest.update(dry_run=True), fx.sync_manifest()), False),
        (lambda fx: (fx.manifest.update(publication=True), fx.sync_manifest()), False),
        (lambda fx: fx.env.update(MANIFEST_SHA256="f" * 64), False),
    ],
)
def test_attest_verifier_negative_cases_fail_closed(
    tmp_path: Path, mutator: Any, expect_no_api: bool
) -> None:
    fx = AttestFixture(tmp_path)
    mutator(fx)
    with pytest.raises(ValueError):
        ATTEST_NS["verify_attestation"](fx.env, fx.api, fx.dist_dir, fx.manifest_dir)
    if expect_no_api:
        assert fx.api_calls == []
