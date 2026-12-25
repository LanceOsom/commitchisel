"""Zero-dependency stdlib PEP 517 / PEP 660 build backend for CommitChisel."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import os
import tarfile
import tomllib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
_SKIP_DIRS = frozenset(
    {
        ".git",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        ".venv",
        "venv",
        "__pycache__",
        "build",
        "dist",
    }
)
_SDIST_ROOT_FILES = (
    "pyproject.toml",
    "_build_backend.py",
    "README.md",
    "LICENSE",
    "NOTICE",
    ".gitignore",
    ".gitattributes",
)
_SDIST_DIRS = ("commitchisel", "docs", "examples", "tests")


def _load_project() -> dict:
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = data.get("project")
    if not isinstance(project, dict):
        raise ValueError("pyproject.toml missing [project] table")
    return project


def _dist_name(name: str) -> str:
    return name.replace("-", "_")


def _license_files(project: dict) -> tuple[str, ...]:
    files = tuple(project.get("license-files", ()))
    if files != ("LICENSE", "NOTICE") or any(not (ROOT / f).is_file() for f in files):
        raise ValueError("CommitChisel distribution requires LICENSE and NOTICE")
    return files


def _metadata_bytes(project: dict) -> bytes:
    lines = [
        "Metadata-Version: 2.4",
        f"Name: {project['name']}",
        f"Version: {project['version']}",
    ]
    lines.append(f"License-Expression: {project['license']}")
    for filename in _license_files(project):
        lines.append(f"License-File: {filename}")
    if desc := project.get("description"):
        lines.append(f"Summary: {desc}")
    if req_py := project.get("requires-python"):
        lines.append(f"Requires-Python: {req_py}")
    for dep in project.get("dependencies", []):
        lines.append(f"Requires-Dist: {dep}")
    for extra, deps in (project.get("optional-dependencies") or {}).items():
        lines.append(f"Provides-Extra: {extra}")
        for dep in deps:
            lines.append(f"Requires-Dist: {dep}; extra == {extra!r}")
    readme_body = ""
    if readme := project.get("readme"):
        readme_path = ROOT / readme
        if readme_path.is_file():
            lines.append("Description-Content-Type: text/markdown")
            readme_body = readme_path.read_text(encoding="utf-8")
    head = "\n".join(lines) + "\n"
    return (head + "\n" + readme_body).encode("utf-8") if readme_body else head.encode("utf-8")


def _wheel_bytes() -> bytes:
    return (
        "Wheel-Version: 1.0\n"
        "Generator: commitchisel-stdlib-backend\n"
        "Root-Is-Purelib: true\n"
        "Tag: py3-none-any\n"
    ).encode("utf-8")


def _entry_points_bytes(project: dict) -> bytes | None:
    scripts = project.get("scripts")
    if not isinstance(scripts, dict) or not scripts:
        return None
    lines = ["[console_scripts]"]
    for name, target in sorted(scripts.items()):
        lines.append(f"{name} = {target}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def _record_line(relpath: str, data: bytes) -> tuple[str, str, str]:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
    return relpath, f"sha256={digest}", str(len(data))


def _record_bytes(rows: list[tuple[str, str, str]], record_path: str) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    for row in rows:
        writer.writerow(row)
    writer.writerow((record_path, "", ""))
    return buf.getvalue().encode("utf-8")


def _iter_package_files(pkg_name: str) -> list[tuple[str, bytes]]:
    pkg_dir = ROOT / pkg_name
    out: list[tuple[str, bytes]] = []
    for base, dirs, files in os.walk(pkg_dir):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        for name in sorted(files):
            if name.endswith((".pyc", ".pyo")):
                continue
            full = Path(base) / name
            rel = full.relative_to(ROOT).as_posix()
            out.append((rel, full.read_bytes()))
    return out


def _write_dist_info(
    zf: zipfile.ZipFile,
    rows: list[tuple[str, str, str]],
    dist_info: str,
    project: dict,
) -> None:
    entries: list[tuple[str, bytes]] = [
        (f"{dist_info}/METADATA", _metadata_bytes(project)),
        (f"{dist_info}/WHEEL", _wheel_bytes()),
    ]
    entries.extend((f"{dist_info}/licenses/{f}", (ROOT / f).read_bytes())
                   for f in _license_files(project))
    ep = _entry_points_bytes(project)
    if ep is not None:
        entries.append((f"{dist_info}/entry_points.txt", ep))
    for rel, data in entries:
        zf.writestr(rel, data)
        rows.append(_record_line(rel, data))
    record_path = f"{dist_info}/RECORD"
    zf.writestr(record_path, _record_bytes(rows, record_path))


def get_requires_for_build_wheel(config_settings: dict | None = None) -> list[str]:
    return []


def get_requires_for_build_editable(config_settings: dict | None = None) -> list[str]:
    return []


def get_requires_for_build_sdist(config_settings: dict | None = None) -> list[str]:
    return []


def prepare_metadata_for_build_wheel(
    metadata_directory: str, config_settings: dict | None = None
) -> str:
    project = _load_project()
    dist_info = f"{_dist_name(project['name'])}-{project['version']}.dist-info"
    target = Path(metadata_directory) / dist_info
    target.mkdir(parents=True, exist_ok=True)
    (target / "METADATA").write_bytes(_metadata_bytes(project))
    (target / "WHEEL").write_bytes(_wheel_bytes())
    (target / "licenses").mkdir(exist_ok=True)
    for f in _license_files(project):
        (target / "licenses" / f).write_bytes((ROOT / f).read_bytes())
    ep = _entry_points_bytes(project)
    if ep is not None:
        (target / "entry_points.txt").write_bytes(ep)
    return dist_info


prepare_metadata_for_build_editable = prepare_metadata_for_build_wheel


def build_wheel(
    wheel_directory: str,
    config_settings: dict | None = None,
    metadata_directory: str | None = None,
) -> str:
    project = _load_project()
    dist = _dist_name(project["name"])
    version = project["version"]
    wheel_name = f"{dist}-{version}-py3-none-any.whl"
    dist_info = f"{dist}-{version}.dist-info"
    wheel_path = Path(wheel_directory) / wheel_name

    rows: list[tuple[str, str, str]] = []
    with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel, data in _iter_package_files(dist):
            zf.writestr(rel, data)
            rows.append(_record_line(rel, data))
        _write_dist_info(zf, rows, dist_info, project)
    return wheel_name


def build_editable(
    wheel_directory: str,
    config_settings: dict | None = None,
    metadata_directory: str | None = None,
) -> str:
    project = _load_project()
    dist = _dist_name(project["name"])
    version = project["version"]
    wheel_name = f"{dist}-{version}-py3-none-any.whl"
    dist_info = f"{dist}-{version}.dist-info"
    wheel_path = Path(wheel_directory) / wheel_name

    pth_rel = f"{dist}.pth"
    pth_data = (str(ROOT) + "\n").encode("utf-8")
    rows: list[tuple[str, str, str]] = []
    with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(pth_rel, pth_data)
        rows.append(_record_line(pth_rel, pth_data))
        _write_dist_info(zf, rows, dist_info, project)
    return wheel_name


def build_sdist(sdist_directory: str, config_settings: dict | None = None) -> str:
    project = _load_project()
    dist = _dist_name(project["name"])
    version = project["version"]
    stem = f"{dist}-{version}"
    archive_name = f"{stem}.tar.gz"
    archive_path = Path(sdist_directory) / archive_name

    with tarfile.open(archive_path, "w:gz") as tf:
        pkg_info = _metadata_bytes(project)
        info = tarfile.TarInfo(f"{stem}/PKG-INFO")
        info.size = len(pkg_info)
        tf.addfile(info, io.BytesIO(pkg_info))

        for name in _SDIST_ROOT_FILES:
            path = ROOT / name
            if path.is_file():
                tf.add(path, arcname=f"{stem}/{name}")

        for folder in _SDIST_DIRS:
            start = ROOT / folder
            if not start.is_dir():
                continue
            for base, dirs, files in os.walk(start):
                dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
                for fname in sorted(files):
                    if fname.endswith((".pyc", ".pyo")):
                        continue
                    full = Path(base) / fname
                    rel = full.relative_to(ROOT).as_posix()
                    tf.add(full, arcname=f"{stem}/{rel}")
    return archive_name
