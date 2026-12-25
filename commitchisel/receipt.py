"""Deterministic verification receipt generator. Only ``receipt.json`` is shareable.

python -m commitchisel.receipt --base <ref|EMPTY> --proof <new private directory outside repo>
    [--custom-scan <trusted local Python scanner accepting a root, zero on clean>]
Python uses pytest and Ruff. JS uses npm test (TAP) and npm run lint.
Raw logs and the binary patch may contain sensitive data. Never publish them.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import traceback
from collections.abc import Sequence
from pathlib import Path
from xml.etree import ElementTree

from .auditor import _added_lines, _audit_report, _numstat_total
from .checks import _run_check
from .runner import _execute

EMPTY_TREE_SHA = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"


def _counts(xml: Path | None, output: str) -> dict[str, int] | None:
    if xml is not None:
        try:
            cases = list(ElementTree.parse(xml).iter("testcase"))
        except (OSError, ElementTree.ParseError):
            return None
        failed = sum(any(c.tag in {"failure", "error"} for c in case) for case in cases)
        skipped = sum(case.find("skipped") is not None for case in cases)
        return {"passed": len(cases) - failed - skipped, "failed": failed, "skipped": skipped}
    counts: dict[str, int] = {}
    for key in ("tests", "pass", "fail", "skipped", "todo", "cancelled"):
        values = re.findall(rf"^# {key} (\d+)\s*$", output, re.MULTILINE)
        if len(values) != 1:
            return None
        counts[key] = int(values[0])
    if counts.pop("tests") != sum(counts.values()):
        return None
    return {
        "passed": counts["pass"],
        "failed": counts["fail"] + counts["cancelled"],
        "skipped": counts["skipped"] + counts["todo"],
    }


def collect(args: argparse.Namespace, proof: Path, result: dict) -> None:
    root = Path.cwd().resolve()
    stages = result["stages"]

    def command(name: str, *argv: str) -> tuple[int | None, str]:
        try:
            code, raw = _execute(list(argv), raw=True, cwd=root)
        except OSError:
            code, raw = None, traceback.format_exc()
        (proof / (name + ".log")).write_text(
            repr(argv) + "\n" + raw + "\n", encoding="utf8"
        )
        return code, raw.partition("\n")[2]

    def git(name: str, *argv: str) -> str:
        code, body = command(name, "git", *argv)
        if code != 0:
            raise ValueError(name)
        if name in {"base", "before", "after"}:
            for oid in body.splitlines():
                if not re.fullmatch(r"[a-f0-9]{40}(?:[a-f0-9]{24})?", oid):
                    raise ValueError("invalid object id")
        return body

    def state(label: str) -> dict:
        head, tree = git(label, "rev-parse", "HEAD", "HEAD^{tree}").splitlines()
        dirty = git(
            label + "-status",
            "status",
            "--porcelain=v1",
            "-uall",
            "--ignore-submodules=none",
        )
        snapshot: dict = {"head": head, "tree": tree, "dirty": bool(dirty)}
        if args.migration:
            commits = git(label + "-history", "rev-list", "--all", "HEAD")
            ordered = sorted(set(commits.splitlines()))
            snapshot["reachable_sha256"] = hashlib.sha256(
                "\n".join(ordered).encode()
            ).hexdigest()
            snapshot["commits"] = len(ordered)
        return snapshot

    def stage(name: str, *argv: str, tests: bool = False) -> None:
        code, output = command(name, *argv)
        entry: dict = {"exit": code, "status": "PASS" if code == 0 else "FAIL"}
        stages[name] = entry
        if code is None:
            entry["status"] = "MISSING"
        if name.startswith("gitleaks") and code == 0 and not re.search(r"scanned ~?[1-9]", output):
            entry["status"] = "INCOMPLETE"
        if name == "gitleaks_history" and code == 0:
            scanned = re.search(r"\b(\d+) commits? scanned", output)
            entry["commits_scanned"] = int(scanned[1]) if scanned else None
            if entry["commits_scanned"] != before["commits"]:
                entry["status"] = "INCOMPLETE"
        if tests:
            counts = _counts(proof / "pytest.xml" if name == "pytest" else None, output)
            entry["counts"] = counts
            if code == 0 and (not counts or not counts["passed"] or counts["failed"]):
                entry["status"] = "INCOMPLETE"

    if Path(git("root", "rev-parse", "--show-toplevel")).resolve() != root:
        raise ValueError("not root")
    before = result["before"] = state("before")
    if args.base == "EMPTY":
        base = result["base"] = EMPTY_TREE_SHA
    else:
        base = result["base"] = git(
            "base", "rev-parse", "--verify", "--end-of-options", args.base + "^{commit}"
        )
    patch = proof / "changes.patch"
    git(
        "diff",
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--binary",
        "--full-index",
        "--no-renames",
        "--ignore-submodules=none",
        "--output=" + str(patch),
        base,
        before["head"],
        "--",
    )
    result["diff_sha256"] = hashlib.sha256(patch.read_bytes()).hexdigest()
    if before["dirty"]:
        result["status"] = "DIRTY"
        return
    try:
        tracked = git("files", "ls-files", "-z").split("\0")
        python = any(p.endswith(".py") for p in tracked)
        js = "package.json" in tracked or any(
            p.endswith((".js", ".cjs", ".mjs", ".ts", ".tsx", ".jsx")) for p in tracked
        )
        ok, report = _run_check(root, tests=False)
        (proof / "check.log").write_text(report, encoding="utf8")
        stages["check"] = {"status": "FAIL" if not ok else "WARN" if "WARN:" in report else "PASS"}
        opts = [
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--ignore-submodules=none",
            base,
            before["head"],
            "--",
        ]
        diff = git("added", "diff", "-U0", "--src-prefix=a/", "--dst-prefix=b/", *opts)
        stats = git("numstat", "diff", "--numstat", *opts)
        added = _added_lines(diff)
        counts = [row.split("\t", 1)[0] for row in stats.splitlines()]
        if not all(n.isdecimal() for n in counts) or sum(map(int, counts)) != len(added):
            status, report = "INCOMPLETE", "AUDIT: INCOMPLETE (binary or unparsed diff)"
        else:
            status, report = _audit_report(root, added, _numstat_total(stats), 300, "base..HEAD")
        (proof / "audit.log").write_text(report, encoding="utf8")
        stages["audit"] = {"status": status, "scope": "base..HEAD", "added": len(added)}
        if python:
            stage("ruff", "ruff", "check", ".")
            stage(
                "pytest",
                sys.executable,
                "-m",
                "pytest",
                "--junitxml=" + str(proof / "pytest.xml"),
                tests=True,
            )
        if js:
            stage("lint", "npm", "run", "lint")
            stage("node", "npm", "test", tests=True)
        if not (python or js):
            stages["workflow"] = {"status": "MISSING"}
        stage("gitleaks_dir", args.gitleaks, "dir", "--redact", "--no-banner", ".")
        if args.migration:
            if git("shallow", "rev-parse", "--is-shallow-repository") != "false":
                stages["gitleaks_history"] = {"status": "INCOMPLETE", "reason": "shallow"}
            else:
                stage(
                    "gitleaks_history",
                    args.gitleaks,
                    "git",
                    "--redact",
                    "--no-banner",
                    "--log-opts=--all HEAD --full-history -m",
                    ".",
                )
        scanner = args.custom_scan
        if scanner is not None:
            if scanner.is_file():
                result["scanner_sha256"] = hashlib.sha256(scanner.read_bytes()).hexdigest()
                stage(
                    "custom_scan",
                    sys.executable,
                    "-I",
                    "-B",
                    str(scanner.resolve()),
                    str(root),
                )
            else:
                stages["custom_scan"] = {"status": "MISSING", "exit": None}
    finally:
        result["after"] = state("after")
    statuses = {v["status"] for v in stages.values()}
    if before != result["after"]:
        result["status"] = "CHANGED"
    elif statuses - {"PASS", "WARN"}:
        result["status"] = "FAIL"
    elif "WARN" in statuses or any((v.get("counts") or {}).get("skipped") for v in stages.values()):
        result["status"] = "WARN"
    else:
        result["status"] = "PASS"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="commitchisel-receipt", description=__doc__)
    parser.add_argument(
        "--migration",
        action="store_true",
        help="Require Gitleaks on all reachable local history as well as the directory",
    )
    parser.add_argument(
        "--base",
        required=True,
        help="Base commit ref (or EMPTY to audit a root commit from the empty tree).",
    )
    parser.add_argument(
        "--proof",
        required=True,
        type=Path,
        help="New directory outside the repo to store raw logs and receipt.json.",
    )
    parser.add_argument(
        "--custom-scan",
        type=Path,
        default=None,
        help="Optional opt-in local Python scanner script accepting a repo root.",
    )
    parser.add_argument("--gitleaks", default="gitleaks", help="Path to gitleaks binary.")
    args = parser.parse_args(argv)
    proof = args.proof.resolve()
    result: dict = {"version": 2, "migration": args.migration, "status": "ERROR", "stages": {}}
    try:
        if proof.is_relative_to(Path.cwd().resolve()):
            raise ValueError("proof inside repo")
        proof.mkdir(mode=0o700)
        try:
            collect(args, proof, result)
        except (OSError, ValueError, RuntimeError):
            result["status"] = "ERROR"
            (proof / "error.log").write_text(traceback.format_exc(), encoding="utf8")
        text = json.dumps(result, sort_keys=True, separators=(",", ":"))
        (proof / "receipt.json").write_text(text + "\n", encoding="utf8")
    except (ValueError, OSError):
        sys.stdout.write('{"status":"ERROR","reason":"proof unavailable"}\n')
        return 2
    sys.stdout.write(text + "\n")
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
