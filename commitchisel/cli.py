"""CLI entry point for CommitChisel."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from . import __version__
from .auditor import _run_audit
from .checks import _run_check
from .gate import main as gate_main
from .handoff import handoff as build_handoff
from .hooks import hooks_status, install_hooks, uninstall_hooks
from .mapper import map as map_code
from .receipt import main as receipt_main
from .runner import _execute


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="commitchisel",
        description=(
            "Portable, local-first, stdlib-only verification and Code Mode toolkit "
            "for AI coding agents."
        ),
    )
    parser.add_argument("--version", action="version", version=f"commitchisel {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_map = subparsers.add_parser("map", help="Map code symbols for Python and JS/TS files.")
    p_map.add_argument("path", nargs="?", default=".", help="Directory or file to map.")
    p_map.add_argument(
        "-q", "--query", default=None, help="Case-insensitive filter for paths or symbols."
    )
    p_map.add_argument(
        "--max-lines", type=int, default=120, help="Maximum output lines (default: 120)."
    )

    p_run = subparsers.add_parser("run", help="Run a command with stdlib noise compression.")
    p_run.add_argument("--raw", action="store_true", help="Disable output compression and RTK.")
    p_run.add_argument(
        "--rtk",
        action="store_true",
        help="Opt in to external RTK routing if `rtk` is installed on PATH.",
    )
    p_run.add_argument("cmd", nargs=argparse.REMAINDER, help="Command to run (use `-- <cmd...>`).")

    p_check = subparsers.add_parser(
        "check", help="Run branch guard, diff stat, optional ruff, and scoped tests."
    )
    p_check.add_argument("path", nargs="?", default=".", help="Repository path (default: .).")

    p_audit = subparsers.add_parser(
        "audit", help="Audit the diff for size, debug leftovers, hardcoded paths/secrets, branch."
    )
    p_audit.add_argument("path", nargs="?", default=".", help="Repository path (default: .).")
    p_audit.add_argument(
        "--max-lines", type=int, default=300, help="Changed-line limit (default: 300)."
    )
    p_audit.add_argument("--staged", action="store_true", help="Only audit staged changes.")

    p_handoff = subparsers.add_parser(
        "handoff", help="Generate a compact local-only cold-start repo snapshot."
    )
    p_handoff.add_argument("path", nargs="?", default=".", help="Repository path (default: .).")

    p_gate = subparsers.add_parser(
        "gate", help="Run the staged pre-commit gate, or summarize an opt-in gate log."
    )
    p_gate.add_argument("gate_args", nargs=argparse.REMAINDER, help="Arguments for gate.")

    p_hooks = subparsers.add_parser(
        "hooks", help="Install, inspect, or uninstall repo-local CommitChisel Git hooks."
    )
    p_hooks.add_argument("action", choices=("install", "uninstall", "status"))
    p_hooks.add_argument("path", nargs="?", default=".", help="Repository path (default: .).")

    p_receipt = subparsers.add_parser(
        "receipt", help="Generate a deterministic local verification receipt."
    )
    p_receipt.add_argument("receipt_args", nargs=argparse.REMAINDER, help="Arguments for receipt.")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    # Pass subcommand arguments straight through for commands with their own parsers.
    if raw_argv and raw_argv[0] == "gate":
        return gate_main(raw_argv[1:])
    if raw_argv and raw_argv[0] == "receipt":
        return receipt_main(raw_argv[1:])

    parser = _build_parser()
    args = parser.parse_args(raw_argv)

    if args.command == "map":
        print(map_code(path=args.path, query=args.query, max_lines=args.max_lines))
        return 0

    if args.command == "run":
        cmd = list(args.cmd)
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        if not cmd:
            parser.error("run requires a command, e.g. `commitchisel run -- pytest -q`")
        rc, out = _execute(cmd, raw=args.raw, use_rtk=True if args.rtk else None)
        print(out)
        return rc

    if args.command == "check":
        ok, summary = _run_check(path=args.path)
        print(summary)
        return 0 if ok else 1

    if args.command == "audit":
        status, report = _run_audit(
            path=args.path, max_lines=args.max_lines, staged_only=args.staged
        )
        print(report)
        return 1 if status == "FAIL" else 0

    if args.command == "handoff":
        print(build_handoff(path=args.path))
        return 0

    if args.command == "hooks":
        if args.action == "install":
            ok, msg = install_hooks(args.path)
        elif args.action == "uninstall":
            ok, msg = uninstall_hooks(args.path)
        else:
            ok, msg = hooks_status(args.path)
        print(msg)
        return 0 if ok else 1

    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
