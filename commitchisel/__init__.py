"""CommitChisel: portable, local-first, stdlib-only toolkit for AI coding agents."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from .auditor import audit
from .checks import check
from .handoff import handoff
from .mapper import map
from .runner import run

if TYPE_CHECKING:
    from .gate import gate_summary

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "audit",
    "check",
    "gate_summary",
    "handoff",
    "map",
    "run",
]


def __getattr__(name: str) -> Any:
    if name == "gate_summary":
        from .gate import gate_summary

        globals()["gate_summary"] = gate_summary
        return gate_summary
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
