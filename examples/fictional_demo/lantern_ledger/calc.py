"""Pure-stdlib runtime math for fictional camp lanterns."""

from __future__ import annotations


def estimate_hours(capacity_mah: float, draw_ma: float, efficiency: float = 0.85) -> float:
    """Estimate usable lantern runtime in hours."""
    if capacity_mah <= 0 or draw_ma <= 0:
        raise ValueError("capacity_mah and draw_ma must be positive")
    if not 0 < efficiency <= 1:
        raise ValueError("efficiency must be in (0, 1]")
    return round((capacity_mah * efficiency) / draw_ma, 2)


def pack_summary(lanterns: list[tuple[str, float, float]]) -> dict[str, float]:
    """Map lantern label -> estimated hours."""
    return {name: estimate_hours(cap, draw) for name, cap, draw in lanterns}
