"""Unit tests for the fictional lantern_ledger demo."""

from __future__ import annotations

import pytest

from lantern_ledger import estimate_hours, pack_summary


def test_estimate_hours_basic() -> None:
    assert estimate_hours(2000, 200) == 8.5


def test_estimate_hours_rejects_invalid_inputs() -> None:
    with pytest.raises(ValueError):
        estimate_hours(0, 100)
    with pytest.raises(ValueError):
        estimate_hours(1000, -50)
    with pytest.raises(ValueError):
        estimate_hours(1000, 100, efficiency=1.5)


def test_pack_summary() -> None:
    result = pack_summary([("pine", 2000, 200), ("ridge", 4000, 500)])
    assert result == {"pine": 8.5, "ridge": 6.8}
