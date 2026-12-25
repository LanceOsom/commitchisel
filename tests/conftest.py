"""Shared test fixtures: strictly isolate git config, hook env, and opt-in telemetry."""

from __future__ import annotations

import os

import pytest

from commitchisel.checks import GIT_LOCATION_VARS

# Never let hook-time GIT_DIR redirect sample repos' git commands at this repo.
for _name in GIT_LOCATION_VARS:
    os.environ.pop(_name, None)

# Ignore host/global git config completely during tests.
os.environ["GIT_CONFIG_GLOBAL"] = os.devnull
os.environ["GIT_CONFIG_NOSYSTEM"] = "1"


@pytest.fixture(autouse=True)
def _isolated_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("COMMITCHISEL_GATE_LOG", raising=False)
    monkeypatch.delenv("COMMITCHISEL_RTK", raising=False)
    monkeypatch.setenv("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
