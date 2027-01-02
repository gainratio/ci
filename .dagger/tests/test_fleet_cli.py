"""The daily check is as red as this command's exit code says."""

from __future__ import annotations

import runpy
import sys

import pytest

from ci import fleet
from ci.fleet import RepositoryResult
from ci.fleet_policy import finding
from ci.main import FLEET_COMMAND

CLEAN = RepositoryResult("edge-proc", "a" * 40, ())
RED_MAIN = finding("main-integration", "Dagger", "the newest finished run failed")
CENTRAL = RepositoryResult("ci", "b" * 40, (RED_MAIN,))


def _scan(token: str, include_central: bool) -> tuple[RepositoryResult, ...]:
    """Stand in for GitHub: only this repository has a finding."""
    return (CENTRAL, CLEAN) if include_central else (CLEAN,)


def _run_daily_check(monkeypatch: pytest.MonkeyPatch, *options: str) -> None:
    """Run the module that Dagger runs, as a command."""
    monkeypatch.setattr(fleet, "scan_fleet", _scan)
    monkeypatch.setenv("GITHUB_TOKEN", "unused")
    monkeypatch.setattr(sys, "argv", ["fleet", *options])
    runpy.run_module(FLEET_COMMAND[-1], run_name="__main__")


def test_should_exit_with_1_and_name_the_finding_when_a_repository_has_one(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    # Given a scan that finds one red main among two repositories

    # When the daily check runs
    with pytest.raises(SystemExit) as stopped:
        _run_daily_check(monkeypatch, "--include-central")

    # Then it fails, and its log says which repository and why
    assert stopped.value.code == 1
    assert "repo=ci code=main-integration" in caplog.text


def test_should_pass_when_no_repository_has_a_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    # Given a scan without findings

    # When / Then the daily check ends without an error
    _run_daily_check(monkeypatch)
