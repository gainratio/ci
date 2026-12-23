from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from subprocess import CompletedProcess

import pytest

from ci import host_engine
from ci.main import HOSTED_SKIPPED_TESTS

ROOT = Path(__file__).parents[2]
CLEAN = "tests/test_module_fixtures.py::test_should_regenerate_clean_clients_without_tracked_drift"


def _pytest_commands() -> tuple[tuple[Path, tuple[str, ...]], ...]:
    return tuple(
        (item.cwd, item.argv)
        for item in host_engine.commands("dagger", "uv")
        if item.argv[:3] == ("uv", "run", "pytest")
    )


def test_should_run_every_host_only_node_id_and_clean_regeneration() -> None:
    # Given the reviewed host-skip inventory
    expected = (
        *tuple(
            (ROOT / path / ".dagger", ("uv", "run", "pytest", *tests))
            for path, tests in HOSTED_SKIPPED_TESTS.items()
        ),
        (ROOT / ".dagger", ("uv", "run", "pytest", CLEAN)),
    )

    # When the host tier builds its exact commands
    # Then every deselected test plus clean regeneration is run, with no extra node ids
    assert _pytest_commands() == expected


def test_should_prepare_each_module_with_a_pinned_dagger_develop_before_tests() -> None:
    # Given a module that contributes host-only tests
    path = "modules/portfolio-foundation"
    project = ROOT / path / ".dagger"
    ordered = host_engine.commands("dagger", "uv")

    # When its preparation and suite commands are located
    develop = next(
        item
        for item in ordered
        if (item.cwd, item.argv) == (project, ("dagger", "-m", "..", "develop"))
    )
    sync = next(
        item
        for item in ordered
        if (item.cwd, item.argv) == (project, ("uv", "sync", "--frozen", "--all-groups"))
    )
    suite = next(item for item in ordered if item.cwd == project and "pytest" in item.argv)

    # Then generated SDKs exist and the frozen environment is synced before its tests
    assert ordered.index(develop) < ordered.index(sync) < ordered.index(suite)


def test_should_fail_the_tier_at_the_first_non_zero_exit(monkeypatch: pytest.MonkeyPatch) -> None:
    # Given a reviewed command whose process exits non-zero
    command = host_engine.Command(ROOT, ("uv", "run", "pytest", "tests/example.py"))
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *args, **kwargs: CompletedProcess(args[0], 7),
    )

    # When the tier executes it
    with pytest.raises(SystemExit, match=r"command failed \(7\)"):
        host_engine.run(command)


def test_should_run_every_prepared_command_in_order(monkeypatch: pytest.MonkeyPatch) -> None:
    # Given two commands and a recording runner
    events: list[str] = []
    ordered = (
        host_engine.Command(ROOT, ("uv", "sync")),
        host_engine.Command(ROOT / ".dagger", ("uv", "run", "pytest")),
    )
    monkeypatch.setattr(host_engine, "run", lambda command: events.append(command.argv[-1]))

    # When the tier runs them
    host_engine.run_all(ordered)

    # Then both execute in the reviewed order
    assert events == ["sync", "pytest"]


def test_should_resolve_host_tools_or_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    # Given a missing host tool
    monkeypatch.setattr(shutil, "which", lambda name: None)

    # When the tier resolves it
    # Then it fails closed instead of running with an incomplete host toolchain
    with pytest.raises(SystemExit, match="requires dagger on PATH"):
        host_engine.executable("dagger")


def test_should_run_the_complete_host_tier_with_resolved_tools(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Given resolved host tools and a recording runner
    events: list[tuple[str, ...]] = []
    monkeypatch.setattr(host_engine, "executable", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(host_engine, "run", lambda command: events.append(command.argv))

    # When the tier entry point runs
    host_engine.main()

    # Then every reviewed command is scheduled with the exact host binaries
    assert events == [item.argv for item in host_engine.commands("/usr/bin/dagger", "/usr/bin/uv")]
