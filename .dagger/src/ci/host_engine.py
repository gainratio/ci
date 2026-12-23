"""Run the host-engine integration tier on a GitHub-hosted Ubuntu runner."""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from ci.main import HOSTED_SKIPPED_TESTS

ROOT: Final = Path(__file__).parents[3]
CLEAN_REGENERATION_TEST: Final = (
    "tests/test_module_fixtures.py::test_should_regenerate_clean_clients_without_tracked_drift"
)


@dataclass(frozen=True)
class Command:
    """One exact argv and working directory for the host-engine tier."""

    cwd: Path
    argv: tuple[str, ...]


def commands(dagger: str, uv: str) -> tuple[Command, ...]:
    """Prepare each module environment, then run every host-only exact node id."""
    selected = tuple(
        Command(ROOT / path / ".dagger", (dagger, "-m", "..", "develop"))
        for path in HOSTED_SKIPPED_TESTS
    )
    synced = tuple(
        Command(ROOT / path / ".dagger", (uv, "sync", "--frozen", "--all-groups"))
        for path in HOSTED_SKIPPED_TESTS
    )
    modules = tuple(
        Command(ROOT / path / ".dagger", (uv, "run", "pytest", *tests))
        for path, tests in HOSTED_SKIPPED_TESTS.items()
    )
    clean = Command(ROOT / ".dagger", (uv, "run", "pytest", CLEAN_REGENERATION_TEST))
    return (*selected, *synced, *modules, clean)


def executable(name: str) -> str:
    """Return an absolute tool path, refusing to continue when the tier lacks it."""
    binary = shutil.which(name)
    if binary is None:
        raise SystemExit(f"host-engine tier requires {name} on PATH")
    return binary


def run(command: Command) -> None:
    """Run one exact command and fail the tier at the first non-zero exit."""
    done = subprocess.run(  # noqa: S603 - reviewed toolchain and literal node ids
        command.argv, cwd=command.cwd, check=False
    )
    if done.returncode != 0:
        raise SystemExit(
            f"host-engine command failed ({done.returncode}): {' '.join(command.argv)}"
        )


def main() -> None:
    """Prepare and run the host-only suite with the pinned host toolchain."""
    run_all(commands(executable("dagger"), executable("uv")))


def run_all(ordered: Iterable[Command]) -> None:
    """Run prepared commands in their reviewed order."""
    for command in ordered:
        run(command)


if __name__ == "__main__":
    main()
