"""What the audit and the build do with a lock file, run with the real uv and pip-audit."""

from __future__ import annotations

import subprocess
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import cast

import dagger
import pytest
from test_runtime_adapters import FakeDag, _commands

from python_package import runtime

# idna has no dependencies, and PyPI has listed this vulnerability in version 3.6 since 2024.
VULNERABLE = "idna==3.6"
ADVISORY = "PYSEC-2024-60"


@pytest.mark.parametrize(
    "graph", (runtime.dependency_audit_container, runtime.build_container), ids=("audit", "build")
)
def test_should_refuse_a_lock_file_that_is_out_of_date(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    graph: Callable[[dagger.Directory], dagger.Container],
) -> None:
    # Given a project that asks for a package its lock file does not hold
    source = _locked_project(tmp_path / "project")
    _write_project(source, f'project.dependencies = ["{VULNERABLE}"]')

    # When its dependencies are audited, or installed for the build
    result = _run_graph(monkeypatch, graph, source)

    # Then uv stops and says why
    assert result.returncode != 0
    assert "`uv.lock` needs to be updated" in result.stderr


@pytest.mark.parametrize(
    "place",
    ("project.dependencies", "project.optional-dependencies.extra", "dependency-groups.group"),
)
def test_should_find_a_vulnerable_package_that_only_windows_installs(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, place: str
) -> None:
    # Given a vulnerable package that is locked for Windows only
    requirement = f"{VULNERABLE} ; sys_platform == 'win32'"
    source = _locked_project(tmp_path / "project", f'{place} = ["{requirement}"]')

    # When the audit runs on another system
    result = _run_graph(monkeypatch, runtime.dependency_audit_container, source)

    # Then the package is asked about all the same
    assert result.returncode == 1
    assert ADVISORY in result.stdout


def test_should_ask_about_the_public_version_of_a_cpu_build(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # Given a CPU build from an index of its own, the way PyTorch publishes torch
    source = tmp_path / "project"
    _publish_wheel(source / "wheels", "idna", "3.6+cpu")
    _locked_project(
        source,
        'project.dependencies = ["idna"]',
        'tool.uv.sources.idna.index = "cpu"',
        'tool.uv.index = [{ name = "cpu", url = "wheels", format = "flat", explicit = true }]',
    )

    # When the audit runs
    result = _run_graph(monkeypatch, runtime.dependency_audit_container, source)

    # Then it finds what PyPI lists for 3.6, where 3.6+cpu is unknown
    assert result.returncode == 1
    assert ADVISORY in result.stdout


def test_should_fail_and_name_a_package_that_cannot_be_audited(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # Given a library in a folder of the repository, whose version is not in the lock file
    source = tmp_path / "project"
    _write_project(source / "helper", "tool.uv.package = true", name="helper")
    _locked_project(
        source, 'project.dependencies = ["helper"]', 'tool.uv.sources.helper.path = "helper"'
    )

    # When the audit runs
    result = _run_graph(monkeypatch, runtime.dependency_audit_container, source)

    # Then the package it had to skip fails the audit by name
    assert result.returncode == 1
    assert "helper: no version specified" in result.stderr


def _write_project(folder: Path, *settings: str, name: str = "demo") -> None:
    folder.mkdir(parents=True, exist_ok=True)
    identity = {"name": name, "version": "1.0.0", "requires-python": ">=3.13"}
    lines = (*(f'project.{key} = "{value}"' for key, value in identity.items()), *settings)
    (folder / "pyproject.toml").write_text("\n".join(lines))


def _locked_project(folder: Path, *settings: str) -> Path:
    _write_project(folder, *settings)
    subprocess.run(("uv", "lock"), cwd=folder, check=True, capture_output=True)
    return folder


def _publish_wheel(index: Path, name: str, version: str) -> None:
    index.mkdir(parents=True)
    metadata = f"{name}-{version}.dist-info/METADATA"
    with zipfile.ZipFile(index / f"{name}-{version}-py3-none-any.whl", "w") as wheel:
        wheel.writestr(metadata, f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")


def _run_graph(
    monkeypatch: pytest.MonkeyPatch,
    graph: Callable[[dagger.Directory], dagger.Container],
    source: Path,
) -> subprocess.CompletedProcess[str]:
    """Run a container's commands on this machine, up to the first that fails."""
    fake = FakeDag()
    monkeypatch.setattr(runtime, "dag", cast(dagger.Client, fake))
    graph(cast(dagger.Directory, object()))
    _make_work_folder, *commands = _commands(fake.events)
    work = source.parent / "work"
    work.mkdir()
    for command in commands:
        here = [part.replace("/work", str(work)) for part in command]
        result = subprocess.run(here, cwd=source, check=False, capture_output=True, text=True)
        if result.returncode:
            break
    return result
