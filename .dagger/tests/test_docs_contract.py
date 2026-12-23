"""Documented fleet, workflow, and hosted-skip inventories stay derived from the source."""

from __future__ import annotations

from pathlib import Path

from ci import fleet, fleet_policy
from ci.main import HOSTED_SKIPPED_TESTS

ROOT = Path(__file__).parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
CONSUMER_DOCS = ("README.md", "docs/ARCHITECTURE.md", "docs/dagger-modules.md")


def _text(path: str) -> str:
    return (ROOT / path).read_text()


def _workflow_names() -> tuple[str, ...]:
    return tuple(sorted(path.name for path in WORKFLOWS.glob("*.yml")))


def test_should_derive_the_documented_consumer_count_and_names() -> None:
    # Given the reviewed fleet and every document that lists its members
    consumers = tuple(item.name for item in fleet.repository_expectations(False))
    count = len(consumers)
    docs = {path: _text(path) for path in CONSUMER_DOCS}

    # When the docs are compared with the reviewed fleet
    # Then every consumer is named and each count is the derived one
    assert f"{count} consumer repos" in docs["README.md"]
    assert f"{count} consumer repos" in docs["docs/ARCHITECTURE.md"]
    assert f"All {count} `gainratio` consumer repositories" in docs["docs/dagger-modules.md"]
    assert all(consumer in text for text in docs.values() for consumer in consumers)
    assert fleet_policy.__doc__ is not None
    assert f"{count} Dagger consumer repositories" in fleet_policy.__doc__


def test_should_derive_the_documented_workflow_inventory() -> None:
    # Given the workflows that remain after the central cutover
    workflows = _workflow_names()
    architecture = _text("docs/ARCHITECTURE.md")

    # When the docs and tests are compared with the actual workflow files
    # Then every workflow, including the mirror maintenance lane, is named
    assert workflows == (
        "consumer-drift.yml",
        "dagger-security.yml",
        "dagger.yml",
        "image-mirror.yml",
        "module-canary.yml",
    )
    assert "Only five workflows exist:" in architecture
    assert all(f"`{workflow}`" in architecture for workflow in workflows)
    assert "Five thin workflows" in architecture
    assert "Five thin workflows" in _text("docs/GETTING_STARTED.md")
    assert "the five workflows" in _text("README.md")


def test_should_document_every_hosted_skipped_entry() -> None:
    # Given every exact node id the nested module gates deselect plus clean regeneration
    architecture = _text("docs/ARCHITECTURE.md")
    skipped = tuple(entry for entries in HOSTED_SKIPPED_TESTS.values() for entry in entries)

    # When the host-engine tier is documented
    # Then each deselect is named as run by the required hosted tier, not an accepted gap
    assert all(entry in architecture for entry in skipped)
    assert "test_should_regenerate_clean_clients_without_tracked_drift" in architecture
    assert "Dagger host engine" in architecture
    assert "ci.host_engine" in architecture
    assert "accepted gaps rather than silent skips" not in architecture
