"""The one oldest commit at which a repository may pin a shared module."""

from __future__ import annotations

from pathlib import Path

import pytest

from ci.fleet_policy import (
    REQUIRED_MINIMUM,
    DaggerConfig,
    PinAncestry,
    validate_minimum_pins,
)

ROOT = Path(__file__).parents[2]
#: The merge of gainratio/ci#109: from here on, the audit asks about every locked package.
FLOOR = "03e7c5cb184e3b91fafa1ee65b87e4e0da3df185"
NEWER = "9d491851" + "0" * 32
#: What most repositories pinned before that.
OLDER = "8420264d5560b0817579d9c5323ae3a69ce4558d"
FOUNDATION = "github.com/hseshadr/ci/modules/portfolio-foundation@"


def _config(identity: str) -> DaggerConfig:
    path = identity.partition("hseshadr/ci/")[2].rpartition("@")[0] + "/dagger.json"
    return DaggerConfig(identity=identity, path=path, name="shared", engine_version="v0.21.8")


def _codes(pin: str, *ancestry: PinAncestry) -> tuple[str, ...]:
    configs = (_config(FOUNDATION + pin),)
    return tuple(item.code for item in validate_minimum_pins(configs, ancestry))


def test_should_require_the_commit_with_the_full_audit() -> None:
    # Given the one minimum that every shared module has
    # Then it is that exact literal commit
    assert REQUIRED_MINIMUM == FLOOR


def test_should_name_the_minimum_in_the_docs() -> None:
    # Given the document that tells a maintainer which commit is the oldest allowed one
    docs = (ROOT / "docs/dagger-modules.md").read_text(encoding="utf-8")

    # Then it names the one that the check really uses
    assert f"| `{REQUIRED_MINIMUM}` |" in docs


def test_should_accept_pin_when_equal_to_floor() -> None:
    # Given a consumer pinned exactly at the floor, which is on main
    evidence = PinAncestry(floor=FLOOR, pin=FLOOR, floor_status="identical", main_status="ahead")

    # When the floor is evaluated, then no finding is reported
    assert _codes(FLOOR, evidence) == ()


def test_should_accept_pin_when_descended_from_floor() -> None:
    # Given a consumer pinned at a main commit newer than the floor
    evidence = PinAncestry(floor=FLOOR, pin=NEWER, floor_status="ahead", main_status="identical")

    # When the floor is evaluated, then no finding is reported
    assert _codes(NEWER, evidence) == ()


@pytest.mark.parametrize(
    "module", ["python-package", "portfolio-foundation", "cloudflare-pages", "one-added-later"]
)
def test_should_reject_any_shared_module_when_older_than_floor(module: str) -> None:
    # Given GitHub's real answer about a commit from before the full audit
    evidence = PinAncestry(floor=FLOOR, pin=OLDER, floor_status="behind", main_status="ahead")
    config = _config(f"github.com/hseshadr/ci/modules/{module}@{OLDER}")

    # When a repository pins any shared module there
    [finding] = validate_minimum_pins((config,), (evidence,))

    # Then that is a failing finding, because the pin is older and not because nobody looked
    assert (finding.code, finding.path) == ("pin-below-required-minimum", OLDER)
    assert "floor...pin=behind" in finding.message


@pytest.mark.parametrize(
    ("floor_status", "main_status"),
    [("ahead", "diverged"), ("diverged", "diverged"), ("unrelated", "unrelated")],
)
def test_should_reject_pin_when_off_main_or_unrelated(floor_status: str, main_status: str) -> None:
    # Given a pin on an unmerged branch, a diverged branch, or unrelated history
    pin = "e" * 40
    evidence = PinAncestry(floor=FLOOR, pin=pin, floor_status=floor_status, main_status=main_status)

    # Then it cannot satisfy the floor
    assert _codes(pin, evidence) == ("pin-below-required-minimum",)


def test_should_fail_closed_when_ancestry_evidence_is_absent() -> None:
    # Given a floored module pin whose ancestry was never read
    # Then the missing evidence is itself the finding
    assert _codes("e" * 40) == ("pin-below-required-minimum",)


def test_should_ignore_config_when_consumer_owned() -> None:
    # Given the consumer's own root config shares the module directory name
    config = DaggerConfig(
        identity="github.com/hseshadr/example/modules/portfolio-foundation@" + "e" * 40,
        path="modules/portfolio-foundation/dagger.json",
        name="example",
        engine_version="v0.21.8",
    )

    # Then only hseshadr/ci modules are floored
    assert validate_minimum_pins((config,), ()) == ()
