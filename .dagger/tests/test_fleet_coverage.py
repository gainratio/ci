from __future__ import annotations

import base64
import json
from dataclasses import dataclass

import pytest
from test_github_fleet import FakeTransport as ExactMainTransport
from test_github_fleet import _responses as exact_main_responses

import ci.fleet
from ci.fleet import (
    expectation,
    expectation_for,
    repository_expectations,
    scan_fleet,
    scan_fleet_with,
    scan_repository,
)
from ci.fleet_coverage import (
    UNCOVERED_CODE,
    coverage_results,
    discover_consumers,
    owners_coverage_results,
    uncovered_consumers,
)
from ci.github_fleet import FleetAccessError, HttpResponse

OWNER = "hseshadr"
CI_SOURCE = "github.com/hseshadr/ci/modules/portfolio-foundation@" + "a" * 40
OTHER_SOURCE = "github.com/dagger/dagger/modules/wolfi@" + "b" * 40
LISTING = "users/hseshadr/repos?type=owner&per_page=100&page={page}"
ORG_LISTING = "orgs/gainratio/repos?type=all&per_page=100&page={page}"

# The live 2026-09-25 scan's exact set of hseshadr repos whose default-branch
# dagger.json references github.com/hseshadr/ci. A new consumer must be added here
# and to repository_expectations in the same change.
KNOWN_CONSUMERS = (
    "agentic-context-service",
    "agentic-saga",
    "agentic-tab-context",
    "almamesh",
    "aml-filter",
    "assay",
    "edge-proc",
    "edge-reco",
    "edgeproc-core",
    "privacy-core",
)


@dataclass(frozen=True)
class FakeTransport:
    """Return exact fixture responses; every unknown path is a 404."""

    responses: dict[str, HttpResponse]

    def get(self, path: str) -> HttpResponse:
        return self.responses.get(path, HttpResponse(status=404, body="{}"))


def _json(value: object, status: int = 200) -> HttpResponse:
    return HttpResponse(status=status, body=json.dumps(value))


def _repo(name: str, *, archived: bool = False, private: bool = False) -> dict[str, object]:
    return {"name": name, "archived": archived, "default_branch": "main", "private": private}


def _config(name: str, *sources: str) -> HttpResponse:
    dependencies = [{"name": f"dep{index}", "source": item} for index, item in enumerate(sources)]
    sdk = {"source": "python"}
    config = {"name": name, "engineVersion": "v0.21.8", "sdk": sdk, "dependencies": dependencies}
    text = json.dumps(config)
    encoded = base64.b64encode(text.encode()).decode()
    return _json({"type": "file", "path": "dagger.json", "encoding": "base64", "content": encoded})


def _config_path(name: str) -> str:
    return f"repos/hseshadr/{name}/contents/dagger.json?ref=main"


def _fleet_responses() -> dict[str, HttpResponse]:
    first_page = [_repo(f"filler-{index}") for index in range(98)]
    first_page += [_repo("consumer"), _repo("unrelated")]
    second_page = [
        _repo("no-dagger"),
        _repo("retired", archived=True),
        _repo("private-consumer", private=True),
        _repo("covered"),
    ]
    return {
        LISTING.format(page=1): _json(first_page),
        LISTING.format(page=2): _json(second_page),
        _config_path("consumer"): _config("consumer", CI_SOURCE),
        _config_path("unrelated"): _config("unrelated", OTHER_SOURCE),
        _config_path("retired"): _config("retired", CI_SOURCE),
        _config_path("private-consumer"): _config("private-consumer", CI_SOURCE),
        _config_path("covered"): _config("covered", OTHER_SOURCE, CI_SOURCE),
    }


def test_should_discover_every_active_ci_consumer_across_listing_pages() -> None:
    # Given a two-page owner listing with consumers, non-consumers and an archived consumer
    transport = FakeTransport(_fleet_responses())

    # When consumers are discovered from default-branch dagger.json evidence
    discovered = discover_consumers(transport, OWNER)

    # Then only active repositories that pin hseshadr/ci modules are returned
    assert discovered == ("consumer", "covered")


def test_should_report_consumer_missing_from_fleet_expectations() -> None:
    # Given a discovered consumer that the reviewed fleet contract does not name
    transport = FakeTransport(_fleet_responses())
    reviewed = ("assay", "covered")

    # When coverage is evaluated against discovery
    results = coverage_results(transport, OWNER, reviewed)

    # Then only the uncovered consumer fails the scan, with an actionable finding
    assert [(item.name, [f.code for f in item.findings]) for item in results] == [
        ("consumer", [UNCOVERED_CODE])
    ]
    assert results[0].findings[0].path == "dagger.json"
    assert "repository_expectations" in results[0].findings[0].message


def test_should_fail_closed_when_owner_listing_is_unreadable() -> None:
    # Given a listing endpoint that refuses the read
    transport = FakeTransport({LISTING.format(page=1): _json({}, status=403)})

    # When discovery runs
    # Then the scan cannot claim complete coverage
    with pytest.raises(FleetAccessError, match="403"):
        discover_consumers(transport, OWNER)


def test_should_fail_closed_when_consumer_config_is_unreadable() -> None:
    # Given a repository whose dagger.json read fails with something other than 404
    responses = {
        LISTING.format(page=1): _json([_repo("flaky")]),
        _config_path("flaky"): _json({}, status=500),
    }

    # When discovery runs
    # Then the unreadable config is an error, never a silent non-consumer
    with pytest.raises(FleetAccessError, match="500"):
        discover_consumers(FakeTransport(responses), OWNER)


def test_should_cover_every_known_ci_consumer_in_reviewed_expectations() -> None:
    # Given the live-discovered consumer set (stubbed; the hosted scan rediscovers it)
    names = tuple(item.name for item in repository_expectations(True))

    # When coverage is computed against the reviewed fleet contract
    missing = uncovered_consumers(KNOWN_CONSUMERS, names)

    # Then no consumer escapes the fleet scan
    assert missing == ()


@pytest.mark.parametrize("name", ["agentic-saga", "agentic-tab-context"])
def test_should_hold_agentic_consumers_to_the_sole_dagger_contract(name: str) -> None:
    # Given an agentic consumer that already declares shared foundation
    # When its reviewed expectation is selected
    item = expectation_for(name)

    # Then it gets the full consumer contract with no rollout exception
    assert item.required_contexts == ("Dagger",)
    assert item.conversation_resolution is True
    assert item.linear_history is False
    assert item.shared_foundation_required is True
    assert item.grandfathered_until is None


def test_should_hold_agentic_context_service_to_its_reviewed_checks() -> None:
    # Given the consumer that protects Security evidence and Showcase UI as well as Dagger
    item = expectation_for("agentic-context-service")

    # Then it keeps the full consumer contract and its reviewed exact contexts
    assert item.required_contexts == ("Dagger", "Security evidence", "Showcase UI")
    assert item.conversation_resolution is True
    assert item.linear_history is False
    assert item.shared_foundation_required is True
    assert item.grandfathered_until is None


def test_should_report_unreadable_repository_as_finding_and_keep_scanning() -> None:
    # Given a consumer whose protection endpoint 404s (for example, unprotected main)
    transport = FakeTransport({})

    # When that one repository is scanned
    result = scan_repository(transport, expectation_for("agentic-context-service"))

    # Then the failure is a named finding, so later repositories are still evaluated
    assert result.name == "agentic-context-service"
    assert [item.code for item in result.findings] == ["evidence-unreadable"]
    assert "404" in result.findings[0].message


def test_should_report_absent_main_branch_protection_as_actionable_finding() -> None:
    # Given GitHub explicitly reports that the repository's main branch is not protected
    responses = exact_main_responses()
    path = "repos/gainratio/example/branches/main/protection"
    responses[path] = _json({"message": "Branch not protected"}, status=404)

    # When that repository is scanned
    result = scan_repository(ExactMainTransport(responses), expectation("example"))

    # Then the finding names the repository, branch, and missing control without blaming the token
    assert [item.code for item in result.findings] == ["evidence-unreadable"]
    assert result.findings[0].message == (
        "GitHub branch protection is absent for gainratio/example branch main; "
        "protect main before running the authoritative fleet scan"
    )


def test_should_fail_hosted_scan_for_uncovered_consumer_before_reviewed_repositories() -> None:
    # Given a live listing where one consumer is unknown to the reviewed contract
    responses = {
        LISTING.format(page=1): _json([_repo("newcomer"), _repo("assay")]),
        _config_path("newcomer"): _config("newcomer", CI_SOURCE),
        _config_path("assay"): _config("assay", CI_SOURCE),
        ORG_LISTING.format(page=1): _json([]),
    }

    # When the whole fleet scan runs (reviewed repositories are unreadable here)
    results = scan_fleet_with(FakeTransport(responses), include_central=False)

    # Then the uncovered consumer is reported and every reviewed repository still runs
    assert results[0].name == "newcomer"
    assert [item.code for item in results[0].findings] == [UNCOVERED_CODE]
    reviewed = tuple(item.name for item in repository_expectations(False))
    assert tuple(item.name for item in results[1:]) == reviewed
    assert all(item.findings for item in results)


def test_should_evaluate_readable_repository_against_its_contract() -> None:
    # Given complete exact-main evidence for one reviewed repository
    transport = ExactMainTransport(exact_main_responses())

    # When that repository is scanned
    result = scan_repository(transport, expectation("example"))

    # Then its identity is the exact main SHA and no evidence error is reported
    assert (result.name, result.sha) == ("example", "a" * 40)
    assert "evidence-unreadable" not in {item.code for item in result.findings}


def test_should_reject_unknown_fleet_repository_name() -> None:
    # Given a name the reviewed contract does not contain
    # When its expectation is requested
    # Then the caller is told instead of receiving a default contract
    with pytest.raises(ValueError, match="unknown fleet repository: nope"):
        expectation_for("nope")


def test_should_scan_hosted_fleet_through_authenticated_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Given a hosted run that supplies only a token
    seen: list[object] = []

    def fake_scan(transport: object, include_central: bool) -> tuple[()]:
        seen.append((type(transport).__name__, include_central))
        return ()

    monkeypatch.setattr(ci.fleet, "scan_fleet_with", fake_scan)

    # When the fleet is scanned
    scan_fleet("token", include_central=True)

    # Then the real GitHub transport performs discovery and every repository read
    assert seen == [("GitHubHttpTransport", True)]


def _org_config_path(name: str) -> str:
    return f"repos/gainratio/{name}/contents/dagger.json?ref=main"


@pytest.mark.parametrize(
    "source",
    [
        "github.com/gainratio/ci/modules/portfolio-foundation@" + "a" * 40,
        "github.com/gainratio/ci@" + "a" * 40,
        CI_SOURCE,
    ],
)
def test_should_discover_gainratio_org_consumer_pinning_either_central_owner(source: str) -> None:
    # Given a repository already moved to the gainratio org, pinning central ci under either owner
    responses = {
        ORG_LISTING.format(page=1): _json([_repo("moved")]),
        _org_config_path("moved"): _config("moved", source),
    }

    # When the org is scanned through the org listing endpoint
    discovered = discover_consumers(FakeTransport(responses), "gainratio")

    # Then the moved consumer is still discovered
    assert discovered == ("moved",)


@pytest.mark.parametrize("owner", ["attacker", "gainratio-evil", "hseshadrx"])
def test_should_not_count_a_third_owner_ci_pin_as_central(owner: str) -> None:
    # Given a repository pinning a lookalike owner's ci module
    source = f"github.com/{owner}/ci/modules/portfolio-foundation@" + "a" * 40
    responses = {
        LISTING.format(page=1): _json([_repo("lookalike")]),
        _config_path("lookalike"): _config("lookalike", source),
    }

    # Then it is not a central consumer
    assert discover_consumers(FakeTransport(responses), OWNER) == ()


@pytest.mark.parametrize("owner", ["attacker", "gainratio-evil", "hseshadrx", "Gainratio"])
def test_should_refuse_to_scan_an_owner_outside_the_allow_list(owner: str) -> None:
    # Given an owner that is not one of the two reviewed owners
    # Then discovery refuses instead of guessing a listing endpoint
    with pytest.raises(ValueError, match="not an allowed fleet owner"):
        discover_consumers(FakeTransport({}), owner)


def test_should_scan_both_owners_and_accept_an_empty_org() -> None:
    # Given hseshadr has an uncovered consumer and the gainratio org has no repositories yet
    responses = {
        LISTING.format(page=1): _json([_repo("newcomer")]),
        _config_path("newcomer"): _config("newcomer", CI_SOURCE),
        ORG_LISTING.format(page=1): _json([]),
    }

    # When coverage runs across both owners
    results = owners_coverage_results(FakeTransport(responses), ("hseshadr", "gainratio"), ())

    # Then the empty org adds nothing and the uncovered consumer is still reported
    assert [(item.name, [f.code for f in item.findings]) for item in results] == [
        ("newcomer", [UNCOVERED_CODE])
    ]


def test_should_report_uncovered_consumer_found_only_in_the_org() -> None:
    # Given a moved repository the reviewed contract does not name
    responses = {
        LISTING.format(page=1): _json([]),
        ORG_LISTING.format(page=1): _json([_repo("moved")]),
        _org_config_path("moved"): _config("moved", CI_SOURCE),
    }

    # When coverage runs across both owners
    results = owners_coverage_results(FakeTransport(responses), ("hseshadr", "gainratio"), ())

    # Then it is reported, so a transfer cannot hide a consumer from the fleet scan
    assert [item.name for item in results] == ["moved"]


def test_should_fail_closed_without_crashing_when_org_listing_is_missing() -> None:
    # Given the hseshadr listing is readable but the gainratio org listing 404s
    responses = {LISTING.format(page=1): _json([])}

    # When coverage runs across both owners
    results = owners_coverage_results(FakeTransport(responses), ("hseshadr", "gainratio"), ())

    # Then the scan reports an unreadable-evidence finding for the org instead of raising
    assert [(item.name, [f.code for f in item.findings]) for item in results] == [
        ("gainratio", ["evidence-unreadable"])
    ]
    assert "404" in results[0].findings[0].message


def test_should_fail_hosted_scan_for_consumer_that_moved_to_the_org() -> None:
    # Given an unreviewed consumer that exists only in the gainratio org
    responses = {
        LISTING.format(page=1): _json([]),
        ORG_LISTING.format(page=1): _json([_repo("moved")]),
        _org_config_path("moved"): _config("moved", CI_SOURCE),
    }

    # When the whole fleet scan runs
    results = scan_fleet_with(FakeTransport(responses), include_central=False)

    # Then the hosted scan reports it before the reviewed repositories
    assert (results[0].name, [item.code for item in results[0].findings]) == (
        "moved",
        [UNCOVERED_CODE],
    )
