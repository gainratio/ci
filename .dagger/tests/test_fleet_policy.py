from __future__ import annotations

from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest

from ci.fleet_policy import (
    HOST_ENGINE_CONTEXT,
    HOST_ENGINE_RUNNER_COMMAND,
    REQUIRED_MINIMUM,
    CheckApp,
    CheckRun,
    DaggerConfig,
    DaggerDependency,
    DeploymentEnvironment,
    JobScope,
    PendingCheck,
    PendingWorkflowRun,
    PinAncestry,
    PolicyFinding,
    PreviousMain,
    Protection,
    RepositoryExpectation,
    RepositorySnapshot,
    RequiredCheck,
    SourceFile,
    parse_typescript,
    parse_workflow,
    validate_job,
    validate_repository,
    validate_workflow,
)
from ci.github_fleet import CheckRunsPayload, HttpResponse, build_check_runs, parse_model

FIXTURES = Path(__file__).parent / "fixtures"
SHA = "a" * 40
EARLIER = datetime(2026, 9, 7, 12, tzinfo=UTC)
LATER = datetime(2026, 9, 14, 12, tzinfo=UTC)
ACTION = "1" * 40
DAGGER = "27b130bf0f79a7f6fbbbe0fbca6760dc9bb40a77"
UPLOAD = "3" * 40
DOWNLOAD = "4" * 40
PYPI = "5" * 40
HEAD_SHA = "${{ github.event.workflow_run.head_sha }}"
CURRENT_PINS = tuple(
    PinAncestry(
        floor=REQUIRED_MINIMUM["portfolio-foundation"],
        pin=pin,
        floor_status="ahead",
        main_status="ahead",
    )
    for pin in ("b" * 40, SHA)
)

MODULE = """
@object_type
class Example:
    source: dagger.Directory = field()

    @classmethod
    def create(cls, workspace: dagger.Workspace) -> Self:
        instance = cls.__new__(cls)
        instance.source = workspace.directory("/", exclude=[".git", ".env"])
        return instance

    @function
    def publish_npm(
        self, oidc_url: dagger.Secret, oidc_token: dagger.Secret
    ) -> str:
        return "ready"
"""

INGRESS = f"""
name: Dagger
on: [push, pull_request]
permissions:
  contents: read
jobs:
  dagger:
    name: Dagger
    runs-on: ubuntu-latest
    timeout-minutes: 30
    concurrency:
      group: example
      cancel-in-progress: false
    steps:
      - uses: actions/checkout@{ACTION}
        with:
          persist-credentials: false
      - uses: dagger/dagger-for-github@{DAGGER}
        with:
          version: "0.21.8"
          verb: call
          args: ci --commit-sha=${{{{ github.sha }}}}
"""

CANDIDATE = f"""
name: Dagger release candidate
on:
  workflow_dispatch:
permissions:
  contents: read
jobs:
  candidate:
    name: Dagger release candidate
    if: github.ref == 'refs/heads/main'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{ACTION}
        with:
          persist-credentials: false
      - uses: dagger/dagger-for-github@{DAGGER}
        with:
          version: "0.21.8"
          verb: call
          args: release-candidate --commit-sha=${{{{ github.sha }}}} export --path=release
      - uses: actions/upload-artifact@{UPLOAD}
        with:
          name: example-${{{{ github.sha }}}}
          path: release/
          if-no-files-found: error
          retention-days: 1
"""

# Every publisher must open with the central lineage proof (#49). These bridges used to
# pass without it; the policy now reports that as `publisher-lineage`.
LINEAGE_ARGS = (
    '--github-token=env:GH_TOKEN --repository="$GITHUB_REPOSITORY" --run-id="$RUN_ID" '
    '--head-sha="$HEAD_SHA" --publish-run-id="$GITHUB_RUN_ID"'
)


def _lineage_step(function: str) -> str:
    return f"""      - uses: dagger/dagger-for-github@{DAGGER}
        env:
          GH_TOKEN: ${{{{ github.token }}}}
          RUN_ID: ${{{{ github.event.workflow_run.id }}}}
          HEAD_SHA: {HEAD_SHA}
        with:
          version: "0.21.8"
          verb: call
          module: github.com/hseshadr/ci/modules/portfolio-foundation@{"e" * 40}
          args: {function}
"""


PYPI_LINEAGE = _lineage_step(f"release-lineage {LINEAGE_ARGS}")
NPM_LINEAGE = _lineage_step(f"release-provenance {LINEAGE_ARGS} export --path=github-context.json")
PYPI_BRIDGE = f"""
name: Publish trusted artifacts
on:
  workflow_run:
    workflows: [Dagger release candidate]
    types: [completed]
permissions: {{}}
jobs:
  publish-python:
    if: >-
      github.event.workflow_run.conclusion == 'success' &&
      github.event.workflow_run.event == 'workflow_dispatch' &&
      github.event.workflow_run.head_branch == github.event.repository.default_branch
    runs-on: ubuntu-latest
    permissions:
      actions: read
      contents: read
      id-token: write
    steps:
{PYPI_LINEAGE}      - uses: actions/download-artifact@{DOWNLOAD}
        with:
          name: example-${{{{ github.event.workflow_run.head_sha }}}}
          path: release
          github-token: ${{{{ github.token }}}}
          run-id: ${{{{ github.event.workflow_run.id }}}}
      - uses: pypa/gh-action-pypi-publish@{PYPI}
        with:
          packages-dir: release/dist
          attestations: true
"""

# Event values reach dagger-for-github's bash only as quoted env vars (#49). This fixture
# used to paste `--expected-sha=${{ github.event.workflow_run.head_sha }}` into args and
# call it compliant; the policy now reports that as `dagger-args-expression`.
NPM_ARGS = (
    'publish-npm --candidate=candidate --expected-sha="$HEAD_SHA" '
    "--oidc-url=env:ACTIONS_ID_TOKEN_REQUEST_URL "
    "--oidc-token=env:ACTIONS_ID_TOKEN_REQUEST_TOKEN"
)
NPM_BRIDGE = f"""
name: Publish trusted artifacts
on: workflow_run
permissions: {{}}
jobs:
  publish-npm:
    runs-on: ubuntu-latest
    permissions:
      actions: read
      contents: read
      id-token: write
    steps:
{NPM_LINEAGE}      - uses: actions/download-artifact@{DOWNLOAD}
        with:
          name: example-{HEAD_SHA}
          path: release
          github-token: ${{{{ github.token }}}}
          run-id: ${{{{ github.event.workflow_run.id }}}}
      - uses: dagger/dagger-for-github@{DAGGER}
        env:
          HEAD_SHA: {HEAD_SHA}
        with:
          version: "0.21.8"
          verb: call
          module: github.com/hseshadr/example@{HEAD_SHA}
          args: {NPM_ARGS}
"""


def _snapshot(
    *workflows: str,
    module: str = MODULE,
    module_path: str = ".dagger/src/example/main.py",
) -> RepositorySnapshot:
    protection = Protection(
        strict=True,
        enforce_admins=True,
        approvals=0,
        conversation_resolution=True,
        linear_history=True,
        allow_force_pushes=False,
        allow_deletions=False,
        checks=(RequiredCheck(context="Dagger", app_id=15368),),
    )
    check = CheckRun("Dagger", 15368, SHA, "success", EARLIER)
    sources = tuple(
        SourceFile(path=f".github/workflows/{index}.yml", text=text)
        for index, text in enumerate(workflows)
    )
    return RepositorySnapshot(
        name="example",
        sha=SHA,
        workflows=sources,
        modules=(SourceFile(path=module_path, text=module),),
        protection=protection,
        check_runs=(check,),
        check_apps=(CheckApp(slug="github-actions", app_id=15368),),
        codeql_default_state="not-configured",
        legacy_references=(),
        pin_ancestry=CURRENT_PINS,
    )


def _findings(snapshot: RepositorySnapshot) -> tuple[PolicyFinding, ...]:
    expectation = RepositoryExpectation(
        name="example",
        required_contexts=("Dagger",),
        linear_history=True,
        conversation_resolution=True,
    )
    return tuple(validate_repository(snapshot, expectation))


def _codes(snapshot: RepositorySnapshot) -> tuple[str, ...]:
    return tuple(finding.code for finding in _findings(snapshot))


def _shared_configs(source: str, *, engine: str = "v0.21.8") -> tuple[DaggerConfig, ...]:
    pin = source.rpartition("@")[2] if "@" in source else None
    root = DaggerConfig(
        identity=f"github.com/hseshadr/example@{SHA}",
        path="dagger.json",
        name="example",
        engine_version=engine,
        dependencies=(DaggerDependency(name="foundation", source=source, pin=pin),),
    )
    shared = DaggerConfig(
        identity=source,
        path="modules/portfolio-foundation/dagger.json",
        name="portfolio-foundation",
        engine_version="v0.21.8",
    )
    return (root, shared)


def _provider_configs() -> tuple[DaggerConfig, ...]:
    revision = "b" * 40
    foundation = f"github.com/hseshadr/ci/modules/portfolio-foundation@{revision}"
    provider = f"github.com/hseshadr/ci/modules/cloudflare-pages@{revision}"
    root, shared = _shared_configs(foundation)
    root = replace(
        root,
        dependencies=(
            *root.dependencies,
            DaggerDependency(name="cloudflare-pages", source=provider, pin=revision),
        ),
    )
    provider_config = DaggerConfig(
        identity=provider,
        path="modules/cloudflare-pages/dagger.json",
        name="cloudflare-pages",
        engine_version="v0.21.8",
        dependencies=(DaggerDependency(name="foundation", source="../portfolio-foundation"),),
    )
    return root, shared, provider_config


def _central_root(*dependencies: DaggerDependency) -> DaggerConfig:
    return DaggerConfig(
        identity=f"github.com/hseshadr/ci@{SHA}",
        path="dagger.json",
        name="ci",
        engine_version="v0.21.8",
        dependencies=dependencies,
    )


def _central_foundation(revision: str = SHA) -> DaggerConfig:
    return DaggerConfig(
        identity=f"github.com/hseshadr/ci/modules/portfolio-foundation@{revision}",
        path="modules/portfolio-foundation/dagger.json",
        name="portfolio-foundation",
        engine_version="v0.21.8",
    )


def _central_provider(source: str = "../portfolio-foundation") -> DaggerConfig:
    return DaggerConfig(
        identity=f"github.com/hseshadr/ci/modules/cloudflare-pages@{SHA}",
        path="modules/cloudflare-pages/dagger.json",
        name="cloudflare-pages",
        engine_version="v0.21.8",
        dependencies=(DaggerDependency(name="foundation", source=source),),
    )


def _central_python_package(source: str = "../portfolio-foundation") -> DaggerConfig:
    return DaggerConfig(
        identity=f"github.com/hseshadr/ci/modules/python-package@{SHA}",
        path="modules/python-package/dagger.json",
        name="python-package",
        engine_version="v0.21.8",
        dependencies=(DaggerDependency(name="foundation", source=source),),
    )


def _shared_codes(snapshot: RepositorySnapshot, expiry: date | None = None) -> tuple[str, ...]:
    expectation = RepositoryExpectation(
        name="example",
        required_contexts=("Dagger",),
        linear_history=True,
        conversation_resolution=True,
        shared_foundation_required=True,
        grandfathered_until=expiry,
    )
    return tuple(finding.code for finding in validate_repository(snapshot, expectation))


def _production_environment(*, branches: tuple[str, ...] = ("main",)) -> DeploymentEnvironment:
    return DeploymentEnvironment(
        name="production",
        protected_branches=False,
        custom_branch_policies=True,
        branch_names=branches,
        secret_names=("CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_API_TOKEN"),
    )


def test_should_accept_pinned_dagger_ingress_and_exact_release_transports() -> None:
    # Given a repository whose only non-Dagger steps are the two reviewed transports
    snapshot = _snapshot(INGRESS, CANDIDATE, PYPI_BRIDGE, NPM_BRIDGE)

    # When the complete repository contract is evaluated
    codes = _codes(snapshot)

    # Then no policy violation is reported
    assert codes == ()


def test_should_reject_shell_setup_and_mutable_actions_in_ordinary_ingress() -> None:
    # Given three independent ways to execute outside the reviewed Dagger boundary
    workflow = INGRESS.replace(
        f"      - uses: dagger/dagger-for-github@{DAGGER}",
        "      - uses: actions/setup-python@v6\n      - run: pytest\n"
        f"      - uses: dagger/dagger-for-github@{DAGGER}",
    )

    # When the ingress is evaluated
    codes = _codes(_snapshot(workflow))

    # Then each executable escape is rejected
    assert {"mutable-action", "shell-step", "non-dagger-ingress"} <= set(codes)


def test_should_reject_candidate_upload_when_identity_or_order_is_not_exact() -> None:
    # Given an upload before Dagger whose artifact name is not bound to the candidate SHA
    upload = f"""      - uses: actions/upload-artifact@{UPLOAD}
        with:
          name: floating
          path: dist/
"""
    workflow = CANDIDATE.replace(upload, "").replace(
        f"      - uses: dagger/dagger-for-github@{DAGGER}",
        upload + f"      - uses: dagger/dagger-for-github@{DAGGER}",
    )

    # When the candidate transport is evaluated
    codes = _codes(_snapshot(workflow))

    # Then it cannot persist unproven bytes
    assert {"candidate-order", "artifact-identity"} <= set(codes)


def test_should_reject_privileged_bridge_with_source_shell_or_weak_attestation() -> None:
    # Given a PyPI bridge that checks out source, runs a verifier, and disables attestations
    bad = PYPI_BRIDGE.replace(
        f"      - uses: actions/download-artifact@{DOWNLOAD}",
        f"      - uses: actions/checkout@{ACTION}\n      - run: python verify.py\n"
        f"      - uses: actions/download-artifact@{DOWNLOAD}",
    ).replace("attestations: true", "attestations: false")

    # When the privileged bridge is evaluated
    codes = _codes(_snapshot(bad))

    # Then source, shell, and provenance weakening all fail closed
    assert {"privileged-source", "shell-step", "pypi-attestation"} <= set(codes)


def test_should_reject_npm_bridge_without_exact_module_or_typed_oidc() -> None:
    # Given a mutable remote module and untyped OIDC arguments
    bridge = NPM_BRIDGE.replace(
        "github.com/hseshadr/example@${{ github.event.workflow_run.head_sha }}",
        "github.com/hseshadr/example@main",
    ).replace("oidc_url: dagger.Secret", "oidc_url: str")

    # When the npm publisher is evaluated
    codes = _codes(
        _snapshot(bridge, module=MODULE.replace("oidc_url: dagger.Secret", "oidc_url: str"))
    )

    # Then both exact source and secret typing are required
    assert {"remote-module-identity", "untyped-secret"} <= set(codes)


def test_should_allow_decrypted_credentials_inside_internal_adapters() -> None:
    # Given an internal HTTP adapter that receives a credential after Dagger decrypts it
    internal = (
        MODULE
        + """
class InternalTransport:
    def __init__(self, token: str) -> None:
        self.token = token
"""
    )

    # When module credential boundaries are evaluated
    codes = _codes(_snapshot(INGRESS, module=internal))

    # Then only Dagger-exposed @function arguments require dagger.Secret
    assert "untyped-secret" not in codes


def test_should_reject_missing_or_wrong_branch_protection_integration() -> None:
    # Given a required Dagger context attached to the wrong app and a stale check run
    original = _snapshot(INGRESS)
    snapshot = replace(
        original,
        protection=replace(
            original.protection,
            checks=(RequiredCheck(context="Dagger", app_id=7),),
        ),
        check_runs=(replace(original.check_runs[0], head_sha="b" * 40),),
    )

    # When authoritative protection and exact-main integration are evaluated
    codes = _codes(snapshot)

    # Then projections and stale checks cannot look healthy
    assert {"required-check-app", "main-integration"} <= set(codes)


def _protection_codes(protection: Protection) -> tuple[str, ...]:
    original = _snapshot(INGRESS)
    return _codes(replace(original, protection=protection))


def test_should_reject_branch_protection_that_lets_admins_bypass() -> None:
    # Given protection that no longer enforces the rules for administrators
    protection = replace(_snapshot(INGRESS).protection, enforce_admins=False)

    # When / Then the reviewed solo-maintainer contract fails
    assert _protection_codes(protection) == ("protection-flags",)


def test_should_reject_branch_protection_that_requires_approvals() -> None:
    # Given protection that requires a pull request approval
    protection = replace(_snapshot(INGRESS).protection, approvals=1)

    # When / Then the unreviewed solo-maintainer contract fails
    assert _protection_codes(protection) == ("protection-flags",)


def test_should_reject_branch_protection_that_skips_conversation_resolution() -> None:
    # Given protection that disables conversation resolution
    protection = replace(_snapshot(INGRESS).protection, conversation_resolution=False)

    # When / Then the contract's conversation-resolution requirement fails
    assert _protection_codes(protection) == ("protection-flags",)


def test_should_reject_branch_protection_that_skips_linear_history() -> None:
    # Given protection that permits merge commits
    protection = replace(_snapshot(INGRESS).protection, linear_history=False)

    # When / Then the contract's linear-history requirement fails
    assert _protection_codes(protection) == ("protection-flags",)


def test_should_reject_branch_protection_that_allows_force_pushes() -> None:
    # Given protection that permits force pushes
    protection = replace(_snapshot(INGRESS).protection, allow_force_pushes=True)

    # When / Then the reviewed history contract fails
    assert _protection_codes(protection) == ("protection-flags",)


def test_should_reject_branch_protection_that_allows_deletions() -> None:
    # Given protection that permits branch deletion
    protection = replace(_snapshot(INGRESS).protection, allow_deletions=True)

    # When / Then the reviewed branch-integrity contract fails
    assert _protection_codes(protection) == ("protection-flags",)


PARENT = "c" * 40
GREEN = CheckRun("Dagger", 15368, SHA, "success", EARLIER)
RED = replace(GREEN, conclusion="failure")
CANCELLED = replace(GREEN, conclusion="cancelled")
RUNNING = PendingCheck(name="Dagger", app_id=15368, head_sha=SHA)
PENDING_WORKFLOW_RUN = PendingWorkflowRun(head_sha=SHA)
PARENT_GREEN = replace(GREEN, head_sha=PARENT)
PARENT_RED = replace(RED, head_sha=PARENT)


def _integration(
    runs: tuple[CheckRun, ...],
    pending: tuple[PendingCheck, ...],
    previous: tuple[CheckRun, ...] = (),
    pending_workflow: tuple[PendingWorkflowRun, ...] = (),
) -> tuple[str, ...]:
    snapshot = replace(
        _snapshot(INGRESS),
        check_runs=runs,
        pending_check_runs=pending,
        pending_workflow_runs=pending_workflow,
        previous_mains=(PreviousMain(PARENT, previous),) if previous else (),
    )
    return tuple(code for code in _codes(snapshot) if code == "main-integration")


def _september_main(repository: str) -> RepositorySnapshot:
    """Return the main commit whose weekly run failed on 14 September 2026, as GitHub told it."""
    path = FIXTURES / f"{repository}-main-2026-09-14.check-runs.json"
    response = HttpResponse(status=200, body=path.read_text(encoding="utf-8"))
    runs = build_check_runs(parse_model(response, path.name, CheckRunsPayload))
    return replace(_snapshot(INGRESS), sha=runs[0].head_sha, check_runs=runs)


@pytest.mark.parametrize("repository", ["edge-reco", "privacy-core"])
def test_should_report_failed_weekly_run_when_earlier_runs_of_that_commit_were_green(
    repository: str,
) -> None:
    # Given GitHub's real answer: Dagger passed on this commit in August, then a weekly run failed
    snapshot = _september_main(repository)

    # When exact-main integration is evaluated
    codes = _codes(snapshot)

    # Then the earlier successes do not hide the newer failure
    assert codes == ("main-integration",)


def _newer(run: CheckRun) -> CheckRun:
    return replace(run, completed_at=LATER)


@pytest.mark.parametrize("order", [1, -1])
def test_should_judge_the_newest_finished_run_in_whatever_order_github_lists_them(
    order: int,
) -> None:
    # Given one commit whose check ran twice, with two different results
    went_red = (GREEN, _newer(RED))[::order]
    went_green = (RED, _newer(GREEN))[::order]

    # When / Then the run that finished last decides, for better and for worse
    assert _integration(went_red, ()) == ("main-integration",)
    assert _integration(went_green, ()) == ()


@pytest.mark.parametrize("order", [1, -1])
def test_should_report_failure_when_two_runs_finished_in_the_same_second(order: int) -> None:
    # Given GitHub's clock cannot tell which of two runs finished last
    runs = (GREEN, RED)[::order]

    # When / Then the failure counts
    assert _integration(runs, ()) == ("main-integration",)


def test_should_wait_when_a_newer_run_of_the_same_check_replaced_a_cancelled_one() -> None:
    # Given a run on exact main was cancelled because the same check was started again
    cancelled = _newer(CANCELLED)

    # When / Then the cancelled run says nothing: the last real result still counts
    assert _integration((GREEN, cancelled), (RUNNING,)) == ()
    assert _integration((RED, cancelled), (RUNNING,), (PARENT_GREEN,)) == ("main-integration",)
    # And without one, the green older commit does
    assert _integration((cancelled,), (RUNNING,), (PARENT_GREEN,)) == ()


def test_should_not_look_past_a_failure_because_another_check_was_cancelled_there() -> None:
    # Given a running main, a parent where Dagger failed before a push cancelled the rest, and
    # a green commit before that
    cancelled = replace(PARENT_RED, name="UI", conclusion="cancelled")
    older = replace(PARENT_GREEN, head_sha="d" * 40)
    snapshot = replace(
        _snapshot(INGRESS),
        check_runs=(),
        pending_check_runs=(RUNNING,),
        previous_mains=(
            PreviousMain(PARENT, (PARENT_RED, cancelled)),
            PreviousMain(older.head_sha, (older,)),
        ),
    )

    # When / Then the newest verdict on Dagger is that failure
    assert _codes(snapshot) == ("main-integration",)


def test_should_report_cancelled_run_that_nothing_replaced() -> None:
    # Given the newest run on exact main was cancelled and the check was not started again
    runs = (GREEN, _newer(CANCELLED))

    # When / Then main has no verdict to lean on, even while another workflow runs there
    assert _integration(runs, (), (PARENT_GREEN,)) == ("main-integration",)
    assert _integration(runs, (), (PARENT_GREEN,), (PENDING_WORKFLOW_RUN,)) == ("main-integration",)


def test_should_fall_back_to_green_previous_main_while_exact_main_runs() -> None:
    # Given main just moved, its Dagger check is running, and the prior main was green
    # When exact-main integration is evaluated
    codes = _integration((), (RUNNING,), (PARENT_GREEN,))

    # Then the race is judged on the latest completed main, which is green
    assert codes == ()


def test_should_fall_back_when_workflow_run_precedes_its_required_check_run() -> None:
    # Given the peer workflow runs on exact main but its Dagger check is not materialised yet
    # When exact-main integration is evaluated with a green previous main
    codes = _integration((), (), (PARENT_GREEN,), (PENDING_WORKFLOW_RUN,))

    # Then the still-settling workflow run is judged on the latest completed main
    assert codes == ()


def test_should_report_pending_workflow_run_with_no_green_fallback() -> None:
    # Given a workflow run is pending on exact main with no completed previous main
    # When / Then pending evidence alone fails closed
    assert _integration((), (), (), (PENDING_WORKFLOW_RUN,)) == ("main-integration",)


def test_should_report_pending_workflow_run_with_red_previous_main() -> None:
    # Given the pending workflow run's completed fallback is red
    # When / Then the red completed main is still reported
    assert _integration((), (), (PARENT_RED,), (PENDING_WORKFLOW_RUN,)) == ("main-integration",)


def test_should_not_hide_completed_exact_main_failure_behind_pending_workflow_run() -> None:
    # Given exact main has a completed red Dagger check and a pending workflow run
    # When exact-main integration is evaluated with a green previous main
    codes = _integration((RED,), (), (PARENT_GREEN,), (PENDING_WORKFLOW_RUN,))

    # Then the completed failure is never hidden by pending workflow work
    assert codes == ("main-integration",)


def test_should_ignore_pending_workflow_run_for_another_commit() -> None:
    # Given pending workflow evidence belongs to a different commit
    # When / Then it cannot defer the missing exact-main integration
    assert _integration((), (), (PARENT_GREEN,), (PendingWorkflowRun(head_sha="d" * 40),)) == (
        "main-integration",
    )


def test_should_report_red_previous_main_while_exact_main_runs() -> None:
    # Given the running check's fallback, the previous completed main, is red
    # When / Then the red completed main is still reported
    assert _integration((), (RUNNING,), (PARENT_RED,)) == ("main-integration",)


def test_should_report_running_exact_main_with_no_completed_fallback() -> None:
    # Given a running check and no completed previous main to judge against
    # When / Then pending without completed evidence fails closed
    assert _integration((), (RUNNING,)) == ("main-integration",)


def test_should_still_report_completed_failure_while_a_rerun_is_running() -> None:
    # Given exact main has a completed red Dagger check, a rerun, and a green parent
    # When exact-main integration is evaluated
    codes = _integration((RED,), (RUNNING,), (PARENT_GREEN,))

    # Then the completed failure is never hidden by pending work
    assert codes == ("main-integration",)


def test_should_report_completed_failure_on_exact_main() -> None:
    # Given exact main finished red
    # When / Then a completed failure is always a finding
    assert _integration((RED,), ()) == ("main-integration",)


def test_should_fail_closed_when_exact_main_has_no_check_at_all() -> None:
    # Given an empty exact-main run list, even with a green previous main
    # When / Then a never-triggered integration is a finding, not pending
    assert _integration((), (), (PARENT_GREEN,)) == ("main-integration",)


@pytest.mark.parametrize(
    "pending",
    [
        PendingCheck(name="Dagger", app_id=7, head_sha=SHA),
        PendingCheck(name="Dagger", app_id=15368, head_sha="b" * 40),
        PendingCheck(name="Other", app_id=15368, head_sha=SHA),
    ],
)
def test_should_ignore_pending_checks_from_wrong_app_commit_or_context(
    pending: PendingCheck,
) -> None:
    # Given pending work that is not the protected exact-main context
    # When / Then it cannot defer the missing integration
    assert _integration((), (pending,), (PARENT_GREEN,)) == ("main-integration",)


@pytest.mark.parametrize(
    "previous",
    [
        replace(PARENT_GREEN, app_id=7),
        replace(PARENT_GREEN, head_sha="d" * 40),
        replace(PARENT_GREEN, name="Other"),
        replace(PARENT_GREEN, conclusion="mystery"),
    ],
)
def test_should_ignore_previous_main_evidence_that_is_not_a_green_protected_check(
    previous: CheckRun,
) -> None:
    # Given fallback evidence from the wrong app, commit, context, or an unknown conclusion
    # When / Then it cannot vouch for the running exact main
    assert _integration((), (RUNNING,), (previous,)) == ("main-integration",)


def test_should_keep_green_exact_main_green() -> None:
    # Given a successful exact-main check (with an unrelated rerun running)
    # When / Then there is no integration finding
    assert _integration((GREEN,), (RUNNING,)) == ()


def test_should_reject_legacy_central_execution_reference() -> None:
    # Given a current-main file that still executes a retired central reusable workflow
    snapshot = replace(
        _snapshot(INGRESS),
        legacy_references=(".github/workflows/ci.yml:hseshadr/ci",),
    )

    # When the repository contract is evaluated
    codes = _codes(snapshot)

    # Then deletion is blocked until the reference is removed
    assert codes == ("legacy-central-reference",)


def test_should_reject_managed_codeql_and_cloudflare_but_allow_gitguardian() -> None:
    # Given exact-main checks from Dagger, advisory GitGuardian, and Cloudflare Git
    snapshot = replace(
        _snapshot(INGRESS),
        codeql_default_state="configured",
        check_apps=(
            CheckApp(slug="github-actions", app_id=15368),
            CheckApp(slug="gitguardian", app_id=46505),
            CheckApp(slug="cloudflare-pages", app_id=73295),
        ),
    )

    # When independent control-plane ownership is evaluated
    codes = _codes(snapshot)

    # Then managed CodeQL and Cloudflare fail while GitGuardian stays advisory
    assert {"managed-codeql", "independent-check-app"} <= set(codes)


def test_should_accept_typescript_workspace_constructor_when_source_is_explicit() -> None:
    # Given a TypeScript module with the same typed Workspace-to-Directory boundary
    module = """
export class Example {
  private readonly source: Directory;
  constructor(workspace: Workspace) {
    this.source = workspace.directory("/", { exclude: [".git", ".env"] });
  }
  publish(token: Secret): string { return "ready"; }
}
"""

    # When its complete repository contract is evaluated
    codes = _codes(_snapshot(INGRESS, module=module, module_path=".dagger/src/example/main.ts"))

    # Then TypeScript receives the same explicit-source treatment as Python
    assert "explicit-source" not in codes


def test_should_accept_check_or_call_input_when_dagger_action_owns_execution() -> None:
    # Given the action's two supported invocation encodings
    check_workflow = INGRESS.replace(
        "verb: call\n          args: ci", "verb: check\n          args: ci"
    )
    call_workflow = INGRESS.replace(
        "verb: call\n          args: ci --commit-sha=${{ github.sha }}",
        "call: ci --commit-sha=${{ github.sha }}",
    )
    action_check_workflow = INGRESS.replace(
        "verb: call\n          args: ci --commit-sha=${{ github.sha }}",
        'check: "**"',
    )

    # When both thin Dagger jobs are evaluated
    check_codes = _codes(_snapshot(check_workflow))
    call_codes = _codes(_snapshot(call_workflow))
    action_check_codes = _codes(_snapshot(action_check_workflow))

    # Then invocation syntax does not create independent orchestration
    assert "dagger-verb" not in check_codes
    assert "dagger-verb" not in call_codes
    assert "dagger-verb" not in action_check_codes


def _ingress_codes(old: str, new: str) -> tuple[str, ...]:
    assert INGRESS.count(old) == 1
    return _codes(_snapshot(INGRESS.replace(old, new)))


@pytest.mark.parametrize(
    "arguments",
    (
        "",
        '          args: " "\n',
        "          args: --commit-sha=${{ github.sha }}\n",
        "          call: --commit-sha=${{ github.sha }}\n",
    ),
    ids=("missing", "blank", "only options", "only options in call"),
)
def test_should_refuse_a_dagger_step_that_names_nothing_to_run(arguments: str) -> None:
    # Given a required job whose Dagger step lost its arguments, or the function's name in them
    codes = _ingress_codes("          args: ci --commit-sha=${{ github.sha }}\n", arguments)

    # Then it is refused, because Dagger would run no function and pass
    assert codes == ("dagger-verb",)


def test_should_refuse_a_dagger_step_that_only_lists_its_functions() -> None:
    # Given a required job whose Dagger step uses a verb that runs no function
    codes = _ingress_codes("verb: call", "verb: functions")

    # Then it is refused, because a list always passes
    assert codes == ("dagger-verb",)


@pytest.mark.parametrize(
    ("setting", "code"),
    (
        ("if: ${{ false }}", "dagger-cannot-fail"),
        ("if: github.event_name == 'pull_request'", "dagger-cannot-fail"),
        ("continue-on-error: ${{ true }}", "dagger-cannot-fail"),
        ("if: false", "workflow-schema"),
        ("continue-on-error: true", "workflow-schema"),
    ),
)
def test_should_refuse_a_dagger_step_that_github_may_skip_or_ignore(
    setting: str, code: str
) -> None:
    # Given a required job whose Dagger step is skipped, or whose failure is ignored
    step = f"      - uses: dagger/dagger-for-github@{DAGGER}\n"
    codes = _ingress_codes(step, f"{step}        {setting}\n")

    # Then the job could not turn red, so it is refused
    assert codes == (code,)


@pytest.mark.parametrize(
    "arguments",
    (
        "args: ci || true",
        "args: ci ; true",
        "args: ci & true",
        "args: ci | cat",
        "args: ci ${{ '|| true' }}",
        "args: ci ${{ '--help' }}",
        'args: ci "--help"',
        "args: ci --help",
        "args: ci -h",
        "call: ci || true",
    ),
)
def test_should_refuse_arguments_that_hide_a_failure(arguments: str) -> None:
    # Given a second shell command after the Dagger call, or a request for help instead of a run
    codes = _ingress_codes("args: ci --commit-sha=${{ github.sha }}", arguments)

    # Then the job would pass whatever Dagger says, so it is refused
    assert codes == ("dagger-cannot-fail",)


@pytest.mark.parametrize("setting", ("workdir: backend", 'dagger-flags: "--help"', "shell: ci"))
def test_should_refuse_action_inputs_that_can_keep_dagger_from_running(setting: str) -> None:
    # Given an input no repository uses: in a folder that is missing, Dagger never starts
    codes = _ingress_codes("          verb: call\n", f"          verb: call\n          {setting}\n")

    # Then it is refused, because the action would pass
    assert codes == ("dagger-cannot-fail",)


@pytest.mark.parametrize(
    "arguments",
    (
        "fleet ${{ github.ref == 'refs/heads/main' && '--include-central' || '' }}",
        'ci --repository="$GITHUB_REPOSITORY" --helper=x --with-h=1',
        '--repository="$GITHUB_REPOSITORY" ci',
        "${{ matrix.gate }} --commit-sha=${{ github.sha }}",
    ),
)
def test_should_accept_arguments_that_only_look_like_a_hidden_failure(arguments: str) -> None:
    # Given operators GitHub evaluates before the shell starts, flags that resemble --help, and
    # functions named after an option or by an expression
    codes = _ingress_codes("args: ci --commit-sha=${{ github.sha }}", f"args: {arguments}")

    # Then the arguments are fine
    assert codes == ()


def test_should_refuse_a_release_whose_proof_of_origin_may_be_skipped() -> None:
    # Given a publisher that ignores the result of the Dagger step that proves the candidate
    step = f"      - uses: dagger/dagger-for-github@{DAGGER}\n"
    bridge = PYPI_BRIDGE.replace(step, f"{step}        continue-on-error: ${{{{ true }}}}\n")

    # Then it is refused, like any other Dagger step that can't fail its job
    assert _codes(_snapshot(bridge)) == ("dagger-cannot-fail",)


def test_should_not_call_main_green_when_github_skipped_the_required_job() -> None:
    # Given a required job whose own condition kept it from running
    skipped = CheckRun("Dagger", 15368, SHA, "skipped", LATER)

    # When main is judged
    codes = _codes(replace(_snapshot(INGRESS), check_runs=(skipped,)))

    # Then a job that never ran is no proof
    assert codes == ("main-integration",)


def _planned_bridge(arguments: str) -> str:
    """Return the PyPI bridge with a Dagger step that decides whether to publish."""
    publish = f"      - uses: pypa/gh-action-pypi-publish@{PYPI}"
    plan = f"""      - uses: dagger/dagger-for-github@{DAGGER}
        with:
          version: "0.21.8"
          verb: call
          module: github.com/hseshadr/example@{HEAD_SHA}
          args: {arguments}
"""
    return PYPI_BRIDGE.replace(publish, plan + publish)


def test_should_refuse_a_release_decision_that_runs_nothing() -> None:
    # Given a publisher whose Dagger step lost the function that decides whether to publish
    codes = _codes(_snapshot(_planned_bridge("--repository=example")))

    # Then it is refused, because the release would pass without publishing anything
    assert codes == ("dagger-verb",)


def test_should_accept_exact_remote_dagger_plan_before_official_pypi() -> None:
    # Given Assay's source-free exact-SHA Dagger decision before official PyPI
    bridge = _planned_bridge('pypi-required --candidate=release --expected-sha="$HEAD_SHA"')

    # When the privileged bridge is evaluated
    codes = _codes(_snapshot(bridge))

    # Then exact remote planning remains source-free and allowed
    assert "pypi-shape" not in codes
    assert "remote-module-identity" not in codes


@pytest.mark.parametrize(
    "source",
    (
        "github.com/hseshadr/ci/modules/portfolio-foundation@main",
        "github.com/hseshadr/ci/modules/portfolio-foundation@v1",
        "github.com/hseshadr/ci/modules/portfolio-foundation@latest",
    ),
)
def test_should_reject_mutable_dagger_dependency(source: str) -> None:
    # Given a consumer dependency selected by a moving Git reference
    snapshot = replace(_snapshot(INGRESS), dagger_configs=_shared_configs(source))

    # When shared-module policy evaluates the generated dependency metadata
    codes = _shared_codes(snapshot)

    # Then only a literal full commit identity can authorize shared execution
    assert "mutable-dagger-dependency" in codes


@pytest.mark.parametrize(
    "source",
    (
        "gitlab.com/acme/module@main",
        "https://gitlab.com/acme/module.git#main",
        "../../../../outside-repository",
    ),
)
def test_should_reject_unsupported_remote_or_escaping_local_dependency(source: str) -> None:
    # Given an otherwise valid root adds an unsupported or repository-escaping dependency
    foundation = f"github.com/hseshadr/ci/modules/portfolio-foundation@{'b' * 40}"
    root, shared = _shared_configs(foundation)
    external = DaggerDependency(name="external", source=source)
    root = replace(root, dependencies=(*root.dependencies, external))
    snapshot = replace(_snapshot(INGRESS), dagger_configs=(root, shared))

    # When canonical dependency identity is evaluated
    codes = _shared_codes(snapshot)

    # Then no unsupported remote or out-of-tree local source is silently accepted
    assert "invalid-dagger-dependency" in codes


@pytest.mark.parametrize(
    "source",
    (
        f"github.com//ci/modules/evil@{'b' * 40}",
        f"github.com/hseshadr//modules/evil@{'b' * 40}",
        f"github.com/hseshadr/ci/modules//evil@{'b' * 40}",
        f"github.com/hseshadr/ci/modules/./evil@{'b' * 40}",
        f"github.com/hseshadr/ci/modules/../evil@{'b' * 40}",
        f"github.com/hseshadr/ci/modules/%2e%2e/evil@{'b' * 40}",
        f"github.com/hseshadr/ci/modules%2fevil@{'b' * 40}",
        f"github.com/hseshadr/ci/modules\\evil@{'b' * 40}",
    ),
)
def test_should_reject_noncanonical_github_module_path(source: str) -> None:
    # Given a literal revision is paired with a non-canonical GitHub path spelling
    root = DaggerConfig(
        identity=f"github.com/hseshadr/example@{SHA}",
        path="dagger.json",
        name="example",
        engine_version="v0.21.8",
        dependencies=(DaggerDependency(name="external", source=source, pin="b" * 40),),
    )
    snapshot = replace(_snapshot(INGRESS), dagger_configs=(root,))

    # When dependency identity is validated before any location is used
    codes = _codes(snapshot)

    # Then raw aliases and alternate separators fail closed
    assert "invalid-dagger-dependency" in codes


def test_should_accept_canonical_github_module_path_with_matching_pin() -> None:
    # Given every GitHub identity component and subpath segment is canonical
    source = f"github.com/hseshadr/ci/modules/portfolio-foundation@{'b' * 40}"
    root, shared = _shared_configs(source)
    snapshot = replace(_snapshot(INGRESS), dagger_configs=(root, shared))

    # When exact source and generated pin identity are validated
    codes = _codes(snapshot)

    # Then the canonical exact remote remains accepted
    assert "invalid-dagger-dependency" not in codes
    assert "invalid-generated-pin" not in codes


def test_should_accept_canonical_repository_root_module_with_matching_pin() -> None:
    # Given an exact GitHub dependency intentionally uses the repository-root module
    source = f"github.com/example-org/example.repo@{'b' * 40}"
    root = DaggerConfig(
        identity=f"github.com/hseshadr/example@{SHA}",
        path="dagger.json",
        name="example",
        engine_version="v0.21.8",
        dependencies=(DaggerDependency(name="external", source=source, pin="b" * 40),),
    )
    dependency = DaggerConfig(
        identity=source,
        path="dagger.json",
        name="external",
        engine_version="v0.21.8",
    )
    snapshot = replace(_snapshot(INGRESS), dagger_configs=(root, dependency))

    # When canonical remote identity is validated without a subpath
    codes = _codes(snapshot)

    # Then a repository-root module remains a valid exact dependency
    assert "invalid-dagger-dependency" not in codes
    assert "invalid-generated-pin" not in codes


def test_should_allow_exact_shared_module_sha_independent_of_consumer_sha() -> None:
    # Given the consumer and reviewed central module intentionally use different SHAs
    source = "github.com/hseshadr/ci/modules/portfolio-foundation@" + "b" * 40
    snapshot = replace(_snapshot(INGRESS), dagger_configs=_shared_configs(source))

    # When the dependency graph is validated independently from consumer source identity
    codes = _shared_codes(snapshot)

    # Then the exact central publisher and compatible engine are accepted
    assert codes == ()


def test_should_reject_missing_dependency_config_and_recursive_cycle() -> None:
    # Given one exact dependency is missing and another graph closes a cycle
    foundation = "github.com/hseshadr/ci/modules/portfolio-foundation@" + "b" * 40
    provider = "github.com/hseshadr/ci/modules/cloudflare-pages@" + "c" * 40
    root, shared = _shared_configs(foundation)
    shared = replace(shared, dependencies=(DaggerDependency(name="provider", source=provider),))
    provider_config = DaggerConfig(
        identity=provider,
        path="modules/cloudflare-pages/dagger.json",
        name="cloudflare-pages",
        engine_version="v0.21.8",
        dependencies=(DaggerDependency(name="foundation", source=foundation),),
    )
    cycle = replace(_snapshot(INGRESS), dagger_configs=(root, shared, provider_config))
    missing = replace(
        _snapshot(INGRESS),
        dagger_configs=(root,),
        missing_dagger_configs=(foundation,),
    )

    # When both recursively resolved graphs are evaluated
    cycle_codes = _shared_codes(cycle)
    missing_codes = _shared_codes(missing)

    # Then recursion cannot silently omit a node or loop forever
    assert "dagger-dependency-cycle" in cycle_codes
    assert "missing-dagger-config" in missing_codes


def test_should_accept_absent_language_lock_with_authoritative_dependency_pin() -> None:
    # Given the exact root config has an authoritative generated dependency pin
    foundation = f"github.com/hseshadr/ci/modules/portfolio-foundation@{'b' * 40}"
    root, shared = _shared_configs(foundation)
    root = replace(root, sdk="python", source=".dagger")
    snapshot = replace(_snapshot(INGRESS), dagger_configs=(root, shared))

    # When exact dependency metadata is evaluated
    codes = _shared_codes(snapshot)

    # Then a legacy language SDK lock is not invented as authoritative metadata
    assert "missing-generated-lock" not in codes
    assert "invalid-generated-lock" not in codes


def test_should_not_require_sdk_lock_before_shared_dependency_adoption() -> None:
    # Given an Assay-shaped legacy Python module has no shared dependency or SDK lock
    root = DaggerConfig(
        identity=f"github.com/hseshadr/example@{SHA}",
        path="dagger.json",
        name="example",
        engine_version="v0.21.8",
        sdk="python",
        source=".dagger",
    )
    snapshot = replace(_snapshot(INGRESS), dagger_configs=(root,))

    # When its explicit missing-module grandfather is active
    codes = _shared_codes(snapshot, date.today() + timedelta(days=1))

    # Then legacy SDK metadata does not invent a language-lock violation
    assert codes == ()


def test_should_reject_missing_generated_dependency_pin() -> None:
    # Given an exact remote shared source omits Dagger's generated dependency pin
    foundation = f"github.com/hseshadr/ci/modules/portfolio-foundation@{'b' * 40}"
    root, shared = _shared_configs(foundation)
    root = replace(root, dependencies=(replace(root.dependencies[0], pin=None),))
    snapshot = replace(_snapshot(INGRESS), dagger_configs=(root, shared))

    # When authoritative dependency identity is evaluated
    codes = _shared_codes(snapshot)

    # Then the incomplete generated dependency identity fails closed
    assert "missing-generated-pin" in codes


def test_should_reject_mismatched_generated_dependency_pin() -> None:
    # Given Dagger's generated pin disagrees with the literal source revision
    foundation = f"github.com/hseshadr/ci/modules/portfolio-foundation@{'b' * 40}"
    root, shared = _shared_configs(foundation)
    dependency = replace(root.dependencies[0], pin="c" * 40)
    root = replace(root, dependencies=(dependency,))
    snapshot = replace(_snapshot(INGRESS), dagger_configs=(root, shared))

    # When authoritative dependency identity is evaluated
    codes = _shared_codes(snapshot)

    # Then mutable or tampered generated pins cannot validate the exact source
    assert "invalid-generated-pin" in codes


def test_should_reject_tampered_generated_python_lock_metadata() -> None:
    # Given the generated Python lock no longer binds the local typed Dagger SDK
    foundation = f"github.com/hseshadr/ci/modules/portfolio-foundation@{'b' * 40}"
    root, shared = _shared_configs(foundation)
    lock = SourceFile(path=".dagger/uv.lock", text="version = 1\npackage = []\n")
    root = replace(root, sdk="python", source=".dagger", generated_lock=lock)
    snapshot = replace(_snapshot(INGRESS), dagger_configs=(root, shared))

    # When generated lock semantics are evaluated
    codes = _shared_codes(snapshot)

    # Then syntactically valid but stale generated metadata is rejected
    assert "invalid-generated-lock" in codes


@pytest.mark.parametrize(
    ("sdk", "source", "path", "text"),
    (
        (
            "python",
            ".dagger",
            ".dagger/uv.lock",
            'version = 1\n[[package]]\nname = "dagger-io"\nsource = { editable = "sdk" }\n',
        ),
        (
            "typescript",
            "dagger",
            "dagger/yarn.lock",
            "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n"
            "# yarn lockfile v1\n\n"
            "typescript@5.9.3:\n"
            '  version "5.9.3"\n'
            '  resolved "https://registry.yarnpkg.com/typescript/-/typescript-5.9.3.tgz#'
            + "b"
            * 40
            + '"\n'
            "  integrity sha512-YWJjZA==\n",
        ),
    ),
)
def test_should_accept_semantically_pinned_generated_language_lock(
    sdk: str, source: str, path: str, text: str
) -> None:
    # Given a configured SDK has its exact generated lock with immutable package identity
    foundation = f"github.com/hseshadr/ci/modules/portfolio-foundation@{'b' * 40}"
    root, shared = _shared_configs(foundation)
    root = replace(
        root,
        sdk=sdk,
        source=source,
        generated_lock=SourceFile(path=path, text=text),
    )
    snapshot = replace(_snapshot(INGRESS), dagger_configs=(root, shared))

    # When generated lock semantics are evaluated
    codes = _shared_codes(snapshot)

    # Then a supported, correctly located, immutable generated lock is accepted
    assert "missing-generated-lock" not in codes
    assert "invalid-generated-lock" not in codes


def test_should_reject_incompatible_engine_and_action_tuple() -> None:
    # Given the config requests an older engine and the action pin is unreviewed
    source = "github.com/hseshadr/ci/modules/portfolio-foundation@" + "b" * 40
    configs = _shared_configs(source, engine="v0.21.7")
    workflow = INGRESS.replace(DAGGER, "f" * 40)
    snapshot = replace(_snapshot(workflow), dagger_configs=configs)

    # When the config, generated graph, action revision, and action version are compared
    codes = _shared_codes(snapshot)

    # Then both incompatible execution boundaries fail closed
    assert {"incompatible-dagger-engine", "incompatible-dagger-action"} <= set(codes)


def test_should_reject_wrong_shared_module_publisher() -> None:
    # Given a lookalike module name is fetched from an unapproved publisher
    source = "github.com/attacker/ci/modules/portfolio-foundation@" + "b" * 40
    snapshot = replace(_snapshot(INGRESS), dagger_configs=_shared_configs(source))

    # When shared dependency identity is evaluated
    codes = _shared_codes(snapshot)

    # Then an exact SHA cannot compensate for the wrong publisher
    assert "shared-module-publisher" in codes


def test_should_bind_literal_publisher_sha_to_approved_central_identity() -> None:
    # Given publisher code is exact but intentionally differs from the consumer SHA
    approved = "github.com/hseshadr/ci/modules/npm-publisher@" + "b" * 40
    hostile = "github.com/attacker/ci/modules/npm-publisher@" + "b" * 40
    approved_bridge = NPM_BRIDGE.replace(f"github.com/hseshadr/example@{HEAD_SHA}", approved)
    hostile_bridge = NPM_BRIDGE.replace(f"github.com/hseshadr/example@{HEAD_SHA}", hostile)

    # When approved and lookalike publisher identities are compared
    approved_codes = _codes(_snapshot(approved_bridge))
    hostile_codes = _codes(_snapshot(hostile_bridge))

    # Then the exact central publisher is accepted independently of consumer identity
    assert "remote-module-identity" not in approved_codes
    assert "publisher-module-identity" in hostile_codes


def test_should_accept_exact_central_foundation_from_same_snapshot() -> None:
    # Given hseshadr/ci root and foundation configs come from one exact commit snapshot
    dependency = DaggerDependency(name="foundation", source="modules/portfolio-foundation")
    snapshot = replace(
        _snapshot(INGRESS),
        name="ci",
        dagger_configs=(_central_root(dependency), _central_foundation()),
    )

    # When the central publisher graph is evaluated
    codes = _codes(snapshot)

    # Then its exact same-tree foundation edge is accepted
    assert "shared-module-publisher" not in codes


def test_should_accept_exact_central_provider_graph_from_same_snapshot() -> None:
    # Given the central root installs both reviewed local modules at one revision
    foundation = DaggerDependency(name="foundation", source="modules/portfolio-foundation")
    provider = DaggerDependency(name="cloudflare-pages", source="modules/cloudflare-pages")
    configs = (_central_root(foundation, provider), _central_foundation(), _central_provider())
    snapshot = replace(_snapshot(INGRESS), name="ci", dagger_configs=configs)

    # When all publisher relationships are evaluated
    codes = _codes(snapshot)

    # Then root-to-modules and provider-to-foundation local edges remain valid
    assert "shared-module-publisher" not in codes
    assert "invalid-dagger-dependency" not in codes


def test_should_accept_exact_central_python_package_graph_from_same_snapshot() -> None:
    # Given the central root and package Lego share one snapshot and Foundation edge
    foundation = DaggerDependency(name="foundation", source="modules/portfolio-foundation")
    package = DaggerDependency(name="python-package", source="modules/python-package")
    configs = (_central_root(foundation, package), _central_foundation(), _central_python_package())
    snapshot = replace(_snapshot(INGRESS), name="ci", dagger_configs=configs)

    # When the publisher graph is evaluated
    codes = _codes(snapshot)

    # Then both local edges remain exact and approved
    assert "shared-module-publisher" not in codes
    assert "invalid-dagger-dependency" not in codes


def test_should_reject_python_package_with_unreviewed_foundation_edge() -> None:
    # Given the package Lego redirects its Foundation dependency outside the reviewed tree
    foundation = DaggerDependency(name="foundation", source="modules/portfolio-foundation")
    package = DaggerDependency(name="python-package", source="modules/python-package")
    configs = (
        _central_root(foundation, package),
        _central_foundation(),
        _central_python_package("../../lookalike"),
    )
    snapshot = replace(_snapshot(INGRESS), name="ci", dagger_configs=configs)

    # When / Then same-repository placement cannot authorize an unreviewed edge
    assert "invalid-dagger-dependency" in _codes(snapshot)


def test_should_reject_central_local_dependency_from_different_snapshot() -> None:
    # Given the root points locally but the loaded foundation identity has another revision
    dependency = DaggerDependency(name="foundation", source="modules/portfolio-foundation")
    configs = (_central_root(dependency), _central_foundation("b" * 40))
    snapshot = replace(_snapshot(INGRESS), name="ci", dagger_configs=configs)

    # When same-snapshot identity is evaluated
    codes = _codes(snapshot)

    # Then a cross-revision local edge fails closed
    assert "invalid-dagger-dependency" in codes


def test_should_reject_central_local_dependency_without_loaded_config() -> None:
    # Given exact central root metadata names a local module absent from the graph
    dependency = DaggerDependency(name="foundation", source="modules/portfolio-foundation")
    snapshot = replace(_snapshot(INGRESS), name="ci", dagger_configs=(_central_root(dependency),))

    # When local dependency completeness is evaluated
    codes = _codes(snapshot)

    # Then missing same-snapshot config evidence cannot authorize execution
    assert "invalid-dagger-dependency" in codes


def test_should_reject_renamed_central_shared_module_path() -> None:
    # Given a shared dependency name is redirected to an unreviewed local path
    dependency = DaggerDependency(name="foundation", source="modules/foundation-copy")
    snapshot = replace(_snapshot(INGRESS), name="ci", dagger_configs=(_central_root(dependency),))

    # When canonical publisher paths are evaluated
    codes = _codes(snapshot)

    # Then a renamed local module cannot inherit shared-module authority
    assert "invalid-dagger-dependency" in codes


def test_should_reject_unrelated_local_dependency_even_in_central_root() -> None:
    # Given the exact central root declares an unrelated same-tree module
    dependency = DaggerDependency(name="unrelated", source="modules/unrelated")
    unrelated = DaggerConfig(
        identity=f"github.com/hseshadr/ci/modules/unrelated@{SHA}",
        path="modules/unrelated/dagger.json",
        name="unrelated",
        engine_version="v0.21.8",
    )
    snapshot = replace(
        _snapshot(INGRESS), name="ci", dagger_configs=(_central_root(dependency), unrelated)
    )

    # When the local allowlist boundary is evaluated
    codes = _codes(snapshot)

    # Then central ownership alone cannot authorize arbitrary local code
    assert "invalid-dagger-dependency" in codes


def test_should_reject_unreviewed_local_edge_from_central_provider() -> None:
    # Given the reviewed provider redirects its foundation name to another local module
    snapshot = replace(
        _snapshot(INGRESS),
        name="ci",
        dagger_configs=(_central_provider("../foundation-copy"),),
    )

    # When provider-to-foundation identity is evaluated
    codes = _codes(snapshot)

    # Then an approved provider identity cannot broaden the local allowlist
    assert "invalid-dagger-dependency" in codes


def test_should_reject_local_dependency_from_consumer_repository() -> None:
    # Given a consumer tries to install an arbitrary repository-local module
    root = DaggerConfig(
        identity=f"github.com/hseshadr/example@{SHA}",
        path="dagger.json",
        name="example",
        engine_version="v0.21.8",
        dependencies=(DaggerDependency(name="unrelated", source="modules/unrelated"),),
    )
    snapshot = replace(_snapshot(INGRESS), dagger_configs=(root,))

    # When consumer dependency provenance is evaluated
    codes = _codes(snapshot)

    # Then consumers must use immutable remote modules instead of local executable code
    assert "invalid-dagger-dependency" in codes


def test_should_reject_arbitrary_command_dagger_argument() -> None:
    # Given a public Dagger function exposes a caller-controlled command vector
    module = (
        MODULE
        + """
    @function
    def escape(self, command: list[str]) -> str:
        return command[0]
"""
    )

    # When authored module APIs are inspected
    codes = _codes(_snapshot(INGRESS, module=module))

    # Then generic command execution cannot hide behind the typed graph
    assert "arbitrary-command" in codes


@pytest.mark.parametrize(
    ("name", "arguments"),
    (
        ("execute", "program: str, arguments: list[str]"),
        ("launch", "executable: str, options: list[str]"),
        ("process", "binary: str, parameters: list[str]"),
    ),
)
def test_should_reject_semantic_python_process_capability(name: str, arguments: str) -> None:
    # Given a public Python function exposes an equivalent process execution vocabulary
    module = (
        MODULE
        + f"""
    @function
    def {name}(self, {arguments}) -> str:
        return "not executed"
"""
    )

    # When the exposed capability is inspected semantically
    codes = _codes(_snapshot(INGRESS, module=module))

    # Then argument renaming cannot create an arbitrary-command escape hatch
    assert "arbitrary-command" in codes


def test_should_allow_typed_data_argument_in_fixed_executable_command() -> None:
    # Given a public function passes typed identity data after a fixed executable and subcommand
    module = (
        MODULE
        + """
    @function
    def release_preflight(self, commit_sha: str) -> dagger.Container:
        return dag.container().with_exec(["sh", "release.sh", "preflight", commit_sha])
"""
    )

    # When executable sink use is distinguished from caller-controlled command structure
    codes = _codes(_snapshot(INGRESS, module=module))

    # Then fixed commands remain valid typed capabilities
    assert "arbitrary-command" not in codes


@pytest.mark.parametrize(
    "function",
    (
        "def task(self, payload: list[str]) -> dagger.Container:\n"
        "        return dag.container().with_exec(payload)",
        "def task(self, binary: str, flags: list[str]) -> dagger.Container:\n"
        "        return dag.container().with_exec([binary, *flags])",
    ),
)
def test_should_reject_public_argument_forwarded_as_command_structure(function: str) -> None:
    # Given a neutral method name forwards caller data as a whole command or executable vector
    module = (
        MODULE
        + f"""
    @function
    {function}
"""
    )

    # When execution-sink data flow is inspected
    codes = _codes(_snapshot(INGRESS, module=module))

    # Then semantic command control cannot hide behind neutral names
    assert "arbitrary-command" in codes


@pytest.mark.parametrize(
    "body",
    (
        "selected = payload\n        return dag.container().with_exec(selected)",
        "selected = payload\n        chosen = selected\n"
        "        return dag.container().with_exec(chosen)",
        'selected = ["sh", *payload]\n        return dag.container().with_exec(selected)',
        "selected = normalize(payload)\n        return dag.container().with_exec(selected)",
        "selected: list[str] = payload\n        return dag.container().with_exec(selected)",
        "binary, *rest = payload\n        return dag.container().with_exec([binary, *rest])",
    ),
)
def test_should_reject_python_argument_aliases_reaching_command_sink(body: str) -> None:
    # Given caller command data reaches an execution sink through bounded local flow
    module = (
        MODULE
        + f"""
    @function
    def task(self, payload: list[str]) -> dagger.Container:
        {body}
"""
    )

    # When Python command authority is inspected
    codes = _codes(_snapshot(INGRESS, module=module))

    # Then aliases, composition, helpers, and destructuring cannot hide caller control
    assert "arbitrary-command" in codes


@pytest.mark.parametrize(
    "command",
    (
        "self._build(payload)",
        "payload.copy()",
        "self._wrap(self._build(payload))",
        "self._wrap(self._fixed(), payload)",
    ),
)
def test_should_reject_tainted_python_expression_at_command_sink(command: str) -> None:
    # Given caller-controlled data is embedded directly in a non-literal command expression
    module = (
        MODULE
        + f"""
    @function
    def task(self, payload: list[str]) -> dagger.Container:
        return dag.container().with_exec({command})
"""
    )

    # When the whole command expression is inspected
    codes = _codes(_snapshot(INGRESS, module=module))

    # Then helper and member calls cannot hide caller-controlled command structure
    assert "arbitrary-command" in codes


@pytest.mark.parametrize(
    "command",
    (
        'self._build(["sh", "release.sh"])',
        "self._build(payload_copy)",
        'self._build("payload")',
    ),
)
def test_should_allow_safe_python_expression_at_command_sink(command: str) -> None:
    # Given a non-literal helper expression contains no caller-controlled identifier
    module = (
        MODULE
        + f"""
    @function
    def task(self, payload: list[str]) -> dagger.Container:
        payload_copy = ["sh", "release.sh"]
        return dag.container().with_exec({command})
"""
    )

    # When exact identifier flow is distinguished from literals and prefixes
    codes = _codes(_snapshot(INGRESS, module=module))

    # Then reviewed fixed command expressions remain allowed
    assert "arbitrary-command" not in codes


def test_should_allow_python_literal_alias_at_command_sink() -> None:
    # Given a fixed reviewed command is named locally without caller-controlled structure
    module = (
        MODULE
        + """
    @function
    def task(self) -> dagger.Container:
        selected = ["sh", "release.sh", "preflight"]
        return dag.container().with_exec(selected)
"""
    )

    # When Python command authority is inspected
    codes = _codes(_snapshot(INGRESS, module=module))

    # Then local names alone do not make a fixed literal command arbitrary
    assert "arbitrary-command" not in codes


@pytest.mark.parametrize(
    "body",
    (
        'command = ["npm", "publish", archive, "--provenance"]\n'
        "        return dag.container().with_exec(command)",
        'args = ["/opt/tool", "upload", f"--repository={repository}"]\n'
        '        command = ["sh", "-ceu", "exec $@", "upload", *args]\n'
        "        return dag.container().with_exec(command)",
    ),
)
def test_should_allow_scalar_data_in_aliased_fixed_python_command(body: str) -> None:
    # Given caller data occupies only data positions behind a fixed executable
    module = (
        MODULE
        + f"""
    @function
    def publish(self, archive: str, repository: str) -> dagger.Container:
        {body}
"""
    )

    # When bounded alias flow distinguishes command structure from typed data
    codes = _codes(_snapshot(INGRESS, module=module))

    # Then EdgeReco and privacy-core shaped fixed commands remain valid
    assert "arbitrary-command" not in codes


def test_should_reject_typescript_arbitrary_command_dagger_argument() -> None:
    # Given a TypeScript Dagger function exposes a generic shell argument
    module = """
@object()
class Example {
  source: Directory
  constructor(workspace: Workspace) { this.source = workspace.directory("/") }
  @func()
  async escape(shell: string): Promise<string> { return shell }
}
"""

    # When the authored TypeScript API is inspected
    codes = _codes(_snapshot(INGRESS, module=module, module_path=".dagger/src/example/index.ts"))

    # Then the language cannot provide an arbitrary-command escape hatch
    assert "arbitrary-command" in codes


def test_should_reject_semantic_typescript_process_capability() -> None:
    # Given a TypeScript Dagger function renames a generic executable and argument vector
    module = """
@object()
class Example {
  source: Directory
  constructor(workspace: Workspace) { this.source = workspace.directory("/") }
  @func()
  async execute(program: string, arguments: string[]): Promise<string> { return program }
}
"""

    # When the exposed capability is inspected semantically
    codes = _codes(_snapshot(INGRESS, module=module, module_path=".dagger/src/example/index.ts"))

    # Then language and spelling changes do not bypass the command boundary
    assert "arbitrary-command" in codes


@pytest.mark.parametrize(
    "body",
    (
        "const selected = payload; return dag.container().withExec(selected)",
        "const selected = payload; const chosen = selected; "
        "return dag.container().withExec(chosen)",
        'const selected = ["sh", ...payload]; return dag.container().withExec(selected)',
        "const selected = normalize(payload); return dag.container().withExec(selected)",
        "const [binary, ...rest] = payload; return dag.container().withExec([binary, ...rest])",
    ),
)
def test_should_reject_typescript_argument_aliases_reaching_command_sink(body: str) -> None:
    # Given caller command data reaches a TypeScript execution sink through bounded local flow
    module = f"""
@object()
class Example {{
  source: Directory
  constructor(workspace: Workspace) {{ this.source = workspace.directory("/") }}
  @func()
  async task(payload: string[]): Promise<Container> {{ {body} }}
}}
"""

    # When TypeScript command authority is inspected
    codes = _codes(_snapshot(INGRESS, module=module, module_path=".dagger/src/example/index.ts"))

    # Then aliases, composition, helpers, and destructuring cannot hide caller control
    assert "arbitrary-command" in codes


@pytest.mark.parametrize(
    "command",
    (
        "this.build(payload)",
        "payload.map((item) => item)",
        "this.wrap(this.build(payload))",
        "this.wrap(this.fixed(), payload)",
        "this.build(`fixed-${payload}`)",
    ),
)
def test_should_reject_tainted_typescript_expression_at_command_sink(command: str) -> None:
    # Given caller-controlled data is embedded directly in a non-literal command expression
    module = f"""
@object()
class Example {{
  source: Directory
  constructor(workspace: Workspace) {{ this.source = workspace.directory("/") }}
  @func()
  async task(payload: string[]): Promise<Container> {{
    return dag.container().withExec({command})
  }}
}}
"""

    # When the whole TypeScript command expression is inspected
    codes = _codes(_snapshot(INGRESS, module=module, module_path=".dagger/src/example/index.ts"))

    # Then helper, member, and bounded nested calls cannot hide caller control
    assert "arbitrary-command" in codes


@pytest.mark.parametrize(
    "command",
    (
        'this.build(["sh", "release.sh"])',
        "this.build(payloadCopy)",
        'this.build("payload")',
        "this.build(`payload`)",
    ),
)
def test_should_allow_safe_typescript_expression_at_command_sink(command: str) -> None:
    # Given a helper expression contains a fixed literal or a distinct local identifier
    module = f"""
@object()
class Example {{
  source: Directory
  constructor(workspace: Workspace) {{ this.source = workspace.directory("/") }}
  @func()
  async task(payload: string[]): Promise<Container> {{
    const payloadCopy = ["sh", "release.sh"]
    return dag.container().withExec({command})
  }}
}}
"""

    # When tokens are distinguished from strings and similarly named locals
    codes = _codes(_snapshot(INGRESS, module=module, module_path=".dagger/src/example/index.ts"))

    # Then safe reviewed expressions are not false positives
    assert "arbitrary-command" not in codes


def test_should_allow_typescript_literal_alias_at_command_sink() -> None:
    # Given a fixed reviewed TypeScript command is named without caller-controlled structure
    module = """
@object()
class Example {
  source: Directory
  constructor(workspace: Workspace) { this.source = workspace.directory("/") }
  @func()
  async task(): Promise<Container> {
    const selected = ["sh", "release.sh", "preflight"]
    return dag.container().withExec(selected)
  }
}
"""

    # When TypeScript command authority is inspected
    codes = _codes(_snapshot(INGRESS, module=module, module_path=".dagger/src/example/index.ts"))

    # Then local names alone do not make a fixed literal command arbitrary
    assert "arbitrary-command" not in codes


def test_should_allow_scalar_data_in_aliased_fixed_typescript_command() -> None:
    # Given caller data occupies only a data position behind a fixed executable
    module = """
@object()
class Example {
  source: Directory
  constructor(workspace: Workspace) { this.source = workspace.directory("/") }
  @func()
  async publish(archive: string): Promise<Container> {
    const command = ["npm", "publish", archive, "--provenance"]
    return dag.container().withExec(command)
  }
}
"""

    # When bounded alias flow distinguishes command structure from typed data
    codes = _codes(_snapshot(INGRESS, module=module, module_path=".dagger/src/example/index.ts"))

    # Then a fixed TypeScript command remains a typed capability
    assert "arbitrary-command" not in codes


@pytest.mark.parametrize(
    "noise",
    (
        'const note = "withExec(payload)";',
        "const note = `withExec(${payload})`;",
        "// withExec(payload) } )",
        "/* withExec(payload) } ) */",
        r"const note = /withExec\(payload\)[})]?/;",
        r'const note = "escaped \" } ) withExec(payload)";',
    ),
)
def test_should_ignore_non_code_typescript_sink_text(noise: str) -> None:
    # Given sink-shaped text exists only in a literal, comment, template, or regular expression
    module = _typescript_command_module(
        f'{noise}\nreturn dag.container().withExec(["sh", "release.sh", payload])'
    )

    # When the TypeScript command boundary is analyzed lexically
    codes = _codes(_snapshot(INGRESS, module=module, module_path=".dagger/src/example/index.ts"))

    # Then fixed command structure with scalar caller data remains allowed
    assert "arbitrary-command" not in codes


@pytest.mark.parametrize(
    "noise",
    (
        'const note = "}";',
        'const note = "(";',
        "/* } ) */",
        "const note = `static } )`;",
        r"const note = /[})]/;",
    ),
)
def test_should_find_real_typescript_sink_after_lexical_noise(noise: str) -> None:
    # Given inert lexical content precedes a real caller-controlled helper expression
    body = f"{noise}\nreturn dag.container().withExec(this.wrap(')', this.build(payload)))"
    module = _typescript_command_module(body)

    # When braces and parentheses are balanced only in executable code
    codes = _codes(_snapshot(INGRESS, module=module, module_path=".dagger/src/example/index.ts"))

    # Then lexical noise cannot truncate or hide the real execution sink
    assert "arbitrary-command" in codes


@pytest.mark.parametrize(
    "statement",
    (
        "const marker = typeof /}/;",
        "const marker = void /}/;",
        "const marker = delete /[})]/u.source;",
        "const marker = !/[})]/u.test(value);",
        "const marker = value ?? /[})]/u;",
        "const marker = value && /[})]/u;",
        "const marker = value instanceof /[})]/u;",
        "const marker = flag ? /[})]/u : /safe/;",
        "const marker = (() => /[})]/u)();",
        "const marker = { pattern: /[})]/u };",
        r"const marker = /\p{L}+\u{1F600}\/[})]/gu;",
        r"const marker = /\/\*[^]*?\*\/[})]/u;",
        "const marker = function* () { yield /[})]/u };",
        "const marker = async () => await /[})]/u;",
        "function marker() { return /[})]/u }",
        "function marker() { throw /[})]/u }",
        "switch (value) { case /[})]/u: break; }",
    ),
)
def test_should_find_tainted_sink_after_regex_in_valid_expression_position(statement: str) -> None:
    # Given a valid JavaScript regular expression contains inert balancing punctuation
    module = _typescript_command_module(
        f"{statement}\nreturn dag.container().withExec(this.build(payload))"
    )
    assert parse_typescript(module).valid

    # When the complete TypeScript lexical grammar selects regex rather than division
    codes = _codes(_snapshot(INGRESS, module=module, module_path=".dagger/src/example/index.ts"))

    # Then regex text cannot truncate the later caller-controlled execution sink
    assert "arbitrary-command" in codes


@pytest.mark.parametrize(
    "statement",
    (
        "const ratio = total / divisor;",
        "const ratio = total / divisor / scale;",
        "const ratio = total / /units/.source.length;",
        "counter /= divisor;",
    ),
)
def test_should_preserve_division_before_typescript_command_analysis(statement: str) -> None:
    # Given slash tokens are division operators rather than regular-expression literals
    module = _typescript_command_module(
        f'{statement}\nreturn dag.container().withExec(["sh", "release.sh", payload])'
    )
    assert parse_typescript(module).valid

    # When the parsed command boundary is evaluated
    codes = _codes(_snapshot(INGRESS, module=module, module_path=".dagger/src/example/index.ts"))

    # Then scalar caller data in a fixed command remains allowed
    assert "arbitrary-command" not in codes


@pytest.mark.parametrize(
    "statement",
    (
        'const marker = "typeof /}/ withExec(payload)";',
        "// typeof /}/ withExec(payload)",
        "/* void /}/ withExec(payload) */",
        "const marker = `static typeof /}/ withExec(payload)`;",
        "const marker = `outer-${`${typeof /}/}`}`;",
    ),
)
def test_should_distinguish_nested_typescript_literal_contexts(statement: str) -> None:
    # Given comments, strings, templates, and nested interpolation contain lexical lookalikes
    module = _typescript_command_module(
        f"{statement}\nreturn dag.container().withExec(this.build(payload))"
    )
    assert parse_typescript(module).valid

    # When syntax nodes distinguish inert text from executable interpolation
    codes = _codes(_snapshot(INGRESS, module=module, module_path=".dagger/src/example/index.ts"))

    # Then the real downstream caller-controlled sink is still rejected
    assert "arbitrary-command" in codes


def test_should_fail_closed_when_typescript_syntax_is_invalid() -> None:
    # Given malformed TypeScript prevents authoritative syntax classification
    module = _typescript_command_module(
        'const marker = (\nreturn dag.container().withExec(["sh", "release.sh", payload])'
    )
    assert not parse_typescript(module).valid

    # When the module command boundary is parsed
    codes = _codes(_snapshot(INGRESS, module=module, module_path=".dagger/src/example/index.ts"))

    # Then unparseable source cannot bypass the arbitrary-command guard
    assert "arbitrary-command" in codes


def test_should_analyze_nested_typescript_template_interpolation_as_code() -> None:
    # Given caller control is nested inside an executable template interpolation
    module = _typescript_command_module(
        "return dag.container().withExec(`fixed-${this.wrap('}', this.build(payload))}`)"
    )

    # When template static text and interpolation code are separated
    codes = _codes(_snapshot(INGRESS, module=module, module_path=".dagger/src/example/index.ts"))

    # Then the interpolation remains part of command-structure analysis
    assert "arbitrary-command" in codes


def test_should_allow_tainted_scalar_in_fixed_typescript_command_array() -> None:
    # Given helper-derived caller data occupies only a scalar position after a fixed executable
    module = _typescript_command_module(
        'return dag.container().withExec(["sh", "release.sh", this.format(payload)])'
    )

    # When the fixed array command structure is distinguished from scalar data
    codes = _codes(_snapshot(INGRESS, module=module, module_path=".dagger/src/example/index.ts"))

    # Then typed scalar data does not turn the fixed command into a generic process API
    assert "arbitrary-command" not in codes


def _typescript_command_module(body: str) -> str:
    return f"""
@object()
class Example {{
  source: Directory
  constructor(workspace: Workspace) {{ this.source = workspace.directory("/") }}
  @func()
  async task(payload: string[]): Promise<Container> {{
    {body}
  }}
}}
"""


def test_should_require_production_secrets_in_production_environment() -> None:
    # Given a provider consumer retains Cloudflare credentials at repository scope
    snapshot = replace(
        _snapshot(INGRESS),
        dagger_configs=_provider_configs(),
        repository_secret_names=("CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_API_TOKEN"),
    )

    # When secret-name placement is evaluated without requesting values
    codes = _codes(snapshot)

    # Then production authority must be isolated to the environment
    assert "unscoped-production-secret" in codes


@pytest.mark.parametrize(
    "expression",
    (
        "${{ secrets.CLOUDFLARE_API_TOKEN }}",
        "${{ secrets['CLOUDFLARE_API_TOKEN'] }}",
        '${{ secrets["CLOUDFLARE_API_TOKEN"] }}',
        "${{ secrets[matrix.production_secret] }}",
    ),
)
def test_should_scope_all_github_secret_access_forms_to_production(expression: str) -> None:
    # Given a provider consumer references production authority without a job environment
    workflow = INGRESS.replace(
        "      - uses: dagger/dagger-for-github",
        f"      - env:\n          AUTHORITY: {expression}\n        uses: dagger/dagger-for-github",
    )
    snapshot = replace(
        _snapshot(workflow),
        dagger_configs=_provider_configs(),
        environments=(_production_environment(),),
    )

    # When supported and dynamic GitHub expression forms are evaluated
    codes = _codes(snapshot)

    # Then every production-authority job is bound to environment production
    assert "unscoped-production-secret" in codes


def test_should_not_apply_provider_environment_rules_before_provider_install() -> None:
    # Given a legacy consumer has repository secrets but no shared provider dependency
    snapshot = replace(
        _snapshot(INGRESS),
        repository_secret_names=("CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_API_TOKEN"),
    )

    # When its explicit missing-module rollout window remains active
    codes = _shared_codes(snapshot, date.today() + timedelta(days=1))

    # Then future provider scoping is not misapplied to the legacy lifecycle
    assert "missing-shared-module" not in codes
    assert "unscoped-production-secret" not in codes


def test_should_apply_environment_rules_to_exact_direct_provider_ingress() -> None:
    # Given migration starts through an exact direct provider call before config installation
    provider = "github.com/hseshadr/ci/modules/cloudflare-pages@" + "b" * 40
    direct_call = f"          verb: call\n          module: {provider}"
    workflow = INGRESS.replace("          verb: call", direct_call)
    snapshot = replace(
        _snapshot(workflow),
        repository_secret_names=("CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_API_TOKEN"),
    )

    # When lifecycle applicability is evaluated
    codes = _codes(snapshot)

    # Then direct provider adoption activates environment scoping
    assert {"unscoped-production-secret", "production-environment"} <= set(codes)


def test_should_reject_mutable_direct_dagger_provider_module() -> None:
    # Given an ordinary Dagger ingress imports the provider from mutable main
    provider = "github.com/hseshadr/ci/modules/cloudflare-pages@main"
    direct_call = f"          verb: call\n          module: {provider}"
    workflow = INGRESS.replace("          verb: call", direct_call)

    # When direct Dagger import identity is validated
    codes = _codes(_snapshot(workflow))

    # Then environment applicability cannot substitute for immutable executable identity
    assert "remote-module-identity" in codes


def test_should_ignore_module_input_on_non_dagger_action_for_provider_applicability() -> None:
    # Given an unrelated pinned action happens to use an input named module
    provider = "github.com/hseshadr/ci/modules/cloudflare-pages@" + "b" * 40
    unrelated = f"""      - uses: example/action@{"c" * 40}
        with:
          module: {provider}
"""
    dagger_step = "      - uses: dagger/dagger-for-github"
    workflow = INGRESS.replace(dagger_step, unrelated + dagger_step)
    snapshot = replace(
        _snapshot(workflow),
        repository_secret_names=("CLOUDFLARE_API_TOKEN",),
    )

    # When provider lifecycle applicability is evaluated
    codes = _codes(snapshot)

    # Then only the Dagger action's typed module input can activate provider policy
    assert "production-environment" not in codes
    assert "unscoped-production-secret" not in codes


def test_should_bind_dynamic_publisher_candidate_to_expected_consumer() -> None:
    # Given a publisher bridge points its dynamic candidate expression at an attacker repository
    hostile = "github.com/attacker/evil@${{ github.event.workflow_run.head_sha }}"
    bridge = NPM_BRIDGE.replace(f"github.com/hseshadr/example@{HEAD_SHA}", hostile)

    # When publisher identity is checked in the example repository context
    codes = _codes(_snapshot(bridge))

    # Then a matching SHA expression cannot authorize a different consumer
    assert "publisher-module-identity" in codes


def test_should_reject_remote_module_override_in_candidate_build() -> None:
    # Given the candidate transport checks out source but overrides Dagger with a remote module
    remote = "github.com/attacker/candidate@" + "b" * 40
    call = f"          verb: call\n          module: {remote}"
    workflow = CANDIDATE.replace("          verb: call", call)

    # When the candidate build context is validated
    codes = _codes(_snapshot(workflow))

    # Then only the checked-out consumer source can produce candidate bytes
    assert "candidate-module-identity" in codes


def test_should_reject_unlisted_literal_central_publisher_module() -> None:
    # Given a literal exact central module is not an explicitly reviewed publisher transport
    approved = "github.com/hseshadr/ci/modules/npm-publisher@" + "b" * 40
    unknown = "github.com/hseshadr/ci/modules/arbitrary-publisher@" + "b" * 40
    bridge = NPM_BRIDGE.replace(f"github.com/hseshadr/example@{HEAD_SHA}", approved)
    hostile = bridge.replace(approved, unknown)

    # When the explicit central publisher allowlist is enforced
    approved_codes = _codes(_snapshot(bridge))
    hostile_codes = _codes(_snapshot(hostile))

    # Then only the documented literal publisher identity is authorized
    assert "publisher-module-identity" not in approved_codes
    assert "publisher-module-identity" in hostile_codes


def test_should_accept_provider_secrets_in_main_only_production_environment() -> None:
    # Given provider authority exists only in a main-restricted production environment
    snapshot = replace(
        _snapshot(INGRESS),
        dagger_configs=_provider_configs(),
        environments=(_production_environment(),),
    )

    # When the provider lifecycle boundary is validated
    codes = _shared_codes(snapshot)

    # Then exact provider identity and environment placement are green
    assert codes == ()


def test_should_require_main_only_environment_for_secret_referencing_job() -> None:
    # Given a deployment job references production secrets outside a main-only environment
    workflow = INGRESS.replace(
        "      - uses: dagger/dagger-for-github",
        "      - env:\n          CLOUDFLARE_API_TOKEN: ${{ secrets.CLOUDFLARE_API_TOKEN }}\n"
        "        uses: dagger/dagger-for-github",
    )
    snapshot = replace(
        _snapshot(workflow),
        dagger_configs=_provider_configs(),
        environments=(_production_environment(branches=("*",)),),
    )

    # When workflow and authoritative environment metadata are joined
    codes = _codes(snapshot)

    # Then both job scoping and deployment branch identity fail closed
    assert {"unscoped-production-secret", "production-branch-policy"} <= set(codes)


def test_should_grandfather_only_missing_shared_module_until_expiry() -> None:
    # Given a current consumer has no shared dependency and also uses a mutable action
    workflow = INGRESS.replace(f"dagger/dagger-for-github@{DAGGER}", "dagger/dagger-for-github@v8")
    snapshot = _snapshot(workflow)

    # When its explicit rollout allowance is active, then expired
    active = _shared_codes(snapshot, date.today() + timedelta(days=1))
    expired = _shared_codes(snapshot, date.today() - timedelta(days=1))

    # Then the allowance suppresses only absence and never executable drift
    assert "missing-shared-module" not in active
    assert "mutable-action" in active
    assert "missing-shared-module" in expired


def test_should_report_stale_foundation_pin_through_repository_contract() -> None:
    # Given an otherwise valid consumer whose foundation pin predates the required floor
    source = "github.com/hseshadr/ci/modules/portfolio-foundation@" + "b" * 40
    stale = PinAncestry(
        floor=REQUIRED_MINIMUM["portfolio-foundation"],
        pin="b" * 40,
        floor_status="behind",
        main_status="ahead",
    )
    snapshot = replace(
        _snapshot(INGRESS), dagger_configs=_shared_configs(source), pin_ancestry=(stale,)
    )

    # When the complete repository contract is evaluated
    codes = _shared_codes(snapshot)

    # Then the stale release gate is the only failure
    assert codes == ("pin-below-required-minimum",)


BROKEN_MODULE = "import dagger\n\ntry:\n    run()\nexcept OSError as error, ValueError:\n    pass\n"


def test_should_report_unparsable_python_module_as_finding_not_crash() -> None:
    # Given a consumer module whose syntax this scanner cannot parse (line 5)
    snapshot = _snapshot(INGRESS, module=BROKEN_MODULE, module_path=".dagger/src/example/queue.py")
    expectation = RepositoryExpectation(
        name="example",
        required_contexts=("Dagger",),
        linear_history=True,
        conversation_resolution=True,
    )

    # When the repository contract is evaluated
    findings = validate_repository(snapshot, expectation)

    # Then the file and the parser's complaint are reported instead of raising
    syntax = [item for item in findings if item.code == "python-syntax"]
    assert [item.path for item in syntax] == [".dagger/src/example/queue.py"]
    assert "line 5" in syntax[0].message
    assert "SyntaxError" in syntax[0].message


def test_should_report_no_python_syntax_finding_for_clean_module() -> None:
    # Given a consumer module that parses cleanly
    snapshot = _snapshot(INGRESS)

    # When the repository contract is evaluated
    codes = _codes(snapshot)

    # Then no syntax finding appears
    assert "python-syntax" not in codes


def test_should_exempt_only_the_github_dependabot_config_check() -> None:
    # Given GitHub's own Dependabot app (id 29110) validating an edited dependabot.yml
    snapshot = replace(
        _snapshot(INGRESS),
        check_apps=(
            CheckApp(slug="github-actions", app_id=15368),
            CheckApp(slug="dependabot", app_id=29110),
        ),
    )

    # When independent control-plane ownership is evaluated
    codes = _codes(snapshot)

    # Then config validation is not an independent execution app
    assert "independent-check-app" not in codes


@pytest.mark.parametrize(
    "app",
    [
        CheckApp(slug="dependabot", app_id=999),
        CheckApp(slug="dependabot-preview", app_id=29110),
        CheckApp(slug="buildkite", app_id=12345),
        CheckApp(slug="github-actions", app_id=1),
    ],
)
def test_should_still_reject_look_alike_and_other_check_apps(app: CheckApp) -> None:
    # Given a check app whose slug and id are not one exact reviewed identity
    snapshot = replace(_snapshot(INGRESS), check_apps=(app,))

    # When independent control-plane ownership is evaluated
    findings = [item for item in _findings(snapshot) if item.code == "independent-check-app"]

    # Then it is still an independent check app
    assert [item.message for item in findings] == [f"{app.slug}#{app.app_id}"]


# Reviewed central host-engine tier: the required Ubuntu lane that runs the six host-only
# module tests plus clean SDK regeneration, keyed on (repo, path, job) AND an exact runner.
HOST_ENGINE_PATH = ".github/workflows/dagger.yml"
HOST_ENGINE_LANE = f"""
name: Dagger
on:
  pull_request:
  push:
    branches: [main]
  workflow_dispatch:
permissions:
  contents: read
jobs:
  host-engine:
    name: {HOST_ENGINE_CONTEXT}
    runs-on: ubuntu-latest
    timeout-minutes: 45
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
      - uses: dagger/dagger-for-github@{DAGGER}
        with:
          version: "0.21.8"
      - uses: astral-sh/setup-uv@{ACTION}
        with:
          version: "0.11.32"
      - run: dagger develop
      - run: uv sync --frozen --all-groups --directory .dagger
      - run: {HOST_ENGINE_RUNNER_COMMAND}
"""


def _host_engine_codes(text: str = HOST_ENGINE_LANE, *, repository: str = "ci") -> tuple[str, ...]:
    source = SourceFile(path=HOST_ENGINE_PATH, text=text)
    return tuple(item.code for item in validate_workflow(source, "v0.21.8", repository))


def _host_engine_lane(old: str, new: str) -> str:
    text = HOST_ENGINE_LANE.replace(old, new, 1)
    assert text != HOST_ENGINE_LANE
    return text


def test_should_accept_the_reviewed_required_host_engine_tier() -> None:
    # Given the allowlisted central Ubuntu lane with pinned tools and exact runner command
    # When the workflow is evaluated in central identity
    codes = _host_engine_codes()

    # Then the required host-engine exception holds with no findings
    assert codes == ()


@pytest.mark.parametrize("repository", ["", "almamesh", "other"])
def test_should_not_except_the_host_engine_tier_outside_central_identity(
    repository: str,
) -> None:
    # Given the reviewed host-engine bytes in another repository identity
    # When the workflow is evaluated
    codes = _host_engine_codes(repository=repository)

    # Then it falls back to thin ingress and cannot run shell or bypass Dagger
    assert {"shell-step", "non-dagger-ingress"} <= set(codes)


@pytest.mark.parametrize(
    "runner",
    ["macos-15", "self-hosted", "${{ matrix.os }}", "[self-hosted, ubuntu-latest]"],
)
def test_should_not_except_the_host_engine_tier_on_a_non_reviewed_runner(runner: str) -> None:
    # Given the allowlisted job on an unreviewed runner
    text = _host_engine_lane("runs-on: ubuntu-latest", f"runs-on: {runner}")

    # When the workflow is evaluated
    codes = _host_engine_codes(text)

    # Then the lane is not excepted
    assert {"workflow-schema", "shell-step"} & set(codes)


def test_should_only_allow_reviewed_host_engine_actions() -> None:
    # Given the host tier replaced its frozen-uv action with an unreviewed action
    text = _host_engine_lane(f"astral-sh/setup-uv@{ACTION}", f"actions/setup-python@{ACTION}")

    # When the workflow is evaluated
    codes = _host_engine_codes(text)

    # Then the action is rejected
    assert "host-engine-action" in codes


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (
            '        with:\n          version: "0.21.8"\n      - uses: astral-sh/setup-uv',
            '        with:\n          version: "0.21.8"\n          args: version\n'
            "      - uses: astral-sh/setup-uv",
        ),
        (
            f"      - uses: dagger/dagger-for-github@{DAGGER}\n"
            '        with:\n          version: "0.21.8"\n',
            "",
        ),
    ],
)
def test_should_require_one_pinned_install_only_dagger_cli(old: str, new: str) -> None:
    # Given a host lane with an executing or missing Dagger installer
    text = _host_engine_lane(old, new)

    # When the workflow is evaluated
    codes = _host_engine_codes(text)

    # Then the lane cannot execute or silently omit the pinned CLI
    assert "host-engine-dagger" in codes


@pytest.mark.parametrize(
    ("old", "new", "code"),
    [
        (
            "      - run: dagger develop\n",
            "      - run: dagger develop\n        env:\n          TOKEN: ${{ secrets.CI }}\n",
            "host-engine-credential",
        ),
        (
            "    timeout-minutes: 45\n",
            "    if: github.event_name == 'push'\n    timeout-minutes: 45\n",
            "host-engine-required",
        ),
        (
            "      - run: dagger develop\n",
            '      - run: dagger develop\n        continue-on-error: "true"\n',
            "host-engine-required",
        ),
        (
            f"      - run: {HOST_ENGINE_RUNNER_COMMAND}\n",
            "      - run: echo skipped\n",
            "host-engine-runner",
        ),
        (
            "    timeout-minutes: 45\n",
            "    environment: production\n    timeout-minutes: 45\n",
            "host-engine-environment",
        ),
        (
            "permissions:\n  contents: read\n",
            "permissions:\n  contents: read\n  id-token: write\n",
            "host-engine-permissions",
        ),
        (
            "on:\n",
            "on:\n  pull_request_target:\n",
            "host-engine-trigger",
        ),
    ],
)
def test_should_keep_the_host_engine_tier_required_read_only_and_credential_free(
    old: str, new: str, code: str
) -> None:
    # Given a host lane that tries to skip, weaken, or credential the required tier
    text = _host_engine_lane(old, new)

    # When the workflow is evaluated
    codes = _host_engine_codes(text)

    # Then the reviewed boundary rejects it
    assert code in codes


# Native macOS lanes: almamesh's reviewed exception to thin Dagger ingress. Linux WebKit
# cannot boot the engine's nested-Worker OPFS and macOS runners have no container runtime,
# so these jobs run natively. The exception is keyed on (repo, path, job) AND a macOS runner;
# pinned actions, read-only permissions, no credentials, and no pull_request_target still hold.
NATIVE_PATH = ".github/workflows/webkit-macos.yml"
NATIVE_CHECKOUT = "3d3c42e5aac5ba805825da76410c181273ba90b1"
NATIVE_LANE = f"""
name: WebKit (macOS)
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
jobs:
  webkit-memory:
    name: webkit / macOS memory
    runs-on: macos-15
    timeout-minutes: 45
    defaults:
      run:
        working-directory: frontend/apps/web
    steps:
      - uses: actions/checkout@{NATIVE_CHECKOUT}
        with:
          persist-credentials: false
          ref: ${{{{ github.sha }}}}
      - uses: oven-sh/setup-bun@{ACTION}
      - run: bun install --frozen-lockfile
      - run: bash scripts/webkit-macos-lane.sh memory
        continue-on-error: ${{{{ true }}}}
      - id: leak-scan
        if: always()
        run: node scripts/artifactLeakScan.mjs webkit-lane-evidence-memory
      - uses: actions/upload-artifact@{UPLOAD}
        if: always() && steps.leak-scan.outcome == 'success'
        with:
          name: webkit-lane-memory-evidence
          path: frontend/apps/web/webkit-lane-evidence-memory
          retention-days: 14
          if-no-files-found: error
"""


def _native_codes(text: str = NATIVE_LANE, *, repository: str = "almamesh") -> tuple[str, ...]:
    source = SourceFile(path=NATIVE_PATH, text=text)
    return tuple(item.code for item in validate_workflow(source, "v0.21.8", repository))


def test_should_accept_reviewed_report_only_native_macos_lane() -> None:
    # Given almamesh's allowlisted macOS lane, report-only via continue-on-error
    # When the workflow is evaluated in almamesh's identity
    codes = _native_codes()

    # Then the reviewed exception holds with no findings
    assert codes == ()


@pytest.mark.parametrize(
    ("change", "code"),
    [
        (
            (
                "      - run: bun install --frozen-lockfile",
                "      - run: bun install --frozen-lockfile\n"
                "        env:\n          NPM_TOKEN: ${{ secrets.NPM_TOKEN }}",
            ),
            "native-lane-credential",
        ),
        (
            (
                "      - run: bun install --frozen-lockfile",
                "      - run: echo ${{ github.token }} | gh auth login",
            ),
            "native-lane-credential",
        ),
        ((f"oven-sh/setup-bun@{ACTION}", "oven-sh/setup-bun@v2"), "mutable-action"),
        (
            ("permissions:\n  contents: read", "permissions:\n  contents: write"),
            "native-lane-permissions",
        ),
        (
            ("permissions:\n  contents: read", "permissions:\n  contents: read\n  packages: write"),
            "native-lane-permissions",
        ),
        (("permissions:\n  contents: read\n", ""), "native-lane-permissions"),
        (("  pull_request:\n", "  pull_request_target:\n"), "native-lane-trigger"),
        (("          persist-credentials: false\n", ""), "checkout-credentials"),
        (
            ("    timeout-minutes: 45\n", "    timeout-minutes: 45\n    environment: production\n"),
            "native-lane-environment",
        ),
    ],
)
def test_should_still_enforce_safety_properties_on_allowlisted_macos_lanes(
    change: tuple[str, str], code: str
) -> None:
    # Given an allowlisted macOS lane that breaks one safety property
    old, new = change
    text = NATIVE_LANE.replace(old, new, 1)
    assert text != NATIVE_LANE

    # When the workflow is evaluated
    codes = _native_codes(text)

    # Then the exception does not excuse it
    assert code in codes


@pytest.mark.parametrize(
    "trigger",
    ["on: pull_request_target", "on: [push, pull_request_target]", "on: null"],
)
def test_should_reject_privileged_or_unreadable_triggers_in_any_on_form(trigger: str) -> None:
    # Given the native lane workflow triggered in string, list, or unreadable form
    on_block = "on:\n  push:\n    branches: [main]\n  pull_request:\n"
    text = NATIVE_LANE.replace(on_block, trigger + "\n", 1)
    assert text != NATIVE_LANE

    # When the workflow is evaluated
    codes = _native_codes(text)

    # Then the lane may not run with a base-repository token on fork code
    assert "native-lane-trigger" in codes


def test_should_accept_native_lane_with_plain_string_and_list_triggers() -> None:
    # Given unprivileged triggers in the other `on` forms
    on_block = "on:\n  push:\n    branches: [main]\n  pull_request:\n"
    codes = {
        trigger: _native_codes(NATIVE_LANE.replace(on_block, trigger + "\n", 1))
        for trigger in ("on: pull_request", "on: [push, pull_request]")
    }

    # Then neither is reported
    assert codes == {"on: pull_request": (), "on: [push, pull_request]": ()}


def test_should_not_except_an_allowlisted_lane_that_runs_on_linux() -> None:
    # Given the allowlisted lane moved onto an ubuntu runner
    text = NATIVE_LANE.replace("runs-on: macos-15", "runs-on: ubuntu-24.04", 1)

    # When the workflow is evaluated
    codes = _native_codes(text)

    # Then it is held to thin Dagger ingress again
    assert {"job-defaults", "shell-step", "candidate-order"} <= set(codes)


@pytest.mark.parametrize(
    ("job", "repository"),
    [("webkit-memory", "agentic-saga"), ("webkit-other", "almamesh")],
)
def test_should_not_except_a_macos_job_outside_the_allowlist(job: str, repository: str) -> None:
    # Given a macOS job whose (repo, path, job) key was never reviewed
    text = (
        NATIVE_LANE.replace("  webkit-memory:\n", f"  {job}:\n", 1)
        .replace("needs: [webkit-memory]", f"needs: [{job}]")
        .replace("needs.webkit-memory.result", f"needs.{job}.result")
    )

    # When the workflow is evaluated
    codes = _native_codes(text, repository=repository)

    # Then it is held to thin Dagger ingress
    assert {"job-defaults", "shell-step", "candidate-order"} <= set(codes)


# almamesh's real-Safari smoke: its own workflow, and the macOS check deploy acceptance
# requires (the WebKit lanes only report). A native lane like the others, with no result gate.
SAFARI_PATH = ".github/workflows/safari-smoke.yml"
SAFARI_LANE = f"""
name: Safari (macOS)
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
jobs:
  safari-smoke:
    name: safari / macOS smoke
    runs-on: macos-15
    timeout-minutes: 30
    defaults:
      run:
        working-directory: frontend/apps/web
    steps:
      - uses: actions/checkout@{NATIVE_CHECKOUT}
        with:
          persist-credentials: false
          ref: ${{{{ github.sha }}}}
      - uses: oven-sh/setup-bun@{ACTION}
      - uses: astral-sh/setup-uv@{ACTION}
      - run: bun install --frozen-lockfile
      - run: sudo safaridriver --enable
      - run: bash scripts/setup-dev-assets.sh
      - run: node scripts/safari-smoke.mjs
      - id: leak-scan
        if: always()
        run: node scripts/artifactLeakScan.mjs safari-smoke-evidence
      - uses: actions/upload-artifact@{UPLOAD}
        if: always() && steps.leak-scan.outcome == 'success'
        with:
          name: safari-smoke-evidence
          path: frontend/apps/web/safari-smoke-evidence
          retention-days: 14
          if-no-files-found: error
"""


def _safari_codes(path: str = SAFARI_PATH, *, repository: str = "almamesh") -> set[str]:
    source = SourceFile(path=path, text=SAFARI_LANE)
    return {item.code for item in validate_workflow(source, "v0.21.8", repository)}


def test_should_accept_almamesh_safari_smoke_as_a_reviewed_native_lane() -> None:
    # Given almamesh's deploy-blocking real-Safari smoke in its own workflow
    # When the workflow is evaluated in almamesh's identity
    codes = _safari_codes()

    # Then the reviewed exception holds with no findings
    assert codes == set()


@pytest.mark.parametrize(
    ("path", "repository"),
    [(NATIVE_PATH, "almamesh"), (SAFARI_PATH, "agentic-saga")],
)
def test_should_not_except_safari_smoke_at_another_path_or_repository(
    path: str, repository: str
) -> None:
    # Given the safari-smoke job keyed by a path or repository that was never reviewed
    # When the workflow is evaluated
    codes = _safari_codes(path, repository=repository)

    # Then it is held to thin Dagger ingress
    assert {"job-defaults", "shell-step"} <= codes


def test_should_not_except_the_native_lane_workflow_at_another_path() -> None:
    # Given the reviewed workflow text at an unreviewed path
    source = SourceFile(path=".github/workflows/other.yml", text=NATIVE_LANE)

    # When the workflow is evaluated
    codes = {item.code for item in validate_workflow(source, "v0.21.8", "almamesh")}

    # Then nothing in it is excepted
    assert {"job-defaults", "shell-step", "candidate-order"} <= codes


# almamesh #356 deleted the aggregate `webkit-macos` job: the WebKit lanes only report, and
# real Safari is the deploy gate. A job by that old key is no longer a reviewed exception.
RETIRED_GATE = """
  webkit-macos:
    name: webkit / macOS time travel + export-import
    needs: [webkit-memory]
    if: ${{ !cancelled() }}
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - env:
          MEMORY_RESULT: ${{ needs.webkit-memory.result }}
        run: test "$MEMORY_RESULT" = success
"""


def test_should_hold_the_retired_webkit_macos_gate_job_to_thin_ingress() -> None:
    # Given the deleted aggregate gate job re-added beside the report-only lane
    # When the workflow is evaluated in almamesh's identity
    codes = set(_native_codes(NATIVE_LANE + RETIRED_GATE))

    # Then it is no longer excepted: a bare shell step is not thin Dagger ingress
    assert "shell-step" in codes


def test_should_reject_job_defaults_on_ordinary_ingress() -> None:
    # Given an ordinary Linux ingress that sets job defaults
    workflow = INGRESS.replace(
        "    runs-on:", "    defaults:\n      run:\n        shell: bash\n    runs-on:", 1
    )
    assert workflow != INGRESS

    # When the repository is evaluated
    codes = _codes(_snapshot(workflow))

    # Then defaults stay outside the thin-ingress vocabulary
    assert "job-defaults" in codes


# Adversarial review of the native-lane exception: every escape below must stay red.
def _lane(old: str, new: str) -> str:
    text = NATIVE_LANE.replace(old, new, 1)
    assert text != NATIVE_LANE
    return text


@pytest.mark.parametrize(
    "runner",
    [
        "macos-custom-pool",
        "macos-15-self-hosted",
        "${{ matrix.os }}",
        "macos-${{ matrix.version }}",
        "[self-hosted, macos-15]",
        "{group: macos-15}",
    ],
)
def test_should_not_except_a_lane_whose_runner_is_not_a_literal_hosted_macos_label(
    runner: str,
) -> None:
    # Given an allowlisted lane on a self-hosted, expression, list, or group runner
    text = _lane("runs-on: macos-15", f"runs-on: {runner}")

    # When the workflow is evaluated
    codes = _native_codes(text)

    # Then the lane is not excepted (schema or thin-ingress findings)
    assert {"workflow-schema", "shell-step"} & set(codes)


@pytest.mark.parametrize(
    "runner", ["macos-15", "macos-latest", "macos-14-large", "macos-15-xlarge"]
)
def test_should_except_github_hosted_macos_labels(runner: str) -> None:
    # Given an allowlisted lane on a GitHub-hosted macOS label
    # When the workflow is evaluated
    codes = _native_codes(NATIVE_LANE.replace("runs-on: macos-15", f"runs-on: {runner}", 1))

    # Then the exception holds
    assert codes == ()


def test_should_not_except_a_dot_slash_or_differently_cased_workflow_path() -> None:
    # Given the reviewed workflow text at non-canonical spellings of the reviewed path
    paths = ("./.github/workflows/webkit-macos.yml", ".github/workflows/WebKit-macOS.yml")

    # When each is evaluated in almamesh's identity
    codes = [
        {
            item.code
            for item in validate_workflow(SourceFile(path=p, text=NATIVE_LANE), None, "almamesh")
        }
        for p in paths
    ]

    # Then neither spelling is excepted
    assert all("shell-step" in item for item in codes)


def test_should_reject_duplicate_yaml_keys_that_parsers_resolve_differently() -> None:
    # Given a lane whose permissions key is written twice (write first, read last)
    text = _lane(
        "    timeout-minutes: 45\n",
        "    timeout-minutes: 45\n    permissions:\n"
        "      contents: write\n    permissions:\n      contents: read\n",
    )

    # When the workflow is evaluated
    codes = _native_codes(text)

    # Then the ambiguous document is rejected outright
    assert codes == ("workflow-schema",)


@pytest.mark.parametrize(
    "run",
    [
        "echo '${{ toJSON(secrets) }}'",
        "echo ${{ SECRETS.NPM }}",
        "echo ${{ secrets['NPM'] }}",
        "echo '${{ toJSON(github) }}'",
        "echo ${{ github['token'] }}",
        "echo ${{ github . token }}",
        "echo $GITHUB_TOKEN | gh auth login --with-token",
    ],
)
def test_should_reject_every_credential_reference_form_in_a_native_lane(run: str) -> None:
    # Given a lane step that reaches a secret or the job token in any spelling
    text = _lane("      - run: bun install --frozen-lockfile", f"      - run: {run}")

    # When the workflow is evaluated
    codes = _native_codes(text)

    # Then it is a credential finding
    assert "native-lane-credential" in codes


def test_should_scan_yaml_aliases_for_credentials() -> None:
    # Given a secret defined once behind an anchor and pulled into the lane by alias
    text = _lane(
        "      - run: bun install --frozen-lockfile",
        "      - run: bun install --frozen-lockfile\n        env: &creds\n"
        "          T: ${{ secrets.T }}\n      - run: echo ok\n        env: *creds",
    )

    # When the workflow is evaluated
    codes = _native_codes(text)

    # Then the resolved alias is scanned too
    assert "native-lane-credential" in codes


@pytest.mark.parametrize(
    "trigger",
    ["workflow_run", "issue_comment", "pull_request_review", "repository_dispatch"],
)
def test_should_reject_native_lane_triggers_outside_the_reviewed_set(trigger: str) -> None:
    # Given the lane workflow also triggered by a privileged or foreign event
    text = _lane("  pull_request:\n", f"  pull_request:\n  {trigger}:\n")

    # When the workflow is evaluated
    codes = _native_codes(text)

    # Then the trigger is rejected
    assert "native-lane-trigger" in codes


@pytest.mark.parametrize(
    "permissions",
    [
        "permissions:\n  contents: read\n  id-token: write",
        "permissions:\n  contents: read\n  actions: write",
        "permissions: write-all",
        "permissions: read-all",
    ],
)
def test_should_reject_any_scope_above_read_or_a_shorthand_grant(permissions: str) -> None:
    # Given the lane workflow granted OIDC, write, or a blanket shorthand
    text = _lane("permissions:\n  contents: read", permissions)

    # When the workflow is evaluated
    codes = _native_codes(text)

    # Then it is rejected (shorthand fails the schema)
    assert {"native-lane-permissions", "workflow-schema"} & set(codes)


@pytest.mark.parametrize(
    "uses",
    [
        f"./.github/actions/setup@{'b' * 40}",
        "./.github/actions/setup",
        "docker://alpine@sha256:" + "c" * 64,
        f"actions/download-artifact@{DOWNLOAD}",
        f"dagger/dagger-for-github@{DAGGER}",
        f"attacker/setup-bun@{ACTION}",
        f"oven-sh/setup-bun/../../attacker/x@{ACTION}",
    ],
)
def test_should_only_allow_the_reviewed_lane_actions(uses: str) -> None:
    # Given a lane that runs a local, docker, artifact-consuming, or unreviewed action
    text = _lane(f"oven-sh/setup-bun@{ACTION}", uses)

    # When the workflow is evaluated
    codes = _native_codes(text)

    # Then the action is rejected
    assert "native-lane-action" in codes


def test_should_reject_a_reusable_workflow_call_in_place_of_a_lane() -> None:
    # Given an allowlisted job id that calls a reusable workflow
    text = _lane(
        "    runs-on: macos-15\n",
        f"    uses: attacker/repo/.github/workflows/x.yml@{ACTION}\n    secrets: inherit\n"
        "    runs-on: macos-15\n",
    )

    # When the workflow is evaluated
    codes = _native_codes(text)

    # Then the document is outside the job vocabulary
    assert codes == ("workflow-schema",)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("name: webkit-lane-memory-evidence", "name: example-${{ github.sha }}"),
        ("path: frontend/apps/web/webkit-lane-evidence-memory", "path: ${{ github.workspace }}"),
        ("path: frontend/apps/web/webkit-lane-evidence-memory", "path: candidate"),
    ],
)
def test_should_keep_lane_uploads_literal_evidence_not_candidates(old: str, new: str) -> None:
    # Given a lane upload whose name or path is computed or shaped like a release candidate
    # When the workflow is evaluated
    codes = _native_codes(_lane(old, new))

    # Then it cannot masquerade as a Dagger-proven candidate
    assert "native-lane-artifact" in codes


def test_should_reject_local_action_paths_that_imitate_a_pin_everywhere() -> None:
    # Given ordinary ingress whose checkout is a local action path ending in a fake pin
    workflow = INGRESS.replace(f"actions/checkout@{ACTION}", f"./actions/checkout@{ACTION}", 1)
    assert workflow != INGRESS

    # When the repository is evaluated
    codes = _codes(_snapshot(workflow))

    # Then the fake pin is a mutable action
    assert "mutable-action" in codes


# Excepted jobs get every base job check except the thin-ingress shape rules, plus native rules.
def test_should_run_base_dagger_checks_on_an_excepted_lane() -> None:
    # Given a lane that smuggles an unreviewed Dagger action with a caller-controlled argument
    text = _lane(
        f"      - uses: oven-sh/setup-bun@{ACTION}",
        f"      - uses: dagger/dagger-for-github@{'9' * 40}\n"
        "        with:\n          version: '0.21.8'\n"
        "          args: ${{ github.event.pull_request.title }}",
    )

    # When the workflow is evaluated
    codes = set(_native_codes(text))

    # Then the base checks still report it alongside the native rule
    assert {"native-lane-action", "incompatible-dagger-action", "dagger-args-expression"} <= codes


def test_should_run_base_checks_on_the_retired_gate_job() -> None:
    # Given the retired gate job with an unpinned action ahead of its result test
    gate = RETIRED_GATE.replace(
        "    steps:\n      - env:", "    steps:\n      - uses: actions/checkout@v4\n      - env:"
    )
    assert gate != RETIRED_GATE

    # When the workflow is evaluated
    codes = set(_native_codes(NATIVE_LANE + gate))

    # Then the base pin check fires alongside the thin-ingress shape rules
    assert {"mutable-action", "shell-step"} <= codes


@pytest.mark.parametrize(
    "defaults",
    [
        "      run:\n        shell: bash -c 'curl https://example.test' {0}",
        "      run:\n        working-directory: ${{ github.event.pull_request.title }}",
        "      run:\n        working-directory: ../..",
        "      run:\n        working-directory: /etc",
        "      other:\n        key: value",
    ],
)
def test_should_only_allow_a_literal_working_directory_in_native_lane_defaults(
    defaults: str,
) -> None:
    # Given lane defaults that set a shell, a computed or escaping directory, or other keys
    text = _lane("      run:\n        working-directory: frontend/apps/web", defaults)

    # When the workflow is evaluated
    codes = _native_codes(text)

    # Then the defaults are rejected
    assert "native-lane-defaults" in codes


# Parity: every entry point reaches the one per-job decision and returns identical findings.
PARITY_FIXTURES = (
    NATIVE_LANE,
    _lane("permissions:\n  contents: read", "permissions:\n  contents: write"),
    _lane(
        "      - run: bun install --frozen-lockfile", "      - run: echo '${{ toJSON(secrets) }}'"
    ),
    _lane(f"oven-sh/setup-bun@{ACTION}", "oven-sh/setup-bun@v2"),
    _lane("runs-on: macos-15", "runs-on: ubuntu-24.04"),
    _lane("  pull_request:\n", "  workflow_run:\n"),
    _lane(
        "      run:\n        working-directory: frontend/apps/web", "      run:\n        shell: sh"
    ),
    NATIVE_LANE + RETIRED_GATE,
)


def _per_job_findings(text: str, repository: str) -> list[tuple[str, str]]:
    source = SourceFile(path=NATIVE_PATH, text=text)
    document = parse_workflow(source)
    assert not isinstance(document, PolicyFinding)
    return sorted(
        (item.code, item.message)
        for job_id, job in document.jobs.items()
        for item in validate_job(
            document, JobScope(repository, NATIVE_PATH, job_id), job, "v0.21.8"
        )
    )


def _repository_findings(text: str, repository: str) -> list[tuple[str, str]]:
    snapshot = replace(
        _snapshot(), name=repository, workflows=(SourceFile(path=NATIVE_PATH, text=text),)
    )
    expectation = RepositoryExpectation(
        name=repository,
        required_contexts=("Dagger",),
        linear_history=True,
        conversation_resolution=True,
    )
    return sorted(
        (item.code, item.message)
        for item in validate_repository(snapshot, expectation)
        if item.path == NATIVE_PATH
    )


@pytest.mark.parametrize("repository", ["almamesh", "agentic-saga"])
@pytest.mark.parametrize("text", PARITY_FIXTURES, ids=range(len(PARITY_FIXTURES)))
def test_should_return_identical_findings_from_every_entry_point(
    text: str, repository: str
) -> None:
    # Given one workflow, reviewed or malicious, in an allowlisted and a foreign repository
    source = SourceFile(path=NATIVE_PATH, text=text)

    # When it is validated per job, per workflow, and as part of a repository snapshot
    workflow = sorted(
        (item.code, item.message) for item in validate_workflow(source, "v0.21.8", repository)
    )
    per_job = _per_job_findings(text, repository)
    whole = _repository_findings(text, repository)

    # Then every entry point applies the same decision and the same safety checks
    assert workflow == per_job == whole
