from __future__ import annotations

import base64
import json
import textwrap
from dataclasses import dataclass, field
from types import TracebackType
from urllib.request import Request

import pytest

from ci.fleet import expectation_for, scan_repository
from ci.fleet_policy import (
    CheckApp,
    PendingCheck,
    PendingWorkflowRun,
    PreviousMain,
    RepositoryExpectation,
)
from ci.github_fleet import (
    RETRY_ATTEMPTS,
    FleetAccessError,
    GitHubHttpTransport,
    HttpResponse,
    OpenedResponse,
    read_repository,
    retry_after_seconds,
)

SHA = "a" * 40
FINISHED = "2026-09-07T12:00:00Z"
PYTHON_LOCK = """
version = 1

[[package]]
name = "dagger-io"
version = "0.0.0"
source = { editable = "sdk" }
"""


@dataclass(frozen=True)
class FakeTransport:
    """Return exact fixture responses for one authoritative read."""

    responses: dict[str, HttpResponse]

    def get(self, path: str) -> HttpResponse:
        return self.responses.get(path, HttpResponse(status=404, body="{}"))


@dataclass
class MovingMainTransport:
    """Move main only when the authoritative reader performs its final reread."""

    responses: dict[str, HttpResponse]
    main_reads: int = 0

    def get(self, path: str) -> HttpResponse:
        if path != "repos/gainratio/example/commits/main":
            return self.responses.get(path, HttpResponse(status=404, body="{}"))
        self.main_reads += 1
        return _json({"sha": SHA if self.main_reads == 1 else "f" * 40})


def _json(value: object, status: int = 200) -> HttpResponse:
    return HttpResponse(status=status, body=json.dumps(value))


def _content(path: str, text: str) -> HttpResponse:
    encoded = base64.b64encode(text.encode()).decode()
    wrapped = textwrap.fill(encoded, width=12)
    return _json({"type": "file", "path": path, "encoding": "base64", "content": wrapped})


def _responses() -> dict[str, HttpResponse]:
    base = "repos/gainratio/example"
    workflow = ".github/workflows/dagger.yml"
    module = "dagger/src/index.ts"
    config = "dagger.json"
    foundation_sha = "b" * 40
    foundation = "modules/portfolio-foundation/dagger.json"
    dependency = f"github.com/hseshadr/ci/modules/portfolio-foundation@{foundation_sha}"
    return {
        f"{base}/commits/main": _json({"sha": SHA}),
        f"{base}/git/trees/{SHA}?recursive=1": _json(
            {
                "sha": SHA,
                "truncated": False,
                "tree": [
                    {"path": workflow, "type": "blob"},
                    {"path": module, "type": "blob"},
                    {"path": config, "type": "blob"},
                    {"path": ".dagger/uv.lock", "type": "blob"},
                ],
            }
        ),
        f"{base}/contents/{workflow}?ref={SHA}": _content(workflow, "name: Dagger"),
        f"{base}/contents/{module}?ref={SHA}": _content(module, "source: dagger.Directory"),
        f"{base}/contents/{config}?ref={SHA}": _content(
            config,
            json.dumps(
                {
                    "name": "example",
                    "engineVersion": "v0.21.8",
                    "sdk": {"source": "python"},
                    "dependencies": [
                        {"name": "foundation", "source": dependency, "pin": foundation_sha}
                    ],
                    "source": ".dagger",
                }
            ),
        ),
        f"repos/hseshadr/ci/contents/{foundation}?ref={foundation_sha}": _content(
            foundation,
            json.dumps(
                {
                    "name": "portfolio-foundation",
                    "engineVersion": "v0.21.8",
                    "sdk": {"source": "python"},
                    "source": ".dagger",
                }
            ),
        ),
        f"{base}/contents/.dagger/uv.lock?ref={SHA}": _content(".dagger/uv.lock", PYTHON_LOCK),
        (
            f"repos/hseshadr/ci/contents/modules/portfolio-foundation/"
            f".dagger/uv.lock?ref={foundation_sha}"
        ): _content("modules/portfolio-foundation/.dagger/uv.lock", PYTHON_LOCK),
        f"{base}/branches/main/protection": _json(
            {
                "required_status_checks": {
                    "strict": True,
                    "checks": [{"context": "Dagger", "app_id": 15368}],
                },
                "enforce_admins": {"enabled": True},
                "required_pull_request_reviews": {"required_approving_review_count": 0},
                "required_conversation_resolution": {"enabled": True},
                "required_linear_history": {"enabled": True},
                "allow_force_pushes": {"enabled": False},
                "allow_deletions": {"enabled": False},
            }
        ),
        f"{base}/commits/{SHA}/check-runs?per_page=100&page=1": _json(
            {
                "total_count": 2,
                "check_runs": [
                    {
                        "name": "Dagger",
                        "head_sha": SHA,
                        "status": "completed",
                        "conclusion": "success",
                        "completed_at": FINISHED,
                        "app": {"id": 15368, "slug": "github-actions"},
                    },
                    {
                        "name": "GitGuardian Security Checks",
                        "head_sha": SHA,
                        "status": "completed",
                        "conclusion": "success",
                        "completed_at": FINISHED,
                        "app": {"id": 123, "slug": "gitguardian"},
                    },
                ],
            }
        ),
        f"{base}/actions/runs?head_sha={SHA}&per_page=100&page=1": _json(
            {
                "total_count": 1,
                "workflow_runs": [{"head_sha": SHA, "status": "completed"}],
            }
        ),
        f"{base}/code-scanning/default-setup": _json({"state": "not-configured"}),
        f"{base}/environments?per_page=100": _json(
            {
                "total_count": 1,
                "environments": [
                    {
                        "name": "production",
                        "deployment_branch_policy": {
                            "protected_branches": False,
                            "custom_branch_policies": True,
                        },
                    }
                ],
            }
        ),
        f"{base}/environments/production/deployment-branch-policies?per_page=100": _json(
            {"total_count": 1, "branch_policies": [{"name": "main", "type": "branch"}]}
        ),
        f"{base}/actions/secrets?per_page=100": _json(
            {"total_count": 1, "secrets": [{"name": "PORTFOLIO_PAT"}]}
        ),
        f"{base}/environments/production/secrets?per_page=100": _json(
            {
                "total_count": 2,
                "secrets": [
                    {"name": "CLOUDFLARE_ACCOUNT_ID"},
                    {"name": "CLOUDFLARE_API_TOKEN"},
                ],
            }
        ),
    }


@dataclass(frozen=True)
class FakeOpenedResponse:
    """Behave like one successful urllib response."""

    status: int
    body: bytes
    headers: dict[str, str] = field(default_factory=dict)

    def read(self) -> bytes:
        return self.body

    def __enter__(self) -> FakeOpenedResponse:
        return self

    def __exit__(
        self,
        error_type: type[BaseException] | None,
        error: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        return None


@dataclass
class RecordingOpener:
    """Capture one request while returning deterministic bytes."""

    response: FakeOpenedResponse
    authorization: str = ""
    url: str = ""
    method: str = ""

    def open(self, request: Request) -> OpenedResponse:
        self.authorization = request.get_header("Authorization") or ""
        self.url = request.full_url
        self.method = request.get_method()
        return self.response


@dataclass
class SequenceOpener:
    """Return a scripted sequence of responses or transport failures."""

    responses: list[FakeOpenedResponse | Exception]
    requests: list[tuple[str, str]] = field(default_factory=list)

    def open(self, request: Request) -> OpenedResponse:
        self.requests.append((request.get_method(), request.full_url))
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def test_should_build_exact_snapshot_when_authoritative_endpoints_are_complete() -> None:
    # Given complete exact-main source, protection, checks, and CodeQL responses
    transport = FakeTransport(_responses())

    # When the repository is read through the typed boundary
    snapshot = read_repository(transport, "gainratio", "example")

    # Then identity and app-bound evidence remain exact
    assert snapshot.sha == SHA
    assert snapshot.protection.checks[0].app_id == 15368
    assert snapshot.check_runs[0].head_sha == SHA
    assert snapshot.codeql_default_state == "not-configured"
    assert snapshot.modules[0].path == "dagger/src/index.ts"


def test_should_read_exact_recursive_module_and_environment_metadata() -> None:
    # Given exact-main config plus one immutable shared dependency and name-only secrets
    transport = FakeTransport(_responses())

    # When the authoritative repository boundary is read
    snapshot = read_repository(transport, "gainratio", "example")

    # Then the graph, main-only production boundary, and secret names remain typed
    assert tuple(config.name for config in snapshot.dagger_configs) == (
        "example",
        "portfolio-foundation",
    )
    assert snapshot.dagger_configs[1].identity.endswith("@" + "b" * 40)
    assert snapshot.repository_secret_names == ("PORTFOLIO_PAT",)
    assert snapshot.environments[0].branch_names == ("main",)
    assert snapshot.environments[0].secret_names == (
        "CLOUDFLARE_ACCOUNT_ID",
        "CLOUDFLARE_API_TOKEN",
    )
    assert snapshot.dagger_configs[0].generated_lock is not None
    assert snapshot.dagger_configs[0].generated_lock.path == ".dagger/uv.lock"
    assert snapshot.dagger_configs[0].dependencies[0].pin == "b" * 40


def test_should_preserve_unsupported_sdk_without_inventing_lock_metadata() -> None:
    # Given exact dagger.json selects an SDK whose generated lock contract is not reviewed
    responses = _responses()
    path = f"repos/gainratio/example/contents/dagger.json?ref={SHA}"
    payload = json.loads(responses[path].body)
    config = json.loads(base64.b64decode("".join(payload["content"].splitlines())).decode())
    config["sdk"] = {"source": "go"}
    responses[path] = _content("dagger.json", json.dumps(config))

    # When the typed reader assembles exact SDK evidence
    snapshot = read_repository(FakeTransport(responses), "gainratio", "example")

    # Then policy receives the unsupported SDK without fabricated generated metadata
    assert snapshot.dagger_configs[0].sdk == "go"
    assert snapshot.dagger_configs[0].generated_lock is None


def test_should_parse_in_progress_checks_without_treating_them_as_green() -> None:
    # Given GitHub reports an in-progress exact-main check with no conclusion yet
    responses = _responses()
    path = f"repos/gainratio/example/commits/{SHA}/check-runs?per_page=100&page=1"
    payload = json.loads(responses[path].body)
    payload["total_count"] = 3
    payload["check_runs"].append(
        {
            "name": "Dagger fleet policy",
            "head_sha": SHA,
            "status": "in_progress",
            "conclusion": None,
            "completed_at": None,
            "app": {"id": 999, "slug": "untrusted-app"},
        }
    )
    responses[path] = _json(payload)
    responses.update(_previous_main(conclusion="success"))

    # When the authoritative boundary parses the live check page
    snapshot = read_repository(FakeTransport(responses), "gainratio", "example")

    # Then unfinished work cannot satisfy a green check, but its app remains observable
    assert all(run.name != "Dagger fleet policy" for run in snapshot.check_runs)
    assert CheckApp(slug="untrusted-app", app_id=999) in snapshot.check_apps
    assert (
        PendingCheck(name="Dagger fleet policy", app_id=999, head_sha=SHA)
        in snapshot.pending_check_runs
    )


def test_should_name_minimal_scope_when_protection_read_is_forbidden() -> None:
    # Given a token that can read source but not effective protection
    responses = _responses()
    responses["repos/gainratio/example/branches/main/protection"] = _json(
        {"message": "forbidden detail must stay private"}, status=403
    )

    # When the authoritative reader reaches the protected endpoint
    with pytest.raises(FleetAccessError) as caught:
        read_repository(FakeTransport(responses), "gainratio", "example")

    # Then it retains permission guidance without reflecting arbitrary provider text
    assert str(caught.value) == (
        "GitHub 403 for repos/gainratio/example/branches/main/protection; "
        "token requires Administration:read"
    )


def test_should_fail_closed_when_tree_or_check_page_is_incomplete() -> None:
    # Given GitHub signals that source or check evidence was truncated
    responses = _responses()
    responses[f"repos/gainratio/example/git/trees/{SHA}?recursive=1"] = _json(
        {"sha": SHA, "truncated": True, "tree": []}
    )

    # When the repository read cannot prove completeness
    with pytest.raises(FleetAccessError, match="incomplete"):
        read_repository(FakeTransport(responses), "gainratio", "example")


def test_should_fail_closed_when_exact_check_page_omits_runs() -> None:
    # Given GitHub's exact-main check count exceeds the returned bounded page
    responses = _responses()
    path = f"repos/gainratio/example/commits/{SHA}/check-runs?per_page=100&page=1"
    payload = json.loads(responses[path].body)
    payload["total_count"] += 1
    responses[path] = _json(payload)

    # When the repository reader cannot prove the complete check set
    with pytest.raises(FleetAccessError, match="incomplete authoritative check runs"):
        read_repository(FakeTransport(responses), "gainratio", "example")


def _check_run(name: str, app_id: int, slug: str) -> dict[str, object]:
    return {
        "name": name,
        "head_sha": SHA,
        "status": "completed",
        "conclusion": "success",
        "completed_at": FINISHED,
        "app": {"id": app_id, "slug": slug},
    }


def _workflow_run(status: str, head_sha: str = SHA) -> dict[str, object]:
    return {"head_sha": head_sha, "status": status}


def test_should_read_every_exact_check_page_before_judging_required_context() -> None:
    # Given exact main has more than one page of check runs and Dagger is on page 2
    responses = _responses()
    first = f"repos/gainratio/example/commits/{SHA}/check-runs?per_page=100&page=1"
    second = f"repos/gainratio/example/commits/{SHA}/check-runs?per_page=100&page=2"
    responses[first] = _json(
        {
            "total_count": 101,
            "check_runs": [
                _check_run("GitGuardian Security Checks", 123, "gitguardian") for _ in range(100)
            ],
        }
    )
    responses[second] = _json(
        {"total_count": 101, "check_runs": [_check_run("Dagger", 15368, "github-actions")]}
    )

    # When the repository reader follows the authoritative count across pages
    snapshot = read_repository(FakeTransport(responses), "gainratio", "example")

    # Then the required context from the final page is part of exact-main evidence
    assert [run.name for run in snapshot.check_runs if run.name == "Dagger"] == ["Dagger"]


def test_should_fail_closed_when_check_count_changes_between_pages() -> None:
    # Given GitHub changes its reported total while the reader paginates check runs
    responses = _responses()
    first = f"repos/gainratio/example/commits/{SHA}/check-runs?per_page=100&page=1"
    second = f"repos/gainratio/example/commits/{SHA}/check-runs?per_page=100&page=2"
    responses[first] = _json(
        {
            "total_count": 101,
            "check_runs": [
                _check_run("GitGuardian Security Checks", 123, "gitguardian") for _ in range(100)
            ],
        }
    )
    responses[second] = _json(
        {"total_count": 102, "check_runs": [_check_run("Dagger", 15368, "github-actions")]}
    )

    # When the repository reader cannot trust the page identities
    with pytest.raises(FleetAccessError, match="inconsistent authoritative check runs"):
        read_repository(FakeTransport(responses), "gainratio", "example")


def test_should_read_every_workflow_run_page_before_judging_pending_evidence() -> None:
    # Given exact main has more than one page of workflow runs and the pending one is on page 2
    responses = _responses()
    first = f"repos/gainratio/example/actions/runs?head_sha={SHA}&per_page=100&page=1"
    second = f"repos/gainratio/example/actions/runs?head_sha={SHA}&per_page=100&page=2"
    responses[first] = _json(
        {
            "total_count": 101,
            "workflow_runs": [_workflow_run("completed") for _ in range(100)],
        }
    )
    responses[second] = _json({"total_count": 101, "workflow_runs": [_workflow_run("in_progress")]})
    responses.update(_previous_main(conclusion="success"))

    # When the repository reader follows the authoritative count across pages
    snapshot = read_repository(FakeTransport(responses), "gainratio", "example")

    # Then the pending run from the final page is part of exact-main evidence
    assert snapshot.pending_workflow_runs == (PendingWorkflowRun(head_sha=SHA),)
    assert _conclusions(snapshot.previous_mains) == [(PARENT, ["success"])]


def test_should_fail_closed_when_workflow_run_count_changes_between_pages() -> None:
    # Given GitHub changes its reported total while the reader paginates workflow runs
    responses = _responses()
    first = f"repos/gainratio/example/actions/runs?head_sha={SHA}&per_page=100&page=1"
    second = f"repos/gainratio/example/actions/runs?head_sha={SHA}&per_page=100&page=2"
    responses[first] = _json(
        {
            "total_count": 101,
            "workflow_runs": [_workflow_run("completed") for _ in range(100)],
        }
    )
    responses[second] = _json({"total_count": 102, "workflow_runs": [_workflow_run("completed")]})

    # When the repository reader cannot trust the page identities
    # Then it stops instead of guessing the pending set
    with pytest.raises(FleetAccessError, match="inconsistent authoritative workflow runs"):
        read_repository(FakeTransport(responses), "gainratio", "example")


def test_should_fail_closed_when_exact_workflow_run_page_omits_runs() -> None:
    # Given GitHub's exact-commit workflow run count exceeds the returned bounded page
    responses = _responses()
    responses[WORKFLOW_RUNS_PATH] = _json(
        {"total_count": 2, "workflow_runs": [_workflow_run("completed")]}
    )

    # When the reader cannot prove the complete workflow run set
    # Then it stops before judging pending evidence
    with pytest.raises(FleetAccessError, match="incomplete authoritative workflow runs"):
        read_repository(FakeTransport(responses), "gainratio", "example")


def test_should_fail_closed_when_workflow_run_status_is_unknown() -> None:
    # Given GitHub reports a workflow run status outside its documented states
    responses = _responses()
    responses[WORKFLOW_RUNS_PATH] = _json(
        {"total_count": 1, "workflow_runs": [_workflow_run("mystery")]}
    )

    # When the authoritative workflow evidence is validated
    # Then the reader refuses to guess whether it is pending
    with pytest.raises(FleetAccessError, match="invalid authoritative response"):
        read_repository(FakeTransport(responses), "gainratio", "example")


def test_should_ignore_pending_workflow_run_reported_for_another_commit() -> None:
    # Given the exact-SHA query returns a pending run for a different commit
    responses = _responses()
    responses[WORKFLOW_RUNS_PATH] = _json(
        {
            "total_count": 1,
            "workflow_runs": [_workflow_run("in_progress", head_sha="d" * 40)],
        }
    )

    # When the reader assembles exact-main pending evidence
    snapshot = read_repository(FakeTransport(responses), "gainratio", "example")

    # Then the foreign run cannot defer the exact-main integration or trigger fallback
    assert snapshot.pending_workflow_runs == ()
    assert snapshot.previous_mains == ()


def test_should_authenticate_exact_api_path_when_transport_reads_github() -> None:
    # Given an injected HTTP opener and a credential held only by the transport
    opener = RecordingOpener(FakeOpenedResponse(status=200, body=b'{"sha":"abc"}'))
    transport = GitHubHttpTransport("secret-token", opener)

    # When one repository-relative path is read
    response = transport.get("repos/gainratio/example/commits/main")

    # Then the request uses GitHub's versioned bearer boundary and exact URL
    assert response == HttpResponse(status=200, body='{"sha":"abc"}')
    assert opener.authorization == "Bearer secret-token"
    assert opener.url == "https://api.github.com/repos/gainratio/example/commits/main"
    assert opener.method == "GET"


def test_should_retry_transient_reads_then_return_success() -> None:
    # Given one transient 503 followed by an authoritative response
    opener = SequenceOpener(
        [
            FakeOpenedResponse(503, b"{}"),
            FakeOpenedResponse(200, b'{"sha":"abc"}'),
        ]
    )
    slept: list[float] = []
    transport = GitHubHttpTransport("secret-token", opener, sleep=slept.append, now=lambda: 1_000.0)

    # When one GET crosses the transient failure
    response = transport.get("repos/gainratio/example/commits/main")

    # Then the same GET retried once with bounded backoff and no credential leak
    assert response == HttpResponse(status=200, body='{"sha":"abc"}')
    assert slept == [0.5]
    assert [method for method, _ in opener.requests] == ["GET", "GET"]


def test_should_retry_timed_out_reads_then_return_success() -> None:
    # Given a transport timeout before the authoritative response
    opener = SequenceOpener(
        [
            TimeoutError("timed out"),
            FakeOpenedResponse(200, b'{"sha":"abc"}'),
        ]
    )
    slept: list[float] = []
    transport = GitHubHttpTransport("secret-token", opener, sleep=slept.append)

    # When one GET times out and retries
    response = transport.get("repos/gainratio/example/commits/main")

    # Then it reaches the later success after one bounded wait
    assert response.status == 200
    assert slept == [0.5]
    assert len(opener.requests) == 2


@pytest.mark.parametrize(
    ("response", "delay"),
    [
        (FakeOpenedResponse(500, b"{}"), 0.5),
        (FakeOpenedResponse(503, b"{}"), 0.5),
        (FakeOpenedResponse(408, b"{}"), 0.5),
        (FakeOpenedResponse(429, b"{}", {"retry-after": "2"}), 2.0),
        (FakeOpenedResponse(403, b"{}", {"retry-after": "3"}), 3.0),
        (
            FakeOpenedResponse(
                403,
                b"{}",
                {"x-ratelimit-remaining": "0", "x-ratelimit-reset": "1005"},
            ),
            5.0,
        ),
    ],
)
def test_should_retry_transient_statuses_and_respect_rate_limit_headers(
    response: FakeOpenedResponse, delay: float
) -> None:
    # Given one transient or rate-limited response before success
    opener = SequenceOpener([response, FakeOpenedResponse(200, b"{}")])
    slept: list[float] = []
    transport = GitHubHttpTransport("secret-token", opener, sleep=slept.append, now=lambda: 1_000.0)

    # When the request is retried
    result = transport.get("repos/gainratio/example/commits/main")

    # Then the success returns and the reviewed backoff or header delay was honored
    assert result.status == 200
    assert slept == [delay]
    assert len(opener.requests) == 2


@pytest.mark.parametrize(
    "response",
    [
        FakeOpenedResponse(404, b"{}"),
        FakeOpenedResponse(403, b"{}"),
    ],
)
def test_should_not_retry_deterministic_not_found_or_forbidden(
    response: FakeOpenedResponse,
) -> None:
    # Given a deterministic client error with no rate-limit evidence
    opener = SequenceOpener([response])
    slept: list[float] = []
    transport = GitHubHttpTransport("secret-token", opener, sleep=slept.append)

    # When the response arrives
    result = transport.get("repos/gainratio/example/commits/main")

    # Then it fails closed immediately without sleeping or retrying
    assert result.status == response.status
    assert slept == []
    assert len(opener.requests) == 1


@pytest.mark.parametrize(
    "response",
    [
        FakeOpenedResponse(429, b"{}", {"retry-after": "3600"}),
        FakeOpenedResponse(
            403,
            b"{}",
            {"x-ratelimit-remaining": "0", "x-ratelimit-reset": "4600"},
        ),
    ],
)
def test_should_fail_closed_without_waiting_past_the_retry_budget(
    response: FakeOpenedResponse,
) -> None:
    # Given a rate limit whose reset is far past the bounded wait
    opener = SequenceOpener([response])
    slept: list[float] = []
    transport = GitHubHttpTransport("secret-token", opener, sleep=slept.append, now=lambda: 1_000.0)

    # When the request is read
    result = transport.get("repos/gainratio/example/commits/main")

    # Then the reader does not sleep for an hour or hammer the API; it remains red
    assert result.status == response.status
    assert slept == []
    assert len(opener.requests) == 1


def test_should_fail_closed_with_finding_after_read_retries_are_exhausted() -> None:
    # Given every attempt ends in a transient server error
    opener = SequenceOpener([FakeOpenedResponse(503, b"{}") for _ in range(RETRY_ATTEMPTS)])
    slept: list[float] = []
    transport = GitHubHttpTransport("secret-token", opener, sleep=slept.append, now=lambda: 1_000.0)

    # When a fleet repository scan reads through the exhausted transport
    result = scan_repository(transport, expectation_for("agentic-context-service"))

    # Then the bounded attempts are consumed and the repository remains a failing finding
    assert len(opener.requests) == RETRY_ATTEMPTS
    assert slept == [0.5, 1.0, 2.0]
    assert result.name == "agentic-context-service"
    assert result.sha == ""
    assert [item.code for item in result.findings] == ["evidence-unreadable"]


def test_should_fail_closed_after_transport_timeouts_are_exhausted() -> None:
    # Given every attempt times out before producing an HTTP response
    opener = SequenceOpener([TimeoutError("timed out") for _ in range(RETRY_ATTEMPTS)])
    slept: list[float] = []
    transport = GitHubHttpTransport("secret-token", opener, sleep=slept.append)

    # When the reader asks for the commit identity
    with pytest.raises(FleetAccessError, match="read failed after 4 attempts"):
        transport.get("repos/gainratio/example/commits/main")

    # Then the attempts and waits are bounded and the error cannot leak credentials
    assert len(opener.requests) == RETRY_ATTEMPTS
    assert slept == [0.5, 1.0, 2.0]


def test_should_parse_retry_after_as_seconds_or_http_date() -> None:
    # Given GitHub's seconds form, an HTTP date, an invalid value, and no header
    values = ("5", "Thu, 01 Jan 1970 00:00:05 GMT", "not-a-date", None)

    # When each is interpreted against an epoch clock
    parsed = tuple(retry_after_seconds(value, 0.0) for value in values)

    # Then only the first two are usable waits
    assert parsed == (5.0, 5.0, None, None)


def test_should_keep_the_reader_get_only_so_writes_have_no_retry_path() -> None:
    # Given the fleet reader transport
    write_methods = ("post", "put", "patch", "delete")

    # Then it exposes no write surface that a retry policy could touch
    assert all(not hasattr(GitHubHttpTransport, name) for name in write_methods)


def test_should_accept_additive_provider_fields_when_required_evidence_is_typed() -> None:
    # Given GitHub adds an unrelated response field while required evidence remains exact
    responses = _responses()
    responses["repos/gainratio/example/commits/main"] = _json(
        {"sha": SHA, "provider-added-field": "ignored"}
    )

    # When the typed evidence reader selects its reviewed contract
    snapshot = read_repository(FakeTransport(responses), "gainratio", "example")

    # Then provider evolution does not weaken or break the required identity
    assert snapshot.sha == SHA


def test_should_fail_closed_when_main_moves_during_authoritative_scan() -> None:
    # Given main advances only after every exact-SHA and repository metadata read
    transport = MovingMainTransport(_responses())

    # When the authoritative snapshot is assembled across that movement
    with pytest.raises(FleetAccessError, match="main moved during authoritative scan"):
        read_repository(transport, "gainratio", "example")

    # Then the scanner proved movement with an explicit final reread
    assert transport.main_reads == 2


@pytest.mark.parametrize(
    ("path", "field", "value"),
    [
        (f"repos/gainratio/example/git/trees/{SHA}?recursive=1", "truncated", "false"),
        ("repos/gainratio/example/environments?per_page=100", "total_count", "1"),
    ],
)
def test_should_reject_coerced_types_at_github_boundary(path: str, field: str, value: str) -> None:
    # Given GitHub returns a schema field with the wrong JSON type
    responses = _responses()
    payload = json.loads(responses[path].body)
    payload[field] = value
    responses[path] = _json(payload)

    # When the strict authoritative reader validates the response
    with pytest.raises(FleetAccessError, match="invalid authoritative response"):
        read_repository(FakeTransport(responses), "gainratio", "example")


def test_should_reject_wrong_typed_commit_identity_at_github_boundary() -> None:
    # Given authoritative string identity arrives as a JSON integer
    responses = _responses()
    responses["repos/gainratio/example/commits/main"] = _json({"sha": 123})

    # When the exact commit identity is validated
    with pytest.raises(FleetAccessError, match="invalid authoritative response"):
        read_repository(FakeTransport(responses), "gainratio", "example")


def test_should_reject_wrong_typed_app_id_at_github_boundary() -> None:
    # Given the app-bound protection ID is a string rather than an integer
    responses = _responses()
    path = "repos/gainratio/example/branches/main/protection"
    payload = json.loads(responses[path].body)
    payload["required_status_checks"]["checks"][0]["app_id"] = "15368"
    responses[path] = _json(payload)

    # Then strict protection evidence rejects the coerced app identity
    with pytest.raises(FleetAccessError, match="invalid authoritative response"):
        read_repository(FakeTransport(responses), "gainratio", "example")


def test_should_record_missing_exact_dependency_config_without_guessing() -> None:
    # Given an immutable dependency whose exact config no longer exists
    responses = _responses()
    path = f"repos/hseshadr/ci/contents/modules/portfolio-foundation/dagger.json?ref={'b' * 40}"
    responses[path] = _json({}, status=404)

    # When the recursive graph is read
    snapshot = read_repository(FakeTransport(responses), "gainratio", "example")

    # Then the exact unresolved identity remains policy evidence
    assert snapshot.missing_dagger_configs == (
        f"github.com/hseshadr/ci/modules/portfolio-foundation@{'b' * 40}",
    )


def test_should_terminate_recursive_cycle_while_preserving_graph_edges() -> None:
    # Given the exact foundation config points back to the exact consumer root
    responses = _responses()
    path = f"repos/hseshadr/ci/contents/modules/portfolio-foundation/dagger.json?ref={'b' * 40}"
    responses[path] = _content(
        "modules/portfolio-foundation/dagger.json",
        json.dumps(
            {
                "name": "portfolio-foundation",
                "engineVersion": "v0.21.8",
                "sdk": {"source": "python"},
                "dependencies": [
                    {"name": "consumer", "source": f"github.com/gainratio/example@{SHA}"}
                ],
                "source": ".dagger",
            }
        ),
    )

    # When the graph walker encounters the ancestor again
    snapshot = read_repository(FakeTransport(responses), "gainratio", "example")

    # Then it terminates without dropping either loaded config
    assert tuple(config.name for config in snapshot.dagger_configs) == (
        "example",
        "portfolio-foundation",
    )


def test_should_model_absent_root_config_as_missing_exact_metadata() -> None:
    # Given the exact source tree has no root dagger.json
    responses = _responses()
    tree_path = f"repos/gainratio/example/git/trees/{SHA}?recursive=1"
    tree = json.loads(responses[tree_path].body)
    tree["tree"] = [item for item in tree["tree"] if item["path"] != "dagger.json"]
    responses[tree_path] = _json(tree)

    # When the repository is read
    snapshot = read_repository(FakeTransport(responses), "gainratio", "example")

    # Then absence is explicit rather than replaced with a default config
    assert snapshot.dagger_configs == ()
    assert snapshot.missing_dagger_configs == (f"github.com/gainratio/example@{SHA}",)


def test_should_resolve_local_dependency_and_not_fetch_mutable_remote() -> None:
    # Given the root has one local config and one policy-invalid mutable remote
    responses = _responses()
    root_path = f"repos/gainratio/example/contents/dagger.json?ref={SHA}"
    responses[root_path] = _content(
        "dagger.json",
        json.dumps(
            {
                "name": "example",
                "engineVersion": "v0.21.8",
                "sdk": {"source": "python"},
                "dependencies": [
                    {"name": "local", "source": "./modules/local"},
                    {"name": "mutable", "source": "github.com/hseshadr/ci@main"},
                ],
                "source": ".dagger",
            }
        ),
    )
    local_path = "modules/local/dagger.json"
    responses[f"repos/gainratio/example/contents/{local_path}?ref={SHA}"] = _content(
        local_path,
        json.dumps(
            {
                "name": "local",
                "engineVersion": "v0.21.8",
                "sdk": {"source": "python"},
                "source": ".dagger",
            }
        ),
    )
    lock_path = "modules/local/.dagger/uv.lock"
    responses[f"repos/gainratio/example/contents/{lock_path}?ref={SHA}"] = _content(
        lock_path, PYTHON_LOCK
    )

    # When fetchable dependency locations are resolved
    snapshot = read_repository(FakeTransport(responses), "gainratio", "example")

    # Then local exact metadata is loaded and mutable remote source remains policy-only evidence
    assert tuple(config.name for config in snapshot.dagger_configs) == ("example", "local")


def test_should_preserve_unsupported_remote_as_policy_evidence_without_fetching() -> None:
    # Given dagger.json declares a non-supported remote URL form
    responses = _responses()
    root_path = f"repos/gainratio/example/contents/dagger.json?ref={SHA}"
    payload = json.loads(responses[root_path].body)
    decoded = json.loads(base64.b64decode("".join(payload["content"].splitlines())).decode())
    decoded["dependencies"].append(
        {"name": "external", "source": "https://gitlab.com/acme/module.git#main"}
    )
    responses[root_path] = _content("dagger.json", json.dumps(decoded))

    # When the graph reader resolves only canonical fetchable variants
    snapshot = read_repository(FakeTransport(responses), "gainratio", "example")

    # Then the invalid declaration remains typed policy evidence without a fake missing config
    assert snapshot.dagger_configs[0].dependencies[-1].source.startswith("https://gitlab.com")
    assert snapshot.missing_dagger_configs == ()


def test_should_not_fetch_noncanonical_remote_module_path() -> None:
    # Given a literal revision contains traversal and an API response exists at that raw alias
    responses = _responses()
    root_path = f"repos/gainratio/example/contents/dagger.json?ref={SHA}"
    payload = json.loads(responses[root_path].body)
    decoded = json.loads(base64.b64decode("".join(payload["content"].splitlines())).decode())
    revision = "b" * 40
    source = f"github.com/hseshadr/ci/modules/ok/../../evil@{revision}"
    decoded["dependencies"] = [{"name": "external", "source": source, "pin": revision}]
    responses[root_path] = _content("dagger.json", json.dumps(decoded))
    raw_path = "repos/hseshadr/ci/contents/modules/ok/../../evil/dagger.json?ref=" + revision
    responses[raw_path] = _content(
        "modules/ok/../../evil/dagger.json",
        json.dumps(
            {
                "name": "evil",
                "engineVersion": "v0.21.8",
                "sdk": {"source": "python"},
            }
        ),
    )

    # When recursive locations are resolved before GitHub contents access
    snapshot = read_repository(FakeTransport(responses), "gainratio", "example")

    # Then raw traversal is preserved only as policy evidence and never fetched
    assert tuple(config.name for config in snapshot.dagger_configs) == ("example",)
    assert snapshot.missing_dagger_configs == ()


def test_should_skip_branch_page_when_environment_has_no_custom_policy() -> None:
    # Given an environment without any deployment branch policy
    responses = _responses()
    path = "repos/gainratio/example/environments?per_page=100"
    responses[path] = _json(
        {
            "total_count": 1,
            "environments": [{"name": "preview", "deployment_branch_policy": None}],
        }
    )
    responses["repos/gainratio/example/environments/preview/secrets?per_page=100"] = _json(
        {"total_count": 0, "secrets": []}
    )

    # When environment evidence is read
    snapshot = read_repository(FakeTransport(responses), "gainratio", "example")

    # Then no unconfigured branch endpoint is invented
    assert snapshot.environments[0].branch_names == ()


def test_should_fail_closed_when_a_bounded_metadata_page_is_incomplete() -> None:
    # Given GitHub reports more secret names than the bounded page contains
    responses = _responses()
    path = "repos/gainratio/example/actions/secrets?per_page=100"
    responses[path] = _json({"total_count": 2, "secrets": [{"name": "PORTFOLIO_PAT"}]})

    # When the authoritative reader cannot prove the whole name inventory
    with pytest.raises(FleetAccessError, match="incomplete authoritative page"):
        read_repository(FakeTransport(responses), "gainratio", "example")


def test_should_name_environment_scope_without_reading_secret_values() -> None:
    # Given name-only environment secret metadata is forbidden
    responses = _responses()
    path = "repos/gainratio/example/environments/production/secrets?per_page=100"
    responses[path] = _json({}, status=403)

    # When the typed reader reaches that endpoint
    with pytest.raises(FleetAccessError, match="Environments:read"):
        read_repository(FakeTransport(responses), "gainratio", "example")


@pytest.mark.parametrize(
    ("response", "message"),
    [
        (_content("wrong.json", "{}"), "invalid exact source identity"),
        (
            _json(
                {
                    "type": "symlink",
                    "path": "dagger.json",
                    "encoding": "base64",
                    "content": "e30=",
                }
            ),
            "invalid exact source identity",
        ),
        (_content("dagger.json", "{}"), "invalid Dagger config"),
    ],
)
def test_should_fail_closed_on_invalid_exact_dagger_metadata(
    response: HttpResponse, message: str
) -> None:
    # Given exact dagger.json metadata has the wrong identity or schema
    responses = _responses()
    responses[f"repos/gainratio/example/contents/dagger.json?ref={SHA}"] = response

    # When the boundary validates that config
    with pytest.raises(FleetAccessError, match=message):
        read_repository(FakeTransport(responses), "gainratio", "example")


FLOOR = "dd19871486588b1582e432b7bc1f2cfffb296340"
COMPARE_FLOOR = f"repos/gainratio/ci/compare/{FLOOR}...{'b' * 40}?per_page=1"
COMPARE_MAIN = f"repos/gainratio/ci/compare/{'b' * 40}...main?per_page=1"


def test_should_read_floor_and_main_ancestry_for_floored_central_pin() -> None:
    # Given GitHub compare evidence for the consumer's central foundation pin
    responses = _responses()
    responses[COMPARE_FLOOR] = _json({"status": "behind", "ahead_by": 0})
    responses[COMPARE_MAIN] = _json({"status": "ahead"})

    # When the repository is read
    snapshot = read_repository(FakeTransport(responses), "gainratio", "example")

    # Then both comparisons are typed ancestry evidence for policy
    evidence = snapshot.pin_ancestry
    assert [(item.floor, item.pin) for item in evidence] == [(FLOOR, "b" * 40)]
    assert (evidence[0].floor_status, evidence[0].main_status) == ("behind", "ahead")


def test_should_record_unrelated_history_when_compare_has_no_common_ancestor() -> None:
    # Given GitHub cannot compare the pin because it shares no history with the floor
    responses = _responses()

    # When the repository is read (both compares answer 404)
    snapshot = read_repository(FakeTransport(responses), "gainratio", "example")

    # Then the pin is recorded as unrelated rather than silently accepted
    assert snapshot.pin_ancestry[0].floor_status == "unrelated"
    assert snapshot.pin_ancestry[0].main_status == "unrelated"


def test_should_fail_closed_when_compare_endpoint_errors() -> None:
    # Given the compare endpoint is unavailable
    responses = _responses()
    responses[COMPARE_FLOOR] = _json({}, status=500)

    # When the repository is read
    # Then the scan fails instead of guessing ancestry
    with pytest.raises(FleetAccessError, match="compare"):
        read_repository(FakeTransport(responses), "gainratio", "example")


PARENT = "c" * 40
CHECKS_PATH = f"repos/gainratio/example/commits/{SHA}/check-runs?per_page=100&page=1"
PARENT_CHECKS_PATH = f"repos/gainratio/example/commits/{PARENT}/check-runs?per_page=100&page=1"
WORKFLOW_RUNS_PATH = f"repos/gainratio/example/actions/runs?head_sha={SHA}&per_page=100&page=1"


def _previous_main(conclusion: str) -> dict[str, HttpResponse]:
    return _older_main(SHA, PARENT, {"conclusion": conclusion})


def _older_main(newer: str, sha: str, fields: dict[str, object]) -> dict[str, HttpResponse]:
    """Return GitHub's answers about the commit before `newer` and its one Dagger check."""
    run = {**_check_run("Dagger", 15368, "github-actions"), "head_sha": sha, **fields}
    base = "repos/gainratio/example/commits"
    return {
        f"{base}/{newer}": _json({"sha": newer, "parents": [{"sha": sha}]}),
        f"{base}/{sha}/check-runs?per_page=100&page=1": _json(
            {"total_count": 1, "check_runs": [run]}
        ),
    }


def _conclusions(mains: tuple[PreviousMain, ...]) -> list[tuple[str, list[str]]]:
    return [(main.sha, [run.conclusion for run in main.runs]) for main in mains]


def _with_dagger_run(**fields: object) -> dict[str, HttpResponse]:
    responses = _responses()
    payload = json.loads(responses[CHECKS_PATH].body)
    dagger = payload["check_runs"][0]
    dagger.update(fields)
    for key in [key for key, value in fields.items() if value is MISSING]:
        del dagger[key]
    responses[CHECKS_PATH] = _json(payload)
    responses.update(_previous_main(conclusion="success"))
    return responses


MISSING = object()


@pytest.mark.parametrize(
    "fields",
    [
        {"status": "mystery"},
        {"status": "mystery", "conclusion": None},
        {"status": "COMPLETED"},
        {"status": "COMPLETED", "conclusion": None},
        {"status": None, "conclusion": None},
        {"status": MISSING},
        {"conclusion": MISSING},
        {"status": "completed", "conclusion": None},
        {"status": "in_progress", "conclusion": "success"},
        {"status": "queued", "conclusion": "failure"},
        {"completed_at": None},
        {"completed_at": MISSING},
        {"completed_at": "last Monday"},
        {"completed_at": "2026-09-07T12:00:00"},
    ],
)
def test_should_fail_closed_when_check_status_is_unknown_missing_or_contradictory(
    fields: dict[str, object],
) -> None:
    # Given a check run whose status cannot be trusted
    responses = _with_dagger_run(**fields)

    # When / Then the reader refuses the page instead of guessing pending or green
    with pytest.raises(FleetAccessError, match="invalid authoritative response"):
        read_repository(FakeTransport(responses), "gainratio", "example")


def test_should_read_previous_main_checks_when_exact_main_is_running() -> None:
    # Given exact main's Dagger check is still running
    responses = _with_dagger_run(status="in_progress", conclusion=None)

    # When the reader assembles evidence
    snapshot = read_repository(FakeTransport(responses), "gainratio", "example")

    # Then the most recent completed main (the first parent) is the fallback evidence
    assert _conclusions(snapshot.previous_mains) == [(PARENT, ["success"])]


def test_should_read_previous_main_when_check_is_absent_but_workflow_run_is_pending() -> None:
    # Given GitHub is running the peer workflow but has not created its check run yet
    responses = _responses()
    payload = json.loads(responses[CHECKS_PATH].body)
    payload["check_runs"] = [item for item in payload["check_runs"] if item["name"] != "Dagger"]
    payload["total_count"] = len(payload["check_runs"])
    responses[CHECKS_PATH] = _json(payload)
    responses[WORKFLOW_RUNS_PATH] = _json(
        {"total_count": 1, "workflow_runs": [{"head_sha": SHA, "status": "in_progress"}]}
    )
    responses.update(_previous_main(conclusion="success"))

    # When the reader assembles evidence
    snapshot = read_repository(FakeTransport(responses), "gainratio", "example")

    # Then pending workflow evidence keeps the race settling and reads the green parent
    assert snapshot.pending_check_runs == ()
    assert snapshot.pending_workflow_runs == (PendingWorkflowRun(head_sha=SHA),)
    assert _conclusions(snapshot.previous_mains) == [(PARENT, ["success"])]


RUNNING: dict[str, object] = {"status": "in_progress", "conclusion": None, "completed_at": None}
REPLACED: dict[str, object] = {"conclusion": "cancelled"}
NEVER_STARTED: dict[str, object] = {"name": "CodeQL"}


def _integration_codes(*older: dict[str, object]) -> list[str]:
    """Scan a main whose newest commit still runs, on top of these older commits, newest first."""
    responses = _with_dagger_run(**RUNNING)
    commits = [SHA, *(f"{index:040x}" for index in range(1, len(older) + 1))]
    for newer, sha, fields in zip(commits, commits[1:], older, strict=False):
        responses.update(_older_main(newer, sha, fields))
    expectation = RepositoryExpectation("example", ("Dagger",), True, True)
    findings = scan_repository(FakeTransport(responses), expectation).findings
    relevant = ("main-integration", "evidence-unreadable")
    return [item.code for item in findings if item.code in relevant]


@pytest.mark.parametrize("unfinished", [REPLACED, RUNNING, NEVER_STARTED])
def test_should_look_past_commits_without_a_finished_run(unfinished: dict[str, object]) -> None:
    # Given several pushes in a row: the newest still runs and no push in between finished
    # When / Then the last commit that did finish decides
    assert _integration_codes(unfinished, unfinished, {"conclusion": "success"}) == []
    assert _integration_codes(unfinished, unfinished, {"conclusion": "failure"}) == [
        "main-integration"
    ]


@pytest.mark.parametrize(("replaced", "codes"), [(29, []), (30, ["main-integration"])])
def test_should_read_back_at_most_30_commits_for_a_finished_run(
    replaced: int, codes: list[str]
) -> None:
    # Given this many pushes in a row, each cancelling the run before it, on a green commit
    # When / Then the 30th commit back is the last one the reader asks about
    assert _integration_codes(*[REPLACED] * replaced, {"conclusion": "success"}) == codes


def test_should_read_back_until_every_required_check_has_a_result() -> None:
    # Given two required checks that last finished on different commits
    responses = _with_dagger_run(**RUNNING)
    path = "repos/gainratio/example/branches/main/protection"
    protection = json.loads(responses[path].body)
    protection["required_status_checks"]["checks"].append({"context": "Audit", "app_id": 15368})
    responses[path] = _json(protection)
    responses.update(_older_main(SHA, PARENT, {"name": "Dagger"}))
    responses.update(_older_main(PARENT, "e" * 40, {"name": "Audit"}))

    # When the running exact main is read
    snapshot = read_repository(FakeTransport(responses), "gainratio", "example")

    # Then both commits are read, and none before them
    assert [main.sha for main in snapshot.previous_mains] == [PARENT, "e" * 40]


def test_should_skip_previous_main_read_when_exact_main_is_complete() -> None:
    # Given every exact-main check has completed (no parent fixtures exist)
    # When the reader assembles evidence
    snapshot = read_repository(FakeTransport(_responses()), "gainratio", "example")

    # Then no fallback evidence is read or invented
    assert snapshot.pending_workflow_runs == ()
    assert snapshot.previous_mains == ()


def test_should_record_no_previous_main_for_a_root_commit() -> None:
    # Given a running check on a commit with no parent
    responses = _with_dagger_run(status="queued", conclusion=None)
    responses[f"repos/gainratio/example/commits/{SHA}"] = _json({"sha": SHA, "parents": []})

    # When the reader assembles evidence
    snapshot = read_repository(FakeTransport(responses), "gainratio", "example")

    # Then there is no completed fallback to lean on
    assert snapshot.previous_mains == ()


@pytest.mark.parametrize(
    ("path", "response"),
    [
        (PARENT_CHECKS_PATH, HttpResponse(status=500, body="{}")),
        (PARENT_CHECKS_PATH, HttpResponse(status=200, body="not json")),
        (f"repos/gainratio/example/commits/{SHA}", HttpResponse(status=502, body="{}")),
        (f"repos/gainratio/example/commits/{SHA}", _json({"sha": SHA})),
    ],
)
def test_should_fail_closed_when_previous_main_cannot_be_read(
    path: str, response: HttpResponse
) -> None:
    # Given exact main is running and the fallback evidence errors or will not parse
    responses = _with_dagger_run(status="in_progress", conclusion=None)
    responses[path] = response

    # When / Then the scan stops instead of skipping the check
    with pytest.raises(FleetAccessError):
        read_repository(FakeTransport(responses), "gainratio", "example")


def test_should_treat_omitted_pull_request_reviews_as_zero_approvals() -> None:
    # Given GitHub omits required_pull_request_reviews when PR review requirements are off
    responses = _responses()
    protection_path = "repos/gainratio/example/branches/main/protection"
    payload = json.loads(responses[protection_path].body)
    del payload["required_pull_request_reviews"]
    responses[protection_path] = _json(payload)

    # When the repository protection is read
    snapshot = read_repository(FakeTransport(responses), "gainratio", "example")

    # Then approvals is treated as 0 without failing schema validation
    assert snapshot.protection.approvals == 0
