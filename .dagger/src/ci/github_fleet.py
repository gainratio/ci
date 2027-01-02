"""Authoritative, fail-closed GitHub evidence reader for the Dagger fleet."""

from __future__ import annotations

import base64
import http.client
import posixpath
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC
from email.utils import parsedate_to_datetime
from functools import partial
from itertools import islice
from types import TracebackType
from typing import Final, Literal, Protocol, Self, cast
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, build_opener

from pydantic import (
    AwareDatetime,
    ConfigDict,
    Field,
    TypeAdapter,
    ValidationError,
    model_validator,
)
from pydantic.dataclasses import dataclass as validated_dataclass

from ci.fleet_policy import (
    ALLOWED_OWNERS,
    CheckApp,
    CheckRun,
    DaggerConfig,
    DaggerDependency,
    DeploymentEnvironment,
    PendingCheck,
    PendingWorkflowRun,
    PinAncestry,
    PreviousMain,
    Protection,
    RepositorySnapshot,
    RequiredCheck,
    SourceFile,
    local_dependency_path,
    parse_pinned_remote,
    required_minimum_pins,
    without_cancelled,
)

BOUNDARY_CONFIG: Final = ConfigDict(frozen=True, extra="ignore", strict=True)
WORKFLOW_PREFIX: Final = ".github/workflows/"
MODULE_PREFIXES: Final = (".dagger/src/", "dagger/src/")
HTTP_OK: Final = 200
HTTP_FORBIDDEN: Final = 403
HTTP_NOT_FOUND: Final = 404
HTTP_REQUEST_TIMEOUT: Final = 408
HTTP_TOO_MANY_REQUESTS: Final = 429
HTTP_SERVER_ERROR_MIN: Final = 500
HTTP_SERVER_ERROR_LIMIT: Final = 600
RETRY_AFTER_HEADER: Final = "retry-after"
RATE_LIMIT_REMAINING_HEADER: Final = "x-ratelimit-remaining"
RATE_LIMIT_RESET_HEADER: Final = "x-ratelimit-reset"
READ_METHOD: Final = "GET"
RETRY_ATTEMPTS: Final[int] = 4
RETRY_BASE_SECONDS: Final[float] = 0.5
RETRY_MAX_SECONDS: Final[float] = 30.0
CHECK_PAGE_SIZE: Final = 100
WORKFLOW_RUN_PAGE_SIZE: Final = 100
# The most older main commits to read while the newest is still being checked. Pushes in quick
# succession replace each other's runs: in November 2026, 22 in a row had no result yet.
PREVIOUS_MAIN_LIMIT: Final = 30
# API reads only (pin ancestry compares). Pins under either allowed owner resolve to this one
# repository, which now lives under the gainratio org.
CENTRAL_REPOSITORY: Final = "repos/gainratio/ci"


@dataclass(frozen=True)
class HttpResponse:
    """One complete HTTP response returned by an injected transport."""

    status: int
    body: str
    headers: Mapping[str, str] = field(default_factory=dict)


class GitHubTransport(Protocol):
    """Minimal behavior required from an authenticated GitHub transport."""

    def get(self, path: str) -> HttpResponse:
        """Read one repository-relative API path."""


class CompletePage(Protocol):
    """Structural contract shared by bounded GitHub list payloads."""

    total_count: int


class OpenedResponse(Protocol):
    """Response behavior used by the standard-library transport."""

    @property
    def status(self) -> int:
        """Return the HTTP response status."""

    @property
    def headers(self) -> Mapping[str, str]:
        """Return response headers for rate-limit and retry decisions."""

    def read(self) -> bytes:
        """Return the complete response body."""

    def __enter__(self) -> Self:
        """Enter the response resource scope."""

    def __exit__(
        self,
        error_type: type[BaseException] | None,
        error: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        """Close the response resource scope."""


class HttpOpener(Protocol):
    """Injectable HTTP request boundary."""

    def open(self, request: Request) -> OpenedResponse:
        """Open one fully-authenticated request."""


class DefaultHttpOpener:
    """Open GitHub API requests with a bounded timeout."""

    def open(self, request: Request) -> OpenedResponse:
        """Return one standard-library response resource."""
        if not request.full_url.startswith("https://api.github.com/"):
            raise FleetAccessError("GitHub transport requires the canonical HTTPS API origin")
        response = build_opener().open(request, timeout=30)
        return cast(OpenedResponse, response)


class _TransientReadError(RuntimeError):
    """One GET ended without a complete response from GitHub."""


class GitHubHttpTransport:
    """Authenticate and execute exact GitHub REST API reads with bounded retry."""

    def __init__(
        self,
        token: str,
        opener: HttpOpener | None = None,
        *,
        sleep: Callable[[float], None] = time.sleep,
        now: Callable[[], float] = time.time,
    ) -> None:
        self._token = token
        self._opener = DefaultHttpOpener() if opener is None else opener
        self._sleep = sleep
        self._now = now

    def get(self, path: str) -> HttpResponse:
        """Read one API path without exposing the bearer credential.

        Only GET is issued. Transient statuses, rate limits, and transport failures retry
        with bounded backoff; an unreadable result after the last attempt is returned or
        raised so every caller still fails closed.
        """
        for attempt in range(RETRY_ATTEMPTS):
            response = self._attempt(path, attempt)
            if response is not None:
                return response
        raise FleetAccessError(f"GitHub read attempts exhausted for {path}")

    def _attempt(self, path: str, attempt: int) -> HttpResponse | None:
        try:
            response = self._request(path)
        except _TransientReadError as error:
            return self._transient_failure(path, attempt, error)
        if attempt == RETRY_ATTEMPTS - 1 or not retryable_response(response):
            return response
        delay = self._retry_delay(response, attempt)
        if delay is None:
            return response
        self._sleep(delay)
        return None

    def _transient_failure(
        self, path: str, attempt: int, error: _TransientReadError
    ) -> HttpResponse | None:
        if attempt == RETRY_ATTEMPTS - 1:
            raise FleetAccessError(
                f"GitHub read failed after {RETRY_ATTEMPTS} attempts for {path}: {error}"
            ) from error
        self._sleep(backoff_seconds(attempt))
        return None

    def _request(self, path: str) -> HttpResponse:
        request = Request(
            f"https://api.github.com/{path}", headers=self._headers(), method=READ_METHOD
        )
        try:
            with self._opener.open(request) as response:
                return HttpResponse(
                    response.status,
                    response.read().decode(),
                    normalized_headers(response.headers),
                )
        except HTTPError as error:
            headers = cast(Mapping[str, str] | None, error.headers)
            return HttpResponse(error.code, error.read().decode(), normalized_headers(headers))
        except (
            URLError,
            TimeoutError,
            ConnectionError,
            http.client.HTTPException,
        ) as error:
            raise _TransientReadError(f"{type(error).__name__}: {error}") from error

    def _retry_delay(self, response: HttpResponse, attempt: int) -> float | None:
        seconds = retry_after_seconds(
            header_value(response.headers, RETRY_AFTER_HEADER), self._now()
        )
        if seconds is None:
            seconds = self._alternate_delay(response, attempt)
        return seconds if seconds is not None and seconds <= RETRY_MAX_SECONDS else None

    def _alternate_delay(self, response: HttpResponse, attempt: int) -> float | None:
        if is_rate_limited(response):
            reset = rate_limit_reset_seconds(
                header_value(response.headers, RATE_LIMIT_RESET_HEADER), self._now()
            )
            if reset is not None:
                return reset
            if response.status == HTTP_FORBIDDEN:
                return None
        return backoff_seconds(attempt)

    def _headers(self) -> dict[str, str]:
        return {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self._token}",
            "X-GitHub-Api-Version": "2022-11-28",
        }


def retryable_response(response: HttpResponse) -> bool:
    """Return whether one read-only response can be retried within the attempt budget."""
    return (
        response.status in {HTTP_REQUEST_TIMEOUT, HTTP_TOO_MANY_REQUESTS}
        or HTTP_SERVER_ERROR_MIN <= response.status < HTTP_SERVER_ERROR_LIMIT
        or is_rate_limited(response)
    )


def is_rate_limited(response: HttpResponse) -> bool:
    """Recognize GitHub's primary or secondary rate-limit response shape."""
    if response.status not in {HTTP_FORBIDDEN, HTTP_TOO_MANY_REQUESTS}:
        return False
    return (
        header_value(response.headers, RETRY_AFTER_HEADER) is not None
        or header_value(response.headers, RATE_LIMIT_REMAINING_HEADER) == "0"
    )


def retry_after_seconds(value: str | None, now: float) -> float | None:
    """Read Retry-After as delta seconds or an HTTP date, bounded to non-negative wait."""
    if value is None:
        return None
    text = value.strip()
    try:
        return max(0.0, float(text))
    except ValueError:
        pass
    try:
        parsed = parsedate_to_datetime(text)
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return max(0.0, parsed.timestamp() - now)


def rate_limit_reset_seconds(value: str | None, now: float) -> float | None:
    """Read the epoch-seconds rate-limit reset as a non-negative wait."""
    if value is None:
        return None
    try:
        return max(0.0, float(value) - now)
    except ValueError:
        return None


def header_value(headers: Mapping[str, str], name: str) -> str | None:
    """Read one response header without depending on provider casing."""
    return next((value for key, value in headers.items() if key.lower() == name), None)


def backoff_seconds(attempt: int) -> float:
    """Return bounded exponential backoff for the zero-based retry attempt."""
    return min(RETRY_BASE_SECONDS * 2.0**attempt, RETRY_MAX_SECONDS)


def normalized_headers(headers: Mapping[str, str] | None) -> Mapping[str, str]:
    """Preserve header values under lowercase names."""
    if headers is None:
        return {}
    return {key.lower(): value for key, value in headers.items()}


class FleetAccessError(RuntimeError):
    """Authoritative fleet evidence could not be read or proved complete."""


@dataclass(frozen=True)
class SnapshotParts:
    """Validated evidence required to assemble one repository snapshot."""

    evidence: SourceEvidence
    protection: Protection
    checks: CheckRunsPayload
    workflow_runs: WorkflowRunsPayload
    codeql: CodeqlPayload
    environments: tuple[DeploymentEnvironment, ...]
    repository_secrets: tuple[str, ...]
    previous: tuple[PreviousMain, ...]


@dataclass(frozen=True)
class ModuleLocation:
    """One exact GitHub-hosted Dagger configuration location."""

    base: str
    sha: str
    path: str
    identity: str


@dataclass(frozen=True)
class SourceEvidence:
    """Exact-main repository source evidence assembled before metadata reads."""

    name: str
    sha: str
    sources: tuple[SourceFile, ...]
    configs: tuple[DaggerConfig, ...]
    missing: tuple[str, ...]
    ancestry: tuple[PinAncestry, ...]


@dataclass(frozen=True)
class SnapshotProjection:
    """Derived source and check evidence for snapshot assembly."""

    workflows: tuple[SourceFile, ...]
    modules: tuple[SourceFile, ...]
    runs: tuple[CheckRun, ...]
    apps: tuple[CheckApp, ...]
    legacy_references: tuple[str, ...]


@validated_dataclass(config=BOUNDARY_CONFIG)
class CommitPayload:
    """GitHub commit identity response."""

    sha: str


@validated_dataclass(config=BOUNDARY_CONFIG)
class ComparePayload:
    """GitHub compare ancestry status (ahead, behind, identical, or diverged)."""

    status: str


@validated_dataclass(config=BOUNDARY_CONFIG)
class TreeEntry:
    """One recursive Git tree entry."""

    path: str
    type: str


@validated_dataclass(config=BOUNDARY_CONFIG)
class TreePayload:
    """A complete recursive exact-commit tree."""

    sha: str
    truncated: bool
    tree: tuple[TreeEntry, ...]


@validated_dataclass(config=BOUNDARY_CONFIG)
class ContentPayload:
    """One exact-commit file body."""

    type: str
    path: str
    encoding: str
    content: str


@validated_dataclass(config=BOUNDARY_CONFIG)
class DaggerDependencyPayload:
    """One dependency entry generated into dagger.json."""

    name: str
    source: str
    pin: str | None = None


@validated_dataclass(config=BOUNDARY_CONFIG)
class DaggerSdkPayload:
    """The generated language SDK selected by Dagger."""

    source: str


@validated_dataclass(config=BOUNDARY_CONFIG)
class DaggerConfigPayload:
    """The policy-relevant dagger.json vocabulary."""

    name: str
    sdk: DaggerSdkPayload
    engine_version: str = Field(alias="engineVersion")
    source: str = "."
    dependencies: tuple[DaggerDependencyPayload, ...] = Field(default_factory=tuple)


@validated_dataclass(config=BOUNDARY_CONFIG)
class DeploymentBranchPolicyPayload:
    """GitHub's environment branch-policy mode."""

    protected_branches: bool
    custom_branch_policies: bool


@validated_dataclass(config=BOUNDARY_CONFIG)
class EnvironmentPayload:
    """One environment and its deployment policy mode."""

    name: str
    deployment_branch_policy: DeploymentBranchPolicyPayload | None


@validated_dataclass(config=BOUNDARY_CONFIG)
class EnvironmentsPayload:
    """One complete environment page."""

    total_count: int
    environments: tuple[EnvironmentPayload, ...]


@validated_dataclass(config=BOUNDARY_CONFIG)
class BranchPolicyPayload:
    """One exact custom deployment branch pattern."""

    name: str
    type: str


@validated_dataclass(config=BOUNDARY_CONFIG)
class BranchPoliciesPayload:
    """One complete deployment branch-policy page."""

    total_count: int
    branch_policies: tuple[BranchPolicyPayload, ...]


@validated_dataclass(config=BOUNDARY_CONFIG)
class SecretPayload:
    """One GitHub Actions secret name without its value."""

    name: str


@validated_dataclass(config=BOUNDARY_CONFIG)
class SecretsPayload:
    """One complete name-only secret page."""

    total_count: int
    secrets: tuple[SecretPayload, ...]


@validated_dataclass(config=BOUNDARY_CONFIG)
class EnabledPayload:
    """One enabled branch-protection flag."""

    enabled: bool


@validated_dataclass(config=BOUNDARY_CONFIG)
class ReviewsPayload:
    """Required review count for the protected branch."""

    required_approving_review_count: int


@validated_dataclass(config=BOUNDARY_CONFIG)
class RequiredCheckPayload:
    """One strict external app-bound required status check."""

    context: str
    app_id: int


@validated_dataclass(config=BOUNDARY_CONFIG)
class StatusChecksPayload:
    """Strict app-bound required status checks."""

    strict: bool
    checks: tuple[RequiredCheckPayload, ...]


@validated_dataclass(config=BOUNDARY_CONFIG)
class ProtectionPayload:
    """Effective classic branch-protection response."""

    required_status_checks: StatusChecksPayload
    enforce_admins: EnabledPayload
    required_conversation_resolution: EnabledPayload
    required_linear_history: EnabledPayload
    allow_force_pushes: EnabledPayload
    allow_deletions: EnabledPayload
    required_pull_request_reviews: ReviewsPayload | None = None


@validated_dataclass(config=BOUNDARY_CONFIG)
class AppPayload:
    """GitHub App identity attached to a check run."""

    id: int
    slug: str


RunStatus = Literal["queued", "in_progress", "completed", "waiting", "requested", "pending"]


@validated_dataclass(config=BOUNDARY_CONFIG)
class CheckPayload:
    """One exact-commit check run; a completed run says how and when it finished."""

    name: str
    head_sha: str
    status: RunStatus
    conclusion: str | None
    completed_at: AwareDatetime | None
    app: AppPayload

    @model_validator(mode="after")
    def require_consistent_completion(self) -> Self:
        """Reject a completed run without a conclusion and a time, or a conclusion before that."""
        completed = self.status == "completed"
        if completed != (self.conclusion is not None):
            raise ValueError(f"check status {self.status} contradicts its conclusion")
        if completed and self.completed_at is None:
            raise ValueError("completed check has no completion time")
        return self


@validated_dataclass(config=BOUNDARY_CONFIG)
class ParentPayload:
    """One parent commit identity."""

    sha: str


@validated_dataclass(config=BOUNDARY_CONFIG)
class CommitParentsPayload:
    """GitHub single-commit response; ``parents`` is required, never defaulted."""

    sha: str
    parents: tuple[ParentPayload, ...]


@validated_dataclass(config=BOUNDARY_CONFIG)
class CheckRunsPayload:
    """One complete page of exact-commit check runs."""

    total_count: int
    check_runs: tuple[CheckPayload, ...]


@validated_dataclass(config=BOUNDARY_CONFIG)
class WorkflowRunPayload:
    """One exact-commit GitHub Actions workflow run and its current status."""

    head_sha: str
    status: RunStatus


@validated_dataclass(config=BOUNDARY_CONFIG)
class WorkflowRunsPayload:
    """One complete page of exact-commit workflow runs."""

    total_count: int
    workflow_runs: tuple[WorkflowRunPayload, ...]


@validated_dataclass(config=BOUNDARY_CONFIG)
class CodeqlPayload:
    """Managed CodeQL default-setup state."""

    state: str


@validated_dataclass(config=BOUNDARY_CONFIG)
class GitHubErrorPayload:
    """Non-secret provider message used only for reviewed error distinctions."""

    message: str


def read_repository(transport: GitHubTransport, owner: str, name: str) -> RepositorySnapshot:
    """Read one fleet member exclusively from authoritative exact-main endpoints."""
    base = f"repos/{owner}/{name}"
    commit = read_model(transport, f"{base}/commits/main", CommitPayload)
    evidence = read_source_evidence(transport, base, owner, name, commit.sha)
    snapshot = build_snapshot(read_snapshot_parts(transport, base, evidence))
    assert_main_stable(transport, base, commit.sha)
    return snapshot


def read_source_evidence(
    transport: GitHubTransport, base: str, owner: str, name: str, sha: str
) -> SourceEvidence:
    """Read exact source bytes and dependency graph for one starting main identity."""
    tree = read_tree(transport, base, sha)
    paths = source_paths(tree)
    sources = tuple(read_source(transport, base, sha, path) for path in paths)
    identity = f"github.com/{owner}/{name}@{sha}"
    location = ModuleLocation(base, sha, "dagger.json", identity)
    configs, missing = read_dagger_graph(transport, location, tree)
    ancestry = read_pin_ancestry(transport, configs)
    return SourceEvidence(name, sha, sources, configs, missing, ancestry)


def read_pin_ancestry(
    transport: GitHubTransport, configs: tuple[DaggerConfig, ...]
) -> tuple[PinAncestry, ...]:
    """Compare every floored central pin against its floor and central main."""
    return tuple(
        PinAncestry(
            floor=floor,
            pin=pin,
            floor_status=read_compare_status(transport, floor, pin),
            main_status=read_compare_status(transport, pin, "main"),
        )
        for floor, pin in required_minimum_pins(configs)
    )


def read_compare_status(transport: GitHubTransport, base: str, head: str) -> str:
    """Return GitHub's ancestry status; a 404 means no common history."""
    path = f"{CENTRAL_REPOSITORY}/compare/{base}...{head}?per_page=1"
    response = transport.get(path)
    if response.status == HTTP_NOT_FOUND:
        return "unrelated"
    return parse_model(response, path, ComparePayload).status


def assert_main_stable(transport: GitHubTransport, base: str, expected_sha: str) -> None:
    """Close the exact-main TOCTOU window after every other evidence read."""
    current = read_model(transport, f"{base}/commits/main", CommitPayload)
    if current.sha != expected_sha:
        raise FleetAccessError(f"main moved during authoritative scan for {base}")


def read_snapshot_parts(
    transport: GitHubTransport, base: str, evidence: SourceEvidence
) -> SnapshotParts:
    """Read non-source evidence and assemble immutable snapshot parts."""
    protection = read_protection(transport, base)
    checks = read_checks(transport, base, evidence.sha)
    workflow_runs = read_workflow_runs(transport, base, evidence.sha)
    settled = is_settled(checks, workflow_runs, evidence.sha)
    previous = () if settled else read_previous_mains(transport, base, evidence.sha, protection)
    codeql = read_model(transport, f"{base}/code-scanning/default-setup", CodeqlPayload)
    environments = read_environments(transport, base)
    secrets = read_secret_names(transport, f"{base}/actions/secrets?per_page=100")
    return SnapshotParts(
        evidence, protection, checks, workflow_runs, codeql, environments, secrets, previous
    )


def is_settled(checks: CheckRunsPayload, workflow_runs: WorkflowRunsPayload, sha: str) -> bool:
    """Return whether everything that GitHub started for exact main has finished."""
    pending = build_pending_workflow_runs(workflow_runs, sha)
    return not pending and all(item.status == "completed" for item in checks.check_runs)


def read_previous_mains(
    transport: GitHubTransport, base: str, sha: str, protection: Protection
) -> tuple[PreviousMain, ...]:
    """Read older main commits, newest first, until each required check has a result."""
    older = older_mains(transport, base, sha, frozenset(protection.checks))
    return tuple(islice(older, PREVIOUS_MAIN_LIMIT))


def older_mains(
    transport: GitHubTransport, base: str, sha: str, missing: frozenset[RequiredCheck]
) -> Iterator[PreviousMain]:
    """Yield first parents while one of these checks has no result on any of them."""
    while missing and (
        parents := read_model(transport, f"{base}/commits/{sha}", CommitParentsPayload).parents
    ):
        sha = parents[0].sha
        runs = build_check_runs(read_checks(transport, base, sha))
        yield PreviousMain(sha, runs)
        missing -= {RequiredCheck(run.name, run.app_id) for run in without_cancelled(runs)}


def read_model[T](transport: GitHubTransport, path: str, model: type[T]) -> T:
    """Validate one successful GitHub response against its exact schema."""
    return parse_model(transport.get(path), path, model)


def parse_model[T](response: HttpResponse, path: str, model: type[T]) -> T:
    """Validate one already-read GitHub response against its exact schema."""
    if response.status != HTTP_OK:
        raise access_error(path, response)
    try:
        return TypeAdapter(model).validate_json(response.body)
    except ValidationError as error:
        raise FleetAccessError(f"invalid authoritative response for {path}: {error}") from error


def access_error(path: str, response: HttpResponse) -> FleetAccessError:
    """Name the minimum fine-grained PAT permission for one failed endpoint."""
    repository = unprotected_repository(path, response)
    if repository is not None:
        return FleetAccessError(
            f"GitHub branch protection is absent for {repository} branch main; "
            "protect main before running the authoritative fleet scan"
        )
    scope = required_scope(path)
    return FleetAccessError(f"GitHub {response.status} for {path}; token requires {scope}")


def unprotected_repository(path: str, response: HttpResponse) -> str | None:
    """Return repository identity only for GitHub's explicit unprotected-main response."""
    repository = main_protection_repository(path)
    if repository is None:
        return None
    if response.status != HTTP_NOT_FOUND:
        return None
    return repository if github_error_message(response.body) == "Branch not protected" else None


def main_protection_repository(path: str) -> str | None:
    """Extract owner/repository only from the reviewed main-protection endpoint."""
    suffix = "/branches/main/protection"
    if not path.startswith("repos/") or not path.endswith(suffix):
        return None
    return path.removeprefix("repos/").removesuffix(suffix)


def github_error_message(body: str) -> str | None:
    """Read the typed GitHub error discriminator without reflecting response text."""
    try:
        payload = TypeAdapter(GitHubErrorPayload).validate_json(body)
    except ValidationError:
        return None
    return payload.message


def required_scope(path: str) -> str:
    """Map each authoritative endpoint to GitHub's minimum read permission."""
    if is_environment_secret_path(path):
        return "Environments:read"
    scopes = (
        ("/actions/secrets", "Secrets:read"),
        ("/actions/runs", "Actions:read"),
        ("/environments", "Actions:read"),
        ("/protection", "Administration:read"),
        ("/code-scanning/default-setup", "Administration:read"),
        ("/check-runs", "Checks:read"),
    )
    return next((scope for marker, scope in scopes if marker in path), "Contents:read")


def is_environment_secret_path(path: str) -> bool:
    """Return whether one endpoint reads environment-scoped secret names."""
    return "/environments/" in path and "/secrets" in path


def read_tree(transport: GitHubTransport, base: str, sha: str) -> TreePayload:
    """Read and prove a complete recursive tree for the exact commit."""
    path = f"{base}/git/trees/{sha}?recursive=1"
    tree = read_model(transport, path, TreePayload)
    if tree.truncated or tree.sha != sha:
        raise FleetAccessError(f"incomplete authoritative source tree for {base}@{sha}")
    return tree


def source_paths(tree: TreePayload) -> tuple[str, ...]:
    """Select all authored workflow and Dagger module source files."""
    return tuple(entry.path for entry in tree.tree if is_policy_source(entry))


def read_dagger_graph(
    transport: GitHubTransport, root: ModuleLocation, tree: TreePayload
) -> tuple[tuple[DaggerConfig, ...], tuple[str, ...]]:
    """Resolve the exact root configuration and every resolvable dependency."""
    if not tree_has_config(tree, root.path):
        return (), (root.identity,)
    return visit_config(transport, root, ())


def tree_has_config(tree: TreePayload, path: str) -> bool:
    """Return whether the authoritative tree contains one config blob."""
    return any(entry.path == path and entry.type == "blob" for entry in tree.tree)


def visit_config(
    transport: GitHubTransport, location: ModuleLocation, ancestors: tuple[str, ...]
) -> tuple[tuple[DaggerConfig, ...], tuple[str, ...]]:
    """Resolve one config recursively while preserving cycles for policy."""
    if location.identity in ancestors:
        return (), ()
    config = read_dagger_config(transport, location)
    if config is None:
        return (), (location.identity,)
    children = child_locations(location, config.dependencies)
    next_ancestors = (*ancestors, location.identity)
    results = tuple(visit_config(transport, child, next_ancestors) for child in children)
    return (config, *merge_configs(results)), merge_missing(results)


def merge_configs(
    results: tuple[tuple[tuple[DaggerConfig, ...], tuple[str, ...]], ...],
) -> tuple[DaggerConfig, ...]:
    """Deduplicate recursively resolved config identities in traversal order."""
    configs = tuple(config for found, _ in results for config in found)
    return tuple({config.identity: config for config in configs}.values())


def merge_missing(
    results: tuple[tuple[tuple[DaggerConfig, ...], tuple[str, ...]], ...],
) -> tuple[str, ...]:
    """Deduplicate unresolved config identities in traversal order."""
    return tuple(dict.fromkeys(item for _, missing in results for item in missing))


def read_dagger_config(transport: GitHubTransport, location: ModuleLocation) -> DaggerConfig | None:
    """Read and validate one exact dependency configuration."""
    source = read_optional_source(transport, location)
    if source is None:
        return None
    payload = parse_dagger_config(source)
    lock = read_generated_lock(transport, location, payload)
    return build_dagger_config(location, payload, lock)


def build_dagger_config(
    location: ModuleLocation, payload: DaggerConfigPayload, lock: SourceFile | None
) -> DaggerConfig:
    """Translate exact external config and lock metadata into domain evidence."""
    return DaggerConfig(
        location.identity,
        location.path,
        payload.name,
        payload.engine_version,
        build_dependencies(payload),
        payload.sdk.source,
        payload.source,
        lock,
    )


def build_dependencies(payload: DaggerConfigPayload) -> tuple[DaggerDependency, ...]:
    """Translate strict generated dependency metadata into domain evidence."""
    return tuple(
        DaggerDependency(item.name, item.source, item.pin) for item in payload.dependencies
    )


def read_generated_lock(
    transport: GitHubTransport, location: ModuleLocation, payload: DaggerConfigPayload
) -> SourceFile | None:
    """Read the committed generated language lock at the same exact revision."""
    path = generated_lock_path(location.path, payload.source, payload.sdk.source)
    if path is None:
        return None
    lock_location = ModuleLocation(location.base, location.sha, path, location.identity)
    return read_optional_source(transport, lock_location)


def generated_lock_path(config_path: str, source: str, sdk: str) -> str | None:
    """Return the Dagger-generated lock location for a supported language SDK."""
    filename = {"python": "uv.lock", "typescript": "yarn.lock"}.get(sdk)
    if filename is None:
        return None
    module_root = posixpath.dirname(config_path)
    return posixpath.normpath(posixpath.join(module_root, source, filename))


def parse_dagger_config(source: SourceFile) -> DaggerConfigPayload:
    """Validate exact dagger.json bytes at the GitHub boundary."""
    try:
        return TypeAdapter(DaggerConfigPayload).validate_json(source.text)
    except ValidationError as error:
        raise FleetAccessError(f"invalid Dagger config for {source.path}: {error}") from error


def read_optional_source(transport: GitHubTransport, location: ModuleLocation) -> SourceFile | None:
    """Read a dependency config, representing an authoritative 404 as missing."""
    path = f"{location.base}/contents/{location.path}?ref={location.sha}"
    response = transport.get(path)
    if response.status == HTTP_NOT_FOUND:
        return None
    payload = parse_content_response(response, path)
    return decode_source(payload, location.path, location.base)


def child_locations(
    parent: ModuleLocation, dependencies: tuple[DaggerDependency, ...]
) -> tuple[ModuleLocation, ...]:
    """Resolve fetchable exact remote or in-repository dependency locations."""
    locations = tuple(dependency_location(parent, item.source) for item in dependencies)
    return tuple(item for item in locations if item is not None)


def dependency_location(parent: ModuleLocation, source: str) -> ModuleLocation | None:
    """Translate one immutable remote or local source into GitHub coordinates."""
    remote = parse_pinned_remote(source)
    if remote is not None:
        return remote_location(remote)
    path = local_dependency_path(parent.path, source)
    if path is None:
        return None
    identity = location_identity(parent.base, parent.sha, path)
    return ModuleLocation(parent.base, parent.sha, path, identity)


def remote_location(remote: tuple[str, str, str, str]) -> ModuleLocation:
    """Build one exact remote config location from a validated reference."""
    owner, repo, subpath, sha = remote
    path = posixpath.join(subpath, "dagger.json")
    identity = f"github.com/{owner}/{repo}" + (f"/{subpath}" if subpath else "") + f"@{sha}"
    return ModuleLocation(f"repos/{owner}/{repo}", sha, path, identity)


def location_identity(base: str, sha: str, config_path: str) -> str:
    """Build a canonical module identity for an in-repository config path."""
    repository = base.removeprefix("repos/")
    subpath = posixpath.dirname(config_path)
    suffix = "" if subpath in {"", "."} else f"/{subpath}"
    return f"github.com/{repository}{suffix}@{sha}"


def is_policy_source(entry: TreeEntry) -> bool:
    """Return whether one blob is executable policy source."""
    authored = any((is_workflow_path(entry.path), is_module_path(entry.path)))
    return entry.type == "blob" and authored


def is_workflow_path(path: str) -> bool:
    """Return whether one path is an authored GitHub workflow."""
    return path.startswith(WORKFLOW_PREFIX) and path.endswith((".yml", ".yaml"))


def is_module_path(path: str) -> bool:
    """Return whether one path is an authored Dagger module source."""
    module_root = any(path.startswith(prefix) for prefix in MODULE_PREFIXES)
    return module_root and path.endswith((".py", ".ts"))


def read_source(transport: GitHubTransport, base: str, sha: str, path: str) -> SourceFile:
    """Decode one exact-commit GitHub contents response."""
    payload = read_model(transport, f"{base}/contents/{path}?ref={sha}", ContentPayload)
    return decode_source(payload, path, base)


def parse_content_response(response: HttpResponse, path: str) -> ContentPayload:
    """Validate one already-read contents response."""
    if response.status != HTTP_OK:
        raise access_error(path, response)
    try:
        return TypeAdapter(ContentPayload).validate_json(response.body)
    except ValidationError as error:
        raise FleetAccessError(f"invalid authoritative response for {path}: {error}") from error


def decode_source(payload: ContentPayload, path: str, base: str) -> SourceFile:
    """Decode and identity-check one base64 GitHub contents payload."""
    if payload.type != "file" or payload.encoding != "base64" or payload.path != path:
        raise FleetAccessError(f"invalid exact source identity for {base}/{path}")
    try:
        encoded = "".join(payload.content.splitlines())
        text = base64.b64decode(encoded, validate=True).decode()
    except (ValueError, UnicodeDecodeError) as error:
        raise FleetAccessError(f"invalid exact source bytes for {base}/{path}") from error
    return SourceFile(path=path, text=text)


def read_protection(transport: GitHubTransport, base: str) -> Protection:
    """Translate effective REST protection without losing app identity."""
    payload = read_model(transport, f"{base}/branches/main/protection", ProtectionPayload)
    checks = build_required_checks(payload.required_status_checks.checks)
    reviews = payload.required_pull_request_reviews
    return Protection(
        strict=payload.required_status_checks.strict,
        enforce_admins=payload.enforce_admins.enabled,
        approvals=0 if reviews is None else reviews.required_approving_review_count,
        conversation_resolution=payload.required_conversation_resolution.enabled,
        linear_history=payload.required_linear_history.enabled,
        allow_force_pushes=payload.allow_force_pushes.enabled,
        allow_deletions=payload.allow_deletions.enabled,
        checks=checks,
    )


def build_required_checks(checks: tuple[RequiredCheckPayload, ...]) -> tuple[RequiredCheck, ...]:
    """Translate strict external app identities into immutable domain checks."""
    return tuple(RequiredCheck(item.context, item.app_id) for item in checks)


def read_checks(transport: GitHubTransport, base: str, sha: str) -> CheckRunsPayload:
    """Read every exact-main check-run page and prove the complete set."""
    endpoint = f"{base}/commits/{sha}/check-runs?per_page={CHECK_PAGE_SIZE}"
    first = read_model(transport, f"{endpoint}&page=1", CheckRunsPayload)
    total = first.total_count
    runs = list(first.check_runs)
    pages = max(1, (total + CHECK_PAGE_SIZE - 1) // CHECK_PAGE_SIZE)
    for page in range(2, pages + 1):
        batch = read_model(transport, f"{endpoint}&page={page}", CheckRunsPayload)
        if batch.total_count != total:
            raise FleetAccessError(f"inconsistent authoritative check runs for {base}@{sha}")
        runs.extend(batch.check_runs)
    if len(runs) != total:
        raise FleetAccessError(f"incomplete authoritative check runs for {base}@{sha}")
    return CheckRunsPayload(total_count=total, check_runs=tuple(runs))


def read_workflow_runs(transport: GitHubTransport, base: str, sha: str) -> WorkflowRunsPayload:
    """Read every exact-main workflow-run page and prove the complete set.

    A queued or in-progress run proves GitHub Actions is still settling the exact
    main even when the required context's check run has not been created yet.
    """
    endpoint = f"{base}/actions/runs?head_sha={sha}&per_page={WORKFLOW_RUN_PAGE_SIZE}"
    first = read_model(transport, f"{endpoint}&page=1", WorkflowRunsPayload)
    total = first.total_count
    runs = list(first.workflow_runs)
    pages = max(1, (total + WORKFLOW_RUN_PAGE_SIZE - 1) // WORKFLOW_RUN_PAGE_SIZE)
    for page in range(2, pages + 1):
        batch = read_model(transport, f"{endpoint}&page={page}", WorkflowRunsPayload)
        if batch.total_count != total:
            raise FleetAccessError(f"inconsistent authoritative workflow runs for {base}@{sha}")
        runs.extend(batch.workflow_runs)
    if len(runs) != total:
        raise FleetAccessError(f"incomplete authoritative workflow runs for {base}@{sha}")
    return WorkflowRunsPayload(total_count=total, workflow_runs=tuple(runs))


def read_environments(transport: GitHubTransport, base: str) -> tuple[DeploymentEnvironment, ...]:
    """Read every environment, branch policy, and secret name."""
    path = f"{base}/environments?per_page=100"
    payload = read_complete_page(transport, path, EnvironmentsPayload, "environments")
    return tuple(read_environment(transport, base, item) for item in payload.environments)


def read_environment(
    transport: GitHubTransport, base: str, payload: EnvironmentPayload
) -> DeploymentEnvironment:
    """Read one environment's name-only policy evidence."""
    encoded = quote(payload.name, safe="")
    branch_names = read_branch_names(transport, base, encoded, payload)
    secret_path = f"{base}/environments/{encoded}/secrets?per_page=100"
    secret_names = read_secret_names(transport, secret_path)
    policy = payload.deployment_branch_policy
    protected = False if policy is None else policy.protected_branches
    custom = False if policy is None else policy.custom_branch_policies
    return DeploymentEnvironment(payload.name, protected, custom, branch_names, secret_names)


def read_branch_names(
    transport: GitHubTransport, base: str, name: str, environment: EnvironmentPayload
) -> tuple[str, ...]:
    """Read custom deployment branches only when GitHub enables them."""
    policy = environment.deployment_branch_policy
    if policy is None or not policy.custom_branch_policies:
        return ()
    path = f"{base}/environments/{name}/deployment-branch-policies?per_page=100"
    payload = read_complete_page(transport, path, BranchPoliciesPayload, "branch_policies")
    return tuple(item.name for item in payload.branch_policies if item.type == "branch")


def read_secret_names(transport: GitHubTransport, path: str) -> tuple[str, ...]:
    """Read only secret names and prove the page is complete."""
    payload = read_complete_page(transport, path, SecretsPayload, "secrets")
    return tuple(sorted(item.name for item in payload.secrets))


def read_complete_page[T: CompletePage](
    transport: GitHubTransport, path: str, model: type[T], collection: str
) -> T:
    """Read one bounded page and fail when GitHub reports omitted entries."""
    payload = read_model(transport, path, model)
    total = payload.total_count
    items = cast(tuple[object, ...], getattr(payload, collection))
    if total != len(items):
        raise FleetAccessError(f"incomplete authoritative page for {path}")
    return payload


def build_snapshot(parts: SnapshotParts) -> RepositorySnapshot:
    """Assemble validated API evidence into the domain snapshot."""
    workflows = select_sources(parts.evidence.sources, WORKFLOW_PREFIX)
    modules = select_modules(parts.evidence.sources)
    runs = build_check_runs(parts.checks)
    apps = build_check_apps(parts.checks)
    references = legacy_references(workflows)
    projection = SnapshotProjection(workflows, modules, runs, apps, references)
    return create_snapshot(parts, projection)


def create_snapshot(parts: SnapshotParts, projection: SnapshotProjection) -> RepositorySnapshot:
    """Create the final typed domain snapshot from grouped evidence."""
    evidence = parts.evidence
    builder = snapshot_base(evidence, projection)
    builder = snapshot_controlled(builder, parts, projection)
    return builder(
        legacy_references=projection.legacy_references,
        dagger_configs=evidence.configs,
        missing_dagger_configs=evidence.missing,
        environments=parts.environments,
        repository_secret_names=parts.repository_secrets,
        pin_ancestry=evidence.ancestry,
        pending_check_runs=build_pending_check_runs(parts.checks),
        pending_workflow_runs=build_pending_workflow_runs(parts.workflow_runs, evidence.sha),
        previous_mains=parts.previous,
    )


def snapshot_base(
    evidence: SourceEvidence, projection: SnapshotProjection
) -> partial[RepositorySnapshot]:
    """Bind exact source evidence to a typed snapshot constructor."""
    return partial(
        RepositorySnapshot,
        name=evidence.name,
        sha=evidence.sha,
        workflows=projection.workflows,
        modules=projection.modules,
    )


def snapshot_controlled(
    builder: partial[RepositorySnapshot],
    parts: SnapshotParts,
    projection: SnapshotProjection,
) -> partial[RepositorySnapshot]:
    """Bind protection and exact-main integration evidence."""
    return partial(
        builder,
        protection=parts.protection,
        check_runs=projection.runs,
        check_apps=projection.apps,
        codeql_default_state=parts.codeql.state,
    )


def select_sources(sources: tuple[SourceFile, ...], prefix: str) -> tuple[SourceFile, ...]:
    """Select one reviewed source family from exact-main bytes."""
    return tuple(item for item in sources if item.path.startswith(prefix))


def select_modules(sources: tuple[SourceFile, ...]) -> tuple[SourceFile, ...]:
    """Select authored module sources from either Dagger SDK layout."""
    return tuple(
        item for item in sources if any(item.path.startswith(prefix) for prefix in MODULE_PREFIXES)
    )


def build_check_runs(checks: CheckRunsPayload) -> tuple[CheckRun, ...]:
    """Translate only concluded checks into greenable domain evidence."""
    return tuple(to_check_run(item) for item in checks.check_runs if item.status == "completed")


def build_pending_check_runs(checks: CheckRunsPayload) -> tuple[PendingCheck, ...]:
    """Keep queued or in-progress checks apart so they can never count as green."""
    return tuple(
        PendingCheck(name=item.name, app_id=item.app.id, head_sha=item.head_sha)
        for item in checks.check_runs
        if item.status != "completed"
    )


def build_pending_workflow_runs(
    workflow_runs: WorkflowRunsPayload, sha: str
) -> tuple[PendingWorkflowRun, ...]:
    """Keep only exact-commit workflow runs that are still queued or in progress."""
    return tuple(
        PendingWorkflowRun(head_sha=item.head_sha)
        for item in workflow_runs.workflow_runs
        if item.status != "completed" and item.head_sha == sha
    )


def build_check_apps(checks: CheckRunsPayload) -> tuple[CheckApp, ...]:
    """Return the distinct check application identities observed on exact main."""
    identities = sorted({(item.app.slug, item.app.id) for item in checks.check_runs})
    return tuple(CheckApp(slug=slug, app_id=app_id) for slug, app_id in identities)


def to_check_run(payload: CheckPayload) -> CheckRun:
    """Preserve app and exact-commit identity for one check run."""
    if payload.conclusion is None or payload.completed_at is None:
        raise ValueError("an in-progress check cannot become domain evidence")
    return CheckRun(
        name=payload.name,
        app_id=payload.app.id,
        head_sha=payload.head_sha,
        conclusion=payload.conclusion,
        completed_at=payload.completed_at,
    )


def legacy_references(workflows: tuple[SourceFile, ...]) -> tuple[str, ...]:
    """Locate live execution references to the retiring central controls."""
    markers = tuple(f"uses: {owner}/ci/" for owner in ALLOWED_OWNERS)
    return tuple(source.path for source in workflows if any(m in source.text for m in markers))
