# Architecture

This page explains how the scripts are put together, what runs on every change, and what the daily
check of our ten projects looks for.

This repo has two jobs:

1. Hold the build scripts that our projects share. They come as three [Dagger](https://dagger.io)
   modules, and each project installs the ones it needs at an exact commit.
2. Check, every day, that each of those projects still runs its builds the agreed way.

The rule behind both: **GitHub Actions only starts things; Dagger does the work.** A workflow file
checks out the code and calls one Dagger function. Tests, builds, scans and deploys all happen inside
Dagger, so the same steps run on a laptop and on GitHub. A few reviewed jobs are allowed to run outside
Dagger. They are listed under [Jobs that run outside Dagger](#jobs-that-run-outside-dagger).

```mermaid
flowchart LR
    R["10 consumer repos<br/>(almamesh, aml-filter, assay,<br/>edge-proc, edge-reco, edgeproc-core,<br/>privacy-core, agentic-saga,<br/>agentic-context-service, agentic-tab-context)"] -->|"pinned 40-hex SHA in dagger.json"| PF["portfolio-foundation<br/>(guard · envelope · green-main · lineage)"]
    R -->|"3 static-site repos"| CP["cloudflare-pages<br/>(deploy + live check)"]
    R -->|"4 Python package repos"| PP["python-package<br/>(audit · wheel · sdist)"]
    FL["dagger call fleet<br/>(gainratio/ci)"] -.->|"audits main, branch protection,<br/>and module pins daily"| R
```

For an interactive picture, open the [runtime map](architecture/index.html) (its data is in
[runtime.architecture.json](architecture/runtime.architecture.json)).

## The pieces

| Path | What it is |
|---|---|
| `.dagger/src/ci/main.py` | The root Dagger module. Public functions: `ci`, `security`, `fleet`, `image-mirror`, `image-mirror-verify`, `module-fixtures`. |
| `.dagger/src/ci/fleet_policy.py` | The rules every consumer repo must follow (pure Python, no network). |
| `.dagger/src/ci/github_fleet.py` | Reads the real state of each repo from the GitHub API and feeds it to the rules. |
| `.dagger/src/ci/fleet.py` | The list of consumer repos and what each must have (branch protection, deadlines). |
| `.dagger/src/ci/fleet_coverage.py` | Finds every repo that pins a module from here, so none is left unchecked. |
| `modules/portfolio-foundation/` | Shared module: exact source identity, repo safety checks, artifact envelopes, "is `main` green at this SHA" evidence, and release lineage checks for publisher jobs. Used by all ten projects. |
| `modules/cloudflare-pages/` | Shared module: checks and deploys a Cloudflare Pages site, then confirms the live site serves that deployment. Used by `almamesh`, `aml-filter` and `edge-reco`. |
| `modules/python-package/` | Shared module: audits, builds and checks a Python wheel and sdist. It never uploads to PyPI. Used by `agentic-context-service`, `agentic-saga`, `edge-proc` and `edgeproc-core`. |
| `mirror/images.json` | The container images our builds pull, each with its exact digest and the address of our copy (`ghcr.io/gainratio/mirror/...`). The tests fail if a shared module pulls an image that isn't on this list. |
| `tests/dagger/python_consumer/`, `tests/dagger/typescript_consumer/` | Tiny consumer modules that prove the shared modules work from Python and TypeScript code. |
| `.github/workflows/` | Five thin workflows; every job is Dagger transport except the reviewed host-engine test tier. |

## Why consumers pin an exact commit

A consumer installs a shared module at a full 40-character commit SHA, for example
`github.com/gainratio/ci/modules/portfolio-foundation@<sha>`. Dagger writes both `source` and
`pin` into the consumer's `dagger.json`. The exact commit means a reviewer approved exactly
those bytes, and a consumer does not change behavior when this repo's `main` moves. Upgrading
is a deliberate pull request in the consumer. `main`, `latest`, tags and short SHAs are
rejected by the policy check.

This repo itself uses its foundation module as a local, same-tree dependency (see
[`dagger.json`](../dagger.json)), so central CI always tests the module bytes in the current
commit.

The full install steps, a realistic consumer flow, secrets rules and rollback are in
[dagger-modules.md](dagger-modules.md).

## Workflows

Only five workflows exist:

| Workflow | Triggered by | Dagger function |
|---|---|---|
| `dagger.yml` | pull request, push to `main`, manual | `ci`, required `Dagger host engine` (host-only tier), and `fleet` after both required checks on a push to `main` |
| `consumer-drift.yml` | daily, manual | `fleet` |
| `dagger-security.yml` | weekly, manual | `security` |
| `image-mirror.yml` | pull request and push to `main` for mirror paths, weekly, manual | `image-mirror-verify` (pull request) / `image-mirror` (main) |
| `module-canary.yml` | weekly, manual | `module-fixtures` |

Every Dagger ingress job uses exactly two pinned actions:

1. `actions/checkout` with `persist-credentials: false`
2. `dagger/dagger-for-github` pinned to a full commit SHA and Dagger 0.21.8

The reviewed `host-engine` job uses pinned checkout, `dagger/dagger-for-github` in
install-only mode (no verb, module, args, call, or check input, with version `0.21.8`), and
`astral-sh/setup-uv`. Fleet policy pins its read-only boundary, requires the exact host-runner
command, and rejects credentials or conditional skips.

The module receives source through an explicit typed `dagger.Workspace` and stores an explicit
`dagger.Directory`. Credentials cross public Dagger functions as `dagger.Secret`. Generated SDK
bytes are mounted separately as toolchain data, so they cannot silently expand the
caller-selected source snapshot.

## What `dagger call ci` checks

- Ruff formatting and linting
- strict mypy
- Xenon Grade A complexity
- pytest with at least 90% core coverage (and 90% branch coverage)
- locked dependency audit
- actionlint
- Zizmor, failing on medium or high findings
- Gitleaks over both the exact source snapshot and complete Git history
- each shared module's own tests, and the two tiny consumer modules that install them from Python and
  TypeScript

The same graph runs locally and in GitHub. Hosted calls bind full-history scanning to
`${{ github.sha }}`.

### Hosted host-engine tier

Nested Dagger containers have no host Docker daemon or host Dagger CLI, so the six node ids
in `HOSTED_SKIPPED_TESTS` (`.dagger/src/ci/main.py`) are deselected from the nested module
gates. They are not accepted gaps: the required `Dagger host engine` job in `dagger.yml` runs
them on a GitHub-hosted `ubuntu-latest` runner with `git`, host Docker, and the pinned Dagger
0.21.8 CLI, plus the root clean-regeneration test:

- `modules/portfolio-foundation/.dagger/tests/test_guard_integration.py` (the whole file)
- `modules/portfolio-foundation/.dagger/tests/test_artifact.py::test_should_envelope_nested_directory_and_reject_unexpected_input`
- `modules/portfolio-foundation/.dagger/tests/test_artifact.py::test_should_reject_symlink_and_preserve_control_filename_in_evidence`
- `modules/portfolio-foundation/.dagger/tests/test_bootstrap.py::test_should_bootstrap_clean_module_before_frozen_sync`
- `modules/portfolio-foundation/.dagger/tests/test_source_integration.py::test_should_bind_exact_nested_public_tree_and_reject_tampering`
- `modules/cloudflare-pages/.dagger/tests/test_deploy_contract.py::test_should_run_real_dagger_mock_provider_contract`
- `.dagger/tests/test_module_fixtures.py::test_should_regenerate_clean_clients_without_tracked_drift`

The first five belong to `modules/portfolio-foundation` and the sixth to
`modules/cloudflare-pages`. They need host Docker (`gitleaks` via `docker run`) or a host
Dagger CLI working in a temporary directory; a nested CLI resolves paths against the
container workdir instead. The job invokes
`uv run --directory .dagger python -m ci.host_engine`, whose command list is derived directly
from `HOSTED_SKIPPED_TESTS`; it prepares each module with `dagger -m .. develop` and a frozen
uv sync before running the exact node ids above. Hosted `dagger call ci` still runs Gitleaks
through the foundation's `guard`.

Central branch protection requires both `Dagger` and `Dagger host engine`, and the fleet
contract names both contexts for `ci`. Removing, renaming, or skipping the job therefore fails
the exact-main fleet evidence. Run the same tier locally on a host with Docker and Dagger
0.21.8 using each module's `poe gate`, the root `poe gate`, and
`uv run --directory .dagger python -m ci.host_engine`.

## What `dagger call fleet` checks

`fleet` reads the exact current `main` of every consumer repo from GitHub (plus this repo
with `--include-central`). The consumers are:

- `agentic-context-service`
- `agentic-saga`
- `agentic-tab-context`
- `almamesh`
- `aml-filter`
- `assay`
- `edge-proc`
- `edge-reco`
- `edgeproc-core`
- `privacy-core`

It also fails if any other `gainratio` or `hseshadr` repository pins a central ci module but
is missing from that list (`uncovered-consumer`; see
[Fleet coverage](dagger-modules.md#fleet-coverage)). Any inaccessible or incomplete evidence
is an error: an unreadable repository becomes an `evidence-unreadable` finding rather than
stopping the scan, and a scan that inspected nothing cannot report success.

Read-only GitHub API calls retry transient 5xx, 408, 429, and timed-out transport failures with
bounded backoff. `Retry-After` and `X-RateLimit-*` headers set the wait; any wait above 30
seconds fails closed immediately instead of sleeping through the run. The reader issues `GET`
only, so no write is retried, and exhausted attempts still become `evidence-unreadable`.
For every consumer it requires:

- every repository-authored workflow job is thin pinned Dagger ingress;
- source is an explicit typed `Directory` or `Workspace`;
- Dagger-exposed credential arguments are typed `Secret`;
- branch protection is strict and requires the reviewed status contexts, bound to GitHub
  Actions app ID `15368`: `Dagger` for every consumer, plus `Dev-tool audit` for `aml-filter`,
  `Security evidence` and `Showcase UI` for `agentic-context-service`, and `Dagger host engine`
  for central `ci`;
- the newest finished run of every required check, including central `Dagger host engine`,
  succeeded on the exact current `main` SHA
  ([when `main` counts as green](#when-main-counts-as-green));
- managed CodeQL default setup is disabled;
- no independent execution app controls the build or deploy path;
- no live workflow executes a retired `gainratio/ci` reusable control;
- every pinned central module is on `gainratio/ci` `main` and at or after its reviewed
  required-minimum floor ([details](dagger-modules.md#required-minimum-pins));
- no `dagger-for-github` input pastes `${{ inputs.* }}`, `${{ github.event.* }}` or
  `${{ github.head_ref }}` into the shell (`dagger-args-expression`); pass it through `env:`;
- a job turns red when its Dagger step fails. The step names the function it runs (`dagger-verb`),
  and nothing in it can skip Dagger or hide its result, such as `if`, `continue-on-error` or
  `|| true` (`dagger-cannot-fail`, [details](dagger-modules.md#steps-that-cannot-fail)). Whether
  the function itself can fail is something the policy can't tell.

GitGuardian is allowed only as a non-required advisory observer.

The consumer list lives in `.dagger/src/ci/fleet.py`.

### When `main` counts as green

A check can run more than once on the same commit. A weekly run, for example, tests again a commit
that passed when it was merged. The run that finished last decides: an earlier success never makes up
for a later failure.

- **Still running:** while the newest commit has no finished run, the daily check goes by the newest
  older commit that has one, up to 30 commits back.
- **Cancelled:** a cancelled run is ignored once another takes its place, because the same check is
  running again or somebody pushed a newer commit. If nothing took its place, `main` isn't green.
  That includes a job that never got a machine, which GitHub reports as cancelled too.

Only required checks count. In `agentic-context-service`, `agentic-saga`, `almamesh`, `aml-filter`,
`assay`, `edge-proc` and `edgeproc-core`, the weekly security audit is a check of its own that isn't
required, so the daily check doesn't notice when it fails.

### Jobs that run outside Dagger

The daily check fails if a job runs outside Dagger and isn't one of these reviewed ones:

- **`Dagger host engine`** in this repo. It tests Docker and the Dagger command line themselves, which
  can't be done from inside a container ([details](#hosted-host-engine-tier)).
- **Four macOS jobs in `almamesh`**: `webkit-memory`, `webkit-travel`, `webkit-portable` and
  `safari-smoke`. They test the app in Safari and in WebKit, Safari's engine, on a real Mac. GitHub's
  Mac machines can't run containers, so these can't run in Dagger. The list is `NATIVE_MACOS_LANES`
  in `.dagger/src/ci/fleet_policy.py`.
- **The upload steps around a release**, described next.

### Approved transport exceptions

The policy recognizes only two non-Dagger transports around a release candidate:

- a pinned `upload-artifact` step after a successful unprivileged Dagger candidate;
- a source-free privileged job that downloads that exact run/SHA artifact, then either invokes
  the official PyPI OIDC action with attestations or an exact-SHA remote Dagger npm publisher
  with typed GitHub OIDC URL and token inputs.

Every publisher job must open with the central `release-lineage` / `release-provenance`
step from `portfolio-foundation` (`publisher-lineage` finding otherwise; see
[Publisher lineage](dagger-modules.md#publisher-lineage)). Publisher bridges reject checkout, setup, install, build, test, free-form shell, mutable
references, excess permissions, wrong artifact identity, and missing provenance.

This repository does not publish packages. The one thing its CI uploads is a copy of each container
image in `mirror/images.json`. `image-mirror.yml` pushes them to `ghcr.io/gainratio/mirror/...` once a
week and after a merge that changes the list
([Pull images from the GHCR mirror](dagger-modules.md#pull-images-from-the-ghcr-mirror)).

## The `fleet` token

`CONSUMER_DRIFT_TOKEN` must be able to read every consumer repository. It needs:

- Contents: read
- Administration: read
- Checks: read
- Actions: read
- Pull requests: read

Administration read is required for effective branch protection and CodeQL default-setup
metadata. Checks read is required for exact-SHA app-bound check evidence. Actions read is
required to see a queued or in-progress exact-main workflow run before its required check run
exists. The scanner stops with a permission-specific message when required read access is
unavailable.

Locally, `gh auth token` usually works for your own repos.

## Scope

This is a control-plane repository, not a template catalog. It publishes no reusable
workflows, composite actions or copyable CI templates (older ones were retired; they remain in
Git history and old tags, see [CHANGELOG](../CHANGELOG.md)). The `ci-v*` tags are legacy
markers for that retired catalog, not Dagger module releases; the current stack is consumed
only at full 40-character commits. Consumer-specific application
builds stay in each consumer; consumers compose the foundation, Pages and Python package
modules instead of copying shared release mechanics. Privileged publisher jobs stay source-free
and use official registry actions outside Dagger. Dependabot may propose dependency updates,
but its pull requests are never auto-merged.

## Design history

- [Architecture design (2026-08-27)](superpowers/specs/2026-08-27-dagger-lego-architecture-design.md):
  why the shared modules exist and how they are versioned.
- [Foundation and EdgeReco canary plan (2026-08-27)](superpowers/plans/2026-08-27-dagger-lego-edge-reco-canary.md):
  the first rollout plan.
