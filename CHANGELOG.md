# Changelog

All notable changes to `gainratio/ci` are documented in this file.

## [Unreleased]

Dagger-only control plane: reusable Dagger modules (`portfolio-foundation`, `cloudflare-pages`,
`python-package`) pinned by 40-character commit SHA and daily consumer policy verification.

### Fixed

- The daily check no longer calls a red `main` green. One success on a commit used to hide every
  later failure of it, so the daily check said nothing when a weekly run failed on a commit that had
  passed before: `edge-reco` on 7 and 14 September and on 7 December, `privacy-core` on 14 September.
  Now the run that finished last decides. A run that was cancelled because the check started again,
  or because somebody pushed a newer commit, no longer turns the daily check red.
- The dependency audit in `python-package` no longer says "No known vulnerabilities found" about
  packages it never asked about. It used to accept a `uv.lock` that didn't match `pyproject.toml`,
  and it passed over packages for another platform or Python version, packages from Git, and
  PyTorch's CPU builds. Now a lock file that is out of date stops the audit and the build, every
  locked package is asked about, and one that can't be looked up fails the audit by name. **This
  turns a rule around:** a test used to demand `--frozen`, which accepts an old lock file; it now
  demands `--locked`. The four users get this when they move their `python-package` pin.
- The daily check now refuses a workflow whose Dagger step can't turn its job red. It used to accept
  a step without arguments, where the action only installs Dagger and passes, and a step with
  `|| true`, an `if` or `continue-on-error`. Each of these can keep a required check green when the
  tests fail or never run. No repository does this today. The rule covers release and publish jobs
  too.
- Two tests now run the daily check's command and look at its exit code. Before, it could have
  exited with 0 on every finding, and no test would have noticed. Its file, `fleet_cli.py`, now
  counts in the coverage report, so no file of the central module is left out.
- Root Dagger reads are uncached. `ci`, `security`, `fleet`, `image-mirror`, and
  `image-mirror-verify` now set `cache="never"`, and live container commands carry a fresh
  per-call nonce, so a repeat call re-reads GitHub, vulnerability, or mirror evidence instead
  of replaying a cached result. Contract tests pin both the decorators and the nonces.
- Branch protection now has one negative test per reviewed flag: admin enforcement,
  approvals, conversation resolution, linear history, force pushes, and deletions. Removing
  any guard now fails the suite.
- `poe lint` is now read-only. It ran `ruff check --fix` and `ruff format` in place, so
  `dagger call ci` could rewrite a dirty tree and still exit 0; the gate now runs
  `ruff check` and `ruff format --check`, matching the three module gates. A formatting
  regression fails the gate instead of being silently repaired inside the container.
- The image mirror now publishes to `ghcr.io/gainratio/mirror/...`. Since the org move, ci's
  `GITHUB_TOKEN` cannot create packages under the `hseshadr` user account
  (`DENIED: The requested installation does not exist`, run 37993357418, 12/16 proven).
  Private-package hints now link the org package page. Code keeps pulling the `hseshadr`
  copies until the `gainratio` copies are proven public; a follow-up PR repoints every pin.
- Every central workflow, module, fixture, and the engine config now pull from
  `ghcr.io/gainratio/mirror/...` (same digests). The transitional `CONSUMED_ROOT` in the mirror
  contract tests is gone, so a pin left on `hseshadr` fails the contract again.
- The foundation guard now passes the consumer's `.github/actionlint.yaml` (or `.yml`) to
  actionlint with `-config-file`. The guard lints a snapshot without `.git`, so actionlint never
  found the config on its own and rejected declared self-hosted labels such as
  `depot-ubuntu-24.04-4`. An undeclared label, or any label with no config, still fails.

### Added

- `agentic-context-service` now protects `Security evidence` and `Showcase UI` alongside
  `Dagger`. The reviewed consumer expectation, fleet tests, and control-plane docs carry the
  exact three-context contract; every other consumer stays sole-`Dagger` except `aml-filter`.
- The fleet reader retries transient GitHub read failures with bounded backoff. `GET` is the
  only method it issues; 5xx, 408, 429, timed-out transports, and rate-limit responses retry
  at most four times, honoring `Retry-After` and `X-RateLimit-Remaining`/`X-RateLimit-Reset`
  up to a 30-second wait per attempt. A reset farther away fails closed immediately instead
  of sleeping through the run, and exhausted retries still return an `evidence-unreadable`
  finding. Tests cover transient-then-success, header-driven waits, exhausted retries, and
  the absence of any write retry surface.
- The required hosted `Dagger host engine` tier runs the six host-only module tests and the
  clean client-regeneration test on a GitHub-hosted Ubuntu runner with git, host Docker, and
  the pinned Dagger 0.21.8 CLI. Its command list is derived from `HOSTED_SKIPPED_TESTS`, and
  central branch protection plus the fleet contract require both `Dagger` and
  `Dagger host engine`, so the tier is part of required evidence at main rather than a shadow.
  The main `fleet` job waits for both required checks before it scans.
- Dual-owner prep for moving the public repos to the `gainratio` org. Fleet policy, fleet
  coverage, and legacy detection accept central `ci` under exactly `hseshadr` or `gainratio`
  (`ALLOWED_OWNERS`); any other owner is still refused. Coverage lists both owners
  (`users/hseshadr/repos`, `orgs/gainratio/repos`); an unreadable owner listing is a failing
  `evidence-unreadable` finding instead of a crash. `cloudflare-pages` `deploy`/`preflight`/
  `verify` take an optional `git_source_owner` (default: the target owner) so a moved repo can
  keep a Pages project whose stored Git source still says `hseshadr`. No-op while every repo is
  on `hseshadr`.
- `cloudflare-pages` `deploy`/`preflight`/`verify` now ask `green-main-decision` about the
  envelope's own commit instead of `green-main`. If main moved past that commit while it was
  being built, they raise `superseded: <sha> is no longer main HEAD (<head>); the newer
  commit's deploy will ship it` before any upload, so a consumer can report a green skip.
  main's HEAD still needs a green Dagger attempt. Seen live: almamesh 8c2f664 passed its own
  check, then failed red at upload when #271 landed mid-build.
- `portfolio-foundation` gains `green-main-decision --commit-sha=<sha>` for deploy workflows
  that run after the Dagger workflow. It answers for the commit the deploy was started for,
  not for whatever main is now. Main's HEAD with a green Dagger attempt: `action: deploy`
  with the same evidence as `green-main`. A commit main has moved past: `action: skip`,
  no evidence, message `superseded by <sha> on main; the newer commit's deploy will ship it`.
  HEAD with a red, running or missing Dagger attempt still fails. Before this, an older
  commit's deploy failed red ("applicable Dagger check count is outside bounds") once a
  newer commit landed, because `green-main` reads main's current HEAD. `green-main` is
  unchanged.
- GHCR image mirror. `mirror/images.json` lists every upstream image the shared modules pin,
  plus the Dagger engine, each by digest. `image-mirror.yml` copies them with a
  checksum-pinned `crane` (v0.22.1) to `ghcr.io/hseshadr/mirror/<upstream host>/<path>` on
  manifest change, weekly, and on dispatch, then proves the mirror tag has the same digest
  and pulls anonymously. PRs only check that each upstream digest exists. A unit test fails
  if module code pins an image the manifest does not mirror.
- `python-syntax`: the fleet policy reports a consumer Python module it cannot parse as a
  finding that names the file, the syntax error and the line, instead of crashing the whole
  scan. On 2026-09-27 a `except A, B:` (Python 3.14 syntax) in aml-filter crashed the scan and
  hid the real message.
- Publisher lineage is now required: every publisher job must open with the central
  `release-lineage` / `release-provenance` step. A publisher without it, or with it after the
  download, is a `publisher-lineage` finding (`central lineage step required first`).
- Publisher lineage as a module function (hseshadr/ci#49): `portfolio-foundation` gains
  `release-lineage` and `release-provenance`. They fail unless the candidate run is a
  successful `release-candidate.yml` dispatch for exactly the expected SHA and `main`
  contains that SHA. This blocks a dispatch on a tag named `main` from publishing its own
  bytes. `release-provenance` also returns npm's GitHub Actions provenance context, built from
  the publish run record. The fleet policy accepts this as a leading publisher step
  (`publisher-lineage` for anything weaker), and accepts a consumer publisher loaded at
  `@${{ github.sha }}`. Publishers no longer need a `run:` step for lineage.
- `dagger-args-expression`: the fleet policy rejects `${{ inputs.* }}`,
  `${{ github.event.* }}` and `${{ github.head_ref }}` in any `dagger-for-github` input the
  action pastes into bash. Pass the value through `env:` and quote it. Test fixtures that
  pasted `${{ github.event.workflow_run.head_sha }}` into args as "compliant" now use
  `--expected-sha="$HEAD_SHA"`.
- One oldest commit that a repository may pin, the same for every shared module. The daily check
  reports `pin-below-required-minimum` for a pin that is older, or that isn't on `main`. That commit
  is now `03e7c5c`, where the dependency audit began to ask about every package. It used to be one
  from September, so the daily check stayed green for a repository that still ran the audit with the
  gaps. The minimum used to belong to one module, `portfolio-foundation`; a new module now has it
  from its first day.
- Reusable `portfolio-foundation` and `cloudflare-pages` Dagger modules for exact source
  identity, repository safety, deterministic artifact evidence, exact-green authorization,
  and fail-closed Pages delivery.
- An exact-SHA dependency policy and generated-client composition fixtures for both Python and
  TypeScript consumers, including isolated cold-engine proof. This change creates no package,
  version tag, or registry release.
- A typed Dagger module for central quality, dependency, workflow-security, secret, and
  fleet-policy checks.
- An authoritative GitHub evidence adapter that fails closed on unreadable source,
  effective branch protection, exact-SHA checks, or CodeQL metadata.
- Behavioral policy for thin pinned Dagger ingress and the two narrow artifact transport
  and source-free OIDC publisher exceptions.
- Hosted fleet scanning against exact `main` identities for all ten consumers and
  this repository.
- Regression coverage for explicit Workspace source, generated SDK separation, typed
  Secrets, app-bound protection, stale checks, privileged publishers, and incomplete API
  evidence.
- Optional typed Git authorization for exact private-repository history in
  `portfolio-foundation`, kept inside Dagger's secret boundary.
- Fleet coverage: `agentic-saga` and `agentic-context-service` join the fleet scan, and every
  scan now discovers `hseshadr/ci` consumers from default-branch `dagger.json` and fails with
  `uncovered-consumer` for any that are not listed. Unreadable repositories become an
  `evidence-unreadable` finding, so they no longer stop the scan.
- `portfolio-foundation` `docs-only`: a conservative pull-request classifier so consumers can
  skip their heavy gate when `base...head` touches only root or `docs/` Markdown, while the
  required check still reports. No base, any doubt, or any non-doc path means the full gate.

### Changed

- Docs count all 10 consumers and all five workflows, including `image-mirror.yml`; they name
  the accepted hosted test gaps, state that the `ci-v*` tags are the retired workflow catalog
  rather than module releases, and document the `linux/amd64` container requirement (with
  Rosetta for Apple-silicon hosts). The README example pins are refreshed.
- GitHub Actions is now pinned event transport only. Repository-authored execution runs
  inside Dagger.
- Scheduled dependency/security work and full-history secret scanning run in Dagger.
- Branch protection converges on strict, app-bound, sole `Dagger`.
- `python-package` dependency audits forward private-history authorization to Foundation
  instead of refetching protected source anonymously.

### Removed

- Seven legacy reusable workflows.
- Five composite-action packages.
- Seventeen consumer example workflows.
- The Ruby/shell classifier, fingerprint allowlists, example-fidelity stack, and their
  legacy security workflow.
- All remaining consumer execution references to `hseshadr/ci`.

Older reusable-workflow releases remain available in Git history and existing tags. They
are retired and are not part of the current architecture.

## [3.3.0] - 2026-08-25

Tagged as `ci-v3.3.0` (`8166345c9355dde54c12fa95d0457c4ea97d3e64`) on the legacy reusable-workflow stack prior to the Dagger-only control-plane cutover.

### Added

- Optional `full-history` boolean input on legacy `secret-scan.yml` to run an explicit `gitleaks git --log-opts=--all` history sweep on scheduled and tag-triggered workflows (#25).
- Static caller-permission sufficiency scanner (`scan-caller-permissions.rb`) verifying workflow caller grants against callee permissions so under-granted workflows fail policy checks instead of silently dying with `startup_failure` and zero check runs (#25).

### Fixed

- Enforced machine-checked full-history secret-scan coverage across consumer `security-audit.yml` schedules and prevented secret exfiltration in failure logs (#25).
- Recorded EdgeProc release-scan drift (#20) and backfilled skipped `3.2.x` release entries in `CHANGELOG.md` (#17).
