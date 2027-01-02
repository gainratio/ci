# How to use the shared scripts

This page shows how to add our build scripts to your own [Dagger](https://dagger.io) project, and how
to use them to check code, build a Python package, publish a website and undo a bad release.

Dagger calls a set of scripts a **module**. You install a module at one exact commit of this
repository, and your build runs that code until you choose a newer commit. So someone can review the
code once, and it can't change afterwards. Further down, a project that installs one of our modules is
called a **consumer**.

## See what a module can do

You can ask a module what it offers without cloning or installing anything:

```bash
dagger -m github.com/gainratio/ci/modules/portfolio-foundation@0021330994f647c6440d3b0e434ec99534e6335d functions
```

```text
Name                  Description
docs-only             Return true only when base...head changes nothing but plain Markdown docs.
envelope              Wrap a typed artifact with deterministic evidence.
green-main            Resolve exact-green main evidence using a typed secret.
green-main-decision   Deploy commit_sha only if it is main's exact-green HEAD; skip it if main moved on.
guard                 Apply repository security checks to a bound source.
release-lineage       Prove a release candidate run was built from main before anything publishes it.
release-provenance    Prove lineage, then return npm's provenance context for the publish run.
source                Bind a supplied workspace to a repository identity.
verify-envelope       Revalidate and return only a closed envelope's artifact subtree.
```

You can also call a function straight away. This one asks whether the `Dagger` check passed on the
latest commit of a project's `main` branch. AML-Filter asks the same thing before it publishes its
website:

```bash
export GITHUB_TOKEN="$(gh auth token)"
dagger -m github.com/gainratio/ci/modules/portfolio-foundation@0021330994f647c6440d3b0e434ec99534e6335d \
  call green-main --github-token=env:GITHUB_TOKEN --repository=gainratio/aml-filter serialization
```

This is what it printed on 1 January 2027, shortened:

```text
{"app_id":15368,"branch":"main","check_completed_at":"2027-01-01T23:38:48Z","check_name":"Dagger", ...
 "commit_sha":"0f4551fd6da2affe904779b4458b3dc423e4fb2b","repository":"gainratio/aml-filter", ...
 "workflow_path":".github/workflows/dagger.yml","workflow_run_id":"53215013998", ...}
```

`commit_sha` was the latest commit on AML-Filter's `main` at that moment. If the check has failed or is
still running, the call fails and prints no evidence.

### What your project needs

- **`source` and `guard`** work on any GitHub project. `guard` needs at least one workflow file in
  `.github/workflows`. Both take an `--http-auth-header` secret for private projects.
- **`docs-only`** works on any public GitHub project.
- **`envelope` and `verify-envelope`** work on any folder of build output. You tell them which commit
  and which build it came from.
- **Everything that asks GitHub whether a build passed** expects a project set up like ours: a
  workflow named `Dagger` in `.github/workflows/dagger.yml`, with a job also named `Dagger`, that runs
  on every push to a branch named `main`. That covers `green-main`, `green-main-decision`, the
  `candidate` function in `python-package`, and `deploy`, `preflight` and `verify` in
  `cloudflare-pages`.
- **`release-lineage` and `release-provenance`** also expect the workflows `release-candidate.yml` and
  `publish.yml` ([Publisher lineage](#publisher-lineage)).

On a Mac with an Apple chip, turn on Docker Desktop's Rosetta setting before you use
`cloudflare-pages` or `python-package`. Their containers are built for Intel
([details](GETTING_STARTED.md#1-prerequisites)).

## Quickstart

You need Git, Bash, Dagger 0.21.8, and a project that already has a Dagger module of its own. Run this
in the folder that holds your `dagger.json`. It installs the newest version from our `main` branch:

```bash
set -euo pipefail

FOUNDATION_SHA="$(
  git ls-remote https://github.com/gainratio/ci.git refs/heads/main | cut -f1
)"
if [[ ! "$FOUNDATION_SHA" =~ ^[0-9a-f]{40}$ ]]; then
  printf 'central main did not resolve to one lowercase 40-character SHA\n' >&2
  exit 1
fi

dagger install \
  "github.com/gainratio/ci/modules/portfolio-foundation@$FOUNDATION_SHA" \
  --name foundation
dagger develop
```

Review the captured SHA before committing. The resulting dependency in `dagger.json` has this
shape (the example SHA is illustrative):

```json
{
  "dependencies": [
    {
      "name": "foundation",
      "source": "github.com/gainratio/ci/modules/portfolio-foundation@0123456789abcdef0123456789abcdef01234567",
      "pin": "0123456789abcdef0123456789abcdef01234567"
    }
  ]
}
```

`dagger install` generates both fields. Review and commit them together: `pin` must equal the
40-lowercase-hex suffix of `source`. Fleet policy rejects a missing or different generated pin,
plus `main`, `latest`, version tags, shortened SHAs, uppercase hexadecimal, and every other
mutable or non-canonical dependency reference.

### Required minimum pins

An exact pin is not enough on its own: a repository can stay pinned below a fix it must have, and
nobody notices. So there is one oldest commit that it may pin, the same for every shared module:
`REQUIRED_MINIMUM` in `.dagger/src/ci/fleet_policy.py`.

| Oldest commit | Why |
| --- | --- |
| `03e7c5cb184e3b91fafa1ee65b87e4e0da3df185` | Before it, the audit in `python-package` passed over packages that it couldn't look up, and it accepted a `uv.lock` that was out of date (#109). |

The daily check follows a repository's `dagger.json` to every shared module it uses. For each
commit it finds there, it asks GitHub `compare/<minimum>...<pin>` and `compare/<pin>...main` on
`gainratio/ci`. Both must answer `ahead` or `identical`: the pin is at or after the minimum **and**
on central `main`. Anything else (`behind`, `diverged`, no common history, or missing evidence) is
a `pin-below-required-minimum` finding that fails the check. It doesn't look at a module that a
workflow names itself, such as the one in a `publish.yml`.

**After you merge a fix that every repository must run, raise the minimum in a pull request of its
own.** The same one can't do it, because a commit only gets its number when it is merged. First
move the pin in every repository, or the daily check turns red for each one that is still below.
Then change `REQUIRED_MINIMUM`, the literal in `.dagger/tests/test_fleet_minimum_pin.py` and the
table above. Other changes don't move the minimum.

This remote-pin rule applies to consumers. Central CI intentionally keeps its foundation as a
local same-tree dependency so it validates the module bytes in the current commit; a remote
self-pin would instead validate an older published copy.

Pages consumers install the provider from the **same reviewed commit** and regenerate once:

```bash
dagger install \
  "github.com/gainratio/ci/modules/cloudflare-pages@$FOUNDATION_SHA" \
  --name cloudflare-pages
dagger develop
```

Python package consumers install the candidate builder from that same reviewed commit:

```bash
dagger install \
  "github.com/gainratio/ci/modules/python-package@$FOUNDATION_SHA" \
  --name python-package
dagger develop
```

The public module accepts only source, repository, commit, canonical project, central module,
workflow run, and run-attempt identities. There is no public image, path, command, tag, registry,
or publisher input. It derives `vMAJOR.MINOR.PATCH` from the built wheel and sdist metadata,
requires that exact public Git tag to resolve to the requested commit, and produces a Foundation
envelope containing only `dist/` plus `metadata/python-candidate.json`.

`dependency-audit` looks for known vulnerabilities in the dependencies, and every build runs the
same audit first:

- It asks PyPI about every package in `uv.lock`: also those that only Windows or another Python
  version would install, and those that come from Git.
- It fails on a package it can't ask about, and the log names that package. A library in a folder
  of your own repository is one, because the lock file doesn't hold its version. An empty lock file
  fails too.
- It asks about `torch 2.15.0` when the lock file says `torch 2.15.0+cpu`. PyPI lists
  vulnerabilities by public version and doesn't know PyTorch's CPU builds.
- The audit and the build both refuse a `uv.lock` that no longer matches `pyproject.toml`. Run
  `uv lock` and commit the result.

The build works with any backend and uses only locked packages: the consumer locks its PEP 517
backend in a dependency group, the module installs exactly what is locked without installing the
project, and the build then runs without network-resolved isolation. For Hatchling, add this before
`uv lock`:

```toml
[dependency-groups]
build = ["hatchling==1.27.0"]
```

Use the equivalent exact backend requirement for Flit, setuptools, or another backend. Merely
declaring the backend under `[build-system].requires` is insufficient because that declaration
does not place it in the locked project environment.

Candidate construction must name the exact successful Dagger run attempt that made the commit
green. From a consumer module that exposes the same closed function, this manual proof fetches
that identity and runs the candidate locally:

```bash
set -euo pipefail
export GITHUB_TOKEN="$(gh auth token)"
REPOSITORY="owner/python-project"
PROJECT="python-project"
WORKFLOW="dagger.yml"
CENTRAL_SHA="$(jq -er '.dependencies[] | select(.name == "python-package") | .pin' dagger.json)"
CONSUMER_SHA="$(git rev-parse HEAD)"
GREEN_JSON="$(
  gh api --method GET "repos/$REPOSITORY/actions/workflows/$WORKFLOW/runs" \
    -f branch=main -f head_sha="$CONSUMER_SHA" -f status=success -f per_page=1
)"
GREEN_RUN_ID="$(jq -er '.workflow_runs[0].id' <<<"$GREEN_JSON")"
GREEN_RUN_ATTEMPT="$(jq -er '.workflow_runs[0].run_attempt' <<<"$GREEN_JSON")"
test "$(jq -er '.workflow_runs[0].head_sha' <<<"$GREEN_JSON")" = "$CONSUMER_SHA"

dagger call candidate \
  --source=. \
  --github-token=env:GITHUB_TOKEN \
  --repository="$REPOSITORY" \
  --commit-sha="$CONSUMER_SHA" \
  --project-name="$PROJECT" \
  --central-module-sha="$CENTRAL_SHA" \
  --workflow-run-id="$GREEN_RUN_ID" \
  --run-attempt="$GREEN_RUN_ATTEMPT" \
  envelope export --path=release-candidate
```

The Dagger job is unprivileged: it receives a read-only GitHub token only for exact-green
evidence, never an OIDC token or PyPI credential. The unprivileged candidate workflow uploads the
envelope as
`python-candidate-${{ github.sha }}-${{ github.run_id }}-${{ github.run_attempt }}`. A separate
`workflow_run` bridge then binds its download to that producing run and SHA. This privileged
GitHub Environment job has no checkout, setup, install, build, test, shell, or Dagger step:

```yaml
name: Publish Python candidate
on:
  workflow_run:
    workflows: [Python package candidate]
    types: [completed]
permissions: {}
jobs:
  publish:
    if: >-
      github.event.workflow_run.conclusion == 'success' &&
      github.event.workflow_run.event == 'workflow_dispatch' &&
      github.event.workflow_run.head_branch == github.event.repository.default_branch
    environment: release
    runs-on: ubuntu-latest
    permissions:
      actions: read
      contents: read
      id-token: write
    steps:
      # Required first step: prove the candidate run came from main (see Publisher lineage).
      - uses: dagger/dagger-for-github@27b130bf0f79a7f6fbbbe0fbca6760dc9bb40a77 # v8.4.1
        env:
          GH_TOKEN: ${{ github.token }}
          RUN_ID: ${{ github.event.workflow_run.id }}
          HEAD_SHA: ${{ github.event.workflow_run.head_sha }}
        with:
          version: "0.21.8"
          verb: call
          module: github.com/gainratio/ci/modules/portfolio-foundation@3de1c4bef2558fd6610b6dda1504b657de7a954d
          args: release-lineage --github-token=env:GH_TOKEN --repository="$GITHUB_REPOSITORY" --run-id="$RUN_ID" --head-sha="$HEAD_SHA" --publish-run-id="$GITHUB_RUN_ID"
      - uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093 # v4.3.0
        with:
          name: python-candidate-${{ github.event.workflow_run.head_sha }}-${{ github.event.workflow_run.id }}-${{ github.event.workflow_run.run_attempt }}
          path: candidate
          github-token: ${{ github.token }}
          run-id: ${{ github.event.workflow_run.id }}
      - uses: pypa/gh-action-pypi-publish@dc37677b2e1c63e2034f94d8a5b11f265b73ba33 # v1.14.2
        with:
          packages-dir: candidate/artifact/dist
          attestations: true
```

GitHub/PyPI Trusted Publishing remains configured against this concrete consumer workflow and
environment. Do not put the OIDC publication boundary in a reusable workflow or Dagger module.

## One realistic consumer flow

This complete Python Dagger object shows the trust chain without hiding any identity. Its release
function is async and non-cacheable; every credential remains a typed `dagger.Secret`. Replace the
illustrative constants with the exact consumer and Pages target before running it.

```python
import dagger
from dagger import dag, function, object_type

REPOSITORY = "owner/service"
REPOSITORY_URL = "https://github.com/owner/service.git"
COMMIT_SHA = "0123456789abcdef0123456789abcdef01234567"
CONSUMER = f"{REPOSITORY}@{COMMIT_SHA}"
ALLOWED_ROOTS = ["dist"]


@object_type
class Delivery:
    @function(cache="never")  # type: ignore[call-overload,untyped-decorator]
    async def release(
        self,
        artifact: dagger.Directory,
        github_token: dagger.Secret,
        cloudflare_api_token: dagger.Secret,
        cloudflare_account_id: dagger.Secret,
        workflow_run_id: str,
        run_attempt: int,
    ) -> str:
        producing_identity = f"{COMMIT_SHA}:{workflow_run_id}"
        history = dag.git(REPOSITORY_URL).commit(COMMIT_SHA).tree(
            depth=0, include_tags=True
        )
        source = dag.foundation().source(history, REPOSITORY, COMMIT_SHA)
        await dag.foundation().guard(source, REPOSITORY, COMMIT_SHA).sync()
        envelope = dag.foundation().envelope(
            artifact, CONSUMER, producing_identity, ALLOWED_ROOTS
        )
        verified = dag.foundation().verify_envelope(
            envelope, CONSUMER, producing_identity, ALLOWED_ROOTS
        )
        await verified.directory("dist").digest()
        evidence = dag.cloudflare_pages().deploy(
            envelope=envelope,
            github_token=github_token,
            cloudflare_api_token=cloudflare_api_token,
            cloudflare_account_id=cloudflare_account_id,
            workflow_run_id=workflow_run_id,
            run_attempt=run_attempt,
            repository=REPOSITORY,
            project="service-production",
            production_branch="main",
            live_domain="service.example.com",
            deploy_root="dist",
            domains=["www.service.example.com"],
            consumer_identity=CONSUMER,
            producing_identity=producing_identity,
            allowed_roots=ALLOWED_ROOTS,
        )
        return await evidence.deployment_id()
```

Do not call `plaintext()`, put a token in a string argument, or reconstruct provider authorization
from JSON. The returned deployment ID forces evaluation of the typed provider result.

The provider resolves exact-current-`main` green Dagger evidence internally. A caller cannot
authorize a deployment with stale or caller-authored evidence.

### Skip the heavy gate on docs-only pull requests

A pull request that only edits Markdown still pays the full gate. `foundation.docs_only` lets
a consumer's `ci` return early for those, while its required `Dagger` check still runs and
reports success. Do not use `paths-ignore` instead: a skipped workflow never reports its
required check, and the pull request waits forever.

The answer is `true` only when every path in `base...head` is a plain Markdown file at the
repository root or under `docs/`. Everything else means `false` and the full gate runs: no
base SHA (every push, schedule, and dispatch), an empty diff, any other path (`.github/`,
nested `README.md`, lockfiles, manifests, code), a symlink, submodule, or executable, a
rename or type change, or any Git failure. An invalid SHA is an error, not a skip.

Pass the pull request base SHA through the environment, the same way deploy workflows pass
event values:

```yaml
      - uses: dagger/dagger-for-github@27b130bf0f79a7f6fbbbe0fbca6760dc9bb40a77 # v8.4.1
        env:
          BASE_SHA: ${{ github.event.pull_request.base.sha }}
        with:
          version: "0.21.8"
          call: ci --commit-sha=${{ github.sha }} --base-sha="$BASE_SHA"
```

Then branch at the top of `ci`. Keep the secret scan and any test that reads Markdown (README
contracts, documented constants) on the fast path, because the full gate will not run until
`main`, and a Markdown file can still leak a secret:

```python
@function
async def ci(self, commit_sha: str, base_sha: str = "") -> str:
    if await dag.foundation().docs_only(REPOSITORY, commit_sha, base_sha):
        await dag.foundation().guard(self.source, REPOSITORY, commit_sha).sync()
        await self._docs_contracts().sync()
        return "docs-only change: docs contracts passed, heavy gate skipped"
    return await self._full_gate(commit_sha)
```

Push to `main` never passes a base, so every merge still runs the full gate before any
`workflow_run` deploy can start.

### Keep a Git-linked project after a repository transfer

A Pages project that was once connected to GitHub stores its source owner and repository name,
and Cloudflare does not update the owner when the repository moves. The provider refuses any
project whose stored source is not exactly `(git_source_owner, repository name)`.
`git_source_owner` defaults to the target repository's owner, so most consumers never pass it.
A repository moved from `hseshadr` to `gainratio` whose project still says `hseshadr` passes
`git_source_owner="hseshadr"` (TypeScript: `{ gitSourceOwner: "hseshadr" }`). Only that owner
pair may be crossed; any other owner, or a different repository name, is still refused.

### Opt in to Pages Functions

Static consumers keep the call above unchanged. A Functions consumer authenticates exactly two
ordered roots, sets the deploy root to `dist`, and opts in on the same deploy transaction:

```python
ALLOWED_ROOTS = ["dist", "functions"]

evidence = dag.cloudflare_pages().deploy(
    # The other required arguments are identical to the complete flow above.
    envelope=envelope,
    deploy_root="dist",
    allowed_roots=ALLOWED_ROOTS,
    pages_functions=True,
)
evidence_id = await evidence.id()
reloaded = dag.load_cloudflare_pages_deployment_evidence_from_id(evidence_id)
return await reloaded.deployment_id()
```

Materialize the typed evidence ID once and reload that object for downstream fields; do not add
separate caller-side `preflight` or `verify` transactions. TypeScript uses the generated final
option `{ pagesFunctions: true }` and reloads with
`dag.loadCloudflarePagesDeploymentEvidenceFromID(evidenceId)`.

The authenticated `functions` root must be self-contained. Before any Cloudflare API request or
upload, the provider removes consumer package-manager inputs, `node_modules`, and Wrangler config;
compiles with pinned Wrangler 4.103.0 from fixed `/project/functions`; and rejects missing imports,
build failures, or a pre-existing `dist/_worker.js` or `dist/_routes.json`. Wrangler emits esbuild
metadata into private scratch space; the provider rejects any resolved input outside authenticated
`dist` and `functions`, its private generated-route scratch directory, and the one fixed Wrangler
template plus its exact pinned router input. Wrangler emits directory-mode module output; the
provider requires a bounded `_worker.js/index.js`, rejects multipart upload serialization and any
module path that escapes the generated tree, and requires every auxiliary module's content to match
an authenticated `dist` or `functions` input. It stages only that `_worker.js` module directory plus
`_routes.json` into authenticated `dist`. It then performs the same single direct upload and
deployment-ID convergence used for static sites. Static mode retains its exact arguments and
ordering.

## Pull images from the GHCR mirror

**TL;DR:** the shared modules pull every image from `ghcr.io/gainratio/mirror/...` by digest, so
a Docker Hub or `registry.dagger.io` outage no longer fails CI. A consumer adopts it with two
edits.

`mirror/images.json` lists each upstream image and its digest. `image-mirror.yml` copies them
with `crane copy` to `ghcr.io/gainratio/mirror/<upstream host>/<upstream path>:<tag>`. Then it
checks that the copy has the same digest and pulls anonymously. The bytes are the same as
upstream. Only the registry changes.

1. Start the Dagger engine from the mirror. `dagger/dagger-for-github` has no engine-image
   input (checked at v8.4.1, `action.yml`). The Dagger CLI starts its engine from
   `_EXPERIMENTAL_DAGGER_RUNNER_HOST=image://<ref>`
   ([custom runner docs](https://docs.dagger.io/reference/configuration/custom-runner)). The
   engine must match the CLI version. Set it on every `dagger/dagger-for-github` step:

   ```yaml
   - uses: dagger/dagger-for-github@27b130bf0f79a7f6fbbbe0fbca6760dc9bb40a77 # v8.4.1
     env:
       _EXPERIMENTAL_DAGGER_RUNNER_HOST: image://ghcr.io/gainratio/mirror/registry.dagger.io/engine:v0.21.8@sha256:c9c1a0a6546380983d42e8d75adde070a2a0935c54b498d8bc9045d9cb2ee336
     with:
       version: "0.21.8"
   ```

2. Pin the Python SDK runtime image. If `pyproject.toml` declares a Python version and sets no
   `base-image`, the SDK pulls `python:<version>-slim` from Docker Hub by tag, with no digest
   (`sdk/python/runtime/discovery.go`, `parseBaseImage`, v0.21.8). Set it explicitly in the
   module's `pyproject.toml`:

   ```toml
   [tool.dagger]
   base-image = "ghcr.io/gainratio/mirror/docker.io/library/python:3.13.14-slim@sha256:9662417aace5ae7b8e2609cce472b72a8958e134ba372808abe9cc1a0c0125e6"
   ```

3. TypeScript modules: set `"dagger": {"baseImage": "<mirror pin>"}` in the module's
   `package.json` for the Node runtime image. The SDK's introspector and library generator
   always run `oven/bun:1.3.0-alpine` and ignore `baseImage`
   (`sdk/typescript/runtime/introspector.go`, v0.21.8), so also give the engine a Docker Hub
   mirror. The CLI mounts `$XDG_CONFIG_HOME/dagger/engine.json` into the engine it starts
   (`engine/client/drivers/container.go`), and the engine tries each mirror before Docker Hub.
   `mirror.gcr.io` is Google's Docker Hub cache, the fallback for an image not yet mirrored.
   Commit it as `.github/xdg/dagger/engine.json` and set
   `XDG_CONFIG_HOME: ${{ github.workspace }}/.github/xdg` on every Dagger step:

   ```json
   {"registries": {"docker.io": {"mirrors": ["ghcr.io/gainratio/mirror/docker.io", "mirror.gcr.io"]}}}
   ```

Point your own image constants at the mirror the same way. To add an image, add it to
`mirror/images.json` in a PR here, merge it, and wait for the mirror job to go green. Then the
consumer can use it. The Python SDK's `ghcr.io/astral-sh/uv` runtime image still comes from
its upstream ghcr.io, because the SDK lets you change only its version, not its registry.

## Secrets and the production environment

GitHub Actions injects credentials into Dagger as typed `Secret` arguments. After a repository
adopts the Pages provider, put `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` in a
main-restricted `production` GitHub Environment and bind the deploy job to that environment.
Keep the workflow's `GITHUB_TOKEN` permission-minimal and pass it through the same typed boundary.

Fleet policy validates only secret **names**, environment binding, and typed use. It never reads
secret values. GitHub does not reveal existing secret values, so moving repository secrets into
the Environment requires secure re-entry; delete the old repository secrets only after an
environment-backed production proof succeeds.

Secret values never belong in command-line arguments, logs, Dagger outputs, artifacts, or
persistent caches. The modules mount provider credentials and responses only in ephemeral Dagger
storage and return non-secret evidence.

### Secret-scan config

`foundation.guard` scans with the consumer's `.gitleaks.toml` when one exists, and otherwise with
the foundation config: every upstream gitleaks rule plus `github-app-token-stateless`, which
catches GitHub's stateless `ghs_<APPID>_<JWT>` App and Actions tokens that gitleaks 8.30.1 misses
([gitleaks#2192](https://github.com/gitleaks/gitleaks/issues/2192)). Before scanning, the guard
runs a classic `ghp_` canary and a stateless `ghs_` canary through the exact config each scan
uses (the snapshot's and the history checkout's `.gitleaks.toml` are canaried separately). The
canary values are drawn from `/dev/urandom` at run time, with a random APPID and random
base64url JWT segments about 520 characters long, and each one is written as `canary.py`,
`canary.ts`, `canary.txt`, `canary.env`, and an extensionless `canary`. The guard fails with
`guard-canary-missed` if any probe goes undetected, so these configs are refused: one that loads
no rules (no `[extend] useDefault = true`), one without the stateless rule, one whose rule is
narrowed to a single APPID or token, and one with a path allowlist that skips a file type. A
consumer config therefore needs both:

```toml
[extend]
useDefault = true

[[rules]]
id = "github-app-token-stateless"
description = "GitHub App installation or Actions token (stateless ghs_<APPID>_<JWT> format)"
regex = '''ghs_[A-Za-z0-9._-]{36,}'''
keywords = ["ghs_"]
```

## Pages delivery safety and ordering

Every provider entrypoint requires a foundation-verified envelope and exact-current-`main` green
Dagger evidence for the requested GitHub Actions `run_id` and `run_attempt`. The envelope is
revalidated before provider transport, so changed bytes, modes, roots, identities, or checksums
fail locally.

A deployment then follows one bounded sequence:

1. Require exact-current-`main` green Dagger evidence and the verified artifact envelope.
2. Read the Pages project and recent production deployments, disable Git integration with one
   non-retried update, and immediately read the project back.
3. Run one direct upload with pinned Wrangler 4.103.0, using only the verified `deploy_root`.
4. Bind convergence to the deployment ID created by that upload; an older same-SHA deployment
   cannot satisfy the attempt.
5. Verify the created Pages hostname, source SHA, and required project-domain bindings before
   returning non-secret evidence.

Wrangler has no Pages dry-run. Tests therefore use a local TLS mock that exercises the real
request and Wrangler boundaries without access to Cloudflare and cannot mutate Cloudflare. The
cross-language fixtures also tamper with an envelope and prove rejection occurs before GitHub or
Cloudflare transport.

## Roll back after a failed live smoke check

**TL;DR:** record what production serves before you deploy. If the post-deploy smoke check fails,
call `rollback` with that ID, then fail the job anyway. Production recovers, and the red run still
tells you the release was bad.

Two module functions cover this. Both take the same typed credentials as `deploy`:

| Function | Writes? | Returns |
| --- | --- | --- |
| `previous-production-deployment(cloudflare-api-token, cloudflare-account-id, project)` | No | `project`, `deployment-id`, `deployment-url` of the deployment production serves **now** |
| `rollback(cloudflare-api-token, cloudflare-account-id, project, deployment-id="")` | One `POST .../deployments/{id}/rollback` | `project`, `from-deployment-id`, `to-deployment-id`, `live-deployment-id`, `live-deployment-url` |

`previous-production-deployment` is "previous" from the point of view of the deploy you are about
to run: call it before `deploy`, and the ID it returns is what `rollback` should restore. With no
`deployment-id`, `rollback` picks the newest successful production deployment older than the one
live now.

`rollback` fails closed. It refuses, before any write, when:

- the project has no live production deployment, or the target is not in the 10 most recent
  production deployments;
- the target is a preview deployment, is not a successful `deploy` stage, or belongs to another
  project;
- the target is already live (a no-op must be explicit, so this raises instead of passing);
- no `deployment-id` is given and there is no older successful production deployment.

After the POST it requires the response to name the target, then re-reads the project until its
live (`canonical_deployment`) ID equals the target, with 1, 2, 4, 8 second delays under a 60-second
deadline. If production never serves the target, it raises. A Cloudflare 4xx or 5xx raises a
sanitized `CloudflareApiError`, and the POST is never retried.

Wire it in the consumer's Dagger release function:

```python
pages = dag.cloudflare_pages()
before = pages.previous_production_deployment(
    cloudflare_api_token=cloudflare_api_token,
    cloudflare_account_id=cloudflare_account_id,
    project=PROJECT,
)
target = await before.deployment_id()  # 1. record the rollback target

evidence = pages.deploy(...)  # 2. deploy exactly as above
deployed = await evidence.deployment_id()

if not await live_smoke_passes(LIVE_URL):  # 3. the consumer's own smoke check
    rolled = pages.rollback(  # 4. restore the recorded target
        cloudflare_api_token=cloudflare_api_token,
        cloudflare_account_id=cloudflare_account_id,
        project=PROJECT,
        deployment_id=target,
    )
    live = await rolled.live_deployment_id()
    # 5. fail the job: the release was bad even though production recovered
    raise RuntimeError(f"live smoke failed for {deployed}; production rolled back to {live}")
```

Record the target before `deploy`, not after: once the new deployment is live, "the one before it"
is only a guess. If `rollback` itself raises, the job must still fail. Production then needs a
human, and the error names the reason.

What the module does not prove: it checks the rollback through the Cloudflare API (the project's
live deployment ID), the same way `deploy` checks convergence. It does not fetch the custom
domain. The consumer's smoke check should run again after a rollback if it needs that proof.

## Composition proofs

Warm proof from a repository checkout:

```bash
set -euo pipefail
(cd tests/dagger/python_consumer && DAGGER_NO_NAG=1 dagger call contract)
(cd tests/dagger/typescript_consumer && DAGGER_NO_NAG=1 dagger call contract)
DAGGER_NO_NAG=1 dagger call module-fixtures
```

The first two commands exercise the generated Python and TypeScript clients independently. The
root command dynamically loads both consumer modules through Dagger's typed module API.

For an isolated cold proof, start an engine with its own empty state volume, run the same root
graph, and remove only those named resources:

```bash
set -euo pipefail
COLD_ENGINE='registry.dagger.io/engine@sha256:c9c1a0a6546380983d42e8d75adde070a2a0935c54b498d8bc9045d9cb2ee336'
COLD_NAME="dagger-module-cold-$$"
COLD_VOLUME="${COLD_NAME}-state"

cleanup() {
  docker rm --force "$COLD_NAME" >/dev/null 2>&1 || true
  docker volume rm "$COLD_VOLUME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker volume create "$COLD_VOLUME" >/dev/null
docker run --detach --privileged --name "$COLD_NAME" \
  --volume "$COLD_VOLUME:/var/lib/dagger" \
  "$COLD_ENGINE" >/dev/null
_EXPERIMENTAL_DAGGER_RUNNER_HOST="container://$COLD_NAME" \
  DAGGER_NO_NAG=1 dagger call module-fixtures
```

Do not prune or reset a shared engine, cache, image, container, or volume to simulate cold state.

## Quality gates

Run this repo's own checks and those of all three modules before proposing an upgrade:

```bash
set -euo pipefail
uv run --directory .dagger poe gate
uv run --directory .dagger poe audit
uv run --directory modules/portfolio-foundation/.dagger poe gate
uv run --directory modules/portfolio-foundation/.dagger poe audit
uv run --directory modules/cloudflare-pages/.dagger poe gate
uv run --directory modules/cloudflare-pages/.dagger poe audit
uv run --directory modules/python-package/.dagger poe gate
uv run --directory modules/python-package/.dagger poe audit
DAGGER_NO_NAG=1 dagger call module-fixtures
git diff --check
```

The hosted release additionally requires exact-head root CI, the required host-engine tier,
module fixtures, security, and authoritative fleet evidence before merge, followed by
exact-main evidence after merge. Revalidate
the merged SHA against `^[0-9a-f]{40}$` and record it in the durable release ledger; a temporary
file alone is not release evidence.

## Fleet coverage

The fleet scan checks only the repositories named in `repository_expectations`
(`.dagger/src/ci/fleet.py`). That list is written by hand, so a new consumer would otherwise
escape every fleet check. To close that gap, each hosted scan first lists every repository
under both allowed owners (the `gainratio` org and the pre-move `hseshadr` account), reads its
default-branch `dagger.json`, and reports `uncovered-consumer` for any active repository that
pins a central ci module (under either owner) but is
missing from the list. The scan then fails.

- **When you onboard a consumer, add it to `repository_expectations` in the same PR.** Also add
  it to `KNOWN_CONSUMERS` in `.dagger/tests/test_fleet_coverage.py`.
- Archived repositories are skipped. Private repositories are not listed, so they are not
  discovered.
- A repository whose evidence cannot be read (for example, `main` has no branch protection)
  gets an `evidence-unreadable` finding. The scan keeps going and still fails.

## Publisher lineage

**TL;DR:** before a `workflow_run` publisher trusts a candidate artifact, it calls
`portfolio-foundation`'s `release-lineage` (PyPI) or `release-provenance` (npm) at a literal
`gainratio/ci` SHA. The call fails unless GitHub's own run records show the candidate came
from `main`.

**Why:** the publisher's `head_branch == default_branch` gate also passes for a
`workflow_dispatch` on a *tag* named `main`. That tag's commit, and the
`release-candidate.yml` it runs, are whatever the tagger wrote. Without a lineage check,
the `main` publisher would publish those bytes over OIDC (gainratio/ci#49).

The function reads the triggering run and the running publish run, then requires all of:

- the candidate run is a successful `workflow_dispatch` of `release-candidate.yml` in this
  repository, for exactly `HEAD_SHA`;
- the publish run is this repository's in-progress `publish.yml` `workflow_run` on `main`;
- `compare/HEAD_SHA...publish_sha` and `compare/publish_sha...branches/main` are `ahead` or
  `identical`. The branch SHA comes from the `branches/main` endpoint, so a tag named `main`
  cannot stand in for the branch.

`release-provenance` then returns `github-context.json`, the GitHub Actions context npm writes
into its SLSA provenance. It is built from the publish run record, not from caller text.

The fleet policy accepts exactly this leading step and nothing weaker (`publisher-lineage`):

```yaml
      - uses: dagger/dagger-for-github@27b130bf0f79a7f6fbbbe0fbca6760dc9bb40a77 # v8.4.1
        env:
          GH_TOKEN: ${{ github.token }}
          RUN_ID: ${{ github.event.workflow_run.id }}
          HEAD_SHA: ${{ github.event.workflow_run.head_sha }}
        with:
          version: "0.21.8"
          verb: call
          module: github.com/gainratio/ci/modules/portfolio-foundation@<40-hex ci SHA>
          args: release-lineage --github-token=env:GH_TOKEN --repository="$GITHUB_REPOSITORY" --run-id="$RUN_ID" --head-sha="$HEAD_SHA" --publish-run-id="$GITHUB_RUN_ID"
```

For npm, use `release-provenance` with the same arguments plus
`export --path=github-context.json`, then load the repository's own publisher at
`github.com/gainratio/<repo>@${{ github.sha }}` (the `main` commit the workflow runs on, never
the candidate's SHA). The steps are then lineage → download → publish, with no `run:` step.

**Expressions in Dagger inputs.** `dagger-for-github` pastes `args`, `call`, `shell`,
`dagger-flags`, `workdir`, and `cloud-token` into bash. The policy reports
`dagger-args-expression` for any `${{ inputs.* }}`, `${{ github.event.* }}` or
`${{ github.head_ref }}` there. Pass the value through `env:` and quote it: `--tag="$TAG"`.
`module` is exempt because the action passes it as the `INPUT_MODULE` environment variable.

**Required.** Every publisher job (one that downloads a candidate or mints an OIDC token) must
open with this step. A publisher without it, or with it anywhere but first, is a
`publisher-lineage` finding (`central lineage step required first`). Lineage has to run
before the candidate bytes are downloaded, so nothing is trusted before the proof.

## Steps that cannot fail

`dagger-for-github` passes when Dagger had nothing to run, or never started. So in every job that
calls Dagger, the daily check refuses:

- a step that names no function (`dagger-verb`). Options alone aren't enough: for
  `args: --repository="$GITHUB_REPOSITORY"`, Dagger runs nothing and passes;
- an `if` or `continue-on-error` on the step (`dagger-cannot-fail`);
- `;`, `&`, `|`, `--help` or `-h` in an input (`dagger-cannot-fail`). In `ci || true`, for
  example, the second command replaces the result of the first;
- any input besides `version`, `verb`, `module`, `args`, `call` and `check` (`dagger-cannot-fail`).
  In a `workdir` that doesn't exist, for example, Dagger never starts.

## Release status

All 10 `gainratio` consumer repositories (`agentic-context-service`, `agentic-saga`,
`agentic-tab-context`, `almamesh`, `aml-filter`, `assay`, `edge-proc`, `edge-reco`,
`edgeproc-core`, and `privacy-core`) are enrolled on the shared Dagger modules
(`portfolio-foundation`, `cloudflare-pages`, and `python-package`) at pinned 40-character
`gainratio/ci` commits, verified continuously by `dagger call fleet`.

Shipped and active across the fleet:

- `portfolio-foundation` (`source`, `guard`, `envelope`, `verify-envelope`, `green-main`,
  `green-main-decision`, `release-lineage`, and `release-provenance`);
- `cloudflare-pages` (one-upload deployment, optional authenticated Pages Functions compilation,
  and live deployment verification);
- `python-package` (locked dependency audit, wheel/sdist build, and tag-version alignment before
  the source-free official PyPA publisher boundary);
- exact-SHA dependency and production-environment policy enforced by `.dagger/src/ci/fleet_policy.py`
  and `.dagger/src/ci/fleet_coverage.py`.

The legacy reusable GitHub workflow and composite-action catalog is retired and removed from
`main`; any live workflow referencing a retired `gainratio/ci` reusable control is rejected by
`fleet`. The old `ci-v*` Git tags point at that retired catalog, not at the Dagger stack; do
not install a module from a tag. The current stack is consumed only at full 40-character
commits, and a consumer's reviewed `pin` is its release identity.
