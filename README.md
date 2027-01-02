# gainratio/ci

The scripts GainRatio's projects share to check, build and release their code. We keep them public so
you can see how our releases are made, and copy whatever is useful to you.

Ten of our projects have to be scanned for leaked passwords, built and released. If each one had its
own copy of the scripts, the ten copies would soon be different. So we keep one copy here, and they
all use it.

For example, when we change the [AML-Filter](https://github.com/gainratio/aml-filter) website, its
build calls this repo to scan the code for leaked passwords, to make sure the tests passed on that
exact version, and to publish the site. Then it checks that the new version is live.

The scripts use [Dagger](https://dagger.io), a tool that runs each build step in a container. GitHub
Actions starts Dagger, and Dagger does the rest, the same way it would on your laptop.

## Try it

You need Docker and Dagger 0.21.8
([how to get that version](docs/GETTING_STARTED.md#1-prerequisites)). This searches the whole history
of a public GitHub project for leaked passwords and keys, and checks its GitHub Actions files for
mistakes.

```bash
REPO=gainratio/errors
SHA=$(git ls-remote https://github.com/$REPO HEAD | cut -f1)
dagger -m github.com/gainratio/ci/modules/portfolio-foundation@0021330994f647c6440d3b0e434ec99534e6335d \
  call guard --source="https://github.com/$REPO#$SHA" --repository=$REPO --commit-sha=$SHA stderr
```

It should end like this, with newer numbers:

```text
11:35PM INF 57 commits scanned.
11:35PM INF scanned ~1212302 bytes (1.21 MB) in 3.38s
11:35PM INF no leaks found
```

Above that you'll see `leaks found: 1` many times. That's the scanner testing itself on made-up
passwords. Nothing is printed about GitHub Actions files that are fine.

To check your own public project, put its name in the first line. It needs at least one file in
`.github/workflows`, and no symbolic links. It checks those files first and stops at the first
problem. If there is a leak, the command fails and says how many it found.
[Gitleaks](https://github.com/gitleaks/gitleaks), the scanner it uses, can show you where they are.

## Use it in your own project

The command above needs no change to your project. If you already use Dagger, you can also call our
scripts from your own build code. They come in three sets, which Dagger calls modules:

| Module | What it does |
|---|---|
| `portfolio-foundation` | Scans for leaked passwords and workflow mistakes, and records which commit a build came from. |
| `cloudflare-pages` | Publishes a website to Cloudflare Pages, then checks that the live site is the new version. |
| `python-package` | Checks the dependencies and builds a Python package. |

This adds the first one:

```bash
dagger install github.com/gainratio/ci/modules/portfolio-foundation@0021330994f647c6440d3b0e434ec99534e6335d --name foundation
```

It writes that exact commit into your `dagger.json`, so your build stays on it until you choose a
newer one. Your code can then call it, for example `dag.foundation().guard(...)`.

Functions that publish a website or prepare a release expect a project set up like ours, as
[How to use the scripts](docs/dagger-modules.md) explains.

## When to use it

It may help if you look after several projects and want the same checks in all of them. For a single
project, plain GitHub Actions is simpler. If you only want the password scan, use Gitleaks alone.

## What it does not do

- **It isn't made for everyone.** We wrote it for our own projects. It may change without warning,
  and we don't promise support.
- **It doesn't run your tests.** Each project does that in its own build.
- **It doesn't publish packages.** Projects that publish packages do it in their own step. This repo
  only uploads copies of the container images its scripts use, so they don't need Docker Hub.
- **It has no version numbers.** Use a full 40-character commit, as above. The old `ci-v*` tags
  belong to scripts we have removed.

## Learn more

- [How to use the scripts](docs/dagger-modules.md): install a module, publish a website, and undo a
  bad release.
- [How it works](docs/ARCHITECTURE.md): what runs on every change, and the daily check of all ten
  projects.
- [Work on this repo](docs/GETTING_STARTED.md) and [CONTRIBUTING](CONTRIBUTING.md): set it up and make
  a first change.
- [What changed](CHANGELOG.md), [how to report a security problem](SECURITY.md), the
  [MIT license](LICENSE), and the [web page](https://open-source.gainratio.com/ci/).
