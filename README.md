# gainratio/ci

The build, test and release scripts that our own projects share. We keep them public so you can see
how our releases are made, and copy whatever is useful to you.

Ten of our projects have to be tested, scanned for leaked passwords and released. If each one had
its own copy of the scripts, the ten copies would soon be different. So we keep one copy here, and
they all use it.

For example, when we change the [AML-Filter](https://github.com/gainratio/aml-filter) website, its
build calls this repo to scan the code for leaked passwords, to make sure the tests passed on that
exact version, and to publish the site. Then it checks that the live site is the new version.

The scripts use [Dagger](https://dagger.io), a tool that runs each build step in a container, so a
step does the same thing on a laptop as on GitHub.

## Try it

You need Docker and [Dagger 0.21.8](https://docs.dagger.io/install). This searches the whole history
of a public GitHub project for leaked passwords and keys, and checks its GitHub Actions files for
mistakes. It only reads the project.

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
passwords.

To check your own public project, put its name in the first line. It needs at least one file in
`.github/workflows`. If there is a leak, the command fails and says how many it found. To see where
they are, run [gitleaks](https://github.com/gitleaks/gitleaks), the scanner it uses.

## Use it in your own project

Dagger calls a set of scripts a module. We have three:

| Module | What it does |
|---|---|
| `portfolio-foundation` | Scans for leaked passwords and unsafe workflows, and ties each build to one exact commit. |
| `cloudflare-pages` | Publishes a website to Cloudflare Pages, then checks that the live site is the new version. |
| `python-package` | Checks the dependencies and builds a Python package. |

If your project already uses Dagger, this adds the first one:

```bash
dagger install github.com/gainratio/ci/modules/portfolio-foundation@0021330994f647c6440d3b0e434ec99534e6335d --name foundation
```

It writes that exact commit into your `dagger.json`, so your build stays on it until you choose a
newer one. Your own build code can then call it, for example `dag.foundation().guard(...)`.

`guard` works on any GitHub project that has workflow files. Most of the rest expects a project set
up like ours, as [How to use the scripts](docs/dagger-modules.md) explains.

## When to use it

It may help if you look after several projects and want one set of build scripts that runs the same
on your laptop and on GitHub. For a single project, plain GitHub Actions is simpler.

## What it does not do

- **It isn't made for everyone.** We wrote it for our own projects. It may change without warning,
  and we don't promise support.
- **It doesn't publish packages.** Each project uploads to PyPI or npm in its own separate step. This
  repo only uploads copies of the container images our builds need, so a Docker Hub outage doesn't
  stop us.
- **It has no version numbers.** Use a full 40-character commit, as above. The old `ci-v*` tags
  belong to scripts we have removed.

## Learn more

- [How to use the scripts](docs/dagger-modules.md): install a module, handle passwords and tokens,
  publish a website, and undo a bad release.
- [How it works](docs/ARCHITECTURE.md): what runs on every change, and the daily check of all ten
  projects.
- [Work on this repo](docs/GETTING_STARTED.md): set it up, run its tests and make a first change.
  The rules for changes are in [CONTRIBUTING](CONTRIBUTING.md).
- [What changed](CHANGELOG.md), [how to report a security problem](SECURITY.md), the
  [MIT license](LICENSE), and this project's [web page](https://open-source.gainratio.com/ci/).
