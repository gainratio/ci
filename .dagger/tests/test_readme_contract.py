"""The landing page stays short, plain and true, and every document is a few clicks away."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Final

from ci.fleet import repository_expectations

ROOT: Final = Path(__file__).parents[2]
README: Final = ROOT / "README.md"
SECTIONS: Final = (
    "## Try it",
    "## Use it in your own project",
    "## When to use it",
    "## What it does not do",
    "## Learn more",
)
MODULES: Final = ("portfolio-foundation", "cloudflare-pages", "python-package")
#: Past about this many words a first-time reader gives up. The detail belongs in docs/.
MAX_PROSE_WORDS: Final = 600
#: English for the repository counts the README can spell out.
NUMBER_WORDS: Final = (
    *("Zero", "One", "Two", "Three", "Four", "Five", "Six"),
    *("Seven", "Eight", "Nine", "Ten", "Eleven", "Twelve"),
)
#: Fine further down, but a newcomer would have to look these up on the first screen.
OPENING_JARGON: Final = (
    "artifact",
    "ci",
    "digest",
    "ghcr",
    "ingress",
    "module",
    "oidc",
    "pin",
    "provenance",
    "sha",
    "workflow",
)
BANNED: Final = (
    "northstar",
    "seam",
    "lego",
    "trust envelope",
    "fail-closed",
    "fail closed",
    "fleet",
    "gate",
    "portfolio",
    "production-ready",
    "robust",
    "blazing",
    "enterprise-grade",
    "seamless",
    "deterministic",
    "governed",
    "first-class",
    "tl;dr",
)


def _prose(text: str) -> str:
    without_blocks = re.sub(r"```.*?```", "", text, flags=re.DOTALL)
    without_code = re.sub(r"`[^`]*`", "", without_blocks)
    return re.sub(r"\]\([^)]*\)", "]", without_code).lower()


def _found(words: tuple[str, ...], prose: str) -> list[str]:
    return [word for word in words if re.search(rf"\b{re.escape(word)}s?\b", prose)]


def _section(heading: str) -> str:
    return README.read_text().split(f"{heading}\n", 1)[1].split("\n## ", 1)[0]


def _linked_files(page: Path) -> set[Path]:
    targets = re.findall(r"\]\(([^)#\s]+)", page.read_text())
    return {(page.parent / target).resolve() for target in targets if "://" not in target}


def _reachable(start: Path) -> set[Path]:
    found, queue = {start}, [start]
    while queue:
        page = queue.pop()
        new = _linked_files(page) - found if page.suffix == ".md" and page.is_file() else set()
        found |= new
        queue.extend(new)
    return found


def test_should_open_with_who_it_is_for_in_words_anyone_knows() -> None:
    # Given everything above the first command
    title, opening = README.read_text().split("\n## ", 1)[0].split("\n\n", 1)

    # When a newcomer reads it
    unexplained = _found(OPENING_JARGON, _prose(opening))

    # Then it says what this is and who it is for, and nothing needs looking up
    assert title == "# gainratio/ci"
    assert opening.startswith("The scripts GainRatio's projects share to check, build and release")
    assert f"{NUMBER_WORDS[len(repository_expectations(False))]} of our projects" in opening
    assert unexplained == []


def test_should_keep_sections_in_the_agreed_order() -> None:
    # Given the landing page headings
    headings = re.findall(r"^## .+$", README.read_text(), flags=re.MULTILINE)

    # When they are read top to bottom
    # Then trying it comes first, and nothing else has crept in
    assert tuple(headings) == SECTIONS


def test_should_stay_short_enough_to_read_in_one_go() -> None:
    # Given the README without its commands, link targets, bullets and table lines
    words = re.findall(r"\w[\w'-]*", _prose(README.read_text()))

    # When its length is measured
    # Then it is a landing page, not a manual
    assert len(words) <= MAX_PROSE_WORDS


def test_should_name_every_module_and_the_version_they_need() -> None:
    # Given the landing page and the engine version the modules are built for
    text = README.read_text()
    engine = json.loads((ROOT / "dagger.json").read_text())["engineVersion"].removeprefix("v")

    # When a reader looks for what they can use and what to install first
    # Then each module and the exact Dagger version are there
    assert all(f"`{module}`" in text for module in MODULES)
    assert f"[Dagger {engine}]" in text


def test_should_name_the_only_thing_this_repo_uploads() -> None:
    # Given the workflows that are allowed to write to a registry
    workflows = (ROOT / ".github" / "workflows").glob("*.yml")
    writers = [path.name for path in workflows if "packages: write" in path.read_text()]

    # When the README says what the repo does not publish
    limits = _section("## What it does not do")

    # Then the one exception is stated next to it
    assert writers == ["image-mirror.yml"]
    assert "copies of the container images" in limits


def test_should_reach_every_document_by_following_links() -> None:
    # Given every document in the repository
    documents = {path.resolve() for path in ROOT.glob("docs/**/*.md")}
    wanted = {*documents, ROOT / "docs/architecture/index.html", ROOT / "CHANGELOG.md"}

    # When a reader starts at the README and follows links
    reachable = _reachable(README)

    # Then nothing is orphaned and no link is dead
    assert ROOT / "docs/GETTING_STARTED.md" in documents
    assert wanted - reachable == set()
    assert [path for path in reachable if not path.exists()] == []


def test_should_avoid_internal_jargon_and_hype_in_prose() -> None:
    # Given the README with code and link targets removed
    prose = _prose(README.read_text())

    # When banned vocabulary is searched as whole words
    # Then the prose reads as plain English
    assert _found(BANNED, prose) == []
