"""The README and the documentation site's first page make the same claims.

Both pages are the first thing a newcomer reads. The README is what GitHub shows, and
docs/introduction.md is what the documentation site shows. These tests pin what the two must
keep saying: the project is independent of OWASP, no real platform has been tested, the version
is the one pyproject.toml pins, and the commands that start a first run are the ones that work.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PAGES = ["README.md", "docs/introduction.md"]

# The first-run commands, each on a line of a fenced block in both pages.
TRY_IT = [
    "apts-conformance verify-catalogue",
    "apts-conformance run --requirement APTS-AR-012",
    "apts-conformance verify docs/examples/ar-012-violating/store",
]

# A path the README names: a top-level folder of the repository followed by a file or folder.
# The look-behind keeps a path that sits inside a longer URL or path from matching.
_PATH = re.compile(
    r"(?<![\w/.\-])((?:src|docs|scripts|tests|standard|schemas|environment|fixtures|assets)"
    r"/[\w./*\-]+)"
)


def _text(page: str) -> str:
    return (ROOT / page).read_text(encoding="utf-8")


@pytest.mark.parametrize("page", PAGES)
@pytest.mark.parametrize(
    "claim",
    [
        "It is not an official OWASP project and OWASP does not endorse it.",
        "No real platform has been tested.",
    ],
)
def test_the_front_page_keeps_the_independence_and_status_claims(page: str, claim: str) -> None:
    assert claim in _text(page), f"{page} lost the claim: {claim}"


@pytest.mark.parametrize("page", PAGES)
def test_the_front_page_names_the_version_of_pyproject(page: str) -> None:
    pinned = re.search(r'^version = "([^"]+)"', (ROOT / "pyproject.toml").read_text(), re.M)
    assert pinned is not None, "pyproject.toml pins no version"
    assert f"version `{pinned.group(1)}`" in _text(page), f"{page} names another version"


@pytest.mark.parametrize("page", PAGES)
def test_the_front_page_gives_the_first_run_commands(page: str) -> None:
    lines = {line.strip() for line in _text(page).splitlines()}
    missing = [command for command in TRY_IT if command not in lines]
    assert not missing, f"{page} lacks the first-run commands: {missing}"


def test_the_first_run_commands_name_a_real_requirement_and_a_real_store() -> None:
    assert (ROOT / "docs/examples/ar-012-violating/store").is_dir()
    registry = (ROOT / "src/apts_conformance/requirements/ar_012.py").read_text(encoding="utf-8")
    assert "APTS-AR-012" in registry


def test_the_readme_names_only_paths_that_exist() -> None:
    names = {match.rstrip(".,:;)") for match in _PATH.findall(_text("README.md"))}
    # A scan that finds nothing would pass for any README, so it must find the usual paths.
    assert len(names) >= 10, f"the scan found only {sorted(names)}"
    missing = sorted(name for name in names if not list(ROOT.glob(name)))
    assert not missing, f"the README names paths that do not exist: {missing}"
