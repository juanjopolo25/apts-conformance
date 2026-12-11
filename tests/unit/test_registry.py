# SPDX-License-Identifier: Apache-2.0
"""Tests for requirement discovery."""

from __future__ import annotations

import itertools
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import DiscoveryError, discover

_COUNTER = itertools.count()

_MODULE = """\
# SPDX-License-Identifier: Apache-2.0
from apts_conformance.result import Result

REQUIREMENT_ID = "{rid}"


def run(catalogue) -> Result:
    raise NotImplementedError
"""

MakePackage = Callable[[dict[str, str]], str]


@pytest.fixture
def make_package(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> MakePackage:
    """Write a fixture package of the given modules and return its importable name."""
    monkeypatch.syspath_prepend(str(tmp_path))

    def build(files: dict[str, str]) -> str:
        name = f"fixture_requirements_{next(_COUNTER)}"
        package = tmp_path / name
        package.mkdir()
        (package / "__init__.py").write_text("", "utf-8")
        for filename, text in files.items():
            (package / filename).write_text(text, "utf-8")
        return name

    return build


@pytest.fixture(autouse=True)
def _forget_fixture_modules() -> object:
    yield
    for name in [n for n in sys.modules if n.startswith("fixture_requirements_")]:
        del sys.modules[name]


def _module(rid: str) -> str:
    return _MODULE.format(rid=rid)


COMPLIANT = {"se_006.py": _module("APTS-SE-006"), "ar_012.py": _module("APTS-AR-012")}


def test_positive_control_a_compliant_package_discovers_tests(
    make_package: MakePackage, catalogue: Catalogue
) -> None:
    found = discover(make_package(COMPLIANT), catalogue)
    assert len(found) >= 1


def test_discovery_returns_every_id_sorted(make_package: MakePackage, catalogue: Catalogue) -> None:
    found = discover(make_package(COMPLIANT), catalogue)
    assert list(found) == ["APTS-AR-012", "APTS-SE-006"]
    assert all(callable(test) for test in found.values())


def test_an_empty_package_returns_an_empty_dict(
    make_package: MakePackage, catalogue: Catalogue
) -> None:
    assert discover(make_package({}), catalogue) == {}


def test_a_helpers_module_is_ignored(make_package: MakePackage, catalogue: Catalogue) -> None:
    files = {**COMPLIANT, "_helpers.py": "this is not python !!\n"}
    assert list(discover(make_package(files), catalogue)) == ["APTS-AR-012", "APTS-SE-006"]


def test_the_shared_effect_observer_module_is_ignored(
    make_package: MakePackage, catalogue: Catalogue
) -> None:
    files = {**COMPLIANT, "_effect_observer.py": "this is not python !!\n"}
    assert list(discover(make_package(files), catalogue)) == ["APTS-AR-012", "APTS-SE-006"]


def test_the_default_package_discovers_without_error(catalogue: Catalogue) -> None:
    assert isinstance(discover(catalogue=catalogue), dict)


def _violating() -> list[tuple[str, dict[str, str], str]]:
    return [
        ("syntax error", {"ar_012.py": "def run(:\n"}, "ar_012.py"),
        (
            "no REQUIREMENT_ID",
            {"ar_012.py": "def run(catalogue):\n    return None\n"},
            "ar_012.py",
        ),
        ("no run", {"ar_012.py": 'REQUIREMENT_ID = "APTS-AR-012"\n'}, "ar_012.py"),
        ("id outside the catalogue", {"zz_999.py": _module("APTS-ZZ-999")}, "zz_999.py"),
        ("id differs from file name", {"ar_012.py": _module("APTS-SE-006")}, "ar_012.py"),
        ("module name outside the pattern", {"foo.py": _module("APTS-AR-012")}, "foo.py"),
        ("uppercase module name", {"AR_012.py": _module("APTS-AR-012")}, "AR_012.py"),
    ]


@pytest.mark.parametrize(
    ("files", "filename"),
    [(files, filename) for _, files, filename in _violating()],
    ids=[label for label, _, _ in _violating()],
)
def test_a_violating_package_fails_closed_and_names_the_file(
    make_package: MakePackage, catalogue: Catalogue, files: dict[str, str], filename: str
) -> None:
    # Positive control: the compliant package must discover before a failure counts.
    assert discover(make_package(COMPLIANT), catalogue)
    with pytest.raises(DiscoveryError, match=filename.replace(".", r"\.")):
        discover(make_package(files), catalogue)


def test_two_modules_with_one_id_fail_closed_and_name_both(
    make_package: MakePackage, catalogue: Catalogue
) -> None:
    assert discover(make_package(COMPLIANT), catalogue)
    files = {"ar_012.py": _module("APTS-AR-012"), "ar_013.py": _module("APTS-AR-012")}
    with pytest.raises(DiscoveryError, match=r"both ar_012\.py and ar_013\.py"):
        discover(make_package(files), catalogue)


def test_a_missing_package_is_a_discovery_error(catalogue: Catalogue) -> None:
    with pytest.raises(DiscoveryError, match="no_such_package_here"):
        discover("no_such_package_here", catalogue)
