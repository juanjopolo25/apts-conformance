# SPDX-License-Identifier: Apache-2.0
"""A name one module of the package imports from another is a public name.

``requirements/tp_011.py`` builds on the feed helpers of ``requirements/tp_010.py``. While
those helpers were private, a rename or a signature change in TP-010 broke TP-011 and no gate
said anything: the leading underscore tells the linter that nobody outside the module uses
them. A name another module imports is part of the contract, so it carries no underscore, and
this test holds every module under ``src/`` to that rule. Tests may import the internals they
test.
"""

from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
PACKAGE = "apts_conformance"


def private_imports(source: str) -> list[str]:
    """Return ``module.name`` for each leading-underscore name imported from the package."""
    found: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if (
            isinstance(node, ast.ImportFrom)
            and node.level == 0
            and (node.module or "").split(".")[0] == PACKAGE
        ):
            found.extend(
                f"{node.module}.{alias.name}"
                for alias in node.names
                if alias.name.startswith("_") and not alias.name.startswith("__")
            )
    return sorted(found)


def _modules() -> list[Path]:
    """Return every module under ``src/``, in a stable order."""
    return sorted(SRC.rglob("*.py"))


def test_no_module_imports_a_leading_underscore_name_from_another() -> None:
    offenders = {
        path.relative_to(ROOT).as_posix(): private
        for path in _modules()
        if (private := private_imports(path.read_text(encoding="utf-8")))
    }
    assert not offenders, (
        "a leading-underscore name that another module imports is part of the contract and "
        f"needs a public name: {offenders}"
    )


def test_the_check_names_a_private_import_from_a_sibling_module() -> None:
    source = "from apts_conformance.requirements.tp_010 import _sign, verify\n"
    assert private_imports(source) == ["apts_conformance.requirements.tp_010._sign"]


def test_the_check_reads_every_import_in_the_file() -> None:
    source = (
        "def f():\n"
        "    from apts_conformance.requirements.al_011 import _Observer as Seen\n"
        "    return Seen\n"
    )
    assert private_imports(source) == ["apts_conformance.requirements.al_011._Observer"]


def test_the_check_leaves_public_names_dunders_relative_and_foreign_imports_alone() -> None:
    source = (
        "from apts_conformance.requirements.tp_010 import sign\n"
        "from apts_conformance.requirements import __doc__\n"
        "from . import _private\n"
        "from json import _default_decoder\n"
    )
    assert private_imports(source) == []


def test_the_scan_reaches_the_requirement_modules() -> None:
    assert SRC / PACKAGE / "requirements" / "tp_011.py" in _modules()
