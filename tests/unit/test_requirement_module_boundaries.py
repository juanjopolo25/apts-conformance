# SPDX-License-Identifier: Apache-2.0
"""A name one requirement module imports from another is a public name.

``requirements/tp_011.py`` builds on the feed helpers of ``requirements/tp_010.py``. While
those helpers were private, a rename or a signature change in TP-010 broke TP-011 and no gate
said anything: the leading underscore tells the linter that nobody outside the module uses
them. A name another module imports is part of the contract, so it carries no underscore, and
this test holds every file in the tree to that rule.
"""

from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OWNER = Path("src") / "apts_conformance" / "requirements" / "tp_010.py"
OWNER_STEM = OWNER.stem


def _private_imports(path: Path) -> list[str]:
    """Return the leading-underscore names ``path`` imports from the TP-010 module."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    names: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[-1] == OWNER_STEM:
            names.extend(alias.name for alias in node.names if alias.name.startswith("_"))
    return sorted(names)


def test_no_file_outside_tp_010_imports_a_leading_underscore_name_from_it() -> None:
    offenders = {
        path.relative_to(ROOT).as_posix(): private
        for path in sorted(ROOT.rglob("*.py"))
        if ".git" not in path.parts and path.relative_to(ROOT) != OWNER
        if (private := _private_imports(path))
    }
    assert not offenders, (
        f"a leading-underscore name is imported from {OWNER.as_posix()}, so it is part of "
        f"the contract and needs a public name: {offenders}"
    )
