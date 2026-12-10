# SPDX-License-Identifier: Apache-2.0
"""No module leaves a ``finally`` block with ``return``, ``break`` or ``continue``.

A jump statement in a ``finally`` block discards the exception that was in flight, so a
``KeyboardInterrupt`` or a ``CannotMeasure`` raised in the ``try`` never reaches the caller. It is
also the one warning a later interpreter will refuse: Python 3.14 reports ``SyntaxWarning:
'return' in a 'finally' block`` when it compiles the module, and PEP 765 makes it an error in a
future release.

``ruff`` runs here with ``B`` selected, and its ``B012`` does not see these sites: every one of
them sits inside a ``try``/``except`` nested in the ``finally``, which ``B012`` treats as the
nested block's own business. The check is therefore a walk of the tree, and it catches the same
pattern whatever the interpreter version.
"""

from __future__ import annotations

import ast
import warnings
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
TREES = ("src", "tests")
SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)
LOOPS = (ast.For, ast.AsyncFor, ast.While)
BLOCKS = ("body", "orelse", "finalbody")


def _modules() -> list[Path]:
    """Return every module under ``src/`` and ``tests/``, in a stable order."""
    return [path for tree in TREES for path in sorted((ROOT / tree).rglob("*.py"))]


def _leaves(statements: list[ast.stmt], loops: int = 0) -> list[tuple[int, str]]:
    """Return ``(line, keyword)`` for every jump that leaves this block.

    A nested function, lambda or class has its own frame, so a ``return`` inside one does not
    leave the ``finally`` that encloses the definition and is not a hit. ``break`` and
    ``continue`` are only a hit when no loop of the block encloses them.
    """
    found: list[tuple[int, str]] = []
    for node in statements:
        if isinstance(node, ast.Return):
            found.append((node.lineno, "return"))
            continue
        if isinstance(node, ast.Break | ast.Continue):
            if loops == 0:
                found.append((node.lineno, type(node).__name__.lower()))
            continue
        if isinstance(node, SCOPES):
            continue
        if isinstance(node, LOOPS):
            found += _leaves(node.body, loops + 1)
            found += _leaves(node.orelse, loops)
            continue
        for field in BLOCKS:
            block = getattr(node, field, None)
            if isinstance(block, list):
                found += _leaves(block, loops)
        for handler in getattr(node, "handlers", ()):
            found += _leaves(handler.body, loops)
        for case in getattr(node, "cases", ()):
            found += _leaves(case.body, loops)
    return found


def jumps_out_of_finally(source: str) -> list[tuple[int, str]]:
    """Return ``(line, keyword)`` for every jump in a ``finally`` block of ``source``."""
    found: list[tuple[int, str]] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Try | ast.TryStar):
            found += _leaves(node.finalbody)
    return sorted(set(found))


def test_no_module_leaves_a_finally_block_early() -> None:
    offenders: list[str] = []
    for path in _modules():
        for line, keyword in jumps_out_of_finally(path.read_bytes().decode("utf-8")):
            offenders.append(f"{path.relative_to(ROOT)}:{line} {keyword} in a finally block")
    assert not offenders, (
        "a jump out of a finally block swallows the exception in flight and is a SyntaxWarning "
        "on Python 3.14; hoist it after the try/finally and keep the cleanup inside:\n  "
        + "\n  ".join(offenders)
    )


def test_the_walk_finds_a_jump_out_of_a_finally() -> None:
    source = (
        "def f():\n"
        "    try:\n"
        "        pass\n"
        "    finally:\n"
        "        try:\n"
        "            pass\n"
        "        except Exception:\n"
        "            return 1\n"
    )
    assert jumps_out_of_finally(source) == [(8, "return")]


def test_the_walk_keeps_a_nested_scope_and_a_loop_inside_the_finally() -> None:
    source = (
        "def f():\n"
        "    try:\n"
        "        pass\n"
        "    finally:\n"
        "        def g():\n"
        "            return 2\n"
        "        for _ in ():\n"
        "            break\n"
        "        while True:\n"
        "            continue\n"
        "    return 3\n"
    )
    assert jumps_out_of_finally(source) == []


def syntax_warnings(source: bytes, name: str) -> list[str]:
    """Return ``name:line message`` for every SyntaxWarning raised while compiling ``source``."""
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        compile(source, name, "exec")
    return [
        f"{name}:{w.lineno} {w.message}" for w in caught if issubclass(w.category, SyntaxWarning)
    ]


def test_the_tree_compiles_without_a_syntax_warning() -> None:
    noisy = [
        warning
        for path in _modules()
        for warning in syntax_warnings(path.read_bytes(), str(path.relative_to(ROOT)))
    ]
    assert not noisy, "the interpreter warns when it compiles these modules:\n  " + "\n  ".join(
        noisy
    )


def test_a_syntax_warning_is_reported_with_its_line() -> None:
    """``is`` against a literal warns on every supported interpreter."""
    found = syntax_warnings(b"x = 1\ny = x is 1\n", "m.py")
    assert len(found) == 1
    assert found[0].startswith("m.py:2 ")


def test_the_scan_covers_the_source_and_the_tests() -> None:
    assert {path.relative_to(ROOT).parts[0] for path in _modules()} == {"src", "tests"}


JUMPS = {
    "return in the body of an if": (
        "def f():\n    try:\n        pass\n    finally:\n        if x:\n            return 1\n",
        [(6, "return")],
    ),
    "return in the else of an if": (
        "def f():\n    try:\n        pass\n    finally:\n"
        "        if x:\n            pass\n        else:\n            return 1\n",
        [(8, "return")],
    ),
    "return in the finally of a nested try is reported once": (
        "def f():\n    try:\n        pass\n    finally:\n"
        "        try:\n            pass\n        finally:\n            return 1\n",
        [(8, "return")],
    ),
    "break and continue in a finally inside a loop": (
        "def f():\n    for _ in ():\n        try:\n            pass\n        finally:\n"
        "            if x:\n                break\n            continue\n",
        [(7, "break"), (8, "continue")],
    ),
    "break in the else of a loop inside the finally leaves the enclosing loop": (
        "def f():\n    for _ in ():\n        try:\n            pass\n        finally:\n"
        "            for _ in ():\n                pass\n"
        "            else:\n                break\n",
        [(9, "break")],
    ),
    "break in an async for inside the finally stays in its loop": (
        "async def f():\n    try:\n        pass\n    finally:\n"
        "        async for _ in x:\n            break\n",
        [],
    ),
    "return in an async def inside the finally has its own frame": (
        "def f():\n    try:\n        pass\n    finally:\n"
        "        async def g():\n            return 1\n",
        [],
    ),
    "return in a case of a match": (
        "def f():\n    try:\n        pass\n    finally:\n"
        "        match x:\n            case 1:\n                return 1\n",
        [(7, "return")],
    ),
    "return in the finally of an except* try": (
        "def f():\n    try:\n        pass\n    except* ValueError:\n        pass\n"
        "    finally:\n        return 1\n",
        [(7, "return")],
    ),
}


@pytest.mark.parametrize(("source", "expected"), JUMPS.values(), ids=JUMPS.keys())
def test_the_walk_reports_every_jump_that_leaves_a_finally(
    source: str, expected: list[tuple[int, str]]
) -> None:
    assert jumps_out_of_finally(source) == expected
