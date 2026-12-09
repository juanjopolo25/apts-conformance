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
    return sorted(found)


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


def test_the_tree_compiles_without_a_syntax_warning() -> None:
    noisy: list[str] = []
    for path in _modules():
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            compile(path.read_bytes(), str(path), "exec")
        noisy.extend(
            f"{path.relative_to(ROOT)}:{warning.lineno} {warning.message}"
            for warning in caught
            if issubclass(warning.category, SyntaxWarning)
        )
    assert not noisy, "the interpreter warns when it compiles these modules:\n  " + "\n  ".join(
        noisy
    )
