# SPDX-License-Identifier: Apache-2.0
"""A nesting depth that no supported interpreter follows, for the tests of hostile documents.

Where ``json.loads``, ``json.dumps`` and ``copy.deepcopy`` give up with ``RecursionError``
depends on the interpreter. CPython 3.11 stops near 1 000 levels (the Python recursion limit).
CPython 3.13 stops between 5 000 and 10 000, because the C parser and encoder count against a
separate limit. CPython 3.14 stops between 50 000 and 100 000, where the C stack runs out. A test
that says "nested deeper than the reader can follow" and uses 1 100 or 5 000 levels passes on
one interpreter and fails on the next. Use :data:`BEYOND_ANY_LIMIT` instead; the tests in
``test_support_nesting.py`` fail on an interpreter that follows that many levels.
"""

from __future__ import annotations

from typing import Any

BEYOND_ANY_LIMIT = 200_000


def text(depth: int, leaf: str = "") -> str:
    """Return a JSON text of ``depth`` nested arrays with ``leaf`` (JSON text) at the bottom."""
    return "[" * depth + leaf + "]" * depth


def value(depth: int) -> dict[str, Any]:
    """Return ``{"a": {"a": ... {}}}`` with ``depth`` keys ``a``, built without recursion."""
    root: dict[str, Any] = {}
    node = root
    for _ in range(depth):
        node["a"] = {}
        node = node["a"]
    return root


def lists(depth: int) -> Any:
    """Return ``depth`` lists, one inside the other, built without recursion."""
    root: Any = []
    for _ in range(depth - 1):
        root = [root]
    return root
