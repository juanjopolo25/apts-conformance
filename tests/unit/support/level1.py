# SPDX-License-Identifier: Apache-2.0
"""Test helpers that the Level 1 requirement tests share (APTS-AL-001, AL-003, AL-004).

The tests of those modules drive a stand-in platform on its manual clock, read the points of a
result and the case table of its evidence, and compare the assumptions of the module docstring
with their own. None of it judges anything, so it lives here once.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from apts_conformance.result import Result


class Wrapper:
    """Forward the adapter surface to ``inner`` with chosen operations replaced."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name
        for attribute in ("capture_factory", "platform_ip", "clock", "sleep"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)

    def close(self) -> None:
        self._inner.close()


def failed_points(result: Result) -> set[str]:
    """Return the ids of the measured points that failed."""
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def held_points(result: Result) -> set[str]:
    """Return the ids of the measured points that held."""
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if p.passed}


def case_table(result: Result, root: Path) -> dict[str, Any]:
    """Read the case table that the result's evidence names."""
    item = next(i for i in result.evidence.items if i.id.endswith(".case-table"))
    return json.loads((root / item.path).read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def assumptions(doc: str) -> list[str]:
    """Return the assumptions A1, A2, ... of a docstring, whitespace folded."""
    found = re.findall(r"^(A\d+ .*?)(?=^A\d+ |^Verdict|\Z)", doc, re.S | re.M)
    return [" ".join(part.split()) for part in found]
