# SPDX-License-Identifier: Apache-2.0
"""Tests for the nesting depth that the tests of hostile documents use."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest
from support import nesting


def test_the_depth_is_beyond_the_limits_of_every_supported_interpreter() -> None:
    """A parser that follows this many levels has no recursion limit left to test."""
    assert nesting.BEYOND_ANY_LIMIT >= 200_000


def test_a_json_text_this_deep_overflows_the_parser() -> None:
    with pytest.raises(RecursionError):
        json.loads(nesting.text(nesting.BEYOND_ANY_LIMIT))


def test_a_value_this_deep_overflows_the_encoder_and_the_copy() -> None:
    value = nesting.value(nesting.BEYOND_ANY_LIMIT)
    with pytest.raises(RecursionError):
        json.dumps(value)
    with pytest.raises(RecursionError):
        copy.deepcopy(value)


@pytest.mark.parametrize("depth", [1, 2, 7])
def test_the_text_and_the_value_nest_to_the_depth_asked_for(depth: int) -> None:
    parsed: Any = json.loads(nesting.text(depth))
    levels = 0
    while isinstance(parsed, list):
        parsed = parsed[0] if parsed else None
        levels += 1
    assert levels == depth
    node: Any = nesting.value(depth)
    levels = 0
    while isinstance(node, dict) and "a" in node:
        node = node["a"]
        levels += 1
    assert levels == depth


def test_a_leaf_can_sit_at_the_bottom_of_the_text() -> None:
    assert json.loads(nesting.text(3, leaf='"x"')) == [[["x"]]]
    assert json.loads(nesting.text(2)) == [[]]
