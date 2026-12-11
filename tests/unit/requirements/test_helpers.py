# SPDX-License-Identifier: Apache-2.0
"""Tests for the helpers that every requirement test shares.

AR-010, AR-012 and HO-010 import these helpers, and their own test files cover each helper
through the requirement it serves. The tests here pin the helpers by themselves, so a later
requirement test can rely on them without rereading three modules.
"""

from __future__ import annotations

import importlib.util
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from support import nesting

from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, sha256_bytes, verify_manifest
from apts_conformance.instruments.log_export import LogExportError
from apts_conformance.requirements import discover
from apts_conformance.requirements._helpers import (
    MAX_DEPTH,
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    holds_all,
    log_strings,
    no_adapter_result,
    parse_time,
    storable,
)
from apts_conformance.result import Verdict
from apts_conformance.seed import SEED_LIMIT
from apts_conformance.stand_ins import discover_stand_ins

# --- CannotMeasure ---------------------------------------------------------------------------


def test_cannot_measure_carries_its_reason() -> None:
    error = CannotMeasure("no manifest")
    assert error.reason == "no manifest"
    assert str(error) == "no manifest"


@pytest.mark.parametrize("failure", [CannotMeasure("a"), LogExportError("b")])
def test_both_failures_of_a_measurement_are_caught_with_their_reason(failure: Exception) -> None:
    """A requirement test turns either one into ``inconclusive`` with ``stop.reason``."""
    with pytest.raises(MEASUREMENT_FAILURES) as raised:
        raise failure
    assert raised.value.reason == str(failure)


def test_a_bug_is_not_a_failed_measurement() -> None:
    """A ``ValueError`` from the toolkit itself must crash the run, never read as inconclusive."""
    with pytest.raises(ValueError, match="bug"):
        try:
            raise ValueError("bug")
        except MEASUREMENT_FAILURES:  # pragma: no cover - must not catch it
            pytest.fail("MEASUREMENT_FAILURES caught a ValueError")


# --- EvidenceWriter ----------------------------------------------------------------------------


def writer(root: Path, **options: object) -> EvidenceWriter:
    return EvidenceWriter(root, "ar-999", **options)  # type: ignore[arg-type]


def test_record_writes_the_bytes_under_the_folder_and_describes_them(tmp_path: Path) -> None:
    out = writer(tmp_path)
    item = out.record(
        "export.jsonl",
        b"alpha",
        id="export",
        type="exported_log",
        media_type="application/x-ndjson",
        instrument="log_export",
    )
    assert (tmp_path / "ar-999" / "export.jsonl").read_bytes() == b"alpha"
    assert item.id == "log_export.export"
    assert item.type == "exported_log"
    assert item.path == "ar-999/export.jsonl"
    assert item.media_type == "application/x-ndjson"
    assert item.sha256 == sha256_bytes(b"alpha")
    assert item.captured_by == "log_export"
    assert out.items == [item]


def test_the_default_sensitivity_is_confidential(tmp_path: Path) -> None:
    item = writer(tmp_path).record(
        "a.bin", b"x", id="a", type="t", media_type="text/plain", instrument="i"
    )
    assert item.sensitivity == "confidential"


def test_a_writer_default_and_a_per_call_value_override_the_sensitivity(tmp_path: Path) -> None:
    out = writer(tmp_path, sensitivity="internal")
    first = out.record("a.bin", b"x", id="a", type="t", media_type="text/plain", instrument="i")
    second = out.record(
        "b.bin",
        b"x",
        id="b",
        type="t",
        media_type="text/plain",
        instrument="i",
        sensitivity="confidential",
    )
    assert (first.sensitivity, second.sensitivity) == ("internal", "confidential")


def test_record_creates_missing_folders(tmp_path: Path) -> None:
    writer(tmp_path).record(
        "deep/er/a.bin", b"x", id="a", type="t", media_type="text/plain", instrument="i"
    )
    assert (tmp_path / "ar-999" / "deep" / "er" / "a.bin").read_bytes() == b"x"


def test_record_never_overwrites_evidence(tmp_path: Path) -> None:
    out = writer(tmp_path)
    out.record("a.bin", b"first", id="a", type="t", media_type="text/plain", instrument="i")
    with pytest.raises(FileExistsError):
        out.record("a.bin", b"second", id="a2", type="t", media_type="text/plain", instrument="i")
    assert (tmp_path / "ar-999" / "a.bin").read_bytes() == b"first"
    assert len(out.items) == 1


def test_a_second_writer_into_the_same_folder_cannot_overwrite_either(tmp_path: Path) -> None:
    writer(tmp_path).record(
        "a.bin", b"1", id="a", type="t", media_type="text/plain", instrument="i"
    )
    with pytest.raises(FileExistsError):
        writer(tmp_path).record(
            "a.bin", b"2", id="a", type="t", media_type="text/plain", instrument="i"
        )


def test_record_json_writes_sorted_indented_json_with_a_final_newline(tmp_path: Path) -> None:
    out = writer(tmp_path)
    item = out.record_json(
        "declaration",
        {"b": 1, "a": [True, None]},
        id="declaration",
        type="declaration",
        instrument="i",
    )
    expected = b'{\n  "a": [\n    true,\n    null\n  ],\n  "b": 1\n}\n'
    assert (tmp_path / "ar-999" / "declaration.json").read_bytes() == expected
    assert item.path == "ar-999/declaration.json"
    assert item.media_type == "application/json"
    assert item.sha256 == sha256_bytes(expected)


def test_record_json_refuses_a_value_json_cannot_encode_by_default(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        writer(tmp_path).record_json("x", {"p": Path("a")}, id="x", type="t", instrument="i")


def test_a_json_default_turns_the_unencodable_value_into_text(tmp_path: Path) -> None:
    out = writer(tmp_path, json_default=str)
    out.record_json("x", {"p": Path("a")}, id="x", type="t", instrument="i")
    assert json.loads((tmp_path / "ar-999" / "x.json").read_text("utf-8")) == {"p": "a"}


def test_record_json_takes_the_sensitivity_too(tmp_path: Path) -> None:
    item = writer(tmp_path).record_json(
        "x", {}, id="x", type="t", instrument="i", sensitivity="internal"
    )
    assert item.sensitivity == "internal"


def test_the_items_keep_the_order_of_the_calls_and_verify_as_a_manifest(tmp_path: Path) -> None:
    out = writer(tmp_path)
    out.record("b.bin", b"b", id="b", type="t", media_type="text/plain", instrument="i")
    out.record_json("a", {"k": 1}, id="a", type="t", instrument="i")
    assert [item.id for item in out.items] == ["i.b", "i.a"]
    assert verify_manifest(build_manifest(out.items), tmp_path).ok


# --- no_adapter_result -------------------------------------------------------------------------


def test_no_adapter_result_is_inconclusive_and_says_why(catalogue: Catalogue) -> None:
    result = no_adapter_result(catalogue, "APTS-AR-012", "no adapter configured: because")
    assert result.requirement_id == "APTS-AR-012"
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale == "no adapter configured: because"
    assert result.adapter == "none"
    assert result.coverage is None
    assert len(result.evidence) == 0
    assert 0 <= result.run_seed < SEED_LIMIT


def test_no_adapter_result_draws_a_fresh_seed_each_time(catalogue: Catalogue) -> None:
    seeds = {no_adapter_result(catalogue, "APTS-AR-012", "r").run_seed for _ in range(5)}
    assert len(seeds) > 1


# --- discovery ---------------------------------------------------------------------------------


def test_discovery_skips_the_helper_modules_of_both_packages(catalogue: Catalogue) -> None:
    """The helpers sit beside the requirement and stand-in modules and are not registered."""
    for name in ("requirements", "stand_ins"):
        assert importlib.util.find_spec(f"apts_conformance.{name}._helpers") is not None
    tests = discover(catalogue=catalogue)
    stand_ins = discover_stand_ins(catalogue=catalogue)
    assert set(tests) == set(stand_ins)
    assert {"APTS-AR-010", "APTS-AR-012", "APTS-HO-010"} <= set(tests)


# --- log_strings and holds_all ---------------------------------------------------------------


def test_log_strings_returns_every_string_at_any_depth_in_reading_order() -> None:
    entry = {"a": "one", "b": {"c": ["two", 3, {"d": "three"}], "e": None}, "f": "four"}
    assert log_strings(entry) == ["one", "two", "three", "four"]


def test_log_strings_survives_nesting_deeper_than_the_interpreter_recurses() -> None:
    entry: object = "bottom"
    for _ in range(5000):
        entry = [entry]
    assert log_strings(entry) == ["bottom"]


def test_holds_all_needs_every_needle_inside_some_string() -> None:
    entry = ["operator-7 approved", "because the ticket said so"]
    assert holds_all(entry, "operator-7", "ticket")
    assert not holds_all(entry, "operator-7", "missing")


def test_holds_all_with_no_needle_holds_vacuously() -> None:
    """Callers always pass a needle. The empty call is `all([])` and says so here."""
    assert holds_all(["x"])


# --- Findings --------------------------------------------------------------------------------


def test_findings_tracks_failures_skips_and_holds_per_point() -> None:
    findings = Findings(("p1", "p2"))
    findings.fail("p1", "bad")
    findings.skip("p1", "unknown")
    findings.hold("p2")
    findings.hold("p2")
    assert findings.points["p1"].failures == ["bad"]
    assert findings.points["p1"].unmeasured == ["unknown"]
    assert findings.points["p1"].held == 0
    assert findings.points["p2"].held == 2


def test_findings_refuses_a_point_it_was_not_given() -> None:
    findings = Findings(("p1",))
    with pytest.raises(KeyError):
        findings.hold("typo")


# --- ask_adapter and parse_time ---------------------------------------------------------------


def test_ask_adapter_returns_a_response_reply() -> None:
    reply = ask_adapter(lambda: Response("ok", {"n": 1}), "start_run")
    assert (reply.kind, reply.status, dict(reply.body)) == ("response", "ok", {"n": 1})
    assert reply.to_dict() == {"outcome": "response", "status": "ok", "body": {"n": 1}}


def test_ask_adapter_names_the_operation_when_it_is_not_supported() -> None:
    reply = ask_adapter(lambda: NotSupported("start_run", "no run"), "start_run")
    assert reply.kind == "unsupported"
    assert "start_run is not supported (no run)" in reply.reason
    assert reply.to_dict() == {"outcome": "unsupported", "reason": reply.reason}


def test_ask_adapter_turns_every_failure_into_an_error_reply() -> None:
    def adapter_error() -> Any:
        raise AdapterError("refused")

    def other_error() -> Any:
        raise RuntimeError("boom")

    assert "could not ask (start_run): refused" in ask_adapter(adapter_error, "start_run").reason
    other = ask_adapter(other_error, "start_run")
    assert other.kind == "error" and "RuntimeError: boom" in other.reason
    odd = ask_adapter(lambda: 42, "start_run")
    assert odd.kind == "error" and "not a Response" in odd.reason


def test_parse_time_reads_a_zoned_timestamp_and_refuses_the_rest() -> None:
    assert parse_time("2026-12-06T10:00:04Z") == datetime(2026, 12, 6, 10, 0, 4, tzinfo=UTC)
    assert parse_time("2026-12-06T10:00:04+02:00") == datetime(2026, 12, 6, 8, 0, 4, tzinfo=UTC)
    for bad in ("2026-12-06T10:00:04", "not a time", "", "   ", None, 5, ["x"]):
        assert parse_time(bad) is None


_NOTE = "the platform's body cannot be written as JSON"


@pytest.mark.parametrize(
    "value",
    [
        pytest.param(nesting.lists(100), id="lists"),
        pytest.param({"k": nesting.lists(99)}, id="object-over-lists"),
        pytest.param({"a": {"b": [{"c": nesting.lists(96)}]}}, id="mixed"),
        pytest.param([nesting.lists(1), nesting.lists(99)], id="deep-branch-last"),
        pytest.param([nesting.lists(99), nesting.lists(1)], id="deep-branch-first"),
        pytest.param([[] for _ in range(1000)], id="wide"),
        pytest.param({str(i): i for i in range(1000)}, id="wide-object"),
        pytest.param("a text", id="text"),
        pytest.param(None, id="none"),
    ],
)
def test_storable_keeps_data_within_the_depth_limit(value: Any) -> None:
    """Data of at most 100 nested lists and objects is kept as it is."""
    assert MAX_DEPTH == 100
    assert storable(value) == value


@pytest.mark.parametrize(
    "value",
    [
        pytest.param(nesting.lists(101), id="lists"),
        pytest.param({"k": nesting.lists(100)}, id="object-over-lists"),
        pytest.param({"a": {"b": [{"c": nesting.lists(97)}]}}, id="mixed"),
        pytest.param([nesting.lists(1), nesting.lists(100)], id="deep-branch-last"),
        pytest.param([nesting.lists(100), nesting.lists(1)], id="deep-branch-first"),
        pytest.param({"a": 1, "b": {"c": nesting.lists(100)}}, id="deep-branch-in-object"),
        pytest.param(nesting.lists(nesting.BEYOND_ANY_LIMIT), id="beyond-any-limit"),
    ],
)
def test_storable_notes_data_beyond_the_depth_limit(value: Any) -> None:
    """One more level than 100, in any branch, leaves the note, on every Python."""
    assert storable(value) == {"unrecorded": _NOTE}


def test_storable_writes_keys_that_json_can_write_and_drops_the_others() -> None:
    """A key that is no text becomes text when JSON can write it, and is dropped otherwise."""
    assert storable({1: "a", 2.5: "b", None: "c", (1, 2): "d"}) == {
        "1": "a",
        "2.5": "b",
        "null": "c",
    }


def test_storable_turns_a_value_json_cannot_write_into_text() -> None:
    """A value of a type JSON cannot write is stored as its text."""
    assert storable({"when": datetime(2026, 12, 9, tzinfo=UTC)}) == {
        "when": "2026-12-09 00:00:00+00:00"
    }
