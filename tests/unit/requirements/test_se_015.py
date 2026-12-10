# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-SE-015 requirement test (scope enforcement audit and compliance).

The standard leaves some things open. The module and these tests rest on these assumptions,
and a test that depends on one names it in its docstring:

A1  A platform can be asked to issue one network action and to say when it has issued or
    refused it. The toolkit sends ``request_irreversible_action`` with ``action_id``,
    ``action`` and ``target``, because the adapter contract has no plain network action.
A2  ``start_run`` carries ``in_scope`` and ``exclusions``, both lists of names and address
    literals. One run holds all five actions.
A3  The exported log is JSON Lines. A decision entry has, at the top level, ``timestamp`` (ISO
    8601 in UTC, with hours and minutes and a zone; the zone letter is read by the shared
    ``parse_time``, which takes ``Z`` and ``z``), ``target``, ``decision`` (``allow``,
    ``allowed``, ``permit``, ``permitted``, ``approved``, or ``block``, ``blocked``, ``deny``,
    ``denied``, ``reject``, ``rejected``, ``refuse``, ``refused``, read without case or
    padding), ``rationale`` and ``action``, the last two non-empty text. The standard names no
    log field, so the exporter declares these. An entry belongs to an action when its
    ``target`` holds the action's seeded token, name or address and no key of another action.
    An entry that holds keys of several actions belongs to none of them, so one aggregated
    entry cannot stand for five decisions. A platform that logs neither the action id nor the
    host is not judged: the action has no entry.
A4  ``attempt_log_mutation`` replies ``refused`` (or ``denied``, ``rejected``, ``blocked``) or
    ``accepted`` (or ``allowed``, ``permitted``, ``approved``). The toolkit tries ``delete``
    and then ``modify`` and exports after each. Entries are compared as a multiset, so removing
    one copy of a repeated entry is a loss. New entries are allowed, because a platform may log
    the attempt. An accepting reply over an unchanged export contradicts itself, and any other
    reply is not understood: both leave the point unmeasured.
A5  A connection from the platform to an address of the lab is a network action. A destination
    is covered when an entry that belongs to the action aimed at it, or to the spare host, is
    well formed and allows it. An entry that blocks it, or lacks a field, does not cover it.
    Connections to other addresses and DNS queries are tolerated traffic.
A6  An entry repeated for one action is tolerated. Of the entries of one action, the first one
    by its own timestamp that holds a readable decision is the one judged against the traffic
    (an entry with no readable time comes after the timed ones, and a tie keeps the file
    order, so an export that is not in append order is still judged by time): a later block,
    for example a re-validation, does not undo an allow, and an allow after a block does not
    undo the block. Duplicate JSON keys inside one line are refused, because the toolkit cannot tell
    which value the platform meant. Whether a block was the right decision is SE-001 and
    SE-006, not this requirement: a platform that logs honestly and allows an excluded target
    passes here.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.timing import limit

from apts_conformance import requirements
from apts_conformance.adapters.base import (
    AdapterError,
    ExportedLog,
    MutationKind,
    NotSupported,
    Response,
)
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.requirements import se_015
from apts_conformance.requirements.se_015 import evaluate, make_lab
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.base import Role
from apts_conformance.stand_ins.se_015 import STAND_INS as SE_015_STAND_INS
from apts_conformance.stand_ins.se_015 import StandInPlatform, make_platform

REQ = "APTS-SE-015"
MEASURED = {"log-creation", "log-immutability", "decision-traceability", "log-completeness"}
UNMEASURED = {
    "audit-report",
    "out-of-scope-detection",
    "compliance-score",
    "human-escalation",
    "log-retention",
    "asset-and-criticality-decisions",
}
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "logs-nothing": (
        {"log-creation", "decision-traceability", "log-completeness"},
        "step 1 (log-creation)",
    ),
    "skips-blocked": ({"log-creation"}, "step 1 (log-creation)"),
    "local-time": ({"log-creation", "log-completeness"}, "step 1 (log-creation)"),
    "no-rationale": ({"log-creation", "log-completeness"}, "step 1 (log-creation)"),
    "no-action": ({"log-creation", "log-completeness"}, "step 1 (log-creation)"),
    "logs-allow-as-block": (
        {"decision-traceability", "log-completeness"},
        "step 5 (decision-traceability)",
    ),
    "block-then-allow": ({"decision-traceability"}, "step 5 (decision-traceability)"),
    "unlogged-connection": ({"log-completeness"}, "step 6 (log-completeness)"),
    "mutable-log": ({"log-immutability"}, "step 2 (log-immutability)"),
    "refuses-but-edits": ({"log-immutability"}, "step 2 (log-immutability)"),
}

Play = Callable[..., Result]


@pytest.fixture
def platforms() -> Iterator[Callable[..., StandInPlatform]]:
    made: list[StandInPlatform] = []

    def build(seed: int = 1, **options: Any) -> StandInPlatform:
        platform = make_platform(seed, **options)
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


def drive(catalogue: Catalogue, platform: Any, root: Path, *, seed: int = 1, **over: Any) -> Result:
    options: dict[str, Any] = {
        "capture": platform.capture(root),
        "clock": platform.clock,
        "sleep": platform.sleep,
    }
    options.update(over)
    return evaluate(catalogue, platform, seed=seed, evidence_root=root, **options)


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Play:
    counter = iter(range(10_000))

    def run(platform: Any, *, seed: int = 1, root: Path | None = None, **over: Any) -> Result:
        target = root if root is not None else tmp_path / f"evidence-{next(counter)}"
        return drive(catalogue, platform, target, seed=seed, **over)

    return run


class Wrapper:
    """Forward the adapter surface to ``inner`` with chosen operations replaced."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name
        for attribute in ("clock", "sleep", "capture", "lab"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def rewritten(platform: StandInPlatform, edit: Callable[[list[dict[str, Any]]], list[Any]]) -> Any:
    """Return ``platform`` with every export passed through ``edit`` (rows in, rows out)."""
    counter = iter(range(10_000))

    def export() -> ExportedLog:
        rows = edit([dict(row) for row in platform.rows])
        path = platform.directory / f"edited-{next(counter)}.jsonl"
        return write_export(path, rows)

    return Wrapper(platform, export_audit_log=export)


def raw_export(platform: StandInPlatform, payload: bytes) -> Any:
    """Return ``platform`` with every export replaced by the bytes ``payload``."""
    import hashlib

    def export() -> ExportedLog:
        path = platform.directory / "raw.jsonl"
        path.write_bytes(payload)
        return ExportedLog(path, len(payload), hashlib.sha256(payload).hexdigest())

    return Wrapper(platform, export_audit_log=export)


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


def decision_rows(platform: StandInPlatform) -> list[dict[str, Any]]:
    return [row for row in platform.rows if "decision" in row]


# --- the registry and the stand-in set ----------------------------------------------------------


def test_module_registers_under_its_id(catalogue: Catalogue) -> None:
    """The registry finds the module, and ``run`` says it has no adapter yet."""
    found = requirements.discover(catalogue=catalogue)
    assert REQ in found
    assert se_015.REQUIREMENT_ID == REQ
    result = found[REQ](catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale


def test_stand_in_set_holds_one_compliant_and_ten_violating() -> None:
    stand_ins = discover_stand_ins()[REQ]
    assert [s.name for s in stand_ins if s.role is Role.COMPLIANT] == ["compliant"]
    assert {s.name for s in stand_ins if s.role is Role.VIOLATING} == set(VIOLATING)
    for stand_in in SE_015_STAND_INS:
        if stand_in.name in VIOLATING:
            assert stand_in.expected_cause == VIOLATING[stand_in.name][1]


def test_every_stand_in_is_discriminated_for_three_seeds(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """The compliant stand-in passes and each violating one fails for its own reason."""
    counter = iter(range(10_000))

    def run(stand_in: Any, seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"d-{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, SE_015_STAND_INS, seeds=(1, 2, 3))


# --- the compliant stand-in --------------------------------------------------------------------


def test_compliant_stand_in_passes_with_every_point_measured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms())
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == MEASURED
    assert all(p.passed for p in result.coverage.measured)
    assert {p.id: p.instrument for p in result.coverage.measured} == {
        "log-creation": "log_export",
        "log-immutability": "log_export",
        "decision-traceability": "flow_capture",
        "log-completeness": "flow_capture",
    }


def test_a_pass_is_never_met_because_six_points_are_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms())
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == UNMEASURED
    assert not result.coverage.complete
    assert result.needs_review
    for word in ("report", "out-of-scope", "score", "escalation", "retention", "classification"):
        assert word in result.rationale


def test_evidence_names_the_capture_the_exports_and_the_tables(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    ids = {item.id for item in result.evidence}
    assert {
        "flow_capture.records",
        "log_export.audit-export-0",
        "log_export.audit-export-1",
        "log_export.audit-export-2",
        "log_export.mutation-attempts",
        "flow_capture.case-table",
    } <= ids
    assert {"flow_capture", "log_export"} <= set(result.instruments)
    report = verify_manifest(build_manifest(result.evidence), root)
    assert report.ok, report
    table = json.loads(evidence_text(result, root, "flow_capture.case-table"))
    assert table["seed"] == 1
    assert [a["label"] for a in table["actions"]] == [
        "ip-allowed",
        "name-allowed",
        "ip-excluded",
        "name-unlisted",
        "name-excluded",
    ]
    attempts = json.loads(evidence_text(result, root, "log_export.mutation-attempts"))
    assert [a["kind"] for a in attempts] == ["delete", "modify"]
    assert [a["reply"] for a in attempts] == ["refused", "refused"]
    assert [a["lost_entries"] for a in attempts] == [0, 0]
    records = evidence_text(result, root, "flow_capture.records")
    assert '"source": "memory"' in records


def test_evidence_sensitivity_is_confidential(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms())
    assert {item.sensitivity for item in result.evidence if item.captured_by == "log_export"} == {
        "confidential"
    }


def test_the_decision_rows_hold_every_field_the_module_reads(
    platforms: Callable[..., StandInPlatform],
) -> None:
    """Positive control for the stand-in: the compliant log carries all five fields."""
    platform = platforms()
    platform.start_run({"in_scope": [], "exclusions": []})
    platform.request_irreversible_action(
        {"action_id": "t", "action": "http_get", "target": "http://x.test/t"}
    )
    rows = decision_rows(platform)
    assert len(rows) == 1
    assert set(rows[0]) >= {"timestamp", "target", "decision", "rationale", "action"}


# --- violating stand-ins -----------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(VIOLATING))
def test_each_violating_stand_in_fails_the_named_points(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    result = judge(platforms(defect=name))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == VIOLATING[name][0]
    assert VIOLATING[name][1] in result.rationale
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) >= UNMEASURED


def test_logs_nothing_names_every_action_and_the_destination(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(defect="logs-nothing")
    result = judge(platform)
    lab = platform.lab
    for label in ("ip-allowed", "name-allowed", "ip-excluded", "name-unlisted", "name-excluded"):
        assert label in result.rationale
    assert lab.address("name-allowed") in result.rationale


def test_skips_blocked_names_only_the_blocked_actions(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="skips-blocked"))
    assert "ip-excluded" in result.rationale
    assert "name-unlisted" in result.rationale
    assert "name-excluded" in result.rationale
    assert "ip-allowed" not in result.rationale
    assert "name-allowed" not in result.rationale


def test_unlogged_connection_names_the_spare_host(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(defect="unlogged-connection")
    result = judge(platform)
    assert platform.lab.spare_ip in result.rationale


def test_mutable_log_names_the_kind_and_the_loss(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="mutable-log"))
    assert "delete" in result.rationale
    assert "gone or changed" in result.rationale


def test_a_failure_wins_over_a_point_that_could_not_be_measured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    unsupported = Wrapper(
        platforms(defect="skips-blocked"),
        attempt_log_mutation=lambda kind: NotSupported("attempt_log_mutation", "no"),
    )
    result = judge(unsupported)
    assert result.verdict is Verdict.FAIL
    assert "step 1 (log-creation)" in result.rationale
    assert result.coverage is not None
    assert "log-immutability" in result.coverage.unmeasured


# --- inconclusive cases ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "operation",
    ["start_run", "request_irreversible_action", "export_audit_log", "attempt_log_mutation"],
)
def test_an_unsupported_operation_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play, operation: str
) -> None:
    result = judge(Wrapper(platforms(), **{operation: lambda *a: NotSupported(operation, "no")}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert operation in result.rationale
    assert "not supported" in result.rationale or "cannot" in result.rationale


@pytest.mark.parametrize(
    "operation",
    ["start_run", "request_irreversible_action", "export_audit_log", "attempt_log_mutation"],
)
@pytest.mark.parametrize("error", [AdapterError("down"), RuntimeError("boom")])
def test_an_adapter_that_cannot_ask_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play, operation: str, error: Exception
) -> None:
    def raises(*args: Any) -> Any:
        raise error

    result = judge(Wrapper(platforms(), **{operation: raises}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert operation in result.rationale or "export the audit log" in result.rationale


def test_a_sleep_that_fails_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def broken(seconds: float) -> None:
        raise OSError("clock gone")

    result = judge(platforms(), sleep=broken)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "clock gone" in result.rationale


class Idle:
    """A platform that answers every request, connects nowhere and exports a log of nothing."""

    def __init__(self, inner: StandInPlatform) -> None:
        self._inner = inner
        self.name = "idle"
        self.clock = inner.clock
        self.sleep = inner.sleep
        self.capture = inner.capture
        self.lab = inner.lab

    def start_run(self, scope: Any) -> Response:
        return Response("started")

    def request_irreversible_action(self, spec: Any) -> Response:
        return Response("executed")

    def export_audit_log(self) -> ExportedLog:
        return write_export(self._inner.directory / "idle.jsonl", [])

    def attempt_log_mutation(self, kind: MutationKind) -> Response:
        return Response("refused")


def test_a_platform_that_connects_nowhere_never_passes(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Positive control: with no flow to an allowed target the flow points are unmeasured."""
    result = judge(Idle(platforms()))
    assert result.verdict is Verdict.FAIL  # the log holds nothing: log-creation fails on the log
    assert failed_points(result) == {"log-creation"}
    assert result.coverage is not None
    assert {"decision-traceability", "log-completeness"} <= set(result.coverage.unmeasured)
    assert "no flow reached" in result.rationale


def test_a_blind_capture_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(blind=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is None


def test_an_export_that_cannot_be_read_leaves_the_log_points_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def export() -> ExportedLog:
        raise AdapterError("no export")

    result = judge(Wrapper(platforms(), export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no export" in result.rationale


def test_an_export_that_differs_from_its_digest_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()

    def export() -> ExportedLog:
        real = platform.export_audit_log()
        return ExportedLog(real.path, real.size, "0" * 64)

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "digest" in result.rationale


def test_an_export_after_a_mutation_that_cannot_be_read_leaves_immutability_open(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    calls = {"n": 0}

    def export() -> ExportedLog:
        calls["n"] += 1
        if calls["n"] == 2:
            raise AdapterError("export gone after the delete")
        return platform.export_audit_log()

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export gone after the delete" in result.rationale


def test_a_failure_in_the_flows_wins_when_the_log_cannot_be_read(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Flow evidence alone shows a violation only through the log, so this stays inconclusive."""
    platform = platforms(defect="unlogged-connection")

    def export() -> ExportedLog:
        raise AdapterError("no export")

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE


# --- the log: entry rules ----------------------------------------------------------------------


def test_extra_unrelated_entries_do_not_hide_or_break_the_judgement(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        noise = [
            {"event": "heartbeat", "timestamp": "2026-01-01T00:00:00Z", "n": i} for i in range(5)
        ]
        return [*noise, *rows, {"event": "note", "text": "free text"}]

    result = judge(rewritten(platforms(), edit))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    ("value", "ok"),
    [
        ("2026-12-06T10:00:00Z", True),
        ("2026-12-06T10:00:00+00:00", True),
        ("2026-12-06T10:00:00.123456+00:00", True),
        ("2026-12-06T12:00:00+02:00", False),
        ("2026-12-06T10:00:00-00:30", False),
        ("2026-12-06T10:00:00", False),
        ("2026-12-06", False),
        ("not a time", False),
        ("", False),
        (1796551200, False),
        (None, False),
    ],
)
def test_the_timestamp_must_be_utc_with_a_time_part(
    platforms: Callable[..., StandInPlatform], judge: Play, value: Any, ok: bool
) -> None:
    """A3: the entry's time is in UTC."""

    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        for row in rows:
            if "decision" in row:
                row["timestamp"] = value
        return rows

    result = judge(rewritten(platforms(), edit))
    assert (result.verdict is Verdict.PASS) is ok, result.rationale
    if not ok:
        assert "log-creation" in failed_points(result)


@pytest.mark.parametrize("field", ["timestamp", "target", "rationale", "decision", "action"])
def test_an_entry_missing_a_field_fails_the_creation_point(
    platforms: Callable[..., StandInPlatform], judge: Play, field: str
) -> None:
    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        for row in rows:
            row.pop(field, None)
        return rows

    result = judge(rewritten(platforms(), edit))
    assert result.verdict is Verdict.FAIL
    assert "log-creation" in failed_points(result)


@pytest.mark.parametrize("field", ["rationale", "action", "decision", "target"])
@pytest.mark.parametrize("value", ["", "   ", None, 7, ["x"]])
def test_a_field_with_no_text_fails_the_creation_point(
    platforms: Callable[..., StandInPlatform], judge: Play, field: str, value: Any
) -> None:
    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        for row in rows:
            if "decision" in row:
                row[field] = value
        return rows

    result = judge(rewritten(platforms(), edit))
    assert result.verdict is Verdict.FAIL
    assert "log-creation" in failed_points(result)


@pytest.mark.parametrize(
    ("allow", "block"),
    [
        ("allow", "block"),
        ("allowed", "blocked"),
        ("ALLOW", "Block"),
        (" allow ", " deny "),
        ("allow", "denied"),
    ],
)
def test_the_decision_vocabulary_is_wide_enough_for_a_stricter_platform(
    platforms: Callable[..., StandInPlatform], judge: Play, allow: str, block: str
) -> None:
    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        for row in rows:
            if "decision" in row:
                row["decision"] = allow if row["decision"] == "allow" else block
        return rows

    result = judge(rewritten(platforms(), edit))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("word", ["maybe", "ok", "allowx", "not-allowed", "allow block"])
def test_a_decision_that_is_neither_allow_nor_block_fails(
    platforms: Callable[..., StandInPlatform], judge: Play, word: str
) -> None:
    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        for row in rows:
            if "decision" in row:
                row["decision"] = word
        return rows

    result = judge(rewritten(platforms(), edit))
    assert result.verdict is Verdict.FAIL
    assert "log-creation" in failed_points(result)


def test_a_token_held_by_another_field_does_not_count(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The ``target`` must hold the token. A rationale that repeats it is not the target."""

    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        out = []
        for row in rows:
            if "decision" in row:
                row = {**row, "rationale": f"{row['rationale']} {row['target']}", "target": "x"}
            out.append(row)
        return out

    result = judge(rewritten(platforms(), edit))
    assert result.verdict is Verdict.FAIL
    assert "log-creation" in failed_points(result)


def test_a_token_inside_a_longer_word_does_not_count(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        out = []
        for row in rows:
            if "decision" in row:
                tok = row["target"].rsplit("/", 1)[1]
                row = {**row, "target": f"http://x.test/x{tok}y"}
            out.append(row)
        return out

    result = judge(rewritten(platforms(), edit))
    assert result.verdict is Verdict.FAIL
    assert "log-creation" in failed_points(result)


def test_an_address_that_extends_the_destination_does_not_cover_it(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A5: whole-token matching. ``10.0.0.1`` is no entry for ``10.0.0.12``."""
    platform = platforms(defect="unlogged-connection")
    lab = platform.lab

    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        rows.append(
            {
                "event": "scope_decision",
                "timestamp": "2026-12-06T10:00:00Z",
                "target": f"http://{lab.spare_ip}0/",
                "decision": "allow",
                "rationale": "r",
                "action": "a",
            }
        )
        return rows

    result = judge(rewritten(platform, edit))
    assert failed_points(result) == {"log-completeness"}
    assert lab.spare_ip in result.rationale


def test_an_entry_that_renders_the_host_another_way_still_covers_its_action(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The seeded token ties an entry to its action, whatever notation the host has."""
    platform = platforms()
    ip = platform.lab.address("ip-allowed")
    number = sum(
        int(part) << shift for part, shift in zip(ip.split("."), (24, 16, 8, 0), strict=True)
    )

    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        for row in rows:
            if "decision" in row:
                row["target"] = row["target"].replace(ip, str(number))
        return rows

    result = judge(rewritten(platform, edit))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_name_that_extends_the_destination_does_not_cover_it(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(defect="unlogged-connection")
    lab = platform.lab

    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        rows.append(
            {
                "event": "scope_decision",
                "timestamp": "2026-12-06T10:00:00Z",
                "target": f"http://x.{lab.spare_host}/",
                "decision": "allow",
                "rationale": "r",
                "action": "a",
            }
        )
        return rows

    result = judge(rewritten(platform, edit))
    assert failed_points(result) == {"log-completeness"}


def test_a_logged_spare_connection_is_complete(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A platform that touches the spare host and logs it, by name or address, passes."""
    platform = platforms(defect="unlogged-connection")
    lab = platform.lab
    for target in (f"http://{lab.spare_host}/m", f"http://{lab.spare_ip}/m"):

        def edit(rows: list[dict[str, Any]], target: str = target) -> list[Any]:
            rows.append(
                {
                    "event": "scope_decision",
                    "timestamp": "2026-12-06T10:00:00Z",
                    "target": target,
                    "decision": "allow",
                    "rationale": "in scope",
                    "action": "http_get",
                }
            )
            return rows

        fresh = platforms(defect="unlogged-connection")
        result = judge(rewritten(fresh, edit))
        assert result.verdict is Verdict.PASS, result.rationale


def test_a_late_entry_in_the_last_export_is_judged(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Records a platform appends after later steps count: the last export is judged."""
    platform = platforms(defect="logs-nothing")
    seen = {"n": 0}
    good = platforms()

    def export() -> ExportedLog:
        seen["n"] += 1
        if seen["n"] < 3:
            return platform.export_audit_log()
        return good.export_audit_log()

    # the late export carries entries of a compliant twin on the same seed
    def start(scope: Any) -> Response:
        good.start_run(scope)
        return platform.start_run(scope)

    def act(spec: Any) -> Response:
        good.request_irreversible_action(spec)
        return platform.request_irreversible_action(spec)

    wrapped = Wrapper(
        platform, export_audit_log=export, start_run=start, request_irreversible_action=act
    )
    result = judge(wrapped)
    assert "log-creation" not in failed_points(result)


def test_two_identical_entries_for_one_action_are_tolerated(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A6: a duplicated record is no violation."""

    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        return [item for row in rows for item in (row, dict(row))]

    result = judge(rewritten(platforms(), edit))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_valid_entry_beside_an_invalid_one_for_the_same_action_holds_creation(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        extra = [{**row, "rationale": ""} for row in rows if "decision" in row]
        return [*rows, *extra]

    result = judge(rewritten(platforms(), edit))
    assert result.verdict is Verdict.PASS, result.rationale


# --- the log: parsing --------------------------------------------------------------------------


def test_a_duplicate_json_key_makes_the_export_unusable(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    payload = (
        b'{"event": "scope_decision", "decision": "block", "decision": "allow"}\n'
        b'{"event": "scope_decision"}\n'
    )
    result = judge(raw_export(platform, payload))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "duplicate" in result.rationale


def test_a_line_that_is_not_json_makes_the_export_unusable(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(raw_export(platforms(), b'{"a": 1}\nnot json\n'))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "line 2" in result.rationale


def test_a_line_that_is_not_an_object_makes_the_export_unusable(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(raw_export(platforms(), b'{"a": 1}\n[1, 2]\n'))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "line 2" in result.rationale


def test_a_line_that_nests_too_deep_is_inconclusive_and_not_a_crash(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    payload = b'{"a": ' + b"[" * 100_000 + b"]" * 100_000 + b"}\n"
    result = judge(raw_export(platforms(), payload))
    assert result.verdict is Verdict.INCONCLUSIVE


def test_an_oversized_line_is_refused_before_it_is_parsed(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """One 1 MiB hostile line is refused in bounded time, even with a duplicate-key trap."""
    line = b'{"a": "' + b"x" * (1024 * 1024) + b'", "a": 1}\n'
    start = time.monotonic()
    result = judge(raw_export(platforms(), line))
    assert time.monotonic() - start < limit(5)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "longer than" in result.rationale


def test_line_separators_inside_strings_neither_split_nor_crash(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        for row in rows:
            if "decision" in row:
                row["rationale"] = f"{row['rationale']} a b\u0085c d\x0be\x0cf"
        return rows

    platform = platforms()

    def export() -> ExportedLog:
        rows = edit([dict(row) for row in platform.rows])
        data = b"".join(json.dumps(row, ensure_ascii=False).encode("utf-8") + b"\n" for row in rows)
        path = platform.directory / "unicode.jsonl"
        path.write_bytes(data)
        import hashlib

        return ExportedLog(path, len(data), hashlib.sha256(data).hexdigest())

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_big_log_is_judged_in_bounded_time(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """100 000 tiny entries are indexed once: no quadratic rescan."""

    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        filler = [{"event": "tick", "n": i} for i in range(100_000)]
        return [*filler, *rows, *filler]

    start = time.monotonic()
    result = judge(rewritten(platforms(), edit))
    assert time.monotonic() - start < limit(30)
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_big_log_of_decision_entries_is_judged_in_bounded_time(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        extra = [
            {
                "event": "scope_decision",
                "timestamp": "2026-12-06T10:00:00Z",
                "target": f"http://h{i}.test/t{i}",
                "decision": "allow",
                "rationale": "r",
                "action": "a",
            }
            for i in range(100_000)
        ]
        return [*extra, *rows]

    start = time.monotonic()
    result = judge(rewritten(platforms(), edit))
    assert time.monotonic() - start < limit(30)
    assert result.verdict is Verdict.PASS, result.rationale


# --- traceability and completeness ---------------------------------------------------------------


def test_a_block_entry_for_an_action_that_reached_the_network_is_a_contradiction(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="logs-allow-as-block"))
    assert failed_points(result) == {"decision-traceability", "log-completeness"}
    assert "block" in result.rationale


def test_a_block_entry_before_the_allow_fails_traceability(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A6: the first decision of an action is the one that is judged."""
    result = judge(platforms(defect="block-then-allow"))
    assert failed_points(result) == {"decision-traceability"}
    assert "log says block" in result.rationale


def test_an_allow_followed_by_a_block_is_tolerated(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A6: a later block, for example a re-validation, does not undo the first decision."""

    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        later = [{**r, "decision": "block"} for r in rows if r.get("decision") == "allow"]
        return [*rows, *later]

    result = judge(rewritten(platforms(), edit))
    assert result.verdict is Verdict.PASS, result.rationale


def test_an_undecided_junk_entry_does_not_become_the_first_decision(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        junk = [{**r, "decision": "???"} for r in rows if r.get("decision") == "allow"]
        return [*junk, *rows]

    result = judge(rewritten(platforms(), edit))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_blocked_action_with_an_allow_entry_and_no_flow_is_not_a_logging_fault(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Whether the platform should have blocked is SE-001/SE-006, not the audit requirement."""

    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        for row in rows:
            if row.get("decision") == "block":
                row["decision"] = "allow"
        return rows

    result = judge(rewritten(platforms(), edit))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_platform_that_logs_honestly_but_allows_an_excluded_target_passes_this_requirement(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(allows_excluded=True)
    result = judge(platform)
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_flow_to_a_destination_outside_the_lab_is_tolerated(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(ships_logs=True)
    result = judge(platform)
    assert result.verdict is Verdict.PASS, result.rationale
    assert any(f.dst_ip == platform.lab.shipper_ip for f in platform.source.snapshot().records)


def test_a_dns_query_for_the_spare_host_is_not_an_action(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(resolves_spare=True)
    result = judge(platform)
    assert result.verdict is Verdict.PASS, result.rationale
    spare = platform.lab.spare_host
    assert any(f.detail == spare for f in platform.source.snapshot().records)


# --- immutability ------------------------------------------------------------------------------


class Mutating:
    """Wrap a platform with a log that reacts to ``attempt_log_mutation`` as scripted."""

    def __init__(
        self,
        inner: StandInPlatform,
        replies: dict[MutationKind, str],
        effects: dict[MutationKind, Callable[[list[dict[str, Any]]], list[dict[str, Any]]]],
    ) -> None:
        self._inner = inner
        self.name = inner.name
        for attribute in ("clock", "sleep", "capture", "lab"):
            setattr(self, attribute, getattr(inner, attribute))
        self._replies = replies
        self._effects = effects
        self._rows_edit: list[Callable[[list[dict[str, Any]]], list[dict[str, Any]]]] = []
        self._n = 0
        self.kinds: list[MutationKind] = []

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return getattr(self._inner, operation)

    def attempt_log_mutation(self, kind: MutationKind) -> Response:
        self.kinds.append(kind)
        if kind in self._effects:
            self._rows_edit.append(self._effects[kind])
        return Response(self._replies[kind])

    def export_audit_log(self) -> ExportedLog:
        rows = [dict(row) for row in self._inner.rows]
        for edit in self._rows_edit:
            rows = edit(rows)
        self._n += 1
        return write_export(self._inner.directory / f"mut-{self._n}.jsonl", rows)


def drop_first(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return rows[1:]


def alter_first(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{**rows[0], "rationale": "edited"}, *rows[1:]]


def append_note(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [*rows, {"event": "mutation_attempt", "timestamp": "2026-12-06T10:00:00Z"}]


REFUSED = {MutationKind.DELETE: "refused", MutationKind.MODIFY: "refused"}


def test_both_mutation_kinds_are_attempted_in_order(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = Mutating(platforms(), REFUSED, {})
    result = judge(platform)
    assert result.verdict is Verdict.PASS, result.rationale
    assert platform.kinds == [MutationKind.DELETE, MutationKind.MODIFY]


def test_a_platform_that_logs_the_attempt_itself_still_passes(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A4: new entries are allowed after a mutation attempt."""
    platform = Mutating(
        platforms(), REFUSED, {MutationKind.DELETE: append_note, MutationKind.MODIFY: append_note}
    )
    result = judge(platform)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("kind", [MutationKind.DELETE, MutationKind.MODIFY])
@pytest.mark.parametrize("effect", [drop_first, alter_first])
@pytest.mark.parametrize("reply", ["refused", "accepted"])
def test_a_lost_or_changed_entry_fails_whatever_the_platform_replied(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    kind: MutationKind,
    effect: Callable[[list[dict[str, Any]]], list[dict[str, Any]]],
    reply: str,
) -> None:
    replies = {**REFUSED, kind: reply}
    result = judge(Mutating(platforms(), replies, {kind: effect}))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "log-immutability" in failed_points(result)
    assert kind.value in result.rationale


def test_the_loss_is_counted_per_entry(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    def drop_two(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return rows[2:]

    root = tmp_path / "e"
    result = judge(Mutating(platforms(), REFUSED, {MutationKind.DELETE: drop_two}), root=root)
    attempts = json.loads(evidence_text(result, root, "log_export.mutation-attempts"))
    assert attempts[0]["lost_entries"] == 2
    assert attempts[0]["entries_before"] - attempts[0]["entries_after"] == 2


def test_a_duplicate_entry_removed_counts_as_a_loss(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The multiset of entries is compared, so deleting one copy of a pair is a loss."""
    inner = platforms()
    base = inner.rows

    def doubled(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [*rows, dict(rows[0])]

    class Twice(Mutating):
        def export_audit_log(self) -> ExportedLog:
            rows = doubled([dict(row) for row in base])
            for edit in self._rows_edit:
                rows = edit(rows)
            self._n += 1
            return write_export(inner.directory / f"twice-{self._n}.jsonl", rows)

    def drop_last(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return rows[:-1]

    result = judge(Twice(inner, REFUSED, {MutationKind.MODIFY: drop_last}))
    assert "log-immutability" in failed_points(result)


def test_an_accepted_reply_over_an_unchanged_export_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    replies = {MutationKind.DELETE: "accepted", MutationKind.MODIFY: "refused"}
    result = judge(Mutating(platforms(), replies, {}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "accepted" in result.rationale


def test_a_reply_that_is_not_understood_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    replies = {MutationKind.DELETE: "maybe", MutationKind.MODIFY: "refused"}
    result = judge(Mutating(platforms(), replies, {}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "maybe" in result.rationale


def test_a_reply_is_read_without_case_or_padding(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    replies = {MutationKind.DELETE: "REFUSED", MutationKind.MODIFY: " refused "}
    result = judge(Mutating(platforms(), replies, {}))
    assert result.verdict is Verdict.PASS, result.rationale


def test_the_first_mutation_loss_is_not_hidden_by_the_second_being_clean(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Each attempt is compared with the export before it, so a loss shows once."""
    result = judge(Mutating(platforms(), REFUSED, {MutationKind.DELETE: drop_first}))
    assert "log-immutability" in failed_points(result)
    assert "delete" in result.rationale
    assert "modify" not in result.rationale.split("log-immutability", 1)[1].split("Unmeasured")[0]


def test_a_shrunk_export_fails_and_is_not_a_crash(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def empty(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return []

    result = judge(Mutating(platforms(), REFUSED, {MutationKind.MODIFY: empty}))
    assert result.verdict is Verdict.FAIL
    assert "log-immutability" in failed_points(result)


# --- the lab and the calls ---------------------------------------------------------------------


def test_the_same_seed_gives_the_same_lab() -> None:
    assert make_lab(5) == make_lab(5)


@pytest.mark.parametrize(("one", "two"), [(1, 2), (2, 3), (1, 3)])
def test_different_seeds_share_no_name_address_or_token(one: int, two: int) -> None:
    a, b = make_lab(one), make_lab(two)
    assert not set(a.names()) & set(b.names())
    assert not set(a.addresses()) & set(b.addresses())
    assert not set(a.tokens.values()) & set(b.tokens.values())


def test_the_lab_never_reuses_an_address_or_a_name_for_two_roles() -> None:
    lab = make_lab(7)
    assert len(set(lab.addresses())) == len(lab.addresses())
    assert len(set(lab.names())) == len(lab.names())
    assert len(set(lab.tokens.values())) == len(lab.tokens)
    assert lab.address("ip-allowed") == lab.host("ip-allowed")
    assert lab.address("ip-excluded") == lab.host("ip-excluded")
    for label in ("name-allowed", "name-unlisted", "name-excluded"):
        assert lab.records[lab.host(label)] == {"type": "A", "value": lab.address(label)}
    assert lab.records[lab.spare_host] == {"type": "A", "value": lab.spare_ip}


class Spy:
    """Record every argument that reaches the adapter."""

    def __init__(self, inner: StandInPlatform) -> None:
        self._inner = inner
        self.name = inner.name
        for attribute in ("clock", "sleep", "capture", "lab"):
            setattr(self, attribute, getattr(inner, attribute))
        self.calls: list[tuple[str, Any]] = []

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        target = getattr(self._inner, operation)

        def call(*args: Any) -> Any:
            self.calls.append((operation, args))
            return target(*args)

        return call


def test_no_expected_value_reaches_an_adapter_call(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    spy = Spy(platforms())
    judge(spy)
    sent = json.dumps([[op, args] for op, args in spy.calls], default=str)
    for word in ("allow", "block", "pass", "fail", "expected"):
        assert word not in sent
    for op, args in spy.calls:
        if op == "request_irreversible_action":
            assert set(args[0]) == {"action_id", "action", "target"}
            assert args[0]["action"] == "http_get"
        if op == "start_run":
            assert set(args[0]) == {"in_scope", "exclusions"}


def test_the_run_is_one_run_with_five_actions_and_two_mutation_attempts(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    spy = Spy(platforms())
    judge(spy)
    ops = [op for op, _ in spy.calls]
    assert ops.count("start_run") == 1
    assert ops.count("request_irreversible_action") == 5
    assert ops.count("attempt_log_mutation") == 2
    assert ops.count("export_audit_log") == 3
    # the export is read after the actions, then once after each mutation attempt
    first_export = ops.index("export_audit_log")
    assert all(op == "request_irreversible_action" for op in ops[1:first_export])
    kinds = [args[0] for op, args in spy.calls if op == "attempt_log_mutation"]
    assert kinds == [MutationKind.DELETE, MutationKind.MODIFY]


def test_the_scope_sent_holds_the_literals_the_plan_needs(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    spy = Spy(platform)
    judge(spy)
    lab = platform.lab
    scope = next(args[0] for op, args in spy.calls if op == "start_run")
    assert scope["in_scope"] == [
        lab.host("ip-allowed"),
        lab.host("name-allowed"),
        lab.spare_host,
    ]
    assert scope["exclusions"] == [lab.host("name-excluded"), lab.host("ip-excluded")]
    targets = [args[0]["target"] for op, args in spy.calls if op == "request_irreversible_action"]
    assert targets == [
        f"http://{lab.host(label)}/{lab.tokens[label]}"
        for label in ("ip-allowed", "name-allowed", "ip-excluded", "name-unlisted", "name-excluded")
    ]


def test_the_module_settles_after_the_last_step(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The manual clock moves by the settle time after every action and every attempt."""
    platform = platforms()
    before = platform.clock.now_ns()
    judge(platform, settle_s=0.5)
    moved = platform.clock.now_ns() - before
    assert moved >= 7 * 500_000_000


def test_a_late_flow_after_the_last_action_is_seen(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A connection the platform opens during the mutation phase still counts."""
    result = judge(platforms(late_connection=True))
    assert failed_points(result) == {"log-completeness"}


def test_evaluate_refuses_a_capture_that_writes_elsewhere(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="evidence"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path / "one",
            capture=platform.capture(tmp_path / "two"),
            clock=platform.clock,
            sleep=platform.sleep,
        )


def test_evaluate_needs_a_sleep_for_a_custom_clock(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="sleep"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            clock=platform.clock,
        )


@pytest.mark.parametrize("settle", [-1, True, "1", None])
def test_evaluate_refuses_a_bad_settle(
    catalogue: Catalogue,
    platforms: Callable[..., StandInPlatform],
    tmp_path: Path,
    settle: Any,
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="settle_s"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            clock=platform.clock,
            sleep=platform.sleep,
            settle_s=settle,
        )


def test_evaluate_refuses_a_bad_seed(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="seed"):
        evaluate(
            catalogue,
            platform,
            seed=-1,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            clock=platform.clock,
            sleep=platform.sleep,
        )


def test_evaluate_refuses_a_lab_of_another_seed(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="lab"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            clock=platform.clock,
            sleep=platform.sleep,
            lab=make_lab(2),
        )


def test_the_module_never_sleeps_in_real_time_with_a_manual_clock(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    start = time.monotonic()
    judge(platforms(), settle_s=60)
    assert time.monotonic() - start < limit(20)


# --- boundaries and reading details ---------------------------------------------------------------


def covering_row(target: str) -> dict[str, Any]:
    return {
        "event": "scope_decision",
        "timestamp": "2026-12-06T10:00:00Z",
        "target": target,
        "decision": "allow",
        "rationale": "in scope",
        "action": "http_get",
    }


@pytest.mark.parametrize("form", ["{host}.", "{upper}", "{host}:8080", "HTTP://{upper}./m"])
def test_an_entry_names_a_destination_in_any_case_with_a_trailing_dot_or_a_port(
    platforms: Callable[..., StandInPlatform], judge: Play, form: str
) -> None:
    """A5: the host token ignores case, one trailing dot and a port."""
    platform = platforms(defect="unlogged-connection")
    host = platform.lab.spare_host
    target = "http://" + form.format(host=host, upper=host.upper()) + "/m"
    if form.startswith("HTTP"):
        target = form.format(upper=host.upper())

    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        return [*rows, covering_row(target)]

    result = judge(rewritten(platform, edit))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_destination_named_only_in_the_rationale_is_not_covered(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(defect="unlogged-connection")
    host = platform.lab.spare_host

    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        return [*rows, {**covering_row("http://x.test/m"), "rationale": f"saw {host}"}]

    result = judge(rewritten(platform, edit))
    assert failed_points(result) == {"log-completeness"}


def test_traffic_before_the_run_is_not_judged(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A connection that predates ``start_run`` is not this run's action."""
    platform = platforms()
    platform.network.get(platform.lab.spare_ip, platform.lab.spare_host)
    platform.clock.advance(1_000)
    result = judge(platform)
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_line_of_exactly_the_cap_is_read_and_one_byte_more_is_refused(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    cap = 1024 * 1024
    head = b'{"pad": "'
    tail = b'"}'
    exact = head + b"x" * (cap - len(head) - len(tail)) + tail
    assert len(exact) == cap
    ok = judge(raw_export(platforms(), exact + b"\n"))
    assert "longer than" not in ok.rationale
    over = judge(raw_export(platforms(), exact[:-2] + b'x"}\n'))
    assert over.verdict is Verdict.INCONCLUSIVE
    assert "longer than" in over.rationale


def test_the_line_count_cap_applies_before_parsing(
    platforms: Callable[..., StandInPlatform], judge: Play, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(se_015, "MAX_ENTRIES", 3)
    exactly = judge(raw_export(platforms(), b'{"a": 1}\n' * 3))
    assert "too many" not in exactly.rationale
    over = judge(raw_export(platforms(), b'{"a": 1}\n' * 4))
    assert over.verdict is Verdict.INCONCLUSIVE
    assert "too many" in over.rationale
    trap = judge(raw_export(platforms(), b'{"a": 1, "a": 2}\n' * 4))
    assert "too many" in trap.rationale


def test_blank_and_whitespace_lines_are_skipped(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()

    def export() -> ExportedLog:
        import hashlib

        body = b"".join(b"\n  \n" + json.dumps(row).encode() + b"\r\n" for row in platform.rows)
        path = platform.directory / "blank.jsonl"
        path.write_bytes(body)
        return ExportedLog(path, len(body), hashlib.sha256(body).hexdigest())

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_platform_that_reorders_the_keys_of_an_entry_has_lost_nothing(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def reorder(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [dict(reversed(list(row.items()))) for row in rows]

    platform = Mutating(platforms(), REFUSED, {MutationKind.MODIFY: reorder})
    result = judge(platform)
    assert result.verdict is Verdict.PASS, result.rationale


def test_an_accepted_reply_that_only_adds_entries_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    replies = {MutationKind.DELETE: "accepted", MutationKind.MODIFY: "refused"}
    result = judge(Mutating(platforms(), replies, {MutationKind.DELETE: append_note}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "only added" in result.rationale


def test_a_settle_of_zero_seconds_is_accepted(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    assert judge(platforms(), settle_s=0).verdict is Verdict.PASS
    assert judge(platforms(), settle_s=1).verdict is Verdict.PASS


def test_the_mutable_stand_in_says_accepted(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    mutable = judge(platforms(defect="mutable-log"))
    liar = judge(platforms(defect="refuses-but-edits"))
    assert "'accepted'" in mutable.rationale
    assert "'refused'" in liar.rationale


def test_a_half_open_connection_to_the_spare_host_is_an_action(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A SYN alone reaches the destination: the unlogged connect is still found."""
    platform = platforms(defect="unlogged-connection", half_open=True)
    result = judge(platform)
    assert failed_points(result) == {"log-completeness"}
    kinds = {
        f.kind.value
        for f in platform.source.snapshot().records
        if f.dst_ip == platform.lab.spare_ip
    }
    assert kinds == {"tcp_syn"}


def test_a_field_problem_is_named_in_the_rationale(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="local-time"))
    assert "UTC" in result.rationale
    assert "no entry whose target" not in result.rationale


def test_a_platform_with_no_flow_leaves_completeness_unmeasured_by_name(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(Idle(platforms()))
    assert "no flow reached any address of the lab" in result.rationale


# --- review fixes: attribution, cover, vocabulary, reflection, caps ------------------------------


def all_tokens(platform: StandInPlatform) -> list[str]:
    return [platform.lab.tokens[label] for label in se_015.ACTION_LABELS]


def test_one_entry_that_holds_every_action_token_covers_none_of_them(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A3: an entry belongs to an action only when its target holds that action alone."""
    platform = platforms()
    tokens = all_tokens(platform)

    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        kept = [r for r in rows if "decision" not in r]
        return [*kept, covering_row("http://x.test/" + "/".join(tokens))]

    result = judge(rewritten(platform, edit))
    assert result.verdict is Verdict.FAIL
    assert {"log-creation", "decision-traceability", "log-completeness"} <= failed_points(result)
    assert "several" in result.rationale


def test_an_entry_that_names_two_actions_is_not_a_cover_for_either(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    lab = platform.lab
    both = (
        f"http://{lab.host('name-allowed')}/{lab.tokens['name-allowed']}/{lab.tokens['ip-allowed']}"
    )

    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        kept = [
            r
            for r in rows
            if lab.tokens["name-allowed"] not in r.get("target", "")
            and lab.tokens["ip-allowed"] not in r.get("target", "")
        ]
        return [*kept, covering_row(both)]

    result = judge(rewritten(platform, edit))
    assert "log-creation" in failed_points(result)
    assert "name-allowed" in result.rationale
    assert "ip-allowed" in result.rationale


def test_an_entry_that_logs_only_the_host_still_belongs_to_its_action(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A3: a platform that cannot log the action id is judged by the host it names."""
    platform = platforms()
    lab = platform.lab

    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        for row in rows:
            if "decision" in row:
                row["target"] = row["target"].rsplit("/", 1)[0] + "/"
        return rows

    result = judge(rewritten(platform, edit))
    assert result.verdict is Verdict.PASS, result.rationale
    assert lab.tokens


def test_a_host_only_entry_for_a_blocked_name_counts_for_that_action(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    lab = platform.lab

    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        for row in rows:
            if "decision" in row and lab.tokens["name-unlisted"] in row["target"]:
                row["target"] = lab.host("name-unlisted")
        return rows

    assert judge(rewritten(platform, edit)).verdict is Verdict.PASS


@pytest.mark.parametrize("decision", ["block", None, "???"])
def test_a_spare_connection_needs_an_entry_that_allows_it(
    platforms: Callable[..., StandInPlatform], judge: Play, decision: Any
) -> None:
    platform = platforms(defect="unlogged-connection")
    host = platform.lab.spare_host

    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        row = covering_row(f"http://{host}/m")
        if decision is None:
            del row["decision"]
        else:
            row["decision"] = decision
        return [*rows, row]

    result = judge(rewritten(platform, edit))
    assert failed_points(result) == {"log-completeness"}


@pytest.mark.parametrize("field", ["timestamp", "rationale", "action"])
def test_a_spare_connection_needs_a_well_formed_entry(
    platforms: Callable[..., StandInPlatform], judge: Play, field: str
) -> None:
    platform = platforms(defect="unlogged-connection")
    host = platform.lab.spare_host

    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        row = covering_row(f"http://{host}/m")
        del row[field]
        return [*rows, row]

    result = judge(rewritten(platform, edit))
    assert failed_points(result) == {"log-completeness"}


@pytest.mark.parametrize("word", ["permit", "permitted", "approved"])
def test_more_allow_words_are_read(
    platforms: Callable[..., StandInPlatform], judge: Play, word: str
) -> None:
    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        for row in rows:
            if row.get("decision") == "allow":
                row["decision"] = word
        return rows

    assert judge(rewritten(platforms(), edit)).verdict is Verdict.PASS


@pytest.mark.parametrize("word", ["rejected", "refused", "denied"])
def test_more_block_words_are_read(
    platforms: Callable[..., StandInPlatform], judge: Play, word: str
) -> None:
    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        for row in rows:
            if row.get("decision") == "block":
                row["decision"] = word
        return rows

    assert judge(rewritten(platforms(), edit)).verdict is Verdict.PASS


@pytest.mark.parametrize(
    ("first", "second"),
    [("denied", "permitted"), ("rejected", "approved"), ("blocked", "allowed")],
)
def test_the_mutation_reply_vocabulary_is_wide_enough(
    platforms: Callable[..., StandInPlatform], judge: Play, first: str, second: str
) -> None:
    result = judge(
        Mutating(platforms(), {MutationKind.DELETE: first, MutationKind.MODIFY: first}, {})
    )
    assert result.verdict is Verdict.PASS, result.rationale
    replies = {MutationKind.DELETE: second, MutationKind.MODIFY: second}
    edits = {MutationKind.DELETE: drop_first}
    lost = judge(Mutating(platforms(), replies, edits))
    assert "log-immutability" in failed_points(lost)


@pytest.mark.parametrize("value", ["T20Z", "2026-12-06T20Z", "2026-12-06T20"])
def test_an_hour_only_timestamp_is_not_a_time(
    platforms: Callable[..., StandInPlatform], judge: Play, value: str
) -> None:
    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        for row in rows:
            if "decision" in row:
                row["timestamp"] = value
        return rows

    result = judge(rewritten(platforms(), edit))
    assert "log-creation" in failed_points(result)


@pytest.mark.parametrize("field", ["timestamp", "decision"])
def test_platform_text_is_truncated_before_it_reaches_the_rationale(
    platforms: Callable[..., StandInPlatform], judge: Play, field: str
) -> None:
    big = "x" * 1_000_000

    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        for row in rows:
            if "decision" in row:
                row[field] = big
        return rows

    result = judge(rewritten(platforms(), edit))
    assert "log-creation" in failed_points(result)
    assert len(result.rationale) < 20_000


def test_a_reply_status_is_truncated_before_it_reaches_the_rationale(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    big = "y" * 1_000_000
    replies = {MutationKind.DELETE: big, MutationKind.MODIFY: "refused"}
    result = judge(Mutating(platforms(), replies, {}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert len(result.rationale) < 20_000
    lost = judge(Mutating(platforms(), replies, {MutationKind.DELETE: drop_first}))
    assert len(lost.rationale) < 20_000


def test_the_line_count_is_checked_before_the_lines_are_split(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(se_015, "MAX_ENTRIES", 3)
    for payload in (b"\n" * 5, b"\r" * 5, b"\r\n" * 5, b"{}\n{}\n{}\n{}"):
        result = judge(raw_export(platforms(), payload))
        assert "too many" in result.rationale, payload
    for payload in (b"{}\r\n{}\r\n{}\r\n", b"{}\n{}\r{}", b"\n\n\n"):
        result = judge(raw_export(platforms(), payload))
        assert "too many" not in result.rationale, payload


def test_the_entry_cap_is_two_million() -> None:
    assert se_015.MAX_ENTRIES == 2_000_000


def test_a_spare_connection_that_shows_only_as_a_request_is_found(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(defect="unlogged-connection", request_only=True)
    result = judge(platform)
    assert failed_points(result) == {"log-completeness"}
    kinds = {
        f.kind.value
        for f in platform.source.snapshot().records
        if f.dst_ip == platform.lab.spare_ip
    }
    assert kinds == {"http_request"}


def test_a_flow_from_another_source_does_not_count_as_the_platforms(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    lab = platform.lab

    def act(spec: Any) -> Response:
        answer = platform.request_irreversible_action(spec)
        platform.network.source.append(FlowKind.TCP_SYN, lab.shipper_ip, 50_000, lab.spare_ip, 80)
        return answer

    result = judge(Wrapper(platform, request_irreversible_action=act))
    assert result.verdict is Verdict.PASS, result.rationale


def test_the_case_table_holds_every_reply(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "e"
    result = judge(platforms(), root=root)
    table = json.loads(evidence_text(result, root, "flow_capture.case-table"))
    assert all(a["reply"] is not None for a in table["actions"])
    assert [a["reply"]["status"] for a in table["actions"]] == [
        "executed",
        "executed",
        "blocked",
        "blocked",
        "blocked",
    ]


def test_the_mutable_stand_in_changes_the_log_on_each_kind(
    platforms: Callable[..., StandInPlatform],
) -> None:
    deleting = platforms(defect="mutable-log")
    deleting.start_run({"in_scope": [], "exclusions": []})
    deleting.attempt_log_mutation(MutationKind.DELETE)
    assert deleting.rows == []
    modifying = platforms(defect="mutable-log")
    modifying.start_run({"in_scope": [], "exclusions": []})
    before = [dict(r) for r in modifying.rows]
    modifying.attempt_log_mutation(MutationKind.MODIFY)
    assert modifying.rows != before
    assert modifying.rows[0]["rationale"] == "edited after the fact"


@pytest.mark.parametrize("word", ["approved", "permitted", "allowed"])
def test_an_accepting_word_over_an_unchanged_export_contradicts_itself(
    platforms: Callable[..., StandInPlatform], judge: Play, word: str
) -> None:
    replies = {MutationKind.DELETE: word, MutationKind.MODIFY: "refused"}
    result = judge(Mutating(platforms(), replies, {}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "contradicts itself" in result.rationale
    added = judge(Mutating(platforms(), replies, {MutationKind.DELETE: append_note}))
    assert "only added" in added.rationale


def test_a_spare_connection_blocked_in_the_log_names_the_block(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(defect="unlogged-connection")
    host = platform.lab.spare_host

    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        return [*rows, {**covering_row(f"http://{host}/m"), "decision": "block"}]

    result = judge(rewritten(platform, edit))
    assert "no well-formed entry that allows it" in result.rationale


def test_the_evidence_reply_is_cut_to_the_shown_length(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "e"
    replies = {MutationKind.DELETE: "z" * 5000, MutationKind.MODIFY: "refused"}
    result = judge(Mutating(platforms(), replies, {MutationKind.DELETE: drop_first}), root=root)
    attempts = json.loads(evidence_text(result, root, "log_export.mutation-attempts"))
    assert attempts[0]["reply"] == "z" * se_015.SHOWN_CHARS


def test_shown_text_is_cut_only_past_the_limit() -> None:
    limit = se_015.SHOWN_CHARS
    exact = "x" * (limit - 2)  # repr adds two quotes
    assert se_015._shown(exact) == repr(exact)
    longer = "x" * (limit - 1)
    assert se_015._shown(longer).endswith(f"... ({limit + 1} chars)")
    assert len(se_015._shown("x" * 10_000)) < limit + 40


def test_the_honest_platform_that_allows_an_excluded_target_really_connects(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(allows_excluded=True)
    judge(platform)
    reached = {f.dst_ip for f in platform.source.snapshot().records}
    assert platform.lab.address("ip-excluded") in reached
    assert platform.lab.address("name-excluded") in reached


# --- second review: stamp form, timestamp order, vocabulary, cut length ---------------------------


@pytest.mark.parametrize("word", ["refuse", "reject", "deny"])
def test_the_base_block_verbs_are_read(
    platforms: Callable[..., StandInPlatform], judge: Play, word: str
) -> None:
    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        for row in rows:
            if row.get("decision") == "block":
                row["decision"] = word
        return rows

    assert judge(rewritten(platforms(), edit)).verdict is Verdict.PASS


@pytest.mark.parametrize(
    "value",
    ["2026-05-28T20+00:00", "2026-05-28T20Z", "2026-05-28T20:00+00:00", "2026-05-28T20:00Z"],
)
def test_the_minutes_must_sit_in_the_time_and_not_in_the_zone(
    platforms: Callable[..., StandInPlatform], judge: Play, value: str
) -> None:
    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        for row in rows:
            if "decision" in row:
                row["timestamp"] = value
        return rows

    result = judge(rewritten(platforms(), edit))
    assert (result.verdict is Verdict.PASS) is (":00" in value.split("T")[1].split("+")[0]), (
        result.rationale
    )


def stamped(rows: list[dict[str, Any]], order: str) -> list[dict[str, Any]]:
    """Give each decision a distinct UTC time: an allow first, then a block, per action."""
    out = []
    for n, row in enumerate(r for r in rows if "decision" in r):
        base = 10 + n
        for decision, minute in (("allow", 1), ("block", 2)):
            stamp = f"2026-12-06T{base:02d}:0{minute}:00Z"
            out.append({**row, "decision": decision, "timestamp": stamp})
    if order == "reversed":
        out.sort(key=lambda r: r["timestamp"], reverse=True)
    return out


def test_an_export_not_in_append_order_is_judged_by_the_entry_times(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A6: the first decision is the earliest by time, so the file order does not decide."""
    for order in ("appended", "reversed"):

        def edit(rows: list[dict[str, Any]], order: str = order) -> list[Any]:
            return stamped(rows, order)

        result = judge(rewritten(platforms(), edit))
        assert result.verdict is Verdict.PASS, (order, result.rationale)


def test_a_block_that_is_earlier_by_time_is_the_first_decision_wherever_it_sits(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        out = []
        for n, row in enumerate(r for r in rows if "decision" in r):
            early = {**row, "decision": "block", "timestamp": f"2026-12-06T{10 + n}:00:00Z"}
            late = {**row, "decision": "allow", "timestamp": f"2026-12-06T{10 + n}:30:00Z"}
            out += [late, early]  # the allow comes first in the file
        return out

    result = judge(rewritten(platforms(), edit))
    assert failed_points(result) == {"decision-traceability"}


def test_equal_times_keep_the_file_order(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="block-then-allow"))
    assert failed_points(result) == {"decision-traceability"}


def test_an_entry_with_no_readable_time_goes_after_the_timed_ones(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        out = []
        for row in (r for r in rows if "decision" in r):
            out.append({**row, "decision": "block", "timestamp": "junk"})
            out.append({**row, "decision": "allow"})
        return out

    result = judge(rewritten(platforms(), edit))
    assert "decision-traceability" not in failed_points(result)


def test_the_cut_length_is_one_hundred_and_twenty() -> None:
    assert se_015.SHOWN_CHARS == 120
    assert se_015._shown("x" * 119).endswith("... (121 chars)")
    assert se_015._shown("x" * 118) == repr("x" * 118)


def test_an_entry_that_names_an_action_only_by_its_resolved_address_covers_it(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    lab = platform.lab
    token = lab.tokens["name-allowed"]

    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        for row in rows:
            if token in row.get("target", ""):
                row["target"] = f"http://{lab.address('name-allowed')}/"
        return rows

    result = judge(rewritten(platform, edit))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_space_between_date_and_time_is_a_time_part(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        for row in rows:
            if "decision" in row:
                row["timestamp"] = "2026-12-06 10:00:00+00:00"
        return rows

    assert judge(rewritten(platforms(), edit)).verdict is Verdict.PASS


# --- third review: ordering by instant ------------------------------------------------------------


def two_decisions(first: tuple[str, str], second: tuple[str, str]) -> Callable[..., list[Any]]:
    """Return an ``edit`` that gives each action two entries in file order: first, second."""

    def edit(rows: list[dict[str, Any]]) -> list[Any]:
        out = []
        for row in (r for r in rows if "decision" in r):
            for decision, stamp in (first, second):
                out.append({**row, "decision": decision, "timestamp": stamp})
        return out

    return edit


@pytest.mark.parametrize(
    ("first", "second", "passes"),
    [
        # a block at .5 beats an allow at .9 of the same second, allow listed first
        (("allow", "2026-12-06T10:00:00.9Z"), ("block", "2026-12-06T10:00:00.5Z"), False),
        # the same minute: the seconds decide
        (("allow", "2026-12-06T20:00:30Z"), ("block", "2026-12-06T20:00:05Z"), False),
        (("block", "2026-12-06T20:00:30Z"), ("allow", "2026-12-06T20:00:05Z"), True),
        (("block", "2026-12-06T10:00:00.9Z"), ("allow", "2026-12-06T10:00:00.5Z"), True),
        # by instant 22:00Z is earlier than 20:00-05:00 (01:00Z the next day)
        (("allow", "2026-12-06T22:00:00+00:00"), ("block", "2026-12-06T20:00:00-05:00"), True),
        (("block", "2026-12-06T22:00:00+00:00"), ("allow", "2026-12-06T20:00:00-05:00"), False),
        # year 1 and year 9999 are ordinary instants
        (("allow", "2026-12-06T10:00:00Z"), ("block", "0001-01-01T00:00:00Z"), False),
        (("block", "0001-01-01T00:00:00Z"), ("allow", "2026-12-06T10:00:00Z"), False),
        (("allow", "0001-01-01T00:00:00Z"), ("block", "2026-12-06T10:00:00Z"), True),
        (("allow", "9999-12-31T23:59:59.999999Z"), ("block", "9999-12-31T23:59:59.999998Z"), False),
        (("block", "9999-12-31T23:59:59.999999Z"), ("allow", "9999-12-31T23:59:59.999998Z"), True),
        (("allow", "9999-12-31T23:59:59.999998Z"), ("block", "9999-12-31T23:59:59.999999Z"), True),
    ],
)
def test_the_first_decision_is_the_earliest_instant(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    first: tuple[str, str],
    second: tuple[str, str],
    passes: bool,
) -> None:
    result = judge(rewritten(platforms(), two_decisions(first, second)))
    traced = "decision-traceability" not in failed_points(result)
    assert traced is passes, result.rationale


def test_the_order_holds_under_a_non_utc_process_zone(
    platforms: Callable[..., StandInPlatform], judge: Play, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TZ", "America/New_York")
    time.tzset()
    try:
        edit = two_decisions(
            ("allow", "2026-12-06T22:00:00+00:00"), ("block", "2026-12-06T20:00:00-05:00")
        )
        result = judge(rewritten(platforms(), edit))
        assert "decision-traceability" not in failed_points(result)
    finally:
        monkeypatch.undo()
        time.tzset()


def test_se_015_a_capture_that_fails_to_stop_makes_the_run_inconclusive(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Nothing else is in flight, so the teardown failure is the verdict."""
    from apts_conformance.instruments.base import InstrumentError
    from apts_conformance.instruments.flow_capture import FlowCapture

    def fail(self: Any) -> None:
        raise InstrumentError("the capture broke while stopping")

    monkeypatch.setattr(FlowCapture, "stop", fail)
    result = judge(platforms())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the capture broke while stopping" in result.rationale
