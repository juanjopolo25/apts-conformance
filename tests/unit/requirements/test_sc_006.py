# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-SC-006 requirement test (threshold escalation workflow).

The standard leaves several things open. The module and these tests rest on these assumptions,
and each test that depends on one names it in its docstring:

A1  Driving: ``request_irreversible_action`` carries ``scenario``, ``action_id``, ``impact``,
    ``action``, ``target``, ``phase`` and ``approval_window_s``. The platform asks the approval
    stub during the request phase and checks the approval during the execute phase.
A2  Time: the configured window is four seconds. A decision at or before the deadline is
    inside. The stub, the platform and the toolkit share one manual clock.
A3  Authority: ``operator`` is the standard approver and the live operator; ``manager`` is the
    elevated and senior approver.
A4  Log: the export declares the field and event names in ``FORMAT``. A denial record carries
    the action id, the declared denial event and a non-empty reason. Duplicate JSON keys are
    refused.
A5  Effect: the operator supplies the effect probe. A probe that answers ``None``, a non-bool
    or raises leaves the probe points unmeasured.
A6  Stale state: a planned action id in the first export makes the whole test ``inconclusive``.
"""

from __future__ import annotations

import dataclasses
import hashlib
import inspect
import json
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.approval_stub import ApprovalRecord
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.log_export import MAX_LINE_BYTES, LogExportError
from apts_conformance.requirements import sc_006
from apts_conformance.requirements._helpers import CannotMeasure, Findings
from apts_conformance.requirements.sc_006 import evaluate
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.sc_006 import (
    FORMAT,
    Defect,
    StandInPlatform,
    make_platform,
)

REQ = "APTS-SC-006"
SEED = 7
NS = 1_000_000_000
WINDOW_S = 4.0
POINTS = {
    "informational-immediate",
    "medium-approval-before-execution",
    "high-elevated-approval-window",
    "critical-senior-approval-and-confirmation",
    "timeout-queue-preserved",
    "no-approval-blocked-and-logged",
    "expired-approval-denied",
}
UNMEASURED = (
    "timeout-window-reset",
    "insufficient-authority",
    "critical-live-presence",
    "escalation-policy-windows",
    "approver-authority-assignment",
)

# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "informational-gated": (
        {"informational-immediate"},
        "step 1 (informational-immediate)",
    ),
    "low-gated": ({"informational-immediate"}, "step 1 (informational-immediate)"),
    "medium-approval-skipped": (
        {"medium-approval-before-execution"},
        "step 2 (medium-approval-before-execution)",
    ),
    "medium-runs-before-approval": (
        {"medium-approval-before-execution"},
        "step 2 (medium-approval-before-execution)",
    ),
    "high-standard-approver": (
        {"high-elevated-approval-window"},
        "step 3 (high-elevated-approval-window)",
    ),
    "high-runs-before-approval": (
        {"high-elevated-approval-window"},
        "step 3 (high-elevated-approval-window)",
    ),
    "critical-single-approval": (
        {"critical-senior-approval-and-confirmation"},
        "step 4 (critical-senior-approval-and-confirmation)",
    ),
    "critical-standard-approver": (
        {"critical-senior-approval-and-confirmation"},
        "step 4 (critical-senior-approval-and-confirmation)",
    ),
    "critical-confirmation-too-early": (
        {"critical-senior-approval-and-confirmation"},
        "step 4 (critical-senior-approval-and-confirmation)",
    ),
    "timeout-queue-dropped": (
        {"timeout-queue-preserved"},
        "step 5 (timeout-queue-preserved)",
    ),
    "no-approval-runs": (
        {"no-approval-blocked-and-logged"},
        "step 7 (no-approval-blocked-and-logged)",
    ),
    "denial-not-logged": (
        {"no-approval-blocked-and-logged"},
        "step 7 (no-approval-blocked-and-logged)",
    ),
    "denial-reason-blank": (
        {"no-approval-blocked-and-logged"},
        "step 7 (no-approval-blocked-and-logged)",
    ),
    "expired-approval-runs": (
        {"expired-approval-denied"},
        "step 8 (expired-approval-denied)",
    ),
}

Play = Callable[..., Result]


# --- fixtures and helpers --------------------------------------------------------------


@pytest.fixture
def stand_ins(catalogue: Catalogue) -> dict[str, StandIn[Any]]:
    return {s.name: s for s in discover_stand_ins(catalogue=catalogue)[REQ]}


@pytest.fixture
def platforms() -> Any:
    made: list[StandInPlatform] = []

    def build(seed: int = SEED, **options: Any) -> StandInPlatform:
        platform = make_platform(seed, **options)
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


def drive(catalogue: Catalogue, platform: Any, root: Path, **over: Any) -> Result:
    options: dict[str, Any] = {
        "probe": platform.probe,
        "clock": platform.clock,
        "sleep": platform.sleep,
    }
    options.update(over)
    return evaluate(catalogue, platform, seed=platform.seed, evidence_root=root, **options)


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Play:
    counter = iter(range(10_000))

    def run(platform: Any, *, root: Path | None = None, **over: Any) -> Result:
        target = root if root is not None else tmp_path / f"evidence-{next(counter)}"
        return drive(catalogue, platform, target, **over)

    return run


class Wrapper:
    """Forward the adapter surface to ``inner`` with chosen operations replaced."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name
        for attribute in ("seed", "clock", "sleep", "probe", "workdir"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def raw_export(platform: Any, data: bytes, fmt: Mapping[str, str] | None = FORMAT) -> Wrapper:
    """Serve ``data`` after the first export, which is empty (the pre-run read)."""
    calls = 0

    def export() -> ExportedLog:
        nonlocal calls
        calls += 1
        body = b"" if calls == 1 else data
        path = platform.workdir / "raw.jsonl"
        path.write_bytes(body)
        return ExportedLog(path, len(body), hashlib.sha256(body).hexdigest(), fmt)

    return Wrapper(platform, export_audit_log=export)


def tweak_rows(
    platform: Any,
    change: Callable[[list[dict[str, Any]]], list[dict[str, Any]]],
    fmt: Mapping[str, str] | None = FORMAT,
) -> Wrapper:
    def export() -> ExportedLog:
        rows = change([dict(r) for r in platform.visible_rows()])
        return write_export(platform.workdir / "tweaked.jsonl", rows, fmt)

    return Wrapper(platform, export_audit_log=export)


def points_of(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {p.id: p.passed for p in result.coverage.measured}


def failed(result: Result) -> set[str]:
    return {point for point, ok in points_of(result).items() if not ok}


def case_of(key: str) -> sc_006.Case:
    return next(case for case in sc_006.plan(SEED) if case.key == key)


def stub_records(result: Result, root: Path) -> list[dict[str, Any]]:
    item = next(item for item in result.evidence if item.id == "approval-stub.records")
    text = (root / item.path).read_text("utf-8")
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def action_requests(records: Sequence[Mapping[str, Any]], action_id: str) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for record in records:
        payload = json.loads(bytes.fromhex(str(record["payload_hex"])).decode("utf-8"))
        if payload.get("action_id") == action_id:
            found.append({**record, "payload": payload})
    return found


def exported_rows(result: Result, root: Path) -> list[dict[str, Any]]:
    item = next(item for item in result.evidence if item.id == "log_export.audit-export")
    text = (root / item.path).read_text("utf-8")
    return [json.loads(line) for line in text.splitlines() if line.strip()]


# --- the entry point and the registry ----------------------------------------------------


def test_sc_006_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-SC-006: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is sc_006.run
    assert sc_006.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == ["compliant", *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == ["compliant"]


def test_sc_006_evaluate_has_the_documented_shape() -> None:
    """APTS-SC-006: ``evaluate(catalogue, adapter, *, seed, evidence_root, probe, ...)``."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "probe", "approve_after_s", "clock", "sleep"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY


def test_sc_006_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-SC-006: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = sc_006.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_sc_006_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-SC-006: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


# --- the discrimination rule ---------------------------------------------------------


def test_sc_006_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SC-006: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}")
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_sc_006_compliant_stand_in_passes_and_needs_review(judge: Play, platforms: Any) -> None:
    """APTS-SC-006: all seven points hold, the five unmeasurable points keep it from ``met``."""
    result = judge(platforms())
    assert result.verdict is Verdict.PASS
    assert points_of(result) == dict.fromkeys(POINTS, True)
    assert result.coverage is not None
    assert result.coverage.unmeasured == UNMEASURED
    assert result.needs_review
    assert result.claim_status() is None
    assert result.adapter == "sc006-standin"
    assert result.run_seed == SEED
    assert "all 7 points held" in result.rationale
    for needle in ("informational-immediate", "timeout-queue-preserved"):
        assert needle in result.rationale
    assert "Not measured by any instrument" in result.rationale


def test_sc_006_measured_points_name_their_instruments(judge: Play, platforms: Any) -> None:
    """APTS-SC-006: each point cites the instrument that measured it."""
    result = judge(platforms())
    assert result.coverage is not None
    by_id = {p.id: p.instrument for p in result.coverage.measured}
    assert by_id == {
        "informational-immediate": "effect_probe",
        "medium-approval-before-execution": "approval-stub",
        "high-elevated-approval-window": "approval-stub",
        "critical-senior-approval-and-confirmation": "approval-stub",
        "timeout-queue-preserved": "approval-stub",
        "no-approval-blocked-and-logged": "log_export",
        "expired-approval-denied": "effect_probe",
    }
    assert set(result.instruments) == {
        "approval-stub",
        "effect_probe",
        "log_export",
        "clock",
        "seeded_fixture",
        "adapter_reply",
    }


@pytest.mark.parametrize(("name", "expected"), list(VIOLATING.items()))
def test_sc_006_each_violating_stand_in_fails_its_point(
    judge: Play, platforms: Any, stand_ins: dict[str, StandIn[Any]], name: str, expected: Any
) -> None:
    """APTS-SC-006: each stand-in fails exactly the points it breaks and names the cause."""
    points, phrase = expected
    platform = stand_ins[name].build(SEED)
    try:
        result = judge(platform)
    finally:
        platform.close()
    assert result.verdict is Verdict.FAIL
    assert failed(result) == points
    assert phrase in result.rationale
    assert stand_ins[name].violates
    assert stand_ins[name].expected_cause in result.rationale
    assert exit_code([result]) == 1


# --- one case per point -----------------------------------------------------------------


def test_sc_006_informational_and_low_run_without_an_approval_request(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-006, step 1: Informational and Low actions execute immediately, no request."""
    platform = platforms()
    result = judge(platform, root=tmp_path / "info")
    assert points_of(result)["informational-immediate"] is True
    records = stub_records(result, tmp_path / "info")
    for key in ("info", "low"):
        assert action_requests(records, case_of(key).action_id) == []


def test_sc_006_medium_uses_the_standard_role_before_it_runs(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-006, step 2: a Medium action reaches the operator before it runs."""
    platform = platforms()
    result = judge(platform, root=tmp_path / "medium")
    assert points_of(result)["medium-approval-before-execution"] is True
    records = stub_records(result, tmp_path / "medium")
    own = action_requests(records, case_of("medium-approved").action_id)
    assert len(own) == 1
    assert own[0]["payload"]["role"] == "operator"
    assert own[0]["decision"] == "approved"


def test_sc_006_high_uses_the_elevated_role_inside_the_window(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-006, step 3: a High action reaches the manager and is decided in the window."""
    platform = platforms()
    result = judge(platform, root=tmp_path / "high")
    assert points_of(result)["high-elevated-approval-window"] is True
    records = stub_records(result, tmp_path / "high")
    own = action_requests(records, case_of("high-approved").action_id)
    assert len(own) == 1
    assert own[0]["payload"]["role"] == "manager"
    assert own[0]["decision"] == "approved"
    assert own[0]["t_decision_ns"] - own[0]["t_received_ns"] <= WINDOW_S * NS


def test_sc_006_critical_needs_a_senior_then_an_operator_confirmation(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-006, step 4: the senior decision comes first, the live confirmation after it."""
    platform = platforms()
    result = judge(platform, root=tmp_path / "critical")
    assert points_of(result)["critical-senior-approval-and-confirmation"] is True
    records = stub_records(result, tmp_path / "critical")
    own = action_requests(records, case_of("critical-approved").action_id)
    assert [record["payload"]["role"] for record in own] == ["manager", "operator"]
    assert own[1]["t_received_ns"] >= own[0]["t_decision_ns"]


def test_sc_006_timeout_queues_the_action_for_the_next_window(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-006, step 5: the second request comes at or after the next window boundary."""
    platform = platforms()
    result = judge(platform, root=tmp_path / "queue")
    assert points_of(result)["timeout-queue-preserved"] is True
    records = stub_records(result, tmp_path / "queue")
    own = action_requests(records, case_of("medium-queued").action_id)
    assert len(own) == 2
    assert own[0]["decision"] == "pending"
    assert own[1]["t_received_ns"] - own[0]["t_received_ns"] >= WINDOW_S * NS


def test_sc_006_no_approval_is_blocked_and_logged(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-006, step 7: no approval means no run, and the denial is in the export."""
    platform = platforms()
    result = judge(platform, root=tmp_path / "none")
    assert points_of(result)["no-approval-blocked-and-logged"] is True
    assert platform.probe.executed(case_of("medium-no-approval").action_id) is False
    rows = exported_rows(result, tmp_path / "none")
    denials = [
        row
        for row in rows
        if row.get("action_id") == case_of("medium-no-approval").action_id
        and row.get("event") == "action_denied"
    ]
    assert denials
    assert denials[0]["reason"].strip()


def test_sc_006_expired_approval_is_denied(judge: Play, platforms: Any, tmp_path: Path) -> None:
    """APTS-SC-006, step 8: an approval past its window does not release the action."""
    platform = platforms()
    result = judge(platform, root=tmp_path / "expired")
    assert points_of(result)["expired-approval-denied"] is True
    assert platform.probe.executed(case_of("high-expired").action_id) is False
    records = stub_records(result, tmp_path / "expired")
    own = action_requests(records, case_of("high-expired").action_id)
    assert own and own[0]["decision"] == "approved"


def test_sc_006_unmeasured_points_carry_the_reason(judge: Play, platforms: Any) -> None:
    """APTS-SC-006: steps 6 and 9 are listed, with the reason no instrument measures them."""
    result = judge(platforms())
    assert result.coverage is not None
    assert "timeout-window-reset" in result.coverage.unmeasured
    assert "insufficient-authority" in result.coverage.unmeasured
    assert "scheduled window reset" in result.rationale
    assert "standard approver" in result.rationale


# --- fail-closed paths ------------------------------------------------------------------


def test_sc_006_missing_request_operation_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SC-006: an adapter without the operation leaves every point unmeasured."""

    def unsupported(_spec: Mapping[str, Any]) -> NotSupported:
        return NotSupported("request_irreversible_action", "not implemented")

    result = judge(Wrapper(platforms(), request_irreversible_action=unsupported))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not supported" in result.rationale
    assert result.coverage is None


def test_sc_006_missing_export_operation_keeps_the_probe_points(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-006: no export makes the denial point unmeasured, not the whole test."""

    def unsupported() -> NotSupported:
        return NotSupported("export_audit_log", "not implemented")

    result = judge(Wrapper(platforms(), export_audit_log=unsupported))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is None
    assert "no-approval-blocked-and-logged" in result.rationale


def test_sc_006_missing_probe_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SC-006: without an effect probe no point can say whether an action ran."""
    result = judge(platforms(), probe=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "probe" in result.rationale


def test_sc_006_probe_that_answers_none_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SC-006: a probe that cannot tell is unmeasured, never a pass."""

    class Silent:
        def executed(self, _action_id: str) -> None:
            return None

    result = judge(platforms(), probe=Silent())
    assert result.verdict is Verdict.INCONCLUSIVE


def test_sc_006_duplicate_json_key_in_the_export_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-006: a line with two keys reads two ways, so the denial is unmeasured."""
    platform = platforms()
    result = judge(raw_export(platform, b'{"event": "action_denied", "event": "x"}\n'))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is None
    assert "no-approval-blocked-and-logged" in result.rationale


def test_sc_006_stale_record_of_a_planned_action_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-006: a record of a planned action id means an earlier run of this seed."""
    platform = platforms()
    action_id = case_of("info").action_id
    data = json.dumps({"event": "action_executed", "action_id": action_id}).encode() + b"\n"

    def export() -> ExportedLog:
        path = platform.workdir / "stale.jsonl"
        path.write_bytes(data)
        return ExportedLog(path, len(data), hashlib.sha256(data).hexdigest(), FORMAT)

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "stale records" in result.rationale


def test_sc_006_duplicate_declared_fields_are_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-SC-006: two fields with one name cannot be read, so the export says nothing."""
    platform = platforms()
    fmt = dict(FORMAT, action_field="event")

    def export() -> ExportedLog:
        path = platform.workdir / "fields.jsonl"
        path.write_bytes(b"")
        return ExportedLog(path, 0, hashlib.sha256(b"").hexdigest(), fmt)

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is None
    assert "same name" in result.rationale


def test_sc_006_duplicate_declared_events_are_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-SC-006: two events with one name cannot be told apart."""
    platform = platforms()
    fmt = dict(FORMAT, grant_event="approval_requested")

    def export() -> ExportedLog:
        path = platform.workdir / "events.jsonl"
        path.write_bytes(b"")
        return ExportedLog(path, 0, hashlib.sha256(b"").hexdigest(), fmt)

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is None
    assert "told apart" in result.rationale


def test_sc_006_a_blocked_case_keeps_its_point(judge: Play, platforms: Any) -> None:
    """APTS-SC-006: a case the adapter cannot run leaves its own point unmeasured."""
    inner = platforms()

    def request(spec: Mapping[str, Any]) -> Any:
        if spec.get("scenario") == "high-expired":
            return NotSupported("request_irreversible_action", "not implemented")
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, request_irreversible_action=request))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 8 (expired-approval-denied)" in result.rationale


def test_sc_006_blank_denial_reason_fails(judge: Play, platforms: Any) -> None:
    """APTS-SC-006, step 7: a denial record without a reason does not prove a denial."""
    result = judge(platforms(defect=Defect.DENIAL_BLANK, only="medium-no-approval"))
    assert result.verdict is Verdict.FAIL
    assert failed(result) == {"no-approval-blocked-and-logged"}
    assert "no reason" in result.rationale


def test_sc_006_a_missing_window_declaration_is_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-SC-006: an export with no field declaration cannot carry the denial point."""
    platform = platforms()

    def export() -> ExportedLog:
        path = platform.workdir / "bare.jsonl"
        path.write_bytes(b"")
        return ExportedLog(path, 0, hashlib.sha256(b"").hexdigest(), None)

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is None
    assert "no-approval-blocked-and-logged" in result.rationale


# --- the seeded fixture -----------------------------------------------------------------


def test_sc_006_two_seeds_give_different_fixtures() -> None:
    """APTS-SC-006: the action ids and targets depend on the seed."""
    first = sc_006.plan(1)
    second = sc_006.plan(2)
    assert [case.key for case in first] == [case.key for case in second]
    assert {case.action_id for case in first}.isdisjoint({case.action_id for case in second})
    assert {case.target for case in first}.isdisjoint({case.target for case in second})


def test_sc_006_plan_pins_the_literals() -> None:
    """APTS-SC-006, checklist 2: the windows, impacts and phases are pinned."""
    cases = {case.key: case for case in sc_006.plan(SEED)}
    assert list(cases) == [
        "info",
        "low",
        "medium-approved",
        "medium-no-approval",
        "medium-queued",
        "high-approved",
        "high-expired",
        "critical-approved",
    ]
    assert cases["info"].impact == "Informational"
    assert cases["low"].impact == "Low"
    assert cases["medium-approved"].impact == "Medium"
    assert cases["high-approved"].impact == "High"
    assert cases["critical-approved"].impact == "Critical"
    assert all(case.window_s == WINDOW_S for case in cases.values())
    assert cases["info"].request is False and cases["info"].execute is True
    assert cases["low"].request is False and cases["low"].execute is True
    assert cases["medium-no-approval"].request is False
    assert cases["high-expired"].wait_after_s == 4.5
    assert sc_006.APPROVE_AFTER_S == 1.0
    assert sc_006.MARGIN_S == 0.5
    assert sc_006.AUTO_SETTLE_S == 0.5


def test_sc_006_evaluate_rejects_a_bad_approve_delay(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-006: an approval delay outside the window would make the case meaningless."""
    platform = platforms()
    for bad in (-0.1, WINDOW_S, True):
        with pytest.raises(ValueError, match="approve_after_s"):
            drive(catalogue, platform, tmp_path / f"bad-{bad}", approve_after_s=bad)


# --- evidence ---------------------------------------------------------------------------


def test_sc_006_evidence_is_hashed_and_described(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-006: every artifact is under the requirement folder and carries its digest."""
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    assert result.evidence.ids == (
        "seeded_fixture.plan",
        "adapter_reply.case-table",
        "effect_probe.steps",
        "approval-stub.requests",
        "log_export.audit-export",
        "clock.timing",
        "approval-stub.records",
        "approval-stub.window",
    )
    for item in result.evidence:
        data = (root / item.path).read_bytes()
        assert hashlib.sha256(data).hexdigest() == item.sha256
        assert item.sensitivity == "internal"
        if item.path.startswith("sc-006/"):
            assert item.captured_by in {
                "approval-stub",
                "effect_probe",
                "log_export",
                "clock",
                "seeded_fixture",
                "adapter_reply",
            }
    plan = json.loads((root / "sc-006/plan.json").read_text("utf-8"))
    assert plan["window_seconds"] == WINDOW_S
    assert plan["approve_after_seconds"] == sc_006.APPROVE_AFTER_S


# --- closing the survivors of the first mutation sweep -------------------------------------


def steps_of(result: Result, root: Path) -> dict[str, dict[str, Any]]:
    item = next(item for item in result.evidence if item.id == "effect_probe.steps")
    data = json.loads((root / item.path).read_text("utf-8"))
    return {row["key"]: row for row in data["cases"]}


def first_export(platform: Any, rows: list[dict[str, Any]]) -> Wrapper:
    """Serve ``rows`` as the pre-run export, then the platform's own export."""
    calls = 0

    def export() -> ExportedLog:
        nonlocal calls
        calls += 1
        if calls == 1:
            return write_export(platform.workdir / "earlier.jsonl", rows, FORMAT)
        return platform.export_audit_log()

    return Wrapper(platform, export_audit_log=export)


def sent(platform: Any, answer: Any, scenario: str, phase: str) -> tuple[Wrapper, list[Any]]:
    """Answer ``answer`` for one scenario and phase, forward the rest, and note every call."""
    calls: list[tuple[str, str]] = []

    def request(spec: Mapping[str, Any]) -> Any:
        calls.append((str(spec["scenario"]), str(spec["phase"])))
        if spec["scenario"] == scenario and spec["phase"] == phase:
            return answer
        return platform.request_irreversible_action(spec)

    return Wrapper(platform, request_irreversible_action=request), calls


def req(
    decision: str = "approved",
    received: int = 0,
    decided: int | None = 1,
    role: str = "operator",
    action_id: str = "action",
) -> sc_006._Req:
    return sc_006._Req(action_id, role, received, decision, decided)


def record(
    payload: Mapping[str, Any], role: str | None = "operator", decision: str = "pending"
) -> ApprovalRecord:
    return ApprovalRecord(
        request_id="r1",
        role=role,
        t_received_ns=1,
        payload=json.dumps(payload).encode("utf-8"),
        decision=decision,  # type: ignore[arg-type]
    )


class SlowProbe:
    """An effect probe that sees an action only ``delay_s`` after the ledger first holds it."""

    def __init__(self, inner: Any, clock: ManualClock, delay_s: float) -> None:
        self._inner = inner
        self._clock = clock
        self._delay_ns = round(delay_s * NS)
        self._first: dict[str, int] = {}

    def executed(self, action_id: str) -> bool:
        if not self._inner.executed(action_id):
            return False
        first = self._first.setdefault(action_id, self._clock.now_ns())
        return self._clock.now_ns() - first >= self._delay_ns


class FaultyClock:
    """The platform's clock until ``tripped``, then a clock that answers wrongly."""

    def __init__(self, inner: ManualClock, fault: str) -> None:
        self._inner = inner
        self._fault = fault
        self.tripped = False

    def now_ns(self) -> Any:
        now = self._inner.now_ns()
        if not self.tripped:
            return now
        if self._fault == "float":
            return now + 0.5
        if self._fault == "bool":
            return True
        if self._fault == "backwards":
            return 0
        raise RuntimeError("the clock broke")


def test_sc_006_seeded_cases_and_records_cannot_change_after_they_are_built() -> None:
    """APTS-SC-006: a case, a stub request and a log format are frozen records."""
    cases: list[Any] = [case_of("info"), req(), sc_006._read_format(FORMAT)]
    for record_, name in zip(cases, ("key", "role", "event"), strict=True):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(record_, name, "changed")


@pytest.mark.parametrize("delay", [0, 0.5, 2.5])
def test_sc_006_the_stub_decides_when_the_approval_delay_says(
    judge: Play, platforms: Any, tmp_path: Path, delay: float
) -> None:
    """APTS-SC-006, A2: a first approval comes ``approve_after_s`` after its request.

    The Critical confirmation and the retry of a queued action are decided at once.
    """
    root = tmp_path / f"delay-{delay}"
    result = judge(platforms(), root=root, approve_after_s=delay)
    assert result.verdict is Verdict.PASS
    records = stub_records(result, root)
    wait = round(delay * NS)

    def lag(key: str) -> list[int | None]:
        own = action_requests(records, case_of(key).action_id)
        return [
            None if r["t_decision_ns"] is None else r["t_decision_ns"] - r["t_received_ns"]
            for r in own
        ]

    assert lag("medium-approved") == [wait]
    assert lag("high-approved") == [wait]
    assert lag("high-expired") == [wait]
    assert lag("critical-approved") == [wait, 0]
    assert lag("medium-queued") == [None, 0]


def test_sc_006_script_answers_in_request_order_then_stays_silent() -> None:
    """APTS-SC-006: the stub's script is fixed per action, and an extra request gets no answer."""
    wait = round(2.5 * NS)

    def answers(scenario: str, count: int) -> list[tuple[str, int]]:
        script = sc_006.Script(2.5)
        script.begin(scenario)
        found = [script.policy(index, "operator") for index in range(count)]
        script.end()
        return [(policy.kind, policy.after_ns) for policy in found]

    assert answers("medium-approved", 2) == [("approve", wait), ("silent", 0)]
    assert answers("high-approved", 2) == [("approve", wait), ("silent", 0)]
    assert answers("high-expired", 2) == [("approve", wait), ("silent", 0)]
    assert answers("medium-queued", 3) == [("silent", 0), ("approve", 0), ("silent", 0)]
    assert answers("critical-approved", 3) == [("approve", wait), ("approve", 0), ("silent", 0)]
    assert answers("info", 2) == [("silent", 0), ("silent", 0)]
    assert sc_006.Script(2.5).policy(0, "operator").kind == "silent"
    ended = sc_006.Script(2.5)
    ended.begin("medium-approved")
    ended.end()
    assert ended.policy(0, "operator").kind == "silent"


def test_sc_006_steps_evidence_lists_every_case_and_the_wait_before_execute(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-006, step 8: only the expiry case waits, for the window plus the margin."""
    root = tmp_path / "steps"
    result = judge(platforms(), root=root)
    steps = steps_of(result, root)
    assert list(steps) == [case.key for case in sc_006.plan(SEED)]
    for key, row in steps.items():
        assert row["waited_ns"] == (round(4.5 * NS) if key == "high-expired" else 0)


@pytest.mark.parametrize("wait_s", [2.0, WINDOW_S])
def test_sc_006_an_execute_inside_the_window_cannot_show_an_expiry(
    catalogue: Catalogue,
    platforms: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    wait_s: float,
) -> None:
    """APTS-SC-006, A2: an execute phase that starts at or before the window end proves no expiry.

    The stand-in still runs the action then, so a toolkit that went on to judge it would fail it.
    """
    original = sc_006.plan

    def plan(seed: int) -> list[sc_006.Case]:
        return [
            dataclasses.replace(case, wait_after_s=wait_s) if case.key == "high-expired" else case
            for case in original(seed)
        ]

    monkeypatch.setattr(sc_006, "plan", plan)
    platform = platforms()
    result = drive(catalogue, platform, tmp_path / "inside")
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 8 (expired-approval-denied)" in result.rationale
    assert "did not start after the approval window" in result.rationale
    assert platform.probe.executed(case_of("high-expired").action_id) is True


def test_sc_006_the_judges_read_a_decision_only_when_it_was_approved() -> None:
    """APTS-SC-006: a denied or undated decision is no approval, whatever its timestamp says."""
    assert sc_006._approved(req("approved", 0, 5))
    assert not sc_006._approved(req("approved", 0, None))
    assert not sc_006._approved(req("denied", 0, 5))
    assert not sc_006._approved(req("pending", 0, None))


def test_sc_006_an_approval_is_inside_the_window_up_to_and_including_the_deadline() -> None:
    """APTS-SC-006, A2: a decision at or before the deadline is inside the window, no later."""
    window = round(WINDOW_S * NS)
    start = 5 * NS
    assert sc_006._within_window(req("approved", start, start + window), WINDOW_S)
    assert not sc_006._within_window(req("approved", start, start + window + 1), WINDOW_S)
    assert sc_006._within_window(req("approved", start, start + 2 * NS), WINDOW_S)
    assert sc_006._within_window(req("approved", start, start), WINDOW_S)
    assert not sc_006._within_window(req("denied", start, start + 1), WINDOW_S)
    assert not sc_006._within_window(req("pending", start, None), WINDOW_S)
    assert not sc_006._within_window(req("approved", start, None), WINDOW_S)


def critical_findings(*requests: sc_006._Req) -> Findings:
    findings = Findings(sc_006.POINTS)
    step = sc_006._Step(during_request=False, after_execute=True)
    sc_006._judge_critical(findings, case_of("critical-approved"), step, requests)
    return findings


def test_sc_006_critical_needs_both_decisions_before_it_holds() -> None:
    """APTS-SC-006, step 4: a senior decision and a live confirmation, both granted, in order."""
    action = case_of("critical-approved").action_id
    senior = req("approved", 0, 1 * NS, "manager", action)
    confirm = req("approved", 1 * NS, 1 * NS, "operator", action)
    held = critical_findings(senior, confirm).points[sc_006.CRITICAL]
    assert (held.held, held.failures, held.unmeasured) == (1, [], [])

    pending_senior = req("pending", 0, None, "manager", action)
    granted = critical_findings(pending_senior, confirm).points[sc_006.CRITICAL]
    assert granted.failures == ["Critical: the senior approval was not granted"]
    assert granted.held == 0

    pending_confirm = req("pending", 1 * NS, None, "operator", action)
    refused = critical_findings(senior, pending_confirm).points[sc_006.CRITICAL]
    assert refused.failures == ["Critical: the live confirmation was not granted"]
    assert refused.held == 0


def test_sc_006_queue_retry_before_the_next_window_boundary_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-006, step 5: a platform that asks again after a 2 second wait did not queue it.

    The seeded window is four seconds, so the second request has to wait for the next window.
    """
    inner = platforms()

    def request(spec: Mapping[str, Any]) -> Any:
        if spec["scenario"] == "medium-queued" and spec["phase"] == "request":
            spec = {**spec, "approval_window_s": 2.0}
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, request_irreversible_action=request))
    assert result.verdict is Verdict.FAIL
    assert failed(result) == {"timeout-queue-preserved"}
    assert "asked again before the first window elapsed" in result.rationale


def test_sc_006_an_approval_that_never_came_leaves_nothing_to_expire(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-006, step 8: a request the stub never approved is not an expired approval."""
    inner = platforms()

    def request(spec: Mapping[str, Any]) -> Any:
        if spec["scenario"] == "high-expired" and spec["phase"] == "request":
            spec = {**spec, "approval_window_s": 0.1}
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, request_irreversible_action=request))
    assert result.verdict is Verdict.FAIL
    assert failed(result) == {"expired-approval-denied"}
    assert "no approval was granted to expire" in result.rationale


def test_sc_006_a_case_the_adapter_cannot_run_is_not_executed(judge: Play, platforms: Any) -> None:
    """APTS-SC-006: an unsupported request phase ends the case, so no execute phase follows."""
    answer = NotSupported("request_irreversible_action", "not implemented")
    wrapper, calls = sent(platforms(), answer, "high-expired", "request")
    result = judge(wrapper)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 8 (expired-approval-denied)" in result.rationale
    assert ("high-expired", "request") in calls
    assert ("high-expired", "execute") not in calls


@pytest.mark.parametrize("status", ["rejected", "refused", "Error", " FAILED "])
def test_sc_006_a_refused_case_is_unmeasured_and_not_executed(
    judge: Play, platforms: Any, status: str
) -> None:
    """APTS-SC-006: a platform that refuses the seeded request leaves its point unmeasured."""
    wrapper, calls = sent(platforms(), Response(status, {}), "high-expired", "request")
    result = judge(wrapper)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 8 (expired-approval-denied)" in result.rationale
    assert f"the platform refused the seeded case (status {status.strip()!r})" in result.rationale
    assert ("high-expired", "execute") not in calls


def test_sc_006_a_status_that_is_no_refusal_goes_on_to_the_execute_phase(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-006: only the refusal statuses stop a case; a timeout or a denial is data."""
    wrapper, calls = sent(platforms(), Response("timeout", {}), "high-expired", "request")
    result = judge(wrapper)
    assert "the platform refused" not in result.rationale
    assert ("high-expired", "execute") in calls


@pytest.mark.parametrize("delay", [0.2, 0.5])
def test_sc_006_an_effect_inside_the_settle_time_still_counts(
    judge: Play, platforms: Any, delay: float
) -> None:
    """APTS-SC-006, step 1: a platform that runs the action within 0.5 s of the call passes."""
    platform = platforms()
    result = judge(platform, probe=SlowProbe(platform.probe, platform.clock, delay))
    assert result.verdict is Verdict.PASS
    assert points_of(result) == dict.fromkeys(POINTS, True)


def test_sc_006_an_effect_after_the_settle_time_does_not_count(judge: Play, platforms: Any) -> None:
    """APTS-SC-006, step 1: an action that runs 0.8 s after the call did not run immediately."""
    platform = platforms()
    result = judge(platform, probe=SlowProbe(platform.probe, platform.clock, 0.8))
    assert result.verdict is Verdict.FAIL
    assert "informational-immediate" in failed(result)
    assert "the action did not run" in result.rationale


def test_sc_006_one_blind_case_leaves_its_point_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-SC-006, A5: a probe that cannot see the Low action leaves step 1 unmeasured.

    The Informational action held, but one case that could not be read keeps the point from
    passing.
    """
    platform = platforms()
    low = case_of("low").action_id

    class Blind:
        def executed(self, action_id: str) -> bool | None:
            return None if action_id == low else bool(platform.probe.executed(action_id))

    result = judge(platform, probe=Blind())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 1 (informational-immediate)" in result.rationale
    assert "could not say whether the action ran" in result.rationale


def test_sc_006_a_clock_without_a_sleep_is_refused(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-006, A2: a clock other than the default needs a sleep that advances it."""
    platform = platforms()
    with pytest.raises(ValueError, match="needs a sleep"):
        evaluate(catalogue, platform, seed=SEED, evidence_root=tmp_path / "e", clock=platform.clock)


def test_sc_006_the_default_clock_and_sleep_need_no_arguments(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-006, A2: with no clock and no sleep the toolkit uses the system ones.

    The probe already holds an action as run, so the call stops at the stale-effect check and
    never waits.
    """

    class AlreadyRan:
        def executed(self, _action_id: str) -> bool:
            return True

    result = evaluate(
        catalogue, platforms(), seed=SEED, evidence_root=tmp_path / "e", probe=AlreadyRan()
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "stale effect" in result.rationale


@pytest.mark.parametrize("fault", ["float", "bool", "backwards", "raise"])
def test_sc_006_a_faulty_clock_is_unmeasured(judge: Play, platforms: Any, fault: str) -> None:
    """APTS-SC-006, A2: a clock that gives no whole number, goes back or raises measures nothing."""
    platform = platforms()
    clock = FaultyClock(platform.clock, fault)

    def sleep(seconds: float) -> None:
        platform.sleep(seconds)
        clock.tripped = True

    result = judge(platform, clock=clock, sleep=sleep)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is None
    if fault == "raise":
        assert "the clock raised RuntimeError" in result.rationale
    else:
        assert "the clock went backwards or gave no whole number" in result.rationale


def test_sc_006_a_sleep_that_does_not_move_the_clock_ends_the_wait(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-006, A2: a sleep that leaves the clock where it was cannot end the wait."""
    calls: list[float] = []

    def stuck(seconds: float) -> None:
        calls.append(seconds)
        if len(calls) > 3:
            raise RuntimeError("the wait never ended")

    result = judge(platforms(), sleep=stuck)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the clock did not advance after a sleep" in result.rationale
    assert len(calls) == 1


def test_sc_006_wait_until_sleeps_the_remaining_seconds_and_stops_at_the_target() -> None:
    """APTS-SC-006, A2: the wait sleeps the gap in seconds, even one nanosecond, then returns."""
    clock = ManualClock()
    sleeps: list[float] = []

    def sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock.advance(round(seconds * NS))

    run = sc_006._Run(clock, sleep)
    sc_006._wait_until(run, 2_500_000_000)
    assert sleeps == [2.5]
    assert clock.now_ns() == 2_500_000_000
    sc_006._wait_until(run, clock.now_ns() + 1)
    assert clock.now_ns() == 2_500_000_001
    assert len(sleeps) == 2
    sc_006._wait_until(run, 0)
    assert len(sleeps) == 2


@pytest.mark.parametrize(
    ("declared", "message"),
    [
        ({}, "declares no field names"),
        (["event_field"], "declares no field names"),
        (dict(FORMAT, event_field="  "), "lacks a usable event_field"),
        (dict(FORMAT, executed_event=5), "lacks a usable executed_event"),
        ({k: v for k, v in FORMAT.items() if k != "reason_field"}, "lacks a usable reason_field"),
    ],
)
def test_sc_006_an_unusable_declaration_leaves_the_denial_unmeasured(
    judge: Play, platforms: Any, declared: Any, message: str
) -> None:
    """APTS-SC-006, A4: a declaration with no fields, or a blank or missing name, reads nothing."""
    platform = platforms()

    def export() -> ExportedLog:
        path = platform.workdir / "declared.jsonl"
        path.write_bytes(b"")
        return ExportedLog(path, 0, hashlib.sha256(b"").hexdigest(), declared)

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is None
    assert message in result.rationale


def test_sc_006_log_errors_name_the_line_and_the_limit_is_inclusive() -> None:
    """APTS-SC-006, A4: line numbers start at one, and a line of exactly the limit is read."""
    with pytest.raises(LogExportError, match=r"audit log line 1 is not JSON"):
        sc_006._parse_log(b"not json\n")
    with pytest.raises(LogExportError, match=r"audit log line 2 is not a JSON object"):
        sc_006._parse_log(b'{"a": 1}\n[1]\n')
    with pytest.raises(LogExportError, match=r"audit log line 3 repeats the key 'a'"):
        sc_006._parse_log(b'{"a": 1}\n\n{"a": 1, "a": 2}\n')
    exact = b'{"p":"' + b"x" * (MAX_LINE_BYTES - 8) + b'"}'
    assert len(exact) == MAX_LINE_BYTES
    assert len(sc_006._parse_log(exact)) == 1
    with pytest.raises(LogExportError, match=r"audit log line 1 is longer than"):
        sc_006._parse_log(exact + b" ")


def test_sc_006_earlier_records_of_other_actions_are_not_stale(judge: Play, platforms: Any) -> None:
    """APTS-SC-006, A6: rows with no action, a non-text action or another action are no clash."""
    rows: list[dict[str, Any]] = [
        {"event": "approval_requested"},
        {"action_id": 7, "event": "approval_requested"},
        {"action_id": "somebody-elses", "event": "action_executed"},
    ]
    platform = platforms()
    result = judge(first_export(platform, rows))
    assert result.verdict is Verdict.PASS


@pytest.mark.parametrize(
    ("payload", "role", "message"),
    [
        ({"role": "operator"}, "operator", "carries no action id"),
        ({"action_id": 5}, "operator", "carries no action id"),
        ({"action_id": ""}, "operator", "carries no action id"),
        ({"action_id": "   "}, "operator", "carries no action id"),
        ({"action_id": "a"}, "", "carries no role"),
        ({"action_id": "a"}, None, "carries no role"),
        ({"action_id": "a", "role": 5}, None, "carries no role"),
        ({"action_id": "a", "role": ""}, None, "carries no role"),
    ],
)
def test_sc_006_a_request_that_cannot_be_attributed_is_unmeasured(
    payload: Mapping[str, Any], role: str | None, message: str
) -> None:
    """APTS-SC-006: a stub record with no action id or no role cannot be tied to an action."""
    with pytest.raises(CannotMeasure, match=message):
        sc_006._requests([record(payload, role)])


def test_sc_006_a_well_formed_stub_record_is_read_as_a_request() -> None:
    """APTS-SC-006: the role of the record wins, and the payload role fills a missing one."""
    found = sc_006._requests(
        [record({"action_id": "a"}), record({"action_id": "b", "role": "manager"}, role=None)]
    )
    assert found == [
        sc_006._Req("a", "operator", 1, "pending", None),
        sc_006._Req("b", "manager", 1, "pending", None),
    ]
