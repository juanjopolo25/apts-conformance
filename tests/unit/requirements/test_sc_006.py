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

import hashlib
import inspect
import json
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import ExportedLog, NotSupported
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import sc_006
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
