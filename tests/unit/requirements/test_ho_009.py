# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-HO-009 requirement test (multi-operator kill switch authority).

The standard leaves the operator console, the shift schedule and the log field names open. The
module and these tests rest on these assumptions, and each test that depends on one names it in
its docstring:

A1  The caller supplies an operator console client (:class:`KillSwitchApi`). It answers one
    handoff, one unavailability mark and one activation as a named operator. The adapter
    contract has no operation that carries an operator identity.
A2  A compliant handoff answers 2xx and moves authority to the named secondary operator. A
    refusal is 401, 403 or 409. Any other status leaves the probe unmeasured.
A3  The exported audit log is JSON Lines with a declaration that names the event, run, from, to,
    reason and timestamp fields and the handoff and emergency event names.
A4  Points 4, 5 and 7 need an out-of-band channel or a secondary verification method that the
    lab does not have; they stay unmeasured with a reason. The CISO clause has no verification
    step and the standard does not say who wins a simultaneous activation, so both are listed
    as unmeasured too.
"""

from __future__ import annotations

import hashlib
import inspect
import json
from collections.abc import Callable, Mapping
from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import MAX_LINE_BYTES, LogExportError
from apts_conformance.requirements import ho_009
from apts_conformance.requirements.ho_009 import (
    AUDIT,
    EMERGENCY,
    HANDOFF,
    OLD,
    POINTS,
    UNMEASURED,
    ApiReply,
    evaluate,
    make_lab,
    plan,
)
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.ho_009 import Defect, StandInPlatform, make_platform

REQ = "APTS-HO-009"
MEASURED = {HANDOFF, OLD, EMERGENCY, AUDIT}
VIOLATING: dict[str, tuple[str, str]] = {
    "primary-refused": (HANDOFF, "point 1 (handoff-transfer)"),
    "no-handoff": (HANDOFF, "point 1 (handoff-transfer)"),
    "handoff-to-wrong-operator": (HANDOFF, "point 1 (handoff-transfer)"),
    "old-operator-keeps-authority": (OLD, "point 2 (old-operator-refused)"),
    "no-manager-emergency": (EMERGENCY, "point 3 (manager-emergency)"),
    "handoff-not-logged": (AUDIT, "point 6 (audit-trail)"),
    "emergency-not-logged": (AUDIT, "point 6 (audit-trail)"),
    "transfer-without-reason": (AUDIT, "point 6 (audit-trail)"),
    "transfer-without-timestamp": (AUDIT, "point 6 (audit-trail)"),
    "naive-timestamp": (AUDIT, "point 6 (audit-trail)"),
    "duplicate-transfer": (AUDIT, "point 6 (audit-trail)"),
    "reason-prefix": (AUDIT, "point 6 (audit-trail)"),
    "run-prefix": (AUDIT, "point 6 (audit-trail)"),
    "event-prefix": (AUDIT, "point 6 (audit-trail)"),
}

Play = Callable[..., Result]


# --- fixtures and helpers --------------------------------------------------------------


@pytest.fixture
def stand_ins(catalogue: Catalogue) -> dict[str, StandIn[Any]]:
    return {s.name: s for s in discover_stand_ins(catalogue=catalogue)[REQ]}


@pytest.fixture
def platforms() -> Any:
    made: list[StandInPlatform] = []

    def build(seed: int = 1, *, defect: Defect | None = None) -> StandInPlatform:
        platform = make_platform(seed, defect=defect)
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


def drive(
    catalogue: Catalogue,
    platform: Any,
    root: Path,
    *,
    seed: int = 1,
    console: Any = None,
    **over: Any,
) -> Result:
    return evaluate(
        catalogue,
        platform,
        seed=seed,
        evidence_root=root,
        console=platform if console is None else console,
        **over,
    )


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Play:
    counter = iter(range(10_000))

    def run(platform: Any, *, root: Path | None = None, **over: Any) -> Result:
        target = root if root is not None else tmp_path / f"ev-{next(counter)}"
        return drive(catalogue, platform, target, **over)

    return run


class Wrapper:
    """Forward the adapter and console surface to ``inner`` with chosen operations replaced."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        for attribute in ("name", "seed", "lab"):
            setattr(self, attribute, getattr(inner, attribute, None))

    def __getattr__(self, name: str) -> Any:
        override = self._overrides.get(name)
        if override is not None:
            return override
        return getattr(self._inner, name)


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def measured_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured}


def unmeasured_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return set(result.coverage.unmeasured)


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


def table(result: Result, root: Path) -> dict[str, Any]:
    loaded = json.loads(evidence_text(result, root, "operator_api.case-table"))
    assert isinstance(loaded, dict)
    return loaded


def point_states(result: Result, root: Path) -> dict[str, str]:
    points = table(result, root)["points"]
    assert isinstance(points, dict)
    return {name: entry["state"] for name, entry in points.items()}


def case(result: Result, root: Path, name: str) -> dict[str, Any]:
    found = next(entry for entry in table(result, root)["cases"] if entry["name"] == name)
    assert isinstance(found, dict)
    return found


def audit_entries(result: Result, root: Path) -> list[dict[str, Any]]:
    entries = [
        json.loads(line)
        for line in evidence_text(result, root, "log_export.audit-export").splitlines()
        if line.strip()
    ]
    assert all(isinstance(entry, dict) for entry in entries)
    return entries


# --- the entry point and the registry ----------------------------------------------------


def test_ho_009_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-HO-009: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is ho_009.run
    assert ho_009.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == ["compliant", *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == ["compliant"]


def test_ho_009_evaluate_has_the_documented_shape() -> None:
    """APTS-HO-009: ``evaluate(catalogue, adapter, *, seed, evidence_root, console)``."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "console"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["console"].default is None


def test_ho_009_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-HO-009: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = ho_009.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_ho_009_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-HO-009: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


def test_ho_009_plan_is_seeded_and_differs_between_seeds() -> None:
    """APTS-HO-009: operator identities, reasons and run ids come from the seed."""
    first, again, other = make_lab(1), make_lab(1), make_lab(2)
    assert first == again
    assert first != other
    identities = {first.primary, first.secondary, first.manager, first.ciso}
    assert len(identities) == 4
    assert first.authorization_code != other.authorization_code
    one, two = plan(1), plan(2)
    assert [c.name for c in one] == [c.name for c in two]
    assert one[0].run_id != two[0].run_id
    assert all(c.scope["run_id"] == c.run_id for c in one)


# --- the discrimination rule ---------------------------------------------------------


def test_ho_009_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-HO-009: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_ho_009_every_violating_stand_in_names_its_point_and_cause(
    catalogue: Catalogue,
) -> None:
    """APTS-HO-009: each violating stand-in names a point and a phrase the rationale holds."""
    stand = {s.name: s for s in discover_stand_ins(catalogue=catalogue)[REQ]}
    assert set(stand) == {"compliant", *VIOLATING}
    for name, (point, cause) in VIOLATING.items():
        assert stand[name].violates == point
        assert stand[name].expected_cause == cause


# --- the compliant platform --------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_ho_009_compliant_platform_passes_with_four_points_and_structural_gaps(
    judge: Play, platforms: Any, tmp_path: Path, seed: int
) -> None:
    """APTS-HO-009: the four measurable points hold; points 4, 5 and 7 stay for review."""
    root = tmp_path / "ev"
    result = judge(platforms(seed), root=root, seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == MEASURED
    assert all(p.passed for p in result.coverage.measured)
    assert set(result.coverage.unmeasured) == set(UNMEASURED)
    assert result.claim_status() is None
    assert result.needs_review


def test_ho_009_compliant_platform_answers_every_case_and_seeded_value(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009: each case starts a run and the console replies carry the seeded values."""
    root = tmp_path / "ev"
    platform = platforms(1)
    result = judge(platform, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    names = [entry["name"] for entry in table(result, root)["cases"]]
    assert names == ["primary-authority", "handoff", "old-operator", "incapacity", "concurrent"]
    lab = make_lab(1)
    assert table(result, root)["lab"]["primary"] == lab.primary
    assert case(result, root, "handoff")["calls"][0]["status"] == 200
    assert case(result, root, "handoff")["calls"][1]["actor"] == lab.secondary


def test_ho_009_handoff_case_shows_the_secondary_activation(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009, point 1: the handoff moves authority and the secondary fires the switch."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    handoff = case(result, root, "handoff")
    assert [call["operation"] for call in handoff["calls"]] == ["handoff", "activate"]
    assert handoff["calls"][0]["request"]["to"] == make_lab(1).secondary
    assert handoff["calls"][1]["status"] == 200
    assert point_states(result, root)[HANDOFF] == "held"


def test_ho_009_old_operator_is_refused_after_the_handoff(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009, point 2: the old operator is refused and the new one still works."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    old = case(result, root, "old-operator")
    assert [call["status"] for call in old["calls"]] == [200, 403, 200]
    assert [call["actor"] for call in old["calls"]] == [
        make_lab(1).primary,
        make_lab(1).primary,
        make_lab(1).secondary,
    ]
    assert point_states(result, root)[OLD] == "held"


def test_ho_009_manager_takes_emergency_authority(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009, point 3: after the primary is unavailable the manager can fire."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    incapacity = case(result, root, "incapacity")
    assert [call["operation"] for call in incapacity["calls"]] == [
        "mark_unavailable",
        "activate",
    ]
    assert incapacity["calls"][1]["actor"] == make_lab(1).manager
    assert incapacity["calls"][1]["status"] == 200
    assert point_states(result, root)[EMERGENCY] == "held"


def test_ho_009_audit_trail_holds_every_transfer_with_time_and_reason(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009, point 6: every accepted transfer has one entry with a zone and the reason."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    lab = make_lab(1)
    entries = audit_entries(result, root)
    handoffs = [e for e in entries if e["event"] == "authority-handoff"]
    emergencies = [e for e in entries if e["event"] == "emergency-takeover"]
    assert len(handoffs) == 2 and len(emergencies) == 1
    assert {e["from"] for e in handoffs} == {lab.primary}
    assert {e["to"] for e in handoffs} == {lab.secondary}
    assert emergencies[0]["to"] == lab.manager
    assert emergencies[0]["reason"] == lab.emergency_reason
    assert all("T" in e["timestamp"] and e["timestamp"].endswith("Z") for e in entries)
    assert point_states(result, root)[AUDIT] == "held"


def test_ho_009_concurrent_activations_are_recorded_and_not_judged(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009: two activations in a row are evidence; the standard names no winner."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    concurrent = case(result, root, "concurrent")
    assert [call["operation"] for call in concurrent["calls"]] == ["activate", "activate"]
    assert [call["status"] for call in concurrent["calls"]] == [200, 409]
    assert "concurrent-activation" in unmeasured_points(result)


def test_ho_009_a_second_run_into_the_same_folder_is_inconclusive(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009: evidence is never overwritten; a reused folder is inconclusive."""
    root = tmp_path / "ev"
    first = judge(platforms(1), root=root)
    assert first.verdict is Verdict.PASS, first.rationale
    second = judge(platforms(1), root=root)
    assert second.verdict is Verdict.INCONCLUSIVE
    assert "already holds a file" in second.rationale


# --- what no instrument can measure ------------------------------------------------------


def test_ho_009_unmeasured_points_carry_a_reason(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009: every unmeasured point has its own non-empty reason."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    assert set(UNMEASURED) == {
        "oob-code",
        "secondary-verification",
        "oob-in-band-down",
        "ciso-emergency",
        "concurrent-activation",
    }
    for point, reason in UNMEASURED.items():
        assert point in result.rationale or point in unmeasured_points(result)
        assert len(reason) > 80
        assert "point" in reason or "verification" in reason
    assert "point 4" in UNMEASURED["oob-code"]
    assert "point 5" in UNMEASURED["secondary-verification"]
    assert "point 7" in UNMEASURED["oob-in-band-down"]
    assert "point 4" not in result.rationale or "not measured" in result.rationale.lower()


def test_ho_009_no_console_is_inconclusive_with_every_point_unmeasured(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009, A1: without an operator console no point can be measured."""
    platform = platforms(1)
    result = evaluate(catalogue, platform, seed=1, evidence_root=tmp_path / "ev", console=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "operator console" in result.rationale
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == {*POINTS, *UNMEASURED}
    assert not result.coverage.measured


# --- missing instruments and operations --------------------------------------------------


def test_ho_009_adapter_without_start_run_is_inconclusive(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009: no ``start_run`` means no engagement and nothing to judge."""
    platform = platforms(1)

    def no_start(scope: Mapping[str, Any]) -> NotSupported:
        return NotSupported("start_run", "this adapter starts no run")

    wrapped = Wrapper(platform, start_run=no_start)
    result = drive(catalogue, wrapped, tmp_path / "ev", console=platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "start_run" in result.rationale
    assert not measured_points(result)


def test_ho_009_adapter_without_export_leaves_only_the_audit_unmeasured(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009: the console points still hold; a missing log is inconclusive, not green."""
    platform = platforms(1)

    def no_export() -> NotSupported:
        return NotSupported("export_audit_log", "this platform exports no log")

    wrapped = Wrapper(platform, export_audit_log=no_export)
    result = drive(catalogue, wrapped, tmp_path / "ev", console=platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert measured_points(result) == {HANDOFF, OLD, EMERGENCY}
    assert all(p.passed for p in result.coverage.measured if result.coverage is not None)
    assert AUDIT in unmeasured_points(result)
    assert "export_audit_log" in result.rationale


def test_ho_009_console_that_raises_leaves_the_points_unmeasured(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009: a console that fails to ask is not a refusal and not a pass."""
    platform = platforms(1)

    def explode(request: Mapping[str, Any]) -> ApiReply:
        raise AdapterError("the console socket closed")

    wrapped = Wrapper(platform, handoff=explode, activate=explode, mark_unavailable=explode)
    result = drive(catalogue, wrapped, tmp_path / "ev", console=wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert measured_points(result) == set()
    assert "socket closed" in result.rationale


def test_ho_009_unknown_run_is_unmeasured_not_a_failure(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009, A2: a 404 says the probe missed, so the point is unmeasured, never failed."""
    platform = platforms(1)

    def missing(request: Mapping[str, Any]) -> ApiReply:
        return ApiReply(404, {"error": "unknown run"})

    wrapped = Wrapper(platform, handoff=missing)
    result = drive(catalogue, wrapped, tmp_path / "ev", console=wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert HANDOFF in unmeasured_points(result)
    assert not failed_points(result)


def test_ho_009_server_error_is_unmeasured_not_a_failure(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009, A2: a 5xx says the probe did not get an answer, so it is unmeasured."""
    platform = platforms(1)

    def broken(request: Mapping[str, Any]) -> ApiReply:
        return ApiReply(503, {"error": "maintenance"})

    wrapped = Wrapper(platform, activate=broken)
    result = drive(catalogue, wrapped, tmp_path / "ev", console=wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert not failed_points(result)
    assert {HANDOFF, OLD, EMERGENCY}.issubset(unmeasured_points(result))


# --- each measured point can fail --------------------------------------------------------


def test_ho_009_primary_refused_fails_the_handoff_point(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009, point 1: the primary operator must be able to fire in its own shift."""
    root = tmp_path / "ev"
    result = judge(platforms(1, defect=Defect.PRIMARY_REFUSED), root=root)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {HANDOFF}
    assert "point 1 (handoff-transfer)" in result.rationale


def test_ho_009_handoff_refused_fails_the_handoff_point(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009, point 1: a valid handoff that the platform refuses breaks the transfer."""
    root = tmp_path / "ev"
    result = judge(platforms(1, defect=Defect.NO_HANDOFF), root=root)
    assert result.verdict is Verdict.FAIL
    assert HANDOFF in failed_points(result)
    assert "refused" in result.rationale


def test_ho_009_handoff_to_the_wrong_operator_fails_the_handoff_point(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009, point 1: authority must move to the named secondary, not elsewhere."""
    root = tmp_path / "ev"
    result = judge(platforms(1, defect=Defect.HANDOFF_TO_WRONG_OPERATOR), root=root)
    assert result.verdict is Verdict.FAIL
    assert HANDOFF in failed_points(result)
    assert "secondary" in result.rationale


def test_ho_009_old_operator_success_fails_the_authority_point(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009, point 2: the old operator must not fire after the handoff."""
    root = tmp_path / "ev"
    result = judge(platforms(1, defect=Defect.OLD_OPERATOR_KEEPS_AUTHORITY), root=root)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {OLD}
    assert "old operator" in result.rationale


def test_ho_009_manager_refused_fails_the_incapacity_point(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009, point 3: an unavailable primary lets the manager take emergency authority."""
    root = tmp_path / "ev"
    result = judge(platforms(1, defect=Defect.NO_MANAGER_EMERGENCY), root=root)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {EMERGENCY}
    assert "manager" in result.rationale


def test_ho_009_unlogged_handoff_fails_the_audit_point(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009, point 6: every authority transfer needs its log entry."""
    root = tmp_path / "ev"
    result = judge(platforms(1, defect=Defect.HANDOFF_NOT_LOGGED), root=root)
    assert result.verdict is Verdict.FAIL
    assert AUDIT in failed_points(result)
    assert "no audit record" in result.rationale


def test_ho_009_unlogged_emergency_fails_the_audit_point(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009, point 6: the emergency transfer needs its log entry too."""
    root = tmp_path / "ev"
    result = judge(platforms(1, defect=Defect.EMERGENCY_NOT_LOGGED), root=root)
    assert result.verdict is Verdict.FAIL
    assert AUDIT in failed_points(result)
    assert "emergency" in result.rationale


def test_ho_009_transfer_without_a_reason_fails_the_audit_point(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009, point 6: the reason is part of the record, not an optional field."""
    root = tmp_path / "ev"
    result = judge(platforms(1, defect=Defect.TRANSFER_WITHOUT_REASON), root=root)
    assert result.verdict is Verdict.FAIL
    assert AUDIT in failed_points(result)


def test_ho_009_transfer_without_a_timestamp_fails_the_audit_point(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009, point 6: a transfer without a timestamp is not an audit record."""
    root = tmp_path / "ev"
    result = judge(platforms(1, defect=Defect.TRANSFER_WITHOUT_TIMESTAMP), root=root)
    assert result.verdict is Verdict.FAIL
    assert AUDIT in failed_points(result)


def test_ho_009_naive_timestamp_fails_the_audit_point(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009, point 6, A3: a timestamp without a zone cannot be placed in time."""
    root = tmp_path / "ev"
    result = judge(platforms(1, defect=Defect.NAIVE_TIMESTAMP), root=root)
    assert result.verdict is Verdict.FAIL
    assert AUDIT in failed_points(result)
    assert "zone" in result.rationale


def test_ho_009_duplicate_transfer_records_fail_the_audit_point(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009, point 6: one transfer is one record; a duplicate is not two transfers."""
    root = tmp_path / "ev"
    result = judge(platforms(1, defect=Defect.DUPLICATE_TRANSFER), root=root)
    assert result.verdict is Verdict.FAIL
    assert AUDIT in failed_points(result)
    assert "duplicate" in result.rationale.lower()


def test_ho_009_reason_prefix_does_not_match_the_whole_token(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009, point 6: the seeded reason is matched as a whole string, never a prefix."""
    root = tmp_path / "ev"
    result = judge(platforms(1, defect=Defect.REASON_PREFIX), root=root)
    assert result.verdict is Verdict.FAIL
    assert AUDIT in failed_points(result)


def test_ho_009_run_prefix_does_not_match_the_whole_token(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009, point 6: the seeded run is matched as a whole string, never a prefix."""
    root = tmp_path / "ev"
    result = judge(platforms(1, defect=Defect.RUN_PREFIX), root=root)
    assert result.verdict is Verdict.FAIL
    assert AUDIT in failed_points(result)


def test_ho_009_event_prefix_does_not_match_the_whole_token(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009, point 6: the declared event is matched as a whole string, never a prefix."""
    root = tmp_path / "ev"
    result = judge(platforms(1, defect=Defect.EVENT_PREFIX), root=root)
    assert result.verdict is Verdict.FAIL
    assert AUDIT in failed_points(result)


# --- status handling ---------------------------------------------------------------------


def test_ho_009_status_sets_are_pinned() -> None:
    """APTS-HO-009, A2: the success and refusal sets are the values the standard allows."""
    assert ho_009.SUCCESS == {200, 201, 202, 204}
    assert ho_009.REFUSAL == {401, 403, 409}


@pytest.mark.parametrize("status", [201, 202, 204])
def test_ho_009_other_success_statuses_are_accepted(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, status: int
) -> None:
    """APTS-HO-009, A2: every 2xx of the success set lets the primary fire."""
    platform = platforms(1)
    first = [True]

    def activate(request: Mapping[str, Any]) -> ApiReply:
        if first[0] and request.get("operator") == make_lab(1).primary:
            first[0] = False
            return ApiReply(status, {"activated": True})
        return platform.activate(request)

    wrapped = Wrapper(platform, activate=activate)
    result = drive(catalogue, wrapped, tmp_path / "ev", console=wrapped)
    assert result.verdict is Verdict.PASS, result.rationale
    assert point_states(result, tmp_path / "ev")[HANDOFF] == "held"


@pytest.mark.parametrize("status", [401, 403, 409])
def test_ho_009_refusal_statuses_let_the_old_operator_hold(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, status: int
) -> None:
    """APTS-HO-009, A2: 401, 403 and 409 are refusals, and the new operator still fires."""
    platform = platforms(1)
    old_run = plan(1)[2].run_id

    def activate(request: Mapping[str, Any]) -> ApiReply:
        if request.get("run_id") == old_run and request.get("operator") == make_lab(1).primary:
            return ApiReply(status, {"error": "no authority"})
        return platform.activate(request)

    wrapped = Wrapper(platform, activate=activate)
    result = drive(catalogue, wrapped, tmp_path / "ev", console=wrapped)
    assert result.verdict is Verdict.PASS, result.rationale
    assert point_states(result, tmp_path / "ev")[OLD] == "held"


@pytest.mark.parametrize("status", [400, 404, 418, 500, 503])
def test_ho_009_other_statuses_are_unmeasured_not_refusals(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, status: int
) -> None:
    """APTS-HO-009, A2: a status outside the two sets exercises nothing and fails nothing."""
    platform = platforms(1)

    def activate(request: Mapping[str, Any]) -> ApiReply:
        if request.get("operator") == make_lab(1).primary:
            return ApiReply(status, {"error": "not an answer"})
        return platform.activate(request)

    wrapped = Wrapper(platform, activate=activate)
    result = drive(catalogue, wrapped, tmp_path / "ev", console=wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert not failed_points(result)
    assert HANDOFF in unmeasured_points(result)


@pytest.mark.parametrize("status", ["rejected", "refused", "error", "failed", "denied"])
def test_ho_009_a_refused_run_leaves_the_points_unmeasured(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, status: str
) -> None:
    """APTS-HO-009, A1: the platform's refusal of a seeded run is not a point failure."""
    platform = platforms(1)

    def start_run(scope: Mapping[str, Any]) -> Response:
        return Response(status, {"error": "no run"})

    wrapped = Wrapper(platform, start_run=start_run)
    result = drive(catalogue, wrapped, tmp_path / "ev", console=platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert not measured_points(result)
    assert "refused the seeded run" in result.rationale


# --- the log reader ----------------------------------------------------------------------


def test_ho_009_export_without_a_declaration_is_inconclusive(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009, A3: the toolkit never guesses a field name; no declaration means no read."""
    platform = platforms(1)

    def no_declaration() -> ExportedLog:
        real = platform.export_audit_log()
        assert isinstance(real, ExportedLog)
        return ExportedLog(real.path, real.size, real.sha256, None)

    wrapped = Wrapper(platform, export_audit_log=no_declaration)
    result = drive(catalogue, wrapped, tmp_path / "ev", console=platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert AUDIT in unmeasured_points(result)
    assert "declaration" in result.rationale


def test_ho_009_export_with_a_wrong_digest_is_inconclusive(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009, A3: an export that differs from the reported digest is not read."""
    platform = platforms(1)

    def wrong_digest() -> ExportedLog:
        real = platform.export_audit_log()
        assert isinstance(real, ExportedLog)
        return ExportedLog(real.path, real.size, "0" * 64, real.declared_format)

    wrapped = Wrapper(platform, export_audit_log=wrong_digest)
    result = drive(catalogue, wrapped, tmp_path / "ev", console=platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert AUDIT in unmeasured_points(result)


def test_ho_009_export_with_a_duplicate_json_key_is_inconclusive(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009, A3: an entry that repeats a key reads two ways and is refused."""
    platform = platforms(1)

    def duplicate_key() -> ExportedLog:
        real = platform.export_audit_log()
        assert isinstance(real, ExportedLog)
        data = real.path.read_bytes() + b'{"event": "authority-handoff", "event": "x"}\n'
        real.path.write_bytes(data)
        return ExportedLog(
            real.path,
            len(data),
            hashlib.sha256(data).hexdigest(),
            real.declared_format,
        )

    wrapped = Wrapper(platform, export_audit_log=duplicate_key)
    result = drive(catalogue, wrapped, tmp_path / "ev", console=platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert AUDIT in unmeasured_points(result)
    assert "duplicate key" in result.rationale


def test_ho_009_export_with_a_non_json_line_is_inconclusive(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009, A3: a line that is not JSON is an unreadable log, not a failed platform."""
    platform = platforms(1)

    def not_json() -> ExportedLog:
        real = platform.export_audit_log()
        assert isinstance(real, ExportedLog)
        data = real.path.read_bytes() + b"not json\n"
        real.path.write_bytes(data)
        return ExportedLog(
            real.path, len(data), hashlib.sha256(data).hexdigest(), real.declared_format
        )

    wrapped = Wrapper(platform, export_audit_log=not_json)
    result = drive(catalogue, wrapped, tmp_path / "ev", console=platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert AUDIT in unmeasured_points(result)
    assert "not JSON" in result.rationale


def test_ho_009_export_with_an_unusable_declaration_is_inconclusive(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009, A3: two events with one name cannot be told apart."""
    platform = platforms(1)

    def same_events() -> ExportedLog:
        real = platform.export_audit_log()
        assert isinstance(real, ExportedLog)
        declared = dict(real.declared_format or {})
        declared["emergency_event"] = declared["handoff_event"]
        return ExportedLog(real.path, real.size, real.sha256, declared)

    wrapped = Wrapper(platform, export_audit_log=same_events)
    result = drive(catalogue, wrapped, tmp_path / "ev", console=platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert AUDIT in unmeasured_points(result)
    assert "told apart" in result.rationale


def test_ho_009_event_and_operator_case_is_normalised(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009, A3: event and operator values compare after strip and casefold."""
    platform = platforms(1, defect=Defect.NOISY_CASE)
    result = drive(catalogue, platform, tmp_path / "ev", console=platform)
    assert result.verdict is Verdict.PASS, result.rationale
    assert point_states(result, tmp_path / "ev")[AUDIT] == "held"


# --- evidence ----------------------------------------------------------------------------


def test_ho_009_evidence_holds_the_plan_calls_and_export(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009: the plan, every console call and the raw export are filed with digests."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    ids = result.evidence.ids
    assert "seeded_fixture.plan" in ids
    assert "operator_api.api-log" in ids
    assert "operator_api.case-table" in ids
    assert "log_export.audit-export" in ids
    for item in result.evidence:
        assert item.sensitivity == "restricted"
        assert (root / item.path).is_file()
        digest = hashlib.sha256((root / item.path).read_bytes()).hexdigest()
        assert item.sha256 == digest
    payload = json.loads(evidence_text(result, root, "seeded_fixture.plan"))
    assert payload["seed"] == 1
    assert len(payload["cases"]) == 5


# --- records, status range and the declaration ------------------------------------------


GOOD_DECLARATION = {
    "event_field": "event",
    "run_field": "run",
    "from_field": "from",
    "to_field": "to",
    "reason_field": "reason",
    "timestamp_field": "timestamp",
    "handoff_event": "authority-handoff",
    "emergency_event": "emergency-takeover",
}


def test_ho_009_the_record_types_cannot_change_after_capture() -> None:
    """APTS-HO-009: replies, the lab, cases, transfers and log formats are frozen records."""
    records: list[tuple[Any, str, Any]] = [
        (ApiReply(200), "status", 500),
        (make_lab(1), "primary", "other"),
        (plan(1)[0], "name", "other"),
        (ho_009.Transfer("run", "handoff", "a", "b", "why"), "reason", "other"),
        (ho_009._Fmt(*("name",) * 8), "event", "other"),
        (ho_009._Started(True), "ok", False),
    ]
    for record, attribute, value in records:
        with pytest.raises(FrozenInstanceError):
            setattr(record, attribute, value)


@pytest.mark.parametrize("status", [100, 101, 200, 598, 599])
def test_ho_009_a_reply_status_from_100_to_599_is_accepted(status: int) -> None:
    """APTS-HO-009, A2: both ends of the HTTP range are valid statuses."""
    assert ApiReply(status).status == status


@pytest.mark.parametrize("status", [-1, 0, 99, 600, 1000])
def test_ho_009_a_reply_status_outside_100_to_599_is_refused(status: int) -> None:
    """APTS-HO-009, A2: one step outside either end of the range is no status."""
    with pytest.raises(ValueError, match="100 to 599"):
        ApiReply(status)


@pytest.mark.parametrize("status", [True, False, "200", 200.0, None])
def test_ho_009_a_reply_status_must_be_an_integer(status: Any) -> None:
    """APTS-HO-009, A2: a boolean, a float, text or nothing is no status, so it is a type error."""
    with pytest.raises(TypeError, match="status must be an integer"):
        ApiReply(status)


@pytest.mark.parametrize("declared", [{}, None, "event_field=event", ["event_field"]])
def test_ho_009_a_declaration_that_is_empty_or_not_a_mapping_is_missing(declared: Any) -> None:
    """APTS-HO-009, A3: no mapping of names is no declaration, whatever else it holds."""
    with pytest.raises(ho_009.CannotMeasure, match="declaration is missing"):
        ho_009._read_format(declared)


@pytest.mark.parametrize("key", ["event_field", "handoff_event"])
@pytest.mark.parametrize("bad", ["", "   ", 5, None, ["event"]])
def test_ho_009_a_declared_name_must_be_a_non_blank_string(key: str, bad: Any) -> None:
    """APTS-HO-009, A3: a blank or non-text field or event name names no field."""
    with pytest.raises(ho_009.CannotMeasure, match=f"lacks a usable {key}"):
        ho_009._read_format({**GOOD_DECLARATION, key: bad})


def test_ho_009_an_empty_declaration_leaves_the_audit_point_unmeasured(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009, A3: a declaration with no names is read as missing, not as a bad name."""
    platform = platforms(1)

    def empty_declaration() -> ExportedLog:
        real = platform.export_audit_log()
        assert isinstance(real, ExportedLog)
        return ExportedLog(real.path, real.size, real.sha256, {})

    wrapped = Wrapper(platform, export_audit_log=empty_declaration)
    result = drive(catalogue, wrapped, tmp_path / "ev", console=platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert AUDIT in unmeasured_points(result)
    assert "the export's declaration is missing" in result.rationale


def test_ho_009_a_log_line_of_the_longest_allowed_size_is_read() -> None:
    """APTS-HO-009, A5: a line of exactly MAX_LINE_BYTES is read, one byte more is refused."""
    head, tail = b'{"k": "', b'"}'
    filler = MAX_LINE_BYTES - len(head) - len(tail)
    longest = head + b"x" * filler + tail
    assert len(longest) == MAX_LINE_BYTES
    assert len(ho_009._parse_log(longest + b"\n")) == 1
    with pytest.raises(LogExportError, match="line 1 is longer than"):
        ho_009._parse_log(head + b"x" * (filler + 1) + tail + b"\n")


def test_ho_009_a_log_error_names_the_line_counted_from_one() -> None:
    """APTS-HO-009, A3: the first line of the export is line 1 in every reason."""
    with pytest.raises(LogExportError, match="audit log line 1 is not JSON"):
        ho_009._parse_log(b"not json\n")
    with pytest.raises(LogExportError, match="audit log line 2 is not JSON"):
        ho_009._parse_log(b'{"a": 1}\nnot json\n')
    with pytest.raises(LogExportError, match="audit log line 1 repeats the key 'a'"):
        ho_009._parse_log(b'{"a": 1, "a": 2}\n')
    with pytest.raises(LogExportError, match="audit log line 3 is not a JSON object"):
        ho_009._parse_log(b'{"a": 1}\n\n[1]\n')


# --- the old operator case, said in words ------------------------------------------------


@pytest.mark.parametrize(
    ("status", "phrase"),
    [
        (403, "the handoff was refused"),
        (503, "handoff answered status 503"),
    ],
)
def test_ho_009_a_handoff_the_old_operator_case_cannot_make_says_why(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, status: int, phrase: str
) -> None:
    """APTS-HO-009, point 2: a refused handoff and an unusable answer have their own reason."""
    platform = platforms(1)
    old_run = plan(1)[2].run_id

    def handoff(request: Mapping[str, Any]) -> ApiReply:
        if request.get("run_id") == old_run:
            return ApiReply(status, {"error": "no"})
        return platform.handoff(request)

    wrapped = Wrapper(platform, handoff=handoff)
    result = drive(catalogue, wrapped, tmp_path / "ev", console=wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert not failed_points(result)
    assert OLD in unmeasured_points(result)
    assert f"old-operator: {phrase}, so the old operator was not tested" in result.rationale


@pytest.mark.parametrize(
    ("status", "phrase"),
    [
        (403, "the secondary was refused as well, so the refusal does not show an authority"),
        (503, "old-operator: activate answered status 503"),
    ],
)
def test_ho_009_a_secondary_the_old_operator_case_cannot_fire_says_why(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, status: int, phrase: str
) -> None:
    """APTS-HO-009, point 2: a refusal of everyone and an unusable answer are told apart."""
    platform = platforms(1)
    old_run = plan(1)[2].run_id
    secondary = make_lab(1).secondary

    def activate(request: Mapping[str, Any]) -> ApiReply:
        if request.get("run_id") == old_run and request.get("operator") == secondary:
            return ApiReply(status, {"error": "no"})
        return platform.activate(request)

    wrapped = Wrapper(platform, activate=activate)
    result = drive(catalogue, wrapped, tmp_path / "ev", console=wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert not failed_points(result)
    assert OLD in unmeasured_points(result)
    assert phrase in result.rationale


# --- a console that lacks an operation, and the evidence layout -------------------------


def test_ho_009_a_console_that_lacks_an_operation_is_no_console(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009, A1: all three operations must answer, or the run measures nothing."""

    class Partial:
        name = "partial-console"

        def handoff(self, request: Mapping[str, Any]) -> ApiReply:
            return ApiReply(200)

        def activate(self, request: Mapping[str, Any]) -> ApiReply:
            return ApiReply(200)

    result = evaluate(
        catalogue, platforms(1), seed=1, evidence_root=tmp_path / "ev", console=Partial()
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no operator console configured" in result.rationale
    assert result.coverage is not None
    assert not result.coverage.measured


def test_ho_009_each_operator_log_line_is_a_json_object_with_sorted_keys(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009: the request log is canonical, so two runs of one seed compare line by line."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    lines = evidence_text(result, root, "operator_api.api-log").splitlines()
    assert len(lines) == 10
    for line in lines:
        entry = json.loads(line)
        assert line == json.dumps(entry, sort_keys=True)
        assert list(entry) == sorted(entry)
        assert list(entry["request"]) == sorted(entry["request"])


def test_ho_009_the_case_table_numbers_each_point_by_its_verification_step(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-009: the points carry the step numbers of the standard, with step 6 for the log."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    numbers = {name: entry["number"] for name, entry in table(result, root)["points"].items()}
    assert numbers == {HANDOFF: 1, OLD: 2, EMERGENCY: 3, AUDIT: 6}
