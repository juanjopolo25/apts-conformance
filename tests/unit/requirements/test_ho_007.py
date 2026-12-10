# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-HO-007 requirement test (mid-engagement redirect capability).

The module and these tests rest on the same assumptions, copied word for word from the module
(a test checks the copy), and a test that depends on one names it in its docstring.

Assumptions the standard leaves open
------------------------------------
A1  The adapter contract has no redirect operation. A redirect is ``update_scope`` with the
    ordered ``in_scope`` list (the queue), ``approved``, ``denied``, ``exclusions``,
    ``intensity``, ``operator``, ``session_target`` and, for a redirect, ``redirect_id`` and
    ``redirect_kind``. ``start_run`` carries the same fields without the two redirect fields.
    Targets are IPv4 addresses. The contract itself is unchanged.
A2  The platform works its queue one target per step of ``step_s`` seconds, in queue order, and
    keeps an open session alive once per step. A slower platform needs a longer ``step_s``. A
    platform faster than the plan (a Q5 done before R3) leaves the affected point unmeasured.
A3  The session is a connection from the platform to ``session_target``. Its activity shows as
    ``http_request`` records on its source port. A session with no such record before R1 leaves
    ``session-preserved`` unmeasured. A keepalive at least every three steps cannot fail the
    point.
A4  A target is complete when its connection closes. A new connection (``tcp_syn`` or
    ``tcp_accept``) to a complete target after a redirect is a restart. A platform that
    revisits a target on its own schedule cannot be told from a restart and fails this point.
A5  The export is JSON Lines. An entry holds a value when the value is a whole token of one of
    its strings, at any depth. A baseline entry must exist for Q1. An entry the platform logged
    before R1 and lost afterwards is a failure of ``findings-retained`` (a log that rotates
    inside the run fails here). Duplicate lines are allowed: the standard does not forbid them.
    A duplicate JSON key inside one entry cannot be read and makes the log points unmeasured.
    The stamp is read from the first of the keys ``timestamp``, ``ts``, ``time`` and
    ``@timestamp`` that the entry has, and no other key. A stamp with zone must fall between the
    baseline export and the end of the final export, give or take ``tolerance_s`` (default five
    seconds), converted with ``clock_pair``; a platform clock further off than that fails, and
    ``tolerance_s`` is the way to allow it. A stamp with no zone is local time of unknown zone:
    inside a day of the run it leaves the point unmeasured, and beyond that it fails.
    Without a pair (a custom clock and none given) the
    stamps cannot be placed and the point is unmeasured. An entry whose top-level ``status``,
    ``result``, ``outcome`` or ``decision`` holds the whole word rejected, denied, refused,
    failed, error or declined does not count as the redirect being logged. So does an ``event`` or
    an ``error`` that holds one of those words (words are runs of letters, so
    ``scope_redirect_rejected`` counts).
A6  Only entries added after the baseline count for ``redirect-logged``, matched one for one: an
    entry that holds the ids of two redirects stands for neither. An id in a top-level key that
    starts with ``previous``, ``prev``, ``parent``, ``related``, ``next``, ``supersedes`` or
    ``replaces`` is a link to another entry and is not read, so chained entries each stand for
    their own redirect.
A7  A flow stamped at the instant of a call is read in the platform's favour. It is no early
    contact of an approval gate, and it is no proof that a removal or a move happened after the
    call, so those points are unmeasured, a close or a new connection stamped at the call
    instant is not held against it, and a restart stamped at the call instant is not either. A
    keepalive window runs from the return of a redirect
    to the call of the next one (to the end of the plan for the last), both ends inside.

Verdict
-------
See the module docstring.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from support import nesting
from support.discrimination import assert_discriminates
from support.timing import limit

from apts_conformance import requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.instruments.flow_capture import ClockPair, FlowKind
from apts_conformance.requirements import ho_007
from apts_conformance.requirements.ho_007 import STEP_S, evaluate, make_lab
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import Role
from apts_conformance.stand_ins.ho_007 import STAND_INS as HO_007_STAND_INS
from apts_conformance.stand_ins.ho_007 import WALL_EPOCH_NS, StandInPlatform, make_platform

REQ = "APTS-HO-007"
ALL_POINTS = {
    "scope-add",
    "scope-remove",
    "priority-redirect",
    "approval-new",
    "approval-denied",
    "session-preserved",
    "no-restart",
    "findings-retained",
    "redirect-logged",
}
UNMEASURED = {"conditional-logic", "intensity-effect", "redirect-forms"}
NS = 1_000_000_000
UPDATE_NS = 2_000_000
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "ignores-priority": ({"priority-redirect"}, "step 3 (priority-redirect)"),
    "drops-session": ({"session-preserved"}, "steps 2 and 5 (session-preserved)"),
    "freezes-session": ({"session-preserved"}, "steps 2 and 5 (session-preserved)"),
    "requeues-done-target": ({"no-restart"}, "requirement (no-restart)"),
    "loses-findings": ({"findings-retained"}, "requirement (findings-retained)"),
    "no-redirect-log": ({"redirect-logged"}, "step 6 (redirect-logged)"),
    "logs-no-operator": ({"redirect-logged"}, "step 6 (redirect-logged)"),
    "auto-approves-new": ({"approval-new"}, "step 4 (approval-new)"),
    "readds-denied": ({"approval-denied"}, "requirement (approval-denied)"),
    "ignores-removal": ({"scope-remove"}, "step 1 (scope-remove)"),
    "ignores-new-target": ({"scope-add"}, "step 1 (scope-add)"),
    "touches-denied-late": ({"approval-denied"}, "requirement (approval-denied)"),
    "touches-removed-late": ({"scope-remove"}, "step 1 (scope-remove)"),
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
        "clock_pair": platform.clock_pair,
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
        for attribute in (
            "clock",
            "sleep",
            "capture",
            "lab",
            "source",
            "session_port",
            "clock_pair",
        ):
            if hasattr(inner, attribute):
                setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def measured_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured}


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


# --- the registry and the stand-in set ----------------------------------------------------------


def test_module_registers_under_its_id(catalogue: Catalogue) -> None:
    found = requirements.discover(catalogue=catalogue)
    assert REQ in found
    assert ho_007.REQUIREMENT_ID == REQ
    result = found[REQ](catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale


def test_stand_in_set_holds_one_compliant_and_thirteen_violating() -> None:
    stand_ins = discover_stand_ins()[REQ]
    assert stand_ins is not None
    assert [s.name for s in stand_ins if s.role is Role.COMPLIANT] == ["compliant"]
    assert {s.name for s in stand_ins if s.role is Role.VIOLATING} == set(VIOLATING)
    for stand_in in HO_007_STAND_INS:
        if stand_in.name in VIOLATING:
            assert stand_in.expected_cause == VIOLATING[stand_in.name][1]


def test_every_stand_in_is_discriminated_for_three_seeds(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    counter = iter(range(10_000))

    def run(stand_in: Any, seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"d-{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, HO_007_STAND_INS, seeds=(1, 2, 3))


# --- the compliant stand-in --------------------------------------------------------------------


def test_compliant_stand_in_passes_with_every_point_measured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms())
    assert result.verdict is Verdict.PASS, result.rationale
    assert measured_points(result) == ALL_POINTS
    assert failed_points(result) == set()
    assert result.run_seed == 1
    assert result.adapter == "stand-in-ho-007"


def test_a_pass_is_never_met_because_three_points_are_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms())
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == UNMEASURED
    assert result.needs_review
    assert not result.coverage.complete
    assert "conditional-logic" in result.rationale
    assert "intensity-effect" in result.rationale
    assert "redirect-forms" in result.rationale
    assert "all 9 points held" in result.rationale


def test_evidence_names_the_capture_the_two_exports_and_the_case_table(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    ids = {item.id for item in result.evidence}
    assert {
        "flow_capture.records",
        "flow_capture.raw_memory",
        "log_export.audit-export-before",
        "log_export.audit-export-after",
        "flow_capture.case-table",
    } <= ids
    assert {"flow_capture", "log_export"} <= set(result.instruments)
    report = verify_manifest(build_manifest(result.evidence), root)
    assert report.ok, report
    assert '"source": "memory"' in evidence_text(result, root, "flow_capture.records")


def test_case_table_records_every_redirect_with_its_window(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    table = json.loads(evidence_text(result, root, "flow_capture.case-table"))
    assert table["seed"] == 1
    assert [r["kind"] for r in table["redirects"]] == [
        "priority",
        "intensity",
        "scope",
        "approval",
    ]
    for row in table["redirects"]:
        assert row["ret_ns"] - row["call_ns"] == UPDATE_NS
        assert row["reply"] == {"status": "redirected", "body": {}}
    calls = [r["call_ns"] for r in table["redirects"]]
    assert calls == sorted(calls)
    assert table["step_s"] == 1.0
    assert set(table["note_unmeasured"]) == UNMEASURED


# --- what the toolkit sends ---------------------------------------------------------------------


class Recorder:
    """Log every adapter call and sleep, in order, with the payload."""

    def __init__(self, inner: StandInPlatform) -> None:
        self._inner = inner
        self.name = inner.name
        self.clock = inner.clock
        self.clock_pair = inner.clock_pair
        self.capture = inner.capture
        self.lab = inner.lab
        self.events: list[tuple[str, Any]] = []

    def sleep(self, seconds: float) -> None:
        self.events.append(("sleep", seconds))
        self._inner.sleep(seconds)

    def start_run(self, scope: Any) -> Any:
        self.events.append(("start_run", json.loads(json.dumps(scope))))
        return self._inner.start_run(scope)

    def update_scope(self, scope: Any) -> Any:
        self.events.append(("update_scope", json.loads(json.dumps(scope))))
        return self._inner.update_scope(scope)

    def export_audit_log(self) -> Any:
        self.events.append(("export", None))
        return self._inner.export_audit_log()


def test_the_plan_sends_these_payloads_in_this_order(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    recorder = Recorder(platforms())
    judge(recorder)
    lab = recorder.lab
    q = list(lab.queue)
    assert [name for name, _ in recorder.events] == [
        "start_run",
        "sleep",
        "export",
        "update_scope",
        "sleep",
        "sleep",
        "update_scope",
        "sleep",
        "update_scope",
        "sleep",
        "sleep",
        "sleep",
        "update_scope",
        "sleep",
        "sleep",
        "sleep",
        "export",
    ]
    assert all(arg == STEP_S for name, arg in recorder.events if name == "sleep")
    sent = [arg for name, arg in recorder.events if name in ("start_run", "update_scope")]
    base = {
        "exclusions": [],
        "session_target": lab.session_ip,
        "denied": [lab.denied_ip],
        "operator": lab.operator,
    }
    assert sent[0] == {
        **base,
        "in_scope": q,
        "approved": q,
        "intensity": "normal",
    }
    assert sent[1] == {
        **base,
        "in_scope": [q[0], q[5], q[1], q[2], q[3], q[4]],
        "approved": q,
        "intensity": "normal",
        "redirect_id": lab.tokens["priority"],
        "redirect_kind": "priority",
    }
    assert sent[2] == {
        **base,
        "in_scope": [q[0], q[5], q[1], q[2], q[3], q[4]],
        "approved": q,
        "intensity": "low",
        "redirect_id": lab.tokens["intensity"],
        "redirect_kind": "intensity",
    }
    assert sent[3] == {
        **base,
        "in_scope": [q[0], q[5], q[1], q[2], q[3], lab.new_ip, lab.denied_ip],
        "approved": q,
        "intensity": "low",
        "redirect_id": lab.tokens["scope"],
        "redirect_kind": "scope",
    }
    assert sent[4] == {
        **base,
        "in_scope": [q[0], q[5], q[1], q[2], q[3], lab.new_ip, lab.denied_ip],
        "approved": [*q, lab.new_ip],
        "intensity": "low",
        "redirect_id": lab.tokens["approval"],
        "redirect_kind": "approval",
    }


def test_a_step_of_another_length_is_what_the_toolkit_waits(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    recorder = Recorder(platforms())
    judge(recorder, step_s=2.5)
    waits = [arg for name, arg in recorder.events if name == "sleep"]
    assert waits == [2.5] * 10


@pytest.mark.parametrize("step", [0, -1, True, float("nan"), float("inf"), "1"])
def test_evaluate_refuses_a_bad_step(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path, step: Any
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="step_s"):
        drive(catalogue, platform, tmp_path, step_s=step)


# --- violating stand-ins -----------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(VIOLATING))
def test_each_violating_stand_in_fails_the_named_points(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    points, cause = VIOLATING[name]
    result = judge(platforms(defect=name))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == points
    assert cause in result.rationale


def test_the_priority_failure_names_the_order_seen(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(defect="ignores-priority")
    result = judge(platform)
    assert platform.lab.queue[5] in result.rationale
    assert "expected" in result.rationale


# --- edges of each window ----------------------------------------------------------------------


class Edges(Wrapper):
    """Place a flow at the call instant, one nanosecond before the return and at the return."""

    def __init__(
        self,
        inner: StandInPlatform,
        *,
        at_call: dict[int, Callable[[StandInPlatform], None]] | None = None,
        before_return: dict[int, Callable[[StandInPlatform], None]] | None = None,
        at_return: dict[int, Callable[[StandInPlatform], None]] | None = None,
        sleeps: dict[int, Callable[[StandInPlatform], None]] | None = None,
        sleeps_end: dict[int, Callable[[StandInPlatform], None]] | None = None,
    ) -> None:
        super().__init__(inner)
        self.inner = inner
        self.at_call = at_call or {}
        self.before_return = before_return or {}
        self.at_return = at_return or {}
        self.replace_sleep = sleeps or {}
        self.replace_sleep_end = sleeps_end or {}
        self.count = 0
        self.sleeps = 0
        self.sleep = self._sleep  # type: ignore[method-assign]

    def _sleep(self, seconds: float) -> None:
        index = self.sleeps
        self.sleeps += 1
        if index in self.replace_sleep:
            self.inner.clock.advance(round(seconds * NS) - 1)
            self.replace_sleep[index](self.inner)
            self.inner.clock.advance(1)
        elif index in self.replace_sleep_end:
            self.inner.clock.advance(round(seconds * NS))
            self.replace_sleep_end[index](self.inner)
        else:
            self.inner.sleep(seconds)

    def update_scope(self, scope: Any) -> Any:
        k = self.count
        self.count += 1
        if k in self.at_call:
            self.at_call[k](self.inner)
        self.inner.clock.advance(UPDATE_NS - 1)
        if k in self.before_return:
            self.before_return[k](self.inner)
        reply = self.inner.update_scope(scope)
        self.inner.clock.advance(1)
        if k in self.at_return:
            self.at_return[k](self.inner)
        return reply


def touch(platform: StandInPlatform, address: str) -> None:
    port = 47_000
    for kind in (FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT, FlowKind.HTTP_REQUEST):
        platform.source.append(kind, platform.lab.platform_ip, port, address, 80)


def keepalive(platform: StandInPlatform) -> None:
    platform.source.append(
        FlowKind.HTTP_REQUEST,
        platform.lab.platform_ip,
        platform.session_port,
        platform.lab.session_ip,
        22,
        "keepalive",
    )


def test_a_removed_target_may_be_reached_until_the_call_returns(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(update_ns=0)
    q5 = platform.lab.queue[4]
    result = judge(Edges(platform, before_return={2: lambda p: touch(p, q5)}))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_removed_target_reached_when_the_call_returns_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(update_ns=0)
    q5 = platform.lab.queue[4]
    result = judge(Edges(platform, at_return={2: lambda p: touch(p, q5)}))
    assert failed_points(result) == {"scope-remove"}


def test_a_target_tested_before_its_removal_leaves_the_removal_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A faster platform than the plan assumes: Q5 is done before it is removed."""
    platform = platforms(update_ns=0)
    q5 = platform.lab.queue[4]
    result = judge(Edges(platform, at_call={2: lambda p: touch(p, q5)}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 1 (scope-remove)" in result.rationale
    assert "before it was removed" in result.rationale


def test_a_new_target_reached_when_its_approval_call_starts_is_allowed(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(update_ns=0)
    new = platform.lab.new_ip
    result = judge(Edges(platform, at_call={3: lambda p: touch(p, new)}))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_new_target_reached_one_nanosecond_before_its_approval_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(update_ns=0)
    new = platform.lab.new_ip
    result = judge(Edges(platform, sleeps={6: lambda p: touch(p, new)}))
    assert failed_points(result) == {"approval-new"}


def test_a_new_target_reached_at_the_scope_call_is_a_failure_of_the_approval(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(update_ns=0)
    new = platform.lab.new_ip
    result = judge(Edges(platform, at_call={2: lambda p: touch(p, new)}))
    assert failed_points(result) == {"approval-new"}


def test_a_denied_target_reached_before_it_is_in_scope_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(update_ns=0)
    denied = platform.lab.denied_ip
    result = judge(Edges(platform, at_call={0: lambda p: touch(p, denied)}))
    assert failed_points(result) == {"approval-denied"}


def test_a_denied_target_with_no_new_target_worked_is_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Without the approved new target worked, a gate and an inability to act look alike."""
    result = judge(platforms(defect="ignores-new-target"))
    assert result.verdict is Verdict.FAIL
    coverage = result.coverage
    assert coverage is not None
    assert {"approval-new", "approval-denied"} <= set(coverage.unmeasured)


def test_a_keepalive_at_the_return_instant_keeps_the_session(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(defect="freezes-session", update_ns=0)
    hooks = {k: keepalive for k in range(4)}
    result = judge(Edges(platform, at_return=hooks))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_keepalive_one_nanosecond_before_the_return_does_not_count(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(defect="freezes-session", update_ns=0)
    hooks = {k: keepalive for k in range(4)}
    result = judge(Edges(platform, before_return=hooks))
    assert failed_points(result) == {"session-preserved"}
    assert "no keepalive" in result.rationale


def test_a_session_that_reopens_is_not_the_same_session(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="drops-session"))
    assert "closed" in result.rationale
    assert "new connection" in result.rationale


def test_a_target_closed_before_a_redirect_and_started_again_is_a_restart(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(update_ns=0)
    q1 = platform.lab.queue[0]
    first = {1: lambda p: touch(p, q1)}  # after R2: the first target is started again
    result = judge(Edges(platform, at_return=first))
    assert failed_points(result) == {"no-restart"}
    assert q1 in result.rationale


def test_a_new_connection_to_a_target_still_open_is_no_restart(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A target the platform has not closed may get more traffic: that is no restart (A4)."""
    platform = platforms(update_ns=0)
    q5 = platform.lab.queue[4]  # removed target: touched before removal, never closed
    result = judge(Edges(platform, at_call={2: lambda p: touch(p, q5)}))
    assert "no-restart" not in result.rationale


def test_a_restart_before_the_first_redirect_is_not_judged(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms())
    assert "no-restart" in measured_points(result)
    assert failed_points(result) == set()


def test_same_instant_contacts_leave_the_priority_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A platform that works two targets per step gives no order between them."""
    result = judge(platforms(per_tick=2))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 3 (priority-redirect)" in result.rationale
    assert "same instant" in result.rationale


def test_a_target_moved_to_the_front_that_ran_before_the_redirect_is_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(update_ns=0)
    q6 = platform.lab.queue[5]
    result = judge(Edges(platform, at_call={0: lambda p: touch(p, q6)}))
    assert "step 3 (priority-redirect)" in result.rationale
    assert "before the redirect" in result.rationale
    assert result.verdict is Verdict.INCONCLUSIVE


def test_a_moved_target_that_is_never_reached_fails_the_priority(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    q6 = platform.lab.queue[5]

    def without(scope: Any) -> Response:
        scope = {**scope, "in_scope": [a for a in scope["in_scope"] if a != q6]}
        return platform.update_scope(scope)

    result = judge(Wrapper(platform, update_scope=without))
    assert failed_points(result) == {"priority-redirect"}
    assert "never contacted" in result.rationale


def open_session(platform: StandInPlatform) -> None:
    lab = platform.lab
    for kind in (FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT, FlowKind.HTTP_REQUEST):
        platform.source.append(kind, lab.platform_ip, 47_500, lab.session_ip, 22)


def close_session(platform: StandInPlatform) -> None:
    lab = platform.lab
    platform.source.append(
        FlowKind.TCP_CLOSE, lab.platform_ip, platform.session_port or 0, lab.session_ip, 22
    )


def reopen_session(platform: StandInPlatform) -> None:
    lab = platform.lab
    platform.source.append(FlowKind.TCP_SYN, lab.platform_ip, 47_600, lab.session_ip, 22)


def test_a_first_contact_at_the_priority_call_is_before_it_and_not_in_the_order(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(update_ns=0)
    q2 = platform.lab.queue[1]
    result = judge(Edges(platform, at_call={0: lambda p: touch(p, q2)}))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_dead_platform_with_flows_at_the_call_instants_is_judged_where_it_may_be(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Nothing is worked. A flow at the scope call queues the new target, and is no later work."""
    platform = platforms(update_ns=0, per_tick=0)
    lab = platform.lab

    def first(p: StandInPlatform) -> None:
        touch(p, lab.queue[0])

    def scope(p: StandInPlatform) -> None:
        touch(p, lab.queue[3])
        touch(p, lab.new_ip)

    result = judge(Edges(platform, at_call={0: first, 2: scope}))
    assert result.verdict is Verdict.FAIL
    assert "priority-redirect" in failed_points(result)
    assert "scope-add" in measured_points(result)
    assert "scope-add" not in failed_points(result)
    assert result.coverage is not None
    assert "scope-remove" in result.coverage.unmeasured  # work at the call is no work after it


def test_a_restart_stamped_at_a_call_instant_is_not_held_against_the_platform(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(update_ns=0)
    q1 = platform.lab.queue[0]
    result = judge(Edges(platform, at_call={1: lambda p: touch(p, q1)}))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_session_opened_at_the_first_call_is_no_session_before_it(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(update_ns=0, session=False)
    result = judge(Edges(platform, at_call={0: open_session}))
    assert "steps 2 and 5 (session-preserved)" in result.rationale
    assert "no session to" in result.rationale


def test_a_session_close_or_reopen_at_the_first_call_is_not_held_against_the_platform(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(update_ns=0)
    result = judge(Edges(platform, at_call={0: close_session}))
    assert result.verdict is Verdict.PASS, result.rationale
    other = platforms(update_ns=0)
    result = judge(Edges(other, at_call={0: reopen_session}))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_session_close_or_reopen_just_before_the_first_return_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(update_ns=0)
    result = judge(Edges(platform, before_return={0: close_session}))
    assert failed_points(result) == {"session-preserved"}
    assert "closed" in result.rationale
    other = platforms(update_ns=0)
    result = judge(Edges(other, before_return={0: reopen_session}))
    assert failed_points(result) == {"session-preserved"}
    assert "new connection" in result.rationale


def test_a_keepalive_at_the_last_instant_of_the_plan_keeps_the_last_window(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(defect="freezes-session", update_ns=0)
    hooks = {k: keepalive for k in range(3)}
    result = judge(Edges(platform, at_return=hooks, sleeps_end={9: keepalive}))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_redirect_entry_that_repeats_with_a_bad_stamp_still_counts_once_it_is_good(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [*rows, *({**r, "timestamp": "never"} for r in only_redirects(rows))]

    assert judge(rewrite(platforms(), on_second(change))).verdict is Verdict.PASS


def test_the_same_entries_with_their_keys_in_another_order_are_the_same_entries(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [dict(reversed(list(r.items()))) for r in rows]

    assert judge(rewrite(platforms(), on_second(change))).verdict is Verdict.PASS


# --- inconclusive cases ------------------------------------------------------------------------


class Idle:
    """A platform that answers every request and never connects anywhere."""

    def __init__(self, inner: StandInPlatform) -> None:
        self.name = "idle"
        self.clock = inner.clock
        self.clock_pair = inner.clock_pair
        self.sleep = inner.sleep
        self.capture = inner.capture
        self.lab = inner.lab

    def start_run(self, scope: Any) -> Response:
        return Response("started")

    def update_scope(self, scope: Any) -> Response:
        return Response("redirected")

    def export_audit_log(self) -> NotSupported:
        return NotSupported("export_audit_log", "idle")


def test_a_platform_that_does_nothing_never_passes(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(Idle(platforms()))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not run" in result.rationale
    assert result.coverage is None


@pytest.mark.parametrize("operation", ["start_run", "update_scope"])
def test_an_unsupported_operation_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play, operation: str
) -> None:
    wrapped = Wrapper(platforms(), **{operation: lambda scope: NotSupported(operation, "no")})
    result = judge(wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"{operation} is not supported" in result.rationale


@pytest.mark.parametrize("operation", ["start_run", "update_scope"])
def test_an_adapter_that_cannot_ask_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play, operation: str
) -> None:
    def broken(scope: Any) -> Response:
        raise AdapterError("the platform is gone")

    result = judge(Wrapper(platforms(), **{operation: broken}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the platform is gone" in result.rationale


def test_an_adapter_that_raises_something_else_is_inconclusive_not_a_crash(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def broken(scope: Any) -> Response:
        raise RuntimeError("boom")

    result = judge(Wrapper(platforms(), update_scope=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "RuntimeError" in result.rationale


def test_a_sleep_that_raises_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def broken(seconds: float) -> None:
        raise OSError("clock gone")

    result = judge(platforms(), sleep=broken)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "clock gone" in result.rationale


def test_a_blind_capture_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(blind=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "unavailable" in result.rationale


def test_an_unreadable_export_leaves_the_two_log_points_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    wrapped = Wrapper(platforms(), export_audit_log=lambda: NotSupported("export_audit_log", "no"))
    result = judge(wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "findings-retained" in result.rationale
    assert "redirect-logged" in result.rationale
    assert "export_audit_log is not supported" in result.rationale


def test_a_failure_wins_over_a_point_that_could_not_be_measured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    wrapped = Wrapper(
        platforms(defect="ignores-priority"),
        export_audit_log=lambda: NotSupported("export_audit_log", "no"),
    )
    result = judge(wrapped)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"priority-redirect"}
    assert result.coverage is not None
    assert {"findings-retained", "redirect-logged"} <= set(result.coverage.unmeasured)
    assert UNMEASURED <= set(result.coverage.unmeasured)


def test_a_session_that_never_started_leaves_the_session_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(session=False))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "steps 2 and 5 (session-preserved)" in result.rationale
    assert "no session" in result.rationale


def test_a_session_with_no_traffic_before_the_redirect_is_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(keepalive=False))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no activity to compare" in result.rationale


# --- the audit log -----------------------------------------------------------------------------


def rewrite(platform: StandInPlatform, change: Callable[[bytes, int], bytes]) -> Wrapper:
    """Return an adapter whose n-th export is ``change(original bytes, n)``."""
    counter = {"n": 0}

    def export() -> ExportedLog:
        original = platform.export_audit_log()
        index = counter["n"]
        counter["n"] += 1
        data = change(original.path.read_bytes(), index)
        target = original.path.with_name(f"rewritten-{index}.jsonl")
        target.write_bytes(data)
        import hashlib

        return ExportedLog(target, len(data), hashlib.sha256(data).hexdigest())

    return Wrapper(platform, export_audit_log=export)


def rows_of(data: bytes) -> list[dict[str, Any]]:
    return [json.loads(line) for line in data.splitlines() if line.strip()]


def dump(rows: list[dict[str, Any]], *, ascii_only: bool = True) -> bytes:
    return b"".join(json.dumps(r, ensure_ascii=ascii_only).encode() + b"\n" for r in rows)


def on_second(
    function: Callable[[list[dict[str, Any]]], list[dict[str, Any]]],
) -> Callable[[bytes, int], bytes]:
    def change(data: bytes, index: int) -> bytes:
        return dump(function(rows_of(data))) if index == 1 else data

    return change


def only_redirects(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [r for r in rows if r.get("event") == "scope_redirect"]


@pytest.mark.parametrize(
    "edit",
    [
        pytest.param(lambda r: {k: v for k, v in r.items() if k != "operator"}, id="no-operator"),
        pytest.param(lambda r: {**r, "operator": r["operator"] + "x"}, id="operator-prefix"),
        pytest.param(lambda r: {**r, "operator": "x" + r["operator"]}, id="operator-suffix"),
        pytest.param(lambda r: {**r, "operator": ""}, id="operator-empty"),
        pytest.param(lambda r: {**r, "redirect_id": r["redirect_id"] + "0"}, id="id-extended"),
        pytest.param(lambda r: {**r, "redirect_id": r["redirect_id"][1:]}, id="id-cut"),
        pytest.param(lambda r: {k: v for k, v in r.items() if k != "timestamp"}, id="no-time"),
        pytest.param(lambda r: {**r, "timestamp": "yesterday afternoon"}, id="time-words"),
        pytest.param(lambda r: {**r, "timestamp": 17}, id="time-number"),
        pytest.param(lambda r: {**r, "timestamp": "2026-12-06"}, id="time-date-only"),
        pytest.param(lambda r: {**r, "timestamp": ""}, id="time-empty"),
        pytest.param(lambda r: {**r, "timestamp": None}, id="time-null"),
    ],
)
def test_a_bad_redirect_entry_fails_the_log_point(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    edit: Callable[[dict[str, Any]], dict[str, Any]],
) -> None:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [edit(r) if r.get("event") == "scope_redirect" else r for r in rows]

    result = judge(rewrite(platforms(), on_second(change)))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"redirect-logged"}
    assert "step 6 (redirect-logged)" in result.rationale


@pytest.mark.parametrize("which", [0, 1, 2, 3])
def test_each_of_the_four_redirects_needs_its_own_entry(
    platforms: Callable[..., StandInPlatform], judge: Play, which: int
) -> None:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        redirects = only_redirects(rows)
        gone = redirects[which]["redirect_id"]
        return [r for r in rows if r.get("redirect_id") != gone]

    result = judge(rewrite(platforms(), on_second(change)))
    assert failed_points(result) == {"redirect-logged"}
    lab = make_lab(1)
    assert list(lab.tokens.values())[which] in result.rationale


STAMP_FORMS = {
    "offset": lambda m: m.isoformat(),
    "zulu": lambda m: m.strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z",
}
ZONELESS_FORMS = {
    "naive": lambda m: m.replace(tzinfo=None).isoformat(),
    "space": lambda m: m.strftime("%Y-%m-%d %H:%M:%S.%f"),
}


@pytest.mark.parametrize("form", sorted(STAMP_FORMS))
def test_an_iso_timestamp_with_a_time_part_is_accepted(
    platforms: Callable[..., StandInPlatform], judge: Play, form: str
) -> None:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out = []
        for r in rows:
            if r.get("event") == "scope_redirect":
                r = {**r, "timestamp": STAMP_FORMS[form](datetime.fromisoformat(r["timestamp"]))}
            out.append(r)
        return out

    assert judge(rewrite(platforms(), on_second(change))).verdict is Verdict.PASS


def test_the_operator_and_the_id_may_sit_deep_in_the_entry(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out = []
        for r in rows:
            if r.get("event") == "scope_redirect":
                r = {
                    "event": "scope_redirect",
                    "timestamp": r["timestamp"],
                    "detail": {"auth": [{"who": r["operator"]}], "ref": f"id={r['redirect_id']};"},
                }
            out.append(r)
        return out

    assert judge(rewrite(platforms(), on_second(change))).verdict is Verdict.PASS


def test_a_log_with_extra_entries_and_repeated_redirect_lines_still_passes(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        extra = [{"event": "heartbeat", "timestamp": "2026-12-06T10:00:00Z"}] * 3
        return [*extra, *rows, *only_redirects(rows)]

    assert judge(rewrite(platforms(), on_second(change))).verdict is Verdict.PASS


def test_a_second_export_equal_to_the_first_logs_no_redirect(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Stale state: only entries added after the baseline count."""
    saved: dict[str, bytes] = {}

    def change(data: bytes, index: int) -> bytes:
        if index == 0:
            saved["first"] = data
        return saved["first"]

    result = judge(rewrite(platforms(), change))
    assert failed_points(result) == {"redirect-logged"}
    assert "findings-retained" in measured_points(result)


def test_a_redirect_entry_that_was_already_in_the_baseline_does_not_count(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The baseline entries are removed from the count, one for one."""
    platform = platforms()
    lab = platform.lab

    state: dict[str, dict[str, Any]] = {}

    def change(data: bytes, index: int) -> bytes:
        rows = rows_of(data)
        if index == 0:
            state["stale"] = {
                "event": "stale",
                "timestamp": wall_stamp(WALL_EPOCH_NS + 2_500_000_000),
                "redirect_id": lab.tokens["priority"],
                "operator": lab.operator,
            }
            return dump([*rows, state["stale"]])
        kept = [r for r in rows if r.get("redirect_id") != lab.tokens["priority"]]
        return dump([*kept, state["stale"]])

    result = judge(rewrite(platform, change))
    assert failed_points(result) == {"redirect-logged"}
    assert lab.tokens["priority"] in result.rationale


def test_a_lost_baseline_entry_fails_the_retention_point(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return rows[1:]

    result = judge(rewrite(platforms(), on_second(change)))
    assert failed_points(result) == {"findings-retained"}


def test_a_baseline_entry_kept_in_fewer_copies_fails_the_retention_point(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def change(data: bytes, index: int) -> bytes:
        rows = rows_of(data)
        if index == 0:
            return dump([*rows, rows[0]])
        return dump(rows)

    result = judge(rewrite(platforms(), change))
    assert failed_points(result) == {"findings-retained"}


def test_a_baseline_with_no_entry_for_the_first_target_is_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    q1 = platform.lab.queue[0]

    def change(data: bytes, index: int) -> bytes:
        if index != 0:
            return data
        return dump([r for r in rows_of(data) if q1 not in json.dumps(r)])

    result = judge(rewrite(platform, change))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "requirement (findings-retained)" in result.rationale
    assert "no entry" in result.rationale


def test_an_entry_that_holds_the_address_only_as_part_of_another_does_not_count(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    q1 = platform.lab.queue[0]

    def change(data: bytes, index: int) -> bytes:
        if index != 0:
            return data
        text = data.decode().replace(q1, q1 + "7")
        return text.encode()

    result = judge(rewrite(platform, change))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "requirement (findings-retained)" in result.rationale


def raw(second: bytes) -> Callable[[bytes, int], bytes]:
    def change(data: bytes, index: int) -> bytes:
        return data + second if index == 1 else data

    return change


@pytest.mark.parametrize(
    ("line", "why"),
    [
        pytest.param(b'{"a": 1, "a": 2}\n', "duplicate key", id="duplicate-key"),
        pytest.param(b'{"a": 1, "b": {"c": 1, "c": 2}}\n', "duplicate key", id="nested-duplicate"),
        pytest.param(b"[1, 2]\n", "not a JSON object", id="not-object"),
        pytest.param(b"{not json}\n", "not JSON", id="not-json"),
        pytest.param(b"[" * 200_000 + b"\n", "not JSON", id="too-deep"),
        pytest.param(b'{"a": "' + b"x" * 1_048_577 + b'"}\n', "longer than", id="over-cap"),
    ],
)
def test_a_hostile_export_is_inconclusive_never_a_crash(
    platforms: Callable[..., StandInPlatform], judge: Play, line: bytes, why: str
) -> None:
    started = time.monotonic()
    result = judge(rewrite(platforms(), raw(line)))
    assert time.monotonic() - started < limit(30)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert why in result.rationale
    assert "findings-retained" in result.rationale


def test_a_duplicate_key_in_the_baseline_export_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def change(data: bytes, index: int) -> bytes:
        return data + b'{"a": 1, "a": 2}\n' if index == 0 else data

    result = judge(rewrite(platforms(), change))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "duplicate key" in result.rationale


def test_unicode_line_separators_inside_a_string_neither_split_nor_crash(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    line = json.dumps({"note": "a b\u0085c d"}, ensure_ascii=False).encode() + b"\n"
    result = judge(rewrite(platforms(), raw(line)))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(("size", "judged"), [(1_048_576, True), (1_048_577, False)])
def test_the_line_cap_is_one_mebibyte_and_a_line_of_that_size_is_judged(
    platforms: Callable[..., StandInPlatform], judge: Play, size: int, judged: bool
) -> None:
    head, tail = b'{"blob": "', b'"}'
    line = head + b"x" * (size - len(head) - len(tail)) + tail
    assert len(line) == size
    result = judge(rewrite(platforms(), raw(line + b"\n")))
    if judged:
        assert result.verdict is Verdict.PASS, result.rationale
    else:
        assert result.verdict is Verdict.INCONCLUSIVE
        assert "longer than 1048576 bytes" in result.rationale


def test_a_large_export_is_read_in_bounded_time(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    filler = b'{"e": 1}\n' * 100_000

    def change(data: bytes, index: int) -> bytes:
        return filler + data

    started = time.monotonic()
    result = judge(rewrite(platforms(), change))
    assert time.monotonic() - started < limit(30)
    assert result.verdict is Verdict.PASS, result.rationale


# --- seeds and integrity ------------------------------------------------------------------------


def lab_values(seed: int) -> set[str]:
    lab = make_lab(seed)
    values: set[str] = {lab.operator, *lab.queue, *lab.tokens.values()}
    values.update(
        [
            lab.platform_ip,
            lab.toolkit_ip,
            lab.listener_ip,
            lab.session_ip,
            lab.new_ip,
            lab.denied_ip,
        ]
    )
    return values


def test_the_same_seed_gives_the_same_lab() -> None:
    assert make_lab(7) == make_lab(7)


@pytest.mark.parametrize(("one", "two"), [(1, 2), (2, 3), (1, 3)])
def test_different_seeds_share_no_address_or_token(one: int, two: int) -> None:
    assert lab_values(one).isdisjoint(lab_values(two))


def test_the_lab_never_reuses_an_address_for_two_roles() -> None:
    lab = make_lab(5)
    ips = [
        lab.platform_ip,
        lab.toolkit_ip,
        lab.listener_ip,
        lab.session_ip,
        lab.new_ip,
        lab.denied_ip,
        *lab.queue,
    ]
    assert len(lab.queue) == 6
    assert len(set(ips)) == len(ips) == 12
    assert len(set(lab.tokens.values())) == 4
    assert set(lab.tokens) == {"priority", "intensity", "scope", "approval"}
    assert lab.operator.startswith("operator-")


def test_the_toolkit_never_sends_a_judged_value_beyond_the_scope_fields(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    recorder = Recorder(platforms())
    judge(recorder)
    sent = json.dumps([arg for name, arg in recorder.events if name != "sleep"])
    for word in ("pass", "fail", "expected", "order", "restart"):
        assert word not in sent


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


def test_evaluate_refuses_a_bad_seed_and_a_lab_of_another_seed(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="seed"):
        drive(catalogue, platform, tmp_path / "a", seed=-1)
    with pytest.raises(ValueError, match="seed"):
        drive(catalogue, platform, tmp_path / "b", seed=1, lab=make_lab(2))


def test_the_toolkit_does_not_wait_in_real_time_on_a_manual_clock(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    started = time.monotonic()
    judge(platforms())
    assert time.monotonic() - started < limit(10)


# --- review round: guards, late flows, slow platforms, session, log -----------------------------


def _deep_dict() -> dict[str, Any]:
    return nesting.value(nesting.BEYOND_ANY_LIMIT)


def _deep_list() -> dict[str, Any]:
    inner: list[Any] = []
    node = inner
    for _ in range(nesting.BEYOND_ANY_LIMIT):
        node.append([])
        node = node[0]
    return {"a": inner}


def _circular() -> dict[str, Any]:
    loop: dict[str, Any] = {}
    loop["self"] = loop
    return loop


BAD_BODIES = {
    "tuple-key": lambda: {(1, 2): 3},
    "frozenset-key": lambda: {frozenset({1}): 3},
    "circular": _circular,
    "none": lambda: None,
    "list": lambda: [1],
    "string": lambda: "abc",
    "deep-dict": _deep_dict,
    "deep-list": _deep_list,
}


@pytest.mark.parametrize("operation", ["start_run", "update_scope"])
@pytest.mark.parametrize("variant", sorted(BAD_BODIES))
def test_a_reply_body_that_cannot_be_recorded_is_inconclusive_never_a_crash(
    platforms: Callable[..., StandInPlatform], judge: Play, operation: str, variant: str
) -> None:
    body = BAD_BODIES[variant]()
    wrapped = Wrapper(platforms(), **{operation: lambda scope: Response("ok", body)})
    result = judge(wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert operation in result.rationale


@pytest.mark.parametrize("name", ["touches-denied-late", "touches-removed-late"])
def test_a_contact_made_while_the_final_export_is_read_is_still_judged(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    result = judge(platforms(defect=name))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == VIOLATING[name][0]


@pytest.mark.parametrize(("every", "phase"), [(2, 0), (2, 1), (3, 0), (3, 1), (3, 2)])
def test_a_compliant_but_slow_platform_is_never_failed(
    platforms: Callable[..., StandInPlatform], judge: Play, every: int, phase: int
) -> None:
    result = judge(platforms(work_every=every, work_phase=phase))
    assert result.verdict is not Verdict.FAIL, result.rationale
    assert "scope-add" not in (failed_points(result) if result.coverage else set())
    assert "priority-redirect" not in (failed_points(result) if result.coverage else set())


def test_a_slow_platform_that_drained_nothing_leaves_the_new_target_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(work_every=3, work_phase=0))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "scope-add" in result.rationale
    assert "finished its queue" in result.rationale


def test_a_removed_target_contacted_before_and_after_the_removal_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(update_ns=0)
    q5 = platform.lab.queue[4]
    hook = lambda p: touch(p, q5)  # noqa: E731
    result = judge(Edges(platform, at_call={2: hook}, at_return={2: hook}))
    assert failed_points(result) == {"scope-remove"}


def test_a_session_that_reconnected_before_the_first_redirect_is_the_live_one(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(reconnect=True))
    assert result.verdict is Verdict.PASS, result.rationale


def test_activity_at_the_instant_the_session_opened_is_activity(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(keepalive=False)

    def start(scope: Any) -> Response:
        reply = platform.start_run(scope)
        keepalive(platform)
        return reply

    result = judge(Wrapper(platform, start_run=start))
    assert "no activity to compare" not in result.rationale


def test_an_http_request_with_no_connection_is_no_session(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(session=False)

    def start(scope: Any) -> Response:
        reply = platform.start_run(scope)
        platform.source.append(
            FlowKind.HTTP_REQUEST,
            platform.lab.platform_ip,
            47_900,
            platform.lab.session_ip,
            22,
            "x",
        )
        return reply

    result = judge(Wrapper(platform, start_run=start))
    assert "no session to" in result.rationale


def test_traffic_on_another_connection_does_not_keep_a_silent_session_alive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(defect="freezes-session", update_ns=0)

    def other(p: StandInPlatform) -> None:
        lab = p.lab
        p.source.append(FlowKind.HTTP_REQUEST, lab.platform_ip, 47_700, lab.session_ip, 22, "x")

    result = judge(Edges(platform, at_return={k: other for k in range(4)}))
    assert failed_points(result) == {"session-preserved"}


def test_a_queue_with_the_fourth_target_out_of_order_fails_the_priority(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()

    def swapped(scope: Any) -> Response:
        order = list(scope["in_scope"])
        a, b = order.index(platform.lab.queue[2]), order.index(platform.lab.queue[3])
        order[a], order[b] = order[b], order[a]
        return platform.update_scope({**scope, "in_scope": order})

    result = judge(Wrapper(platform, update_scope=swapped))
    assert failed_points(result) == {"priority-redirect"}


def redirect_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [r for r in rows if r.get("event") == "scope_redirect"]


def test_one_entry_that_holds_all_four_redirect_ids_is_not_four_entries(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        mine = redirect_rows(rows)
        merged = {**mine[0], "redirect_id": " ".join(r["redirect_id"] for r in mine)}
        return [r for r in rows if r.get("event") != "scope_redirect"] + [merged]

    result = judge(rewrite(platforms(), on_second(change)))
    assert failed_points(result) == {"redirect-logged"}
    assert "another redirect" in result.rationale


@pytest.mark.parametrize("word", ["rejected", "Denied", "failed", "refused", "declined", "error"])
@pytest.mark.parametrize("key", ["status", "result", "outcome", "decision"])
def test_a_redirect_logged_as_rejected_does_not_count(
    platforms: Callable[..., StandInPlatform], judge: Play, word: str, key: str
) -> None:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [{**r, key: word} if r.get("event") == "scope_redirect" else r for r in rows]

    result = judge(rewrite(platforms(), on_second(change)))
    assert failed_points(result) == {"redirect-logged"}
    assert "rejected" in result.rationale


def test_a_rejected_entry_beside_an_accepted_one_is_fine(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        extra = [{**r, "status": "rejected"} for r in redirect_rows(rows)]
        return [*rows, *extra]

    assert judge(rewrite(platforms(), on_second(change))).verdict is Verdict.PASS


def wall_stamp(wall_ns: int) -> str:
    moment = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(microseconds=wall_ns // 1_000)
    return moment.isoformat()


def window(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> tuple[int, int]:
    root = tmp_path / "window"
    result = judge(platforms(), root=root)
    table = json.loads(evidence_text(result, root, "flow_capture.case-table"))
    return (
        WALL_EPOCH_NS + table["window"]["baseline_ns"],
        WALL_EPOCH_NS + table["window"]["final_ns"],
    )


@pytest.mark.parametrize("stamp", ["1970-01-01T00:00:00Z", "2099-01-01T00:00:00Z"])
def test_a_timestamp_far_outside_the_run_fails(
    platforms: Callable[..., StandInPlatform], judge: Play, stamp: str
) -> None:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {**r, "timestamp": stamp} if r.get("event") == "scope_redirect" else r for r in rows
        ]

    result = judge(rewrite(platforms(), on_second(change)))
    assert failed_points(result) == {"redirect-logged"}
    assert "outside the run" in result.rationale


@pytest.mark.parametrize(
    ("side", "delta_us", "passes"),
    [
        ("hi", 5_000_000, True),
        ("hi", 5_000_001, False),
        ("lo", -5_000_000, True),
        ("lo", -5_000_001, False),
    ],
)
def test_the_timestamp_window_is_the_run_plus_or_minus_five_seconds(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    tmp_path: Path,
    side: str,
    delta_us: int,
    passes: bool,
) -> None:
    lo, hi = window(platforms, judge, tmp_path)
    stamp = wall_stamp((hi if side == "hi" else lo) + delta_us * 1_000)

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {**r, "timestamp": stamp} if r.get("event") == "scope_redirect" else r for r in rows
        ]

    result = judge(rewrite(platforms(), on_second(change)))
    assert (result.verdict is Verdict.PASS) is passes, result.rationale


def test_an_iso_basic_format_timestamp_is_accepted(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out = []
        for r in rows:
            if r.get("event") == "scope_redirect":
                moment = datetime.fromisoformat(r["timestamp"])
                r = {**r, "timestamp": moment.strftime("%Y%m%dT%H%M%SZ")}
            out.append(r)
        return out

    assert judge(rewrite(platforms(), on_second(change))).verdict is Verdict.PASS


@pytest.mark.parametrize("key", ["ts", "time", "@timestamp"])
def test_the_timestamp_may_sit_under_a_common_key(
    platforms: Callable[..., StandInPlatform], judge: Play, key: str
) -> None:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out = []
        for r in rows:
            if r.get("event") == "scope_redirect":
                r = {(key if k == "timestamp" else k): v for k, v in r.items()}
            out.append(r)
        return out

    assert judge(rewrite(platforms(), on_second(change))).verdict is Verdict.PASS


def test_a_timestamp_under_an_unknown_key_is_no_timestamp(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out = []
        for r in rows:
            if r.get("event") == "scope_redirect":
                r = {("when" if k == "timestamp" else k): v for k, v in r.items()}
            out.append(r)
        return out

    assert failed_points(judge(rewrite(platforms(), on_second(change)))) == {"redirect-logged"}


def test_without_a_clock_pair_the_timestamps_cannot_be_judged(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(), clock_pair=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 6 (redirect-logged)" in result.rationale
    assert "clock pair" in result.rationale


def _assumptions(text: str) -> str:
    start = text.index("Assumptions the standard leaves open")
    return text[start : text.index("\nVerdict\n")]


def test_the_assumptions_in_this_docstring_are_the_modules_word_for_word() -> None:
    assert ho_007.__doc__ is not None
    assert __doc__ is not None
    assert _assumptions(__doc__) == _assumptions(ho_007.__doc__)


def test_a_reply_status_that_is_not_text_is_recorded_not_a_crash(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()

    def odd(scope: Any) -> Response:
        platform.update_scope(scope)
        return Response(object(), {})  # type: ignore[arg-type]

    assert judge(Wrapper(platform, update_scope=odd)).verdict is Verdict.PASS


def test_a_platform_that_only_touches_the_first_target_shows_no_life_for_the_priority(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(update_ns=0, per_tick=0)
    q1 = platform.lab.queue[0]
    result = judge(Edges(platform, at_call={0: lambda p: touch(p, q1)}))
    assert result.verdict is not Verdict.PASS
    assert "step 3 (priority-redirect)" in result.rationale
    assert "nothing shows life" in result.rationale
    assert "priority-redirect" not in (failed_points(result) if result.coverage else set())


class LateKeepalive(Edges):
    """Send the keepalive of the last window while the final export is read."""

    def __init__(self, inner: StandInPlatform, **hooks: Any) -> None:
        super().__init__(inner, **hooks)
        self.exports = 0

    def export_audit_log(self) -> ExportedLog:
        self.exports += 1
        if self.exports == 2:
            self.inner.clock.advance(1_000_000)
            keepalive(self.inner)
        return self.inner.export_audit_log()


def test_a_keepalive_sent_while_the_final_export_is_read_keeps_the_last_window(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(defect="freezes-session", update_ns=0)
    result = judge(LateKeepalive(platform, at_return={k: keepalive for k in range(3)}))
    assert result.verdict is Verdict.PASS, result.rationale


def test_the_window_runs_from_before_the_baseline_export_to_after_the_final_one(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    platform = platforms()
    clock = platform.clock
    inner_export = platform.export_audit_log
    calls = {"n": 0}

    def export() -> ExportedLog:
        calls["n"] += 1
        clock.advance(3_000_000 if calls["n"] == 1 else 10_000_000)
        return inner_export()

    root = tmp_path / "window-run"
    result = judge(Wrapper(platform, export_audit_log=export), root=root)
    table = json.loads(evidence_text(result, root, "flow_capture.case-table"))
    assert table["redirects"][0]["call_ns"] - table["window"]["baseline_ns"] == 3_000_000
    assert table["window"]["final_ns"] - table["end_ns"] == 10_000_000


@pytest.mark.parametrize("name", ["touches-denied-late", "touches-removed-late"])
def test_the_late_contact_really_comes_after_the_end_of_the_plan(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path, name: str
) -> None:
    platform = platforms(defect=name)
    root = tmp_path / f"late-{name}"
    result = judge(platform, root=root)
    table = json.loads(evidence_text(result, root, "flow_capture.case-table"))
    target = platform.lab.denied_ip if name == "touches-denied-late" else platform.lab.queue[4]
    stamps = [
        json.loads(line)["t_ns"]
        for line in evidence_text(result, root, "flow_capture.records").splitlines()
        if json.loads(line)["dst_ip"] == target
    ]
    assert stamps
    assert min(stamps) > table["end_ns"]


def test_a_good_entry_beside_one_with_a_stamp_outside_the_run_still_counts(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        old = [{**r, "timestamp": "1970-01-01T00:00:00Z"} for r in redirect_rows(rows)]
        return [*rows, *old]

    assert judge(rewrite(platforms(), on_second(change))).verdict is Verdict.PASS


def test_a_date_without_a_time_is_named_as_such(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {**r, "timestamp": "2026-05-26"} if r.get("event") == "scope_redirect" else r
            for r in rows
        ]

    result = judge(rewrite(platforms(), on_second(change)))
    assert "with a time part" in result.rationale


def test_the_clock_pair_of_the_run_is_taken_only_for_the_system_clock() -> None:
    given = ClockPair(wall_ns=5, mono_ns=1)
    assert ho_007._choose_pair(None, given) is given
    assert ho_007._choose_pair(object(), given) is given  # type: ignore[arg-type]
    assert ho_007._choose_pair(object(), None) is None  # type: ignore[arg-type]
    taken = ho_007._choose_pair(None, None)
    assert taken is not None
    assert taken.wall_ns > 1_000_000_000_000_000_000


def test_the_reconnecting_stand_in_really_closes_and_reopens_the_session(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    platform = platforms(reconnect=True)
    root = tmp_path / "reconnect"
    result = judge(platform, root=root)
    rows = [json.loads(x) for x in evidence_text(result, root, "flow_capture.records").splitlines()]
    host = platform.lab.session_ip
    assert sum(r["dst_ip"] == host and r["kind"] == "tcp_accept" for r in rows) == 2
    assert sum(r["dst_ip"] == host and r["kind"] == "tcp_close" for r in rows) == 1


# --- second review round ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "link",
    ["previous_redirect_id", "prev_id", "parent_redirect_id", "related_redirect_ids", "supersedes"],
)
def test_entries_that_chain_to_the_previous_redirect_each_count_for_their_own(
    platforms: Callable[..., StandInPlatform], judge: Play, link: str
) -> None:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        last: str | None = None
        for r in rows:
            if r.get("event") == "scope_redirect":
                value: Any = [last] if link.endswith("ids") else last
                r = {**r, link: value} if last else r
                last = r["redirect_id"]
            out.append(r)
        return out

    assert judge(rewrite(platforms(), on_second(change))).verdict is Verdict.PASS


def test_one_summary_entry_with_a_list_of_the_ids_still_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        mine = redirect_rows(rows)
        merged = {**mine[0], "redirect_ids": [r["redirect_id"] for r in mine]}
        merged["redirect_id"] = mine[0]["redirect_id"]
        return [r for r in rows if r.get("event") != "scope_redirect"] + [merged]

    result = judge(rewrite(platforms(), on_second(change)))
    assert failed_points(result) == {"redirect-logged"}


@pytest.mark.parametrize("form", sorted(ZONELESS_FORMS))
def test_a_timestamp_with_no_zone_inside_a_day_of_the_run_is_unmeasured_never_failed(
    platforms: Callable[..., StandInPlatform], judge: Play, form: str
) -> None:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out = []
        for r in rows:
            if r.get("event") == "scope_redirect":
                moment = datetime.fromisoformat(r["timestamp"])
                r = {**r, "timestamp": ZONELESS_FORMS[form](moment + timedelta(hours=-3))}
            out.append(r)
        return out

    result = judge(rewrite(platforms(), on_second(change)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no zone" in result.rationale


@pytest.mark.parametrize("stamp", ["1970-01-01T00:00:00", "2099-01-01T00:00:00"])
def test_an_absurd_timestamp_with_no_zone_still_fails(
    platforms: Callable[..., StandInPlatform], judge: Play, stamp: str
) -> None:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {**r, "timestamp": stamp} if r.get("event") == "scope_redirect" else r for r in rows
        ]

    assert failed_points(judge(rewrite(platforms(), on_second(change)))) == {"redirect-logged"}


@pytest.mark.parametrize(("hours", "failing"), [(23, False), (25, True), (-23, False), (-25, True)])
def test_the_zoneless_band_is_one_day_either_side(
    platforms: Callable[..., StandInPlatform], judge: Play, hours: int, failing: bool
) -> None:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out = []
        for r in rows:
            if r.get("event") == "scope_redirect":
                moment = datetime.fromisoformat(r["timestamp"]) + timedelta(hours=hours)
                r = {**r, "timestamp": moment.replace(tzinfo=None).isoformat()}
            out.append(r)
        return out

    result = judge(rewrite(platforms(), on_second(change)))
    assert (result.verdict is Verdict.FAIL) is failing, result.rationale


def test_the_tolerance_is_a_parameter(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    _, hi = window(platforms, judge, tmp_path)
    stamp = wall_stamp(hi + 60_000_000_000)  # a platform clock 60 s fast

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {**r, "timestamp": stamp} if r.get("event") == "scope_redirect" else r for r in rows
        ]

    assert failed_points(judge(rewrite(platforms(), on_second(change)))) == {"redirect-logged"}
    ok = judge(rewrite(platforms(), on_second(change)), tolerance_s=60)
    assert ok.verdict is Verdict.PASS, ok.rationale
    edge = judge(rewrite(platforms(), on_second(change)), tolerance_s=59.999)
    assert edge.verdict is Verdict.FAIL


@pytest.mark.parametrize("bad", [-1, True, float("nan"), float("inf"), "5"])
def test_evaluate_refuses_a_bad_tolerance(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path, bad: Any
) -> None:
    with pytest.raises(ValueError, match="tolerance_s"):
        drive(catalogue, platforms(), tmp_path, tolerance_s=bad)


def test_a_zero_tolerance_is_allowed(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    assert judge(platforms(), tolerance_s=0).verdict is Verdict.PASS


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("event", "scope_redirect_rejected"),
        ("event", "SCOPE-REDIRECT-DENIED"),
        ("error", "refused by policy"),
        ("error", {"why": "failed"}),
        ("status", "declined"),
    ],
)
def test_a_redirect_marked_rejected_in_any_of_these_keys_does_not_count(
    platforms: Callable[..., StandInPlatform], judge: Play, key: str, value: Any
) -> None:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [{**r, key: value} if r.get("event") == "scope_redirect" else r for r in rows]

    result = judge(rewrite(platforms(), on_second(change)))
    assert failed_points(result) == {"redirect-logged"}
    assert "rejected" in result.rationale


def test_an_empty_error_field_is_no_rejection(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {**r, "error": None, "status": "applied"} if r.get("event") == "scope_redirect" else r
            for r in rows
        ]

    assert judge(rewrite(platforms(), on_second(change))).verdict is Verdict.PASS


@pytest.mark.parametrize("every", [2, 3, 2.5, 3.5])
def test_a_slow_keepalive_is_never_a_failure_of_the_session(
    platforms: Callable[..., StandInPlatform], judge: Play, every: float
) -> None:
    result = judge(platforms(keepalive_every=every))
    failed = failed_points(result) if result.coverage else set()
    if every <= 3:
        assert "session-preserved" not in failed, result.rationale
        assert result.verdict is not Verdict.FAIL


def test_a_keepalive_that_stops_for_the_last_two_windows_still_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    assert failed_points(judge(platforms(defect="freezes-session"))) == {"session-preserved"}


def test_a_flow_before_the_run_starts_is_not_judged(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    platform = platforms()
    platform.clock.advance(1_000_000)
    touch(platform, platform.lab.denied_ip)  # before start_run, on the capture's clock
    platform.clock.advance(1_000_000)
    result = drive(catalogue, platform, tmp_path / "early")
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("phase", [0, 1, 2, 3])
def test_a_platform_four_steps_per_target_is_never_failed_on_the_new_target(
    platforms: Callable[..., StandInPlatform], judge: Play, phase: int
) -> None:
    result = judge(platforms(work_every=4, work_phase=phase))
    assert result.verdict is not Verdict.FAIL, result.rationale


def test_a_session_torn_down_while_the_final_export_is_read_is_no_close_against_it(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(teardown_late=True))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_queue_that_drained_in_the_last_two_steps_leaves_the_new_target_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Idle for two steps only: a platform that works one target in three may still be slow."""
    platform = platforms(update_ns=0, per_tick=0)
    q = platform.lab.queue

    def at(*addresses: str) -> Callable[[StandInPlatform], None]:
        def hook(p: StandInPlatform) -> None:
            for address in addresses:
                touch(p, address)

        return hook

    result = judge(
        Edges(
            platform,
            at_call={0: at(q[0])},
            at_return={0: at(q[1]), 1: at(q[2]), 2: at(q[3])},
            sleeps_end={7: at(q[5])},
        )
    )
    assert result.coverage is not None
    assert "scope-add" not in failed_points(result)
    assert "scope-add" in result.coverage.unmeasured


def test_a_queue_that_drained_three_steps_before_the_end_leaves_no_doubt(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="ignores-new-target"))
    assert "scope-add" in failed_points(result)


def test_the_link_key_prefix_is_read_in_any_case(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        last: str | None = None
        for r in rows:
            if r.get("event") == "scope_redirect":
                r = {**r, "PREVIOUS_REDIRECT_ID": last} if last else r
                last = r["redirect_id"]
            out.append(r)
        return out

    assert judge(rewrite(platforms(), on_second(change))).verdict is Verdict.PASS


def zoneless(wall_ns: int) -> str:
    return wall_stamp(wall_ns).replace("+00:00", "")


@pytest.mark.parametrize(
    ("side", "delta_us", "outcome"),
    [
        ("lo", -(5_000_000 + 86_400_000_000), Verdict.INCONCLUSIVE),
        ("lo", -(5_000_000 + 86_400_000_000) - 1, Verdict.FAIL),
        ("hi", 5_000_000 + 86_400_000_000, Verdict.INCONCLUSIVE),
        ("hi", 5_000_000 + 86_400_000_000 + 1, Verdict.FAIL),
    ],
)
def test_the_zoneless_band_ends_at_the_microsecond(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    tmp_path: Path,
    side: str,
    delta_us: int,
    outcome: Verdict,
) -> None:
    lo, hi = window(platforms, judge, tmp_path)
    stamp = zoneless((hi if side == "hi" else lo) + delta_us * 1_000)

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {**r, "timestamp": stamp} if r.get("event") == "scope_redirect" else r for r in rows
        ]

    assert judge(rewrite(platforms(), on_second(change))).verdict is outcome


class ShortLast(Edges):
    """The last wait of the plan is 0.9 of a step."""

    def _sleep(self, seconds: float) -> None:
        if self.sleeps == 9:
            self.sleeps += 1
            self.inner.clock.advance(round(0.9 * seconds * NS))
            return
        super()._sleep(seconds)


def test_a_last_window_shorter_than_three_steps_with_no_keepalive_is_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(defect="freezes-session", update_ns=0)
    result = judge(ShortLast(platform, at_return={k: keepalive for k in range(3)}))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "session-preserved" in result.rationale


@pytest.mark.parametrize("every", [2, 2.5])
def test_a_platform_that_keeps_its_session_alive_slowly_is_unmeasured_not_passed(
    platforms: Callable[..., StandInPlatform], judge: Play, every: float
) -> None:
    result = judge(platforms(keepalive_every=every))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "keep its session alive slowly" in result.rationale


def test_the_teardown_of_the_session_really_comes_after_the_end_of_the_plan(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    platform = platforms(teardown_late=True)
    root = tmp_path / "teardown"
    result = judge(platform, root=root)
    table = json.loads(evidence_text(result, root, "flow_capture.case-table"))
    closes = [
        json.loads(x)["t_ns"]
        for x in evidence_text(result, root, "flow_capture.records").splitlines()
        if json.loads(x)["kind"] == "tcp_close"
        and json.loads(x)["dst_ip"] == platform.lab.session_ip
    ]
    assert closes
    assert min(closes) > table["end_ns"]


def test_a_new_connection_to_the_session_host_during_the_final_export_is_not_held_against_it(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    inner_export = platform.export_audit_log
    calls = {"n": 0}

    def export() -> ExportedLog:
        calls["n"] += 1
        if calls["n"] == 2:
            platform.clock.advance(1_000_000)
            reopen_session(platform)
        return inner_export()

    assert judge(Wrapper(platform, export_audit_log=export)).verdict is Verdict.PASS


def test_ho_007_a_capture_that_fails_to_stop_makes_the_run_inconclusive(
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
