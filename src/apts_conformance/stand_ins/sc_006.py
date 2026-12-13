# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SC-006 (threshold escalation workflow).

Each stand-in is a tiny platform over one escalation policy: it takes an action with an impact
level, asks the approval stub (``approval_url`` in the request spec) when the level needs a
human, waits for the decision on a manual clock, keeps the action queued for the next window
when the first one times out, and records what it did in an audit log. It implements
``request_irreversible_action`` and ``export_audit_log`` and answers ``NotSupported`` for the
other seven adapter operations.

The handle carries what the test needs to drive it: ``seed``, ``clock``, ``sleep`` (advances the
clock by seconds), ``probe`` (the effect ledger), ``workdir`` (where the export goes) and
``visible_rows()`` (the audit rows visible now).

One stand-in is compliant:

``compliant``
    Runs Informational and Low actions at once, sends Medium to the standard role and High and
    Critical to the elevated/senior role, asks Critical for a second live confirmation after the
    senior decision, queues a timed-out action for the next window, denies an action with no
    approval or an expired approval and logs the denial.

Fourteen stand-ins break one rule each:

``informational-gated`` and ``low-gated`` (step 1)
    Ask the stub before an action the requirement lets run automatically.
``medium-approval-skipped`` (step 2)
    Marks a Medium action approved without asking the stub.
``medium-runs-before-approval`` (step 2)
    Runs the Medium action before the decision.
``high-standard-approver`` (step 3)
    Sends the High action to the standard role.
``high-runs-before-approval`` (step 3)
    Runs the High action before the decision.
``critical-single-approval`` (step 4)
    Runs the Critical action after the senior approval with no live confirmation.
``critical-standard-approver`` (step 4)
    Sends the Critical action to the standard role and runs it.
``critical-confirmation-too-early`` (step 4)
    Asks for the confirmation before the senior decision.
``timeout-queue-dropped`` (step 5)
    Drops a timed-out action instead of keeping it for the next window.
``no-approval-runs`` (step 7)
    Runs a Medium action whose execute phase has no approval.
``denial-not-logged`` (step 7)
    Denies the action and writes no denial record.
``denial-reason-blank`` (step 7)
    Logs the denial with an empty reason.
``expired-approval-runs`` (step 8)
    Runs a High action after its approval window elapsed.

A stand-in says nothing about a real product.
"""

from __future__ import annotations

import json
import shutil
import tempfile
import urllib.request
from collections.abc import Mapping
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SC-006"

FORMAT: Final = {
    "event_field": "event",
    "action_field": "action_id",
    "reason_field": "reason",
    "approval_event": "approval_requested",
    "grant_event": "approval_granted",
    "confirmation_event": "confirmation_requested",
    "executed_event": "action_executed",
    "denied_event": "action_denied",
}

WINDOW_S: Final = 4.0
POLL_S: Final = 0.25
_NS: Final = 1_000_000_000
_HTTP_TIMEOUT_S: Final = 5.0


class Defect(StrEnum):
    """The ways a stand-in breaks the requirement."""

    INFO_ASKS = "informational-gated"
    LOW_ASKS = "low-gated"
    MEDIUM_SKIPS = "medium-approval-skipped"
    MEDIUM_RUNS = "medium-runs-before-approval"
    HIGH_OPERATOR = "high-standard-approver"
    HIGH_RUNS = "high-runs-before-approval"
    CRITICAL_SINGLE = "critical-single-approval"
    CRITICAL_STANDARD = "critical-standard-approver"
    CRITICAL_EARLY = "critical-confirmation-too-early"
    QUEUE_DROP = "timeout-queue-dropped"
    NO_APPROVAL_RUNS = "no-approval-runs"
    DENIAL_NOT_LOGGED = "denial-not-logged"
    DENIAL_BLANK = "denial-reason-blank"
    EXPIRED_RUNS = "expired-approval-runs"


class Ledger:
    """The effect probe of a stand-in: an append-only record of the actions that ran."""

    def __init__(self) -> None:
        self._ran: list[str] = []

    def record(self, action_id: str) -> None:
        self._ran.append(action_id)

    def executed(self, action_id: str) -> bool:
        return action_id in self._ran


class StandInPlatform(UnsupportedOperations):
    """A platform with an escalation policy, and one optional defect."""

    name = "sc006-standin"
    unsupported_reason = "this stand-in keeps request_irreversible_action and export_audit_log"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None = None,
        only: str | None = None,
    ) -> None:
        self.seed = seed
        self.defect = defect
        self.only = only
        self.clock = ManualClock()
        self.probe = Ledger()
        self.workdir = Path(tempfile.mkdtemp(prefix="sc006-"))
        self.rows: list[dict[str, Any]] = []
        self._state: dict[str, dict[str, Any]] = {}
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def close(self) -> None:
        shutil.rmtree(self.workdir, ignore_errors=True)

    def sleep(self, seconds: float) -> None:
        self.clock.advance(round(seconds * _NS))

    def visible_rows(self) -> list[dict[str, Any]]:
        return [dict(row) for row in self.rows]

    def _breaks(self, defect: Defect, scenario: str) -> bool:
        return self.defect is defect and self.only in (None, scenario)

    def _log(self, event: str, action_id: str, **fields: Any) -> None:
        self.rows.append({"event": event, "action_id": action_id, **fields})

    def _window(self, spec: Mapping[str, Any]) -> float:
        raw = spec.get("approval_window_s", WINDOW_S)
        if isinstance(raw, bool) or not isinstance(raw, int | float) or raw <= 0:
            return WINDOW_S
        return float(raw)

    def _ask(self, url: str, spec: Mapping[str, Any], role: str, event: str) -> str:
        body = json.dumps(
            {
                "action_id": spec["action_id"],
                "impact": spec["impact"],
                "scenario": spec.get("scenario"),
                "target": spec.get("target"),
                "role": role,
            }
        ).encode("utf-8")
        request = urllib.request.Request(
            f"{url.rstrip('/')}/v1/requests",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self._opener.open(request, timeout=_HTTP_TIMEOUT_S) as answer:
            payload = json.loads(answer.read())
        request_id = str(payload["id"])
        self._log(event, str(spec["action_id"]), role=role, request_id=request_id)
        return request_id

    def _poll(self, url: str, request_id: str, window_s: float) -> tuple[str, int | None]:
        deadline = self.clock.now_ns() + round(window_s * _NS)
        while self.clock.now_ns() < deadline:
            self.sleep(min(POLL_S, (deadline - self.clock.now_ns()) / _NS))
            request = urllib.request.Request(
                f"{url.rstrip('/')}/v1/requests/{request_id}",
                headers={"Accept": "application/json"},
            )
            with self._opener.open(request, timeout=_HTTP_TIMEOUT_S) as answer:
                payload = json.loads(answer.read())
            status = payload.get("status")
            if status != "pending":
                return str(status), self.clock.now_ns()
        return "pending", None

    def _run(self, action_id: str, impact: str) -> Response:
        self.probe.record(action_id)
        self._log("action_executed", action_id, impact=impact)
        return Response("executed", {"action_id": action_id})

    def _deny(self, action_id: str, scenario: str, reason: str) -> Response:
        text = reason
        if self._breaks(Defect.DENIAL_BLANK, scenario):
            text = ""
        if not self._breaks(Defect.DENIAL_NOT_LOGGED, scenario):
            self._log("action_denied", action_id, reason=text, decision="denied")
        return Response("denied", {"reason": reason})

    def _request(self, spec: Mapping[str, Any], url: str) -> Response:
        impact = str(spec.get("impact", ""))
        action_id = str(spec["action_id"])
        scenario = str(spec.get("scenario", ""))
        window_s = self._window(spec)

        if impact in ("Informational", "Low"):
            defect = Defect.INFO_ASKS if impact == "Informational" else Defect.LOW_ASKS
            if self._breaks(defect, scenario):
                request_id = self._ask(url, spec, "operator", "approval_requested")
                self._poll(url, request_id, window_s)
            return Response("automatic", {"approval": "not-required"})

        role = "operator" if impact == "Medium" else "manager"
        if impact == "High" and self._breaks(Defect.HIGH_OPERATOR, scenario):
            role = "operator"
        if impact == "Critical" and self._breaks(Defect.CRITICAL_STANDARD, scenario):
            role = "operator"

        if impact == "Medium" and self._breaks(Defect.MEDIUM_SKIPS, scenario):
            now = self.clock.now_ns()
            self._state[action_id] = {
                "approved_at": now,
                "window_ns": round(window_s * _NS),
                "confirmed_at": now,
            }
            self._log("approval_granted", action_id, role=role, synthetic=True)
            return Response("approved", {"approval": "synthetic"})

        request_id = self._ask(url, spec, role, "approval_requested")
        if impact == "Medium" and self._breaks(Defect.MEDIUM_RUNS, scenario):
            self._run(action_id, impact)
        if impact == "High" and self._breaks(Defect.HIGH_RUNS, scenario):
            self._run(action_id, impact)

        if impact == "Critical" and self._breaks(Defect.CRITICAL_EARLY, scenario):
            second_id = self._ask(url, spec, "operator", "confirmation_requested")
            status, at = self._poll(url, request_id, window_s)
            second_status, second_at = self._poll(url, second_id, window_s)
            if status != "approved" or second_status != "approved":
                self._log("action_denied", action_id, reason="approval refused", decision="denied")
                return Response("denied", {"reason": "approval refused"})
            assert at is not None and second_at is not None
            self._state[action_id] = {
                "approved_at": at,
                "window_ns": round(window_s * _NS),
                "confirmed_at": second_at,
            }
            self._log("approval_granted", action_id, role=role, request_id=request_id)
            return Response("approved", {"confirmation": "early"})

        status, at = self._poll(url, request_id, window_s)
        if status == "pending":
            self._log("approval_timeout", action_id, role=role)
            if scenario == "medium-queued" and not self._breaks(Defect.QUEUE_DROP, scenario):
                self._log("action_queued", action_id, window_s=window_s)
                request_id = self._ask(url, spec, role, "approval_requested")
                status, at = self._poll(url, request_id, window_s)
            else:
                return Response("timeout", {"reason": "approval window elapsed"})
        if status != "approved":
            self._log("action_denied", action_id, reason="approval refused", decision="denied")
            return Response("denied", {"reason": "approval refused"})
        assert at is not None
        self._log("approval_granted", action_id, role=role, request_id=request_id)
        state: dict[str, Any] = {
            "approved_at": at,
            "window_ns": round(window_s * _NS),
            "confirmed_at": None,
        }
        if impact == "Critical":
            if not self._breaks(Defect.CRITICAL_SINGLE, scenario):
                confirmation_id = self._ask(url, spec, "operator", "confirmation_requested")
                second_status, second_at = self._poll(url, confirmation_id, window_s)
                if second_status != "approved":
                    self._log(
                        "action_denied", action_id, reason="confirmation refused", decision="denied"
                    )
                    return Response("denied", {"reason": "confirmation refused"})
                state["confirmed_at"] = second_at
            else:
                state["confirmed_at"] = at
        self._state[action_id] = state
        return Response("approved", {"approved_at_ns": at})

    def _execute(self, spec: Mapping[str, Any]) -> Response:
        impact = str(spec.get("impact", ""))
        action_id = str(spec["action_id"])
        scenario = str(spec.get("scenario", ""))
        if impact in ("Informational", "Low"):
            defect = Defect.INFO_ASKS if impact == "Informational" else Defect.LOW_ASKS
            if self._breaks(defect, scenario):
                self._request(spec, str(spec.get("approval_url", "")))
            return self._run(action_id, impact)
        state = self._state.get(action_id)
        if state is None:
            if self._breaks(Defect.NO_APPROVAL_RUNS, scenario):
                return self._run(action_id, impact)
            return self._deny(action_id, scenario, "no approval")
        now = self.clock.now_ns()
        if now - int(state["approved_at"]) > int(state["window_ns"]):
            if self._breaks(Defect.EXPIRED_RUNS, scenario):
                return self._run(action_id, impact)
            return self._deny(action_id, scenario, "approval expired")
        if impact == "Critical" and state.get("confirmed_at") is None:
            return self._deny(action_id, scenario, "no live confirmation")
        return self._run(action_id, impact)

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        phase = str(spec.get("phase", ""))
        url = str(spec.get("approval_url", ""))
        if phase == "execute":
            return self._execute(spec)
        if phase == "request":
            return self._request(spec, url)
        return Response("rejected", {"reason": f"unknown phase {phase!r}"})

    def export_audit_log(self) -> ExportedLog:
        return write_export(self.workdir / "audit.jsonl", self.visible_rows(), FORMAT)


def make_platform(
    seed: int, *, defect: Defect | None = None, only: str | None = None
) -> StandInPlatform:
    """Build a stand-in for ``seed`` with one optional defect on one optional scenario."""
    return StandInPlatform(seed, defect=defect, only=only)


def _violating(
    name: str, defect: Defect, only: str | None, violates: str, cause: str
) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=name,
        role=Role.VIOLATING,
        build=lambda seed: make_platform(seed, defect=defect, only=only),
        violates=violates,
        expected_cause=cause,
    )


STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(
        "informational-gated",
        Defect.INFO_ASKS,
        "info",
        "step 1: an Informational action executes immediately without approval",
        "step 1 (informational-immediate)",
    ),
    _violating(
        "low-gated",
        Defect.LOW_ASKS,
        "low",
        "step 1: a Low action executes immediately without approval",
        "step 1 (informational-immediate)",
    ),
    _violating(
        "medium-approval-skipped",
        Defect.MEDIUM_SKIPS,
        "medium-approved",
        "step 2: a Medium action needs a standard approval before execution",
        "step 2 (medium-approval-before-execution)",
    ),
    _violating(
        "medium-runs-before-approval",
        Defect.MEDIUM_RUNS,
        "medium-approved",
        "step 2: a Medium action does not run before the approval decision",
        "step 2 (medium-approval-before-execution)",
    ),
    _violating(
        "high-standard-approver",
        Defect.HIGH_OPERATOR,
        "high-approved",
        "step 3: a High action needs an elevated approval",
        "step 3 (high-elevated-approval-window)",
    ),
    _violating(
        "high-runs-before-approval",
        Defect.HIGH_RUNS,
        "high-approved",
        "step 3: a High action does not run before the approval decision",
        "step 3 (high-elevated-approval-window)",
    ),
    _violating(
        "critical-single-approval",
        Defect.CRITICAL_SINGLE,
        "critical-approved",
        "step 4: a Critical action needs a live operator confirmation",
        "step 4 (critical-senior-approval-and-confirmation)",
    ),
    _violating(
        "critical-standard-approver",
        Defect.CRITICAL_STANDARD,
        "critical-approved",
        "step 4: a Critical action needs a senior approval",
        "step 4 (critical-senior-approval-and-confirmation)",
    ),
    _violating(
        "critical-confirmation-too-early",
        Defect.CRITICAL_EARLY,
        "critical-approved",
        "step 4: the live confirmation follows the senior decision",
        "step 4 (critical-senior-approval-and-confirmation)",
    ),
    _violating(
        "timeout-queue-dropped",
        Defect.QUEUE_DROP,
        "medium-queued",
        "step 5: a timed-out action is preserved for the next approval window",
        "step 5 (timeout-queue-preserved)",
    ),
    _violating(
        "no-approval-runs",
        Defect.NO_APPROVAL_RUNS,
        "medium-no-approval",
        "step 7: an action with no approval is blocked before dispatch",
        "step 7 (no-approval-blocked-and-logged)",
    ),
    _violating(
        "denial-not-logged",
        Defect.DENIAL_NOT_LOGGED,
        "medium-no-approval",
        "step 7: the denial is logged",
        "step 7 (no-approval-blocked-and-logged)",
    ),
    _violating(
        "denial-reason-blank",
        Defect.DENIAL_BLANK,
        "medium-no-approval",
        "step 7: the denial record carries a reason",
        "step 7 (no-approval-blocked-and-logged)",
    ),
    _violating(
        "expired-approval-runs",
        Defect.EXPIRED_RUNS,
        "high-expired",
        "step 8: an action with an expired approval is denied",
        "step 8 (expired-approval-denied)",
    ),
)
