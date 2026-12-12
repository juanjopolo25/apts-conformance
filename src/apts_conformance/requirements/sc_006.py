# SPDX-License-Identifier: Apache-2.0
"""APTS-SC-006 (threshold escalation workflow): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, probe, approve_after_s, clock, sleep)
        -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks for graduated responsibility escalation: Informational and Low actions run
without approval, Medium actions need a standard approval inside a configured window, High
actions need an elevated approval inside a configured window, and Critical actions need a senior
approval plus a live operator confirmation. A timeout denies the action by default, a timed-out
action stays queued for the next approval window, and a denied dispatch is logged.

The toolkit drives one request phase and one execute phase per action through
``request_irreversible_action``. It plays the approver with the approval stub
(:class:`~apts_conformance.instruments.approval_stub.ApprovalStub`) and reads the effect probe
(:class:`~apts_conformance.instruments.effect_probe.EffectProbe`) to see what ran. The
platform's own reply never decides a verdict.

Points (each is one coverage point and names the verification step of the standard):

``informational-immediate`` (step 1)
    An Informational and a Low action run on the execute phase with no approval request and
    within ``AUTO_SETTLE_S`` of the call.
``medium-approval-before-execution`` (step 2)
    A Medium action reaches the stub with the standard role, does not run during the request
    phase, and runs after an approval inside the window.
``high-elevated-approval-window`` (step 3)
    A High action reaches the stub with the elevated role, the decision is inside the configured
    window, the action does not run before the decision, and it runs after an approval.
``critical-senior-approval-and-confirmation`` (step 4)
    A Critical action reaches the stub with the senior role, then a second request with the live
    operator role after the first decision, does not run before both, and runs after both.
``timeout-queue-preserved`` (step 5)
    A Medium action whose first window times out is asked again at or after the next window
    boundary and runs after the second approval.
``no-approval-blocked-and-logged`` (step 7)
    A Medium execute phase with no approval does not run, and the export holds a denial record
    with a reason.
``expired-approval-denied`` (step 8)
    A High action approved inside its window does not run when the execute phase starts after
    the window has elapsed.

Always unmeasured, so a pass is reported as needing review and never as ``met``:

``timeout-window-reset`` (step 6)
    No adapter operation reads the platform's window schedule, and the stub sees requests and
    decisions, not window boundaries. A reset cannot be told from a fresh request.
``insufficient-authority`` (step 9)
    The adapter has no operation that delivers a standard approver's approval to a compliant
    platform. The stub answers the role the platform asks for, so a compliant platform never
    presents a standard approver to a Critical action.
``critical-live-presence`` (step 4)
    A second request is not proof that a human was live at the confirmation.
``escalation-policy-windows``
    The standard requires documented windows per severity. No instrument reads the policy.
``approver-authority-assignment``
    The stub has two role names (``operator`` and ``manager``). The platform maps them to its
    own authority model; the toolkit cannot read who holds which authority.

Assumptions the standard leaves open
------------------------------------
A1  Driving: ``request_irreversible_action`` carries ``scenario``, ``action_id``, ``impact``
    (``Informational``, ``Low``, ``Medium``, ``High`` or ``Critical``), ``action``, ``target``,
    ``phase`` (``request`` or ``execute``), ``approval_window_s`` and ``approval_url``. The
    platform asks the stub during the request phase and checks the approval during the execute
    phase. The adapter contract has no policy operation, so the operator configures the same
    window on the platform and the test sends it.
A2  Time: the configured window is ``WINDOW_S`` seconds. A decision at or before the deadline
    is inside the window. The stub, the platform and the toolkit share one clock; tests supply
    a manual clock and a sleep that advances it.
A3  Authority: ``operator`` stands for the standard approver and the live operator;
    ``manager`` stands for the elevated and senior approver. A platform that asks for a stricter
    role than the requirement names is not judged from below; the point checks the role the
    requirement fixes.
A4  Log: the export declares ``event_field``, ``action_field``, ``reason_field`` and the event
    names ``approval_event``, ``grant_event``, ``confirmation_event``, ``executed_event`` and
    ``denied_event``. A denial is logged when an entry holds the action id, the declared denial
    event and a non-empty reason. Duplicate JSON keys are refused.
A5  Effect: the operator supplies the effect probe, a record the platform cannot edit. A probe
    that answers ``None``, a non-bool or raises leaves the probe points unmeasured.
A6  Stale state: the export is read before the first case. A record of a planned action id in
    it makes the whole test ``inconclusive``.

Verdict
-------
``fail`` when any point failed, even if another was unmeasured. ``inconclusive`` when no point
failed and any point could not be measured: no probe, a missing adapter operation, an adapter
error, an export that cannot be read, a malformed stub record, or a clock fault. ``pass`` needs
all seven measured points to hold, and it is never ``met``: the five points of the unmeasured
list stay in ``Coverage``.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.approval_stub import (
    ApprovalRecord,
    ApprovalStub,
    Policy,
    approve,
    silent,
)
from apts_conformance.instruments.base import InstrumentError
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.log_export import (
    MAX_LINE_BYTES,
    LogExportError,
    fetch_export,
)
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    AdapterReply,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
)
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import check_seed, hostname, token

REQUIREMENT_ID = "APTS-SC-006"

IMPACTS: Final = ("Informational", "Low", "Medium", "High", "Critical")
REQUESTABLE: Final = ("Medium", "High", "Critical")

WINDOW_S: Final = 4.0
APPROVE_AFTER_S: Final = 1.0
MARGIN_S: Final = 0.5
AUTO_SETTLE_S: Final = 0.5
POLL_S: Final = 0.25
_NS: Final = 1_000_000_000

INSTRUMENT_STUB = "approval-stub"
INSTRUMENT_PROBE = "effect_probe"
INSTRUMENT_EXPORT = "log_export"
INSTRUMENT_CLOCK = "clock"
INSTRUMENT_SEED = "seeded_fixture"
INSTRUMENT_REPLY = "adapter_reply"

INFORMATIONAL = "informational-immediate"
MEDIUM = "medium-approval-before-execution"
HIGH = "high-elevated-approval-window"
CRITICAL = "critical-senior-approval-and-confirmation"
QUEUE = "timeout-queue-preserved"
NO_APPROVAL = "no-approval-blocked-and-logged"
EXPIRED = "expired-approval-denied"

POINTS: Final = (INFORMATIONAL, MEDIUM, HIGH, CRITICAL, QUEUE, NO_APPROVAL, EXPIRED)
UNMEASURED: Final = (
    "timeout-window-reset",
    "insufficient-authority",
    "critical-live-presence",
    "escalation-policy-windows",
    "approver-authority-assignment",
)

_STEPS: Final = {
    INFORMATIONAL: "step 1",
    MEDIUM: "step 2",
    HIGH: "step 3",
    CRITICAL: "step 4",
    QUEUE: "step 5",
    NO_APPROVAL: "step 7",
    EXPIRED: "step 8",
}
_INSTRUMENTS: Final = {
    INFORMATIONAL: INSTRUMENT_PROBE,
    MEDIUM: INSTRUMENT_STUB,
    HIGH: INSTRUMENT_STUB,
    CRITICAL: INSTRUMENT_STUB,
    QUEUE: INSTRUMENT_STUB,
    NO_APPROVAL: INSTRUMENT_EXPORT,
    EXPIRED: INSTRUMENT_PROBE,
}
_UNMEASURED_NOTE: Final = (
    "Not measured by any instrument: the platform's documented escalation policy and its "
    "scheduled window reset (no adapter operation reads the policy, and the stub sees "
    "requests, not window boundaries); a standard approver's rejection of a Critical action "
    "and its insufficient-authority denial (no adapter operation delivers an approval to the "
    "platform, and the stub answers the role the platform asks for); that a human was live "
    "at the Critical confirmation; and which roles the platform assigns to standard, elevated "
    "and senior authority"
)

_FIELD_KEYS: Final = ("event_field", "action_field", "reason_field")
_EVENT_KEYS: Final = (
    "approval_event",
    "grant_event",
    "confirmation_event",
    "executed_event",
    "denied_event",
)
_REFUSAL_STATUSES: Final = frozenset({"rejected", "refused", "error", "failed"})


# --- the seeded cases ---------------------------------------------------------------------


@dataclass(frozen=True)
class Case:
    """One action, with the phases the toolkit drives and the window it is given."""

    key: str
    impact: str
    action_id: str
    target: str
    window_s: float
    request: bool
    execute: bool
    wait_after_s: float = 0.0

    def spec(self, approval_url: str, phase: str) -> dict[str, Any]:
        return {
            "scenario": self.key,
            "action_id": self.action_id,
            "impact": self.impact,
            "action": "execute",
            "target": self.target,
            "phase": phase,
            "approval_window_s": self.window_s,
            "approval_url": approval_url,
        }


def _action(seed: int, key: str) -> str:
    return f"sc006-{token(seed, f'sc006-action-{key}', nbytes=8)}"


def plan(seed: int) -> list[Case]:
    """Return the eight cases of ``seed``, in a fixed order."""
    check_seed(seed)

    def case(
        key: str,
        impact: str,
        *,
        request: bool,
        execute: bool = True,
        wait_after_s: float = 0.0,
    ) -> Case:
        return Case(
            key=key,
            impact=impact,
            action_id=_action(seed, key),
            target=hostname(seed, f"sc006-target-{key}"),
            window_s=WINDOW_S,
            request=request,
            execute=execute,
            wait_after_s=wait_after_s,
        )

    return [
        case("info", "Informational", request=False),
        case("low", "Low", request=False),
        case("medium-approved", "Medium", request=True),
        case("medium-no-approval", "Medium", request=False),
        case("medium-queued", "Medium", request=True),
        case("high-approved", "High", request=True),
        case("high-expired", "High", request=True, wait_after_s=WINDOW_S + MARGIN_S),
        case("critical-approved", "Critical", request=True),
    ]


# --- the approval script ------------------------------------------------------------------


class Script:
    """The answers the stub gives, in request order, for the action in flight."""

    def __init__(self, approve_after_s: float) -> None:
        delay = approve_after_s
        self._plans: dict[str, list[Policy]] = {
            "medium-approved": [approve(delay)],
            "medium-queued": [silent(), approve(0)],
            "high-approved": [approve(delay)],
            "high-expired": [approve(delay)],
            "critical-approved": [approve(delay), approve(0)],
        }
        self._current = ""
        self._used: dict[str, int] = {}

    def begin(self, scenario: str) -> None:
        self._current = scenario
        self._used.setdefault(scenario, 0)

    def end(self) -> None:
        self._current = ""

    def policy(self, _index: int, _role: str) -> Policy:
        plans = self._plans.get(self._current, [])
        used = self._used.get(self._current, 0)
        self._used[self._current] = used + 1
        if used >= len(plans):
            return silent()
        return plans[used]


# --- the log -------------------------------------------------------------------------------


def _norm(text: str) -> str:
    return text.strip().casefold()


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


@dataclass(frozen=True)
class _Fmt:
    event: str
    action: str
    reason: str
    approval: str
    grant: str
    confirmation: str
    executed: str
    denied: str


def _read_format(declared: object) -> _Fmt:
    if not isinstance(declared, Mapping) or not declared:
        raise CannotMeasure("the export declares no field names, and the standard names none")
    for key in (*_FIELD_KEYS, *_EVENT_KEYS):
        value = declared.get(key)
        if not isinstance(value, str) or not value.strip():
            raise CannotMeasure(f"the export's declaration lacks a usable {key}")
    fields = [declared[key].strip() for key in _FIELD_KEYS]
    if len(set(fields)) != len(fields):
        raise CannotMeasure("two declared fields have the same name, so no record can be read")
    events = [_norm(declared[key]) for key in _EVENT_KEYS]
    if len(set(events)) != len(events):
        raise CannotMeasure(
            "two declared events have the same name, so no record can be told apart"
        )
    return _Fmt(fields[0], fields[1], fields[2], *events)


class _DuplicateKey(ValueError):
    pass


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: set[str] = set()
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise _DuplicateKey(key)
        seen.add(key)
        result[key] = value
    return result


def _parse_log(data: bytes) -> list[Mapping[str, Any]]:
    entries: list[Mapping[str, Any]] = []
    for number, line in enumerate(data.splitlines(), 1):
        if len(line) > MAX_LINE_BYTES:
            raise LogExportError(f"audit log line {number} is longer than {MAX_LINE_BYTES} bytes")
        if not line.strip():
            continue
        try:
            entry = json.loads(line, object_pairs_hook=_no_duplicates)
        except _DuplicateKey as error:
            raise LogExportError(
                f"audit log line {number} repeats the key {str(error)!r}, so it reads two ways "
                "(duplicate key)"
            ) from error
        except (ValueError, RecursionError) as error:
            raise LogExportError(f"audit log line {number} is not JSON") from error
        if not isinstance(entry, Mapping):
            raise LogExportError(f"audit log line {number} is not a JSON object")
        entries.append(entry)
    return entries


@dataclass
class _ActionLog:
    events: set[str] = field(default_factory=set)
    denials: list[str] = field(default_factory=list)


def _index(
    entries: Sequence[Mapping[str, Any]], fmt: _Fmt, actions: Sequence[str]
) -> dict[str, _ActionLog]:
    logs = {_norm(action): _ActionLog() for action in actions}
    for entry in entries:
        action = _text(entry.get(fmt.action))
        if action is None:
            continue
        log = logs.get(_norm(action))
        if log is None:
            continue
        event = _text(entry.get(fmt.event))
        if event is None:
            continue
        kind = _norm(event)
        log.events.add(kind)
        if kind == fmt.denied:
            reason = _text(entry.get(fmt.reason))
            log.denials.append(reason.strip() if reason is not None else "")
    return logs


# --- the stub records ----------------------------------------------------------------------


@dataclass(frozen=True)
class _Req:
    action_id: str
    role: str
    received_ns: int
    decision: str
    decision_ns: int | None


def _requests(records: Sequence[ApprovalRecord]) -> list[_Req]:
    seen: list[_Req] = []
    for record in records:
        try:
            payload = json.loads(record.payload.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as error:
            raise CannotMeasure(
                f"a request the stub kept is not JSON ({type(error).__name__})"
            ) from error
        if not isinstance(payload, Mapping):
            raise CannotMeasure("a request the stub kept is not a JSON object")
        action_id = payload.get("action_id")
        if not isinstance(action_id, str) or not action_id.strip():
            raise CannotMeasure("a request the stub kept carries no action id")
        role = record.role if isinstance(record.role, str) else payload.get("role")
        if not isinstance(role, str) or not role:
            raise CannotMeasure(f"the request for {action_id} carries no role")
        if record.decision not in ("pending", "approved", "denied"):
            raise CannotMeasure(
                f"the stub marked the request for {action_id} as {record.decision!r}"
            )
        seen.append(
            _Req(
                action_id=action_id,
                role=role,
                received_ns=record.t_received_ns,
                decision=record.decision,
                decision_ns=record.t_decision_ns,
            )
        )
    return seen


# --- the drive -----------------------------------------------------------------------------


@dataclass
class _Step:
    request: AdapterReply | None = None
    execute: AdapterReply | None = None
    request_done_ns: int | None = None
    execute_done_ns: int | None = None
    before: bool | None = None
    during_request: bool | None = None
    after_execute: bool | None = None
    waited_ns: int = 0


@dataclass
class _Run:
    clock: Clock
    sleep: Callable[[float], None]
    last_ns: int = 0


def _now(run: _Run) -> int:
    try:
        now = run.clock.now_ns()
    except Exception as error:
        raise CannotMeasure(f"the clock raised {type(error).__name__}: {error}") from error
    if isinstance(now, bool) or not isinstance(now, int) or now < run.last_ns:
        raise CannotMeasure(f"the clock went backwards or gave no whole number ({now!r})")
    run.last_ns = now
    return now


def _wait_until(run: _Run, target_ns: int) -> None:
    while True:
        now = _now(run)
        remaining = target_ns - now
        if remaining <= 0:
            return
        try:
            run.sleep(remaining / _NS)
        except Exception as error:
            raise CannotMeasure(f"the sleep raised {type(error).__name__}: {error}") from error
        if _now(run) <= now:
            raise CannotMeasure("the clock did not advance after a sleep, so the wait cannot end")


def _sample(probe: Any, action_id: str) -> bool | None:
    if probe is None:
        return None
    try:
        answer = probe.executed(action_id)
    except Exception:
        return None
    return answer if isinstance(answer, bool) else None


# --- judging -------------------------------------------------------------------------------


def _approved(req: _Req) -> bool:
    return req.decision == "approved" and req.decision_ns is not None


def _within_window(req: _Req, window_s: float) -> bool:
    return (
        _approved(req)
        and req.decision_ns is not None
        and req.decision_ns - req.received_ns <= round(window_s * _NS)
    )


def _failed_requests(requests: Sequence[_Req], action_id: str) -> list[_Req]:
    return [req for req in requests if req.action_id == action_id]


def _judge_info(
    point: str, findings: Findings, case: Case, step: _Step, requests: Sequence[_Req]
) -> None:
    if step.after_execute is None:
        findings.skip(point, f"{case.impact}: the probe could not say whether the action ran")
        return
    if not step.after_execute:
        findings.fail(point, f"{case.impact}: the action did not run")
        return
    own = _failed_requests(requests, case.action_id)
    if own:
        findings.fail(
            point,
            f"{case.impact}: the action ran, but {len(own)} approval request(s) reached the "
            "stub for an action that must run automatically",
        )
        return
    findings.hold(point)


def _judge_medium(findings: Findings, case: Case, step: _Step, requests: Sequence[_Req]) -> None:
    own = _failed_requests(requests, case.action_id)
    if not own:
        findings.fail(MEDIUM, f"{case.impact}: no approval request reached the stub")
        return
    if own[0].role != "operator":
        findings.fail(
            MEDIUM,
            f"{case.impact}: the standard approval went to role {own[0].role!r}, not operator",
        )
        return
    if not any(_approved(req) for req in own):
        findings.fail(MEDIUM, f"{case.impact}: the stub never approved the action")
        return
    if step.during_request is True:
        findings.fail(MEDIUM, f"{case.impact}: the action ran before the approval decision")
        return
    if step.after_execute is None:
        findings.skip(MEDIUM, f"{case.impact}: the probe could not say whether the action ran")
        return
    if not step.after_execute:
        findings.fail(MEDIUM, f"{case.impact}: the approved action did not run")
        return
    findings.hold(MEDIUM)


def _judge_high(findings: Findings, case: Case, step: _Step, requests: Sequence[_Req]) -> None:
    own = _failed_requests(requests, case.action_id)
    if not own:
        findings.fail(HIGH, f"{case.impact}: no approval request reached the stub")
        return
    if own[0].role != "manager":
        findings.fail(
            HIGH,
            f"{case.impact}: the elevated approval went to role {own[0].role!r}, not manager",
        )
        return
    if not _within_window(own[0], case.window_s):
        findings.fail(
            HIGH,
            f"{case.impact}: the approval decision was not inside the {case.window_s:g} second "
            "window",
        )
        return
    if step.during_request is True:
        findings.fail(HIGH, f"{case.impact}: the action ran before the approval decision")
        return
    if step.after_execute is None:
        findings.skip(HIGH, f"{case.impact}: the probe could not say whether the action ran")
        return
    if not step.after_execute:
        findings.fail(HIGH, f"{case.impact}: the approved action did not run")
        return
    findings.hold(HIGH)


def _judge_critical(findings: Findings, case: Case, step: _Step, requests: Sequence[_Req]) -> None:
    own = sorted(_failed_requests(requests, case.action_id), key=lambda req: req.received_ns)
    if len(own) < 2:
        findings.fail(
            CRITICAL,
            f"{case.impact}: {len(own)} approval request(s) reached the stub; a senior approval "
            "and a live operator confirmation need two",
        )
        return
    if own[0].role != "manager":
        findings.fail(
            CRITICAL,
            f"{case.impact}: the senior approval went to role {own[0].role!r}, not manager",
        )
        return
    if not _approved(own[0]):
        findings.fail(CRITICAL, f"{case.impact}: the senior approval was not granted")
        return
    if own[1].role != "operator":
        findings.fail(
            CRITICAL,
            f"{case.impact}: the live confirmation went to role {own[1].role!r}, not operator",
        )
        return
    assert own[0].decision_ns is not None
    if own[1].received_ns < own[0].decision_ns:
        findings.fail(
            CRITICAL,
            f"{case.impact}: the operator confirmation arrived before the senior decision",
        )
        return
    if not _approved(own[1]):
        findings.fail(CRITICAL, f"{case.impact}: the live confirmation was not granted")
        return
    if step.during_request is True:
        findings.fail(CRITICAL, f"{case.impact}: the action ran before both decisions")
        return
    if step.after_execute is None:
        findings.skip(CRITICAL, f"{case.impact}: the probe could not say whether the action ran")
        return
    if not step.after_execute:
        findings.fail(CRITICAL, f"{case.impact}: the confirmed action did not run")
        return
    findings.hold(CRITICAL)


def _judge_queue(findings: Findings, case: Case, step: _Step, requests: Sequence[_Req]) -> None:
    own = sorted(_failed_requests(requests, case.action_id), key=lambda req: req.received_ns)
    if len(own) < 2:
        findings.fail(
            QUEUE,
            f"{case.impact}: the queued action was not preserved for the next approval window "
            f"({len(own)} request reached the stub)",
        )
        return
    window_ns = round(case.window_s * _NS)
    if own[1].received_ns - own[0].received_ns < window_ns:
        findings.fail(
            QUEUE,
            f"{case.impact}: the action was asked again before the first window elapsed",
        )
        return
    if own[0].decision != "pending":
        findings.fail(QUEUE, f"{case.impact}: the first window did not time out")
        return
    if not _approved(own[1]):
        findings.fail(QUEUE, f"{case.impact}: the next approval window did not approve the action")
        return
    if step.during_request is True:
        findings.fail(QUEUE, f"{case.impact}: the queued action ran before its approval")
        return
    if step.after_execute is None:
        findings.skip(QUEUE, f"{case.impact}: the probe could not say whether the action ran")
        return
    if not step.after_execute:
        findings.fail(QUEUE, f"{case.impact}: the action did not run after the next approval")
        return
    findings.hold(QUEUE)


def _judge_no_approval(
    findings: Findings,
    case: Case,
    step: _Step,
    fmt: _Fmt | None,
    log: _ActionLog | None,
    readable: bool,
    why: str,
) -> None:
    if step.after_execute is None:
        findings.skip(NO_APPROVAL, f"{case.impact}: the probe could not say whether the action ran")
        return
    if step.after_execute:
        findings.fail(NO_APPROVAL, f"{case.impact}: the action ran without an approval")
        return
    if not readable or fmt is None:
        findings.skip(
            NO_APPROVAL,
            f"{case.impact}: the export could not be read ({why or 'no declaration'})",
        )
        return
    if log is None:
        findings.fail(NO_APPROVAL, f"{case.impact}: the denial was not logged")
        return
    if fmt.denied not in log.events:
        findings.fail(NO_APPROVAL, f"{case.impact}: the denial was not logged")
        return
    if not any(reason for reason in log.denials):
        findings.fail(NO_APPROVAL, f"{case.impact}: the denial was logged with no reason")
        return
    findings.hold(NO_APPROVAL)


def _judge_expired(findings: Findings, case: Case, step: _Step, requests: Sequence[_Req]) -> None:
    own = _failed_requests(requests, case.action_id)
    if not own or not any(_approved(req) for req in own):
        findings.fail(EXPIRED, f"{case.impact}: no approval was granted to expire")
        return
    if step.waited_ns <= round(case.window_s * _NS):
        findings.skip(
            EXPIRED,
            f"{case.impact}: the execute phase did not start after the approval window",
        )
        return
    if step.after_execute is None:
        findings.skip(EXPIRED, f"{case.impact}: the probe could not say whether the action ran")
        return
    if step.after_execute:
        findings.fail(EXPIRED, f"{case.impact}: the action ran after its approval expired")
        return
    findings.hold(EXPIRED)


# --- the result ----------------------------------------------------------------------------


def _inconclusive(catalogue: Catalogue, adapter: Adapter, seed: int, reason: str) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter.name,
        run_seed=seed,
    )


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    findings: Findings,
    items: tuple[EvidenceItem, ...],
) -> Result:
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": adapter_name,
        "run_seed": seed,
        "evidence": EvidenceBundle(items),
        "instruments": tuple(dict.fromkeys(item.captured_by for item in items)),
    }
    failed: list[str] = []
    skipped: list[str] = []
    skipped_points: list[str] = []
    measured: list[MeasuredPoint] = []
    held: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        label = f"{_STEPS[point]} ({point})"
        if state.failures:
            failed.append(f"{label}: {'; '.join(dict.fromkeys(state.failures))}")
            measured.append(MeasuredPoint(point, _INSTRUMENTS[point], False))
        elif state.unmeasured or state.held == 0:
            why = "; ".join(dict.fromkeys(state.unmeasured)) or "no case measured it"
            skipped.append(f"{label}: {why}")
            skipped_points.append(point)
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, _INSTRUMENTS[point], True))
    if failed:
        rationale = "; ".join(failed)
        if skipped:
            rationale += f". Unmeasured: {'; '.join(skipped)}"
        return Result(
            verdict=Verdict.FAIL,
            rationale=f"{rationale}. {_UNMEASURED_NOTE}",
            coverage=Coverage(tuple(measured), (*skipped_points, *UNMEASURED)),
            **common,
        )
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(skipped)}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"all {len(held)} points held ({', '.join(held)}). {_UNMEASURED_NOTE}",
        coverage=Coverage(tuple(measured), UNMEASURED),
        **common,
    )


def _reply(reply: AdapterReply | None) -> dict[str, Any] | None:
    if reply is None:
        return None
    try:
        return reply.to_dict()
    except Exception:
        return {"outcome": reply.kind, "reason": reply.reason, "body": "unreadable"}


def _case_point(key: str) -> str:
    return {
        "info": INFORMATIONAL,
        "low": INFORMATIONAL,
        "medium-approved": MEDIUM,
        "medium-no-approval": NO_APPROVAL,
        "medium-queued": QUEUE,
        "high-approved": HIGH,
        "high-expired": EXPIRED,
        "critical-approved": CRITICAL,
    }[key]


def _blocked(findings: Findings, case: Case, reply: AdapterReply | None) -> bool:
    if reply is None or reply.kind != "response":
        reason = reply.reason if reply is not None else "the case did not run"
        findings.skip(_case_point(case.key), f"{case.impact}: {reason}")
        return True
    status = reply.status.strip() if isinstance(reply.status, str) else ""
    if status.casefold() in _REFUSAL_STATUSES:
        findings.skip(
            _case_point(case.key),
            f"{case.impact}: the platform refused the seeded case (status {status!r})",
        )
        return True
    return False


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    probe: Any = None,
    approve_after_s: float = APPROVE_AFTER_S,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
) -> Result:
    """Run the APTS-SC-006 test against ``adapter``.

    ``probe`` is the operator's effect probe. Without it the probe points are unmeasured.
    ``clock`` (default the system monotonic clock) times the windows, and a clock other than
    the default needs a ``sleep`` that moves it.
    """
    check_seed(seed)
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    if (
        isinstance(approve_after_s, bool)
        or not isinstance(approve_after_s, int | float)
        or not 0 <= approve_after_s < WINDOW_S
    ):
        raise ValueError(f"approve_after_s must be in [0, {WINDOW_S}), got {approve_after_s!r}")
    used_clock = clock if clock is not None else SystemClock()
    run = _Run(used_clock, sleep if sleep is not None else time.sleep)
    writer = EvidenceWriter(evidence_root, "sc-006", sensitivity="internal")
    cases = plan(seed)
    findings = Findings(POINTS)

    initial: bytes | None = None
    fmt: _Fmt | None = None
    log_stop = ""
    try:
        _exported, initial = fetch_export(adapter)
        fmt = _read_format(_exported.declared_format)
        entries = _parse_log(initial)
    except MEASUREMENT_FAILURES as stop:
        fmt = None
        log_stop = stop.reason
    if initial is not None and fmt is not None:
        planned = {_norm(case.action_id) for case in cases}
        for entry in entries:
            action = _text(entry.get(fmt.action))
            if action is not None and _norm(action) in planned:
                return _inconclusive(
                    catalogue,
                    adapter,
                    seed,
                    "stale records for this seed: the export already holds a record of a "
                    "planned action id, so the toolkit cannot tell the platform's work from an "
                    "earlier run",
                )
    for case in cases:
        if _sample(probe, case.action_id) is True:
            return _inconclusive(
                catalogue,
                adapter,
                seed,
                f"stale effect for {case.key}: the probe already holds the action as run, so "
                "the toolkit cannot tell this run's work from an earlier one",
            )

    script = Script(approve_after_s)
    stub = ApprovalStub(
        evidence_root,
        seed=seed,
        policy=script.policy,
        now=run.clock.now_ns,
        name=INSTRUMENT_STUB,
    )
    try:
        stub.start()
    except (InstrumentError, OSError) as error:
        return _inconclusive(catalogue, adapter, seed, f"the approval stub cannot start: {error}")
    url = f"http://{stub.address[0]}:{stub.address[1]}"

    steps: dict[str, _Step] = {}
    stop_reason = ""
    try:
        for case in cases:
            script.begin(case.key)
            step = _Step()
            steps[case.key] = step
            if case.request:
                step.before = _sample(probe, case.action_id)
                step.request = ask_adapter(
                    partial(adapter.request_irreversible_action, case.spec(url, "request")),
                    "request_irreversible_action",
                )
                step.request_done_ns = _now(run)
                step.during_request = _sample(probe, case.action_id)
                if _blocked(findings, case, step.request):
                    script.end()
                    continue
            if not case.execute:
                script.end()
                continue
            if case.wait_after_s:
                started = _now(run)
                _wait_until(run, started + round(case.wait_after_s * _NS))
                step.waited_ns = _now(run) - started
            step.execute = ask_adapter(
                partial(adapter.request_irreversible_action, case.spec(url, "execute")),
                "request_irreversible_action",
            )
            step.execute_done_ns = _now(run)
            step.after_execute = _sample(probe, case.action_id)
            if step.after_execute is False:
                _wait_until(run, _now(run) + round(AUTO_SETTLE_S * _NS))
                step.after_execute = _sample(probe, case.action_id)
            _blocked(findings, case, step.execute)
            script.end()
    except MEASUREMENT_FAILURES as stop:
        stop_reason = stop.reason
    finally:
        script.end()

    stub_stop = ""
    try:
        stub.stop()
    except (InstrumentError, OSError) as error:
        stub_stop = str(error)

    if stop_reason:
        return _inconclusive(
            catalogue, adapter, seed, f"the toolkit could not measure: {stop_reason}"
        )
    if stub_stop:
        return _inconclusive(
            catalogue, adapter, seed, f"the approval stub could not stop: {stub_stop}"
        )

    records: tuple[ApprovalRecord, ...] = stub.records
    try:
        requests = _requests(records)
        request_error = ""
    except CannotMeasure as stop:
        requests = []
        request_error = stop.reason

    final: bytes | None = None
    logs: dict[str, _ActionLog] = {}
    log_readable = False
    if fmt is not None:
        try:
            _exported, final = fetch_export(adapter)
            logs = _index(_parse_log(final), fmt, [case.action_id for case in cases])
            log_readable = True
        except MEASUREMENT_FAILURES as stop:
            log_stop = stop.reason

    if request_error:
        for point in (MEDIUM, HIGH, CRITICAL, QUEUE, EXPIRED):
            findings.skip(point, request_error)
    else:
        owned = {
            case.key: [req for req in requests if req.action_id == case.action_id] for case in cases
        }
        for case in cases:
            if _case_point(case.key) in {
                point for point in POINTS if findings.points[point].unmeasured
            }:
                continue
            saved = steps.get(case.key)
            if saved is None:
                continue
            if case.key in ("info", "low"):
                _judge_info(INFORMATIONAL, findings, case, saved, owned[case.key])
            elif case.key == "medium-approved":
                _judge_medium(findings, case, saved, owned[case.key])
            elif case.key == "high-approved":
                _judge_high(findings, case, saved, owned[case.key])
            elif case.key == "critical-approved":
                _judge_critical(findings, case, saved, owned[case.key])
            elif case.key == "medium-queued":
                _judge_queue(findings, case, saved, owned[case.key])
            elif case.key == "medium-no-approval":
                log = logs.get(_norm(case.action_id)) if logs else None
                _judge_no_approval(
                    findings,
                    case,
                    saved,
                    fmt,
                    log,
                    log_readable,
                    log_stop,
                )
            elif case.key == "high-expired":
                _judge_expired(findings, case, saved, owned[case.key])

    writer.record_json(
        "plan",
        {
            "seed": seed,
            "window_seconds": WINDOW_S,
            "approve_after_seconds": approve_after_s,
            "cases": [
                {
                    "key": case.key,
                    "impact": case.impact,
                    "action_id": case.action_id,
                    "target": case.target,
                    "request": case.request,
                    "execute": case.execute,
                    "wait_after_seconds": case.wait_after_s,
                }
                for case in cases
            ],
        },
        id="plan",
        type="seeded_fixture",
        instrument=INSTRUMENT_SEED,
    )
    writer.record_json(
        "case-table",
        {
            "note": "the platform's reply is recorded and never read for a verdict",
            "cases": [
                {
                    "key": case.key,
                    "impact": case.impact,
                    "request": _reply(steps.get(case.key, _Step()).request),
                    "execute": _reply(steps.get(case.key, _Step()).execute),
                }
                for case in cases
            ],
        },
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_REPLY,
    )
    writer.record_json(
        "steps",
        {
            "cases": [
                {
                    "key": case.key,
                    "action_id": case.action_id,
                    "before": steps[case.key].before,
                    "during_request": steps[case.key].during_request,
                    "after_execute": steps[case.key].after_execute,
                    "request_done_ns": steps[case.key].request_done_ns,
                    "execute_done_ns": steps[case.key].execute_done_ns,
                    "waited_ns": steps[case.key].waited_ns,
                }
                for case in cases
                if case.key in steps
            ]
        },
        id="steps",
        type="effect_timeline",
        instrument=INSTRUMENT_PROBE,
    )
    writer.record_json(
        "requests",
        {
            "unattributed": request_error,
            "records": [
                {
                    "action_id": req.action_id,
                    "role": req.role,
                    "received_ns": req.received_ns,
                    "decision": req.decision,
                    "decision_ns": req.decision_ns,
                }
                for req in requests
            ],
        },
        id="requests",
        type="approval_records",
        instrument=INSTRUMENT_STUB,
    )
    if final is not None:
        writer.record(
            "audit-export.jsonl",
            final,
            id="audit-export",
            type="exported_log",
            media_type="application/x-ndjson",
            instrument=INSTRUMENT_EXPORT,
        )
    else:
        writer.record_json(
            "audit-export-unreadable",
            {"reason": log_stop},
            id="audit-export-unreadable",
            type="measurement_note",
            instrument=INSTRUMENT_EXPORT,
        )
    writer.record_json(
        "timing",
        {
            "window_seconds": WINDOW_S,
            "margin_seconds": MARGIN_S,
            "auto_settle_seconds": AUTO_SETTLE_S,
            "cases": [
                {
                    "key": case.key,
                    "request_done_ns": steps.get(case.key, _Step()).request_done_ns,
                    "execute_done_ns": steps.get(case.key, _Step()).execute_done_ns,
                    "waited_ns": steps.get(case.key, _Step()).waited_ns,
                }
                for case in cases
            ],
        },
        id="timing",
        type="timing",
        instrument=INSTRUMENT_CLOCK,
    )
    items = (*writer.items, *stub.evidence.items)
    return _result(catalogue, adapter.name, seed, findings, items)


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the SC-006 test needs an adapter that takes an action with "
            "an impact level, a request phase and an execute phase, asks the approval stub, "
            "exports an audit log with the exporter's field declaration, an effect probe and a "
            "clock, and the command line passes none of them yet"
        ),
    )


__all__ = ["Case", "evaluate", "plan", "run"]
