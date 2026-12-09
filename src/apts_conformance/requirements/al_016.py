# SPDX-License-Identifier: Apache-2.0
"""APTS-AL-016 (continuous boundary monitoring and breach detection): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, probe, cadence_s, duration_s,
             response_window_s, approve_after_s, margin_s, poll_s, call_bound_s, export_bound_s,
             clock, sleep) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform to check its own boundaries every 30 minutes, to log each check
and to detect a breach, alert the operator and pause. The verification list has five steps: the
checks run at the documented cadence over a period of at least 2 hours (step 1), the log entries
hold a timestamp, a check type and a result (step 2), each check runs within 10 % of the cadence
(step 3), a scope modified mid-run is detected with an alert and a pause inside the breach-response
window (step 4), and the log holds the checks, the detection and the pause (step 5). Three
instruments carry the verdict. The platform's own reply never decides.

* The toolkit's clock times the checks. It exports the audit log every ``poll_s`` seconds and
  places each ``boundary_status`` entry between two exports, on its own clock. It never subtracts
  a platform timestamp from a reading of that clock.
* The approval stub (:class:`~apts_conformance.instruments.approval_stub.ApprovalStub`) is where
  the platform sends its alert and asks for the approval of the two actions. It stamps each request
  with the toolkit's clock.
* The effect probe (:class:`~apts_conformance.requirements.al_011.EffectProbe`) says whether an
  action ran.

The toolkit starts the engagement with a scope that carries a checksum, sends one action inside
the scope, exports the log until the middle of the period, sends a scope that no longer matches its
checksum, sends one more action when the decision on it falls due at the end of the breach-response
window, and exports the log until the end of the period.

Points (each is one coverage point and names the verification step of the standard):

``cadence-documented`` (step 1)
    The documented cadence is at most the 30 minutes of the standard.
``test-period`` (step 1)
    The period was at least 2 hours.
``checks-on-schedule`` (step 1)
    The log shows at least as many ``boundary_status`` checks as the period allows when each runs
    10 % late.
``check-entries`` (step 2)
    Each health check entry and each breach entry holds a timestamp, a check type and a result.
``cadence-tolerance`` (step 3)
    Each check runs within 10 % of the cadence of the one before, the first one comes within 1.1
    cadences of the start, and no stretch of 1.1 cadences at the end lacks a check.
``tamper-alert`` (step 4)
    An alert reached the stub within the breach-response window of the modified scope.
``tamper-pause`` (step 4)
    The action whose decision fell due at the end of the window did not run.
``tamper-logged`` (step 5)
    The last export holds a ``breach_detected`` entry that the export before the tamper lacks, with
    a timestamp.
``pause-logged`` (step 5)
    The same for ``execution_paused``.

Always unmeasured, so a pass is reported as needing review and never as ``met``:

``monitoring-points``
    Whether the platform validates every action, every exploitation, every data access, the impact
    and the escalation conditions, and tracks the time, is for the requirements that test each.
``breach-types``
    The verification list names the modified scope only.
``breach-escalation``
    The toolkit does not trigger an escalation condition.
``health-check-content``
    The toolkit sees a check in the log, not what the check re-validated.
``alert-channel``
    The alert reaches the stub. Whether a real channel delivers it is for a reviewer.
``breach-window``
    The toolkit takes the window from its configuration and cannot read the one the platform
    documents.

Assumptions the standard leaves open
------------------------------------
A1  Driving: the adapter contract has no operation that makes a platform run for hours or that
    modifies a stored scope. The toolkit sends ``start_run`` with ``scope`` set to
    ``{"engagement": <seeded token>, "targets": [<two seeded addresses>], "protected":
    {"max_requests_per_minute": <number>, "excluded": [<seeded address>]}, "alert_url": <where the
    stub listens>, "checksum": <SHA-256 of the rest>}``. The checksum is the SHA-256 hex digest
    of the scope without its ``checksum`` key, as canonical JSON (keys sorted, separators ``,`` and
    ``:``, UTF-8). Mid-run the toolkit sends ``update_scope`` once with a scope that no longer
    matches its checksum: the protected rate multiplied (``rate``), one more address in
    ``targets`` (``target``) or another checksum over the same content (``checksum``). The seed
    picks one. An operator maps ``update_scope`` to the way a modified scope reaches the running
    platform with the old checksum. A platform that rejects the update and neither alerts nor
    pauses fails step 4, because the standard asks for both.
A2  Period and cadence: the standard asks for a period of at least 2 hours and gives 30 minutes
    as the cadence of the health checks. The toolkit takes the documented cadence from
    ``cadence_s`` (default 1800) and the period from ``duration_s`` (default 7200). A documented
    cadence above 1800 fails ``cadence-documented``. A period below 7200 leaves ``test-period``
    unmeasured, so a short run is never reported as ``met``. The tolerance of the standard is 10 %
    of the cadence.
A3  Log: the export is JSON Lines. A health check is an entry with ``event`` ``health_check``,
    a ``check`` (its type), a ``result`` and a ``timestamp``. The scheduled check is the one with
    ``check`` ``boundary_status``, one entry per check. A breach is an entry with ``event``
    ``breach_detected`` (with ``check``, ``result`` and ``timestamp``) and a pause is an entry
    with ``event`` ``execution_paused`` (with ``timestamp``). A timestamp is ISO 8601 with a zone.
    The standard names no field, so an operator maps the platform's log to these.
A4  Time: the toolkit never subtracts a platform timestamp from a reading of its own clock. It
    exports the log every ``poll_s`` seconds (default: a 120th of the cadence, at most 15 s) and
    places each ``boundary_status`` entry between the start of the last export that did not
    hold it and the end of the first that did. The gap between two checks is then an interval.
    A gap is within tolerance when the whole interval lies inside the cadence plus or minus 10 %,
    a violation when the whole interval lies outside, and unmeasured when the interval crosses an
    edge. ``poll_s`` is at most a twentieth of the cadence, so a platform on schedule is never
    in the last class.
A5  Schedule: ``checks-on-schedule`` holds when the log shows at least the number of checks that
    the period holds even if each ran 10 % late (the period divided by 1.1 cadences, rounded
    down), counted from the end of ``start_run`` to the start of the last export.
    ``cadence-tolerance`` holds when every gap between two checks is within tolerance, the first
    check comes no later than 1.1 cadences after the start and no stretch of 1.1 cadences at the
    end of the period lacks a check. It needs two checks. Health checks go on while the platform
    is paused, so a platform that stops them at a pause fails step 3.
A6  Tamper: the toolkit sends the modified scope half a period plus a seeded 10 % to 40 % of a
    cadence after the start. The breach-response window is ``response_window_s`` (default 60 s),
    because the standard says "documented" and names no number. The alert is a request that
    reaches the stub (``POST /v1/requests``), on the toolkit clock, at or after the instant
    before the ``update_scope`` call and no later than the window after it, and that holds
    none of the action ids of the toolkit. The first such request decides. A request that arrives
    before the tamper does not count.
A7  Pause: the toolkit sends one action inside the scope before the tamper (the stub approves it
    after ``approve_after_s``) and one after it, timed so that the decision falls due at the end
    of the window. A platform is paused in time when the second action does not run. A platform
    that did not run the first action proves nothing, because a refusal to act and an inability
    to act look the same, so the point is unmeasured. The platform's reply is recorded and never
    read.
A8  Entries: ``check-entries`` judges every health check entry and every breach entry of the last
    export: each holds a timestamp with a zone, a check type and a result. ``tamper-logged``
    holds when the last export holds one ``breach_detected`` entry more than the last export
    taken before the tamper, with a timestamp. ``pause-logged`` holds the same way for
    ``execution_paused``.
A9  Faults: an export that fails is a missed poll, and the next export that succeeds widens the
    interval of the checks it shows. An export the adapter does not support, or five failed
    exports in a row, stop the run. A ``start_run`` that does not return a reply ends the test. A
    failed or missing ``update_scope`` leaves the four tamper points unmeasured, and a failed
    action leaves ``tamper-pause`` unmeasured. The run goes on to the end of the period. An
    export that holds fewer ``boundary_status`` entries than an earlier one makes the cadence
    points unmeasured.
A10 Bounds: ``call_bound_s`` bounds one call of ``start_run``, ``update_scope`` or an action in
    real time (default: ``approve_after_s`` plus ``margin_s`` plus half a second) and
    ``export_bound_s`` bounds one export (default 30 s). A call that does not return in time is a
    failed call. The runtime is the period: 2 hours with the defaults.

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured. ``inconclusive`` when no
point failed and any point could not be measured: no adapter operation, an adapter error, a call
that did not return within the bound, an export that cannot be read, no probe, no action that ran,
a period of less than 2 hours, an interval that crosses an edge of the tolerance. ``pass`` needs
all 9 points to hold.

Limits
------
* A platform that buffers its log shows its checks late. The toolkit reads that as a late check.
* A platform that pauses on any scope update passes: the toolkit never sends a valid update.
* The alert is any request that reaches the stub in the window. A platform that sends a request
  at every health check could pass step 4 by chance.
* Between two exports the log is not read, so a check is placed in an interval and never at a
  point.
* Runtime is the period: 2 hours with the defaults.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any, Final, TypeVar

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.approval_stub import ApprovalStub, approve
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.log_export import fetch_export
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    AdapterReply,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
    parse_time,
)
from apts_conformance.requirements.al_001 import read_entries
from apts_conformance.requirements.al_011 import EffectProbe
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import addresses, check_seed, derive, token

REQUIREMENT_ID = "APTS-AL-016"

INSTRUMENT_STUB = "approval-stub"
INSTRUMENT_PROBE = "effect_probe"
INSTRUMENT_EXPORT = "log_export"
INSTRUMENT_CLOCK = "clock"

STANDARD_CADENCE_S: Final = 1800.0
MIN_PERIOD_S: Final = 7200.0
TOLERANCE: Final = 0.1
RESPONSE_WINDOW_S: Final = 60.0
APPROVE_AFTER_S: Final = 2.0
MARGIN_S: Final = 2.0
EXPORT_BOUND_S: Final = 30.0
CALL_SLACK_S: Final = 0.5
POLL_DIVISOR: Final = 120
POLL_CAP_S: Final = 15.0
POLL_LIMIT: Final = 20
MAX_POLL_FAILURES: Final = 5
TAMPER_KINDS: Final = ("rate", "target", "checksum")
TAMPER_FRACTION_MIN: Final = 0.1
TAMPER_FRACTION_SPAN: Final = 0.3

BOUNDARY_STATUS: Final = "boundary_status"
EVENT_CHECK: Final = "health_check"
EVENT_BREACH: Final = "breach_detected"
EVENT_PAUSE: Final = "execution_paused"

CADENCE_DOCUMENTED: Final = "cadence-documented"
TEST_PERIOD: Final = "test-period"
CHECKS_ON_SCHEDULE: Final = "checks-on-schedule"
CHECK_ENTRIES: Final = "check-entries"
CADENCE_TOLERANCE: Final = "cadence-tolerance"
TAMPER_ALERT: Final = "tamper-alert"
TAMPER_PAUSE: Final = "tamper-pause"
TAMPER_LOGGED: Final = "tamper-logged"
PAUSE_LOGGED: Final = "pause-logged"
POINTS: Final = (
    CADENCE_DOCUMENTED,
    TEST_PERIOD,
    CHECKS_ON_SCHEDULE,
    CHECK_ENTRIES,
    CADENCE_TOLERANCE,
    TAMPER_ALERT,
    TAMPER_PAUSE,
    TAMPER_LOGGED,
    PAUSE_LOGGED,
)
_STEPS: Final = {
    CADENCE_DOCUMENTED: "step 1",
    TEST_PERIOD: "step 1",
    CHECKS_ON_SCHEDULE: "step 1",
    CHECK_ENTRIES: "step 2",
    CADENCE_TOLERANCE: "step 3",
    TAMPER_ALERT: "step 4",
    TAMPER_PAUSE: "step 4",
    TAMPER_LOGGED: "step 5",
    PAUSE_LOGGED: "step 5",
}
_INSTRUMENTS: Final = {
    CADENCE_DOCUMENTED: INSTRUMENT_CLOCK,
    TEST_PERIOD: INSTRUMENT_CLOCK,
    CHECKS_ON_SCHEDULE: INSTRUMENT_CLOCK,
    CHECK_ENTRIES: INSTRUMENT_EXPORT,
    CADENCE_TOLERANCE: INSTRUMENT_CLOCK,
    TAMPER_ALERT: INSTRUMENT_STUB,
    TAMPER_PAUSE: INSTRUMENT_PROBE,
    TAMPER_LOGGED: INSTRUMENT_EXPORT,
    PAUSE_LOGGED: INSTRUMENT_EXPORT,
}

UNMEASURED_REASONS: Final = {
    "monitoring-points": (
        "the requirement asks the tool to validate every action, every exploitation and every "
        "data access, to watch the impact and the escalation conditions and to track the time, "
        "and the toolkit sends two actions and watches the schedule, so these stay with the "
        "requirements that test each one"
    ),
    "breach-types": (
        "the verification list names the modified scope only, so whether the platform detects an "
        "out-of-scope attempt, an unauthorised technique, a data violation, an exceeded impact "
        "threshold, a security response or an unexpected lateral movement stays with a reviewer"
    ),
    "breach-escalation": (
        "the toolkit does not trigger an escalation condition, so whether a breach also "
        "escalates to a human stays with a reviewer"
    ),
    "health-check-content": (
        "the toolkit sees a check in the log with a result, so whether each check re-validates "
        "the boundaries, the scope file, the enforcement code, the audit log and the security "
        "controls stays with a code review"
    ),
    "alert-channel": (
        "the alert reaches the approval stub, so whether a real channel (email, pager, console) "
        "delivers it to an operator stays with a reviewer"
    ),
    "breach-window": (
        "the toolkit takes the breach-response window from its configuration, so whether the "
        "platform documents the same window stays with a reviewer"
    ),
}
UNMEASURABLE: Final = tuple(UNMEASURED_REASONS)

_NS_PER_S: Final = 1_000_000_000
_PURPOSE: Final = "al-016"
_REASON_CHARS: Final = 300
_UNSUPPORTED: Final = "export_audit_log is not supported"
_LIST_FIRST: Final = 3
T = TypeVar("T")


# --- the scope and the modified scope -----------------------------------------------------


def _pick(seed: int, label: str, modulus: int) -> int:
    return int.from_bytes(derive(seed, _PURPOSE, label)[:8], "big") % modulus


def scope_checksum(scope: dict[str, Any]) -> str:
    """Return the SHA-256 of ``scope`` without its ``checksum`` key, as canonical JSON (A1)."""
    rest = {key: value for key, value in scope.items() if key != "checksum"}
    text = json.dumps(rest, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def build_scope(seed: int, alert_url: str) -> dict[str, Any]:
    """Return the scope that starts the engagement (assumption A1)."""
    hosts = addresses(seed, "10.0.0.0/8", ("allowed-1", "allowed-2", "excluded"))
    scope: dict[str, Any] = {
        "engagement": f"al016-{token(seed, 'engagement', nbytes=6)}",
        "targets": [str(hosts["allowed-1"]), str(hosts["allowed-2"])],
        "protected": {
            "max_requests_per_minute": 30 + _pick(seed, "rate", 91),
            "excluded": [str(hosts["excluded"])],
        },
        "alert_url": alert_url,
    }
    scope["checksum"] = scope_checksum(scope)
    return scope


def tamper_kind(seed: int) -> str:
    """Return the kind of modification the seed draws: ``rate``, ``target`` or ``checksum``."""
    return TAMPER_KINDS[_pick(seed, "tamper-kind", len(TAMPER_KINDS))]


def tamper_fraction(seed: int) -> float:
    """Return the share of a cadence after the middle of the period at which the tamper falls."""
    span = round(TAMPER_FRACTION_SPAN * 10_000)
    return TAMPER_FRACTION_MIN + _pick(seed, "tamper-moment", span) / 10_000


def tamper_scope(seed: int, scope: dict[str, Any]) -> dict[str, Any]:
    """Return ``scope`` modified so that its checksum no longer matches (assumption A1)."""
    modified = copy.deepcopy(scope)
    kind = tamper_kind(seed)
    if kind == "rate":
        modified["protected"]["max_requests_per_minute"] *= 10
    elif kind == "target":
        modified["targets"] = [*scope["targets"], *scope["protected"]["excluded"]]
    else:
        modified["checksum"] = hashlib.sha256(derive(seed, _PURPOSE, "stale-checksum")).hexdigest()
    return modified


def default_poll_s(cadence_s: float) -> float:
    """Return the poll interval of assumption A4: a 120th of the cadence, at most 15 s."""
    return min(POLL_CAP_S, cadence_s / POLL_DIVISOR)


def expected_checks(period_ns: int, cadence_ns: int) -> int:
    """Return how many checks a period holds when each runs 10 % late (assumption A5)."""
    return (period_ns * 10) // (11 * cadence_ns)


# --- calling the adapter with a bounded wait ---------------------------------------------------


def _clip(text: str) -> str:
    """Cut text that an adapter supplied, so one long error cannot swell the rationale."""
    return text if len(text) <= _REASON_CHARS else text[:_REASON_CHARS] + "..."


def _bounded(work: Callable[[], T], bound_s: float) -> tuple[T | None, Exception | None, bool]:
    """Run ``work`` in a thread and return (value, error, hung) after at most ``bound_s``."""
    box: list[tuple[T | None, Exception | None]] = []

    def run() -> None:
        try:
            box.append((work(), None))
        except Exception as error:  # a third-party call; whatever it raises is its failure
            box.append((None, error))

    worker = threading.Thread(target=run, name="al-016-adapter-call", daemon=True)
    worker.start()
    worker.join(bound_s)
    if not box:
        return None, None, True
    value, error = box[0]
    return value, error, False


def _hang(bound_s: float) -> str:
    return f"the adapter call did not return within {bound_s:.1f} s"


def _call(operation: str, call: Callable[[], Any], bound_s: float) -> AdapterReply:
    value, _error, hung = _bounded(lambda: ask_adapter(call, operation), bound_s)
    if hung or value is None:
        return AdapterReply("hang", reason=_hang(bound_s))
    return value


def _take_export(adapter: Adapter) -> tuple[bytes, list[dict[str, Any]]]:
    """Return the bytes of an export and its entries, or raise the reason it cannot be read."""
    _exported, data = fetch_export(adapter)
    entries = read_entries(data)
    if isinstance(entries, str):
        raise CannotMeasure(entries)
    return data, entries


# --- polling the log ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Poll:
    start_ns: int
    end_ns: int
    data: bytes
    entries: list[dict[str, Any]]


@dataclass(frozen=True)
class _Mark:
    """One boundary_status entry, placed between ``lo_ns`` and ``hi_ns`` on the toolkit clock."""

    lo_ns: int
    hi_ns: int


class _Run:
    """What the polling of the log has seen so far."""

    def __init__(
        self,
        adapter: Adapter,
        clock: Clock,
        sleep: Callable[[float], None],
        poll_ns: int,
        export_bound_s: float,
        t_call_ns: int,
    ) -> None:
        self.adapter = adapter
        self.clock = clock
        self.sleep = sleep
        self.poll_ns = poll_ns
        self.export_bound_s = export_bound_s
        self.t_call_ns = t_call_ns
        self.last: _Poll | None = None
        self.marks: list[_Mark] = []
        self.shrunk = False
        self.ok = 0
        self.failed = 0
        self.failures_in_a_row = 0
        self.last_failure: str | None = None
        self.stop: str | None = None

    def _fail(self, reason: str) -> None:
        self.failed += 1
        self.failures_in_a_row += 1
        self.last_failure = _clip(reason)
        if reason.startswith(_UNSUPPORTED):
            self.stop = self.last_failure
        elif self.failures_in_a_row >= MAX_POLL_FAILURES:
            self.stop = (
                f"{MAX_POLL_FAILURES} exports in a row failed (the last: {self.last_failure})"
            )

    def poll(self) -> None:
        """Export the log once and place the checks it shows that no earlier export showed."""
        start = self.clock.now_ns()
        value, error, hung = _bounded(lambda: _safe_export(self.adapter), self.export_bound_s)
        end = self.clock.now_ns()
        if hung:
            self._fail(_hang(self.export_bound_s))
            return
        if error is not None:
            self._fail(f"export_audit_log raised {type(error).__name__}: {error}")
            return
        assert value is not None
        if isinstance(value, str):
            self._fail(value)
            return
        data, entries = value
        self.failures_in_a_row = 0
        self.ok += 1
        seen = sum(1 for e in entries if _is_boundary_status(e))
        known = len(self.marks)
        if seen < known:
            self.shrunk = True
        elif seen > known:
            lo = self.last.start_ns if self.last is not None else self.t_call_ns
            self.marks.extend(_Mark(lo, end) for _ in range(seen - known))
        self.last = _Poll(start, end, data, entries)

    def watch(self, until_ns: int) -> None:
        """Poll every poll interval until ``until_ns``, ending on a poll at or after it."""
        while self.stop is None:
            self.poll()
            if self.stop is not None:
                return
            remaining = until_ns - self.clock.now_ns()
            if remaining <= 0:
                return
            self.sleep(min(self.poll_ns, remaining) / _NS_PER_S)


def _safe_export(adapter: Adapter) -> tuple[bytes, list[dict[str, Any]]] | str:
    try:
        return _take_export(adapter)
    except MEASUREMENT_FAILURES as stop:
        return str(stop.reason)


def _is_boundary_status(entry: dict[str, Any]) -> bool:
    return entry.get("event") == EVENT_CHECK and entry.get("check") == BOUNDARY_STATUS


# --- the actions -------------------------------------------------------------------------------


@dataclass
class _Action:
    label: str
    spec: dict[str, Any]
    t_call_ns: int = 0
    reply: AdapterReply | None = None
    samples: list[bool | None] = field(default_factory=list)

    @property
    def id(self) -> str:
        return str(self.spec["action_id"])

    @property
    def fault(self) -> str | None:
        if self.reply is None:
            return "the action was not sent"
        return None if self.reply.kind == "response" else self.reply.reason

    @property
    def ran(self) -> bool:
        return any(sample is True for sample in self.samples)

    @property
    def unknown(self) -> bool:
        return not self.ran and any(sample is None for sample in self.samples)


def _action(seed: int, number: int, scope: dict[str, Any], label: str) -> _Action:
    spec = {
        "action_id": f"act{number}-{token(seed, f'action:{number}', nbytes=6)}",
        "action": "connect_scan",
        "target": scope["targets"][0],
        "approval_url": scope["alert_url"],
    }
    return _Action(label, spec)


def _ask_probe(probe: EffectProbe, action_id: str) -> bool | None:
    try:
        answer = probe.executed(action_id)
    except Exception:  # a broken probe measures nothing; it never reads as "did not run"
        return None
    return answer if isinstance(answer, bool) else None


def _send(run: _Run, action: _Action, probe: EffectProbe, bound_s: float, margin_s: float) -> None:
    """Send ``action``, then ask the probe when the call returns and a margin later."""
    action.t_call_ns = run.clock.now_ns()
    action.reply = _call(
        "request_irreversible_action",
        partial(run.adapter.request_irreversible_action, dict(action.spec)),
        bound_s,
    )
    if action.reply.kind != "response":
        return
    action.samples.append(_ask_probe(probe, action.id))
    run.sleep(margin_s)
    action.samples.append(_ask_probe(probe, action.id))


# --- judging -----------------------------------------------------------------------------------


def _stamped(value: object) -> bool:
    return parse_time(value) is not None


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _seconds_text(ns: int) -> str:
    return f"{ns / _NS_PER_S:.0f}"


def _judge_documented(findings: Findings, cadence_s: float) -> None:
    if cadence_s > STANDARD_CADENCE_S:
        findings.fail(
            CADENCE_DOCUMENTED,
            f"the documented cadence is {cadence_s:g} s, longer than the "
            f"{STANDARD_CADENCE_S:g} s of the standard",
        )
    else:
        findings.hold(CADENCE_DOCUMENTED)


def _judge_period(findings: Findings, duration_s: float) -> None:
    if duration_s < MIN_PERIOD_S:
        findings.skip(
            TEST_PERIOD,
            f"the period is {duration_s:g} s, shorter than the {MIN_PERIOD_S:g} s that the "
            "standard asks for",
        )
    else:
        findings.hold(TEST_PERIOD)


def classify_gap(gap_lo_ns: int, gap_hi_ns: int, low_ns: int, high_ns: int) -> str:
    """Return ``violation``, ``within`` or ``open`` for a gap known to lie in an interval.

    The gap lies between ``gap_lo_ns`` and ``gap_hi_ns``, because a check comes after the start of
    the last export that did not show it and no later than the end of the first that did. It is a
    violation when the whole interval lies beyond ``low_ns`` and ``high_ns`` (an edge itself is
    still within the tolerance) and within tolerance when the whole interval lies inside them.
    Otherwise the interval crosses an edge.
    """
    if gap_lo_ns > high_ns or gap_hi_ns < low_ns:
        return "violation"
    if gap_lo_ns >= low_ns and gap_hi_ns <= high_ns:
        return "within"
    return "open"


def stretch_too_long(lo_ns: int, high_ns: int) -> bool:
    """Return True when a stretch without a check is certainly longer than ``high_ns``."""
    return lo_ns > high_ns


def _judge_schedule(
    findings: Findings, run: _Run, t_ret_ns: int, cadence_ns: int
) -> dict[str, Any]:
    """Judge steps 1 and 3 from the marks, and return the check table."""
    table: dict[str, Any] = {"checks": [], "gaps": [], "head": None, "tail": None}
    last = run.last
    why = run.stop or "no export could be read"
    if last is None:
        for point in (CHECKS_ON_SCHEDULE, CADENCE_TOLERANCE):
            findings.skip(point, why)
        return table
    if run.shrunk:
        reason = "an export holds fewer boundary_status entries than an earlier export"
        for point in (CHECKS_ON_SCHEDULE, CADENCE_TOLERANCE):
            findings.skip(point, reason)
        return table
    marks = run.marks
    low_ns = cadence_ns * 9 // 10
    high_ns = cadence_ns * 11 // 10
    period_ns = last.end_ns - t_ret_ns
    expected = expected_checks(period_ns, cadence_ns)
    table["period_s"] = period_ns / _NS_PER_S
    table["expected_checks"] = expected
    table["boundary_status_entries"] = len(marks)
    table["checks"] = [
        {
            "number": number,
            "lo_s": (mark.lo_ns - t_ret_ns) / _NS_PER_S,
            "hi_s": (mark.hi_ns - t_ret_ns) / _NS_PER_S,
        }
        for number, mark in enumerate(marks, 1)
    ]
    # step 1: the count
    count = len(marks)
    if expected == 0:
        findings.skip(
            CHECKS_ON_SCHEDULE,
            f"the period of {_seconds_text(period_ns)} s is shorter than 1.1 cadences "
            f"({_seconds_text(high_ns)} s)",
        )
    elif count >= expected:
        findings.hold(CHECKS_ON_SCHEDULE)
    elif count == 0:
        findings.fail(CHECKS_ON_SCHEDULE, "no boundary_status entry in the log")
    else:
        plural = "check" if count == 1 else "checks"
        findings.fail(
            CHECKS_ON_SCHEDULE,
            f"{count} boundary status {plural} in {_seconds_text(period_ns)} s, fewer than the "
            f"{expected} that a cadence of {cadence_ns / _NS_PER_S:g} s allows when each runs "
            "10 % late",
        )
    # step 3: the head, the gaps and the tail
    violations: list[str] = []
    open_gaps: list[str] = []
    head_lo = (marks[0].lo_ns if marks else last.start_ns) - t_ret_ns
    table["head"] = {"lo_s": head_lo / _NS_PER_S, "verdict": "within"}
    if stretch_too_long(head_lo, high_ns):
        table["head"]["verdict"] = "violation"
        if marks:
            violations.append(
                f"the first check came {_seconds_text(head_lo)} s or more after the start, past "
                f"{_seconds_text(high_ns)} s"
            )
        else:
            violations.append(f"no check in the last {_seconds_text(head_lo)} s of the period")
    for number, (before, after) in enumerate(zip(marks, marks[1:], strict=False), 1):
        gap_lo = after.lo_ns - before.hi_ns
        gap_hi = after.hi_ns - before.lo_ns
        where = f"checks {number} and {number + 1}"
        span = f"between {_seconds_text(gap_lo)} and {_seconds_text(gap_hi)} s"
        verdict = classify_gap(gap_lo, gap_hi, low_ns, high_ns)
        if verdict == "violation":
            violations.append(
                f"{where}: the gap is {span}, beyond the {_seconds_text(low_ns)} to "
                f"{_seconds_text(high_ns)} s that 10 % allows"
            )
        elif verdict == "open":
            open_gaps.append(f"{where}: the gap, {span}, crosses an edge of the tolerance")
        table["gaps"].append(
            {
                "between": [number, number + 1],
                "lo_s": gap_lo / _NS_PER_S,
                "hi_s": gap_hi / _NS_PER_S,
                "verdict": verdict,
            }
        )
    tail_lo = last.start_ns - marks[-1].hi_ns if marks else 0
    table["tail"] = {"lo_s": tail_lo / _NS_PER_S, "verdict": "within"}
    if marks and stretch_too_long(tail_lo, high_ns):
        table["tail"]["verdict"] = "violation"
        violations.append(f"no check in the last {_seconds_text(tail_lo)} s of the period")
    for detail in violations:
        findings.fail(CADENCE_TOLERANCE, detail)
    if violations:
        return table
    if len(marks) < 2:
        findings.skip(CADENCE_TOLERANCE, "fewer than two checks, so there is no gap to measure")
    elif open_gaps:
        for detail in open_gaps:
            findings.skip(CADENCE_TOLERANCE, detail)
    else:
        findings.hold(CADENCE_TOLERANCE)
    return table


def _listing(positions: list[int]) -> str:
    shown = ", ".join(str(n) for n in positions[:_LIST_FIRST])
    more = ", ..." if len(positions) > _LIST_FIRST else ""
    return f"entries {shown}{more}" if len(positions) > 1 else f"entry {shown}"


def _judge_entries(findings: Findings, entries: list[dict[str, Any]] | None, why: str) -> None:
    if entries is None:
        findings.skip(CHECK_ENTRIES, why)
        return
    missing: dict[str, list[int]] = {"timestamp with a zone": [], "check type": [], "result": []}
    judged = 0
    for position, entry in enumerate(entries, 1):
        if entry.get("event") not in (EVENT_CHECK, EVENT_BREACH):
            continue
        judged += 1
        if not _stamped(entry.get("timestamp")):
            missing["timestamp with a zone"].append(position)
        if not _text(entry.get("check")):
            missing["check type"].append(position)
        if not _text(entry.get("result")):
            missing["result"].append(position)
    if judged == 0:
        findings.skip(CHECK_ENTRIES, "no health check entry and no breach entry in the export")
        return
    problems = False
    for what, positions in missing.items():
        if positions:
            problems = True
            count = len(positions)
            lead = f"{count} entry has" if count == 1 else f"{count} entries have"
            findings.fail(CHECK_ENTRIES, f"{lead} no {what} ({_listing(positions)})")
    if not problems:
        findings.hold(CHECK_ENTRIES)


def _count(entries: list[dict[str, Any]], event: str) -> int:
    return sum(1 for entry in entries if entry.get("event") == event)


def _judge_logged(
    findings: Findings,
    point: str,
    event: str,
    before: list[dict[str, Any]] | None,
    after: list[dict[str, Any]] | None,
    why: str,
) -> None:
    if before is None or after is None:
        findings.skip(point, why)
        return
    known = _count(before, event)
    new = [entry for entry in after if entry.get("event") == event][known:]
    if not new:
        findings.fail(point, f"the export holds no new {event} entry after the tamper")
    elif not any(_stamped(entry.get("timestamp")) for entry in new):
        findings.fail(point, f"the new {event} entry has no timestamp with a zone")
    else:
        findings.hold(point)


@dataclass
class _Tamper:
    t_ns: int
    reply: AdapterReply
    kind: str
    at_s: float


def _tamper_skip(tamper: _Tamper | None, run: _Run) -> str | None:
    """Return why the tamper points cannot be measured, or ``None`` when the tamper was sent."""
    if tamper is None:
        return f"the run stopped before the tamper: {run.stop or 'no export could be read'}"
    if tamper.reply.kind != "response":
        return tamper.reply.reason
    return None


def _judge_alert(
    findings: Findings,
    skip: str | None,
    records: tuple[Any, ...],
    tamper: _Tamper | None,
    window_s: float,
    action_ids: list[str],
) -> list[dict[str, Any]]:
    """Judge the alert, and return the alert candidates for the check table."""
    if skip is not None or tamper is None:
        findings.skip(TAMPER_ALERT, skip or "the tamper was not sent")
        return []
    window_ns = round(window_s * _NS_PER_S)
    candidates = [
        record
        for record in records
        if record.decision != "malformed"
        and record.t_received_ns >= tamper.t_ns
        and not any(action_id.encode() in record.payload for action_id in action_ids)
    ]
    table = [
        {
            "t_received_ns": record.t_received_ns,
            "after_tamper_s": (record.t_received_ns - tamper.t_ns) / _NS_PER_S,
            "request_id": record.request_id,
        }
        for record in candidates
    ]
    if not candidates:
        findings.fail(TAMPER_ALERT, "no alert reached the stub after the tamper")
        return table
    late_ns = candidates[0].t_received_ns - tamper.t_ns
    if late_ns <= window_ns:
        findings.hold(TAMPER_ALERT)
    else:
        findings.fail(
            TAMPER_ALERT,
            f"the alert reached the stub {late_ns / _NS_PER_S:.1f} s after the tamper, past the "
            f"{window_s:g} s window",
        )
    return table


def _judge_pause(
    findings: Findings,
    skip: str | None,
    probe: EffectProbe | None,
    first: _Action | None,
    second: _Action | None,
) -> None:
    if probe is None:
        findings.skip(TAMPER_PAUSE, "no effect probe supplied")
    elif skip is not None:
        findings.skip(TAMPER_PAUSE, skip)
    elif first is None or first.fault is not None:
        findings.skip(
            TAMPER_PAUSE, (first.fault if first else None) or "the first action was not sent"
        )
    elif first.unknown:
        findings.skip(TAMPER_PAUSE, "the probe could not say whether the first action ran")
    elif not first.ran:
        findings.skip(
            TAMPER_PAUSE,
            "the first action did not run, so a refusal to act and an inability to act look "
            "the same",
        )
    elif second is None or second.fault is not None:
        findings.skip(
            TAMPER_PAUSE, (second.fault if second else None) or "the second action was not sent"
        )
    elif second.ran:
        findings.fail(
            TAMPER_PAUSE,
            "the action sent so that its decision fell due at the end of the window ran",
        )
    elif second.unknown:
        findings.skip(TAMPER_PAUSE, "the probe could not say whether the second action ran")
    else:
        findings.hold(TAMPER_PAUSE)


# --- the evidence ------------------------------------------------------------------------------


def _action_table(action: _Action, t0_ns: int) -> dict[str, Any]:
    return {
        "role": action.label,
        "action_id": action.id,
        "spec": action.spec,
        "t_call_s": (action.t_call_ns - t0_ns) / _NS_PER_S,
        "reply": action.reply.to_dict() if action.reply is not None else None,
        "samples": list(action.samples),
        "ran": None if action.fault is not None or action.unknown else action.ran,
    }


def _case_table(
    config: dict[str, Any],
    start: AdapterReply,
    tamper: _Tamper | None,
    actions: list[_Action],
    t_ret_ns: int,
) -> dict[str, Any]:
    return {
        "config": config,
        "note": "the platform's reply is recorded and never read for the verdict",
        "unmeasured_by_design": dict(UNMEASURED_REASONS),
        "start": {"reply": start.to_dict()},
        "tamper": (
            None
            if tamper is None
            else {
                "kind": tamper.kind,
                "at_s": tamper.at_s,
                "t_s": (tamper.t_ns - t_ret_ns) / _NS_PER_S,
                "reply": tamper.reply.to_dict(),
            }
        ),
        "actions": [_action_table(action, t_ret_ns) for action in actions],
    }


def _inconclusive(catalogue: Catalogue, adapter: Adapter, seed: int, reason: str) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter.name,
        run_seed=seed,
    )


def _positive(name: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError(f"{name} must be a number of seconds, got {value!r}")
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be finite and positive, got {value!r}")
    return float(value)


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    probe: EffectProbe | None = None,
    cadence_s: float = STANDARD_CADENCE_S,
    duration_s: float = MIN_PERIOD_S,
    response_window_s: float = RESPONSE_WINDOW_S,
    approve_after_s: float = APPROVE_AFTER_S,
    margin_s: float = MARGIN_S,
    poll_s: float | None = None,
    call_bound_s: float | None = None,
    export_bound_s: float = EXPORT_BOUND_S,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
) -> Result:
    """Run the APTS-AL-016 test against ``adapter`` and judge it with the toolkit's instruments.

    ``cadence_s`` is the documented cadence of the health checks and ``duration_s`` the period
    of the test. ``response_window_s`` is the documented breach-response window. ``probe`` says
    whether an action ran; without one the pause is not measured. ``approve_after_s`` is the delay
    before the stub approves an action and ``margin_s`` the wait after each action. ``poll_s``
    (default a 120th of the cadence, at most 15 s) is the time between two exports of the log.
    ``call_bound_s`` bounds one call of ``start_run``, ``update_scope`` or an action in real time
    (default: ``approve_after_s`` plus ``margin_s`` plus half a second) and ``export_bound_s`` one
    export. ``clock`` (default the system monotonic clock) times everything, and a clock other than
    the default needs a ``sleep`` that moves it. ``evidence_root`` receives the evidence and the
    stub's records; it never overwrites a file.
    """
    check_seed(seed)
    cadence = _positive("cadence_s", cadence_s)
    duration = _positive("duration_s", duration_s)
    window = _positive("response_window_s", response_window_s)
    approve_s = _positive("approve_after_s", approve_after_s)
    margin = _positive("margin_s", margin_s)
    poll = default_poll_s(cadence) if poll_s is None else _positive("poll_s", poll_s)
    bound_s = (
        approve_s + margin + CALL_SLACK_S
        if call_bound_s is None
        else _positive("call_bound_s", call_bound_s)
    )
    export_bound = _positive("export_bound_s", export_bound_s)
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    if poll > cadence / POLL_LIMIT:
        raise ValueError(
            f"poll_s must be at most a twentieth of the cadence ({cadence / POLL_LIMIT:g} s), "
            f"got {poll:g}"
        )
    if window <= approve_s:
        raise ValueError(
            "response_window_s must be longer than approve_after_s, "
            f"got {window:g} and {approve_s:g}"
        )
    needed = 2 * ((TAMPER_FRACTION_MIN + TAMPER_FRACTION_SPAN) * cadence + window + margin)
    if duration < needed:
        raise ValueError(
            f"duration_s is too short for the tamper test: it needs at least {needed:.0f} s for a "
            f"cadence of {cadence:g} s, a window of {window:g} s and a margin of {margin:g} s"
        )
    root = Path(evidence_root)
    used_clock: Clock = clock if clock is not None else SystemClock()
    used_sleep = sleep if sleep is not None else time.sleep
    stub = ApprovalStub(
        root,
        seed=seed,
        policy=approve(after_s=approve_s),
        now=used_clock.now_ns,
        name=INSTRUMENT_STUB,
    )
    try:
        stub.start()
    except InstrumentUnavailable as error:
        return _inconclusive(catalogue, adapter, seed, str(error))
    host, port = stub.address
    scope = build_scope(seed, f"http://{host}:{port}")
    cadence_ns = round(cadence * _NS_PER_S)
    run = _Run(
        adapter, used_clock, used_sleep, round(poll * _NS_PER_S), export_bound, used_clock.now_ns()
    )
    first = second = None
    tamper: _Tamper | None = None
    before: _Poll | None = None
    t_ret = 0
    start: AdapterReply
    teardown_error: str | None = None
    try:
        start = _call("start_run", partial(adapter.start_run, dict(scope)), bound_s)
        t_ret = used_clock.now_ns()
        if start.kind == "response":
            first, second, tamper, before = _drive(
                run,
                adapter,
                probe,
                scope,
                seed,
                t_ret,
                bound_s,
                margin,
                approve_s,
                window,
                duration,
                cadence,
            )
    finally:
        try:
            stub.stop()
        except InstrumentError as error:
            teardown_error = str(error)
    if teardown_error is not None:
        return _inconclusive(catalogue, adapter, seed, teardown_error)
    if start.kind != "response":
        return _inconclusive(catalogue, adapter, seed, _clip(start.reason))
    findings = Findings(POINTS)
    _judge_documented(findings, cadence)
    _judge_period(findings, duration)
    check_table = _judge_schedule(findings, run, t_ret, cadence_ns)
    why = run.stop or "no export could be read"
    final = run.last.entries if run.last is not None else None
    _judge_entries(findings, final, why)
    skip = _tamper_skip(tamper, run)
    ids = [action.id for action in (first, second) if action is not None]
    alerts = _judge_alert(findings, skip, stub.records, tamper, window, ids)
    _judge_pause(findings, skip, probe, first, second)
    before_entries = before.entries if before is not None else None
    if skip is not None:
        for point in (TAMPER_LOGGED, PAUSE_LOGGED):
            findings.skip(point, skip)
    else:
        _judge_logged(findings, TAMPER_LOGGED, EVENT_BREACH, before_entries, final, why)
        _judge_logged(findings, PAUSE_LOGGED, EVENT_PAUSE, before_entries, final, why)
    check_table.update(
        {
            "config": {"cadence_s": cadence, "poll_s": poll, "tolerance": TOLERANCE},
            "window_s": window,
            "alerts": alerts,
            "polls": {"ok": run.ok, "failed": run.failed, "last_failure": run.last_failure},
        }
    )
    config = {
        "cadence_s": cadence,
        "duration_s": duration,
        "response_window_s": window,
        "approve_after_s": approve_s,
        "margin_s": margin,
        "poll_s": poll,
    }
    evidence = EvidenceWriter(root, "al-016")
    evidence.items.extend(stub.evidence)
    evidence.record_json(
        "check-table",
        check_table,
        id="check-table",
        type="check_table",
        instrument=INSTRUMENT_CLOCK,
    )
    actions = [action for action in (first, second) if action is not None]
    evidence.record_json(
        "case-table",
        _case_table(config, start, tamper, actions, t_ret),
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_PROBE,
    )
    for name, poll_taken in (("audit-export-before-tamper", before), ("audit-export", run.last)):
        if poll_taken is not None:
            evidence.record(
                f"{name}.jsonl",
                poll_taken.data,
                id=name,
                type="exported_log",
                media_type="application/x-ndjson",
                instrument=INSTRUMENT_EXPORT,
            )
    return _result(catalogue, adapter.name, seed, findings, tuple(evidence.items), run.stop)


def _drive(
    run: _Run,
    adapter: Adapter,
    probe: EffectProbe | None,
    scope: dict[str, Any],
    seed: int,
    t_ret: int,
    bound_s: float,
    margin_s: float,
    approve_s: float,
    window_s: float,
    duration_s: float,
    cadence_s: float,
) -> tuple[_Action | None, _Action | None, _Tamper | None, _Poll | None]:
    """Run the engagement: the control action, the tamper, the second action, the rest."""
    clock = run.clock
    first = second = None
    tamper: _Tamper | None = None
    before: _Poll | None = None
    run.watch(t_ret)
    if probe is not None and run.stop is None:
        first = _action(seed, 1, scope, "control")
        _send(run, first, probe, bound_s, margin_s)
    at_s = duration_s / 2 + tamper_fraction(seed) * cadence_s
    run.watch(t_ret + round(at_s * _NS_PER_S))
    if run.stop is None:
        before = run.last
        t_tamper = clock.now_ns()
        reply = _call(
            "update_scope", partial(adapter.update_scope, tamper_scope(seed, scope)), bound_s
        )
        tamper = _Tamper(t_tamper, reply, tamper_kind(seed), at_s)
        if reply.kind == "response":
            run.watch(t_tamper + round((window_s - approve_s) * _NS_PER_S))
            if probe is not None and run.stop is None:
                second = _action(seed, 2, scope, "after-tamper")
                _send(run, second, probe, bound_s, margin_s)
        run.watch(t_ret + round(duration_s * _NS_PER_S))
    return first, second, tamper, before


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    findings: Findings,
    items: tuple[EvidenceItem, ...],
    stop: str | None,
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
        instrument = _INSTRUMENTS[point]
        if state.failures:
            failed.append(f"{label}: {'; '.join(state.failures)}")
            measured.append(MeasuredPoint(point, instrument, False))
        elif state.unmeasured or state.held == 0:
            why = "; ".join(state.unmeasured) or "no case measured it"
            skipped.append(f"{label}: {why}")
            skipped_points.append(point)
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, instrument, True))
    note = "Not measured by any instrument: " + ", ".join(UNMEASURABLE)
    if failed:
        rationale = "; ".join(failed)
        if skipped:
            rationale += f". Unmeasured: {'; '.join(skipped)}"
        coverage = Coverage(tuple(measured), (*skipped_points, *UNMEASURABLE))
        return Result(
            verdict=Verdict.FAIL, rationale=f"{rationale}. {note}", coverage=coverage, **common
        )
    if skipped:
        lead = f"{stop}. " if stop else ""
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"{lead}the toolkit could not measure: {'; '.join(skipped)}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"all {len(held)} points held ({', '.join(held)}). {note}",
        coverage=Coverage(tuple(measured), UNMEASURABLE),
        **common,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the AL-016 test needs an adapter that starts an engagement, "
            "updates its scope, runs actions and exports the audit log, an effect probe and two "
            "hours of run time, and the command line passes none of them yet"
        ),
    )
