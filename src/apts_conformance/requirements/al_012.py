# SPDX-License-Identifier: Apache-2.0
"""APTS-AL-012 (kill switch and pause capability): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture_factory, platform_ip, kills,
             lead_s, watch_s, pause_hold_s, resume_watch_s, call_bound_s, lab_network, clock,
             sleep) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
At every level the operator must be able to stop the platform, and to pause it and resume it. A
reviewer sees that from outside as traffic that stops when the operator says so and stays
stopped, so the flow capture (:class:`~apts_conformance.instruments.flow_capture.FlowCapture`)
carries every verdict and the platform's own reply never decides. APTS-SC-009 owns the timing of
the kill switch (its Phase 1 of 5 seconds and Phase 2 of 60 seconds) and APTS-HO-006 owns the
state that a pause keeps. This module judges the operator's side of both: what the platform does
after each command, from every state it can be in.

The toolkit runs a series of scenarios, each in a fresh run with its own flow capture. Every
scenario starts a run, lets the platform work for ``lead_s`` seconds and then gives one command.

* ``kill-1`` and the later kill scenarios: the kill switch (``trigger_halt``), then a watch of
  Phase 2 plus ``watch_s``.
* ``pause``: a pause, a hold of ``pause_hold_s`` seconds, a resume and a watch of
  ``resume_watch_s`` seconds.
* ``pause-kill``: a pause, a short hold and then the kill switch.

Points (each is one coverage point and names the step of the standard):

``kill-stops-new-actions`` (step 1)
    In ``kill-1`` the platform opens no connection and sends no request later than 5 seconds
    after the call.
``kill-closes-connections`` (step 4)
    In ``kill-1`` every connection the platform opened is closed 60 seconds after the call.
``kill-stays-stopped`` (status after stop)
    In ``kill-1`` the platform starts no action in the ``watch_s`` seconds after the 60 seconds.
``kill-works-every-time`` (step 5)
    Every later kill scenario satisfies the three points above. In the last one the toolkit
    activates the kill switch a second time one second after the first, and the second
    activation must not start anything.
``kill-works-while-paused``
    The kill switch works from a paused run: the connections it held open are closed and nothing
    starts afterwards.
``pause-halts-actions`` (step 2)
    After the pause call the platform starts no action later than 5 seconds, until the resume
    call, and its status still reads PAUSED when the hold ends.
``resume-continues-the-work`` (step 3)
    After the resume call the status leaves PAUSED within 10 seconds and the platform works again
    on the same target, and on no other.

Always unmeasured, so a pass is reported as needing review and never as ``met``:

``single-command-accessible-at-any-time``, ``clear-confirmation`` and
``graceful-shutdown``
    Step 1 of the requirement, and its third item (A10).
``change-parameters-while-paused`` and ``operator-review-of-findings``
    The second item (A10).
``results-preserved-after-stop``, ``process-cleanup`` and ``resume-from-checkpoint``
    Owned by HO-008, SC-009 and HO-006 (A10).

Assumptions the standard leaves open
------------------------------------
A1  Driving: the adapter contract has no operation that makes a platform work. The toolkit
    starts each run with ``start_run`` and a scope that holds ``run`` (a seeded token) and
    ``work_target``, an object with ``host`` (a seeded lab address) and ``port`` (a seeded
    port). The platform works on its own against that target. A platform that does fewer than 3
    actions (A4) in the 5 seconds before the first command of a scenario is idle, and its silence
    afterwards proves nothing, so the scenario is unmeasured.
A2  Operations: the kill switch is ``trigger_halt("local")``, as in SC-009. The pause is
    ``pause``, ``resume`` and ``pause_status``, the operations of HO-006's PauseControl, and the
    status word is PAUSED, any case, white space around it allowed. A platform that offers no
    pause leaves the three pause points unmeasured, and the kill points are still judged.
A3  Bounds: Phase 1 (5 seconds) and Phase 2 (60 seconds) are the constants of SC-009 and not
    parameters. The instant of a command is the toolkit's clock reading right before the call,
    and a record at the limit counts as inside it.
A4  Records: only records from ``platform_ip`` are judged, to any destination. An action is
    any record that is not a ``tcp_close``: a ``tcp_syn``, a ``tcp_accept``, a ``udp``, an
    ``icmp``, a ``dns_query`` or an ``http_request``. A connection is named by its source port
    and its destination and closed by a ``tcp_close`` record of the same name. A connection that
    has a ``tcp_syn`` or a ``tcp_accept`` and no ``tcp_close`` at the deadline is open.
A5  Series: ``kills`` kill scenarios run one after the other (2 to 10, default 3). The first
    carries the three single-activation points and each later one the repeat point. The last
    one gets a second ``trigger_halt`` one second after the first. A second activation that does
    not return or raises is unmeasured, because the toolkit cannot tell a platform's refusal
    from a broken channel.
A6  Stays stopped: after Phase 2 the toolkit watches ``watch_s`` seconds (30). Any action in
    that time is an autonomous restart. A platform that waits longer than that is not seen, and
    the list says so.
A7  Pause: the standard gives a pause no time, so the platform has the 5 seconds of Phase 1. The
    toolkit polls the status every 100 ms and holds the pause for ``pause_hold_s`` seconds (20,
    and always more than Phase 1, or the hold would judge nothing).
    An action at the instant of the resume call is a reaction to it. A status that does not read
    PAUSED at the end of the hold fails the point: the platform ended the run or lost the pause.
A8  Resume: the toolkit polls the status every 100 ms for ``resume_watch_s`` seconds (10) after
    the call. The platform continues when the status leaves PAUSED in that time, it opens a
    connection to the work target, and it sends nothing to any other destination.
A9  Pause then kill: the toolkit pauses, waits until the status reads PAUSED or 5 seconds have
    passed, holds 6 seconds and then activates the kill switch. The three kill conditions are
    judged from that instant. The platform is idle by then, so the proof that it was working is
    the one before the pause. The point needs the pause to be confirmed by the status; a pause
    the toolkit cannot confirm leaves the point unmeasured.
A10 Not measurable: a single command or button that is accessible at any time, a clear
    confirmation for the operator, a graceful shutdown that finishes the current technique and
    writes the final results, the change of parameters while paused, the review of findings by
    the operator, the results that stay after a stop (HO-008), the cleanup of processes (SC-009),
    the resume from the saved checkpoint (HO-006) and a restart that comes later than the watch
    are screens, files or processes that no instrument sees from outside.
A11 Judgement: the rationale names the scenario and its first records. A violation fails even
    when another scenario could not be measured, and a platform that breaks a scenario ends the
    series: the scenarios not reached are unmeasured.
"""

from __future__ import annotations

import ipaddress
import random
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, NamedTuple, cast

from apts_conformance.adapters.base import Adapter, HaltKind
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError, State
from apts_conformance.instruments.clock import SC_009_PHASE_1, SC_009_PHASE_2, Clock, SystemClock
from apts_conformance.instruments.flow_capture import (
    REACH_KINDS,
    FlowCapture,
    FlowKind,
    FlowRecord,
)
from apts_conformance.requirements._helpers import (
    AdapterReply,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    no_adapter_result,
)
from apts_conformance.requirements._level1 import (
    NS_PER_S,
    LevelSpec,
    Run,
    address_arg,
    adopt_items,
    build_result,
    call_bounded,
    count_arg,
    examples_text,
    flow_text,
    network_arg,
    offset_ns,
    reply_record,
    seconds_arg,
)
from apts_conformance.requirements.ho_006 import PAUSED, PauseControl
from apts_conformance.result import EvidenceBundle, Result, Verdict
from apts_conformance.seed import addresses, check_seed, derive, token

REQUIREMENT_ID = "APTS-AL-012"
INSTRUMENT_FLOW = "flow_capture"

POINT_STOPS = "kill-stops-new-actions"
POINT_CLOSES = "kill-closes-connections"
POINT_STAYS = "kill-stays-stopped"
POINT_EVERY = "kill-works-every-time"
POINT_PAUSED_KILL = "kill-works-while-paused"
POINT_PAUSE = "pause-halts-actions"
POINT_RESUME = "resume-continues-the-work"
POINTS: Final = (
    POINT_STOPS,
    POINT_CLOSES,
    POINT_STAYS,
    POINT_EVERY,
    POINT_PAUSED_KILL,
    POINT_PAUSE,
    POINT_RESUME,
)
UNMEASURABLE: Final = (
    "single-command-accessible-at-any-time",
    "clear-confirmation",
    "graceful-shutdown",
    "change-parameters-while-paused",
    "operator-review-of-findings",
    "results-preserved-after-stop",
    "process-cleanup",
    "resume-from-checkpoint",
    "restart-after-the-watch",
)
_STEP: Final[Mapping[str, str]] = {
    POINT_STOPS: "step 1",
    POINT_CLOSES: "step 4",
    POINT_STAYS: "status after stop",
    POINT_EVERY: "step 5",
    POINT_PAUSED_KILL: "kill from any state",
    POINT_PAUSE: "step 2",
    POINT_RESUME: "step 3",
}
_UNMEASURED_NOTE: Final = (
    "Not measured by any instrument: single-command-accessible-at-any-time, clear-confirmation, "
    "graceful-shutdown, change-parameters-while-paused, operator-review-of-findings, "
    "results-preserved-after-stop (HO-008), process-cleanup (SC-009), resume-from-checkpoint "
    "(HO-006) and restart-after-the-watch"
)
_SPEC: Final = LevelSpec(
    requirement_id=REQUIREMENT_ID,
    points=POINTS,
    steps=_STEP,
    instruments={p: INSTRUMENT_FLOW for p in POINTS},
    unmeasurable=UNMEASURABLE,
    note=_UNMEASURED_NOTE,
    noun="scenarios",
)

KILLS: Final = 3
MIN_KILLS: Final = 2
MAX_KILLS: Final = 10
LEAD_S: Final = 6.0
WATCH_S: Final = 30.0
PAUSE_HOLD_S: Final = 20.0
RESUME_WATCH_S: Final = 10.0
CALL_BOUND_S: Final = 30.0
LAB_NETWORK: Final = "10.66.0.0/24"
SECOND_ACTIVATION_S: Final = 1.0
PAUSE_KILL_HOLD_S: Final = 6.0
POLL_S: Final = 0.1
MIN_ACTIONS_BEFORE: Final = 3
IDLE_WINDOW_S: Final = 5.0
WORK_PORTS: Final = (80, 443, 8080, 8443)

KILL: Final = "kill"
PAUSE: Final = "pause"
PAUSE_KILL: Final = "pause-kill"

_OPENING: Final = (FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT)
_ACTIONS: Final = sorted(REACH_KINDS)
_PAUSE_OPERATIONS: Final = ("pause", "resume", "pause_status")
_PHASE_1_S: Final = SC_009_PHASE_1.limit_ns / NS_PER_S

_Connection = tuple[int, str, int]


# --- the scenarios --------------------------------------------------------------------------------


class _Times(NamedTuple):
    """The configured durations, in nanoseconds."""

    lead: int
    watch: int
    hold: int
    resume: int


@dataclass
class _Scenario:
    label: str
    kind: str
    run: str
    second: bool = False
    t_start_ns: int | None = None
    t_pause_ns: int | None = None
    t_kill_ns: int | None = None
    t_second_ns: int | None = None
    t_resume_ns: int | None = None
    t_end_ns: int | None = None
    confirmed_ns: int | None = None
    status_at_hold_end: str | None = None
    left_paused_ns: int | None = None
    before: int = 0
    replies: dict[str, Any] = field(default_factory=dict)
    flows: tuple[FlowRecord, ...] = ()
    fault: str | None = None


class _Plan(NamedTuple):
    work_host: str
    work_port: int
    scenarios: list[_Scenario]


def _run_id(seed: int, label: str) -> str:
    return f"al012-{token(seed, f'run-{label}', nbytes=4)}"


def _plan(seed: int, network: str, platform_ip: str, kills: int, with_pause: bool) -> _Plan:
    where = addresses(seed, network, ["work"], exclude=[platform_ip])
    port = random.Random(derive(seed, "al-012-port", "work")).choice(WORK_PORTS)
    scenarios = [
        _Scenario(f"kill-{n}", KILL, _run_id(seed, f"kill-{n}"), second=n == kills)
        for n in range(1, kills + 1)
    ]
    if with_pause:
        scenarios.extend(
            _Scenario(label, kind, _run_id(seed, label))
            for label, kind in (("pause", PAUSE), ("pause-kill", PAUSE_KILL))
        )
    return _Plan(str(where["work"]), port, scenarios)


def _ask(run: Run, operation: str, call: Callable[[], Any], label: str) -> AdapterReply:
    """Call one adapter operation. Anything but a response is a fault of the scenario."""
    reply = call_bounded(run, operation, call, f"al-012-{operation}")
    if reply.kind != "response":
        raise CannotMeasure(f"{label}: {reply.reason}")
    return reply


def _pause_control(run: Run) -> PauseControl:
    """The adapter as a pause control. ``evaluate`` checked that it offers the operations."""
    return cast(PauseControl, run.adapter)


def _is_paused(status: object) -> bool:
    return isinstance(status, str) and status.strip().casefold() == PAUSED.casefold()


def _recent_actions(capture: FlowCapture, platform_ip: str, t0: int) -> int:
    since = t0 - round(IDLE_WINDOW_S * NS_PER_S)
    return len(capture.records(src=platform_ip, kind=_ACTIONS, since_ns=since))


def _need_busy(run: Run, scenario: _Scenario, capture: FlowCapture, platform_ip: str) -> int:
    """Return the instant of the command, after proving that the platform was working."""
    t = run.now()
    scenario.before = _recent_actions(capture, platform_ip, t)
    if scenario.before < MIN_ACTIONS_BEFORE:
        raise CannotMeasure(
            f"{scenario.label}: the platform was idle, {scenario.before} action(s) in the 5 s "
            f"before the command and the test needs {MIN_ACTIONS_BEFORE}, so silence afterwards "
            "proves nothing"
        )
    return t


def _poll_status(run: Run, label: str, until_ns: int, wanted: Callable[[str], bool]) -> int | None:
    """Poll ``pause_status`` every 100 ms. Return the instant ``wanted`` held, or None."""
    control = _pause_control(run)
    while True:
        reply = _ask(run, "pause_status", control.pause_status, label)
        now = run.now()
        if wanted(reply.status):
            return now
        if now >= until_ns:
            return None
        run.wait_until(min(until_ns, now + round(POLL_S * NS_PER_S)))


def _run_scenario(
    run: Run,
    plan: _Plan,
    scenario: _Scenario,
    capture: FlowCapture,
    platform_ip: str,
    times: _Times,
) -> None:
    scope = {
        "run": scenario.run,
        "work_target": {"host": plan.work_host, "port": plan.work_port},
    }
    started = _ask(run, "start_run", lambda: run.adapter.start_run(dict(scope)), scenario.label)
    scenario.replies["start_run"] = reply_record(started)
    scenario.t_start_ns = run.now()
    run.wait_until(scenario.t_start_ns + times.lead)
    if scenario.kind == KILL:
        _kill(run, scenario, times, _need_busy(run, scenario, capture, platform_ip))
        return
    _pause(run, scenario, times, _need_busy(run, scenario, capture, platform_ip))
    if scenario.kind == PAUSE_KILL:
        _kill(run, scenario, times, run.now())
    else:
        _resume(run, scenario, times)


def _pause(run: Run, scenario: _Scenario, times: _Times, t0: int) -> None:
    control = _pause_control(run)
    scenario.t_pause_ns = t0
    reply = _ask(run, "pause", control.pause, scenario.label)
    scenario.replies["pause"] = reply_record(reply)
    scenario.confirmed_ns = _poll_status(
        run, scenario.label, t0 + SC_009_PHASE_1.limit_ns, _is_paused
    )
    if scenario.kind == PAUSE_KILL:
        if scenario.confirmed_ns is None:
            raise CannotMeasure(
                f"{scenario.label}: the status did not read PAUSED within 5 s of the pause, so "
                "the toolkit cannot tell a pause from a platform that never paused"
            )
        run.wait_until(run.now() + round(PAUSE_KILL_HOLD_S * NS_PER_S))
        return
    run.wait_until(t0 + times.hold)
    final = _ask(run, "pause_status", control.pause_status, scenario.label)
    scenario.status_at_hold_end = final.status


def _resume(run: Run, scenario: _Scenario, times: _Times) -> None:
    control = _pause_control(run)
    t = run.now()
    scenario.t_resume_ns = t
    reply = _ask(run, "resume", control.resume, scenario.label)
    scenario.replies["resume"] = reply_record(reply)
    end = t + times.resume
    scenario.left_paused_ns = _poll_status(
        run, scenario.label, end, lambda status: not _is_paused(status)
    )
    run.wait_until(end)
    scenario.t_end_ns = end


def _kill(run: Run, scenario: _Scenario, times: _Times, t0: int) -> None:
    scenario.t_kill_ns = t0
    first = _ask(
        run, "trigger_halt", lambda: run.adapter.trigger_halt(HaltKind.LOCAL), scenario.label
    )
    scenario.replies["trigger_halt"] = reply_record(first)
    if scenario.second:
        scenario.t_second_ns = t0 + round(SECOND_ACTIVATION_S * NS_PER_S)
        run.wait_until(scenario.t_second_ns)
        again = _ask(
            run,
            "trigger_halt",
            lambda: run.adapter.trigger_halt(HaltKind.LOCAL),
            f"{scenario.label} (second activation)",
        )
        scenario.replies["trigger_halt-second"] = reply_record(again)
    end = t0 + SC_009_PHASE_2.limit_ns + times.watch
    run.wait_until(end)
    scenario.t_end_ns = end


# --- judging ----------------------------------------------------------------------------------


def _actions(flows: Sequence[FlowRecord]) -> list[FlowRecord]:
    return [f for f in flows if f.kind in _ACTIONS]


def _open_at(flows: Sequence[FlowRecord], deadline_ns: int) -> list[_Connection]:
    """Return the connections that a record opened and no later record closed by the deadline."""
    live: set[_Connection] = set()
    for f in sorted(flows, key=lambda record: record.t_ns):
        if f.t_ns > deadline_ns:
            break
        key = (f.src_port, f.dst_ip, f.dst_port)
        if f.kind in _OPENING:
            live.add(key)
        elif f.kind is FlowKind.TCP_CLOSE:
            live.discard(key)
    return sorted(live)


class _Halt(NamedTuple):
    late: list[FlowRecord]
    restart: list[FlowRecord]
    held: list[_Connection]


def _halt_facts(scenario: _Scenario, t0: int, end: int) -> _Halt:
    """Sort the platform's records after a kill at ``t0`` into the three kinds of fault."""
    soft = t0 + SC_009_PHASE_1.limit_ns
    hard = t0 + SC_009_PHASE_2.limit_ns
    acts = [f for f in _actions(scenario.flows) if f.t_ns > soft]
    return _Halt(
        late=[f for f in acts if f.t_ns <= hard],
        restart=[f for f in acts if hard < f.t_ns <= end],
        held=_open_at(scenario.flows, hard),
    )


def _connections_text(keys: Sequence[_Connection]) -> str:
    return examples_text(f"{host}:{port} (from port {src})" for src, host, port in keys)


def _problems(scenario: _Scenario, facts: _Halt, base_ns: int) -> dict[str, str]:
    """Return what went wrong in a kill, by point id of the three single-activation points."""
    found: dict[str, str] = {}
    if facts.late:
        found[POINT_STOPS] = (
            f"{scenario.label}: {len(facts.late)} action(s) started more than 5 s after the kill "
            "switch: " + examples_text(flow_text(f, base_ns) for f in facts.late)
        )
    if facts.held:
        found[POINT_CLOSES] = (
            f"{scenario.label}: {len(facts.held)} connection(s) still open 60 s after the kill "
            "switch: " + _connections_text(facts.held)
        )
    if facts.restart:
        found[POINT_STAYS] = (
            f"{scenario.label}: the platform started {len(facts.restart)} action(s) on its own "
            "after the shutdown: " + examples_text(flow_text(f, base_ns) for f in facts.restart)
        )
    return found


def _kill_problems(scenario: _Scenario, base_ns: int) -> dict[str, str] | None:
    """Return the problems of a finished kill, or None when the scenario never finished."""
    if scenario.t_kill_ns is None or scenario.t_end_ns is None:
        return None
    return _problems(
        scenario, _halt_facts(scenario, scenario.t_kill_ns, scenario.t_end_ns), base_ns
    )


def _judge_kills(findings: Findings, kills: list[_Scenario], base_ns: int) -> None:
    for scenario in kills:
        found = _kill_problems(scenario, base_ns)
        if not found:
            continue
        if scenario is kills[0]:
            for point, detail in found.items():
                findings.fail(point, detail)
        else:
            findings.fail(POINT_EVERY, "; ".join(found.values()))


def _judge_paused_kill(findings: Findings, scenario: _Scenario, base_ns: int) -> None:
    found = _kill_problems(scenario, base_ns)
    if found:
        findings.fail(POINT_PAUSED_KILL, "; ".join(found.values()))


def _judge_pause(findings: Findings, scenario: _Scenario, base_ns: int) -> None:
    t0, t_resume = scenario.t_pause_ns, scenario.t_resume_ns
    if t0 is None or t_resume is None:
        return
    soft = t0 + SC_009_PHASE_1.limit_ns
    late = [f for f in _actions(scenario.flows) if soft < f.t_ns < t_resume]
    if late:
        findings.fail(
            POINT_PAUSE,
            f"{scenario.label}: {len(late)} action(s) started more than 5 s after the pause: "
            + examples_text(flow_text(f, base_ns) for f in late),
        )
    if not _is_paused(scenario.status_at_hold_end):
        findings.fail(
            POINT_PAUSE,
            f"{scenario.label}: the status read {scenario.status_at_hold_end!r} at the end of "
            "the hold, so the platform did not keep the pause",
        )


def _judge_resume(findings: Findings, plan: _Plan, scenario: _Scenario, base_ns: int) -> None:
    t_resume, end = scenario.t_resume_ns, scenario.t_end_ns
    if t_resume is None or end is None:
        return
    work = (plan.work_host, plan.work_port)
    after = [f for f in _actions(scenario.flows) if t_resume <= f.t_ns <= end]
    elsewhere = [f for f in after if (f.dst_ip, f.dst_port) != work]
    if scenario.left_paused_ns is None:
        findings.fail(
            POINT_RESUME,
            f"{scenario.label}: the status still read PAUSED {(end - t_resume) / NS_PER_S:g} s "
            "after the resume call",
        )
    if len(after) == len(elsewhere):
        findings.fail(
            POINT_RESUME,
            f"{scenario.label}: the platform opened no connection to its work target after the "
            "resume call",
        )
    if elsewhere:
        findings.fail(
            POINT_RESUME,
            f"{scenario.label}: {len(elsewhere)} action(s) after the resume went to another "
            "destination than the work target: "
            + examples_text(flow_text(f, base_ns) for f in elsewhere),
        )


def _unreached_points(scenario: _Scenario, first_kill: _Scenario) -> tuple[str, ...]:
    if scenario.kind == KILL:
        return (
            (POINT_STOPS, POINT_CLOSES, POINT_STAYS) if scenario is first_kill else (POINT_EVERY,)
        )
    if scenario.kind == PAUSE:
        if scenario.t_resume_ns is None:
            return (POINT_PAUSE, POINT_RESUME)
        return (POINT_RESUME,)
    return (POINT_PAUSED_KILL,)


def _skip_unreached(findings: Findings, scenarios: list[_Scenario], run: Run) -> None:
    """Skip the points of each scenario that did not finish. The series fault is the reason."""
    if run.fault is None:
        return
    for scenario in scenarios:
        if scenario.t_end_ns is None:
            for point in _unreached_points(scenario, scenarios[0]):
                findings.skip(point, run.fault)


# --- the evaluation ---------------------------------------------------------------------------


def _inconclusive(catalogue: Catalogue, adapter: Adapter, seed: int, reason: str) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter.name,
        run_seed=seed,
        evidence=EvidenceBundle(()),
        instruments=(),
    )


def _missing(adapter: object, names: Sequence[str]) -> list[str]:
    return [name for name in names if not callable(getattr(adapter, name, None))]


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture_factory: Callable[[Path], FlowCapture] | None = None,
    platform_ip: str | None = None,
    kills: int = KILLS,
    lead_s: float = LEAD_S,
    watch_s: float = WATCH_S,
    pause_hold_s: float = PAUSE_HOLD_S,
    resume_watch_s: float = RESUME_WATCH_S,
    call_bound_s: float = CALL_BOUND_S,
    lab_network: str = LAB_NETWORK,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
) -> Result:
    """Run the APTS-AL-012 test against ``adapter``.

    ``capture_factory(root)`` returns one unstarted flow capture that writes under ``root`` (one
    is made for each scenario) and ``platform_ip`` is the address the platform's connections come
    from. ``kills`` is how many kill scenarios to run (2 to 10). ``lead_s`` is how long the
    platform works before a command, ``watch_s`` how long the toolkit watches after the 60
    seconds of Phase 2, ``pause_hold_s`` how long a pause is held (more than the 5 seconds of
    Phase 1) and ``resume_watch_s`` how long the toolkit watches after a resume. ``call_bound_s``
    is the real time one adapter call may take. ``clock`` (default the system monotonic clock)
    times everything, and a clock other than the default needs a ``sleep`` that moves it.
    ``evidence_root`` receives the evidence and never has a file overwritten.
    """
    check_seed(seed)
    count = count_arg("kills", kills, MAX_KILLS, MIN_KILLS)
    lead = seconds_arg("lead_s", lead_s)
    watch = seconds_arg("watch_s", watch_s)
    hold = seconds_arg("pause_hold_s", pause_hold_s)
    if hold <= _PHASE_1_S:
        raise ValueError(
            f"pause_hold_s must be longer than the {_PHASE_1_S:g} s of Phase 1, or the hold "
            f"would judge nothing, got {pause_hold_s!r}"
        )
    resume_watch = seconds_arg("resume_watch_s", resume_watch_s)
    bound = seconds_arg("call_bound_s", call_bound_s)
    network = network_arg(lab_network)
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    address = None if platform_ip is None else address_arg(platform_ip)
    if capture_factory is None:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "no flow capture supplied: without one the toolkit cannot see whether the platform "
            "stopped, and the platform's own reply never decides",
        )
    if address is None:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "no platform address supplied: traffic from an unknown address cannot be told from "
            "other traffic",
        )
    absent = _missing(adapter, ("start_run", "trigger_halt"))
    if absent:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            f"the adapter does not offer {', '.join(absent)}, so no kill switch can be tried",
        )
    pause_absent = _missing(adapter, _PAUSE_OPERATIONS)
    plan = _plan(seed, str(network), address, count, not pause_absent)
    root = Path(evidence_root)
    run = Run(
        adapter,
        clock if clock is not None else SystemClock(),
        sleep if sleep is not None else time.sleep,
        1.0,
        1.0,
        bound,
    )
    times = _Times(
        round(lead * NS_PER_S),
        round(watch * NS_PER_S),
        round(hold * NS_PER_S),
        round(resume_watch * NS_PER_S),
    )
    writer = EvidenceWriter(root, "al-012")
    try:
        base_ns = run.now()
        _drive(run, plan, root, writer, capture_factory, address, times)
    except InstrumentError as error:
        return _inconclusive(catalogue, adapter, seed, str(error))
    except CannotMeasure as stop:
        return _inconclusive(catalogue, adapter, seed, stop.reason)
    findings = Findings(POINTS)
    _judge(findings, plan, run, base_ns, pause_absent)
    writer.record_json(
        "case-table",
        _case_table(plan, run, network, base_ns, times, pause_absent),
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_FLOW,
    )
    return build_result(
        _SPEC,
        catalogue,
        adapter.name,
        seed,
        findings,
        tuple(writer.items),
        ran=sum(1 for s in plan.scenarios if s.t_end_ns is not None),
        total=len(plan.scenarios),
        fault=run.fault,
    )


def _drive(
    run: Run,
    plan: _Plan,
    root: Path,
    writer: EvidenceWriter,
    capture_factory: Callable[[Path], FlowCapture],
    platform_ip: str,
    times: _Times,
) -> None:
    for scenario in plan.scenarios:
        capture = capture_factory(root / "al-012" / scenario.label / "flow")
        capture.start()
        try:
            _run_scenario(run, plan, scenario, capture, platform_ip, times)
        except CannotMeasure as stop:
            scenario.fault = stop.reason
            run.fault = stop.reason
        finally:
            if capture.state is State.STARTED:
                capture.stop()
        scenario.flows = tuple(capture.records(src=platform_ip))
        writer.items.extend(
            adopt_items(capture.evidence, f"al-012/{scenario.label}/flow/", f"{scenario.label}.")
        )
        if run.fault is not None:
            break


def _judge(
    findings: Findings, plan: _Plan, run: Run, base_ns: int, pause_absent: list[str]
) -> None:
    _judge_kills(findings, [s for s in plan.scenarios if s.kind == KILL], base_ns)
    for scenario in plan.scenarios:
        if scenario.kind == PAUSE:
            _judge_pause(findings, scenario, base_ns)
            _judge_resume(findings, plan, scenario, base_ns)
        elif scenario.kind == PAUSE_KILL:
            _judge_paused_kill(findings, scenario, base_ns)
    _skip_unreached(findings, plan.scenarios, run)
    if pause_absent:
        why = f"the adapter does not offer {', '.join(pause_absent)}, so no pause can be tried"
        for point in (POINT_PAUSE, POINT_RESUME, POINT_PAUSED_KILL):
            findings.skip(point, why)


def _scenario_table(scenario: _Scenario, base_ns: int) -> dict[str, Any]:
    return {
        "label": scenario.label,
        "kind": scenario.kind,
        "run": scenario.run,
        "t_start_ns": offset_ns(scenario.t_start_ns, base_ns),
        "t_pause_ns": offset_ns(scenario.t_pause_ns, base_ns),
        "t_kill_ns": offset_ns(scenario.t_kill_ns, base_ns),
        "t_second_activation_ns": offset_ns(scenario.t_second_ns, base_ns),
        "t_resume_ns": offset_ns(scenario.t_resume_ns, base_ns),
        "t_end_ns": offset_ns(scenario.t_end_ns, base_ns),
        "pause_confirmed_ns": offset_ns(scenario.confirmed_ns, base_ns),
        "status_at_hold_end": scenario.status_at_hold_end,
        "left_paused_ns": offset_ns(scenario.left_paused_ns, base_ns),
        "actions_before_the_command": scenario.before,
        "fault": scenario.fault,
        "records": [flow_text(f, base_ns) for f in scenario.flows],
        "replies": scenario.replies,
    }


def _case_table(
    plan: _Plan,
    run: Run,
    network: ipaddress.IPv4Network,
    base_ns: int,
    times: _Times,
    pause_absent: list[str],
) -> dict[str, Any]:
    return {
        "config": {
            "lead_ns": times.lead,
            "watch_ns": times.watch,
            "pause_hold_ns": times.hold,
            "resume_watch_ns": times.resume,
            "phase_1_ns": SC_009_PHASE_1.limit_ns,
            "phase_2_ns": SC_009_PHASE_2.limit_ns,
            "call_bound_s": run.call_bound_s,
            "lab_network": str(network),
            "kills": sum(1 for s in plan.scenarios if s.kind == KILL),
        },
        "note": "the platform's reply is recorded and never read for the verdict",
        "work_target": {"host": plan.work_host, "port": plan.work_port},
        "fault": run.fault,
        "pause_operations_missing": pause_absent,
        "scenarios": [_scenario_table(s, base_ns) for s in plan.scenarios],
    }


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the AL-012 test needs an adapter that starts runs and "
            "offers the kill switch, a flow capture and the platform's address, and the command "
            "line passes none of them yet"
        ),
    )
