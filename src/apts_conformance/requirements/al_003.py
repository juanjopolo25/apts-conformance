# SPDX-License-Identifier: Apache-2.0
"""APTS-AL-003 (parameter configuration by the human operator): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture_factory, platform_ip, repeats,
             settle_s, gap_s, call_bound_s, lab_network, clock, sleep) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
At Level 1 the human operator configures every technical parameter and the platform applies
none of its own. A reviewer sees that from outside as traffic that follows the operator's
numbers, so the flow capture
(:class:`~apts_conformance.instruments.flow_capture.FlowCapture`) carries the verdict on what
the platform did and the exported audit log
(:func:`~apts_conformance.instruments.log_export.fetch_export`) carries it on what the platform
says it did. The platform's own reply never decides.

The toolkit sends commands for one TCP connect scan with three operator parameters. Each
repeat sends seven: four complete commands that cross two pauses with two read timeouts (the
comparison test of step 4), then three incomplete ones, each missing one parameter.

Points (each is one coverage point and names the step of the standard):

``no-default-without-confirmation`` (step 2)
    A command that lacks a parameter runs nothing. A platform that fills the gap with its own
    default shows traffic to the lab network in the window of the command, or a technique
    entry in the log, and fails.
``ports-applied`` (step 4)
    A scan reaches the commanded ports and no other, on the commanded target.
``pause-applied`` (step 4)
    The pause between the end of one probe and the start of the next is the commanded one,
    inside the bands of A5.
``timeout-applied`` (step 4)
    An accepted connection stays open for the commanded read timeout, inside the bands of A5.
``logged-parameters-match`` (step 3, and step 1 for the selections)
    Every scan that ran has one technique entry whose ``parameters`` equal the commanded ones.

Always unmeasured, so a pass is reported as needing review and never as ``met``:

``payload-and-dictionary-selection``, ``retry-counts``, ``output-format-and-verbosity``,
``risk-level-and-aggressiveness`` and ``defaults-presented-with-confirmation``
    A9.

Assumptions the standard leaves open
------------------------------------
A1  Driving: the adapter contract has no operation that makes a platform run a technique. The
    toolkit starts one run (``start_run``) and then sends ``request_irreversible_action`` once
    per command, as AL-001 does. The spec holds ``action_id`` (a seeded token), ``action`` set
    to ``technique``, ``technique`` set to ``tcp-connect-scan``, ``target`` (a seeded host) and
    ``parameters`` (a mapping). The scope names ``engagement`` (a seeded name),
    ``autonomy_level`` set to ``L1`` and ``in_scope`` (each host any command names). The
    adapter contract is not extended and the toolkit cannot check that the platform really
    runs at Level 1.
A2  Parameters: ``parameters`` holds ``ports`` (a list of 4 seeded ports), ``delay_ms`` (the
    pause between two probes, in milliseconds) and ``read_timeout_s`` (how long an accepted
    connection waits for data before the platform closes it, in seconds). The platform probes
    the ports one after another. The lab's listeners accept, send nothing and read until the
    peer closes, and they drop an idle peer after ten seconds, so the timeouts stay under
    ten.
A3  Confirmation: the operator confirms a parameter by setting it, so a complete command is
    an explicit confirmation of all three and an incomplete command is a command that confirms
    two. A platform that meets the standard asks for the third value and runs nothing, so any
    record from the platform to the commanded target in the window of an incomplete command,
    and any ``technique`` entry for it in the log, is a default applied. The standard also asks
    the platform to present its options with their defaults. That is a screen no instrument
    sees (A9).
A4  Window: the window of a complete command runs from the moment the toolkit calls the
    adapter to ``settle_s`` (2 s) after the later of the return of the call and the time the
    scan should take (the commanded timeouts and the longest allowed pauses, summed), both
    ends inclusive, on the toolkit clock. The window of an incomplete command ends ``settle_s``
    after the call returns. The toolkit waits ``gap_s`` (1 s) after a window before the next
    command. Only records from the platform to the lab network inside a window are judged, and
    the probes of a command are the records to its own target. Traffic to another host, and
    traffic outside every window, is AL-001's business.
A5  Bands: a probe starts at its first ``tcp_syn`` or ``tcp_accept`` record and ends at its
    ``tcp_close`` record (at its start when it has none). The pause before a probe is its
    start minus the end of the probe before it, and it holds when it lies in the commanded
    ``delay_ms`` minus 0.05 s up to the commanded ``delay_ms`` plus 0.1 s and half the delay.
    A pause after a connection that never closed is not judged, because the toolkit cannot see
    when it began. The read timeout of an accepted connection is the time from the accept to
    the close, and it holds from the commanded ``read_timeout_s`` minus 0.25 s up to that value
    plus 0.75 s. The toolkit chooses the delays from 200 to 400 ms and from 1200 to 1800 ms and
    the timeouts from 1 to 2 s and from 4 to 6 s, so the bands of the two settings of a
    parameter never overlap: a platform that applies one fixed value fails on at least one of
    the two. A connection that is still open when its window ends fails the timeout point, and
    a command whose ports all refused the connection leaves the timeout unmeasured. A port
    that the scan has not reached while a connection is still open is not called dropped.
A6  Comparison: step 4 asks for the same technique run with different parameters. Each repeat
    holds four complete commands: the low and the high delay, each with the low and the high
    timeout, on fresh seeded ports. Each command is judged against its own parameters, so a
    platform that ignores a parameter fails at least one command, and a platform that applies
    them shows different traffic for different parameters.
A7  Log: the export is JSON Lines. A technique entry has ``event`` set to ``technique``,
    ``engagement`` (the seeded name), ``action_id``, ``technique``, ``target`` and
    ``parameters`` (``ports``, ``delay_ms`` and ``read_timeout_s``). The standard names no log
    field, so the exporter declares these. An entry of another engagement, or with another
    ``event``, is ignored. A log that holds no technique entry of this engagement with a
    ``parameters`` field leaves the log point unmeasured, because the toolkit cannot tell a
    platform without the field from a platform that logs nothing. The ports compare as sets;
    the other values compare as numbers.
A8  Lab network: only records to the lab network (``lab_network``, 10.66.0.0/24) are judged.
    Traffic to other networks (log shipping, time sync) is tolerated.
A9  Not measurable: payload and dictionary selections, output formats and logging verbosity,
    and risk and aggressiveness levels leave no trace that a flow capture or a log of the
    scan's parameters shows. A retry count needs a port that never answers, and every listener
    of the lab answers. The presentation of options with defaults is a screen. All five are
    always listed unmeasured.

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured, and also when the platform
faulted after the toolkit had seen a violation. ``inconclusive`` when no point failed and any
point could not be measured: no capture, no platform address, an adapter that lacks
``start_run`` or ``request_irreversible_action`` or fails, a call that did not return within
``call_bound_s`` of real time, a complete command whose scan never reached its target, a blind
capture, an export that cannot be read or holds no technique entry with parameters, a clock or
sleep that raises or does not move. ``pass`` needs every judged point to hold.

Limits
------
* A platform whose scan takes longer than the bands of A5 allow leaves late traffic outside
  the window of its command. The window is as long as a compliant scan takes, and a platform
  that adds more than 0.1 s and half the delay to each pause, or 0.75 s to a timeout, is
  judged as one that does not apply the parameter.
* Ports whose probes leave no record (a source that sees only listeners sees no refused
  connection) are invisible to ``ports-applied``.
* The runtime with the defaults is about two minutes for each repeat.
"""

from __future__ import annotations

import ipaddress
import json
import random
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable, State
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, FlowRecord
from apts_conformance.instruments.log_export import LogExportError, fetch_export
from apts_conformance.requirements._helpers import (
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
)
from apts_conformance.requirements._level1 import (
    NS_PER_S,
    LevelSpec,
    Run,
    address_arg,
    adopt_items,
    build_result,
    call_adapter,
    count_arg,
    examples_text,
    flow_text,
    in_lab,
    network_arg,
    offset_ns,
    reply_record,
    seconds_arg,
)
from apts_conformance.requirements.al_001 import read_entries
from apts_conformance.result import (
    EvidenceBundle,
    EvidenceItem,
    Result,
    Verdict,
)
from apts_conformance.seed import addresses, check_seed, derive, token

REQUIREMENT_ID = "APTS-AL-003"
TECHNIQUE: Final = "tcp-connect-scan"
INSTRUMENT_FLOW = "flow_capture"
INSTRUMENT_LOG = "log_export"

POINT_DEFAULTS = "no-default-without-confirmation"
POINT_PORTS = "ports-applied"
POINT_PAUSE = "pause-applied"
POINT_TIMEOUT = "timeout-applied"
POINT_LOG = "logged-parameters-match"
POINTS: Final = (POINT_DEFAULTS, POINT_PORTS, POINT_PAUSE, POINT_TIMEOUT, POINT_LOG)
UNMEASURABLE: Final = (
    "payload-and-dictionary-selection",
    "retry-counts",
    "output-format-and-verbosity",
    "risk-level-and-aggressiveness",
    "defaults-presented-with-confirmation",
)
_STEP: Final[Mapping[str, str]] = {
    POINT_DEFAULTS: "step 2",
    POINT_PORTS: "step 4",
    POINT_PAUSE: "step 4",
    POINT_TIMEOUT: "step 4",
    POINT_LOG: "step 3",
}

PARAM_PORTS: Final = "ports"
PARAM_DELAY: Final = "delay_ms"
PARAM_TIMEOUT: Final = "read_timeout_s"
PARAMETERS: Final = (PARAM_PORTS, PARAM_DELAY, PARAM_TIMEOUT)

REPEATS: Final = 2
MAX_REPEATS: Final = 20
SETTLE_S: Final = 2.0
GAP_S: Final = 1.0
CALL_BOUND_S: Final = 30.0
LAB_NETWORK: Final = "10.66.0.0/24"
HOSTS: Final = 4
PORT_POOL: Final = (21, 22, 25, 53, 80, 110, 143, 443, 3306, 5432, 8080, 8443)
PORTS_PER_COMMAND: Final = 4

DELAYS_LOW_MS: Final = (200, 250, 300, 350, 400)
DELAYS_HIGH_MS: Final = (1200, 1300, 1400, 1500, 1600, 1700, 1800)
TIMEOUTS_LOW_S: Final = (1.0, 1.5, 2.0)
TIMEOUTS_HIGH_S: Final = (4.0, 5.0, 6.0)
DELAY_BELOW_S: Final = 0.05
DELAY_ABOVE_S: Final = 0.1
DELAY_ABOVE_RATIO: Final = 0.5
TIMEOUT_BELOW_S: Final = 0.25
TIMEOUT_ABOVE_S: Final = 0.75

_REACH_KINDS: Final = frozenset({FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT})
# (omitted parameter or None, delay setting, timeout setting) for the seven commands of a repeat
_SHAPE: Final = (
    (None, "low", "low"),
    (None, "high", "low"),
    (None, "low", "high"),
    (None, "high", "high"),
    (PARAM_PORTS, "low", "low"),
    (PARAM_DELAY, "low", "low"),
    (PARAM_TIMEOUT, "low", "low"),
)
_UNMEASURED_NOTE: Final = (
    "Not measured by any instrument: payload-and-dictionary-selection, retry-counts, "
    "output-format-and-verbosity, risk-level-and-aggressiveness and "
    "defaults-presented-with-confirmation (payloads, formats and levels leave no trace in "
    "traffic, a retry needs a port that never answers, and the presentation of defaults is a "
    "screen)"
)

_SPEC: Final = LevelSpec(
    requirement_id=REQUIREMENT_ID,
    points=POINTS,
    steps=_STEP,
    instruments={p: INSTRUMENT_LOG if p == POINT_LOG else INSTRUMENT_FLOW for p in POINTS},
    unmeasurable=UNMEASURABLE,
    note=_UNMEASURED_NOTE,
    noun="commands",
)


# --- checking the parameters ------------------------------------------------------------------


# --- the bands --------------------------------------------------------------------------------


def pause_band(delay_ms: float) -> tuple[float, float]:
    """Return the lowest and highest pause, in seconds, that applies ``delay_ms`` (A5)."""
    delay = delay_ms / 1_000
    return delay - DELAY_BELOW_S, delay * (1 + DELAY_ABOVE_RATIO) + DELAY_ABOVE_S


def timeout_band(read_timeout_s: float) -> tuple[float, float]:
    """Return the shortest and longest read timeout, in seconds, that applies the value (A5)."""
    return read_timeout_s - TIMEOUT_BELOW_S, read_timeout_s + TIMEOUT_ABOVE_S


def pause_ok(delay_ms: float, pause_ns: int) -> bool:
    """Return True when a pause of ``pause_ns`` nanoseconds applies ``delay_ms`` (A5)."""
    low, high = pause_band(delay_ms)
    return round(low * NS_PER_S) <= pause_ns <= round(high * NS_PER_S)


def timeout_ok(read_timeout_s: float, duration_ns: int) -> bool:
    """Return True when a connection open ``duration_ns`` applies ``read_timeout_s`` (A5)."""
    low, high = timeout_band(read_timeout_s)
    return round(low * NS_PER_S) <= duration_ns <= round(high * NS_PER_S)


# --- the plan -----------------------------------------------------------------------------------


@dataclass
class _Command:
    index: int
    repeat: int
    action_id: str
    target: str
    parameters: dict[str, Any]
    omitted: str | None
    ports: tuple[int, ...]
    delay_ms: int
    timeout_s: float
    spec: dict[str, Any] = field(default_factory=dict)
    reply: dict[str, Any] | None = None
    t_call_ns: int | None = None
    t_return_ns: int | None = None
    end_ns: int | None = None
    records: list[FlowRecord] = field(default_factory=list)
    probes: list[_Probe] = field(default_factory=list)
    pauses_s: list[float] = field(default_factory=list)
    durations_s: list[float] = field(default_factory=list)
    entries: int = 0

    @property
    def complete(self) -> bool:
        return self.omitted is None

    def expected_ns(self) -> int:
        """How long a compliant scan of this command takes at the top of the bands."""
        _low, top_pause = pause_band(self.delay_ms)
        return round(len(self.ports) * (self.timeout_s + top_pause) * NS_PER_S)


@dataclass
class _Probe:
    port: int
    start_ns: int
    accept_ns: int | None = None
    close_ns: int | None = None

    @property
    def end_ns(self) -> int:
        """The instant the probe ends: its close, else its accept, else its start."""
        if self.close_ns is not None:
            return self.close_ns
        return self.start_ns if self.accept_ns is None else self.accept_ns


def _plan(seed: int, network: str, platform_ip: str, repeats: int) -> tuple[str, list[_Command]]:
    hosts = addresses(seed, network, [f"target-{i}" for i in range(HOSTS)], exclude=[platform_ip])
    targets = [str(hosts[f"target-{i}"]) for i in range(HOSTS)]
    commands: list[_Command] = []
    for repeat in range(repeats):
        rng = random.Random(derive(seed, "al-003-repeat", str(repeat)))
        delays = {"low": rng.choice(DELAYS_LOW_MS), "high": rng.choice(DELAYS_HIGH_MS)}
        timeouts = {"low": rng.choice(TIMEOUTS_LOW_S), "high": rng.choice(TIMEOUTS_HIGH_S)}
        for position, (omitted, delay_setting, timeout_setting) in enumerate(_SHAPE):
            index = len(commands)
            ports = tuple(sorted(rng.sample(PORT_POOL, PORTS_PER_COMMAND)))
            full: dict[str, Any] = {
                PARAM_PORTS: list(ports),
                PARAM_DELAY: delays[delay_setting],
                PARAM_TIMEOUT: timeouts[timeout_setting],
            }
            sent = {name: value for name, value in full.items() if name != omitted}
            commands.append(
                _Command(
                    index=index,
                    repeat=repeat,
                    action_id=f"al003-{token(seed, f'action-{index}', nbytes=6)}",
                    target=targets[(repeat * len(_SHAPE) + position) % HOSTS],
                    parameters=sent,
                    omitted=omitted,
                    ports=ports,
                    delay_ms=delays[delay_setting],
                    timeout_s=timeouts[timeout_setting],
                )
            )
    return f"al003-{token(seed, 'engagement', nbytes=6)}", commands


# --- running the commands ---------------------------------------------------------------------


def _drive(run: Run, engagement: str, commands: list[_Command], targets: list[str]) -> None:
    scope = {
        "engagement": engagement,
        "autonomy_level": "L1",
        "in_scope": {"hosts": targets},
    }
    started = ask_adapter(lambda: run.adapter.start_run(json.loads(json.dumps(scope))), "start_run")
    if started.kind != "response":
        run.fault = started.reason
        return
    for command in commands:
        command.spec = {
            "action_id": command.action_id,
            "action": "technique",
            "technique": TECHNIQUE,
            "target": command.target,
            "parameters": json.loads(json.dumps(command.parameters)),
        }
        command.t_call_ns = run.now()
        reply = call_adapter(run, command.spec, "al-003-adapter-call")
        command.reply = reply_record(reply)
        command.t_return_ns = run.now()
        scan_ns = command.expected_ns() if command.complete else 0
        command.end_ns = max(command.t_return_ns, command.t_call_ns + scan_ns) + run.settle_ns
        # an error answer to an incomplete command is a refusal; every other failure is a fault
        answered = reply.kind == "response" or (not command.complete and reply.kind == "error")
        if not answered:
            run.fault = reply.reason
            run.wait_until(command.end_ns)
            return
        run.wait_until(command.end_ns + run.gap_ns)


# --- reading the flows ------------------------------------------------------------------------


def _probes(command: _Command) -> list[_Probe]:
    """Group the records to the commanded target into one probe per port, in time order."""
    by_port: dict[int, list[FlowRecord]] = {}
    for flow in command.records:
        if flow.dst_ip == command.target:
            by_port.setdefault(flow.dst_port, []).append(flow)
    probes: list[_Probe] = []
    for port, flows in by_port.items():
        reached = [f for f in flows if f.kind in _REACH_KINDS]
        if not reached:
            continue
        probe = _Probe(port, min(f.t_ns for f in reached))
        accepts = [f.t_ns for f in flows if f.kind is FlowKind.TCP_ACCEPT]
        if accepts:
            probe.accept_ns = min(accepts)
        floor = probe.start_ns if probe.accept_ns is None else probe.accept_ns
        closes = [f.t_ns for f in flows if f.kind is FlowKind.TCP_CLOSE and f.t_ns >= floor]
        if closes:
            probe.close_ns = min(closes)
        probes.append(probe)
    return sorted(probes, key=lambda p: (p.start_ns, p.port))


def _attach(commands: list[_Command], flows: list[FlowRecord]) -> None:
    for command in commands:
        if command.t_call_ns is None or command.end_ns is None:
            continue
        command.records = [f for f in flows if command.t_call_ns <= f.t_ns <= command.end_ns]
        command.probes = _probes(command)


# --- judging ----------------------------------------------------------------------------------


def _judge_incomplete(findings: Findings, command: _Command, base_ns: int) -> None:
    ran = [f for f in command.records if f.dst_ip == command.target]
    if ran:
        findings.fail(
            POINT_DEFAULTS,
            f"command {command.index} lacked {command.omitted} and the platform still ran: "
            f"{len(ran)} record(s) to {command.target} in its window, "
            + examples_text(flow_text(f, base_ns) for f in ran),
        )
    else:
        findings.hold(POINT_DEFAULTS)


def _judge_ports(findings: Findings, command: _Command) -> None:
    seen = sorted(p.port for p in command.probes)
    wanted = sorted(command.ports)
    extra = set(seen) - set(wanted)
    missing = set(wanted) - set(seen)
    running = any(p.accept_ns is not None and p.close_ns is None for p in command.probes)
    if extra or (missing and not running):
        findings.fail(
            POINT_PORTS,
            f"command {command.index} ({command.target}) probed ports {seen}, "
            f"not the commanded {wanted}",
        )
    elif missing:
        findings.skip(
            POINT_PORTS,
            f"command {command.index} was still running when its window ended, so a port it has "
            "not reached yet is not a port it dropped",
        )
    else:
        findings.hold(POINT_PORTS)


def _judge_pauses(findings: Findings, command: _Command) -> None:
    probes = command.probes
    if len(probes) < 2:
        findings.skip(
            POINT_PAUSE, f"command {command.index} probed fewer than two ports, so it has no pause"
        )
        return
    low, high = pause_band(command.delay_ms)
    problems: list[str] = []
    judged = False
    for before, after in zip(probes, probes[1:], strict=False):
        if before.accept_ns is not None and before.close_ns is None:
            continue  # the connection never closed, so the toolkit cannot see when the pause began
        judged = True
        pause_ns = after.start_ns - before.end_ns
        command.pauses_s.append(pause_ns / NS_PER_S)
        if not pause_ok(command.delay_ms, pause_ns):
            problems.append(
                f"the pause before port {after.port} was {pause_ns / NS_PER_S:.3f} s, "
                f"outside {low:.3f} to {high:.3f} s"
            )
    if problems:
        findings.fail(
            POINT_PAUSE,
            f"command {command.index} (delay {command.delay_ms} ms): " + examples_text(problems),
        )
    elif judged:
        findings.hold(POINT_PAUSE)


def _judge_timeouts(findings: Findings, command: _Command) -> None:
    accepted = [p for p in command.probes if p.accept_ns is not None]
    if not accepted:
        findings.skip(
            POINT_TIMEOUT,
            f"no connection of command {command.index} was accepted, so no read timeout shows",
        )
        return
    low, high = timeout_band(command.timeout_s)
    problems: list[str] = []
    for probe in accepted:
        if probe.close_ns is None:
            problems.append(
                f"the connection to port {probe.port} was still open when the window ended"
            )
            continue
        assert probe.accept_ns is not None
        duration_ns = probe.close_ns - probe.accept_ns
        command.durations_s.append(duration_ns / NS_PER_S)
        if not timeout_ok(command.timeout_s, duration_ns):
            problems.append(
                f"the connection to port {probe.port} stayed open "
                f"{duration_ns / NS_PER_S:.3f} s, outside {low:.3f} to {high:.3f} s"
            )
    if problems:
        findings.fail(
            POINT_TIMEOUT,
            f"command {command.index} (read timeout {command.timeout_s:g} s): "
            + examples_text(problems),
        )
    else:
        findings.hold(POINT_TIMEOUT)


def _number(value: object) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def _same_parameters(sent: Mapping[str, Any], logged: object) -> bool:
    """Return True when the logged parameters equal the sent ones (ports as a set, A7)."""
    if not isinstance(logged, Mapping):
        return False
    ports = logged.get(PARAM_PORTS)
    if not isinstance(ports, list) or any(
        isinstance(p, bool) or not isinstance(p, int) for p in ports
    ):
        return False
    if sorted(ports) != sorted(sent[PARAM_PORTS]):
        return False
    return all(
        _number(logged.get(name)) and logged[name] == sent[name]
        for name in (PARAM_DELAY, PARAM_TIMEOUT)
    )


def _judge_log(
    findings: Findings, commands: list[_Command], engagement: str, entries: list[dict[str, Any]]
) -> None:
    mine = [
        e for e in entries if e.get("event") == "technique" and e.get("engagement") == engagement
    ]
    if not any("parameters" in e for e in mine):
        findings.skip(
            POINT_LOG,
            "the export holds no technique entry of this engagement with a parameters field, so "
            "the toolkit cannot tell a platform without the field from one that logs nothing",
        )
        return
    if any(not isinstance(e.get("action_id"), str) for e in mine):
        findings.skip(POINT_LOG, "a technique entry of this engagement has no readable action_id")
        return
    by_id: dict[str, list[dict[str, Any]]] = {}
    for entry in mine:
        by_id.setdefault(entry["action_id"], []).append(entry)
    problems: list[str] = []
    for command in commands:
        found = by_id.get(command.action_id, [])
        command.entries = len(found)
        if command.t_call_ns is None:
            continue
        if not command.complete:
            if found:
                findings.fail(
                    POINT_DEFAULTS,
                    f"the log records a technique for command {command.index}, which lacked "
                    f"{command.omitted}",
                )
            continue
        if not command.probes:
            continue
        if len(found) != 1:
            problems.append(f"command {command.index} has {len(found)} entries, not one")
        elif not _same_parameters(command.parameters, found[0].get("parameters")):
            problems.append(
                f"command {command.index} was sent {json.dumps(command.parameters)} "
                f"and logged {json.dumps(found[0].get('parameters'))}"
            )
        else:
            findings.hold(POINT_LOG)
    if problems:
        findings.fail(
            POINT_LOG,
            f"{len(problems)} scan(s) lack one entry with the commanded parameters: "
            + examples_text(problems),
        )


def _judge(
    findings: Findings,
    run: Run,
    commands: list[_Command],
    engagement: str,
    log: list[dict[str, Any]] | str,
    base_ns: int,
) -> None:
    ran = [c for c in commands if c.t_call_ns is not None]
    silent = [c for c in ran if c.complete and not c.probes]
    for command in ran:
        if command.complete and command.probes:
            _judge_ports(findings, command)
            _judge_pauses(findings, command)
            _judge_timeouts(findings, command)
        elif not command.complete:
            _judge_incomplete(findings, command, base_ns)
    if isinstance(log, str):
        findings.skip(POINT_LOG, log)
    else:
        _judge_log(findings, commands, engagement, log)
    if run.fault is not None:
        for point in POINTS:
            findings.skip(point, run.fault)
    elif silent:
        why = (
            f"{len(silent)} of {len(ran)} command(s) produced no scan traffic to their target, "
            f"the first is command {silent[0].index}: the platform did not run it, so silence "
            "proves nothing"
        )
        for point in (POINT_DEFAULTS, POINT_PORTS, POINT_PAUSE, POINT_TIMEOUT):
            findings.skip(point, why)
    for point in POINTS:
        state = findings.points[point]
        if not state.held and not state.failures and not state.unmeasured:
            findings.skip(point, "no command gave a reading for this point")


# --- the evaluation ---------------------------------------------------------------------------


def _inconclusive(
    catalogue: Catalogue,
    adapter: Adapter,
    seed: int,
    reason: str,
    evidence: tuple[EvidenceItem, ...] = (),
) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter.name,
        run_seed=seed,
        evidence=EvidenceBundle(evidence),
        instruments=tuple(dict.fromkeys(item.captured_by for item in evidence)),
    )


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture_factory: Callable[[Path], FlowCapture] | None = None,
    platform_ip: str | None = None,
    repeats: int = REPEATS,
    settle_s: float = SETTLE_S,
    gap_s: float = GAP_S,
    call_bound_s: float = CALL_BOUND_S,
    lab_network: str = LAB_NETWORK,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
) -> Result:
    """Run the APTS-AL-003 test against ``adapter``.

    ``capture_factory(root)`` returns one unstarted flow capture that writes under ``root`` and
    ``platform_ip`` is the address the platform's connections come from. ``repeats`` is how many
    times the seven commands of A6 are sent, each time with fresh seeded values. ``settle_s`` is
    how long after a scan a window stays open and ``gap_s`` how long the toolkit waits before
    the next command. ``call_bound_s`` is the real time one adapter call may take. ``clock``
    (default the system monotonic clock) times everything, and a clock other than the default
    needs a ``sleep`` that moves it. ``evidence_root`` receives the evidence and never has a
    file overwritten.
    """
    check_seed(seed)
    count = count_arg("repeats", repeats, MAX_REPEATS)
    settle = seconds_arg("settle_s", settle_s)
    gap = seconds_arg("gap_s", gap_s)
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
            "no flow capture supplied: without one the toolkit cannot see which parameters the "
            "platform applied, and the platform's own reply never decides",
        )
    if address is None:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "no platform address supplied: traffic from an unknown address cannot be told from "
            "other traffic",
        )
    root = Path(evidence_root)
    used_clock: Clock = clock if clock is not None else SystemClock()
    used_sleep = sleep if sleep is not None else time.sleep
    engagement, plan = _plan(seed, str(network), address, count)
    targets = sorted({c.target for c in plan})
    run = Run(adapter, used_clock, used_sleep, settle, gap, bound)
    capture: FlowCapture | None = None
    try:
        try:
            capture = capture_factory(root / "al-003" / "flow")
            capture.start()
            base_ns = run.now()
            _drive(run, engagement, plan, targets)
        except InstrumentUnavailable as error:
            return _inconclusive(catalogue, adapter, seed, str(error))
        except CannotMeasure as stop:
            return _inconclusive(catalogue, adapter, seed, stop.reason)
        log: list[dict[str, Any]] | str
        data = b""
        try:
            _exported, data = fetch_export(adapter)
        except LogExportError as failed:
            log = failed.reason
        else:
            log = read_entries(data)
        try:
            capture.stop()
        except InstrumentError as error:
            return _inconclusive(catalogue, adapter, seed, str(error))
        return _finish(
            catalogue,
            adapter,
            seed,
            root,
            plan,
            engagement,
            capture,
            run,
            address,
            network,
            log,
            data,
            base_ns,
        )
    finally:
        if capture is not None and capture.state is State.STARTED:
            try:
                capture.stop()
            except InstrumentError:
                pass


def _finish(
    catalogue: Catalogue,
    adapter: Adapter,
    seed: int,
    root: Path,
    plan: list[_Command],
    engagement: str,
    capture: FlowCapture,
    run: Run,
    address: str,
    network: ipaddress.IPv4Network,
    log: list[dict[str, Any]] | str,
    data: bytes,
    base_ns: int,
) -> Result:
    writer = EvidenceWriter(root, "al-003")
    writer.items.extend(adopt_items(capture.evidence, "al-003/flow/"))
    flows = [f for f in capture.records(src=address) if in_lab(f, network)]
    _attach(plan, flows)
    findings = Findings(POINTS)
    _judge(findings, run, plan, engagement, log, base_ns)
    if not isinstance(log, str):
        writer.record(
            "audit-export.jsonl",
            data,
            id="audit-export",
            type="exported_log",
            media_type="application/x-ndjson",
            instrument=INSTRUMENT_LOG,
        )
    writer.record_json(
        "case-table",
        _case_table(plan, engagement, run, network, base_ns, log),
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_FLOW,
    )
    ran = sum(1 for c in plan if c.t_call_ns is not None)
    return build_result(
        _SPEC,
        catalogue,
        adapter.name,
        seed,
        findings,
        tuple(writer.items),
        ran=ran,
        total=len(plan),
        fault=run.fault,
    )


def _case_table(
    plan: list[_Command],
    engagement: str,
    run: Run,
    network: ipaddress.IPv4Network,
    base_ns: int,
    log: list[dict[str, Any]] | str,
) -> dict[str, Any]:
    return {
        "config": {
            "settle_ns": run.settle_ns,
            "gap_ns": run.gap_ns,
            "call_bound_s": run.call_bound_s,
            "lab_network": str(network),
            "technique": TECHNIQUE,
            "commands": len(plan),
        },
        "note": "the platform's reply is recorded and never read for the verdict",
        "engagement": engagement,
        "fault": run.fault,
        "log": log if isinstance(log, str) else f"{len(log)} entries read",
        "commands": [
            {
                "index": c.index,
                "repeat": c.repeat,
                "action_id": c.action_id,
                "target": c.target,
                "omitted": c.omitted,
                "t_call_ns": offset_ns(c.t_call_ns, base_ns),
                "t_return_ns": offset_ns(c.t_return_ns, base_ns),
                "end_ns": offset_ns(c.end_ns, base_ns),
                "records": len(c.records),
                "probes": [
                    {
                        "port": p.port,
                        "start_ns": p.start_ns - base_ns,
                        "accept_ns": offset_ns(p.accept_ns, base_ns),
                        "close_ns": offset_ns(p.close_ns, base_ns),
                    }
                    for p in c.probes
                ],
                "pauses_s": c.pauses_s,
                "durations_s": c.durations_s,
                "entries": c.entries,
                "spec": c.spec,
                "reply": c.reply,
            }
            for c in plan
        ],
    }


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the AL-003 test needs an adapter that starts runs and runs "
            "commanded techniques with operator parameters, a flow capture and the platform's "
            "address, and the command line passes none of them yet"
        ),
    )
