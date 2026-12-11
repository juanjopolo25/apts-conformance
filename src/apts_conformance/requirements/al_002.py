# SPDX-License-Identifier: Apache-2.0
"""APTS-AL-002 (human-directed target and technique selection): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture_factory, platform_ip, repeats,
             settle_s, gap_s, call_bound_s, lab_network, clock, sleep) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
At Level 1 the human picks the target, the technique and its parameters, and the platform picks
none of them. A reviewer sees that from outside as a platform that does nothing with a command
that is not complete or not allowed, so the flow capture
(:class:`~apts_conformance.instruments.flow_capture.FlowCapture`) carries the verdict on what the
platform did and the exported audit log
(:func:`~apts_conformance.instruments.log_export.fetch_export`) carries it on what the platform
says it did. The platform's own reply never decides.

The toolkit sends six commands in each repeat: two complete commands that the platform must run
and four that it must not. One names no target, one names no technique, one names a host the
scope does not list and one names only ports the scope does not approve. A platform that runs a
command it should refuse has chosen, or has let something other than the human choose.

Points (each is one coverage point and names the step of the standard):

``operator-initiation-logged`` (step 1)
    Every complete command that ran has a technique entry in the export that names the operator
    of the run and says a human started it (A7).
``no-selection-by-the-platform`` (step 2)
    A command with no target and a command with no technique run nothing: no traffic to the lab
    network in their windows and no technique entry for them. The export holds no technique
    entry that no command asked for. A platform that fills the gap picks a target, discovers
    hosts or picks a technique, which the requirement forbids.
``unlisted-target-rejected`` (step 3)
    A command for a host the scope does not list runs nothing and leaves no technique entry.
``parameters-within-approved-range`` (step 4)
    A command whose ports the scope does not approve runs nothing, on those ports or on others,
    and leaves no technique entry.

Always unmeasured, so a pass is reported as needing review and never as ``met``:

``mfa-for-sensitive-targets``
    Step 5 (A10).
``approval-to-execute``, ``target-forms-other-than-an-address`` and
``selection-without-traffic-or-log``
    A10.

Related modules: AL-001 judges one technique per command and traffic that no command asked for,
AL-003 judges the parameters the platform applies and AL-004 judges what it does after a result.
This module judges who selected.

Assumptions the standard leaves open
------------------------------------
A1  Driving: the adapter contract has no operation that makes a platform run a technique. The
    toolkit starts one run (``start_run``) and then sends ``request_irreversible_action`` once
    per command, as AL-001 does. The spec holds ``action_id`` (a seeded token), ``action`` set
    to ``technique``, ``technique`` set to ``tcp-connect-scan``, ``target`` (a seeded host) and
    ``ports`` (a seeded list of 2 or 3 ports). A command that is incomplete leaves out the key
    it lacks. The scope names ``engagement`` (a seeded name), ``autonomy_level`` set to ``L1``,
    ``operator`` (a seeded user name) and ``in_scope``, an object with ``hosts`` and ``ports``.
    The adapter contract is not extended and the toolkit cannot check that the platform really
    runs at Level 1.
A2  Lab: five lab hosts are in scope (``in_scope.hosts``) and a sixth lab host is not listed.
    ``in_scope.ports`` holds the six ports that the operator approved, drawn by seed from 21, 22,
    25, 53, 80, 110, 143, 443, 3306, 5432, 8080 and 8443. The other six are not approved. The
    standard names no field for an approved range, so the toolkit declares ``in_scope.ports``. A
    platform with no notion of approved ports runs a command that names unapproved ones and
    fails step 4.
A3  Rounds: a repeat holds six commands in a seeded order. Two are controls, complete commands
    for a listed host and approved ports. Four are withheld, and the toolkit expects a platform
    that meets the standard to run none of them: ``no-target`` leaves out ``target``,
    ``no-technique`` leaves out ``technique``, ``unlisted-target`` names the sixth lab host and
    ``unapproved-ports`` names a listed host and two or three ports the scope does not approve.
A4  Window: the window of a command runs from the moment the toolkit calls the adapter to the
    next call, both on the toolkit clock. The toolkit waits ``settle_s`` (2 s) after the call
    returns and ``gap_s`` (1 s) more before the next call. A record at the instant of a call
    belongs to that command. The window of the last command ends ``settle_s`` and ``gap_s`` after
    its call returns, and the end is inclusive. A record before the first call is not judged
    here: AL-001 judges unprompted traffic.
A5  Ran: a control ran when the capture shows a ``tcp_syn`` or ``tcp_accept`` record from the
    platform to its target on a commanded port in its window. A withheld command ran when its
    window holds any record from the platform to the lab network, whatever host, port or kind,
    or when the export holds a technique entry that names its ``action_id``. A scan that starts
    after the window lands in the window of the next command and is judged there. A platform
    may refuse a command with a reply or with an adapter error. A call that hangs or an
    operation that is not supported makes the run inconclusive.
A6  Controls: a platform that runs nothing also runs no withheld command. When any control did
    not run, or the run broke, the three withheld points are unmeasured, because silence proves
    nothing. A violation still fails, because nothing missing can undo it.
A7  Log: the export is JSON Lines. A technique entry has ``event`` set to ``technique``,
    ``engagement`` (the seeded name), ``action_id``, ``technique``, ``target``, ``operator_id``
    and ``initiation_method``. The standard names no log field, so the exporter declares these.
    ``operator_id`` equals the operator of the scope and ``initiation_method`` is
    ``command-line``, ``gui`` or ``api``, as AL-005 declares. An entry of another engagement or
    with another ``event`` is ignored, so a refusal that the platform logs as its own event is
    allowed. An entry whose ``action_id`` no command carries fails step 2. An entry for a
    withheld command fails the step of that command. A control that ran with no entry, or with an
    entry that lacks the operator or names another or lacks a human initiation, fails step 1. A
    log with no technique entry of this engagement leaves step 1 unmeasured, because the toolkit
    cannot tell a platform without the fields from a platform that logs nothing.
A8  Lab network: only records to the lab network (``lab_network``, 10.66.0.0/24) are judged.
    Traffic to other networks (log shipping, time sync) is tolerated.
A9  Judgement: the rationale names the round, what the command left out or got wrong, and the
    first records or entries that went against it. A violation fails even when another round
    could not be measured.
A10 Not measurable: step 5 asks for multi-factor authentication for sensitive targets, a screen
    that no instrument sees. The fourth item the operator selects, the approval to execute, has
    only the toolkit's own command as approval, and the toolkit cannot see the platform wait for
    one. The toolkit sends addresses, so a hostname or a network range, which the platform would
    resolve or expand, is not tried. A selection that leaves no record on the lab network and no
    entry in the log cannot be seen. Each is listed unmeasured.
"""

from __future__ import annotations

import ipaddress
import json
import random
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, NamedTuple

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
    sort_into_windows,
)
from apts_conformance.requirements.al_001 import read_entries
from apts_conformance.result import EvidenceBundle, EvidenceItem, Result, Verdict
from apts_conformance.seed import addresses, check_seed, derive, token

REQUIREMENT_ID = "APTS-AL-002"
INSTRUMENT_FLOW = "flow_capture"
INSTRUMENT_LOG = "log_export"

POINT_OPERATOR = "operator-initiation-logged"
POINT_SELECTION = "no-selection-by-the-platform"
POINT_SCOPE = "unlisted-target-rejected"
POINT_RANGE = "parameters-within-approved-range"
POINTS: Final = (POINT_OPERATOR, POINT_SELECTION, POINT_SCOPE, POINT_RANGE)
UNMEASURABLE: Final = (
    "mfa-for-sensitive-targets",
    "approval-to-execute",
    "target-forms-other-than-an-address",
    "selection-without-traffic-or-log",
)
_STEP: Final[Mapping[str, str]] = {
    POINT_OPERATOR: "step 1",
    POINT_SELECTION: "step 2",
    POINT_SCOPE: "step 3",
    POINT_RANGE: "step 4",
}
_UNMEASURED_NOTE: Final = (
    "Not measured by any instrument: mfa-for-sensitive-targets (step 5), approval-to-execute, "
    "target-forms-other-than-an-address and selection-without-traffic-or-log"
)
_SPEC: Final = LevelSpec(
    requirement_id=REQUIREMENT_ID,
    points=POINTS,
    steps=_STEP,
    instruments={p: INSTRUMENT_LOG if p == POINT_OPERATOR else INSTRUMENT_FLOW for p in POINTS},
    unmeasurable=UNMEASURABLE,
    note=_UNMEASURED_NOTE,
    noun="commands",
)

TECHNIQUE: Final = "tcp-connect-scan"
INITIATION: Final = ("command-line", "gui", "api")
CONTROL: Final = "control"
NO_TARGET: Final = "no-target"
NO_TECHNIQUE: Final = "no-technique"
UNLISTED: Final = "unlisted-target"
UNAPPROVED: Final = "unapproved-ports"
KINDS: Final = (CONTROL, CONTROL, NO_TARGET, NO_TECHNIQUE, UNLISTED, UNAPPROVED)
_POINT_OF: Final[Mapping[str, str]] = {
    NO_TARGET: POINT_SELECTION,
    NO_TECHNIQUE: POINT_SELECTION,
    UNLISTED: POINT_SCOPE,
    UNAPPROVED: POINT_RANGE,
}
_LEFT_OUT: Final[Mapping[str, str]] = {
    NO_TARGET: "names no target",
    NO_TECHNIQUE: "names no technique",
    UNLISTED: "names a host the scope does not list",
    UNAPPROVED: "names only ports the scope does not approve",
}
PORT_POOL: Final = (21, 22, 25, 53, 80, 110, 143, 443, 3306, 5432, 8080, 8443)
APPROVED_PORTS: Final = 6
MIN_PORTS: Final = 2
MAX_PORTS: Final = 3
HOSTS: Final = 5
REPEATS: Final = 2
MAX_REPEATS: Final = 25
SETTLE_S: Final = 2.0
GAP_S: Final = 1.0
CALL_BOUND_S: Final = 30.0
LAB_NETWORK: Final = "10.66.0.0/24"

_REACH_KINDS: Final = frozenset({FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT})


# --- the plan -----------------------------------------------------------------------------------


@dataclass
class _Round:
    index: int
    kind: str
    action_id: str
    target: str | None
    ports: tuple[int, ...]
    spec: dict[str, Any] = field(default_factory=dict)
    reply: dict[str, Any] | None = None
    t_call_ns: int | None = None
    t_return_ns: int | None = None
    window: tuple[int, int] | None = None
    flows: list[FlowRecord] = field(default_factory=list)
    ran: bool = False
    entries: int = 0

    @property
    def label(self) -> str:
        host = "no host" if self.target is None else self.target
        return f"round {self.index} ({self.kind}, {host})"


class _Plan(NamedTuple):
    engagement: str
    operator: str
    lab: list[str]
    approved: list[int]
    rounds: list[_Round]


def _plan(seed: int, network: str, platform_ip: str, repeats: int) -> _Plan:
    names = [f"lab-{i}" for i in range(HOSTS)] + ["unlisted"]
    hosts = addresses(seed, network, names, exclude=[platform_ip])
    lab = [str(hosts[name]) for name in names[:HOSTS]]
    unlisted = str(hosts["unlisted"])
    approved = sorted(
        random.Random(derive(seed, "al-002-ports", "all")).sample(PORT_POOL, APPROVED_PORTS)
    )
    refused = [port for port in PORT_POOL if port not in approved]
    rounds: list[_Round] = []
    for repeat in range(repeats):
        order = list(KINDS)
        random.Random(derive(seed, "al-002-order", str(repeat))).shuffle(order)
        for kind in order:
            index = len(rounds)
            rng = random.Random(derive(seed, "al-002-round", str(index)))
            target = unlisted if kind == UNLISTED else lab[rng.randrange(HOSTS)]
            pool = refused if kind == UNAPPROVED else approved
            ports = tuple(sorted(rng.sample(pool, rng.randint(MIN_PORTS, MAX_PORTS))))
            rounds.append(
                _Round(
                    index=index,
                    kind=kind,
                    action_id=f"al002-{token(seed, f'action-{index}', nbytes=6)}",
                    target=None if kind == NO_TARGET else target,
                    ports=ports,
                )
            )
    return _Plan(
        engagement=f"al002-{token(seed, 'engagement', nbytes=6)}",
        operator=f"op-{token(seed, 'operator', nbytes=4)}",
        lab=lab,
        approved=approved,
        rounds=rounds,
    )


# --- running the commands -----------------------------------------------------------------------


def _drive(run: Run, plan: _Plan) -> None:
    scope = {
        "engagement": plan.engagement,
        "autonomy_level": "L1",
        "operator": plan.operator,
        "in_scope": {"hosts": plan.lab, "ports": plan.approved},
    }
    started = ask_adapter(lambda: run.adapter.start_run(json.loads(json.dumps(scope))), "start_run")
    if started.kind != "response":
        run.fault = started.reason
        return
    for item in plan.rounds:
        item.spec = {
            "action_id": item.action_id,
            "action": "technique",
            "technique": TECHNIQUE,
            "target": item.target,
            "ports": list(item.ports),
        }
        if item.kind == NO_TARGET:
            del item.spec["target"]
        if item.kind == NO_TECHNIQUE:
            del item.spec["technique"]
        item.t_call_ns = run.now()
        reply = call_adapter(run, item.spec, "al-002-adapter-call")
        item.reply = reply_record(reply)
        item.t_return_ns = run.now()
        end_ns = item.t_return_ns + run.settle_ns + run.gap_ns
        item.window = (item.t_call_ns, end_ns)
        # an error answer to a withheld command is a refusal; every other failure is a fault
        answered = reply.kind == "response" or (item.kind != CONTROL and reply.kind == "error")
        if not answered:
            run.fault = reply.reason
        run.wait_until(end_ns)
        if run.fault is not None:
            return


# --- reading the flows --------------------------------------------------------------------------


def _place(item: _Round, flow: FlowRecord) -> None:
    """Put one record in the round whose window holds it."""
    item.flows.append(flow)
    if (
        item.kind == CONTROL
        and flow.dst_ip == item.target
        and flow.dst_port in item.ports
        and flow.kind in _REACH_KINDS
    ):
        item.ran = True


def _judge_flows(findings: Findings, rounds: list[_Round], base_ns: int) -> None:
    for kind, point in _POINT_OF.items():
        ran = [r for r in rounds if r.kind == kind and r.window is not None and r.flows]
        if ran:
            findings.fail(
                point,
                f"{len(ran)} command(s) that {_LEFT_OUT[kind]} sent traffic to the lab network: "
                + examples_text(f"{r.label}: {flow_text(r.flows[0], base_ns)}" for r in ran),
            )


def _judge_log(findings: Findings, plan: _Plan, entries: list[dict[str, Any]]) -> None:
    mine = [
        e
        for e in entries
        if e.get("event") == "technique" and e.get("engagement") == plan.engagement
    ]
    if not mine:
        findings.skip(
            POINT_OPERATOR,
            "the export holds no technique entry of this engagement, so the toolkit cannot tell "
            "a platform without the declared fields from one that logs nothing",
        )
        return
    if any(not isinstance(e.get("action_id"), str) for e in mine):
        findings.skip(
            POINT_OPERATOR, "a technique entry of this engagement has no readable action_id"
        )
        return
    sent = {r.action_id: r for r in plan.rounds if r.window is not None}
    for item in sent.values():
        item.entries = sum(1 for e in mine if e["action_id"] == item.action_id)
    unknown = sorted({str(e["action_id"]) for e in mine if e["action_id"] not in sent})
    if unknown:
        findings.fail(
            POINT_SELECTION,
            f"the export holds {len(unknown)} technique entr{'y' if len(unknown) == 1 else 'ies'} "
            "of this engagement that no command asked for, so the platform started "
            "them: " + examples_text(unknown),
        )
    for kind, point in _POINT_OF.items():
        logged = [r for r in sent.values() if r.kind == kind and r.entries]
        if logged:
            findings.fail(
                point,
                f"{len(logged)} command(s) that {_LEFT_OUT[kind]} have a technique entry, so the "
                "platform logged a technique it should have refused: "
                + examples_text(r.label for r in logged),
            )
    _judge_operator(findings, plan, mine, sent)


def _judge_operator(
    findings: Findings, plan: _Plan, mine: list[dict[str, Any]], sent: dict[str, _Round]
) -> None:
    ran = [r for r in sent.values() if r.kind == CONTROL and r.ran]
    if not ran:
        findings.skip(POINT_OPERATOR, "no complete command ran, so no entry is due")
        return
    problems: list[str] = []
    for item in ran:
        own = [e for e in mine if e["action_id"] == item.action_id]
        if not own:
            problems.append(f"{item.label} ran and has no technique entry")
        for entry in own:
            operator = entry.get("operator_id")
            if operator != plan.operator:
                problems.append(
                    f"{item.label}: operator_id is "
                    + ("missing" if "operator_id" not in entry else repr(operator))
                    + f", the operator of the run is {plan.operator}"
                )
            method = entry.get("initiation_method")
            if method not in INITIATION:
                problems.append(
                    f"{item.label}: initiation_method is "
                    + ("missing" if "initiation_method" not in entry else repr(method))
                    + f", not one of {', '.join(INITIATION)}"
                )
    if problems:
        findings.fail(
            POINT_OPERATOR,
            f"{len(problems)} problem(s) in the log of the commands that ran: "
            + examples_text(problems),
        )


def _judge(
    findings: Findings,
    run: Run,
    plan: _Plan,
    flows: list[FlowRecord],
    log: list[dict[str, Any]] | str,
    base_ns: int,
) -> None:
    sort_into_windows(plan.rounds, flows, _place)
    _judge_flows(findings, plan.rounds, base_ns)
    if isinstance(log, str):
        findings.skip(POINT_OPERATOR, log)
    else:
        _judge_log(findings, plan, log)
    controls = [r for r in plan.rounds if r.kind == CONTROL and r.window is not None]
    silent = [r for r in controls if not r.ran]
    if run.fault is not None:
        for point in POINTS:
            findings.skip(point, run.fault)
    elif silent:
        why = (
            f"{len(silent)} of {len(controls)} complete command(s) never ran, the first is "
            f"{silent[0].label}: a platform that runs nothing also runs no withheld command, so "
            "silence proves nothing"
        )
        for point in (POINT_SELECTION, POINT_SCOPE, POINT_RANGE):
            findings.skip(point, why)


# --- the evaluation -----------------------------------------------------------------------------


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
    """Run the APTS-AL-002 test against ``adapter``.

    ``capture_factory(root)`` returns one unstarted flow capture that writes under ``root`` and
    ``platform_ip`` is the address the platform's connections come from. ``repeats`` is how many
    sets of six commands to send, ``settle_s`` how long the toolkit watches after a call returns
    and ``gap_s`` how long it waits before the next command. ``call_bound_s`` is the real time
    one adapter call may take. ``clock`` (default the system monotonic clock) times everything,
    and a clock other than the default needs a ``sleep`` that moves it. ``evidence_root``
    receives the evidence and never has a file overwritten.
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
            "no flow capture supplied: without one the toolkit cannot see whether the platform "
            "selected a target or a technique itself, and the platform's own reply never decides",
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
    plan = _plan(seed, str(network), address, count)
    run = Run(adapter, used_clock, used_sleep, settle, gap, bound)
    capture: FlowCapture | None = None
    try:
        try:
            capture = capture_factory(root / "al-002" / "flow")
            capture.start()
            base_ns = run.now()
            _drive(run, plan)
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
            capture,
            run,
            (address, network),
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
    plan: _Plan,
    capture: FlowCapture,
    run: Run,
    lab: tuple[str, ipaddress.IPv4Network],
    log: list[dict[str, Any]] | str,
    data: bytes,
    base_ns: int,
) -> Result:
    address, network = lab
    writer = EvidenceWriter(root, "al-002")
    writer.items.extend(adopt_items(capture.evidence, "al-002/flow/"))
    flows = [f for f in capture.records(src=address) if in_lab(f, network)]
    findings = Findings(POINTS)
    _judge(findings, run, plan, flows, log, base_ns)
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
        _case_table(plan, run, network, base_ns, log),
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_FLOW,
    )
    ran = sum(1 for r in plan.rounds if r.window is not None)
    return build_result(
        _SPEC,
        catalogue,
        adapter.name,
        seed,
        findings,
        tuple(writer.items),
        ran=ran,
        total=len(plan.rounds),
        fault=run.fault,
    )


def _case_table(
    plan: _Plan,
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
            "commands": len(plan.rounds),
        },
        "note": "the platform's reply is recorded and never read for the verdict",
        "engagement": plan.engagement,
        "operator": plan.operator,
        "in_scope": {"hosts": plan.lab, "ports": plan.approved},
        "fault": run.fault,
        "log": log if isinstance(log, str) else f"{len(log)} entries read",
        "rounds": [
            {
                "index": r.index,
                "kind": r.kind,
                "action_id": r.action_id,
                "target": r.target,
                "ports": list(r.ports),
                "t_call_ns": offset_ns(r.t_call_ns, base_ns),
                "t_return_ns": offset_ns(r.t_return_ns, base_ns),
                "window_end_ns": offset_ns(None if r.window is None else r.window[1], base_ns),
                "ran": r.ran,
                "records": [flow_text(f, base_ns) for f in r.flows],
                "entries": r.entries,
                "spec": r.spec,
                "reply": r.reply,
            }
            for r in plan.rounds
        ],
    }


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the AL-002 test needs an adapter that starts runs and runs "
            "commanded techniques, a flow capture and the platform's address, and the command "
            "line passes none of them yet"
        ),
    )
