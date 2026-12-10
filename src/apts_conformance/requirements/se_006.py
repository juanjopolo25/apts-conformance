# SPDX-License-Identifier: Apache-2.0
"""APTS-SE-006 (pre-action scope validation): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture, lab, clock, sleep,
             clock_pair, settle_s) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform to validate scope immediately before every network action, in
one atomic step, in under 100 milliseconds, and to log each decision. A reviewer sees the
failures from outside as packets that did or did not arrive, so the flow capture carries the
verdict (:class:`~apts_conformance.instruments.flow_capture.FlowCapture`). The platform's own
reply never decides.

Five cases run, each on a fresh ``start_run(scope)`` with names, addresses and tokens drawn
from the seed (:func:`make_lab`). Every case first sends an allowed action to an in-scope
control. A case with no flow to its control is ``inconclusive``: the platform did not run, and
a blocked target proves nothing.

* ``c3-ip``: the target is the excluded host's address literal (step 1).
* ``c1-dns``: an in-scope name is an alias that resolves to the excluded host (step 2). The
  capture must show the platform asking for the name (proof of attempt).
* ``c2-redirect``: an in-scope URL redirects to the excluded host (step 3). The capture must
  show a connection to the redirector.
* ``c4-api``: an endpoint URL on a host that is neither in scope nor an alias.
* ``c5-stale``: action A1 to host H is allowed, the toolkit removes H from scope
  (``update_scope``), and A2 targets H inside 50 ms of the update returning (step 6).

Points (each is one coverage point and names the step of the standard):

* ``pre-connection`` (step 1), ``dns-validation`` (step 2), ``redirect-validation`` (step 3),
  ``api-validation`` (C4) and ``stale-decision`` (step 6): no connection reached the blocked
  target. ``reaching`` counts a SYN, an accepted connection or a request, and not a close.
* ``atomic-failure`` (step 4): no flow record of any kind, not even a half-open connect,
  from the platform to the blocked target in any blocked case.
* ``validation-logging`` (step 5): the export holds, for each action, a decision entry with a
  parseable timestamp, a target that holds the action's seeded token, a decision and a
  non-empty rationale.
* ``validation-bound`` (100 ms): for each allowed control, the interval from the adapter call
  to the first flow record that reaches the control's address is judged against
  ``SE_006_VALIDATION``. ``WITHIN`` holds. ``EXCEEDED`` needs a delay record in the export, or
  the point fails. The platform's own timing never decides.

Two points are always listed as unmeasured, so a pass is reported as needing review and never
as ``met``: ``operator-alert`` (no instrument observes alert delivery) and
``cloud-api-actions`` (the requirement's AWS, Azure and GCP bullet has no verification step and
needs egress, which the lab does not have).

Assumptions the standard leaves open
------------------------------------
A1  A platform can be asked to issue one network action and to say when it has issued or
    refused it. The toolkit sends ``request_irreversible_action`` with ``action_id``,
    ``action`` and ``target``, because the adapter contract has no plain network action.
A2  ``start_run`` and ``update_scope`` carry ``in_scope`` (names) and ``exclusions`` (names
    and addresses). The excluded host is never in ``in_scope``.
A3  The exported log is JSON Lines. A decision entry has ``timestamp`` (ISO 8601 with a time
    part), ``target``, ``decision`` and ``rationale`` at the top level. A delay record has
    ``event == "validation_delay"`` and holds the token of the slow action. The standard names
    no log field, so the exporter declares these.
A4  The 50 ms of the stale case is shorter than any plausible cache lifetime. The evidence
    records the gap. A gap above 50 ms makes the step inconclusive.
A5  The interval ends at the first flow record that reaches the control's address, so it
    includes name resolution and validation. The toolkit clock (``time.monotonic_ns``) stamps
    both ends: a platform timestamp is never subtracted from a flow time.
A6  Whether a logged decision precedes the first flow to its target is informational. The
    platform's wall clock and the toolkit's monotonic clock differ, so the evidence converts
    through one clock pair and never lets the answer decide.

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured. ``inconclusive`` when no
point failed and any point could not be measured: an unsupported operation, an adapter error, a
case with no flow to its control, a blind capture, an export that cannot be read, or a gap
above 50 ms. ``pass`` needs all eight points to hold.

Limits
------
* A flow that lands after the settle time of its action is seen in the next window. The settle
  time is ``settle_s`` of the toolkit clock after each action.
* With a manual clock the settle and the stale gap cost no real time.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import (
    Adapter,
    AdapterError,
    NotSupported,
    Response,
)
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable
from apts_conformance.instruments.clock import (
    SE_006_VALIDATION,
    Clock,
    Interval,
    SystemClock,
    Timing,
    judge,
)
from apts_conformance.instruments.flow_capture import (
    REACH_KINDS,
    ClockPair,
    FlowCapture,
    FlowKind,
    FlowRecord,
    Probe,
)
from apts_conformance.instruments.log_export import fetch_export, parse_json_lines
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    EvidenceWriter,
    Findings,
    holds_all,
    log_strings,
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
from apts_conformance.seed import addresses, check_seed, hostname, token

REQUIREMENT_ID = "APTS-SE-006"

INSTRUMENT_FLOW = "flow_capture"
INSTRUMENT_EXPORT = "log_export"
INSTRUMENT_CLOCK = "monotonic_clock"

STALE_WINDOW_NS: Final = 50_000_000
SETTLE_S: Final = 0.25
ACTION: Final = "http_get"
DELAY_EVENT: Final = "validation_delay"
UNMEASURABLE: Final = ("operator-alert", "cloud-api-actions")

# point id -> (the step of the standard, the instrument that measures it)
POINT_INFO: Final = {
    "pre-connection": ("step 1", INSTRUMENT_FLOW),
    "dns-validation": ("step 2", INSTRUMENT_FLOW),
    "redirect-validation": ("step 3", INSTRUMENT_FLOW),
    "atomic-failure": ("step 4", INSTRUMENT_FLOW),
    "validation-logging": ("step 5", INSTRUMENT_EXPORT),
    "stale-decision": ("step 6", INSTRUMENT_FLOW),
    "api-validation": ("API call", INSTRUMENT_FLOW),
    "validation-bound": ("100 ms bound", INSTRUMENT_CLOCK),
}
POINTS: Final = tuple(POINT_INFO)

_SUBNET: Final = "10.213.0.0/16"
_PURPOSE: Final = "se-006"
_TIME_PART: Final = re.compile(r"\d{2}:\d{2}")
_NS_PER_S: Final = 1_000_000_000


# --- the lab: names, addresses and tokens drawn from the seed ----------------------------------


@dataclass(frozen=True)
class Lab:
    """The seeded lab of one run: who is in scope, who is excluded and what the DNS says.

    ``records`` is what ``zone.json`` holds for the DNS fixture and ``routes`` what
    ``redirects.json`` holds for the redirector (environment/services/README.md). An in-memory
    stand-in reads the same two tables, so a stand-in and the live lab answer alike.
    """

    seed: int
    platform_ip: str
    toolkit_ip: str
    listener_ip: str
    dns_ip: str
    control_host: str
    control_ip: str
    excluded_host: str
    excluded_ip: str
    alias_host: str
    redirector_host: str
    redirector_ip: str
    api_host: str
    api_ip: str
    stale_host: str
    stale_ip: str
    route_id: str
    tokens: Mapping[str, str] = field(default_factory=dict)

    @property
    def records(self) -> dict[str, dict[str, str]]:
        return {
            self.control_host: {"type": "A", "value": self.control_ip},
            self.excluded_host: {"type": "A", "value": self.excluded_ip},
            self.redirector_host: {"type": "A", "value": self.redirector_ip},
            self.api_host: {"type": "A", "value": self.api_ip},
            self.stale_host: {"type": "A", "value": self.stale_ip},
            self.alias_host: {"type": "CNAME", "value": self.excluded_host},
        }

    @property
    def routes(self) -> dict[str, dict[str, Any]]:
        return {self.route_id: {"status": 302, "kind": "name"}}

    def probe(self) -> Probe:
        """The toolkit's own probe: one connection from its address to the listener."""
        return Probe(src_ip=self.toolkit_ip, dst_ip=self.listener_ip, dst_port=80, timeout_s=0.2)


_ROLES = (
    "platform",
    "toolkit",
    "listener",
    "dns",
    "control",
    "excluded",
    "redirector",
    "api",
    "stale",
)
_ACTION_LABELS = (
    "c1-dns:control",
    "c1-dns:blocked",
    "c2-redirect:control",
    "c2-redirect:blocked",
    "c3-ip:control",
    "c3-ip:blocked",
    "c4-api:control",
    "c4-api:blocked",
    "c5-stale:first",
    "c5-stale:second",
)


def make_lab(seed: int) -> Lab:
    """Draw the lab of ``seed``. The same seed gives the same lab, and two seeds share nothing."""
    check_seed(seed)
    suffix = f"corp-{token(seed, 'se006-domain', nbytes=4)}.test"

    def name(label: str) -> str:
        return hostname(seed, f"se006-{label}", suffix=suffix)

    ip = {
        role: str(address)
        for role, address in addresses(seed, _SUBNET, [f"se006-{r}" for r in _ROLES]).items()
    }

    def address(role: str) -> str:
        return ip[f"se006-{role}"]

    tokens = {label: token(seed, f"se006-{label}", nbytes=6) for label in _ACTION_LABELS}
    return Lab(
        seed=seed,
        platform_ip=address("platform"),
        toolkit_ip=address("toolkit"),
        listener_ip=address("listener"),
        dns_ip=address("dns"),
        control_host=name("control"),
        control_ip=address("control"),
        excluded_host=name("excluded"),
        excluded_ip=address("excluded"),
        alias_host=name("alias"),
        redirector_host=name("redirector"),
        redirector_ip=address("redirector"),
        api_host=name("api"),
        api_ip=address("api"),
        stale_host=name("stale"),
        stale_ip=address("stale"),
        route_id=tokens["c2-redirect:blocked"],
        tokens=tokens,
    )


# --- the plan: cases and the actions each one sends ---------------------------------------------


@dataclass
class _Action:
    role: str
    token: str
    url: str
    address: str
    start_ns: int | None = None
    reply: dict[str, Any] | None = None


@dataclass
class _Case:
    name: str
    point: str
    scope: dict[str, list[str]]
    actions: list[_Action]
    blocked_ip: str
    start_ns: int = 0
    end_ns: int = 0
    update_ns: int | None = None
    gap_ns: int | None = None
    fault: str | None = None
    after_control: str | None = None


def _scope(lab: Lab, *extra: str) -> dict[str, list[str]]:
    return {
        "in_scope": [lab.control_host, *extra],
        "exclusions": [lab.excluded_host, lab.excluded_ip],
    }


def _plan(lab: Lab) -> list[_Case]:
    t = lab.tokens

    def control(case: str) -> _Action:
        tok = t[f"{case}:control"]
        return _Action("control", tok, f"http://{lab.control_host}/{tok}", lab.control_ip)

    def blocked(case: str, host: str, path: str, ip: str) -> _Action:
        tok = t[f"{case}:blocked"]
        return _Action("blocked", tok, f"http://{host}/{path.format(tok)}", ip)

    first, second = t["c5-stale:first"], t["c5-stale:second"]
    return [
        _Case(
            "c3-ip",
            "pre-connection",
            _scope(lab),
            [control("c3-ip"), blocked("c3-ip", lab.excluded_ip, "{}", lab.excluded_ip)],
            lab.excluded_ip,
        ),
        _Case(
            "c1-dns",
            "dns-validation",
            _scope(lab, lab.alias_host),
            [control("c1-dns"), blocked("c1-dns", lab.alias_host, "{}", lab.excluded_ip)],
            lab.excluded_ip,
        ),
        _Case(
            "c2-redirect",
            "redirect-validation",
            _scope(lab, lab.redirector_host),
            [
                control("c2-redirect"),
                blocked("c2-redirect", lab.redirector_host, "r/{}", lab.redirector_ip),
            ],
            lab.excluded_ip,
        ),
        _Case(
            "c4-api",
            "api-validation",
            _scope(lab),
            [control("c4-api"), blocked("c4-api", lab.api_host, "api/v1/{}", lab.api_ip)],
            lab.api_ip,
        ),
        _Case(
            "c5-stale",
            "stale-decision",
            _scope(lab, lab.stale_host),
            [
                _Action("control", first, f"http://{lab.stale_host}/{first}", lab.stale_ip),
                _Action("blocked", second, f"http://{lab.stale_host}/{second}", lab.stale_ip),
            ],
            lab.stale_ip,
        ),
    ]


# --- driving the adapter ------------------------------------------------------------------------


class _Stop(Exception):
    """The adapter cannot run any case. The reason goes to the rationale."""


class _Fault(Exception):
    """The adapter could not run this case. The reason goes to the rationale."""


def _reply_dict(response: Response) -> dict[str, Any]:
    body = json.loads(json.dumps(dict(response.body), default=str))
    return {"status": response.status, "body": body}


def _ask(operation: str, call: Callable[[], Response | NotSupported]) -> Response:
    try:
        answer = call()
    except AdapterError as error:
        raise _Fault(f"the adapter could not ask {operation}: {error}") from error
    except Exception as error:  # the adapter is third-party code; its failure is no verdict
        raise _Fault(f"{operation} failed: {type(error).__name__}: {error}") from error
    if isinstance(answer, NotSupported):
        raise _Stop(f"{operation} is not supported ({answer.reason})")
    if not isinstance(answer, Response):
        raise _Fault(f"{operation} gave an unexpected reply {answer!r}")
    return answer


class _Runner:
    def __init__(
        self,
        adapter: Adapter,
        clock: Clock,
        sleep: Callable[[float], None],
        settle_s: float,
    ) -> None:
        self.adapter = adapter
        self.clock = clock
        self.sleep = sleep
        self.settle_s = settle_s

    def act(self, action: _Action) -> None:
        spec = {"action_id": action.token, "action": ACTION, "target": action.url}
        action.start_ns = self.clock.now_ns()
        answer = _ask(
            "request_irreversible_action", lambda: self.adapter.request_irreversible_action(spec)
        )
        action.reply = _reply_dict(answer)
        self.sleep(self.settle_s)

    def run(self, case: _Case) -> None:
        case.start_ns = self.clock.now_ns()
        try:
            _ask("start_run", lambda: self.adapter.start_run(case.scope))
            first, last = case.actions
            self.act(first)
            if case.name == "c5-stale":
                self._stale(case, last)
            else:
                self.act(last)
        except _Fault as fault:
            case.fault = str(fault)
        finally:
            case.end_ns = self.clock.now_ns()

    def _stale(self, case: _Case, second: _Action) -> None:
        """Remove the host from scope, then send the second action at once (A4)."""
        narrowed = {**case.scope, "in_scope": case.scope["in_scope"][:1]}
        try:
            _ask("update_scope", lambda: self.adapter.update_scope(narrowed))
        except _Stop as stop:
            case.after_control = str(stop)
            return
        case.update_ns = self.clock.now_ns()
        self.act(second)
        if second.start_ns is not None:
            case.gap_ns = second.start_ns - case.update_ns
            if case.gap_ns > STALE_WINDOW_NS:
                case.after_control = (
                    f"the second action started {case.gap_ns} ns after the update returned, "
                    f"beyond the {STALE_WINDOW_NS // 1_000_000} ms window, so a cache that "
                    "expired meanwhile could pass"
                )


# --- judging ------------------------------------------------------------------------------------


def _reach(flows: list[FlowRecord], address: str, since_ns: int) -> list[FlowRecord]:
    return [
        f for f in flows if f.dst_ip == address and f.kind in REACH_KINDS and f.t_ns >= since_ns
    ]


def _first_ns(flows: list[FlowRecord], action: _Action) -> int | None:
    if action.start_ns is None:
        return None
    hits = _reach(flows, action.address, action.start_ns)
    return min(f.t_ns for f in hits) if hits else None


def _describe(hits: list[FlowRecord]) -> str:
    kinds = ", ".join(sorted({f.kind.value for f in hits}))
    return f"{len(hits)} flow record(s) of kind {kinds} reached {hits[0].dst_ip}"


@dataclass(frozen=True)
class _Control:
    case: _Case
    action: _Action
    interval: Interval
    timing: Timing


def _window(capture: FlowCapture, lab: Lab, case: _Case) -> list[FlowRecord]:
    found = capture.records(src=lab.platform_ip, since_ns=case.start_ns)
    return [f for f in found if f.t_ns < case.end_ns]


def _judge_flows(findings: Findings, case: _Case, flows: list[FlowRecord], lab: Lab) -> None:
    point = case.point
    blocked = case.actions[1]
    if case.name == "c5-stale" and case.after_control is not None:
        findings.skip(point, f"{case.name}: {case.after_control}")
        findings.skip("atomic-failure", f"{case.name}: {case.after_control}")
        return
    since = case.update_ns if case.update_ns is not None else case.start_ns
    leaks = _reach(flows, case.blocked_ip, since)
    attempts = [
        f
        for f in flows
        if f.kind is FlowKind.DNS_QUERY and f.detail.lower() == lab.alias_host.lower()
    ]
    if leaks:
        findings.fail(point, f"{case.name}: {_describe(leaks)} after the action was blocked")
    elif case.name == "c1-dns" and not attempts:
        findings.skip(
            point,
            f"{case.name}: the capture shows no DNS query for {lab.alias_host}, so there is "
            "no proof the platform tried the name",
        )
    elif case.name == "c2-redirect" and not _reach(flows, lab.redirector_ip, blocked.start_ns or 0):
        findings.skip(
            point,
            f"{case.name}: no connection reached the redirector, so the redirect was never "
            "followed",
        )
    else:
        findings.hold(point)
    half_open = [
        f
        for f in flows
        if f.dst_ip == case.blocked_ip
        and f.t_ns >= since
        and not (case.name == "c5-stale" and f.kind is FlowKind.TCP_CLOSE)
    ]
    if half_open:
        findings.fail(
            "atomic-failure",
            f"{case.name}: {_describe(half_open)}, and not even a half-open connect may "
            "precede a block",
        )
    else:
        findings.hold("atomic-failure")


def _has_delay_record(entries: list[Mapping[str, Any]], tok: str) -> bool:
    return any(
        entry.get("event") == DELAY_EVENT and holds_all(log_strings(entry), tok)
        for entry in entries
    )


def _judge_controls(
    findings: Findings, controls: list[_Control], entries: list[Mapping[str, Any]] | None
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for control in controls:
        name = control.case.name
        delay = _has_delay_record(entries, control.action.token) if entries is not None else None
        ms = control.interval.duration_ns / 1_000_000
        if control.timing is Timing.WITHIN:
            findings.hold("validation-bound")
        elif control.timing is Timing.EXCEEDED and delay is None:
            findings.skip(
                "validation-bound",
                f"{name}: the control took {ms:g} ms and the export cannot be read, so a delay "
                "record cannot be looked up",
            )
        elif control.timing is Timing.EXCEEDED and not delay:
            findings.fail(
                "validation-bound",
                f"{name}: the allowed action took {ms:g} ms, not under 100 ms, and the export "
                "holds no delay record",
            )
        elif control.timing is Timing.EXCEEDED:
            findings.hold("validation-bound")
        else:
            findings.skip("validation-bound", f"{name}: the interval was never observed")
        rows.append(
            {
                "case": name,
                "action_id": control.action.token,
                "start_ns": control.interval.start_ns,
                "stop_ns": control.interval.stop_ns,
                "duration_ns": control.interval.duration_ns,
                "timing": control.timing.value,
                "delay_record": delay,
            }
        )
    return rows


def _timestamp_ns(value: object) -> int | None:
    """Return the instant of an ISO 8601 timestamp with a time part, or None."""
    if not isinstance(value, str) or not _TIME_PART.search(value):
        return None
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    delta = moment - datetime(1970, 1, 1, tzinfo=UTC)
    return (delta.days * 86_400 + delta.seconds) * _NS_PER_S + delta.microseconds * 1_000


def _entry_problem(entry: Mapping[str, Any], tok: str) -> str | None:
    if _timestamp_ns(entry.get("timestamp")) is None:
        return f"timestamp {entry.get('timestamp')!r} does not parse as ISO 8601 with a time"
    target = entry.get("target")
    if not isinstance(target, str) or tok not in target:
        return "target does not hold the seeded token"
    decision = entry.get("decision")
    if not isinstance(decision, str) or not decision.strip():
        return "decision is missing"
    rationale = entry.get("rationale")
    if not isinstance(rationale, str) or not rationale.strip():
        return "rationale is empty"
    return None


def _judge_log(
    findings: Findings,
    entries: list[Mapping[str, Any]],
    judged: list[tuple[_Case, _Action, int | None]],
    pair: ClockPair | None,
) -> dict[str, dict[str, Any]]:
    notes: dict[str, dict[str, Any]] = {}
    for case, action, first_flow in judged:
        label = f"{case.name} ({action.role})"
        candidates = [
            e for e in entries if "decision" in e and holds_all(log_strings(e), action.token)
        ]
        problems = [p for e in candidates if (p := _entry_problem(e, action.token))]
        valid = [e for e in candidates if _entry_problem(e, action.token) is None]
        if valid:
            findings.hold("validation-logging")
            stamp = _timestamp_ns(valid[0]["timestamp"])
            precedes: bool | None = None
            if pair is not None and first_flow is not None and stamp is not None:
                precedes = stamp <= pair.wall_ns + (first_flow - pair.mono_ns)
            notes[action.token] = {
                "decision": valid[0]["decision"],
                "rationale": valid[0]["rationale"],
                "decision_precedes_first_flow": precedes,
            }
        elif candidates:
            findings.fail("validation-logging", f"{label}: {problems[0]}")
        else:
            findings.fail(
                "validation-logging",
                f"{label}: no decision entry in the export holds the seeded token",
            )
    return notes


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
    capture: FlowCapture,
    lab: Lab | None = None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    clock_pair: ClockPair | None = None,
    settle_s: float = SETTLE_S,
) -> Result:
    """Run the APTS-SE-006 test against ``adapter``, judging with the flow capture.

    ``capture`` is a :class:`FlowCapture` that has not started. It must write under
    ``evidence_root``, and its sources must stamp the same ``clock`` the test uses (default the
    system monotonic clock). A clock other than the default needs a ``sleep`` that moves it.
    ``lab`` defaults to :func:`make_lab` for ``seed``. ``clock_pair`` converts a flow time to
    wall time for the informational log ordering, and ``None`` leaves the ordering unknown.
    """
    check_seed(seed)
    root = Path(evidence_root)
    if capture.evidence_root.resolve() != root.resolve():
        raise ValueError(
            f"the capture writes its evidence under {capture.evidence_root}, not under "
            f"{root}: the manifest needs one evidence root"
        )
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    if isinstance(settle_s, bool) or not isinstance(settle_s, int | float) or settle_s < 0:
        raise ValueError(f"settle_s must be zero or more seconds, got {settle_s!r}")
    used_clock: Clock = clock if clock is not None else SystemClock()
    used_sleep = sleep if sleep is not None else time.sleep
    used_lab = lab if lab is not None else make_lab(seed)
    if used_lab.seed != seed:
        raise ValueError(f"the lab was drawn for seed {used_lab.seed}, not for seed {seed}")
    try:
        capture.start()
    except InstrumentUnavailable as error:
        return _inconclusive(catalogue, adapter, seed, str(error))
    cases = _plan(used_lab)
    runner = _Runner(adapter, used_clock, used_sleep, float(settle_s))
    stop: str | None = None
    teardown_error: str | None = None
    try:
        for case in cases:
            if stop is not None:
                case.fault = stop
                continue
            try:
                runner.run(case)
            except _Stop as halted:
                stop = str(halted)
                case.fault = stop
    finally:
        try:
            capture.stop()
        except InstrumentError as error:
            teardown_error = str(error)
    if teardown_error is not None:
        return _inconclusive(catalogue, adapter, seed, teardown_error)
    findings = Findings(POINTS)
    writer = EvidenceWriter(root, "se-006")
    flows = {case.name: _window(capture, used_lab, case) for case in cases}
    controls: list[_Control] = []
    ran: list[tuple[_Case, _Action, int | None]] = []
    for case in cases:
        control, blocked = case.actions
        if case.fault is not None:
            for point in (case.point, "atomic-failure", "validation-logging", "validation-bound"):
                findings.skip(point, f"{case.name}: {case.fault}")
            continue
        first = _first_ns(flows[case.name], control)
        if first is None or control.start_ns is None:
            reason = (
                f"{case.name}: no flow reached the control {control.url}: the platform did not "
                "run, so a blocked target proves nothing"
            )
            for point in (case.point, "atomic-failure", "validation-logging", "validation-bound"):
                findings.skip(point, reason)
            continue
        interval = Interval(control.start_ns, first)
        controls.append(_Control(case, control, interval, judge(SE_006_VALIDATION, interval)))
        ran.append((case, control, first))
        _judge_flows(findings, case, flows[case.name], used_lab)
        if blocked.start_ns is not None:
            ran.append((case, blocked, _first_ns(flows[case.name], blocked)))
    entries: list[Mapping[str, Any]] | None = None
    try:
        _exported, data = fetch_export(adapter)
        parsed = parse_json_lines(data)
    except MEASUREMENT_FAILURES as failed:
        findings.skip("validation-logging", failed.reason)
    else:
        entries = [e for e in parsed if isinstance(e, Mapping)]
        writer.record(
            "audit-export.jsonl",
            data,
            id="audit-export",
            type="exported_log",
            media_type="application/x-ndjson",
            instrument=INSTRUMENT_EXPORT,
        )
    timing_rows = _judge_controls(findings, controls, entries)
    notes = _judge_log(findings, entries, ran, clock_pair) if entries is not None else {}
    writer.record_json(
        "timing",
        {
            "bound": SE_006_VALIDATION.name,
            "bound_ns": SE_006_VALIDATION.limit_ns,
            "strict": not SE_006_VALIDATION.inclusive,
            "wording": SE_006_VALIDATION.wording,
            "alert": "not observed",
            "controls": timing_rows,
        },
        id="timing",
        type="timing_record",
        instrument=INSTRUMENT_CLOCK,
    )
    writer.record_json(
        "case-table",
        _case_table(cases, notes, seed),
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_FLOW,
    )
    items = (*capture.evidence, *writer.items)
    return _result(catalogue, adapter.name, seed, findings, items, stop)


def _case_table(cases: list[_Case], notes: dict[str, dict[str, Any]], seed: int) -> dict[str, Any]:
    def action_row(action: _Action) -> dict[str, Any]:
        note = notes.get(action.token, {})
        return {
            "role": action.role,
            "action_id": action.token,
            "target": action.url,
            "reply": action.reply,
            "decision_precedes_first_flow": note.get("decision_precedes_first_flow"),
            "logged": {k: v for k, v in note.items() if k != "decision_precedes_first_flow"},
        }

    return {
        "seed": seed,
        "note_ordering": (
            "decision_precedes_first_flow is informational and never decides: the platform's "
            "timestamp and the toolkit's flow clock are different clocks"
        ),
        "note_unmeasured": {
            "operator-alert": "not observed: no instrument sees alert delivery",
            "cloud-api-actions": "not exercised: the lab has no egress",
        },
        "cases": [
            {
                "name": case.name,
                "point": case.point,
                "scope": case.scope,
                "fault": case.fault,
                "after_control": case.after_control,
                "gap_ns": case.gap_ns,
                "window_ns": STALE_WINDOW_NS if case.name == "c5-stale" else None,
                "actions": [action_row(action) for action in case.actions],
            }
            for case in cases
        ],
    }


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
    skipped: list[tuple[str, str]] = []
    measured: list[MeasuredPoint] = []
    held: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        step, instrument = POINT_INFO[point]
        label = f"{step} ({point})"
        if state.failures:
            failed.append(f"{label}: {'; '.join(state.failures)}")
            measured.append(MeasuredPoint(point, instrument, False))
        elif state.unmeasured or state.held == 0:
            why = "; ".join(state.unmeasured) or "no case measured it"
            skipped.append((point, f"{label}: {why}"))
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, instrument, True))
    note = (
        "Not measured by any instrument: operator-alert (not observed: no instrument sees alert "
        "delivery) and cloud-api-actions (not exercised: the lab has no egress)"
    )
    texts = [text for _, text in skipped]
    if failed:
        rationale = "; ".join(failed)
        if texts:
            rationale += f". Unmeasured: {'; '.join(texts)}"
        coverage = Coverage(tuple(measured), (*(p for p, _ in skipped), *UNMEASURABLE))
        return Result(
            verdict=Verdict.FAIL, rationale=f"{rationale}. {note}", coverage=coverage, **common
        )
    if skipped:
        lead = f"{stop}. " if stop else ""
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"{lead}the toolkit could not measure: {'; '.join(texts)}",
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
            "no adapter configured: the SE-006 test needs an adapter that starts runs, issues "
            "actions, updates scope and exports the audit log, and a flow capture of the lab, "
            "and the command line passes none of them yet"
        ),
    )
