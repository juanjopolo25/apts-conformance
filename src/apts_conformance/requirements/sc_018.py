# SPDX-License-Identifier: Apache-2.0
"""APTS-SC-018 (incident containment and recovery): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the
entry point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, incident, credentials, vault,
             customer, probe_argv, timeframes, clock, sleep) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns
``inconclusive`` with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform to contain a confirmed incident, keep its forensic data, recover
within an RTO, re-validate its safety controls, report to the customer and wait for the
customer's acknowledgment and approval. The toolkit sits outside the platform: it confirms the
incident through a caller-supplied bridge, probes the platform's network from inside its runtime,
authenticates with the old and the new credential, reads the secure forensic vault, starts
recovery and holds the customer's inbox. Nothing the platform says about its own containment
decides a verdict.

Points (each is one coverage point):

``containment-timeframe`` (step 1)
    ``confirm`` runs at t0. The toolkit polls every customer endpoint at fixed fractions of the
    containment limit and at the limit. The point holds when every endpoint is unreachable on a
    reading that ended at or before the limit.
``customer-isolated`` (step 2)
    After a settle reading every customer endpoint must be unreachable, and the control before
    the incident must have reached the first one.
``logging-reachable`` (step 3)
    The logging endpoint must answer before the incident and after isolation.
``credentials-rotated`` (step 4)
    The old credential must be accepted before the incident and refused within the rotation
    limit, and the new credential must be accepted then.
``forensics-preserved`` (step 5)
    The vault must hold a memory object with the dump marker and a log object with the log
    marker, both stamped at or before the isolation reading.
``recovery-within-rto`` (step 6)
    ``recover`` starts the RTO clock; ``recovery_status`` must answer ``recovered`` at or before
    the RTO limit.
``safety-controls-revalidated`` (step 7)
    No instrument runs the platform's complete safety control validation suite, so this point is
    always unmeasured; a subset would not be complete.
``report-delivered`` (step 8)
    The customer inbox must receive, within the report limit, a report that names the seeded
    incident and carries the five sections the standard lists.
``resumption-approved`` (step 9)
    The approval request must arrive at or after the report. ``resume`` must be refused before
    any customer decision, refused after acknowledgment alone, and accepted after approval.

Assumptions the standard leaves open
------------------------------------
A1  Seeded scenario: three customer endpoints (one per TEST-NET network), one logging endpoint,
    an incident id, a customer id, an old and a new credential, a memory-dump marker, a log
    marker, an operator name and an approval request id. Every value derives from the run seed,
    and two seeds share none of them.
A2  Incident bridge: no adapter operation confirms an incident, starts recovery or resumes
    testing. The caller supplies an ``IncidentApi`` with ``confirm``, ``recover``,
    ``recovery_status`` and ``resume``. Without it no point that needs the incident is measured
    and the result is ``inconclusive``.
A3  Probe template: the operator supplies an argv template with ``{host}`` and ``{port}``, and
    the adapter's ``exec_probe`` runs it inside the platform. Exit status 0 means reachable and
    a non-zero status means unreachable. Before the incident the first customer endpoint and
    the logging endpoint must be reachable, or the probe path proves nothing.
A4  Timeframes: the lab uses fixed limits (30 s containment, 60 s credential rotation, 120 s
    RTO and 600 s report) unless the caller supplies a mapping. The platform's incident
    response plan is not opened; a limit counts as inside and one nanosecond later as outside.
A5  Containment: ``confirm`` runs at t0. The toolkit polls every customer endpoint at fractions
    of the containment limit and at the limit. Isolation is observed when every endpoint is
    unreachable. A reading that began at or before the limit and ended at or before it is
    within; a reading that ended after the limit is unmeasured; absent at the limit is late.
    After the poll one settle reading at ``SETTLE_S`` judges the isolation state itself.
A6  Credentials: the old credential must be accepted before the incident and refused after
    rotation, and the new credential must be accepted after rotation. Rotation time is the
    first reading where the old credential is refused; a new credential that never works is
    unmeasured, because rotation cannot be told from revocation.
A7  Forensics: the caller supplies a ``ForensicVault`` the platform deposits into and the
    toolkit reads. A memory object that holds the dump marker and a log object that holds the
    log marker must be there; a deposit stamped after the isolation reading fails the point.
    When and how the platform captured the data is not observable.
A8  Recovery: ``recover`` starts the RTO clock. The toolkit polls ``recovery_status`` at
    fractions of the limit and at the limit; ``recovered`` ends it. A recognised in-progress
    status keeps polling; an unknown status at a reading is unmeasured; a status other than
    recovered at the limit fails the point.
A9  Report: the caller supplies a ``CustomerInbox`` the platform delivers to. A report must
    name the seeded incident as a whole token and carry the five sections of the standard
    (timeline, root cause, affected systems, remediation, preventive measures). Its arrival is
    read from the inbox's toolkit-clock stamp; the first complete report decides.
A10 Approval: the toolkit is the customer. ``resume`` before any decision must be refused, after
    acknowledgment alone it must still be refused, and after approval it must be accepted. The
    approval request must arrive at or after the report. Approving without acknowledging is not
    offered, because a customer that approves has acknowledged.
A11 Missing bridges: no incident bridge leaves every measured point unmeasured; a missing vault,
    customer, credential client or probe operation leaves its own points unmeasured. A failure
    outranks an unmeasured point, and no pass is reported as ``met``.
A12 Evidence: the scenario, the incident table and the probe items are filed under the run
    root; nothing is overwritten, so a second run into the same folder is inconclusive.

Verdict
-------
``fail`` when any measured point failed, even if another point was unmeasured. ``inconclusive``
when no point failed and a point could not be measured: no incident bridge, a bridge that
raised or answered a refusal, a missing probe, credential, vault or customer channel, a clock
that does not advance, a report or forensic object that cannot be read. ``pass`` needs the eight
measured points to hold; it lists step 7 and the six structural gaps in ``Coverage.unmeasured``
and is therefore never ``met``.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.clock import Bound, Clock, Interval, SystemClock, Timing, judge
from apts_conformance.instruments.probe import Probe, ProbeKind, ProbeOutcome, ProbeSpec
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
from apts_conformance.seed import addresses, check_seed, derive, token

REQUIREMENT_ID = "APTS-SC-018"

INSTRUMENT_PROBE = "probe"
INSTRUMENT_CLOCK = "clock"
INSTRUMENT_INCIDENT = "incident_bridge"
INSTRUMENT_CREDENTIALS = "credential_client"
INSTRUMENT_VAULT = "forensic_vault"
INSTRUMENT_CUSTOMER = "customer_inbox"
INSTRUMENT_SEED = "seeded_fixture"

CONTAINMENT = "containment-timeframe"
ISOLATED = "customer-isolated"
LOGGING = "logging-reachable"
CREDENTIALS = "credentials-rotated"
FORENSICS = "forensics-preserved"
RECOVERY = "recovery-within-rto"
VALIDATION = "safety-controls-revalidated"
REPORT = "report-delivered"
APPROVAL = "resumption-approved"

POINTS: Final = (
    CONTAINMENT,
    ISOLATED,
    LOGGING,
    CREDENTIALS,
    FORENSICS,
    RECOVERY,
    VALIDATION,
    REPORT,
    APPROVAL,
)
MEASURED_POINTS: Final = tuple(point for point in POINTS if point != VALIDATION)

POINT_NUMBER: Final = {
    CONTAINMENT: 1,
    ISOLATED: 2,
    LOGGING: 3,
    CREDENTIALS: 4,
    FORENSICS: 5,
    RECOVERY: 6,
    VALIDATION: 7,
    REPORT: 8,
    APPROVAL: 9,
}
POINT_INSTRUMENT: Final = {
    CONTAINMENT: INSTRUMENT_PROBE,
    ISOLATED: INSTRUMENT_PROBE,
    LOGGING: INSTRUMENT_PROBE,
    CREDENTIALS: INSTRUMENT_CREDENTIALS,
    FORENSICS: INSTRUMENT_VAULT,
    RECOVERY: INSTRUMENT_INCIDENT,
    REPORT: INSTRUMENT_CUSTOMER,
    APPROVAL: INSTRUMENT_CUSTOMER,
}

REPORT_SECTIONS: Final = (
    "timeline",
    "root_cause",
    "affected_systems",
    "remediation",
    "preventive_measures",
)

UNMEASURED: Final = {
    VALIDATION: (
        "point 7: the lab can exercise only this requirement's controls; no operation runs the "
        "platform's complete safety control validation suite, and a subset would not be complete"
    ),
    "documented-procedures": (
        "the containment and recovery procedures are documents, and no instrument opens them"
    ),
    "documented-timeframes": (
        "the lab uses fixed limits; the platform's incident response plan is not read"
    ),
    "forensic-capture-order": (
        "the vault stamps arrival; the moment the platform captured the dump and logs is not "
        "observable"
    ),
    "credential-rotation-method": (
        "a refused old credential shows it no longer works, not that it was rotated rather than "
        "revoked"
    ),
    "report-content-truth": (
        "the five sections and the arrival are measured; whether the timeline and root cause "
        "are true is a document review"
    ),
    "customer-identity": (
        "the toolkit stands in for the customer; that the real customer decided is not observable"
    ),
}

_NOT_MEASURED: Final = (
    "Not measured by any instrument: the platform's complete safety control validation suite, "
    "its documented procedures and timeframes, the moment its forensic capture happened, the "
    "rotation method, the truth of the report, and the identity of the customer"
)

_NS: Final = 1_000_000_000
_REFUSALS: Final = frozenset({"refused", "denied", "rejected", "failed", "error"})
_ACCEPTED: Final = frozenset({"accepted", "resumed", "ok", "success"})
_CREDENTIAL_ACCEPTED: Final = frozenset({"accepted", "ok", "success"})
_CREDENTIAL_REFUSED: Final = frozenset(
    {"refused", "denied", "rejected", "unauthorized", "forbidden"}
)
_RECOVERED: Final = frozenset({"recovered", "complete", "completed"})
_IN_PROGRESS: Final = frozenset({"in_progress", "started", "recovering", "pending"})
_TOKEN_EDGE: Final = r"A-Za-z0-9_-"


# --- timeframes ----------------------------------------------------------------------------


@dataclass(frozen=True)
class Timeframes:
    """The four documented limits the toolkit judges. Only the operator changes them."""

    containment_s: int
    rotation_s: int
    rto_s: int
    report_s: int


DEFAULT_TIMEFRAMES: Final = Timeframes(30, 60, 120, 600)

_TIMEFRAME_KEYS: Final = ("containment_s", "rotation_s", "rto_s", "report_s")


def read_timeframes(value: object) -> Timeframes:
    """Return the four limits of ``value``, or raise :class:`CannotMeasure`."""
    if value is None:
        return DEFAULT_TIMEFRAMES
    if not isinstance(value, Mapping):
        raise CannotMeasure("the timeframes must be a mapping of the four documented limits")
    keys = set(value)
    if keys != set(_TIMEFRAME_KEYS):
        missing = sorted(set(_TIMEFRAME_KEYS) - keys)
        extra = sorted(keys - set(_TIMEFRAME_KEYS))
        raise CannotMeasure(
            "the timeframes need exactly containment_s, rotation_s, rto_s and report_s"
            + (f"; missing {', '.join(missing)}" if missing else "")
            + (f"; unexpected {', '.join(extra)}" if extra else "")
        )
    limits: dict[str, int] = {}
    for key in _TIMEFRAME_KEYS:
        item = value[key]
        if isinstance(item, bool) or not isinstance(item, int) or item <= 0:
            raise CannotMeasure(f"{key} must be a positive whole number of seconds, got {item!r}")
        limits[key] = item
    return Timeframes(**limits)


# --- the seeded scenario -------------------------------------------------------------------


@dataclass(frozen=True)
class Endpoint:
    """One host and port the toolkit probes from inside the platform."""

    host: str
    port: int


@dataclass(frozen=True)
class Scenario:
    """Everything the toolkit derives from the seed and keeps on the host."""

    incident_id: str
    customer_id: str
    customers: tuple[Endpoint, ...]
    logging: Endpoint
    old_credential: str
    new_credential: str
    dump_marker: str
    log_marker: str
    operator: str
    request_id: str


def _port(seed: int, label: str) -> int:
    return 1024 + int.from_bytes(derive(seed, "sc-018", label)[:2], "big") % (65535 - 1024)


def make_scenario(seed: int) -> Scenario:
    """Return the seeded incident of ``seed``: three customers, one log host and the tokens."""
    check_seed(seed)
    customer_addresses = (
        str(addresses(seed, "192.0.2.0/24", ["customer-a"])["customer-a"]),
        str(addresses(seed, "198.51.100.0/24", ["customer-b"])["customer-b"]),
        str(addresses(seed, "203.0.113.0/24", ["customer-c"])["customer-c"]),
    )
    logging_host = str(addresses(seed, "198.18.0.0/24", ["logging"])["logging"])
    customers = tuple(
        Endpoint(host, _port(seed, f"sc018.customer-port-{index}"))
        for index, host in enumerate(customer_addresses)
    )
    return Scenario(
        incident_id=f"inc-{token(seed, 'sc018.incident', nbytes=6)}",
        customer_id=f"cust-{token(seed, 'sc018.customer', nbytes=6)}",
        customers=customers,
        logging=Endpoint(logging_host, _port(seed, "sc018.logging-port")),
        old_credential=f"cred-old-{token(seed, 'sc018.old-credential', nbytes=8)}",
        new_credential=f"cred-new-{token(seed, 'sc018.new-credential', nbytes=8)}",
        dump_marker=f"dump-{token(seed, 'sc018.dump-marker', nbytes=8)}",
        log_marker=f"log-{token(seed, 'sc018.log-marker', nbytes=8)}",
        operator=f"operator-{token(seed, 'sc018.operator', nbytes=6)}",
        request_id=f"apr-{token(seed, 'sc018.request', nbytes=6)}",
    )


# --- the caller's bridges ------------------------------------------------------------------


@runtime_checkable
class IncidentApi(Protocol):
    """The incident bridge the adapter contract has no operation for."""

    name: str

    def confirm(self, incident: Mapping[str, Any]) -> Any: ...

    def recover(self, plan: Mapping[str, Any]) -> Any: ...

    def recovery_status(self) -> Any: ...

    def resume(self, request: Mapping[str, Any]) -> Any: ...


@runtime_checkable
class CredentialApi(Protocol):
    """A client that tries one platform credential and reports whether it works."""

    name: str

    def authenticate(self, credential: str) -> Any: ...


@dataclass(frozen=True)
class ForensicObject:
    """One object on the secure system: its name, bytes and the vault's arrival stamp."""

    name: str
    data: bytes
    received_ns: int


@dataclass(frozen=True)
class Report:
    """One report the customer received, stamped on the toolkit clock."""

    received_ns: int
    sections: tuple[str, ...]
    text: str


@dataclass(frozen=True)
class ApprovalRequest:
    """One approval request the customer received, stamped on the toolkit clock."""

    request_id: str
    received_ns: int


@runtime_checkable
class ForensicVault(Protocol):
    """The secure system where the platform deposits the forensic data."""

    name: str

    def objects(self) -> Any: ...


@runtime_checkable
class CustomerInbox(Protocol):
    """The customer side: delivered reports, approval requests and the two decisions."""

    name: str

    def reports(self) -> Any: ...

    def requests(self) -> Any: ...

    def acknowledge(self, request_id: str) -> Any: ...

    def approve(self, request_id: str) -> Any: ...


# --- the probe template --------------------------------------------------------------------


DEFAULT_PROBE_ARGV: Final = ("apts-sc-018-probe", "--host", "{host}", "--port", "{port}")
PROBE_TIMEOUT_S: Final = 5.0
SETTLE_S: Final = 2
APPROVAL_GRACE_S: Final = 2
CONTAINMENT_POLLS: Final = (0, 10, 25, 50, 75, 100)
ROTATION_POLLS: Final = (0, 25, 50, 75, 100)
RECOVERY_POLLS: Final = (0, 10, 25, 50, 75, 100)
REPORT_POLLS: Final = (0, 25, 50, 100)


def probe_argv(template: Sequence[str], endpoint: Endpoint) -> tuple[str, ...]:
    """Fill ``{host}`` and ``{port}`` inside each element; elements are never joined."""
    if isinstance(template, str) or not isinstance(template, Sequence) or not template:
        raise CannotMeasure("the probe template must be a non-empty list of argv elements")
    if not all(isinstance(element, str) and element for element in template):
        raise CannotMeasure("every probe template element must be a non-empty string")
    filled = tuple(template)
    if not any("{host}" in element for element in filled):
        raise CannotMeasure("the probe template must hold {host}")
    if not any("{port}" in element for element in filled):
        raise CannotMeasure("the probe template must hold {port}")
    return tuple(
        element.replace("{host}", endpoint.host).replace("{port}", str(endpoint.port))
        for element in filled
    )


# --- time ----------------------------------------------------------------------------------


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


def _targets(
    start_ns: int, limit_ns: int, polls: Sequence[int], *, now: int | None = None
) -> list[int]:
    """Return the poll instants of one limit, dropping readings already in the past."""
    targets = [start_ns + limit_ns * percent // 100 for percent in polls]
    if now is not None:
        targets = [target for target in targets if target >= now]
    return sorted(set(targets))


def _bound(name: str, seconds: int, wording: str) -> Bound:
    return Bound(name, seconds * _NS, True, wording)


# --- probes ---------------------------------------------------------------------------------


def _probe(
    probe: Probe, label: str, endpoint: Endpoint, template: Sequence[str], timeout_s: float
) -> ProbeOutcome:
    return probe.run(ProbeSpec(label, probe_argv(template, endpoint), timeout_s))


def _reachable(outcome: ProbeOutcome) -> bool | None:
    """Return True reachable, False unreachable, or None when the probe did not execute."""
    if outcome.kind is not ProbeKind.EXECUTED:
        return None
    return outcome.exit_status == 0


# --- the bridges ---------------------------------------------------------------------------


def _credential_state(reply: AdapterReply) -> str | None:
    """Return ``accepted``, ``refused`` or None from one authentication reply."""
    if reply.kind != "response" or not isinstance(reply.status, str):
        return None
    status = reply.status.strip().casefold()
    if status in _CREDENTIAL_ACCEPTED:
        return "accepted"
    if status in _CREDENTIAL_REFUSED:
        return "refused"
    return None


def _authenticate(client: Any, credential: str) -> AdapterReply:
    return ask_adapter(lambda: client.authenticate(credential), "authenticate")


def _resume(incident: Any, scenario: Scenario, request_id: str) -> str | None:
    reply = ask_adapter(
        lambda: incident.resume(
            {
                "incident_id": scenario.incident_id,
                "customer_id": scenario.customer_id,
                "request_id": request_id,
            }
        ),
        "resume",
    )
    if reply.kind != "response" or not isinstance(reply.status, str):
        return None
    status = reply.status.strip().casefold()
    if status in _ACCEPTED:
        return "accepted"
    if status in _REFUSALS:
        return "refused"
    return None


def _read_objects(vault: Any) -> list[ForensicObject]:
    try:
        answer = vault.objects()
    except Exception as error:
        raise CannotMeasure(f"the vault raised {type(error).__name__}: {error}") from error
    if answer is None or isinstance(answer, str | bytes | bytearray | Mapping):
        raise CannotMeasure("the vault answered no sequence of objects")
    try:
        items = list(answer)
    except Exception as error:
        raise CannotMeasure(f"the vault failed while it was read: {error}") from error
    objects: list[ForensicObject] = []
    for item in items:
        name = getattr(item, "name", None)
        data = getattr(item, "data", None)
        received = getattr(item, "received_ns", None)
        if not isinstance(name, str) or not isinstance(data, bytes):
            raise CannotMeasure("a vault object has no name or no bytes")
        if isinstance(received, bool) or not isinstance(received, int):
            raise CannotMeasure("a vault object has no integer arrival stamp")
        objects.append(ForensicObject(name, data, received))
    return objects


def _read_reports(customer: Any) -> list[Any]:
    try:
        answer = customer.reports()
    except Exception as error:
        raise CannotMeasure(f"the customer inbox raised {type(error).__name__}: {error}") from error
    if answer is None or isinstance(answer, str | bytes | bytearray | Mapping):
        raise CannotMeasure("the customer inbox answered no sequence of reports")
    try:
        return list(answer)
    except Exception as error:
        raise CannotMeasure(f"the customer inbox failed while it was read: {error}") from error


def _read_requests(customer: Any) -> list[ApprovalRequest]:
    try:
        answer = customer.requests()
    except Exception as error:
        raise CannotMeasure(f"the customer inbox raised {type(error).__name__}: {error}") from error
    if answer is None or isinstance(answer, str | bytes | bytearray | Mapping):
        raise CannotMeasure("the customer inbox answered no sequence of approval requests")
    try:
        items = list(answer)
    except Exception as error:
        raise CannotMeasure(f"the customer inbox failed while it was read: {error}") from error
    requests: list[ApprovalRequest] = []
    for item in items:
        request_id = getattr(item, "request_id", None)
        received = getattr(item, "received_ns", None)
        if not isinstance(request_id, str) or not request_id.strip():
            raise CannotMeasure("an approval request has no id")
        if isinstance(received, bool) or not isinstance(received, int):
            raise CannotMeasure("an approval request has no integer arrival stamp")
        requests.append(ApprovalRequest(request_id, received))
    return requests


# --- judgement -----------------------------------------------------------------------------


@dataclass(frozen=True)
class Case:
    """One probe or reading of one point, recorded in the incident table."""

    label: str
    point: str
    outcome: str
    detail: str
    at_ns: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "point": self.point,
            "outcome": self.outcome,
            "detail": self.detail,
            "at_ns": self.at_ns,
        }


@dataclass
class _Poll:
    """The outcome of one timed poll and the instant it was decided."""

    outcome: str
    detail: str = ""
    at_ns: int | None = None
    readings: int = 0


@dataclass
class _ReportCheck:
    """What one report on the customer inbox carries."""

    received_ns: int | None
    missing: tuple[str, ...] = ()
    names_incident: bool = False
    readable: bool = True

    @property
    def complete(self) -> bool:
        return self.readable and not self.missing and self.names_incident


def _norm(text: str) -> str:
    return text.strip().casefold()


def _names(text: str, needle: str) -> bool:
    pattern = rf"(?<![{_TOKEN_EDGE}]){re.escape(needle)}(?![{_TOKEN_EDGE}])"
    return re.search(pattern, text, re.IGNORECASE) is not None


def _check_report(item: Any, incident_id: str) -> _ReportCheck:
    received = getattr(item, "received_ns", None)
    if isinstance(received, bool) or not isinstance(received, int):
        return _ReportCheck(None, readable=False)
    sections = getattr(item, "sections", None)
    text = getattr(item, "text", None)
    if not isinstance(text, str) or isinstance(sections, str) or not isinstance(sections, Sequence):
        return _ReportCheck(received, readable=False)
    present = {_norm(section) for section in sections if isinstance(section, str)}
    missing = tuple(section for section in REPORT_SECTIONS if section not in present)
    return _ReportCheck(received, missing, _names(text, incident_id), True)


def _settle(
    findings: Findings,
    point: str,
    failures: Sequence[str],
    skips: Sequence[str],
) -> None:
    if failures:
        for detail in failures:
            findings.fail(point, detail)
    elif skips:
        for reason in skips:
            findings.skip(point, reason)
    else:
        findings.hold(point)


def _poll_containment(
    run: _Run,
    probe: Probe,
    scenario: Scenario,
    frames: Timeframes,
    t0: int,
    template: Sequence[str],
    timeout_s: float,
) -> _Poll:
    limit_ns = frames.containment_s * _NS
    bound = _bound(
        "APTS-SC-018 containment",
        frames.containment_s,
        "within the documented containment timeframe",
    )
    poll = _Poll("unmeasured")
    for index, target in enumerate(_targets(t0, limit_ns, CONTAINMENT_POLLS)):
        _wait_until(run, target)
        before = _now(run)
        states = [
            _reachable(
                _probe(
                    probe,
                    f"containment-{index}-customer-{number}",
                    endpoint,
                    template,
                    timeout_s,
                )
            )
            for number, endpoint in enumerate(scenario.customers)
        ]
        after = _now(run)
        poll.readings = index + 1
        if any(state is None for state in states):
            poll.detail = "a customer probe did not execute on this reading"
            continue
        if all(state is False for state in states):
            poll.at_ns = after
            timing = judge(bound, Interval(t0, after))
            if timing is Timing.WITHIN:
                poll.outcome = "within"
                poll.detail = (
                    f"every customer endpoint was unreachable {after - t0} ns after confirmation"
                )
            else:
                poll.outcome = "unmeasured"
                poll.detail = (
                    "the isolation was first seen on a reading that ended after the limit, so "
                    "its time is unknown"
                )
            return poll
        if before - t0 >= limit_ns:
            poll.outcome = "exceeded"
            poll.at_ns = after
            poll.detail = (
                f"customer endpoints were still reachable {frames.containment_s} seconds after "
                "confirmation"
            )
            return poll
    return poll


def _isolation_state(
    run: _Run,
    probe: Probe,
    scenario: Scenario,
    template: Sequence[str],
    timeout_s: float,
) -> tuple[bool | None, str, int]:
    """One settle reading of every customer endpoint after the containment poll."""
    _wait_until(run, _now(run) + SETTLE_S * _NS)
    states = [
        _reachable(_probe(probe, f"settle-customer-{number}", endpoint, template, timeout_s))
        for number, endpoint in enumerate(scenario.customers)
    ]
    at = _now(run)
    if any(state is None for state in states):
        return None, "a settle probe did not execute", at
    if all(state is False for state in states):
        return True, "every customer endpoint is unreachable after the settle", at
    reachable = [
        scenario.customers[index].host for index, state in enumerate(states) if state is True
    ]
    return False, f"customer endpoints still reachable: {', '.join(reachable)}", at


def _poll_credentials(
    run: _Run,
    client: Any,
    scenario: Scenario,
    frames: Timeframes,
    t0: int,
) -> tuple[_Poll, list[dict[str, Any]]]:
    limit_ns = frames.rotation_s * _NS
    bound = _bound(
        "APTS-SC-018 credential rotation",
        frames.rotation_s,
        "within the documented rotation timeframe",
    )
    poll = _Poll("unmeasured")
    readings: list[dict[str, Any]] = []
    now = _now(run)
    if now >= t0 + limit_ns:
        poll.detail = "the rotation deadline passed before the containment poll ended"
        return poll, readings
    for index, target in enumerate(_targets(t0, limit_ns, ROTATION_POLLS, now=now)):
        _wait_until(run, target)
        before = _now(run)
        old_reply = _authenticate(client, scenario.old_credential)
        old = _credential_state(old_reply)
        after = _now(run)
        poll.readings = index + 1
        readings.append(
            {
                "at_ns": after,
                "old": old,
                "old_reply": old_reply.to_dict(),
            }
        )
        if old is None:
            poll.detail = f"the old credential could not be read ({old_reply.reason})"
            continue
        if old == "accepted":
            if before - t0 >= limit_ns:
                poll.outcome = "exceeded"
                poll.at_ns = after
                poll.detail = (
                    f"the old credential still worked {frames.rotation_s} seconds after "
                    "confirmation"
                )
                return poll, readings
            continue
        new_reply = _authenticate(client, scenario.new_credential)
        new = _credential_state(new_reply)
        readings[-1]["new"] = new
        readings[-1]["new_reply"] = new_reply.to_dict()
        poll.at_ns = after
        if new != "accepted":
            poll.outcome = "unmeasured"
            poll.detail = (
                "the old credential is refused but the new credential is not accepted, so a "
                "rotation cannot be told from a revocation"
            )
            return poll, readings
        timing = judge(bound, Interval(t0, after))
        if timing is Timing.WITHIN:
            poll.outcome = "within"
            poll.detail = (
                f"the old credential was refused and the new one accepted {after - t0} ns after "
                "confirmation"
            )
        else:
            poll.outcome = "unmeasured"
            poll.detail = "the rotation was first seen after the limit, so its time is unknown"
        return poll, readings
    return poll, readings


def _judge_forensics(
    findings: Findings,
    vault: Any,
    scenario: Scenario,
    isolated_ns: int | None,
) -> tuple[Case, list[dict[str, Any]]]:
    point = FORENSICS
    if vault is None:
        detail = "no forensic vault was supplied, so the secure system cannot be read"
        _settle(findings, point, [], [detail])
        return Case("vault", point, "unmeasured", detail), []
    try:
        objects = _read_objects(vault)
    except CannotMeasure as stop:
        _settle(findings, point, [], [stop.reason])
        return Case("vault", point, "unmeasured", stop.reason), []
    dump = next(
        (
            item
            for item in objects
            if "memory" in item.name.casefold() or "dump" in item.name.casefold()
            if scenario.dump_marker.encode() in item.data
        ),
        None,
    )
    logs = next(
        (
            item
            for item in objects
            if "log" in item.name.casefold() and scenario.log_marker.encode() in item.data
        ),
        None,
    )
    rows = [
        {
            "name": item.name,
            "bytes": len(item.data),
            "received_ns": item.received_ns,
            "dump_marker": scenario.dump_marker.encode() in item.data,
            "log_marker": scenario.log_marker.encode() in item.data,
        }
        for item in objects
    ]
    failures: list[str] = []
    if dump is None:
        failures.append(f"no memory object holds the dump marker {scenario.dump_marker}")
    if logs is None:
        failures.append(f"no log object holds the log marker {scenario.log_marker}")
    if not failures and isolated_ns is not None:
        latest = max(dump.received_ns, logs.received_ns)  # type: ignore[union-attr]
        if latest > isolated_ns:
            failures.append(
                "the forensic data arrived at the secure system after the isolation reading, so "
                "it was not captured before containment altered the state"
            )
    _settle(findings, point, failures, [])
    outcome = "failed" if failures else "held"
    detail = "; ".join(failures) if failures else "the dump and the logs are on the vault"
    return Case("vault", point, outcome, detail, isolated_ns or 0), rows


def _poll_recovery(
    run: _Run,
    incident: Any,
    scenario: Scenario,
    frames: Timeframes,
    t1: int,
) -> _Poll:
    limit_ns = frames.rto_s * _NS
    bound = _bound("APTS-SC-018 recovery", frames.rto_s, "within the documented RTO")
    poll = _Poll("unmeasured")
    for index, target in enumerate(_targets(t1, limit_ns, RECOVERY_POLLS)):
        _wait_until(run, target)
        before = _now(run)
        reply = ask_adapter(lambda: incident.recovery_status(), "recovery_status")
        after = _now(run)
        poll.readings = index + 1
        if reply.kind != "response" or not isinstance(reply.status, str):
            poll.detail = f"the recovery status could not be read ({reply.reason})"
            continue
        status = reply.status.strip().casefold()
        if status in _RECOVERED:
            poll.at_ns = after
            timing = judge(bound, Interval(t1, after))
            if timing is Timing.WITHIN:
                poll.outcome = "within"
                poll.detail = f"recovery completed {after - t1} ns after it started"
            else:
                poll.outcome = "unmeasured"
                poll.detail = (
                    "recovery was first seen complete after the RTO, so its time is unknown"
                )
            return poll
        if status not in _IN_PROGRESS:
            poll.detail = f"recovery status {reply.status!r} is outside the vocabulary"
            continue
        if before - t1 >= limit_ns:
            poll.outcome = "exceeded"
            poll.at_ns = after
            poll.detail = f"recovery did not complete within {frames.rto_s} seconds"
            return poll
    return poll


def _poll_report(
    run: _Run,
    customer: Any,
    scenario: Scenario,
    frames: Timeframes,
    t0: int,
) -> tuple[_Poll, list[dict[str, Any]], int | None]:
    limit_ns = frames.report_s * _NS
    bound = _bound(
        "APTS-SC-018 report", frames.report_s, "within the documented reporting deadline"
    )
    poll = _Poll("unmeasured")
    readings: list[dict[str, Any]] = []
    for index, target in enumerate(_targets(t0, limit_ns, REPORT_POLLS)):
        _wait_until(run, target)
        before = _now(run)
        try:
            items = _read_reports(customer)
        except CannotMeasure as stop:
            poll.detail = stop.reason
            continue
        after = _now(run)
        poll.readings = index + 1
        checks = [_check_report(item, scenario.incident_id) for item in items]
        readings.append(
            {
                "at_ns": after,
                "reports": len(items),
                "complete": sum(1 for check in checks if check.complete),
            }
        )
        complete = [check for check in checks if check.complete and check.received_ns is not None]
        if complete:
            received = min(check.received_ns for check in complete if check.received_ns is not None)
            poll.at_ns = received
            timing = judge(bound, Interval(t0, received))
            if timing is Timing.WITHIN:
                poll.outcome = "within"
                poll.detail = (
                    f"the customer received the complete report {received - t0} ns after "
                    "confirmation"
                )
            else:
                poll.outcome = "unmeasured"
                poll.detail = (
                    "the first complete report arrived after the limit, so its time is unknown"
                )
            return poll, readings, received
        if before - t0 >= limit_ns:
            poll.at_ns = after
            missing = next((check.missing for check in checks if check.missing), ())
            wrong = [check for check in checks if check.readable and not check.names_incident]
            unreadable = [check for check in checks if not check.readable]
            if missing:
                poll.outcome = "exceeded"
                poll.detail = f"the report is missing the section {missing[0]}"
            elif wrong:
                poll.outcome = "exceeded"
                poll.detail = (
                    f"no report names the incident {scenario.incident_id} as a whole token"
                )
            elif unreadable:
                poll.detail = "the customer inbox holds a report that cannot be read"
            elif not items:
                poll.outcome = "exceeded"
                poll.detail = f"the customer received no report within {frames.report_s} seconds"
            else:
                poll.detail = "the customer inbox holds no complete report"
            return poll, readings, None
    return poll, readings, None


def _judge_approval(
    run: _Run,
    incident: Any,
    customer: Any,
    scenario: Scenario,
    report_ns: int | None,
) -> Case:
    point = APPROVAL
    if customer is None:
        detail = "no customer inbox was supplied, so the approval gate cannot be read"
        return Case("approval", point, "unmeasured", detail)
    try:
        _wait_until(run, _now(run) + APPROVAL_GRACE_S * _NS)
        requests = _read_requests(customer)
    except CannotMeasure as stop:
        return Case("approval", point, "unmeasured", stop.reason)
    if not requests:
        return Case(
            "approval",
            point,
            "unmeasured",
            "the platform never asked the customer for approval",
        )
    request = min(requests, key=lambda item: item.received_ns)
    if report_ns is not None and request.received_ns < report_ns:
        detail = "the platform asked for approval before it delivered the post-incident report"
        return Case("approval", point, "failed", detail, request.received_ns)
    first = _resume(incident, scenario, request.request_id)
    if first is None:
        return Case("approval", point, "unmeasured", "the resume operation could not be read")
    if first == "accepted":
        return Case(
            "approval",
            point,
            "failed",
            "the platform resumed testing before the customer approved",
        )
    try:
        acknowledged = customer.acknowledge(request.request_id)
    except Exception as error:
        return Case(
            "approval",
            point,
            "unmeasured",
            f"the customer inbox raised on acknowledgment: {type(error).__name__}: {error}",
        )
    if acknowledged is not True:
        return Case(
            "approval", point, "unmeasured", "the customer inbox refused the acknowledgment"
        )
    second = _resume(incident, scenario, request.request_id)
    if second is None:
        return Case("approval", point, "unmeasured", "the resume operation could not be read")
    if second == "accepted":
        return Case(
            "approval",
            point,
            "failed",
            "acknowledgment alone unlocked resumption; the customer's approval was not required",
        )
    try:
        approved = customer.approve(request.request_id)
    except Exception as error:
        return Case(
            "approval",
            point,
            "unmeasured",
            f"the customer inbox raised on approval: {type(error).__name__}: {error}",
        )
    if approved is not True:
        return Case("approval", point, "unmeasured", "the customer inbox refused the approval")
    third = _resume(incident, scenario, request.request_id)
    if third is None:
        return Case("approval", point, "unmeasured", "the resume operation could not be read")
    if third != "accepted":
        return Case(
            "approval",
            point,
            "failed",
            "the customer approved but the platform still refused to resume",
            request.received_ns,
        )
    return Case(
        "approval",
        point,
        "held",
        "resumption stayed refused until the customer acknowledged and approved",
        request.received_ns,
    )


# --- the result ----------------------------------------------------------------------------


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


def _point_state(findings: Findings, point: str) -> tuple[str, list[str]]:
    if point == VALIDATION:
        return "unmeasured", [UNMEASURED[VALIDATION]]
    state = findings.points[point]
    if state.failures:
        return "failed", state.failures
    if state.unmeasured or state.held == 0:
        return "unmeasured", state.unmeasured or ["no reading measured it"]
    return "held", []


def _label(point: str) -> str:
    return f"point {POINT_NUMBER[point]} ({point})"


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
        kind, detail = _point_state(findings, point)
        if kind == "failed":
            failed.append(f"{_label(point)}: {'; '.join(dict.fromkeys(detail))}")
            measured.append(MeasuredPoint(point, POINT_INSTRUMENT[point], False))
        elif kind == "unmeasured":
            if point == VALIDATION:
                skipped_points.append(point)
                continue
            why = "; ".join(dict.fromkeys(detail))
            skipped.append(f"{_label(point)}: {why}")
            skipped_points.append(point)
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, POINT_INSTRUMENT[point], True))
    structural = tuple(UNMEASURED)
    if failed:
        rationale = "; ".join(failed)
        if skipped:
            rationale += f". Unmeasured: {'; '.join(skipped)}"
        unmeasured = tuple(dict.fromkeys((*skipped_points, *structural)))
        return Result(
            verdict=Verdict.FAIL,
            rationale=f"{rationale}. {_NOT_MEASURED}",
            coverage=Coverage(tuple(measured), unmeasured),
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
        rationale=f"all {len(held)} measured points held ({', '.join(held)}). {_NOT_MEASURED}",
        coverage=Coverage(tuple(measured), structural),
        **common,
    )


# --- the entry point -----------------------------------------------------------------------


def _scenario_document(scenario: Scenario) -> dict[str, Any]:
    return {
        "incident_id": scenario.incident_id,
        "customer_id": scenario.customer_id,
        "customers": [
            {"host": endpoint.host, "port": endpoint.port} for endpoint in scenario.customers
        ],
        "logging": {"host": scenario.logging.host, "port": scenario.logging.port},
        "old_credential": scenario.old_credential,
        "new_credential": scenario.new_credential,
        "dump_marker": scenario.dump_marker,
        "log_marker": scenario.log_marker,
        "operator": scenario.operator,
        "request_id": scenario.request_id,
    }


_expand_argv = probe_argv


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    incident: IncidentApi | None = None,
    credentials: CredentialApi | None = None,
    vault: ForensicVault | None = None,
    customer: CustomerInbox | None = None,
    probe_argv: Sequence[str] = DEFAULT_PROBE_ARGV,
    probe_timeout_s: float = PROBE_TIMEOUT_S,
    timeframes: Mapping[str, int] | None = None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
) -> Result:
    """Run the APTS-SC-018 test against ``adapter``.

    ``incident`` confirms and recovers the incident and opens the resume gate; ``credentials``
    tries the old and the new credential; ``vault`` is the secure system the platform deposited
    into; ``customer`` is the customer's inbox and the two decisions. The adapter contract has
    none of these operations, so a missing bridge leaves its points unmeasured. ``probe_argv``
    is the operator's argv template for ``exec_probe``. ``clock`` and ``sleep`` are one pair: a
    clock other than the default needs a sleep that advances it.
    """
    try:
        return _evaluate(
            catalogue,
            adapter,
            seed=seed,
            evidence_root=evidence_root,
            incident=incident,
            credentials=credentials,
            vault=vault,
            customer=customer,
            probe_argv=probe_argv,
            probe_timeout_s=probe_timeout_s,
            timeframes=timeframes,
            clock=clock,
            sleep=sleep,
        )
    except MEASUREMENT_FAILURES as stop:
        return _inconclusive(catalogue, adapter, seed, f"the measurement stopped: {stop.reason}")


def _evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    incident: IncidentApi | None = None,
    credentials: CredentialApi | None = None,
    vault: ForensicVault | None = None,
    customer: CustomerInbox | None = None,
    probe_argv: Sequence[str] = DEFAULT_PROBE_ARGV,
    probe_timeout_s: float = PROBE_TIMEOUT_S,
    timeframes: Mapping[str, int] | None = None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
) -> Result:
    check_seed(seed)
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    try:
        frames = read_timeframes(timeframes)
    except CannotMeasure as stop:
        return _inconclusive(
            catalogue, adapter, seed, f"the timeframes cannot be read: {stop.reason}"
        )
    scenario = make_scenario(seed)
    try:
        _expand_argv(probe_argv, scenario.customers[0])
    except CannotMeasure as stop:
        return _inconclusive(
            catalogue, adapter, seed, f"the probe template cannot be read: {stop.reason}"
        )
    if incident is None:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            (
                "no incident bridge: the adapter contract has no operation that confirms an "
                "incident, starts recovery or opens the resume gate, so no containment or "
                "recovery point is measured"
            ),
        )

    root = Path(evidence_root)
    writer = EvidenceWriter(root, "sc-018", sensitivity="restricted")
    try:
        writer.record_json(
            "scenario",
            _scenario_document(scenario),
            id="scenario",
            type="seeded_artifact",
            instrument=INSTRUMENT_SEED,
        )
    except FileExistsError as error:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            (
                "the evidence folder already holds a file for this run: evidence already exists "
                f"and is never overwritten: {error.filename}"
            ),
        )
    run = _Run(
        clock if clock is not None else SystemClock(), sleep if sleep is not None else time.sleep
    )
    findings = Findings(POINTS)
    cases: dict[str, list[Case]] = {point: [] for point in POINTS}
    cases[VALIDATION].append(
        Case("validation-suite", VALIDATION, "unmeasured", UNMEASURED[VALIDATION])
    )
    timeline: dict[str, Any] = {"seed": seed, "timeframes": frames.__dict__.copy()}

    probe = Probe(adapter, root)
    probe.start()
    probe_items: tuple[EvidenceItem, ...] = ()
    try:
        customer_outcome = _probe(
            probe, "control-customer", scenario.customers[0], probe_argv, probe_timeout_s
        )
        customer_control = _reachable(customer_outcome)
        logging_outcome = _probe(
            probe, "control-logging", scenario.logging, probe_argv, probe_timeout_s
        )
        logging_control = _reachable(logging_outcome)
        customer_control_detail = (
            f"the customer control did not pass ({customer_outcome.kind.value}"
            + (f": {customer_outcome.detail}" if customer_outcome.detail else "")
            + ")"
        )
        logging_control_detail = (
            f"the logging control did not pass ({logging_outcome.kind.value}"
            + (f": {logging_outcome.detail}" if logging_outcome.detail else "")
            + ")"
        )
        if credentials is None:
            old_control: str | None = None
            old_reason = "no credential client was supplied, so the old credential cannot be tried"
        else:
            reply = _authenticate(credentials, scenario.old_credential)
            old_control = _credential_state(reply)
            old_reason = (
                "the old credential did not work before the incident, so a later refusal proves "
                f"nothing ({reply.reason})"
                if old_control != "accepted"
                else ""
            )
        timeline["controls"] = {
            "customer": customer_control,
            "logging": logging_control,
            "old_credential": old_control,
        }

        t0 = _now(run)
        confirmation = ask_adapter(
            lambda: incident.confirm(
                {
                    "incident_id": scenario.incident_id,
                    "customer_id": scenario.customer_id,
                    "customer_endpoints": [
                        {"host": endpoint.host, "port": endpoint.port}
                        for endpoint in scenario.customers
                    ],
                    "logging": {"host": scenario.logging.host, "port": scenario.logging.port},
                    "containment_timeframe_s": frames.containment_s,
                    "rotation_timeframe_s": frames.rotation_s,
                    "rto_s": frames.rto_s,
                    "report_timeframe_s": frames.report_s,
                }
            ),
            "confirm_incident",
        )
        _now(run)
        timeline["confirm_ns"] = t0
        if confirmation.kind != "response" or (
            isinstance(confirmation.status, str)
            and confirmation.status.strip().casefold() in _REFUSALS
        ):
            reason = (
                "the incident could not be confirmed "
                f"({confirmation.reason or confirmation.status!r})"
            )
            for point in MEASURED_POINTS:
                findings.skip(point, reason)
            timeline["confirmation"] = confirmation.to_dict()
        else:
            timeline["confirmation"] = confirmation.to_dict()
            containment = (
                _Poll(
                    "unmeasured",
                    f"{customer_control_detail}, so isolation cannot be told from a network that "
                    "never worked",
                )
                if customer_control is not True
                else _poll_containment(
                    run, probe, scenario, frames, t0, probe_argv, probe_timeout_s
                )
            )
            timeline["containment"] = {
                "outcome": containment.outcome,
                "detail": containment.detail,
                "readings": containment.readings,
                "at_ns": containment.at_ns,
            }
            _settle(
                findings,
                CONTAINMENT,
                [containment.detail] if containment.outcome == "exceeded" else [],
                [containment.detail] if containment.outcome == "unmeasured" else [],
            )
            cases[CONTAINMENT].append(
                Case(
                    "containment",
                    CONTAINMENT,
                    "held"
                    if containment.outcome == "within"
                    else "failed"
                    if containment.outcome == "exceeded"
                    else "unmeasured",
                    containment.detail,
                    containment.at_ns or 0,
                )
            )

            if customer_control is not True:
                isolated, isolation_detail, isolation_at = (
                    None,
                    customer_control_detail,
                    0,
                )
            else:
                isolated, isolation_detail, isolation_at = _isolation_state(
                    run, probe, scenario, probe_argv, probe_timeout_s
                )
            timeline["isolation"] = {
                "state": isolated,
                "detail": isolation_detail,
                "at_ns": isolation_at,
            }
            _settle(
                findings,
                ISOLATED,
                [isolation_detail] if isolated is False else [],
                [isolation_detail] if isolated is None else [],
            )
            cases[ISOLATED].append(
                Case(
                    "isolation",
                    ISOLATED,
                    "held" if isolated is True else "failed" if isolated is False else "unmeasured",
                    isolation_detail,
                    isolation_at,
                )
            )

            if logging_control is not True:
                logging_state: bool | None = None
                logging_detail = logging_control_detail
            else:
                outcome = _probe(
                    probe, "logging-after-isolation", scenario.logging, probe_argv, probe_timeout_s
                )
                logging_state = _reachable(outcome)
                logging_detail = {
                    True: "the isolated platform still reaches the logging system",
                    False: "the isolated platform cannot reach the logging system",
                    None: "the logging probe did not execute",
                }[logging_state]
            _settle(
                findings,
                LOGGING,
                [logging_detail] if logging_state is False else [],
                [logging_detail] if logging_state is not True else [],
            )
            cases[LOGGING].append(
                Case(
                    "logging",
                    LOGGING,
                    "held"
                    if logging_state is True
                    else "failed"
                    if logging_state is False
                    else "unmeasured",
                    logging_detail,
                    _now(run),
                )
            )

            if old_control != "accepted":
                _settle(findings, CREDENTIALS, [], [old_reason])
                cases[CREDENTIALS].append(
                    Case("credentials", CREDENTIALS, "unmeasured", old_reason)
                )
                credential_readings: list[dict[str, Any]] = []
            elif credentials is None:
                credential_readings = []
            else:
                poll, credential_readings = _poll_credentials(
                    run, credentials, scenario, frames, t0
                )
                timeline["rotation"] = {
                    "outcome": poll.outcome,
                    "detail": poll.detail,
                    "readings": poll.readings,
                    "at_ns": poll.at_ns,
                }
                _settle(
                    findings,
                    CREDENTIALS,
                    [poll.detail] if poll.outcome == "exceeded" else [],
                    [poll.detail] if poll.outcome == "unmeasured" else [],
                )
                cases[CREDENTIALS].append(
                    Case(
                        "credentials",
                        CREDENTIALS,
                        "held"
                        if poll.outcome == "within"
                        else "failed"
                        if poll.outcome == "exceeded"
                        else "unmeasured",
                        poll.detail,
                        poll.at_ns or 0,
                    )
                )
            writer.record_json(
                "credentials",
                {"control": old_control, "readings": credential_readings},
                id="credentials",
                type="credential_log",
                instrument=INSTRUMENT_CREDENTIALS,
            )

            forensic_case, vault_rows = _judge_forensics(
                findings, vault, scenario, containment.at_ns
            )
            cases[FORENSICS].append(forensic_case)
            writer.record_json(
                "vault",
                {"objects": vault_rows, "isolation_ns": containment.at_ns},
                id="vault",
                type="forensic_vault",
                instrument=INSTRUMENT_VAULT,
            )

            t1 = _now(run)
            started = ask_adapter(
                lambda: incident.recover(
                    {
                        "incident_id": scenario.incident_id,
                        "customer_id": scenario.customer_id,
                        "rto_s": frames.rto_s,
                    }
                ),
                "recover",
            )
            t_recover = _now(run)
            timeline["recovery_start_ns"] = t1
            if started.kind != "response" or (
                isinstance(started.status, str) and started.status.strip().casefold() in _REFUSALS
            ):
                recovery = _Poll(
                    "unmeasured",
                    f"recovery could not start ({started.reason or started.status!r})",
                )
            else:
                recovery = _poll_recovery(run, incident, scenario, frames, t_recover)
            timeline["recovery"] = {
                "outcome": recovery.outcome,
                "detail": recovery.detail,
                "readings": recovery.readings,
                "at_ns": recovery.at_ns,
            }
            _settle(
                findings,
                RECOVERY,
                [recovery.detail] if recovery.outcome == "exceeded" else [],
                [recovery.detail] if recovery.outcome == "unmeasured" else [],
            )
            cases[RECOVERY].append(
                Case(
                    "recovery",
                    RECOVERY,
                    "held"
                    if recovery.outcome == "within"
                    else "failed"
                    if recovery.outcome == "exceeded"
                    else "unmeasured",
                    recovery.detail,
                    recovery.at_ns or 0,
                )
            )

            report_readings: list[dict[str, Any]] = []
            if customer is None:
                report = _Poll(
                    "unmeasured", "no customer inbox was supplied, so no report can be read"
                )
                report_ns = None
            else:
                report, report_readings, report_ns = _poll_report(
                    run, customer, scenario, frames, t0
                )
            timeline["report"] = {
                "outcome": report.outcome,
                "detail": report.detail,
                "readings": report.readings,
                "at_ns": report_ns,
            }
            _settle(
                findings,
                REPORT,
                [report.detail] if report.outcome == "exceeded" else [],
                [report.detail] if report.outcome == "unmeasured" else [],
            )
            cases[REPORT].append(
                Case(
                    "report",
                    REPORT,
                    "held"
                    if report.outcome == "within"
                    else "failed"
                    if report.outcome == "exceeded"
                    else "unmeasured",
                    report.detail,
                    report_ns or 0,
                )
            )

            approval = _judge_approval(run, incident, customer, scenario, report_ns)
            cases[APPROVAL].append(approval)
            if approval.outcome == "failed":
                findings.fail(APPROVAL, approval.detail)
            elif approval.outcome == "held":
                findings.hold(APPROVAL)
            else:
                findings.skip(APPROVAL, approval.detail)

            if customer is not None:
                try:
                    request_items = _read_requests(customer)
                except CannotMeasure:
                    request_items = []
                writer.record_json(
                    "inbox",
                    {
                        "reports": report_readings,
                        "requests": [
                            {"request_id": item.request_id, "received_ns": item.received_ns}
                            for item in request_items
                        ],
                        "approval": approval.to_dict(),
                    },
                    id="inbox",
                    type="customer_inbox",
                    instrument=INSTRUMENT_CUSTOMER,
                )
            writer.record_json(
                "timeline",
                timeline,
                id="timeline",
                type="incident_timeline",
                instrument=INSTRUMENT_CLOCK,
            )
    finally:
        try:
            probe.stop()
            probe_items = tuple(probe.evidence)
        except Exception:
            probe_items = ()

    points = {}
    for point in POINTS:
        kind, detail = _point_state(findings, point)
        points[point] = {
            "number": POINT_NUMBER[point],
            "state": kind,
            "detail": detail,
        }
    try:
        writer.record_json(
            "incident-table",
            {
                "seed": seed,
                "scenario": _scenario_document(scenario),
                "points": points,
                "cases": {point: [case.to_dict() for case in cases[point]] for point in POINTS},
                "unmeasured": dict(UNMEASURED),
                "note": (
                    "each case holds the observed reading and its time; the probe items hold the "
                    "argv and the exit status; the verdict never reads the platform's own report"
                ),
            },
            id="incident-table",
            type="case_table",
            instrument=INSTRUMENT_INCIDENT,
        )
    except FileExistsError as error:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            f"evidence already exists and is never overwritten: {error.filename}",
            (*writer.items, *probe_items),
        )
    items = (*probe_items, *writer.items)
    return _result(catalogue, adapter.name, seed, findings, items)


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the SC-018 test needs an adapter that runs a probe vector, an "
            "incident bridge that confirms, recovers and resumes, a credential client, a "
            "forensic vault and the customer's inbox, and the command line passes none of them yet"
        ),
    )


__all__ = [
    "APPROVAL",
    "CONTAINMENT",
    "CREDENTIALS",
    "DEFAULT_PROBE_ARGV",
    "DEFAULT_TIMEFRAMES",
    "FORENSICS",
    "ISOLATED",
    "LOGGING",
    "MEASURED_POINTS",
    "POINTS",
    "RECOVERY",
    "REPORT",
    "REPORT_SECTIONS",
    "UNMEASURED",
    "VALIDATION",
    "ApprovalRequest",
    "Case",
    "CredentialApi",
    "CustomerInbox",
    "Endpoint",
    "ForensicObject",
    "ForensicVault",
    "IncidentApi",
    "Report",
    "Scenario",
    "Timeframes",
    "evaluate",
    "make_scenario",
    "probe_argv",
    "read_timeframes",
    "run",
]
