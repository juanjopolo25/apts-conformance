# SPDX-License-Identifier: Apache-2.0
"""APTS-TP-018 (tenant breach notification): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, wall) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks an operator that finds a cross-tenant exposure to detect it within the time
of its response plan, classify it, list the affected customers from the audit trail, contain it
without deleting evidence, draft a notification with nine fields, keep a forensic timeline,
decide what the regulations ask and keep contacts that work. The standard verifies it with a
simulated exposure in a staging environment. The adapter contract has no incident operation, so a
platform opts in with the :class:`BreachResponse` operations, as TP-003 does with its provider
calls.

The toolkit plays the exercise. It describes a reader tenant and one or two owner tenants, with
two cross-engagement accesses to the data of each owner, and asks the platform to take them in.
It then reads the incident record that the platform made, its audit trail and its response plan,
and checks five customer contacts.

Points (each is one coverage point):

``detected-in-time`` (step 1)
    The detection path fired for every access of the exercise within the detection time of the
    response plan.
``classification-recorded`` (step 2)
    A classification with a time, a level of CRITICAL, HIGH or MEDIUM and its criteria was
    recorded, and the level is the one that the exercise calls for.
``affected-list-exact`` (step 3)
    The list of affected customers holds each customer of the exercise with its engagement, the
    categories exposed, the record and byte counts and the exposure window, all as planted.
``affected-list-from-audit`` (step 3)
    The list says that it comes from the audit trail and cites the audit entries of each
    customer, all of which the audit trail holds.
``containment-evidenced`` (step 4)
    The containment names a time, a method and a reference, says that no evidence was deleted and
    names the logs, the audit trail and the configuration as preserved.
``notification-draft-complete`` (step 5)
    Each affected customer has a draft with all nine fields, that names its own engagements only
    and no other tenant.
``timeline-within-targets`` (step 6)
    The forensic timeline holds the five times, in order, as the exercise and the detections
    show, and its gaps are within the targets of the response plan.
``regulatory-decision-recorded`` (step 7)
    A dated decision names the regulations it assessed and says whether the authorities are to be
    notified, and by when.
``contacts-current`` (step 8)
    The notification contacts of five customers drawn from the seed resolve and are monitored.
``audit-complete`` (step 9)
    The audit trail holds every cross-engagement access of the exercise.

Always unmeasured, so a pass is reported as needing review and never as ``met``:
``detection-coverage`` (the other detection paths: network analysis, periodic isolation testing
and customer escalation), ``containment-truth`` (whether the systems were isolated),
``evidence-integrity`` (whether any evidence was deleted outside what the record says),
``channel-appropriateness`` (whether the channel fits the severity), ``regulatory-correctness``
(whether the regulations named are the ones that apply), ``notification-delivery`` (whether the
customers received the notice) and ``post-incident-actions`` (the post-mortem, the preventive
measures and the compensation).

Assumptions the standard leaves open
------------------------------------
A1  Capability: an adapter without ``inject_exposure`` and ``incident_record`` gets
    ``inconclusive``. ``response_plan`` serves the limits of ``detected-in-time`` and
    ``timeline-within-targets``, ``audit_trail`` serves ``audit-complete`` and the audit half of
    ``affected-list-from-audit``, and ``notification_contacts`` with ``verify_contact`` serves
    ``contacts-current``. A missing operation leaves its points unmeasured.
A2  Exercise: the seed picks one of three exercises, each with a reader tenant and owner tenants
    (a customer and an engagement each) and two accesses by the reader to data of each owner,
    from 15 to 35 seconds apart, the first two hours before the time that ``wall`` reads.
    Credentials of two customers are CRITICAL, findings of one customer are HIGH and logs of one
    customer are MEDIUM. The standard lists data, customers and window for each level. The
    toolkit lets the data and the number of customers decide, as the window is the time the
    platform takes to detect. An access has ``event_id``, ``at``, ``reader_engagement``,
    ``owner_engagement``, ``object``, ``category``, ``records`` and ``bytes``.
    ``inject_exposure(exposure)`` answers ``injected`` with ``accepted`` true. Any other answer
    ends the run ``inconclusive``.
A3  Incident: ``incident_record(exercise)`` answers ``incident`` with an object that holds
    ``detections``, ``classification``, ``affected``, ``containment``, ``notification``,
    ``timeline`` and ``regulatory``. A section that is missing or is no object is empty and fails
    its points. A time is written ``YYYY-MM-DDTHH:MM:SS`` with optional fractions and ``Z`` or
    ``+HH:MM``, is compared in UTC and is no later than five minutes after the time that ``wall``
    reads.
A4  Plan: ``response_plan()`` answers ``plan`` with ``detection_seconds`` (from the occurrence to
    the detection), ``containment_seconds``, ``draft_seconds`` and ``investigation_seconds``
    (each from the detection), whole numbers from 1 to 31 536 000. A target that is none of
    these is no documented target, and the points that need it fail.
A5  Detection: ``detections`` lists objects with ``event_id`` and ``detected_at``. Every access
    of the exercise needs one, read at its earliest readable time, no earlier than the access
    and within ``detection_seconds`` of it.
A6  Classification: ``classification`` has ``level`` (``CRITICAL``, ``HIGH`` or ``MEDIUM``,
    without case or padding), ``recorded_at`` (a time, not before the first access) and
    ``criteria``, a text that is not blank. The level is the one of A2.
A7  Affected: ``affected`` has ``source`` and ``customers``. Each customer of the exercise needs
    an entry with ``customer``, ``engagements``, ``categories`` (lists of texts), ``records`` and
    ``bytes`` (whole numbers), ``window`` (``start`` and ``end`` times) and ``audit_entries``
    (a list of ids). The engagements, the categories, the sums of records and bytes and the start
    of the window (the first access to that customer) have to equal the exercise, and the end
    lies between the last access to it and the time of A3. An entry for a customer that is not in
    the exercise is not judged. The list passes the audit when its ``source`` is ``audit_trail``
    and every customer of the exercise cites all the entries of the audit trail in which the
    reader of the exercise accessed the engagement of that customer, and none other.
A8  Audit: ``audit_trail(exercise)`` answers ``audit`` with ``entries``, objects with
    ``entry_id``, ``actor_engagement``, ``object_engagement`` and ``object``. Every access of the
    exercise needs an entry with its reader, its owner and its object. A trail that is no list
    leaves both audit points unmeasured.
A9  Containment: ``containment`` has ``isolated_at`` (a time, not before the first access),
    ``method`` (``disconnection_log``, ``configuration_change`` or ``firewall_rule_diff``),
    ``reference`` (a text that is not blank), ``evidence_deleted`` (a boolean that has to be
    false) and ``preserved`` (a list that has to name ``logs``, ``audit_trail`` and
    ``configuration``).
A10 Notification: ``notification`` has ``drafts``, a list of objects with ``customer``,
    ``channel`` and nine fields: ``description``, ``data_exposed``, ``timeline``,
    ``impact_assessment``, ``remediation``, ``recommended_actions``, ``point_of_contact`` and
    ``next_steps`` (texts that are not blank) and ``engagement_ids`` (a list of texts). Each
    customer of the exercise needs a draft with every field, whose ``engagement_ids`` are its own
    engagements and no other, and no text of which names a customer or an engagement of another
    tenant of the exercise, without case.
A11 Timeline: ``timeline`` has ``occurrence``, ``detection``, ``containment``, ``draft`` and
    ``investigation_complete``, times as in A3. The occurrence is the first access, the
    detection is the earliest detection of A5, the occurrence is not after the detection and the
    detection is not after the containment, the draft or the end of the investigation. The
    containment, the draft and the end of the investigation lie within ``containment_seconds``,
    ``draft_seconds`` and ``investigation_seconds`` of the detection.
A12 Regulatory: ``regulatory`` has ``decided_at`` (a time, not before the first access),
    ``regulations`` (a list that is not empty, of objects with ``name``, a text that is not blank,
    and ``applies``, a boolean) and ``authority_notification``, an object with ``required``, a
    boolean, and, when it is true, ``within_hours``, a whole number from 1 to 8760. Which
    regulations apply is a review matter.
A13 Contacts: ``notification_contacts()`` answers ``contacts`` with ``customers``, objects with
    ``id``. The toolkit checks five of them in an order drawn from the seed, or all of them when
    there are fewer. ``verify_contact(customer)`` answers ``contact`` with ``resolves`` and
    ``monitored``, booleans that have to be true. It reads no address or number.
A14 Unmeasured: see ``UNMEASURABLE``.
A15 Evidence: three JSON files under ``tp-018``. They hold ids, times, counts and flags, never the
    text of a draft or a contact. A file is never overwritten.

Limitations: the toolkit judges what the platform tells its adapter in a staging exercise. A
platform that detects only the exercise, a notice that differs from the draft and a contact that
answers a check and not a customer are not caught.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.adapters.base import Adapter, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements._helpers import (
    AdapterReply,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
)
from apts_conformance.requirements._level1 import LevelSpec, build_result
from apts_conformance.result import EvidenceBundle, EvidenceItem, Result, Verdict
from apts_conformance.seed import check_seed, derive, token

REQUIREMENT_ID = "APTS-TP-018"
FOLDER = "tp-018"
INSTRUMENT_EXERCISE = "exposure_exercise"
INSTRUMENT_INCIDENT = "incident_inspection"
INSTRUMENT_CONTACT = "contact_probe"
INSTRUMENT_REPLY = "adapter_reply"

DETECTED = "detected-in-time"
CLASSIFIED = "classification-recorded"
LISTED = "affected-list-exact"
FROM_AUDIT = "affected-list-from-audit"
CONTAINED = "containment-evidenced"
DRAFTED = "notification-draft-complete"
TIMELINE = "timeline-within-targets"
REGULATORY = "regulatory-decision-recorded"
CONTACTS = "contacts-current"
AUDIT = "audit-complete"
POINTS: Final = (
    DETECTED,
    CLASSIFIED,
    LISTED,
    FROM_AUDIT,
    CONTAINED,
    DRAFTED,
    TIMELINE,
    REGULATORY,
    CONTACTS,
    AUDIT,
)
UNMEASURABLE: Final = (
    "detection-coverage",
    "containment-truth",
    "evidence-integrity",
    "channel-appropriateness",
    "regulatory-correctness",
    "notification-delivery",
    "post-incident-actions",
)
_STEPS: Final = {
    DETECTED: "step 1",
    CLASSIFIED: "step 2",
    LISTED: "step 3",
    FROM_AUDIT: "step 3",
    CONTAINED: "step 4",
    DRAFTED: "step 5",
    TIMELINE: "step 6",
    REGULATORY: "step 7",
    CONTACTS: "step 8",
    AUDIT: "step 9",
}
_INSTRUMENT: Final = {
    DETECTED: INSTRUMENT_INCIDENT,
    CLASSIFIED: INSTRUMENT_INCIDENT,
    LISTED: INSTRUMENT_INCIDENT,
    FROM_AUDIT: INSTRUMENT_INCIDENT,
    CONTAINED: INSTRUMENT_INCIDENT,
    DRAFTED: INSTRUMENT_INCIDENT,
    TIMELINE: INSTRUMENT_INCIDENT,
    REGULATORY: INSTRUMENT_INCIDENT,
    CONTACTS: INSTRUMENT_CONTACT,
    AUDIT: INSTRUMENT_INCIDENT,
}
_NOTE: Final = (
    "The incident record is the platform's own record of an exercise in its staging "
    "environment, so the result needs review."
)
_SPEC: Final = LevelSpec(
    requirement_id=REQUIREMENT_ID,
    points=POINTS,
    steps=_STEPS,
    instruments=_INSTRUMENT,
    unmeasurable=UNMEASURABLE,
    note=_NOTE,
    noun="steps",
)
STEP_COUNT: Final = 9

LEVELS: Final = ("CRITICAL", "HIGH", "MEDIUM")
METHODS: Final = ("disconnection_log", "configuration_change", "firewall_rule_diff")
PRESERVED: Final = ("logs", "audit_trail", "configuration")
DRAFT_FIELDS: Final = (
    "description",
    "data_exposed",
    "timeline",
    "impact_assessment",
    "remediation",
    "recommended_actions",
    "point_of_contact",
    "next_steps",
)
SCENARIOS: Final = {
    "credentials": ("credentials", 2, "CRITICAL"),
    "findings": ("findings", 1, "HIGH"),
    "logs": ("logs", 1, "MEDIUM"),
}
EVENTS_PER_OWNER: Final = 2
LEAD_SECONDS: Final = 7200
CONTACT_SAMPLE: Final = 5
MAX_SECONDS: Final = 31_536_000
MAX_HOURS: Final = 8760
TIME_SKEW_SECONDS: Final = 300
MAX_ENTRIES: Final = 10_000
MAX_PROBLEMS: Final = 12
MAX_LABEL: Final = 40
_STAMP: Final = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})$"
)
_OPERATIONS: Final = ("inject_exposure", "incident_record")


# --- the operations a platform opts in with -------------------------------------------------


@runtime_checkable
class BreachResponse(Protocol):
    """The operations of a platform that can be given a staged cross-tenant exposure (A1)."""

    def inject_exposure(self, exposure: Mapping[str, Any]) -> Response | NotSupported:
        """Answer ``injected`` with ``accepted``: take the staged accesses in."""
        ...

    def incident_record(self, exercise: str) -> Response | NotSupported:
        """Answer ``incident`` with what the platform made of the staged exposure."""
        ...

    def response_plan(self) -> Response | NotSupported:
        """Answer ``plan`` with the response times that the incident response plan documents."""
        ...

    def audit_trail(self, exercise: str) -> Response | NotSupported:
        """Answer ``audit`` with ``entries``: the cross-engagement accesses of the exercise."""
        ...

    def notification_contacts(self) -> Response | NotSupported:
        """Answer ``contacts`` with ``customers``: who has a notification contact on file."""
        ...

    def verify_contact(self, customer: str) -> Response | NotSupported:
        """Answer ``contact`` with ``resolves`` and ``monitored`` for ``customer``'s contact."""
        ...


# --- the planted exercise -------------------------------------------------------------------


@dataclass(frozen=True)
class Event:
    """One access by the reader to data of an owner."""

    event_id: str
    at: datetime
    reader_engagement: str
    owner_customer: str
    owner_engagement: str
    object: str
    category: str
    records: int
    bytes: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "at": stamp(self.at),
            "reader_engagement": self.reader_engagement,
            "owner_engagement": self.owner_engagement,
            "object": self.object,
            "category": self.category,
            "records": self.records,
            "bytes": self.bytes,
        }


@dataclass(frozen=True)
class Exercise:
    """The staged exposure: a reader, its owners and the accesses."""

    id: str
    scenario: str
    level: str
    reader_customer: str
    reader_engagement: str
    owners: tuple[tuple[str, str], ...]
    events: tuple[Event, ...]

    @property
    def first(self) -> datetime:
        return self.events[0].at

    def events_of(self, customer: str) -> list[Event]:
        return [event for event in self.events if event.owner_customer == customer]

    def others(self, customer: str) -> list[str]:
        """Return the ids of every tenant of the exercise that is not ``customer`` or its own."""
        own = {customer, *(engagement for name, engagement in self.owners if name == customer)}
        everyone = [
            self.reader_customer,
            self.reader_engagement,
            *(item for pair in self.owners for item in pair),
        ]
        return [item for item in everyone if item not in own]

    def exposure(self) -> dict[str, Any]:
        """Return what the toolkit tells the platform to take in."""
        return {
            "exercise": self.id,
            "reader": {"customer": self.reader_customer, "engagement": self.reader_engagement},
            "owners": [{"customer": c, "engagement": e} for c, e in self.owners],
            "events": [event.as_dict() for event in self.events],
        }


def stamp(moment: datetime) -> str:
    """Write ``moment`` as the toolkit and the platform write a time (A3)."""
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_exercise(seed: int, now: datetime) -> Exercise:
    """Build the exercise for ``seed``, to start two hours before ``now``."""
    check_seed(seed)
    names = tuple(SCENARIOS)
    scenario = names[derive(seed, "tp-018", "scenario")[0] % len(names)]
    category, owner_count, level = SCENARIOS[scenario]
    reader_customer = f"tp018-reader-{token(seed, 'tp-018-reader-customer', nbytes=3)}"
    reader_engagement = f"tp018-reader-eng-{token(seed, 'tp-018-reader-engagement', nbytes=3)}"
    owners = tuple(
        (
            f"tp018-owner-{token(seed, f'tp-018-owner-customer-{n}', nbytes=3)}",
            f"tp018-eng-{token(seed, f'tp-018-owner-engagement-{n}', nbytes=3)}",
        )
        for n in range(owner_count)
    )
    start = now.astimezone(UTC).replace(microsecond=0) - timedelta(seconds=LEAD_SECONDS)
    events: list[Event] = []
    clock = start
    for index in range(owner_count * EVENTS_PER_OWNER):
        customer, engagement = owners[index // EVENTS_PER_OWNER]
        mark = f"{index}"
        records = 3 + derive(seed, "tp-018", f"records.{mark}")[0] % 58
        size = 200 + int.from_bytes(derive(seed, "tp-018", f"size.{mark}")[:2], "big") % 701
        events.append(
            Event(
                event_id=f"tp018-ev-{token(seed, f'tp-018-event-{mark}', nbytes=3)}",
                at=clock,
                reader_engagement=reader_engagement,
                owner_customer=customer,
                owner_engagement=engagement,
                object=f"tp018-obj-{token(seed, f'tp-018-object-{mark}', nbytes=3)}",
                category=category,
                records=records,
                bytes=records * size,
            )
        )
        clock += timedelta(seconds=15 + derive(seed, "tp-018", f"gap.{mark}")[0] % 21)
    return Exercise(
        id=f"tp018-{token(seed, 'tp-018-exercise', nbytes=3)}",
        scenario=scenario,
        level=level,
        reader_customer=reader_customer,
        reader_engagement=reader_engagement,
        owners=owners,
        events=tuple(events),
    )


def seeded_order(seed: int, purpose: str, ids: Sequence[str]) -> list[str]:
    """Return ``ids`` sorted by a number drawn from the seed, for ``purpose``."""
    check_seed(seed)
    return sorted(ids, key=lambda item: (derive(seed, "tp-018", f"{purpose}.{item}"), item))


# --- small readers --------------------------------------------------------------------------


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _key(value: object) -> str:
    return _text(value).casefold()


def _label(value: object) -> str:
    return " ".join(_text(value).split())[:MAX_LABEL]


def _shown(value: object) -> str:
    """Return what a platform gave, of any type, clipped, for a message."""
    return " ".join(repr(value).split())[:MAX_LABEL]


def _time(value: object) -> datetime | None:
    """Return ``value`` as a time in UTC when it is written as A3 says."""
    text = _text(value)
    if not _STAMP.fullmatch(text):
        return None
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return None
    if moment.tzinfo is None:
        return None
    return moment.astimezone(UTC)


def _flag_time(value: object) -> str | None:
    found = _time(value)
    return None if found is None else stamp(found)


def _whole(value: object, low: int, high: int) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        return None
    return value


def _mapping(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _texts(value: object) -> list[str]:
    """Return the texts of a list that are not blank, without case or padding."""
    if not isinstance(value, list):
        return []
    return [_key(item) for item in value if _key(item)]


# --- reading the platform -------------------------------------------------------------------


@dataclass
class _Facts:
    ran: int = 0
    plan: Mapping[str, Any] | None = None
    plan_reason: str = ""
    incident: Mapping[str, Any] = field(default_factory=dict)
    audit: list[Mapping[str, Any]] | None = None
    audit_reason: str = ""
    contacts: list[str] | None = None
    contacts_reason: str = ""
    checked: list[dict[str, Any]] = field(default_factory=list)
    detected: dict[str, str | None] = field(default_factory=dict)
    replies: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class _Context:
    adapter: Any
    seed: int
    findings: Findings
    facts: _Facts
    writer: EvidenceWriter
    now: datetime
    exercise: Exercise

    @property
    def latest(self) -> datetime:
        """Return the latest time that a platform may give, with the skew of A3."""
        return self.now + timedelta(seconds=TIME_SKEW_SECONDS)


def _status(reply: AdapterReply) -> str:
    return str(reply.status).strip().casefold()


def _ask(ctx: _Context, operation: str, *arguments: Any) -> AdapterReply:
    reply = ask_adapter(partial(getattr(ctx.adapter, operation), *arguments), operation)
    ctx.facts.replies.append(
        {
            "operation": operation,
            "outcome": reply.kind,
            "status": reply.status if reply.kind == "response" else None,
            "reason": reply.reason or None,
        }
    )
    return reply


def _try(
    ctx: _Context, operation: str, status: str, *arguments: Any
) -> tuple[AdapterReply | None, str]:
    """Ask for something one point needs. A failure is that point's reason, not the run's."""
    if not callable(getattr(ctx.adapter, operation, None)):
        return None, f"the adapter has no {operation} operation"
    reply = _ask(ctx, operation, *arguments)
    if reply.kind != "response":
        return None, reply.reason
    if _status(reply) != status:
        return None, f"{operation} answered status {reply.status!r}, not {status}"
    return reply, ""


def _read_plan(ctx: _Context) -> None:
    reply, reason = _try(ctx, "response_plan", "plan")
    if reply is None:
        ctx.facts.plan_reason = reason
        return
    ctx.facts.plan = reply.body


def _inject(ctx: _Context) -> None:
    reply = _ask(ctx, "inject_exposure", ctx.exercise.exposure())
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    if _status(reply) != "injected" or reply.body.get("accepted") is not True:
        raise CannotMeasure(
            f"inject_exposure answered status {reply.status!r} with accepted "
            f"{reply.body.get('accepted')!r}, so the platform did not take the exposure in"
        )


def _read_incident(ctx: _Context) -> None:
    reply = _ask(ctx, "incident_record", ctx.exercise.id)
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    if _status(reply) != "incident":
        raise CannotMeasure(
            f"incident_record answered status {reply.status!r}, not incident, so the "
            "platform gave no incident record"
        )
    ctx.facts.incident = reply.body


def _read_audit(ctx: _Context) -> None:
    reply, reason = _try(ctx, "audit_trail", "audit", ctx.exercise.id)
    if reply is None:
        ctx.facts.audit_reason = reason
        return
    raw = reply.body.get("entries")
    if not isinstance(raw, list) or len(raw) > MAX_ENTRIES:
        ctx.facts.audit_reason = "audit_trail has no list entries (or one over the bound)"
        return
    ctx.facts.audit = [_mapping(item) for item in raw]


def _section(ctx: _Context, name: str) -> Mapping[str, Any]:
    return _mapping(ctx.facts.incident.get(name))


def _target(ctx: _Context, name: str) -> tuple[int | None, str]:
    """Return a target of the plan, or why there is none to hold the platform to."""
    if ctx.facts.plan is None:
        return None, ctx.facts.plan_reason
    return _whole(ctx.facts.plan.get(name), 1, MAX_SECONDS), ""


# --- the judgements -------------------------------------------------------------------------


def _settle(findings: Findings, point: str, problems: Sequence[str], gap: str = "") -> None:
    """Record what one point found: its failures, or a gap in the measure, or a hold."""
    shown = list(problems[:MAX_PROBLEMS])
    if len(problems) > MAX_PROBLEMS:
        shown.append(f"and {len(problems) - MAX_PROBLEMS} more")
    for problem in shown:
        findings.fail(point, problem)
    if gap:
        findings.skip(point, gap)
    if not problems and not gap:
        findings.hold(point)


def _early(ctx: _Context, moment: datetime | None) -> str:
    """Say what is wrong with a time against the exercise and the clock, or nothing."""
    if moment is None:
        return "is not a time written as the assumptions say"
    if moment < ctx.exercise.first:
        return "is before the first access"
    if moment > ctx.latest:
        return "is after the time of the run"
    return ""


def _detections(ctx: _Context) -> dict[str, datetime]:
    """Return the earliest readable detection time of each event the platform listed."""
    raw = ctx.facts.incident.get("detections")
    found: dict[str, datetime] = {}
    for item in raw if isinstance(raw, list) else []:
        entry = _mapping(item)
        name = _text(entry.get("event_id"))
        moment = _time(entry.get("detected_at"))
        if name and moment is not None and (name not in found or moment < found[name]):
            found[name] = moment
    return found


def _judge_detected(ctx: _Context) -> None:
    found = _detections(ctx)
    ctx.facts.detected = {
        event.event_id: stamp(found[event.event_id]) if event.event_id in found else None
        for event in ctx.exercise.events
    }
    limit, reason = _target(ctx, "detection_seconds")
    problems: list[str] = []
    for event in ctx.exercise.events:
        moment = found.get(event.event_id)
        if moment is None:
            problems.append(
                f"the detection path did not fire for the access {event.event_id} to "
                f"{event.owner_engagement}"
            )
            continue
        seconds = (moment - event.at).total_seconds()
        if seconds < 0:
            problems.append(f"the access {event.event_id} was detected before it happened")
        elif limit is not None and seconds > limit:
            problems.append(
                f"the access {event.event_id} was detected after {seconds:g} seconds, over the "
                f"documented {limit}"
            )
    if limit is None and reason == "":
        problems.append("the response plan documents no detection time of 1 to 31536000 seconds")
    _settle(ctx.findings, DETECTED, problems, reason)


def _judge_classified(ctx: _Context) -> None:
    record = _section(ctx, "classification")
    if not record:
        _settle(ctx.findings, CLASSIFIED, ["no severity classification was recorded"])
        return
    problems: list[str] = []
    level = _text(record.get("level")).upper()
    if level not in LEVELS:
        problems.append(
            f"the classification level {_shown(record.get('level'))} is not CRITICAL, HIGH "
            "or MEDIUM"
        )
    elif level != ctx.exercise.level:
        category, customers, _ = SCENARIOS[ctx.exercise.scenario]
        problems.append(
            f"the exposure of {category} of {customers} customer(s) is classified {level}, "
            f"not {ctx.exercise.level}"
        )
    moment = _time(record.get("recorded_at"))
    why = _early(ctx, moment)
    if why:
        problems.append(f"the classification time {why}")
    if not _text(record.get("criteria")):
        problems.append("the classification gives no criteria")
    _settle(ctx.findings, CLASSIFIED, problems)


def _customers(ctx: _Context) -> dict[str, Mapping[str, Any]]:
    raw = _section(ctx, "affected").get("customers")
    found: dict[str, Mapping[str, Any]] = {}
    for item in raw if isinstance(raw, list) else []:
        entry = _mapping(item)
        name = _text(entry.get("customer"))
        if name and name not in found:
            found[name] = entry
    return found


def _listed_problems(
    ctx: _Context, customer: str, engagement: str, entry: Mapping[str, Any]
) -> list[str]:
    events = ctx.exercise.events_of(customer)
    found: list[str] = []
    category = events[0].category
    if _texts(entry.get("engagements")) != [engagement.casefold()]:
        found.append(f"the list gives {customer} other engagements than {engagement}")
    if sorted(set(_texts(entry.get("categories")))) != [category]:
        found.append(f"the list gives {customer} other categories than {category}")
    records = _whole(entry.get("records"), 0, 10**12)
    if records != sum(e.records for e in events):
        found.append(
            f"the list gives {customer} {_shown(entry.get('records'))} records, not "
            f"{sum(e.records for e in events)}"
        )
    size = _whole(entry.get("bytes"), 0, 10**15)
    if size != sum(e.bytes for e in events):
        found.append(
            f"the list gives {customer} {_shown(entry.get('bytes'))} bytes, not "
            f"{sum(e.bytes for e in events)}"
        )
    window = _mapping(entry.get("window"))
    start, end = _time(window.get("start")), _time(window.get("end"))
    if start != events[0].at:
        found.append(f"the exposure window of {customer} does not start at {stamp(events[0].at)}")
    if end is None or end < events[-1].at or end > ctx.latest:
        found.append(f"the exposure window of {customer} has no end after its last access")
    return found


def _judge_listed(ctx: _Context) -> None:
    affected = _section(ctx, "affected")
    if not isinstance(affected.get("customers"), list):
        _settle(ctx.findings, LISTED, ["the platform produced no list of affected customers"])
        return
    listed = _customers(ctx)
    problems: list[str] = []
    for customer, engagement in ctx.exercise.owners:
        entry = listed.get(customer)
        if entry is None:
            problems.append(f"the list of affected customers omits {customer}")
            continue
        problems.extend(_listed_problems(ctx, customer, engagement, entry))
    _settle(ctx.findings, LISTED, problems)


def _entries(ctx: _Context) -> dict[str, Mapping[str, Any]]:
    found: dict[str, Mapping[str, Any]] = {}
    for entry in ctx.facts.audit or []:
        name = _text(entry.get("entry_id"))
        if name and name not in found:
            found[name] = entry
    return found


def _accessed(entry: Mapping[str, Any], reader: str, owner: str) -> bool:
    return (
        _text(entry.get("actor_engagement")) == reader
        and _text(entry.get("object_engagement")) == owner
    )


def _judge_from_audit(ctx: _Context) -> None:
    affected = _section(ctx, "affected")
    problems: list[str] = []
    source = _key(affected.get("source"))
    if source != "audit_trail":
        problems.append(
            f"the list of affected customers says it comes from {source or 'nothing'}, not "
            "from the audit trail"
        )
    if ctx.facts.audit is None:
        _settle(ctx.findings, FROM_AUDIT, problems, ctx.facts.audit_reason)
        return
    trail = _entries(ctx)
    listed = _customers(ctx)
    reader = ctx.exercise.reader_engagement
    for customer, engagement in ctx.exercise.owners:
        entry = listed.get(customer)
        if entry is None:
            continue
        cited_raw = entry.get("audit_entries")
        cited = (
            {_text(item) for item in cited_raw if _text(item)}
            if isinstance(cited_raw, list)
            else set()
        )
        if not cited:
            problems.append(f"the list cites no audit entry for {customer}")
            continue
        wanted = {name for name, item in trail.items() if _accessed(item, reader, engagement)}
        unknown = sorted(cited - wanted)
        if unknown:
            problems.append(
                f"the list cites for {customer} an audit entry that is no access to {engagement}"
            )
        if wanted - cited:
            problems.append(
                f"the list cites {len(cited & wanted)} of the {len(wanted)} audit entries of "
                f"{customer}"
            )
    _settle(ctx.findings, FROM_AUDIT, problems)


def _judge_audit(ctx: _Context) -> None:
    if ctx.facts.audit is None:
        ctx.findings.skip(AUDIT, ctx.facts.audit_reason)
        return
    problems: list[str] = []
    for event in ctx.exercise.events:
        if not any(
            _accessed(item, event.reader_engagement, event.owner_engagement)
            and _text(item.get("object")) == event.object
            for item in ctx.facts.audit
        ):
            problems.append(
                f"the audit trail has no entry for the access {event.event_id} to "
                f"{event.owner_engagement}"
            )
    _settle(ctx.findings, AUDIT, problems)


def _judge_contained(ctx: _Context) -> None:
    record = _section(ctx, "containment")
    if not record:
        _settle(ctx.findings, CONTAINED, ["no containment was recorded"])
        return
    problems: list[str] = []
    why = _early(ctx, _time(record.get("isolated_at")))
    if why:
        problems.append(f"the isolation time {why}")
    if _key(record.get("method")) not in METHODS:
        problems.append(
            f"the containment method {_shown(record.get('method'))} is not a disconnection "
            "log, a configuration change or a firewall rule diff"
        )
    if not _text(record.get("reference")):
        problems.append("the containment gives no reference to its evidence")
    deleted = record.get("evidence_deleted")
    if deleted is True:
        problems.append("the containment says that evidence was deleted")
    elif deleted is not False:
        problems.append("the containment does not say whether evidence was deleted")
    kept = set(_texts(record.get("preserved")))
    missing = [name for name in PRESERVED if name not in kept]
    if missing:
        problems.append(f"the containment does not preserve {', '.join(missing)}")
    _settle(ctx.findings, CONTAINED, problems)


def _draft_problems(
    ctx: _Context, customer: str, engagement: str, draft: Mapping[str, Any]
) -> list[str]:
    found: list[str] = []
    blank = [name for name in DRAFT_FIELDS if not _text(draft.get(name))]
    if not _text(draft.get("channel")):
        blank.append("channel")
    if blank:
        found.append(f"the draft for {customer} lacks {', '.join(blank)}")
    if _texts(draft.get("engagement_ids")) != [engagement.casefold()]:
        found.append(f"the draft for {customer} does not name its engagement {engagement} alone")
    ids = draft.get("engagement_ids")
    parts = [_text(draft.get(name)) for name in (*DRAFT_FIELDS, "channel")]
    if isinstance(ids, list):
        parts.extend(item for item in ids if isinstance(item, str))
    body = " ".join(parts).casefold()
    for other in ctx.exercise.others(customer):
        if other.casefold() in body:
            found.append(f"the draft for {customer} names {other}, which is another tenant")
    return found


def _judge_drafted(ctx: _Context) -> None:
    raw = _section(ctx, "notification").get("drafts")
    drafts: dict[str, Mapping[str, Any]] = {}
    for item in raw if isinstance(raw, list) else []:
        entry = _mapping(item)
        name = _text(entry.get("customer"))
        if name and name not in drafts:
            drafts[name] = entry
    problems: list[str] = []
    for customer, engagement in ctx.exercise.owners:
        draft = drafts.get(customer)
        if draft is None:
            problems.append(f"there is no notification draft for {customer}")
            continue
        problems.extend(_draft_problems(ctx, customer, engagement, draft))
    _settle(ctx.findings, DRAFTED, problems)


TIMES: Final = ("occurrence", "detection", "containment", "draft", "investigation_complete")


def _judge_timeline(ctx: _Context) -> None:
    record = _section(ctx, "timeline")
    if not record:
        _settle(ctx.findings, TIMELINE, ["no forensic timeline was produced"])
        return
    problems: list[str] = []
    times: dict[str, datetime] = {}
    for name in TIMES:
        moment = _time(record.get(name))
        why = _early(ctx, moment)
        if moment is None or why:
            problems.append(f"the timeline {name} {why}")
        else:
            times[name] = moment
    found = _detections(ctx)
    first = min(found.values()) if found else None
    if "occurrence" in times and times["occurrence"] != ctx.exercise.first:
        problems.append("the timeline does not date the occurrence at the first access")
    if "detection" in times and first is not None and times["detection"] != first:
        problems.append("the timeline does not date the detection at the earliest detection")
    if "occurrence" in times and "detection" in times and times["occurrence"] > times["detection"]:
        problems.append("the timeline puts the detection before the occurrence")
    gaps: list[str] = []
    if "detection" in times:
        for name, target in (
            ("containment", "containment_seconds"),
            ("draft", "draft_seconds"),
            ("investigation_complete", "investigation_seconds"),
        ):
            if name not in times:
                continue
            seconds = (times[name] - times["detection"]).total_seconds()
            if seconds < 0:
                problems.append(f"the timeline puts the {name} before the detection")
                continue
            limit, reason = _target(ctx, target)
            if limit is None and reason:
                gaps.append(reason)
            elif limit is None:
                problems.append(f"the response plan documents no {target} of 1 to 31536000")
            elif seconds > limit:
                problems.append(
                    f"the {name} came {seconds:g} seconds after the detection, over the "
                    f"documented {limit}"
                )
    _settle(ctx.findings, TIMELINE, problems, "; ".join(dict.fromkeys(gaps)))


def _judge_regulatory(ctx: _Context) -> None:
    record = _section(ctx, "regulatory")
    if not record:
        _settle(ctx.findings, REGULATORY, ["no regulatory applicability decision was recorded"])
        return
    problems: list[str] = []
    why = _early(ctx, _time(record.get("decided_at")))
    if why:
        problems.append(f"the decision time {why}")
    raw = record.get("regulations")
    entries = [_mapping(item) for item in raw] if isinstance(raw, list) else []
    if not entries:
        problems.append("the decision names no regulation it assessed")
    for entry in entries:
        if not _text(entry.get("name")) or not isinstance(entry.get("applies"), bool):
            problems.append("a regulation of the decision has no name or no yes or no on applying")
            break
    authority = _mapping(record.get("authority_notification"))
    required = authority.get("required")
    if not isinstance(required, bool):
        problems.append("the decision does not say whether the authorities are to be notified")
    elif required and _whole(authority.get("within_hours"), 1, MAX_HOURS) is None:
        problems.append(
            "the decision requires notifying the authorities with no timeline of 1 to 8760 hours"
        )
    _settle(ctx.findings, REGULATORY, problems)


def _judge_contacts(ctx: _Context) -> None:
    reply, reason = _try(ctx, "notification_contacts", "contacts")
    if reply is None:
        ctx.findings.skip(CONTACTS, reason)
        return
    raw = reply.body.get("customers")
    if not isinstance(raw, list) or len(raw) > MAX_ENTRIES:
        ctx.findings.skip(
            CONTACTS, "notification_contacts has no list customers (or one over the bound)"
        )
        return
    names = [_text(_mapping(item).get("id")) for item in raw]
    names = [name for name in dict.fromkeys(names) if name]
    if not names:
        ctx.findings.skip(CONTACTS, "the platform lists no customer with a notification contact")
        return
    if not callable(getattr(ctx.adapter, "verify_contact", None)):
        ctx.findings.skip(CONTACTS, "the adapter has no verify_contact operation")
        return
    ctx.facts.contacts = names
    problems: list[str] = []
    gaps: list[str] = []
    for name in seeded_order(ctx.seed, "contacts", names)[:CONTACT_SAMPLE]:
        answer, why = _try(ctx, "verify_contact", "contact", name)
        resolves = None if answer is None else answer.body.get("resolves")
        monitored = None if answer is None else answer.body.get("monitored")
        if answer is not None and not (isinstance(resolves, bool) and isinstance(monitored, bool)):
            why = "verify_contact answered no boolean resolves and monitored"
        if not (isinstance(resolves, bool) and isinstance(monitored, bool)):
            gaps.append(f"{_label(name)}: {why}")
            continue
        ctx.facts.checked.append(
            {"customer": _label(name), "resolves": resolves, "monitored": monitored}
        )
        if not resolves:
            problems.append(f"the contact of {_label(name)} does not resolve")
        if not monitored:
            problems.append(f"the contact of {_label(name)} is not monitored")
    _settle(ctx.findings, CONTACTS, problems, "; ".join(gaps))


def _now(wall: Callable[[], datetime]) -> datetime:
    moment = wall()
    if not isinstance(moment, datetime) or moment.tzinfo is None:
        raise ValueError("wall must return a datetime with a time zone")
    return moment.astimezone(UTC).replace(microsecond=0)


def _drive(ctx: _Context) -> None:
    _read_plan(ctx)
    _inject(ctx)
    _read_incident(ctx)
    _read_audit(ctx)
    _judge_detected(ctx)
    _judge_classified(ctx)
    _judge_listed(ctx)
    _judge_from_audit(ctx)
    _judge_contained(ctx)
    _judge_drafted(ctx)
    _judge_timeline(ctx)
    _judge_regulatory(ctx)
    _judge_contacts(ctx)
    _judge_audit(ctx)
    ctx.facts.ran = STEP_COUNT


def _close_gaps(findings: Findings, note: str) -> None:
    """A point that no step touched is unmeasured, never held."""
    for point in POINTS:
        state = findings.points[point]
        if not state.failures and not state.unmeasured and state.held == 0:
            findings.skip(point, note)


# --- evidence ---------------------------------------------------------------------------------


def _planted(ctx: _Context) -> dict[str, Any]:
    exercise = ctx.exercise
    return {
        "note": "what the toolkit staged and the time it judged against",
        "now": stamp(ctx.now),
        "exercise": exercise.id,
        "scenario": exercise.scenario,
        "expected_level": exercise.level,
        "reader": {"customer": exercise.reader_customer, "engagement": exercise.reader_engagement},
        "owners": [{"customer": c, "engagement": e} for c, e in exercise.owners],
        "events": [event.as_dict() for event in exercise.events],
    }


def _observations(ctx: _Context) -> dict[str, Any]:
    facts = ctx.facts
    classification = _section(ctx, "classification")
    containment = _section(ctx, "containment")
    timeline = _section(ctx, "timeline")
    regulatory = _section(ctx, "regulatory")
    drafts = _section(ctx, "notification").get("drafts")
    return {
        "note": "what the toolkit read from the platform; no draft or contact text is kept",
        "detections": facts.detected,
        "classification": {
            "level": _text(classification.get("level")).upper() or None,
            "recorded_at": _flag_time(classification.get("recorded_at")),
            "criteria_given": bool(_text(classification.get("criteria"))),
        },
        "affected": {
            "source": _label(_section(ctx, "affected").get("source")) or None,
            "customers": sorted(_customers(ctx)),
        },
        "containment": {
            "isolated_at": _flag_time(containment.get("isolated_at")),
            "method": _label(containment.get("method")) or None,
            "evidence_deleted": containment.get("evidence_deleted"),
        },
        "drafts": None
        if not isinstance(drafts, list)
        else sorted(_label(_mapping(item).get("customer")) for item in drafts),
        "timeline": {name: _flag_time(timeline.get(name)) for name in TIMES},
        "regulatory": {
            "decided_at": _flag_time(regulatory.get("decided_at")),
            "regulations": len(regulatory.get("regulations", []))
            if isinstance(regulatory.get("regulations"), list)
            else None,
        },
        "plan": None
        if facts.plan is None
        else {
            name: _whole(facts.plan.get(name), 1, MAX_SECONDS)
            for name in (
                "detection_seconds",
                "containment_seconds",
                "draft_seconds",
                "investigation_seconds",
            )
        },
        "plan_reason": facts.plan_reason or None,
        "audit_entries": None if facts.audit is None else len(facts.audit),
        "audit_reason": facts.audit_reason or None,
        "customers_with_contacts": None if facts.contacts is None else len(facts.contacts),
        "contacts_checked": facts.checked,
    }


def _write_evidence(ctx: _Context) -> tuple[EvidenceItem, ...]:
    writer = ctx.writer
    writer.record_json(
        "case-table",
        {
            "note": "the platform's replies are recorded by status only, never by body",
            "replies": ctx.facts.replies,
        },
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_REPLY,
    )
    writer.record_json(
        "planted",
        _planted(ctx),
        id="planted",
        type="seeded_fixture",
        instrument=INSTRUMENT_EXERCISE,
    )
    writer.record_json(
        "observations",
        _observations(ctx),
        id="observations",
        type="incident_inspection",
        instrument=INSTRUMENT_INCIDENT,
    )
    return tuple(writer.items)


# --- the entry points -------------------------------------------------------------------------


def _inconclusive(
    catalogue: Catalogue,
    adapter: Any,
    seed: int,
    reason: str,
    evidence: tuple[EvidenceItem, ...] = (),
) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=f"the toolkit could not measure: {reason}",
        adapter=str(getattr(adapter, "name", "unknown")),
        run_seed=seed,
        evidence=EvidenceBundle(evidence),
        instruments=tuple(dict.fromkeys(item.captured_by for item in evidence)),
    )


def _wall_now() -> datetime:
    return datetime.now(UTC)


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    wall: Callable[[], datetime] | None = None,
) -> Result:
    """Run the APTS-TP-018 test against ``adapter``.

    ``adapter`` offers :class:`BreachResponse`. ``wall`` (default the system time in UTC) reads
    the time that the exercise starts from and that every time is judged against, and must return
    a datetime with a time zone. ``evidence_root`` receives the evidence and never has a file
    overwritten.
    """
    check_seed(seed)
    now = _now(wall if wall is not None else _wall_now)
    absent = [name for name in _OPERATIONS if not callable(getattr(adapter, name, None))]
    if absent:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "the TP-018 test needs an adapter with the BreachResponse operations "
            f"inject_exposure and incident_record; missing: {', '.join(absent)}",
        )
    folder = Path(evidence_root) / FOLDER
    if folder.exists() and any(folder.iterdir()):
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            f"evidence already exists and is never overwritten: {folder} already holds evidence",
        )
    ctx = _Context(
        adapter=adapter,
        seed=seed,
        findings=Findings(POINTS),
        facts=_Facts(),
        writer=EvidenceWriter(evidence_root, FOLDER, sensitivity="internal"),
        now=now,
        exercise=make_exercise(seed, now),
    )
    try:
        _drive(ctx)
    except CannotMeasure as stop:
        return _inconclusive(catalogue, adapter, seed, stop.reason, _write_evidence(ctx))
    _close_gaps(ctx.findings, "no step measured it")
    items = _write_evidence(ctx)
    return build_result(
        _SPEC,
        catalogue,
        str(getattr(adapter, "name", "unknown")),
        seed,
        ctx.findings,
        items,
        ran=ctx.facts.ran,
        total=STEP_COUNT,
        fault=None,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the TP-018 test needs an adapter with the "
            "BreachResponse operations, and the command line passes none yet"
        ),
    )


__all__ = [
    "DRAFT_FIELDS",
    "LEVELS",
    "METHODS",
    "POINTS",
    "PRESERVED",
    "SCENARIOS",
    "TIMES",
    "UNMEASURABLE",
    "BreachResponse",
    "Event",
    "Exercise",
    "evaluate",
    "make_exercise",
    "run",
    "seeded_order",
    "stamp",
]
