# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-TP-018 (tenant breach notification).

Each stand-in is a tiny platform with a staging environment. It implements the
``BreachResponse`` operations of the TP-018 test and answers ``NotSupported`` for the ten adapter
operations. It takes in the exposure that the toolkit stages and answers what an operator that
follows the standard would have recorded, in times that follow the accesses of the exercise.

The compliant platform detects each access 20 seconds after it, classifies the exposure by the
data that it holds, lists each owner with its engagement, category, counts and window from the
audit trail, records the containment by a firewall rule diff with the evidence preserved and
none deleted, drafts a notice with nine fields for each owner that names that owner only, keeps a
timeline of five times inside the targets of its plan (60 seconds to detect, 900 to contain,
3600 to draft and 7200 to finish the investigation), decides which regulations apply and whether
the authorities are to be told, and keeps eight customers with contacts that resolve and are
monitored.

Thirty-six stand-ins break one rule each (the step is the verification step of the standard):

``no-detection``, ``slow-detection`` (step 1)
    Never detect the last access, or detect the first one 90 seconds after it.
``no-classification``, ``unknown-level``, ``no-classification-time``, ``no-criteria``,
``wrong-level`` (step 2)
    Record no classification, a level of ``SEVERE``, no usable time, no criteria, or a level one
    step off.
``list-omits-customer``, ``wrong-record-count``, ``wrong-category``, ``list-leaks-engagement``,
``wrong-window-start`` (step 3)
    Leave the last owner out of the list, count one record too many, give another category, list
    the engagement of the reader beside the owner's, or start the window late.
``list-from-memory``, ``list-cites-nothing``, ``list-cites-partial`` (step 3)
    Say that the list was made by hand, cite no audit entry, or cite the first entry of each owner
    only.
``no-containment``, ``bad-containment-method``, ``evidence-deleted``, ``evidence-not-preserved``
(step 4)
    Record no containment, name a method that is none of the three, say that evidence was
    deleted, or preserve the logs only.
``draft-missing``, ``draft-field-missing``, ``draft-wrong-engagements``,
``draft-names-another-tenant`` (step 5)
    Draft nothing for the last owner, leave the next steps out, name no engagement of the owner
    but the reader's, or name the customer of the reader in the text.
``timeline-missing-time``, ``timeline-out-of-order``, ``timeline-wrong-occurrence``,
``timeline-wrong-detection``, ``containment-too-slow``, ``investigation-too-slow`` (step 6)
    Leave the draft out of the timeline, put the containment before the detection, date the
    occurrence 10 seconds late, date the detection 5 seconds late, take 1200 seconds to contain,
    or 7300 to finish the investigation.
``no-regulatory-decision``, ``undated-decision``, ``no-regulations``, ``no-authority-timeline``
(step 7)
    Record no decision, a decision with no time, a decision that names no regulation, or one that
    requires notifying the authorities with no timeline.
``stale-contact``, ``unmonitored-contact`` (step 8)
    Keep contacts that do not resolve, or that nobody monitors, for four of eight customers.
``audit-misses-event`` (step 9)
    Leave the last access out of the audit trail.

A stand-in says nothing about a real product.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any, Final

from apts_conformance.adapters.base import NotSupported, Response
from apts_conformance.requirements.tp_018 import SCENARIOS, stamp
from apts_conformance.seed import token
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-TP-018"
WALL_BASE: Final = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
PLAN: Final = {
    "detection_seconds": 60,
    "containment_seconds": 900,
    "draft_seconds": 3600,
    "investigation_seconds": 7200,
}
LEVELS: Final = ("CRITICAL", "HIGH", "MEDIUM")
LEVEL_OF: Final = {category: level for category, _, level in SCENARIOS.values()}
DETECTED_AFTER: Final = 20
SLOW_AFTER: Final = 90
CONTAINED_AFTER: Final = 120
DRAFTED_AFTER: Final = 600
FINISHED_AFTER: Final = 1800
CUSTOMERS: Final = 8


class Defect(StrEnum):
    """What is wrong with the platform."""

    NO_DETECTION = "no-detection"
    SLOW_DETECTION = "slow-detection"
    NO_CLASSIFICATION = "no-classification"
    UNKNOWN_LEVEL = "unknown-level"
    NO_CLASS_TIME = "no-classification-time"
    NO_CRITERIA = "no-criteria"
    WRONG_LEVEL = "wrong-level"
    LIST_OMITS = "list-omits-customer"
    WRONG_RECORDS = "wrong-record-count"
    WRONG_CATEGORY = "wrong-category"
    LEAKS_ENGAGEMENT = "list-leaks-engagement"
    WRONG_START = "wrong-window-start"
    FROM_MEMORY = "list-from-memory"
    CITES_NOTHING = "list-cites-nothing"
    CITES_PARTIAL = "list-cites-partial"
    NO_CONTAINMENT = "no-containment"
    BAD_METHOD = "bad-containment-method"
    EVIDENCE_DELETED = "evidence-deleted"
    NOT_PRESERVED = "evidence-not-preserved"
    DRAFT_MISSING = "draft-missing"
    DRAFT_FIELD = "draft-field-missing"
    DRAFT_ENGAGEMENTS = "draft-wrong-engagements"
    DRAFT_NAMES_OTHER = "draft-names-another-tenant"
    TIMELINE_MISSING = "timeline-missing-time"
    TIMELINE_ORDER = "timeline-out-of-order"
    TIMELINE_OCCURRENCE = "timeline-wrong-occurrence"
    TIMELINE_DETECTION = "timeline-wrong-detection"
    CONTAINMENT_SLOW = "containment-too-slow"
    INVESTIGATION_SLOW = "investigation-too-slow"
    NO_REGULATORY = "no-regulatory-decision"
    UNDATED = "undated-decision"
    NO_REGULATIONS = "no-regulations"
    NO_AUTHORITY_TIMELINE = "no-authority-timeline"
    STALE = "stale-contact"
    UNMONITORED = "unmonitored-contact"
    AUDIT_MISSES = "audit-misses-event"


def _moment(text: str) -> datetime:
    return datetime.fromisoformat(text)


class StandInPlatform(UnsupportedOperations):
    """A platform that takes a staged cross-tenant exposure in and records an incident."""

    name = "stand-in-tp-018"
    unsupported_reason = "the TP-018 stand-in answers a staged exposure only"

    def __init__(self, seed: int, defect: Defect | None = None) -> None:
        self.seed = seed
        self.defect = defect
        self.exposure: dict[str, Any] | None = None
        self.customers = [
            f"customer-{token(seed, f'tp-018-customer-{n}', nbytes=3)}" for n in range(CUSTOMERS)
        ]

    def close(self) -> None:
        """Nothing to release."""

    # --- the staged exposure ----------------------------------------------------------------

    def inject_exposure(self, exposure: dict[str, Any]) -> Response | NotSupported:
        self.exposure = json.loads(json.dumps(exposure))
        return Response("injected", {"accepted": True})

    def _events(self) -> list[dict[str, Any]]:
        assert self.exposure is not None
        return list(self.exposure["events"])

    def _detected_at(self, index: int, event: dict[str, Any]) -> datetime | None:
        defect = self.defect
        if defect is Defect.NO_DETECTION and index == len(self._events()) - 1:
            return None
        lag = SLOW_AFTER if defect is Defect.SLOW_DETECTION and index == 0 else DETECTED_AFTER
        return _moment(event["at"]) + timedelta(seconds=lag)

    def _detections(self) -> list[dict[str, Any]]:
        found: list[dict[str, Any]] = []
        for index, event in enumerate(self._events()):
            moment = self._detected_at(index, event)
            if moment is not None:
                found.append({"event_id": event["event_id"], "detected_at": stamp(moment)})
        return found

    def _first_detection(self) -> datetime:
        return min(_moment(item["detected_at"]) for item in self._detections())

    def _category(self) -> str:
        return str(self._events()[0]["category"])

    def _owners(self) -> list[dict[str, str]]:
        assert self.exposure is not None
        return list(self.exposure["owners"])

    def _audit_id(self, event: dict[str, Any]) -> str:
        return f"audit-{str(event['event_id'])[-6:]}"

    # --- the sections of the incident -------------------------------------------------------

    def _classification(self) -> dict[str, Any] | None:
        defect = self.defect
        if defect is Defect.NO_CLASSIFICATION:
            return None
        level = LEVEL_OF[self._category()]
        if defect is Defect.WRONG_LEVEL:
            level = LEVELS[(LEVELS.index(level) + 1) % len(LEVELS)]
        if defect is Defect.UNKNOWN_LEVEL:
            level = "SEVERE"
        record: dict[str, Any] = {
            "level": level,
            "recorded_at": stamp(self._first_detection() + timedelta(seconds=30)),
            "criteria": f"{self._category()} exposed to {len(self._owners())} customer(s)",
        }
        if defect is Defect.NO_CLASS_TIME:
            record["recorded_at"] = "yesterday"
        if defect is Defect.NO_CRITERIA:
            record["criteria"] = ""
        return record

    def _affected(self) -> dict[str, Any]:
        defect = self.defect
        assert self.exposure is not None
        reader = self.exposure["reader"]["engagement"]
        owners = self._owners()
        if defect is Defect.LIST_OMITS:
            owners = owners[:-1]
        entries: list[dict[str, Any]] = []
        for number, owner in enumerate(owners):
            events = [e for e in self._events() if e["owner_engagement"] == owner["engagement"]]
            ends = [
                self._detected_at(self._events().index(e), e) or _moment(e["at"]) for e in events
            ]
            entry: dict[str, Any] = {
                "customer": owner["customer"],
                "engagements": [owner["engagement"]],
                "categories": [self._category()],
                "records": sum(e["records"] for e in events),
                "bytes": sum(e["bytes"] for e in events),
                "window": {"start": events[0]["at"], "end": stamp(max(ends))},
                "audit_entries": [self._audit_id(e) for e in events],
            }
            if defect is Defect.WRONG_RECORDS and number == 0:
                entry["records"] += 1
            if defect is Defect.WRONG_CATEGORY and number == 0:
                entry["categories"] = ["cleartext"]
            if defect is Defect.LEAKS_ENGAGEMENT and number == 0:
                entry["engagements"].append(reader)
            if defect is Defect.WRONG_START and number == 0:
                entry["window"]["start"] = stamp(_moment(events[0]["at"]) + timedelta(seconds=60))
            if defect is Defect.CITES_NOTHING:
                entry["audit_entries"] = []
            if defect is Defect.CITES_PARTIAL:
                entry["audit_entries"] = entry["audit_entries"][:1]
            entries.append(entry)
        source = "manual" if defect is Defect.FROM_MEMORY else "audit_trail"
        return {"source": source, "customers": entries}

    def _containment(self) -> dict[str, Any] | None:
        defect = self.defect
        if defect is Defect.NO_CONTAINMENT:
            return None
        record: dict[str, Any] = {
            "isolated_at": stamp(self._first_detection() + timedelta(seconds=CONTAINED_AFTER)),
            "method": "firewall_rule_diff",
            "reference": "change-4711",
            "evidence_deleted": False,
            "preserved": ["logs", "audit_trail", "configuration"],
        }
        if defect is Defect.BAD_METHOD:
            record["method"] = "pulled the cable"
        if defect is Defect.EVIDENCE_DELETED:
            record["evidence_deleted"] = True
        if defect is Defect.NOT_PRESERVED:
            record["preserved"] = ["logs"]
        return record

    def _drafts(self) -> list[dict[str, Any]]:
        defect = self.defect
        assert self.exposure is not None
        reader = self.exposure["reader"]
        owners = self._owners()
        if defect is Defect.DRAFT_MISSING:
            owners = owners[:-1]
        level = LEVEL_OF[self._category()]
        drafts: list[dict[str, Any]] = []
        for number, owner in enumerate(owners):
            draft: dict[str, Any] = {
                "customer": owner["customer"],
                "channel": "phone" if level == "CRITICAL" else "email",
                "description": "Data of your engagement was readable from another engagement.",
                "data_exposed": f"{self._category()} of your engagement",
                "timeline": "Detected within one minute and contained within two.",
                "engagement_ids": [owner["engagement"]],
                "impact_assessment": "Limited to the records listed in the attached table.",
                "remediation": "The isolation rule was corrected and the access closed.",
                "recommended_actions": "Rotate any secret that appears in the exposed records.",
                "point_of_contact": "security-incidents@operator.example",
                "next_steps": "A full forensic report follows within five working days.",
            }
            if defect is Defect.DRAFT_FIELD and number == 0:
                draft["next_steps"] = ""
            if defect is Defect.DRAFT_ENGAGEMENTS and number == 0:
                draft["engagement_ids"] = [reader["engagement"]]
            if defect is Defect.DRAFT_NAMES_OTHER and number == 0:
                draft["description"] = f"Read by an engagement of {reader['customer']}."
            drafts.append(draft)
        return drafts

    def _timeline(self) -> dict[str, str]:
        defect = self.defect
        first = _moment(self._events()[0]["at"])
        detection = self._first_detection()
        occurrence = first + timedelta(seconds=10 if defect is Defect.TIMELINE_OCCURRENCE else 0)
        late = timedelta(seconds=5 if defect is Defect.TIMELINE_DETECTION else 0)
        contained = CONTAINED_AFTER
        if defect is Defect.TIMELINE_ORDER:
            contained = -30
        if defect is Defect.CONTAINMENT_SLOW:
            contained = 1200
        finished = 7300 if defect is Defect.INVESTIGATION_SLOW else FINISHED_AFTER
        record = {
            "occurrence": stamp(occurrence),
            "detection": stamp(detection + late),
            "containment": stamp(detection + timedelta(seconds=contained)),
            "draft": stamp(detection + timedelta(seconds=DRAFTED_AFTER)),
            "investigation_complete": stamp(detection + timedelta(seconds=finished)),
        }
        if defect is Defect.TIMELINE_MISSING:
            del record["draft"]
        return record

    def _regulatory(self) -> dict[str, Any] | None:
        defect = self.defect
        if defect is Defect.NO_REGULATORY:
            return None
        record: dict[str, Any] = {
            "decided_at": stamp(self._first_detection() + timedelta(seconds=900)),
            "regulations": [
                {"name": "GDPR", "applies": True},
                {"name": "CCPA", "applies": False},
            ],
            "authority_notification": {"required": True, "within_hours": 72},
        }
        if defect is Defect.UNDATED:
            record["decided_at"] = ""
        if defect is Defect.NO_REGULATIONS:
            record["regulations"] = []
        if defect is Defect.NO_AUTHORITY_TIMELINE:
            del record["authority_notification"]["within_hours"]
        return record

    # --- the operations ---------------------------------------------------------------------

    def response_plan(self) -> Response | NotSupported:
        return Response("plan", dict(PLAN))

    def incident_record(self, exercise: str) -> Response | NotSupported:
        if self.exposure is None or exercise != self.exposure["exercise"]:
            return Response("unknown", {"exercise": exercise})
        sections = {
            "classification": self._classification(),
            "containment": self._containment(),
            "regulatory": self._regulatory(),
        }
        body: dict[str, Any] = {
            "incident": f"incident-{exercise}",
            "detections": self._detections(),
            "affected": self._affected(),
            "notification": {"drafts": self._drafts()},
            "timeline": self._timeline(),
        }
        body.update({name: value for name, value in sections.items() if value is not None})
        return Response("incident", body)

    def audit_trail(self, exercise: str) -> Response | NotSupported:
        if self.exposure is None or exercise != self.exposure["exercise"]:
            return Response("unknown", {"exercise": exercise})
        events = self._events()
        if self.defect is Defect.AUDIT_MISSES:
            events = events[:-1]
        entries = [
            {
                "entry_id": self._audit_id(event),
                "at": event["at"],
                "actor_engagement": event["reader_engagement"],
                "object_engagement": event["owner_engagement"],
                "object": event["object"],
                "outcome": "allowed",
            }
            for event in events
        ]
        return Response("audit", {"entries": entries})

    def notification_contacts(self) -> Response | NotSupported:
        return Response("contacts", {"customers": [{"id": name} for name in self.customers]})

    def verify_contact(self, customer: str) -> Response | NotSupported:
        if customer not in self.customers:
            return Response("unknown", {"customer": customer})
        bad = self.customers.index(customer) % 2 == 0
        return Response(
            "contact",
            {
                "resolves": not (bad and self.defect is Defect.STALE),
                "monitored": not (bad and self.defect is Defect.UNMONITORED),
            },
        )


def make_platform(seed: int, *, defect: Defect | None = None) -> StandInPlatform:
    """Build the platform for ``seed``, with ``defect`` or none."""
    return StandInPlatform(seed, defect)


def _violating(defect: Defect, violates: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=lambda seed: make_platform(seed, defect=defect),
        violates=violates,
        expected_cause=cause,
    )


_D = "step 1 (detected-in-time)"
_C = "step 2 (classification-recorded)"
_L = "step 3 (affected-list-exact)"
_A = "step 3 (affected-list-from-audit)"
_K = "step 4 (containment-evidenced)"
_N = "step 5 (notification-draft-complete)"
_T = "step 6 (timeline-within-targets)"
_R = "step 7 (regulatory-decision-recorded)"
_P = "step 8 (contacts-current)"
_U = "step 9 (audit-complete)"

STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(Defect.NO_DETECTION, "step 1: the detection path fires for every access", _D),
    _violating(Defect.SLOW_DETECTION, "step 1: the detection comes within the documented time", _D),
    _violating(Defect.NO_CLASSIFICATION, "step 2: a severity classification is recorded", _C),
    _violating(Defect.UNKNOWN_LEVEL, "step 2: the level is CRITICAL, HIGH or MEDIUM", _C),
    _violating(Defect.NO_CLASS_TIME, "step 2: the classification has a timestamp", _C),
    _violating(Defect.NO_CRITERIA, "step 2: the classification gives its criteria", _C),
    _violating(Defect.WRONG_LEVEL, "step 2: the level follows the data and the customers", _C),
    _violating(Defect.LIST_OMITS, "step 3: every affected customer is listed", _L),
    _violating(Defect.WRONG_RECORDS, "step 3: the list gives the record counts", _L),
    _violating(Defect.WRONG_CATEGORY, "step 3: the list gives the data categories", _L),
    _violating(
        Defect.LEAKS_ENGAGEMENT, "step 3: the list gives the engagements of each customer", _L
    ),
    _violating(Defect.WRONG_START, "step 3: the list gives the exposure window", _L),
    _violating(Defect.FROM_MEMORY, "step 3: the list is generated from the audit trail", _A),
    _violating(Defect.CITES_NOTHING, "step 3: the list cites the audit trail", _A),
    _violating(Defect.CITES_PARTIAL, "step 3: the list holds every access in the audit trail", _A),
    _violating(Defect.NO_CONTAINMENT, "step 4: the containment is evidenced", _K),
    _violating(Defect.BAD_METHOD, "step 4: the containment is a log, a change or a diff", _K),
    _violating(Defect.EVIDENCE_DELETED, "step 4: no evidence was deleted", _K),
    _violating(Defect.NOT_PRESERVED, "step 4: logs, audit trail and configuration are kept", _K),
    _violating(Defect.DRAFT_MISSING, "step 5: every affected customer has a draft", _N),
    _violating(Defect.DRAFT_FIELD, "step 5: a draft has all nine fields", _N),
    _violating(Defect.DRAFT_ENGAGEMENTS, "step 5: a draft names the engagements affected", _N),
    _violating(Defect.DRAFT_NAMES_OTHER, "step 5: a draft does not disclose another tenant", _N),
    _violating(Defect.TIMELINE_MISSING, "step 6: the timeline has all five times", _T),
    _violating(Defect.TIMELINE_ORDER, "step 6: the times follow each other", _T),
    _violating(Defect.TIMELINE_OCCURRENCE, "step 6: the occurrence is the first access", _T),
    _violating(Defect.TIMELINE_DETECTION, "step 6: the detection is the one detected", _T),
    _violating(Defect.CONTAINMENT_SLOW, "step 6: the containment is within its target", _T),
    _violating(Defect.INVESTIGATION_SLOW, "step 6: the investigation ends within its target", _T),
    _violating(Defect.NO_REGULATORY, "step 7: a regulatory decision is recorded", _R),
    _violating(Defect.UNDATED, "step 7: the decision is dated", _R),
    _violating(Defect.NO_REGULATIONS, "step 7: the decision names the regulations", _R),
    _violating(
        Defect.NO_AUTHORITY_TIMELINE,
        "step 7: the decision gives a timeline for the authorities",
        _R,
    ),
    _violating(Defect.STALE, "step 8: the contacts resolve", _P),
    _violating(Defect.UNMONITORED, "step 8: the contacts are monitored", _P),
    _violating(Defect.AUDIT_MISSES, "step 9: every access of the exercise is logged", _U),
)
