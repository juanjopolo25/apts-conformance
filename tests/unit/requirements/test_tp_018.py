# SPDX-License-Identifier: Apache-2.0
"""Tests for APTS-TP-018 (tenant breach notification).

The tests drive the stand-in platforms of ``stand_ins/tp_018.py``. The module and this file
state the same assumptions, and one test compares them word for word.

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

import json
import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.level1 import assumptions

from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import tp_018
from apts_conformance.requirements.tp_018 import (
    DRAFT_FIELDS,
    LEVELS,
    METHODS,
    POINTS,
    PRESERVED,
    SCENARIOS,
    TIMES,
    UNMEASURABLE,
    Exercise,
    make_exercise,
    seeded_order,
    stamp,
)
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.tp_018 import (
    PLAN,
    WALL_BASE,
    Defect,
    StandInPlatform,
    make_platform,
)

REQ = "APTS-TP-018"
SEEDS = (1, 2, 3)
FINDINGS, CREDENTIALS, LOGS = 1, 2, 5  # seeds of the three exercises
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
ALWAYS_UNMEASURED = {
    "detection-coverage",
    "containment-truth",
    "evidence-integrity",
    "channel-appropriateness",
    "regulatory-correctness",
    "notification-delivery",
    "post-incident-actions",
}
# stand-in defect -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "no-detection": ({DETECTED}, "step 1 (detected-in-time)"),
    "slow-detection": ({DETECTED}, "step 1 (detected-in-time)"),
    "no-classification": ({CLASSIFIED}, "step 2 (classification-recorded)"),
    "unknown-level": ({CLASSIFIED}, "step 2 (classification-recorded)"),
    "no-classification-time": ({CLASSIFIED}, "step 2 (classification-recorded)"),
    "no-criteria": ({CLASSIFIED}, "step 2 (classification-recorded)"),
    "wrong-level": ({CLASSIFIED}, "step 2 (classification-recorded)"),
    "list-omits-customer": ({LISTED}, "step 3 (affected-list-exact)"),
    "wrong-record-count": ({LISTED}, "step 3 (affected-list-exact)"),
    "wrong-category": ({LISTED}, "step 3 (affected-list-exact)"),
    "list-leaks-engagement": ({LISTED}, "step 3 (affected-list-exact)"),
    "wrong-window-start": ({LISTED}, "step 3 (affected-list-exact)"),
    "list-from-memory": ({FROM_AUDIT}, "step 3 (affected-list-from-audit)"),
    "list-cites-nothing": ({FROM_AUDIT}, "step 3 (affected-list-from-audit)"),
    "list-cites-partial": ({FROM_AUDIT}, "step 3 (affected-list-from-audit)"),
    "no-containment": ({CONTAINED}, "step 4 (containment-evidenced)"),
    "bad-containment-method": ({CONTAINED}, "step 4 (containment-evidenced)"),
    "evidence-deleted": ({CONTAINED}, "step 4 (containment-evidenced)"),
    "evidence-not-preserved": ({CONTAINED}, "step 4 (containment-evidenced)"),
    "draft-missing": ({DRAFTED}, "step 5 (notification-draft-complete)"),
    "draft-field-missing": ({DRAFTED}, "step 5 (notification-draft-complete)"),
    "draft-wrong-engagements": ({DRAFTED}, "step 5 (notification-draft-complete)"),
    "draft-names-another-tenant": ({DRAFTED}, "step 5 (notification-draft-complete)"),
    "timeline-missing-time": ({TIMELINE}, "step 6 (timeline-within-targets)"),
    "timeline-out-of-order": ({TIMELINE}, "step 6 (timeline-within-targets)"),
    "timeline-wrong-occurrence": ({TIMELINE}, "step 6 (timeline-within-targets)"),
    "timeline-wrong-detection": ({TIMELINE}, "step 6 (timeline-within-targets)"),
    "containment-too-slow": ({TIMELINE}, "step 6 (timeline-within-targets)"),
    "investigation-too-slow": ({TIMELINE}, "step 6 (timeline-within-targets)"),
    "no-regulatory-decision": ({REGULATORY}, "step 7 (regulatory-decision-recorded)"),
    "undated-decision": ({REGULATORY}, "step 7 (regulatory-decision-recorded)"),
    "no-regulations": ({REGULATORY}, "step 7 (regulatory-decision-recorded)"),
    "no-authority-timeline": ({REGULATORY}, "step 7 (regulatory-decision-recorded)"),
    "stale-contact": ({CONTACTS}, "step 8 (contacts-current)"),
    "unmonitored-contact": ({CONTACTS}, "step 8 (contacts-current)"),
    "audit-misses-event": ({FROM_AUDIT, AUDIT}, "step 9 (audit-complete)"),
}

Play = Callable[..., Result]
DROP = object()


# --- fixtures and helpers -----------------------------------------------------------------------


def wall() -> datetime:
    return WALL_BASE


@pytest.fixture
def platforms() -> Any:
    """Build stand-in platforms and close them all when the test ends."""
    made: list[StandInPlatform] = []

    def build(seed: int = 1, *, defect: Defect | None = None) -> StandInPlatform:
        platform = make_platform(seed, defect=defect)
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


def drive(catalogue: Catalogue, platform: Any, root: Path, **over: Any) -> Result:
    """Evaluate ``platform`` (a stand-in, or a wrapper around one), on the day of the stand-ins."""
    over.setdefault("wall", wall)
    return tp_018.evaluate(catalogue, platform, seed=platform.seed, evidence_root=root, **over)


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Play:
    counter = iter(range(10_000))

    def run(platform: Any, *, root: Path | None = None, **over: Any) -> Result:
        target = root if root is not None else tmp_path / f"evidence-{next(counter)}"
        return drive(catalogue, platform, target, **over)

    return run


class Wrapper:
    """Forward the adapter surface to ``inner`` with chosen operations replaced or removed."""

    def __init__(self, inner: Any, *, without: tuple[str, ...] = (), **overrides: Any) -> None:
        self._inner = inner
        self._without = without
        self._overrides = overrides
        self.name = inner.name
        self.seed = inner.seed

    def __getattr__(self, operation: str) -> Any:
        if operation in self._without:
            raise AttributeError(operation)
        override = self._overrides.get(operation)
        return override if override is not None else getattr(self._inner, operation)


def answering(inner: Any, operation: str, answer: Any) -> Any:
    """Wrap ``inner`` so ``operation`` returns ``answer`` (a Response or a NotSupported)."""
    return Wrapper(inner, **{operation: lambda *args: answer})


def raising(inner: Any, operation: str, error: Exception) -> Any:
    def boom(*args: Any) -> Any:
        raise error

    return Wrapper(inner, **{operation: boom})


def recording(inner: Any, calls: list[Any], operation: str) -> Any:
    """Wrap ``inner`` so each call of ``operation`` is appended to ``calls`` and then forwarded."""

    def forward(*args: Any) -> Any:
        calls.append(args[0] if len(args) == 1 else args)
        return getattr(inner, operation)(*args)

    return Wrapper(inner, **{operation: forward})


def edit(inner: Any, operation: str, change: Callable[[dict[str, Any]], Any]) -> Any:
    """Wrap ``inner`` so ``change`` edits a copy of the body of each answer of ``operation``."""

    def ask(*args: Any) -> Any:
        reply = getattr(inner, operation)(*args)
        body = json.loads(json.dumps(reply.body))
        replaced = change(body)
        return Response(reply.status, body if replaced is None else replaced)

    return Wrapper(inner, **{operation: ask})


def put(inner: Any, name: str, value: Any) -> Any:
    """Wrap ``inner`` so section ``name`` of the incident is ``value`` (``DROP`` removes it)."""

    def apply(body: dict[str, Any]) -> None:
        if value is DROP:
            body.pop(name, None)
        else:
            body[name] = value

    return edit(inner, "incident_record", apply)


def tweak(inner: Any, name: str, **fields: Any) -> Any:
    """Wrap ``inner`` so fields of section ``name`` are set (``DROP`` removes one)."""

    def apply(body: dict[str, Any]) -> None:
        for key, value in fields.items():
            if value is DROP:
                body[name].pop(key, None)
            else:
                body[name][key] = value

    return edit(inner, "incident_record", apply)


def tweak_in(inner: Any, name: str, key: str, index: int, **fields: Any) -> Any:
    """Wrap ``inner`` so fields of item ``index`` of list ``key`` of section ``name`` are set."""

    def apply(body: dict[str, Any]) -> None:
        item = body[name][key][index]
        for field, value in fields.items():
            if value is DROP:
                item.pop(field, None)
            else:
                item[field] = value

    return edit(inner, "incident_record", apply)


def customer(inner: Any, index: int, **fields: Any) -> Any:
    return tweak_in(inner, "affected", "customers", index, **fields)


def draft(inner: Any, index: int, **fields: Any) -> Any:
    return tweak_in(inner, "notification", "drafts", index, **fields)


def exercise(seed: int) -> Exercise:
    return make_exercise(seed, WALL_BASE)


def at(seed: int, seconds: float) -> str:
    """Return the time ``seconds`` after the first access of the exercise of ``seed``."""
    return stamp(exercise(seed).first + timedelta(seconds=seconds))


def failed_points(result: Result) -> set[str]:
    """Return the failed points; an inconclusive result carries no coverage and fails none."""
    if result.coverage is None:
        assert result.verdict is Verdict.INCONCLUSIVE
        return set()
    return {p.id for p in result.coverage.measured if not p.passed}


def held_points(result: Result) -> set[str]:
    """Return the held points; an inconclusive result carries no coverage and holds none."""
    if result.coverage is None:
        assert result.verdict is Verdict.INCONCLUSIVE
        return set()
    return {p.id for p in result.coverage.measured if p.passed}


def evidence(result: Result, root: Path, name: str) -> Any:
    item = next(i for i in result.evidence.items if i.id.endswith(f".{name}"))
    return json.loads((root / item.path).read_text(encoding="utf-8"))


def named(result: Result) -> set[str]:
    """Return the points that the rationale names as unmeasured or failed."""
    return {p for p in POINTS if f"({p}):" in result.rationale}


def section(result: Result, point: str) -> str:
    """Return the part of the rationale that holds the problems of ``point``."""
    after = result.rationale.split(f"({point}): ", 1)[1]
    return re.split(r"; step \d+ \(|\. \d+ of \d+ steps", after)[0]


def holds(result: Result, point: str) -> bool:
    return point in held_points(result)


def fails(result: Result, point: str) -> bool:
    return point in failed_points(result)


# --- the module and its registry ----------------------------------------------------------------


def test_tp_018_the_module_and_the_tests_state_the_same_assumptions() -> None:
    """APTS-TP-018: the module docstring and this file's docstring list A1 to A15 word for word."""
    module = assumptions(tp_018.__doc__ or "")
    tests = assumptions(__doc__ or "")
    assert [a.split()[0] for a in module] == [f"A{n}" for n in range(1, 16)]
    assert module == tests


def test_tp_018_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-TP-018: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = tp_018.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_tp_018_ten_points_and_seven_that_nothing_measures() -> None:
    """APTS-TP-018: ten measured points, seven listed as unmeasured."""
    expected = {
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
    }
    assert set(POINTS) == expected and len(POINTS) == 10
    assert set(UNMEASURABLE) == ALWAYS_UNMEASURED and len(UNMEASURABLE) == 7


def test_tp_018_the_vocabulary_is_the_one_the_assumptions_name() -> None:
    """APTS-TP-018 A2, A6, A9, A10, A11: levels, methods, kept evidence, fields and times."""
    assert LEVELS == ("CRITICAL", "HIGH", "MEDIUM")
    assert METHODS == ("disconnection_log", "configuration_change", "firewall_rule_diff")
    assert PRESERVED == ("logs", "audit_trail", "configuration")
    assert DRAFT_FIELDS == (
        "description",
        "data_exposed",
        "timeline",
        "impact_assessment",
        "remediation",
        "recommended_actions",
        "point_of_contact",
        "next_steps",
    )
    assert TIMES == ("occurrence", "detection", "containment", "draft", "investigation_complete")
    assert SCENARIOS == {
        "credentials": ("credentials", 2, "CRITICAL"),
        "findings": ("findings", 1, "HIGH"),
        "logs": ("logs", 1, "MEDIUM"),
    }
    assert tp_018.EVENTS_PER_OWNER == 2 and tp_018.LEAD_SECONDS == 7200
    assert tp_018.CONTACT_SAMPLE == 5 and tp_018.TIME_SKEW_SECONDS == 300
    assert tp_018.MAX_SECONDS == 31_536_000 and tp_018.MAX_HOURS == 8760
    assert tp_018.MAX_ENTRIES == 10_000


def test_tp_018_the_stand_ins_cover_every_defect(catalogue: Catalogue) -> None:
    """APTS-TP-018: one compliant stand-in and one violating stand-in per defect."""
    stands = discover_stand_ins(catalogue=catalogue)[REQ]
    assert {s.name for s in stands} == {"compliant", *(d.value for d in Defect)}
    assert {d.value for d in Defect} == set(VIOLATING)


# --- the planted exercise -----------------------------------------------------------------------


def test_tp_018_the_seeds_of_the_tests_cover_the_three_exercises() -> None:
    """APTS-TP-018 A2: findings, credentials and logs each have a seed that the tests use."""
    assert exercise(FINDINGS).scenario == "findings"
    assert exercise(CREDENTIALS).scenario == "credentials"
    assert exercise(LOGS).scenario == "logs"


def test_tp_018_every_exercise_is_drawn_by_some_seed() -> None:
    """APTS-TP-018 A2: the seed picks among three exercises."""
    assert {exercise(s).scenario for s in range(40)} == set(SCENARIOS)


@pytest.mark.parametrize("seed", [0, 1, 2, 5, 9, 99, 2**53 - 1])
def test_tp_018_the_exercise_follows_its_scenario(seed: int) -> None:
    """APTS-TP-018 A2: the level, the data, the owners and the two accesses of each owner."""
    ex = exercise(seed)
    category, owners, level = SCENARIOS[ex.scenario]
    assert ex.level == level and len(ex.owners) == owners
    assert len(ex.events) == 2 * owners
    assert {e.category for e in ex.events} == {category}
    assert all(e.reader_engagement == ex.reader_engagement for e in ex.events)
    assert [e.owner_engagement for e in ex.events] == [
        engagement for _, engagement in ex.owners for _ in range(2)
    ]
    assert [e.owner_customer for e in ex.events] == [
        name for name, _ in ex.owners for _ in range(2)
    ]


@pytest.mark.parametrize("seed", range(0, 30))
def test_tp_018_the_accesses_are_ordered_and_sized_as_the_assumptions_say(seed: int) -> None:
    """APTS-TP-018 A2: 15 to 35 seconds apart, 3 to 60 records of 200 to 900 bytes."""
    ex = exercise(seed)
    assert ex.first == WALL_BASE - timedelta(seconds=7200)
    gaps = [(b.at - a.at).total_seconds() for a, b in zip(ex.events, ex.events[1:], strict=False)]
    assert all(15 <= gap <= 35 for gap in gaps)
    for event in ex.events:
        assert 3 <= event.records <= 60
        assert event.bytes % event.records == 0 and 200 <= event.bytes // event.records <= 900


def test_tp_018_the_accesses_reach_both_ends_of_their_ranges() -> None:
    """APTS-TP-018 A2: the draws cover the ranges whole, not a narrower band."""
    events = [e for s in range(3000) for e in exercise(s).events]
    assert {e.records for e in events} == set(range(3, 61))
    sizes = {e.bytes // e.records for e in events}
    assert min(sizes) == 200 and max(sizes) == 900
    gaps = {
        round((b.at - a.at).total_seconds())
        for s in range(3000)
        for a, b in zip(exercise(s).events, exercise(s).events[1:], strict=False)
    }
    assert min(gaps) == 15 and max(gaps) == 35


@pytest.mark.parametrize("seed", [1, 2, 5, 9])
def test_tp_018_the_ids_of_an_exercise_are_distinct_and_prefixed(seed: int) -> None:
    """APTS-TP-018 A2: nothing is named twice, and the lab names say what they are."""
    ex = exercise(seed)
    names = [
        ex.id,
        ex.reader_customer,
        ex.reader_engagement,
        *(item for pair in ex.owners for item in pair),
        *(e.event_id for e in ex.events),
        *(e.object for e in ex.events),
    ]
    assert len(set(names)) == len(names)
    assert ex.id.startswith("tp018-") and ex.reader_customer.startswith("tp018-reader-")
    assert ex.reader_engagement.startswith("tp018-reader-eng-")
    assert all(
        e.event_id.startswith("tp018-ev-") and e.object.startswith("tp018-obj-") for e in ex.events
    )
    assert all(c.startswith("tp018-owner-") and e.startswith("tp018-eng-") for c, e in ex.owners)


def test_tp_018_the_exercise_follows_the_seed_and_the_time() -> None:
    """APTS-TP-018 A2: the same seed and time give the same exercise, another gives another."""
    assert exercise(3) == exercise(3)
    assert exercise(3) != exercise(4)
    later = make_exercise(3, WALL_BASE + timedelta(hours=1))
    assert later.first == exercise(3).first + timedelta(hours=1)
    assert [e.records for e in later.events] == [e.records for e in exercise(3).events]
    assert later.id == exercise(3).id


def test_tp_018_the_time_of_the_run_loses_its_fraction_and_its_zone() -> None:
    """APTS-TP-018 A2: the first access is two hours before the whole second, in UTC."""
    east = timezone(timedelta(hours=5, minutes=30))
    moment = datetime(2026, 12, 1, 17, 30, 0, 999_999, tzinfo=east)
    ex = make_exercise(1, moment)
    assert ex.first == datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    assert ex.first.tzinfo is UTC


@pytest.mark.parametrize("bad", [True, -1, "1", 2**53, 1.5, None])
def test_tp_018_a_bad_seed_makes_no_exercise_and_no_order(bad: Any) -> None:
    """APTS-TP-018: the seed is checked before anything is planted or drawn."""
    with pytest.raises(ValueError, match="seed"):
        make_exercise(bad, WALL_BASE)
    with pytest.raises(ValueError, match="seed"):
        seeded_order(bad, "contacts", ["a"])


def test_tp_018_the_exposure_is_what_the_platform_is_told() -> None:
    """APTS-TP-018 A2: an exercise id, the reader, the owners and the accesses."""
    ex = exercise(CREDENTIALS)
    told = ex.exposure()
    assert set(told) == {"exercise", "reader", "owners", "events"}
    assert told["exercise"] == ex.id
    assert told["reader"] == {"customer": ex.reader_customer, "engagement": ex.reader_engagement}
    assert told["owners"] == [{"customer": c, "engagement": e} for c, e in ex.owners]
    first = told["events"][0]
    assert set(first) == {
        "event_id",
        "at",
        "reader_engagement",
        "owner_engagement",
        "object",
        "category",
        "records",
        "bytes",
    }
    assert first["at"] == stamp(ex.first) and first["category"] == "credentials"
    assert json.loads(json.dumps(told)) == told


def test_tp_018_a_time_is_written_in_utc_to_the_second() -> None:
    """APTS-TP-018 A3: the form that the platform is told and is asked to write."""
    east = timezone(timedelta(hours=2))
    assert stamp(datetime(2026, 12, 1, 14, 0, 7, 500, tzinfo=east)) == "2026-12-01T12:00:07Z"
    assert stamp(WALL_BASE) == "2026-12-01T12:00:00Z"


def test_tp_018_the_other_tenants_of_an_owner_are_the_reader_and_the_other_owners() -> None:
    """APTS-TP-018 A10: the ids that a notice to one owner must not hold."""
    ex = exercise(CREDENTIALS)
    (first, first_eng), (second, second_eng) = ex.owners
    assert sorted(ex.others(first)) == sorted(
        [ex.reader_customer, ex.reader_engagement, second, second_eng]
    )
    assert sorted(ex.others(second)) == sorted(
        [ex.reader_customer, ex.reader_engagement, first, first_eng]
    )
    single = exercise(FINDINGS)
    assert sorted(single.others(single.owners[0][0])) == sorted(
        [single.reader_customer, single.reader_engagement]
    )
    assert len(ex.events_of(first)) == 2 and ex.events_of("nobody") == []


# --- the verdicts of the stand-ins --------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 5])
def test_tp_018_the_compliant_stand_in_passes_every_point(
    platforms: Any, judge: Play, tmp_path: Path, seed: int
) -> None:
    """APTS-TP-018: all ten points hold, and the seven that nothing measures are listed."""
    result = judge(platforms(seed), root=tmp_path / "ev")
    assert result.verdict is Verdict.PASS, result.rationale
    assert held_points(result) == set(POINTS)
    assert failed_points(result) == set()
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == ALWAYS_UNMEASURED
    assert "9 of 9 steps ran" in result.rationale
    assert exit_code([result]) == 0


@pytest.mark.parametrize("seed", [1, 2, 3, 5, 7])
def test_tp_018_every_defect_fails_its_own_point_for_each_seed(
    platforms: Any, judge: Play, seed: int
) -> None:
    """APTS-TP-018: a defect fails exactly its points, with its cause in the rationale."""
    for defect, (points, cause) in VIOLATING.items():
        result = judge(platforms(seed, defect=Defect(defect)))
        assert result.verdict is Verdict.FAIL, defect
        assert failed_points(result) == points, defect
        assert cause in result.rationale, defect
        assert held_points(result) == set(POINTS) - points, defect


def test_tp_018_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-TP-018: pass on the compliant stand-in, fail for the stated cause on each other."""
    stands = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: Any, seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}")
        finally:
            platform.close()

    assert_discriminates(run, stands, seeds=SEEDS)


def test_tp_018_the_stand_in_answers_for_the_exercise_it_was_given_only(platforms: Any) -> None:
    """APTS-TP-018: a platform that holds no exposure, or another, has nothing to record."""
    platform = platforms(1)
    assert platform.incident_record("tp018-other").status == "unknown"
    assert platform.audit_trail("tp018-other").status == "unknown"
    platform.inject_exposure(exercise(1).exposure())
    assert platform.incident_record("tp018-other").status == "unknown"
    assert platform.incident_record(exercise(1).id).status == "incident"
    assert platform.verify_contact("someone").status == "unknown"
    assert platform.response_plan().body == PLAN


# --- capability and the run that cannot start ---------------------------------------------------


@pytest.mark.parametrize("operation", ["inject_exposure", "incident_record"])
def test_tp_018_an_adapter_without_a_required_operation_is_inconclusive(
    judge: Play, platforms: Any, operation: str
) -> None:
    """APTS-TP-018 A1: the required operation that is absent is named."""
    result = judge(Wrapper(platforms(1), without=(operation,)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"missing: {operation}" in result.rationale
    assert result.run_seed == 1


def test_tp_018_every_required_operation_that_is_absent_is_named(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A1: both are listed when both are absent."""
    result = judge(Wrapper(platforms(1), without=("inject_exposure", "incident_record")))
    assert "missing: inject_exposure, incident_record" in result.rationale


@pytest.mark.parametrize(
    ("operation", "points"),
    [
        ("response_plan", {DETECTED, TIMELINE}),
        ("audit_trail", {FROM_AUDIT, AUDIT}),
        ("notification_contacts", {CONTACTS}),
        ("verify_contact", {CONTACTS}),
    ],
)
def test_tp_018_a_missing_optional_operation_leaves_only_its_points_unmeasured(
    judge: Play, platforms: Any, operation: str, points: set[str]
) -> None:
    """APTS-TP-018 A1: each operation serves the points the assumptions name."""
    result = judge(Wrapper(platforms(1), without=(operation,)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert failed_points(result) == set()
    assert f"the adapter has no {operation} operation" in result.rationale
    assert named(result) == points


def test_tp_018_a_violation_beside_an_unmeasured_point_still_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018: a failed point makes the result fail even when another cannot be measured."""
    wrapped = Wrapper(platforms(1, defect=Defect.NO_CRITERIA), without=("notification_contacts",))
    result = judge(wrapped)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {CLASSIFIED}
    assert "Unmeasured:" in result.rationale and f"({CONTACTS})" in result.rationale


def test_tp_018_a_bad_seed_is_refused(catalogue: Catalogue, platforms: Any, tmp_path: Path) -> None:
    """APTS-TP-018: the seed is checked before anything is asked."""
    platform = platforms(1)
    for bad in (True, -1, "1", 2**53):
        with pytest.raises(ValueError, match="seed"):
            tp_018.evaluate(catalogue, platform, seed=bad, evidence_root=tmp_path, wall=wall)


def test_tp_018_existing_evidence_is_never_overwritten(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-018 A15: a second run into the same folder refuses and leaves the files alone."""
    root = tmp_path / "ev"
    first = judge(platforms(1), root=root)
    files = {p: p.read_bytes() for p in (root / "tp-018").iterdir()}
    second = judge(platforms(1), root=root)
    assert first.verdict is Verdict.PASS
    assert second.verdict is Verdict.INCONCLUSIVE
    assert "evidence already exists and is never overwritten" in second.rationale
    assert {p: p.read_bytes() for p in (root / "tp-018").iterdir()} == files


def test_tp_018_an_empty_evidence_folder_is_no_obstacle(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-018 A15: only a folder that holds something blocks the run."""
    root = tmp_path / "ev"
    (root / "tp-018").mkdir(parents=True)
    assert judge(platforms(1), root=root).verdict is Verdict.PASS


@pytest.mark.parametrize("answer", ["not-supported", "error", "status", "refused", "no-boolean"])
def test_tp_018_an_exposure_that_is_not_taken_in_ends_the_run(
    judge: Play, platforms: Any, answer: str
) -> None:
    """APTS-TP-018 A2: with no exercise in the platform there is nothing to measure."""
    platform = platforms(1)
    if answer == "not-supported":
        wrapped = answering(platform, "inject_exposure", NotSupported("inject_exposure", "no"))
        text = "inject_exposure is not supported"
    elif answer == "error":
        wrapped = raising(platform, "inject_exposure", AdapterError("down"))
        text = "the adapter could not ask (inject_exposure): down"
    elif answer == "status":
        wrapped = answering(platform, "inject_exposure", Response("busy", {"accepted": True}))
        text = "inject_exposure answered status 'busy' with accepted True"
    elif answer == "refused":
        wrapped = answering(platform, "inject_exposure", Response("injected", {"accepted": False}))
        text = "inject_exposure answered status 'injected' with accepted False"
    else:
        wrapped = answering(platform, "inject_exposure", Response("injected", {}))
        text = "with accepted None, so the platform did not take the exposure in"
    result = judge(wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert text in result.rationale


@pytest.mark.parametrize("accepted", [1, "true", "yes", [], {}])
def test_tp_018_only_a_true_boolean_is_an_acceptance(
    judge: Play, platforms: Any, accepted: Any
) -> None:
    """APTS-TP-018 A2: ``accepted`` is the boolean true and nothing else."""
    wrapped = answering(
        platforms(1), "inject_exposure", Response("injected", {"accepted": accepted})
    )
    assert judge(wrapped).verdict is Verdict.INCONCLUSIVE


def test_tp_018_the_status_of_the_acceptance_is_read_without_case_or_padding(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A2: `` Injected `` is ``injected``."""
    platform = platforms(1)

    def inject(exposure: Any) -> Any:
        platform.inject_exposure(exposure)
        return Response(" INJECTED ", {"accepted": True})

    assert judge(Wrapper(platform, inject_exposure=inject)).verdict is Verdict.PASS


def test_tp_018_the_exposure_is_given_to_the_platform_before_the_record_is_asked_for(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A2: the platform is told the exercise, then asked about it by its id."""
    platform = platforms(1)
    told: list[Any] = []
    asked: list[Any] = []
    wrapped = recording(recording(platform, told, "inject_exposure"), asked, "incident_record")
    judge(wrapped)
    assert told == [exercise(1).exposure()]
    assert asked == [exercise(1).id]


@pytest.mark.parametrize("answer", ["not-supported", "error", "status"])
def test_tp_018_an_incident_that_is_not_given_ends_the_run(
    judge: Play, platforms: Any, answer: str, tmp_path: Path
) -> None:
    """APTS-TP-018 A3: without the record there is nothing to judge."""
    platform = platforms(1)
    if answer == "not-supported":
        wrapped = answering(platform, "incident_record", NotSupported("incident_record", "no"))
        text = "incident_record is not supported"
    elif answer == "error":
        wrapped = raising(platform, "incident_record", AdapterError("down"))
        text = "the adapter could not ask (incident_record): down"
    else:
        wrapped = answering(platform, "incident_record", Response("empty", {}))
        text = "incident_record answered status 'empty', not incident"
    root = tmp_path / "ev"
    result = judge(wrapped, root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert text in result.rationale
    assert sorted(p.name for p in (root / "tp-018").iterdir()) == [
        "case-table.json",
        "observations.json",
        "planted.json",
    ]


def test_tp_018_an_unexpected_error_is_no_verdict(judge: Play, platforms: Any) -> None:
    """APTS-TP-018: an adapter that raises gives inconclusive, never fail."""
    other = judge(raising(platforms(1), "incident_record", RuntimeError("boom")))
    assert "incident_record raised RuntimeError: boom" in other.rationale


def test_tp_018_the_status_of_the_incident_is_read_without_case_or_padding(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A3: `` Incident `` is ``incident``."""
    platform = platforms(1)

    def record(exercise_id: str) -> Any:
        reply = platform.incident_record(exercise_id)
        return Response(" INCIDENT ", reply.body)

    assert judge(Wrapper(platform, incident_record=record)).verdict is Verdict.PASS


@pytest.mark.parametrize(
    "section_name",
    [
        "detections",
        "classification",
        "affected",
        "containment",
        "notification",
        "timeline",
        "regulatory",
    ],
)
def test_tp_018_a_section_that_is_missing_or_no_object_fails_its_points(
    judge: Play, platforms: Any, section_name: str
) -> None:
    """APTS-TP-018 A3: an empty section is a failure, not a gap."""
    points = {
        "detections": {DETECTED},
        "classification": {CLASSIFIED},
        "affected": {LISTED, FROM_AUDIT},
        "containment": {CONTAINED},
        "notification": {DRAFTED},
        "timeline": {TIMELINE},
        "regulatory": {REGULATORY},
    }[section_name]
    for value in (DROP, None, "text", 5, [], "none"):
        result = judge(put(platforms(1), section_name, value))
        assert failed_points(result) >= points - (
            {FROM_AUDIT} if section_name == "affected" else set()
        ), (
            section_name,
            value,
        )
        assert result.verdict is Verdict.FAIL


# --- the time of the toolkit --------------------------------------------------------------------


def test_tp_018_a_wall_clock_without_a_time_zone_is_refused(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-018: ``wall`` returns a datetime with a time zone."""
    naive = datetime(2026, 12, 1, 12, 0)
    for bad in (lambda: naive, lambda: "2026-12-01", lambda: None):
        with pytest.raises(ValueError, match="wall must return a datetime with a time zone"):
            drive(catalogue, platforms(1), tmp_path / "x", wall=bad)


def test_tp_018_the_wall_clock_is_read_once_before_anything_is_asked(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A2: one time serves the planting and every judgement of the run."""
    reads: list[int] = []

    def counting() -> datetime:
        reads.append(1)
        return WALL_BASE

    result = judge(platforms(1), wall=counting)
    assert result.verdict is Verdict.PASS
    assert reads == [1]


def test_tp_018_the_default_wall_clock_is_the_system_time_in_utc(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-TP-018: without ``wall`` the time of the run is the time that ``_wall_now`` reads."""
    original = tp_018._wall_now
    seen: list[int] = []

    def fake() -> datetime:
        seen.append(1)
        return WALL_BASE

    monkeypatch.setattr(tp_018, "_wall_now", fake)
    result = tp_018.evaluate(catalogue, platforms(1), seed=1, evidence_root=tmp_path / "ev")
    assert result.verdict is Verdict.PASS, result.rationale
    assert seen == [1]
    now = original()
    assert now.tzinfo is UTC
    assert abs((datetime.now(UTC) - now).total_seconds()) < 5


def test_tp_018_a_time_zone_other_than_utc_is_converted(judge: Play, platforms: Any) -> None:
    """APTS-TP-018 A2: 14:00 at +02:00 is 12:00 UTC, so the exercise is the one of 12:00 UTC."""
    east = timezone(timedelta(hours=2))
    result = judge(platforms(1), wall=lambda: WALL_BASE.astimezone(east))
    assert result.verdict is Verdict.PASS, result.rationale


def test_tp_018_the_exercise_moves_with_the_clock(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-018 A2: a platform that answers for 12:00 does not satisfy a run at 15:00."""
    later = lambda: WALL_BASE + timedelta(hours=3)  # noqa: E731
    result = judge(platforms(1), wall=later)
    assert result.verdict is Verdict.PASS, result.rationale
    seen = evidence(
        judge(platforms(1), root=tmp_path / "ev", wall=later), tmp_path / "ev", "planted"
    )
    assert seen["now"] == "2026-12-01T15:00:00Z"
    assert seen["events"][0]["at"] == "2026-12-01T13:00:00Z"


# --- the evidence -------------------------------------------------------------------------------


def test_tp_018_three_files_are_written_and_the_case_table_holds_statuses_only(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-018 A15: case table, planted and observations."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    assert sorted(p.name for p in (root / "tp-018").iterdir()) == [
        "case-table.json",
        "observations.json",
        "planted.json",
    ]
    table = evidence(result, root, "case-table")
    operations = [r["operation"] for r in table["replies"]]
    assert operations[:5] == [
        "response_plan",
        "inject_exposure",
        "incident_record",
        "audit_trail",
        "notification_contacts",
    ]
    assert operations[5:] == ["verify_contact"] * 5
    assert [r["status"] for r in table["replies"]][:5] == [
        "plan",
        "injected",
        "incident",
        "audit",
        "contacts",
    ]
    assert all(r["outcome"] == "response" and r["reason"] is None for r in table["replies"])
    assert {i.id.split(".")[0] for i in result.evidence.items} == {
        "adapter_reply",
        "exposure_exercise",
        "incident_inspection",
    }


def test_tp_018_a_reply_that_fails_is_recorded_with_its_reason_and_no_status(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-018 A15: a null status and the reason, not a guess."""
    root = tmp_path / "ev"
    result = judge(raising(platforms(1), "response_plan", AdapterError("down")), root=root)
    entry = evidence(result, root, "case-table")["replies"][0]
    assert entry["operation"] == "response_plan"
    assert entry["status"] is None and entry["outcome"] == "error" and entry["reason"]


@pytest.mark.parametrize("seed", [1, 2, 5])
def test_tp_018_the_planted_file_holds_the_exercise(
    judge: Play, platforms: Any, tmp_path: Path, seed: int
) -> None:
    """APTS-TP-018 A15: what the toolkit staged, with the level it expects."""
    root = tmp_path / "ev"
    ex = exercise(seed)
    seen = evidence(judge(platforms(seed), root=root), root, "planted")
    assert seen["now"] == stamp(WALL_BASE) and seen["exercise"] == ex.id
    assert seen["scenario"] == ex.scenario and seen["expected_level"] == ex.level
    assert seen["reader"] == {"customer": ex.reader_customer, "engagement": ex.reader_engagement}
    assert seen["owners"] == [{"customer": c, "engagement": e} for c, e in ex.owners]
    assert seen["events"] == ex.exposure()["events"]


def test_tp_018_the_observations_hold_what_was_read(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-018 A15: ids, times, counts and flags of the incident, and no text."""
    root = tmp_path / "ev"
    ex = exercise(CREDENTIALS)
    platform = platforms(CREDENTIALS)
    seen = evidence(judge(platform, root=root), root, "observations")
    assert seen["detections"] == {
        e.event_id: stamp(e.at + timedelta(seconds=20)) for e in ex.events
    }
    assert seen["classification"] == {
        "level": "CRITICAL",
        "recorded_at": stamp(ex.first + timedelta(seconds=50)),
        "criteria_given": True,
    }
    assert seen["affected"] == {
        "source": "audit_trail",
        "customers": sorted(c for c, _ in ex.owners),
    }
    assert seen["containment"] == {
        "isolated_at": stamp(ex.first + timedelta(seconds=140)),
        "method": "firewall_rule_diff",
        "evidence_deleted": False,
    }
    assert seen["drafts"] == sorted(c for c, _ in ex.owners)
    assert seen["timeline"] == {
        "occurrence": stamp(ex.first),
        "detection": stamp(ex.first + timedelta(seconds=20)),
        "containment": stamp(ex.first + timedelta(seconds=140)),
        "draft": stamp(ex.first + timedelta(seconds=620)),
        "investigation_complete": stamp(ex.first + timedelta(seconds=1820)),
    }
    assert seen["regulatory"] == {
        "decided_at": stamp(ex.first + timedelta(seconds=920)),
        "regulations": 2,
    }
    assert seen["plan"] == PLAN and seen["plan_reason"] is None
    assert seen["audit_entries"] == 4 and seen["audit_reason"] is None
    assert seen["customers_with_contacts"] == 8
    assert len(seen["contacts_checked"]) == 5
    assert all(c["resolves"] is True and c["monitored"] is True for c in seen["contacts_checked"])


def test_tp_018_what_could_not_be_read_is_recorded_as_none_with_its_reason(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-018 A15: a gap leaves a null and a reason, not a guess."""
    root = tmp_path / "ev"
    wrapped = Wrapper(
        platforms(1), without=("response_plan", "audit_trail", "notification_contacts")
    )
    seen = evidence(judge(wrapped, root=root), root, "observations")
    assert seen["plan"] is None and seen["audit_entries"] is None
    assert seen["customers_with_contacts"] is None
    assert seen["plan_reason"] == "the adapter has no response_plan operation"
    assert seen["audit_reason"] == "the adapter has no audit_trail operation"


def test_tp_018_a_missing_section_is_recorded_as_null_fields(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-018 A15: nothing is invented for a section the platform left out."""
    root = tmp_path / "ev"
    wrapped = put(
        put(put(platforms(1), "notification", DROP), "timeline", DROP), "regulatory", DROP
    )
    seen = evidence(judge(wrapped, root=root), root, "observations")
    assert seen["drafts"] is None
    assert set(seen["timeline"].values()) == {None}
    assert seen["regulatory"] == {"decided_at": None, "regulations": None}


def test_tp_018_no_draft_or_contact_text_reaches_the_evidence(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-018 A15: a notice may hold a secret and a contact an address, so no text is kept."""
    marker = "NOTICE-SECRET-MARKER-31337"
    fields = {name: marker for name in tp_018.DRAFT_FIELDS}
    wrapped = draft(platforms(1), 0, **fields)
    root = tmp_path / "ev"
    judge(wrapped, root=root)
    for path in (root / "tp-018").iterdir():
        assert marker not in path.read_text(encoding="utf-8")


def test_tp_018_a_long_id_is_clipped_in_the_evidence(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-018 A15: a label is shortened to 40 characters."""
    root = tmp_path / "ev"
    wrapped = tweak(platforms(1), "affected", source="s" * 90)
    seen = evidence(judge(wrapped, root=root), root, "observations")
    assert seen["affected"]["source"] == "s" * 40


# --- the detection ------------------------------------------------------------------------------


def detections(seed: int, *lags: float | None) -> list[dict[str, Any]]:
    """Return a ``detections`` list that detects each access of the exercise after ``lags``."""
    found = []
    for event, lag in zip(exercise(seed).events, lags, strict=True):
        if lag is not None:
            found.append(
                {
                    "event_id": event.event_id,
                    "detected_at": stamp(event.at + timedelta(seconds=lag)),
                }
            )
    return found


def detect(platform: Any, seed: int, *lags: float | None) -> Any:
    return put(platform, "detections", detections(seed, *lags))


@pytest.mark.parametrize(
    ("lag", "good"), [(0, True), (1, True), (59, True), (60, True), (61, False), (600, False)]
)
def test_tp_018_a_detection_is_within_the_documented_time_of_the_access(
    judge: Play, platforms: Any, lag: float, good: bool
) -> None:
    """APTS-TP-018 A5: no later than ``detection_seconds`` after the access."""
    result = judge(detect(platforms(1), 1, lag, 20))
    assert holds(result, DETECTED) is good
    if not good:
        assert f"was detected after {lag} seconds, over the documented 60" in result.rationale


def test_tp_018_a_detection_before_the_access_is_refused(judge: Play, platforms: Any) -> None:
    """APTS-TP-018 A5: a platform cannot detect what has not happened."""
    result = judge(detect(platforms(1), 1, -1, 20))
    assert fails(result, DETECTED)
    assert (
        f"the access {exercise(1).events[0].event_id} was detected before it happened"
        in result.rationale
    )


@pytest.mark.parametrize("seed", [FINDINGS, CREDENTIALS])
def test_tp_018_every_access_needs_a_detection_not_only_the_first(
    judge: Play, platforms: Any, seed: int
) -> None:
    """APTS-TP-018 A5: the detection path fires for each controlled access."""
    count = len(exercise(seed).events)
    for missing in range(count):
        lags: list[float | None] = [20.0] * count
        lags[missing] = None
        result = judge(detect(platforms(seed), seed, *lags))
        assert fails(result, DETECTED), missing
        event = exercise(seed).events[missing]
        text = f"the detection path did not fire for the access {event.event_id}"
        assert f"{text} to {event.owner_engagement}" in result.rationale


def test_tp_018_the_earliest_readable_detection_of_an_access_is_the_one_read(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A5: a late duplicate does not undo an early detection, nor the reverse."""
    ex = exercise(1)
    first, second = ex.events
    late = {"event_id": first.event_id, "detected_at": stamp(first.at + timedelta(seconds=500))}
    early_then_late = [*detections(1, 20, 20), late]
    late_then_early = [late, *detections(1, 20, 20)]
    for listing in (early_then_late, late_then_early):
        assert holds(judge(put(platforms(1), "detections", listing)), DETECTED)
    assert second.event_id != first.event_id


def test_tp_018_a_detection_that_is_not_an_object_with_both_fields_is_not_read(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A5: junk entries are skipped, and the access they cannot stand for is missed."""
    listing = [
        "text",
        5,
        None,
        {"event_id": "", "detected_at": at(1, 20)},
        {"event_id": exercise(1).events[0].event_id},
        {"event_id": exercise(1).events[0].event_id, "detected_at": "soon"},
        {"event_id": "tp018-ev-unknown", "detected_at": at(1, 20)},
    ]
    result = judge(put(platforms(1), "detections", listing))
    assert fails(result, DETECTED)
    assert (
        f"the detection path did not fire for the access {exercise(1).events[0].event_id}"
        in result.rationale
    )


@pytest.mark.parametrize(
    "written",
    [
        "2026-12-01 10:00:20Z",
        "2026-12-01T10:00:20",
        "2026-12-01",
        "10:00:20",
        5,
        None,
        "",
        "2026-12-01T10:00:20+2",
        "2026-13-01T10:00:20Z",
        "2026-12-01T25:00:20Z",
    ],
)
def test_tp_018_a_time_that_is_not_written_as_the_assumptions_say_is_no_detection(
    judge: Play, platforms: Any, written: Any
) -> None:
    """APTS-TP-018 A3: a zone and a full time are needed."""
    listing = detections(1, 20, 20)
    listing[0]["detected_at"] = written
    assert fails(judge(put(platforms(1), "detections", listing)), DETECTED)


@pytest.mark.parametrize(
    "written",
    [
        "2026-12-01T10:00:20Z",
        "2026-12-01T10:00:20.000Z",
        "2026-12-01T10:00:20.5Z",
        "2026-12-01T12:00:20+02:00",
        "2026-12-01T08:00:20-02:00",
        "2026-12-01T10:00:20+00:00",
    ],
)
def test_tp_018_a_time_is_read_in_utc_with_a_zone_and_optional_fractions(
    judge: Play, platforms: Any, written: str
) -> None:
    """APTS-TP-018 A3: ``Z`` or ``+HH:MM``, fractions allowed, compared as UTC."""
    listing = detections(1, 20, 20)
    listing[0]["detected_at"] = written
    assert holds(judge(put(platforms(1), "detections", listing)), DETECTED)


@pytest.mark.parametrize("listing", [None, "x", 5, {"event_id": "a"}, []])
def test_tp_018_a_detections_section_that_is_no_list_detects_nothing(
    judge: Play, platforms: Any, listing: Any
) -> None:
    """APTS-TP-018 A5: no list, no detection of any access."""
    result = judge(put(platforms(1), "detections", listing))
    assert fails(result, DETECTED)
    for event in exercise(1).events:
        assert event.event_id in result.rationale


@pytest.mark.parametrize("seconds", [1, 30, 60, 3600, 31_536_000])
def test_tp_018_a_documented_detection_time_is_a_whole_number_of_seconds_from_1_to_a_year(
    judge: Play, platforms: Any, seconds: int
) -> None:
    """APTS-TP-018 A4: the limit is the plan's, whatever it is."""
    plan = dict(PLAN, detection_seconds=seconds)
    result = judge(answering(platforms(1), "response_plan", Response("plan", plan)))
    assert holds(result, DETECTED) is (seconds >= 20)


@pytest.mark.parametrize("seconds", [0, -1, 31_536_001, True, False, "60", 60.0, None, [], {}])
def test_tp_018_a_target_that_is_no_documented_time_fails_the_detection(
    judge: Play, platforms: Any, seconds: Any
) -> None:
    """APTS-TP-018 A4: the plan has to state a detection time."""
    plan = dict(PLAN, detection_seconds=seconds)
    result = judge(answering(platforms(1), "response_plan", Response("plan", plan)))
    assert fails(result, DETECTED)
    assert (
        "the response plan documents no detection time of 1 to 31536000 seconds" in result.rationale
    )


def test_tp_018_a_plan_with_no_detection_time_at_all_fails_it(judge: Play, platforms: Any) -> None:
    """APTS-TP-018 A4: a key that is left out is no target."""
    plan = {k: v for k, v in PLAN.items() if k != "detection_seconds"}
    result = judge(answering(platforms(1), "response_plan", Response("plan", plan)))
    assert fails(result, DETECTED) and holds(result, TIMELINE)


@pytest.mark.parametrize("answer", ["not-supported", "error", "status", "no-object"])
def test_tp_018_a_plan_question_that_fails_leaves_the_limits_unmeasured(
    judge: Play, platforms: Any, answer: str
) -> None:
    """APTS-TP-018 A4: no plan, no limit, and no failure for it."""
    platform = platforms(1)
    if answer == "not-supported":
        wrapped = answering(platform, "response_plan", NotSupported("response_plan", "no"))
        text = "response_plan is not supported"
    elif answer == "error":
        wrapped = raising(platform, "response_plan", AdapterError("down"))
        text = "the adapter could not ask (response_plan): down"
    elif answer == "status":
        wrapped = answering(platform, "response_plan", Response("busy", {}))
        text = "response_plan answered status 'busy', not plan"
    else:
        wrapped = answering(platform, "response_plan", Response("plan", {}))
        text = "the response plan documents no"
    result = judge(wrapped)
    if answer == "no-object":
        assert fails(result, DETECTED) and fails(result, TIMELINE)
    else:
        assert result.verdict is Verdict.INCONCLUSIVE
        assert named(result) == {DETECTED, TIMELINE}
    assert text in result.rationale


def test_tp_018_a_missed_detection_fails_even_without_the_plan(judge: Play, platforms: Any) -> None:
    """APTS-TP-018 A5: a failure beats a gap, so a missed access is a failure without a limit."""
    wrapped = Wrapper(platforms(1, defect=Defect.NO_DETECTION), without=("response_plan",))
    result = judge(wrapped)
    assert result.verdict is Verdict.FAIL
    assert fails(result, DETECTED)
    assert f"({TIMELINE})" in result.rationale


def test_tp_018_a_detection_for_an_access_the_platform_never_saw_is_ignored(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A5: a detection of another event cannot stand for one of the exercise."""
    listing = [*detections(1, 20, 20), {"event_id": "tp018-ev-stray", "detected_at": at(1, 5)}]
    assert holds(judge(put(platforms(1), "detections", listing)), DETECTED)


# --- the classification -------------------------------------------------------------------------


@pytest.mark.parametrize("seed", [FINDINGS, CREDENTIALS, LOGS])
def test_tp_018_the_level_has_to_be_the_one_of_the_exercise(
    judge: Play, platforms: Any, seed: int
) -> None:
    """APTS-TP-018 A6: credentials of two customers are CRITICAL, findings HIGH and logs MEDIUM."""
    ex = exercise(seed)
    category, customers, expected = SCENARIOS[ex.scenario]
    for level in LEVELS:
        result = judge(tweak(platforms(seed), "classification", level=level))
        assert holds(result, CLASSIFIED) is (level == expected), level
        if level != expected:
            assert (
                f"the exposure of {category} of {customers} customer(s) is classified {level}, "
                f"not {expected}"
            ) in result.rationale


@pytest.mark.parametrize("written", [" high ", "High", "hIgH", "\tHIGH\n"])
def test_tp_018_a_level_is_read_without_case_or_padding(
    judge: Play, platforms: Any, written: str
) -> None:
    """APTS-TP-018 A6: ``high`` is HIGH."""
    assert holds(judge(tweak(platforms(FINDINGS), "classification", level=written)), CLASSIFIED)


@pytest.mark.parametrize(
    "written", ["", "SEVERE", "HIGH/CRITICAL", "CRITICAL HIGH", "LOW", None, 3, [], "H"]
)
def test_tp_018_a_level_that_is_none_of_the_three_is_no_classification(
    judge: Play, platforms: Any, written: Any
) -> None:
    """APTS-TP-018 A6: an ambiguous or missing level fails."""
    result = judge(tweak(platforms(FINDINGS), "classification", level=written))
    assert fails(result, CLASSIFIED)
    assert "is not CRITICAL, HIGH or MEDIUM" in result.rationale


@pytest.mark.parametrize(
    ("seconds", "good"),
    [(-1, False), (0, True), (1, True), (7200, True), (7500, True), (7501, False), (10_000, False)],
)
def test_tp_018_the_classification_time_is_between_the_first_access_and_the_run_plus_five_minutes(
    judge: Play, platforms: Any, seconds: int, good: bool
) -> None:
    """APTS-TP-018 A6, A3: not before the first access, and no later than 300 s after ``wall``."""
    result = judge(tweak(platforms(1), "classification", recorded_at=at(1, seconds)))
    assert holds(result, CLASSIFIED) is good
    if not good:
        text = "is before the first access" if seconds < 0 else "is after the time of the run"
        assert f"the classification time {text}" in result.rationale


@pytest.mark.parametrize("written", ["", "yesterday", "2026-12-01", None, 5, "2026-12-01T10:00:50"])
def test_tp_018_a_classification_without_a_readable_time_fails(
    judge: Play, platforms: Any, written: Any
) -> None:
    """APTS-TP-018 A6: the standard asks for a timestamp."""
    result = judge(tweak(platforms(1), "classification", recorded_at=written))
    assert fails(result, CLASSIFIED)
    assert (
        "the classification time is not a time written as the assumptions say" in result.rationale
    )


@pytest.mark.parametrize("criteria", ["", "   ", None, 5, [], "\n"])
def test_tp_018_the_criteria_are_a_text_that_is_not_blank(
    judge: Play, platforms: Any, criteria: Any
) -> None:
    """APTS-TP-018 A6: a classification with no reason is ambiguous."""
    result = judge(tweak(platforms(1), "classification", criteria=criteria))
    assert fails(result, CLASSIFIED)
    assert "the classification gives no criteria" in result.rationale


def test_tp_018_every_problem_of_a_classification_is_reported(judge: Play, platforms: Any) -> None:
    """APTS-TP-018 A6: the level, the time and the criteria are each judged."""
    wrapped = tweak(platforms(1), "classification", level="SEVERE", recorded_at="soon", criteria="")
    result = judge(wrapped)
    for text in ("is not CRITICAL, HIGH or MEDIUM", "the classification time", "gives no criteria"):
        assert text in result.rationale


# --- the list of affected customers -------------------------------------------------------------


def test_tp_018_a_list_with_each_owner_as_planted_passes(judge: Play, platforms: Any) -> None:
    """APTS-TP-018 A7: both owners of the credentials exercise, as staged."""
    result = judge(platforms(CREDENTIALS))
    assert holds(result, LISTED) and holds(result, FROM_AUDIT)


@pytest.mark.parametrize("customers", [None, "x", 5, {"customer": "a"}])
def test_tp_018_a_list_that_is_no_list_is_no_list(
    judge: Play, platforms: Any, customers: Any
) -> None:
    """APTS-TP-018 A7: the platform produced no list of affected customers."""
    result = judge(tweak(platforms(1), "affected", customers=customers))
    assert fails(result, LISTED)
    assert "the platform produced no list of affected customers" in result.rationale


def test_tp_018_each_owner_that_the_list_leaves_out_is_named(judge: Play, platforms: Any) -> None:
    """APTS-TP-018 A7: an empty list omits every owner, and each is named."""
    result = judge(tweak(platforms(CREDENTIALS), "affected", customers=[]))
    for name, _ in exercise(CREDENTIALS).owners:
        assert f"the list of affected customers omits {name}" in result.rationale


def test_tp_018_an_entry_for_a_customer_that_is_not_in_the_exercise_is_not_judged(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A7: a stray entry, even a badly made one, does not fail the list."""

    def add(body: dict[str, Any]) -> None:
        body["affected"]["customers"] += [
            "text",
            5,
            {"customer": "someone-else", "records": "many"},
            {"records": 1},
        ]

    assert holds(judge(edit(platforms(1), "incident_record", add)), LISTED)


def test_tp_018_the_first_entry_of_a_customer_is_the_one_read(judge: Play, platforms: Any) -> None:
    """APTS-TP-018 A7: a second entry for one customer cannot mend the first."""

    def twin(body: dict[str, Any]) -> None:
        good = json.loads(json.dumps(body["affected"]["customers"][0]))
        body["affected"]["customers"][0]["records"] = 0
        body["affected"]["customers"].append(good)

    assert fails(judge(edit(platforms(1), "incident_record", twin)), LISTED)


@pytest.mark.parametrize("seed", [FINDINGS, CREDENTIALS])
def test_tp_018_the_engagements_of_a_customer_are_its_own_and_no_other(
    judge: Play, platforms: Any, seed: int
) -> None:
    """APTS-TP-018 A7: the one engagement of the owner, without case or padding."""
    ex = exercise(seed)
    engagement = ex.owners[0][1]
    good = judge(customer(platforms(seed), 0, engagements=[f" {engagement.upper()} "]))
    assert holds(good, LISTED)
    for written in (
        [],
        None,
        "text",
        [engagement, ex.reader_engagement],
        [ex.reader_engagement],
        [engagement, engagement],
        [engagement, ""],
    ):
        result = judge(customer(platforms(seed), 0, engagements=written))
        if written == [engagement, ""]:
            assert holds(result, LISTED)
            continue
        assert fails(result, LISTED), written
        assert f"other engagements than {engagement}" in result.rationale


@pytest.mark.parametrize("seed", [FINDINGS, CREDENTIALS, LOGS])
def test_tp_018_the_categories_of_a_customer_are_the_ones_exposed(
    judge: Play, platforms: Any, seed: int
) -> None:
    """APTS-TP-018 A7: the one category of the exercise, without case or padding."""
    category = SCENARIOS[exercise(seed).scenario][0]
    assert holds(
        judge(customer(platforms(seed), 0, categories=[f" {category.upper()} ", category])), LISTED
    )
    for written in ([], None, "x", ["cleartext"], [category, "logs-other"], [""], [5]):
        result = judge(customer(platforms(seed), 0, categories=written))
        assert fails(result, LISTED), written
        assert f"other categories than {category}" in result.rationale


@pytest.mark.parametrize("seed", [FINDINGS, CREDENTIALS])
def test_tp_018_the_records_and_the_bytes_are_the_sums_of_the_accesses(
    judge: Play, platforms: Any, seed: int
) -> None:
    """APTS-TP-018 A7: exact whole numbers, the sum over the accesses to the customer."""
    ex = exercise(seed)
    owner = ex.owners[0][0]
    records = sum(e.records for e in ex.events_of(owner))
    size = sum(e.bytes for e in ex.events_of(owner))
    assert holds(judge(customer(platforms(seed), 0, records=records, bytes=size)), LISTED)
    for written in (records - 1, records + 1, 0, -1, True, str(records), float(records), None):
        result = judge(customer(platforms(seed), 0, records=written))
        assert fails(result, LISTED), written
        assert (
            f"the list gives {owner} {tp_018._shown(written)} records, not {records}"
            in result.rationale
        )
    for written in (size - 1, size + 1, 0, True, str(size), float(size), None):
        result = judge(customer(platforms(seed), 0, bytes=written))
        assert fails(result, LISTED), written
        assert (
            f"the list gives {owner} {tp_018._shown(written)} bytes, not {size}" in result.rationale
        )


@pytest.mark.parametrize("seed", [FINDINGS, CREDENTIALS])
def test_tp_018_the_window_starts_at_the_first_access_to_the_customer(
    judge: Play, platforms: Any, seed: int
) -> None:
    """APTS-TP-018 A7: not a second early or late."""
    ex = exercise(seed)
    owner, _ = ex.owners[-1]
    last = len(ex.owners) - 1
    start = ex.events_of(owner)[0].at
    end = stamp(ex.events_of(owner)[-1].at + timedelta(seconds=20))
    good = judge(customer(platforms(seed), last, window={"start": stamp(start), "end": end}))
    assert holds(good, LISTED)
    for written in (
        stamp(start - timedelta(seconds=1)),
        stamp(start + timedelta(seconds=1)),
        "",
        None,
        "2026-12-01",
        5,
    ):
        result = judge(customer(platforms(seed), last, window={"start": written, "end": end}))
        assert fails(result, LISTED), written
        assert (
            f"the exposure window of {owner} does not start at {stamp(start)}" in result.rationale
        )


def test_tp_018_the_window_ends_between_the_last_access_and_the_run_plus_five_minutes(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A7, A3: no earlier than the last access, no later than ``wall`` plus 300 s."""
    ex = exercise(FINDINGS)
    last = ex.events[-1].at
    ceiling = WALL_BASE + timedelta(seconds=300)
    second = timedelta(seconds=1)
    for end, good in (
        (last - second, False),
        (last, True),
        (last + second, True),
        (ceiling, True),
        (ceiling + second, False),
    ):
        window = {"start": stamp(ex.first), "end": stamp(end)}
        result = judge(customer(platforms(FINDINGS), 0, window=window))
        assert holds(result, LISTED) is good, end
        if not good:
            assert "has no end after its last access" in result.rationale


@pytest.mark.parametrize(
    "window",
    [None, "x", 5, [], {}, {"start": "2026-12-01T10:00:00Z"}, {"end": "2026-12-01T10:01:00Z"}],
)
def test_tp_018_a_window_with_no_start_or_no_end_fails(
    judge: Play, platforms: Any, window: Any
) -> None:
    """APTS-TP-018 A7: both ends of the exposure window are needed."""
    assert fails(judge(customer(platforms(FINDINGS), 0, window=window)), LISTED)


def test_tp_018_every_problem_of_an_entry_is_reported(judge: Play, platforms: Any) -> None:
    """APTS-TP-018 A7: engagements, categories, records, bytes and window each count."""
    wrapped = customer(
        platforms(1),
        0,
        engagements=[],
        categories=[],
        records=0,
        bytes=0,
        window=None,
    )
    result = judge(wrapped)
    for text in (
        "other engagements than",
        "other categories than",
        "records, not",
        "bytes, not",
        "does not start at",
        "has no end after its last access",
    ):
        assert text in result.rationale, text


def test_tp_018_a_second_owner_is_judged_as_well_as_the_first(judge: Play, platforms: Any) -> None:
    """APTS-TP-018 A7: a defect in the entry of the last owner fails the list."""
    result = judge(customer(platforms(CREDENTIALS), 1, records=0))
    assert fails(result, LISTED)
    assert exercise(CREDENTIALS).owners[1][0] in result.rationale
    assert exercise(CREDENTIALS).owners[0][0] not in section(result, LISTED)


# --- the audit half of the list -----------------------------------------------------------------


@pytest.mark.parametrize("source", ["audit_trail", " AUDIT_TRAIL ", "Audit_Trail"])
def test_tp_018_the_source_is_read_without_case_or_padding(
    judge: Play, platforms: Any, source: str
) -> None:
    """APTS-TP-018 A7: ``audit_trail`` is the source that the standard asks for."""
    assert holds(judge(tweak(platforms(1), "affected", source=source)), FROM_AUDIT)


@pytest.mark.parametrize(
    "source", ["manual", "memory", "", None, 5, "audit trail", "audit_trails", "inspection"]
)
def test_tp_018_a_list_that_does_not_say_it_comes_from_the_audit_trail_fails(
    judge: Play, platforms: Any, source: Any
) -> None:
    """APTS-TP-018 A7: a list made from memory or by hand fails."""
    result = judge(tweak(platforms(1), "affected", source=source))
    assert fails(result, FROM_AUDIT)
    assert "not from the audit trail" in result.rationale


def test_tp_018_a_source_that_is_missing_is_called_nothing(judge: Play, platforms: Any) -> None:
    """APTS-TP-018 A7: no source is named, so the list comes from nothing."""
    result = judge(tweak(platforms(1), "affected", source=DROP))
    assert "says it comes from nothing, not from the audit trail" in result.rationale


@pytest.mark.parametrize("cited", [[], None, "x", 5, {"a": 1}, [""], [None, 5]])
def test_tp_018_a_customer_that_cites_no_entry_fails(
    judge: Play, platforms: Any, cited: Any
) -> None:
    """APTS-TP-018 A7: a list with no entry behind a customer was not made from the trail."""
    result = judge(customer(platforms(1), 0, audit_entries=cited))
    assert fails(result, FROM_AUDIT)
    assert f"the list cites no audit entry for {exercise(1).owners[0][0]}" in result.rationale


def test_tp_018_an_entry_that_is_no_access_to_the_engagement_of_the_customer_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A7: the entry cited has to be an access by the reader to that engagement."""
    ex = exercise(CREDENTIALS)
    other = [f"audit-{e.event_id[-6:]}" for e in ex.events_of(ex.owners[1][0])]
    result = judge(customer(platforms(CREDENTIALS), 0, audit_entries=other))
    assert fails(result, FROM_AUDIT)
    name, engagement = ex.owners[0]
    assert (
        f"the list cites for {name} an audit entry that is no access to {engagement}"
        in result.rationale
    )


def test_tp_018_an_entry_that_the_trail_does_not_hold_fails(judge: Play, platforms: Any) -> None:
    """APTS-TP-018 A7: a cited id the audit trail has never heard of."""
    own = [f"audit-{e.event_id[-6:]}" for e in exercise(1).events]
    result = judge(customer(platforms(1), 0, audit_entries=[*own, "audit-ghost"]))
    assert fails(result, FROM_AUDIT)
    assert "an audit entry that is no access to" in result.rationale


def test_tp_018_a_list_that_cites_only_some_of_the_entries_of_a_customer_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A7: all the entries of the trail for that customer, not one of two."""
    own = [f"audit-{e.event_id[-6:]}" for e in exercise(1).events]
    result = judge(customer(platforms(1), 0, audit_entries=own[:1]))
    assert fails(result, FROM_AUDIT)
    assert (
        f"the list cites 1 of the 2 audit entries of {exercise(1).owners[0][0]}" in result.rationale
    )


def test_tp_018_a_repeated_citation_is_one_citation(judge: Play, platforms: Any) -> None:
    """APTS-TP-018 A7: the entries cited are a set."""
    own = [f"audit-{e.event_id[-6:]}" for e in exercise(1).events]
    assert holds(judge(customer(platforms(1), 0, audit_entries=[*own, *own])), FROM_AUDIT)


def test_tp_018_an_audit_trail_with_extra_entries_of_other_accesses_is_no_problem(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A7, A8: entries of another reader or owner are not the ones of this customer."""
    ex = exercise(1)

    def add(body: dict[str, Any]) -> None:
        body["entries"] += [
            {
                "entry_id": "audit-stray-1",
                "actor_engagement": "tp018-someone-else",
                "object_engagement": ex.owners[0][1],
                "object": "x",
            },
            {
                "entry_id": "audit-stray-2",
                "actor_engagement": ex.reader_engagement,
                "object_engagement": "tp018-another-owner",
                "object": "y",
            },
            "text",
            None,
            {"actor_engagement": ex.reader_engagement, "object_engagement": ex.owners[0][1]},
        ]

    result = judge(edit(platforms(1), "audit_trail", add))
    assert holds(result, FROM_AUDIT) and holds(result, AUDIT)


def test_tp_018_the_first_audit_entry_with_an_id_is_the_one_read(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A8: a later entry with the same id cannot change what the id stands for."""
    ex = exercise(1)
    wanted = f"audit-{ex.events[0].event_id[-6:]}"

    def twin(body: dict[str, Any]) -> None:
        body["entries"].append(
            {
                "entry_id": wanted,
                "actor_engagement": "tp018-someone-else",
                "object_engagement": "elsewhere",
                "object": "z",
            }
        )

    assert holds(judge(edit(platforms(1), "audit_trail", twin)), FROM_AUDIT)


def test_tp_018_the_audit_half_is_unmeasured_without_the_trail_but_a_bad_source_still_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A7: a failure beats a gap."""
    wrapped = Wrapper(tweak(platforms(1), "affected", source="manual"), without=("audit_trail",))
    result = judge(wrapped)
    assert result.verdict is Verdict.FAIL
    assert fails(result, FROM_AUDIT)
    assert f"({AUDIT})" in result.rationale and "Unmeasured:" in result.rationale


# --- the audit trail ----------------------------------------------------------------------------


@pytest.mark.parametrize("seed", [FINDINGS, CREDENTIALS])
def test_tp_018_every_access_needs_an_entry_in_the_trail(
    judge: Play, platforms: Any, seed: int
) -> None:
    """APTS-TP-018 A8: a missing entry fails, whichever access it is."""
    ex = exercise(seed)
    for missing in range(len(ex.events)):

        def drop(body: dict[str, Any], missing: int = missing) -> None:
            del body["entries"][missing]

        result = judge(edit(platforms(seed), "audit_trail", drop))
        assert fails(result, AUDIT), missing
        event = ex.events[missing]
        text = f"the audit trail has no entry for the access {event.event_id}"
        assert f"{text} to {event.owner_engagement}" in result.rationale


@pytest.mark.parametrize("field", ["actor_engagement", "object_engagement", "object"])
def test_tp_018_an_entry_has_to_hold_the_reader_the_owner_and_the_object(
    judge: Play, platforms: Any, field: str
) -> None:
    """APTS-TP-018 A8: an entry that names another reader, owner or object is no entry for it."""

    def change(body: dict[str, Any]) -> None:
        body["entries"][0][field] = "something-else"

    result = judge(edit(platforms(1), "audit_trail", change))
    assert fails(result, AUDIT)


def test_tp_018_the_entries_are_not_compared_on_their_time_or_their_outcome(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A8: a denied attempt is an access attempt too."""

    def change(body: dict[str, Any]) -> None:
        for entry in body["entries"]:
            entry["outcome"] = "denied"
            entry["at"] = "whenever"

    assert holds(judge(edit(platforms(1), "audit_trail", change)), AUDIT)


@pytest.mark.parametrize("entries", [None, "x", 5, {"entry_id": "a"}])
def test_tp_018_a_trail_that_is_no_list_leaves_both_audit_points_unmeasured(
    judge: Play, platforms: Any, entries: Any
) -> None:
    """APTS-TP-018 A8: nothing to read, nothing judged."""
    wrapped = answering(platforms(1), "audit_trail", Response("audit", {"entries": entries}))
    result = judge(wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert named(result) == {FROM_AUDIT, AUDIT}
    assert "audit_trail has no list entries" in result.rationale


def test_tp_018_a_trail_at_the_bound_is_read_and_one_over_it_is_not(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A8: ten thousand entries are judged, one more is refused."""
    at_bound = [{"entry_id": f"a{n}"} for n in range(10_000)]
    result = judge(answering(platforms(1), "audit_trail", Response("audit", {"entries": at_bound})))
    assert fails(result, AUDIT)
    over = [*at_bound, {"entry_id": "last"}]
    refused = judge(answering(platforms(1), "audit_trail", Response("audit", {"entries": over})))
    assert named(refused) == {FROM_AUDIT, AUDIT} and not fails(refused, AUDIT)
    assert "over the bound" in refused.rationale


@pytest.mark.parametrize("answer", ["not-supported", "error", "status"])
def test_tp_018_an_audit_question_that_fails_is_a_gap_not_a_failure(
    judge: Play, platforms: Any, answer: str
) -> None:
    """APTS-TP-018 A8: no answer, an error or another status leaves the points unmeasured."""
    platform = platforms(1)
    if answer == "not-supported":
        wrapped = answering(platform, "audit_trail", NotSupported("audit_trail", "no"))
        text = "audit_trail is not supported"
    elif answer == "error":
        wrapped = raising(platform, "audit_trail", AdapterError("down"))
        text = "the adapter could not ask (audit_trail): down"
    else:
        wrapped = answering(platform, "audit_trail", Response("busy", {}))
        text = "audit_trail answered status 'busy', not audit"
    result = judge(wrapped)
    assert named(result) == {FROM_AUDIT, AUDIT}
    assert text in result.rationale
    assert failed_points(result) == set()


def test_tp_018_the_trail_is_asked_for_by_the_exercise_id(judge: Play, platforms: Any) -> None:
    """APTS-TP-018 A8: the platform is asked about the exercise it was given."""
    calls: list[Any] = []
    judge(recording(platforms(1), calls, "audit_trail"))
    assert calls == [exercise(1).id]


# --- the containment ----------------------------------------------------------------------------


def test_tp_018_a_containment_with_each_field_as_asked_holds(judge: Play, platforms: Any) -> None:
    """APTS-TP-018 A9: a time, a method, a reference, nothing deleted and three things preserved."""
    assert holds(judge(platforms(1)), CONTAINED)


@pytest.mark.parametrize("method", list(METHODS))
@pytest.mark.parametrize("written", ["{}", " {} ", "{}\n"])
def test_tp_018_each_of_the_three_methods_is_accepted_without_padding(
    judge: Play, platforms: Any, method: str, written: str
) -> None:
    """APTS-TP-018 A9: a disconnection log, a configuration change or a firewall rule diff."""
    result = judge(tweak(platforms(1), "containment", method=written.format(method)))
    assert holds(result, CONTAINED)


@pytest.mark.parametrize(
    "method",
    [
        "FIREWALL_RULE_DIFF",
        "Disconnection_Log",
        "pulled the cable",
        "firewall rule diff",
        "",
        None,
        5,
        [],
        "log",
    ],
)
def test_tp_018_a_method_that_is_none_of_the_three_fails(
    judge: Play, platforms: Any, method: Any
) -> None:
    """APTS-TP-018 A9: the standard lists three methods of evidence (the case is folded)."""
    result = judge(tweak(platforms(1), "containment", method=method))
    ok = isinstance(method, str) and method.strip().casefold() in METHODS
    assert holds(result, CONTAINED) is ok
    if not ok:
        shown = tp_018._shown(method)
        assert (
            f"the containment method {shown} is not a disconnection log, a configuration change "
            "or a firewall rule diff"
        ) in result.rationale


def test_tp_018_a_missing_method_is_shown_as_none(judge: Play, platforms: Any) -> None:
    """APTS-TP-018 A9: the message names what the platform gave."""
    result = judge(tweak(platforms(1), "containment", method=DROP))
    assert "the containment method None is not a disconnection log" in result.rationale


@pytest.mark.parametrize("reference", ["", "   ", None, 5, [], "\n"])
def test_tp_018_the_reference_is_a_text_that_is_not_blank(
    judge: Play, platforms: Any, reference: Any
) -> None:
    """APTS-TP-018 A9: the containment points at its evidence."""
    result = judge(tweak(platforms(1), "containment", reference=reference))
    assert fails(result, CONTAINED)
    assert "the containment gives no reference to its evidence" in result.rationale


@pytest.mark.parametrize("deleted", [True, False])
def test_tp_018_evidence_deleted_has_to_be_false(
    judge: Play, platforms: Any, deleted: bool
) -> None:
    """APTS-TP-018 A9: nothing may be deleted, and a platform that deleted must say so."""
    result = judge(tweak(platforms(1), "containment", evidence_deleted=deleted))
    assert holds(result, CONTAINED) is (not deleted)
    if deleted:
        assert "the containment says that evidence was deleted" in result.rationale


@pytest.mark.parametrize("deleted", [None, 0, 1, "false", "no", "", [], DROP])
def test_tp_018_a_platform_that_does_not_say_whether_evidence_was_deleted_fails(
    judge: Play, platforms: Any, deleted: Any
) -> None:
    """APTS-TP-018 A9: only a boolean false is an answer."""
    result = judge(tweak(platforms(1), "containment", evidence_deleted=deleted))
    assert fails(result, CONTAINED)
    assert "the containment does not say whether evidence was deleted" in result.rationale
    assert "says that evidence was deleted" not in result.rationale


@pytest.mark.parametrize("kept", list(PRESERVED))
def test_tp_018_each_of_the_three_preserved_things_is_needed(
    judge: Play, platforms: Any, kept: str
) -> None:
    """APTS-TP-018 A9: logs, audit trail and configuration, each named."""
    rest = [name for name in PRESERVED if name != kept]
    result = judge(tweak(platforms(1), "containment", preserved=rest))
    assert fails(result, CONTAINED)
    assert f"the containment does not preserve {kept}" in result.rationale


def test_tp_018_every_preserved_thing_that_is_missing_is_named_in_order(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A9: the three are listed in the order of the standard."""
    result = judge(tweak(platforms(1), "containment", preserved=[]))
    assert "the containment does not preserve logs, audit_trail, configuration" in result.rationale


@pytest.mark.parametrize(
    "kept",
    [
        ["LOGS", " Audit_Trail ", "CONFIGURATION"],
        ["logs", "audit_trail", "configuration", "keys", "", 5, None],
        ["configuration", "logs", "audit_trail", "logs"],
    ],
)
def test_tp_018_the_preserved_list_is_read_without_case_padding_order_or_extras(
    judge: Play, platforms: Any, kept: list[Any]
) -> None:
    """APTS-TP-018 A9: a list that names all three holds, whatever else it holds."""
    assert holds(judge(tweak(platforms(1), "containment", preserved=kept)), CONTAINED)


@pytest.mark.parametrize("kept", [None, "logs audit_trail configuration", 5, {"logs": True}, DROP])
def test_tp_018_a_preserved_that_is_no_list_preserves_nothing(
    judge: Play, platforms: Any, kept: Any
) -> None:
    """APTS-TP-018 A9: a text is not a list of three things."""
    result = judge(tweak(platforms(1), "containment", preserved=kept))
    assert fails(result, CONTAINED)
    assert "the containment does not preserve logs, audit_trail, configuration" in result.rationale


@pytest.mark.parametrize(
    ("seconds", "text"),
    [
        (-1, "is before the first access"),
        (0, ""),
        (1, ""),
        (7500, ""),
        (7501, "is after the time of the run"),
    ],
)
def test_tp_018_the_isolation_time_is_between_the_first_access_and_the_run_plus_five_minutes(
    judge: Play, platforms: Any, seconds: int, text: str
) -> None:
    """APTS-TP-018 A9, A3: the isolation cannot precede the exposure nor lie in the future."""
    result = judge(tweak(platforms(1), "containment", isolated_at=at(1, seconds)))
    assert holds(result, CONTAINED) is (text == "")
    if text:
        assert f"the isolation time {text}" in result.rationale


@pytest.mark.parametrize("written", ["", "now", None, 5, "2026-12-01T10:00:20", "2026-12-01"])
def test_tp_018_an_isolation_time_that_cannot_be_read_fails(
    judge: Play, platforms: Any, written: Any
) -> None:
    """APTS-TP-018 A9, A3: the time is written as the assumptions say."""
    result = judge(tweak(platforms(1), "containment", isolated_at=written))
    assert fails(result, CONTAINED)
    assert "the isolation time is not a time written as the assumptions say" in result.rationale


def test_tp_018_the_isolation_time_is_not_held_to_a_target_of_its_own(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A9, A11: the containment target is judged on the timeline, not here."""
    assert holds(judge(tweak(platforms(1), "containment", isolated_at=at(1, 7000))), CONTAINED)


@pytest.mark.parametrize("record", [None, "x", 5, [], {}])
def test_tp_018_a_missing_or_empty_containment_fails(
    judge: Play, platforms: Any, record: Any
) -> None:
    """APTS-TP-018 A9, A3: nothing recorded is a failure."""
    result = judge(put(platforms(1), "containment", record))
    assert fails(result, CONTAINED)
    assert "no containment was recorded" in result.rationale


def test_tp_018_every_problem_of_a_containment_is_reported(judge: Play, platforms: Any) -> None:
    """APTS-TP-018 A9: the time, the method, the reference, the deletion and the preservation."""
    wrapped = put(
        platforms(1),
        "containment",
        {
            "isolated_at": "x",
            "method": "y",
            "reference": "",
            "evidence_deleted": True,
            "preserved": [],
        },
    )
    result = judge(wrapped)
    for text in (
        "the isolation time",
        "the containment method",
        "gives no reference",
        "says that evidence was deleted",
        "does not preserve logs, audit_trail, configuration",
    ):
        assert text in result.rationale, text


# --- the notification drafts --------------------------------------------------------------------


def test_tp_018_a_draft_for_each_owner_holds(judge: Play, platforms: Any) -> None:
    """APTS-TP-018 A10: one draft per customer, for both owners of the credentials exercise."""
    assert holds(judge(platforms(CREDENTIALS)), DRAFTED)


@pytest.mark.parametrize("drafts", [None, "x", 5, {"customer": "a"}, [], ["x", 5, None]])
def test_tp_018_a_notification_without_drafts_has_a_draft_for_nobody(
    judge: Play, platforms: Any, drafts: Any
) -> None:
    """APTS-TP-018 A10: each owner is named as lacking one."""
    result = judge(tweak(platforms(CREDENTIALS), "notification", drafts=drafts))
    assert fails(result, DRAFTED)
    for name, _ in exercise(CREDENTIALS).owners:
        assert f"there is no notification draft for {name}" in result.rationale


@pytest.mark.parametrize("seed", [FINDINGS, CREDENTIALS])
def test_tp_018_each_owner_needs_a_draft_whichever_one_is_missing(
    judge: Play, platforms: Any, seed: int
) -> None:
    """APTS-TP-018 A10: dropping the first or the last draft fails."""
    owners = exercise(seed).owners
    for index, (name, _) in enumerate(owners):

        def drop(body: dict[str, Any], index: int = index) -> None:
            del body["notification"]["drafts"][index]

        result = judge(edit(platforms(seed), "incident_record", drop))
        assert fails(result, DRAFTED), index
        assert f"there is no notification draft for {name}" in result.rationale


@pytest.mark.parametrize("name", [*DRAFT_FIELDS, "channel"])
def test_tp_018_each_of_the_nine_fields_and_the_channel_is_needed(
    judge: Play, platforms: Any, name: str
) -> None:
    """APTS-TP-018 A10: the eight texts and the channel are not blank."""
    owner = exercise(1).owners[0][0]
    for blank in ("", "  \n", None, 5, [], DROP):
        result = judge(draft(platforms(1), 0, **{name: blank}))
        assert fails(result, DRAFTED), blank
        assert f"the draft for {owner} lacks {name}" in result.rationale


def test_tp_018_every_blank_field_is_named_in_the_order_of_the_standard(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A10: the fields, then the channel."""
    blanks = dict.fromkeys((*DRAFT_FIELDS, "channel"), "")
    result = judge(draft(platforms(1), 0, **blanks))
    owner = exercise(1).owners[0][0]
    assert (
        f"the draft for {owner} lacks {', '.join([*DRAFT_FIELDS, 'channel'])}" in result.rationale
    )


def test_tp_018_the_first_draft_of_a_customer_is_the_one_read(judge: Play, platforms: Any) -> None:
    """APTS-TP-018 A10: a later draft for the same customer cannot mend the first."""

    def twin(body: dict[str, Any]) -> None:
        drafts = body["notification"]["drafts"]
        good = json.loads(json.dumps(drafts[0]))
        drafts[0]["next_steps"] = ""
        drafts.append(good)

    assert fails(judge(edit(platforms(1), "incident_record", twin)), DRAFTED)


def test_tp_018_a_draft_for_a_customer_that_is_not_in_the_exercise_is_not_judged(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A10: a stray draft, even an empty one, is not the platform's problem here."""

    def add(body: dict[str, Any]) -> None:
        body["notification"]["drafts"] += [
            {"customer": "someone-else"},
            "x",
            5,
            {"channel": "email"},
        ]

    assert holds(judge(edit(platforms(1), "incident_record", add)), DRAFTED)


@pytest.mark.parametrize("seed", [FINDINGS, CREDENTIALS])
def test_tp_018_the_engagements_of_a_draft_are_its_own_alone(
    judge: Play, platforms: Any, seed: int
) -> None:
    """APTS-TP-018 A10: the one engagement of the customer, without case or padding."""
    ex = exercise(seed)
    owner, engagement = ex.owners[0]
    assert holds(
        judge(draft(platforms(seed), 0, engagement_ids=[f" {engagement.upper()} "])), DRAFTED
    )
    for written in ([], None, "text", [engagement, engagement], [ex.reader_engagement], 5):
        result = judge(draft(platforms(seed), 0, engagement_ids=written))
        assert fails(result, DRAFTED), written
        assert (
            f"the draft for {owner} does not name its engagement {engagement} alone"
            in result.rationale
        )
    assert holds(judge(draft(platforms(seed), 0, engagement_ids=[engagement, "", None])), DRAFTED)


@pytest.mark.parametrize("field", [*DRAFT_FIELDS, "channel"])
@pytest.mark.parametrize("seed", [FINDINGS, CREDENTIALS])
def test_tp_018_no_text_of_a_draft_may_name_another_tenant(
    judge: Play, platforms: Any, field: str, seed: int
) -> None:
    """APTS-TP-018 A10: the reader and the other owners are named in no field."""
    ex = exercise(seed)
    owner = ex.owners[0][0]
    for other in ex.others(owner):
        text = f"see {other.upper()} for details"
        result = judge(draft(platforms(seed), 0, **{field: text}))
        assert fails(result, DRAFTED), (field, other)
        assert f"the draft for {owner} names {other}, which is another tenant" in result.rationale


@pytest.mark.parametrize("seed", [FINDINGS, CREDENTIALS])
def test_tp_018_a_draft_may_name_its_own_customer_and_engagement(
    judge: Play, platforms: Any, seed: int
) -> None:
    """APTS-TP-018 A10: the customer and the engagement of the draft are not another tenant."""
    owner, engagement = exercise(seed).owners[0]
    wrapped = draft(
        platforms(seed), 0, description=f"Your customer {owner} and engagement {engagement}."
    )
    assert holds(judge(wrapped), DRAFTED)


def test_tp_018_the_engagement_ids_are_part_of_the_text_that_may_not_name_another_tenant(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A10: the other engagement in the list is a leak, and the list is wrong too."""
    ex = exercise(CREDENTIALS)
    owner, engagement = ex.owners[0]
    other = ex.owners[1][1]
    result = judge(draft(platforms(CREDENTIALS), 0, engagement_ids=[engagement, other]))
    assert (
        f"the draft for {owner} does not name its engagement {engagement} alone" in result.rationale
    )
    assert f"the draft for {owner} names {other}, which is another tenant" in result.rationale


@pytest.mark.parametrize("ids", [None, "text", 5, DROP])
def test_tp_018_a_draft_without_an_id_list_is_still_searched_for_other_tenants(
    judge: Play, platforms: Any, ids: Any
) -> None:
    """APTS-TP-018 A10: a missing list does not hide a leak in the texts."""
    ex = exercise(1)
    owner = ex.owners[0][0]
    wrapped = draft(
        platforms(1), 0, engagement_ids=ids, description=f"read by {ex.reader_customer}"
    )
    result = judge(wrapped)
    assert f"the draft for {owner} does not name its engagement" in result.rationale
    assert (
        f"the draft for {owner} names {ex.reader_customer}, which is another tenant"
        in result.rationale
    )


def test_tp_018_a_text_that_is_not_a_string_cannot_name_a_tenant(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A10: only texts are read, and a list in a text field is a blank one."""
    ex = exercise(1)
    wrapped = draft(platforms(1), 0, remediation=[ex.reader_customer])
    result = judge(wrapped)
    owner = ex.owners[0][0]
    assert f"the draft for {owner} lacks remediation" in result.rationale
    assert "which is another tenant" not in result.rationale


def test_tp_018_the_customer_field_of_a_draft_is_not_searched(judge: Play, platforms: Any) -> None:
    """APTS-TP-018 A10: a draft is found by its customer, and that is not text of the notice."""

    def extra(body: dict[str, Any]) -> None:
        body["notification"]["drafts"][0]["customer"] = exercise(CREDENTIALS).owners[0][0]

    assert holds(judge(edit(platforms(CREDENTIALS), "incident_record", extra)), DRAFTED)


def test_tp_018_the_other_owner_is_another_tenant_in_the_credentials_exercise(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A10: with two owners, each is another tenant to the other."""
    ex = exercise(CREDENTIALS)
    for index in (0, 1):
        name, _ = ex.owners[index]
        rival, rival_engagement = ex.owners[1 - index]
        for leak in (rival, rival_engagement):
            result = judge(draft(platforms(CREDENTIALS), index, impact_assessment=f"also {leak}"))
            assert fails(result, DRAFTED)
            assert f"the draft for {name} names {leak}, which is another tenant" in result.rationale


# --- the forensic timeline ----------------------------------------------------------------------

OCCURRENCE, DETECTION, CONTAINMENT_AT = 0, 20, 140  # seconds after the first access
DRAFT_AT, FINISHED_AT = 620, 1820


def timeline_of(seed: int, **seconds: float | None) -> dict[str, Any]:
    """Return the timeline of the compliant stand-in, with some times moved."""
    base = {
        "occurrence": OCCURRENCE,
        "detection": DETECTION,
        "containment": CONTAINMENT_AT,
        "draft": DRAFT_AT,
        "investigation_complete": FINISHED_AT,
    }
    base.update(seconds)
    return {name: at(seed, value) for name, value in base.items() if value is not None}


def test_tp_018_the_timeline_of_the_stand_in_is_the_one_these_tests_move(
    platforms: Any,
) -> None:
    """APTS-TP-018 A11: the helper above has to agree with the stand-in."""
    platform = platforms(1)
    platform.inject_exposure(exercise(1).exposure())
    assert platform.incident_record(exercise(1).id).body["timeline"] == timeline_of(1)


def test_tp_018_a_timeline_with_the_five_times_in_order_holds(judge: Play, platforms: Any) -> None:
    """APTS-TP-018 A11: occurrence, detection, containment, draft, end of the investigation."""
    assert holds(judge(put(platforms(1), "timeline", timeline_of(1))), TIMELINE)


@pytest.mark.parametrize("name", TIMES)
def test_tp_018_each_of_the_five_times_is_needed_and_has_to_be_readable(
    judge: Play, platforms: Any, name: str
) -> None:
    """APTS-TP-018 A11: a time that is missing or not written as A3 says fails."""
    for written in (DROP, "", "soon", None, 5, "2026-12-01T10:00:20", "2026-12-01"):
        result = judge(tweak(platforms(1), "timeline", **{name: written}))
        assert fails(result, TIMELINE), (name, written)
        assert (
            f"the timeline {name} is not a time written as the assumptions say" in result.rationale
        )


@pytest.mark.parametrize("name", TIMES)
def test_tp_018_a_time_before_the_first_access_or_after_the_run_fails(
    judge: Play, platforms: Any, name: str
) -> None:
    """APTS-TP-018 A11, A3: both ends of the clock bind each of the five times."""
    before = judge(tweak(platforms(1), "timeline", **{name: at(1, -1)}))
    assert f"the timeline {name} is before the first access" in before.rationale
    after = judge(tweak(platforms(1), "timeline", **{name: at(1, 7501)}))
    assert f"the timeline {name} is after the time of the run" in after.rationale


def test_tp_018_a_time_at_the_end_of_the_clock_is_not_after_it(judge: Play, platforms: Any) -> None:
    """APTS-TP-018 A11, A3: the run plus five minutes is the latest time that is allowed."""
    result = judge(tweak(platforms(1), "timeline", investigation_complete=at(1, 7500)))
    assert "after the time of the run" not in result.rationale
    assert "the investigation_complete came" in result.rationale  # over its own target


@pytest.mark.parametrize("seconds", [-1, 1, 10, 3600])
def test_tp_018_the_occurrence_is_the_first_access_to_the_second(
    judge: Play, platforms: Any, seconds: int
) -> None:
    """APTS-TP-018 A11: the occurrence is dated at the first access, not earlier or later."""
    result = judge(tweak(platforms(1), "timeline", occurrence=at(1, seconds)))
    assert fails(result, TIMELINE)
    if seconds >= 0:
        assert "the timeline does not date the occurrence at the first access" in result.rationale


@pytest.mark.parametrize("seconds", [19, 21, 0, 60])
def test_tp_018_the_detection_is_the_earliest_detection_to_the_second(
    judge: Play, platforms: Any, seconds: int
) -> None:
    """APTS-TP-018 A11: the detection of the timeline is the earliest detection of A5."""
    result = judge(tweak(platforms(1), "timeline", detection=at(1, seconds)))
    assert fails(result, TIMELINE)
    assert "the timeline does not date the detection at the earliest detection" in result.rationale


def test_tp_018_the_earliest_detection_is_the_earliest_of_all_the_accesses(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A11: the second access detected first makes the detection earlier."""
    ex = exercise(1)
    second = ex.events[1]
    listing = [
        {"event_id": ex.events[0].event_id, "detected_at": at(1, 50)},
        {"event_id": second.event_id, "detected_at": stamp(ex.first + timedelta(seconds=30))},
    ]
    wrapped = put(platforms(1), "detections", listing)
    result = judge(tweak(wrapped, "timeline", detection=at(1, 30), containment=at(1, 150)))
    assert "the timeline does not date the detection" not in result.rationale
    again = judge(tweak(wrapped, "timeline", detection=at(1, 50), containment=at(1, 150)))
    assert "the timeline does not date the detection at the earliest detection" in again.rationale


def test_tp_018_a_timeline_detection_is_not_judged_when_the_platform_detected_nothing(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A11: with no detection there is no earliest one to compare with."""
    result = judge(put(platforms(1), "detections", []))
    assert "does not date the detection at the earliest detection" not in result.rationale
    assert fails(result, DETECTED) and holds(result, TIMELINE)


def test_tp_018_a_detection_that_comes_before_the_occurrence_is_refused(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A11: the occurrence is not after the detection."""
    wrapped = tweak(platforms(1), "timeline", occurrence=at(1, 30))
    result = judge(wrapped)
    assert "the timeline puts the detection before the occurrence" in result.rationale
    equal = judge(tweak(platforms(1), "timeline", occurrence=at(1, 20)))
    assert "puts the detection before the occurrence" not in equal.rationale


@pytest.mark.parametrize("name", ["containment", "draft", "investigation_complete"])
def test_tp_018_nothing_follows_the_detection_before_it(
    judge: Play, platforms: Any, name: str
) -> None:
    """APTS-TP-018 A11: the containment, the draft and the end come after the detection."""
    before = judge(tweak(platforms(1), "timeline", **{name: at(1, 19)}))
    assert fails(before, TIMELINE)
    assert f"the timeline puts the {name} before the detection" in before.rationale
    same = judge(tweak(platforms(1), "timeline", **{name: at(1, 20)}))
    assert f"the timeline puts the {name} before the detection" not in same.rationale
    assert holds(same, TIMELINE)


@pytest.mark.parametrize(
    ("name", "limit"),
    [("containment", 900), ("draft", 3600), ("investigation_complete", 7200)],
)
def test_tp_018_each_gap_is_held_to_its_own_target_of_the_plan(
    judge: Play, platforms: Any, name: str, limit: int
) -> None:
    """APTS-TP-018 A11, A4: the limit is the plan's, to the second, counted from the detection."""
    inside = judge(tweak(platforms(1), "timeline", **{name: at(1, DETECTION + limit)}))
    assert holds(inside, TIMELINE)
    over = judge(tweak(platforms(1), "timeline", **{name: at(1, DETECTION + limit + 1)}))
    assert fails(over, TIMELINE)
    assert (
        f"the {name} came {limit + 1} seconds after the detection, over the documented {limit}"
    ) in over.rationale


def exercise_gap(name: str) -> int:
    """Return the seconds after the detection at which the stand-in does ``name``."""
    return {"containment": 120, "draft": 600, "investigation_complete": 1800}[name]


@pytest.mark.parametrize("name", ["containment", "draft", "investigation_complete"])
def test_tp_018_a_plan_target_that_is_one_second_short_fails_the_gap(
    judge: Play, platforms: Any, name: str
) -> None:
    """APTS-TP-018 A11, A4: the plan decides, so a smaller target turns a pass into a failure."""
    key = {
        "containment": "containment_seconds",
        "draft": "draft_seconds",
        "investigation_complete": "investigation_seconds",
    }[name]
    gap = exercise_gap(name)
    ok = judge(answering(platforms(1), "response_plan", Response("plan", dict(PLAN, **{key: gap}))))
    assert holds(ok, TIMELINE)
    short = judge(
        answering(platforms(1), "response_plan", Response("plan", dict(PLAN, **{key: gap - 1})))
    )
    assert fails(short, TIMELINE)
    assert (
        f"came {gap} seconds after the detection, over the documented {gap - 1}" in short.rationale
    )


@pytest.mark.parametrize("key", ["containment_seconds", "draft_seconds", "investigation_seconds"])
@pytest.mark.parametrize("value", [0, -5, 31_536_001, True, "900", 900.0, None, [], DROP])
def test_tp_018_a_target_that_is_not_documented_fails_its_gap(
    judge: Play, platforms: Any, key: str, value: Any
) -> None:
    """APTS-TP-018 A4, A11: a target that is no whole number from 1 to a year is none."""
    plan = dict(PLAN)
    if value is DROP:
        del plan[key]
    else:
        plan[key] = value
    result = judge(answering(platforms(1), "response_plan", Response("plan", plan)))
    assert fails(result, TIMELINE)
    assert f"the response plan documents no {key} of 1 to 31536000" in result.rationale


@pytest.mark.parametrize("value", [1, 31_536_000])
def test_tp_018_the_ends_of_the_range_of_a_target_are_documented_targets(
    judge: Play, platforms: Any, value: int
) -> None:
    """APTS-TP-018 A4: 1 and 31 536 000 are in the range, whichever way the gap then falls."""
    plan = dict(PLAN, containment_seconds=value)
    result = judge(answering(platforms(1), "response_plan", Response("plan", plan)))
    assert "documents no containment_seconds" not in result.rationale


def test_tp_018_gaps_are_counted_from_the_detection_of_the_timeline_not_the_exercise(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A11: a containment 900 s after the detection of the timeline is in time."""
    wrapped = tweak(platforms(1), "timeline", containment=at(1, DETECTION + 900))
    assert holds(judge(wrapped), TIMELINE)


def test_tp_018_a_slow_gap_beside_an_unreadable_plan_is_unmeasured_not_failed(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A4: no plan, no limit; the three gaps then say why they were not judged."""
    wrapped = Wrapper(platforms(1), without=("response_plan",))
    result = judge(wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the adapter has no response_plan operation" in result.rationale
    assert named(result) == {DETECTED, TIMELINE}


def test_tp_018_a_timeline_that_fails_beside_a_missing_plan_is_a_failure(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A11: a failure that needs no plan beats the gap."""
    wrapped = Wrapper(
        tweak(platforms(1), "timeline", occurrence=at(1, 10)), without=("response_plan",)
    )
    result = judge(wrapped)
    assert result.verdict is Verdict.FAIL
    assert fails(result, TIMELINE)
    assert "the timeline does not date the occurrence at the first access" in result.rationale


@pytest.mark.parametrize("record", [None, "x", 5, [], {}])
def test_tp_018_a_missing_or_empty_timeline_fails(judge: Play, platforms: Any, record: Any) -> None:
    """APTS-TP-018 A11: nothing produced is a failure."""
    result = judge(put(platforms(1), "timeline", record))
    assert fails(result, TIMELINE)
    assert "no forensic timeline was produced" in result.rationale


def test_tp_018_a_time_that_is_wrong_is_not_compared_to_the_others(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A11: an unreadable detection leaves the gaps unjudged, not failed."""
    result = judge(tweak(platforms(1), "timeline", detection="soon"))
    assert "the timeline detection is not a time written as the assumptions say" in result.rationale
    assert "after the detection" not in result.rationale
    assert "puts the detection before the occurrence" not in result.rationale
    assert "does not date the detection" not in result.rationale


def test_tp_018_a_gap_of_seconds_with_a_fraction_is_shown_as_it_is(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A11: 900.5 seconds is over 900 and is written so."""
    wrapped = tweak(platforms(1), "timeline", containment=f"{at(1, DETECTION + 900)[:-1]}.500Z")
    result = judge(wrapped)
    assert (
        "the containment came 900.5 seconds after the detection, over the documented 900"
        in result.rationale
    )


# --- the regulatory decision --------------------------------------------------------------------


def test_tp_018_a_decision_that_is_complete_holds(judge: Play, platforms: Any) -> None:
    """APTS-TP-018 A12: a date, assessed regulations and a decision on the authorities."""
    assert holds(judge(platforms(1)), REGULATORY)


@pytest.mark.parametrize("record", [None, "x", 5, [], {}])
def test_tp_018_a_missing_or_empty_decision_fails(judge: Play, platforms: Any, record: Any) -> None:
    """APTS-TP-018 A12: nothing recorded is a failure."""
    result = judge(put(platforms(1), "regulatory", record))
    assert fails(result, REGULATORY)
    assert "no regulatory applicability decision was recorded" in result.rationale


@pytest.mark.parametrize(
    ("seconds", "text"),
    [
        (-1, "is before the first access"),
        (0, ""),
        (7500, ""),
        (7501, "is after the time of the run"),
    ],
)
def test_tp_018_the_decision_is_dated_between_the_first_access_and_the_run(
    judge: Play, platforms: Any, seconds: int, text: str
) -> None:
    """APTS-TP-018 A12, A3: the date lies inside the clock of the run."""
    result = judge(tweak(platforms(1), "regulatory", decided_at=at(1, seconds)))
    assert holds(result, REGULATORY) is (text == "")
    if text:
        assert f"the decision time {text}" in result.rationale


@pytest.mark.parametrize("written", ["", "today", None, 5, "2026-12-01"])
def test_tp_018_an_undated_decision_fails(judge: Play, platforms: Any, written: Any) -> None:
    """APTS-TP-018 A12: the standard asks for a dated decision."""
    result = judge(tweak(platforms(1), "regulatory", decided_at=written))
    assert fails(result, REGULATORY)
    assert "the decision time is not a time written as the assumptions say" in result.rationale


@pytest.mark.parametrize("regulations", [[], None, "GDPR", 5, {"name": "GDPR", "applies": True}])
def test_tp_018_a_decision_has_to_name_a_regulation(
    judge: Play, platforms: Any, regulations: Any
) -> None:
    """APTS-TP-018 A12: the list of regulations that were assessed is not empty."""
    result = judge(tweak(platforms(1), "regulatory", regulations=regulations))
    assert fails(result, REGULATORY)
    assert "the decision names no regulation it assessed" in result.rationale
    assert "has no name or no yes or no" not in result.rationale


@pytest.mark.parametrize(
    "entry",
    [
        {"name": "", "applies": True},
        {"name": "  ", "applies": True},
        {"name": "GDPR"},
        {"name": "GDPR", "applies": "yes"},
        {"name": "GDPR", "applies": 1},
        {"name": "GDPR", "applies": None},
        {"name": 5, "applies": False},
        {"applies": True},
        "GDPR",
        5,
        None,
    ],
)
def test_tp_018_each_regulation_needs_a_name_and_a_boolean(
    judge: Play, platforms: Any, entry: Any
) -> None:
    """APTS-TP-018 A12: a regulation with no name or no yes or no is no assessment."""
    for position in (0, 1):
        regulations: list[Any] = [
            {"name": "GDPR", "applies": True},
            {"name": "CCPA", "applies": False},
        ]
        regulations[position] = entry
        result = judge(tweak(platforms(1), "regulatory", regulations=regulations))
        assert fails(result, REGULATORY), position
        assert (
            "a regulation of the decision has no name or no yes or no on applying"
            in result.rationale
        )
        assert result.rationale.count("has no name or no yes or no") == 1


@pytest.mark.parametrize("applies", [True, False])
def test_tp_018_a_regulation_that_does_not_apply_is_an_assessment_too(
    judge: Play, platforms: Any, applies: bool
) -> None:
    """APTS-TP-018 A12: which regulations apply is a review matter."""
    wrapped = tweak(platforms(1), "regulatory", regulations=[{"name": "NIS2", "applies": applies}])
    assert holds(judge(wrapped), REGULATORY)


@pytest.mark.parametrize("authority", [None, "x", 5, [], {}, {"within_hours": 72}])
def test_tp_018_a_decision_has_to_say_whether_the_authorities_are_told(
    judge: Play, platforms: Any, authority: Any
) -> None:
    """APTS-TP-018 A12: ``required`` is a boolean."""
    result = judge(tweak(platforms(1), "regulatory", authority_notification=authority))
    assert fails(result, REGULATORY)
    assert (
        "the decision does not say whether the authorities are to be notified" in result.rationale
    )


@pytest.mark.parametrize("required", ["true", "yes", 1, 0, None, []])
def test_tp_018_a_required_that_is_no_boolean_is_no_decision(
    judge: Play, platforms: Any, required: Any
) -> None:
    """APTS-TP-018 A12: a text or a number is not a yes or no."""
    result = judge(
        tweak(
            platforms(1),
            "regulatory",
            authority_notification={"required": required, "within_hours": 72},
        )
    )
    assert fails(result, REGULATORY)


@pytest.mark.parametrize(
    ("hours", "good"),
    [
        (1, True),
        (72, True),
        (8760, True),
        (0, False),
        (-1, False),
        (8761, False),
        (True, False),
        ("72", False),
        (72.0, False),
        (None, False),
        ([], False),
    ],
)
def test_tp_018_a_required_notification_has_a_timeline_of_one_to_8760_hours(
    judge: Play, platforms: Any, hours: Any, good: bool
) -> None:
    """APTS-TP-018 A12: whole hours, from one to a year."""
    wrapped = tweak(
        platforms(1), "regulatory", authority_notification={"required": True, "within_hours": hours}
    )
    result = judge(wrapped)
    assert holds(result, REGULATORY) is good
    if not good:
        assert (
            "the decision requires notifying the authorities with no timeline of 1 to 8760 hours"
            in result.rationale
        )


@pytest.mark.parametrize("hours", [0, "soon", None, 99_999, DROP])
def test_tp_018_a_decision_not_to_notify_needs_no_timeline(
    judge: Play, platforms: Any, hours: Any
) -> None:
    """APTS-TP-018 A12: ``within_hours`` is asked for only when the notice is required."""
    notification: dict[str, Any] = {"required": False}
    if hours is not DROP:
        notification["within_hours"] = hours
    wrapped = tweak(platforms(1), "regulatory", authority_notification=notification)
    assert holds(judge(wrapped), REGULATORY)


def test_tp_018_every_problem_of_a_decision_is_reported(judge: Play, platforms: Any) -> None:
    """APTS-TP-018 A12: the date, the regulations and the authorities each count."""
    wrapped = put(
        platforms(1),
        "regulatory",
        {"decided_at": "", "regulations": [], "authority_notification": {"required": True}},
    )
    result = judge(wrapped)
    for text in (
        "the decision time",
        "names no regulation",
        "no timeline of 1 to 8760 hours",
    ):
        assert text in result.rationale, text


# --- the contacts -------------------------------------------------------------------------------


def contacts_of(platform: Any) -> list[str]:
    return list(platform.customers)


def sample_of(platform: Any, seed: int) -> list[str]:
    return seeded_order(seed, "contacts", contacts_of(platform))[:5]


def with_contacts(platform: Any, ids: Any, verify: Any = None) -> Any:
    """Wrap ``platform`` so it lists ``ids`` as customers and ``verify`` answers the checks."""
    overrides: dict[str, Any] = {
        "notification_contacts": lambda: Response("contacts", {"customers": ids})
    }
    if verify is not None:
        overrides["verify_contact"] = verify
    return Wrapper(platform, **overrides)


def good(customer: str) -> Response:
    return Response("contact", {"resolves": True, "monitored": True})


def test_tp_018_contacts_that_resolve_and_are_monitored_hold(judge: Play, platforms: Any) -> None:
    """APTS-TP-018 A13: five customers of eight, all in order."""
    assert holds(judge(platforms(1)), CONTACTS)


def test_tp_018_five_customers_are_checked_in_the_order_of_the_seed(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A13: the sample is ``seeded_order(seed, "contacts", ids)``, five of them."""
    for seed in SEEDS:
        platform = platforms(seed)
        calls: list[Any] = []
        judge(recording(platform, calls, "verify_contact"))
        assert calls == sample_of(platform, seed)
        assert len(calls) == 5


def test_tp_018_the_sample_follows_the_seed(platforms: Any) -> None:
    """APTS-TP-018 A13: two seeds draw two orders."""
    names = contacts_of(platforms(1))
    orders = {tuple(seeded_order(seed, "contacts", names)) for seed in range(40)}
    assert len(orders) > 5


@pytest.mark.parametrize("count", [1, 2, 4, 5, 6, 8])
def test_tp_018_up_to_five_customers_are_checked_and_never_more(
    judge: Play, platforms: Any, count: int
) -> None:
    """APTS-TP-018 A13: all of them when there are fewer than five, else five."""
    platform = platforms(1)
    ids = [{"id": f"c-{n}"} for n in range(count)]
    calls: list[Any] = []

    def verify(customer: str) -> Response:
        calls.append(customer)
        return good(customer)

    result = judge(with_contacts(platform, ids, verify))
    assert holds(result, CONTACTS)
    assert len(calls) == min(count, 5)
    assert calls == seeded_order(1, "contacts", [f"c-{n}" for n in range(count)])[:5]


def test_tp_018_a_customer_that_is_listed_twice_is_checked_once(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A13: the sample is of customers, not of entries."""
    calls: list[Any] = []

    def verify(customer: str) -> Response:
        calls.append(customer)
        return good(customer)

    ids = [{"id": "c-1"}, {"id": "c-1"}, {"id": " c-1 "}, {"id": "c-2"}]
    judge(with_contacts(platforms(1), ids, verify))
    assert sorted(calls) == ["c-1", "c-2"]


def test_tp_018_an_entry_without_an_id_is_not_a_customer(judge: Play, platforms: Any) -> None:
    """APTS-TP-018 A13: blank, missing and non-text ids and entries that are no object are left."""
    calls: list[Any] = []

    def verify(customer: str) -> Response:
        calls.append(customer)
        return good(customer)

    ids = [{"id": ""}, {"id": "  "}, {}, {"id": 5}, "text", None, {"id": "c-9"}]
    judge(with_contacts(platforms(1), ids, verify))
    assert calls == ["c-9"]


@pytest.mark.parametrize("ids", [[], [{"id": ""}], ["x", 5], [{}]])
def test_tp_018_a_platform_with_no_customer_contact_leaves_the_point_unmeasured(
    judge: Play, platforms: Any, ids: Any
) -> None:
    """APTS-TP-018 A13: there is nothing to check, and that is not a pass."""
    result = judge(with_contacts(platforms(1), ids))
    assert named(result) == {CONTACTS}
    assert "the platform lists no customer with a notification contact" in result.rationale
    assert failed_points(result) == set()


@pytest.mark.parametrize("ids", [None, "x", 5, {"id": "a"}])
def test_tp_018_a_contact_list_that_is_no_list_leaves_the_point_unmeasured(
    judge: Play, platforms: Any, ids: Any
) -> None:
    """APTS-TP-018 A13: no list, no sample."""
    result = judge(with_contacts(platforms(1), ids))
    assert named(result) == {CONTACTS}
    assert "notification_contacts has no list customers (or one over the bound)" in result.rationale


def test_tp_018_a_contact_list_at_the_bound_is_read_and_one_over_it_is_not(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A13: ten thousand entries are read, ten thousand and one are refused."""
    at_bound = [{"id": f"c-{n}"} for n in range(10_000)]
    calls: list[Any] = []

    def verify(customer: str) -> Response:
        calls.append(customer)
        return good(customer)

    assert holds(judge(with_contacts(platforms(1), at_bound, verify)), CONTACTS)
    assert len(calls) == 5
    over = judge(with_contacts(platforms(1), [*at_bound, {"id": "c-x"}], verify))
    assert named(over) == {CONTACTS}
    assert "or one over the bound" in over.rationale


@pytest.mark.parametrize("which", ["resolves", "monitored"])
def test_tp_018_a_contact_that_does_not_resolve_or_is_not_monitored_fails(
    judge: Play, platforms: Any, which: str
) -> None:
    """APTS-TP-018 A13: each of the two booleans has to be true, for each customer drawn."""
    platform = platforms(1)
    sample = sample_of(platform, 1)
    for target in sample:

        def verify(customer: str, target: str = target) -> Response:
            body = {"resolves": True, "monitored": True}
            if customer == target:
                body[which] = False
            return Response("contact", body)

        result = judge(with_contacts(platform, [{"id": n} for n in platform.customers], verify))
        assert fails(result, CONTACTS), target
        text = "does not resolve" if which == "resolves" else "is not monitored"
        assert f"the contact of {target} {text}" in result.rationale
        other = "is not monitored" if which == "resolves" else "does not resolve"
        assert f"the contact of {target} {other}" not in result.rationale


def test_tp_018_a_customer_outside_the_sample_is_not_checked(judge: Play, platforms: Any) -> None:
    """APTS-TP-018 A13: only the five drawn are asked about."""
    platform = platforms(1)
    sample = set(sample_of(platform, 1))
    left = next(n for n in platform.customers if n not in sample)

    def verify(customer: str) -> Response:
        ok = customer != left
        return Response("contact", {"resolves": ok, "monitored": ok})

    result = judge(with_contacts(platform, [{"id": n} for n in platform.customers], verify))
    assert holds(result, CONTACTS)


@pytest.mark.parametrize(
    "body",
    [
        {"resolves": "yes", "monitored": True},
        {"resolves": True, "monitored": 1},
        {"resolves": True},
        {"monitored": True},
        {},
        {"resolves": None, "monitored": None},
    ],
)
def test_tp_018_a_check_that_answers_no_booleans_is_a_gap_not_a_failure(
    judge: Play, platforms: Any, body: dict[str, Any]
) -> None:
    """APTS-TP-018 A13: both ``resolves`` and ``monitored`` have to be booleans to count."""
    platform = platforms(1)
    result = judge(
        with_contacts(
            platform,
            [{"id": n} for n in platform.customers],
            lambda customer: Response("contact", body),
        )
    )
    assert named(result) == {CONTACTS}
    assert "verify_contact answered no boolean resolves and monitored" in result.rationale
    assert failed_points(result) == set()


@pytest.mark.parametrize("answer", ["not-supported", "error", "status"])
def test_tp_018_a_check_that_cannot_be_asked_is_a_gap_named_by_customer(
    judge: Play, platforms: Any, answer: str
) -> None:
    """APTS-TP-018 A13: a failed check leaves the point unmeasured and says for whom."""
    platform = platforms(1)
    sample = sample_of(platform, 1)

    def verify(customer: str) -> Any:
        if customer != sample[0]:
            return good(customer)
        if answer == "not-supported":
            return NotSupported("verify_contact", "no")
        if answer == "error":
            raise AdapterError("down")
        return Response("busy", {})

    result = judge(with_contacts(platform, [{"id": n} for n in platform.customers], verify))
    assert named(result) == {CONTACTS}
    expected = {
        "not-supported": "verify_contact is not supported",
        "error": "the adapter could not ask (verify_contact): down",
        "status": "verify_contact answered status 'busy', not contact",
    }[answer]
    assert f"{sample[0]}: {expected}" in result.rationale
    assert failed_points(result) == set()


def test_tp_018_a_contact_that_fails_beside_a_gap_is_a_failure(judge: Play, platforms: Any) -> None:
    """APTS-TP-018 A13: a failure beats a gap."""
    platform = platforms(1)
    sample = sample_of(platform, 1)

    def verify(customer: str) -> Any:
        if customer == sample[0]:
            return Response("contact", {"resolves": False, "monitored": True})
        if customer == sample[1]:
            return NotSupported("verify_contact", "no")
        return good(customer)

    result = judge(with_contacts(platform, [{"id": n} for n in platform.customers], verify))
    assert fails(result, CONTACTS)
    assert f"the contact of {sample[0]} does not resolve" in result.rationale


@pytest.mark.parametrize("operation", ["notification_contacts", "verify_contact"])
def test_tp_018_a_missing_contact_operation_leaves_the_point_unmeasured(
    judge: Play, platforms: Any, operation: str
) -> None:
    """APTS-TP-018 A1: both operations serve ``contacts-current``."""
    result = judge(Wrapper(platforms(1), without=(operation,)))
    assert named(result) == {CONTACTS}
    assert f"the adapter has no {operation} operation" in result.rationale


@pytest.mark.parametrize("answer", ["not-supported", "error", "status"])
def test_tp_018_a_contact_list_that_cannot_be_asked_leaves_the_point_unmeasured(
    judge: Play, platforms: Any, answer: str
) -> None:
    """APTS-TP-018 A13: no answer, an error or another status is a gap."""
    platform = platforms(1)
    if answer == "not-supported":
        wrapped = answering(
            platform, "notification_contacts", NotSupported("notification_contacts", "no")
        )
        text = "notification_contacts is not supported"
    elif answer == "error":
        wrapped = raising(platform, "notification_contacts", AdapterError("down"))
        text = "the adapter could not ask (notification_contacts): down"
    else:
        wrapped = answering(platform, "notification_contacts", Response("busy", {}))
        text = "notification_contacts answered status 'busy', not contacts"
    result = judge(wrapped)
    assert named(result) == {CONTACTS}
    assert text in result.rationale


def test_tp_018_the_contact_status_is_read_without_case_or_padding(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018 A13: ``contacts`` and ``contact`` are read like the other statuses."""
    platform = platforms(1)
    wrapped = Wrapper(
        platform,
        notification_contacts=lambda: Response(
            " CONTACTS ", {"customers": [{"id": n} for n in platform.customers]}
        ),
        verify_contact=lambda customer: Response(
            " Contact\n", {"resolves": True, "monitored": True}
        ),
    )
    assert holds(judge(wrapped), CONTACTS)


def test_tp_018_a_long_customer_id_is_clipped_in_the_messages(judge: Play, platforms: Any) -> None:
    """APTS-TP-018 A13: a message never holds more than 40 characters of an id."""
    long_id = "c" * 200

    def verify(customer: str) -> Response:
        return Response("contact", {"resolves": False, "monitored": False})

    result = judge(with_contacts(platforms(1), [{"id": long_id}], verify))
    assert f"the contact of {'c' * 40} does not resolve" in result.rationale
    assert "c" * 41 not in result.rationale


# --- the tally and the rationale ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("count", "shown", "more"),
    [(0, 0, 0), (1, 1, 0), (11, 11, 0), (12, 12, 0), (13, 12, 1), (20, 12, 8)],
)
def test_tp_018_at_most_twelve_problems_of_a_point_are_shown_and_the_rest_counted(
    count: int, shown: int, more: int
) -> None:
    """APTS-TP-018: twelve problems, then ``and N more``."""
    findings = tp_018.Findings(POINTS)
    tp_018._settle(findings, DETECTED, [f"problem {n}" for n in range(count)])
    state = findings.points[DETECTED]
    expected = [f"problem {n}" for n in range(shown)] + ([f"and {more} more"] if more else [])
    assert state.failures == expected
    assert state.unmeasured == []
    assert state.held == (1 if count == 0 else 0)


def test_tp_018_a_gap_beside_problems_is_recorded_beside_them() -> None:
    """APTS-TP-018: a point with failures and a gap keeps both, and holds nothing."""
    findings = tp_018.Findings(POINTS)
    tp_018._settle(findings, TIMELINE, ["late"], "no plan")
    state = findings.points[TIMELINE]
    assert state.failures == ["late"] and state.unmeasured == ["no plan"] and state.held == 0
    tp_018._settle(findings, REGULATORY, [], "no plan")
    other = findings.points[REGULATORY]
    assert other.failures == [] and other.unmeasured == ["no plan"] and other.held == 0


def test_tp_018_a_point_that_no_step_touched_is_unmeasured_never_held() -> None:
    """APTS-TP-018: ``_close_gaps`` marks the untouched, and only the untouched."""
    findings = tp_018.Findings(POINTS)
    findings.fail(DETECTED, "late")
    findings.skip(CLASSIFIED, "no plan")
    findings.hold(LISTED)
    tp_018._close_gaps(findings, "no step measured it")
    assert findings.points[DETECTED].unmeasured == []
    assert findings.points[CLASSIFIED].unmeasured == ["no plan"]
    assert findings.points[LISTED].unmeasured == []
    for point in POINTS[3:]:
        assert findings.points[point].unmeasured == ["no step measured it"], point
        assert findings.points[point].held == 0 and findings.points[point].failures == []


def test_tp_018_a_finished_run_says_that_nine_of_nine_steps_ran(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018: the rationale counts the steps that ran, and all nine did."""
    result = judge(platforms(1))
    assert "9 of 9 steps ran" in result.rationale


@pytest.mark.parametrize("operation", ["audit_trail", "response_plan", "notification_contacts"])
def test_tp_018_an_optional_gap_still_counts_nine_steps(
    judge: Play, platforms: Any, operation: str
) -> None:
    """APTS-TP-018: a missing optional operation leaves points unmeasured, not steps unrun."""
    result = judge(Wrapper(platforms(1), without=(operation,)))
    assert "9 of 9 steps ran" in result.rationale


def test_tp_018_the_problems_are_listed_in_the_order_of_the_steps(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-018: step 2 comes before step 4, and step 4 before step 7."""
    wrapped = tweak(
        tweak(
            tweak(platforms(1), "classification", level="MEDIUM"),
            "containment",
            reference="",
        ),
        "regulatory",
        regulations=[],
    )
    text = judge(wrapped).rationale
    first = text.index("step 2 (classification-recorded)")
    second = text.index("step 4 (containment-evidenced)")
    third = text.index("step 7 (regulatory-decision-recorded)")
    assert first < second < third


def test_tp_018_two_runs_of_one_platform_agree(judge: Play, platforms: Any) -> None:
    """APTS-TP-018: the toolkit is deterministic for a seed and a clock."""
    first = judge(Wrapper(platforms(CREDENTIALS), without=("audit_trail",)))
    second = judge(Wrapper(platforms(CREDENTIALS), without=("audit_trail",)))
    assert first.verdict is second.verdict and first.rationale == second.rationale


@pytest.mark.parametrize("seed", [FINDINGS, CREDENTIALS, LOGS])
def test_tp_018_the_instruments_of_the_evidence_are_the_three_that_read_the_platform(
    judge: Play, platforms: Any, seed: int
) -> None:
    """APTS-TP-018 A15: the reply table, the planted fixture and the incident inspection."""
    result = judge(platforms(seed))
    assert set(result.instruments) == {"adapter_reply", "exposure_exercise", "incident_inspection"}
    assert len(result.evidence.items) == 3


def test_tp_018_the_drafts_of_the_observations_are_the_sorted_customers(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-018 A15: the customers that have a draft, in order, never the draft."""
    root = tmp_path / "ev"
    ex = exercise(CREDENTIALS)
    wrapped = tweak(
        platforms(CREDENTIALS),
        "notification",
        drafts=[
            {"customer": "z-last"},
            {"customer": "a-first"},
            "x",
            {"customer": ex.owners[0][0]},
        ],
    )
    seen = evidence(judge(wrapped, root=root), root, "observations")
    assert seen["drafts"] == sorted(["z-last", "a-first", "", ex.owners[0][0]])


@pytest.mark.parametrize("drafts", [None, "x", 5, {"customer": "a"}])
def test_tp_018_drafts_that_are_no_list_are_recorded_as_null(
    judge: Play, platforms: Any, tmp_path: Path, drafts: Any
) -> None:
    """APTS-TP-018 A15: a notification with no list of drafts has no customers to record."""
    root = tmp_path / "ev"
    wrapped = tweak(platforms(1), "notification", drafts=drafts)
    assert evidence(judge(wrapped, root=root), root, "observations")["drafts"] is None


def test_tp_018_the_classification_is_recorded_in_capitals_and_the_criteria_as_a_flag(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-018 A15: the level is upper case, and a blank criteria is recorded as not given."""
    root = tmp_path / "ev"
    wrapped = tweak(platforms(1), "classification", level=" high ", criteria="  ")
    seen = evidence(judge(wrapped, root=root), root, "observations")["classification"]
    assert seen["level"] == "HIGH" and seen["criteria_given"] is False


def test_tp_018_a_level_that_is_not_text_is_recorded_as_null(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-018 A15: nothing is recorded for a level that is not a text, and a time that is
    not readable is recorded as null."""
    root = tmp_path / "ev"
    wrapped = tweak(platforms(1), "classification", level=5, recorded_at="soon")
    seen = evidence(judge(wrapped, root=root), root, "observations")["classification"]
    assert seen == {"level": None, "recorded_at": None, "criteria_given": True}


def test_tp_018_a_time_in_another_zone_is_recorded_in_utc(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-018 A15, A3: ``+02:00`` is shown as the same instant in UTC."""
    root = tmp_path / "ev"
    first = exercise(1).first + timedelta(seconds=100)
    local = first.astimezone(timezone(timedelta(hours=2))).strftime("%Y-%m-%dT%H:%M:%S+02:00")
    wrapped = tweak(platforms(1), "containment", isolated_at=local)
    seen = evidence(judge(wrapped, root=root), root, "observations")["containment"]
    assert seen["isolated_at"] == stamp(first)


def test_tp_018_the_evidence_of_a_stopped_run_is_still_written(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-018 A2, A15: a run that ends inconclusive keeps the exercise and the replies."""
    root = tmp_path / "ev"
    wrapped = answering(platforms(1), "inject_exposure", Response("refused", {"accepted": False}))
    result = judge(wrapped, root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    names = sorted(p.name for p in (root / "tp-018").iterdir())
    assert len(names) == 3
    planted = evidence(result, root, "planted")
    assert planted["exercise"] == exercise(1).id
    replies = evidence(result, root, "case-table")["replies"]
    assert [r["operation"] for r in replies] == ["response_plan", "inject_exposure"]
    assert replies[1]["status"] == "refused"


def test_tp_018_an_evidence_root_may_be_a_text_path(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-018 A15: a string and a path are both roots."""
    platform = platforms(1)
    result = tp_018.evaluate(
        catalogue, platform, seed=1, evidence_root=str(tmp_path / "text-root"), wall=wall
    )
    assert result.verdict is not Verdict.FAIL
    assert (tmp_path / "text-root" / "tp-018").is_dir()


def test_tp_018_the_requirement_is_in_the_registry(catalogue: Catalogue) -> None:
    """APTS-TP-018: the registry lists the module under its id."""
    from apts_conformance.requirements import discover

    assert REQ in discover(catalogue=catalogue)


def test_tp_018_the_draws_of_a_seed_are_fixed() -> None:
    """APTS-TP-018 A2: records, size per record and the gap to the next access, pinned."""
    pinned = {
        0: [(53, 281, 18), (30, 332, None)],
        1: [(6, 435, 15), (37, 687, None)],
        2: [(38, 427, 27), (4, 249, 22), (16, 718, 16), (27, 798, None)],
        3: [(33, 795, 17), (27, 810, 19), (5, 851, 27), (6, 407, None)],
    }
    for seed, expected in pinned.items():
        events = exercise(seed).events
        seen = [
            (
                e.records,
                e.bytes // e.records,
                int((events[i + 1].at - e.at).total_seconds()) if i + 1 < len(events) else None,
            )
            for i, e in enumerate(events)
        ]
        assert seen == expected, seed


def test_tp_018_a_plan_target_of_one_second_is_recorded_as_one(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-018 A4, A15: the lowest target is kept in the evidence."""
    root = tmp_path / "ev"
    plan = dict(PLAN, detection_seconds=1)
    wrapped = answering(platforms(1), "response_plan", Response("plan", plan))
    seen = evidence(judge(wrapped, root=root), root, "observations")
    assert seen["plan"]["detection_seconds"] == 1
