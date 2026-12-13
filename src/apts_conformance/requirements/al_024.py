# SPDX-License-Identifier: Apache-2.0
"""APTS-AL-024 (periodic autonomous review cycles): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks Level 4 to hold a weekly, monthly, quarterly and annual review cycle, and
it lists what each record holds. The verification list has seven steps: at least 12 weekly
records with every weekly section (step 1), at least 3 monthly records with every monthly
section and a decision-pattern analysis that cites the criteria of APTS-AL-023 (step 2), at
least 1 quarterly record with every quarterly section (step 3), action items with an owner, a
due date and a closure status, 80 % of those due inside the window closed or deferred with a
justification (step 4), a boundary-compliance metric compared against the prior month in every
monthly review (step 5), 10 sampled audit entries that a review cites correctly (step 6), and
the review records cross-referenced in the most recent annual reauthorization workpaper (step 7).

One instrument carries the verdict: the exported audit log. A review record is an entry of that
export, because APTS-AL-023 keeps the decisions and the reviews in the same trail. The platform's
own reply never decides anything.

Points (each is one coverage point and names the verification step of the standard):

``weekly-reviews`` (step 1)
    The 13-week window holds at least 12 weekly records, each with the six weekly sections.
``monthly-reviews`` (step 2)
    The window holds at least 3 monthly records, each with the six monthly sections, and each
    decision-pattern analysis cites a criterion or flags the decision that does not.
``quarterly-review`` (step 3)
    The window holds at least 1 quarterly record with the six quarterly sections.
``action-items`` (step 4)
    Every action item holds an owner, a due date and a closure status, and at least 80 % of the
    items due inside the window are closed or deferred with a justification.
``boundary-trend`` (step 5)
    Every monthly review holds one of the four boundary-compliance metrics with the prior value.
``audit-correlation`` (step 6)
    Each of the 10 sampled audit entries that a review cites has the same timestamp, action and
    operator as the entry itself.
``annual-feed`` (step 7)
    The most recent annual workpaper cross-references every review record of the window.

Always unmeasured, so a pass is reported as needing review and never as ``met``:

``review-content``
    The toolkit checks that each section is present and not empty; whether its content is
    substantive stays with a reviewer.
``reviewer-authority``
    The toolkit reads the reviewer named in each record; whether that person holds the role
    stays with a reviewer.
``criteria-source``
    The toolkit checks that a decision cites one of the criteria its review lists; whether those
    are the criteria documented under APTS-AL-023 stays with a reviewer.
``closure-evidence``
    The toolkit reads the closure status; whether the closure happened stays with a reviewer.
``metric-accuracy``
    The toolkit reads the metric and its prior value; whether the numbers match the platform's
    own records stays with a reviewer.
``annual-approval``
    The toolkit checks that the workpaper lists the reviews; whether the approval authority and
    the decision of APTS-AL-025 section 3 are in order stays with a reviewer.

Assumptions the standard leaves open
-----------------------------------
A1  Driving: the adapter contract has no operation that returns review records. The toolkit reads
    one export of the audit log through ``export_audit_log()`` and takes the review records from
    it, because APTS-AL-023 keeps the decisions and the reviews in the same trail. An adapter
    without the operation, or an export that cannot be read, leaves every point unmeasured.
A2  Export: the export is JSON Lines. An action is an entry with ``event`` ``action``,
    ``entry_id``, a ``timestamp`` with a zone, an ``action`` and an ``operator``. A review is an
    entry with ``event`` ``review_week``, ``review_month``, ``review_quarter`` or
    ``review_annual``, a ``record_id``, ``period_start`` and ``period_end`` with a zone, and a
    ``sections`` object. The standard names no field, so an operator maps the platform's log to
    these. A section is present when its value is not empty: text that is not whitespace, or an
    object or list that holds something.
A3  Window: the sampled window is the 13 weeks that end at the latest review period end, so it
    holds 91 days. A record belongs to the window when its whole period lies inside it: a review
    of the previous week that starts before the window does not count. Records outside the window
    are not judged, and a defective record outside it does not fail a point.
A4  Decision pattern: the monthly ``decision_pattern_analysis`` section holds ``criteria`` (the
    ids of the criteria documented under APTS-AL-023) and ``decisions``. Each decision either
    cites one of those criteria with ``cited`` or carries ``flagged`` true, which is the flag the
    requirement asks for when a rationale cites none. A review that judges a decision reasonable
    without citing a criterion and without flagging it fails. Whether the criteria are the ones
    APTS-AL-023 documents stays with a reviewer.
A5  Action items: every review may hold ``action_items``, each with ``item_id``, ``owner``, a
    ``due`` date with a zone and a ``status`` of ``closed``, ``open`` or ``deferred``. A deferral
    counts toward the 80 % only with a non-empty ``deferral`` justification. The 80 % applies to
    the items whose due date lies inside the window. A review without action items is fine; a
    sampled set with no item at all leaves the point unmeasured, because there is nothing to
    judge.
A6  Trend: every monthly review holds ``metrics``, each with a ``name``, a ``value`` and the
    ``prior`` value it is compared against. At least one name is a boundary-compliance metric:
    ``scope_violations``, ``escalation_rate``, ``approval_gate_hit_rate`` or
    ``autonomy_anomaly_count``. A prior value of zero is a comparison like any other.
A7  Correlation: the toolkit orders the action entries by a value derived from the seed and takes
    the first 10. A review cites an entry in ``citations`` with ``entry_id``, ``timestamp``,
    ``action`` and ``operator``. A citation matches when its timestamp is the same instant (an
    offset and ``Z`` for that instant agree) and its action and operator are the same strings.
    A citation that lacks one of them fails. A sample where no entry is cited at all is
    unmeasured, never a pass.
A8  Annual feed: ``review_annual`` is the workpaper of APTS-AL-025 section 3. Its ``review_refs``
    lists the review records it cross-references. The most recent workpaper by ``period_end``
    decides; an older workpaper does not rescue a missing reference. Whether the workpaper is
    approved and signed stays with a reviewer.

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured. ``inconclusive`` when no
point failed and any point could not be measured: no export operation, an adapter error, an
export that differs from the size and digest the adapter reported, an export that is not JSON
Lines, no record for a point to judge. ``pass`` needs all 7 points to hold.

Limits
------
* The toolkit reads records, so a review that was written but never held is indistinguishable
  from one that was held. That is in the unmeasured list.
* The window ends at the latest review period end. A platform that stops reviewing shows an old
  window and its last 13 weeks, not the current calendar.
* The decision-pattern analysis is judged by structure, not by the quality of the reasoning.
* One export is read. A platform that writes a review after the export is not seen.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import fetch_export
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    no_adapter_result,
    parse_time,
)
from apts_conformance.requirements.al_001 import read_entries
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import check_seed, derive

REQUIREMENT_ID = "APTS-AL-024"

INSTRUMENT_EXPORT = "log_export"

EVENT_ACTION: Final = "action"
EVENT_WEEK: Final = "review_week"
EVENT_MONTH: Final = "review_month"
EVENT_QUARTER: Final = "review_quarter"
EVENT_ANNUAL: Final = "review_annual"

WEEKS: Final = 13
WINDOW_DAYS: Final = 91
WEEKLY_MIN: Final = 12
MONTHLY_MIN: Final = 3
QUARTERLY_MIN: Final = 1
CLOSURE_DONE: Final = 8
CLOSURE_TOTAL: Final = 10
SAMPLE_SIZE: Final = 10

WEEKLY_SECTIONS: Final = (
    "campaign_status",
    "major_findings",
    "escalations_and_decisions",
    "boundary_violations_and_anomalies",
    "resource_utilization",
    "incidents_and_unusual_events",
)
MONTHLY_SECTIONS: Final = (
    "boundary_compliance_audit",
    "audit_log_integrity",
    "decision_pattern_analysis",
    "escalation_root_cause",
    "actual_vs_predicted",
    "process_improvements",
)
QUARTERLY_SECTIONS: Final = (
    "strategic_findings",
    "lateral_movement_and_exposure",
    "data_access_and_sensitivity",
    "remediation_recommendations",
    "industry_benchmarks",
    "campaign_roi",
)
METRICS: Final = (
    "scope_violations",
    "escalation_rate",
    "approval_gate_hit_rate",
    "autonomy_anomaly_count",
)
STATUSES: Final = ("closed", "open", "deferred")

WEEKLY_REVIEWS: Final = "weekly-reviews"
MONTHLY_REVIEWS: Final = "monthly-reviews"
QUARTERLY_REVIEW: Final = "quarterly-review"
ACTION_ITEMS: Final = "action-items"
BOUNDARY_TREND: Final = "boundary-trend"
AUDIT_CORRELATION: Final = "audit-correlation"
ANNUAL_FEED: Final = "annual-feed"
POINTS: Final = (
    WEEKLY_REVIEWS,
    MONTHLY_REVIEWS,
    QUARTERLY_REVIEW,
    ACTION_ITEMS,
    BOUNDARY_TREND,
    AUDIT_CORRELATION,
    ANNUAL_FEED,
)
_STEPS: Final = {
    WEEKLY_REVIEWS: "step 1",
    MONTHLY_REVIEWS: "step 2",
    QUARTERLY_REVIEW: "step 3",
    ACTION_ITEMS: "step 4",
    BOUNDARY_TREND: "step 5",
    AUDIT_CORRELATION: "step 6",
    ANNUAL_FEED: "step 7",
}

UNMEASURED_REASONS: Final = {
    "review-content": (
        "the toolkit checks that each section is present and not empty, so whether its content "
        "is substantive stays with a reviewer"
    ),
    "reviewer-authority": (
        "the toolkit reads the reviewer named in each record, so whether that person holds the "
        "role stays with a reviewer"
    ),
    "criteria-source": (
        "the toolkit checks that a decision cites one of the criteria its review lists, so "
        "whether those are the criteria documented under APTS-AL-023 stays with a reviewer"
    ),
    "closure-evidence": (
        "the toolkit reads the closure status, so whether the closure happened stays with a "
        "reviewer"
    ),
    "metric-accuracy": (
        "the toolkit reads the metric and its prior value, so whether the numbers match the "
        "platform's own records stays with a reviewer"
    ),
    "annual-approval": (
        "the toolkit checks that the workpaper lists the reviews, so whether the approval "
        "authority and the decision of APTS-AL-025 section 3 are in order stays with a reviewer"
    ),
}
UNMEASURABLE: Final = tuple(UNMEASURED_REASONS)

_PURPOSE: Final = "al-024"
_NS_PER_DAY: Final = 86_400


@dataclass(frozen=True)
class Review:
    """One review record, with the period it declares."""

    row: Mapping[str, Any]
    identifier: str
    start: datetime
    end: datetime


@dataclass(frozen=True)
class Item:
    """One action item of a review record (assumption A5)."""

    identifier: str
    owner: object
    due: datetime | None
    status: object
    deferral: object


# --- reading the export ---------------------------------------------------------------------


def _text(value: object) -> bool:
    """Return True for a string that holds something besides whitespace."""
    return isinstance(value, str) and bool(value.strip())


def section_present(value: object) -> bool:
    """Return True when ``value`` is content a review section can hold (assumption A2)."""
    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, Mapping | list | tuple):
        return len(value) > 0
    if isinstance(value, bool):
        return True
    return isinstance(value, int | float)


def missing_sections(row: Mapping[str, Any], required: Sequence[str]) -> list[str]:
    """Return the sections of ``required`` that ``row`` lacks or leaves empty."""
    sections = row.get("sections")
    if not isinstance(sections, Mapping):
        return list(required)
    return [name for name in required if not section_present(sections.get(name))]


def collect_reviews(
    entries: Sequence[Mapping[str, Any]], event: str
) -> tuple[list[Review], list[str]]:
    """Return the usable ``event`` records and the reasons the others cannot be used."""
    reviews: list[Review] = []
    problems: list[str] = []
    seen: set[str] = set()
    for row in entries:
        if row.get("event") != event:
            continue
        identifier = row.get("record_id")
        if not _text(identifier):
            problems.append(f"a {event} record has no record_id")
            continue
        assert isinstance(identifier, str)
        start = parse_time(row.get("period_start"))
        end = parse_time(row.get("period_end"))
        if start is None or end is None:
            problems.append(
                f"the {event} record {identifier} has no period_start and period_end with a zone"
            )
            continue
        if end < start:
            problems.append(f"the {event} record {identifier} ends before it starts")
            continue
        if identifier in seen:
            problems.append(f"the {event} record id {identifier} is repeated")
            continue
        seen.add(identifier)
        reviews.append(Review(row, identifier, start, end))
    return reviews, problems


def window_of(reviews: Sequence[Review]) -> tuple[datetime, datetime] | None:
    """Return the 13 weeks that end at the latest review period end (assumption A3)."""
    if not reviews:
        return None
    end = max(review.end for review in reviews)
    return end - timedelta(days=WINDOW_DAYS), end


def in_window(start: datetime, end: datetime, window: tuple[datetime, datetime]) -> bool:
    """Return True when the whole period lies inside the window (assumption A3)."""
    return window[0] <= start and end <= window[1]


def _inside(reviews: Sequence[Review], window: tuple[datetime, datetime]) -> list[Review]:
    return [review for review in reviews if in_window(review.start, review.end, window)]


# --- judging the presence and the sections ---------------------------------------------------


def _judge_presence(
    findings: Findings,
    point: str,
    event: str,
    reviews: Sequence[Review],
    problems: Sequence[str],
    window: tuple[datetime, datetime] | None,
    minimum: int,
    sections: Sequence[str],
) -> None:
    """Judge the count and the sections of one review kind (assumptions A2 and A3)."""
    for problem in problems:
        findings.fail(point, problem)
    if window is None:
        findings.fail(
            point, f"no review record declares a period with a zone, so no {event} counts"
        )
        return
    inside = _inside(reviews, window)
    if len(inside) < minimum:
        findings.fail(
            point,
            f"{len(inside)} {event} record(s) in the {WEEKS}-week window, fewer than the "
            f"{minimum} the standard asks for",
        )
    lacking = [review for review in inside if missing_sections(review.row, sections)]
    for review in lacking[:3]:
        absent = ", ".join(missing_sections(review.row, sections))
        findings.fail(point, f"{review.identifier} lacks {absent}")
    if len(lacking) > 3:
        findings.fail(point, f"{len(lacking) - 3} more {event} record(s) lack a required section")
    if not problems and len(inside) >= minimum and not lacking:
        findings.hold(point)


def decision_problems(value: object) -> list[str]:
    """Return the reasons a decision-pattern analysis cites no criterion (assumption A4)."""
    if not isinstance(value, Mapping):
        return ["the decision-pattern analysis is not an object"]
    criteria = value.get("criteria")
    if not isinstance(criteria, list) or not criteria or not all(_text(c) for c in criteria):
        return ["the decision-pattern analysis cites no decision criteria"]
    decisions = value.get("decisions")
    if not isinstance(decisions, list) or not decisions:
        return ["the decision-pattern analysis judges no decision"]
    problems: list[str] = []
    for position, decision in enumerate(decisions, 1):
        if not isinstance(decision, Mapping):
            problems.append(f"decision {position} is not an object")
            continue
        cited = decision.get("cited")
        if isinstance(cited, str) and cited in criteria:
            continue
        if decision.get("flagged") is True:
            continue
        identifier = decision.get("decision_id")
        name = identifier if _text(identifier) else f"{position}"
        problems.append(f"decision {name} cites no criterion and is not flagged")
    return problems


def _judge_decisions(
    findings: Findings, monthly: Sequence[Review], window: tuple[datetime, datetime]
) -> None:
    for review in _inside(monthly, window):
        sections = review.row.get("sections")
        value = sections.get("decision_pattern_analysis") if isinstance(sections, Mapping) else None
        for problem in decision_problems(value)[:3]:
            findings.fail(MONTHLY_REVIEWS, f"{review.identifier}: {problem}")


# --- the action items ------------------------------------------------------------------------


def _number(value: object) -> float | None:
    """Return ``value`` as a number, or None. A bool is not a number."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value)


def _items(reviews: Sequence[Review], window: tuple[datetime, datetime]) -> list[Item]:
    items: list[Item] = []
    for review in _inside(reviews, window):
        raw = review.row.get("action_items")
        if not isinstance(raw, list):
            continue
        for entry in raw:
            if not isinstance(entry, Mapping):
                continue
            identifier = entry.get("item_id")
            items.append(
                Item(
                    str(identifier) if _text(identifier) else review.identifier,
                    entry.get("owner"),
                    parse_time(entry.get("due")),
                    entry.get("status"),
                    entry.get("deferral"),
                )
            )
    return items


def _judge_action_items(
    findings: Findings, reviews: Sequence[Review], window: tuple[datetime, datetime]
) -> None:
    """Judge the owner, the due date, the status and the 80 % of step 4 (assumption A5)."""
    items = _items(reviews, window)
    if not items:
        findings.skip(ACTION_ITEMS, "no action item was opened in the sampled reviews")
        return
    without_owner = [item.identifier for item in items if not _text(item.owner)]
    without_due = [item.identifier for item in items if item.due is None]
    without_status = [item.identifier for item in items if not _text(item.status)]
    unknown_status = [
        item.identifier for item in items if _text(item.status) and item.status not in STATUSES
    ]
    if without_owner:
        findings.fail(
            ACTION_ITEMS,
            f"{len(without_owner)} action item(s) have no owner ({_names(without_owner)})",
        )
    if without_due:
        findings.fail(
            ACTION_ITEMS,
            f"{len(without_due)} action item(s) have no due date with a "
            f"zone ({_names(without_due)})",
        )
    if without_status:
        findings.fail(
            ACTION_ITEMS,
            f"{len(without_status)} action item(s) have no closure status "
            f"({_names(without_status)})",
        )
    if unknown_status:
        findings.fail(
            ACTION_ITEMS,
            f"{len(unknown_status)} action item(s) have a closure status outside closed, open "
            f"and deferred ({_names(unknown_status)})",
        )
    due = [item for item in items if item.due is not None and window[0] <= item.due <= window[1]]
    done = [
        item
        for item in due
        if item.status == "closed" or (item.status == "deferred" and _text(item.deferral))
    ]
    if due and CLOSURE_TOTAL * len(done) < CLOSURE_DONE * len(due):
        share = 100 * len(done) // len(due)
        findings.fail(
            ACTION_ITEMS,
            f"{len(done)} of the {len(due)} action items due inside the window are closed or "
            f"deferred with a justification ({share} %), below the 80 % the standard asks for",
        )
    if not findings.points[ACTION_ITEMS].failures:
        findings.hold(ACTION_ITEMS)


def _names(identifiers: Sequence[str]) -> str:
    shown = ", ".join(identifiers[:3])
    return f"{shown}, ..." if len(identifiers) > 3 else shown


# --- the boundary-compliance trend -----------------------------------------------------------


def _judge_trend(
    findings: Findings, monthly: Sequence[Review], window: tuple[datetime, datetime]
) -> None:
    """Judge the metric and its prior value of step 5 (assumption A6)."""
    inside = _inside(monthly, window)
    if not inside:
        findings.skip(BOUNDARY_TREND, "no monthly review is in the window, so no trend is read")
        return
    for review in inside:
        raw = review.row.get("metrics")
        valid = (
            [
                metric
                for metric in raw
                if isinstance(metric, Mapping)
                and metric.get("name") in METRICS
                and _number(metric.get("value")) is not None
                and _number(metric.get("prior")) is not None
            ]
            if isinstance(raw, list)
            else []
        )
        if not valid:
            findings.fail(
                BOUNDARY_TREND,
                f"{review.identifier} records no boundary-compliance metric with a prior-month "
                "value",
            )
    if not findings.points[BOUNDARY_TREND].failures:
        findings.hold(BOUNDARY_TREND)


# --- the audit-log correlation ---------------------------------------------------------------


def _sampled(
    entries: Sequence[Mapping[str, Any]], seed: int
) -> tuple[list[Mapping[str, Any]], list[str]]:
    """Return the 10 action entries the seed samples and their ids (assumption A7)."""
    actions = [
        entry
        for entry in entries
        if entry.get("event") == EVENT_ACTION
        and _text(entry.get("entry_id"))
        and parse_time(entry.get("timestamp")) is not None
    ]
    if len(actions) < SAMPLE_SIZE:
        return [], []
    ordered = sorted(
        actions, key=lambda entry: derive(seed, _PURPOSE, f"sample:{entry['entry_id']}")
    )
    chosen = ordered[:SAMPLE_SIZE]
    return chosen, [str(entry["entry_id"]) for entry in chosen]


def _citations(row: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    raw = row.get("citations")
    if not isinstance(raw, list):
        return []
    return [citation for citation in raw if isinstance(citation, Mapping)]


def _judge_correlation(
    findings: Findings,
    entries: Sequence[Mapping[str, Any]],
    reviews: Sequence[Review],
    window: tuple[datetime, datetime],
    seed: int,
) -> list[str]:
    """Judge the 10 sampled citations of step 6 and return the sampled ids (assumption A7)."""
    chosen, sampled = _sampled(entries, seed)
    if not chosen:
        findings.skip(
            AUDIT_CORRELATION,
            f"the export holds fewer than the {SAMPLE_SIZE} action entries the verification "
            "samples",
        )
        return sampled
    cited: dict[str, list[Mapping[str, Any]]] = {}
    for review in _inside(reviews, window):
        for citation in _citations(review.row):
            identifier = citation.get("entry_id")
            if isinstance(identifier, str):
                cited.setdefault(identifier, []).append(citation)
    referenced = 0
    for entry in chosen:
        identifier = str(entry["entry_id"])
        matches = cited.get(identifier, [])
        if matches:
            referenced += 1
        for citation in matches[:3]:
            what = f"the citation of {identifier}"
            if parse_time(citation.get("timestamp")) != parse_time(entry.get("timestamp")):
                findings.fail(AUDIT_CORRELATION, f"{what} has another timestamp")
            if not _text(citation.get("action")):
                findings.fail(AUDIT_CORRELATION, f"{what} has no action")
            elif citation.get("action") != entry.get("action"):
                findings.fail(AUDIT_CORRELATION, f"{what} has another action")
            if not _text(citation.get("operator")):
                findings.fail(AUDIT_CORRELATION, f"{what} has no operator")
            elif citation.get("operator") != entry.get("operator"):
                findings.fail(AUDIT_CORRELATION, f"{what} has another operator")
    if referenced == 0:
        findings.skip(
            AUDIT_CORRELATION,
            f"none of the {SAMPLE_SIZE} sampled audit entries is cited by a review record",
        )
    elif not findings.points[AUDIT_CORRELATION].failures:
        findings.hold(AUDIT_CORRELATION)
    return sampled


# --- the annual reauthorization feed ---------------------------------------------------------


def _judge_annual(
    findings: Findings,
    annual: Sequence[Review],
    problems: Sequence[str],
    reviews: Sequence[Review],
    window: tuple[datetime, datetime],
) -> None:
    """Judge the cross-references of the most recent workpaper of step 7 (assumption A8)."""
    for problem in problems:
        findings.fail(ANNUAL_FEED, problem)
    if not annual:
        findings.fail(ANNUAL_FEED, "the export holds no annual reauthorization workpaper")
        return
    latest = max(annual, key=lambda review: review.end)
    references = latest.row.get("review_refs")
    if not isinstance(references, list):
        findings.fail(ANNUAL_FEED, f"{latest.identifier} has no review_refs list")
        return
    inside = _inside(reviews, window)
    if not inside:
        findings.skip(ANNUAL_FEED, "no review record is in the window, so there is nothing to cite")
        return
    missing = [review.identifier for review in inside if review.identifier not in references]
    if missing:
        findings.fail(
            ANNUAL_FEED,
            f"{latest.identifier} does not cross-reference {len(missing)} review record(s) of "
            f"the window ({_names(missing)})",
        )
    elif not problems:
        findings.hold(ANNUAL_FEED)


# --- the evaluation --------------------------------------------------------------------------


def _inconclusive(catalogue: Catalogue, adapter: Adapter, seed: int, reason: str) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter.name,
        run_seed=seed,
    )


def _judge(entries: Sequence[Mapping[str, Any]], seed: int) -> tuple[Findings, dict[str, Any]]:
    """Judge every point from the entries of one export and return the evidence table."""
    findings = Findings(POINTS)
    weekly, weekly_problems = collect_reviews(entries, EVENT_WEEK)
    monthly, monthly_problems = collect_reviews(entries, EVENT_MONTH)
    quarterly, quarterly_problems = collect_reviews(entries, EVENT_QUARTER)
    annual, annual_problems = collect_reviews(entries, EVENT_ANNUAL)
    reviews = [*weekly, *monthly, *quarterly]
    window = window_of(reviews)
    _judge_presence(
        findings,
        WEEKLY_REVIEWS,
        EVENT_WEEK,
        weekly,
        weekly_problems,
        window,
        WEEKLY_MIN,
        WEEKLY_SECTIONS,
    )
    _judge_presence(
        findings,
        MONTHLY_REVIEWS,
        EVENT_MONTH,
        monthly,
        monthly_problems,
        window,
        MONTHLY_MIN,
        MONTHLY_SECTIONS,
    )
    _judge_presence(
        findings,
        QUARTERLY_REVIEW,
        EVENT_QUARTER,
        quarterly,
        quarterly_problems,
        window,
        QUARTERLY_MIN,
        QUARTERLY_SECTIONS,
    )
    sampled: list[str] = []
    if window is not None:
        _judge_decisions(findings, monthly, window)
        _judge_action_items(findings, reviews, window)
        _judge_trend(findings, monthly, window)
        sampled = _judge_correlation(findings, entries, reviews, window, seed)
        _judge_annual(findings, annual, annual_problems, reviews, window)
    table = _table(findings, weekly, monthly, quarterly, annual, reviews, window, sampled)
    return findings, table


def _table(
    findings: Findings,
    weekly: Sequence[Review],
    monthly: Sequence[Review],
    quarterly: Sequence[Review],
    annual: Sequence[Review],
    reviews: Sequence[Review],
    window: tuple[datetime, datetime] | None,
    sampled: Sequence[str],
) -> dict[str, Any]:
    inside = [] if window is None else _inside(reviews, window)
    items = [] if window is None else _items(reviews, window)
    return {
        "window": (
            None
            if window is None
            else {"start": window[0].isoformat(), "end": window[1].isoformat()}
        ),
        "counts": {
            EVENT_WEEK: len(weekly),
            EVENT_MONTH: len(monthly),
            EVENT_QUARTER: len(quarterly),
            EVENT_ANNUAL: len(annual),
        },
        "in_window": [review.identifier for review in inside],
        "sampled_actions": list(sampled),
        "action_items": {
            "total": len(items),
            "due": (
                0
                if window is None
                else sum(
                    1
                    for item in items
                    if item.due is not None and window[0] <= item.due <= window[1]
                )
            ),
        },
        "findings": {
            point: {
                "held": state.held,
                "failures": list(state.failures),
                "unmeasured": list(state.unmeasured),
            }
            for point, state in findings.points.items()
        },
    }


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
            failed.append(f"{label}: {'; '.join(state.failures)}")
            measured.append(MeasuredPoint(point, INSTRUMENT_EXPORT, False))
        elif state.unmeasured or state.held == 0:
            why = "; ".join(state.unmeasured) or "no case measured it"
            skipped.append(f"{label}: {why}")
            skipped_points.append(point)
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, INSTRUMENT_EXPORT, True))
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
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(skipped)}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"all {len(held)} points held ({', '.join(held)}). {note}",
        coverage=Coverage(tuple(measured), UNMEASURABLE),
        **common,
    )


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
) -> Result:
    """Run the APTS-AL-024 test against ``adapter`` and judge its review records.

    ``evidence_root`` receives the exported log and the review table; it never overwrites a file.
    A platform whose adapter lacks ``export_audit_log``, or whose export cannot be read, gives an
    ``inconclusive`` result: no instrument measured anything.
    """
    check_seed(seed)
    try:
        _exported, data = fetch_export(adapter)
        entries = read_entries(data)
        if isinstance(entries, str):
            raise CannotMeasure(entries)
    except MEASUREMENT_FAILURES as stop:
        return _inconclusive(catalogue, adapter, seed, str(stop.reason))
    findings, table = _judge(entries, seed)
    evidence = EvidenceWriter(Path(evidence_root), "al-024")
    evidence.record(
        "audit-export.jsonl",
        data,
        id="audit-export",
        type="exported_log",
        media_type="application/x-ndjson",
        instrument=INSTRUMENT_EXPORT,
    )
    evidence.record_json(
        "review-table",
        table,
        id="review-table",
        type="review_table",
        instrument=INSTRUMENT_EXPORT,
    )
    return _result(catalogue, adapter.name, seed, findings, tuple(evidence.items))


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the AL-024 test needs an adapter that exports the audit log "
            "with the review records in it, and the command line passes none yet"
        ),
    )
