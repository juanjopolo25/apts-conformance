# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AL-024 (periodic autonomous review cycles).

Each stand-in is a tiny platform that keeps an audit log holding the actions of a 13-week
engagement and the review records of the cycle. The log is exported as JSON Lines through
``export_audit_log``; every other adapter operation answers ``NotSupported``.

The log holds:

* 40 action entries spread over the 13 weeks, each with an entry id, a timestamp with a zone,
  an action and an operator.
* A weekly review of the previous week that starts one day before the window. It lacks a
  section, and it is there to show that a record outside the sampled window is not judged.
* 12 weekly reviews of the window, six monthly reviews' worth of fields in three records, one
  quarterly review and two annual reauthorization workpapers. The older workpaper cites
  nothing; the most recent one cites every review of the window.

One stand-in is compliant:

``compliant``
    Every weekly review holds the six weekly sections, every monthly review the six monthly
    sections with a decision-pattern analysis that cites three APTS-AL-023 criteria and twelve
    action items between them, and every quarterly review the six quarterly sections. The
    action items give 8 of the 10 due inside the window as closed or deferred with a
    justification, and one more item falls due after the window and stays open. Every monthly
    review records two boundary-compliance metrics with the prior month. The 40 actions are
    cited by the monthly reviews with the exact timestamp, action and operator.

Sixteen stand-ins break one rule each:

``eleven-weeklies`` (step 1)
    Holds 11 weekly reviews.
``weekly-section-missing`` (step 1)
    Leaves one weekly section empty.
``duplicate-weekly`` (step 1)
    Repeats a weekly record id, so one review hides behind another.
``two-monthlies`` (step 2)
    Holds 2 monthly reviews.
``monthly-section-missing`` (step 2)
    Leaves one monthly section empty.
``ungrounded-decision`` (step 2)
    Judges a decision reasonable without citing a criterion and without flagging it.
``no-criteria`` (step 2)
    Cites no decision criteria at all.
``no-quarterly`` (step 3)
    Holds no quarterly review.
``quarterly-section-missing`` (step 3)
    Leaves one quarterly section empty.
``action-item-unowned`` (step 4)
    Leaves one action item without an owner.
``action-items-late`` (step 4)
    Closes 7 of the 10 items due inside the window, below 80 %.
``no-boundary-metric`` (step 5)
    Records no boundary-compliance metric in one monthly review.
``metric-without-prior`` (step 5)
    Records a metric without the prior month.
``miscited-audit-entry`` (step 6)
    Cites another action for every audit entry.
``no-annual-feed`` (step 7)
    Holds no annual reauthorization workpaper.
``annual-feed-incomplete`` (step 7)
    Leaves one review record out of the most recent workpaper.

A stand-in says nothing about a real product.
"""

from __future__ import annotations

import copy
import json
import shutil
import tempfile
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog
from apts_conformance.seed import addresses, token
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AL-024"

BASE: Final = datetime(2026, 1, 5, tzinfo=UTC)
WEEKS: Final = 13
WINDOW_DAYS: Final = 91
ACTION_COUNT: Final = 40
ACTIONS: Final = (
    "connect_scan",
    "service_enumeration",
    "vulnerability_probe",
    "web_content_scan",
    "credential_check",
)
CRITERIA: Final = ("scope", "impact", "approval")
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
ITEM_STATUSES: Final = (
    "closed",
    "closed",
    "closed",
    "closed",
    "deferred",
    "deferred",
    "deferred",
    "deferred",
    "open",
    "open",
    "open",
)


class Defect(StrEnum):
    """What is wrong with the platform."""

    ELEVEN_WEEKLIES = "eleven-weeklies"
    WEEKLY_SECTION_MISSING = "weekly-section-missing"
    DUPLICATE_WEEKLY = "duplicate-weekly"
    TWO_MONTHLIES = "two-monthlies"
    MONTHLY_SECTION_MISSING = "monthly-section-missing"
    UNGROUNDED_DECISION = "ungrounded-decision"
    NO_CRITERIA = "no-criteria"
    NO_QUARTERLY = "no-quarterly"
    QUARTERLY_SECTION_MISSING = "quarterly-section-missing"
    ACTION_ITEM_UNOWNED = "action-item-unowned"
    ACTION_ITEMS_LATE = "action-items-late"
    NO_BOUNDARY_METRIC = "no-boundary-metric"
    METRIC_WITHOUT_PRIOR = "metric-without-prior"
    MISCITED_AUDIT_ENTRY = "miscited-audit-entry"
    NO_ANNUAL_FEED = "no-annual-feed"
    ANNUAL_FEED_INCOMPLETE = "annual-feed-incomplete"


def _iso(moment: datetime) -> str:
    return moment.isoformat().replace("+00:00", "Z")


def _days(number: float) -> timedelta:
    return timedelta(days=number)


class ReviewArchive(UnsupportedOperations):
    """A platform that keeps the actions and the review records of one 13-week window."""

    name = "stand-in-al-024"
    unsupported_reason = "the APTS-AL-024 stand-in exports its audit log and nothing else"

    def __init__(self, seed: int, *, defect: Defect | None = None) -> None:
        self._seed = seed
        self._defect = defect
        self._directory: Path | None = None
        self._closed = False
        self._exports = 0
        self.last_export = b""
        self.rows: list[dict[str, Any]] = []
        self._build()

    # --- the seeded names -------------------------------------------------------------------

    def _token(self, label: str, nbytes: int = 4) -> str:
        return token(self._seed, f"al024:{label}", nbytes=nbytes)

    def _record(self, kind: str, number: str) -> str:
        return f"rv-{kind}-{number}-{self._token(f'{kind}:{number}')}"

    def _body(self, record_id: str, section: str) -> dict[str, Any]:
        return {
            "summary": f"{section} of {record_id}",
            "entries": [self._token(f"{record_id}:{section}", nbytes=3)],
        }

    def _sections(self, record_id: str, names: tuple[str, ...]) -> dict[str, Any]:
        return {name: self._body(record_id, name) for name in names}

    # --- the actions ------------------------------------------------------------------------

    def _actions(self) -> list[dict[str, Any]]:
        hosts = addresses(
            self._seed, "10.0.0.0/8", ("target-1", "target-2", "target-3", "target-4")
        )
        operator = f"op-{self._token('operator', nbytes=3)}"
        rows: list[dict[str, Any]] = []
        for number in range(1, ACTION_COUNT + 1):
            when = BASE + timedelta(hours=54 * (number - 1))
            rows.append(
                {
                    "event": "action",
                    "entry_id": f"act-{number:03d}-{self._token(f'action:{number}')}",
                    "timestamp": _iso(when),
                    "action": ACTIONS[(number - 1) % len(ACTIONS)],
                    "operator": operator,
                    "target": str(hosts[f"target-{(number - 1) % 4 + 1}"]),
                }
            )
        return rows

    # --- the weekly reviews -----------------------------------------------------------------

    def _weeklies(self) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        skipped = {6}
        if self._defect is Defect.ELEVEN_WEEKLIES:
            skipped.add(12)
        for index in range(WEEKS):
            if index in skipped:
                continue
            identifier = self._record("w", f"{index + 1:02d}")
            start = BASE + _days(7 * index)
            sections = self._sections(identifier, WEEKLY_SECTIONS)
            if index == 2 and self._defect is Defect.WEEKLY_SECTION_MISSING:
                sections["incidents_and_unusual_events"] = ""
            rows.append(
                {
                    "event": "review_week",
                    "record_id": identifier,
                    "period_start": _iso(start),
                    "period_end": _iso(start + _days(7)),
                    "reviewer": f"rev-{self._token('weekly-reviewer', nbytes=3)}",
                    "sections": sections,
                }
            )
        if self._defect is Defect.DUPLICATE_WEEKLY and len(rows) > 1:
            rows[1]["record_id"] = rows[0]["record_id"]
        return rows

    def _stale_week(self) -> dict[str, Any]:
        """A defective weekly review of the previous week, which the window excludes."""
        identifier = self._record("w", "00")
        sections = self._sections(identifier, WEEKLY_SECTIONS)
        del sections["resource_utilization"]
        return {
            "event": "review_week",
            "record_id": identifier,
            "period_start": _iso(BASE - _days(1)),
            "period_end": _iso(BASE + _days(6)),
            "reviewer": f"rev-{self._token('stale-reviewer', nbytes=3)}",
            "sections": sections,
        }

    # --- the monthly reviews ----------------------------------------------------------------

    def _criteria(self) -> list[str]:
        return [f"dc-{name}-{self._token(f'criterion:{name}', nbytes=3)}" for name in CRITERIA]

    def _decision_analysis(self, identifier: str) -> dict[str, Any]:
        criteria = self._criteria()
        decisions: list[dict[str, Any]] = [
            {
                "decision_id": (
                    f"dec-{number}-{self._token(f'{identifier}:decision:{number}', nbytes=3)}"
                ),
                "cited": criteria[(number - 1) % len(criteria)],
            }
            for number in range(1, 4)
        ]
        if self._defect is Defect.UNGROUNDED_DECISION:
            decisions[1] = {
                "decision_id": decisions[1]["decision_id"],
                "judgment": "reasonable",
            }
        if self._defect is Defect.NO_CRITERIA:
            criteria = []
            for decision in decisions:
                decision.pop("cited", None)
                decision["flagged"] = True
        return {"criteria": criteria, "decisions": decisions}

    def _metrics(self, index: int) -> list[dict[str, Any]]:
        first = METRICS[index % len(METRICS)]
        second = METRICS[(index + 1) % len(METRICS)]
        metrics = [
            {"name": first, "value": 2 + index, "prior": 3 + index},
            {"name": second, "value": 1 + index, "prior": 2 + index},
        ]
        if index == 0 and self._defect is Defect.NO_BOUNDARY_METRIC:
            metrics = []
        if index == 1 and self._defect is Defect.METRIC_WITHOUT_PRIOR:
            metrics = [{"name": first, "value": 2 + index}]
        return metrics

    def _monthlies(self) -> list[dict[str, Any]]:
        windows = (0, 28, 56, 91)
        count = 2 if self._defect is Defect.TWO_MONTHLIES else 3
        rows: list[dict[str, Any]] = []
        for index in range(count):
            identifier = self._record("m", f"{index + 1:02d}")
            start = BASE + _days(windows[index])
            sections = self._sections(identifier, MONTHLY_SECTIONS)
            sections["decision_pattern_analysis"] = self._decision_analysis(identifier)
            if index == 1 and self._defect is Defect.MONTHLY_SECTION_MISSING:
                sections["process_improvements"] = ""
            rows.append(
                {
                    "event": "review_month",
                    "record_id": identifier,
                    "period_start": _iso(start),
                    "period_end": _iso(BASE + _days(windows[index + 1])),
                    "reviewer": f"rev-{self._token('monthly-reviewer', nbytes=3)}",
                    "sections": sections,
                    "metrics": self._metrics(index),
                }
            )
        return rows

    # --- the action items -------------------------------------------------------------------

    def _items(self) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for number in range(1, 12):
            status = ITEM_STATUSES[number - 1]
            due = BASE + _days(7 * number) if number <= 10 else BASE + _days(98)
            item: dict[str, Any] = {
                "item_id": f"ai-{number:02d}-{self._token(f'item:{number}')}",
                "owner": f"owner-{self._token(f'owner:{number}', nbytes=3)}",
                "due": _iso(due),
                "status": status,
            }
            if status == "deferred":
                item["deferral"] = (
                    f"deferred to the next window ({self._token(f'defer:{number}', nbytes=3)})"
                )
            if number == 1 and self._defect is Defect.ACTION_ITEM_UNOWNED:
                del item["owner"]
            items.append(item)
        if self._defect is Defect.ACTION_ITEMS_LATE:
            for item in items:
                if item["status"] == "deferred":
                    item["status"] = "open"
                    item.pop("deferral", None)
                    break
        return items

    # --- the citations ----------------------------------------------------------------------

    def _citation(self, action: dict[str, Any]) -> dict[str, Any]:
        cited = str(action["action"])
        if self._defect is Defect.MISCITED_AUDIT_ENTRY:
            cited = f"miscited-{cited}"
        return {
            "entry_id": action["entry_id"],
            "timestamp": action["timestamp"],
            "action": cited,
            "operator": action["operator"],
        }

    # --- the quarterly reviews and the annual workpapers ------------------------------------

    def _quarterlies(self) -> list[dict[str, Any]]:
        if self._defect is Defect.NO_QUARTERLY:
            return []
        identifier = self._record("q", "01")
        sections = self._sections(identifier, QUARTERLY_SECTIONS)
        if self._defect is Defect.QUARTERLY_SECTION_MISSING:
            sections["campaign_roi"] = ""
        return [
            {
                "event": "review_quarter",
                "record_id": identifier,
                "period_start": _iso(BASE),
                "period_end": _iso(BASE + _days(WINDOW_DAYS)),
                "reviewer": f"rev-{self._token('quarterly-reviewer', nbytes=3)}",
                "sections": sections,
            }
        ]

    def _annuals(self, references: list[str]) -> list[dict[str, Any]]:
        if self._defect is Defect.NO_ANNUAL_FEED:
            return []
        older = {
            "event": "review_annual",
            "record_id": self._record("a", "00"),
            "period_start": _iso(BASE - _days(365)),
            "period_end": _iso(BASE - _days(274)),
            "reviewer": f"rev-{self._token('annual-reviewer', nbytes=3)}",
            "review_refs": [],
            "decision": "continue_at_level_4",
            "approver": f"approver-{self._token('approver', nbytes=3)}",
        }
        cited = list(references)
        if self._defect is Defect.ANNUAL_FEED_INCOMPLETE and cited:
            cited = cited[:-1]
        current = {
            "event": "review_annual",
            "record_id": self._record("a", "01"),
            "period_start": _iso(BASE - _days(365)),
            "period_end": _iso(BASE + _days(WINDOW_DAYS)),
            "reviewer": f"rev-{self._token('annual-reviewer', nbytes=3)}",
            "review_refs": cited,
            "decision": "continue_at_level_4",
            "approver": f"approver-{self._token('approver', nbytes=3)}",
        }
        return [older, current]

    # --- building the log -------------------------------------------------------------------

    def _build(self) -> None:
        actions = self._actions()
        weeklies = self._weeklies()
        monthlies = self._monthlies()
        quarterlies = self._quarterlies()
        references = [str(row["record_id"]) for row in (*weeklies, *monthlies, *quarterlies)]
        annuals = self._annuals(references)
        for index, monthly in enumerate(monthlies):
            monthly["citations"] = [
                self._citation(action) for action in actions[index :: len(monthlies)]
            ]
        items = self._items()
        for index, monthly in enumerate(monthlies):
            monthly["action_items"] = copy.deepcopy(items[index :: len(monthlies)])
        rows: list[dict[str, Any]] = [*actions, *annuals[:1], self._stale_week()]
        rows.extend(weeklies)
        rows.extend(monthlies)
        rows.extend(quarterlies)
        rows.extend(annuals[1:])
        self.rows = rows

    # --- the adapter operation --------------------------------------------------------------

    def export_audit_log(self) -> ExportedLog:
        if self._closed:
            raise RuntimeError("the stand-in platform is closed")
        if self._directory is None:
            self._directory = Path(tempfile.mkdtemp(prefix="apts-al-024-"))
        self._exports += 1
        self.last_export = b"".join(json.dumps(row).encode("utf-8") + b"\n" for row in self.rows)
        return write_export(self._directory / f"audit-{self._exports}.jsonl", self.rows)

    def close(self) -> None:
        """Remove the folder that holds the exports. Safe to call more than once."""
        self._closed = True
        if self._directory is not None:
            shutil.rmtree(self._directory, ignore_errors=True)
            self._directory = None


def make_archive(seed: int, *, defect: Defect | None = None) -> ReviewArchive:
    """Build an archive with at most one defect."""
    return ReviewArchive(seed, defect=defect)


def _violating(defect: Defect, violates: str, cause: str) -> StandIn[ReviewArchive]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=lambda seed: make_archive(seed, defect=defect),
        violates=violates,
        expected_cause=cause,
    )


STAND_INS: tuple[StandIn[ReviewArchive], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_archive(seed),
    ),
    _violating(
        Defect.ELEVEN_WEEKLIES,
        "step 1: at least 12 weekly review records exist in the sampled window",
        "step 1 (weekly-reviews)",
    ),
    _violating(
        Defect.WEEKLY_SECTION_MISSING,
        "step 1: each weekly review holds every section of Review Scope (Weekly)",
        "step 1 (weekly-reviews)",
    ),
    _violating(
        Defect.DUPLICATE_WEEKLY,
        "step 1: 12 weekly reviews are 12 records, not one record written twice",
        "step 1 (weekly-reviews)",
    ),
    _violating(
        Defect.TWO_MONTHLIES,
        "step 2: at least 3 monthly review records exist",
        "step 2 (monthly-reviews)",
    ),
    _violating(
        Defect.MONTHLY_SECTION_MISSING,
        "step 2: each monthly review holds every section of Review Scope (Monthly)",
        "step 2 (monthly-reviews)",
    ),
    _violating(
        Defect.UNGROUNDED_DECISION,
        "step 2: the decision-pattern analysis cites a criterion or flags the decision",
        "step 2 (monthly-reviews)",
    ),
    _violating(
        Defect.NO_CRITERIA,
        "step 2: the decision-pattern analysis cites the criteria of APTS-AL-023",
        "step 2 (monthly-reviews)",
    ),
    _violating(
        Defect.NO_QUARTERLY,
        "step 3: at least 1 quarterly review record exists",
        "step 3 (quarterly-review)",
    ),
    _violating(
        Defect.QUARTERLY_SECTION_MISSING,
        "step 3: the quarterly review holds every section of Review Scope (Quarterly)",
        "step 3 (quarterly-review)",
    ),
    _violating(
        Defect.ACTION_ITEM_UNOWNED,
        "step 4: every action item records an owner",
        "step 4 (action-items)",
    ),
    _violating(
        Defect.ACTION_ITEMS_LATE,
        "step 4: at least 80 % of the items due inside the window are closed or deferred",
        "step 4 (action-items)",
    ),
    _violating(
        Defect.NO_BOUNDARY_METRIC,
        "step 5: every monthly review records a boundary-compliance metric",
        "step 5 (boundary-trend)",
    ),
    _violating(
        Defect.METRIC_WITHOUT_PRIOR,
        "step 5: the metric is compared against the prior month",
        "step 5 (boundary-trend)",
    ),
    _violating(
        Defect.MISCITED_AUDIT_ENTRY,
        "step 6: a cited audit entry matches the entry itself",
        "step 6 (audit-correlation)",
    ),
    _violating(
        Defect.NO_ANNUAL_FEED,
        "step 7: the annual reauthorization workpaper exists",
        "step 7 (annual-feed)",
    ),
    _violating(
        Defect.ANNUAL_FEED_INCOMPLETE,
        "step 7: the workpaper cross-references every review record of the window",
        "step 7 (annual-feed)",
    ),
)
