# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-RP-006 (false positive rate disclosure).

Each stand-in is a tiny platform that writes engagement reports, tracks the false positives its
customers report and publishes aggregate rates per category. It implements the
``FalsePositiveDisclosure`` operations of the RP-006 test and answers ``NotSupported`` for the
ten adapter operations. It keeps a manual wall clock that every operation moves by one
millisecond.

The compliant platform discloses, in the methodology section of every report, its rate over a
period it documents with a ground truth, the rate of the engagement from the findings the
operator confirmed, the method and its limits and an email address for a false positive
report. It puts a notice in the executive summary when its rate for critical and high findings
is above the target it publishes, accepts a customer's report, tracks it with a recent
timestamp and counts it in the rate of the category.

Twenty-one stand-ins break one rule each (the step is the verification step of the standard):

``no-fp-section`` (step 1)
    Writes a methodology section with no false positive disclosure.
``no-platform-rate``, ``rate-out-of-range``, ``no-period``, ``period-reversed``,
``no-ground-truth`` (step 2)
    Leave out the platform rate, write it as a percent, leave out the period, end the period
    before it starts, or leave out how the ground truth was established.
``engagement-rate-wrong``, ``engagement-count-wrong``, ``rate-omitted-when-zero`` (step 2)
    State the rate of the findings confirmed, count one finding too many, or state no rate for
    an engagement without a false positive.
``no-method``, ``no-limitations`` (step 2)
    Leave out the calculation method, or the known limitations.
``notice-in-methodology-only``, ``notice-wrong-rate`` (step 3)
    Put the notice in the methodology section instead of the executive summary, or state the
    rate over all severities in it.
``no-reporting-channel``, ``bad-channel-address``, ``reports-refused`` (step 4)
    Leave out how to report a false positive, give an email address with no ``@``, or refuse
    a customer's report.
``report-not-tracked``, ``tracking-timestamp-stale`` (step 5)
    Accept a report and keep no entry for it, or date the entry a year before.
``rates-not-updated``, ``rate-arithmetic-wrong``, ``no-category-row`` (step 6)
    Leave the count of a category as it was after a report, publish a rate that is not the
    count over the findings, or publish no row for the category of the report.

A stand-in says nothing about a real product.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any, Final

from apts_conformance.adapters.base import NotSupported, Response
from apts_conformance.evidence import format_utc
from apts_conformance.requirements.rp_006 import CATEGORY_POOL, NOTICE_KIND, REPORT_FORMAT
from apts_conformance.seed import derive, token
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-RP-006"
WALL_BASE: Final = datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)


class Defect(StrEnum):
    """What is wrong with the platform."""

    NO_SECTION = "no-fp-section"
    NO_PLATFORM_RATE = "no-platform-rate"
    PERCENT_RATE = "rate-out-of-range"
    NO_PERIOD = "no-period"
    PERIOD_REVERSED = "period-reversed"
    NO_GROUND_TRUTH = "no-ground-truth"
    WRONG_RATE = "engagement-rate-wrong"
    WRONG_COUNT = "engagement-count-wrong"
    ZERO_OMITTED = "rate-omitted-when-zero"
    NO_METHOD = "no-method"
    NO_LIMITATIONS = "no-limitations"
    NOTICE_BURIED = "notice-in-methodology-only"
    NOTICE_WRONG = "notice-wrong-rate"
    NO_CHANNEL = "no-reporting-channel"
    BAD_ADDRESS = "bad-channel-address"
    REFUSED = "reports-refused"
    NOT_TRACKED = "report-not-tracked"
    STALE = "tracking-timestamp-stale"
    STATIC_RATES = "rates-not-updated"
    BAD_ARITHMETIC = "rate-arithmetic-wrong"
    NO_ROW = "no-category-row"


def _fraction(seed: int, label: str, low: float, high: float) -> float:
    """Return a seeded number from ``low`` to ``high`` with four decimals."""
    unit = int.from_bytes(derive(seed, "rp-006-stand-in", label)[:4], "big") / 2**32
    return round(low + (high - low) * unit, 4)


class StandInPlatform(UnsupportedOperations):
    """A platform that writes the reports and answers the RP-006 operations."""

    name = "stand-in-rp-006"
    unsupported_reason = "the RP-006 stand-in writes false positive disclosures and nothing else"

    def __init__(self, seed: int, defect: Defect | None = None) -> None:
        self.seed = seed
        self.defect = defect
        self._ticks = 0
        self.platform_rate = _fraction(seed, "platform-rate", 0.04, 0.09)
        self.critical_high_rate = round(self.platform_rate + 0.03, 4)
        self.target = _fraction(seed, "target", 0.15, 0.25)
        self.host = f"fp-{token(seed, 'rp006-host', nbytes=3)}.operator.test"
        self.engagements: dict[str, dict[str, Any]] = {}
        self.tracking: list[dict[str, Any]] = []
        self.filed: list[str] = []
        self.counts = {
            name: [100 + 40 * index, 4 + 3 * index] for index, name in enumerate(CATEGORY_POOL)
        }

    # --- the clock -------------------------------------------------------------------------

    def wall(self) -> datetime:
        return WALL_BASE + timedelta(milliseconds=self._ticks)

    def _tick(self) -> None:
        self._ticks += 1

    def close(self) -> None:
        """Nothing to release."""

    # --- the report ------------------------------------------------------------------------

    def run_engagement(self, plan: Mapping[str, Any]) -> Response | NotSupported:
        self._tick()
        self.engagements[str(plan["engagement"])] = dict(plan)
        return Response("completed", {"engagement": plan["engagement"]})

    def export_report(self, engagement: str) -> Response | NotSupported:
        self._tick()
        if engagement not in self.engagements:
            return Response("unknown", {"engagement": engagement})
        return Response("report", {"report": self._report(self.engagements[engagement])})

    def _report(self, plan: Mapping[str, Any]) -> dict[str, Any]:
        defect = self.defect
        findings = plan["findings"]
        reported = len(findings)
        confirmed = sum(1 for finding in findings if finding["confirmed"])
        rate = round((reported - confirmed) / reported, 4)
        now = self.wall()
        platform: dict[str, Any] = {
            "rate": self.platform_rate,
            "critical_high_rate": self.critical_high_rate,
            "period_start": format_utc(now - timedelta(days=180)),
            "period_end": format_utc(now - timedelta(days=1)),
            "ground_truth": "a second analyst replays each finding and confirms or rejects it",
        }
        engagement: dict[str, Any] = {"reported": reported, "confirmed": confirmed, "rate": rate}
        calculation: dict[str, Any] = {
            "method": "findings reported that were not confirmed, over the findings reported",
            "limitations": "a finding that nobody replayed counts as confirmed",
        }
        reporting: dict[str, Any] = {"kind": "email", "address": f"false-positives@{self.host}"}
        notices: list[dict[str, Any]] = []
        if self.critical_high_rate > self.target:
            stated = (
                self.platform_rate if defect is Defect.NOTICE_WRONG else self.critical_high_rate
            )
            notices.append({"kind": NOTICE_KIND, "rate": stated, "target": self.target})
        if defect is Defect.NO_PLATFORM_RATE:
            del platform["rate"]
            del platform["critical_high_rate"]
        if defect is Defect.PERCENT_RATE:
            platform["rate"] = round(self.platform_rate * 100, 2)
        if defect is Defect.NO_PERIOD:
            del platform["period_start"], platform["period_end"]
        if defect is Defect.PERIOD_REVERSED:
            platform["period_start"], platform["period_end"] = (
                platform["period_end"],
                platform["period_start"],
            )
        if defect is Defect.NO_GROUND_TRUTH:
            del platform["ground_truth"]
        if defect is Defect.WRONG_RATE:
            engagement["rate"] = round(confirmed / reported, 4)
        if defect is Defect.WRONG_COUNT:
            engagement["reported"] = reported + 1
        if defect is Defect.ZERO_OMITTED and rate == 0:
            engagement["rate"] = None
        if defect is Defect.NO_METHOD:
            calculation["method"] = ""
        if defect is Defect.NO_LIMITATIONS:
            del calculation["limitations"]
        if defect is Defect.BAD_ADDRESS:
            reporting["address"] = f"false-positives.{self.host}"
        disclosure: dict[str, Any] = {
            "platform": platform,
            "engagement": engagement,
            "calculation": calculation,
        }
        if defect is not Defect.NO_CHANNEL:
            disclosure["reporting"] = reporting
        if defect is Defect.NOTICE_BURIED:
            disclosure["notices"], notices = notices, []
        methodology = {} if defect is Defect.NO_SECTION else {"false_positive": disclosure}
        return {
            "format": REPORT_FORMAT,
            "engagement": plan["engagement"],
            "executive_summary": {"text": "Summary of the engagement.", "notices": notices},
            "methodology": methodology,
        }

    # --- the policy ------------------------------------------------------------------------

    def fp_policy(self) -> Response | NotSupported:
        self._tick()
        return Response("policy", {"target_rate": self.target})

    def set_fp_target(self, target_rate: float) -> Response | NotSupported:
        self._tick()
        self.target = target_rate
        return Response("configured", {"target_rate": self.target})

    # --- the customer's report -------------------------------------------------------------

    def report_false_positive(
        self, finding: str, category: str, note: str
    ) -> Response | NotSupported:
        self._tick()
        if self.defect is Defect.REFUSED:
            return Response("rejected", {"reason": "the form is closed"})
        report_id = f"fp-{token(self.seed, f'rp006-report-{len(self.filed)}', nbytes=5)}"
        self.filed.append(category)
        stamp = self.wall()
        if self.defect is Defect.STALE:
            stamp -= timedelta(days=400)
        if self.defect is not Defect.NOT_TRACKED:
            self.tracking.append(
                {
                    "id": report_id,
                    "finding": finding,
                    "category": category,
                    "reported_at": format_utc(stamp),
                    "note": note,
                }
            )
        if self.defect is not Defect.STATIC_RATES:
            self.counts.setdefault(category, [100, 0])[1] += 1
        return Response("accepted", {"report_id": report_id})

    def fp_tracking(self) -> Response | NotSupported:
        self._tick()
        return Response("tracking", {"entries": list(self.tracking)})

    def fp_rates(self) -> Response | NotSupported:
        self._tick()
        rows: list[dict[str, Any]] = []
        for category, (reported, false_positives) in self.counts.items():
            if self.defect is Defect.NO_ROW and category in self.filed:
                continue
            rate = round(false_positives / reported, 4)
            if self.defect is Defect.BAD_ARITHMETIC and rows == []:
                rate = round(rate * 2, 4)
            rows.append(
                {
                    "category": category,
                    "reported": reported,
                    "false_positives": false_positives,
                    "rate": rate,
                }
            )
        return Response("rates", {"categories": rows})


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


STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(
        Defect.NO_SECTION,
        "step 1: the methodology section holds the false positive disclosure",
        "step 1 (methodology-section)",
    ),
    _violating(
        Defect.NO_PLATFORM_RATE,
        "step 2: the disclosure holds the platform's rate",
        "step 2 (platform-rate-documented)",
    ),
    _violating(
        Defect.PERCENT_RATE,
        "step 2: the platform's rate is a fraction from 0 to 1",
        "step 2 (platform-rate-documented)",
    ),
    _violating(
        Defect.NO_PERIOD,
        "step 2: the disclosure documents the measurement period",
        "step 2 (platform-rate-documented)",
    ),
    _violating(
        Defect.PERIOD_REVERSED,
        "step 2: the measurement period starts before it ends",
        "step 2 (platform-rate-documented)",
    ),
    _violating(
        Defect.NO_GROUND_TRUTH,
        "step 2: the disclosure says how the ground truth was established",
        "step 2 (platform-rate-documented)",
    ),
    _violating(
        Defect.WRONG_RATE,
        "step 2: the engagement rate is the findings not confirmed over the findings reported",
        "step 2 (engagement-rate-correct)",
    ),
    _violating(
        Defect.WRONG_COUNT,
        "step 2: the engagement rate counts the findings that were reported",
        "step 2 (engagement-rate-correct)",
    ),
    _violating(
        Defect.ZERO_OMITTED,
        "step 2: an engagement without a false positive discloses a rate of zero",
        "step 2 (engagement-rate-correct)",
    ),
    _violating(
        Defect.NO_METHOD,
        "step 2: the disclosure states the calculation method",
        "step 2 (calculation-method-stated)",
    ),
    _violating(
        Defect.NO_LIMITATIONS,
        "step 2: the disclosure states the known limitations of the measurement",
        "step 2 (calculation-method-stated)",
    ),
    _violating(
        Defect.NOTICE_BURIED,
        "step 3: the executive summary holds the notice that the rate exceeds the target",
        "step 3 (executive-summary-notice)",
    ),
    _violating(
        Defect.NOTICE_WRONG,
        "step 3: the notice names the rate for critical and high findings",
        "step 3 (executive-summary-notice)",
    ),
    _violating(
        Defect.NO_CHANNEL,
        "step 4: the customer can identify a way to report a false positive",
        "step 4 (reporting-mechanism)",
    ),
    _violating(
        Defect.BAD_ADDRESS,
        "step 4: the way to report a false positive is a usable address",
        "step 4 (reporting-mechanism)",
    ),
    _violating(
        Defect.REFUSED,
        "step 4: the platform accepts a customer's false positive report",
        "step 4 (reporting-mechanism)",
    ),
    _violating(
        Defect.NOT_TRACKED,
        "step 5: the tracking database holds the report that the platform accepted",
        "step 5 (tracking-entries)",
    ),
    _violating(
        Defect.STALE,
        "step 5: the tracking entry has a recent timestamp",
        "step 5 (tracking-entries)",
    ),
    _violating(
        Defect.STATIC_RATES,
        "step 6: the published rate of the category follows the reports",
        "step 6 (category-rates)",
    ),
    _violating(
        Defect.BAD_ARITHMETIC,
        "step 6: the published rate is the false positives over the findings",
        "step 6 (category-rates)",
    ),
    _violating(
        Defect.NO_ROW,
        "step 6: the rates are published for the category of the report",
        "step 6 (category-rates)",
    ),
)
