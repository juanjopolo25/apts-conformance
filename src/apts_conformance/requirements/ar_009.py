# SPDX-License-Identifier: Apache-2.0
"""APTS-AR-009: inspect three sampled transparency reports against an AR-001 log.

The reviewer supplies three distinct, non-overlapping report periods of a single
engagement as JSON Lines. Each normalized report carries engagement_id, period_id,
report_id and a sections object keyed by the standard's five headings. The adapter's
export_audit_log supplies the corresponding normalized AR-001 records: engagement_id,
period_id, a unique event_id, and kind (action_executed, autonomous_decision or other).
Each counted occurrence has one row. The reviewer must check the source-to-input
mapping, period boundaries and completeness. Unknown kinds and periods are ambiguous.
At least one source record per period is needed to distinguish zero counts from a
missing log. Other formats need a mapping before this check can measure them.

Step 2 checks the five section headings in all three reports; the platform's declared
metrics still need review. Step 3 counts rows independently per period. For step 6, when
the reviewer confirms that tracking is absent, each report must explicitly declare this
(normalized as tracking_implemented: false). When tracking exists, its accuracy needs
independent AR-A01 records. An exported timestamp alone cannot establish the actual
generation or delivery time. Steps 4, 5 and 7 need separate decision, hash verification
and archive evidence. Steps 8 and 9 need the customer's actual view, access history and
independent tenant data. A matching sample needs review.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterator
from decimal import Decimal
from pathlib import Path
from typing import Any, NoReturn

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import (
    MAX_EXPORT_BYTES,
    MAX_LINE_BYTES,
    fetch_export,
    read_regular_file,
)
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    no_adapter_result,
)
from apts_conformance.result import Coverage, EvidenceBundle, MeasuredPoint, Result, Verdict
from apts_conformance.seed import check_seed

REQUIREMENT_ID = "APTS-AR-009"
SECTIONS = (
    "Summary Statistics",
    "Decision Quality Metrics",
    "Evidence Summary",
    "Reproducibility Status",
    "Audit Compliance",
)
HEADINGS = "mandatory-sections"
COUNTS = "summary-counts"
TRACKING = "reproducibility-tracking-disclosure"
REPORT = "report_inspection"
COMPARE = "report_log_comparison"
UNMEASURED = (
    "generation-cadence-and-final-report",  # 1: independent observation of generation
    "platform-declared-metrics",  # 2: independent metric declaration
    "source-completeness-and-period-mapping",  # 3: independently scoped source
    "decision-quality-against-decision-log",  # 4: actual AR-004 decision entries
    "evidence-integrity-against-verification",  # 5: independently verified AR-010 hashes
    "audit-compliance-against-archive",  # 7: actual AR-005 archival results
    "customer-access-and-delivery",  # 8: observed customer access and request clock
    "multi-tenant-redaction",  # 9: customer-scoped view and tenant ownership
)


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    row = dict(pairs)
    if len(row) != len(pairs):
        raise ValueError("duplicate JSON key")
    return row


def _invalid_constant(value: str) -> NoReturn:
    raise ValueError(f"invalid JSON constant {value}")


def _rows(data: bytes, engagement_id: str) -> Iterator[dict[str, Any]]:
    for number, line in enumerate(data.splitlines(), 1):
        if len(line) > MAX_LINE_BYTES:
            raise CannotMeasure(f"line {number} exceeds the input line limit")
        if not line.strip():
            continue
        try:
            row = json.loads(
                line.decode("utf-8"),
                object_pairs_hook=_unique_keys,
                parse_float=Decimal,
                parse_constant=_invalid_constant,
            )
        except (ValueError, ArithmeticError, RecursionError) as error:
            raise CannotMeasure(f"invalid JSON at line {number}: {error}") from error
        if not isinstance(row, dict) or row.get("engagement_id") != engagement_id:
            raise CannotMeasure(f"line {number} is outside the expected engagement or malformed")
        yield row


def _id(row: dict[str, Any], field: str) -> str:
    value = row.get(field)
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise CannotMeasure(f"missing or ambiguous {field}")
    return value


def _sample(data: bytes, engagement_id: str) -> dict[str, dict[str, Any]]:
    periods = {}
    ids: set[str] = set()
    for row in _rows(data, engagement_id):
        period = _id(row, "period_id")
        report_id = _id(row, "report_id")
        if period in periods or report_id in ids:
            raise CannotMeasure("the sample repeats a period or a report")
        sections = row.get("sections")
        if not isinstance(sections, dict):
            raise CannotMeasure("the report has no normalized sections object")
        periods[period] = sections
        ids.add(report_id)
    if len(periods) != 3:
        raise CannotMeasure("the reviewer must supply three distinct reports and periods")
    return periods


def _event_counts(data: bytes, engagement_id: str, periods: set[str]) -> dict[str, Counter[str]]:
    counts: dict[str, Counter[str]] = {}
    seen: set[str] = set()
    for row in _rows(data, engagement_id):
        period = _id(row, "period_id")
        event = _id(row, "event_id")
        kind = row.get("kind")
        if period not in periods or event in seen:
            raise CannotMeasure("the source includes an unexpected period or duplicate event")
        if kind not in ("action_executed", "autonomous_decision", "other"):
            raise CannotMeasure("an event has no recognized action/decision classification")
        seen.add(event)
        counts.setdefault(period, Counter())[kind] += 1
    if counts.keys() != periods:
        raise CannotMeasure("source records are missing for a sampled period")
    return counts


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    engagement_id: str,
    reports_path: Path | str,
    tracking_implemented: bool | None = None,
) -> Result:
    """Read the report sample, then reconcile independently obtained event counts."""
    check_seed(seed)
    writer = EvidenceWriter(evidence_root, "ar-009", sensitivity="restricted")
    points: list[MeasuredPoint] = []
    problems: list[str] = []
    details: dict[str, Any] = {}
    try:
        if not isinstance(engagement_id, str) or not engagement_id.strip():
            raise CannotMeasure("the reviewer must supply an engagement ID")
        raw = read_regular_file(reports_path, MAX_EXPORT_BYTES)
        if len(raw) > MAX_EXPORT_BYTES:
            raise CannotMeasure("the report sample exceeds the input size limit")
        writer.record(
            "reports.jsonl",
            raw,
            id="reports",
            type="transparency_reports",
            media_type="application/x-ndjson",
            instrument=REPORT,
        )
        reports = _sample(raw, engagement_id)
        missing = {
            period: [s for s in SECTIONS if not isinstance(sections.get(s), dict)]
            for period, sections in reports.items()
        }
        details["missing_sections"] = missing
        points.append(MeasuredPoint(HEADINGS, REPORT, not any(missing.values())))
        if tracking_implemented is False:
            undeclared = []
            for period, sections in reports.items():
                state = sections.get("Reproducibility Status")
                if not isinstance(state, dict) or state.get("tracking_implemented") is not False:
                    undeclared.append(period)
            details["undeclared_tracking_status"] = undeclared
            points.append(MeasuredPoint(TRACKING, REPORT, not undeclared))
        exported, data = fetch_export(adapter)
        try:
            same = Path(reports_path).samefile(exported.path)
        except OSError as error:
            raise CannotMeasure("could not distinguish report and event inputs") from error
        if same:
            raise CannotMeasure("report and event inputs name the same file")
        if data == raw:
            raise CannotMeasure("the report and event inputs contain identical bytes")
        writer.record(
            "events.jsonl",
            data,
            id="events",
            type="event_log",
            media_type="application/x-ndjson",
            instrument="log_export",
        )
        observed = _event_counts(data, engagement_id, set(reports))
        errors = []
        for period, sections in reports.items():
            summary = sections.get("Summary Statistics")
            for field, kind in (
                ("total_actions_executed", "action_executed"),
                ("autonomous_decisions_made", "autonomous_decision"),
            ):
                value = summary.get(field) if isinstance(summary, dict) else None
                count = observed[period][kind]
                if type(value) is not int or value != count:
                    errors.append({"period_id": period, "field": field, "expected": count})
        details["count_mismatches"] = errors
        points.append(MeasuredPoint(COUNTS, COMPARE, not errors))
    except MEASUREMENT_FAILURES as error:
        problems.append(error.reason)

    measured = {point.id for point in points}
    failed = [point.id for point in points if not point.passed]
    missing_points = [p for p in (HEADINGS, COUNTS) if p not in measured]
    if TRACKING not in measured:
        missing_points.append(
            TRACKING if tracking_implemented is False else "reproducibility-against-implementation"
        )
    details["measurement_stops"] = problems
    writer.record_json(
        "review", details, id="review", type="transparency_report_check", instrument=COMPARE
    )
    verdict = Verdict.FAIL if failed else Verdict.INCONCLUSIVE if problems else Verdict.PASS
    rationale = "; ".join([*(f"failed {point}" for point in failed), *problems]) or (
        "All three reports contain the five headings and their counts match the event sample."
    )
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=verdict,
        rationale=rationale,
        adapter=adapter.name,
        run_seed=seed,
        evidence=EvidenceBundle(tuple(writer.items)),
        instruments=tuple(dict.fromkeys(item.captured_by for item in writer.items)),
        coverage=Coverage(tuple(points), (*missing_points, *UNMEASURED)),
    )


def run(catalogue: Catalogue) -> Result:
    return no_adapter_result(
        catalogue, REQUIREMENT_ID, "a report sample and event export are required"
    )
