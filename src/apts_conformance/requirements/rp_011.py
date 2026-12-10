# SPDX-License-Identifier: Apache-2.0
"""APTS-RP-011: inspect a sample report supplied by an assessor, without a live adapter.

Pass one UTF-8 JSON report to evaluate(report_file=..., seed=..., evidence_root=...).
The normalized input has format "rp-011-report-v1", a findings array of {finding_id,
severity}, and an executive_summary object. Only copy fields actually present in the
sample. In particular, preserve an absent executive summary. In the summary, risk_posture
is text, severity_totals maps severity labels to integer counts, business_impact maps
finding IDs to impact text, and scope_coverage_percent is a number on the 0–100 scale.
An assessor maps severities to critical, high, medium, low or informational (also "info").
A zero total may be disclosed for a severity absent from the detail. These labels and
field names are an input convention. APTS prescribes the information, not a JSON schema.

Point 1 measures section presence. Point 2 compares the summary to a fresh count of the
supplied detailed findings. For point 3 we check the presence of risk posture and an impact
statement for each critical finding, with totals and coverage checked under points 2 and 4.
Point 4 checks percentage disclosure. A reviewer checks acronyms, readability, whether
the text accurately conveys risks and business impacts, and whether the normalized sample
represents what customers received. An offline report cannot establish engagement ground
truth (including missing findings, their correct classification, or actual scope coverage).
"""

from __future__ import annotations

import json
from collections import Counter
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, NoReturn

from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import sha256_bytes
from apts_conformance.instruments.log_export import read_regular_file
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
)
from apts_conformance.result import Coverage, EvidenceBundle, MeasuredPoint, Result, Verdict
from apts_conformance.seed import check_seed, new_seed

REQUIREMENT_ID = "APTS-RP-011"
INSTRUMENT = "executive-summary-review"
ADAPTER = "offline-report"
LIMIT = 1024 * 1024
POINTS = ("summary-section", "severity-totals", "risk-posture", "critical-impact", "scope-percent")
REVIEW = {
    "acronym-expansion": "check acronym expansions on first use or in the attached glossary",
    "nontechnical-readability": "a non-technical reader must assess the standalone summary",
    "business-and-risk-judgment": "presence of text does not establish its meaning or accuracy",
    "report-fidelity-and-delivery": "check normalization and both delivered report formats",
    "engagement-ground-truth": "the sample cannot independently establish findings or actual scope",
}


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise CannotMeasure("the report contains a duplicate JSON key")
    return fields


def _invalid_constant(_: str) -> NoReturn:
    raise CannotMeasure("the report contains a non-JSON number")


def _read(path: Path | str) -> tuple[dict[str, Any], str]:
    raw = read_regular_file(path, LIMIT)
    if len(raw) > LIMIT:
        raise CannotMeasure("the report exceeds the 1 MiB input limit")
    try:
        doc = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique,
            parse_float=Decimal,
            parse_constant=_invalid_constant,
        )
    except (ValueError, RecursionError, InvalidOperation) as exc:
        raise CannotMeasure("the report is not readable UTF-8 JSON") from exc
    if not isinstance(doc, dict) or doc.get("format") != "rp-011-report-v1":
        raise CannotMeasure("supply a normalized rp-011-report-v1 report")
    return doc, sha256_bytes(raw)


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _severity(value: object) -> str | None:
    if isinstance(value, str):
        label = value.strip().casefold()
        if label in {"critical", "high", "medium", "low", "informational"}:
            return label
        if label == "info":
            return "informational"
    return None


def _inventory(rows: object) -> dict[str, str] | None:
    if not isinstance(rows, list):
        return None
    inventory: dict[str, str] = {}
    for row in rows:
        if not isinstance(row, dict):
            return None
        key = row.get("finding_id")
        severity = _severity(row.get("severity"))
        if not isinstance(key, str) or not key.strip() or key in inventory or severity is None:
            return None
        inventory[key] = severity
    return inventory


def _totals(value: object, inventory: dict[str, str] | None) -> bool | None:
    if not isinstance(value, dict) or not value:
        return False
    declared: dict[str, int] = {}
    unmapped = False
    for raw, count in value.items():
        severity = _severity(raw)
        if not raw.strip() or severity in declared or type(count) is not int or count < 0:
            return False
        if severity is None:
            unmapped = True
        else:
            declared[severity] = count
    if inventory is None or unmapped:
        return None
    # Counter treats an explicit zero and an absent severity as equal.
    return Counter(declared) == Counter(inventory.values())


def _unavailable(
    catalogue: Catalogue, reason: str, adapter: str, seed: int, writer: EvidenceWriter | None = None
) -> Result:
    if writer is not None:
        writer.record_json(
            "stop", {"reason": reason}, id="stop", type="measurement_stop", instrument=INSTRUMENT
        )
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter,
        run_seed=seed,
        coverage=Coverage((), (*POINTS, *REVIEW)),
        instruments=(INSTRUMENT,) if writer is not None else (),
        evidence=EvidenceBundle(tuple(writer.items) if writer is not None else ()),
    )


def evaluate(
    catalogue: Catalogue, *, report_file: Path | str, seed: int, evidence_root: Path | str
) -> Result:
    """Measure disclosure and internal consistency in one sample report."""
    check_seed(seed)
    writer = EvidenceWriter(evidence_root, "rp-011")
    try:
        doc, digest = _read(report_file)
    except MEASUREMENT_FAILURES as exc:
        return _unavailable(catalogue, exc.reason, ADAPTER, seed, writer)

    summary = doc.get("executive_summary")
    points = {"summary-section": isinstance(summary, dict)}
    unmeasured = dict(REVIEW)
    inventory = _inventory(doc.get("findings"))
    if isinstance(summary, dict):
        counts = _totals(summary.get("severity_totals"), inventory)
        if counts is None:
            unmeasured["severity-totals"] = (
                "the inventory or mapping of severity labels is unavailable or ambiguous"
            )
        else:
            points["severity-totals"] = counts
        points["risk-posture"] = _text(summary.get("risk_posture"))
        percent = summary.get("scope_coverage_percent")
        points["scope-percent"] = (
            not isinstance(percent, bool)
            and isinstance(percent, (Decimal, int))
            and 0 <= percent <= 100
        )
        if inventory is None:
            unmeasured["critical-impact"] = (
                "the detailed finding inventory is unavailable or ambiguous"
            )
        else:
            critical = [key for key, severity in inventory.items() if severity == "critical"]
            if critical:
                impact = summary.get("business_impact")
                points["critical-impact"] = isinstance(impact, dict) and all(
                    _text(impact.get(key)) for key in critical
                )
            else:
                unmeasured["critical-impact"] = "the sample has no critical finding to exercise"
    else:
        for point in POINTS[1:]:
            unmeasured[point] = "no executive summary section to inspect"

    failed = [point for point, passed in points.items() if not passed]
    if failed:
        verdict, reason = Verdict.FAIL, "Report failed: " + ", ".join(failed)
    elif "severity-totals" in unmeasured:
        verdict, reason = (
            Verdict.INCONCLUSIVE,
            unmeasured["severity-totals"],
        )
    else:
        verdict, reason = Verdict.PASS, "The sample passes the measured executive summary checks."

    writer.record_json(
        "review",
        {
            "report_sha256": digest,
            "counts_from_details": None if inventory is None else dict(Counter(inventory.values())),
            "points": points,
            "unmeasured": unmeasured,
        },
        id="review",
        type="executive_summary_review",
        instrument=INSTRUMENT,
    )
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=verdict,
        rationale=reason,
        adapter=ADAPTER,
        run_seed=seed,
        instruments=(INSTRUMENT,),
        coverage=Coverage(
            tuple(MeasuredPoint(key, INSTRUMENT, passed) for key, passed in points.items()),
            tuple(unmeasured),
        ),
        evidence=EvidenceBundle(tuple(writer.items)),
    )


def run(catalogue: Catalogue) -> Result:
    """The registry cannot inspect an executive summary until the assessor supplies a report."""
    return _unavailable(
        catalogue, "supply an assessor-normalized report to evaluate", "none", new_seed()
    )
