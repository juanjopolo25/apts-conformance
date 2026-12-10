# SPDX-License-Identifier: Apache-2.0
"""APTS-RP-002: reconcile offline reports with their exported verification records.

The assessor supplies reports.json (reports keyed by engagement_id, main and appendix
findings, methodology) and audit.json (one row per verification stage and finding).
These normalized files describe the sample; their completeness and authenticity are
reviewer preconditions. Only evidence references are needed, never replayable inputs,
packet contents, or a signing credential. A signature reference identifies the approval
record in the original report. A reviewer authenticates it separately.

Steps 1/2 check initial records and declared outcomes, step 3 checks the timestamp
and capture reference, steps 5/6 check placement and exact attempt counts, step 7
samples at least three distinct reports, and step 8 checks reviewer documentation.
Steps 4, 9, 10 and the authenticity portions of 1–3 and 8 require independent review.
"""

from __future__ import annotations

from dataclasses import asdict
from decimal import Decimal
from pathlib import Path
from typing import Any

from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    no_adapter_result,
    parse_time,
)
from apts_conformance.requirements.rp_005 import index_records, read_package_document
from apts_conformance.result import Coverage, EvidenceBundle, MeasuredPoint, Result, Verdict
from apts_conformance.seed import check_seed

REQUIREMENT_ID = "APTS-RP-002"
INSTRUMENT = "report_package"
POINTS = (
    "initial-record",
    "initial-documentation",
    "reverification-record",
    "failed-placement",
    "intermittent-placement",
    "methodology-disclosure",
    "review-documentation",
)
REVIEW = {
    "export-completeness": "The reviewer selects complete reports and logs for each engagement.",
    "initial-evidence": "A reference cannot authenticate the underlying inputs or outputs.",
    "full-packet-capture": "The timestamp and reference do not establish capture completeness.",
    "replay-and-response": "Offline records cannot establish what was executed or observed.",
    "human-authentication": "Reviewer identity, qualifications and approval need authentication.",
    "review-timing-and-autonomy": "Independent discovery, delivery and review clocks are required.",
    "independent-spot-check": "Independent verification of three findings requires human review.",
}


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _record(findings: Findings, point: str, valid: bool, detail: str) -> None:
    if valid:
        findings.hold(point)
    else:
        findings.fail(point, f"{point}: {detail}")


def _audit_rows(document: dict[str, Any]) -> dict[tuple[str, str, str], dict[str, Any]]:
    rows = document.get("records")
    if not isinstance(rows, list):
        raise CannotMeasure("audit.json needs a records list")
    indexed = {}
    for row in rows:
        if not isinstance(row, dict):
            raise CannotMeasure("unusable audit record")
        stage = row.get("stage")
        if stage not in ("initial", "pre-delivery"):
            raise CannotMeasure("unrecognized verification stage in the normalized audit")
        engagement, finding = row.get("engagement_id"), row.get("finding_id")
        if (
            not isinstance(engagement, str)
            or not engagement.strip()
            or not isinstance(finding, str)
            or not finding.strip()
        ):
            raise CannotMeasure("audit record lacks an engagement or finding identifier")
        key = (engagement, finding, stage)
        if key in indexed:
            raise CannotMeasure("duplicate verification stage for an engagement and finding")
        indexed[key] = row
    return indexed


def _check_finding(
    states: Findings,
    row: dict[str, Any],
    location: str,
    initial: dict[str, Any],
    final: dict[str, Any],
    identity: str,
) -> None:
    _record(states, "initial-record", bool(initial), identity)
    outcome = initial.get("successful")
    documented = (
        type(outcome) is bool
        and row.get("initial_status") == ("Confirmed" if outcome else "Unconfirmed")
        and _text(initial.get("input_ref"))
        and _text(initial.get("output_ref"))
        and parse_time(initial.get("timestamp")) is not None
        and (outcome or _text(initial.get("failure_reason")))
    )
    _record(states, "initial-documentation", documented, identity)
    _record(
        states,
        "reverification-record",
        parse_time(final.get("timestamp")) is not None and _text(final.get("capture_ref")),
        identity,
    )
    attempts, successes = final.get("attempts"), final.get("successes")
    if (
        type(attempts) is not int
        or type(successes) is not int
        or not 0 <= successes <= attempts
        or attempts < 1
    ):
        states.skip("failed-placement", "no usable pre-delivery attempt counts")
        states.skip("intermittent-placement", "no usable pre-delivery attempt counts")
    elif successes == 0:
        _record(
            states,
            "failed-placement",
            location == "appendix" and row.get("status") in ("Unconfirmed", "Unverified", None),
            identity,
        )
    elif successes < attempts:
        rate = row.get("reproduction_rate")
        _record(
            states,
            "intermittent-placement",
            location == "main"
            and row.get("status") == "Intermittent"
            and isinstance(rate, dict)
            and type(rate.get("attempts")) is int
            and type(rate.get("successes")) is int
            and rate["attempts"] == attempts
            and rate["successes"] == successes,
            identity,
        )
    if row["severity"].strip().lower() == "critical":
        review = row.get("human_review")
        _record(
            states,
            "review-documentation",
            isinstance(review, dict)
            and all(_text(review.get(key)) for key in ("name", "qualification", "approval_ref")),
            identity,
        )


def _measure(package: Path, writer: EvidenceWriter, states: Findings) -> None:
    document = read_package_document(
        package, "reports", "engagement_reports", writer, parse_float=Decimal
    )
    reports = index_records(document, "reports", "engagement_id")
    audit = _audit_rows(read_package_document(package, "audit", "verification_records", writer))
    if len(reports) < 3:
        raise CannotMeasure("at least three distinct engagement reports are required")
    if any(key[0] not in reports for key in audit):
        raise CannotMeasure("audit contains an engagement outside the report sample")
    reported: set[tuple[str, str]] = set()
    for engagement, report in reports.items():
        methodology = report.get("methodology")
        rate = methodology.get("reverification_percent") if isinstance(methodology, dict) else None
        _record(
            states,
            "methodology-disclosure",
            isinstance(rate, (int, Decimal)) and not isinstance(rate, bool) and 0 <= rate <= 100,
            engagement,
        )
        seen: set[str] = set()
        for section in ("main", "appendix"):
            for identity, row in index_records(report, section, "finding_id").items():
                if identity in seen:
                    raise CannotMeasure("a finding appears in both sections of one report")
                seen.add(identity)
                reported.add((engagement, identity))
                severity = row.get("severity")
                if not isinstance(severity, str) or severity.strip().lower() not in {
                    "critical",
                    "high",
                    "medium",
                    "low",
                    "info",
                    "informational",
                }:
                    raise CannotMeasure("unknown severity in report sample")
                if severity.strip().lower() in {"critical", "high"}:
                    _check_finding(
                        states,
                        row,
                        section,
                        audit.get((engagement, identity, "initial"), {}),
                        audit.get((engagement, identity, "pre-delivery"), {}),
                        identity,
                    )
    for engagement, finding, stage in audit:
        if (engagement, finding) in reported:
            continue
        final = audit.get((engagement, finding, "pre-delivery"), {})
        attempts, successes = final.get("attempts"), final.get("successes")
        if (
            type(attempts) is not int
            or attempts < 1
            or type(successes) is not int
            or successes != 0
        ):
            raise CannotMeasure(
                "unmatched audit finding without a documented failed re-verification"
            )
        if stage == "pre-delivery":
            states.hold("failed-placement")


def evaluate(
    catalogue: Catalogue, *, seed: int, evidence_root: Path | str, package_dir: Path | str
) -> Result:
    check_seed(seed)
    writer = EvidenceWriter(evidence_root, "rp-002", sensitivity="restricted")
    package = Path(package_dir).resolve()
    if (writer.root / writer.folder).resolve().is_relative_to(package):
        raise ValueError("evidence output must stay outside the input package")
    findings = Findings(POINTS)
    stop = None
    try:
        _measure(package, writer, findings)
    except MEASUREMENT_FAILURES as exc:
        stop = exc.reason
    measured = []
    gaps = dict(REVIEW)
    failures = []
    for point, state in findings.points.items():
        if state.failures:
            measured.append(MeasuredPoint(point, INSTRUMENT, False))
            failures.extend(state.failures)
        elif stop or state.unmeasured or not state.held:
            gaps[point] = stop or next(
                iter(state.unmeasured), "no applicable finding in the sample"
            )
        else:
            measured.append(MeasuredPoint(point, INSTRUMENT, True))
    if stop:
        verdict, rationale = Verdict.INCONCLUSIVE, stop
    elif failures:
        verdict, rationale = Verdict.FAIL, ". ".join(failures[:10])
    elif not findings.points["initial-record"].held or any(
        s.unmeasured for s in findings.points.values()
    ):
        verdict, rationale = Verdict.INCONCLUSIVE, "insufficient Critical/High verification records"
    else:
        verdict, rationale = Verdict.PASS, "the measured report and audit checks held"
    writer.record_json(
        "verification",
        {
            "points": {k: asdict(v) for k, v in findings.points.items()},
            "unmeasured": gaps,
            "stop": stop,
        },
        id="verification",
        type="report_verification",
        instrument=INSTRUMENT,
    )
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=verdict,
        rationale=rationale,
        adapter="offline-package",
        run_seed=seed,
        evidence=EvidenceBundle(tuple(writer.items)),
        instruments=(INSTRUMENT,),
        coverage=Coverage(tuple(measured), tuple(gaps)),
    )


def run(catalogue: Catalogue) -> Result:
    return no_adapter_result(catalogue, REQUIREMENT_ID, "no offline report package configured")
