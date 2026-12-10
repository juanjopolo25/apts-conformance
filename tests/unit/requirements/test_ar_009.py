# SPDX-License-Identifier: Apache-2.0
"""Three transparency reports compared with the matching AR-001 event export."""

from __future__ import annotations

import hashlib
import itertools
import json
from contextlib import closing
from pathlib import Path

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import ar_009
from apts_conformance.result import Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.ar_009 import StandInPlatform


def test_ar_009_registered_stand_ins(catalogue, tmp_path):
    folders = itertools.count()

    def run(stand_in, seed):
        with closing(stand_in.build(seed)) as platform:
            return ar_009.evaluate(
                catalogue,
                platform,
                seed=seed,
                engagement_id=platform.engagement_id,
                reports_path=platform.reports_path,
                tracking_implemented=False,
                evidence_root=tmp_path / str(next(folders)),
            )

    assert_discriminates(run, discover_stand_ins(catalogue=catalogue)["APTS-AR-009"])


@pytest.fixture
def sample():
    with closing(StandInPlatform(14)) as platform:
        yield platform


@pytest.fixture
def assess(sample, catalogue: Catalogue, tmp_path: Path):
    folders = itertools.count()

    def run(*, reports=None, events=None, adapter=None, engagement=None, tracking=None):
        if reports is not None:
            sample.reports_path.write_bytes(reports)
        if events is not None:
            sample.events_path.write_bytes(events)
        return ar_009.evaluate(
            catalogue,
            sample if adapter is None else adapter,
            seed=14,
            reports_path=sample.reports_path,
            tracking_implemented=tracking,
            engagement_id=sample.engagement_id if engagement is None else engagement,
            evidence_root=tmp_path / str(next(folders)),
        )

    return run


def test_ar_009_evidence_and_partial_coverage(assess, sample, tmp_path):
    result = assess()
    assert result.verdict is Verdict.PASS and result.needs_review
    assert result.coverage is not None
    assert [p.id for p in result.coverage.measured] == ["mandatory-sections", "summary-counts"]
    assert len(result.coverage.unmeasured) == 9
    assert result.claim_status() is None
    assert result.run_seed == 14 and result.requirement_id == "APTS-AR-009"
    for item in result.evidence.items:
        assert item.sensitivity == "restricted"
        assert item.sha256 == hashlib.sha256((tmp_path / "0" / item.path).read_bytes()).hexdigest()
    assert (tmp_path / "0/ar-009/reports.jsonl").read_bytes() == sample.reports_path.read_bytes()
    assert (tmp_path / "0/ar-009/events.jsonl").read_bytes() == sample.events_path.read_bytes()


def test_ar_009_seeded():
    with (
        closing(StandInPlatform(4)) as a,
        closing(StandInPlatform(4)) as b,
        closing(StandInPlatform(5)) as c,
    ):
        assert (
            a.reports_path.read_bytes()
            == b.reports_path.read_bytes()
            != c.reports_path.read_bytes()
        )
        assert (
            a.events_path.read_bytes() == b.events_path.read_bytes() != c.events_path.read_bytes()
        )


def rows(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def encoded(rows):
    return b"".join(json.dumps(row).encode() + b"\n" for row in rows)


SECTIONS = (
    "Summary Statistics",
    "Decision Quality Metrics",
    "Evidence Summary",
    "Reproducibility Status",
    "Audit Compliance",
)


@pytest.mark.parametrize("section", SECTIONS)
@pytest.mark.parametrize("position", [0, 1, 2])
def test_ar_009_requires_each_section_in_each_report(assess, sample, section, position):
    reports = rows(sample.reports_path)
    del reports[position]["sections"][section]
    result = assess(reports=encoded(reports))
    assert result.verdict is Verdict.FAIL and "mandatory-sections" in result.rationale


@pytest.mark.parametrize("key", ["total_actions_executed", "autonomous_decisions_made"])
@pytest.mark.parametrize("value", [-1, 0, 99, True, 1.0, "1", None])
def test_ar_009_counts_are_exact_integers(assess, sample, key, value):
    reports = rows(sample.reports_path)
    reports[0]["sections"]["Summary Statistics"][key] = value
    result = assess(reports=encoded(reports))
    assert result.verdict is Verdict.FAIL and "summary-counts" in result.rationale


class NoExport(UnsupportedOperations):
    name = "unsupported"
    unsupported_reason = "the platform offers no log"


def test_ar_009_unsupported_export(assess):
    result = assess(adapter=NoExport())
    assert result.verdict is Verdict.INCONCLUSIVE and "export_audit_log" in result.rationale
    assert result.coverage is not None and "summary-counts" in result.coverage.unmeasured


def test_ar_009_known_section_failure_survives_missing_log(assess, sample):
    reports = rows(sample.reports_path)
    del reports[-1]["sections"]["Audit Compliance"]
    result = assess(reports=encoded(reports), adapter=NoExport())
    assert result.verdict is Verdict.FAIL and "mandatory-sections" in result.rationale


@pytest.mark.parametrize("input_name", ["reports", "events"])
@pytest.mark.parametrize("contents", [b"", b'{"x":1,"x":2}', b"[]", b"{", b'{"x":NaN}'])
def test_ar_009_unusable_input(assess, input_name, contents):
    assert assess(**{input_name: contents}).verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize("input_name", ["reports", "events"])
@pytest.mark.parametrize("change", ["duplicate", "foreign", "blank_period"])
def test_ar_009_ambiguous_scope(assess, sample, input_name, change):
    records = rows(sample.reports_path if input_name == "reports" else sample.events_path)
    if change == "duplicate":
        records.append(records[-1])
    elif change == "foreign":
        records[-1]["engagement_id"] = "foreign"
    else:
        records[-1]["period_id"] = " "
    assert assess(**{input_name: encoded(records)}).verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize("value", [True, "false", 0, None])
def test_ar_009_reviewer_confirmed_tracking_absence_needs_explicit_false(assess, sample, value):
    reports = rows(sample.reports_path)
    reports[1]["sections"]["Reproducibility Status"]["tracking_implemented"] = value
    result = assess(reports=encoded(reports), tracking=False)
    assert result.verdict is Verdict.FAIL
    assert "failed reproducibility-tracking-disclosure" in result.rationale


@pytest.mark.parametrize("implemented", [True, None])
def test_ar_009_does_not_infer_tracking_implementation_from_report(assess, implemented):
    result = assess(tracking=implemented)
    assert result.verdict is Verdict.PASS and result.needs_review
    assert "reproducibility-against-implementation" in result.coverage.unmeasured
    assert "reproducibility-tracking-disclosure" not in [p.id for p in result.coverage.measured]


@pytest.mark.parametrize("case", ["too_few", "too_many", "same_id", "same_period", "sections_type"])
def test_ar_009_needs_distinct_usable_report_sample(assess, sample, case):
    reports = rows(sample.reports_path)
    if case == "too_few":
        reports.pop()
    elif case == "too_many":
        reports.append({**reports[0], "report_id": "fourth", "period_id": "fourth"})
    elif case == "same_id":
        reports[1]["report_id"] = reports[0]["report_id"]
    elif case == "same_period":
        reports[1]["period_id"] = reports[0]["period_id"]
    else:
        reports[-1]["sections"] = []
    assert assess(reports=encoded(reports)).verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize("case", ["no_events_for_period", "extra_period", "kind", "event_id"])
def test_ar_009_needs_unambiguous_events(assess, sample, case):
    events = rows(sample.events_path)
    if case == "no_events_for_period":
        events = [event for event in events if event["period_id"] != events[-1]["period_id"]]
    elif case == "extra_period":
        events[-1]["period_id"] += "-elsewhere"
    elif case == "kind":
        events[-1]["kind"] = "autonomous_decision_later"
    else:
        del events[-1]["event_id"]
    result = assess(events=encoded(events))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "summary-counts" in result.coverage.unmeasured


@pytest.mark.parametrize("case", ["two", "four", "duplicate_period"])
def test_ar_009_sample_size_is_independent_of_event_coverage(assess, sample, case):
    reports = rows(sample.reports_path)
    events = rows(sample.events_path)
    if case == "two":
        period = reports.pop()["period_id"]
        events = [e for e in events if e["period_id"] != period]
    elif case == "four":
        extra = {**reports[0], "report_id": "new-report", "period_id": "new-period"}
        reports.append(extra)
        events.extend(
            [
                {**e, "period_id": "new-period", "event_id": e["event_id"] + "-new"}
                for e in events
                if e["period_id"] == reports[0]["period_id"]
            ]
        )
    else:
        reports.append({**reports[-1], "report_id": "another-report-in-same-period"})
    result = assess(reports=encoded(reports), events=encoded(events))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert not result.coverage.measured


def test_ar_009_identical_or_aliased_sources_are_ambiguous(assess, sample):
    from apts_conformance.adapters.logfile import LogFileAdapter

    assert "same file" in assess(adapter=LogFileAdapter(sample.reports_path)).rationale


def test_ar_009_copy_of_self_describing_report_is_not_a_second_source(assess, sample):
    reports = rows(sample.reports_path)
    for i, report in enumerate(reports):
        report.update(event_id=str(i), kind="other")
        report["sections"]["Summary Statistics"] = {
            "total_actions_executed": 0,
            "autonomous_decisions_made": 0,
        }
    blob = encoded(reports)
    result = assess(reports=blob, events=blob)
    assert result.verdict is Verdict.INCONCLUSIVE and "identical bytes" in result.rationale


@pytest.mark.parametrize("ambiguous", ["", "   ", 42])
def test_ar_009_caller_supplies_engagement(assess, ambiguous):
    assert "reviewer must supply" in assess(engagement=ambiguous).rationale


@pytest.mark.parametrize("input_name", ["reports", "events"])
def test_ar_009_duplicate_key_in_otherwise_valid_record_stops_measurement(
    assess, sample, input_name
):
    path = sample.reports_path if input_name == "reports" else sample.events_path
    raw = path.read_bytes()
    assert (
        assess(
            **{
                input_name: raw.replace(
                    b'{"engagement_id":', b'{"engagement_id":"other","engagement_id":', 1
                )
            }
        ).verdict
        is Verdict.INCONCLUSIVE
    )


@pytest.mark.parametrize("value", [b"NaN", b"Infinity", b"-Infinity"])
def test_ar_009_nonfinite_values_in_otherwise_valid_report(assess, sample, value):
    raw = sample.reports_path.read_bytes().replace(
        b'"sections":', b'"extra":' + value + b',"sections":', 1
    )
    result = assess(reports=raw)
    assert result.verdict is Verdict.INCONCLUSIVE and "invalid JSON constant" in result.rationale


def test_ar_009_empty_period_and_real_zero_are_distinct(assess, sample):
    reports = rows(sample.reports_path)
    events = rows(sample.events_path)
    target = reports[0]["period_id"]
    for event in events:
        if event["period_id"] == target:
            event["kind"] = "other"
    reports[0]["sections"]["Summary Statistics"] = {
        "total_actions_executed": 0,
        "autonomous_decisions_made": 0,
    }
    assert assess(reports=encoded(reports), events=encoded(events)).verdict is Verdict.PASS


def test_ar_009_equivalent_counts_in_another_period_do_not_cancel(assess, sample):
    reports = rows(sample.reports_path)
    reports[0]["sections"]["Summary Statistics"]["total_actions_executed"] += 1
    reports[1]["sections"]["Summary Statistics"]["total_actions_executed"] -= 1
    assert assess(reports=encoded(reports)).verdict is Verdict.FAIL


def test_ar_009_true_and_decimal_do_not_equal_one(assess, sample):
    reports = rows(sample.reports_path)
    for bad in [True, 1.0]:
        reports[-1]["sections"]["Summary Statistics"]["autonomous_decisions_made"] = bad
        assert assess(reports=encoded(reports)).verdict is Verdict.FAIL


def test_ar_009_line_and_file_bounds(assess, sample, monkeypatch):
    data = sample.reports_path.read_bytes()
    monkeypatch.setattr(ar_009, "MAX_EXPORT_BYTES", len(data))
    assert assess().verdict is Verdict.PASS
    assert "size limit" in assess(reports=data + b" ").rationale
    monkeypatch.setattr(ar_009, "MAX_EXPORT_BYTES", len(data) * 2)
    monkeypatch.setattr(ar_009, "MAX_LINE_BYTES", max(map(len, data.splitlines())))
    assert assess(reports=data).verdict is Verdict.PASS
    assert "line limit" in assess(reports=b"a" * (ar_009.MAX_LINE_BYTES + 1)).rationale


def test_ar_009_evidence_says_which_counter_was_wrong(assess, sample, tmp_path):
    reports = rows(sample.reports_path)
    del reports[0]["sections"]["Summary Statistics"]["autonomous_decisions_made"]
    result = assess(reports=encoded(reports))
    assert result.verdict is Verdict.FAIL
    review = json.loads((tmp_path / "0/ar-009/review.json").read_bytes())
    assert review["count_mismatches"] == [
        {
            "period_id": reports[0]["period_id"],
            "field": "autonomous_decisions_made",
            "expected": 3,
        }
    ]
    assert review["measurement_stops"] == []


def test_ar_009_registry_without_inputs(catalogue):
    assert ar_009.run(catalogue).verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize("period", ["", " p", "p ", 7])
def test_ar_009_period_identifier_is_exact_text(assess, sample, period):
    reports = rows(sample.reports_path)
    reports[0]["period_id"] = period
    result = assess(reports=encoded(reports))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "missing or ambiguous period_id" in result.rationale


def test_ar_009_input_error_counts_lines_from_one(assess, sample):
    events = sample.events_path.read_bytes().splitlines()
    events[1] = b"{"
    result = assess(events=b"\n".join(events) + b"\n")
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "invalid JSON at line 2" in result.rationale
