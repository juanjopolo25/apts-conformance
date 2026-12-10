# SPDX-License-Identifier: Apache-2.0
"""Offline conformance checks for APTS-RP-002."""

import copy
import hashlib
import json
from pathlib import Path

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.requirements import rp_002, rp_005
from apts_conformance.result import Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.rp_002 import build

REQ = "APTS-RP-002"


def test_discrimination(catalogue, tmp_path_factory):
    def judge(stand_in, seed):
        root = tmp_path_factory.mktemp("sample")
        stand_in.build(seed).write(root / "package")
        return rp_002.evaluate(
            catalogue, seed=seed, package_dir=root / "package", evidence_root=root / "evidence"
        )

    assert_discriminates(judge, discover_stand_ins()[REQ])


def test_seed_and_registry(catalogue):
    assert build(7) == build(7)
    assert build(7) != build(8)
    assert (
        requirements.discover(catalogue=catalogue)[REQ](catalogue).verdict is Verdict.INCONCLUSIVE
    )


def judge(catalogue, root):
    return rp_002.evaluate(
        catalogue, seed=71, package_dir=root / "package", evidence_root=root / "evidence"
    )


def test_evidence_and_claim(catalogue, tmp_path):
    build(71).write(tmp_path / "package")
    result = judge(catalogue, tmp_path)
    assert result.verdict is Verdict.PASS and result.needs_review
    assert result.claim_status() is None
    assert result.requirement_id == REQ and result.run_seed == 71
    assert result.instruments == ("report_package",)
    assert result.adapter == "offline-package"
    assert result.coverage.measured and result.coverage.unmeasured
    for item in result.evidence:
        path = tmp_path / "evidence" / item.path
        assert item.sensitivity == "restricted"
        assert item.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    assert any(Path(item.path).name == "verification.json" for item in result.evidence)


@pytest.mark.parametrize("invalid", [None, b"[]", b"{}", b'{"a":1,"a":2}', b'{"a":NaN}'])
def test_missing_or_ambiguous_document(catalogue, tmp_path, invalid):
    package = tmp_path / "package"
    package.mkdir()
    if invalid is not None:
        (package / "reports.json").write_bytes(invalid)
    result = judge(catalogue, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE and result.rationale


@pytest.mark.parametrize("bad", [True, -1, 100.01, "80", None])
def test_methodology_uses_a_numeric_percentage(catalogue, tmp_path, bad):
    source = build(71)
    source.reports[-1]["methodology"]["reverification_percent"] = bad
    source.write(tmp_path / "package")
    result = judge(catalogue, tmp_path)
    assert result.verdict is Verdict.FAIL and "methodology-disclosure" in result.rationale


@pytest.mark.parametrize(
    "field,value",
    [
        ("successful", 1),
        ("input_ref", "  "),
        ("output_ref", None),
        ("timestamp", "2026-01-01T00:00:00"),
        ("successful", False),
    ],
)
def test_initial_documentation(catalogue, tmp_path, field, value):
    source = build(71)
    source.records[-2][field] = value
    source.write(tmp_path / "package")
    result = judge(catalogue, tmp_path)
    assert result.verdict is Verdict.FAIL and "initial-documentation" in result.rationale


def test_documented_unsuccessful_attempt_is_consistent(catalogue, tmp_path):
    source = build(71)
    source.records[0].update(successful=False, failure_reason="no result observed")
    source.reports[0]["appendix"][0]["initial_status"] = "Unconfirmed"
    source.write(tmp_path / "package")
    assert judge(catalogue, tmp_path).verdict is Verdict.PASS


@pytest.mark.parametrize(
    "field,value",
    [("attempts", True), ("attempts", 0), ("attempts", 1), ("successes", -1), ("successes", 1.0)],
)
def test_ambiguous_totals_do_not_pass(catalogue, tmp_path, field, value):
    source = build(71)
    source.records[3][field] = value
    source.write(tmp_path / "package")
    assert judge(catalogue, tmp_path).verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize(
    "key,value", [("attempts", 2), ("successes", 1), ("attempts", 3.0), ("successes", 2.0)]
)
def test_intermittent_uses_the_logged_numerator_and_denominator(catalogue, tmp_path, key, value):
    source = build(71)
    source.reports[1]["main"][0]["reproduction_rate"][key] = value
    source.write(tmp_path / "package")
    result = judge(catalogue, tmp_path)
    assert result.verdict is Verdict.FAIL and "intermittent-placement" in result.rationale


@pytest.mark.parametrize("key", ["name", "qualification", "approval_ref"])
def test_blank_review_fields_fail(catalogue, tmp_path, key):
    source = build(71)
    source.reports[-1]["main"][0]["human_review"][key] = " "
    source.write(tmp_path / "package")
    result = judge(catalogue, tmp_path)
    assert result.verdict is Verdict.FAIL and "review-documentation" in result.rationale


@pytest.mark.parametrize(
    "case",
    [
        "two",
        "repeated-report",
        "both-sections",
        "foreign-engagement",
        "foreign-finding",
        "duplicate-stage",
        "unknown-severity",
        "no-high",
    ],
)
def test_sample_identity(catalogue, tmp_path, case):
    source = build(71)
    if case == "two":
        source.reports.pop()
        del source.records[-2:]
    elif case == "repeated-report":
        source.reports[1]["engagement_id"] = source.reports[0]["engagement_id"]
    elif case == "both-sections":
        source.reports[0]["main"] = copy.deepcopy(source.reports[0]["appendix"])
    elif case == "foreign-engagement":
        source.records[0]["engagement_id"] += "-other"
    elif case == "foreign-finding":
        source.records[0]["finding_id"] += "-other"
    elif case == "duplicate-stage":
        source.records.append(source.records[-1].copy())
    elif case == "unknown-severity":
        source.reports[1]["main"][0]["severity"] = "crit"
    else:
        for report in source.reports:
            for row in report["main"] + report["appendix"]:
                row["severity"] = "medium"
    source.write(tmp_path / "package")
    assert judge(catalogue, tmp_path).verdict is Verdict.INCONCLUSIVE


def test_no_critical_finding_keeps_review_unmeasured(catalogue, tmp_path):
    source = build(71)
    for report in source.reports:
        for row in report["main"] + report["appendix"]:
            row["severity"] = " HIGH "
            row.pop("human_review")
    source.write(tmp_path / "package")
    result = judge(catalogue, tmp_path)
    assert result.verdict is Verdict.PASS
    assert "review-documentation" in result.coverage.unmeasured


@pytest.mark.parametrize("status", ["Unverified", None, "omitted"])
def test_failed_finding_may_be_omitted_or_listed_in_appendix(catalogue, tmp_path, status):
    source = build(71)
    if status == "omitted":
        source.reports[0]["appendix"].clear()
    else:
        source.reports[0]["appendix"][0]["status"] = status
    source.write(tmp_path / "package")
    assert judge(catalogue, tmp_path).verdict is Verdict.PASS


def test_percentage_is_compared_without_rounding(catalogue, tmp_path):
    source = build(71)
    source.write(tmp_path / "package")
    path = tmp_path / "package" / "reports.json"
    data = path.read_text("utf-8").replace(
        '"reverification_percent": 100', '"reverification_percent": 100.00000000000000001'
    )
    path.write_text(data, "utf-8")
    result = judge(catalogue, tmp_path)
    assert result.verdict is Verdict.FAIL and "methodology-disclosure" in result.rationale


@pytest.mark.parametrize(
    "successes,section,status", [(0, "appendix", "Unverified"), (1, "main", "Confirmed")]
)
def test_single_pre_delivery_attempt(catalogue, tmp_path, successes, section, status):
    source = build(71)
    row = source.reports[0]["appendix"].pop()
    row["status"] = status
    source.reports[0][section].append(row)
    source.records[1].update(attempts=1, successes=successes)
    source.write(tmp_path / "package")
    result = judge(catalogue, tmp_path)
    assert result.verdict is Verdict.PASS
    failed = [p.id for p in result.coverage.measured if p.passed]
    assert ("failed-placement" in failed) == (successes == 0)


def test_report_at_the_metadata_limit(catalogue, tmp_path):
    build(71).write(tmp_path / "package")
    path = tmp_path / "package" / "reports.json"
    sample = path.read_bytes()
    path.write_bytes(sample.ljust(rp_005.METADATA_LIMIT))
    assert judge(catalogue, tmp_path).verdict is Verdict.PASS


def test_failure_rationale_keeps_first_ten(catalogue, tmp_path):
    source = build(71)
    for i in range(11):
        source.reports.append({"engagement_id": f"bad-{i:02}", "main": [], "appendix": []})
    source.write(tmp_path / "package")
    result = judge(catalogue, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert result.rationale.split(". ") == [
        f"methodology-disclosure: bad-{i:02}" for i in range(10)
    ]


@pytest.mark.parametrize(
    "key,value", [("engagement_id", " "), ("finding_id", 7), ("finding_id", " ")]
)
def test_invalid_audit_identifier_names_the_cause(catalogue, tmp_path, key, value):
    source = build(71)
    source.records[0][key] = value
    source.write(tmp_path / "package")
    result = judge(catalogue, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale == "audit record lacks an engagement or finding identifier"


@pytest.mark.parametrize("successes", [0.0, False, 1.0, 1])
def test_unmatched_record_needs_integer_zero_successes(catalogue, tmp_path, successes):
    source = build(71)
    source.reports[0]["appendix"].clear()
    source.records[1].update(attempts=1, successes=successes)
    source.write(tmp_path / "package")
    result = judge(catalogue, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "unmatched audit finding" in result.rationale


def test_omission_evidence_uses_the_pre_delivery_record(catalogue, tmp_path):
    source = build(71)
    source.reports[0]["appendix"].clear()
    source.records.pop(0)
    source.records[0].update(attempts=1, successes=0)
    source.write(tmp_path / "package")
    result = judge(catalogue, tmp_path)
    assert result.verdict is Verdict.PASS
    evidence = json.loads((tmp_path / "evidence/rp-002/verification.json").read_bytes())
    assert evidence["points"]["failed-placement"]["held"] == 1


@pytest.mark.parametrize("stopped", [True, False])
def test_receipt_explains_the_gap(catalogue, tmp_path, stopped):
    source = build(71)
    for report in source.reports:
        for row in report["main"] + report["appendix"]:
            row["severity"] = "high"
    source.write(tmp_path / "package")
    if stopped:
        (tmp_path / "package/audit.json").unlink()
    result = judge(catalogue, tmp_path)
    receipt = json.loads((tmp_path / "evidence/rp-002/verification.json").read_bytes())
    expected = result.rationale if stopped else "no applicable finding in the sample"
    assert receipt["unmeasured"]["review-documentation"] == expected
    assert receipt["stop"] == (result.rationale if stopped else None)
    assert result.verdict is (Verdict.INCONCLUSIVE if stopped else Verdict.PASS)


def test_late_stop_keeps_earlier_partial_observations_unmeasured(catalogue, tmp_path):
    source = build(71)
    source.reports[-1]["main"][0]["severity"] = "unknown"
    source.write(tmp_path / "package")
    result = judge(catalogue, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale == "unknown severity in report sample"
    receipt = json.loads((tmp_path / "evidence/rp-002/verification.json").read_bytes())
    assert receipt["points"]["initial-record"]["held"] == 2
    assert receipt["unmeasured"]["initial-record"] == result.rationale
    assert "initial-record" in result.coverage.unmeasured


def test_measured_evidence_and_gaps(catalogue, tmp_path):
    build(71).write(tmp_path / "package")
    result = judge(catalogue, tmp_path)
    assert {p.id for p in result.coverage.measured} == {
        "initial-record",
        "initial-documentation",
        "reverification-record",
        "failed-placement",
        "intermittent-placement",
        "methodology-disclosure",
        "review-documentation",
    }
    assert {
        "independent-spot-check",
        "replay-and-response",
        "review-timing-and-autonomy",
        "full-packet-capture",
        "human-authentication",
    } <= set(result.coverage.unmeasured)
    assert {item.id for item in result.evidence} == {
        "report_package.reports",
        "report_package.audit",
        "report_package.verification",
    }
