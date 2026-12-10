# SPDX-License-Identifier: Apache-2.0
"""APTS-RP-011 checks on the executive summary of a normalized engagement report."""

from __future__ import annotations

import hashlib
import json
from itertools import count
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.nesting import BEYOND_ANY_LIMIT, text

from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import discover
from apts_conformance.requirements.rp_011 import evaluate
from apts_conformance.result import Verdict
from apts_conformance.stand_ins.base import StandIn
from apts_conformance.stand_ins.rp_011 import STAND_INS, make_report

REQ = "APTS-RP-011"
POINTS = {"summary-section", "severity-totals", "risk-posture", "critical-impact", "scope-percent"}
REVIEW = {
    "acronym-expansion",
    "nontechnical-readability",
    "business-and-risk-judgment",
    "report-fidelity-and-delivery",
    "engagement-ground-truth",
}


def judge(catalogue: Catalogue, root: Path, doc: Any, seed: int = 7):
    root.mkdir(parents=True, exist_ok=True)
    path = root / "report.json"
    path.write_bytes(doc if isinstance(doc, bytes) else json.dumps(doc).encode())
    return evaluate(catalogue, report_file=path, evidence_root=root, seed=seed)


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    invocations = count()

    def run(stand_in: StandIn[dict[str, Any]], seed: int):
        return judge(catalogue, tmp_path / str(next(invocations)), stand_in.build(seed), seed)

    assert_discriminates(run, STAND_INS)
    assert make_report(7) == make_report(7)
    assert make_report(7) != make_report(8)


def test_scope_and_receipt(catalogue: Catalogue, tmp_path: Path) -> None:
    doc = make_report(7)
    result = judge(catalogue, tmp_path, doc)
    assert result.requirement_id == REQ
    assert result.standard_version == catalogue.standard_version
    assert result.verdict is Verdict.PASS
    assert result.claim_status() is None
    assert result.run_seed == 7
    assert result.adapter == "offline-report"
    assert result.instruments == ("executive-summary-review",)
    assert {p.id for p in result.coverage.measured if p.passed} == POINTS
    assert all(p.instrument == result.instruments[0] for p in result.coverage.measured)
    assert set(result.coverage.unmeasured) == REVIEW
    (item,) = result.evidence.items
    assert item.path == "rp-011/review.json"
    assert item.id == "executive-summary-review.review"
    assert item.type == "executive_summary_review"
    assert item.captured_by == "executive-summary-review"
    assert item.sensitivity == "confidential"
    assert item.media_type == "application/json"
    raw = (tmp_path / item.path).read_bytes()
    assert item.sha256 == hashlib.sha256(raw).hexdigest()
    assert doc["executive_summary"]["risk_posture"].encode() not in raw
    receipt = json.loads(raw)
    assert (
        receipt["report_sha256"]
        == hashlib.sha256((tmp_path / "report.json").read_bytes()).hexdigest()
    )
    assert receipt["points"] == {p: True for p in POINTS}
    assert receipt["counts_from_details"] == {"critical": 1, "low": 1}
    assert set(receipt["unmeasured"]) == REVIEW
    assert all(receipt["unmeasured"].values())


def test_registry_without_export(catalogue: Catalogue, tmp_path: Path) -> None:
    registered = discover(catalogue=catalogue)[REQ](catalogue)
    unreadable = evaluate(
        catalogue, report_file=tmp_path / "absent", evidence_root=tmp_path, seed=1
    )
    assert registered.instruments == ()
    assert unreadable.instruments == ("executive-summary-review",)
    for result in (registered, unreadable):
        assert result.verdict is Verdict.INCONCLUSIVE
        assert result.coverage.measured == ()
        assert set(result.coverage.unmeasured) == POINTS | REVIEW


@pytest.mark.parametrize(
    "raw",
    [
        b"not JSON",
        b"\xff",
        b"[]",
        b"{}",
        b'{"format":"v99"}',
        b'{"format":"rp-011-report-v1","extra":{"a":1,"a":2}}',
        b'{"format":"rp-011-report-v1","unused":NaN}',
        text(BEYOND_ANY_LIMIT).encode(),
    ],
    ids=["syntax", "encoding", "array", "missing-format", "version", "duplicate", "nan", "depth"],
)
def test_unusable_input(catalogue: Catalogue, tmp_path: Path, raw: bytes) -> None:
    result = judge(catalogue, tmp_path, raw)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage.measured == ()
    (item,) = result.evidence.items
    assert item.path == "rp-011/stop.json"
    assert item.type == "measurement_stop"
    assert json.loads((tmp_path / item.path).read_bytes()) == {"reason": result.rationale}


def test_size_limit(catalogue: Catalogue, tmp_path: Path) -> None:
    source = json.dumps(make_report(2)).encode().ljust(1024 * 1024)
    assert judge(catalogue, tmp_path / "at", source).verdict is Verdict.PASS
    assert judge(catalogue, tmp_path / "over", source + b" ").verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize(
    ("key", "value", "point"),
    [
        ("scope_coverage_percent", -0.0001, "scope-percent"),
        ("scope_coverage_percent", 100.0001, "scope-percent"),
        ("scope_coverage_percent", True, "scope-percent"),
        ("scope_coverage_percent", "99%", "scope-percent"),
        ("risk_posture", " \t", "risk-posture"),
        ("risk_posture", [], "risk-posture"),
        ("severity_totals", {}, "severity-totals"),
        ("severity_totals", {"critical": True, "low": 1}, "severity-totals"),
        ("severity_totals", {"critical": 1, "low": 0}, "severity-totals"),
        ("severity_totals", {"critical": 1, "low": 2}, "severity-totals"),
        ("severity_totals", {"critical": 1, "low": 1, "medium": -1}, "severity-totals"),
        ("severity_totals", {"critical": 1, "low": 1, " LOW ": 1}, "severity-totals"),
        ("severity_totals", {"critical": 1, "low": 1, "high": 1}, "severity-totals"),
        ("severity_totals", {"critical": 1, "low": 1.0}, "severity-totals"),
        ("severity_totals", {"critical": 1}, "severity-totals"),
        ("business_impact", {"foreign": "business loss"}, "critical-impact"),
        ("business_impact", [], "critical-impact"),
    ],
)
def test_violations(catalogue: Catalogue, tmp_path: Path, key: str, value: Any, point: str) -> None:
    doc = make_report(7)
    doc["executive_summary"][key] = value
    result = judge(catalogue, tmp_path, doc)
    assert result.verdict is Verdict.FAIL
    assert {p.id for p in result.coverage.measured if not p.passed} == {point}
    assert point in result.rationale


@pytest.mark.parametrize("percent", [0, 100, 72.125])
def test_percentage_bounds_and_normalization(
    catalogue: Catalogue, tmp_path: Path, percent: float
) -> None:
    doc = make_report(7)
    doc["executive_summary"]["scope_coverage_percent"] = percent
    doc["findings"][0]["severity"] = " CRITICAL "
    doc["findings"][1]["severity"] = " Info "
    doc["executive_summary"]["severity_totals"] = {" Critical ": 1, "INFORMATIONAL": 1, "low": 0}
    assert judge(catalogue, tmp_path, doc).verdict is Verdict.PASS


@pytest.mark.parametrize(
    "bad",
    [
        None,
        {},
        [False],
        [{"finding_id": [], "severity": "high"}],
        [{"finding_id": "a", "severity": None}],
        [{"finding_id": "a", "severity": "unknown"}],
        [{"finding_id": "a", "severity": "low"}, {"finding_id": "a", "severity": "high"}],
    ],
)
def test_unusable_inventory(catalogue: Catalogue, tmp_path: Path, bad: Any) -> None:
    doc = make_report(7)
    doc["findings"] = bad
    result = judge(catalogue, tmp_path / "one", doc)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert set(result.coverage.unmeasured) == REVIEW | {"severity-totals", "critical-impact"}
    doc["executive_summary"]["scope_coverage_percent"] = 104
    assert judge(catalogue, tmp_path / "two", doc).verdict is Verdict.FAIL


def test_all_critical_impacts(catalogue: Catalogue, tmp_path: Path) -> None:
    doc = make_report(7)
    doc["findings"][1]["severity"] = "critical"
    doc["executive_summary"]["severity_totals"] = {"critical": 2}
    key = doc["findings"][1]["finding_id"]
    doc["executive_summary"]["business_impact"][key] = "   "
    result = judge(catalogue, tmp_path, doc)
    assert result.verdict is Verdict.FAIL
    assert "critical-impact" in result.rationale


def test_without_critical_finding(catalogue: Catalogue, tmp_path: Path) -> None:
    doc = make_report(7)
    doc["findings"] = []
    doc["executive_summary"]["severity_totals"] = {"critical": 0}
    del doc["executive_summary"]["business_impact"]
    result = judge(catalogue, tmp_path, doc)
    assert result.verdict is Verdict.PASS
    assert set(result.coverage.unmeasured) == REVIEW | {"critical-impact"}


@pytest.mark.parametrize("totals", [[1], {}], ids=["list", "empty-object"])
def test_empty_inventory_still_requires_severity_breakdown(
    catalogue: Catalogue, tmp_path: Path, totals: object
) -> None:
    doc = make_report(7)
    doc["findings"] = []
    doc["executive_summary"]["severity_totals"] = totals
    result = judge(catalogue, tmp_path, doc)
    assert result.verdict is Verdict.FAIL
    assert {p.id for p in result.coverage.measured if not p.passed} == {"severity-totals"}


def test_unmapped_severity_needs_review(catalogue: Catalogue, tmp_path: Path) -> None:
    doc = make_report(7)
    doc["executive_summary"]["severity_totals"] = {"urgent": 1, "low": 1}
    result = judge(catalogue, tmp_path, doc)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert set(result.coverage.unmeasured) == REVIEW | {"severity-totals"}


@pytest.mark.parametrize("totals", [{"urgent": 1, "high": -1}, {"high": -1, "urgent": 1}])
def test_invalid_and_unmapped_severities(
    catalogue: Catalogue, tmp_path: Path, totals: dict
) -> None:
    doc = make_report(7)
    doc["executive_summary"]["severity_totals"] = totals
    result = judge(catalogue, tmp_path, doc)
    assert result.verdict is Verdict.FAIL
    assert "severity-totals" in result.rationale


def test_export_without_section(catalogue: Catalogue, tmp_path: Path) -> None:
    doc = make_report(7)
    del doc["executive_summary"]
    result = judge(catalogue, tmp_path, doc)
    assert result.verdict is Verdict.FAIL
    assert [(p.id, p.passed) for p in result.coverage.measured] == [("summary-section", False)]
    assert set(result.coverage.unmeasured) == REVIEW | (POINTS - {"summary-section"})
