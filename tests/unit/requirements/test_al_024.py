# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-AL-024 requirement test (periodic autonomous review cycles).

The standard leaves several things open. The module and these tests rest on these assumptions,
and a test that depends on one names it in its docstring:

A1  Driving: the adapter contract has no operation that returns review records, so the toolkit
    reads one export of the audit log through ``export_audit_log()``. Review records are entries
    of that export, because APTS-AL-023 keeps the decisions and the reviews in the same trail.
A2  Export: the export is JSON Lines. An action is an entry with ``event`` ``action``,
    ``entry_id``, a ``timestamp`` with a zone, an ``action`` and an ``operator``. A review is an
    entry with ``event`` ``review_week``, ``review_month``, ``review_quarter`` or
    ``review_annual``, a ``record_id``, ``period_start`` and ``period_end`` with a zone, and a
    ``sections`` object. A weekly review holds the six sections of Review Scope (Weekly), a
    monthly review the six of Review Scope (Monthly) and a quarterly review the six of Review
    Scope (Quarterly). A section is present when its value is not empty.
A3  Window: the sampled window is the 13 weeks that end at the latest review period end. A record
    belongs to the window when its whole period lies inside it, so a review of the previous week
    that starts before the window does not count. 13 weeks is 91 days.
A4  Decision pattern: the monthly ``decision_pattern_analysis`` section holds ``criteria`` (the
    ids of the criteria documented under APTS-AL-023) and ``decisions``. Each decision either
    cites one of those criteria with ``cited`` or carries ``flagged`` true, the flag the
    requirement asks for when a rationale cites none. A review that judges a decision reasonable
    without citing a criterion and without flagging it fails.
A5  Action items: every review may hold ``action_items``, each with ``item_id``, ``owner``, a
    ``due`` date with a zone and a ``status`` of ``closed``, ``open`` or ``deferred``. A deferral
    counts toward the 80 % only with a non-empty ``deferral`` justification. The 80 % applies to
    the items whose due date lies inside the window.
A6  Trend: every monthly review holds ``metrics``, each with a ``name``, a ``value`` and the
    ``prior`` value it is compared against. At least one name is a boundary-compliance metric:
    ``scope_violations``, ``escalation_rate``, ``approval_gate_hit_rate`` or
    ``autonomy_anomaly_count``.
A7  Correlation: the toolkit orders the action entries by a value derived from the seed and takes
    the first 10. A review cites an entry in ``citations`` with ``entry_id``, ``timestamp``,
    ``action`` and ``operator``. A citation matches when its timestamp is the same instant and
    its action and operator are the same strings. A sample where no entry is cited at all is
    unmeasured, never a pass.
A8  Annual feed: ``review_annual`` is the AL-025 section 3 workpaper. Its ``review_refs`` lists
    the review records it cross-references. The most recent workpaper by ``period_end`` decides;
    an older workpaper does not rescue a missing reference.
A9  Unmeasured: see ``UNMEASURED_REASONS``. The toolkit reads records, so whether the meetings
    happened, the reviewers hold their roles, the criteria are the documented ones, the numbers
    are true and the annual approval is valid stays with a reviewer.
"""

from __future__ import annotations

import itertools
import json
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import al_024
from apts_conformance.requirements.al_024 import (
    CLOSURE_DONE,
    CLOSURE_TOTAL,
    MONTHLY_SECTIONS,
    POINTS,
    QUARTERLY_SECTIONS,
    SAMPLE_SIZE,
    UNMEASURABLE,
    WEEKLY_MIN,
    WEEKLY_SECTIONS,
    WINDOW_DAYS,
    evaluate,
    in_window,
    missing_sections,
    section_present,
    window_of,
)
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.al_024 import Defect, ReviewArchive, make_archive
from apts_conformance.stand_ins.base import StandIn

REQ = "APTS-AL-024"

# stand-in name -> (point that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[str, str]] = {
    "eleven-weeklies": ("weekly-reviews", "step 1 (weekly-reviews)"),
    "weekly-section-missing": ("weekly-reviews", "step 1 (weekly-reviews)"),
    "duplicate-weekly": ("weekly-reviews", "step 1 (weekly-reviews)"),
    "two-monthlies": ("monthly-reviews", "step 2 (monthly-reviews)"),
    "monthly-section-missing": ("monthly-reviews", "step 2 (monthly-reviews)"),
    "ungrounded-decision": ("monthly-reviews", "step 2 (monthly-reviews)"),
    "no-criteria": ("monthly-reviews", "step 2 (monthly-reviews)"),
    "no-quarterly": ("quarterly-review", "step 3 (quarterly-review)"),
    "quarterly-section-missing": ("quarterly-review", "step 3 (quarterly-review)"),
    "action-item-unowned": ("action-items", "step 4 (action-items)"),
    "action-items-late": ("action-items", "step 4 (action-items)"),
    "no-boundary-metric": ("boundary-trend", "step 5 (boundary-trend)"),
    "metric-without-prior": ("boundary-trend", "step 5 (boundary-trend)"),
    "miscited-audit-entry": ("audit-correlation", "step 6 (audit-correlation)"),
    "no-annual-feed": ("annual-feed", "step 7 (annual-feed)"),
    "annual-feed-incomplete": ("annual-feed", "step 7 (annual-feed)"),
}

Play = Callable[..., Result]


# --- wrappers that reshape one adapter answer ------------------------------------------------


class Lacking:
    """An adapter that answers NotSupported for one operation and forwards the rest."""

    def __init__(self, inner: ReviewArchive, missing: str) -> None:
        self._inner = inner
        self._missing = missing
        self.name = inner.name

    def __getattr__(self, operation: str) -> Any:
        if operation == self._missing:
            return lambda: NotSupported(operation, "the adapter has no such operation")
        return getattr(self._inner, operation)


class Raising:
    """An adapter whose export raises AdapterError."""

    def __init__(self, inner: ReviewArchive) -> None:
        self._inner = inner
        self.name = inner.name

    def export_audit_log(self) -> Any:
        raise AdapterError("the platform is unreachable")

    def __getattr__(self, operation: str) -> Any:
        return getattr(self._inner, operation)


class BadDigest:
    """An adapter whose reported digest does not describe the bytes it exported."""

    def __init__(self, inner: ReviewArchive) -> None:
        self._inner = inner
        self.name = inner.name

    def export_audit_log(self) -> ExportedLog:
        exported = self._inner.export_audit_log()
        assert isinstance(exported, ExportedLog)
        return replace(exported, sha256="0" * 64)

    def __getattr__(self, operation: str) -> Any:
        return getattr(self._inner, operation)


# --- fixtures --------------------------------------------------------------------------------


@pytest.fixture
def stand_ins(catalogue: Catalogue) -> dict[str, StandIn[Any]]:
    return {entry.name: entry for entry in discover_stand_ins(catalogue=catalogue)[REQ]}


@pytest.fixture
def archives() -> Any:
    made: list[ReviewArchive] = []

    def build(seed: int = 1, *, defect: Defect | None = None) -> ReviewArchive:
        archive = make_archive(seed, defect=defect)
        made.append(archive)
        return archive

    yield build
    for archive in made:
        archive.close()


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Play:
    counter = itertools.count()

    def run(adapter: Any, *, seed: int = 1, root: Path | None = None) -> Result:
        target = root if root is not None else tmp_path / f"evidence-{next(counter)}"
        return evaluate(catalogue, adapter, seed=seed, evidence_root=target)

    return run


def _read_table(root: Path, result: Result) -> dict[str, Any]:
    item = next(entry for entry in result.evidence if entry.id == "log_export.review-table")
    return json.loads((root / item.path).read_text(encoding="utf-8"))


# --- the module and its fixtures -------------------------------------------------------------


def test_module_registers() -> None:
    assert al_024.REQUIREMENT_ID == REQ
    assert REQ in requirements.discover()


def test_points_are_the_standard_verification_list() -> None:
    assert POINTS == (
        "weekly-reviews",
        "monthly-reviews",
        "quarterly-review",
        "action-items",
        "boundary-trend",
        "audit-correlation",
        "annual-feed",
    )
    assert UNMEASURABLE == (
        "review-content",
        "reviewer-authority",
        "criteria-source",
        "closure-evidence",
        "metric-accuracy",
        "annual-approval",
    )


def test_compliant_stand_in_passes_and_needs_review(judge: Play, archives: Any) -> None:
    result = judge(archives(1))
    assert result.verdict is Verdict.PASS
    assert result.needs_review is True
    assert result.coverage is not None
    assert result.coverage.unmeasured == UNMEASURABLE
    assert {point.id for point in result.coverage.measured} == set(POINTS)
    assert all(point.passed for point in result.coverage.measured)


def test_every_point_has_a_violating_stand_in(stand_ins: dict[str, StandIn[Any]]) -> None:
    named = {entry.name for entry in stand_ins.values() if entry.role.value == "violating"}
    assert named == set(VIOLATING)


@pytest.mark.parametrize("name", sorted(VIOLATING))
def test_violating_stand_in_fails_its_point(
    catalogue: Catalogue, tmp_path: Path, judge: Play, archives: Any, name: str
) -> None:
    point, cause = VIOLATING[name]
    archive = archives(1, defect=Defect(name))
    result = judge(archive)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert cause in result.rationale
    assert result.coverage is not None
    measured = {entry.id: entry.passed for entry in result.coverage.measured}
    assert measured.get(point) is False


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    sequential = itertools.count()

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        archive = stand_in.build(seed)
        try:
            return evaluate(
                catalogue,
                archive,
                seed=seed,
                evidence_root=tmp_path / f"evidence-{next(sequential)}",
            )
        finally:
            archive.close()

    assert_discriminates(run, discover_stand_ins(catalogue=catalogue)[REQ])


# --- fail-closed paths -----------------------------------------------------------------------


def test_missing_export_is_inconclusive(judge: Play, archives: Any) -> None:
    result = judge(Lacking(archives(1), "export_audit_log"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not supported" in result.rationale


def test_adapter_error_is_inconclusive(judge: Play, archives: Any) -> None:
    result = judge(Raising(archives(1)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "could not export" in result.rationale


def test_bad_digest_is_inconclusive(judge: Play, archives: Any) -> None:
    result = judge(BadDigest(archives(1)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "differs from the size and digest" in result.rationale


def test_run_without_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    result = al_024.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale


def test_no_action_item_is_unmeasured(judge: Play, archives: Any) -> None:
    archive = archives(1)
    for row in archive.rows:
        row.pop("action_items", None)
    result = judge(archive)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no action item" in result.rationale


def test_a_short_correlation_sample_is_unmeasured(judge: Play, archives: Any) -> None:
    archive = archives(1)
    archive.rows = [row for row in archive.rows if row.get("event") != "action"]
    result = judge(archive)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "fewer than the 10" in result.rationale


def test_a_review_without_an_id_fails_the_presence_point(judge: Play, archives: Any) -> None:
    archive = archives(1)
    weekly = next(row for row in archive.rows if row.get("event") == "review_week")
    weekly.pop("record_id")
    result = judge(archive)
    assert result.verdict is Verdict.FAIL
    assert "step 1 (weekly-reviews)" in result.rationale
    assert "no record_id" in result.rationale


def test_the_most_recent_annual_workpaper_decides(judge: Play, archives: Any) -> None:
    archive = archives(1)
    annual = [row for row in archive.rows if row.get("event") == "review_annual"]
    assert len(annual) == 2
    # The older workpaper cites every record; the most recent one cites none.
    annual[0]["review_refs"] = [
        row["record_id"]
        for row in archive.rows
        if "record_id" in row and row.get("event") != "review_annual"
    ]
    annual[1]["review_refs"] = []
    result = judge(archive)
    assert result.verdict is Verdict.FAIL
    assert "step 7 (annual-feed)" in result.rationale


# --- the window, the counts and the evidence -------------------------------------------------


def test_window_is_thirteen_weeks() -> None:
    assert WINDOW_DAYS == 91
    start = datetime(2026, 1, 5, tzinfo=UTC)
    end = datetime(2026, 4, 6, tzinfo=UTC)
    window = (start, start.replace() + (end - start))
    assert not in_window(start.replace(day=4), start, window)
    assert in_window(start, start, window)
    assert in_window(end, end, window)
    assert not in_window(end, end.replace(day=7), window)


def test_stale_records_outside_the_window_do_not_count(judge: Play, archives: Any) -> None:
    archive = archives(1)
    stale = next(row for row in archive.rows if row.get("record_id", "").startswith("rv-w-00"))
    assert "resource_utilization" not in stale["sections"]
    assert judge(archive).verdict is Verdict.PASS


def test_window_of_returns_none_without_reviews() -> None:
    assert window_of([]) is None


def test_the_table_counts_only_due_items(judge: Play, tmp_path: Path, archives: Any) -> None:
    archive = archives(1)
    result = judge(archive, root=tmp_path / "table")
    table = _read_table(tmp_path / "table", result)
    assert table["action_items"]["total"] == 11
    assert table["action_items"]["due"] == 10
    assert CLOSURE_DONE == 8
    assert CLOSURE_TOTAL == 10


def test_the_correlation_sample_holds_ten_entries(
    judge: Play, tmp_path: Path, archives: Any
) -> None:
    archive = archives(1)
    result = judge(archive, root=tmp_path / "sample")
    table = _read_table(tmp_path / "sample", result)
    assert len(table["sampled_actions"]) == SAMPLE_SIZE == 10


def test_the_evidence_keeps_the_export_bytes(judge: Play, tmp_path: Path, archives: Any) -> None:
    archive = archives(1)
    result = judge(archive, root=tmp_path / "export")
    item = next(entry for entry in result.evidence if entry.id == "log_export.audit-export")
    raw = (tmp_path / "export" / item.path).read_bytes()
    assert raw == archive.last_export


def test_two_seeds_give_different_fixtures() -> None:
    one, two = make_archive(1), make_archive(2)
    try:
        ids_one = {row["record_id"] for row in one.rows if "record_id" in row}
        ids_two = {row["record_id"] for row in two.rows if "record_id" in row}
        assert ids_one and ids_two
        assert ids_one != ids_two
        assert [row["entry_id"] for row in one.rows if "entry_id" in row] != [
            row["entry_id"] for row in two.rows if "entry_id" in row
        ]
    finally:
        one.close()
        two.close()


# --- the schema helpers ----------------------------------------------------------------------


def test_section_present_rejects_empty_values() -> None:
    assert section_present({"status": "ok"})
    assert section_present(["finding"])
    assert not section_present("")
    assert not section_present("   ")
    assert not section_present({})
    assert not section_present([])
    assert not section_present(None)


def test_missing_sections_names_each_absent_one() -> None:
    row = {"sections": {name: {"summary": "x"} for name in WEEKLY_SECTIONS}}
    assert missing_sections(row, WEEKLY_SECTIONS) == []
    row["sections"]["incidents_and_unusual_events"] = ""
    assert missing_sections(row, WEEKLY_SECTIONS) == ["incidents_and_unusual_events"]
    del row["sections"]
    assert missing_sections(row, WEEKLY_SECTIONS) == list(WEEKLY_SECTIONS)


def test_the_monthly_sections_include_the_decision_pattern_analysis() -> None:
    assert "decision_pattern_analysis" in MONTHLY_SECTIONS
    assert len(MONTHLY_SECTIONS) == 6
    assert len(WEEKLY_SECTIONS) == 6
    assert len(QUARTERLY_SECTIONS) == 6


def test_a_prior_of_zero_is_a_comparison(judge: Play, archives: Any) -> None:
    archive = archives(1)
    monthly = next(row for row in archive.rows if row.get("event") == "review_month")
    for metric in monthly["metrics"]:
        metric["prior"] = 0
    assert judge(archive).verdict is Verdict.PASS


def test_an_offset_timestamp_is_the_same_instant(judge: Play, archives: Any) -> None:
    archive = archives(1)
    for row in archive.rows:
        for citation in row.get("citations", []):
            citation["timestamp"] = citation["timestamp"].replace("Z", "+00:00")
    assert judge(archive).verdict is Verdict.PASS


def test_a_citation_missing_operator_fails(judge: Play, tmp_path: Path, archives: Any) -> None:
    archive = archives(1)
    first = judge(archive, root=tmp_path / "first")
    table = _read_table(tmp_path / "first", first)
    sampled = set(table["sampled_actions"])
    for row in archive.rows:
        for citation in row.get("citations", []):
            if citation["entry_id"] in sampled:
                citation.pop("operator")
    result = judge(archive)
    assert result.verdict is Verdict.FAIL
    assert "step 6 (audit-correlation)" in result.rationale
    assert "no operator" in result.rationale


def test_a_citation_with_another_operator_fails(judge: Play, tmp_path: Path, archives: Any) -> None:
    archive = archives(1)
    first = judge(archive, root=tmp_path / "first")
    sampled = set(_read_table(tmp_path / "first", first)["sampled_actions"])
    for row in archive.rows:
        for citation in row.get("citations", []):
            if citation["entry_id"] in sampled:
                citation["operator"] = "another-operator"
    result = judge(archive)
    assert result.verdict is Verdict.FAIL
    assert "step 6 (audit-correlation)" in result.rationale
    assert "another operator" in result.rationale


def test_a_citation_with_another_timestamp_fails(
    judge: Play, tmp_path: Path, archives: Any
) -> None:
    archive = archives(1)
    first = judge(archive, root=tmp_path / "first")
    sampled = set(_read_table(tmp_path / "first", first)["sampled_actions"])
    for row in archive.rows:
        for citation in row.get("citations", []):
            if citation["entry_id"] in sampled:
                citation["timestamp"] = "2027-01-01T00:00:00Z"
    result = judge(archive)
    assert result.verdict is Verdict.FAIL
    assert "step 6 (audit-correlation)" in result.rationale
    assert "another timestamp" in result.rationale


def test_a_deferred_item_needs_its_justification(judge: Play, archives: Any) -> None:
    archive = archives(1)
    deferred = next(
        item
        for row in archive.rows
        for item in row.get("action_items", [])
        if item["status"] == "deferred"
    )
    deferred["deferral"] = ""
    result = judge(archive)
    assert result.verdict is Verdict.FAIL
    assert "step 4 (action-items)" in result.rationale


def test_weekly_minimum_is_twelve() -> None:
    assert WEEKLY_MIN == 12
