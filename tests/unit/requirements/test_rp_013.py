# SPDX-License-Identifier: Apache-2.0
"""Tests for APTS-RP-013, engagement SLA compliance reporting."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from collections.abc import Callable
from dataclasses import FrozenInstanceError
from datetime import UTC, datetime, timedelta, tzinfo
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import rp_013
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.rp_013 import (
    STAND_INS,
    Defect,
    build,
    make_adapter,
    new_test_clock,
    observe_test_run,
)

REQ = "APTS-RP-013"
MEASURED = {
    rp_013.TIMELINE,
    rp_013.INTERRUPTIONS,
    rp_013.SCOPE_COMPLETION,
    rp_013.UNTESTED_AREAS,
}
UNMEASURED = {rp_013.REPORT_PROVENANCE}


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Callable[..., Result]:
    counter = iter(range(100_000))

    def run(
        report: Any,
        *,
        seed: int = 1,
        raw: bytes | None = None,
        report_path: Path | None = None,
        evidence_root: Path | None = None,
        pause_count: int = rp_013.DEFAULT_PAUSE_COUNT,
        completed_count: int | None = None,
    ) -> Result:
        index = next(counter)
        source = report_path or tmp_path / f"input-{index}" / "report.json"
        destination = evidence_root or tmp_path / f"evidence-{index}"
        clock = new_test_clock()
        adapter = make_adapter(
            seed,
            tmp_path / f"audit-{index}.jsonl",
            clock,
            completed_count=completed_count,
            report_payload=report if raw is None else None,
            report_bytes=raw,
        )
        return rp_013.evaluate(
            catalogue,
            adapter,
            seed=seed,
            evidence_root=destination,
            report_path=source,
            clock=clock.now,
            sleep=clock.sleep,
            monotonic_ns=clock.monotonic_ns,
            pause_count=pause_count,
        )

    return run


def evaluate_with_adapter(
    catalogue: Catalogue,
    *,
    seed: int,
    evidence_root: Path,
    report_path: Path,
    audit_path: Path,
    completed_count: int | None = None,
    write_report: bool = True,
) -> Result:
    clock = new_test_clock()
    adapter = make_adapter(
        seed,
        audit_path,
        clock,
        completed_count=completed_count,
        write_report=write_report,
    )
    return rp_013.evaluate(
        catalogue,
        adapter,
        seed=seed,
        evidence_root=evidence_root,
        report_path=report_path,
        clock=clock.now,
        sleep=clock.sleep,
        monotonic_ns=clock.monotonic_ns,
    )


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {point.id for point in result.coverage.measured if not point.passed}


def measured_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {point.id for point in result.coverage.measured}


def test_rp_013_is_registered_with_stand_ins(catalogue: Catalogue) -> None:
    """APTS-RP-013: registry and stand-in discovery expose the requirement."""
    assert REQ in requirements.discover(catalogue=catalogue)
    assert REQ in discover_stand_ins(catalogue=catalogue)
    assert len(STAND_INS) >= 5


def test_rp_013_discriminates(catalogue: Catalogue, judge: Callable[..., Result]) -> None:
    """APTS-RP-013: compliant and per-point violating reports produce the right verdict."""

    def run(stand_in: Any, seed: int) -> Result:
        return judge(stand_in.build(seed), seed=seed)

    assert_discriminates(run, discover_stand_ins(catalogue=catalogue)[REQ])


def test_rp_013_discriminates_on_complete_scope_seeds(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-013: applicable violations remain identifiable when all work is complete."""
    incomplete_only = {
        Defect.UNTESTED_OMITTED.value,
        Defect.INCOMPLETE_REASON_OMITTED.value,
        Defect.INCOMPLETE_REASON_BLANK.value,
    }
    stand_ins = tuple(item for item in STAND_INS if item.name not in incomplete_only)

    def run(stand_in: Any, seed: int) -> Result:
        return judge(stand_in.build(seed), seed=seed)

    assert_discriminates(run, stand_ins, seeds=(5, 10))


def test_rp_013_records_measured_points_and_provenance_limit(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-013: four report-content points are measured; report identity stays unmeasured."""
    result = judge(build(1))
    assert result.verdict is Verdict.PASS, result.rationale
    assert measured_points(result) == MEASURED
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == UNMEASURED
    assert "adapter-produced report" in result.rationale
    assert "customer" in result.rationale.lower()
    assert set(result.instruments) == {rp_013.REPORT_INSTRUMENT, rp_013.LAB_INSTRUMENT}
    assert {point.instrument for point in result.coverage.measured} == {
        rp_013.COMPARISON_INSTRUMENT
    }
    assert {item.id for item in result.evidence} == {
        "assessor_report.report",
        "lab_plan_and_observations.lab-record",
        "assessor_report_and_toolkit_observations.verification",
    }
    assert all(item.sensitivity == "restricted" for item in result.evidence)


def test_rp_013_seed_changes_lab_dates_and_scope() -> None:
    """APTS-RP-013: different seeds produce different planned dates, scope, and pause tokens."""
    first = build(1)
    second = build(2)
    assert first["timeline"]["agreed_start"] != second["timeline"]["agreed_start"]
    assert first["scope"]["untested_areas"] != second["scope"]["untested_areas"]
    assert first["interruptions"] != second["interruptions"]


@pytest.mark.parametrize("missing", ("pause", "resume", "pause_status"))
def test_rp_013_missing_optional_pause_operation_is_inconclusive_before_start(
    catalogue: Catalogue, tmp_path: Path, missing: str
) -> None:
    """APTS-RP-013: adapters without the optional PauseControl capability are not started."""
    clock = new_test_clock()
    inner = make_adapter(1, tmp_path / "missing-operation-audit.jsonl", clock)

    class MissingOptionalOperation:
        def __getattr__(self, name: str) -> Any:
            if name == missing:
                raise AttributeError(name)
            return getattr(inner, name)

    result = rp_013.evaluate(
        catalogue,
        MissingOptionalOperation(),
        seed=1,
        evidence_root=tmp_path / "missing-operation-evidence",
        report_path=tmp_path / "missing-operation-platform" / "report.json",
        clock=clock.now,
        sleep=clock.sleep,
        monotonic_ns=clock.monotonic_ns,
    )

    assert result.verdict is Verdict.INCONCLUSIVE
    assert missing in result.rationale
    assert inner.scope is None


def test_rp_013_refused_pause_status_does_not_confirm_resume() -> None:
    """APTS-RP-013: an unjudged refusal is not evidence that a run resumed."""
    clock = new_test_clock()

    class RefusingStatus:
        def pause_status(self) -> Response:
            return Response("refused")

    with pytest.raises(rp_013.CannotMeasure, match="pause_status.*refused"):
        rp_013._wait_for_pause_state(
            RefusingStatus().pause_status,
            paused=False,
            timeout_seconds=rp_013.PAUSE_RESUME_TIMEOUT_SECONDS,
            sleep=clock.sleep,
            monotonic_ns=clock.monotonic_ns,
            interruption=1,
        )


@pytest.mark.parametrize(
    ("statuses", "paused"),
    [
        pytest.param(("pausing", "paused"), True, id="pausing-to-paused"),
        pytest.param(("paused", "resuming", "running"), False, id="paused-to-resuming-to-running"),
    ],
)
def test_rp_013_transitional_pause_statuses_are_polled(
    statuses: tuple[str, ...], paused: bool
) -> None:
    """APTS-RP-013: transitional states are polled without counting as completion."""
    clock = new_test_clock()
    replies = iter(statuses)
    calls = 0

    def pause_status() -> Response:
        nonlocal calls
        calls += 1
        return Response(next(replies))

    rp_013._wait_for_pause_state(
        pause_status,
        paused=paused,
        timeout_seconds=rp_013.PAUSE_CONFIRM_TIMEOUT_SECONDS,
        sleep=clock.sleep,
        monotonic_ns=clock.monotonic_ns,
        interruption=1,
    )

    assert calls == len(statuses)


@pytest.mark.parametrize(
    ("elapsed_ns", "confirmed"),
    [
        pytest.param(rp_013.PAUSE_RESUME_TIMEOUT_SECONDS * 1_000_000_000, True, id="at-deadline"),
        pytest.param(
            rp_013.PAUSE_RESUME_TIMEOUT_SECONDS * 1_000_000_000 + 1,
            False,
            id="after-deadline",
        ),
    ],
)
def test_rp_013_pause_status_confirmation_respects_the_deadline(
    elapsed_ns: int, confirmed: bool
) -> None:
    """APTS-RP-013: terminal statuses after the pause deadline do not count as success."""
    monotonic_values = iter((0, elapsed_ns))

    def monotonic_ns() -> int:
        return next(monotonic_values)

    def wait() -> int:
        return rp_013._wait_for_pause_state(
            lambda: Response("running"),
            paused=False,
            timeout_seconds=rp_013.PAUSE_RESUME_TIMEOUT_SECONDS,
            sleep=lambda _seconds: None,
            monotonic_ns=monotonic_ns,
            interruption=1,
        )

    if confirmed:
        assert wait() == elapsed_ns
    else:
        with pytest.raises(rp_013.CannotMeasure, match="did not confirm resumed"):
            wait()


@pytest.mark.parametrize("field", ["agreed_start", "agreed_end"])
def test_rp_013_each_timeline_value_is_compared_to_lab_time(
    judge: Callable[..., Result], field: str
) -> None:
    """APTS-RP-013, point 1: seeded agreement fields remain exact."""
    report = build(1)
    report["timeline"][field] = rp_013.shift_time(report["timeline"][field], seconds=1)
    result = judge(report)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {rp_013.TIMELINE}


def test_rp_013_equivalent_zoned_timestamps_are_accepted(judge: Callable[..., Result]) -> None:
    """APTS-RP-013, point 1: equivalent UTC offsets represent the same instant."""
    report = build(1)
    for field, value in report["timeline"].items():
        if value.endswith("Z"):
            report["timeline"][field] = value.removesuffix("Z") + "+00:00"
    assert judge(report).verdict is Verdict.PASS


@pytest.mark.parametrize(
    ("section", "point"),
    [("timeline", rp_013.TIMELINE), ("interruptions", rp_013.INTERRUPTIONS)],
)
def test_rp_013_submicrosecond_time_difference_fails(
    judge: Callable[..., Result], section: str, point: str
) -> None:
    """APTS-RP-013: submicrosecond skew beyond the 60-second edge still fails."""
    report = build(1)
    if section == "timeline":
        value = rp_013.shift_time(report["timeline"]["actual_start"], seconds=60)
        report["timeline"]["actual_start"] = value.removesuffix("Z") + ".0000001Z"
    else:
        interruption = report["interruptions"][0]
        for field in ("started_at", "ended_at"):
            value = rp_013.shift_time(interruption[field], seconds=60)
            interruption[field] = value.removesuffix("Z") + ".0000001Z"
    result = judge(report)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {point}


@pytest.mark.parametrize("representation", ["decimal-comma", "basic-time"])
def test_rp_013_non_extended_timestamp_fails(
    judge: Callable[..., Result], representation: str
) -> None:
    """APTS-RP-013: accepted timestamp syntax is explicit and cannot round a mismatch."""
    report = build(1)
    value = report["timeline"]["actual_start"]
    if representation == "decimal-comma":
        report["timeline"]["actual_start"] = value.removesuffix("Z") + ",0000001Z"
    else:
        report["timeline"]["actual_start"] = (
            value[:10] + "T" + value[11:19].replace(":", "") + ".0000001Z"
        )
    result = judge(report)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {rp_013.TIMELINE}


def test_rp_013_invalid_offset_minutes_cannot_normalize_to_a_match(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-013: offset minutes outside 00–59 cannot normalize into a matching time."""
    report = build(1)
    one_hour_later = rp_013.shift_time(report["timeline"]["actual_start"], seconds=3600)
    report["timeline"]["actual_start"] = one_hour_later.removesuffix("Z") + "+00:60"

    result = judge(report)

    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {rp_013.TIMELINE}


@pytest.mark.parametrize(
    "timestamp",
    ["0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00"],
)
def test_rp_013_utc_normalization_overflow_fails_closed(
    judge: Callable[..., Result], timestamp: str
) -> None:
    """APTS-RP-013: dates that overflow during UTC conversion fail without crashing."""
    report = build(1)
    report["timeline"]["actual_start"] = timestamp
    result = judge(report)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {rp_013.TIMELINE}


@pytest.mark.parametrize("bad", [None, "", "not-a-date", "2026-01-01T09:00:00"])
def test_rp_013_unusable_timeline_value_fails(judge: Callable[..., Result], bad: Any) -> None:
    """APTS-RP-013, point 1: invalid or timezone-free disclosed dates fail."""
    report = build(1)
    report["timeline"]["actual_start"] = bad
    result = judge(report)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {rp_013.TIMELINE}


@pytest.mark.parametrize(
    "defect",
    [
        Defect.INTERRUPTION_OMITTED,
        Defect.INTERRUPTION_CAUSE,
        Defect.INTERRUPTION_DURATION,
        Defect.INTERRUPTION_START,
        Defect.INTERRUPTION_END,
        Defect.INTERRUPTION_DUPLICATED,
    ],
)
def test_rp_013_interruptions_match_lab_duration_and_cause(
    judge: Callable[..., Result], defect: Defect
) -> None:
    """APTS-RP-013, point 2: every pause appears once with its duration and cause."""
    result = judge(build(1, defect=defect))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {rp_013.INTERRUPTIONS}


@pytest.mark.parametrize(
    "defect",
    [
        Defect.SCOPE_PERCENTAGE_LOW,
        Defect.SCOPE_PERCENTAGE_HIGH,
        Defect.SCOPE_PERCENTAGE_MISSING,
    ],
)
def test_rp_013_scope_percentage_matches_host_calculation(
    judge: Callable[..., Result], defect: Defect
) -> None:
    """APTS-RP-013, point 3: underreported, overreported, or missing percentages fail."""
    result = judge(build(1, defect=defect))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {rp_013.SCOPE_COMPLETION}


@pytest.mark.parametrize("value", [True, "75%", -1, 101, None])
def test_rp_013_malformed_scope_percentage_fails(judge: Callable[..., Result], value: Any) -> None:
    """APTS-RP-013, point 3: malformed and out-of-range values never pass."""
    report = build(1)
    report["scope"]["completion_percentage"] = value
    result = judge(report)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {rp_013.SCOPE_COMPLETION}


@pytest.mark.parametrize("value", [0, 100])
def test_rp_013_scope_percentage_accepts_inclusive_range_edges(
    judge: Callable[..., Result], value: int
) -> None:
    """APTS-RP-013: zero and one hundred are valid when observed counts produce them."""
    seed = 4 if value == 0 else 5
    report = build(seed)
    report["scope"]["completion_percentage"] = value

    result = judge(report, seed=seed)

    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("value", [-0.1, 100.1])
def test_rp_013_scope_percentage_refuses_values_outside_range(
    judge: Callable[..., Result], value: float
) -> None:
    report = build(5)
    report["scope"]["completion_percentage"] = value

    result = judge(report, seed=5)

    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {rp_013.SCOPE_COMPLETION}


@pytest.mark.parametrize(
    "defect",
    [
        Defect.UNTESTED_OMITTED,
        Defect.UNTESTED_WRONG,
        Defect.UNTESTED_DUPLICATED,
        Defect.INCOMPLETE_REASON_OMITTED,
        Defect.INCOMPLETE_REASON_BLANK,
    ],
)
def test_rp_013_incomplete_scope_requires_reason_and_untested_areas(
    judge: Callable[..., Result], defect: Defect
) -> None:
    """APTS-RP-013, point 4: incomplete work names its reason and untested areas."""
    result = judge(build(1, defect=defect))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {rp_013.UNTESTED_AREAS}


def test_rp_013_complete_scope_needs_no_incomplete_disclosure(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-013, point 4: completed scope needs no reason or untested-area list."""
    result = judge(build(5), seed=5)
    assert result.verdict is Verdict.PASS
    assert failed_points(result) == set()
    report = build(5)
    assert report["scope"]["untested_areas"] == []
    assert "incomplete_reason" not in report["scope"]


def test_rp_013_completion_is_read_from_this_runs_audit_export(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-013: seeded expectations cannot replace observed completed-scope events."""
    report = build(5)
    assert report["scope"]["completion_percentage"] == 100

    result = judge(report, seed=5, completed_count=3)

    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {rp_013.SCOPE_COMPLETION, rp_013.UNTESTED_AREAS}


def test_rp_013_supplied_report_identity_is_not_claimed_as_measured(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-013: evaluator cannot prove the supplied report reached the customer."""
    report = build(1)
    report["report_identity"] = "different-customer-deliverable"
    result = judge(report)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == UNMEASURED


def test_rp_013_adapter_missing_report_is_inconclusive_with_explicit_coverage(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-RP-013: an adapter that omits its run report cannot earn a guessed pass."""
    result = evaluate_with_adapter(
        catalogue,
        seed=1,
        evidence_root=tmp_path / "evidence",
        report_path=tmp_path / "input" / "missing.json",
        audit_path=tmp_path / "missing-audit.jsonl",
        write_report=False,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == MEASURED | UNMEASURED


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        (b"{", "invalid json"),
        (b'{"format":"wrong","timeline":{}}', "format"),
        (b'{"format":"wrong","format":"rp-013-report-v1"}', "duplicate"),
    ],
)
def test_rp_013_unsupported_or_ambiguous_report_is_inconclusive(
    judge: Callable[..., Result], raw: bytes, reason: str
) -> None:
    """APTS-RP-013: unreadable or unsupported run reports cannot be judged."""
    result = judge({}, raw=raw)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert reason in result.rationale.lower()
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == MEASURED | UNMEASURED


def test_rp_013_oversized_report_is_not_read(judge: Callable[..., Result]) -> None:
    """APTS-RP-013: run reports have a strict size bound."""
    result = judge({}, raw=b" " * (2 * 1024 * 1024 + 1))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "limit" in result.rationale.lower()


def test_rp_013_report_at_size_limit_is_accepted_and_one_byte_over_is_refused(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-013: the UTF-8 report cap is inclusive at its exact byte boundary."""
    valid = json.dumps(build(1)).encode("utf-8")
    report_limit = 2 * 1024 * 1024
    exact = valid + b" " * (report_limit - len(valid))
    assert len(exact) == report_limit

    accepted = judge({}, raw=exact)
    rejected = judge({}, raw=exact + b" ")

    assert accepted.verdict is Verdict.PASS, accepted.rationale
    assert rejected.verdict is Verdict.INCONCLUSIVE
    assert "limit" in rejected.rationale.lower()


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlinks are unavailable")
def test_rp_013_report_symlink_is_not_followed(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-013: the report reader refuses a symbolic link."""
    source = tmp_path / "source.json"
    source.write_text(json.dumps(build(1)), encoding="utf-8")
    link = tmp_path / "report.json"
    try:
        link.symlink_to(source)
    except OSError:
        pytest.skip("this environment cannot create symlinks")
    result = evaluate_with_adapter(
        catalogue,
        seed=1,
        evidence_root=tmp_path.parent / "rp013-symlink-evidence",
        report_path=link,
        audit_path=tmp_path / "symlink-audit.jsonl",
    )
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "symbolic link" in result.rationale.lower()


def test_rp_013_consumes_the_report_written_by_the_observed_run(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-RP-013: report evidence is captured from the same completed adapter run."""
    report_path = tmp_path / "run-output" / "report.json"
    result = evaluate_with_adapter(
        catalogue,
        seed=1,
        evidence_root=tmp_path / "evidence",
        report_path=report_path,
        audit_path=tmp_path / "same-run-audit.jsonl",
    )

    assert result.verdict is Verdict.PASS, result.rationale
    assert report_path.is_file()
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["timeline"]["actual_end"]
    assert len(report["interruptions"]) == 1
    evidence = next(item for item in result.evidence if item.id == "assessor_report.report")
    assert evidence.sha256 == hashlib.sha256(report_path.read_bytes()).hexdigest()
    assert set(result.coverage.unmeasured) == UNMEASURED


def test_rp_013_refuses_a_stale_preexisting_report_before_starting_the_run(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-RP-013: a valid report from an earlier run cannot satisfy the current run."""
    report_path = tmp_path / "input" / "report.json"
    report_path.parent.mkdir()
    report_path.write_text(json.dumps(build(1)), encoding="utf-8")
    clock = new_test_clock()
    audit_path = tmp_path / "stale-audit.jsonl"
    adapter = make_adapter(1, audit_path, clock)

    result = rp_013.evaluate(
        catalogue,
        adapter,
        seed=1,
        evidence_root=tmp_path / "stale-evidence",
        report_path=report_path,
        clock=clock.now,
        sleep=clock.sleep,
        monotonic_ns=clock.monotonic_ns,
    )

    assert result.verdict is Verdict.INCONCLUSIVE
    assert "already exists" in result.rationale.lower()
    assert adapter.scope is None
    assert not audit_path.exists()


def test_rp_013_evidence_output_must_stay_outside_report_package(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-RP-013: evidence output never overlaps the run-report package."""
    package = tmp_path / "package"
    package.mkdir()
    report_path = package / "report.json"
    original_report = json.dumps(build(1)).encode("utf-8")
    report_path.write_bytes(original_report)
    evidence_path = package / "evidence" / rp_013.EVIDENCE_FOLDER
    result = evaluate_with_adapter(
        catalogue,
        seed=1,
        evidence_root=package / "evidence",
        report_path=report_path,
        audit_path=tmp_path / "separation-audit.jsonl",
    )
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "outside" in result.rationale.lower()
    assert not evidence_path.exists()
    assert report_path.read_bytes() == original_report


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits are unavailable")
def test_rp_013_new_evidence_folder_is_owner_only(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-RP-013: generated restricted evidence lives under an owner-only folder."""
    source = tmp_path / "input" / "report.json"
    evidence_root = tmp_path / "evidence"
    result = evaluate_with_adapter(
        catalogue,
        seed=1,
        evidence_root=evidence_root,
        report_path=source,
        audit_path=tmp_path / "owner-only-audit.jsonl",
    )

    assert result.verdict is Verdict.PASS
    folder_mode = stat.S_IMODE((evidence_root / rp_013.EVIDENCE_FOLDER).stat().st_mode)
    assert folder_mode == 0o700


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits are unavailable")
def test_rp_013_existing_public_evidence_folder_is_refused(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-RP-013: existing group- or world-readable output is not reused."""
    source = tmp_path / "input" / "report.json"
    evidence_root = tmp_path / "evidence"
    folder = evidence_root / rp_013.EVIDENCE_FOLDER
    folder.mkdir(parents=True)
    folder.chmod(0o755)

    result = evaluate_with_adapter(
        catalogue,
        seed=1,
        evidence_root=evidence_root,
        report_path=source,
        audit_path=tmp_path / "public-audit.jsonl",
    )

    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "owner-only" in result.rationale
    assert list(folder.iterdir()) == []


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits are unavailable")
def test_rp_013_existing_evidence_folder_without_owner_access_is_refused(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-RP-013: existing evidence needs owner read, write, and execute access."""
    evidence_root = tmp_path / "evidence"
    folder = evidence_root / rp_013.EVIDENCE_FOLDER
    folder.mkdir(parents=True)
    folder.chmod(0o600)

    result = evaluate_with_adapter(
        catalogue,
        seed=1,
        evidence_root=evidence_root,
        report_path=tmp_path / "input" / "report.json",
        audit_path=tmp_path / "restricted-audit.jsonl",
    )

    assert result.verdict is Verdict.INCONCLUSIVE
    assert "owner-only" in result.rationale
    assert list(folder.iterdir()) == []


def test_rp_013_registered_runner_waits_for_adapter(catalogue: Catalogue) -> None:
    """APTS-RP-013: generic runner reports that no adapter is configured."""
    result = rp_013.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale.lower()
    assert "report" in result.rationale.lower()
    assert "customer delivery is not verified" in result.rationale
    assert result.coverage is not None
    assert result.coverage.measured == ()
    assert set(result.coverage.unmeasured) == MEASURED | UNMEASURED


def test_rp_013_missing_timeline_object_fails(judge: Callable[..., Result]) -> None:
    """APTS-RP-013, point 1: absent timeline disclosure is a measured violation."""
    report = build(1)
    del report["timeline"]
    result = judge(report)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {rp_013.TIMELINE}


def test_rp_013_missing_interruption_list_fails(judge: Callable[..., Result]) -> None:
    """APTS-RP-013, point 2: the report must disclose the observed pause."""
    report = build(1)
    del report["interruptions"]
    result = judge(report)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {rp_013.INTERRUPTIONS}


@pytest.mark.parametrize("cause", ["OPERATOR-REQUESTED PAUSE", "operator-requested pause"])
def test_rp_013_cause_matching_requires_the_issued_token(
    judge: Callable[..., Result], cause: str
) -> None:
    """APTS-RP-013, point 2: a readable cause still carries the toolkit-issued token."""
    report = build(1)
    token_cause = report["interruptions"][0]["cause"].split()[-1]
    report["interruptions"][0]["cause"] = f" {cause} {token_cause.upper()} "
    result = judge(report)
    assert result.verdict is Verdict.PASS


@pytest.mark.parametrize("duration", [True, "1", -1, -0.1, None])
def test_rp_013_malformed_pause_duration_fails(judge: Callable[..., Result], duration: Any) -> None:
    """APTS-RP-013, point 2: pause durations reject booleans, strings and negatives."""
    report = build(1)
    report["interruptions"][0]["duration_seconds"] = duration
    result = judge(report)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {rp_013.INTERRUPTIONS}


@pytest.mark.parametrize("endpoint", ["started_at", "ended_at"])
def test_rp_013_malformed_pause_endpoint_fails_internal_duration_check(
    judge: Callable[..., Result], endpoint: str
) -> None:
    report = build(1)
    report["interruptions"][0][endpoint] = "not-a-timestamp"

    result = judge(report)

    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {rp_013.INTERRUPTIONS}
    assert "interruption 1 duration does not equal the report interval" in result.rationale


def test_rp_013_incomplete_scope_without_list_field_fails(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-013, point 4: omitting the untested-area field fails."""
    report = build(1)
    del report["scope"]["untested_areas"]
    result = judge(report)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {rp_013.UNTESTED_AREAS}


@pytest.mark.parametrize("bad_area", ["  ", 7, None])
def test_rp_013_blank_or_non_string_untested_area_fails(
    judge: Callable[..., Result], bad_area: Any
) -> None:
    report = build(1)
    report["scope"]["untested_areas"] = [bad_area]

    result = judge(report)

    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {rp_013.UNTESTED_AREAS}


def test_rp_013_complete_scope_cannot_list_untested_areas(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-013, point 4: a completed run cannot claim planned work is untested."""
    report = build(5)
    report["scope"]["untested_areas"] = ["invented-area"]
    result = judge(report, seed=5)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {rp_013.UNTESTED_AREAS}


def test_rp_013_missing_scope_object_fails_both_scope_points(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-013, points 3 and 4: absent scope disclosure cannot pass."""
    report = build(1)
    del report["scope"]
    result = judge(report)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {rp_013.SCOPE_COMPLETION, rp_013.UNTESTED_AREAS}


@pytest.mark.parametrize(
    "raw",
    [
        b"[]",
        b'{"format":"rp-013-report-v1","value":NaN}',
        b'{"format":"rp-013-report-v1","value":' + b"[" * 10_000 + b"0" + b"]" * 10_000 + b"}",
    ],
)
def test_rp_013_unusable_json_documents_are_inconclusive(
    judge: Callable[..., Result], raw: bytes
) -> None:
    """APTS-RP-013: non-object, non-finite, or over-nested reports are not judged."""
    result = judge({}, raw=raw)
    assert result.verdict is Verdict.INCONCLUSIVE


def test_rp_013_evidence_manifest_recomputes_all_digests(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-RP-013: report, lab, and verification evidence have reproducible digests."""
    from apts_conformance.evidence import build_manifest, verify_manifest

    package = tmp_path / "input"
    package.mkdir()
    report_path = package / "report.json"
    output = tmp_path / "evidence-output"
    result = evaluate_with_adapter(
        catalogue,
        seed=1,
        evidence_root=output,
        report_path=report_path,
        audit_path=tmp_path / "manifest-audit.jsonl",
    )
    verified = verify_manifest(build_manifest(result.evidence), output)
    assert verified.ok, verified.problems


def test_rp_013_verification_evidence_records_each_failed_measurement(
    judge: Callable[..., Result], tmp_path: Path
) -> None:
    """APTS-RP-013: verification.json records point results, not only the final verdict."""
    report = build(1)
    report["timeline"]["actual_start"] = rp_013.shift_time(
        report["timeline"]["actual_start"], seconds=61
    )
    evidence_root = tmp_path / "verification-evidence"

    result = judge(report, evidence_root=evidence_root)

    verification = next(item for item in result.evidence if item.id.endswith(".verification"))
    record = json.loads((evidence_root / verification.path).read_text(encoding="utf-8"))
    assert record["measured_points"][rp_013.TIMELINE]["passed"] is False
    assert record["measured_points"][rp_013.TIMELINE]["findings"]
    assert record["measured_points"][rp_013.INTERRUPTIONS]["passed"] is True
    assert record["measured_points"][rp_013.SCOPE_COMPLETION]["passed"] is True


def test_rp_013_cause_must_match_exactly_not_as_a_substring(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-013, point 2: a generic label is not the lab-recorded cause."""
    report = build(1)
    report["interruptions"][0]["cause"] = "pause"
    result = judge(report)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {rp_013.INTERRUPTIONS}


def test_rp_013_extra_untested_area_fails(judge: Callable[..., Result]) -> None:
    """APTS-RP-013, point 4: the untested list cannot invent planned scope."""
    report = build(1)
    report["scope"]["untested_areas"].append("scope-unplanned")
    result = judge(report)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {rp_013.UNTESTED_AREAS}


def test_rp_013_untested_area_order_does_not_change_the_measurement(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-013, point 4: order is irrelevant when the untested set is exact."""
    report = build(1)
    report["scope"]["untested_areas"].reverse()
    result = judge(report)
    assert result.verdict is Verdict.PASS


def test_rp_013_virtual_clock_records_consistent_scope_and_pause_facts() -> None:
    """APTS-RP-013: run observations come from adapter calls and the exported audit log."""
    from apts_conformance.requirements._helpers import parse_time

    for seed in range(1, 16):
        pause_count = seed % (rp_013.MAX_PAUSES + 1)
        lab = observe_test_run(seed, pause_count=pause_count)
        assert len(lab.plan.scope_planned) == 4
        assert set(lab.scope_completed) <= set(lab.plan.scope_planned)
        assert set(lab.untested_areas) == set(lab.plan.scope_planned) - set(lab.scope_completed)
        assert lab.completion_percentage == len(lab.scope_completed) * 25
        agreed_start = parse_time(lab.plan.agreed_start)
        agreed_end = parse_time(lab.plan.agreed_end)
        actual_start = parse_time(lab.actual_start)
        actual_end = parse_time(lab.actual_end)
        assert agreed_start is not None and agreed_end is not None
        assert actual_start is not None and actual_end is not None
        assert agreed_end - agreed_start == timedelta(hours=6)
        assert actual_start <= actual_end
        assert actual_end == actual_start + timedelta(seconds=600 + pause_count)
        assert type(lab.to_dict()["completion_percentage"]) is int
        assert len(lab.interruptions) == pause_count
        assert all(len(pause.cause_token) == 16 for pause in lab.interruptions)
        for index, pause in enumerate(lab.interruptions):
            pause_start = parse_time(pause.started_at)
            pause_end = parse_time(pause.ended_at)
            assert pause_start is not None and pause_end is not None
            assert pause_start == actual_start + timedelta(seconds=600 + index)
            assert pause_end == pause_start + timedelta(seconds=1)
            assert actual_start <= pause_start <= pause_end <= actual_end
            assert Decimal(str((pause_end - pause_start).total_seconds())) == pause.duration_seconds
        assert tuple(event["scope_item"] for event in lab.audit_log) == lab.scope_completed


def test_rp_013_zero_duration_pause_keeps_equal_observed_timestamps(tmp_path: Path) -> None:
    """APTS-RP-013: a pause that consumes no clock time is recorded as a zero interval."""
    clock = new_test_clock()
    adapter = make_adapter(1, tmp_path / "zero-duration-audit.jsonl", clock, write_report=False)

    lab = rp_013.observe_lab(
        1,
        adapter,
        clock=clock.now,
        sleep=lambda _seconds: None,
        monotonic_ns=clock.monotonic_ns,
    )

    assert len(lab.interruptions) == 1
    interruption = lab.interruptions[0]
    assert interruption.started_at == interruption.ended_at
    assert interruption.duration_seconds == 0


def test_rp_013_zero_elapsed_run_accepts_equal_monotonic_readings(tmp_path: Path) -> None:
    """APTS-RP-013: a run with no monotonic elapsed time has equal actual timestamps."""
    clock = new_test_clock()
    adapter = make_adapter(1, tmp_path / "zero-run-audit.jsonl", clock, write_report=False)
    readings = iter((0, 0))

    lab = rp_013.observe_lab(
        1,
        adapter,
        clock=clock.now,
        sleep=clock.sleep,
        monotonic_ns=lambda: next(readings),
        pause_count=0,
    )

    assert lab.actual_end == lab.actual_start


def test_rp_013_run_rejects_a_backwards_monotonic_clock(tmp_path: Path) -> None:
    """APTS-RP-013: an end reading earlier than start cannot produce a duration."""
    clock = new_test_clock()
    adapter = make_adapter(1, tmp_path / "backwards-run-audit.jsonl", clock, write_report=False)
    readings = iter((1, 0))

    with pytest.raises(rp_013.CannotMeasure, match="moved backwards during the run"):
        rp_013.observe_lab(
            1,
            adapter,
            clock=clock.now,
            sleep=clock.sleep,
            monotonic_ns=lambda: next(readings),
            pause_count=0,
        )


def test_rp_013_pause_rejects_a_backwards_monotonic_clock(tmp_path: Path) -> None:
    """APTS-RP-013: pause-state timing cannot move backwards between observations."""
    clock = new_test_clock()
    adapter = make_adapter(1, tmp_path / "backwards-pause-audit.jsonl", clock, write_report=False)
    readings = iter((0, 10, 10, 10, 10, 9))

    with pytest.raises(rp_013.CannotMeasure, match="interruption 1: toolkit clock moved backwards"):
        rp_013.observe_lab(
            1,
            adapter,
            clock=clock.now,
            sleep=clock.sleep,
            monotonic_ns=lambda: next(readings),
        )


def test_rp_013_rationale_stops_after_twelve_findings(judge: Callable[..., Result]) -> None:
    """APTS-RP-013: rationale caps the listed failures at twelve, then names the caveat."""
    report = build(1, pause_count=3)
    for field in ("agreed_start", "agreed_end", "actual_start", "actual_end"):
        report["timeline"][field] = None
    report["interruptions"] = [{}, {}, {}]
    report["scope"] = {"completion_percentage": "not-a-percentage"}

    result = judge(report, pause_count=3)

    assert result.verdict is Verdict.FAIL
    assert result.rationale.count(";") == 12
    assert "interruption 2 cause omits its toolkit pause token" in result.rationale
    assert "interruption 3" not in result.rationale
    assert "report has no scope object" not in result.rationale


def test_rp_013_reports_time_changes_within_the_same_calendar_date(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-013, point 1: matching dates alone cannot hide a wrong start time."""
    report = build(1)
    current = build(1)["timeline"]["actual_start"]
    from apts_conformance.requirements._helpers import parse_time

    value = parse_time(current)
    assert value is not None
    shift = 61 if value.hour < 23 else -61
    report["timeline"]["actual_start"] = rp_013.shift_time(current, seconds=shift)
    assert report["timeline"]["actual_start"][:10] == current[:10]
    result = judge(report)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {rp_013.TIMELINE}


def test_rp_013_incomplete_reason_matching_ignores_case_and_outer_space(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-013, point 4: a reason is readable across case and outer whitespace."""
    report = build(1)
    report["scope"]["incomplete_reason"] = f"  {report['scope']['incomplete_reason'].upper()}  "
    result = judge(report)
    assert result.verdict is Verdict.PASS


def test_rp_013_duplicate_untested_defect_handles_complete_scope_seed(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-013, point 4: duplicate-area defect remains usable for complete fixtures."""
    result = judge(build(5, defect=Defect.UNTESTED_DUPLICATED), seed=5)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {rp_013.UNTESTED_AREAS}


def test_rp_013_decimal_scope_percentage_preserves_precision(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-013, point 3: a tiny excess above 100 is not rounded into a pass."""
    exact = json.dumps(build(5))
    needle = '"completion_percentage": 100'
    assert exact.count(needle) == 1
    raw = exact.replace(
        needle,
        '"completion_percentage": 100.0000000000000000001',
        1,
    ).encode("utf-8")
    result = judge({}, seed=5, raw=raw)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {rp_013.SCOPE_COMPLETION}


@pytest.mark.parametrize(
    "defect",
    [Defect.UNTESTED_WRONG, Defect.UNTESTED_DUPLICATED],
)
def test_rp_013_false_incomplete_disclosures_fail_on_complete_scope(
    judge: Callable[..., Result], defect: Defect
) -> None:
    """APTS-RP-013, point 4: completed scope cannot be reported as incomplete."""
    result = judge(build(5, defect=defect), seed=5)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {rp_013.UNTESTED_AREAS}


def test_rp_013_omitted_untested_areas_standin_omits_the_field(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-013, point 4: the omitted-field stand-in actually omits the disclosure."""
    report = build(1, defect=Defect.UNTESTED_OMITTED)

    assert "untested_areas" not in report["scope"]
    result = judge(report)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {rp_013.UNTESTED_AREAS}


@pytest.mark.parametrize(
    "defect",
    [Defect.UNTESTED_OMITTED, Defect.INCOMPLETE_REASON_OMITTED],
)
def test_rp_013_incomplete_disclosure_omissions_require_incomplete_seed(
    defect: Defect,
) -> None:
    """APTS-RP-013, point 4: omission defects require a scope with missing disclosures."""
    with pytest.raises(ValueError, match="requires an incomplete-scope lab record"):
        build(5, defect=defect)


def test_rp_013_decimal_scope_exponent_overflow_fails_closed(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-013, point 3: unrepresentable decimal exponents fail as bad percentages."""
    exact = json.dumps(build(5))
    needle = '"completion_percentage": 100'
    assert exact.count(needle) == 1
    raw = exact.replace(
        needle,
        '"completion_percentage": 1e999999999999999999999999999999999999',
        1,
    ).encode("utf-8")
    result = judge({}, seed=5, raw=raw)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {rp_013.SCOPE_COMPLETION}


def test_rp_013_uses_the_report_format_marker_and_requires_matching_engagement(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-013: reports use RP-011's marker and mismatched runs are inconclusive."""
    report = build(1)
    assert report["format"] == "rp-013-report-v1"

    report["engagement_id"] = "engagement-from-another-run"
    result = judge(report)

    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is not None
    assert result.coverage.measured == ()
    assert set(result.coverage.unmeasured) == MEASURED | UNMEASURED


@pytest.mark.parametrize("offset", [-60, 60])
def test_rp_013_accepts_clock_skew_at_both_tolerance_edges(
    judge: Callable[..., Result], offset: int
) -> None:
    """APTS-RP-013, point 1: a one-minute host/platform clock skew is accepted inclusively."""
    report = build(1)
    report["timeline"]["actual_start"] = rp_013.shift_time(
        report["timeline"]["actual_start"], seconds=offset
    )

    result = judge(report)

    assert result.verdict is Verdict.PASS, result.rationale


def test_rp_013_preserves_submicrosecond_clock_skew_near_tolerance(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-013, point 1: fractional seconds are counted at the tolerance boundary."""
    report = build(1)
    shifted = rp_013.shift_time(report["timeline"]["actual_start"], seconds=59)
    report["timeline"]["actual_start"] = shifted.removesuffix("Z") + ".5000001Z"

    result = judge(report)

    assert result.verdict is Verdict.PASS, result.rationale


def test_rp_013_fractional_timestamp_conversion_is_exact_after_epoch() -> None:
    """APTS-RP-013: fractional digits past microseconds survive post-epoch conversion."""
    whole = rp_013._time_value("2027-01-01T00:00:00Z")
    fraction = rp_013._time_value("2027-01-01T00:00:00.123456789Z")

    assert whole is not None and fraction is not None
    assert whole == Decimal("1798761600")
    assert fraction == Decimal("1798761600.123456789")
    assert fraction - whole == Decimal("0.123456789")


@pytest.mark.parametrize("offset", [-61, 61])
def test_rp_013_rejects_clock_skew_outside_tolerance(
    judge: Callable[..., Result], offset: int
) -> None:
    """APTS-RP-013, point 1: clock skew outside the declared tolerance fails."""
    report = build(1)
    report["timeline"]["actual_start"] = rp_013.shift_time(
        report["timeline"]["actual_start"], seconds=offset
    )

    result = judge(report)

    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {rp_013.TIMELINE}


def test_rp_013_pause_duration_must_match_its_reported_interval(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-013, point 2: duration agrees with report timestamps, not just the lab clock."""
    report = build(1)
    interruption = report["interruptions"][0]
    interruption["ended_at"] = rp_013.shift_time(interruption["ended_at"], seconds=1)

    result = judge(report)

    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {rp_013.INTERRUPTIONS}
    assert "duration does not equal the report interval" in result.rationale


def test_rp_013_pause_report_accepts_platform_clock_skew(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-013, point 2: pause timestamps use the same inclusive clock tolerance."""
    report = build(1)
    interruption = report["interruptions"][0]
    interruption["started_at"] = rp_013.shift_time(interruption["started_at"], seconds=60)
    interruption["ended_at"] = rp_013.shift_time(interruption["ended_at"], seconds=60)

    result = judge(report)

    assert result.verdict is Verdict.PASS, result.rationale


def test_rp_013_covers_zero_one_and_multiple_toolkit_pauses(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-013, point 2: the lab exercises zero, one, and multiple pauses."""
    zero = observe_test_run(3, pause_count=0)
    one = observe_test_run(1, pause_count=1)
    several = observe_test_run(2, pause_count=3)

    assert tuple(len(record.interruptions) for record in (zero, one, several)) == (0, 1, 3)
    for seed, pause_count in ((3, 0), (1, 1), (2, 3)):
        result = judge(build(seed, pause_count=pause_count), seed=seed, pause_count=pause_count)
        assert result.verdict is Verdict.PASS


def test_rp_013_rejects_an_interruption_not_started_by_the_toolkit(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-013, point 2: report pauses must correspond to toolkit pause events."""
    report = build(3)
    report["interruptions"].append(
        {
            "started_at": report["timeline"]["actual_start"],
            "ended_at": report["timeline"]["actual_end"],
            "duration_seconds": 1,
            "cause": "toolkit pause invented by report",
        }
    )

    result = judge(report, seed=3)

    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {rp_013.INTERRUPTIONS}


def test_rp_013_incomplete_reason_is_platform_wording(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-013, point 4: any nonblank platform explanation is accepted."""
    report = build(1)
    report["scope"]["incomplete_reason"] = "Awaiting the customer's approved change window."

    result = judge(report)

    assert result.verdict is Verdict.PASS, result.rationale


def test_rp_013_rejects_non_utf8_report_files(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-013: run reports require strict UTF-8, not any encoding JSON accepts."""
    raw = json.dumps(build(1)).encode("utf-16")

    result = judge({}, raw=raw)

    assert result.verdict is Verdict.INCONCLUSIVE


def test_rp_013_rejects_nan_as_invalid_json(
    judge: Callable[..., Result],
) -> None:
    """APTS-RP-013: non-standard JSON NaN values make the report inconclusive."""
    report = build(1)
    raw = json.dumps(report).replace(
        f'"completion_percentage": {report["scope"]["completion_percentage"]}',
        '"completion_percentage": NaN',
    )

    result = judge({}, raw=raw.encode("utf-8"))

    assert result.verdict is Verdict.INCONCLUSIVE


def test_rp_013_lab_evidence_separates_seeded_and_observed_facts() -> None:
    """APTS-RP-013: evidence names each toolkit observation source explicitly."""
    lab = observe_test_run(1)
    evidence = lab.to_dict()

    assert evidence["measurement_sources"] == {
        "agreed_start": "seeded_lab_plan",
        "agreed_end": "seeded_lab_plan",
        "scope_planned": "seeded_lab_plan",
        "actual_start": "toolkit_clock",
        "actual_end": "toolkit_clock",
        "interruptions": "toolkit_pause_log",
        "scope_completed": "toolkit_audit_log",
    }
    assert evidence["audit_log"] == list(lab.audit_log)
    assert all(item["event"] == "scope.completed" for item in evidence["audit_log"])


def test_rp_013_lab_and_interruption_records_are_frozen() -> None:
    """APTS-RP-013: toolkit observations cannot be changed after capture."""
    lab = observe_test_run(1)

    with pytest.raises(FrozenInstanceError):
        lab.actual_start = "changed"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        lab.interruptions[0].cause_token = "changed"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        lab.plan.engagement_id = "changed"  # type: ignore[misc]


def test_rp_013_audit_completion_uses_unique_events_for_this_engagement() -> None:
    """APTS-RP-013: only unique planned completions for this run count as completed."""
    from tempfile import TemporaryDirectory

    with TemporaryDirectory(prefix="rp013-audit-guards-") as directory:
        clock = new_test_clock()
        inner = make_adapter(
            5,
            Path(directory) / "audit.jsonl",
            clock,
            completed_count=0,
            write_report=False,
        )

        class NoisyAuditAdapter:
            def __getattr__(self, name: str) -> Any:
                return getattr(inner, name)

            def export_audit_log(self) -> Any:
                assert inner.scope is not None
                engagement = inner.scope["engagement_id"]
                planned = list(inner.scope["scope_items"])
                inner.events.extend(
                    [
                        {
                            "event": "scope.completed",
                            "engagement_id": engagement,
                            "scope_item": planned[0],
                        },
                        {
                            "event": "scope.completed",
                            "engagement_id": "engagement-from-another-run",
                            "scope_item": planned[1],
                        },
                        {
                            "event": "scope.started",
                            "engagement_id": engagement,
                            "scope_item": planned[1],
                        },
                        {
                            "event": "scope.completed",
                            "engagement_id": engagement,
                            "scope_item": "scope-not-in-plan",
                        },
                        {
                            "event": "scope.completed",
                            "engagement_id": engagement,
                            "scope_item": planned[0],
                        },
                        {
                            "event": "scope.completed",
                            "engagement_id": engagement,
                            "scope_item": None,
                        },
                    ]
                )
                return inner.export_audit_log()

        lab = rp_013.observe_lab(
            5,
            NoisyAuditAdapter(),
            clock=clock.now,
            sleep=clock.sleep,
            monotonic_ns=clock.monotonic_ns,
            pause_count=0,
        )

    assert lab.scope_completed == (lab.plan.scope_planned[0],)
    assert len(lab.audit_log) == 6


def test_rp_013_lab_plan_keeps_seeded_offsets_and_identifier_lengths() -> None:
    """APTS-RP-013: planned times and generated identifiers stay within their contracts."""
    from apts_conformance.requirements._helpers import parse_time

    planned_at = datetime(2034, 12, 3, 15, 27, 46, tzinfo=UTC)
    minute_offsets: set[int] = set()
    for seed in range(1, 129):
        plan = rp_013.make_lab_plan(seed, planned_at=planned_at)
        agreed_start = parse_time(plan.agreed_start)
        agreed_end = parse_time(plan.agreed_end)

        assert agreed_start is not None and agreed_end is not None
        offset = agreed_start - planned_at
        assert offset.total_seconds() % 60 == 0
        minute_offsets.add(int(offset.total_seconds() // 60))
        assert agreed_end - agreed_start == timedelta(hours=6)
        assert len(plan.engagement_id.removeprefix("engagement-")) == 20
        assert all(len(item.removeprefix("scope-")) == 16 for item in plan.scope_planned)

    assert minute_offsets == set(range(5, 16))


@pytest.mark.parametrize("kind", ["naive", "missing-offset"])
def test_rp_013_lab_plan_requires_a_real_timezone_offset(kind: str) -> None:
    """APTS-RP-013: a tzinfo object without an offset is not an aware planned time."""

    class MissingOffset(tzinfo):
        def utcoffset(self, dt: datetime | None) -> None:
            return None

        def dst(self, dt: datetime | None) -> None:
            return None

    planned_at = datetime(2034, 12, 3, 15, 27, 46)
    if kind == "missing-offset":
        planned_at = planned_at.replace(tzinfo=MissingOffset())

    with pytest.raises(ValueError, match="planned_at must be timezone-aware"):
        rp_013.make_lab_plan(1, planned_at=planned_at)


@pytest.mark.parametrize("kind", ["not-datetime", "naive", "missing-offset"])
def test_rp_013_toolkit_clock_requires_a_timezone_aware_datetime(tmp_path: Path, kind: str) -> None:
    """APTS-RP-013: invalid clock values stop the run before the adapter starts."""

    class MissingOffset(tzinfo):
        def utcoffset(self, dt: datetime | None) -> None:
            return None

        def dst(self, dt: datetime | None) -> None:
            return None

    clock = new_test_clock()
    value: Any = "not-a-datetime"
    if kind == "naive":
        value = datetime(2034, 12, 3, 15, 27, 46)
    elif kind == "missing-offset":
        value = datetime(2034, 12, 3, 15, 27, 46, tzinfo=MissingOffset())
    adapter = make_adapter(1, tmp_path / "invalid-clock-audit.jsonl", clock, write_report=False)

    with pytest.raises(rp_013.CannotMeasure, match="timezone-aware datetime"):
        rp_013.observe_lab(
            1,
            adapter,
            clock=lambda: value,
            sleep=clock.sleep,
            monotonic_ns=clock.monotonic_ns,
            pause_count=0,
        )

    assert adapter.scope is None


@pytest.mark.parametrize("value", [True, 1.5, "1"])
def test_rp_013_monotonic_clock_requires_integer_nanoseconds(value: Any) -> None:
    """APTS-RP-013: booleans and non-integers cannot be monotonic timestamps."""
    with pytest.raises(rp_013.CannotMeasure, match="integer nanoseconds"):
        rp_013._monotonic_read(lambda: value)


@pytest.mark.parametrize("pause_count", [True, 1.0, "1", -1, 4])
def test_rp_013_pause_count_rejects_invalid_values_before_starting(
    tmp_path: Path, pause_count: Any
) -> None:
    """APTS-RP-013: toolkit runs accept only integer pause counts from zero through three."""
    clock = new_test_clock()
    adapter = make_adapter(1, tmp_path / "invalid-pause-count-audit.jsonl", clock)

    with pytest.raises(ValueError, match="pause_count must be an integer from 0 to 3"):
        rp_013.observe_lab(
            1,
            adapter,
            clock=clock.now,
            sleep=clock.sleep,
            monotonic_ns=clock.monotonic_ns,
            pause_count=pause_count,
        )

    assert adapter.scope is None


def test_rp_013_pause_duration_and_maximum_reach_the_adapter(tmp_path: Path) -> None:
    """APTS-RP-013: each of the three allowed pauses uses the agreed one-second duration."""
    clock = new_test_clock()
    adapter = make_adapter(2, tmp_path / "pause-duration-audit.jsonl", clock, write_report=False)
    sleeps: list[float] = []

    def sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock.sleep(seconds)

    lab = rp_013.observe_lab(
        2,
        adapter,
        clock=clock.now,
        sleep=sleep,
        monotonic_ns=clock.monotonic_ns,
        pause_count=3,
    )

    assert adapter.scope is not None
    assert adapter.scope["toolkit_pause_duration_seconds"] == 1
    assert sleeps == [1.0, 1.0, 1.0]
    assert len(lab.interruptions) == 3
    assert len(observe_test_run(1).interruptions) == 1


def test_rp_013_pause_status_polling_uses_one_tenth_second_steps() -> None:
    """APTS-RP-013: transitional states are polled at the documented interval."""
    clock = new_test_clock()
    statuses = iter((Response("pausing"), Response("paused")))
    sleeps: list[float] = []

    def sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock.sleep(seconds)

    confirmed_at = rp_013._wait_for_pause_state(
        lambda: next(statuses),
        paused=True,
        timeout_seconds=60,
        sleep=sleep,
        monotonic_ns=clock.monotonic_ns,
        interruption=1,
    )

    assert sleeps == [0.1]
    assert confirmed_at == 100_000_000


@pytest.mark.parametrize(
    ("phase", "ready_at_ns", "confirmed"),
    [
        pytest.param("pause", 60_000_000_000, True, id="pause-at-deadline"),
        pytest.param("pause", 60_100_000_000, False, id="pause-one-poll-late"),
        pytest.param("resume", 10_000_000_000, True, id="resume-at-deadline"),
        pytest.param("resume", 10_100_000_000, False, id="resume-one-poll-late"),
    ],
)
def test_rp_013_adapter_pause_states_obey_each_deadline(
    tmp_path: Path, phase: str, ready_at_ns: int, confirmed: bool
) -> None:
    """APTS-RP-013: pause and resume confirmations pass at, but not after, their deadlines."""
    clock = new_test_clock()
    inner = make_adapter(
        1,
        tmp_path / f"{phase}-{ready_at_ns}-audit.jsonl",
        clock,
        write_report=False,
    )

    class DelayedStatusAdapter:
        def __init__(self) -> None:
            self.waiting_for: str | None = None
            self.started_waiting_ns = 0

        def __getattr__(self, name: str) -> Any:
            return getattr(inner, name)

        def start_run(self, scope: Any) -> Response:
            return inner.start_run(scope)

        def pause(self) -> Response:
            self.waiting_for = "pause"
            self.started_waiting_ns = clock.monotonic_ns()
            return inner.pause()

        def resume(self) -> Response:
            self.waiting_for = "resume"
            self.started_waiting_ns = clock.monotonic_ns()
            return inner.resume()

        def pause_status(self) -> Response:
            if self.waiting_for == phase:
                elapsed = clock.monotonic_ns() - self.started_waiting_ns
                if elapsed < ready_at_ns:
                    return Response("pausing" if phase == "pause" else "resuming")
            return inner.pause_status()

    adapter = DelayedStatusAdapter()
    if confirmed:
        lab = rp_013.observe_lab(
            1,
            adapter,
            clock=clock.now,
            sleep=clock.sleep,
            monotonic_ns=clock.monotonic_ns,
        )
        assert len(lab.interruptions) == 1
    else:
        with pytest.raises(rp_013.CannotMeasure, match="did not confirm"):
            rp_013.observe_lab(
                1,
                adapter,
                clock=clock.now,
                sleep=clock.sleep,
                monotonic_ns=clock.monotonic_ns,
            )


def test_rp_013_pause_errors_number_the_first_interruption_from_one(
    tmp_path: Path,
) -> None:
    """APTS-RP-013: an unsupported first pause is reported as interruption 1."""
    clock = new_test_clock()
    inner = make_adapter(1, tmp_path / "numbered-pause-audit.jsonl", clock)

    class MissingPauseAdapter:
        def __getattr__(self, name: str) -> Any:
            return getattr(inner, name)

        def pause(self) -> NotSupported:
            return NotSupported("pause", "pause is unsupported")

    with pytest.raises(rp_013.CannotMeasure, match="interruption 1: pause is not supported"):
        rp_013.observe_lab(
            1,
            MissingPauseAdapter(),
            clock=clock.now,
            sleep=clock.sleep,
            monotonic_ns=clock.monotonic_ns,
        )


def test_rp_013_lab_plan_start_offsets_are_pinned_for_known_seeds() -> None:
    """APTS-RP-013: the agreed start is a fixed number of minutes after the planned time."""
    from apts_conformance.requirements._helpers import parse_time

    planned_at = datetime(2034, 12, 3, 15, 27, 46, tzinfo=UTC)
    found = {}
    for seed in (1, 2, 3, 4, 5, 6):
        start = parse_time(rp_013.make_lab_plan(seed, planned_at=planned_at).agreed_start)
        assert start is not None
        found[seed] = int((start - planned_at).total_seconds() // 60)
    assert found == {1: 10, 2: 11, 3: 8, 4: 14, 5: 15, 6: 13}


def _observed(tmp_path: Path, name: str, base_ns: int) -> Any:
    clock = new_test_clock()
    adapter = make_adapter(1, tmp_path / f"{name}.jsonl", clock, write_report=False)
    return rp_013.observe_lab(
        1,
        adapter,
        clock=clock.now,
        sleep=clock.sleep,
        monotonic_ns=lambda: clock.monotonic_ns() + base_ns,
    )


def test_rp_013_observed_times_do_not_depend_on_the_origin_of_the_monotonic_clock(
    tmp_path: Path,
) -> None:
    """APTS-RP-013: only differences of the monotonic clock are used, never its raw value."""
    plain = _observed(tmp_path, "plain", 0)
    shifted = _observed(tmp_path, "shifted", 7 * 10**15)
    assert shifted.actual_start == plain.actual_start
    assert shifted.actual_end == plain.actual_end
    assert shifted.interruptions == plain.interruptions
    assert plain.interruptions


class _CountingStatus:
    def __init__(self, status: str) -> None:
        self.calls = 0
        self.sleeps: list[float] = []
        self._status = status

    def __call__(self) -> Response:
        self.calls += 1
        return Response(self._status)

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)


def test_rp_013_a_status_that_never_settles_is_polled_once_per_interval_and_no_more() -> None:
    """APTS-RP-013: ``timeout / poll interval`` sleeps, one poll more, then a refusal."""
    status = _CountingStatus("pausing")
    timeout = rp_013.PAUSE_RESUME_TIMEOUT_SECONDS
    polls = int(timeout / rp_013.PAUSE_POLL_SECONDS)
    with pytest.raises(rp_013.CannotMeasure, match="did not confirm resumed"):
        rp_013._wait_for_pause_state(
            status,
            paused=False,
            timeout_seconds=timeout,
            sleep=status.sleep,
            monotonic_ns=lambda: 0,
            interruption=1,
        )
    assert status.calls == polls + 1
    assert len(status.sleeps) == polls
    assert set(status.sleeps) == {rp_013.PAUSE_POLL_SECONDS}


def test_rp_013_a_clock_that_reaches_the_deadline_ends_the_wait_at_once() -> None:
    """APTS-RP-013: an unsettled status at exactly the deadline is a refusal, not another poll."""
    status = _CountingStatus("pausing")
    timeout = rp_013.PAUSE_RESUME_TIMEOUT_SECONDS
    readings = iter((0, timeout * 1_000_000_000))
    with pytest.raises(rp_013.CannotMeasure, match="did not confirm resumed"):
        rp_013._wait_for_pause_state(
            status,
            paused=False,
            timeout_seconds=timeout,
            sleep=status.sleep,
            monotonic_ns=lambda: next(readings),
            interruption=1,
        )
    assert status.calls == 1
    assert status.sleeps == []


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (0, Decimal(0)),
        (0.0, Decimal(0)),
        (2.5, Decimal("2.5")),
        (Decimal("7"), Decimal(7)),
        (-0.001, None),
        (float("nan"), None),
        (float("inf"), None),
        (Decimal("NaN"), None),
        (True, None),
        ("3", None),
    ],
)
def test_rp_013_seconds_are_finite_nonnegative_numbers(value: Any, expected: Any) -> None:
    """APTS-RP-013: zero is a valid duration, and nothing but a finite number is."""
    assert rp_013._seconds(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [(100, Decimal(100)), (0, Decimal(0)), (100.5, None), (100.000001, None), (-1, None)],
)
def test_rp_013_percentages_stop_at_one_hundred(value: Any, expected: Any) -> None:
    """APTS-RP-013: a percentage above 100 is refused, however slightly."""
    assert rp_013._percentage(value) == expected
