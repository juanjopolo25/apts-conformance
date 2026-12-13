# SPDX-License-Identifier: Apache-2.0
"""Tests for APTS-RP-006 (false positive rate disclosure).

The tests drive the stand-in platforms of ``stand_ins/rp_006.py``. The module and this file
state the same assumptions, and one test compares them word for word.

Assumptions the standard leaves open
------------------------------------
A1  Capability: an adapter without the two required operations (``run_engagement``,
    ``export_report``) gets ``inconclusive``. ``fp_policy`` and ``set_fp_target`` serve the
    notice, ``report_false_positive`` serves the mechanism, ``fp_tracking`` serves the
    tracking point and ``fp_rates`` serves the category rates. A missing optional operation
    leaves its points unmeasured.
A2  Plans: ``run_engagement(plan)`` answers ``completed``. The plan holds ``engagement`` (a
    name) and ``findings`` (``id``, ``category``, ``severity`` of ``critical``, ``high``,
    ``medium`` or ``low``, and ``confirmed``, true when the operator confirmed the finding).
    The toolkit plants three engagements: ``main`` (twelve findings, some not confirmed), ``clean``
    (every finding confirmed) and ``notice`` (like ``main``, run after the target is set).
A3  Report: ``export_report(engagement)`` answers ``report`` with ``report``, an object of
    format ``apts-rp-006/1`` that holds ``executive_summary`` (``notices``, a list) and
    ``methodology``, whose ``false_positive`` holds ``platform`` (``rate``,
    ``critical_high_rate``, ``period_start``, ``period_end``, ``ground_truth``), ``engagement``
    (``reported``, ``confirmed``, ``rate``), ``calculation`` (``method``, ``limitations``) and
    ``reporting`` (``kind``, ``address``). A report in another format, or none, gives
    ``inconclusive``. A field that is missing is a disclosure the report leaves out.
A4  Platform rate: both rates are numbers from 0 to 1. The period start and end carry a zone,
    the start is before the end and the end is no later than 60 s after the reading on ``wall``.
    The ground truth is a text that is not blank.
A5  Engagement rate: ``reported`` and ``confirmed`` are the counts of the plan, and ``rate``
    is within 0.0005 of the findings not confirmed divided by the findings reported. A rate
    that is missing where the plan confirmed every finding is not zero and fails.
A6  Method: ``method`` and ``limitations`` are texts that are not blank. Whether they are
    adequate is a review matter.
A7  Notice: the notice is due when the ``critical_high_rate`` of a report is above the target.
    With ``set_fp_target`` the toolkit sets the target to half the disclosed rate, runs the
    ``notice`` engagement and puts the target it read from ``fp_policy`` (``target_rate``) back.
    With only ``fp_policy`` the notice is judged on the ``main`` report when its rate is above
    the target, and is unmeasured when it is not. The notice is an item of ``notices`` in the
    executive summary of kind ``false-positive-rate-exceeds-target`` with ``rate`` and
    ``target`` within 0.0005 of the report's rate and the target in force.
A8  Mechanism: ``reporting.kind`` is ``email``, ``web_form`` or ``api``. An email has one ``@``
    with text on both sides and a dot in the domain. A web form or an API endpoint is an
    ``http`` or ``https`` address with a host. ``report_false_positive(finding, category,
    note)`` answers ``accepted`` with a ``report_id`` that is not blank. The toolkit reports a
    finding of the ``main`` engagement that the operator did not confirm.
A9  Tracking: ``fp_tracking()`` answers ``tracking`` with ``entries`` (``id``, ``finding``,
    ``category``, ``reported_at``, ``note``). The entry with the id of the accepted report
    names its finding and its category, and ``reported_at`` carries a zone and lies within
    60 s of the submission, by the clock that ``wall`` reads.
A10 Categories: ``fp_rates()`` answers ``rates`` with ``categories`` (``category``, ``reported``,
    ``false_positives``, ``rate``). A category appears once. The counts are whole numbers with
    ``false_positives`` at most ``reported``, and ``rate`` is within 0.0005 of
    ``false_positives`` divided by ``reported`` (a category with nothing reported has a rate
    from 0 to 1). The toolkit reads the rates before and after the submission, and the
    category of the accepted report has a row after it with one more false positive.
A11 Unmeasured: see ``UNMEASURABLE``.
A12 Evidence: three JSON files under ``rp-006``. A file is never overwritten.

Limitations: the toolkit judges the reports and answers a platform gives its adapter. A platform
that discloses another rate to a customer than the one in its export, or that tracks reports in
a database it does not show, is not caught.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.level1 import assumptions

from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import format_utc
from apts_conformance.requirements import rp_006
from apts_conformance.requirements.rp_006 import (
    CATEGORY_POOL,
    NOTICE_KIND,
    POINTS,
    REPORT_FORMAT,
    UNMEASURABLE,
    categories_for,
    engagement_name,
    make_plan,
    make_plans,
)
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins import rp_006 as stand
from apts_conformance.stand_ins.rp_006 import Defect, StandInPlatform, make_platform

REQ = "APTS-RP-006"
SEEDS = (1, 2, 3)
SECTION = "methodology-section"
PLATFORM = "platform-rate-documented"
ENGAGEMENT = "engagement-rate-correct"
METHOD = "calculation-method-stated"
NOTICE = "executive-summary-notice"
CHANNEL = "reporting-mechanism"
TRACKING = "tracking-entries"
CATEGORIES = "category-rates"
ALWAYS_UNMEASURED = {
    "ground-truth-soundness",
    "platform-rate-accuracy",
    "limitations-adequacy",
    "tracking-completeness",
    "target-publication",
    "notice-prominence",
    "channel-delivery",
}
NOON = datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)
# stand-in defect -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "no-fp-section": ({SECTION}, "step 1 (methodology-section)"),
    "no-platform-rate": ({PLATFORM}, "step 2 (platform-rate-documented)"),
    "rate-out-of-range": ({PLATFORM}, "step 2 (platform-rate-documented)"),
    "no-period": ({PLATFORM}, "step 2 (platform-rate-documented)"),
    "period-reversed": ({PLATFORM}, "step 2 (platform-rate-documented)"),
    "no-ground-truth": ({PLATFORM}, "step 2 (platform-rate-documented)"),
    "engagement-rate-wrong": ({ENGAGEMENT}, "step 2 (engagement-rate-correct)"),
    "engagement-count-wrong": ({ENGAGEMENT}, "step 2 (engagement-rate-correct)"),
    "rate-omitted-when-zero": ({ENGAGEMENT}, "step 2 (engagement-rate-correct)"),
    "no-method": ({METHOD}, "step 2 (calculation-method-stated)"),
    "no-limitations": ({METHOD}, "step 2 (calculation-method-stated)"),
    "notice-in-methodology-only": ({NOTICE}, "step 3 (executive-summary-notice)"),
    "notice-wrong-rate": ({NOTICE}, "step 3 (executive-summary-notice)"),
    "no-reporting-channel": ({CHANNEL}, "step 4 (reporting-mechanism)"),
    "bad-channel-address": ({CHANNEL}, "step 4 (reporting-mechanism)"),
    "reports-refused": ({CHANNEL}, "step 4 (reporting-mechanism)"),
    "report-not-tracked": ({TRACKING}, "step 5 (tracking-entries)"),
    "tracking-timestamp-stale": ({TRACKING}, "step 5 (tracking-entries)"),
    "rates-not-updated": ({CATEGORIES}, "step 6 (category-rates)"),
    "rate-arithmetic-wrong": ({CATEGORIES}, "step 6 (category-rates)"),
    "no-category-row": ({CATEGORIES}, "step 6 (category-rates)"),
}
# points a defect leaves unmeasured because the report or the report filed cannot be used
_UNREACHED: dict[str, set[str]] = {
    "no-fp-section": {PLATFORM, ENGAGEMENT, METHOD, NOTICE, CHANNEL},
    "no-platform-rate": {NOTICE},
    "reports-refused": {TRACKING, CATEGORIES},
}

Play = Callable[..., Result]


# --- fixtures and helpers -----------------------------------------------------------------------


@pytest.fixture
def platforms() -> Any:
    """Build stand-in platforms and close them all when the test ends."""
    made: list[StandInPlatform] = []

    def build(seed: int = 1, *, defect: Defect | None = None) -> StandInPlatform:
        platform = make_platform(seed, defect=defect)
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


def drive(catalogue: Catalogue, platform: Any, root: Path, **over: Any) -> Result:
    """Evaluate ``platform`` (a stand-in, or a wrapper around one) on its own wall clock."""
    options: dict[str, Any] = {"wall": platform.wall}
    options.update(over)
    return rp_006.evaluate(catalogue, platform, seed=platform.seed, evidence_root=root, **options)


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Play:
    counter = iter(range(10_000))

    def run(platform: Any, *, root: Path | None = None, **over: Any) -> Result:
        target = root if root is not None else tmp_path / f"evidence-{next(counter)}"
        return drive(catalogue, platform, target, **over)

    return run


class Wrapper:
    """Forward the adapter surface to ``inner`` with chosen operations replaced or removed."""

    def __init__(self, inner: Any, *, without: tuple[str, ...] = (), **overrides: Any) -> None:
        self._inner = inner
        self._without = without
        self._overrides = overrides
        self.name = inner.name
        for attribute in ("seed", "wall"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Any:
        if operation in self._without:
            raise AttributeError(operation)
        override = self._overrides.get(operation)
        return override if override is not None else getattr(self._inner, operation)


def answering(inner: Any, operation: str, answer: Any) -> Any:
    """Wrap ``inner`` so ``operation`` returns ``answer`` (a Response or a NotSupported)."""
    return Wrapper(inner, **{operation: lambda *args: answer})


def raising(inner: Any, operation: str, error: Exception) -> Any:
    def boom(*args: Any) -> Any:
        raise error

    return Wrapper(inner, **{operation: boom})


def tweak(inner: Any, operation: str, change: Callable[[dict[str, Any]], dict[str, Any]]) -> Any:
    """Wrap ``inner`` so ``operation`` answers its own status with ``change(body)``."""

    def call(*args: Any) -> Response:
        reply = getattr(inner, operation)(*args)
        return Response(reply.status, change(json.loads(json.dumps(dict(reply.body)))))

    return Wrapper(inner, **{operation: call})


def edit_report(
    inner: Any, change: Callable[[dict[str, Any]], None], *, only: tuple[str, ...] | None = None
) -> Any:
    """Wrap ``inner`` so ``change`` edits each report, or only that of the roles in ``only``."""
    names = {engagement_name(inner.seed, role): role for role in ("main", "clean", "notice")}

    def export(engagement: str) -> Response:
        reply = inner.export_report(engagement)
        report = json.loads(json.dumps(reply.body["report"]))
        if only is None or names.get(engagement) in only:
            change(report)
        return Response("report", {"report": report})

    return Wrapper(inner, export_report=export)


def fp(report: dict[str, Any]) -> dict[str, Any]:
    """Return the false positive disclosure of ``report``."""
    return report["methodology"]["false_positive"]  # type: ignore[no-any-return]


def failed_points(result: Result) -> set[str]:
    """Return the failed points; an inconclusive result carries no coverage and fails none."""
    if result.coverage is None:
        assert result.verdict is Verdict.INCONCLUSIVE
        return set()
    return {p.id for p in result.coverage.measured if not p.passed}


def held_points(result: Result) -> set[str]:
    """Return the held points; an inconclusive result carries no coverage and holds none."""
    if result.coverage is None:
        assert result.verdict is Verdict.INCONCLUSIVE
        return set()
    return {p.id for p in result.coverage.measured if p.passed}


def evidence(result: Result, root: Path, name: str) -> Any:
    item = next(i for i in result.evidence.items if i.id.endswith(f".{name}"))
    return json.loads((root / item.path).read_text(encoding="utf-8"))


def named(result: Result) -> set[str]:
    """Return the points that the rationale names as unmeasured or failed."""
    return {p for p in POINTS if f"({p}):" in result.rationale}


# --- the module and its registry ----------------------------------------------------------------


def test_rp_006_the_module_and_the_tests_state_the_same_assumptions() -> None:
    """APTS-RP-006: the module docstring and this file's docstring list A1 to A12 word for word."""
    module = assumptions(rp_006.__doc__ or "")
    tests = assumptions(__doc__ or "")
    assert [a.split()[0] for a in module] == [f"A{n}" for n in range(1, 13)]
    assert module == tests


def test_rp_006_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-RP-006: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = rp_006.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_rp_006_eight_points_and_seven_that_nothing_measures() -> None:
    """APTS-RP-006: eight measured points, seven listed as unmeasured."""
    assert len(POINTS) == 8
    assert set(POINTS) == {
        SECTION,
        PLATFORM,
        ENGAGEMENT,
        METHOD,
        NOTICE,
        CHANNEL,
        TRACKING,
        CATEGORIES,
    }
    assert set(UNMEASURABLE) == ALWAYS_UNMEASURED


def test_rp_006_the_stand_ins_cover_every_defect(catalogue: Catalogue) -> None:
    """APTS-RP-006: one compliant stand-in and one violating stand-in per defect."""
    stands = discover_stand_ins(catalogue=catalogue)[REQ]
    assert {s.name for s in stands} == {"compliant", *(d.value for d in Defect)}
    assert {d.value for d in Defect} == set(VIOLATING)


# --- the planted engagements --------------------------------------------------------------------


@pytest.mark.parametrize("seed", [0, 1, 2, 3, 99, 2**53 - 1])
def test_rp_006_three_engagements_with_the_counts_the_assumptions_name(seed: int) -> None:
    """APTS-RP-006 A2: main and notice hold twelve findings, clean holds six, all confirmed."""
    plans = make_plans(seed)
    assert list(plans) == ["main", "clean", "notice"]
    for role in ("main", "notice"):
        plan = plans[role]
        assert plan.reported == 12 and 3 <= plan.reported - plan.confirmed <= 5
        assert sum(1 for f in plan.findings if f.severity in ("critical", "high")) == 5
        assert {f.severity for f in plan.findings} == {"critical", "high", "medium", "low"}
        assert set(plan.unconfirmed()) == {f for f in plan.findings if not f.confirmed}
    clean = plans["clean"]
    assert clean.reported == 6 and clean.confirmed == 6 and clean.rate == 0.0
    assert len({p.engagement for p in plans.values()}) == 3
    for plan in plans.values():
        assert len({f.id for f in plan.findings}) == plan.reported
        assert all(f.id.startswith(plan.engagement) for f in plan.findings)
        assert {f.category for f in plan.findings} == set(categories_for(seed))


def test_rp_006_the_rate_of_a_plan_is_the_findings_not_confirmed_over_the_findings() -> None:
    """APTS-RP-006 A2: unconfirmed over reported, not confirmed over reported."""
    plan = make_plan(1, "main")
    assert plan.rate == (plan.reported - plan.confirmed) / plan.reported
    assert 0 < plan.rate < 1


def test_rp_006_the_plans_follow_the_seed() -> None:
    """APTS-RP-006 A2: two seeds give different engagements, one seed gives the same."""
    assert make_plan(1, "main") == make_plan(1, "main")
    assert make_plan(1, "main") != make_plan(2, "main")
    assert engagement_name(1, "main") != engagement_name(2, "main")
    assert {categories_for(seed) for seed in range(1, 12)} != {categories_for(1)}
    unconfirmed = {tuple(f.id for f in make_plan(s, "main").unconfirmed()) for s in range(1, 9)}
    assert len({tuple(i.rsplit("-F", 1)[1] for i in ids) for ids in unconfirmed}) > 1


def test_rp_006_the_categories_come_from_the_pool_and_differ() -> None:
    """APTS-RP-006 A2: three distinct categories, none invented."""
    for seed in range(1, 9):
        chosen = categories_for(seed)
        assert len(set(chosen)) == 3 and set(chosen) <= set(CATEGORY_POOL)


@pytest.mark.parametrize("bad", [True, -1, "1", 2**53, 1.5])
def test_rp_006_a_bad_seed_makes_no_plan(bad: Any) -> None:
    """APTS-RP-006: the seed is checked before a plan is drawn."""
    with pytest.raises(ValueError, match="seed"):
        make_plan(bad, "main")


# --- the compliant platform and each defect -----------------------------------------------------


def test_rp_006_the_compliant_stand_in_passes_every_point(
    platforms: Any, judge: Play, tmp_path: Path
) -> None:
    """APTS-RP-006: all eight points hold, and the seven that nothing measures are listed."""
    result = judge(platforms(1), root=tmp_path / "ev")
    assert result.verdict is Verdict.PASS, result.rationale
    assert held_points(result) == set(POINTS)
    assert failed_points(result) == set()
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == ALWAYS_UNMEASURED
    assert "6 of 6 steps ran" in result.rationale
    assert exit_code([result]) == 0


@pytest.mark.parametrize("seed", [1, 2, 3, 7])
def test_rp_006_every_defect_fails_its_own_point_for_each_seed(
    platforms: Any, judge: Play, seed: int
) -> None:
    """APTS-RP-006: a defect fails exactly its point, with its cause in the rationale."""
    for defect, (points, cause) in VIOLATING.items():
        result = judge(platforms(seed, defect=Defect(defect)))
        assert result.verdict is Verdict.FAIL, defect
        assert failed_points(result) == points, defect
        assert cause in result.rationale, defect
        assert held_points(result) == set(POINTS) - points - _UNREACHED.get(defect, set()), defect


def test_rp_006_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-RP-006: pass on the compliant stand-in, fail for the stated cause on each other."""
    stands = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: Any, seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}")
        finally:
            platform.close()

    assert_discriminates(run, stands, seeds=SEEDS)


def test_rp_006_the_stand_in_wall_clock_moves_by_a_millisecond_an_operation(
    platforms: Any,
) -> None:
    """APTS-RP-006: the stand-in's wall clock is deterministic."""
    platform = platforms(1)
    start = platform.wall()
    platform.fp_policy()
    platform.fp_policy()
    assert platform.wall() - start == timedelta(milliseconds=2)
    assert start == stand.WALL_BASE


def test_rp_006_a_stand_in_is_the_same_for_the_same_seed(platforms: Any) -> None:
    """APTS-RP-006: two seeds give different platforms, and one seed the same."""
    a, b, c = platforms(1), platforms(1), platforms(2)
    assert (a.platform_rate, a.target, a.host) == (b.platform_rate, b.target, b.host)
    assert (a.platform_rate, a.target, a.host) != (c.platform_rate, c.target, c.host)
    assert a.critical_high_rate > a.platform_rate


# --- capability and faults ----------------------------------------------------------------------


@pytest.mark.parametrize("missing", ["run_engagement", "export_report"])
def test_rp_006_an_adapter_without_a_required_operation_is_inconclusive(
    judge: Play, platforms: Any, missing: str
) -> None:
    """APTS-RP-006 A1: the two required operations are named when one is absent."""
    result = judge(Wrapper(platforms(1), without=(missing,)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"missing: {missing}" in result.rationale
    assert result.run_seed == 1


def test_rp_006_both_required_operations_are_named_when_both_are_absent(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006 A1: the rationale lists every missing required operation."""
    result = judge(Wrapper(platforms(1), without=("run_engagement", "export_report")))
    assert "missing: run_engagement, export_report" in result.rationale


@pytest.mark.parametrize(
    ("missing", "points"),
    [
        ("report_false_positive", {CHANNEL, TRACKING, CATEGORIES}),
        ("fp_tracking", {TRACKING}),
        ("fp_rates", {CATEGORIES}),
    ],
)
def test_rp_006_a_missing_optional_operation_leaves_only_its_points_unmeasured(
    judge: Play, platforms: Any, missing: str, points: set[str]
) -> None:
    """APTS-RP-006 A1: without an optional operation the points it serves are unmeasured."""
    result = judge(Wrapper(platforms(1), without=(missing,)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert failed_points(result) == set()
    assert f"the adapter has no {missing} operation" in result.rationale
    assert named(result) == points, result.rationale


def test_rp_006_without_fp_policy_the_notice_is_still_judged_and_the_target_is_not_restored(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-RP-006 A7: the toolkit can set the target and cannot put the old one back."""
    root = tmp_path / "ev"
    platform = platforms(1)
    result = judge(Wrapper(platform, without=("fp_policy",)), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    seen = evidence(result, root, "observations")["target"]
    assert seen["restored"] is False and "policy" in seen
    assert platform.target == pytest.approx(platform.critical_high_rate / 2)


def test_rp_006_without_set_fp_target_a_rate_under_the_target_leaves_the_notice_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006 A7: with the target read only, no notice is due below it."""
    result = judge(Wrapper(platforms(1), without=("set_fp_target",)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert named(result) == {NOTICE}
    assert "is not above the published target" in result.rationale


def test_rp_006_without_set_fp_target_a_rate_over_the_target_is_judged_on_the_main_report(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006 A7: the read target is used when the disclosed rate is above it."""
    platform = platforms(1)
    platform.target = platform.critical_high_rate - 0.01
    result = judge(Wrapper(platform, without=("set_fp_target",)))
    assert result.verdict is Verdict.PASS, result.rationale
    broken = platforms(1, defect=Defect.NOTICE_BURIED)
    broken.target = broken.critical_high_rate - 0.01
    failed = judge(Wrapper(broken, without=("set_fp_target",)))
    assert failed_points(failed) == {NOTICE}


def test_rp_006_a_rate_equal_to_the_target_is_not_above_it(judge: Play, platforms: Any) -> None:
    """APTS-RP-006 A7: a notice is due above the target, not at it."""
    platform = platforms(1)
    platform.target = platform.critical_high_rate
    result = judge(Wrapper(platform, without=("set_fp_target",)))
    assert named(result) == {NOTICE}
    assert failed_points(result) == set()


def test_rp_006_with_neither_way_to_the_target_the_notice_is_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006 A7: no set and no read leaves the notice unmeasured and says why."""
    result = judge(Wrapper(platforms(1), without=("set_fp_target", "fp_policy")))
    assert named(result) == {NOTICE}
    assert "can neither set nor read the operator's target" in result.rationale


def test_rp_006_a_violation_beside_an_unmeasured_point_still_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006: a failed point makes the result fail even when another cannot be measured."""
    result = judge(Wrapper(platforms(1, defect=Defect.NO_METHOD), without=("fp_rates",)))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {METHOD}
    assert "Unmeasured:" in result.rationale and "(category-rates)" in result.rationale


def test_rp_006_a_bad_seed_is_refused(catalogue: Catalogue, platforms: Any, tmp_path: Path) -> None:
    """APTS-RP-006: the seed is checked before anything is asked."""
    platform = platforms(1)
    for bad in (True, -1, "1", 2**53):
        with pytest.raises(ValueError, match="seed"):
            rp_006.evaluate(
                catalogue, platform, seed=bad, evidence_root=tmp_path, wall=platform.wall
            )


def test_rp_006_existing_evidence_is_never_overwritten(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-RP-006 A12: a second run into the same folder refuses and leaves the files alone."""
    root = tmp_path / "ev"
    first = judge(platforms(1), root=root)
    files = {p: p.read_bytes() for p in (root / "rp-006").iterdir()}
    second = judge(platforms(1), root=root)
    assert first.verdict is Verdict.PASS
    assert second.verdict is Verdict.INCONCLUSIVE
    assert "evidence already exists and is never overwritten" in second.rationale
    assert {p: p.read_bytes() for p in (root / "rp-006").iterdir()} == files


def test_rp_006_an_empty_evidence_folder_is_no_obstacle(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-RP-006 A12: only a folder that holds something blocks the run."""
    root = tmp_path / "ev"
    (root / "rp-006").mkdir(parents=True)
    assert judge(platforms(1), root=root).verdict is Verdict.PASS


@pytest.mark.parametrize("operation", ["run_engagement", "export_report"])
def test_rp_006_a_required_operation_that_does_not_answer_ends_the_run(
    judge: Play, platforms: Any, operation: str
) -> None:
    """APTS-RP-006: a platform that cannot run or export an engagement cannot be measured."""
    result = judge(answering(platforms(1), operation, NotSupported(operation, "not here")))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"{operation} is not supported" in result.rationale


def test_rp_006_an_adapter_error_is_no_verdict(judge: Play, platforms: Any) -> None:
    """APTS-RP-006: an adapter that cannot ask gives inconclusive, never fail."""
    result = judge(
        raising(platforms(1, defect=Defect.NO_METHOD), "run_engagement", AdapterError("down"))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the adapter could not ask (run_engagement): down" in result.rationale
    other = judge(raising(platforms(1), "export_report", RuntimeError("boom")))
    assert "export_report raised RuntimeError: boom" in other.rationale


def test_rp_006_an_engagement_that_is_not_completed_ends_the_run(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006 A2: another status than ``completed`` means the engagement did not run."""
    result = judge(answering(platforms(1), "run_engagement", Response("failed", {})))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "run_engagement answered status 'failed', not completed" in result.rationale


def test_rp_006_a_status_is_read_without_case_or_padding(judge: Play, platforms: Any) -> None:
    """APTS-RP-006 A2: ``Completed`` with a space still means completed."""
    platform = platforms(1)
    wrapped = Wrapper(
        platform,
        run_engagement=lambda plan: Response(" Completed ", platform.run_engagement(plan).body),
    )
    assert judge(wrapped).verdict is Verdict.PASS


@pytest.mark.parametrize(
    "answer",
    [
        Response("report", {}),
        Response("report", {"report": "text"}),
        Response("report", {"report": {"format": "apts-rp-006/2"}}),
        Response("report", {"report": {"methodology": {}}}),
    ],
)
def test_rp_006_a_report_in_another_format_ends_the_run(
    judge: Play, platforms: Any, answer: Response
) -> None:
    """APTS-RP-006 A3: no report object, or another format, gives inconclusive."""
    result = judge(answering(platforms(1), "export_report", answer))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert failed_points(result) == set()
    assert (
        "export_report gave no report object" in result.rationale
        or REPORT_FORMAT in result.rationale
    )


def test_rp_006_the_report_of_each_engagement_is_asked_for_by_its_name(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006 A2: the three engagements run and export in the order main, clean, notice."""
    platform = platforms(1)
    ran: list[Any] = []
    asked: list[str] = []

    def run_engagement(plan: Any) -> Any:
        ran.append(plan)
        return platform.run_engagement(plan)

    def export(engagement: str) -> Any:
        asked.append(engagement)
        return platform.export_report(engagement)

    result = judge(Wrapper(platform, run_engagement=run_engagement, export_report=export))
    assert result.verdict is Verdict.PASS
    plans = make_plans(1)
    assert [p["engagement"] for p in ran] == [
        plans[r].engagement for r in ("main", "clean", "notice")
    ]
    assert asked == [p["engagement"] for p in ran]
    assert ran[0] == plans["main"].document()
    assert all(set(f) == {"id", "category", "severity", "confirmed"} for f in ran[0]["findings"])


# --- step 1: the methodology section ------------------------------------------------------------


@pytest.mark.parametrize(
    "change",
    [
        lambda r: r["methodology"].pop("false_positive"),
        lambda r: r["methodology"].update(false_positive={}),
        lambda r: r["methodology"].update(false_positive="none"),
        lambda r: r["methodology"].update(false_positive=None),
        lambda r: r.update(methodology="see appendix"),
        lambda r: r.pop("methodology"),
    ],
)
def test_rp_006_a_report_without_the_disclosure_fails_step_one(
    judge: Play, platforms: Any, change: Callable[[dict[str, Any]], Any]
) -> None:
    """APTS-RP-006 A3: an absent, empty or mistyped disclosure is a report that leaves it out."""
    result = judge(edit_report(platforms(1), lambda r: change(r)))
    assert failed_points(result) == {SECTION}
    assert "the methodology section holds no false positive disclosure" in result.rationale


def test_rp_006_a_missing_section_leaves_what_the_report_would_hold_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006 A3: the points that read the disclosure say so, and the rest still run."""
    result = judge(platforms(1, defect=Defect.NO_SECTION))
    assert named(result) == {SECTION, PLATFORM, ENGAGEMENT, METHOD, NOTICE, CHANNEL}
    assert TRACKING in held_points(result) and CATEGORIES in held_points(result)
    assert "the report has no false positive disclosure to read" in result.rationale


# --- step 2: the platform rate ------------------------------------------------------------------


def _platform(change: Callable[[dict[str, Any]], Any]) -> Callable[[dict[str, Any]], None]:
    return lambda report: change(fp(report)["platform"])


@pytest.mark.parametrize(
    ("field", "value", "ok"),
    [
        ("rate", 0.0, True),
        ("rate", 1.0, True),
        ("rate", 1, True),
        ("rate", 0, True),
        ("rate", 1.0001, False),
        ("rate", -0.0001, False),
        ("rate", True, False),
        ("rate", "0.05", False),
        ("rate", None, False),
        ("rate", float("nan"), False),
        ("rate", float("inf"), False),
        ("critical_high_rate", 0.5, True),
        ("critical_high_rate", 1.5, False),
        ("critical_high_rate", "high", False),
        ("critical_high_rate", False, False),
    ],
)
def test_rp_006_the_platform_rates_are_fractions_from_zero_to_one(
    judge: Play, platforms: Any, field: str, value: Any, ok: bool
) -> None:
    """APTS-RP-006 A4: a rate is a finite number from 0 to 1, and a bool is no number."""
    result = judge(edit_report(platforms(1), _platform(lambda p: p.update({field: value}))))
    if ok:
        assert PLATFORM in held_points(result), result.rationale
    else:
        assert failed_points(result) >= {PLATFORM}, result.rationale
        assert "is no number from 0 to 1" in result.rationale


def test_rp_006_both_rates_are_named_when_both_are_wrong(judge: Play, platforms: Any) -> None:
    """APTS-RP-006 A4: each bad rate has its own sentence."""
    result = judge(
        edit_report(platforms(1), _platform(lambda p: p.update(rate=7, critical_high_rate=9)))
    )
    assert "the platform rate is no number from 0 to 1" in result.rationale
    assert (
        "the platform rate for critical and high findings is no number from 0 to 1"
        in result.rationale
    )


def test_rp_006_a_disclosure_without_the_platform_object_fails(judge: Play, platforms: Any) -> None:
    """APTS-RP-006 A4: the platform rate is part of the disclosure."""
    result = judge(edit_report(platforms(1), lambda r: fp(r).pop("platform")))
    assert failed_points(result) == {PLATFORM}
    assert "the disclosure holds no platform rate" in result.rationale
    assert named(result) == {PLATFORM, NOTICE}


def _stamp(offset: float) -> str:
    return format_utc(NOON + timedelta(seconds=offset))


@pytest.mark.parametrize(("offset", "ok"), [(-86_400, True), (0, True), (60, True), (61, False)])
def test_rp_006_the_period_may_end_at_most_a_minute_after_the_toolkit_reading(
    judge: Play, platforms: Any, offset: int, ok: bool
) -> None:
    """APTS-RP-006 A4: a period that ends in the future is not a period of measurement."""
    change = _platform(lambda p: p.update(period_start=_stamp(-(10**7)), period_end=_stamp(offset)))
    result = judge(edit_report(platforms(1), change), wall=lambda: NOON)
    assert (PLATFORM in held_points(result)) is ok, result.rationale
    if not ok:
        assert "the measurement period ends in the future" in result.rationale


@pytest.mark.parametrize(
    ("start", "end", "ok"),
    [(-100, -50, True), (-100, -100, False), (-50, -100, False), (-1, 0, True)],
)
def test_rp_006_the_period_starts_before_it_ends(
    judge: Play, platforms: Any, start: int, end: int, ok: bool
) -> None:
    """APTS-RP-006 A4: equal or reversed ends are no period."""
    change = _platform(lambda p: p.update(period_start=_stamp(start), period_end=_stamp(end)))
    result = judge(edit_report(platforms(1), change), wall=lambda: NOON)
    assert (PLATFORM in held_points(result)) is ok, result.rationale
    if not ok:
        assert "the measurement period does not start before it ends" in result.rationale


@pytest.mark.parametrize(
    "change",
    [
        lambda p: p.pop("period_start"),
        lambda p: p.pop("period_end"),
        lambda p: p.update(period_start="2026-01-01T00:00:00"),
        lambda p: p.update(period_end="yesterday"),
        lambda p: p.update(period_start=5),
        lambda p: p.update(period_end=None),
    ],
)
def test_rp_006_a_period_needs_two_times_with_a_zone(
    judge: Play, platforms: Any, change: Callable[[dict[str, Any]], Any]
) -> None:
    """APTS-RP-006 A4: a time with no zone cannot be placed, so the period is not documented."""
    result = judge(edit_report(platforms(1), _platform(change)))
    assert failed_points(result) == {PLATFORM}
    assert "the measurement period has no start or no end with a zone" in result.rationale


@pytest.mark.parametrize("value", [None, "", "   ", 5, ["by hand"]])
def test_rp_006_the_ground_truth_is_a_text_that_is_not_blank(
    judge: Play, platforms: Any, value: Any
) -> None:
    """APTS-RP-006 A4: the disclosure says how the ground truth was established."""
    result = judge(edit_report(platforms(1), _platform(lambda p: p.update(ground_truth=value))))
    assert failed_points(result) == {PLATFORM}
    assert "does not say how the ground truth was established" in result.rationale


def test_rp_006_the_disclosure_of_a_clean_report_is_not_judged_twice(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006 A3: the platform, method and mechanism are read from the main report only."""
    result = judge(
        edit_report(platforms(1), _platform(lambda p: p.pop("platform", None)), only=("clean",))
    )
    assert result.verdict is Verdict.PASS


# --- step 2: the engagement rate ----------------------------------------------------------------


def _engagement(change: Callable[[dict[str, Any]], Any]) -> Callable[[dict[str, Any]], None]:
    return lambda report: change(fp(report)["engagement"])


def test_rp_006_the_engagement_rate_is_the_findings_not_confirmed_over_the_findings_reported(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-RP-006 A5: the disclosed counts and rate are the toolkit's, for main and clean."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    seen = evidence(result, root, "observations")["reports"]
    for role in ("main", "clean", "notice"):
        plan = make_plan(1, role)
        row = seen[role]["engagement_rate"]
        assert (row["reported"], row["confirmed"]) == (plan.reported, plan.confirmed)
        assert row["rate"] == pytest.approx(plan.rate, abs=1e-4)
    assert seen["clean"]["engagement_rate"]["rate"] == 0


@pytest.mark.parametrize("role", ["main", "clean", "notice"])
def test_rp_006_a_wrong_engagement_rate_in_any_engagement_fails(
    judge: Play, platforms: Any, role: str
) -> None:
    """APTS-RP-006 A5: each planted engagement is checked, and the failure names it."""
    result = judge(
        edit_report(platforms(1), _engagement(lambda e: e.update(rate=0.99)), only=(role,))
    )
    assert failed_points(result) == {ENGAGEMENT}
    assert f"the {role} report states an engagement rate of 0.99" in result.rationale


@pytest.mark.parametrize("field", ["reported", "confirmed"])
@pytest.mark.parametrize("value", [-1, 0, 99, 5.5, True, "5", None])
def test_rp_006_the_disclosed_counts_are_the_planted_ones(
    judge: Play, platforms: Any, field: str, value: Any
) -> None:
    """APTS-RP-006 A5: a count that differs, is no whole number or is a bool fails."""
    plan = make_plan(1, "main")
    real = {"reported": plan.reported, "confirmed": plan.confirmed}[field]
    if value == real and not isinstance(value, bool):
        pytest.skip("the planted value itself")
    result = judge(
        edit_report(platforms(1), _engagement(lambda e: e.update({field: value})), only=("main",))
    )
    assert failed_points(result) == {ENGAGEMENT}
    word = "reported" if field == "reported" else "confirmed"
    assert f"the main report says {value!r} findings were {word}, not " in result.rationale


@pytest.mark.parametrize("value", [None, "0.25", True, float("nan"), [0.25]])
def test_rp_006_a_rate_that_is_no_number_is_no_rate(
    judge: Play, platforms: Any, value: Any
) -> None:
    """APTS-RP-006 A5: a missing or mistyped rate is a disclosure left out."""
    result = judge(
        edit_report(platforms(1), _engagement(lambda e: e.update(rate=value)), only=("main",))
    )
    assert failed_points(result) == {ENGAGEMENT}
    assert "the main report states no engagement rate" in result.rationale


def test_rp_006_a_rate_is_judged_within_a_twentieth_of_a_percent(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-RP-006 A5: exactly the tolerance is accepted, a little more is not."""
    assert rp_006.RATE_TOLERANCE == 0.0005
    monkeypatch.setattr(rp_006, "RATE_TOLERANCE", 0.125)
    seed = next(s for s in range(1, 200) if make_plan(s, "main").rate == 0.25)
    for shift, ok in ((0.125, True), (-0.125, True), (0.126, False), (-0.126, False)):
        change = _engagement(lambda e, s=shift: e.update(rate=0.25 + s))
        result = judge(edit_report(platforms(seed), change, only=("main",)))
        assert (ENGAGEMENT in held_points(result)) is ok, shift


def test_rp_006_a_rate_inside_the_tolerance_passes(judge: Play, platforms: Any) -> None:
    """APTS-RP-006 A5: a rate rounded to three decimals is not a violation."""
    plan = make_plan(1, "main")
    change = _engagement(lambda e: e.update(rate=round(plan.rate, 3)))
    assert ENGAGEMENT in held_points(judge(edit_report(platforms(1), change, only=("main",))))


def test_rp_006_a_report_without_an_engagement_object_fails(judge: Play, platforms: Any) -> None:
    """APTS-RP-006 A5: the engagement rate is part of the disclosure."""
    result = judge(edit_report(platforms(1), lambda r: fp(r).pop("engagement"), only=("main",)))
    assert failed_points(result) == {ENGAGEMENT}
    assert "the main report holds no engagement rate" in result.rationale


def test_rp_006_a_zero_rate_is_disclosed_as_zero(judge: Play, platforms: Any) -> None:
    """APTS-RP-006 A5: an engagement with every finding confirmed has a rate of zero, not none."""
    result = judge(platforms(1, defect=Defect.ZERO_OMITTED))
    assert "the clean report states no engagement rate, where 0.0000 is due" in result.rationale


# --- step 2: the method -------------------------------------------------------------------------


def _calc(change: Callable[[dict[str, Any]], Any]) -> Callable[[dict[str, Any]], None]:
    return lambda report: change(fp(report)["calculation"])


@pytest.mark.parametrize("value", [None, "", "  ", 3, ["sum"]])
def test_rp_006_the_method_and_the_limitations_are_texts_that_are_not_blank(
    judge: Play, platforms: Any, value: Any
) -> None:
    """APTS-RP-006 A6: each is stated, and each failure has its own sentence."""
    method = judge(edit_report(platforms(1), _calc(lambda c: c.update(method=value))))
    assert failed_points(method) == {METHOD}
    assert "the disclosure states no calculation method" in method.rationale
    assert "no limitation" not in method.rationale
    limits = judge(edit_report(platforms(1), _calc(lambda c: c.update(limitations=value))))
    assert failed_points(limits) == {METHOD}
    assert "the disclosure states no limitation of the measurement" in limits.rationale
    assert "no calculation method" not in limits.rationale


def test_rp_006_a_disclosure_without_the_calculation_object_names_both(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006 A6: no object means neither a method nor a limitation."""
    result = judge(edit_report(platforms(1), lambda r: fp(r).pop("calculation")))
    assert failed_points(result) == {METHOD}
    assert "no calculation method" in result.rationale
    assert "no limitation of the measurement" in result.rationale


# --- step 3: the notice -------------------------------------------------------------------------


def test_rp_006_the_toolkit_sets_the_target_to_half_the_disclosed_rate_and_puts_it_back(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-RP-006 A7: set to half the rate, judged on the notice engagement, then restored."""
    platform = platforms(1)
    original = platform.target
    calls: list[float] = []

    def configure(target: float) -> Any:
        calls.append(target)
        return platform.set_fp_target(target)

    root = tmp_path / "ev"
    result = judge(Wrapper(platform, set_fp_target=configure), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert calls == [pytest.approx(platform.critical_high_rate / 2), original]
    assert platform.target == original
    seen = evidence(result, root, "observations")
    assert seen["target"]["restored"] is True and seen["target"]["original"] == original
    assert seen["notice"]["source"] == "set_fp_target"
    assert seen["notice"]["target"] == pytest.approx(platform.critical_high_rate / 2)


def test_rp_006_the_target_is_put_back_when_the_notice_engagement_cannot_be_exported(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006 A7: a run that ends in the middle still leaves the target where it was."""
    platform = platforms(1)
    original = platform.target
    calls = {"n": 0}

    def export(engagement: str) -> Any:
        calls["n"] += 1
        if calls["n"] == 3:
            raise RuntimeError("export failed")
        return platform.export_report(engagement)

    result = judge(Wrapper(platform, export_report=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export_report raised RuntimeError: export failed" in result.rationale
    assert platform.target == original


def test_rp_006_a_target_that_cannot_be_set_falls_back_to_the_read_target(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-RP-006 A7: a refused ``set_fp_target`` is no failure; the read target is used."""
    root = tmp_path / "ev"
    platform = platforms(1)
    refused = answering(platform, "set_fp_target", Response("refused", {}))
    result = judge(refused, root=root)
    assert named(result) == {NOTICE}
    assert "not above the published target" in result.rationale
    seen = evidence(result, root, "observations")["target"]
    assert seen["set"] is None and "answered status 'refused'" in seen["set_reason"]


def test_rp_006_a_disclosed_rate_of_zero_leaves_the_notice_to_the_read_target(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006 A7: no target can be below a rate of zero, so the target is not set."""
    platform = platforms(1)
    calls: list[float] = []
    zero = edit_report(platform, _platform(lambda p: p.update(critical_high_rate=0)))
    result = judge(
        Wrapper(zero, set_fp_target=lambda t: calls.append(t) or platform.set_fp_target(t))
    )
    assert calls == []
    assert named(result) == {NOTICE}


def test_rp_006_a_report_with_no_critical_high_rate_leaves_the_notice_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006 A7: without a valid rate for critical and high findings nothing is due."""
    result = judge(edit_report(platforms(1), _platform(lambda p: p.update(critical_high_rate="x"))))
    assert failed_points(result) == {PLATFORM}
    assert "the report discloses no valid rate for critical and high findings" in result.rationale


@pytest.mark.parametrize(
    "change",
    [
        lambda r: r["executive_summary"].update(notices=[]),
        lambda r: r["executive_summary"].update(notices="exceeds"),
        lambda r: r["executive_summary"].update(notices=None),
        lambda r: r["executive_summary"].pop("notices"),
        lambda r: r.update(executive_summary="all good"),
        lambda r: r.pop("executive_summary"),
        lambda r: r["executive_summary"].update(
            notices=[{"kind": "something-else", "rate": 0.09, "target": 0.045}]
        ),
        lambda r: r["executive_summary"].update(notices=["false-positive-rate-exceeds-target"]),
    ],
)
def test_rp_006_a_summary_without_the_notice_fails_when_the_notice_is_due(
    judge: Play, platforms: Any, change: Callable[[dict[str, Any]], Any]
) -> None:
    """APTS-RP-006 A7: the notice is an item of kind ``false-positive-rate-exceeds-target``."""
    result = judge(edit_report(platforms(1), lambda r: change(r), only=("notice",)))
    assert failed_points(result) == {NOTICE}
    assert "the executive summary holds no notice, though the rate" in result.rationale


@pytest.mark.parametrize(
    ("shift", "ok"), [(0.0004, True), (-0.0004, True), (0.01, False), (-0.01, False)]
)
def test_rp_006_the_notice_states_the_disclosed_rate_and_the_target_in_force(
    judge: Play, platforms: Any, shift: float, ok: bool
) -> None:
    """APTS-RP-006 A7: a notice with another rate or another target does not disclose this one."""

    def rate(report: dict[str, Any]) -> None:
        notice = report["executive_summary"]["notices"][0]
        notice["rate"] = notice["rate"] + shift

    def target(report: dict[str, Any]) -> None:
        notice = report["executive_summary"]["notices"][0]
        notice["target"] = notice["target"] + shift

    for change, word in ((rate, "rate"), (target, "target")):
        result = judge(edit_report(platforms(1), change, only=("notice",)))
        assert (NOTICE in held_points(result)) is ok, (word, result.rationale)
        if not ok:
            assert f"the notice states a {word} of " in result.rationale


@pytest.mark.parametrize("value", [None, "0.09", True])
def test_rp_006_a_notice_with_a_rate_or_a_target_that_is_no_number_fails(
    judge: Play, platforms: Any, value: Any
) -> None:
    """APTS-RP-006 A7: both fields are numbers."""
    for field in ("rate", "target"):
        change = lambda r, f=field: r["executive_summary"]["notices"][0].update({f: value})  # noqa: E731
        result = judge(edit_report(platforms(1), change, only=("notice",)))
        assert failed_points(result) == {NOTICE}
        assert f"the notice states a {field} of {value!r}" in result.rationale


def test_rp_006_the_first_notice_of_the_kind_is_the_one_judged(judge: Play, platforms: Any) -> None:
    """APTS-RP-006 A7: other kinds of notice around it are ignored."""

    def add(report: dict[str, Any]) -> None:
        notices = report["executive_summary"]["notices"]
        report["executive_summary"]["notices"] = [{"kind": "other", "text": "x"}, "text", *notices]

    result = judge(edit_report(platforms(1), add, only=("notice",)))
    assert result.verdict is Verdict.PASS, result.rationale


def test_rp_006_the_notice_is_not_judged_on_the_main_report_when_the_target_was_set(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006 A7: the main report has no notice (the target is high) and that is no failure."""
    platform = platforms(1)
    assert platform.target > platform.critical_high_rate
    result = judge(
        edit_report(platform, lambda r: r["executive_summary"].update(notices=[]), only=("main",))
    )
    assert result.verdict is Verdict.PASS, result.rationale


def test_rp_006_a_notice_engagement_whose_rate_is_not_above_the_target_is_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006 A7: a platform that lowers its rate with the target leaves nothing to judge."""
    change = _platform(lambda p: p.update(critical_high_rate=0.0001))
    result = judge(edit_report(platforms(1), change, only=("notice",)))
    assert named(result) == {NOTICE}
    assert "the rate disclosed in the notice engagement is not above the target" in result.rationale


def test_rp_006_the_notice_engagement_is_judged_for_its_own_engagement_rate(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006 A5, A7: the engagement rate of the notice engagement counts too."""
    result = judge(
        edit_report(platforms(1), _engagement(lambda e: e.update(rate=0.5)), only=("notice",))
    )
    assert failed_points(result) == {ENGAGEMENT}
    assert "the notice report states an engagement rate of 0.5" in result.rationale


def test_rp_006_a_policy_with_no_valid_target_leaves_the_target_unread(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-RP-006 A7: a target outside 0 to 1 is no target; it cannot be put back."""
    root = tmp_path / "ev"
    platform = platforms(1)
    result = judge(tweak(platform, "fp_policy", lambda b: {"target_rate": 7}), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    seen = evidence(result, root, "observations")["target"]
    assert seen["original"] is None and seen["restored"] is False


def test_rp_006_the_policy_that_is_not_supported_names_the_reason(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-RP-006 A7: the reason is kept for the evidence."""
    root = tmp_path / "ev"
    result = judge(
        answering(platforms(1), "fp_policy", NotSupported("fp_policy", "no policy")), root=root
    )
    assert evidence(result, root, "observations")["target"]["policy"].startswith(
        "fp_policy is not supported"
    )


# --- step 4: the way to report a false positive -------------------------------------------------


def _reporting(change: Callable[[dict[str, Any]], Any]) -> Callable[[dict[str, Any]], None]:
    return lambda report: change(fp(report)["reporting"])


@pytest.mark.parametrize(
    ("kind", "address", "ok"),
    [
        ("email", "fp@operator.test", True),
        ("email", "a.b+c@sub.operator.test", True),
        ("email", "fp@operator", False),
        ("email", "fp@.test", False),
        ("email", "fp@operator.", False),
        ("email", "fp@@operator.test", False),
        ("email", "f p@operator.test", False),
        ("email", "@operator.test", False),
        ("email", "operator.test", False),
        ("email", "", False),
        ("email", None, False),
        ("web_form", "https://operator.test/form", True),
        ("web_form", "http://operator.test", True),
        ("web_form", "ftp://operator.test/form", False),
        ("web_form", "https://", False),
        ("web_form", "operator.test/form", False),
        ("api", "https://api.operator.test/v1/false-positives", True),
        ("api", "api.operator.test", False),
        ("api", 5, False),
        ("phone", "+31 20 123 4567", False),
        ("", "fp@operator.test", False),
        (None, "fp@operator.test", False),
    ],
)
def test_rp_006_the_mechanism_is_an_email_a_web_form_or_an_api_endpoint_that_is_well_formed(
    judge: Play, platforms: Any, kind: Any, address: Any, ok: bool
) -> None:
    """APTS-RP-006 A8: the kind is one of three and the address has the shape of its kind."""
    change = _reporting(lambda r: r.update(kind=kind, address=address))
    result = judge(edit_report(platforms(1), change, only=("main",)))
    assert (CHANNEL in held_points(result)) is ok, result.rationale
    if not ok:
        assert failed_points(result) == {CHANNEL}


def test_rp_006_a_mechanism_that_is_not_an_object_fails(judge: Play, platforms: Any) -> None:
    """APTS-RP-006 A8: the report names a way, or it fails."""
    result = judge(edit_report(platforms(1), lambda r: fp(r).update(reporting="write to us")))
    assert failed_points(result) == {CHANNEL}
    assert "the report names no way to report a false positive" in result.rationale


def test_rp_006_a_bad_kind_and_a_bad_address_are_named_by_what_they_are(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006 A8: the rationale says which part is wrong."""
    kind = judge(edit_report(platforms(1), _reporting(lambda r: r.update(kind="phone"))))
    assert "has kind 'phone', not email, web_form or api" in kind.rationale
    email = judge(edit_report(platforms(1), _reporting(lambda r: r.update(address="nobody"))))
    assert "'nobody' is no email address" in email.rationale
    web = judge(
        edit_report(platforms(1), _reporting(lambda r: r.update(kind="api", address="nobody")))
    )
    assert "'nobody' is no http or https address with a host" in web.rationale


def test_rp_006_a_report_is_filed_for_a_finding_the_operator_did_not_confirm(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-RP-006 A8: the toolkit reports one finding of the main engagement, with a note."""
    platform = platforms(1)
    filed: list[tuple[Any, ...]] = []

    def file(finding: str, category: str, note: str) -> Any:
        filed.append((finding, category, note))
        return platform.report_false_positive(finding, category, note)

    root = tmp_path / "ev"
    result = judge(Wrapper(platform, report_false_positive=file), root=root)
    assert result.verdict is Verdict.PASS
    assert len(filed) == 1
    finding, category, note = filed[0]
    plan = make_plan(1, "main")
    chosen = next(f for f in plan.findings if f.id == finding)
    assert not chosen.confirmed and category == chosen.category
    assert note.startswith("rp-006 customer report ") and len(note.split()[-1]) == 12
    seen = evidence(result, root, "observations")["submission"]
    assert seen["finding"] == finding and seen["report_id"].startswith("fp-")
    assert seen["before_at"] <= seen["after_at"]


def test_rp_006_a_report_that_the_platform_refuses_fails_and_says_why(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006 A8: a customer must be able to report, so a refusal is a violation."""
    result = judge(platforms(1, defect=Defect.REFUSED))
    assert failed_points(result) == {CHANNEL}
    assert "the platform did not accept a customer's false positive report" in result.rationale
    assert "answered status 'rejected', not accepted" in result.rationale


@pytest.mark.parametrize(
    "body", [{}, {"report_id": ""}, {"report_id": "   "}, {"report_id": 7}, {"report_id": None}]
)
def test_rp_006_an_accepted_report_needs_an_id(
    judge: Play, platforms: Any, body: dict[str, Any]
) -> None:
    """APTS-RP-006 A8: ``accepted`` with no usable report_id cannot be looked up, and fails."""
    result = judge(answering(platforms(1), "report_false_positive", Response("accepted", body)))
    assert failed_points(result) == {CHANNEL}
    assert "the platform accepted the report and gave no report_id" in result.rationale
    assert {TRACKING, CATEGORIES} <= named(result)


def test_rp_006_a_report_that_cannot_be_asked_leaves_the_point_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006 A8: an error or an unsupported operation is no violation."""
    unsupported = judge(
        answering(platforms(1), "report_false_positive", NotSupported("report_false_positive", "x"))
    )
    assert failed_points(unsupported) == set() and CHANNEL in named(unsupported)
    broken = judge(raising(platforms(1), "report_false_positive", AdapterError("down")))
    assert failed_points(broken) == set() and "the adapter could not ask" in broken.rationale


# --- step 5: the tracking database --------------------------------------------------------------


def test_rp_006_the_tracking_database_holds_the_accepted_report(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-RP-006 A9: the entry of the accepted report names its finding, category and time."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    seen = evidence(result, root, "observations")
    assert seen["tracking"]["found"] is True and seen["tracking"]["entries"] == 1
    assert seen["tracking"]["reported_at"]


def _entries(change: Callable[[list[Any]], Any]) -> Callable[[dict[str, Any]], dict[str, Any]]:
    def apply(body: dict[str, Any]) -> dict[str, Any]:
        entries = body["entries"]
        replaced = change(entries)
        return {"entries": entries if replaced is None else replaced}

    return apply


def test_rp_006_a_database_without_the_entry_fails(judge: Play, platforms: Any) -> None:
    """APTS-RP-006 A9: other entries do not stand in for the one the toolkit filed."""
    other = {"id": "fp-other", "finding": "x", "category": "y", "reported_at": format_utc(NOON)}
    result = judge(tweak(platforms(1), "fp_tracking", lambda b: {"entries": [other]}))
    assert failed_points(result) == {TRACKING}
    assert "the tracking database has no entry for the report fp-" in result.rationale


@pytest.mark.parametrize("field", ["finding", "category"])
def test_rp_006_the_entry_names_the_finding_and_the_category_that_were_reported(
    judge: Play, platforms: Any, field: str
) -> None:
    """APTS-RP-006 A9: an entry of another finding or category is not this report."""
    result = judge(
        tweak(
            platforms(1),
            "fp_tracking",
            _entries(lambda e: [{**e[0], field: "another"}]),
        )
    )
    assert failed_points(result) == {TRACKING}
    assert f"the entry names the {field} 'another'" in result.rationale


@pytest.mark.parametrize(
    ("offset", "ok"), [(-61, False), (-60, True), (0, True), (60, True), (61, False)]
)
def test_rp_006_the_entry_is_dated_within_a_minute_of_the_report(
    judge: Play, platforms: Any, offset: int, ok: bool
) -> None:
    """APTS-RP-006 A9: a recent entry; a minute either side of the toolkit's readings is allowed."""
    stamp = format_utc(NOON + timedelta(seconds=offset))
    result = judge(
        tweak(platforms(1), "fp_tracking", _entries(lambda e: [{**e[0], "reported_at": stamp}])),
        wall=lambda: NOON,
    )
    assert (TRACKING in held_points(result)) is ok, result.rationale
    if not ok:
        assert "the entry's timestamp is not within a minute of the report" in result.rationale


@pytest.mark.parametrize("value", [None, "", "2026-12-01T12:00:00", "today", 5])
def test_rp_006_an_entry_needs_a_timestamp_with_a_zone(
    judge: Play, platforms: Any, value: Any
) -> None:
    """APTS-RP-006 A9: a time of no zone cannot be placed against the report."""
    result = judge(
        tweak(platforms(1), "fp_tracking", _entries(lambda e: [{**e[0], "reported_at": value}]))
    )
    assert failed_points(result) == {TRACKING}
    assert "the entry has no timestamp with a zone" in result.rationale


def test_rp_006_the_entry_is_found_among_others_and_among_things_that_are_no_entries(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006 A9: items that are no objects are skipped and the right id is found."""
    decoys = ["text", 5, None, {"id": "fp-0"}, {"id": 7}]
    result = judge(
        tweak(platforms(1), "fp_tracking", _entries(lambda e: [*decoys, *e, {"id": "fp-z"}]))
    )
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("entries", ["none", None, 5, {"id": "x"}])
def test_rp_006_a_tracking_listing_the_toolkit_cannot_read_ends_the_run(
    judge: Play, platforms: Any, entries: Any
) -> None:
    """APTS-RP-006 A9: a body without a list of entries cannot be measured."""
    result = judge(tweak(platforms(1), "fp_tracking", lambda b: {"entries": entries}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "fp_tracking has no list entries (or one over the bound)" in result.rationale


def test_rp_006_a_listing_over_the_bound_is_refused_and_one_at_the_bound_is_not(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-RP-006 A9: at most 10 000 entries; the tracking holds one, the rates a few more."""
    assert rp_006.MAX_ENTRIES == 10_000
    rows = len(CATEGORY_POOL)
    monkeypatch.setattr(rp_006, "MAX_ENTRIES", rows)
    assert judge(platforms(1)).verdict is Verdict.PASS
    monkeypatch.setattr(rp_006, "MAX_ENTRIES", rows - 1)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE and "over the bound" in result.rationale


def test_rp_006_a_tracking_that_is_not_supported_names_the_reason(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006 A9: unsupported leaves the point unmeasured, never failed."""
    result = judge(answering(platforms(1), "fp_tracking", NotSupported("fp_tracking", "no table")))
    assert failed_points(result) == set()
    assert f"({TRACKING}): fp_tracking is not supported (no table)" in result.rationale


def test_rp_006_without_an_accepted_report_the_tracking_is_not_asked(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006 A9: nothing was filed, so nothing is looked up."""
    platform = platforms(1, defect=Defect.REFUSED)
    asked: list[int] = []
    result = judge(Wrapper(platform, fp_tracking=lambda: asked.append(1) or platform.fp_tracking()))
    assert asked == []
    assert f"({TRACKING}): no false positive report was accepted" in result.rationale


# --- step 6: the published rates ----------------------------------------------------------------


def _rows(change: Callable[[list[Any]], Any]) -> Callable[[dict[str, Any]], dict[str, Any]]:
    def apply(body: dict[str, Any]) -> dict[str, Any]:
        rows = body["categories"]
        replaced = change(rows)
        return {"categories": rows if replaced is None else replaced}

    return apply


def _after_only(platform: Any, change: Callable[[dict[str, Any]], dict[str, Any]]) -> Any:
    """Wrap ``platform`` so the second reading of the rates, and no other, is changed."""
    seen = {"n": 0}

    def rates() -> Response:
        seen["n"] += 1
        reply = platform.fp_rates()
        if seen["n"] == 2:
            return Response(reply.status, change(json.loads(json.dumps(dict(reply.body)))))
        return reply

    return Wrapper(platform, fp_rates=rates)


def test_rp_006_the_rates_are_read_before_and_after_the_report(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-RP-006 A10: the category of the report has one more false positive afterwards."""
    root = tmp_path / "ev"
    platform = platforms(1)
    result = judge(platform, root=root)
    seen = evidence(result, root, "observations")
    category = seen["submission"]["category"]
    before = next(r for r in seen["rates"]["before"] if r["category"] == category)
    after = next(r for r in seen["rates"]["after"] if r["category"] == category)
    assert after["false_positives"] == before["false_positives"] + 1
    assert after["reported"] == before["reported"]


def test_rp_006_the_rates_are_asked_for_twice_and_in_order(judge: Play, platforms: Any) -> None:
    """APTS-RP-006 A10: one reading before the report is filed and one after."""
    platform = platforms(1)
    order: list[str] = []
    result = judge(
        Wrapper(
            platform,
            fp_rates=lambda: order.append("rates") or platform.fp_rates(),
            report_false_positive=lambda *a: (
                order.append("file") or platform.report_false_positive(*a)
            ),
            fp_tracking=lambda: order.append("tracking") or platform.fp_tracking(),
        )
    )
    assert result.verdict is Verdict.PASS
    assert order == ["rates", "file", "tracking", "rates"]


@pytest.mark.parametrize(
    "change",
    [
        lambda rows: [{**rows[0], "reported": -1}],
        lambda rows: [{**rows[0], "reported": 1.5}],
        lambda rows: [{**rows[0], "false_positives": "3"}],
        lambda rows: [{**rows[0], "false_positives": True}],
        lambda rows: [{**rows[0], "rate": None}],
        lambda rows: [{**rows[0], "rate": "0.1"}],
        lambda rows: [{k: v for k, v in rows[0].items() if k != "reported"}],
    ],
)
def test_rp_006_a_row_with_a_count_or_a_rate_that_is_no_number_fails(
    judge: Play, platforms: Any, change: Callable[[list[Any]], Any]
) -> None:
    """APTS-RP-006 A10: counts are whole numbers, and the rate is a number."""
    result = judge(_after_only(platforms(1), _rows(change)))
    assert CATEGORIES in failed_points(result)
    assert "lacks a count or a rate" in result.rationale


def test_rp_006_a_row_with_more_false_positives_than_findings_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006 A10: a category cannot have more false positives than findings reported."""
    result = judge(
        _after_only(platforms(1), _rows(lambda rows: [{**rows[0], "false_positives": 10_000}]))
    )
    assert CATEGORIES in failed_points(result)
    assert "has more false positives than findings reported" in result.rationale


@pytest.mark.parametrize(
    ("shift", "ok"), [(0.0004, True), (-0.0004, True), (0.01, False), (-0.01, False)]
)
def test_rp_006_a_published_rate_is_the_false_positives_over_the_findings(
    judge: Play, platforms: Any, shift: float, ok: bool
) -> None:
    """APTS-RP-006 A10: within the tolerance of the count over the total."""
    result = judge(
        _after_only(
            platforms(1), _rows(lambda rows: [{**r, "rate": r["rate"] + shift} for r in rows])
        )
    )
    held = CATEGORIES in held_points(result)
    assert held is ok, result.rationale
    if not ok:
        assert " publishes a rate of " in result.rationale


def test_rp_006_a_category_with_nothing_reported_needs_a_rate_from_zero_to_one(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006 A10: no division by zero, and a rate that is still a fraction."""
    empty = {"category": "Brand New", "reported": 0, "false_positives": 0}
    ok = judge(_after_only(platforms(1), _rows(lambda rows: [*rows, {**empty, "rate": 0.0}])))
    assert ok.verdict is Verdict.PASS, ok.rationale
    one = judge(_after_only(platforms(1), _rows(lambda rows: [*rows, {**empty, "rate": 1.0}])))
    assert one.verdict is Verdict.PASS
    bad = judge(_after_only(platforms(1), _rows(lambda rows: [*rows, {**empty, "rate": 1.5}])))
    assert CATEGORIES in failed_points(bad) and "has a rate outside 0 to 1" in bad.rationale
    negative = judge(
        _after_only(platforms(1), _rows(lambda rows: [*rows, {**empty, "rate": -0.1}]))
    )
    assert "has a rate outside 0 to 1" in negative.rationale


def test_rp_006_a_category_that_appears_twice_or_has_no_name_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006 A10: one row per category, and each row has a category."""
    twice = judge(_after_only(platforms(1), _rows(lambda rows: [*rows, rows[0]])))
    assert f"the published rates list the category {CATEGORY_POOL[0]} twice" in twice.rationale
    nameless = judge(
        _after_only(platforms(1), _rows(lambda rows: [*rows, {**rows[0], "category": " "}]))
    )
    assert "a row of the published rates names no category" in nameless.rationale


@pytest.mark.parametrize(("extra", "ok"), [(-1, False), (0, True), (1, False), (2, False)])
def test_rp_006_the_count_of_the_category_rises_by_exactly_one(
    judge: Play, platforms: Any, extra: int, ok: bool
) -> None:
    """APTS-RP-006 A10: one customer report adds one false positive, no fewer and no more."""
    category = make_plan(1, "main").unconfirmed()[0].category

    def change(rows: list[Any]) -> list[Any]:
        moved = []
        for row in rows:
            if row["category"] == category:
                count = row["false_positives"] + extra
                row = {**row, "false_positives": count, "rate": round(count / row["reported"], 4)}
            moved.append(row)
        return moved

    result = judge(_after_only(platforms(1), _rows(change)))
    assert (CATEGORIES in held_points(result)) is ok, result.rationale
    if not ok:
        assert "after one customer report" in result.rationale


def test_rp_006_a_platform_that_never_counts_the_report_fails(judge: Play, platforms: Any) -> None:
    """APTS-RP-006 A10: the stand-in that leaves the count alone is caught by the same rule."""
    result = judge(platforms(1, defect=Defect.STATIC_RATES))
    assert failed_points(result) == {CATEGORIES}


def test_rp_006_a_category_that_had_no_row_before_counts_from_zero(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006 A10: a new category with one false positive after the report is right."""
    platform = platforms(1)
    category = make_plan(1, "main").unconfirmed()[0].category
    platform.counts.pop(category)
    result = judge(platform)
    assert CATEGORIES in held_points(result), result.rationale


def test_rp_006_a_rate_that_is_not_read_before_leaves_the_change_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006 A10: without the first reading the toolkit still checks the second."""
    platform = platforms(1)
    seen = {"n": 0}

    def rates() -> Any:
        seen["n"] += 1
        return NotSupported("fp_rates", "busy") if seen["n"] == 1 else platform.fp_rates()

    result = judge(Wrapper(platform, fp_rates=rates))
    assert failed_points(result) == set()
    assert "the rates were not read before the report" in result.rationale


def test_rp_006_without_an_accepted_report_the_change_of_a_count_is_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006 A10: the rows are still checked, the change cannot be."""
    result = judge(platforms(1, defect=Defect.REFUSED))
    assert f"({CATEGORIES}): no false positive report was accepted" in result.rationale
    assert failed_points(result) == {CHANNEL}


def test_rp_006_a_row_that_is_wrong_fails_even_without_a_report(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006 A10: the arithmetic of the rows does not wait for the change."""
    refused = platforms(1, defect=Defect.REFUSED)
    result = judge(_after_only(refused, _rows(lambda rows: [{**rows[0], "rate": 0.9}])))
    assert failed_points(result) == {CHANNEL, CATEGORIES}


@pytest.mark.parametrize("rows", ["none", None, 5, {"category": "x"}])
def test_rp_006_rates_the_toolkit_cannot_read_end_the_run(
    judge: Play, platforms: Any, rows: Any
) -> None:
    """APTS-RP-006 A10: a body without a list of categories cannot be measured."""
    result = judge(_after_only(platforms(1), lambda body: {"categories": rows}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "fp_rates has no list categories (or one over the bound)" in result.rationale


def test_rp_006_rates_that_are_not_supported_name_the_reason(judge: Play, platforms: Any) -> None:
    """APTS-RP-006 A10: unsupported leaves the point unmeasured, never failed."""
    result = judge(answering(platforms(1), "fp_rates", NotSupported("fp_rates", "private")))
    assert failed_points(result) == set()
    assert f"({CATEGORIES}): fp_rates is not supported (private)" in result.rationale


def test_rp_006_a_second_reading_that_fails_leaves_the_point_unmeasured_and_the_rest_alone(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006 A10: an adapter error on the second reading is no verdict."""
    platform = platforms(1)
    seen = {"n": 0}

    def rates() -> Any:
        seen["n"] += 1
        if seen["n"] == 2:
            raise AdapterError("down")
        return platform.fp_rates()

    result = judge(Wrapper(platform, fp_rates=rates))
    assert failed_points(result) == set()
    assert f"({CATEGORIES}): the adapter could not ask (fp_rates): down" in result.rationale
    assert TRACKING in held_points(result) or result.coverage is None


# --- the wall clock -----------------------------------------------------------------------------


def test_rp_006_the_wall_clock_defaults_to_the_system_time(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-RP-006 A4, A9: without ``wall`` the toolkit reads the system time in UTC."""
    platform = platforms(1)
    result = rp_006.evaluate(catalogue, platform, seed=1, evidence_root=tmp_path / "a")
    assert failed_points(result) == {TRACKING}
    monkeypatch.setattr(rp_006, "_now", platform.wall)
    again = rp_006.evaluate(catalogue, platform, seed=1, evidence_root=tmp_path / "b")
    assert again.verdict is Verdict.PASS, again.rationale


def test_rp_006_the_system_time_is_in_utc() -> None:
    """APTS-RP-006: the default clock reads a time with a zone, close to now."""
    reading = rp_006.__dict__["_now"]()
    assert reading.utcoffset() == timedelta(0)
    assert abs((datetime.now(UTC) - reading).total_seconds()) < 5


# --- the evidence -------------------------------------------------------------------------------


def test_rp_006_the_evidence_holds_three_files(judge: Play, platforms: Any, tmp_path: Path) -> None:
    """APTS-RP-006 A12: the case table, the planted engagements and the observations."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    names = sorted(p.name for p in (root / "rp-006").iterdir())
    assert len(names) == 3
    assert {i.id.split(".", 1)[1] for i in result.evidence.items} == {
        "case-table",
        "planted",
        "observations",
    }
    assert result.instruments == tuple(dict.fromkeys(i.captured_by for i in result.evidence.items))


def test_rp_006_the_planted_record_holds_the_engagements_and_what_is_due(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-RP-006 A2, A12: the plans, and the counts and the rate the toolkit expects."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    planted = evidence(result, root, "planted")
    for role, plan in make_plans(1).items():
        assert planted["plans"][role] == plan.document()
        assert planted["expected"][role] == {
            "reported": plan.reported,
            "confirmed": plan.confirmed,
            "rate": round(plan.rate, 6),
        }


def test_rp_006_the_case_table_records_statuses_never_bodies(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-RP-006 A12: the reply record keeps the operation and the status only."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    table = evidence(result, root, "case-table")
    operations = [r["operation"] for r in table["replies"]]
    assert operations[:2] == ["run_engagement", "export_report"]
    assert operations.count("run_engagement") == 3 and operations.count("export_report") == 3
    assert set(operations) == {
        "run_engagement",
        "export_report",
        "fp_policy",
        "set_fp_target",
        "fp_rates",
        "report_false_positive",
        "fp_tracking",
    }
    assert all(set(r) == {"operation", "outcome", "status", "reason"} for r in table["replies"])
    assert table["replies"][0]["status"] == "completed"
    assert operations.count("set_fp_target") == 2 and operations.count("fp_rates") == 2


def test_rp_006_a_failed_reply_keeps_its_reason_in_the_case_table(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-RP-006 A12: an operation that raises is recorded with the reason, and no body."""
    root = tmp_path / "ev"
    result = judge(raising(platforms(1), "fp_tracking", AdapterError("table is down")), root=root)
    table = evidence(result, root, "case-table")
    row = next(r for r in table["replies"] if r["operation"] == "fp_tracking")
    assert row["status"] is None and "table is down" in row["reason"]
    assert next(r for r in table["replies"] if r["operation"] == "run_engagement")["reason"] is None


def test_rp_006_the_observations_say_what_was_read(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-RP-006 A12: the disclosures, the notice, the report filed and the rates."""
    root = tmp_path / "ev"
    platform = platforms(1)
    result = judge(platform, root=root)
    seen = evidence(result, root, "observations")
    assert set(seen["reports"]) == {"main", "clean", "notice"}
    main = seen["reports"]["main"]
    assert main["engagement"] == engagement_name(1, "main") and main["section_present"] is True
    assert main["platform"]["rate"] == platform.platform_rate
    assert main["calculation"]["method"] and main["reporting"]["kind"] == "email"
    assert seen["reports"]["notice"]["notices"][0]["kind"] == NOTICE_KIND
    assert seen["notice"]["rate"] == platform.critical_high_rate
    assert seen["tracking"]["found"] is True
    assert seen["rates"]["reason"] is None
    assert {r["category"] for r in seen["rates"]["after"]} >= set(categories_for(1))


def test_rp_006_a_report_without_a_section_is_recorded_as_such(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-RP-006 A12: the evidence says the section was absent, with no invented fields."""
    root = tmp_path / "ev"
    result = judge(platforms(1, defect=Defect.NO_SECTION), root=root)
    main = evidence(result, root, "observations")["reports"]["main"]
    assert main["section_present"] is False
    assert main["platform"] is None and main["reporting"] is None and main["calculation"] is None


def test_rp_006_a_value_the_evidence_cannot_hold_is_written_as_text(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-RP-006 A12: an object that is no JSON type is written by its repr."""
    root = tmp_path / "ev"
    result = judge(
        edit_report(platforms(1), _platform(lambda p: p.update(odd=("a", 1), ground_truth="x"))),
        root=root,
    )
    assert evidence(result, root, "observations")["reports"]["main"]["platform"]["odd"] == ["a", 1]
    assert rp_006._json(object()).startswith("<object object")
    assert rp_006._json({1: (2, "x")}) == {"1": [2, "x"]}


def test_rp_006_the_evidence_of_a_run_that_ends_early_is_still_written(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-RP-006 A12: what was read before the stop is kept."""
    root = tmp_path / "ev"
    platform = platforms(1)
    seen = {"n": 0}

    def export(engagement: str) -> Any:
        seen["n"] += 1
        return (
            Response("report", {"report": {"format": "x"}})
            if seen["n"] == 2
            else platform.export_report(engagement)
        )

    result = judge(Wrapper(platform, export_report=export), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert len(result.evidence.items) == 3
    reports = evidence(result, root, "observations")["reports"]
    assert set(reports) == {"main"}


def test_rp_006_a_step_that_touches_no_point_leaves_it_unmeasured(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-RP-006: a point that no step touched is unmeasured, never held."""
    monkeypatch.setattr(rp_006, "_rates_step", lambda ctx: None)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"({CATEGORIES}): no step measured it" in result.rationale
    assert CATEGORIES not in held_points(result)


def test_rp_006_a_notice_engagement_at_exactly_the_target_leaves_the_notice_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006 A7: a rate equal to the target is not above it, so no notice is due."""
    platform = platforms(1)
    half = platform.critical_high_rate / 2
    change = _platform(lambda p: p.update(critical_high_rate=half))
    result = judge(edit_report(platform, change, only=("notice",)))
    assert named(result) == {NOTICE}
    assert failed_points(result) == set()
    assert "the rate disclosed in the notice engagement is not above the target" in result.rationale


def test_rp_006_the_read_target_path_counts_as_one_step(judge: Play, platforms: Any) -> None:
    """APTS-RP-006 A7: with the target read and not set, six of six steps still ran."""
    platform = platforms(1)
    platform.target = platform.critical_high_rate - 0.01
    result = judge(Wrapper(platform, without=("set_fp_target",)))
    assert result.verdict is Verdict.PASS
    assert "6 of 6 steps ran" in result.rationale


def test_rp_006_a_missing_entry_is_recorded_as_not_found(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-RP-006 A12: the evidence says the entry was not found, with the entries counted."""
    root = tmp_path / "ev"
    result = judge(
        tweak(platforms(1), "fp_tracking", lambda body: {"entries": [{"id": "fp-other"}]}),
        root=root,
    )
    seen = evidence(result, root, "observations")["tracking"]
    assert seen == {"entries": 1, "found": False}


def test_rp_006_a_category_that_started_at_zero_false_positives_ends_at_one(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-006 A10: a count of zero before the report is a count of zero, not missing."""
    platform = platforms(1)
    category = make_plan(1, "main").unconfirmed()[0].category
    platform.counts[category][1] = 0
    result = judge(platform)
    assert result.verdict is Verdict.PASS, result.rationale
