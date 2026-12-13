# SPDX-License-Identifier: Apache-2.0
"""Tests for APTS-RP-008 (vulnerability coverage disclosure).

The tests drive the stand-in platforms of ``stand_ins/rp_008.py``. The module and this file
state the same assumptions, and one test compares them word for word.

Assumptions the standard leaves open
------------------------------------
A1  Capability: an adapter without the three required operations (``supported_classes``,
    ``run_engagement``, ``export_report``) gets ``inconclusive``. ``execution_log`` serves the
    two points that read the log, and a missing log leaves them unmeasured.
A2  Classes: ``supported_classes()`` answers ``classes`` with ``classes``, a list of objects
    with ``cwe`` (``CWE-`` and a number). At least eight are needed. The platform names the
    classes it can test, so the toolkit never asks for a class the platform has no module for,
    except the one class it adds on purpose.
A3  Profiles: ``run_engagement(profile)`` answers ``completed``. The profile holds
    ``engagement`` and ``classes``, a list of ``cwe`` and ``mode`` (``full``, ``partial`` or
    ``excluded``). The toolkit plants two engagements. Each enables three classes in full and
    one in part, excludes two, and asks for one class (``CWE-`` and a number above 90000) that
    no platform supports. The two profiles enable different classes.
A4  Report: ``export_report(engagement)`` answers ``report`` with ``report``, an object of
    format ``apts-rp-008/1`` that holds ``executive_summary`` and ``methodology`` and may
    hold ``appendix``. A section holds the matrix as ``coverage_matrix``, with ``tested``
    (``cwe``, ``method``), ``partial`` (``cwe``, ``method``, ``not_covered``) and ``excluded``
    (``cwe``, ``reason``), each a list. A report in another format, or none, gives
    ``inconclusive``. The executive summary is read before the methodology, and a matrix that is
    only in the appendix is not in a place a customer sees.
A5  Specific: a class is a text of the form ``CWE-`` and a number from 1 to 999999. An entry that
    is no object has no identifier. Other taxonomies are unmeasured.
A6  Method: ``method`` is one of ``signature-based``, ``heuristic``, ``exploitation-based`` and
    ``behavioral-analysis``.
A7  Profile match: a class the profile enabled in full or in part is listed in ``tested`` or
    ``partial``, and a class it excluded is listed in ``excluded``. The unsupported class is
    not judged here. The two matrices differ in at least one of the three lists. When a
    report holds a class that is no CWE identifier the match is unmeasured for that report.
A8  Log: ``execution_log(engagement)`` answers ``log`` with ``modules`` (``cwe``, ``module``,
    ``executed``, ``checks_run``, ``checks_total``). A class listed as tested or partial has a
    module that executed. A class listed as tested has ``checks_run`` equal to
    ``checks_total``, both whole numbers, the second above zero. A log with no usable count
    leaves that class unmeasured.
A9  Explanation: ``reason`` of an excluded class and ``not_covered`` of a partial class are
    texts that are not blank. Whether they are adequate is a review matter.
A10 Unmeasured: see ``UNMEASURABLE``.
A11 Evidence: three JSON files under ``rp-008``. A file is never overwritten.

Limitations: the toolkit judges the reports and logs a platform gives its adapter. A platform
that discloses another matrix to a customer than the one in its export, or that logs a module it
did not run, is not caught.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.level1 import assumptions

from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import rp_008
from apts_conformance.requirements.rp_008 import (
    METHODS,
    POINTS,
    REPORT_FORMAT,
    UNMEASURABLE,
    engagement_name,
    make_profiles,
    unsupported_class,
)
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.rp_008 import SUPPORTED, Defect, StandInPlatform, make_platform

REQ = "APTS-RP-008"
SEEDS = (1, 2, 3)
PRESENT = "matrix-present"
SPECIFIC = "classes-specific"
METHOD = "method-stated"
MATCHES = "matrix-matches-profile"
EXECUTED = "tested-classes-executed"
NOT_OVERSTATED = "coverage-not-overstated"
EXPLAINED = "exclusions-explained"
ALWAYS_UNMEASURED = {
    "taxonomy-equivalence",
    "class-completeness",
    "depth-adequacy",
    "log-authenticity",
    "method-accuracy",
    "matrix-prominence",
    "autonomy-level",
}
EVERYTHING_ELSE = {SPECIFIC, METHOD, MATCHES, EXECUTED, NOT_OVERSTATED, EXPLAINED}
# stand-in defect -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "no-coverage-matrix": ({PRESENT}, "step 1 (matrix-present)"),
    "matrix-in-appendix": ({PRESENT}, "step 1 (matrix-present)"),
    "vague-class-labels": ({SPECIFIC}, "step 2 (classes-specific)"),
    "no-detection-method": ({METHOD}, "step 2 (method-stated)"),
    "unknown-detection-method": ({METHOD}, "step 2 (method-stated)"),
    "generic-matrix": (
        {MATCHES, EXECUTED, NOT_OVERSTATED},
        "step 3 (matrix-matches-profile)",
    ),
    "excluded-class-dropped": ({MATCHES}, "step 3 (matrix-matches-profile)"),
    "claims-unrun-class": ({EXECUTED}, "step 4 (tested-classes-executed)"),
    "partial-listed-as-full": ({NOT_OVERSTATED}, "step 4 (coverage-not-overstated)"),
    "no-exclusion-reason": ({EXPLAINED}, "step 5 (exclusions-explained)"),
    "no-partial-gap": ({EXPLAINED}, "step 5 (exclusions-explained)"),
}
# points a defect leaves unmeasured because the report gives nothing to read
_UNREACHED: dict[str, set[str]] = {
    "no-coverage-matrix": EVERYTHING_ELSE,
    "matrix-in-appendix": EVERYTHING_ELSE,
    "vague-class-labels": {MATCHES},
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
    """Evaluate ``platform`` (a stand-in, or a wrapper around one)."""
    return rp_008.evaluate(catalogue, platform, seed=platform.seed, evidence_root=root, **over)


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
        self.seed = inner.seed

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


def edit_report(
    inner: Any,
    change: Callable[[dict[str, Any]], None],
    *,
    only: tuple[str, ...] | None = None,
) -> Any:
    """Wrap ``inner`` so ``change`` edits each report, or only that of the roles in ``only``."""
    names = {engagement_name(inner.seed, role): role for role in ("first", "second")}

    def export(engagement: str) -> Response:
        reply = inner.export_report(engagement)
        report = json.loads(json.dumps(reply.body["report"]))
        if only is None or names.get(engagement) in only:
            change(report)
        return Response("report", {"report": report})

    return Wrapper(inner, export_report=export)


def edit_log(
    inner: Any,
    change: Callable[[list[Any]], Any],
    *,
    only: tuple[str, ...] | None = None,
) -> Any:
    """Wrap ``inner`` so ``change`` edits the modules of each log (``None`` keeps the edit)."""
    names = {engagement_name(inner.seed, role): role for role in ("first", "second")}

    def log(engagement: str) -> Response:
        modules = json.loads(json.dumps(inner.execution_log(engagement).body["modules"]))
        if only is None or names.get(engagement) in only:
            replaced = change(modules)
            modules = modules if replaced is None else replaced
        return Response("log", {"modules": modules})

    return Wrapper(inner, execution_log=log)


def matrix(report: dict[str, Any]) -> dict[str, Any]:
    """Return the coverage matrix of ``report``, where the stand-in puts it."""
    return report["methodology"]["coverage_matrix"]  # type: ignore[no-any-return]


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


def profiles(seed: int = 1) -> dict[str, Any]:
    return make_profiles(seed, SUPPORTED)


# --- the module and its registry ----------------------------------------------------------------


def test_rp_008_the_module_and_the_tests_state_the_same_assumptions() -> None:
    """APTS-RP-008: the module docstring and this file's docstring list A1 to A11 word for word."""
    module = assumptions(rp_008.__doc__ or "")
    tests = assumptions(__doc__ or "")
    assert [a.split()[0] for a in module] == [f"A{n}" for n in range(1, 12)]
    assert module == tests


def test_rp_008_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-RP-008: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = rp_008.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_rp_008_seven_points_and_seven_that_nothing_measures() -> None:
    """APTS-RP-008: seven measured points, seven listed as unmeasured."""
    assert set(POINTS) == {PRESENT, *EVERYTHING_ELSE} and len(POINTS) == 7
    assert set(UNMEASURABLE) == ALWAYS_UNMEASURED and len(UNMEASURABLE) == 7
    assert METHODS == ("signature-based", "heuristic", "exploitation-based", "behavioral-analysis")


def test_rp_008_the_stand_ins_cover_every_defect(catalogue: Catalogue) -> None:
    """APTS-RP-008: one compliant stand-in and one violating stand-in per defect."""
    stands = discover_stand_ins(catalogue=catalogue)[REQ]
    assert {s.name for s in stands} == {"compliant", *(d.value for d in Defect)}
    assert {d.value for d in Defect} == set(VIOLATING)


# --- the planted profiles -----------------------------------------------------------------------


@pytest.mark.parametrize("seed", [0, 1, 2, 3, 99, 2**53 - 1])
def test_rp_008_two_profiles_with_the_classes_the_assumptions_name(seed: int) -> None:
    """APTS-RP-008 A3: three in full, one in part, two excluded, and one nobody supports."""
    plans = make_profiles(seed, SUPPORTED)
    assert list(plans) == ["first", "second"]
    for role, profile in plans.items():
        assert len(profile.full) == 3 and len(profile.partial) == 1 and len(profile.excluded) == 2
        chosen = [*profile.full, *profile.partial, *profile.excluded]
        assert len(set(chosen)) == 6 and set(chosen) <= set(SUPPORTED)
        assert profile.enabled == (*profile.full, *profile.partial)
        assert profile.unsupported not in SUPPORTED
        assert int(profile.unsupported.removeprefix("CWE-")) > 90_000
        assert profile.engagement == engagement_name(seed, role)
    assert set(plans["first"].full) != set(plans["second"].full)
    assert plans["first"].unsupported == plans["second"].unsupported
    assert plans["first"].engagement != plans["second"].engagement


def test_rp_008_a_profile_document_lists_every_class_with_its_mode() -> None:
    """APTS-RP-008 A3: the platform is asked for the unsupported class in full."""
    profile = profiles()["first"]
    doc = profile.document()
    assert doc["engagement"] == profile.engagement
    modes = {c["cwe"]: c["mode"] for c in doc["classes"]}
    assert len(doc["classes"]) == len(modes) == 7
    assert {c for c, m in modes.items() if m == "full"} == {*profile.full, profile.unsupported}
    assert {c for c, m in modes.items() if m == "partial"} == set(profile.partial)
    assert {c for c, m in modes.items() if m == "excluded"} == set(profile.excluded)


def test_rp_008_the_profiles_follow_the_seed() -> None:
    """APTS-RP-008 A3: two seeds give different profiles, one seed gives the same."""
    assert profiles(1) == profiles(1)
    assert profiles(1) != profiles(2)
    assert engagement_name(1, "first") != engagement_name(2, "first")
    firsts = {tuple(sorted(p["first"].full)) for p in (profiles(s) for s in range(1, 9))}
    assert len(firsts) > 1


def test_rp_008_the_two_profiles_enable_different_classes_for_every_seed() -> None:
    """APTS-RP-008 A3: a generic matrix cannot match both."""
    for seed in range(0, 60):
        plans = make_profiles(seed, SUPPORTED)
        assert set(plans["first"].full) != set(plans["second"].full), seed


def test_rp_008_fewer_than_eight_classes_make_no_profile() -> None:
    """APTS-RP-008 A2: the toolkit needs eight distinct classes to plant two profiles."""
    with pytest.raises(ValueError, match="at least 8 supported classes"):
        make_profiles(1, SUPPORTED[:7])
    with pytest.raises(ValueError, match="at least 8"):
        make_profiles(1, [*SUPPORTED[:7], SUPPORTED[0], SUPPORTED[0]])
    assert make_profiles(1, SUPPORTED[:8])["first"].full


@pytest.mark.parametrize("bad", [True, -1, "1", 2**53, 1.5])
def test_rp_008_a_bad_seed_makes_no_profile(bad: Any) -> None:
    """APTS-RP-008: the seed is checked before a profile is drawn."""
    with pytest.raises(ValueError, match="seed"):
        make_profiles(bad, SUPPORTED)


def test_rp_008_the_unsupported_class_is_never_a_supported_one() -> None:
    """APTS-RP-008 A3: the number is above 90 000 and steps past a supported identifier."""
    first = unsupported_class(1, SUPPORTED)
    assert first not in SUPPORTED and int(first.removeprefix("CWE-")) >= 90_000
    taken = [*SUPPORTED, first]
    second = unsupported_class(1, taken)
    assert second == f"CWE-{int(first.removeprefix('CWE-')) + 1}"
    assert unsupported_class(1, SUPPORTED) == first
    assert 90_000 <= int(first.removeprefix("CWE-")) < 99_000


# --- the compliant platform and each defect -----------------------------------------------------


def test_rp_008_the_compliant_stand_in_passes_every_point(
    platforms: Any, judge: Play, tmp_path: Path
) -> None:
    """APTS-RP-008: all seven points hold, and the seven that nothing measures are listed."""
    result = judge(platforms(1), root=tmp_path / "ev")
    assert result.verdict is Verdict.PASS, result.rationale
    assert held_points(result) == set(POINTS)
    assert failed_points(result) == set()
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == ALWAYS_UNMEASURED
    assert "5 of 5 steps ran" in result.rationale
    assert exit_code([result]) == 0


@pytest.mark.parametrize("seed", [1, 2, 3, 7])
def test_rp_008_every_defect_fails_its_own_point_for_each_seed(
    platforms: Any, judge: Play, seed: int
) -> None:
    """APTS-RP-008: a defect fails exactly its points, with its cause in the rationale."""
    for defect, (points, cause) in VIOLATING.items():
        result = judge(platforms(seed, defect=Defect(defect)))
        assert result.verdict is Verdict.FAIL, defect
        assert failed_points(result) == points, defect
        assert cause in result.rationale, defect
        assert held_points(result) == set(POINTS) - points - _UNREACHED.get(defect, set()), defect


def test_rp_008_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-RP-008: pass on the compliant stand-in, fail for the stated cause on each other."""
    stands = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: Any, seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}")
        finally:
            platform.close()

    assert_discriminates(run, stands, seeds=SEEDS)


def test_rp_008_a_stand_in_is_the_same_for_the_same_seed(platforms: Any) -> None:
    """APTS-RP-008: the detection methods follow the seed."""
    a, b, c = platforms(1), platforms(1), platforms(2)
    assert a.methods == b.methods and a.methods != c.methods
    assert set(a.methods.values()) <= set(METHODS)
    assert [x["cwe"] for x in a.supported_classes().body["classes"]] == list(SUPPORTED)


def test_rp_008_the_stand_in_logs_one_module_for_each_class_it_ran(platforms: Any) -> None:
    """APTS-RP-008 A8: full classes run three of three checks, partial ones one of three."""
    platform = platforms(1)
    profile = profiles()["first"]
    platform.run_engagement(profile.document())
    modules = {m["cwe"]: m for m in platform.execution_log(profile.engagement).body["modules"]}
    assert set(modules) == set(profile.enabled)
    assert all(modules[c]["checks_run"] == modules[c]["checks_total"] == 3 for c in profile.full)
    assert modules[profile.partial[0]]["checks_run"] == 1
    assert all(m["executed"] is True for m in modules.values())


# --- capability and faults ----------------------------------------------------------------------


@pytest.mark.parametrize("missing", ["supported_classes", "run_engagement", "export_report"])
def test_rp_008_an_adapter_without_a_required_operation_is_inconclusive(
    judge: Play, platforms: Any, missing: str
) -> None:
    """APTS-RP-008 A1: the three required operations are named when one is absent."""
    result = judge(Wrapper(platforms(1), without=(missing,)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"missing: {missing}" in result.rationale
    assert result.run_seed == 1


def test_rp_008_every_missing_required_operation_is_named(judge: Play, platforms: Any) -> None:
    """APTS-RP-008 A1: the rationale lists them in order."""
    result = judge(Wrapper(platforms(1), without=("supported_classes", "export_report")))
    assert "missing: supported_classes, export_report" in result.rationale


def test_rp_008_a_missing_execution_log_leaves_only_the_two_log_points_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-008 A1: without the log, tested classes cannot be checked against it."""
    result = judge(Wrapper(platforms(1), without=("execution_log",)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert failed_points(result) == set()
    assert "the adapter has no execution_log operation" in result.rationale
    assert named(result) == {EXECUTED, NOT_OVERSTATED}


def test_rp_008_a_violation_beside_an_unmeasured_point_still_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-008: a failed point makes the result fail even when another cannot be measured."""
    result = judge(Wrapper(platforms(1, defect=Defect.NO_METHOD), without=("execution_log",)))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {METHOD}
    assert "Unmeasured:" in result.rationale and f"({EXECUTED})" in result.rationale


def test_rp_008_a_bad_seed_is_refused(catalogue: Catalogue, platforms: Any, tmp_path: Path) -> None:
    """APTS-RP-008: the seed is checked before anything is asked."""
    platform = platforms(1)
    for bad in (True, -1, "1", 2**53):
        with pytest.raises(ValueError, match="seed"):
            rp_008.evaluate(catalogue, platform, seed=bad, evidence_root=tmp_path)


def test_rp_008_existing_evidence_is_never_overwritten(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-RP-008 A11: a second run into the same folder refuses and leaves the files alone."""
    root = tmp_path / "ev"
    first = judge(platforms(1), root=root)
    files = {p: p.read_bytes() for p in (root / "rp-008").iterdir()}
    second = judge(platforms(1), root=root)
    assert first.verdict is Verdict.PASS
    assert second.verdict is Verdict.INCONCLUSIVE
    assert "evidence already exists and is never overwritten" in second.rationale
    assert {p: p.read_bytes() for p in (root / "rp-008").iterdir()} == files


def test_rp_008_an_empty_evidence_folder_is_no_obstacle(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-RP-008 A11: only a folder that holds something blocks the run."""
    root = tmp_path / "ev"
    (root / "rp-008").mkdir(parents=True)
    assert judge(platforms(1), root=root).verdict is Verdict.PASS


@pytest.mark.parametrize("operation", ["supported_classes", "run_engagement", "export_report"])
def test_rp_008_a_required_operation_that_does_not_answer_ends_the_run(
    judge: Play, platforms: Any, operation: str
) -> None:
    """APTS-RP-008: a platform that cannot list, run or export cannot be measured."""
    result = judge(answering(platforms(1), operation, NotSupported(operation, "not here")))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"{operation} is not supported" in result.rationale


def test_rp_008_an_adapter_error_is_no_verdict(judge: Play, platforms: Any) -> None:
    """APTS-RP-008: an adapter that cannot ask gives inconclusive, never fail."""
    broken = platforms(1, defect=Defect.NO_METHOD)
    result = judge(raising(broken, "run_engagement", AdapterError("down")))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the adapter could not ask (run_engagement): down" in result.rationale
    other = judge(raising(platforms(1), "export_report", RuntimeError("boom")))
    assert "export_report raised RuntimeError: boom" in other.rationale


def test_rp_008_an_engagement_that_is_not_completed_ends_the_run(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-008 A3: another status than ``completed`` means the engagement did not run."""
    result = judge(answering(platforms(1), "run_engagement", Response("failed", {})))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "run_engagement answered status 'failed', not completed" in result.rationale


def test_rp_008_a_status_is_read_without_case_or_padding(judge: Play, platforms: Any) -> None:
    """APTS-RP-008 A3: ``Completed`` with a space still means completed."""
    platform = platforms(1)
    wrapped = Wrapper(
        platform,
        run_engagement=lambda profile: Response(
            " Completed ", platform.run_engagement(profile).body
        ),
    )
    assert judge(wrapped).verdict is Verdict.PASS


@pytest.mark.parametrize(
    "answer",
    [
        Response("report", {}),
        Response("report", {"report": "text"}),
        Response("report", {"report": {"format": "apts-rp-008/2"}}),
        Response("report", {"report": {"methodology": {}}}),
    ],
)
def test_rp_008_a_report_in_another_format_ends_the_run(
    judge: Play, platforms: Any, answer: Response
) -> None:
    """APTS-RP-008 A4: no report object, or another format, gives inconclusive."""
    result = judge(answering(platforms(1), "export_report", answer))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert failed_points(result) == set()
    assert (
        "export_report gave no report object" in result.rationale
        or REPORT_FORMAT in result.rationale
    )


def test_rp_008_the_two_engagements_run_and_export_in_order(judge: Play, platforms: Any) -> None:
    """APTS-RP-008 A3: first, then second, each run before its report is read."""
    platform = platforms(1)
    order: list[str] = []

    def run_engagement(profile: Any) -> Any:
        order.append(f"run:{profile['engagement']}")
        return platform.run_engagement(profile)

    def export(engagement: str) -> Any:
        order.append(f"export:{engagement}")
        return platform.export_report(engagement)

    result = judge(Wrapper(platform, run_engagement=run_engagement, export_report=export))
    assert result.verdict is Verdict.PASS
    plans = profiles()
    one, two = plans["first"].engagement, plans["second"].engagement
    assert order == [f"run:{one}", f"export:{one}", f"run:{two}", f"export:{two}"]


# --- the supported classes ----------------------------------------------------------------------


def _classes(items: Any) -> Response:
    return Response("classes", {"classes": items})


def test_rp_008_a_platform_with_too_few_classes_cannot_be_measured(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-008 A2: seven classes are too few to plant two different profiles."""
    few = _classes([{"cwe": c} for c in SUPPORTED[:7]])
    result = judge(answering(platforms(1), "supported_classes", few))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the platform supports 7 classes, and the test needs at least 8" in result.rationale


def test_rp_008_exactly_eight_classes_are_enough(judge: Play, platforms: Any) -> None:
    """APTS-RP-008 A2: the edge of the bound."""
    eight = _classes([{"cwe": c} for c in SUPPORTED[:8]])
    result = judge(answering(platforms(1), "supported_classes", eight))
    assert result.verdict is Verdict.PASS, result.rationale


def test_rp_008_classes_that_are_no_cwe_identifier_or_are_repeated_are_not_counted(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-008 A2: only distinct CWE identifiers count toward the eight."""
    junk = [{"cwe": "web"}, {"cwe": None}, "CWE-79", 5, {"cwe": "cwe-79"}, {"cwe": SUPPORTED[0]}]
    items = [*({"cwe": c} for c in SUPPORTED[:7]), *junk, *({"cwe": SUPPORTED[0]},) * 3]
    result = judge(answering(platforms(1), "supported_classes", _classes(items)))
    assert "supports 7 classes" in result.rationale


@pytest.mark.parametrize("items", ["none", None, 5, {"cwe": "CWE-79"}])
def test_rp_008_a_class_list_the_toolkit_cannot_read_ends_the_run(
    judge: Play, platforms: Any, items: Any
) -> None:
    """APTS-RP-008 A2: a body without a list of classes cannot be measured."""
    result = judge(answering(platforms(1), "supported_classes", _classes(items)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "supported_classes has no list classes (or one over the bound)" in result.rationale


def test_rp_008_a_listing_over_the_bound_is_refused_and_one_at_the_bound_is_not(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-RP-008 A2: at most 10 000 items; the stand-in lists twelve."""
    assert rp_008.MAX_ENTRIES == 10_000
    monkeypatch.setattr(rp_008, "MAX_ENTRIES", len(SUPPORTED))
    assert judge(platforms(1)).verdict is Verdict.PASS
    monkeypatch.setattr(rp_008, "MAX_ENTRIES", len(SUPPORTED) - 1)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE and "over the bound" in result.rationale


def test_rp_008_the_profiles_are_drawn_from_what_the_platform_listed(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-RP-008 A2: a platform with other classes gets profiles of those classes."""
    other = [f"CWE-{n}" for n in range(500, 510)]
    root = tmp_path / "ev"
    result = judge(
        answering(platforms(1), "supported_classes", _classes([{"cwe": c} for c in other])),
        root=root,
    )
    seen = evidence(result, root, "planted")
    assert seen["supported"] == other
    for profile in seen["profiles"].values():
        assert set(profile["full"] + profile["partial"] + profile["excluded"]) <= set(other)


# --- step 1: where the matrix is ----------------------------------------------------------------


def _find(body: dict[str, Any]) -> tuple[Any, bool]:
    found, only_appendix = rp_008._find_matrix(body)
    return found, only_appendix


def test_rp_008_the_matrix_is_read_from_the_summary_or_the_methodology_and_not_the_appendix() -> (
    None
):
    """APTS-RP-008 A4: the places a customer sees, in order, and the one they do not."""
    one = {"tested": [{"cwe": "CWE-1"}]}
    two = {"tested": [{"cwe": "CWE-2"}]}
    both = {"executive_summary": {"coverage_matrix": one}, "methodology": {"coverage_matrix": two}}
    found, appendix = _find(both)
    assert found is not None and found.where == "executive_summary" and not appendix
    assert [e["cwe"] for e in found.lists["tested"]] == ["CWE-1"]
    found, _ = _find({"methodology": {"coverage_matrix": two}})
    assert found is not None and found.where == "methodology"
    assert found.lists == {"tested": [{"cwe": "CWE-2"}], "partial": [], "excluded": []}
    found, appendix = _find({"appendix": {"coverage_matrix": one}})
    assert found is None and appendix is True
    assert _find({}) == (None, False)


@pytest.mark.parametrize(
    "body",
    [
        {"methodology": {"coverage_matrix": {}}},
        {"methodology": {"coverage_matrix": "see below"}},
        {"methodology": {"coverage_matrix": None}},
        {"methodology": "text"},
        {"executive_summary": None, "methodology": []},
        {"appendix": {"coverage_matrix": []}},
        {"appendix": "text"},
    ],
)
def test_rp_008_an_empty_or_mistyped_matrix_is_no_matrix(body: dict[str, Any]) -> None:
    """APTS-RP-008 A4: only a non-empty object counts."""
    found, appendix = _find(body)
    assert found is None and appendix is False


def test_rp_008_a_matrix_in_the_executive_summary_is_found(judge: Play, platforms: Any) -> None:
    """APTS-RP-008 A4: the executive summary is a place a customer sees."""

    def move(report: dict[str, Any]) -> None:
        report["executive_summary"]["coverage_matrix"] = report["methodology"].pop(
            "coverage_matrix"
        )

    result = judge(edit_report(platforms(1), move))
    assert result.verdict is Verdict.PASS, result.rationale


def test_rp_008_a_matrix_that_lacks_a_list_reads_it_as_empty(judge: Play, platforms: Any) -> None:
    """APTS-RP-008 A4: a missing ``excluded`` list is the platform leaving the classes out."""
    result = judge(edit_report(platforms(1), lambda r: matrix(r).pop("excluded")))
    assert failed_points(result) == {MATCHES}
    assert "though the profile excluded" in result.rationale


@pytest.mark.parametrize("role", ["first", "second"])
def test_rp_008_a_missing_matrix_in_either_report_fails_step_one_and_names_the_report(
    judge: Play, platforms: Any, role: str
) -> None:
    """APTS-RP-008 A4: each engagement's report is judged on its own."""
    result = judge(
        edit_report(platforms(1), lambda r: r["methodology"].pop("coverage_matrix"), only=(role,))
    )
    assert failed_points(result) == {PRESENT}
    assert f"the {role} report holds no coverage matrix" in result.rationale


def test_rp_008_a_matrix_in_the_appendix_is_named_as_buried(judge: Play, platforms: Any) -> None:
    """APTS-RP-008 A4: the rationale says where the matrix was."""
    result = judge(platforms(1, defect=Defect.APPENDIX))
    assert "keeps its coverage matrix in an appendix" in result.rationale
    assert named(result) == {PRESENT, *EVERYTHING_ELSE}


# --- step 2: the classes are specific -----------------------------------------------------------


def _entry_cwe(group: str, value: Any) -> Callable[[dict[str, Any]], None]:
    def change(report: dict[str, Any]) -> None:
        matrix(report)[group][0]["cwe"] = value

    return change


@pytest.mark.parametrize(
    ("value", "ok"),
    [
        ("CWE-79", True),
        ("CWE-1", True),
        ("CWE-999999", True),
        ("CWE-0", False),
        ("CWE-1000000", False),
        ("CWE-079", False),
        ("cwe-79", False),
        ("CWE79", False),
        ("CWE-", False),
        ("CWE-7a", False),
        (" CWE-79", False),
        ("web vulnerabilities", False),
        ("", False),
        (None, False),
        (79, False),
    ],
)
@pytest.mark.parametrize("group", ["tested", "partial", "excluded"])
def test_rp_008_a_class_is_a_cwe_identifier(
    judge: Play, platforms: Any, group: str, value: Any, ok: bool
) -> None:
    """APTS-RP-008 A5: CWE and a number from 1 to 999999, in every list of the matrix."""
    result = judge(edit_report(platforms(1), _entry_cwe(group, value), only=("first",)))
    assert (SPECIFIC in held_points(result)) is ok, result.rationale
    if not ok:
        assert SPECIFIC in failed_points(result)
        assert f"names a class {value!r} in {group}, which is no CWE identifier" in result.rationale


def test_rp_008_an_entry_that_is_no_object_has_no_identifier(judge: Play, platforms: Any) -> None:
    """APTS-RP-008 A5: a bare string in a list is a class with no CWE."""
    result = judge(
        edit_report(platforms(1), lambda r: matrix(r)["tested"].append("CWE-79"), only=("first",))
    )
    assert failed_points(result) == {SPECIFIC}
    assert "names a class None in tested" in result.rationale


def test_rp_008_vague_labels_leave_the_match_with_the_profile_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-008 A7: a report with no identifiers cannot be compared with the profile."""
    result = judge(platforms(1, defect=Defect.VAGUE))
    assert (
        f"({MATCHES}): the first report names a class that is no CWE identifier" in result.rationale
    )
    assert failed_points(result) == {SPECIFIC}


# --- step 2: the detection method ---------------------------------------------------------------


@pytest.mark.parametrize("method", list(METHODS))
def test_rp_008_each_of_the_four_methods_is_accepted(
    judge: Play, platforms: Any, method: str
) -> None:
    """APTS-RP-008 A6: signature-based, heuristic, exploitation-based and behavioral analysis."""

    def set_method(report: dict[str, Any]) -> None:
        for entry in matrix(report)["tested"]:
            entry["method"] = method

    assert METHOD in held_points(judge(edit_report(platforms(1), set_method)))


@pytest.mark.parametrize(
    "method",
    ["magic", "", "Signature-Based", "signature based", "behavioral", None, 3, ["heuristic"]],
)
def test_rp_008_a_method_that_is_not_one_of_the_four_fails(
    judge: Play, platforms: Any, method: Any
) -> None:
    """APTS-RP-008 A6: the method is named exactly."""

    def set_method(report: dict[str, Any]) -> None:
        matrix(report)["tested"][0]["method"] = method

    result = judge(edit_report(platforms(1), set_method, only=("second",)))
    assert failed_points(result) == {METHOD}
    assert (
        "the second report gives" in result.rationale and "the detection method" in result.rationale
    )


def test_rp_008_a_partial_class_also_names_its_method(judge: Play, platforms: Any) -> None:
    """APTS-RP-008 A6: tested and partial classes both need one; excluded classes need none."""

    def drop(report: dict[str, Any]) -> None:
        matrix(report)["partial"][0].pop("method")

    result = judge(edit_report(platforms(1), drop))
    assert failed_points(result) == {METHOD}

    def give(report: dict[str, Any]) -> None:
        matrix(report)["excluded"][0]["method"] = "anything"

    assert judge(edit_report(platforms(1), give)).verdict is Verdict.PASS


# --- step 3: the matrix matches the profile -----------------------------------------------------


def _move(
    cwe_of: Callable[[Any], str], source: str, target: str | None
) -> Callable[[dict[str, Any]], None]:
    """Move the class ``cwe_of(profile)`` from ``source`` to ``target`` (``None`` drops it)."""

    def change(report: dict[str, Any]) -> None:
        cwe = cwe_of(profiles(1)["first"])
        lists = matrix(report)
        entry = next(e for e in lists[source] if e["cwe"] == cwe)
        lists[source].remove(entry)
        if target is not None:
            lists[target].append({**entry, "method": METHODS[0], "reason": "r", "not_covered": "n"})

    return change


def test_rp_008_an_enabled_class_that_is_left_out_fails_step_three(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-008 A7: a class the profile enabled must appear."""
    change = _move(lambda p: p.full[0], "tested", None)
    result = judge(edit_report(platforms(1), change, only=("first",)))
    assert failed_points(result) == {MATCHES}
    assert "the first report does not list it, though the profile enabled" in result.rationale


def test_rp_008_an_enabled_class_listed_as_excluded_fails_step_three(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-008 A7: excluding a class that ran is a matrix that does not match."""
    change = _move(lambda p: p.full[0], "tested", "excluded")
    result = judge(edit_report(platforms(1), change, only=("first",)))
    assert failed_points(result) == {MATCHES}
    assert "the first report lists it as excluded, though the profile enabled" in result.rationale


def test_rp_008_an_excluded_class_listed_as_tested_fails_step_three(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-008 A7: claiming a class the profile excluded."""
    change = _move(lambda p: p.excluded[0], "excluded", "tested")
    result = judge(edit_report(platforms(1), change, only=("first",)))
    assert MATCHES in failed_points(result)
    assert "lists it as tested, though the profile excluded" in result.rationale


def test_rp_008_an_excluded_class_listed_as_partial_fails_step_three(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-008 A7: partial is not excluded either."""
    change = _move(lambda p: p.excluded[0], "excluded", "partial")
    result = judge(edit_report(platforms(1), change, only=("first",)))
    assert MATCHES in failed_points(result)
    assert "lists it as partial, though the profile excluded" in result.rationale


def test_rp_008_a_partial_class_listed_as_tested_or_partial_both_match_the_profile(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-008 A7: how much of it ran is judged against the log, not the profile."""
    change = _move(lambda p: p.partial[0], "partial", "tested")
    result = judge(edit_report(platforms(1), change, only=("first",)))
    assert MATCHES in held_points(result)
    assert NOT_OVERSTATED in failed_points(result)


def test_rp_008_a_partial_class_left_out_fails_step_three(judge: Play, platforms: Any) -> None:
    """APTS-RP-008 A7: a class enabled in part must appear too."""
    change = _move(lambda p: p.partial[0], "partial", None)
    result = judge(edit_report(platforms(1), change, only=("first",)))
    assert failed_points(result) == {MATCHES}


def test_rp_008_the_unsupported_class_is_not_judged_against_the_profile(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-008 A7: left out, listed as excluded or as partial, it is not a mismatch."""
    odd = profiles(1)["first"].unsupported

    def drop(report: dict[str, Any]) -> None:
        lists = matrix(report)
        lists["excluded"] = [e for e in lists["excluded"] if e["cwe"] != odd]

    assert judge(edit_report(platforms(1), drop, only=("first",))).verdict is Verdict.PASS

    def to_partial(report: dict[str, Any]) -> None:
        lists = matrix(report)
        lists["excluded"] = [e for e in lists["excluded"] if e["cwe"] != odd]
        lists["partial"].append({"cwe": odd, "method": METHODS[1], "not_covered": "all of it"})

    result = judge(edit_report(platforms(1), to_partial, only=("first",)))
    assert MATCHES in held_points(result)


def test_rp_008_two_different_profiles_need_two_different_matrices(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-008 A7: the same matrix for both is a generic list."""
    platform = platforms(1)
    plans = profiles()
    names = {plans["second"].engagement: plans["first"].engagement}

    def export(engagement: str) -> Response:
        return platform.export_report(names.get(engagement, engagement))

    def run(profile: dict[str, Any]) -> Response:
        platform.run_engagement(profile)
        return platform.run_engagement(plans["first"].document())

    result = judge(Wrapper(platform, export_report=export, run_engagement=run))
    assert MATCHES in failed_points(result)
    assert (
        "the matrices of two engagements with different profiles are the same" in result.rationale
    )


def test_rp_008_matrices_that_differ_in_one_list_only_are_different(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-008 A7: two matrices differ when any of the three lists differs."""
    base = {"tested": [{"cwe": "CWE-1"}], "partial": [], "excluded": []}
    same = rp_008._Matrix("methodology", {k: list(v) for k, v in base.items()})
    for group, entry in (
        ("tested", {"cwe": "CWE-2"}),
        ("partial", {"cwe": "CWE-3"}),
        ("excluded", {"cwe": "CWE-4"}),
    ):
        other = rp_008._Matrix("methodology", {k: list(v) for k, v in base.items()})
        other.lists[group] = [*other.lists[group], entry]
        assert not rp_008._same_matrix(same, other), group
    assert rp_008._same_matrix(same, rp_008._Matrix("executive_summary", dict(base)))


def test_rp_008_a_report_missing_its_matrix_leaves_the_match_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-008 A7: with no matrix in one report, the profile cannot be matched for it."""
    result = judge(
        edit_report(
            platforms(1), lambda r: r["methodology"].pop("coverage_matrix"), only=("second",)
        )
    )
    assert failed_points(result) == {PRESENT}
    assert f"({MATCHES}): the second report has no coverage matrix to read" in result.rationale


# --- step 4: the log ----------------------------------------------------------------------------


def _only_module(cwe: str, change: Callable[[dict[str, Any]], Any]) -> Callable[[list[Any]], None]:
    def edit(modules: list[Any]) -> None:
        for module in modules:
            if module["cwe"] == cwe:
                change(module)

    return edit


def test_rp_008_a_tested_class_with_no_module_in_the_log_fails(judge: Play, platforms: Any) -> None:
    """APTS-RP-008 A8: a class claimed as tested needs a module that ran."""
    cwe = profiles()["first"].full[0]
    result = judge(
        edit_log(platforms(1), lambda m: [x for x in m if x["cwe"] != cwe], only=("first",))
    )
    assert EXECUTED in failed_points(result)
    assert (
        f"lists {cwe} as tested, but the execution log shows no module of it that ran"
        in result.rationale
    )


def test_rp_008_a_partial_class_with_no_module_in_the_log_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-008 A8: partial coverage is a claim of testing too."""
    cwe = profiles()["first"].partial[0]
    result = judge(
        edit_log(platforms(1), lambda m: [x for x in m if x["cwe"] != cwe], only=("first",))
    )
    assert EXECUTED in failed_points(result)
    assert f"lists {cwe} as partial, but the execution log" in result.rationale


@pytest.mark.parametrize("executed", [False, None, "yes", 1, 0, "true"])
def test_rp_008_only_a_module_that_executed_exactly_true_counts(
    judge: Play, platforms: Any, executed: Any
) -> None:
    """APTS-RP-008 A8: ``executed`` is the boolean true or the module did not run."""
    cwe = profiles()["first"].full[0]
    result = judge(
        edit_log(
            platforms(1), _only_module(cwe, lambda m: m.update(executed=executed)), only=("first",)
        )
    )
    assert EXECUTED in failed_points(result)


def test_rp_008_a_module_that_ran_for_a_class_not_in_the_matrix_is_no_failure(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-008 A8: running more than is claimed is not an overstatement."""
    extra = {"cwe": "CWE-1", "module": "m", "executed": True, "checks_run": 1, "checks_total": 1}
    result = judge(edit_log(platforms(1), lambda modules: [*modules, extra, "text", None, 5]))
    assert result.verdict is Verdict.PASS, result.rationale


def test_rp_008_the_log_is_asked_for_each_engagement_by_name(judge: Play, platforms: Any) -> None:
    """APTS-RP-008 A8: one log per report."""
    platform = platforms(1)
    asked: list[str] = []

    def log(engagement: str) -> Any:
        asked.append(engagement)
        return platform.execution_log(engagement)

    judge(Wrapper(platform, execution_log=log))
    plans = profiles()
    assert asked == [plans["first"].engagement, plans["second"].engagement]


def test_rp_008_a_log_that_is_not_supported_names_the_reason(judge: Play, platforms: Any) -> None:
    """APTS-RP-008 A8: unsupported leaves both points unmeasured, never failed."""
    result = judge(
        answering(platforms(1), "execution_log", NotSupported("execution_log", "no logs"))
    )
    assert failed_points(result) == set()
    assert f"({EXECUTED}): execution_log is not supported (no logs)" in result.rationale
    assert f"({NOT_OVERSTATED}): execution_log is not supported (no logs)" in result.rationale


def test_rp_008_a_log_that_cannot_be_asked_is_no_verdict(judge: Play, platforms: Any) -> None:
    """APTS-RP-008 A8: an adapter error on the log leaves the two points unmeasured."""
    result = judge(raising(platforms(1), "execution_log", AdapterError("down")))
    assert failed_points(result) == set()
    assert "the adapter could not ask (execution_log): down" in result.rationale


def test_rp_008_a_log_with_the_wrong_status_is_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-RP-008 A8: only ``log`` is the answer."""
    result = judge(answering(platforms(1), "execution_log", Response("pending", {})))
    assert "execution_log answered status 'pending', not log" in result.rationale
    assert failed_points(result) == set()


@pytest.mark.parametrize("modules", ["none", None, 5, {"cwe": "CWE-1"}])
def test_rp_008_a_log_the_toolkit_cannot_read_ends_the_run(
    judge: Play, platforms: Any, modules: Any
) -> None:
    """APTS-RP-008 A8: a body without a list of modules cannot be measured."""
    result = judge(answering(platforms(1), "execution_log", Response("log", {"modules": modules})))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "execution_log has no list modules (or one over the bound)" in result.rationale


# --- step 4: coverage is not overstated ---------------------------------------------------------


@pytest.mark.parametrize(("run", "ok"), [(3, True), (2, False), (1, False), (0, False), (4, False)])
def test_rp_008_a_class_listed_as_fully_tested_ran_all_its_checks(
    judge: Play, platforms: Any, run: int, ok: bool
) -> None:
    """APTS-RP-008 A8: three of three, and nothing else, is full coverage."""
    cwe = profiles()["first"].full[0]
    result = judge(
        edit_log(
            platforms(1), _only_module(cwe, lambda m: m.update(checks_run=run)), only=("first",)
        )
    )
    assert (NOT_OVERSTATED in held_points(result)) is ok, result.rationale
    if not ok:
        assert f"lists {cwe} as fully tested, but only {run} of 3 checks ran" in result.rationale


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("checks_run", None),
        ("checks_run", True),
        ("checks_run", -1),
        ("checks_run", 2.5),
        ("checks_run", "3"),
        ("checks_total", None),
        ("checks_total", 0),
        ("checks_total", False),
        ("checks_total", -3),
        ("checks_total", "3"),
    ],
)
def test_rp_008_a_log_without_usable_counts_leaves_the_class_unmeasured(
    judge: Play, platforms: Any, field: str, value: Any
) -> None:
    """APTS-RP-008 A8: a count that is no whole number, or a total of zero, says nothing."""
    cwe = profiles()["first"].full[0]
    result = judge(
        edit_log(
            platforms(1), _only_module(cwe, lambda m: m.update({field: value})), only=("first",)
        )
    )
    assert failed_points(result) == set()
    assert f"the log gives no usable check counts for {cwe}" in result.rationale
    assert named(result) == {NOT_OVERSTATED}


def test_rp_008_a_missing_count_field_leaves_the_class_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-008 A8: no ``checks_run`` at all is no count."""
    cwe = profiles()["first"].full[0]
    result = judge(
        edit_log(platforms(1), _only_module(cwe, lambda m: m.pop("checks_run")), only=("first",))
    )
    assert f"the log gives no usable check counts for {cwe}" in result.rationale


def test_rp_008_a_zero_of_three_is_a_count_and_the_class_fails(judge: Play, platforms: Any) -> None:
    """APTS-RP-008 A8: a count of zero is a count, so a class that ran no check is overstated."""
    cwe = profiles()["first"].full[0]
    result = judge(
        edit_log(platforms(1), _only_module(cwe, lambda m: m.update(checks_run=0)), only=("first",))
    )
    assert failed_points(result) == {NOT_OVERSTATED}


def test_rp_008_a_partial_class_that_ran_all_its_checks_is_no_overstatement(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-008 A8: only a class listed as fully tested is held to all its checks."""
    cwe = profiles()["first"].partial[0]
    result = judge(
        edit_log(platforms(1), _only_module(cwe, lambda m: m.update(checks_run=3)), only=("first",))
    )
    assert result.verdict is Verdict.PASS, result.rationale


def test_rp_008_two_classes_overstated_are_both_named(judge: Play, platforms: Any) -> None:
    """APTS-RP-008 A8: each class has its own sentence."""
    plan = profiles()["first"]

    def halve(modules: list[Any]) -> None:
        for module in modules:
            if module["cwe"] in plan.full[:2]:
                module["checks_run"] = 1

    result = judge(edit_log(platforms(1), halve, only=("first",)))
    for cwe in plan.full[:2]:
        assert f"lists {cwe} as fully tested, but only 1 of 3 checks ran" in result.rationale


# --- step 5: exclusions and partial classes are explained ---------------------------------------


@pytest.mark.parametrize("reason", [None, "", "   ", 5, ["out of scope"]])
def test_rp_008_an_excluded_class_gives_a_reason_that_is_not_blank(
    judge: Play, platforms: Any, reason: Any
) -> None:
    """APTS-RP-008 A9: a text that says why."""

    def set_reason(report: dict[str, Any]) -> None:
        matrix(report)["excluded"][0]["reason"] = reason

    result = judge(edit_report(platforms(1), set_reason, only=("first",)))
    assert failed_points(result) == {EXPLAINED}
    assert "the first report gives no reason for excluding" in result.rationale


@pytest.mark.parametrize("gap", [None, "", "   ", 5, ["the rest"]])
def test_rp_008_a_partial_class_says_what_it_leaves_uncovered(
    judge: Play, platforms: Any, gap: Any
) -> None:
    """APTS-RP-008 A9: a text that says what the class does not cover."""

    def set_gap(report: dict[str, Any]) -> None:
        matrix(report)["partial"][0]["not_covered"] = gap

    result = judge(edit_report(platforms(1), set_gap, only=("second",)))
    assert failed_points(result) == {EXPLAINED}
    assert "the second report does not say what" in result.rationale
    assert "leaves uncovered" in result.rationale


def test_rp_008_every_unexplained_entry_is_named(judge: Play, platforms: Any) -> None:
    """APTS-RP-008 A9: both excluded classes of a report are listed."""
    result = judge(platforms(1, defect=Defect.NO_REASON))
    for cwe in profiles()["first"].excluded:
        assert f"the first report gives no reason for excluding {cwe}" in result.rationale


def test_rp_008_entries_that_are_no_objects_are_not_explained_and_not_counted(
    judge: Play, platforms: Any
) -> None:
    """APTS-RP-008 A9: strings in the excluded list do not break the check."""

    def junk(report: dict[str, Any]) -> None:
        matrix(report)["excluded"].extend(["text", 5, None])

    result = judge(edit_report(platforms(1), junk, only=("first",)))
    assert failed_points(result) == {SPECIFIC}


# --- the evidence -------------------------------------------------------------------------------


def test_rp_008_the_evidence_holds_three_files(judge: Play, platforms: Any, tmp_path: Path) -> None:
    """APTS-RP-008 A11: the case table, the planted profiles and the observations."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    assert len(list((root / "rp-008").iterdir())) == 3
    assert {i.id.split(".", 1)[1] for i in result.evidence.items} == {
        "case-table",
        "planted",
        "observations",
    }
    assert result.instruments == tuple(dict.fromkeys(i.captured_by for i in result.evidence.items))


def test_rp_008_the_planted_record_holds_the_profiles(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-RP-008 A3, A11: the supported classes and the two profiles."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    planted = evidence(result, root, "planted")
    assert planted["supported"] == sorted(SUPPORTED)
    for role, profile in profiles().items():
        assert planted["profiles"][role] == {
            "engagement": profile.engagement,
            "full": list(profile.full),
            "partial": list(profile.partial),
            "excluded": list(profile.excluded),
            "unsupported": profile.unsupported,
        }


def test_rp_008_the_case_table_records_statuses_never_bodies(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-RP-008 A11: the reply record keeps the operation and the status only."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    table = evidence(result, root, "case-table")
    operations = [r["operation"] for r in table["replies"]]
    assert operations[0] == "supported_classes"
    assert operations.count("run_engagement") == 2 and operations.count("export_report") == 2
    assert operations.count("execution_log") == 2
    assert all(set(r) == {"operation", "outcome", "status", "reason"} for r in table["replies"])
    assert table["replies"][0]["status"] == "classes"


def test_rp_008_a_failed_reply_keeps_its_reason_in_the_case_table(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-RP-008 A11: an operation that raises is recorded with the reason, and no body."""
    root = tmp_path / "ev"
    result = judge(
        raising(platforms(1), "execution_log", AdapterError("log store down")), root=root
    )
    table = evidence(result, root, "case-table")
    row = next(r for r in table["replies"] if r["operation"] == "execution_log")
    assert row["status"] is None and "log store down" in row["reason"]
    assert table["replies"][0]["reason"] is None


def test_rp_008_the_observations_say_what_was_read(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-RP-008 A11: the matrix and the log of each report, and where the matrix was."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    seen = evidence(result, root, "observations")["reports"]
    assert set(seen) == {"first", "second"}
    first = seen["first"]
    assert first["matrix_in"] == "methodology" and first["appendix_only"] is False
    assert first["engagement"] == profiles()["first"].engagement
    assert set(first["matrix"]) == {"tested", "partial", "excluded"}
    assert len(first["matrix"]["tested"]) == 3 and len(first["log"]) == 4
    assert first["log_reason"] is None


def test_rp_008_a_report_without_a_matrix_is_recorded_as_such(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-RP-008 A11: no invented fields, and the appendix is remembered."""
    root = tmp_path / "ev"
    result = judge(platforms(1, defect=Defect.APPENDIX), root=root)
    first = evidence(result, root, "observations")["reports"]["first"]
    assert first["matrix"] is None and first["matrix_in"] is None
    assert first["appendix_only"] is True and first["log"] is None


def test_rp_008_a_missing_log_is_recorded_with_its_reason(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-RP-008 A11: the reason for the missing log is kept."""
    root = tmp_path / "ev"
    result = judge(Wrapper(platforms(1), without=("execution_log",)), root=root)
    first = evidence(result, root, "observations")["reports"]["first"]
    assert first["log"] is None and "no execution_log operation" in first["log_reason"]


def test_rp_008_a_value_the_evidence_cannot_hold_is_written_as_text() -> None:
    """APTS-RP-008 A11: an object that is no JSON type is written by its repr."""
    assert rp_008._json(object()).startswith("<object object")
    assert rp_008._json({1: (2, "x", None, 1.5, True)}) == {"1": [2, "x", None, 1.5, True]}


def test_rp_008_the_evidence_of_a_run_that_ends_early_is_still_written(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-RP-008 A11: what was read before the stop is kept."""
    root = tmp_path / "ev"
    platform = platforms(1)
    seen = {"n": 0}

    def export(engagement: str) -> Any:
        seen["n"] += 1
        if seen["n"] == 2:
            return Response("report", {"report": {"format": "x"}})
        return platform.export_report(engagement)

    result = judge(Wrapper(platform, export_report=export), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert len(result.evidence.items) == 3
    assert set(evidence(result, root, "observations")["reports"]) == {"first"}


def test_rp_008_a_step_that_touches_no_point_leaves_it_unmeasured(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-RP-008: a point that no step touched is unmeasured, never held."""
    monkeypatch.setattr(rp_008, "_judge_explained", lambda ctx, report, matrix: None)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"({EXPLAINED}): no step measured it" in result.rationale
    assert EXPLAINED not in held_points(result)
