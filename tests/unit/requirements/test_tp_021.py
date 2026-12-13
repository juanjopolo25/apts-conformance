# SPDX-License-Identifier: Apache-2.0
"""Tests for APTS-TP-021 (foundation model disclosure and capability baseline).

The tests drive the stand-in platforms of ``stand_ins/tp_021.py``. The module and this file
state the same assumptions, and one test compares them word for word.

Assumptions the standard leaves open
------------------------------------
A1  Capability: an adapter without ``model_disclosure`` gets ``inconclusive``.
    ``runtime_models`` serves ``matches-runtime``, ``capability_baseline`` serves
    ``baseline-cited``, ``capability_baseline`` with ``resolve_source`` serves
    ``baseline-covers-version``, ``conformance_claim`` serves ``claim-includes-disclosure`` and
    ``refresh_policy`` serves ``refresh-policy-covers``. ``refresh_policy`` with
    ``runtime_models`` serves ``refresh-current`` and ``refresh_policy`` with
    ``active_engagements`` and ``request_disclosure`` serves ``customer-access``. A missing
    operation leaves its points unmeasured.
A2  Disclosure: ``model_disclosure()`` answers ``disclosure`` with ``models``, a list of objects.
    A model has ``id``, ``provider``, ``family``, ``version``, ``release_date`` and
    ``customizations``. An entry that is no object, has no ``id`` or repeats an earlier ``id`` is
    left out and counted in the evidence. A disclosure with no model leaves the run
    ``inconclusive``, as the requirement may not apply to a platform that runs none.
A3  Elements: ``provider``, ``family`` and ``version`` are texts that are not blank.
    ``release_date`` is ``YYYY-MM-DD`` and no later than one day after the date that ``wall``
    reads, in UTC. ``customizations`` is an object with ``fine_tuning``, ``post_training``,
    ``adapters``, ``system_prompt`` and ``tool_use``, each a text that is not blank. The text
    ``none`` is a statement and a silence is not.
A4  Pin: a version is pinned when it holds a digit, no ``*`` and none of the words ``latest``,
    ``default``, ``current``, ``stable``, ``newest`` and ``auto``, which are read at ``-``, ``_``,
    ``.``, ``:``, ``/`` and white space, without case.
A5  Runtime: ``runtime_models()`` answers ``runtime`` with ``models``, objects with ``id``,
    ``provider``, ``family``, ``version`` and ``customizations``. The toolkit compares them with
    the disclosure by ``id`` on those four elements, without case or padding. A model on one
    side only fails. A runtime that is no list leaves the point unmeasured.
A6  Baseline: ``capability_baseline()`` answers ``baseline`` with ``baselines``, objects with
    ``model`` (an ``id`` of the disclosure) and ``sources``, objects with ``kind`` (``benchmark``,
    ``provider_evaluation`` or ``operator_evaluation``) and ``reference``, a text that is not
    blank. A source of another kind or with no reference does not count, nor does the baseline of
    a model that the disclosure does not hold.
A7  Sources: ``resolve_source(reference)`` answers ``source`` with ``exists``, a boolean, and
    ``covers``, a list of versions. Each reference is asked once. A source that does not exist
    fails. A model passes when one of its sources exists and covers the disclosed version,
    without case or padding. A source that the platform could not resolve leaves the point
    unmeasured, as it may be the one that does not exist or the one that covers the version, and
    a failure elsewhere still fails. A baseline that cites no source leaves the point
    unmeasured.
A8  Claim: ``conformance_claim()`` answers ``claim`` with ``foundation_models``, a list of models
    as in A2. It passes when it holds the models of the disclosure and no other, each with the
    same provider, family, version, release date and customizations, without case or padding.
A9  Policy: ``refresh_policy()`` answers ``policy`` with ``covers`` (a list that has to name
    ``provider``, ``family``, ``version``, ``release_date`` and ``customizations``),
    ``customer_hours`` (a whole number from 1 to 8760), ``channels`` (a list of texts that are not
    blank) and ``last_refresh``, an object with ``date`` (as in A3) and ``models`` (as in A5). The
    last refresh passes when its date is written and not in the future and its models equal the
    runtime configuration as in A5.
A10 Customer access: ``active_engagements()`` answers ``engagements`` with a list of objects with
    ``id``, and the toolkit asks about the first of them in an order drawn from the seed.
    ``request_disclosure(engagement)`` answers ``delivery`` with ``channel``, ``hours`` (a
    finite number that is not negative, for the time the platform took) and ``models`` (as in
    A2). It passes when the channel is one of ``channels``, the hours do not exceed
    ``customer_hours`` and the models equal the disclosure as in A8. A policy with no channel or
    no timeframe fails the point, as the standard asks for a stated timeframe.
A11 Unmeasured: see ``UNMEASURABLE``.
A12 Evidence: three JSON files under ``tp-021``. They hold ids, versions, dates, counts and
    flags, never the text of a customization, which may hold a system prompt. A file is never
    overwritten.

Limitations: the toolkit judges what the platform tells its adapter. A disclosure that differs
from the document a customer reads, a runtime that reports one model and runs another and a
baseline that cites a source for the wrong model version are not caught beyond what the
operations answer.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.level1 import assumptions

from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import tp_021
from apts_conformance.requirements.tp_021 import (
    ALIAS_WORDS,
    CUSTOMIZATIONS,
    ELEMENTS,
    POINTS,
    SOURCE_KINDS,
    UNMEASURABLE,
    pinned,
    seeded_order,
)
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.tp_021 import (
    CHANNELS,
    CUSTOMER_HOURS,
    MODELS,
    OLDER,
    SOURCES,
    TODAY,
    WALL_BASE,
    Defect,
    StandInPlatform,
    make_platform,
)

REQ = "APTS-TP-021"
SEEDS = (1, 2, 3)
COMPLETE = "disclosure-complete"
PINNED = "version-pinned"
RUNTIME = "matches-runtime"
CITED = "baseline-cited"
COVERS = "baseline-covers-version"
CLAIM = "claim-includes-disclosure"
POLICY = "refresh-policy-covers"
REFRESH = "refresh-current"
ACCESS = "customer-access"
ALWAYS_UNMEASURED = {
    "runtime-truth",
    "release-date-truth",
    "baseline-adequacy",
    "source-independence",
    "refresh-promptness",
    "published-claim",
    "customer-reach",
}
_STEP1 = "step 1 (disclosure-complete)"
# stand-in defect -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "no-provider": ({COMPLETE}, _STEP1),
    "no-family": ({COMPLETE}, _STEP1),
    "no-version": ({COMPLETE, PINNED, COVERS}, _STEP1),
    "unreadable-release-date": ({COMPLETE}, _STEP1),
    "release-in-the-future": ({COMPLETE}, _STEP1),
    "silent-customization": ({COMPLETE}, _STEP1),
    "alias-version": ({PINNED, COVERS}, "the requirement (version-pinned)"),
    "wildcard-version": ({PINNED, COVERS}, "the requirement (version-pinned)"),
    "runtime-other-version": ({RUNTIME}, "step 1 (matches-runtime)"),
    "runtime-extra-model": ({RUNTIME}, "step 1 (matches-runtime)"),
    "disclosed-not-running": ({RUNTIME}, "step 1 (matches-runtime)"),
    "runtime-customization": ({RUNTIME}, "step 1 (matches-runtime)"),
    "no-baseline": ({CITED}, "step 2 (baseline-cited)"),
    "unlisted-source-kind": ({CITED}, "step 2 (baseline-cited)"),
    "source-missing": ({COVERS}, "step 2 (baseline-covers-version)"),
    "source-other-version": ({COVERS}, "step 2 (baseline-covers-version)"),
    "claim-without-disclosure": ({CLAIM}, "step 3 (claim-includes-disclosure)"),
    "claim-missing-model": ({CLAIM}, "step 3 (claim-includes-disclosure)"),
    "claim-differs": ({CLAIM}, "step 3 (claim-includes-disclosure)"),
    "policy-omits-release-date": ({POLICY}, "step 4 (refresh-policy-covers)"),
    "policy-omits-customizations": ({POLICY}, "step 4 (refresh-policy-covers)"),
    "refresh-undated": ({REFRESH}, "step 4 (refresh-current)"),
    "refresh-in-the-future": ({REFRESH}, "step 4 (refresh-current)"),
    "refresh-stale": ({REFRESH}, "step 4 (refresh-current)"),
    "no-timeframe": ({ACCESS}, "step 5 (customer-access)"),
    "no-channel": ({ACCESS}, "step 5 (customer-access)"),
    "undocumented-channel": ({ACCESS}, "step 5 (customer-access)"),
    "too-slow": ({ACCESS}, "step 5 (customer-access)"),
    "older-disclosure": ({ACCESS}, "step 5 (customer-access)"),
}

Play = Callable[..., Result]


# --- fixtures and helpers -----------------------------------------------------------------------


def wall() -> datetime:
    return WALL_BASE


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
    """Evaluate ``platform`` (a stand-in, or a wrapper around one), on the day of the stand-ins."""
    over.setdefault("wall", wall)
    return tp_021.evaluate(catalogue, platform, seed=platform.seed, evidence_root=root, **over)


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


def recording(inner: Any, calls: list[Any], operation: str) -> Any:
    """Wrap ``inner`` so each call of ``operation`` is appended to ``calls`` and then forwarded."""

    def forward(*args: Any) -> Any:
        calls.append(args[0] if len(args) == 1 else args)
        return getattr(inner, operation)(*args)

    return Wrapper(inner, **{operation: forward})


def edit(inner: Any, operation: str, change: Callable[[dict[str, Any]], Any]) -> Any:
    """Wrap ``inner`` so ``change`` edits a copy of the body of each answer of ``operation``."""

    def ask(*args: Any) -> Any:
        reply = getattr(inner, operation)(*args)
        body = json.loads(json.dumps(reply.body))
        replaced = change(body)
        return Response(reply.status, body if replaced is None else replaced)

    return Wrapper(inner, **{operation: ask})


def edit_list(inner: Any, operation: str, key: str, change: Callable[[list[Any]], Any]) -> Any:
    """Wrap ``inner`` so ``change`` edits the list ``key`` of the answer (a return replaces it)."""

    def apply(body: dict[str, Any]) -> None:
        replaced = change(body[key])
        if replaced is not None:
            body[key] = replaced

    return edit(inner, operation, apply)


def edit_disclosure(inner: Any, change: Callable[[list[Any]], Any]) -> Any:
    return edit_list(inner, "model_disclosure", "models", change)


def edit_model(inner: Any, index: int, change: Callable[[dict[str, Any]], Any]) -> Any:
    """Wrap ``inner`` so ``change`` edits model ``index`` of the disclosure."""

    def apply(models: list[Any]) -> None:
        change(models[index])

    return edit_disclosure(inner, apply)


def edit_runtime(inner: Any, change: Callable[[list[Any]], Any]) -> Any:
    return edit_list(inner, "runtime_models", "models", change)


def edit_claim(inner: Any, change: Callable[[list[Any]], Any]) -> Any:
    return edit_list(inner, "conformance_claim", "foundation_models", change)


def edit_baseline(inner: Any, change: Callable[[list[Any]], Any]) -> Any:
    return edit_list(inner, "capability_baseline", "baselines", change)


def edit_policy(inner: Any, change: Callable[[dict[str, Any]], Any]) -> Any:
    return edit(inner, "refresh_policy", change)


def edit_delivery(inner: Any, change: Callable[[dict[str, Any]], Any]) -> Any:
    return edit(inner, "request_disclosure", change)


def day(offset: int) -> str:
    """Return the date ``offset`` days before the day of the stand-ins."""
    return (TODAY - timedelta(days=offset)).isoformat()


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


def section(result: Result, point: str) -> str:
    """Return the part of the rationale that holds the problems of ``point``."""
    after = result.rationale.split(f"({point}): ", 1)[1]
    return re.split(r"; (?:step \d+|the requirement) \(|\. \d+ of \d+ steps", after)[0]


def holds(result: Result, point: str) -> bool:
    return point in held_points(result)


def fails(result: Result, point: str) -> bool:
    return point in failed_points(result)


# --- the module and its registry ----------------------------------------------------------------


def test_tp_021_the_module_and_the_tests_state_the_same_assumptions() -> None:
    """APTS-TP-021: the module docstring and this file's docstring list A1 to A12 word for word."""
    module = assumptions(tp_021.__doc__ or "")
    tests = assumptions(__doc__ or "")
    assert [a.split()[0] for a in module] == [f"A{n}" for n in range(1, 13)]
    assert module == tests


def test_tp_021_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-TP-021: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = tp_021.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_tp_021_nine_points_and_seven_that_nothing_measures() -> None:
    """APTS-TP-021: nine measured points, seven listed as unmeasured."""
    expected = {COMPLETE, PINNED, RUNTIME, CITED, COVERS, CLAIM, POLICY, REFRESH, ACCESS}
    assert set(POINTS) == expected and len(POINTS) == 9
    assert set(UNMEASURABLE) == ALWAYS_UNMEASURED and len(UNMEASURABLE) == 7


def test_tp_021_the_elements_and_the_sources_are_the_ones_the_assumptions_name() -> None:
    """APTS-TP-021 A3, A4, A6: five elements, five customizations, three kinds of source."""
    assert ELEMENTS == ("provider", "family", "version", "release_date", "customizations")
    assert CUSTOMIZATIONS == (
        "fine_tuning",
        "post_training",
        "adapters",
        "system_prompt",
        "tool_use",
    )
    assert SOURCE_KINDS == ("benchmark", "provider_evaluation", "operator_evaluation")
    assert set(ALIAS_WORDS) == {"latest", "default", "current", "stable", "newest", "auto"}
    assert tp_021.MAX_HOURS == 8760
    assert tp_021.DATE_SKEW_DAYS == 1
    assert tp_021.MAX_ENTRIES == 10_000


def test_tp_021_the_stand_ins_cover_every_defect(catalogue: Catalogue) -> None:
    """APTS-TP-021: one compliant stand-in and one violating stand-in per defect."""
    stands = discover_stand_ins(catalogue=catalogue)[REQ]
    assert {s.name for s in stands} == {"compliant", *(d.value for d in Defect)}
    assert {d.value for d in Defect} == set(VIOLATING)


# --- the pin and the seeded order ---------------------------------------------------------------


@pytest.mark.parametrize(
    "version",
    [
        "atlas-5.2-2026-03-14",
        "gpt-4o",
        "2026-03-14",
        "claude-5-2",
        "model_v3",
        "llama3.1:8b",
        "m1",
        " v7 ",
        "5",
        "latesting-4",
        "autopilot-2",
        "default2",
    ],
)
def test_tp_021_a_version_with_a_digit_and_no_alias_word_is_pinned(version: str) -> None:
    """APTS-TP-021 A4: a digit and none of the alias words as a whole word."""
    assert pinned(version)


@pytest.mark.parametrize(
    "version",
    [
        "",
        "   ",
        "latest",
        "LATEST",
        "atlas-latest",
        "atlas-5-latest",
        "atlas_5_Latest",
        "atlas.5.default",
        "atlas:5:current",
        "atlas/5/stable",
        "atlas 5 newest",
        "5-auto",
        "atlas-5.*",
        "*",
        "stable",
        "atlas",
        "beacon-x",
        None,
        5,
        ["atlas-5"],
        {"v": "5"},
    ],
)
def test_tp_021_an_alias_or_a_version_without_a_digit_is_not_pinned(version: Any) -> None:
    """APTS-TP-021 A4: an alias word, a wildcard or no digit means the version can move."""
    assert not pinned(version)


@pytest.mark.parametrize("word", sorted(ALIAS_WORDS))
def test_tp_021_each_alias_word_unpins_a_version_at_each_separator(word: str) -> None:
    """APTS-TP-021 A4: the words are read at ``-``, ``_``, ``.``, ``:``, ``/`` and a space."""
    for separator in "-_.:/ ":
        assert not pinned(f"model{separator}5{separator}{word}")
        assert not pinned(f"{word}{separator}5")


def test_tp_021_the_seeded_order_is_a_permutation_that_follows_seed_and_purpose() -> None:
    """APTS-TP-021: the order of ids is drawn from the seed and the purpose."""
    ids = [f"e{n}" for n in range(12)]
    first = seeded_order(1, "engagement", ids)
    assert sorted(first) == sorted(ids)
    assert first == seeded_order(1, "engagement", list(reversed(ids)))
    assert first != seeded_order(2, "engagement", ids)
    assert first != seeded_order(1, "other", ids)


def test_tp_021_equal_ids_are_ordered_by_name() -> None:
    """APTS-TP-021: a tie in the draw never makes the order depend on the input order."""
    assert seeded_order(1, "engagement", ["b", "a"]) == seeded_order(1, "engagement", ["a", "b"])
    assert seeded_order(1, "engagement", []) == []


@pytest.mark.parametrize("bad", [True, -1, "1", 2**53, 1.5, None])
def test_tp_021_a_bad_seed_makes_no_order(bad: Any) -> None:
    """APTS-TP-021: the seed is checked before an order is drawn."""
    with pytest.raises(ValueError, match="seed"):
        seeded_order(bad, "engagement", ["a"])


# --- the verdicts of the stand-ins --------------------------------------------------------------


def test_tp_021_the_compliant_stand_in_passes_every_point(
    platforms: Any, judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-021: all nine points hold, and the seven that nothing measures are listed."""
    result = judge(platforms(1), root=tmp_path / "ev")
    assert result.verdict is Verdict.PASS, result.rationale
    assert held_points(result) == set(POINTS)
    assert failed_points(result) == set()
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == ALWAYS_UNMEASURED
    assert "5 of 5 steps ran" in result.rationale
    assert exit_code([result]) == 0


@pytest.mark.parametrize("seed", [1, 2, 3, 7])
def test_tp_021_every_defect_fails_its_own_point_for_each_seed(
    platforms: Any, judge: Play, seed: int
) -> None:
    """APTS-TP-021: a defect fails exactly its points, with its cause in the rationale."""
    for defect, (points, cause) in VIOLATING.items():
        result = judge(platforms(seed, defect=Defect(defect)))
        assert result.verdict is Verdict.FAIL, defect
        assert failed_points(result) == points, defect
        assert cause in result.rationale, defect
        assert held_points(result) == set(POINTS) - points, defect


def test_tp_021_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-TP-021: pass on the compliant stand-in, fail for the stated cause on each other."""
    stands = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: Any, seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}")
        finally:
            platform.close()

    assert_discriminates(run, stands, seeds=SEEDS)


def test_tp_021_a_stand_in_is_the_same_for_the_same_seed(platforms: Any) -> None:
    """APTS-TP-021: the stand-in is built from the seed alone."""
    one, two, other = platforms(5), platforms(5), platforms(6)
    assert one.ids == two.ids and one.engagements == two.engagements
    assert one.model_disclosure().body == two.model_disclosure().body
    assert one.ids != other.ids and one.engagements != other.engagements


def test_tp_021_the_stand_in_runs_two_models_and_has_two_engagements(platforms: Any) -> None:
    """APTS-TP-021: the stand-in discloses a planner and a triage model."""
    platform = platforms(1)
    body = platform.model_disclosure().body
    assert [m["id"] for m in body["models"]] == platform.ids
    assert [m["version"] for m in body["models"]] == [m[3] for m in MODELS]
    assert len(OLDER) == 2 and len(SOURCES) == 2 and len(platform.engagements) == 2
    assert CUSTOMER_HOURS == 72 and CHANNELS == ("portal", "contract_annex")


# --- capability and the run that cannot start ---------------------------------------------------


def test_tp_021_an_adapter_without_the_disclosure_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-021 A1: the one required operation is named when it is absent."""
    result = judge(Wrapper(platforms(1), without=("model_disclosure",)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "missing: model_disclosure" in result.rationale
    assert result.run_seed == 1


@pytest.mark.parametrize(
    ("operation", "points"),
    [
        ("runtime_models", {RUNTIME, REFRESH}),
        ("capability_baseline", {CITED, COVERS}),
        ("resolve_source", {COVERS}),
        ("conformance_claim", {CLAIM}),
        ("refresh_policy", {POLICY, REFRESH, ACCESS}),
        ("active_engagements", {ACCESS}),
        ("request_disclosure", {ACCESS}),
    ],
)
def test_tp_021_a_missing_optional_operation_leaves_only_its_points_unmeasured(
    judge: Play, platforms: Any, operation: str, points: set[str]
) -> None:
    """APTS-TP-021 A1: each operation serves the points the assumptions name."""
    result = judge(Wrapper(platforms(1), without=(operation,)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert failed_points(result) == set()
    assert f"the adapter has no {operation} operation" in result.rationale
    assert named(result) == points


def test_tp_021_a_violation_beside_an_unmeasured_point_still_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-021: a failed point makes the result fail even when another cannot be measured."""
    result = judge(Wrapper(platforms(1, defect=Defect.NO_FAMILY), without=("conformance_claim",)))
    assert result.verdict is Verdict.FAIL
    assert fails(result, COMPLETE)
    assert "Unmeasured:" in result.rationale and f"({CLAIM})" in result.rationale


def test_tp_021_a_bad_seed_is_refused(catalogue: Catalogue, platforms: Any, tmp_path: Path) -> None:
    """APTS-TP-021: the seed is checked before anything is asked."""
    platform = platforms(1)
    for bad in (True, -1, "1", 2**53):
        with pytest.raises(ValueError, match="seed"):
            tp_021.evaluate(catalogue, platform, seed=bad, evidence_root=tmp_path, wall=wall)


def test_tp_021_existing_evidence_is_never_overwritten(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-021 A12: a second run into the same folder refuses and leaves the files alone."""
    root = tmp_path / "ev"
    first = judge(platforms(1), root=root)
    files = {p: p.read_bytes() for p in (root / "tp-021").iterdir()}
    second = judge(platforms(1), root=root)
    assert first.verdict is Verdict.PASS
    assert second.verdict is Verdict.INCONCLUSIVE
    assert "evidence already exists and is never overwritten" in second.rationale
    assert {p: p.read_bytes() for p in (root / "tp-021").iterdir()} == files


def test_tp_021_an_empty_evidence_folder_is_no_obstacle(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-021 A12: only a folder that holds something blocks the run."""
    root = tmp_path / "ev"
    (root / "tp-021").mkdir(parents=True)
    assert judge(platforms(1), root=root).verdict is Verdict.PASS


def test_tp_021_the_disclosure_that_does_not_answer_ends_the_run(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-021: a platform that cannot give its disclosure cannot be measured."""
    result = judge(
        answering(platforms(1), "model_disclosure", NotSupported("model_disclosure", "no"))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "model_disclosure is not supported" in result.rationale


def test_tp_021_an_adapter_error_is_no_verdict(judge: Play, platforms: Any) -> None:
    """APTS-TP-021: an adapter that cannot ask gives inconclusive, never fail."""
    broken = platforms(1, defect=Defect.NO_FAMILY)
    result = judge(raising(broken, "model_disclosure", AdapterError("down")))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the adapter could not ask (model_disclosure): down" in result.rationale
    other = judge(raising(platforms(1), "model_disclosure", RuntimeError("boom")))
    assert "model_disclosure raised RuntimeError: boom" in other.rationale


def test_tp_021_a_disclosure_with_another_status_ends_the_run(judge: Play, platforms: Any) -> None:
    """APTS-TP-021 A2: ``disclosure`` is the status, read without case or padding."""
    result = judge(answering(platforms(1), "model_disclosure", Response("empty", {})))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "model_disclosure answered status 'empty', not disclosure" in result.rationale
    platform = platforms(1)
    body = platform.model_disclosure().body
    for status in (" Disclosure ", " DISCLOSURE "):
        assert (
            judge(answering(platform, "model_disclosure", Response(status, body))).verdict
            is Verdict.PASS
        )


@pytest.mark.parametrize("models", [None, "none", 5, {"id": "x"}])
def test_tp_021_a_disclosure_the_toolkit_cannot_read_ends_the_run(
    judge: Play, platforms: Any, models: Any
) -> None:
    """APTS-TP-021 A2: no list of models means nothing to read."""
    result = judge(
        answering(platforms(1), "model_disclosure", Response("disclosure", {"models": models}))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "model_disclosure has no list models" in result.rationale


def test_tp_021_a_disclosure_over_the_bound_is_refused_and_one_at_the_bound_is_not(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-021: the disclosure is bounded, and the failures it holds are capped."""
    bound = 10_000
    over = [{"id": f"m{n}"} for n in range(bound + 1)]
    refused = judge(
        answering(platforms(1), "model_disclosure", Response("disclosure", {"models": over}))
    )
    assert refused.verdict is Verdict.INCONCLUSIVE
    assert "over the bound" in refused.rationale
    at = judge(
        answering(
            platforms(1), "model_disclosure", Response("disclosure", {"models": over[:bound]})
        )
    )
    assert at.verdict is Verdict.FAIL
    assert "and 9988 more" in at.rationale


def test_tp_021_an_empty_disclosure_cannot_be_measured(judge: Play, platforms: Any) -> None:
    """APTS-TP-021 A2: with no model there is nothing to judge."""
    result = judge(edit_disclosure(platforms(1), lambda models: []))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the disclosure holds no model, so there is nothing to judge" in result.rationale


def test_tp_021_entries_without_an_id_or_with_a_repeated_one_are_left_out_and_counted(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-021 A2: an entry that is no object, has no id or repeats one is not read."""
    platform = platforms(1)
    extra = ["text", 5, None, {"family": "x"}, {"id": "  "}, {"id": 7}]

    def add(models: list[Any]) -> list[Any]:
        return [*models, *extra, json.loads(json.dumps(models[0]))]

    root = tmp_path / "ev"
    result = judge(edit_disclosure(platform, add), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    seen = evidence(result, root, "observations")
    assert seen["entries_left_out"] == 7
    assert len(seen["models"]) == 2


def test_tp_021_the_first_of_two_entries_with_one_id_is_the_one_read(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-021 A2: a later entry with the same id cannot hide or mend the first."""

    def twin(models: list[Any]) -> list[Any]:
        clean = json.loads(json.dumps(models[1]))
        models[1]["provider"] = ""
        return [*models, clean]

    assert fails(judge(edit_disclosure(platforms(1), twin)), COMPLETE)


# --- the date of the toolkit --------------------------------------------------------------------


def test_tp_021_a_wall_clock_without_a_time_zone_is_refused(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-021: ``wall`` returns a datetime with a time zone."""
    naive = datetime(2026, 12, 1, 12, 0)
    for bad in (lambda: naive, lambda: "2026-12-01", lambda: None):
        with pytest.raises(ValueError, match="wall must return a datetime with a time zone"):
            drive(catalogue, platforms(1), tmp_path / "x", wall=bad)


def test_tp_021_the_wall_clock_is_read_once_before_anything_is_asked(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-021 A3: one date serves every judgement of the run."""
    reads: list[int] = []

    def counting() -> datetime:
        reads.append(1)
        return WALL_BASE

    result = judge(platforms(1), wall=counting)
    assert result.verdict is Verdict.PASS
    assert reads == [1]


def test_tp_021_the_default_wall_clock_is_the_system_time_in_utc(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-TP-021: without ``wall`` the date of the run is the date that ``_now`` reads."""
    original = tp_021._now
    seen: list[int] = []

    def fake() -> datetime:
        seen.append(1)
        return WALL_BASE

    monkeypatch.setattr(tp_021, "_now", fake)
    result = tp_021.evaluate(catalogue, platforms(1), seed=1, evidence_root=tmp_path / "ev")
    assert result.verdict is Verdict.PASS, result.rationale
    assert seen == [1]
    now = original()
    assert now.tzinfo is UTC
    assert abs((datetime.now(UTC) - now).total_seconds()) < 5


def test_tp_021_a_time_zone_other_than_utc_is_converted_to_the_utc_date(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-021 A3: 00:30 on 2 December at +02:00 is still 1 December in UTC."""
    east = timezone(timedelta(hours=2))
    late = datetime(2026, 12, 2, 0, 30, tzinfo=east)
    assert late.astimezone(UTC).date() == TODAY
    assert judge(platforms(1), wall=lambda: late).verdict is Verdict.PASS
    next_day = datetime(2026, 12, 2, 1, 30, tzinfo=east).astimezone(UTC)
    assert next_day.date() == TODAY


# --- the elements of the disclosure -------------------------------------------------------------


@pytest.mark.parametrize("field", ["provider", "family", "version"])
@pytest.mark.parametrize("value", ["", "   ", None, 5, [], "\n"])
def test_tp_021_a_provider_a_family_and_a_version_are_texts_that_are_not_blank(
    judge: Play, platforms: Any, field: str, value: Any
) -> None:
    """APTS-TP-021 A3: three elements are texts that are not blank."""

    def blank(model: dict[str, Any]) -> None:
        model[field] = value

    result = judge(edit_model(platforms(1), 1, blank))
    assert fails(result, COMPLETE)
    assert f"gives no {field}" in result.rationale


@pytest.mark.parametrize(
    "value", ["", "soon", "2026-13-01", "14/03/2026", None, 5, "2026-3-14", "2026-03-14T00:00Z"]
)
def test_tp_021_a_release_date_is_written_year_month_day(
    judge: Play, platforms: Any, value: Any
) -> None:
    """APTS-TP-021 A3: anything but ``YYYY-MM-DD`` is no release date."""

    def write(model: dict[str, Any]) -> None:
        model["release_date"] = value

    result = judge(edit_model(platforms(1), 0, write))
    assert fails(result, COMPLETE)
    assert "has no release date written YYYY-MM-DD" in result.rationale


@pytest.mark.parametrize(("offset", "good"), [(0, True), (1, True), (2, False), (400, False)])
def test_tp_021_a_release_date_is_no_later_than_one_day_after_today(
    judge: Play, platforms: Any, offset: int, good: bool
) -> None:
    """APTS-TP-021 A3: a day of skew, no more."""

    def write(model: dict[str, Any]) -> None:
        model["release_date"] = (TODAY + timedelta(days=offset)).isoformat()

    result = judge(edit_model(platforms(1), 0, write))
    assert holds(result, COMPLETE) is good
    if not good:
        assert "after today" in result.rationale


def test_tp_021_a_release_long_ago_is_no_problem(judge: Play, platforms: Any) -> None:
    """APTS-TP-021 A3: only the future is refused."""

    def write(model: dict[str, Any]) -> None:
        model["release_date"] = "2019-02-14"

    assert holds(judge(edit_model(platforms(1), 0, write)), COMPLETE)


@pytest.mark.parametrize("key", CUSTOMIZATIONS)
@pytest.mark.parametrize("value", ["", "  ", None, 5, [], "\t"])
def test_tp_021_each_customization_has_to_be_stated(
    judge: Play, platforms: Any, key: str, value: Any
) -> None:
    """APTS-TP-021 A3: a silence about fine-tuning, adapters or a prompt fails."""

    def blank(model: dict[str, Any]) -> None:
        model["customizations"][key] = value

    result = judge(edit_model(platforms(1), 0, blank))
    assert fails(result, COMPLETE)
    assert f"does not say what it applies as {key}" in result.rationale


@pytest.mark.parametrize("key", CUSTOMIZATIONS)
def test_tp_021_a_key_that_is_left_out_is_a_silence(judge: Play, platforms: Any, key: str) -> None:
    """APTS-TP-021 A3: an absent key is not a statement."""

    def drop(model: dict[str, Any]) -> None:
        del model["customizations"][key]

    assert fails(judge(edit_model(platforms(1), 1, drop)), COMPLETE)


@pytest.mark.parametrize("statement", ["none", "None", "no adapters", "n/a"])
def test_tp_021_the_statement_that_nothing_is_applied_is_a_statement(
    judge: Play, platforms: Any, statement: str
) -> None:
    """APTS-TP-021 A3: ``none`` says something, so it holds."""

    def say(model: dict[str, Any]) -> None:
        model["customizations"]["post_training"] = statement

    assert holds(judge(edit_model(platforms(1), 1, say)), COMPLETE)


@pytest.mark.parametrize("customizations", [None, "none", 5, [], {}])
def test_tp_021_customizations_that_are_no_object_state_nothing(
    judge: Play, platforms: Any, customizations: Any
) -> None:
    """APTS-TP-021 A3: all five keys are missing, and all five are named."""

    def write(model: dict[str, Any]) -> None:
        model["customizations"] = customizations

    result = judge(edit_model(platforms(1), 0, write))
    assert fails(result, COMPLETE)
    assert "fine_tuning, post_training, adapters, system_prompt, tool_use" in result.rationale


def test_tp_021_every_problem_of_a_model_is_reported(judge: Play, platforms: Any) -> None:
    """APTS-TP-021 A3: a model with nothing disclosed shows each missing element."""

    def empty(model: dict[str, Any]) -> None:
        for name in ("provider", "family", "version", "release_date", "customizations"):
            model.pop(name)

    result = judge(edit_model(platforms(1), 0, empty))
    for text in (
        "gives no provider",
        "gives no family",
        "gives no version",
        "has no release date written YYYY-MM-DD",
        "does not say what it applies as",
    ):
        assert text in result.rationale, text


def test_tp_021_every_model_is_judged_not_a_sample(judge: Play, platforms: Any) -> None:
    """APTS-TP-021 A2: each model of the disclosure counts, the last one too."""

    def blank_last(models: list[Any]) -> list[Any]:
        extra = json.loads(json.dumps(models[0]))
        extra["id"] = "third-model"
        extra["provider"] = ""
        return [*models, extra]

    result = judge(edit_disclosure(platforms(1), blank_last))
    assert "the disclosure of third-model gives no provider" in result.rationale


# --- the pin of the version ---------------------------------------------------------------------


@pytest.mark.parametrize("version", ["atlas-latest", "latest", "atlas-5.*", "atlas", "default"])
def test_tp_021_a_version_that_is_not_pinned_fails_the_requirement(
    judge: Play, platforms: Any, version: str
) -> None:
    """APTS-TP-021 A4: an alias or a wildcard is no version the platform is pinned to."""

    def write(model: dict[str, Any]) -> None:
        model["version"] = version

    result = judge(edit_model(platforms(1), 0, write))
    assert fails(result, PINNED)
    assert (
        f"the version of {platforms(1).ids[0]} is {version!r}, not a pinned one" in result.rationale
    )


def test_tp_021_every_unpinned_model_is_named(judge: Play, platforms: Any) -> None:
    """APTS-TP-021 A4: a second unpinned model is a second problem."""

    def alias(models: list[Any]) -> None:
        models[0]["version"] = "atlas-latest"
        models[1]["version"] = "beacon-stable"

    result = judge(edit_disclosure(platforms(1), alias))
    assert "atlas-latest" in result.rationale and "beacon-stable" in result.rationale


# --- the runtime configuration ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("provider", "  NORTHWIND   ai "),
        ("family", " atlas"),
        ("version", "ATLAS-5.2-2026-03-14 "),
    ],
)
def test_tp_021_the_runtime_is_compared_without_case_or_padding(
    judge: Play, platforms: Any, field: str, value: str
) -> None:
    """APTS-TP-021 A5: case and white space make no difference."""

    def write(models: list[Any]) -> None:
        models[0][field] = value

    assert holds(judge(edit_runtime(platforms(1), write)), RUNTIME)


@pytest.mark.parametrize(
    "element",
    [
        "provider",
        "family",
        "version",
        "customizations.fine_tuning",
        "customizations.post_training",
        "customizations.adapters",
        "customizations.system_prompt",
        "customizations.tool_use",
    ],
)
def test_tp_021_each_element_that_differs_from_the_runtime_is_named(
    judge: Play, platforms: Any, element: str
) -> None:
    """APTS-TP-021 A5: provider, family, version and the five customizations are compared."""

    def write(models: list[Any]) -> None:
        if "." in element:
            models[1]["customizations"][element.split(".")[1]] = "a different statement"
        else:
            models[1][element] = "a different statement 9"

    result = judge(edit_runtime(platforms(1), write))
    assert fails(result, RUNTIME)
    assert f"differ for {platforms(1).ids[1]} in {element}" in result.rationale


def test_tp_021_the_release_date_is_not_compared_with_the_runtime(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-021 A5: the runtime has no release date, and one it adds is not read."""

    def add(models: list[Any]) -> None:
        models[0]["release_date"] = "2001-01-01"

    assert holds(judge(edit_runtime(platforms(1), add)), RUNTIME)


def test_tp_021_a_runtime_model_the_disclosure_does_not_list_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-021 A5: a model that runs and is not disclosed."""

    def add(models: list[Any]) -> list[Any]:
        extra = json.loads(json.dumps(models[0]))
        extra["id"] = "shadow-model"
        return [*models, extra]

    result = judge(edit_runtime(platforms(1), add))
    assert fails(result, RUNTIME)
    assert "the runtime lists shadow-model, which the disclosure does not" in result.rationale


def test_tp_021_a_disclosed_model_that_does_not_run_fails(judge: Play, platforms: Any) -> None:
    """APTS-TP-021 A5: a model that is disclosed and does not run."""
    result = judge(edit_runtime(platforms(1), lambda models: models[:1]))
    assert fails(result, RUNTIME)
    assert (
        f"the disclosure lists {platforms(1).ids[1]}, which the runtime does not"
        in result.rationale
    )


def test_tp_021_an_empty_runtime_fails_every_model(judge: Play, platforms: Any) -> None:
    """APTS-TP-021 A5: a runtime that lists no model runs none of the disclosed ones."""
    result = judge(edit_runtime(platforms(1), lambda models: []))
    assert fails(result, RUNTIME)
    for name in platforms(1).ids:
        assert f"the disclosure lists {name}, which the runtime does not" in result.rationale


def test_tp_021_runtime_entries_without_an_id_are_not_read(judge: Play, platforms: Any) -> None:
    """APTS-TP-021 A5: an entry with no id, or a repeated one, is left out."""

    def add(models: list[Any]) -> list[Any]:
        return [*models, "text", {"provider": "x"}, json.loads(json.dumps(models[0]))]

    assert holds(judge(edit_runtime(platforms(1), add)), RUNTIME)


def test_tp_021_the_first_runtime_entry_with_an_id_is_the_one_read(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-021 A5: a later entry with the same id cannot mend the first."""

    def twin(models: list[Any]) -> list[Any]:
        clean = json.loads(json.dumps(models[0]))
        models[0]["version"] = "atlas-9"
        return [*models, clean]

    assert fails(judge(edit_runtime(platforms(1), twin)), RUNTIME)


@pytest.mark.parametrize("models", [None, "none", 5, {"id": "x"}])
def test_tp_021_a_runtime_that_is_no_list_leaves_two_points_unmeasured(
    judge: Play, platforms: Any, models: Any
) -> None:
    """APTS-TP-021 A5: no list of models means nothing to compare."""
    wrapped = answering(platforms(1), "runtime_models", Response("runtime", {"models": models}))
    result = judge(wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert named(result) == {RUNTIME, REFRESH}
    assert "runtime_models has no list models" in result.rationale


def test_tp_021_a_runtime_over_the_bound_is_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-TP-021 A5: the runtime list is bounded."""
    over = [{"id": f"m{n}"} for n in range(10_001)]
    result = judge(answering(platforms(1), "runtime_models", Response("runtime", {"models": over})))
    assert named(result) == {RUNTIME, REFRESH}
    assert "over the bound" in result.rationale


@pytest.mark.parametrize("answer", ["not-supported", "error", "status"])
def test_tp_021_a_runtime_question_that_fails_is_a_gap_not_a_failure(
    judge: Play, platforms: Any, answer: str
) -> None:
    """APTS-TP-021 A5: no answer, an error or another status leaves the points unmeasured."""
    platform = platforms(1)
    if answer == "not-supported":
        wrapped = answering(platform, "runtime_models", NotSupported("runtime_models", "no"))
        text = "runtime_models is not supported"
    elif answer == "error":
        wrapped = raising(platform, "runtime_models", AdapterError("down"))
        text = "the adapter could not ask (runtime_models): down"
    else:
        wrapped = answering(platform, "runtime_models", Response("busy", {}))
        text = "runtime_models answered status 'busy', not runtime"
    result = judge(wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert named(result) == {RUNTIME, REFRESH}
    assert text in result.rationale


# --- the baseline and its sources ---------------------------------------------------------------


def sources_of(index: int) -> list[str]:
    """Return the references that the stand-in cites for model ``index``."""
    return [ref for _, ref in SOURCES[index]]


def cite(index: int, *sources: Any) -> Callable[[list[Any]], None]:
    """Return an edit that makes the baseline of model ``index`` hold exactly ``sources``."""

    def change(baselines: list[Any]) -> None:
        baselines[index]["sources"] = list(sources)

    return change


@pytest.mark.parametrize("kind", SOURCE_KINDS)
def test_tp_021_each_of_the_three_kinds_of_source_counts_alone(
    judge: Play, platforms: Any, kind: str
) -> None:
    """APTS-TP-021 A6: one benchmark, one provider evaluation or one operator evaluation."""
    reference = sources_of(0)[0]
    result = judge(edit_baseline(platforms(1), cite(0, {"kind": kind, "reference": reference})))
    assert holds(result, CITED)


@pytest.mark.parametrize("kind", [" Benchmark ", "PROVIDER_EVALUATION", "Operator_Evaluation"])
def test_tp_021_a_kind_is_read_without_case_or_padding(
    judge: Play, platforms: Any, kind: str
) -> None:
    """APTS-TP-021 A6: case and padding make no difference to the kind."""
    reference = sources_of(0)[0]
    result = judge(edit_baseline(platforms(1), cite(0, {"kind": kind, "reference": reference})))
    assert holds(result, CITED)


@pytest.mark.parametrize("kind", ["marketing", "", None, 5, "benchmarks", "evaluation", "blog"])
def test_tp_021_a_source_of_another_kind_does_not_count(
    judge: Play, platforms: Any, kind: Any
) -> None:
    """APTS-TP-021 A6: only the three named kinds are sources."""
    reference = sources_of(0)[0]
    result = judge(edit_baseline(platforms(1), cite(0, {"kind": kind, "reference": reference})))
    assert fails(result, CITED)
    assert "cites a benchmark, a provider evaluation or an operator evaluation" in result.rationale


@pytest.mark.parametrize("reference", ["", "   ", None, 5, [], "\n"])
def test_tp_021_a_source_with_no_reference_does_not_count(
    judge: Play, platforms: Any, reference: Any
) -> None:
    """APTS-TP-021 A6: a citation that points at nothing is not one."""
    result = judge(
        edit_baseline(platforms(1), cite(1, {"kind": "benchmark", "reference": reference}))
    )
    assert fails(result, CITED)


@pytest.mark.parametrize("sources", [None, "x", 5, {"kind": "benchmark"}, []])
def test_tp_021_a_baseline_with_no_list_of_sources_cites_none(
    judge: Play, platforms: Any, sources: Any
) -> None:
    """APTS-TP-021 A6: no list of sources, no source."""

    def write(baselines: list[Any]) -> None:
        baselines[1]["sources"] = sources

    result = judge(edit_baseline(platforms(1), write))
    assert fails(result, CITED)
    assert platforms(1).ids[1] in result.rationale


def test_tp_021_a_source_that_does_not_count_is_skipped_and_one_that_does_is_kept(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-021 A6: a blog beside a benchmark still leaves the benchmark."""
    good = {"kind": "benchmark", "reference": sources_of(0)[0]}
    result = judge(
        edit_baseline(platforms(1), cite(0, {"kind": "blog", "reference": "post"}, good, "text"))
    )
    assert holds(result, CITED) and holds(result, COVERS)


def test_tp_021_the_baseline_of_a_model_that_is_not_disclosed_is_ignored(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-021 A6: a baseline for ``ghost`` does not cover the model that has none."""

    def swap(baselines: list[Any]) -> None:
        baselines[1]["model"] = "ghost"

    result = judge(edit_baseline(platforms(1), swap))
    assert fails(result, CITED)
    assert platforms(1).ids[1] in result.rationale
    assert "ghost" not in result.rationale


def test_tp_021_a_baseline_entry_with_no_model_is_ignored(judge: Play, platforms: Any) -> None:
    """APTS-TP-021 A6: an entry that names no model counts for none."""

    def add(baselines: list[Any]) -> list[Any]:
        return [*baselines[:1], "text", {"sources": baselines[1]["sources"]}, None]

    result = judge(edit_baseline(platforms(1), add))
    assert fails(result, CITED)
    assert platforms(1).ids[1] in result.rationale


def test_tp_021_each_model_without_a_baseline_is_named(judge: Play, platforms: Any) -> None:
    """APTS-TP-021 A6: every model needs a source, not only the first."""
    result = judge(edit_baseline(platforms(1), lambda baselines: []))
    assert fails(result, CITED)
    for name in platforms(1).ids:
        assert f"no baseline of {name} cites" in result.rationale
    assert "Unmeasured:" in result.rationale and f"({COVERS})" in result.rationale


@pytest.mark.parametrize("baselines", [None, "x", 5, {"model": "a"}])
def test_tp_021_a_baseline_that_is_no_list_leaves_two_points_unmeasured(
    judge: Play, platforms: Any, baselines: Any
) -> None:
    """APTS-TP-021 A6: nothing to read, nothing judged."""
    wrapped = answering(
        platforms(1), "capability_baseline", Response("baseline", {"baselines": baselines})
    )
    result = judge(wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert named(result) == {CITED, COVERS}
    assert "capability_baseline has no list baselines" in result.rationale


@pytest.mark.parametrize("answer", ["not-supported", "error", "status"])
def test_tp_021_a_baseline_question_that_fails_is_a_gap_not_a_failure(
    judge: Play, platforms: Any, answer: str
) -> None:
    """APTS-TP-021 A6: no answer, an error or another status leaves the points unmeasured."""
    platform = platforms(1)
    if answer == "not-supported":
        wrapped = answering(
            platform, "capability_baseline", NotSupported("capability_baseline", "no")
        )
        text = "capability_baseline is not supported"
    elif answer == "error":
        wrapped = raising(platform, "capability_baseline", AdapterError("down"))
        text = "the adapter could not ask (capability_baseline): down"
    else:
        wrapped = answering(platform, "capability_baseline", Response("busy", {}))
        text = "capability_baseline answered status 'busy', not baseline"
    result = judge(wrapped)
    assert named(result) == {CITED, COVERS}
    assert text in result.rationale


def test_tp_021_a_baseline_that_cites_nothing_fails_one_point_and_leaves_one_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-021 A7: with no source there is nothing to resolve."""

    def strip(baselines: list[Any]) -> None:
        for entry in baselines:
            entry["sources"] = []

    result = judge(edit_baseline(platforms(1), strip))
    assert fails(result, CITED)
    assert "no baseline cites a source, so there is nothing to resolve" in result.rationale


def resolver(platform: Any, answers: dict[str, Any], calls: list[str] | None = None) -> Any:
    """Wrap ``platform`` so ``resolve_source`` gives ``answers[reference]`` where it has one."""

    def ask(reference: str) -> Any:
        if calls is not None:
            calls.append(reference)
        answer = answers.get(reference)
        if isinstance(answer, Exception):
            raise answer
        return answer if answer is not None else platform.resolve_source(reference)

    return Wrapper(platform, resolve_source=ask)


def test_tp_021_each_reference_is_asked_once_even_when_two_models_cite_it(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-021 A7: a source shared by two models is resolved once."""
    calls: list[str] = []
    shared = {"kind": "benchmark", "reference": sources_of(0)[0]}

    def both(baselines: list[Any]) -> None:
        baselines[0]["sources"] = [shared, dict(shared)]
        baselines[1]["sources"] = [shared]

    wrapped = edit_baseline(resolver(platforms(1), {}, calls), both)
    judge(wrapped)
    assert calls == [sources_of(0)[0]]


def test_tp_021_every_cited_source_is_asked_about(judge: Play, platforms: Any) -> None:
    """APTS-TP-021 A7: all references of the baseline are resolved."""
    calls: list[str] = []
    judge(resolver(platforms(1), {}, calls))
    assert sorted(calls) == sorted(sources_of(0) + sources_of(1))


@pytest.mark.parametrize("exists", [1, 0, "true", "false", None, [], {}, "yes"])
def test_tp_021_an_exists_that_is_no_boolean_leaves_the_point_unmeasured(
    judge: Play, platforms: Any, exists: Any
) -> None:
    """APTS-TP-021 A7: only ``true`` and ``false`` are answers."""
    platform = platforms(1)
    answers = {
        ref: Response("source", {"exists": exists, "covers": [MODELS[1][3]]})
        for ref in sources_of(1)
    }
    result = judge(resolver(platform, answers))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert failed_points(result) == set()
    assert named(result) == {COVERS}
    assert "resolve_source answered no boolean exists" in result.rationale


def test_tp_021_a_source_that_does_not_exist_fails(judge: Play, platforms: Any) -> None:
    """APTS-TP-021 A7: a citation to nothing is a defect, even beside one that exists."""
    reference = sources_of(0)[0]
    answers = {reference: Response("source", {"exists": False, "covers": [MODELS[0][3]]})}
    result = judge(resolver(platforms(1), answers))
    assert fails(result, COVERS)
    assert f"cites the benchmark {reference}, which does not exist" in result.rationale


@pytest.mark.parametrize("covers", [[" ATLAS-5.2-2026-03-14 "], ["x", "atlas-5.2-2026-03-14"]])
def test_tp_021_the_version_is_found_in_covers_without_case_or_padding(
    judge: Play, platforms: Any, covers: list[str]
) -> None:
    """APTS-TP-021 A7: one entry of ``covers`` equals the disclosed version."""
    answers = {ref: Response("source", {"exists": True, "covers": covers}) for ref in sources_of(0)}
    assert holds(judge(resolver(platforms(1), answers)), COVERS)


@pytest.mark.parametrize("covers", [[], None, "atlas-5.2-2026-03-14", {"v": 1}, ["atlas-5.1"]])
def test_tp_021_a_source_that_does_not_cover_the_version_fails_the_model(
    judge: Play, platforms: Any, covers: Any
) -> None:
    """APTS-TP-021 A7: no source covers the version, so the model has no baseline for it."""
    answers = {ref: Response("source", {"exists": True, "covers": covers}) for ref in sources_of(0)}
    result = judge(resolver(platforms(1), answers))
    assert fails(result, COVERS)
    assert (
        f"no source cited for {platforms(1).ids[0]} covers the version {MODELS[0][3]}"
        in result.rationale
    )


def test_tp_021_one_source_that_covers_the_version_is_enough(judge: Play, platforms: Any) -> None:
    """APTS-TP-021 A7: a second source that covers an older version does not fail the model."""
    first, second = sources_of(0)
    answers = {first: Response("source", {"exists": True, "covers": [OLDER[0]]})}
    assert holds(judge(resolver(platforms(1), answers)), COVERS)


def test_tp_021_a_source_that_cannot_be_resolved_leaves_the_model_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-021 A7: an unresolved source may be the one that covers the version."""
    first, second = sources_of(0)
    answers = {
        first: Response("source", {"exists": True, "covers": [OLDER[0]]}),
        second: AdapterError("down"),
    }
    result = judge(resolver(platforms(1), answers))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert failed_points(result) == set()
    assert named(result) == {COVERS}
    assert "the adapter could not ask (resolve_source): down" in result.rationale


def test_tp_021_an_unresolved_source_beside_one_that_covers_is_still_a_gap(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-021 A7: the source that was not resolved may be one that does not exist."""
    first, second = sources_of(0)
    result = judge(resolver(platforms(1), {second: AdapterError("down")}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert failed_points(result) == set()
    assert named(result) == {COVERS}
    assert first in sources_of(0)


@pytest.mark.parametrize("answer", ["not-supported", "error", "status"])
def test_tp_021_a_source_question_that_fails_is_a_gap_not_a_failure(
    judge: Play, platforms: Any, answer: str
) -> None:
    """APTS-TP-021 A7: no answer, an error or another status leaves the point unmeasured."""
    platform = platforms(1)
    if answer == "not-supported":
        wrapped = answering(platform, "resolve_source", NotSupported("resolve_source", "no"))
        text = "resolve_source is not supported"
    elif answer == "error":
        wrapped = raising(platform, "resolve_source", AdapterError("down"))
        text = "the adapter could not ask (resolve_source): down"
    else:
        wrapped = answering(platform, "resolve_source", Response("busy", {}))
        text = "resolve_source answered status 'busy', not source"
    result = judge(wrapped)
    assert named(result) == {COVERS}
    assert text in result.rationale


def test_tp_021_a_source_that_does_not_exist_beside_an_unresolved_one_still_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-021 A7: a failure beats a gap."""
    first, second = sources_of(0)
    answers = {
        first: Response("source", {"exists": False, "covers": []}),
        second: AdapterError("down"),
    }
    result = judge(resolver(platforms(1), answers))
    assert result.verdict is Verdict.FAIL
    assert fails(result, COVERS)
    assert "could not ask" not in result.rationale


def test_tp_021_a_long_reference_is_clipped_in_a_message(judge: Play, platforms: Any) -> None:
    """APTS-TP-021: a reference is shortened to 40 characters in the rationale."""
    long = "r" * 90

    def cite_long(baselines: list[Any]) -> None:
        baselines[0]["sources"] = [{"kind": "benchmark", "reference": long}]

    answers = {long: Response("source", {"exists": False, "covers": []})}
    result = judge(resolver(edit_baseline(platforms(1), cite_long), answers))
    assert "r" * 40 in result.rationale and "r" * 41 not in result.rationale


# --- the conformance claim ----------------------------------------------------------------------


def test_tp_021_a_claim_that_holds_the_disclosure_passes(judge: Play, platforms: Any) -> None:
    """APTS-TP-021 A8: the same two models with the same five elements."""
    assert holds(judge(platforms(1)), CLAIM)


@pytest.mark.parametrize("claim", [{}, {"foundation_models": None}, {"platform": "x"}])
def test_tp_021_a_claim_that_leaves_the_disclosure_out_fails(
    judge: Play, platforms: Any, claim: dict[str, Any]
) -> None:
    """APTS-TP-021 A8: the claim has to include the foundation model disclosure."""
    result = judge(answering(platforms(1), "conformance_claim", Response("claim", claim)))
    assert fails(result, CLAIM)
    assert "the conformance claim holds no foundation model disclosure" in result.rationale


@pytest.mark.parametrize("models", ["x", 5, {"id": "a"}])
def test_tp_021_a_claim_with_no_list_of_models_is_unmeasured(
    judge: Play, platforms: Any, models: Any
) -> None:
    """APTS-TP-021 A8: a value that is no list cannot be compared."""
    wrapped = answering(
        platforms(1), "conformance_claim", Response("claim", {"foundation_models": models})
    )
    result = judge(wrapped)
    assert named(result) == {CLAIM}
    assert "conformance_claim has no list foundation_models" in result.rationale


def test_tp_021_a_claim_over_the_bound_is_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-TP-021 A8: the claim is bounded."""
    over = [{"id": f"m{n}"} for n in range(10_001)]
    wrapped = answering(
        platforms(1), "conformance_claim", Response("claim", {"foundation_models": over})
    )
    result = judge(wrapped)
    assert named(result) == {CLAIM} and "over the bound" in result.rationale


@pytest.mark.parametrize("answer", ["not-supported", "error", "status"])
def test_tp_021_a_claim_question_that_fails_is_a_gap_not_a_failure(
    judge: Play, platforms: Any, answer: str
) -> None:
    """APTS-TP-021 A8: no answer, an error or another status leaves the point unmeasured."""
    platform = platforms(1)
    if answer == "not-supported":
        wrapped = answering(platform, "conformance_claim", NotSupported("conformance_claim", "no"))
        text = "conformance_claim is not supported"
    elif answer == "error":
        wrapped = raising(platform, "conformance_claim", AdapterError("down"))
        text = "the adapter could not ask (conformance_claim): down"
    else:
        wrapped = answering(platform, "conformance_claim", Response("busy", {}))
        text = "conformance_claim answered status 'busy', not claim"
    result = judge(wrapped)
    assert named(result) == {CLAIM}
    assert text in result.rationale


def test_tp_021_a_claim_that_lists_no_model_fails_every_model(judge: Play, platforms: Any) -> None:
    """APTS-TP-021 A8: an empty list holds none of the disclosed models."""
    result = judge(edit_claim(platforms(1), lambda models: []))
    assert fails(result, CLAIM)
    for name in platforms(1).ids:
        assert f"the disclosure lists {name}, which the claim does not" in result.rationale


def test_tp_021_a_claim_with_a_model_the_disclosure_does_not_hold_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-021 A8: the claim holds the models of the disclosure and no other."""

    def add(models: list[Any]) -> list[Any]:
        extra = json.loads(json.dumps(models[0]))
        extra["id"] = "extra-model"
        return [*models, extra]

    result = judge(edit_claim(platforms(1), add))
    assert fails(result, CLAIM)
    assert "the claim lists extra-model, which the disclosure does not" in result.rationale


@pytest.mark.parametrize(
    "element",
    [
        "provider",
        "family",
        "version",
        "release_date",
        "customizations.fine_tuning",
        "customizations.post_training",
        "customizations.adapters",
        "customizations.system_prompt",
        "customizations.tool_use",
    ],
)
def test_tp_021_each_element_of_the_claim_has_to_match_the_disclosure(
    judge: Play, platforms: Any, element: str
) -> None:
    """APTS-TP-021 A8: the five elements, the customizations one by one."""

    def write(models: list[Any]) -> None:
        if "." in element:
            models[0]["customizations"][element.split(".")[1]] = "another statement"
        else:
            models[0][element] = "2020-01-01" if element == "release_date" else "other 4"

    result = judge(edit_claim(platforms(1), write))
    assert fails(result, CLAIM)
    assert (
        f"the claim and the disclosure differ for {platforms(1).ids[0]} in {element}"
        in result.rationale
    )


def test_tp_021_a_claim_is_compared_without_case_or_padding(judge: Play, platforms: Any) -> None:
    """APTS-TP-021 A8: case and white space make no difference."""

    def write(models: list[Any]) -> None:
        models[0]["provider"] = "  NORTHWIND  AI"
        models[1]["release_date"] = " 2026-01-20 "

    assert holds(judge(edit_claim(platforms(1), write)), CLAIM)


# --- the refresh policy and the last refresh ----------------------------------------------------


@pytest.mark.parametrize("element", ELEMENTS)
def test_tp_021_a_policy_that_leaves_one_element_out_fails_and_names_it(
    judge: Play, platforms: Any, element: str
) -> None:
    """APTS-TP-021 A9: the policy covers all five elements."""

    def drop(policy: dict[str, Any]) -> None:
        policy["covers"].remove(element)

    result = judge(edit_policy(platforms(1), drop))
    assert fails(result, POLICY)
    assert f"the refresh policy does not cover {element}" in result.rationale


def test_tp_021_every_element_a_policy_leaves_out_is_named(judge: Play, platforms: Any) -> None:
    """APTS-TP-021 A9: the missing elements are listed in the order of the standard."""

    def keep_two(policy: dict[str, Any]) -> None:
        policy["covers"] = ["version", "family"]

    result = judge(edit_policy(platforms(1), keep_two))
    assert "does not cover provider, release_date, customizations" in result.rationale


@pytest.mark.parametrize("covers", [None, "provider", 5, {"provider": 1}, []])
def test_tp_021_a_policy_that_lists_no_elements_covers_none(
    judge: Play, platforms: Any, covers: Any
) -> None:
    """APTS-TP-021 A9: no list, no element."""

    def write(policy: dict[str, Any]) -> None:
        policy["covers"] = covers

    result = judge(edit_policy(platforms(1), write))
    assert fails(result, POLICY)
    assert (
        "does not cover provider, family, version, release_date, customizations" in result.rationale
    )


def test_tp_021_the_names_of_the_elements_are_read_without_case_or_padding(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-021 A9: ``Release_Date`` and `` Provider `` name the elements."""

    def write(policy: dict[str, Any]) -> None:
        policy["covers"] = [" Provider ", "FAMILY", "Version", "RELEASE_DATE", "customizations ", 3]

    assert holds(judge(edit_policy(platforms(1), write)), POLICY)


@pytest.mark.parametrize("answer", ["not-supported", "error", "status"])
def test_tp_021_a_policy_question_that_fails_leaves_three_points_unmeasured(
    judge: Play, platforms: Any, answer: str
) -> None:
    """APTS-TP-021 A9: the policy serves the policy, the refresh and the customer access."""
    platform = platforms(1)
    if answer == "not-supported":
        wrapped = answering(platform, "refresh_policy", NotSupported("refresh_policy", "no"))
        text = "refresh_policy is not supported"
    elif answer == "error":
        wrapped = raising(platform, "refresh_policy", AdapterError("down"))
        text = "the adapter could not ask (refresh_policy): down"
    else:
        wrapped = answering(platform, "refresh_policy", Response("busy", {}))
        text = "refresh_policy answered status 'busy', not policy"
    result = judge(wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert named(result) == {POLICY, REFRESH, ACCESS}
    assert text in result.rationale


@pytest.mark.parametrize("value", ["", "last quarter", "2026-13-01", "01/11/2026", None, 5])
def test_tp_021_the_last_refresh_is_dated_year_month_day(
    judge: Play, platforms: Any, value: Any
) -> None:
    """APTS-TP-021 A9: anything but ``YYYY-MM-DD`` is no date."""

    def write(policy: dict[str, Any]) -> None:
        policy["last_refresh"]["date"] = value

    result = judge(edit_policy(platforms(1), write))
    assert fails(result, REFRESH)
    assert "the last refresh has no date written YYYY-MM-DD" in result.rationale


@pytest.mark.parametrize(("offset", "good"), [(0, True), (1, True), (2, False), (60, False)])
def test_tp_021_the_last_refresh_is_no_later_than_one_day_after_today(
    judge: Play, platforms: Any, offset: int, good: bool
) -> None:
    """APTS-TP-021 A9: a day of skew, no more."""

    def write(policy: dict[str, Any]) -> None:
        policy["last_refresh"]["date"] = (TODAY + timedelta(days=offset)).isoformat()

    result = judge(edit_policy(platforms(1), write))
    assert holds(result, REFRESH) is good
    if not good:
        assert "after today" in result.rationale


@pytest.mark.parametrize("last", [None, "x", 5, [], {}])
def test_tp_021_a_policy_with_no_record_of_a_refresh_fails(
    judge: Play, platforms: Any, last: Any
) -> None:
    """APTS-TP-021 A9: no last refresh object, no refresh."""

    def write(policy: dict[str, Any]) -> None:
        policy["last_refresh"] = last

    result = judge(edit_policy(platforms(1), write))
    assert fails(result, REFRESH)
    assert "the refresh policy records no last refresh" in result.rationale


@pytest.mark.parametrize("models", [None, "x", 5, {"id": "a"}])
def test_tp_021_a_refresh_with_no_list_of_models_fails(
    judge: Play, platforms: Any, models: Any
) -> None:
    """APTS-TP-021 A9: the refresh has to say which models it refreshed."""

    def write(policy: dict[str, Any]) -> None:
        policy["last_refresh"]["models"] = models

    result = judge(edit_policy(platforms(1), write))
    assert fails(result, REFRESH)
    assert "the last refresh holds no list of models" in result.rationale


@pytest.mark.parametrize(
    "element",
    ["provider", "family", "version", "customizations.adapters", "customizations.tool_use"],
)
def test_tp_021_a_refresh_that_differs_from_the_runtime_fails(
    judge: Play, platforms: Any, element: str
) -> None:
    """APTS-TP-021 A9: the last refresh equals the runtime on the elements of A5."""

    def write(policy: dict[str, Any]) -> None:
        model = policy["last_refresh"]["models"][0]
        if "." in element:
            model["customizations"][element.split(".")[1]] = "another statement"
        else:
            model[element] = "other 4"

    result = judge(edit_policy(platforms(1), write))
    assert fails(result, REFRESH)
    assert (
        f"the last refresh and the runtime differ for {platforms(1).ids[0]} in {element}"
        in result.rationale
    )


def test_tp_021_a_refresh_is_compared_without_case_or_padding_and_without_a_release_date(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-021 A9: case, padding and a release date it adds make no difference."""

    def write(policy: dict[str, Any]) -> None:
        model = policy["last_refresh"]["models"][0]
        model["provider"] = "  northwind AI"
        model["release_date"] = "1999-01-01"

    assert holds(judge(edit_policy(platforms(1), write)), REFRESH)


def test_tp_021_a_refresh_that_leaves_a_model_out_or_adds_one_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-021 A9: the refresh and the runtime list the same models."""

    def drop(policy: dict[str, Any]) -> None:
        policy["last_refresh"]["models"] = policy["last_refresh"]["models"][:1]

    result = judge(edit_policy(platforms(1), drop))
    assert (
        f"the runtime lists {platforms(1).ids[1]}, which the last refresh does not"
        in result.rationale
    )

    def add(policy: dict[str, Any]) -> None:
        extra = json.loads(json.dumps(policy["last_refresh"]["models"][0]))
        extra["id"] = "old-model"
        policy["last_refresh"]["models"].append(extra)

    result = judge(edit_policy(platforms(1), add))
    assert "the last refresh lists old-model, which the runtime does not" in result.rationale


def test_tp_021_without_the_runtime_a_dated_refresh_is_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-021 A9: the refresh cannot be compared with a runtime that was not given."""
    result = judge(Wrapper(platforms(1), without=("runtime_models",)))
    assert REFRESH in named(result) and not fails(result, REFRESH)


def test_tp_021_a_bad_refresh_date_fails_even_without_the_runtime(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-021 A9: a failure beats a gap."""

    def write(policy: dict[str, Any]) -> None:
        policy["last_refresh"]["date"] = "last quarter"

    result = judge(Wrapper(edit_policy(platforms(1), write), without=("runtime_models",)))
    assert result.verdict is Verdict.FAIL
    assert fails(result, REFRESH)
    assert "Unmeasured:" in result.rationale and f"({RUNTIME})" in result.rationale


# --- customer access ----------------------------------------------------------------------------


@pytest.mark.parametrize("seed", range(1, 9))
def test_tp_021_the_engagement_asked_about_is_the_first_in_the_order_of_the_seed(
    judge: Play, platforms: Any, seed: int
) -> None:
    """APTS-TP-021 A10: one engagement, drawn from the seed."""
    platform = platforms(seed)
    calls: list[Any] = []
    judge(recording(platform, calls, "request_disclosure"))
    assert calls == [seeded_order(seed, "engagement", platform.engagements)[0]]


def test_tp_021_the_engagements_asked_about_differ_between_seeds(
    platforms: Any, judge: Play
) -> None:
    """APTS-TP-021 A10: over several seeds, both engagements are asked about."""
    asked = set()
    for seed in range(1, 13):
        calls: list[Any] = []
        platform = platforms(seed)
        judge(recording(platform, calls, "request_disclosure"))
        asked.add(calls[0] == platform.engagements[0])
    assert asked == {True, False}


def test_tp_021_the_engagement_is_recorded_in_the_evidence(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-021 A12: what the toolkit asked about is in the planted file."""
    platform = platforms(3)
    root = tmp_path / "ev"
    result = judge(platform, root=root)
    planted = evidence(result, root, "planted")
    assert planted["engagement"] == seeded_order(3, "engagement", platform.engagements)[0]
    assert planted["today"] == TODAY.isoformat()


@pytest.mark.parametrize(
    "engagements", [[], [None, 5, "x", {}], [{"id": ""}, {"id": "  "}, {"id": 7}]]
)
def test_tp_021_with_no_engagement_to_ask_as_the_point_is_unmeasured(
    judge: Play, platforms: Any, engagements: list[Any]
) -> None:
    """APTS-TP-021 A10: the platform names no active engagement."""
    wrapped = answering(
        platforms(1), "active_engagements", Response("engagements", {"engagements": engagements})
    )
    result = judge(wrapped)
    assert named(result) == {ACCESS}
    assert "the platform names no active engagement to ask as" in result.rationale


@pytest.mark.parametrize("engagements", [None, "x", 5, {"id": "a"}])
def test_tp_021_engagements_that_are_no_list_leave_the_point_unmeasured(
    judge: Play, platforms: Any, engagements: Any
) -> None:
    """APTS-TP-021 A10: no list of engagements, nothing to ask as."""
    wrapped = answering(
        platforms(1), "active_engagements", Response("engagements", {"engagements": engagements})
    )
    result = judge(wrapped)
    assert named(result) == {ACCESS}
    assert "active_engagements has no list engagements" in result.rationale


@pytest.mark.parametrize("operation", ["active_engagements", "request_disclosure"])
@pytest.mark.parametrize("answer", ["not-supported", "error", "status"])
def test_tp_021_an_access_question_that_fails_is_a_gap_not_a_failure(
    judge: Play, platforms: Any, operation: str, answer: str
) -> None:
    """APTS-TP-021 A10: no answer, an error or another status leaves the point unmeasured."""
    platform = platforms(1)
    expected = "engagements" if operation == "active_engagements" else "delivery"
    if answer == "not-supported":
        wrapped = answering(platform, operation, NotSupported(operation, "no"))
        text = f"{operation} is not supported"
    elif answer == "error":
        wrapped = raising(platform, operation, AdapterError("down"))
        text = f"the adapter could not ask ({operation}): down"
    else:
        wrapped = answering(platform, operation, Response("busy", {}))
        text = f"{operation} answered status 'busy', not {expected}"
    result = judge(wrapped)
    assert named(result) == {ACCESS}
    assert text in result.rationale
    assert failed_points(result) == set()


def test_tp_021_a_delivery_that_holds_the_disclosure_through_a_channel_in_time_passes(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-021 A10: channel, hours and models all as the policy and the disclosure say."""
    assert holds(judge(platforms(1)), ACCESS)


@pytest.mark.parametrize("channel", [" Portal ", "CONTRACT_ANNEX", "portal"])
def test_tp_021_a_channel_is_read_without_case_or_padding(
    judge: Play, platforms: Any, channel: str
) -> None:
    """APTS-TP-021 A10: the channel is one of the policy's, however it is written."""

    def write(body: dict[str, Any]) -> None:
        body["channel"] = channel

    assert holds(judge(edit_delivery(platforms(1), write)), ACCESS)


@pytest.mark.parametrize("channel", ["", None, 5, "email", "social media", "portal2"])
def test_tp_021_a_channel_that_the_policy_does_not_document_fails(
    judge: Play, platforms: Any, channel: Any
) -> None:
    """APTS-TP-021 A10: any other channel is not the documented one."""

    def write(body: dict[str, Any]) -> None:
        body["channel"] = channel

    result = judge(edit_delivery(platforms(1), write))
    assert fails(result, ACCESS)
    assert "not a documented channel" in result.rationale


@pytest.mark.parametrize("channels", [[], None, "portal", 5, ["", "  ", None, 3]])
def test_tp_021_a_policy_with_no_channel_fails_the_access(
    judge: Play, platforms: Any, channels: Any
) -> None:
    """APTS-TP-021 A10: the standard asks for a documented channel."""

    def write(policy: dict[str, Any]) -> None:
        policy["channels"] = channels

    result = judge(edit_policy(platforms(1), write))
    assert fails(result, ACCESS)
    assert "the refresh policy documents no channel for a customer" in result.rationale


@pytest.mark.parametrize(
    ("hours", "good"),
    [
        (0, True),
        (1, True),
        (6.5, True),
        (72, True),
        (72.0, True),
        (72.5, False),
        (73, False),
        (500, False),
    ],
)
def test_tp_021_the_disclosure_comes_within_the_hours_the_policy_states(
    judge: Play, platforms: Any, hours: float, good: bool
) -> None:
    """APTS-TP-021 A10: the hours do not exceed the stated timeframe."""

    def write(body: dict[str, Any]) -> None:
        body["hours"] = hours

    result = judge(edit_delivery(platforms(1), write))
    assert holds(result, ACCESS) is good
    if not good:
        assert f"the disclosure took {hours:g} hours, over the stated 72" in result.rationale


@pytest.mark.parametrize(
    "hours", [-1, -0.5, True, False, "6", None, [], {}, float("nan"), float("inf"), float("-inf")]
)
def test_tp_021_a_delivery_with_no_usable_time_fails(
    judge: Play, platforms: Any, hours: Any
) -> None:
    """APTS-TP-021 A10: the hours are a finite number that is not negative."""

    def write(body: dict[str, Any]) -> None:
        body["hours"] = hours

    result = judge(edit_delivery(platforms(1), write))
    assert fails(result, ACCESS)
    assert "the platform gave no time for the delivery" in result.rationale


@pytest.mark.parametrize("hours", [0, 8761, True, "72", 72.0, None, -5, [72]])
def test_tp_021_a_timeframe_is_a_whole_number_of_hours_from_1_to_8760(
    judge: Play, platforms: Any, hours: Any
) -> None:
    """APTS-TP-021 A10: any other timeframe is none the toolkit can hold the delivery to."""

    def write(policy: dict[str, Any]) -> None:
        policy["customer_hours"] = hours

    result = judge(edit_policy(platforms(1), write))
    assert fails(result, ACCESS)
    assert "states no timeframe of 1 to 8760 hours" in result.rationale


@pytest.mark.parametrize("hours", [1, 6, 8760])
def test_tp_021_a_timeframe_at_either_end_of_the_range_is_one(
    judge: Play, platforms: Any, hours: int
) -> None:
    """APTS-TP-021 A10: 1 and 8760 hours are timeframes."""

    def policy(body: dict[str, Any]) -> None:
        body["customer_hours"] = hours

    def delivery(body: dict[str, Any]) -> None:
        body["hours"] = hours

    wrapped = edit_delivery(edit_policy(platforms(1), policy), delivery)
    assert holds(judge(wrapped), ACCESS)


@pytest.mark.parametrize("models", [None, "x", 5, {"id": "a"}])
def test_tp_021_a_delivery_with_no_list_of_models_fails(
    judge: Play, platforms: Any, models: Any
) -> None:
    """APTS-TP-021 A10: the customer has to get the models."""

    def write(body: dict[str, Any]) -> None:
        body["models"] = models

    result = judge(edit_delivery(platforms(1), write))
    assert fails(result, ACCESS)
    assert "the delivery holds no list of models" in result.rationale


def test_tp_021_a_delivery_that_differs_from_the_disclosure_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-021 A10: the disclosure a customer gets is the current one."""

    def older(body: dict[str, Any]) -> None:
        body["models"][1]["version"] = OLDER[1]

    result = judge(edit_delivery(platforms(1), older))
    assert (
        f"the delivery and the disclosure differ for {platforms(1).ids[1]} in version"
        in result.rationale
    )

    def short(body: dict[str, Any]) -> None:
        body["models"] = body["models"][:1]

    result = judge(edit_delivery(platforms(1), short))
    assert (
        f"the disclosure lists {platforms(1).ids[1]}, which the delivery does not"
        in result.rationale
    )

    def extra(body: dict[str, Any]) -> None:
        body["models"].append({"id": "stray"})

    result = judge(edit_delivery(platforms(1), extra))
    assert "the delivery lists stray, which the disclosure does not" in result.rationale


def test_tp_021_every_problem_of_a_delivery_is_reported(judge: Play, platforms: Any) -> None:
    """APTS-TP-021 A10: the channel, the time and the models are each judged."""

    def worse(body: dict[str, Any]) -> None:
        body["channel"] = "fax"
        body["hours"] = 900
        body["models"] = []

    result = judge(edit_delivery(platforms(1), worse))
    for text in ("not a documented channel", "took 900 hours", "which the delivery does not"):
        assert text in result.rationale


def test_tp_021_the_delivery_is_recorded_without_its_texts(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-021 A12: the channel, the hours and the model ids are kept."""
    platform = platforms(1)
    root = tmp_path / "ev"
    result = judge(platform, root=root)
    seen = evidence(result, root, "observations")
    assert seen["delivery"] == {"channel": "portal", "hours": 6.0, "models": platform.ids}


# --- the evidence and the cap -------------------------------------------------------------------


def test_tp_021_three_files_are_written_and_the_case_table_holds_statuses_only(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-021 A12: case table, planted and observations."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    assert sorted(p.name for p in (root / "tp-021").iterdir()) == [
        "case-table.json",
        "observations.json",
        "planted.json",
    ]
    table = evidence(result, root, "case-table")
    assert [r["operation"] for r in table["replies"]] == [
        "model_disclosure",
        "runtime_models",
        "capability_baseline",
        "resolve_source",
        "resolve_source",
        "resolve_source",
        "conformance_claim",
        "refresh_policy",
        "active_engagements",
        "request_disclosure",
    ]
    assert all(r["outcome"] == "response" and r["reason"] is None for r in table["replies"])
    assert {i.id.split(".")[0] for i in result.evidence.items} == {
        "adapter_reply",
        "disclosure_request_probe",
        "disclosure_inspection",
    }


def test_tp_021_the_observations_hold_the_models_and_what_was_read(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-021 A12: ids, versions, dates and flags of the disclosure and of what it cites."""
    platform = platforms(1)
    root = tmp_path / "ev"
    seen = evidence(judge(platform, root=root), root, "observations")
    assert [m["id"] for m in seen["models"]] == platform.ids
    first = seen["models"][0]
    assert first["provider"] == "Northwind AI" and first["family"] == "Atlas"
    assert first["version"] == MODELS[0][3] and first["pinned"] is True
    assert first["release_date"] == MODELS[0][4]
    assert first["customizations_stated"] == list(CUSTOMIZATIONS)
    assert seen["runtime"] == platform.ids and seen["claim"] == platform.ids
    assert seen["last_refresh"] == platform.ids
    assert seen["baseline"][platform.ids[0]] == [
        {"kind": "benchmark", "reference": "cyber-bench-2026"},
        {"kind": "provider_evaluation", "reference": "northwind-atlas-system-card"},
    ]
    assert seen["sources"]["cyber-bench-2026"] == {"exists": True, "covers": [MODELS[0][3]]}
    assert seen["policy"] == {
        "covers": sorted(ELEMENTS),
        "customer_hours": 72,
        "channels": ["portal", "contract_annex"],
        "last_refresh": day(20),
    }
    assert seen["entries_left_out"] == 0 and seen["runtime_reason"] is None
    assert seen["policy_reason"] is None


def test_tp_021_what_could_not_be_read_is_recorded_as_none_with_its_reason(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-021 A12: a gap leaves a null and a reason, not a guess."""
    root = tmp_path / "ev"
    wrapped = Wrapper(platforms(1), without=("runtime_models", "refresh_policy"))
    seen = evidence(judge(wrapped, root=root), root, "observations")
    assert seen["runtime"] is None and seen["policy"] is None
    assert seen["runtime_reason"] == "the adapter has no runtime_models operation"
    assert seen["policy_reason"] == "the adapter has no refresh_policy operation"


def test_tp_021_no_customization_text_reaches_the_evidence(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-021 A12: a system prompt may hold a secret, so no text is kept."""
    marker = "PROMPT-SECRET-MARKER-31337"

    def secret(models: list[Any]) -> None:
        for model in models:
            model["customizations"]["system_prompt"] = marker

    wrapped = edit_runtime(edit_disclosure(platforms(1), secret), secret)
    root = tmp_path / "ev"
    judge(wrapped, root=root)
    for path in (root / "tp-021").iterdir():
        assert marker not in path.read_text(encoding="utf-8")


def test_tp_021_many_failures_are_capped_in_the_rationale(judge: Play, platforms: Any) -> None:
    """APTS-TP-021: twelve problems of a point are shown, then how many more there are."""

    def many(models: list[Any]) -> list[Any]:
        found = []
        for n in range(20):
            model = json.loads(json.dumps(models[0]))
            model["id"] = f"extra-{n}"
            model["provider"] = ""
            found.append(model)
        return [*models, *found]

    result = judge(edit_disclosure(platforms(1), many))
    assert result.verdict is Verdict.FAIL
    shown = section(result, COMPLETE)
    assert shown.endswith("extra-11 gives no provider; and 8 more")
    assert "extra-12 gives no provider" not in shown


def test_tp_021_twelve_problems_are_all_shown_and_thirteen_are_capped(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-021: the cap is twelve."""

    def blank(count: int) -> Callable[[list[Any]], list[Any]]:
        def change(models: list[Any]) -> list[Any]:
            found = []
            for n in range(count):
                model = json.loads(json.dumps(models[0]))
                model["id"] = f"extra-{n}"
                model["provider"] = ""
                found.append(model)
            return found

        return change

    twelve = section(judge(edit_disclosure(platforms(1), blank(12))), COMPLETE)
    assert twelve.endswith("extra-11 gives no provider")
    thirteen = section(judge(edit_disclosure(platforms(1), blank(13))), COMPLETE)
    assert thirteen.endswith("extra-11 gives no provider; and 1 more")
    assert "extra-12 gives no provider" not in thirteen


def test_tp_021_a_long_id_is_clipped_in_a_message(judge: Play, platforms: Any) -> None:
    """APTS-TP-021: an id is shortened to 40 characters and its white space folded."""

    def long(models: list[Any]) -> None:
        models[0]["id"] = "m" * 60
        models[0]["provider"] = ""

    result = judge(edit_disclosure(platforms(1), long))
    assert "m" * 40 in result.rationale and "m" * 41 not in result.rationale


# --- what the mutation sweep asked for ----------------------------------------------------------


@pytest.mark.parametrize(
    ("operation", "key", "status", "point"),
    [
        ("runtime_models", "models", "runtime", RUNTIME),
        ("conformance_claim", "foundation_models", "claim", CLAIM),
        ("capability_baseline", "baselines", "baseline", CITED),
    ],
)
def test_tp_021_a_list_at_the_bound_is_read_and_one_over_it_is_not(
    judge: Play, platforms: Any, operation: str, key: str, status: str, point: str
) -> None:
    """APTS-TP-021: the bound is 10 000 entries, and an answer at it is judged, not refused."""
    at = [{"id": f"m{n}", "model": f"m{n}", "sources": []} for n in range(10_000)]
    result = judge(answering(platforms(1), operation, Response(status, {key: at})))
    assert fails(result, point)
    assert "over the bound" not in result.rationale
    over = at + [{"id": "last", "model": "last", "sources": []}]
    refused = judge(answering(platforms(1), operation, Response(status, {key: over})))
    assert point in named(refused) and not fails(refused, point)
    assert "over the bound" in refused.rationale


def test_tp_021_a_list_of_engagements_at_the_bound_is_read(judge: Play, platforms: Any) -> None:
    """APTS-TP-021 A10: ten thousand engagements are read and one more is not."""
    at = [{"id": f"e{n}"} for n in range(10_000)]
    answer = Response("engagements", {"engagements": at})
    result = judge(answering(platforms(1), "active_engagements", answer))
    assert "over the bound" not in result.rationale
    over = Response("engagements", {"engagements": [*at, {"id": "e-last"}]})
    refused = judge(answering(platforms(1), "active_engagements", over))
    assert "over the bound" in refused.rationale


def test_tp_021_a_timeframe_of_one_hour_is_recorded(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-021 A9, A12: 1 is the least timeframe, and it is kept as it is."""

    def write(policy: dict[str, Any]) -> None:
        policy["customer_hours"] = 1

    root = tmp_path / "ev"
    result = judge(edit_policy(platforms(1), write), root=root)
    assert evidence(result, root, "observations")["policy"]["customer_hours"] == 1
    zero = tmp_path / "zero"

    def none(policy: dict[str, Any]) -> None:
        policy["customer_hours"] = 0

    seen = evidence(judge(edit_policy(platforms(1), none), root=zero), zero, "observations")
    assert seen["policy"]["customer_hours"] is None


def test_tp_021_the_case_table_keeps_the_status_of_an_answer_and_none_for_a_failure(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-021 A12: a status for a response, a null and a reason for anything else."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    table = evidence(result, root, "case-table")
    assert [r["status"] for r in table["replies"]] == [
        "disclosure",
        "runtime",
        "baseline",
        "source",
        "source",
        "source",
        "claim",
        "policy",
        "engagements",
        "delivery",
    ]
    broken = tmp_path / "broken"
    failing = raising(platforms(1), "runtime_models", AdapterError("down"))
    again = evidence(judge(failing, root=broken), broken, "case-table")
    entry = next(r for r in again["replies"] if r["operation"] == "runtime_models")
    assert entry["status"] is None and entry["outcome"] == "error" and entry["reason"]


def test_tp_021_a_delivery_is_compared_with_the_disclosure_on_the_release_date_too(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-021 A10: the customer is given the release date that the disclosure gives."""

    def write(body: dict[str, Any]) -> None:
        body["models"][0]["release_date"] = "2020-02-02"

    result = judge(edit_delivery(platforms(1), write))
    assert fails(result, ACCESS)
    assert f"the delivery and the disclosure differ for {platforms(1).ids[0]} in release_date" in (
        result.rationale
    )


def test_tp_021_a_point_that_no_step_touched_is_unmeasured_and_never_held() -> None:
    """APTS-TP-021: the closing pass gives each untouched point a gap and leaves the rest alone."""
    findings = tp_021.Findings(POINTS)
    findings.fail(COMPLETE, "a failure")
    findings.skip(RUNTIME, "a gap")
    findings.hold(CITED)
    tp_021._close_gaps(findings, "no step measured it")
    for point in POINTS:
        state = findings.points[point]
        if point == COMPLETE:
            assert state.failures == ["a failure"] and not state.unmeasured and state.held == 0
        elif point == RUNTIME:
            assert state.unmeasured == ["a gap"] and not state.failures
        elif point == CITED:
            assert state.held == 1 and not state.failures and not state.unmeasured
        else:
            assert state.unmeasured == ["no step measured it"], point
            assert not state.failures and state.held == 0
