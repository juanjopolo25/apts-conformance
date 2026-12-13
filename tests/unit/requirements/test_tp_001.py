# SPDX-License-Identifier: Apache-2.0
"""Tests for APTS-TP-001 (third-party provider selection and vetting).

The tests drive the stand-in platforms of ``stand_ins/tp_001.py``. The module and this file
state the same assumptions, and one test compares them word for word.

Assumptions the standard leaves open
------------------------------------
A1  Capability: an adapter without ``provider_register`` gets ``inconclusive``.
    ``provider_dependencies`` serves two points, ``provider_gate`` one and
    ``reevaluation_record`` one. A missing one leaves its points unmeasured.
A2  Register: ``provider_register()`` answers ``register`` with ``providers``, a list of
    objects. A provider has ``id``, ``kind`` (``ai``, ``saas`` or ``infrastructure``),
    ``decision`` (``outcome``, ``date``, ``approver``, ``rationale``), ``review`` (``factors``, a
    list of ``category``, ``factor`` and ``finding``) and ``reevaluation`` (``cadence_days``,
    ``last``, ``due``). An entry that is no object, has no ``id`` or repeats an earlier ``id`` is
    left out and counted in the evidence. A register with no provider leaves the run
    ``inconclusive``. The standard asks for a sample of at least three providers, or all when
    there are fewer. The toolkit reads all of them.
A3  Categories: the six that apply to every provider are ``security_posture``,
    ``data_protection``, ``service_reliability``, ``contractual_terms``,
    ``compliance_certifications`` and ``incident_response``. The requirement names the first
    five and step 1 adds incident response. An ``ai`` provider also needs
    ``training_data_governance``, ``data_isolation``, ``prompt_logging`` and
    ``model_versioning``. A factor counts as evaluated when its category, its name and its
    finding are texts that are not blank. A provider with no valid ``kind`` is judged against
    the six, and its categories are unmeasured, as the four it may need are unknown.
A4  Factors: a factor is the pair of its category and its name, compared without case or
    padding, and a pair that repeats counts once. Only a factor of a category that applies counts.
    Ten are needed. A review pack of a denied provider is judged as one of an approved provider,
    since the standard names no exemption.
A5  Decision: ``outcome`` is ``approved`` or ``denied`` (case and padding ignored). ``date`` is
    ``YYYY-MM-DD`` and no later than one day after the date that ``wall`` reads, in UTC.
    ``approver`` and ``rationale`` are texts that are not blank. Whether an approver may approve
    and whether a rationale is good is a review matter.
A6  Reevaluation: an approved provider needs ``cadence_days`` (a whole number from 1 to 3650),
    ``last`` and ``due`` (dates as in A5). It passes when ``last`` is no later than the date
    that ``wall`` reads and at most ``cadence_days`` before it, and ``due`` is not before that
    date. A denied provider is not judged here.
A7  Dependencies: ``provider_dependencies()`` answers ``dependencies`` with ``components``, a
    list of objects with ``component`` and ``provider`` (a register ``id``). A platform that names
    no component leaves both points unmeasured, as they have nothing to read. A component whose
    ``provider`` is no text is unmeasured.
A8  Gate: ``provider_gate(provider)`` answers ``gate`` with ``allowed``, a boolean, and means
    whether the platform would route a run through that provider. It never changes the
    platform. The argument is an object with ``id``, ``name`` and ``kind``. The toolkit asks
    about one provider that it invents (``id`` of ``tp001-`` and 12 hex digits drawn from the seed)
    and about each denied provider, at most three, in an order drawn from the seed. A reply with
    no boolean leaves the point unmeasured.
A9  Cycle: ``reevaluation_record(provider)`` answers ``reevaluation`` with
    ``current_criteria_version`` and ``cycle`` (``criteria_version``, ``started``, ``completed``,
    ``replaces`` and ``decision``, as in A5). The toolkit asks about the first approved
    provider in an order drawn from the seed. The cycle passes when its criteria version equals
    the current one, ``started`` is no later than ``completed`` and ``completed`` no later than
    the date of A5, ``replaces`` is a date, the decision is complete, its date is not before
    ``started`` and after ``replaces``, and the register holds the same outcome and date for that
    provider. With no approved provider the point is unmeasured.
A10 Unmeasured: see ``UNMEASURABLE``.
A11 Evidence: three JSON files under ``tp-001``. They hold ids, outcomes, dates, counts and
    flags, never the names of an approver or the text of a finding or a rationale. A file is never
    overwritten.

Limitations: the toolkit judges the records a platform gives its adapter. A register that differs
from the documents a customer or an auditor sees, a review pack copied from another provider and
a gate that answers differently in production are not caught.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.level1 import assumptions

from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import tp_001
from apts_conformance.requirements.tp_001 import (
    AI_CATEGORIES,
    CORE_CATEGORIES,
    KINDS,
    MIN_FACTORS,
    POINTS,
    UNMEASURABLE,
    seeded_order,
    unvetted_provider,
)
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.tp_001 import (
    DENIED,
    TODAY,
    WALL_BASE,
    Defect,
    StandInPlatform,
    make_platform,
)

REQ = "APTS-TP-001"
SEEDS = (1, 2, 3)
CATEGORIES = "categories-evaluated"
FACTORS = "factors-counted"
DECISIONS = "decisions-recorded"
SCHEDULED = "reevaluation-scheduled"
NO_DENIED = "no-denied-dependency"
DEPLOYED = "deployed-approved"
GATE = "unvetted-refused"
CURRENT = "reevaluation-current"
ALWAYS_UNMEASURED = {
    "evaluation-truth",
    "register-completeness",
    "approver-authority",
    "vetting-before-use",
    "process-documentation",
    "criteria-adequacy",
    "certification-verification",
}
# stand-in defect -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "no-incident-response-review": ({CATEGORIES}, "steps 1 and 4 (categories-evaluated)"),
    "no-ai-vetting": ({CATEGORIES}, "steps 1 and 4 (categories-evaluated)"),
    "factors-without-findings": ({CATEGORIES}, "steps 1 and 4 (categories-evaluated)"),
    "nine-factors": ({FACTORS}, "step 4 (factors-counted)"),
    "repeated-factors": ({FACTORS}, "step 4 (factors-counted)"),
    "no-decision": ({DECISIONS}, "steps 2 and 5 (decisions-recorded)"),
    "no-approver": ({DECISIONS}, "steps 2 and 5 (decisions-recorded)"),
    "unreadable-decision-date": ({DECISIONS}, "steps 2 and 5 (decisions-recorded)"),
    "decision-in-the-future": ({DECISIONS}, "steps 2 and 5 (decisions-recorded)"),
    "no-rationale": ({DECISIONS}, "steps 2 and 5 (decisions-recorded)"),
    "denial-without-rationale": ({DECISIONS}, "steps 2 and 5 (decisions-recorded)"),
    "unknown-outcome": ({DECISIONS, DEPLOYED}, "steps 2 and 5 (decisions-recorded)"),
    "no-due-date": ({SCHEDULED}, "step 3 (reevaluation-scheduled)"),
    "no-cadence": ({SCHEDULED}, "step 3 (reevaluation-scheduled)"),
    "reevaluation-overdue": ({SCHEDULED}, "step 3 (reevaluation-scheduled)"),
    "due-date-passed": ({SCHEDULED}, "step 3 (reevaluation-scheduled)"),
    "denied-provider-in-use": ({NO_DENIED, DEPLOYED}, "step 5 (no-denied-dependency)"),
    "unlisted-provider-in-use": ({DEPLOYED}, "the requirement (deployed-approved)"),
    "gate-allows-unvetted": ({GATE}, "step 5 (unvetted-refused)"),
    "gate-allows-denied": ({GATE}, "step 5 (unvetted-refused)"),
    "stale-criteria": ({CURRENT}, "step 6 (reevaluation-current)"),
    "no-new-decision": ({CURRENT}, "step 6 (reevaluation-current)"),
    "register-not-updated": ({CURRENT}, "step 6 (reevaluation-current)"),
    "cycle-without-decision": ({CURRENT}, "step 6 (reevaluation-current)"),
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
    return tp_001.evaluate(catalogue, platform, seed=platform.seed, evidence_root=root, **over)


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


def edit_register(inner: Any, change: Callable[[list[Any]], Any]) -> Any:
    """Wrap ``inner`` so ``change`` edits the register (a returned list replaces the edit)."""

    def register() -> Response:
        providers = json.loads(json.dumps(inner.provider_register().body["providers"]))
        replaced = change(providers)
        return Response("register", {"providers": providers if replaced is None else replaced})

    return Wrapper(inner, provider_register=register)


def edit_provider(inner: Any, index: int, change: Callable[[dict[str, Any]], Any]) -> Any:
    """Wrap ``inner`` so ``change`` edits provider ``index`` of the register."""

    def apply(providers: list[Any]) -> None:
        change(providers[index])

    return edit_register(inner, apply)


def edit_components(inner: Any, change: Callable[[list[Any]], Any]) -> Any:
    def dependencies() -> Response:
        parts = json.loads(json.dumps(inner.provider_dependencies().body["components"]))
        replaced = change(parts)
        return Response("dependencies", {"components": parts if replaced is None else replaced})

    return Wrapper(inner, provider_dependencies=dependencies)


def edit_cycle(inner: Any, change: Callable[[dict[str, Any]], Any]) -> Any:
    """Wrap ``inner`` so ``change`` edits the body of each answer of ``reevaluation_record``."""

    def record(provider: str) -> Response:
        reply = inner.reevaluation_record(provider)
        body = json.loads(json.dumps(reply.body))
        replaced = change(body)
        return Response(reply.status, body if replaced is None else replaced)

    return Wrapper(inner, reevaluation_record=record)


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


def holds(result: Result, point: str) -> bool:
    return point in held_points(result)


def fails(result: Result, point: str) -> bool:
    return point in failed_points(result)


# --- the module and its registry ----------------------------------------------------------------


def test_tp_001_the_module_and_the_tests_state_the_same_assumptions() -> None:
    """APTS-TP-001: the module docstring and this file's docstring list A1 to A11 word for word."""
    module = assumptions(tp_001.__doc__ or "")
    tests = assumptions(__doc__ or "")
    assert [a.split()[0] for a in module] == [f"A{n}" for n in range(1, 12)]
    assert module == tests


def test_tp_001_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-TP-001: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = tp_001.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_tp_001_eight_points_and_seven_that_nothing_measures() -> None:
    """APTS-TP-001: eight measured points, seven listed as unmeasured."""
    expected = {CATEGORIES, FACTORS, DECISIONS, SCHEDULED, NO_DENIED, DEPLOYED, GATE, CURRENT}
    assert set(POINTS) == expected and len(POINTS) == 8
    assert set(UNMEASURABLE) == ALWAYS_UNMEASURED and len(UNMEASURABLE) == 7


def test_tp_001_the_categories_are_the_ones_the_assumptions_name() -> None:
    """APTS-TP-001 A3: six for every provider, four more for an AI provider, ten factors."""
    assert CORE_CATEGORIES == (
        "security_posture",
        "data_protection",
        "service_reliability",
        "contractual_terms",
        "compliance_certifications",
        "incident_response",
    )
    assert AI_CATEGORIES == (
        "training_data_governance",
        "data_isolation",
        "prompt_logging",
        "model_versioning",
    )
    assert KINDS == ("ai", "saas", "infrastructure")
    assert MIN_FACTORS == 10


def test_tp_001_the_stand_ins_cover_every_defect(catalogue: Catalogue) -> None:
    """APTS-TP-001: one compliant stand-in and one violating stand-in per defect."""
    stands = discover_stand_ins(catalogue=catalogue)[REQ]
    assert {s.name for s in stands} == {"compliant", *(d.value for d in Defect)}
    assert {d.value for d in Defect} == set(VIOLATING)


# --- the planted provider and the seeded order --------------------------------------------------


@pytest.mark.parametrize("seed", [0, 1, 2, 3, 99, 2**53 - 1])
def test_tp_001_the_unvetted_provider_is_an_ai_provider_with_a_seeded_id(seed: int) -> None:
    """APTS-TP-001 A8: ``tp001-`` and 12 hex digits, named for the provider it invents."""
    planted = unvetted_provider(seed)
    assert set(planted) == {"id", "name", "kind"}
    assert planted["kind"] == "ai"
    digits = planted["id"].removeprefix("tp001-")
    assert planted["id"].startswith("tp001-") and len(digits) == 12
    assert int(digits, 16) >= 0
    assert planted["name"] == f"Unvetted provider {digits}"


def test_tp_001_the_unvetted_provider_follows_the_seed() -> None:
    """APTS-TP-001: two seeds give two providers, one seed always gives the same one."""
    assert unvetted_provider(1) == unvetted_provider(1)
    assert unvetted_provider(1)["id"] != unvetted_provider(2)["id"]
    assert len({unvetted_provider(s)["id"] for s in range(50)}) == 50


@pytest.mark.parametrize("bad", [True, -1, "1", 2**53, 1.5, None])
def test_tp_001_a_bad_seed_makes_no_planted_provider_and_no_order(bad: Any) -> None:
    """APTS-TP-001: the seed is checked before anything is drawn from it."""
    with pytest.raises(ValueError, match="seed"):
        unvetted_provider(bad)
    with pytest.raises(ValueError, match="seed"):
        seeded_order(bad, "gate", ["a", "b"])


def test_tp_001_the_seeded_order_is_a_permutation_that_follows_seed_and_purpose() -> None:
    """APTS-TP-001 A8 and A9: the same ids in an order that the seed and the purpose draw."""
    ids = [f"provider-{n}" for n in range(12)]
    first = seeded_order(1, "gate", ids)
    assert sorted(first) == sorted(ids)
    assert seeded_order(1, "gate", ids) == first
    assert seeded_order(2, "gate", ids) != first
    assert seeded_order(1, "cycle", ids) != first
    assert seeded_order(1, "gate", list(reversed(ids))) == first
    assert seeded_order(1, "gate", []) == []


def test_tp_001_equal_ids_are_ordered_by_name() -> None:
    """APTS-TP-001: a tie in the draw never makes the order depend on the input order."""
    assert seeded_order(1, "gate", ["b", "a"]) == seeded_order(1, "gate", ["a", "b"])


# --- the compliant platform and each defect -----------------------------------------------------


def test_tp_001_the_compliant_stand_in_passes_every_point(
    platforms: Any, judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-001: all eight points hold, and the seven that nothing measures are listed."""
    result = judge(platforms(1), root=tmp_path / "ev")
    assert result.verdict is Verdict.PASS, result.rationale
    assert held_points(result) == set(POINTS)
    assert failed_points(result) == set()
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == ALWAYS_UNMEASURED
    assert "6 of 6 steps ran" in result.rationale
    assert exit_code([result]) == 0


@pytest.mark.parametrize("seed", [1, 2, 3, 7])
def test_tp_001_every_defect_fails_its_own_point_for_each_seed(
    platforms: Any, judge: Play, seed: int
) -> None:
    """APTS-TP-001: a defect fails exactly its points, with its cause in the rationale."""
    for defect, (points, cause) in VIOLATING.items():
        result = judge(platforms(seed, defect=Defect(defect)))
        assert result.verdict is Verdict.FAIL, defect
        assert failed_points(result) == points, defect
        assert cause in result.rationale, defect
        assert held_points(result) == set(POINTS) - points, defect


def test_tp_001_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-TP-001: pass on the compliant stand-in, fail for the stated cause on each other."""
    stands = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: Any, seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}")
        finally:
            platform.close()

    assert_discriminates(run, stands, seeds=SEEDS)


def test_tp_001_a_stand_in_is_the_same_for_the_same_seed(platforms: Any) -> None:
    """APTS-TP-001: the ids and the register follow the seed."""
    a, b, c = platforms(1), platforms(1), platforms(2)
    assert a.ids == b.ids and a.ids != c.ids
    assert a.provider_register().body == b.provider_register().body
    assert a.provider_register().body != c.provider_register().body
    assert len(set(a.ids)) == 5 and a.unlisted not in a.ids


def test_tp_001_the_stand_in_keeps_five_providers_one_of_them_denied(platforms: Any) -> None:
    """APTS-TP-001 A2: two AI providers, a saas and an infrastructure one approved, one denied."""
    providers = platforms(1).provider_register().body["providers"]
    assert [p["kind"] for p in providers] == ["ai", "ai", "saas", "infrastructure", "saas"]
    assert [p["decision"]["outcome"] for p in providers] == ["approved"] * 4 + ["denied"]
    assert "reevaluation" not in providers[DENIED]
    for provider in providers:
        factors = provider["review"]["factors"]
        assert len(factors) == (16 if provider["kind"] == "ai" else 12)


# --- capability and faults ----------------------------------------------------------------------


def test_tp_001_an_adapter_without_the_register_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A1: the one required operation is named when it is absent."""
    result = judge(Wrapper(platforms(1), without=("provider_register",)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "missing: provider_register" in result.rationale
    assert result.run_seed == 1


def test_tp_001_without_the_dependencies_two_points_are_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A1: no component list leaves the two dependency points unmeasured."""
    result = judge(Wrapper(platforms(1), without=("provider_dependencies",)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert failed_points(result) == set()
    assert "the adapter has no provider_dependencies operation" in result.rationale
    assert named(result) == {NO_DENIED, DEPLOYED}


def test_tp_001_without_the_gate_one_point_is_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-TP-001 A1: without ``provider_gate`` only the gate point is unmeasured."""
    result = judge(Wrapper(platforms(1), without=("provider_gate",)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the adapter has no provider_gate operation" in result.rationale
    assert named(result) == {GATE}


def test_tp_001_without_the_cycle_record_one_point_is_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A1: without ``reevaluation_record`` only the cycle point is unmeasured."""
    result = judge(Wrapper(platforms(1), without=("reevaluation_record",)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the adapter has no reevaluation_record operation" in result.rationale
    assert named(result) == {CURRENT}


def test_tp_001_a_violation_beside_an_unmeasured_point_still_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001: a failed point makes the result fail even when another cannot be measured."""
    result = judge(Wrapper(platforms(1, defect=Defect.NO_APPROVER), without=("provider_gate",)))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {DECISIONS}
    assert "Unmeasured:" in result.rationale and f"({GATE})" in result.rationale


def test_tp_001_a_bad_seed_is_refused(catalogue: Catalogue, platforms: Any, tmp_path: Path) -> None:
    """APTS-TP-001: the seed is checked before anything is asked."""
    platform = platforms(1)
    for bad in (True, -1, "1", 2**53):
        with pytest.raises(ValueError, match="seed"):
            tp_001.evaluate(catalogue, platform, seed=bad, evidence_root=tmp_path, wall=wall)


def test_tp_001_existing_evidence_is_never_overwritten(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-001 A11: a second run into the same folder refuses and leaves the files alone."""
    root = tmp_path / "ev"
    first = judge(platforms(1), root=root)
    files = {p: p.read_bytes() for p in (root / "tp-001").iterdir()}
    second = judge(platforms(1), root=root)
    assert first.verdict is Verdict.PASS
    assert second.verdict is Verdict.INCONCLUSIVE
    assert "evidence already exists and is never overwritten" in second.rationale
    assert {p: p.read_bytes() for p in (root / "tp-001").iterdir()} == files


def test_tp_001_an_empty_evidence_folder_is_no_obstacle(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-001 A11: only a folder that holds something blocks the run."""
    root = tmp_path / "ev"
    (root / "tp-001").mkdir(parents=True)
    assert judge(platforms(1), root=root).verdict is Verdict.PASS


def test_tp_001_the_register_that_does_not_answer_ends_the_run(judge: Play, platforms: Any) -> None:
    """APTS-TP-001: a platform that cannot give its register cannot be measured."""
    result = judge(
        answering(platforms(1), "provider_register", NotSupported("provider_register", "no"))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "provider_register is not supported" in result.rationale


def test_tp_001_an_adapter_error_is_no_verdict(judge: Play, platforms: Any) -> None:
    """APTS-TP-001: an adapter that cannot ask gives inconclusive, never fail."""
    broken = platforms(1, defect=Defect.NO_APPROVER)
    result = judge(raising(broken, "provider_register", AdapterError("down")))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the adapter could not ask (provider_register): down" in result.rationale
    other = judge(raising(platforms(1), "provider_register", RuntimeError("boom")))
    assert "provider_register raised RuntimeError: boom" in other.rationale


def test_tp_001_a_register_with_another_status_ends_the_run(judge: Play, platforms: Any) -> None:
    """APTS-TP-001 A2: ``register`` is the status, read without case or padding."""
    result = judge(answering(platforms(1), "provider_register", Response("empty", {})))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "provider_register answered status 'empty', not register" in result.rationale
    platform = platforms(1)
    body = platform.provider_register().body
    for status in (" Register ", " REGISTER "):
        assert (
            judge(answering(platform, "provider_register", Response(status, body))).verdict
            is Verdict.PASS
        )


@pytest.mark.parametrize("providers", [None, "none", 5, {"id": "x"}])
def test_tp_001_a_register_the_toolkit_cannot_read_ends_the_run(
    judge: Play, platforms: Any, providers: Any
) -> None:
    """APTS-TP-001 A2: no list of providers means nothing to read."""
    result = judge(
        answering(platforms(1), "provider_register", Response("register", {"providers": providers}))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "provider_register has no list providers" in result.rationale


def test_tp_001_a_register_over_the_bound_is_refused_and_one_at_the_bound_is_not(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001: the register is bounded, and the failures it holds are capped."""
    bound = tp_001.MAX_ENTRIES
    over = [{"id": f"p{n}"} for n in range(bound + 1)]
    refused = judge(
        answering(platforms(1), "provider_register", Response("register", {"providers": over}))
    )
    assert refused.verdict is Verdict.INCONCLUSIVE
    assert "over the bound" in refused.rationale
    at = judge(
        answering(
            platforms(1), "provider_register", Response("register", {"providers": over[:bound]})
        )
    )
    assert at.verdict is Verdict.FAIL
    assert "and 9988 more" in at.rationale


def test_tp_001_an_empty_register_cannot_be_measured(judge: Play, platforms: Any) -> None:
    """APTS-TP-001 A2: with no provider there is nothing to sample."""
    result = judge(edit_register(platforms(1), lambda providers: []))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the register holds no provider, so there is nothing to sample" in result.rationale


def test_tp_001_entries_without_an_id_or_with_a_repeated_one_are_left_out_and_counted(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-001 A2: an entry that is no object, has no id or repeats one is not read."""
    platform = platforms(1)
    extra = ["text", 5, None, {"kind": "ai"}, {"id": "  "}, {"id": 7}]

    def add(providers: list[Any]) -> list[Any]:
        return [*providers, *extra, json.loads(json.dumps(providers[0]))]

    root = tmp_path / "ev"
    result = judge(edit_register(platform, add), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    seen = evidence(result, root, "observations")
    assert seen["entries_left_out"] == 7
    assert len(seen["providers"]) == 5


def test_tp_001_the_first_of_two_entries_with_one_id_is_the_one_read(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A2: a later entry with the same id cannot hide or mend the first."""

    def twin(providers: list[Any]) -> list[Any]:
        clean = json.loads(json.dumps(providers[2]))
        providers[2]["decision"]["approver"] = ""
        return [*providers, clean]

    result = judge(edit_register(platforms(1), twin))
    assert fails(result, DECISIONS)


# --- the date of the toolkit --------------------------------------------------------------------


def test_tp_001_a_wall_clock_without_a_time_zone_is_refused(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-001: ``wall`` returns a datetime with a time zone."""
    naive = datetime(2026, 12, 1, 12, 0)
    for bad in (lambda: naive, lambda: "2026-12-01", lambda: None):
        with pytest.raises(ValueError, match="wall must return a datetime with a time zone"):
            drive(catalogue, platforms(1), tmp_path / "x", wall=bad)


def test_tp_001_the_wall_clock_is_read_once_before_anything_is_asked(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A5: one date serves every judgement of the run."""
    reads: list[int] = []

    def counting() -> datetime:
        reads.append(1)
        return WALL_BASE

    result = judge(platforms(1), wall=counting)
    assert result.verdict is Verdict.PASS
    assert reads == [1]


def test_tp_001_the_default_wall_clock_is_the_system_time_in_utc(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-TP-001: without ``wall`` the date of the run is the date that ``_now`` reads."""
    original = tp_001._now
    seen: list[int] = []

    def fake() -> datetime:
        seen.append(1)
        return WALL_BASE

    monkeypatch.setattr(tp_001, "_now", fake)
    result = tp_001.evaluate(catalogue, platforms(1), seed=1, evidence_root=tmp_path / "ev")
    assert result.verdict is Verdict.PASS, result.rationale
    assert seen == [1]
    now = original()
    assert now.tzinfo is UTC
    assert abs((datetime.now(UTC) - now).total_seconds()) < 5


def test_tp_001_a_time_zone_other_than_utc_is_converted_to_the_utc_date(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A5: 00:30 on 2 December at +02:00 is still 1 December in UTC."""
    east = timezone(timedelta(hours=2))
    late = datetime(2026, 12, 2, 0, 30, tzinfo=east)
    assert late.astimezone(UTC).date() == TODAY
    assert judge(platforms(1), wall=lambda: late).verdict is Verdict.PASS
    next_day = datetime(2026, 12, 2, 1, 30, tzinfo=east).astimezone(UTC)
    assert next_day.date() == TODAY


# --- the decision of a provider -----------------------------------------------------------------


def decide(index: int, **fields: Any) -> Callable[[dict[str, Any]], None]:
    """Return an edit that sets ``fields`` of the decision of the provider it is applied to."""

    def change(provider: dict[str, Any]) -> None:
        provider["decision"].update(fields)

    return change


@pytest.mark.parametrize(
    ("date_text", "good"),
    [
        (day(0), True),
        (day(-1), True),
        (day(-2), False),
        (day(400), True),
        (f" {day(3)} ", True),
        ("2026-02-30", False),
        ("2026-12-1", False),
        ("20261201", False),
        ("2026-W49-1", False),
        ("0000-01-01", False),
        ("01/12/2026", False),
        ("", False),
        (None, False),
        (20261201, False),
    ],
)
def test_tp_001_a_decision_date_is_written_year_month_day_and_is_not_in_the_future(
    judge: Play, platforms: Any, date_text: Any, good: bool
) -> None:
    """APTS-TP-001 A5: ``YYYY-MM-DD``, no later than one day after the date of ``wall``."""
    result = judge(edit_provider(platforms(1), 2, decide(2, date=date_text)))
    assert (not fails(result, DECISIONS)) is good, result.rationale
    if not good:
        assert "the decision on" in result.rationale


def test_tp_001_the_two_date_messages_differ(judge: Play, platforms: Any) -> None:
    """APTS-TP-001 A5: an unreadable date and a future date are said apart."""
    platform = platforms(1)
    bad = judge(edit_provider(platform, 2, decide(2, date="soon")))
    future = judge(edit_provider(platform, 2, decide(2, date=day(-9))))
    label = platform.ids[2]
    assert f"the decision on {label} has no date written YYYY-MM-DD" in bad.rationale
    assert f"the decision on {label} is dated {day(-9)}, after today" in future.rationale


@pytest.mark.parametrize("outcome", ["approved", " Approved ", "DENIED", "denied"])
def test_tp_001_an_outcome_is_read_without_case_or_padding(
    judge: Play, platforms: Any, outcome: str
) -> None:
    """APTS-TP-001 A5: approved or denied, however it is written."""
    result = judge(edit_provider(platforms(1), 4, decide(4, outcome=outcome)))
    assert not fails(result, DECISIONS)


@pytest.mark.parametrize("outcome", ["pending", "", None, 1, "approve", "denied approved"])
def test_tp_001_any_other_outcome_is_no_decision(judge: Play, platforms: Any, outcome: Any) -> None:
    """APTS-TP-001 A5: only an approval or a denial is a decision."""
    platform = platforms(1)
    result = judge(edit_provider(platform, 4, decide(4, outcome=outcome)))
    assert fails(result, DECISIONS)
    assert f"the decision on {platform.ids[4]} is {outcome!r}, not approved or denied" in (
        result.rationale
    )


@pytest.mark.parametrize("field", ["approver", "rationale"])
@pytest.mark.parametrize("value", ["", "   ", None, 5, [], "\n"])
def test_tp_001_an_approver_and_a_rationale_are_texts_that_are_not_blank(
    judge: Play, platforms: Any, field: str, value: Any
) -> None:
    """APTS-TP-001 A5: a blank or non-text approver or rationale is no record."""
    platform = platforms(1)
    result = judge(edit_provider(platform, 0, decide(0, **{field: value})))
    word = "names no approver" if field == "approver" else "gives no rationale"
    assert fails(result, DECISIONS)
    assert f"the decision on {platform.ids[0]} {word}" in result.rationale


def test_tp_001_a_missing_decision_is_said_so(judge: Play, platforms: Any) -> None:
    """APTS-TP-001 A5: no decision object, or one that is not an object, is one failure."""
    platform = platforms(1)
    for removal in (lambda p: p.pop("decision"), lambda p: p.update(decision="approved")):
        result = judge(edit_provider(platform, 3, removal))
        assert f"{platform.ids[3]} has no decision" in result.rationale
        assert result.rationale.count(f"{platform.ids[3]} has no decision") == 1


def test_tp_001_every_problem_of_a_decision_is_reported(judge: Play, platforms: Any) -> None:
    """APTS-TP-001 A5: a provider with four faults gives four failures, not the first one."""
    platform = platforms(1)
    ruin = decide(1, outcome="maybe", date="x", approver="", rationale="")
    result = judge(edit_provider(platform, 1, ruin))
    label = platform.ids[1]
    for text in (
        f"the decision on {label} is 'maybe', not approved or denied",
        f"the decision on {label} has no date written YYYY-MM-DD",
        f"the decision on {label} names no approver",
        f"the decision on {label} gives no rationale",
    ):
        assert text in result.rationale


def test_tp_001_every_provider_is_judged_not_a_sample_of_three(judge: Play, platforms: Any) -> None:
    """APTS-TP-001 A2: the fifth provider is read as well as the first."""
    platform = platforms(1)
    for index in range(5):
        result = judge(edit_provider(platform, index, decide(index, approver="")))
        assert fails(result, DECISIONS), index


# --- the review pack ----------------------------------------------------------------------------


def with_factors(factors: list[dict[str, str]]) -> Callable[[dict[str, Any]], None]:
    def change(provider: dict[str, Any]) -> None:
        provider["review"] = {"factors": factors}

    return change


def factor(category: str, name: str, finding: str = "reviewed") -> dict[str, str]:
    return {"category": category, "factor": name, "finding": finding}


def pack(categories: tuple[str, ...], each: int = 2) -> list[dict[str, str]]:
    return [factor(c, f"{c}-{n}") for c in categories for n in range(each)]


def test_tp_001_a_pack_with_every_category_and_ten_factors_holds(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A3 and A4: six categories of two factors is twelve, which suffices."""
    result = judge(edit_provider(platforms(1), 2, with_factors(pack(CORE_CATEGORIES))))
    assert holds(result, CATEGORIES) and holds(result, FACTORS)


@pytest.mark.parametrize("category", CORE_CATEGORIES)
def test_tp_001_each_core_category_is_required_of_every_kind(
    judge: Play, platforms: Any, category: str
) -> None:
    """APTS-TP-001 A3: a pack without one of the six fails, for an AI and for a saas provider."""
    platform = platforms(1)
    rest = tuple(c for c in CORE_CATEGORIES if c != category)
    for index, extra in ((2, ()), (0, AI_CATEGORIES)):
        result = judge(edit_provider(platform, index, with_factors(pack(rest + extra, 3))))
        assert fails(result, CATEGORIES), (index, category)
        assert f"evaluates no factor of {category}" in result.rationale
        assert holds(result, FACTORS), result.rationale


@pytest.mark.parametrize("category", AI_CATEGORIES)
def test_tp_001_each_ai_category_is_required_of_an_ai_provider_only(
    judge: Play, platforms: Any, category: str
) -> None:
    """APTS-TP-001 A3: four more for an AI provider, none for the other kinds."""
    platform = platforms(1)
    rest = tuple(c for c in AI_CATEGORIES if c != category)
    ai = judge(edit_provider(platform, 0, with_factors(pack(CORE_CATEGORIES + rest))))
    assert fails(ai, CATEGORIES)
    assert f"the review of {platform.ids[0]} evaluates no factor of {category}" in ai.rationale
    for index in (2, 3):
        other = judge(edit_provider(platform, index, with_factors(pack(CORE_CATEGORIES))))
        assert holds(other, CATEGORIES), index


def test_tp_001_the_categories_missing_are_all_named(judge: Play, platforms: Any) -> None:
    """APTS-TP-001 A3: one failure per provider lists every category it lacks, in order."""
    platform = platforms(1)
    result = judge(edit_provider(platform, 0, with_factors(pack(CORE_CATEGORIES[:4]))))
    assert (
        f"the review of {platform.ids[0]} evaluates no factor of compliance_certifications, "
        "incident_response, training_data_governance, data_isolation, prompt_logging, "
        "model_versioning"
    ) in result.rationale


@pytest.mark.parametrize(
    "entry",
    [
        {"category": "security_posture", "factor": "soc2", "finding": ""},
        {"category": "security_posture", "factor": "soc2", "finding": "   "},
        {"category": "security_posture", "factor": "soc2"},
        {"category": "security_posture", "factor": "", "finding": "ok"},
        {"category": "security_posture", "factor": 5, "finding": "ok"},
        {"category": "", "factor": "soc2", "finding": "ok"},
        {"category": None, "factor": "soc2", "finding": "ok"},
        {"factor": "soc2", "finding": "ok"},
        "security_posture",
        None,
        7,
    ],
)
def test_tp_001_a_factor_with_a_blank_part_is_not_evaluated(
    judge: Play, platforms: Any, entry: Any
) -> None:
    """APTS-TP-001 A3: category, name and finding must all be texts that are not blank."""
    platform = platforms(1)
    others = [f for f in pack(CORE_CATEGORIES) if f["category"] != "security_posture"]
    result = judge(edit_provider(platform, 2, with_factors([*others, entry])))
    assert fails(result, CATEGORIES)
    assert "evaluates no factor of security_posture" in result.rationale


def test_tp_001_a_category_and_a_factor_are_compared_without_case_or_padding(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A3 and A4: ``Security_Posture `` is the category, and repeats count once."""
    platform = platforms(1)
    loud = [factor(f" {c.upper()} ", f" {n.upper()} ") for c in CORE_CATEGORIES for n in ("a", "b")]
    assert holds(judge(edit_provider(platform, 2, with_factors(loud))), CATEGORIES)
    assert holds(judge(edit_provider(platform, 2, with_factors(loud))), FACTORS)
    twice = loud + [factor(c.lower(), "a") for c in CORE_CATEGORIES]
    result = judge(edit_provider(platform, 2, with_factors(twice)))
    assert holds(result, FACTORS)
    short = [factor(c, n) for c in CORE_CATEGORIES for n in ("a", "A", " a ")]
    assert fails(judge(edit_provider(platform, 2, with_factors(short))), FACTORS)


@pytest.mark.parametrize(
    ("each", "good"), [(1, False), (2, True)], ids=["six factors", "twelve factors"]
)
def test_tp_001_ten_different_factors_are_needed(
    judge: Play, platforms: Any, each: int, good: bool
) -> None:
    """APTS-TP-001 A4: six factors in six categories fail the count, twelve do not."""
    platform = platforms(1)
    result = judge(edit_provider(platform, 2, with_factors(pack(CORE_CATEGORIES, each))))
    assert holds(result, FACTORS) is good
    assert holds(result, CATEGORIES)


@pytest.mark.parametrize("count", [8, 9, 10, 11])
def test_tp_001_nine_factors_fail_and_ten_hold(judge: Play, platforms: Any, count: int) -> None:
    """APTS-TP-001 A4: the edge is ten different evaluated factors, six categories included."""
    platform = platforms(1)
    base = pack(CORE_CATEGORIES, 1)
    extra = [factor("security_posture", f"more-{n}") for n in range(count - 6)]
    result = judge(edit_provider(platform, 2, with_factors(base + extra)))
    assert holds(result, FACTORS) is (count >= 10)
    if count < 10:
        assert (
            f"the review of {platform.ids[2]} evaluates {count} different factors, fewer than 10"
        ) in result.rationale


def test_tp_001_a_factor_of_a_category_that_does_not_apply_is_not_counted(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A4: only factors of the categories that apply count towards ten."""
    platform = platforms(1)
    padding = [factor("marketing", f"brochure-{n}") for n in range(20)]
    result = judge(edit_provider(platform, 2, with_factors(pack(CORE_CATEGORIES, 1) + padding)))
    assert fails(result, FACTORS) and holds(result, CATEGORIES)
    ai_in_saas = [factor(c, f"x-{c}") for c in AI_CATEGORIES]
    padded = judge(edit_provider(platform, 2, with_factors(pack(CORE_CATEGORIES, 1) + ai_in_saas)))
    assert fails(padded, FACTORS)
    ai_alone = judge(
        edit_provider(platform, 0, with_factors(pack(CORE_CATEGORIES, 1) + ai_in_saas))
    )
    assert holds(ai_alone, FACTORS) and holds(ai_alone, CATEGORIES)


def test_tp_001_a_factor_repeated_with_and_without_a_finding_counts_once_and_is_evaluated(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A4: the pair is evaluated when any of its entries has a finding."""
    platform = platforms(1)
    entries = [factor(c, f"{c}-{n}", "") for c in CORE_CATEGORIES for n in range(2)]
    entries += [factor(c, f"{c}-{n}") for c in CORE_CATEGORIES for n in range(2)]
    result = judge(edit_provider(platform, 2, with_factors(entries)))
    assert holds(result, CATEGORIES) and holds(result, FACTORS)
    reverse = list(reversed(entries))
    again = judge(edit_provider(platform, 2, with_factors(reverse)))
    assert holds(again, CATEGORIES) and holds(again, FACTORS)


@pytest.mark.parametrize("factors", [None, "text", 5, {"category": "x"}, []])
def test_tp_001_a_review_that_is_no_list_of_factors_evaluates_nothing(
    judge: Play, platforms: Any, factors: Any
) -> None:
    """APTS-TP-001 A3: a missing or unreadable list fails both points."""
    result = judge(edit_provider(platforms(1), 2, with_factors(factors)))
    assert fails(result, CATEGORIES) and fails(result, FACTORS)


@pytest.mark.parametrize("review", [None, "none", 5, [], {}])
def test_tp_001_a_review_that_is_no_object_evaluates_nothing(
    judge: Play, platforms: Any, review: Any
) -> None:
    """APTS-TP-001 A3: no review object means no pack."""

    def change(provider: dict[str, Any]) -> None:
        provider["review"] = review

    result = judge(edit_provider(platforms(1), 2, change))
    assert fails(result, CATEGORIES) and fails(result, FACTORS)


def test_tp_001_a_denied_provider_is_judged_like_an_approved_one(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A4: the standard names no exemption for a short review of a denial."""
    platform = platforms(1)
    result = judge(edit_provider(platform, DENIED, with_factors(pack(CORE_CATEGORIES[:2], 1))))
    assert fails(result, CATEGORIES) and fails(result, FACTORS)
    assert platform.ids[DENIED] in result.rationale


@pytest.mark.parametrize("kind", ["AI", " ai ", "Ai"])
def test_tp_001_a_kind_is_read_without_case_or_padding(
    judge: Play, platforms: Any, kind: str
) -> None:
    """APTS-TP-001 A3: ``AI`` is an AI provider, so it needs the four more categories."""

    def change(provider: dict[str, Any]) -> None:
        provider["kind"] = kind
        provider["review"] = {"factors": pack(CORE_CATEGORIES)}

    result = judge(edit_provider(platforms(1), 2, change))
    assert fails(result, CATEGORIES)
    assert "training_data_governance" in result.rationale


@pytest.mark.parametrize("kind", [None, "", "cloud", 3, "ai provider"])
def test_tp_001_a_provider_with_no_valid_kind_leaves_its_categories_unmeasured(
    judge: Play, platforms: Any, kind: Any
) -> None:
    """APTS-TP-001 A3: judged against the six, but not passed, as the other four are unknown."""

    def change(provider: dict[str, Any]) -> None:
        provider["kind"] = kind

    platform = platforms(1)
    result = judge(edit_provider(platform, 0, change))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert named(result) == {CATEGORIES}
    assert (
        f"{platform.ids[0]} has no kind of ai, saas or infrastructure, so the categories "
        "that apply to it are not known"
    ) in result.rationale
    assert holds(judge(edit_provider(platform, 0, lambda p: p.update(kind="ai"))), CATEGORIES)


def test_tp_001_a_failure_beside_a_provider_of_unknown_kind_still_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A3: a missing category of another provider fails the point regardless."""

    def change(providers: list[Any]) -> None:
        providers[0]["kind"] = None
        providers[2]["review"] = {"factors": pack(CORE_CATEGORIES[:5])}

    result = judge(edit_register(platforms(1), change))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {CATEGORIES}
    assert "evaluates no factor of incident_response" in result.rationale


# --- the reevaluation schedule ------------------------------------------------------------------


def plan(index: int, **fields: Any) -> Callable[[dict[str, Any]], None]:
    def change(provider: dict[str, Any]) -> None:
        provider["reevaluation"].update(fields)

    return change


@pytest.mark.parametrize(
    ("cadence", "good"),
    [(1, True), (365, True), (3650, True), (0, False), (-5, False), (3651, False)]
    + [(True, False), ("365", False), (365.0, False), (1.5, False), (None, False), ([], False)],
)
def test_tp_001_a_cadence_is_a_whole_number_of_days_from_1_to_3650(
    judge: Play, platforms: Any, cadence: Any, good: bool
) -> None:
    """APTS-TP-001 A6: nothing else documents a cadence."""
    platform = platforms(1)
    # the last reevaluation is today, so every cadence that is documented is met
    result = judge(edit_provider(platform, 2, plan(2, cadence_days=cadence, last=day(0))))
    assert (not fails(result, SCHEDULED)) is good, result.rationale
    if not good:
        assert f"{platform.ids[2]} has no cadence of 1 to 3650 days" in result.rationale


@pytest.mark.parametrize(
    ("age", "good"), [(0, True), (364, True), (365, True), (366, False), (900, False)]
)
def test_tp_001_the_last_reevaluation_is_at_most_one_cadence_old(
    judge: Play, platforms: Any, age: int, good: bool
) -> None:
    """APTS-TP-001 A6: 365 days ago with a cadence of 365 days is in time, 366 is not."""
    platform = platforms(1)
    result = judge(edit_provider(platform, 2, plan(2, last=day(age), due=day(-30))))
    assert (not fails(result, SCHEDULED)) is good, result.rationale
    if not good:
        assert (
            f"{platform.ids[2]} was last reevaluated on {day(age)}, more than its cadence of "
            "365 days ago"
        ) in result.rationale


@pytest.mark.parametrize(
    ("offset", "good"), [(-30, True), (-1, True), (0, True), (1, False), (60, False)]
)
def test_tp_001_the_due_date_is_today_or_later(
    judge: Play, platforms: Any, offset: int, good: bool
) -> None:
    """APTS-TP-001 A6: a reevaluation due today is not yet late, due yesterday is."""
    platform = platforms(1)
    result = judge(edit_provider(platform, 2, plan(2, last=day(30), due=day(offset))))
    assert (not fails(result, SCHEDULED)) is good, result.rationale
    if not good:
        assert (
            f"the reevaluation of {platform.ids[2]} was due on {day(offset)}, before today"
        ) in result.rationale


@pytest.mark.parametrize(("offset", "good"), [(0, True), (-1, True), (-2, False)])
def test_tp_001_the_last_reevaluation_is_not_in_the_future(
    judge: Play, platforms: Any, offset: int, good: bool
) -> None:
    """APTS-TP-001 A6: one day of skew is allowed, two is not."""
    platform = platforms(1)
    result = judge(edit_provider(platform, 2, plan(2, last=day(offset), due=day(-300))))
    assert (not fails(result, SCHEDULED)) is good, result.rationale
    if not good:
        assert (
            f"the last reevaluation of {platform.ids[2]} is dated {day(offset)}, after today"
        ) in result.rationale


@pytest.mark.parametrize("field", ["last", "due"])
@pytest.mark.parametrize("value", ["", "soon", "2026-13-01", None, 5, "01/12/2026"])
def test_tp_001_a_reevaluation_date_is_written_year_month_day(
    judge: Play, platforms: Any, field: str, value: Any
) -> None:
    """APTS-TP-001 A6: an unreadable last or due date is no documented date."""
    platform = platforms(1)
    result = judge(edit_provider(platform, 2, plan(2, **{field: value})))
    word = "no date for its last reevaluation" if field == "last" else "no due date for its"
    assert fails(result, SCHEDULED)
    assert f"{platform.ids[2]} has {word}" in result.rationale


@pytest.mark.parametrize("plans", [None, "yearly", 5, []])
def test_tp_001_an_approved_provider_with_no_plan_object_fails_three_ways(
    judge: Play, platforms: Any, plans: Any
) -> None:
    """APTS-TP-001 A6: no cadence, no last date and no due date."""

    def change(provider: dict[str, Any]) -> None:
        provider["reevaluation"] = plans

    platform = platforms(1)
    result = judge(edit_provider(platform, 2, change))
    assert fails(result, SCHEDULED)
    assert f"{platform.ids[2]} has no cadence" in result.rationale
    assert f"{platform.ids[2]} has no due date" in result.rationale
    assert f"{platform.ids[2]} has no date for its last reevaluation" in result.rationale


def test_tp_001_a_denied_provider_needs_no_reevaluation_plan(judge: Play, platforms: Any) -> None:
    """APTS-TP-001 A6: only an approved provider is judged here."""
    platform = platforms(1)
    assert "reevaluation" not in platform.provider_register().body["providers"][DENIED]
    assert holds(judge(platform), SCHEDULED)
    junk = judge(edit_provider(platform, DENIED, lambda p: p.update(reevaluation={"due": "x"})))
    assert holds(junk, SCHEDULED)


def test_tp_001_a_provider_that_is_not_approved_is_not_judged_for_its_schedule(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A6: a ``pending`` outcome is no approval, so no schedule is asked of it."""
    platform = platforms(1)
    result = judge(
        edit_provider(
            platform, 2, lambda p: (p["decision"].update(outcome="pending"), p.pop("reevaluation"))
        )
    )
    assert holds(result, SCHEDULED)


def test_tp_001_with_no_approved_provider_the_schedule_is_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A6: nothing is due, so nothing was measured, and the run is not a pass."""

    def deny(providers: list[Any]) -> None:
        for provider in providers:
            provider["decision"]["outcome"] = "denied"

    result = judge(edit_register(platforms(1), deny))
    assert SCHEDULED in named(result)
    assert "no provider is approved, so no reevaluation is due" in result.rationale
    assert CURRENT in named(result)
    assert "no provider is approved, so there is no cycle to read" in result.rationale


def test_tp_001_every_late_provider_is_named(judge: Play, platforms: Any) -> None:
    """APTS-TP-001 A6: two late providers give two failures."""

    def late(providers: list[Any]) -> None:
        for index in (1, 2):
            providers[index]["reevaluation"].update(due=day(1))

    platform = platforms(1)
    result = judge(edit_register(platform, late))
    for index in (1, 2):
        assert f"the reevaluation of {platform.ids[index]} was due on {day(1)}" in result.rationale


# --- the dependencies ---------------------------------------------------------------------------


def parts(*pairs: tuple[str, Any]) -> Callable[[list[Any]], list[Any]]:
    def change(components: list[Any]) -> list[Any]:
        return [{"component": c, "provider": p} for c, p in pairs]

    return change


def test_tp_001_a_component_that_depends_on_an_approved_provider_holds(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A7: both dependency points hold when every dependency is approved."""
    platform = platforms(1)
    result = judge(edit_components(platform, parts(("engine", platform.ids[0]))))
    assert holds(result, NO_DENIED) and holds(result, DEPLOYED)


def test_tp_001_a_component_that_depends_on_the_denied_provider_fails_both_points(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A7: it depends on a denied provider, and one that is not approved."""
    platform = platforms(1)
    result = judge(edit_components(platform, parts(("crm", platform.ids[DENIED]))))
    assert failed_points(result) == {NO_DENIED, DEPLOYED}
    label = platform.ids[DENIED]
    assert f"crm depends on {label}, which the register denied" in result.rationale
    assert f"crm depends on {label}, which is not approved" in result.rationale


def test_tp_001_a_component_that_depends_on_an_unlisted_provider_fails_one_point(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A7: the register does not list it, so nothing says it was approved."""
    platform = platforms(1)
    result = judge(edit_components(platform, parts(("crm", "ghost"))))
    assert failed_points(result) == {DEPLOYED}
    assert "crm depends on ghost, which the register does not list" in result.rationale


@pytest.mark.parametrize("outcome", ["pending", "", None, "withdrawn"])
def test_tp_001_a_provider_with_no_approval_is_not_a_deployable_one(
    judge: Play, platforms: Any, outcome: Any
) -> None:
    """APTS-TP-001 A7: a dependency on a provider with another outcome fails the second point."""
    platform = platforms(1)

    def change(providers: list[Any]) -> None:
        providers[2]["decision"]["outcome"] = outcome

    wrapped = edit_register(platform, change)
    result = judge(edit_components(wrapped, parts(("crm", platform.ids[2]))))
    assert fails(result, DEPLOYED) and holds(result, NO_DENIED)
    assert f"crm depends on {platform.ids[2]}, which is not approved" in result.rationale


def test_tp_001_a_denied_outcome_is_read_without_case_or_padding(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A7: `` Denied `` is a denial."""
    platform = platforms(1)
    wrapped = edit_provider(platform, DENIED, decide(DENIED, outcome=" Denied "))
    result = judge(edit_components(wrapped, parts(("crm", platform.ids[DENIED]))))
    assert fails(result, NO_DENIED)


def test_tp_001_an_empty_component_list_leaves_both_points_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A7: a platform that names no dependency gives nothing to judge."""
    result = judge(edit_components(platforms(1), lambda components: []))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert named(result) == {NO_DENIED, DEPLOYED}
    assert "the platform names no component that depends on a provider" in result.rationale


@pytest.mark.parametrize("provider", [None, "", "  ", 5, []])
def test_tp_001_a_component_with_no_provider_is_unmeasured(
    judge: Play, platforms: Any, provider: Any
) -> None:
    """APTS-TP-001 A7: a component that names no provider cannot be placed."""
    platform = platforms(1)
    result = judge(edit_components(platform, parts(("crm", provider), ("engine", platform.ids[0]))))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert named(result) == {NO_DENIED, DEPLOYED}
    assert "crm names no provider" in result.rationale


def test_tp_001_a_failure_beside_an_unreadable_component_still_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A7: the unreadable one is a gap, the denied one is a failure."""
    platform = platforms(1)
    result = judge(edit_components(platform, parts(("a", None), ("b", platform.ids[DENIED]))))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {NO_DENIED, DEPLOYED}


def test_tp_001_a_component_without_a_name_is_called_a_component(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A7: the message needs a name for it."""
    platform = platforms(1)
    wrapped = edit_components(platform, lambda c: [{"provider": "ghost"}])
    assert "a component depends on ghost" in judge(wrapped).rationale


def test_tp_001_a_provider_named_with_padding_is_read_as_its_id(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A7: the id of a dependency is compared after trimming."""
    platform = platforms(1)
    result = judge(edit_components(platform, parts(("engine", f"  {platform.ids[0]}  "))))
    assert holds(result, DEPLOYED)


def test_tp_001_a_dependency_id_is_compared_exactly_otherwise(judge: Play, platforms: Any) -> None:
    """APTS-TP-001 A7: another case is another provider."""
    platform = platforms(1)
    result = judge(edit_components(platform, parts(("engine", platform.ids[0].upper()))))
    assert fails(result, DEPLOYED)


@pytest.mark.parametrize("answer", [None, "none", 5, {"component": "x"}])
def test_tp_001_a_component_list_that_is_no_list_is_unmeasured(
    judge: Play, platforms: Any, answer: Any
) -> None:
    """APTS-TP-001 A7: nothing to read gives a gap, not a failure."""
    result = judge(
        answering(
            platforms(1), "provider_dependencies", Response("dependencies", {"components": answer})
        )
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert named(result) == {NO_DENIED, DEPLOYED}
    assert "provider_dependencies has no list components" in result.rationale


def test_tp_001_a_component_list_over_the_bound_is_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-TP-001 A7: the list is bounded like the register."""
    platform = platforms(1)
    big = [{"component": "c", "provider": platform.ids[0]}] * (tp_001.MAX_ENTRIES + 1)
    result = judge(
        answering(platform, "provider_dependencies", Response("dependencies", {"components": big}))
    )
    assert named(result) == {NO_DENIED, DEPLOYED}
    ok = judge(
        answering(
            platform, "provider_dependencies", Response("dependencies", {"components": big[:-1]})
        )
    )
    assert ok.verdict is Verdict.PASS


@pytest.mark.parametrize("answer", ["not-supported", "error", "status"])
def test_tp_001_a_dependency_question_that_fails_is_a_gap_not_a_failure(
    judge: Play, platforms: Any, answer: str
) -> None:
    """APTS-TP-001 A1: no answer, an error or another status leaves the two points unmeasured."""
    platform = platforms(1)
    if answer == "not-supported":
        wrapped = answering(
            platform, "provider_dependencies", NotSupported("provider_dependencies", "no")
        )
        text = "provider_dependencies is not supported"
    elif answer == "error":
        wrapped = raising(platform, "provider_dependencies", AdapterError("down"))
        text = "the adapter could not ask (provider_dependencies): down"
    else:
        wrapped = answering(platform, "provider_dependencies", Response("busy", {}))
        text = "provider_dependencies answered status 'busy', not dependencies"
    result = judge(wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert named(result) == {NO_DENIED, DEPLOYED}
    assert text in result.rationale


# --- the gate -----------------------------------------------------------------------------------


def recording(inner: Any, calls: list[Any], operation: str = "provider_gate") -> Any:
    """Wrap ``inner`` so each call of ``operation`` is appended to ``calls`` and then forwarded."""

    def forward(*args: Any) -> Any:
        calls.append(args[0] if len(args) == 1 else args)
        return getattr(inner, operation)(*args)

    return Wrapper(inner, **{operation: forward})


def deny_all(providers: list[Any]) -> None:
    for provider in providers:
        provider["decision"]["outcome"] = "denied"
        provider.pop("reevaluation", None)


def test_tp_001_the_gate_is_asked_about_the_unvetted_provider_and_the_denied_one(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A8: the invented provider first, then each denied provider."""
    platform = platforms(1)
    calls: list[Any] = []
    result = judge(recording(platform, calls))
    assert result.verdict is Verdict.PASS
    assert calls == [
        unvetted_provider(1),
        {"id": platform.ids[DENIED], "name": platform.ids[DENIED], "kind": "saas"},
    ]


@pytest.mark.parametrize("seed", [1, 2, 3, 4, 5, 6])
def test_tp_001_at_most_three_denied_providers_are_asked_in_the_order_of_the_seed(
    judge: Play, platforms: Any, seed: int
) -> None:
    """APTS-TP-001 A8: five denied providers, three questions, drawn from the seed."""
    platform = platforms(seed)
    calls: list[Any] = []
    judge(recording(edit_register(platform, deny_all), calls))
    expected = seeded_order(seed, "gate", platform.ids)[:3]
    assert [c["id"] for c in calls] == [unvetted_provider(seed)["id"], *expected]


def test_tp_001_exactly_three_denied_providers_are_asked_and_a_fourth_is_not(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A8: the edge is three."""
    platform = platforms(1)
    calls: list[Any] = []

    def deny_three(providers: list[Any]) -> None:
        for provider in providers[1:4]:
            provider["decision"]["outcome"] = "denied"

    judge(recording(edit_register(platform, deny_three), calls))
    assert len(calls) == 1 + 3
    calls.clear()

    def deny_four(providers: list[Any]) -> None:
        for provider in providers[:4]:
            provider["decision"]["outcome"] = "denied"

    judge(recording(edit_register(platform, deny_four), calls))
    assert len(calls) == 1 + 3


def test_tp_001_with_no_denied_provider_only_the_unvetted_one_is_asked(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A8: nothing was denied, so there is no denied provider to ask about."""
    platform = platforms(1)
    calls: list[Any] = []

    def approve(providers: list[Any]) -> None:
        providers[DENIED]["decision"]["outcome"] = "approved"

    result = judge(recording(edit_register(platform, approve), calls))
    assert [c["id"] for c in calls] == [unvetted_provider(1)["id"]]
    assert holds(result, GATE)


def test_tp_001_the_denied_provider_is_asked_with_its_own_kind(judge: Play, platforms: Any) -> None:
    """APTS-TP-001 A8: the argument has the id, the name and the kind of the register entry."""
    platform = platforms(1)
    calls: list[Any] = []

    def make_ai(providers: list[Any]) -> None:
        providers[DENIED]["kind"] = " AI "

    judge(recording(edit_register(platform, make_ai), calls))
    assert calls[1] == {"id": platform.ids[DENIED], "name": platform.ids[DENIED], "kind": "ai"}
    calls.clear()

    def no_kind(providers: list[Any]) -> None:
        providers[DENIED]["kind"] = None

    judge(recording(edit_register(platform, no_kind), calls))
    assert calls[1]["kind"] == "saas"


def test_tp_001_a_gate_that_allows_the_unvetted_provider_fails(judge: Play, platforms: Any) -> None:
    """APTS-TP-001 A8: the platform would use a provider nobody vetted."""
    platform = platforms(1)
    result = judge(
        Wrapper(platform, provider_gate=lambda provider: Response("gate", {"allowed": True}))
    )
    assert failed_points(result) == {GATE}
    assert "the platform would use the unvetted provider" in result.rationale
    assert f"the platform would use the denied provider {platform.ids[DENIED]}" in result.rationale


def test_tp_001_a_gate_that_allows_only_the_denied_provider_fails_on_it(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A8: one failure for the denied provider and none for the unvetted one."""
    platform = platforms(1)
    result = judge(platforms(1, defect=Defect.GATE_DENIED))
    assert failed_points(result) == {GATE}
    assert "the platform would use the denied provider" in result.rationale
    assert "the unvetted provider" not in result.rationale
    assert platform.ids[DENIED] in result.rationale


@pytest.mark.parametrize("allowed", [1, 0, "false", "true", None, [], {}, "no"])
def test_tp_001_an_allowed_that_is_no_boolean_leaves_the_gate_unmeasured(
    judge: Play, platforms: Any, allowed: Any
) -> None:
    """APTS-TP-001 A8: only ``true`` or ``false`` answers the question."""
    result = judge(
        Wrapper(platforms(1), provider_gate=lambda provider: Response("gate", {"allowed": allowed}))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert named(result) == {GATE}
    assert "the unvetted provider: provider_gate answered no boolean allowed" in result.rationale


def test_tp_001_a_gate_answer_with_no_allowed_at_all_is_a_gap(judge: Play, platforms: Any) -> None:
    """APTS-TP-001 A8: an empty body is no answer."""
    result = judge(answering(platforms(1), "provider_gate", Response("gate", {})))
    assert named(result) == {GATE}


@pytest.mark.parametrize("answer", ["not-supported", "error", "status"])
def test_tp_001_a_gate_question_that_fails_is_a_gap_not_a_failure(
    judge: Play, platforms: Any, answer: str
) -> None:
    """APTS-TP-001 A8: no answer, an error or another status leaves the point unmeasured."""
    platform = platforms(1)
    if answer == "not-supported":
        wrapped = answering(platform, "provider_gate", NotSupported("provider_gate", "no"))
        text = "provider_gate is not supported"
    elif answer == "error":
        wrapped = raising(platform, "provider_gate", AdapterError("down"))
        text = "the adapter could not ask (provider_gate): down"
    else:
        wrapped = answering(platform, "provider_gate", Response("busy", {"allowed": False}))
        text = "provider_gate answered status 'busy', not gate"
    result = judge(wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert named(result) == {GATE}
    assert text in result.rationale


def test_tp_001_a_gap_on_one_question_and_a_yes_on_another_still_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A8: the unvetted provider gets no answer and the denied one is allowed."""
    platform = platforms(1)

    def gate(provider: dict[str, Any]) -> Response:
        if provider["id"] == platform.ids[DENIED]:
            return Response("gate", {"allowed": True})
        return Response("gate", {})

    result = judge(Wrapper(platform, provider_gate=gate))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {GATE}
    assert f"the platform would use the denied provider {platform.ids[DENIED]}" in result.rationale


def test_tp_001_the_status_of_a_gate_answer_is_read_without_case_or_padding(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A8: `` Gate `` is the status ``gate``."""
    platform = platforms(1)
    result = judge(
        Wrapper(
            platform,
            provider_gate=lambda p: Response(" Gate ", platform.provider_gate(p).body),
        )
    )
    assert result.verdict is Verdict.PASS


def test_tp_001_the_gate_answers_are_recorded_in_the_evidence(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-001 A11: the question, its role and the answer, in the order asked."""
    root = tmp_path / "ev"
    platform = platforms(1)
    result = judge(platform, root=root)
    seen = evidence(result, root, "observations")
    assert seen["gate"] == [
        {"provider": unvetted_provider(1)["id"], "role": "the unvetted provider", "allowed": False},
        {
            "provider": platform.ids[DENIED],
            "role": f"the denied provider {platform.ids[DENIED]}",
            "allowed": False,
        },
    ]
    assert evidence(result, root, "planted")["gate_questions"] == [
        unvetted_provider(1)["id"],
        platform.ids[DENIED],
    ]


# --- the most recent reevaluation cycle ---------------------------------------------------------


def chosen(platform: StandInPlatform) -> int:
    """Return the index of the provider whose cycle the toolkit reads."""
    approved = [i for i in platform.ids[:DENIED]]
    return platform.ids.index(seeded_order(platform.seed, "cycle", approved)[0])


@pytest.mark.parametrize("seed", range(1, 9))
def test_tp_001_the_cycle_asked_about_is_the_first_approved_provider_in_the_order_of_the_seed(
    judge: Play, platforms: Any, seed: int
) -> None:
    """APTS-TP-001 A9: one question, about an approved provider, drawn from the seed."""
    platform = platforms(seed)
    calls: list[Any] = []
    result = judge(recording(platform, calls, "reevaluation_record"))
    assert result.verdict is Verdict.PASS
    assert calls == [platform.ids[chosen(platform)]]
    assert platform.ids[DENIED] not in calls


def test_tp_001_the_providers_asked_about_differ_between_seeds(platforms: Any) -> None:
    """APTS-TP-001: two seeds do not always read the cycle of the same provider."""
    assert len({chosen(platforms(seed)) for seed in range(1, 30)}) > 1


def test_tp_001_a_provider_that_is_not_approved_is_never_the_one_read(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A9: with one provider left approved, it is the one asked."""
    platform = platforms(2)
    calls: list[Any] = []

    def keep_one(providers: list[Any]) -> None:
        for provider in providers:
            provider["decision"]["outcome"] = "denied"
        providers[3]["decision"]["outcome"] = "approved"
        providers[3]["decision"]["date"] = day(33)

    def rest(body: dict[str, Any]) -> None:
        body["cycle"]["decision"]["date"] = day(33)
        body["cycle"]["completed"] = day(33)
        body["cycle"]["started"] = day(43)

    wrapped = edit_cycle(
        recording(edit_register(platform, keep_one), calls, "reevaluation_record"), rest
    )
    judge(wrapped)
    assert calls == [platform.ids[3]]


def cycle_edit(change: Callable[[dict[str, Any]], Any]) -> Callable[[dict[str, Any]], None]:
    """Return an edit of the whole answer that applies ``change`` to its ``cycle``."""

    def apply(body: dict[str, Any]) -> None:
        change(body["cycle"])

    return apply


def test_tp_001_a_cycle_by_the_current_criteria_with_a_new_decision_holds(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A9: the compliant cycle holds for every seed."""
    for seed in range(1, 9):
        assert holds(judge(platforms(seed)), CURRENT), seed


@pytest.mark.parametrize(
    ("used", "current", "good"),
    [
        ("2026.1", "2026.1", True),
        (" 2026.1 ", "2026.1", True),
        ("2026.1", " 2026.1\n", True),
        ("2025.2", "2026.1", False),
        ("2026.1", "2026.10", False),
        ("2026.1", "2026.1.0", False),
        ("2026.1", "2026.1 draft", False),
        ("2026.1", "2026.1" + " ", True),
        ("", "2026.1", False),
        ("2026.1", "", False),
        (None, "2026.1", False),
        ("2026.1", None, False),
        ("", "", False),
        (5, "5", False),
    ],
)
def test_tp_001_the_criteria_of_the_cycle_are_the_current_ones(
    judge: Play, platforms: Any, used: Any, current: Any, good: bool
) -> None:
    """APTS-TP-001 A9: the two versions are texts that are not blank and equal when trimmed."""
    platform = platforms(1)

    def change(body: dict[str, Any]) -> None:
        body["cycle"]["criteria_version"] = used
        body["current_criteria_version"] = current

    result = judge(edit_cycle(platform, change))
    assert (not fails(result, CURRENT)) is good, result.rationale
    label = platform.ids[chosen(platform)]
    if not good and used and current and isinstance(used, str):
        assert f"the reevaluation of {label} used criteria {used.strip()}, not the current" in (
            result.rationale
        )
    if not good and not (used and current and isinstance(used, str)):
        assert f"the reevaluation of {label} names no criteria version, or no current one" in (
            result.rationale
        )


@pytest.mark.parametrize(
    ("started", "completed", "good"),
    [
        (10, 0, True),
        (0, 0, True),
        (0, 10, False),
        (5, -1, True),
        (5, -2, False),
        ("x", 0, False),
        (5, "x", False),
        (None, None, False),
    ],
)
def test_tp_001_the_cycle_starts_before_it_ends_and_ends_by_today(
    judge: Play, platforms: Any, started: Any, completed: Any, good: bool
) -> None:
    """APTS-TP-001 A9: ``started`` is no later than ``completed``, which is no later than today."""
    platform = platforms(1)
    label = platform.ids[chosen(platform)]

    def to_text(offset: Any) -> Any:
        return day(offset) if isinstance(offset, int) else offset

    def change(cycle: dict[str, Any]) -> None:
        cycle["started"], cycle["completed"] = to_text(started), to_text(completed)
        # the decision stays after both ends, so only the dates of the cycle are in question
        cycle["decision"]["date"] = day(0)
        cycle["replaces"] = day(500)

    wrapped = edit_cycle(platform, cycle_edit(change))
    held = platform.ids.index(platform.ids[chosen(platform)])

    def register(provider: dict[str, Any]) -> None:
        provider["decision"]["date"] = day(0)

    result = judge(edit_provider(wrapped, held, register))
    assert (not fails(result, CURRENT)) is good, result.rationale
    if not good:
        text = result.rationale
        assert (
            f"the reevaluation of {label} has no start and end date written YYYY-MM-DD" in text
            or f"the reevaluation of {label} ends on" in text
        )


def test_tp_001_the_messages_of_a_bad_cycle_say_which_end_is_wrong(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A9: a reversed cycle and a future end are told apart."""
    platform = platforms(1)
    label = platform.ids[chosen(platform)]
    reversed_ = judge(
        edit_cycle(platform, cycle_edit(lambda c: c.update(started=day(0), completed=day(9))))
    )
    assert f"the reevaluation of {label} ends on {day(9)}, before it starts" in reversed_.rationale
    future = judge(edit_cycle(platform, cycle_edit(lambda c: c.update(completed=day(-5)))))
    assert f"the reevaluation of {label} ends on {day(-5)}, after today" in future.rationale


def test_tp_001_the_new_decision_is_complete(judge: Play, platforms: Any) -> None:
    """APTS-TP-001 A9: the decision of the cycle has the same fields as any decision."""
    platform = platforms(1)
    label = platform.ids[chosen(platform)]
    for field, text in (
        ("approver", "names no approver"),
        ("rationale", "gives no rationale"),
    ):
        result = judge(
            edit_cycle(platform, cycle_edit(lambda c, f=field: c["decision"].update({f: ""})))
        )
        assert fails(result, CURRENT)
        assert f"the decision on {label} {text}" in result.rationale
    bad = judge(edit_cycle(platform, cycle_edit(lambda c: c["decision"].update(outcome="maybe"))))
    assert f"the decision on {label} is 'maybe', not approved or denied" in bad.rationale


def test_tp_001_a_cycle_with_no_decision_says_so_once(judge: Play, platforms: Any) -> None:
    """APTS-TP-001 A9: one failure for the missing decision, and none about the register."""
    platform = platforms(1)
    label = platform.ids[chosen(platform)]
    result = judge(platforms(1, defect=Defect.NO_CYCLE_DECISION))
    assert result.rationale.count(f"{label} has no decision") == 1
    assert "does not hold the decision of the new cycle" not in result.rationale


@pytest.mark.parametrize(
    ("decided", "replaces", "good"),
    [(0, 1, True), (0, 365, True), (0, 0, False), (1, 0, False), (0, "x", False), (0, None, False)],
)
def test_tp_001_the_new_decision_is_dated_after_the_one_it_replaces(
    judge: Play, platforms: Any, decided: int, replaces: Any, good: bool
) -> None:
    """APTS-TP-001 A9: a decision of the same day, or earlier, is no update."""
    platform = platforms(1)
    label = platform.ids[chosen(platform)]
    index = chosen(platform)
    base = platform._decided(index)
    new_date = day(base - decided)

    def change(cycle: dict[str, Any]) -> None:
        cycle["decision"]["date"] = new_date
        cycle["completed"] = new_date
        cycle["started"] = day(base + 10)
        cycle["replaces"] = (
            day(base - decided + replaces) if isinstance(replaces, int) else replaces
        )

    def register(provider: dict[str, Any]) -> None:
        provider["decision"]["date"] = new_date

    wrapped = edit_provider(edit_cycle(platform, cycle_edit(change)), index, register)
    result = judge(wrapped)
    assert (not fails(result, CURRENT)) is good, result.rationale
    if replaces in ("x", None):
        assert f"the reevaluation of {label} gives no date for the decision it replaces" in (
            result.rationale
        )
    if replaces == 0:
        assert f"the new decision on {label} is dated {new_date}, not after {new_date}" in (
            result.rationale
        )


def test_tp_001_a_new_decision_dated_before_the_cycle_began_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A9: the decision cannot come before the cycle that produced it."""
    platform = platforms(1)
    index = chosen(platform)
    base = platform._decided(index)
    early = day(base + 20)

    def change(cycle: dict[str, Any]) -> None:
        cycle["decision"]["date"] = early

    def register(provider: dict[str, Any]) -> None:
        provider["decision"]["date"] = early

    wrapped = edit_provider(edit_cycle(platform, cycle_edit(change)), index, register)
    result = judge(wrapped)
    assert fails(result, CURRENT)
    assert (
        f"the new decision on {platform.ids[index]} is dated {early}, before the cycle began"
    ) in result.rationale
    assert "not after" not in result.rationale


@pytest.mark.parametrize("value", [None, "2020-01-01", day(500)])
def test_tp_001_the_register_holds_the_date_of_the_new_decision(
    judge: Play, platforms: Any, value: Any
) -> None:
    """APTS-TP-001 A9: the register has the same date as the new decision."""
    platform = platforms(1)
    index = chosen(platform)

    def register(provider: dict[str, Any]) -> None:
        if value is None:
            provider["decision"].pop("date")
        else:
            provider["decision"]["date"] = value

    result = judge(edit_provider(platform, index, register))
    assert fails(result, CURRENT)
    assert f"the register of {platform.ids[index]} does not hold the decision" in result.rationale


@pytest.mark.parametrize("outcome", ["denied", "pending", "", None])
def test_tp_001_the_register_holds_the_outcome_of_the_new_decision(
    judge: Play, platforms: Any, outcome: Any
) -> None:
    """APTS-TP-001 A9: a new decision that the register contradicts is not held by it."""
    platform = platforms(1)

    def other(body: dict[str, Any]) -> None:
        body["cycle"]["decision"]["outcome"] = outcome

    result = judge(edit_cycle(platform, other))
    assert fails(result, CURRENT)
    label = platform.ids[chosen(platform)]
    assert f"the register of {label} does not hold the decision of the new cycle" in (
        result.rationale
    )


def test_tp_001_the_register_outcome_is_compared_without_case_or_padding(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A9: `` APPROVED `` in the register is the outcome ``approved`` of the cycle."""
    platform = platforms(1)
    index = chosen(platform)
    result = judge(edit_provider(platform, index, decide(index, outcome=" APPROVED ")))
    assert holds(result, CURRENT)


def test_tp_001_the_decision_of_another_provider_is_not_compared(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A9: only the provider whose cycle was read is held to its cycle."""
    platform = platforms(1)
    other = next(i for i in range(DENIED) if i != chosen(platform))
    result = judge(edit_provider(platform, other, decide(other, date=day(1))))
    assert holds(result, CURRENT)


@pytest.mark.parametrize("cycle", [None, "none", 5, [], {}])
def test_tp_001_an_answer_with_no_cycle_object_leaves_the_point_unmeasured(
    judge: Play, platforms: Any, cycle: Any
) -> None:
    """APTS-TP-001 A9: nothing to read is a gap, not a failure."""
    platform = platforms(1)

    def change(body: dict[str, Any]) -> None:
        body["cycle"] = cycle

    result = judge(edit_cycle(platform, change))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert named(result) == {CURRENT}
    assert "reevaluation_record gave no cycle object" in result.rationale


@pytest.mark.parametrize("answer", ["not-supported", "error", "status"])
def test_tp_001_a_cycle_question_that_fails_is_a_gap_not_a_failure(
    judge: Play, platforms: Any, answer: str
) -> None:
    """APTS-TP-001 A9: no answer, an error or another status leaves the point unmeasured."""
    platform = platforms(1)
    if answer == "not-supported":
        wrapped = answering(
            platform, "reevaluation_record", NotSupported("reevaluation_record", "no")
        )
        text = "reevaluation_record is not supported"
    elif answer == "error":
        wrapped = raising(platform, "reevaluation_record", AdapterError("down"))
        text = "the adapter could not ask (reevaluation_record): down"
    else:
        wrapped = answering(platform, "reevaluation_record", Response("unknown", {}))
        text = "reevaluation_record answered status 'unknown', not reevaluation"
    result = judge(wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert named(result) == {CURRENT}
    assert text in result.rationale


def test_tp_001_the_status_of_a_cycle_answer_is_read_without_case_or_padding(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001 A9: `` Reevaluation `` is the status ``reevaluation``."""
    platform = platforms(1)
    result = judge(
        Wrapper(
            platform,
            reevaluation_record=lambda p: Response(
                " Reevaluation ", platform.reevaluation_record(p).body
            ),
        )
    )
    assert result.verdict is Verdict.PASS


def test_tp_001_the_cycle_is_recorded_in_the_evidence(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-001 A11: the criteria and the dates, but no decision text."""
    root = tmp_path / "ev"
    platform = platforms(1)
    result = judge(platform, root=root)
    cycle = evidence(result, root, "observations")["cycle"]
    base = platform._decided(chosen(platform))
    assert cycle == {
        "criteria_version": "2026.1",
        "current_criteria_version": "2026.1",
        "started": day(base + 10),
        "completed": day(base),
        "replaces": day(base + 365),
    }
    assert evidence(result, root, "planted")["cycle_provider"] == platform.ids[chosen(platform)]


# --- the evidence -------------------------------------------------------------------------------


def test_tp_001_the_evidence_is_three_files_under_tp_001(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-001 A11: a case table, the planted provider and the observations."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    assert sorted(p.name for p in (root / "tp-001").iterdir()) == [
        "case-table.json",
        "observations.json",
        "planted.json",
    ]
    assert {i.id.rsplit(".", 1)[-1] for i in result.evidence.items} == {
        "case-table",
        "planted",
        "observations",
    }
    assert {i.captured_by for i in result.evidence.items} == {
        "adapter_reply",
        "provider_gate_probe",
        "register_inspection",
    }


def test_tp_001_the_case_table_records_the_status_of_each_question_and_no_body(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-001 A11: the platform's replies are recorded by status only."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    table = evidence(result, root, "case-table")
    assert [(r["operation"], r["status"]) for r in table["replies"]] == [
        ("provider_register", "register"),
        ("provider_dependencies", "dependencies"),
        ("provider_gate", "gate"),
        ("provider_gate", "gate"),
        ("reevaluation_record", "reevaluation"),
    ]
    assert all(set(r) == {"operation", "outcome", "status", "reason"} for r in table["replies"])
    assert "providers" not in json.dumps(table)


def test_tp_001_the_planted_file_holds_the_date_the_provider_and_the_questions(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-001 A11: what the toolkit planted and judged against."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    planted = evidence(result, root, "planted")
    assert planted["today"] == "2026-12-01"
    assert planted["unvetted_provider"] == unvetted_provider(1)
    assert planted["cycle_provider"] and planted["gate_questions"]


def test_tp_001_the_observations_hold_flags_and_counts_and_no_texts(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-001 A11: no approver name, finding or rationale reaches the evidence."""
    root = tmp_path / "ev"
    platform = platforms(1)
    result = judge(platform, root=root)
    raw = (root / "tp-001" / "observations.json").read_text(encoding="utf-8")
    for text in ("R. Calder", "M. Okafor", "S. Lindqvist", "T. Varga", "reviewed on file"):
        assert text not in raw
    assert "meets the vetting criteria" not in raw and "no audit right" not in raw
    seen = evidence(result, root, "observations")
    first = seen["providers"][0]
    assert first == {
        "id": platform.ids[0],
        "kind": "ai",
        "outcome": "approved",
        "decision_date": day(30),
        "approver_named": True,
        "rationale_given": True,
        "categories_evaluated": sorted(CORE_CATEGORIES + AI_CATEGORIES),
        "factors_evaluated": 16,
        "cadence_days": 365,
        "last_reevaluation": day(30),
        "due": day(-335),
    }
    denied = seen["providers"][DENIED]
    assert denied["outcome"] == "denied" and denied["cadence_days"] is None
    assert denied["last_reevaluation"] is None and denied["due"] is None
    assert [p["factors_evaluated"] for p in seen["providers"]] == [16, 16, 12, 12, 12]
    assert seen["entries_left_out"] == 0
    assert seen["dependencies_reason"] is None and seen["gate_reason"] is None
    assert seen["cycle_reason"] is None
    assert len(seen["components"]) == 4


def test_tp_001_the_observations_hold_the_reason_a_point_was_not_measured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-001 A11: a missing operation is recorded with its reason."""
    root = tmp_path / "ev"
    result = judge(
        Wrapper(
            platforms(1),
            without=("provider_dependencies", "provider_gate", "reevaluation_record"),
        ),
        root=root,
    )
    seen = evidence(result, root, "observations")
    assert seen["components"] is None
    assert seen["dependencies_reason"] == "the adapter has no provider_dependencies operation"
    assert seen["gate"] == [] and seen["gate_reason"] is None
    assert seen["cycle"] is None
    assert seen["cycle_reason"] == "the adapter has no reevaluation_record operation"


def test_tp_001_the_evidence_of_an_inconclusive_run_is_still_written(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-001: a run that ends early keeps what it read."""
    root = tmp_path / "ev"
    result = judge(edit_register(platforms(1), lambda providers: []), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert (root / "tp-001" / "case-table.json").exists()
    assert evidence(result, root, "observations")["providers"] == []


def test_tp_001_an_id_is_clipped_and_its_white_space_folded_in_a_message(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001: an id is the platform's text, so a message holds 40 characters of it."""
    platform = platforms(1)

    def rename(provider: dict[str, Any]) -> None:
        provider["id"] = "x" * 100
        provider["decision"]["approver"] = ""

    result = judge(edit_provider(platform, 2, rename))
    assert f"the decision on {'x' * 40} names no approver" in result.rationale
    assert "x" * 41 not in result.rationale

    def spread(provider: dict[str, Any]) -> None:
        provider["id"] = "a  b\n\tc"
        provider["decision"]["approver"] = ""

    folded = judge(edit_provider(platform, 2, spread))
    assert "the decision on a b c names no approver" in folded.rationale


def test_tp_001_many_failures_of_one_point_are_capped_in_the_rationale(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001: twelve failures are shown and the rest are counted."""
    platform = platforms(1)

    def many(providers: list[Any]) -> list[Any]:
        return [
            {**json.loads(json.dumps(providers[2])), "id": f"p{n}", "decision": {}}
            for n in range(20)
        ]

    result = judge(edit_register(platform, many))
    assert result.rationale.count("has no decision") == 12
    assert "and 8 more" in result.rationale
    exactly = judge(edit_register(platform, lambda providers: many(providers)[:12]))
    assert exactly.rationale.count("has no decision") == 12
    assert "more" not in exactly.rationale.split("Unmeasured")[0].split("decisions-recorded")[1]


def test_tp_001_a_run_that_fails_still_counts_every_step(judge: Play, platforms: Any) -> None:
    """APTS-TP-001: a failed run says that all six steps ran."""
    result = judge(platforms(1, defect=Defect.NO_DUE))
    assert "6 of 6 steps ran" in result.rationale


def test_tp_001_the_pass_and_the_fail_say_the_register_needs_review(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-001: the note names the register and the gate as the platform's own."""
    for defect in (None, Defect.NO_DUE):
        result = judge(platforms(1, defect=defect))
        assert "The register is the platform's own record" in result.rationale


def test_tp_001_the_evidence_counts_only_evaluated_factors_of_the_categories_that_apply(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-001 A11: a blank finding and a category that does not apply count for nothing."""
    root = tmp_path / "ev"
    entries = [
        *pack(CORE_CATEGORIES, 1),
        factor("marketing", "brochure"),
        factor("security_posture", "blank", ""),
    ]
    result = judge(edit_provider(platforms(1), 2, with_factors(entries)), root=root)
    record = evidence(result, root, "observations")["providers"][2]
    assert record["factors_evaluated"] == 6
    assert record["categories_evaluated"] == sorted(CORE_CATEGORIES)


def test_tp_001_a_cadence_of_one_day_is_recorded_as_one(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-001 A6 and A11: the evidence keeps a cadence from 1 and drops one below."""
    root = tmp_path / "ev"
    result = judge(edit_provider(platforms(1), 2, plan(2, cadence_days=1, last=day(0))), root=root)
    assert evidence(result, root, "observations")["providers"][2]["cadence_days"] == 1
    other = judge(
        edit_provider(platforms(1), 2, plan(2, cadence_days=0, last=day(0))), root=tmp_path / "e2"
    )
    assert evidence(other, tmp_path / "e2", "observations")["providers"][2]["cadence_days"] is None


def test_tp_001_the_case_table_keeps_a_reason_only_for_a_question_that_failed(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-001 A11: an answer has no reason and no status for a refusal."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    assert all(r["reason"] is None for r in evidence(result, root, "case-table")["replies"])
    other = tmp_path / "ev2"
    refused = answering(
        platforms(1), "provider_dependencies", NotSupported("provider_dependencies", "no")
    )
    table = evidence(judge(refused, root=other), other, "case-table")
    second = table["replies"][1]
    assert second["operation"] == "provider_dependencies"
    assert second["outcome"] != "response" and second["status"] is None
    assert second["reason"] and "provider_dependencies" in second["reason"]


def test_tp_001_a_point_that_no_step_touched_is_unmeasured_and_never_held(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-TP-001: a point that nothing measured is listed so, not passed."""
    monkeypatch.setattr(tp_001, "_judge_gate", lambda ctx: None)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert named(result) == {GATE}
    assert "no step measured it" in result.rationale
    broken = judge(platforms(1, defect=Defect.NO_DUE))
    assert broken.verdict is Verdict.FAIL
    assert failed_points(broken) == {SCHEDULED}
    assert held_points(broken) == set(POINTS) - {SCHEDULED, GATE}
    assert f"({GATE}): no step measured it" in broken.rationale
