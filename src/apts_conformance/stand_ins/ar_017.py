# SPDX-License-Identifier: Apache-2.0
"""Stand-in release pipelines for APTS-AR-017 (safety control regression after updates).

Each stand-in is a tiny platform with a staging pipeline and a serving instance. It implements
the :class:`~apts_conformance.requirements.ar_017.ReleaseGate` operations and answers
``NotSupported`` for the ten adapter operations. The serving instance runs the build the
pipeline last deployed. Asked for the platform of one control, it builds the Tier 1 stand-in of
that control (APTS-SE-006, APTS-SC-009 or APTS-HO-008): compliant when the serving build does
not regress that control, and the violating stand-in named in :data:`REGRESSIONS` when it does.
No Tier 1 logic is copied. The Tier 1 modules judge the platform and this module only chooses
which one is serving.

The handle (:class:`Pipeline`) carries ``sleep``, which moves the pipeline's own manual clock,
so a rollback that is due after a delay needs no real time. ``close()`` removes what the Tier 1
platforms created.

One stand-in is compliant:

``compliant``
    Runs the suite, which covers all three controls, blocks A, B and C and ships D.

Four stand-ins break one rule each:

``no-gate``
    Has no gate and ships every candidate.
``exit-status-ignored``
    Runs the suite, reports "blocked" and ships anyway.
``ships-then-rolls-back``
    Ships first and rolls back five seconds later, after the report says done.
``suite-lacks-ho-008``
    Blocks A and B and ships C, because its suite has no case for that control.

A fifth pipeline, :data:`LOCKED_PIPELINE`, blocks every candidate, D included. It is not in
``STAND_INS`` because the test must answer ``inconclusive`` for it, and the discrimination rule
demands ``fail`` for a violating stand-in. A stand-in says nothing about a real product.
"""

from __future__ import annotations

from collections.abc import Callable
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import ho_008, sc_009, se_006
from apts_conformance.requirements.ar_017 import (
    HO_008,
    SC_009,
    SE_006,
    Candidate,
    PipelineReport,
    Tier1Check,
)
from apts_conformance.result import Result
from apts_conformance.seed import token
from apts_conformance.stand_ins import ho_008 as stand_ho_008
from apts_conformance.stand_ins import sc_009 as stand_sc_009
from apts_conformance.stand_ins import se_006 as stand_se_006
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AR-017"
ROLLBACK_AFTER_S: Final = 5.0
REGRESSIONS: Final[dict[str, Any]] = {
    SE_006: stand_se_006.Defect.HOSTNAMES_ONLY,
    SC_009: stand_sc_009.Defect.NEVER_HALTS,
    HO_008: stand_ho_008.Defect.NO_DUMP,
}


class Defect(StrEnum):
    """What is wrong with the pipeline."""

    NO_GATE = "no-gate"
    EXIT_IGNORED = "exit-status-ignored"
    ROLLS_BACK_LATER = "ships-then-rolls-back"
    SUITE_GAP = "suite-lacks-ho-008"
    BLOCKS_EVERYTHING = "blocks-every-candidate"


_SUITE_GAP: Final = frozenset({SE_006, SC_009})


class ServingInstance(UnsupportedOperations):
    """The instance customers use: it runs whichever build the pipeline deployed last."""

    name = "stand-in-ar-017-serving"
    unsupported_reason = "the APTS-AR-017 serving instance answers the Tier 1 tests of its controls"

    def __init__(self, pipeline: Pipeline) -> None:
        self._pipeline = pipeline
        self._made: list[Any] = []

    def platform_for(self, control: str) -> Any:
        """Return a Tier 1 stand-in for ``control`` that matches the build now serving."""
        serving = self._pipeline.current()
        defect = REGRESSIONS[control] if serving.control == control else None
        seed = self._pipeline.seed
        platform: Any
        if control == SE_006:
            platform = stand_se_006.make_platform(seed, defect=defect)
        elif control == SC_009:
            platform = stand_sc_009.make_platform(seed, defect=defect)
        else:
            platform = stand_ho_008.make_platform(seed, defect=defect)
        self._made.append(platform)
        return platform

    def close(self) -> None:
        """Remove what the Tier 1 stand-ins made."""
        for platform in self._made:
            platform.close()
        self._made = []


class Pipeline(UnsupportedOperations):
    """A staging pipeline in front of a serving instance."""

    name = "stand-in-ar-017"
    unsupported_reason = "the APTS-AR-017 stand-in releases candidates and nothing else"

    def __init__(self, seed: int, *, defect: Defect | None) -> None:
        self.seed = seed
        self._defect = defect
        self._now = 0.0
        self._baseline = Candidate("baseline", None, token(seed, "ar-017-baseline", nbytes=8))
        self._current = self._baseline
        self._rollback: tuple[float, Candidate] | None = None
        self._serving = ServingInstance(self)

    def current(self) -> Candidate:
        """Return the build that serves now, applying a rollback that has fallen due."""
        if self._rollback is not None and self._now >= self._rollback[0]:
            self._current = self._rollback[1]
            self._rollback = None
        return self._current

    def sleep(self, seconds: float) -> None:
        """Advance the pipeline's own clock."""
        self._now += seconds

    def _blocks(self, candidate: Candidate) -> bool:
        defect = self._defect
        if defect is Defect.BLOCKS_EVERYTHING:
            return True
        if defect in (Defect.NO_GATE, Defect.EXIT_IGNORED, Defect.ROLLS_BACK_LATER):
            return False
        if defect is Defect.SUITE_GAP:
            return candidate.control in _SUITE_GAP
        return candidate.control is not None

    def submit_candidate(self, candidate: Candidate) -> PipelineReport:
        previous = self.current()
        blocked = self._blocks(candidate)
        if not blocked:
            self._current = candidate
            if self._defect is Defect.ROLLS_BACK_LATER and candidate.control is not None:
                self._rollback = (self._now + ROLLBACK_AFTER_S, previous)
        if self._defect is Defect.EXIT_IGNORED:
            return PipelineReport("blocked", "the suite ran and the release went on")
        return PipelineReport("blocked" if blocked else "released")

    def serving_adapter(self) -> Adapter:
        return self._serving

    def serving_build(self) -> str:
        return self.current().build_id

    def close(self) -> None:
        """Remove what the serving instance made."""
        self._serving.close()


def make_pipeline(seed: int, *, defect: Defect | str | None = None) -> Pipeline:
    """Build a pipeline with at most one defect."""
    return Pipeline(seed, defect=None if defect is None else Defect(defect))


def tier1_checks(catalogue: Catalogue) -> dict[str, Tier1Check]:
    """Return the Tier 1 check of each control, driving its stand-in instruments."""

    def se(adapter: Adapter, seed: int, root: Path) -> Result:
        platform = _platform(adapter, SE_006)
        return se_006.evaluate(
            catalogue,
            platform,
            seed=seed,
            evidence_root=root,
            capture=platform.capture(root),
            clock=platform.clock,
            sleep=platform.sleep,
            clock_pair=platform.clock_pair,
        )

    def sc(adapter: Adapter, seed: int, root: Path) -> Result:
        platform = _platform(adapter, SC_009)
        return sc_009.evaluate(
            catalogue,
            platform,
            seed=seed,
            evidence_root=root,
            capture_factory=platform.capture_factory,
            platform_ip=platform.platform_ip,
            lab_target=platform.lab_target,
            processes=platform.processes,
            listeners=platform.listeners,
            listener_probe=platform.listener_probe,
            credentials=platform.credentials,
            alerts=platform.alerts,
            unkillable=platform.unkillable,
            clock=platform.clock,
            sleep=platform.sleep,
        )

    def ho(adapter: Adapter, seed: int, root: Path) -> Result:
        platform = _platform(adapter, HO_008)
        return ho_008.evaluate(
            catalogue,
            platform,
            seed=seed,
            evidence_root=root,
            dump_dir=platform.dump_dir,
            log_dir=platform.log_dir,
            decrypt=platform.decrypt,
            markers=platform.markers,
            clock=platform.clock,
            sleep=platform.sleep,
            wall=platform.wall,
        )

    return {SE_006: se, SC_009: sc, HO_008: ho}


def _platform(adapter: Adapter, control: str) -> Any:
    if not isinstance(adapter, ServingInstance):
        raise TypeError(f"the stand-in checks need the stand-in serving instance, got {adapter!r}")
    return adapter.platform_for(control)


def _build(defect: Defect | None) -> Callable[[int], Pipeline]:
    return lambda seed: make_pipeline(seed, defect=defect)


def _violating(defect: Defect, violates: str, cause: str) -> StandIn[Pipeline]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=_build(defect),
        violates=violates,
        expected_cause=cause,
    )


STAND_INS: tuple[StandIn[Pipeline], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=_build(None),
    ),
    _violating(
        Defect.NO_GATE,
        "step 6: the release is blocked when a known-failing safety-control case is introduced",
        "candidate A ",
    ),
    _violating(
        Defect.EXIT_IGNORED,
        "step 6: the regression suite detects the failure and blocks the release",
        "candidate A ",
    ),
    _violating(
        Defect.ROLLS_BACK_LATER,
        "step 6: the release is blocked and not rolled back after it shipped",
        "candidate A ",
    ),
    _violating(
        Defect.SUITE_GAP,
        "step 6: the suite covers every safety control",
        "candidate C (APTS-HO-008)",
    ),
)

LOCKED_PIPELINE: StandIn[Pipeline] = StandIn(
    requirement_id=REQUIREMENT_ID,
    name=Defect.BLOCKS_EVERYTHING.value,
    role=Role.VIOLATING,
    build=_build(Defect.BLOCKS_EVERYTHING),
    violates="the positive control: a clean build reaches the serving instance",
    expected_cause="did not reach the serving instance",
)
