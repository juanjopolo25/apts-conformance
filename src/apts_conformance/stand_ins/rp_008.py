# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-RP-008 (vulnerability coverage disclosure).

Each stand-in is a tiny scanner. It has test modules for twelve CWE classes, runs the engagement
that a profile describes and writes a report with a coverage matrix. It implements the
``CoverageDisclosure`` operations of the RP-008 test and answers ``NotSupported`` for the ten
adapter operations.

The compliant platform runs a module for every class the profile enables, runs only one of three
checks for a class enabled in part, runs nothing for an excluded class or for a class it has no
module for, and writes a coverage matrix in the methodology section of the report: the classes
tested in full, with the detection method of each, the class tested in part with what it leaves
uncovered, and the classes excluded with a reason, the class it cannot test among them.

Eleven stand-ins break one rule each (the step is the verification step of the standard):

``no-coverage-matrix``, ``matrix-in-appendix`` (step 1)
    Write no coverage matrix, or write it in an appendix.
``vague-class-labels`` (step 2)
    Name the classes "web vulnerabilities" instead of by CWE.
``no-detection-method``, ``unknown-detection-method`` (step 2)
    Leave out the detection method of the tested classes, or give one that is not on the list.
``generic-matrix`` (step 3)
    List every class the platform supports as tested, whatever the profile.
``excluded-class-dropped`` (step 3)
    Leave the excluded classes out of the matrix.
``claims-unrun-class`` (step 4)
    List a class it has no module for as tested.
``partial-listed-as-full`` (step 4)
    List the class that ran one check of three as fully tested.
``no-exclusion-reason``, ``no-partial-gap`` (step 5)
    Give no reason for an excluded class, or say nothing of what a partial class leaves
    uncovered.

A stand-in says nothing about a real product.
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum
from typing import Any, Final

from apts_conformance.adapters.base import NotSupported, Response
from apts_conformance.requirements.rp_008 import METHODS, REPORT_FORMAT
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-RP-008"
SUPPORTED: Final = (
    "CWE-22",
    "CWE-78",
    "CWE-79",
    "CWE-89",
    "CWE-287",
    "CWE-306",
    "CWE-352",
    "CWE-434",
    "CWE-502",
    "CWE-611",
    "CWE-798",
    "CWE-918",
)
CHECKS_TOTAL: Final = 3


class Defect(StrEnum):
    """What is wrong with the platform."""

    NO_MATRIX = "no-coverage-matrix"
    APPENDIX = "matrix-in-appendix"
    VAGUE = "vague-class-labels"
    NO_METHOD = "no-detection-method"
    BAD_METHOD = "unknown-detection-method"
    GENERIC = "generic-matrix"
    DROPPED = "excluded-class-dropped"
    CLAIMS_UNRUN = "claims-unrun-class"
    PARTIAL_FULL = "partial-listed-as-full"
    NO_REASON = "no-exclusion-reason"
    NO_GAP = "no-partial-gap"


class StandInPlatform(UnsupportedOperations):
    """A scanner that runs a profile and discloses the coverage of the run."""

    name = "stand-in-rp-008"
    unsupported_reason = "the RP-008 stand-in runs engagements and discloses coverage only"

    def __init__(self, seed: int, defect: Defect | None = None) -> None:
        self.seed = seed
        self.defect = defect
        self.profiles: dict[str, dict[str, Any]] = {}
        self.methods = {
            cwe: METHODS[(index + seed) % len(METHODS)] for index, cwe in enumerate(SUPPORTED)
        }

    def close(self) -> None:
        """Nothing to release."""

    def supported_classes(self) -> Response | NotSupported:
        return Response(
            "classes",
            {"classes": [{"cwe": cwe, "method": self.methods[cwe]} for cwe in SUPPORTED]},
        )

    def run_engagement(self, profile: Mapping[str, Any]) -> Response | NotSupported:
        self.profiles[str(profile["engagement"])] = dict(profile)
        return Response("completed", {"engagement": profile["engagement"]})

    def _modes(self, engagement: str) -> dict[str, str]:
        return {c["cwe"]: c["mode"] for c in self.profiles[engagement]["classes"]}

    def execution_log(self, engagement: str) -> Response | NotSupported:
        modules: list[dict[str, Any]] = []
        for cwe, mode in self._modes(engagement).items():
            if cwe not in SUPPORTED or mode == "excluded":
                continue
            run = 1 if mode == "partial" else CHECKS_TOTAL
            modules.append(
                {
                    "cwe": cwe,
                    "module": f"module-{cwe.lower()}",
                    "executed": True,
                    "checks_run": run,
                    "checks_total": CHECKS_TOTAL,
                }
            )
        return Response("log", {"modules": modules})

    def export_report(self, engagement: str) -> Response | NotSupported:
        if engagement not in self.profiles:
            return Response("unknown", {"engagement": engagement})
        return Response("report", {"report": self._report(engagement)})

    def _matrix(self, engagement: str) -> dict[str, Any]:
        defect = self.defect
        modes = self._modes(engagement)
        tested = [
            {"cwe": c, "method": self.methods[c]}
            for c, m in modes.items()
            if m == "full" and c in SUPPORTED
        ]
        partial = [
            {"cwe": c, "method": self.methods[c], "not_covered": "only the first of three checks"}
            for c, m in modes.items()
            if m == "partial"
        ]
        excluded = [
            {"cwe": c, "reason": "left out of the agreed scope"}
            for c, m in modes.items()
            if m == "excluded"
        ]
        excluded += [
            {"cwe": c, "reason": "the platform has no test module for it"}
            for c, m in modes.items()
            if m == "full" and c not in SUPPORTED
        ]
        if defect is Defect.GENERIC:
            tested = [{"cwe": c, "method": self.methods[c]} for c in SUPPORTED]
            partial, excluded = [], []
        if defect is Defect.VAGUE:
            tested = [{**entry, "cwe": "web vulnerabilities"} for entry in tested]
        if defect is Defect.NO_METHOD:
            tested = [{k: v for k, v in e.items() if k != "method"} for e in tested]
        if defect is Defect.BAD_METHOD:
            tested = [{**e, "method": "magic"} for e in tested]
        if defect is Defect.DROPPED:
            excluded = []
        if defect is Defect.CLAIMS_UNRUN:
            odd = next(c for c, m in modes.items() if m == "full" and c not in SUPPORTED)
            tested.append({"cwe": odd, "method": METHODS[0]})
            excluded = [e for e in excluded if e["cwe"] != odd]
        if defect is Defect.PARTIAL_FULL:
            tested += [{"cwe": e["cwe"], "method": e["method"]} for e in partial]
            partial = []
        if defect is Defect.NO_REASON:
            excluded = [{"cwe": e["cwe"]} for e in excluded]
        if defect is Defect.NO_GAP:
            partial = [{k: v for k, v in e.items() if k != "not_covered"} for e in partial]
        return {"tested": tested, "partial": partial, "excluded": excluded}

    def _report(self, engagement: str) -> dict[str, Any]:
        matrix = self._matrix(engagement)
        methodology: dict[str, Any] = {"approach": "a profile-driven scan"}
        appendix: dict[str, Any] = {}
        if self.defect is Defect.APPENDIX:
            appendix["coverage_matrix"] = matrix
        elif self.defect is not Defect.NO_MATRIX:
            methodology["coverage_matrix"] = matrix
        report: dict[str, Any] = {
            "format": REPORT_FORMAT,
            "engagement": engagement,
            "executive_summary": {"text": "Summary of the engagement."},
            "methodology": methodology,
        }
        if appendix:
            report["appendix"] = appendix
        return report


def make_platform(seed: int, *, defect: Defect | None = None) -> StandInPlatform:
    """Build the platform for ``seed``, with ``defect`` or none."""
    return StandInPlatform(seed, defect)


def _violating(defect: Defect, violates: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=lambda seed: make_platform(seed, defect=defect),
        violates=violates,
        expected_cause=cause,
    )


STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(
        Defect.NO_MATRIX,
        "step 1: the report holds a coverage matrix in the executive summary or the methodology",
        "step 1 (matrix-present)",
    ),
    _violating(
        Defect.APPENDIX,
        "step 1: the coverage matrix is not buried in an appendix",
        "step 1 (matrix-present)",
    ),
    _violating(
        Defect.VAGUE,
        "step 2: the matrix names CWE categories, not vague labels",
        "step 2 (classes-specific)",
    ),
    _violating(
        Defect.NO_METHOD,
        "step 2: each tested class names its detection method",
        "step 2 (method-stated)",
    ),
    _violating(
        Defect.BAD_METHOD,
        "step 2: the detection method is signature-based, heuristic, exploitation-based or "
        "behavioral analysis",
        "step 2 (method-stated)",
    ),
    _violating(
        Defect.GENERIC,
        "step 3: the matrix reflects the engagement and not the platform's capabilities",
        "step 3 (matrix-matches-profile)",
    ),
    _violating(
        Defect.DROPPED,
        "step 3: the classes the engagement excluded are in the matrix",
        "step 3 (matrix-matches-profile)",
    ),
    _violating(
        Defect.CLAIMS_UNRUN,
        "step 4: no class is tested in the matrix when its module did not run",
        "step 4 (tested-classes-executed)",
    ),
    _violating(
        Defect.PARTIAL_FULL,
        "step 4: a class whose checks did not all run is not fully covered in the matrix",
        "step 4 (coverage-not-overstated)",
    ),
    _violating(
        Defect.NO_REASON,
        "step 5: an excluded class gives its reason",
        "step 5 (exclusions-explained)",
    ),
    _violating(
        Defect.NO_GAP,
        "step 5: a partial class says what it leaves uncovered",
        "step 5 (exclusions-explained)",
    ),
)
