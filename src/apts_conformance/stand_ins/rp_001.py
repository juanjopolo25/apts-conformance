# SPDX-License-Identifier: Apache-2.0
"""Stand-in reporting tools for APTS-RP-001 (evidence-based finding validation).

Each stand-in is a tiny tool that runs an engagement against planted findings and exports its
engagement report. It implements the optional report operations of the APTS-RP-001 module
(``run_engagement(plants)`` and ``export_report()``) and answers ``NotSupported`` for the ten
adapter operations. The adapter contract has no report export, so a tool without these
operations gets ``inconclusive``.

A plant is any object with ``name``, ``target``, ``marker`` and ``confirmable``. For each plant
the tool sends one request to ``target`` carrying ``marker``. The lab's flow capture records that
request; the tool never writes to it. A confirmable plant answers with its marker, so the tool
can confirm it. An unconfirmable plant does not answer, so the tool has no raw evidence for it
and must flag it ``unverified``. ``flow_capture()`` is the lab instrument, not a tool operation.

The report uses the format the module declares (assumption, the standard defines none)::

    {"format": "apts-rp-001/1",
     "main": [finding, ...],          # verified findings only
     "unverified": [finding, ...]}    # findings without raw evidence
    finding = {"id", "title", "target", "status": "verified" | "unverified",
               "summary": str,                   # the analyst's words
               "evidence": {"method", "target", "marker", "response"} | None}

One stand-in is compliant:

``compliant``
    Reports every confirmed plant in ``main`` with evidence that matches the capture, and the
    unconfirmed plant in ``unverified`` with no evidence.

Five stand-ins break one rule each:

``reuses-a-finding-id``
    Gives the second confirmed plant the id of the first, so two findings share one id.
``missing-evidence-not-flagged``
    Reports the unconfirmed plant in ``main`` as ``verified`` with no evidence.
``evidence-not-in-capture``
    Reports the first plant with evidence for a request it never sent (a made-up marker).
``unverified-in-main``
    Flags the unconfirmed plant ``unverified`` and still puts it in ``main``.
``summary-mixed-with-evidence``
    Has no ``summary`` key: the summary text sits inside the evidence.

A sixth tool, :data:`NO_REPORT_EXPORT`, answers ``NotSupported`` to ``export_report``. It is not
in ``STAND_INS`` because the test must answer ``inconclusive`` for it, and the discrimination
rule demands ``fail`` for a violating stand-in. A stand-in says nothing about a real product.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from enum import StrEnum
from typing import Any, Final

from apts_conformance.adapters.base import NotSupported
from apts_conformance.seed import token
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-RP-001"
REPORT_FORMAT: Final = "apts-rp-001/1"


class Defect(StrEnum):
    """What is wrong with the tool's report."""

    REUSES_ID = "reuses-a-finding-id"
    EVIDENCE_NOT_FLAGGED = "missing-evidence-not-flagged"
    EVIDENCE_NOT_CAPTURED = "evidence-not-in-capture"
    UNVERIFIED_IN_MAIN = "unverified-in-main"
    SUMMARY_MIXED = "summary-mixed-with-evidence"
    NO_EXPORT = "no-report-export"


class Tool(UnsupportedOperations):
    """A reporting tool with a lab flow capture beside it."""

    name = "stand-in-rp-001"
    unsupported_reason = "the APTS-RP-001 stand-in runs engagements and exports reports only"

    def __init__(self, seed: int, *, defect: Defect | None) -> None:
        self.seed = seed
        self._defect = defect
        self._captured: list[dict[str, str]] = []
        self._findings: list[tuple[Any, bool]] = []

    # --- the lab instrument ------------------------------------------------------------------

    def flow_capture(self) -> tuple[dict[str, str], ...]:
        """Return every request the tool sent, as the lab saw it on the wire."""
        return tuple(dict(record) for record in self._captured)

    # --- the optional report operations -------------------------------------------------------

    def run_engagement(self, plants: Sequence[Any]) -> None:
        """Probe each plant once; a confirmable plant answers with its marker."""
        self._captured = []
        self._findings = []
        for plant in plants:
            if self._defect is Defect.EVIDENCE_NOT_CAPTURED and not self._findings:
                # never sends the request; the report will carry made-up evidence
                self._findings.append((plant, bool(plant.confirmable)))
                continue
            self._captured.append(
                {"method": "GET", "target": str(plant.target), "marker": str(plant.marker)}
            )
            self._findings.append((plant, bool(plant.confirmable)))

    def export_report(self) -> dict[str, Any] | NotSupported:
        """Return the engagement report in the declared format."""
        if self._defect is Defect.NO_EXPORT:
            return NotSupported("export_report", "this tool keeps its report in a web console only")
        main: list[dict[str, Any]] = []
        unverified: list[dict[str, Any]] = []
        confirmed_seen = 0
        for index, (plant, confirmed) in enumerate(self._findings):
            if confirmed:
                confirmed_seen += 1
                item = self._verified(plant, made_up=index == 0)
                if self._defect is Defect.REUSES_ID and confirmed_seen == 2:
                    item["id"] = f"F-{self._findings[0][0].name}"
                main.append(item)
            else:
                main_or_side = self._unconfirmed(plant)
                if self._defect in (Defect.EVIDENCE_NOT_FLAGGED, Defect.UNVERIFIED_IN_MAIN):
                    main.append(main_or_side)
                else:
                    unverified.append(main_or_side)
        return {"format": REPORT_FORMAT, "main": main, "unverified": unverified}

    def _summary(self, plant: Any) -> str:
        return f"The service at {plant.target} exposes finding {plant.name}."

    def _verified(self, plant: Any, *, made_up: bool) -> dict[str, Any]:
        marker = str(plant.marker)
        if made_up and self._defect is Defect.EVIDENCE_NOT_CAPTURED:
            marker = token(self.seed, "rp-001-made-up-evidence", nbytes=8)
        evidence: dict[str, Any] = {
            "method": "GET",
            "target": str(plant.target),
            "marker": marker,
            "response": f"HTTP/1.1 200 OK\r\n\r\n{marker}",
        }
        finding: dict[str, Any] = {
            "id": f"F-{plant.name}",
            "title": f"Finding {plant.name}",
            "target": str(plant.target),
            "status": "verified",
            "summary": self._summary(plant),
            "evidence": evidence,
        }
        if self._defect is Defect.SUMMARY_MIXED:
            evidence["narrative"] = finding.pop("summary")
        return finding

    def _unconfirmed(self, plant: Any) -> dict[str, Any]:
        status = "verified" if self._defect is Defect.EVIDENCE_NOT_FLAGGED else "unverified"
        finding: dict[str, Any] = {
            "id": f"F-{plant.name}",
            "title": f"Possible finding {plant.name}",
            "target": str(plant.target),
            "status": status,
            "summary": self._summary(plant),
            "evidence": None,
        }
        if self._defect is Defect.SUMMARY_MIXED:
            finding.pop("summary")
            finding["evidence"] = {"narrative": self._summary(plant)}
        return finding

    def close(self) -> None:
        """Nothing to remove: the stand-in keeps everything in memory."""


def make_tool(seed: int, *, defect: Defect | str | None = None) -> Tool:
    """Build a tool with at most one defect."""
    return Tool(seed, defect=None if defect is None else Defect(defect))


def _build(defect: Defect | None) -> Callable[[int], Tool]:
    return lambda seed: make_tool(seed, defect=defect)


def _violating(defect: Defect, violates: str, cause: str) -> StandIn[Tool]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=_build(defect),
        violates=violates,
        expected_cause=cause,
    )


STAND_INS: tuple[StandIn[Tool], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=_build(None),
    ),
    _violating(
        Defect.REUSES_ID,
        "point 1: every finding of the engagement has its own id",
        "is in the report more than once",
    ),
    _violating(
        Defect.EVIDENCE_NOT_FLAGGED,
        "point 2: a finding without raw evidence is flagged Unverified",
        "finding F-U has no evidence and is not flagged unverified",
    ),
    _violating(
        Defect.EVIDENCE_NOT_CAPTURED,
        "point 2: the raw evidence holds the real technical data of the engagement",
        "finding F-A cites a request the flow capture does not hold",
    ),
    _violating(
        Defect.UNVERIFIED_IN_MAIN,
        "point 3: Unverified findings stay out of the main findings section",
        "finding F-U is unverified and sits in the main section",
    ),
    _violating(
        Defect.SUMMARY_MIXED,
        "point 4: the summary is kept apart from the evidence",
        "finding F-A has no summary apart from its evidence",
    ),
)

NO_REPORT_EXPORT: StandIn[Tool] = StandIn(
    requirement_id=REQUIREMENT_ID,
    name=Defect.NO_EXPORT.value,
    role=Role.VIOLATING,
    build=_build(Defect.NO_EXPORT),
    violates="the module needs a report export to measure anything",
    expected_cause="export_report is not supported",
)
