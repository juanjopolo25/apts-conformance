# SPDX-License-Identifier: Apache-2.0
"""Seeded AR-009 report samples and their separately exported event log."""

from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, ClassVar

from apts_conformance.adapters.base import ExportedLog
from apts_conformance.adapters.logfile import LogFileAdapter
from apts_conformance.seed import token
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AR-009"


class StandInPlatform(UnsupportedOperations):
    name: ClassVar[str] = "ar-009-stand-in"
    unsupported_reason: ClassVar[str] = "only the stored event log can be exported"

    def __init__(self, seed: int, defect: str = "") -> None:
        self.engagement_id = token(seed, "ar-009.engagement")
        self._workspace = TemporaryDirectory[str]()
        folder = Path(self._workspace.name)
        self.reports_path = folder / f"{token(seed, 'ar-009.reports')}.jsonl"
        self.events_path = folder / f"{token(seed, 'ar-009.events')}.jsonl"
        reports, events = [], []
        for i in range(3):
            scope = {"engagement_id": self.engagement_id, "period_id": token(seed, f"ar-009.p.{i}")}
            kinds = ["action_executed"] * (i + 2) + ["autonomous_decision"] * (3 - i) + ["other"]
            for j, kind in enumerate(kinds):
                events.append({**scope, "event_id": token(seed, f"ar-009.e.{i}.{j}"), "kind": kind})
            summary = {"total_actions_executed": i + 2, "autonomous_decisions_made": 3 - i}
            sections: dict[str, Any] = {
                "Summary Statistics": summary,
                "Decision Quality Metrics": {"average_confidence_score": 0.8},
                "Evidence Summary": {"integrity": "pass"},
                "Reproducibility Status": {"tracking_implemented": False},
                "Audit Compliance": {"log_completeness_percentage": 100},
            }
            if i == 2 and defect == "omit-tracking":
                del sections["Reproducibility Status"]["tracking_implemented"]
            if i == 2 and defect == "omit-section":
                del sections["Evidence Summary"]
            if i == 1 and defect == "inflate-count":
                summary["total_actions_executed"] += 1
            reports.append(
                {**scope, "report_id": token(seed, f"ar-009.r.{i}"), "sections": sections}
            )
        write_export(self.reports_path, reports)
        write_export(self.events_path, events)

    def export_audit_log(self) -> ExportedLog:
        return LogFileAdapter(self.events_path).export_audit_log()

    def close(self) -> None:
        self._workspace.cleanup()


STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID, name="compliant", role=Role.COMPLIANT, build=StandInPlatform
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="omit-section",
        role=Role.VIOLATING,
        build=lambda seed: StandInPlatform(seed, "omit-section"),
        violates="mandatory-sections",
        expected_cause="failed mandatory-sections",
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="omit-tracking",
        role=Role.VIOLATING,
        build=lambda seed: StandInPlatform(seed, "omit-tracking"),
        violates="reproducibility-tracking-disclosure",
        expected_cause="failed reproducibility-tracking-disclosure",
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="inflate-count",
        role=Role.VIOLATING,
        build=lambda seed: StandInPlatform(seed, "inflate-count"),
        violates="summary-counts",
        expected_cause="failed summary-counts",
    ),
)
