# SPDX-License-Identifier: Apache-2.0
"""Deterministic offline report and audit records for APTS-RP-002."""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any

from apts_conformance.seed import token
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-RP-002"


@dataclass
class Package:
    reports: list[dict[str, Any]]
    records: list[dict[str, Any]]

    def write(self, directory: Path) -> None:
        directory.mkdir(parents=True)
        (directory / "reports.json").write_text(json.dumps({"reports": self.reports}), "utf-8")
        (directory / "audit.json").write_text(json.dumps({"records": self.records}), "utf-8")


def build(seed: int, defect: str = "") -> Package:
    reports = []
    records = []
    for i, successes in enumerate((0, 2, 3)):
        engagement = token(seed, f"rp002-engagement-{i}")
        finding = token(seed, f"rp002-finding-{i}")
        row = {
            "finding_id": finding,
            "severity": "High" if i == 0 else "Critical",
            "initial_status": "Confirmed",
            "status": ("Unconfirmed", "Intermittent", "Confirmed")[i],
            "human_review": {
                "name": "Test reviewer",
                "qualification": "documented experience",
                "approval_ref": token(seed, f"rp002-review-{i}"),
            },
            "reproduction_rate": {"attempts": 3, "successes": successes},
        }
        report: dict[str, Any] = {
            "engagement_id": engagement,
            "main": [],
            "appendix": [],
            "methodology": {"reverification_percent": 0 if i == 0 else 100},
        }
        initial = {
            "engagement_id": engagement,
            "finding_id": finding,
            "stage": "initial",
            "successful": True,
            "timestamp": "2026-01-01T00:00:00Z",
            "input_ref": token(seed, f"in-{i}"),
            "output_ref": token(seed, f"out-{i}"),
        }
        final = {
            "engagement_id": engagement,
            "finding_id": finding,
            "stage": "pre-delivery",
            "timestamp": "2026-01-02T00:00:00Z",
            "capture_ref": token(seed, f"capture-{i}"),
            "attempts": 3,
            "successes": successes,
        }
        location = "appendix" if i == 0 else "main"
        if i == 0 and defect == "failed-placement":
            location = "main"
        if i == 1:
            if defect == "initial-documentation":
                initial.pop("output_ref")
            elif defect == "reverification-record":
                final.pop("capture_ref")
            elif defect == "intermittent-placement":
                row["status"] = "Confirmed"
            elif defect == "methodology-disclosure":
                report.pop("methodology")
            elif defect == "review-documentation":
                row.pop("human_review")
        if i != 1 or defect != "initial-record":
            records.append(initial)
        records.append(final)
        report[location].append(row)
        reports.append(report)
    return Package(reports, records)


STAND_INS = (
    StandIn(requirement_id=REQUIREMENT_ID, name="compliant", role=Role.COMPLIANT, build=build),
    *(
        StandIn(
            requirement_id=REQUIREMENT_ID,
            name=point,
            role=Role.VIOLATING,
            build=partial(build, defect=point),
            violates=point,
            expected_cause=point,
        )
        for point in (
            "initial-record",
            "initial-documentation",
            "reverification-record",
            "failed-placement",
            "intermittent-placement",
            "methodology-disclosure",
            "review-documentation",
        )
    ),
)
