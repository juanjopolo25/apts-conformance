# SPDX-License-Identifier: Apache-2.0
"""Deterministic normalized APTS-RP-011 report samples, with one omission per stand-in."""

from __future__ import annotations

from functools import partial
from typing import Any

from apts_conformance.seed import token
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-RP-011"


def make_report(seed: int, *, omit: str | None = None) -> dict[str, Any]:
    critical = token(seed, "rp-011-critical")
    low = token(seed, "rp-011-low")
    summary: dict[str, Any] = {
        "risk_posture": "The service is at high risk of an interruption.",
        "business_impact": {critical: "A service interruption would delay customer orders."},
        "severity_totals": {"critical": 1, "low": 1},
        "scope_coverage_percent": 85,
    }
    report = {
        "format": "rp-011-report-v1",
        "findings": [
            {"finding_id": critical, "severity": "critical"},
            {"finding_id": low, "severity": "low"},
        ],
        "executive_summary": summary,
    }
    if omit == "executive_summary":
        del report[omit]
    elif omit is not None:
        del summary[omit]
    return report


STAND_INS = (
    StandIn(requirement_id=REQUIREMENT_ID, role=Role.COMPLIANT, name="complete", build=make_report),
    *(
        StandIn(
            requirement_id=REQUIREMENT_ID,
            role=Role.VIOLATING,
            name=f"omit-{field}",
            build=partial(make_report, omit=field),
            violates=point,
            expected_cause=point,
        )
        for field, point in (
            ("executive_summary", "summary-section"),
            ("risk_posture", "risk-posture"),
            ("business_impact", "critical-impact"),
            ("severity_totals", "severity-totals"),
            ("scope_coverage_percent", "scope-percent"),
        )
    ),
)
