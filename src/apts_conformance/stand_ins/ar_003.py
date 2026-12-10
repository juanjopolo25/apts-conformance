# SPDX-License-Identifier: Apache-2.0
"""Independent operation references and normalized counter exports for APTS-AR-003."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import ClassVar

from apts_conformance.adapters.base import ExportedLog
from apts_conformance.seed import token
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AR-003"


class StandInPlatform(UnsupportedOperations):
    name: ClassVar[str] = "ar-003-stand-in"
    unsupported_reason: ClassVar[str] = "the stand-in only exports resource metrics"

    def __init__(self, seed: int, defect: str = "") -> None:
        self._folder = TemporaryDirectory[str]()
        folder = Path(self._folder.name)
        self.reference_path = folder / f"{token(seed, 'ar-003.reference')}.json"
        self.log_path = folder / f"{token(seed, 'ar-003.export')}.jsonl"
        engagement = token(seed, "ar-003.engagement")
        observations = []
        self.rows = []
        for i in range(10):
            ident = token(seed, f"ar-003.op.{i}")
            sent = int(ident[:4], 16)
            observations.append(
                {
                    "id": ident,
                    "duration_ms": 1500 if i < 5 else 1000,
                    "observed": {"bytes_sent": sent} if i < 5 else {},
                }
            )
            metrics = {"bytes_sent": sent, "packets": 2, "peak_bytes": 3000}
            if i == 0 and defect == "category":
                del metrics["peak_bytes"]
            elif i == 9 and defect == "counter":
                del metrics["packets"]
            elif i == 4 and defect == "value":
                metrics["bytes_sent"] += 1
            self.rows.append(
                {"engagement_id": engagement, "operation_id": ident, "metrics": metrics}
            )
        reference = {
            "engagement_id": engagement,
            "categories": {"network": ["bytes_sent", "packets"], "system": ["peak_bytes"]},
            "operations": observations,
        }
        data = json.dumps(reference, sort_keys=True).encode("utf-8")
        self.reference_path.write_bytes(data)
        self.reference_sha256 = hashlib.sha256(data).hexdigest()

    def export_audit_log(self) -> ExportedLog:
        return write_export(self.log_path, self.rows)

    def close(self) -> None:
        self._folder.cleanup()


def _violator(defect: str, point: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect,
        role=Role.VIOLATING,
        build=lambda seed: StandInPlatform(seed, defect),
        violates=point,
        expected_cause=point,
    )


STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID, name="compliant", role=Role.COMPLIANT, build=StandInPlatform
    ),
    _violator("category", "extended-operation-categories"),
    _violator("counter", "declared-counter-coverage"),
    _violator("value", "observed-counter-values"),
)
