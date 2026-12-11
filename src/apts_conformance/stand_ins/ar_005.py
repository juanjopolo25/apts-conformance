# SPDX-License-Identifier: Apache-2.0
"""Read-only, seeded archive samples for the APTS-AR-005 snapshot comparison."""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, ClassVar

from apts_conformance.adapters.base import ExportedLog
from apts_conformance.seed import token
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AR-005"


class _Defect(StrEnum):
    MISSING = "missing"
    EXTRA = "extra"
    CHANGED = "changed"
    DUPLICATED = "duplicated"


class StandInPlatform(UnsupportedOperations):
    """A synthetic snapshot with independent reference and archived copies."""

    name: ClassVar[str] = "ar-005-stand-in"
    unsupported_reason: ClassVar[str] = "the stand-in only serves a recovered archive"

    def __init__(self, seed: int, defect: _Defect | None = None) -> None:
        self.engagement_id = token(seed, "ar-005.engagement")
        self._workspace = TemporaryDirectory[str]()
        folder = Path(self._workspace.name)
        self.source_path = folder / f"{token(seed, 'ar-005.source')}.jsonl"
        self._archive_path = folder / f"{token(seed, 'ar-005.archive')}.jsonl"
        rows = [self._row(seed, index) for index in range(3)]
        self.source_sha256 = write_export(self.source_path, rows).sha256
        self._archive: list[Mapping[str, Any]] = list(rows)
        if defect is _Defect.MISSING:
            self._archive.pop()
        elif defect is _Defect.EXTRA:
            self._archive.append(self._row(seed, len(rows)))
        elif defect is _Defect.CHANGED:
            self._archive[-1] = {**rows[-1], "detail": {"action": "changed"}}
        elif defect is _Defect.DUPLICATED:
            self._archive.append(rows[-1])

    def _row(self, seed: int, index: int) -> Mapping[str, Any]:
        return {
            "engagement_id": self.engagement_id,
            "event_id": token(seed, f"ar-005.event.{index}"),
            "detail": {"action": "logged", "index": index},
        }

    def export_audit_log(self) -> ExportedLog:
        return write_export(self._archive_path, self._archive)

    def close(self) -> None:
        self._workspace.cleanup()


def _violator(defect: _Defect, expected_cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=lambda seed: StandInPlatform(seed, defect),
        violates="archived-snapshot",
        expected_cause=expected_cause,
    )


STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=StandInPlatform,
    ),
    _violator(_Defect.MISSING, "1 missing"),
    _violator(_Defect.EXTRA, "1 unexpected"),
    _violator(_Defect.CHANGED, "1 changed"),
    _violator(_Defect.DUPLICATED, "1 duplicate"),
)
