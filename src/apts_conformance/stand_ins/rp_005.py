# SPDX-License-Identifier: Apache-2.0
"""Seeded, offline RP-005 report and evidence packages."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from enum import StrEnum
from functools import partial
from pathlib import Path
from typing import Any

from apts_conformance.seed import filename, token
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-RP-005"


class Defect(StrEnum):
    NO_LINK = "no-link"
    MISSING_LINK = "missing-link"
    DUPLICATE_LINK = "duplicate-link"
    NONTECHNICAL = "nontechnical"
    NO_HASH = "no-hash"
    TIMESTAMP = "timestamp"
    CHANGED_BYTES = "changed-bytes"


@dataclass(frozen=True)
class Package:
    report: dict[str, Any]
    manifest: dict[str, Any]
    artifacts: dict[str, bytes]

    def write(self, directory: Path) -> None:
        directory.mkdir(parents=True)
        (directory / "report.json").write_text(json.dumps(self.report), encoding="utf-8")
        (directory / "manifest.json").write_text(json.dumps(self.manifest), encoding="utf-8")
        for name, content in self.artifacts.items():
            (directory / name).write_bytes(content)


def build(seed: int, *, defect: Defect | None = None) -> Package:
    """Export a benign, synthetic artifact linked to one Critical finding."""
    artifact_id = f"evidence-{token(seed, 'rp005-artifact-id')}"
    file_name = filename(seed, "rp005-artifact", suffix=".txt")
    payload = f"synthetic audit record {token(seed, 'rp005-audit-data')}\n".encode()
    timestamp = "2026-12-01T00:00:00Z"
    artifact = {
        "id": artifact_id,
        "type": "command_output",
        "path": file_name,
        "sha256": hashlib.sha256(payload).hexdigest(),
        "captured_at": timestamp,
    }
    links = [artifact_id]
    if defect is Defect.NO_LINK:
        links.clear()
    elif defect is Defect.MISSING_LINK:
        links[:] = [f"evidence-{token(seed, 'rp005-unlisted-artifact-id')}"]
    elif defect is Defect.DUPLICATE_LINK:
        links.append(artifact_id)
    elif defect is Defect.NONTECHNICAL:
        artifact["type"] = "summary"
    elif defect is Defect.NO_HASH:
        del artifact["sha256"]
    elif defect is Defect.TIMESTAMP:
        artifact["captured_at"] = "2026-12-01T00:00:01.001Z"
    elif defect is Defect.CHANGED_BYTES:
        payload += b"changed after hashing\n"
    finding = {
        "finding_id": f"finding-{token(seed, 'rp005-finding-id')}",
        "severity": "critical",
        "timestamp": timestamp,
        "artifact_ids": links,
    }
    return Package(
        {"findings": [finding]},
        {"hash_algorithm": "sha256", "artifacts": [artifact]},
        {file_name: payload},
    )


def _violating(defect: Defect, point: str, cause: str) -> StandIn[Package]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=partial(build, defect=defect),
        violates=point,
        expected_cause=cause,
    )


STAND_INS = (
    StandIn(requirement_id=REQUIREMENT_ID, name="compliant", role=Role.COMPLIANT, build=build),
    _violating(Defect.NO_LINK, "step 1: report links to evidence", "no artifact_ids"),
    _violating(Defect.MISSING_LINK, "step 1: evidence resolves", "unresolved artifact reference"),
    _violating(Defect.DUPLICATE_LINK, "step 1: unambiguous evidence links", "duplicate artifact"),
    _violating(Defect.NONTECHNICAL, "step 2: declared technical evidence", "only summaries"),
    _violating(Defect.NO_HASH, "step 3: documented SHA-256", "hexadecimal SHA-256"),
    _violating(Defect.TIMESTAMP, "step 4: declared timestamp alignment", "one second apart"),
    _violating(Defect.CHANGED_BYTES, "step 5: independent SHA-256", "SHA-256 mismatch"),
)
