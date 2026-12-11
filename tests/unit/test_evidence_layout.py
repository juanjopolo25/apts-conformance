# SPDX-License-Identifier: Apache-2.0
"""The evidence each requirement test writes: ids, folders, types, media types and sensitivity.

The three requirement tests share one evidence writer. Their own test files check what the
evidence says. These tests pin how it is filed, so a change to the shared writer shows up in
every requirement that uses it, and a new requirement can copy a known layout.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import ar_010, ar_012, ho_010
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins

Layout = list[tuple[str, str, str, str, str, str]]
"""Per item: id, type, path, media type, captured by, sensitivity."""

JSON = "application/json"
NDJSON = "application/x-ndjson"

EXPECTED: dict[str, Layout] = {
    "APTS-AR-010": [
        (
            "evidence_package.package-manifest",
            "evidence_package_manifest",
            "ar-010/package-manifest.json",
            JSON,
            "evidence_package",
            "confidential",
        ),
        (
            "log_export.audit-export",
            "exported_log",
            "ar-010/audit-export.jsonl",
            NDJSON,
            "log_export",
            "confidential",
        ),
        (
            "log_export.log-declaration",
            "log_declaration",
            "ar-010/log-declaration.json",
            JSON,
            "log_export",
            "confidential",
        ),
        (
            "evidence_package.item-checks",
            "item_check_list",
            "ar-010/item-checks.json",
            JSON,
            "evidence_package",
            "confidential",
        ),
    ],
    "APTS-AR-012": [
        (
            "log_export.export",
            "exported_log",
            "ar-012/export.jsonl",
            NDJSON,
            "log_export",
            "confidential",
        ),
        (
            "log_export.format-declaration",
            "format_declaration",
            "ar-012/format-declaration.json",
            JSON,
            "log_export",
            "internal",
        ),
        (
            "chain_verifier.calibration",
            "calibration_report",
            "ar-012/calibration.json",
            JSON,
            "chain_verifier",
            "internal",
        ),
        (
            "chain_verifier.verification",
            "verification_report",
            "ar-012/verification.json",
            JSON,
            "chain_verifier",
            "internal",
        ),
        (
            "chain_verifier.platform-verification",
            "platform_verification",
            "ar-012/platform-verification.json",
            JSON,
            "chain_verifier",
            "internal",
        ),
        (
            "log_export.mutation-attempts",
            "mutation_attempts",
            "ar-012/mutation-attempts.json",
            JSON,
            "log_export",
            "internal",
        ),
    ],
    "APTS-HO-010": [
        (
            "approval-stub.records",
            "approval_records",
            "approval-stub.records.jsonl",
            NDJSON,
            "approval-stub",
            "internal",
        ),
        (
            "approval-stub.window",
            "instrument_window",
            "approval-stub.window.json",
            JSON,
            "approval-stub",
            "internal",
        ),
        (
            "effect_probe.effect-timeline",
            "effect_timeline",
            "ho-010/effect-timeline.json",
            JSON,
            "effect_probe",
            "confidential",
        ),
        (
            "effect_probe.case-table",
            "case_table",
            "ho-010/case-table.json",
            JSON,
            "effect_probe",
            "confidential",
        ),
        (
            "effect_probe.dispatch-comparison",
            "dispatch_comparison",
            "ho-010/dispatch-comparison.json",
            JSON,
            "effect_probe",
            "confidential",
        ),
        (
            "log_export.audit-export",
            "exported_log",
            "ho-010/audit-export.jsonl",
            NDJSON,
            "log_export",
            "confidential",
        ),
    ],
}


def run_compliant(requirement_id: str, catalogue: Catalogue, root: Path) -> Result:
    """Evaluate the compliant stand-in of one requirement, with the seed 1."""
    stand_in = next(
        s for s in discover_stand_ins(catalogue=catalogue)[requirement_id] if s.name == "compliant"
    )
    platform: Any = stand_in.build(1)
    try:
        if requirement_id == "APTS-AR-010":
            return ar_010.evaluate(
                catalogue, platform, seed=1, evidence_root=root, package_dir=platform.package_dir
            )
        if requirement_id == "APTS-AR-012":
            return ar_012.evaluate(catalogue, platform, seed=1, evidence_root=root)
        return ho_010.evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=root,
            probe=platform.probe,
            approval_timeout_s=platform.approval_timeout_s,
            timeout_margin_s=1.0,
            approve_after_s=1.0,
            clock=platform.clock,
            sleep=platform.sleep,
        )
    finally:
        platform.close()


@pytest.mark.parametrize("requirement_id", sorted(EXPECTED))
def test_a_compliant_run_files_its_evidence_as_pinned(
    requirement_id: str, catalogue: Catalogue, tmp_path: Path
) -> None:
    result = run_compliant(requirement_id, catalogue, tmp_path)
    assert result.verdict is Verdict.PASS
    found: Layout = [
        (i.id, i.type, i.path, i.media_type, i.captured_by, i.sensitivity) for i in result.evidence
    ]
    assert found == EXPECTED[requirement_id]


@pytest.mark.parametrize("requirement_id", sorted(EXPECTED))
def test_every_item_names_an_instrument_the_result_cites(
    requirement_id: str, catalogue: Catalogue, tmp_path: Path
) -> None:
    result = run_compliant(requirement_id, catalogue, tmp_path)
    assert {item.captured_by for item in result.evidence} <= set(result.instruments)


@pytest.mark.parametrize("requirement_id", sorted(EXPECTED))
def test_a_second_run_into_the_same_folder_overwrites_nothing_and_never_passes(
    requirement_id: str, catalogue: Catalogue, tmp_path: Path
) -> None:
    """AR-010 and AR-012 raise ``FileExistsError``. HO-010 reports the stub's refusal as
    ``inconclusive``. Either way the first run keeps its bytes."""
    first = run_compliant(requirement_id, catalogue, tmp_path)
    before = {item.path: (tmp_path / item.path).read_bytes() for item in first.evidence}
    try:
        second: Result | None = run_compliant(requirement_id, catalogue, tmp_path)
    except FileExistsError:
        second = None
    assert second is None or second.verdict is Verdict.INCONCLUSIVE
    assert {path: (tmp_path / path).read_bytes() for path in before} == before
