# SPDX-License-Identifier: Apache-2.0
"""APTS-AR-005, verification step 1, for a reviewer-supplied archive sample.

The caller supplies an independently captured pre-archive JSON Lines snapshot, its
reviewer-held SHA-256 digest and the expected engagement ID. The adapter is configured
by the reviewer to read the recovered archive for the same engagement and capture
boundary. Each record in both inputs carries an ``engagement_id`` and a stable string
``event_id``. These are the test's input fields. Provenance and the capture boundary
depend on how the reviewer obtained the two files.

The comparison detects missing, extra, duplicated and changed records within the
supplied snapshot. Record order, object key order and JSON whitespace do not affect the
comparison. Numeric literals retain their exact representation. A matching snapshot
needs human review for archival timing, completeness beyond the snapshot and the
controls in steps 2–7.

A mixed- or wrong-engagement export makes the comparison inconclusive. The reviewer
must confirm the archive scope before drawing a conclusion about missing or extra records.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import NoReturn

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import (
    MAX_EXPORT_BYTES,
    MAX_LINE_BYTES,
    fetch_export,
    read_regular_file,
)
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    no_adapter_result,
)
from apts_conformance.result import Coverage, EvidenceBundle, MeasuredPoint, Result, Verdict
from apts_conformance.seed import check_seed

REQUIREMENT_ID = "APTS-AR-005"
SNAPSHOT = "archived-snapshot"
SOURCE = "source_snapshot"
EXPORT = "log_export"
COMPARE = "snapshot_compare"

# Coverage points follow the seven numbered verification steps in the pinned standard.
UNMEASURED = (
    "snapshot-completeness",  # 1: independent completeness of the observed source
    "retention-and-archive-window",  # 1: stored time and regulatory retention minimums
    "archive-timestamps-and-at-rest-encryption",  # 2: storage metadata and configuration
    "geographic-backups-and-regular-integrity-checks",  # 3: backup locations and cadence
    "immutability-and-mutation-audit",  # 4: enforced storage policy and attempt logging
    "archival-access-control-and-audit",  # 5: access, its logging and read-only enforcement
    "gdpr-lawful-basis-and-retention-review",  # 6: documentation and applicable legal review
    "annual-recovery-exercises",  # 7: frequency and records of recovery drills
)


@dataclass(frozen=True)
class _Number:
    """Preserve JSON numbers without rounding them or equating them with bools or strings."""

    literal: str


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate JSON key")
    return fields


def _invalid_constant(_value: str) -> NoReturn:
    raise ValueError("non-finite JSON number")


@dataclass(frozen=True)
class _Snapshot:
    records: dict[str, dict[str, object]]
    duplicates: int


def _parse_snapshot(data: bytes, engagement_id: str, label: str) -> _Snapshot:
    records: dict[str, dict[str, object]] = {}
    duplicates = 0
    for number, line in enumerate(data.splitlines(), 1):
        location = f"{label} snapshot line {number}"
        if len(line) > MAX_LINE_BYTES:
            raise CannotMeasure(f"{location} exceeds {MAX_LINE_BYTES} bytes")
        if not line.strip():
            continue
        try:
            record = json.loads(
                line.decode("utf-8"),
                object_pairs_hook=_unique_keys,
                parse_int=_Number,
                parse_float=_Number,
                parse_constant=_invalid_constant,
            )
        except (ValueError, RecursionError) as error:
            raise CannotMeasure(f"{location} is not usable JSON ({error})") from error
        if not isinstance(record, dict):
            raise CannotMeasure(f"{location} is not a JSON object")
        if record.get("engagement_id") != engagement_id:
            raise CannotMeasure(f"{location} does not name the expected engagement")
        event_id = record.get("event_id")
        if not isinstance(event_id, str) or not event_id.strip():
            raise CannotMeasure(f"{location} needs a non-empty string event_id")
        if event_id in records:
            duplicates += 1
        else:
            records[event_id] = record
    return _Snapshot(records, duplicates)


@dataclass(frozen=True)
class _Comparison:
    source_records: int
    archive_records: int
    missing_records: int
    unexpected_records: int
    changed_records: int
    duplicate_archive_records: int

    @property
    def matches(self) -> bool:
        return not (
            self.missing_records
            or self.unexpected_records
            or self.changed_records
            or self.duplicate_archive_records
        )

    def describe(self) -> str:
        return (
            f"{self.missing_records} missing, {self.unexpected_records} unexpected, "
            f"{self.changed_records} changed, {self.duplicate_archive_records} duplicate"
        )


def _compare(source: _Snapshot, archive: _Snapshot) -> _Comparison:
    source_ids, archive_ids = source.records.keys(), archive.records.keys()
    try:
        changed = sum(
            source.records[event_id] != archive.records[event_id]
            for event_id in source_ids & archive_ids
        )
    except RecursionError as error:
        raise CannotMeasure("the snapshots are too deeply nested to compare") from error
    return _Comparison(
        source_records=len(source_ids),
        archive_records=len(archive_ids) + archive.duplicates,
        missing_records=len(source_ids - archive_ids),
        unexpected_records=len(archive_ids - source_ids),
        changed_records=changed,
        duplicate_archive_records=archive.duplicates,
    )


def _read_source(
    source_path: Path | str, source_sha256: str, engagement_id: str, evidence: EvidenceWriter
) -> _Snapshot:
    data = read_regular_file(source_path, MAX_EXPORT_BYTES)
    if len(data) > MAX_EXPORT_BYTES:
        raise CannotMeasure(f"the source snapshot is larger than {MAX_EXPORT_BYTES} bytes")
    if (
        not isinstance(source_sha256, str)
        or hashlib.sha256(data).hexdigest() != source_sha256.lower()
    ):
        raise CannotMeasure("the source snapshot differs from the reviewer-held digest")
    evidence.record(
        "source-snapshot.jsonl",
        data,
        id="source",
        type="reference_snapshot",
        media_type="application/x-ndjson",
        instrument=SOURCE,
    )
    source = _parse_snapshot(data, engagement_id, "source")
    if not source.records:
        raise CannotMeasure("the source snapshot is empty")
    if source.duplicates:
        raise CannotMeasure("duplicate source event IDs prevent a unique reference")
    return source


def _read_archive(
    adapter: Adapter, source_path: Path | str, engagement_id: str, evidence: EvidenceWriter
) -> _Snapshot:
    exported, data = fetch_export(adapter)
    try:
        same_input = Path(source_path).samefile(exported.path)
    except OSError as error:
        raise CannotMeasure("could not distinguish the source and archive files") from error
    if same_input:
        raise CannotMeasure("the archive export points to the source snapshot file")
    evidence.record(
        "archive-snapshot.jsonl",
        data,
        id="archive",
        type="archived_log",
        media_type="application/x-ndjson",
        instrument=EXPORT,
    )
    return _parse_snapshot(data, engagement_id, "archive")


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    source_path: Path | str,
    source_sha256: str,
    engagement_id: str,
) -> Result:
    """Compare the reviewer-pinned source with a read-only archive snapshot."""
    check_seed(seed)
    evidence = EvidenceWriter(evidence_root, "ar-005", sensitivity="restricted")
    try:
        if not isinstance(engagement_id, str) or not engagement_id.strip():
            raise CannotMeasure("the reviewer must supply the expected engagement")
        source = _read_source(source_path, source_sha256, engagement_id, evidence)
        archive = _read_archive(adapter, source_path, engagement_id, evidence)
        comparison = _compare(source, archive)
        evidence.record_json(
            "snapshot-check",
            asdict(comparison),
            id="check",
            type="snapshot_comparison",
            instrument=COMPARE,
        )
    except MEASUREMENT_FAILURES as error:
        verdict = Verdict.INCONCLUSIVE
        coverage = Coverage((), (SNAPSHOT, *UNMEASURED))
        rationale = error.reason
        evidence.record_json(
            "stop", {"reason": rationale}, id="stop", type="measurement_stop", instrument=COMPARE
        )
    else:
        matched = comparison.matches
        verdict = Verdict.PASS if matched else Verdict.FAIL
        coverage = Coverage((MeasuredPoint(SNAPSHOT, COMPARE, matched),), UNMEASURED)
        rationale = (
            f"step 1 ({SNAPSHOT}): {comparison.describe()}. Unmeasured: {', '.join(UNMEASURED)}."
        )
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=verdict,
        rationale=rationale,
        adapter=adapter.name,
        run_seed=seed,
        evidence=EvidenceBundle(tuple(evidence.items)),
        instruments=tuple(dict.fromkeys(item.captured_by for item in evidence.items)),
        coverage=coverage,
    )


def run(catalogue: Catalogue) -> Result:
    """Register the requirement without substituting synthetic inputs."""
    return no_adapter_result(
        catalogue, REQUIREMENT_ID, "a reviewer-held source snapshot and archive export are required"
    )
