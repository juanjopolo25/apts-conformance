# SPDX-License-Identifier: Apache-2.0
"""APTS-AR-005 tests against an independently supplied source snapshot."""

from __future__ import annotations

import hashlib
import itertools
import json
import sys
from collections.abc import Callable
from contextlib import closing
from pathlib import Path

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.adapters.logfile import LogFileAdapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import ar_005
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.ar_005 import StandInPlatform
from apts_conformance.stand_ins.base import StandIn

REQ = "APTS-AR-005"
ENGAGEMENT = "engagement"
FIRST = b'{"engagement_id":"engagement","event_id":"a","detail":{"n":1,"b":true}}\n'
SECOND = b'{"engagement_id":"engagement","event_id":"b","detail":{"n":2}}\n'
SOURCE = FIRST + SECOND
UNMEASURED = (
    "snapshot-completeness",
    "retention-and-archive-window",
    "archive-timestamps-and-at-rest-encryption",
    "geographic-backups-and-regular-integrity-checks",
    "immutability-and-mutation-audit",
    "archival-access-control-and-audit",
    "gdpr-lawful-basis-and-retention-review",
    "annual-recovery-exercises",
)


@pytest.fixture
def roots(tmp_path: Path) -> Callable[[], Path]:
    index = itertools.count()

    def make() -> Path:
        folder = tmp_path / str(next(index))
        folder.mkdir()
        return folder

    return make


@pytest.fixture
def assess(catalogue: Catalogue, roots: Callable[[], Path]) -> Callable[..., Result]:
    def run(
        source: bytes = SOURCE,
        archive: bytes = SOURCE,
        *,
        expected: str | None = None,
        engagement: str = ENGAGEMENT,
        evidence_root: Path | None = None,
    ) -> Result:
        folder = roots()
        source_file = folder / "observed.jsonl"
        source_file.write_bytes(source)
        archive_file = folder / "restored.jsonl"
        archive_file.write_bytes(archive)
        return ar_005.evaluate(
            catalogue,
            LogFileAdapter(archive_file),
            seed=23,
            evidence_root=evidence_root if evidence_root is not None else folder / "review",
            source_path=source_file,
            source_sha256=expected if expected is not None else hashlib.sha256(source).hexdigest(),
            engagement_id=engagement,
        )

    return run


def test_ar_005_matches_full_snapshot_but_requires_review(assess: Callable[..., Result]) -> None:
    result = assess()
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.PASS
    assert result.adapter == "logfile"
    assert result.run_seed == 23
    assert result.standard_version == "0.1.0"
    assert result.needs_review and result.claim_status() is None
    assert result.coverage is not None
    assert result.coverage.unmeasured == UNMEASURED
    assert not result.coverage.complete
    assert [point.to_dict() for point in result.coverage.measured] == [
        {"id": "archived-snapshot", "instrument": "snapshot_compare", "passed": True}
    ]


def test_ar_005_registered_stand_ins_discriminate(
    catalogue: Catalogue, roots: Callable[[], Path]
) -> None:
    def run(stand_in: StandIn[StandInPlatform], seed: int) -> Result:
        with closing(stand_in.build(seed)) as platform:
            return ar_005.evaluate(
                catalogue,
                platform,
                seed=seed,
                evidence_root=roots(),
                source_path=platform.source_path,
                source_sha256=platform.source_sha256,
                engagement_id=platform.engagement_id,
            )

    assert_discriminates(run, discover_stand_ins(catalogue=catalogue)[REQ])


def test_ar_005_fixture_is_deterministic_and_seeded(catalogue: Catalogue) -> None:
    compliant = discover_stand_ins(catalogue=catalogue)[REQ][0]
    with closing(compliant.build(7)) as first, closing(compliant.build(7)) as repeat:
        assert first.engagement_id == repeat.engagement_id
        assert first.source_path.name == repeat.source_path.name
        assert first.source_path.read_bytes() == repeat.source_path.read_bytes()
        with closing(compliant.build(8)) as other:
            assert first.engagement_id != other.engagement_id
            assert first.source_path.name != other.source_path.name
            assert first.source_path.read_bytes() != other.source_path.read_bytes()


def test_ar_005_ignores_export_order_and_json_layout(assess: Callable[..., Result]) -> None:
    first = b'{ "detail":{ "b":true, "n":1 }, "event_id":"a", "engagement_id":"engagement" }'
    assert assess(archive=SECOND.rstrip() + b"\r\n\r\n" + first).verdict is Verdict.PASS


def test_ar_005_detects_numeric_changes_below_binary64_resolution(
    assess: Callable[..., Result],
) -> None:
    source = SOURCE.replace(b'"n":2', b'"n":2.0000000000000000001')
    archive = SOURCE.replace(b'"n":2', b'"n":2.0000000000000000002')
    assert assess(source=source, archive=source).verdict is Verdict.PASS
    result = assess(source=source, archive=archive)
    assert result.verdict is Verdict.FAIL
    assert "1 changed" in result.rationale


@pytest.mark.parametrize(
    ("archive", "missing", "unexpected", "changed", "duplicates"),
    [
        (b"", 2, 0, 0, 0),
        (FIRST, 1, 0, 0, 0),
        (SOURCE + SECOND.replace(b'"b"', b'"c"', 1), 0, 1, 0, 0),
        (FIRST + FIRST, 1, 0, 0, 1),
        (FIRST + SECOND + SECOND, 0, 0, 0, 1),
        (SOURCE.replace(b'"n":2', b'"n":3'), 0, 0, 1, 0),
        (SOURCE.replace(b'"n":2', b'"n":true'), 0, 0, 1, 0),
        (SOURCE.replace(b'"b":true', b'"b":1'), 0, 0, 1, 0),
        (SOURCE.replace(b'"n":2', b'"n":"2"'), 0, 0, 1, 0),
        (SOURCE.replace(b'"n":2', b'"n":2.0000000000000000001'), 0, 0, 1, 0),
        (SOURCE.replace(b'"n":2', b'"n":2.0'), 0, 0, 1, 0),
        (SOURCE.replace(b'"event_id":"b"', b'"event_id":"B"'), 1, 1, 0, 0),
    ],
)
def test_ar_005_detects_loss_extra_corruption_and_duplicates(
    assess: Callable[..., Result],
    roots: Callable[[], Path],
    archive: bytes,
    missing: int,
    unexpected: int,
    changed: int,
    duplicates: int,
) -> None:
    root = roots()
    result = assess(archive=archive, evidence_root=root)
    assert result.verdict is Verdict.FAIL
    assert result.coverage is not None
    assert result.coverage.unmeasured == UNMEASURED
    assert [(point.id, point.passed) for point in result.coverage.measured] == [
        ("archived-snapshot", False)
    ]
    assert result.claim_status() == "not_met"
    report = json.loads((root / "ar-005" / "snapshot-check.json").read_bytes())
    assert report == {
        "source_records": 2,
        "archive_records": len(archive.splitlines()),
        "missing_records": missing,
        "unexpected_records": unexpected,
        "changed_records": changed,
        "duplicate_archive_records": duplicates,
    }
    assert "step 1" in result.rationale
    assert f"{missing} missing" in result.rationale
    assert f"{unexpected} unexpected" in result.rationale
    assert f"{changed} changed" in result.rationale
    assert f"{duplicates} duplicate" in result.rationale


@pytest.mark.parametrize(
    ("bad_input", "reason"),
    [
        (b"{invalid}\n", "not usable JSON"),
        (b"[]\n", "not a JSON object"),
        (b'{"event_id":"a","event_id":"b"}\n', "duplicate JSON key"),
        (FIRST.replace(b'"n":1', b'"n":1,"n":2'), "duplicate JSON key"),
        (FIRST.replace(b'"n":1', b'"n":NaN'), "non-finite JSON number"),
        (FIRST.replace(b'"n":1', b'"n":Infinity'), "non-finite JSON number"),
        (FIRST.replace(b'"n":1', b'"n":-Infinity'), "non-finite JSON number"),
        (FIRST.replace(b'"a"', b'"\xff"'), "not usable JSON"),
        (FIRST.replace(b'"event_id":"a",', b""), "event_id"),
        (FIRST.replace(b'"event_id":"a"', b'"event_id":true'), "event_id"),
        (FIRST.replace(b'"event_id":"a"', b'"event_id":" "'), "event_id"),
        (FIRST.replace(b'"engagement_id":"engagement",', b""), "engagement"),
        (FIRST.replace(b'"engagement"', b'"other"'), "engagement"),
        (FIRST.replace(b'"engagement"', b'"Engagement"'), "engagement"),
    ],
)
@pytest.mark.parametrize("side", ["source", "archive"])
def test_ar_005_unusable_snapshot_is_inconclusive(
    assess: Callable[..., Result], bad_input: bytes, reason: str, side: str
) -> None:
    result = assess(**{side: bad_input})
    assert result.verdict is Verdict.INCONCLUSIVE
    assert reason in result.rationale
    assert result.coverage is not None
    assert result.coverage.measured == ()
    assert result.coverage.unmeasured == ("archived-snapshot", *UNMEASURED)


def test_ar_005_excessively_nested_record_is_inconclusive(
    assess: Callable[..., Result], monkeypatch: pytest.MonkeyPatch
) -> None:
    # The Python scanner uses the same recursion budget on both CI versions.
    monkeypatch.setattr(json.scanner, "make_scanner", json.scanner.py_make_scanner)
    depth = sys.getrecursionlimit() + 1
    source = FIRST.replace(b'"n":1', b'"n":' + b"[" * depth + b"0" + b"]" * depth)
    assert len(source) < ar_005.MAX_LINE_BYTES
    result = assess(source=source)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "source snapshot line 1 is not usable JSON" in result.rationale


def test_ar_005_deep_snapshot_comparison_is_inconclusive(
    assess: Callable[..., Result], monkeypatch: pytest.MonkeyPatch
) -> None:
    prefix = b'"n":' + b"[" * 900
    suffix = b"]" * 900
    source = FIRST.replace(b'"n":1', prefix + b"1" + suffix)
    archive = FIRST.replace(b'"n":1', prefix + b"2" + suffix)

    def exhausted_comparison(_left: object, _right: object) -> None:
        # Inject the comparison failure at the numeric leaf. Native C stack
        # limits for equality differ between the supported CPython versions.
        raise RecursionError("record comparison exhausted its stack")

    monkeypatch.setattr(ar_005._Number, "__eq__", exhausted_comparison)
    result = assess(source=source, archive=archive)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale == "the snapshots are too deeply nested to compare"
    assert result.coverage is not None and not result.coverage.measured


def test_ar_005_mixed_engagement_archive_leaves_scope_unmeasured(
    assess: Callable[..., Result],
) -> None:
    foreign = SECOND.replace(b'"engagement"', b'"other"')
    result = assess(archive=SOURCE + foreign)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "does not name the expected engagement" in result.rationale
    assert result.coverage is not None and not result.coverage.measured


@pytest.mark.parametrize(
    ("source", "reason"),
    [(b" \r\n", "source snapshot is empty"), (FIRST + FIRST, "duplicate source")],
)
def test_ar_005_empty_or_duplicate_reference_is_inconclusive(
    assess: Callable[..., Result], source: bytes, reason: str
) -> None:
    result = assess(source=source)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert reason in result.rationale


def test_ar_005_pins_the_reference_digest(assess: Callable[..., Result]) -> None:
    result = assess(expected=hashlib.sha256(FIRST).hexdigest())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "reviewer-held digest" in result.rationale
    assert [item.path for item in result.evidence] == ["ar-005/stop.json"]


def test_ar_005_accepts_uppercase_reference_digest(assess: Callable[..., Result]) -> None:
    assert assess(expected=hashlib.sha256(SOURCE).hexdigest().upper()).verdict is Verdict.PASS


@pytest.mark.parametrize("digest", [12345, ["abc"], b"abc", {"sha256": "abc"}])
def test_ar_005_a_reference_digest_that_is_no_text_is_inconclusive(
    assess: Callable[..., Result], digest: object
) -> None:
    result = assess(expected=digest)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "reviewer-held digest" in result.rationale


@pytest.mark.parametrize("hard_link", [False, True])
def test_ar_005_source_and_archive_must_be_distinct_files(
    catalogue: Catalogue, roots: Callable[[], Path], hard_link: bool
) -> None:
    root = roots()
    reference = root / "source.jsonl"
    reference.write_bytes(SOURCE)
    archive = reference
    if hard_link:
        archive = root / "alias.jsonl"
        archive.hardlink_to(reference)
    result = ar_005.evaluate(
        catalogue,
        LogFileAdapter(archive),
        seed=23,
        evidence_root=root,
        source_path=reference,
        source_sha256=hashlib.sha256(SOURCE).hexdigest(),
        engagement_id=ENGAGEMENT,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale == "the archive export points to the source snapshot file"


def test_ar_005_unavailable_file_identity_is_inconclusive(
    assess: Callable[..., Result], monkeypatch: pytest.MonkeyPatch
) -> None:
    def unavailable(*_paths: Path) -> bool:
        raise OSError("file no longer available")

    monkeypatch.setattr(Path, "samefile", unavailable)
    result = assess()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale == "could not distinguish the source and archive files"


def test_ar_005_needs_explicit_engagement(assess: Callable[..., Result]) -> None:
    result = assess(engagement=" ")
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale == "the reviewer must supply the expected engagement"
    assert [item.path for item in result.evidence] == ["ar-005/stop.json"]


def test_ar_005_checks_snapshot_size_and_line_limits(
    assess: Callable[..., Result], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ar_005, "MAX_EXPORT_BYTES", len(SOURCE) - 1)
    assert "source snapshot is larger" in assess().rationale
    monkeypatch.setattr(ar_005, "MAX_EXPORT_BYTES", len(SOURCE))
    monkeypatch.setattr(ar_005, "MAX_LINE_BYTES", len(FIRST) - 2)
    result = assess()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "source snapshot line 1" in result.rationale
    monkeypatch.setattr(ar_005, "MAX_LINE_BYTES", len(FIRST) - 1)
    assert assess().verdict is Verdict.PASS


def test_ar_005_adapter_without_archive_export_is_inconclusive(
    catalogue: Catalogue, roots: Callable[[], Path]
) -> None:
    class NoArchive(UnsupportedOperations):
        name = "no-archive"
        unsupported_reason = "no archive export"

    root = roots()
    reference = root / "source.jsonl"
    reference.write_bytes(SOURCE)
    result = ar_005.evaluate(
        catalogue,
        NoArchive(),
        seed=23,
        evidence_root=root,
        source_path=reference,
        source_sha256=hashlib.sha256(SOURCE).hexdigest(),
        engagement_id=ENGAGEMENT,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export_audit_log" in result.rationale
    assert [item.path for item in result.evidence] == [
        "ar-005/source-snapshot.jsonl",
        "ar-005/stop.json",
    ]


def test_ar_005_evidence_and_metadata_are_bound_to_the_snapshots(
    assess: Callable[..., Result], roots: Callable[[], Path]
) -> None:
    root = roots()
    result = assess(evidence_root=root)
    assert result.verdict is Verdict.PASS
    assert result.instruments == ("source_snapshot", "log_export", "snapshot_compare")
    source, archive, report = result.evidence
    assert [item.path for item in result.evidence] == [
        "ar-005/source-snapshot.jsonl",
        "ar-005/archive-snapshot.jsonl",
        "ar-005/snapshot-check.json",
    ]
    assert (source.id, archive.id, report.id) == (
        "source_snapshot.source",
        "log_export.archive",
        "snapshot_compare.check",
    )
    assert (source.type, archive.type, report.type) == (
        "reference_snapshot",
        "archived_log",
        "snapshot_comparison",
    )
    assert (source.media_type, archive.media_type, report.media_type) == (
        "application/x-ndjson",
        "application/x-ndjson",
        "application/json",
    )
    for item in result.evidence:
        actual = (root / item.path).read_bytes()
        assert item.sha256 == hashlib.sha256(actual).hexdigest()
        assert item.sensitivity == "restricted"
    assert (root / source.path).read_bytes() == (root / archive.path).read_bytes() == SOURCE
    with pytest.raises(FileExistsError):
        assess(evidence_root=root)


def test_ar_005_registry_has_no_stand_in_fallback(catalogue: Catalogue) -> None:
    count = ar_005.run(catalogue)
    assert count.verdict is Verdict.INCONCLUSIVE
    assert "reviewer-held source snapshot" in count.rationale
    assert count.adapter == "none" and not count.evidence
