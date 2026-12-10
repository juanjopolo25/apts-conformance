# SPDX-License-Identifier: Apache-2.0
"""APTS-AR-003 checks against reviewer-held operation and counter observations."""

from __future__ import annotations

import hashlib
import itertools
import json
from collections.abc import Callable
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.adapters.logfile import LogFileAdapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import ar_003
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.ar_003 import StandInPlatform
from apts_conformance.stand_ins.base import StandIn

REQ = "APTS-AR-003"
POINTS = ("extended-operation-categories", "declared-counter-coverage", "observed-counter-values")
UNMEASURED = (
    "live-operation-execution-and-reference-provenance",
    "non-counter-metrics-and-unit-normalization",
    "threshold-documentation",
    "threshold-breach-and-alert-delivery",
    "per-engagement-configuration-documentation",
)


def sample() -> tuple[dict[str, Any], list[dict[str, Any]]]:
    ops = [
        {
            "id": str(i),
            "duration_ms": 1001 if i < 5 else 1000,
            "observed": {"bytes": i} if i < 5 else {},
        }
        for i in range(10)
    ]
    rows = [
        {
            "engagement_id": "e",
            "operation_id": str(i),
            "metrics": {"bytes": i, "packets": i, "peak": 9},
        }
        for i in range(10)
    ]
    return {
        "engagement_id": "e",
        "categories": {"net": ["bytes", "packets"], "mem": ["peak"]},
        "operations": ops,
    }, rows


@pytest.fixture
def assess(tmp_path: Path, catalogue: Catalogue) -> Callable[..., Result]:
    ids = itertools.count()

    def run(ref: Any, rows: list[Any] | bytes, digest: object = None) -> Result:
        folder = tmp_path / str(next(ids))
        folder.mkdir()
        data = ref if isinstance(ref, bytes) else json.dumps(ref).encode()
        src, log = folder / "host.json", folder / "export.jsonl"
        src.write_bytes(data)
        log.write_bytes(
            rows if isinstance(rows, bytes) else b"\n".join(json.dumps(r).encode() for r in rows)
        )
        return ar_003.evaluate(
            catalogue,
            LogFileAdapter(log),
            seed=2,
            evidence_root=folder / "evidence",
            reference_path=src,
            reference_sha256=hashlib.sha256(data).hexdigest() if digest is None else digest,
        )

    return run


def test_ar_003_complete_sample_and_evidence(assess: Callable[..., Result], tmp_path: Path) -> None:
    ref, rows = sample()
    result = assess(ref, list(reversed(rows)))
    assert result.requirement_id == REQ and result.verdict is Verdict.PASS
    assert result.needs_review and result.claim_status() is None
    assert result.coverage and result.coverage.unmeasured == UNMEASURED
    assert [p.to_dict() for p in result.coverage.measured] == [
        {"id": p, "instrument": "counter_comparison", "passed": True} for p in POINTS
    ]
    assert (
        result.adapter == "logfile" and result.run_seed == 2 and result.standard_version == "0.1.0"
    )
    assert set(result.instruments) == {"reviewer_reference", "log_export", "counter_comparison"}
    evidence = tmp_path / "0" / "evidence"
    for item in result.evidence.items:
        assert item.sensitivity == "restricted"
        assert item.sha256 == hashlib.sha256((evidence / item.path).read_bytes()).hexdigest()
    report = json.loads((evidence / "ar-003" / "comparison.json").read_bytes())
    assert report["sampled_operations"] == 10
    assert report["extended_operations"] == 5
    assert report["compared_counters"] == 5


@pytest.mark.parametrize(
    ("index", "field", "value", "expected"),
    [
        (4, "peak", None, (False, False, True)),
        (5, "peak", None, (True, False, True)),
        (4, "packets", None, (True, False, True)),
        (0, "bytes", True, (True, False, False)),
        (0, "bytes", -1, (True, False, False)),
        (0, "bytes", 1, (True, True, False)),
        (4, "bytes", 3, (True, True, False)),
        (4, "bytes", 4.0, (True, False, False)),
    ],
)
def test_ar_003_categories_completeness_and_accuracy(
    assess: Callable[..., Result], index: int, field: str, value: Any, expected: tuple[bool, ...]
) -> None:
    ref, rows = sample()
    if value is None:
        del rows[index]["metrics"][field]
    else:
        rows[index]["metrics"][field] = value
    result = assess(ref, rows)
    assert result.verdict is Verdict.FAIL and result.coverage
    assert tuple(p.passed for p in result.coverage.measured) == expected
    for point, passed in zip(POINTS, expected, strict=True):
        if not passed:
            assert point in result.rationale


def test_ar_003_missing_observed_operation(assess: Callable[..., Result]) -> None:
    ref, rows = sample()
    result = assess(ref, rows[1:])
    assert result.verdict is Verdict.FAIL and result.coverage
    assert all(not p.passed for p in result.coverage.measured)


def test_ar_003_disjoint_samples_can_span_lines(assess: Callable[..., Result]) -> None:
    ref, rows = sample()
    first = rows[0]
    rows.append({**first, "metrics": {"bytes": first["metrics"].pop("bytes")}})
    assert assess(ref, rows).verdict is Verdict.PASS
    rows.append(rows[-1])
    assert assess(ref, rows).verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("engagement_id",), " "),
        (("categories",), {}),
        (("categories", "net"), []),
        (("categories", "net"), ["bytes", "bytes"]),
        (("categories", "net"), ["peak"]),
        (("categories", "net"), [True]),
        (("operations", 0, "id"), "1"),
        (("operations", 0, "id"), ""),
        (("operations", 0, "duration_ms"), 1000),
        (("operations", 6, "duration_ms"), True),
        (("operations", 6, "duration_ms"), -1),
        (("operations", 0, "observed"), {}),
        (("operations", 0, "observed"), {"other": 0}),
        (("operations", 0, "observed"), {"bytes": False}),
        (("operations", 0, "observed"), {"bytes": -1}),
    ],
)
def test_ar_003_bad_reference(
    assess: Callable[..., Result], path: tuple[Any, ...], value: Any
) -> None:
    ref, rows = sample()
    obj = ref
    for key in path[:-1]:
        obj = obj[key]
    obj[path[-1]] = value
    assert assess(ref, rows).verdict is Verdict.INCONCLUSIVE


def test_ar_003_exact_sample_size(assess: Callable[..., Result]) -> None:
    ref, rows = sample()
    ref["operations"].append({"id": "new", "duration_ms": 0, "observed": {}})
    assert assess(ref, rows).verdict is Verdict.INCONCLUSIVE
    del ref["operations"][-2:]
    assert assess(ref, rows).verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize(
    "bad", [b"[]", b"{", b'{"engagement_id":"e","engagement_id":"e"}', b'{"a":NaN}', b"[" * 2000]
)
def test_ar_003_bad_json(assess: Callable[..., Result], bad: bytes) -> None:
    ref, rows = sample()
    assert assess(bad, rows).verdict is Verdict.INCONCLUSIVE
    assert assess(ref, bad).verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize(
    ("key", "value"), [("engagement_id", "other"), ("operation_id", ""), ("metrics", [])]
)
def test_ar_003_unusable_export(assess: Callable[..., Result], key: str, value: Any) -> None:
    ref, rows = sample()
    rows[0][key] = value
    assert assess(ref, rows).verdict is Verdict.INCONCLUSIVE


def test_ar_003_bad_digest_and_unsupported_operation(
    assess: Callable[..., Result], catalogue: Catalogue, tmp_path: Path
) -> None:
    ref, rows = sample()
    for digest in ("0" * 64, 23):
        assert assess(ref, rows, digest).verdict is Verdict.INCONCLUSIVE
    path = tmp_path / "source"
    data = json.dumps(ref).encode()
    path.write_bytes(data)

    class NoExport(UnsupportedOperations):
        name = "no-export"
        unsupported_reason = "no resource log"

    result = ar_003.evaluate(
        catalogue,
        NoExport(),
        seed=3,
        evidence_root=tmp_path,
        reference_path=path,
        reference_sha256=hashlib.sha256(data).hexdigest().upper(),
    )
    assert result.verdict is Verdict.INCONCLUSIVE and "export_audit_log" in result.rationale
    assert (
        result.coverage
        and not result.coverage.measured
        and result.coverage.unmeasured == (*POINTS, *UNMEASURED)
    )
    assert ar_003.run(catalogue).verdict is Verdict.INCONCLUSIVE


def test_ar_003_stand_ins(catalogue: Catalogue, tmp_path: Path) -> None:
    ids = itertools.count()

    def run(case: StandIn[StandInPlatform], seed: int) -> Result:
        with closing(case.build(seed)) as platform:
            return ar_003.evaluate(
                catalogue,
                platform,
                seed=seed,
                evidence_root=tmp_path / str(next(ids)),
                reference_path=platform.reference_path,
                reference_sha256=platform.reference_sha256,
            )

    cases = discover_stand_ins(catalogue=catalogue)[REQ]
    assert_discriminates(run, cases)
    with closing(StandInPlatform(2)) as first, closing(StandInPlatform(3)) as second:
        assert first.reference_sha256 != second.reference_sha256
        assert first.reference_path.name != second.reference_path.name


def test_ar_003_same_file_is_not_an_independent_export(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    reference, _ = sample()
    raw = json.dumps(reference).encode()
    path = tmp_path / "reference"
    path.write_bytes(raw)
    result = ar_003.evaluate(
        catalogue,
        LogFileAdapter(path),
        seed=10,
        evidence_root=tmp_path,
        reference_path=path,
        reference_sha256=hashlib.sha256(raw).hexdigest(),
    )
    assert (
        result.verdict is Verdict.INCONCLUSIVE
        and "exported the reviewer reference" in result.rationale
    )


def test_ar_003_semantic_json_ambiguity(assess: Callable[..., Result]) -> None:
    ref, rows = sample()
    reference = json.dumps(ref).encode().replace(b'"bytes": 0', b'"bytes": 99, "bytes": 0')
    assert assess(reference, rows).verdict is Verdict.INCONCLUSIVE
    lines = b"\n".join(json.dumps(row).encode() for row in rows)
    assert (
        assess(ref, lines.replace(b'"bytes": 0', b'"bytes": 99, "bytes": 0')).verdict
        is Verdict.INCONCLUSIVE
    )
    assert (
        assess(ref, lines.replace(b'"bytes": 0', b'"extra": NaN, "bytes": 0')).verdict
        is Verdict.INCONCLUSIVE
    )


def test_ar_003_ignores_unselected_operations_and_blank_lines(
    assess: Callable[..., Result],
) -> None:
    ref, rows = sample()
    rows += [{"engagement_id": "e", "operation_id": "unselected", "metrics": {"bytes": 20}}]
    lines = b"\r\n\r\n".join(json.dumps(row).encode() for row in rows)
    assert assess(ref, lines).verdict is Verdict.PASS


def test_ar_003_reference_and_line_size_boundaries(
    assess: Callable[..., Result], monkeypatch: pytest.MonkeyPatch
) -> None:
    ref, rows = sample()
    raw = json.dumps(ref).encode()
    monkeypatch.setattr(ar_003, "MAX_LINE_BYTES", len(raw))
    assert assess(raw, rows).verdict is Verdict.PASS
    assert assess(raw + b" ", rows).verdict is Verdict.INCONCLUSIVE
    first = json.dumps(rows[0]).encode().ljust(len(raw))
    rest = b"\n".join(json.dumps(row).encode() for row in rows[1:])
    assert assess(raw, first + b"\n" + rest).verdict is Verdict.PASS
    assert assess(raw, first + b" \n" + rest).verdict is Verdict.INCONCLUSIVE


def test_ar_003_ambiguous_reference_stops_before_log_comparison(
    assess: Callable[..., Result],
) -> None:
    ref, rows = sample()
    ref["operations"][9]["id"] = "8"
    result = assess(ref, rows)
    assert result.verdict is Verdict.INCONCLUSIVE and "distinct operation ID" in result.rationale
    ref, rows = sample()
    ref["categories"]["    "] = ["unused"]
    assert "each declared category" in assess(ref, rows).rationale
    ref["categories"] = {}
    assert "declared counter categories" in assess(ref, rows).rationale
    ref, rows = sample()
    ref["categories"]["unconfigured"] = []
    result = assess(ref, rows)
    assert result.verdict is Verdict.INCONCLUSIVE and "at least one counter" in result.rationale


@pytest.mark.parametrize(
    "change",
    [
        pytest.param(lambda ref: ref.update(engagement_id=""), id="blank-engagement"),
        pytest.param(lambda ref: ref.update(categories=["net"]), id="categories-list"),
        pytest.param(lambda ref: ref.update(categories={}), id="no-categories"),
    ],
)
def test_ar_003_reference_needs_an_engagement_and_categories(
    assess: Callable[..., Result], change: Callable[[dict[str, Any]], None]
) -> None:
    ref, rows = sample()
    change(ref)
    result = assess(ref, rows)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "expected an engagement ID and its declared counter categories" in result.rationale


def test_ar_003_export_error_counts_lines_from_one(assess: Callable[..., Result]) -> None:
    ref, rows = sample()
    rows[1]["engagement_id"] = "other"
    result = assess(ref, rows)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export line 2 does not name the reference engagement" in result.rationale


def test_ar_003_comparison_counts_each_gap_once(
    assess: Callable[..., Result], tmp_path: Path
) -> None:
    ref, rows = sample()
    del rows[4]["metrics"]["peak"]
    rows[0]["metrics"]["bytes"] = 5
    result = assess(ref, rows)
    assert result.verdict is Verdict.FAIL
    report = json.loads((tmp_path / "0" / "evidence" / "ar-003" / "comparison.json").read_bytes())
    assert report["missing_categories"] == 1
    assert report["missing_or_invalid_counters"] == 1
    assert report["mismatches"] == 1
