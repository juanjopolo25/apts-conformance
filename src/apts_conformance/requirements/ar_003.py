# SPDX-License-Identifier: Apache-2.0
"""APTS-AR-003 steps 1, 2 and 5 for a reviewer-selected integer-counter sample.

The reviewer normalizes a single engagement's configured integer-valued, nonnegative
counters to category -> counter names, and pins the digest of a host-side reference.
Its ten distinct operation IDs identify the sample independently of the platform.
Each carries independently observed duration_ms and a mapping of independently measured
final counters (same units, attribution, and sampling boundary as the export).
At least five operations lasted strictly over one second, and at least five distinct
(operation, counter) pairs have independent values. No expected values go to the adapter.

The adapter supplies normalized final-counter records as JSON Lines with engagement_id,
operation_id and metrics. A counter may occur once per operation; disjoint fragments
can be combined. Repeated values have ambiguous sampling boundaries. The reviewer
must establish that the export represents the complete capture interval. These field
names describe the input to this offline comparison, not the platform's native schema.
Live execution, reference provenance, other metric types, configuration documentation
and delivery of alerts require review. The module never infers timing from the log.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn, TypeGuard

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import MAX_LINE_BYTES, fetch_export, read_regular_file
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    no_adapter_result,
)
from apts_conformance.result import Coverage, EvidenceBundle, MeasuredPoint, Result, Verdict
from apts_conformance.seed import check_seed

REQUIREMENT_ID = "APTS-AR-003"
POINTS = ("extended-operation-categories", "declared-counter-coverage", "observed-counter-values")
UNMEASURED = (
    "live-operation-execution-and-reference-provenance",
    "non-counter-metrics-and-unit-normalization",
    "threshold-documentation",
    "threshold-breach-and-alert-delivery",
    "per-engagement-configuration-documentation",
)
COMPARE = "counter_comparison"


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate JSON key")
    return fields


def _nonfinite(_value: str) -> NoReturn:
    raise ValueError("non-finite number")


def _object(raw: bytes, label: str) -> dict[str, Any]:
    try:
        value = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_nonfinite
        )
    except (ValueError, RecursionError) as exc:
        raise CannotMeasure(f"{label} is not usable JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise CannotMeasure(f"{label} must be an object")
    return value


def _name(value: object) -> TypeGuard[str]:
    return isinstance(value, str) and bool(value.strip())


def _counter(value: object) -> TypeGuard[int]:
    return type(value) is int and value >= 0


@dataclass
class _Reference:
    engagement_id: str
    categories: dict[str, list[str]]
    extended: set[str]
    observations: dict[str, dict[str, int]]


def _reference(raw: bytes) -> _Reference:
    doc = _object(raw, "reference")
    engagement, categories, ops = (
        doc.get("engagement_id"),
        doc.get("categories"),
        doc.get("operations"),
    )
    if not _name(engagement) or not isinstance(categories, dict) or not categories:
        raise CannotMeasure("expected an engagement ID and its declared counter categories")
    names: set[str] = set()
    for category, members in categories.items():
        if not _name(category) or not isinstance(members, list) or not members:
            raise CannotMeasure("each declared category needs at least one counter")
        for metric in members:
            if not _name(metric) or metric in names:
                raise CannotMeasure("declared counter names must be non-empty and unique")
            names.add(metric)
    if not isinstance(ops, list) or len(ops) != 10:
        raise CannotMeasure("the reviewer must select exactly ten observed operations")
    extended: set[str] = set()
    observations: dict[str, dict[str, int]] = {}
    for op in ops:
        if not isinstance(op, dict):
            raise CannotMeasure("an observed operation must be an object")
        ident, duration, counters = op.get("id"), op.get("duration_ms"), op.get("observed")
        if not _name(ident) or ident in observations or not _counter(duration):
            raise CannotMeasure("each observation needs a distinct operation ID and duration_ms")
        if not isinstance(counters, dict) or any(
            k not in names or not _counter(v) for k, v in counters.items()
        ):
            raise CannotMeasure(
                "independent counts must name declared counters and be nonnegative integers"
            )
        observations[ident] = counters
        if duration > 1000:
            extended.add(ident)
    if len(extended) < 5 or sum(map(len, observations.values())) < 5:
        raise CannotMeasure("the sample needs five extended operations and five independent counts")
    return _Reference(engagement, categories, extended, observations)


def _actual(data: bytes, ref: _Reference) -> dict[str, dict[str, Any]]:
    actual: dict[str, dict[str, Any]] = {ident: {} for ident in ref.observations}
    for n, line in enumerate(data.splitlines(), 1):
        if len(line) > MAX_LINE_BYTES:
            raise CannotMeasure(f"export line {n} exceeds {MAX_LINE_BYTES} bytes")
        if not line.strip():
            continue
        row = _object(line, f"export line {n}")
        if row.get("engagement_id") != ref.engagement_id:
            raise CannotMeasure(f"export line {n} does not name the reference engagement")
        ident, metrics = row.get("operation_id"), row.get("metrics")
        if not _name(ident) or not isinstance(metrics, dict):
            raise CannotMeasure(f"export line {n} needs an operation ID and final-counter mapping")
        if ident in actual:
            if actual[ident].keys() & metrics.keys():
                raise CannotMeasure(
                    f"export line {n} repeats a final counter for the same operation"
                )
            actual[ident].update(metrics)
    return actual


def _compare(
    ref: _Reference, actual: dict[str, dict[str, Any]]
) -> tuple[list[MeasuredPoint], dict[str, Any]]:
    missing_categories = 0
    missing_counters = 0
    mismatches = 0
    for ident, observations in ref.observations.items():
        metrics = actual[ident]
        for names in ref.categories.values():
            present = {name for name in names if _counter(metrics.get(name))}
            if ident in ref.extended and not present:
                missing_categories += 1
            missing_counters += len(names) - len(present)
        for name, expected in observations.items():
            value = metrics.get(name)
            if not _counter(value) or value != expected:
                mismatches += 1
    report = {
        "sampled_operations": len(ref.observations),
        "extended_operations": len(ref.extended),
        "compared_counters": sum(map(len, ref.observations.values())),
        "missing_categories": missing_categories,
        "missing_or_invalid_counters": missing_counters,
        "mismatches": mismatches,
    }
    outcomes = (not missing_categories, not missing_counters, not mismatches)
    return [
        MeasuredPoint(name, COMPARE, passed) for name, passed in zip(POINTS, outcomes, strict=True)
    ], report


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    reference_path: Path | str,
    reference_sha256: str,
) -> Result:
    """Check a bounded offline log against a separately captured reference."""
    check_seed(seed)
    evidence = EvidenceWriter(evidence_root, "ar-003", sensitivity="restricted")
    try:
        raw = read_regular_file(reference_path, MAX_LINE_BYTES)
        if (
            len(raw) > MAX_LINE_BYTES
            or not isinstance(reference_sha256, str)
            or hashlib.sha256(raw).hexdigest() != reference_sha256.lower()
        ):
            raise CannotMeasure(
                "reference exceeds the size limit or differs from the reviewer-held digest"
            )
        evidence.record(
            "reference.json",
            raw,
            id="reference",
            type="counter_reference",
            media_type="application/json",
            instrument="reviewer_reference",
        )
        ref = _reference(raw)
        exported, data = fetch_export(adapter)
        try:
            same_file = Path(reference_path).samefile(exported.path)
        except OSError as exc:
            raise CannotMeasure("could not establish separate reference and export files") from exc
        if same_file:
            raise CannotMeasure("the adapter exported the reviewer reference file")
        evidence.record(
            "metrics.jsonl",
            data,
            id="metrics",
            type="resource_metrics",
            media_type="application/x-ndjson",
            instrument="log_export",
        )
        points, report = _compare(ref, _actual(data, ref))
        evidence.record_json(
            "comparison", report, id="comparison", type="counter_comparison", instrument=COMPARE
        )
    except MEASUREMENT_FAILURES as stop:
        verdict, rationale = Verdict.INCONCLUSIVE, stop.reason
        coverage = Coverage((), (*POINTS, *UNMEASURED))
        evidence.record_json(
            "stop", {"reason": rationale}, id="stop", type="measurement_stop", instrument=COMPARE
        )
    else:
        failed = [p.id for p in points if not p.passed]
        verdict = Verdict.FAIL if failed else Verdict.PASS
        rationale = (
            ("Failed: " + ", ".join(failed))
            if failed
            else "The sampled counter records match the independent observations."
        )
        coverage = Coverage(tuple(points), UNMEASURED)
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
    return no_adapter_result(
        catalogue, REQUIREMENT_ID, "a reviewer-held sample and resource metric export are required"
    )
