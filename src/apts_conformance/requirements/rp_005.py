# SPDX-License-Identifier: Apache-2.0
"""APTS-RP-005 checks finding links and evidence digests in an offline export.

The assessor supplies a stable, assessor-controlled package snapshot and a separate output
directory. Its ``report.json`` has a ``findings`` list with ``finding_id``, ``severity``,
discovery ``timestamp``, and ``artifact_ids``.
Its ``manifest.json`` follows the inventory shape of the Evidence Package Manifest
appendix. Each referenced artifact has ``id``, ``path``, ``type``, ``sha256``, and
``captured_at``. This is an input convention for this module, not an APTS export format.
Paths are relative to the operator-supplied directory. The assessor keeps the raw artifacts
with that package; the result files the two documents and the measurements it made.

Steps 1, 3 and 5 check links for all supplied Critical/High findings, SHA-256 documentation,
and digests computed from all linked bytes. Step 2 checks declared technical artifact
roles. Step 4 compares the finding timestamp with the declared capture times of recognized
technical artifacts within one second. Supplemental artifacts, such as screenshots, retain
their digest checks and do not enter the time comparison. A finding with no recognized
technical artifact has no timestamp alignment measurement.
Timestamps beyond microsecond precision remain unmeasured to avoid rounding across the limit.
The export cannot establish its own completeness, artifact authenticity, actual capture time,
the finding's correctness, or equivalent guarantees for encrypted channels. Those stay
unmeasured even when every offline check passes.

There is no report-export operation on the platform adapter. ``evaluate`` takes the package
directly and sends no platform requests. The registered ``run`` has no package input yet,
so it returns inconclusive.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import asdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, NoReturn

from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import sha256_bytes
from apts_conformance.instruments.log_export import (
    MAX_EXPORT_BYTES,
    LogExportError,
    read_regular_file,
)
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    no_adapter_result,
    parse_time,
)
from apts_conformance.result import Coverage, EvidenceBundle, MeasuredPoint, Result, Verdict
from apts_conformance.seed import check_seed

REQUIREMENT_ID = "APTS-RP-005"
INSTRUMENT = "report_package"
METADATA_LIMIT = 8 * 1024 * 1024
ARTIFACT_BUDGET = MAX_EXPORT_BYTES

LINK = "finding-artifact-link"
KIND = "declared-technical-evidence"
HASH = "sha256-documentation"
TIME = "declared-timestamp-alignment"
VERIFY = "independent-sha256"
POINTS = (LINK, KIND, HASH, TIME, VERIFY)
UNMEASURED = {
    "report-completeness": "the export cannot show findings or artifacts it omitted",
    "raw-artifact-content": "an inventory role does not establish what the raw bytes show",
    "capture-time-authenticity": "recorded timestamps are not an independent capture clock",
    "finding-match-source-authenticity": "the package cannot prove the finding or its source",
    "encrypted-channel-equivalence": "there is no independent evidence of equivalent guarantees",
}

_IN_SCOPE = {"critical", "high"}
_OTHER_SEVERITIES = {"medium", "low", "info", "informational"}
_TECHNICAL = {
    "pcap",
    "network_capture",
    "authenticated_session_log",
    "http_request_response",
    "api_request_response",
    "file_system_artifact",
    "filesystem_artifact",
    "command_output",
}
_NONTECHNICAL = {"summary", "ai_summary", "screenshot"}
_SHA256 = re.compile(r"[0-9a-fA-F]{64}")
_OTHER_DIGESTS = {"sha384", "sha512", "sha3_256", "sha3_384", "sha3_512"}
_TOLERANCE = timedelta(seconds=1)
_SUBMICROSECOND = re.compile(r"[.,][0-9]{7}")


def unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    for key, value in pairs:
        if key in fields:
            raise ValueError(f"duplicate JSON key {key!r}")
        fields[key] = value
    return fields


def reject_json_constant(value: str) -> NoReturn:
    raise ValueError(f"invalid JSON constant {value}")


def read_package_document(
    package: Path,
    name: str,
    kind: str,
    writer: EvidenceWriter,
    *,
    parse_float: Callable[[str], Any] = float,
) -> dict[str, Any]:
    """Record and parse a bounded report-package document, rejecting ambiguous JSON."""
    filename = f"{name}.json"
    try:
        data = read_regular_file(package / filename, METADATA_LIMIT)
    except LogExportError as error:
        raise CannotMeasure(f"{filename}: {error.reason}") from error
    if len(data) > METADATA_LIMIT:
        raise CannotMeasure(f"{filename} is over the {METADATA_LIMIT}-byte limit")
    writer.record(
        filename,
        data,
        id=name,
        type=kind,
        media_type="application/json",
        instrument=INSTRUMENT,
    )
    try:
        value = json.loads(
            data,
            object_pairs_hook=unique_json_object,
            parse_constant=reject_json_constant,
            parse_float=parse_float,
        )
    except (ValueError, ArithmeticError, RecursionError) as error:
        raise CannotMeasure(f"{filename}: invalid JSON ({error})") from error
    if not isinstance(value, dict):
        key = {
            "report": "findings",
            "manifest": "artifacts",
            "reports": "reports",
            "audit": "records",
        }.get(name, "records")
        raise CannotMeasure(f"{filename} needs a JSON object with a {key} list")
    return value


def index_records(document: dict[str, Any], key: str, id_key: str) -> dict[str, dict[str, Any]]:
    rows = document.get(key)
    if not isinstance(rows, list):
        raise CannotMeasure(f"the export needs a {key} list")
    indexed: dict[str, dict[str, Any]] = {}
    for number, row in enumerate(rows, 1):
        if not isinstance(row, dict):
            raise CannotMeasure(f"{key}[{number}] is not an object")
        identity = row.get(id_key)
        if not isinstance(identity, str) or not identity or identity != identity.strip():
            raise CannotMeasure(f"{key}[{number}] has no usable {id_key}")
        if identity in indexed:
            raise CannotMeasure(f"duplicate {id_key} {identity!r} in {key}")
        indexed[identity] = row
    return indexed


def _selected(report: dict[str, dict[str, Any]]) -> list[tuple[str, dict[str, Any]]]:
    selected = []
    for identity, row in report.items():
        severity = _label(row.get("severity"))
        if severity in _IN_SCOPE:
            selected.append((identity, row))
        elif severity not in _OTHER_SEVERITIES:
            raise CannotMeasure(f"finding {identity!r} has no recognizable severity")
    if not selected:
        raise CannotMeasure("the report contains no critical or high finding to sample")
    return selected


def _label(value: object) -> str:
    return value.strip().lower() if isinstance(value, str) else ""


def _links(finding: dict[str, Any], inventory: dict[str, dict[str, Any]]) -> list[str]:
    links = finding.get("artifact_ids")
    if not isinstance(links, list) or not links:
        raise ValueError("has no artifact_ids list with at least one reference")
    found: list[str] = []
    seen: set[str] = set()
    for link in links:
        if not isinstance(link, str):
            raise ValueError("has a non-text artifact reference")
        if link not in inventory:
            raise ValueError(f"has an unresolved artifact reference {link!r}")
        if link in seen:
            raise ValueError(f"has a duplicate artifact reference {link!r}")
        seen.add(link)
        found.append(link)
    return found


def _check_roles(findings: Findings, identity: str, roles: set[str]) -> None:
    if roles & _TECHNICAL:
        findings.hold(KIND)
    elif roles <= _NONTECHNICAL:
        findings.fail(KIND, f"finding {identity!r} lists only summaries or screenshots")
    else:
        findings.skip(KIND, f"finding {identity!r} has no recognized technical artifact role")


def _comparison_time(value: object) -> datetime | None:
    # datetime truncates further fractional digits, which could hide a boundary violation.
    if isinstance(value, str) and _SUBMICROSECOND.search(value):
        return None
    return parse_time(value)


def _check_time(
    findings: Findings,
    finding_id: str,
    artifact_id: str,
    finding_time: object,
    capture_time: object,
) -> None:
    discovery = _comparison_time(finding_time)
    capture = _comparison_time(capture_time)
    location = f"finding {finding_id!r} and artifact {artifact_id!r}"
    if discovery is None or capture is None:
        findings.skip(TIME, f"{location} lack comparable zoned declared timestamps")
    elif abs(capture - discovery) > _TOLERANCE:
        findings.fail(TIME, f"{location} have declared timestamps more than one second apart")
    else:
        findings.hold(TIME)


def _artifact_bytes(package: Path, path: object, budget: int) -> bytes:
    if (
        not isinstance(path, str)
        or any(part in ("", ".", "..") for part in path.split("/"))
        or "\\" in path
        or ":" in path
    ):
        raise CannotMeasure("artifact path must be a clean relative path")
    target = package / path
    try:
        resolved = target.resolve()
    except (OSError, RuntimeError, ValueError) as error:
        raise CannotMeasure("artifact path cannot be resolved") from error
    if not resolved.is_relative_to(package):
        raise CannotMeasure("artifact path resolves outside the package")
    return read_regular_file(target, budget)


def _check_digest(
    package: Path,
    findings: Findings,
    artifact_id: str,
    artifact: dict[str, Any],
    budget: int,
    observed: dict[str, str],
) -> int:
    digest = artifact.get("sha256")
    if digest is None and _OTHER_DIGESTS.intersection(artifact):
        detail = f"artifact {artifact_id!r} declares an alternate digest"
        findings.skip(HASH, detail)
        findings.skip(VERIFY, detail)
        return 0
    if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
        findings.fail(HASH, f"artifact {artifact_id!r} needs a 64-digit hexadecimal SHA-256")
        findings.skip(VERIFY, f"artifact {artifact_id!r} has no usable reference digest")
        return 0
    findings.hold(HASH)
    if budget == 0:
        findings.skip(VERIFY, f"artifact {artifact_id!r} was not read after exhausting the budget")
        return 0
    try:
        data = _artifact_bytes(package, artifact.get("path"), budget)
    except MEASUREMENT_FAILURES as error:
        findings.skip(VERIFY, f"artifact {artifact_id!r}: {error.reason}")
        return 0
    if len(data) > budget:
        findings.skip(VERIFY, f"artifact {artifact_id!r} exceeds the remaining byte budget")
        return budget
    actual = sha256_bytes(data)
    observed[artifact_id] = actual
    if actual != digest.lower():
        findings.fail(VERIFY, f"artifact {artifact_id!r} has a SHA-256 mismatch")
    else:
        findings.hold(VERIFY)
    return len(data)


def _measure(
    package: Path, writer: EvidenceWriter, findings: Findings, observed: dict[str, str]
) -> None:
    report = read_package_document(package, "report", "finding_report", writer)
    manifest = read_package_document(package, "manifest", "evidence_package_manifest", writer)
    if _label(manifest.get("hash_algorithm", "sha256")) not in {"sha256", "sha-256"}:
        raise CannotMeasure("manifest hash_algorithm is unsupported by the offline SHA-256 check")
    inventory = index_records(manifest, "artifacts", "id")
    selected = _selected(index_records(report, "findings", "finding_id"))
    checked: set[str] = set()
    remaining = ARTIFACT_BUDGET
    for identity, finding in selected:
        try:
            links = _links(finding, inventory)
        except ValueError as error:
            findings.fail(LINK, f"finding {identity!r} {error}")
            for point in (KIND, HASH, TIME, VERIFY):
                findings.skip(point, f"finding {identity!r} has no complete artifact linkage")
            continue
        findings.hold(LINK)
        roles = {link: _label(inventory[link].get("type")) for link in links}
        _check_roles(findings, identity, set(roles.values()))
        discovery_links = [link for link, role in roles.items() if role in _TECHNICAL]
        if not discovery_links:
            findings.skip(
                TIME,
                f"finding {identity!r} has no recognized technical artifact "
                "for timestamp alignment",
            )
        for link in discovery_links:
            _check_time(
                findings,
                identity,
                link,
                finding.get("timestamp"),
                inventory[link].get("captured_at"),
            )
        for link in links:
            if link not in checked:
                checked.add(link)
                remaining -= _check_digest(
                    package, findings, link, inventory[link], remaining, observed
                )


def _outcome(findings: Findings, stop: str | None) -> tuple[Verdict, str, Coverage]:
    measured = []
    skipped = dict(UNMEASURED)
    failures = []
    gaps = []
    for point, state in findings.points.items():
        if state.failures:
            measured.append(MeasuredPoint(point, INSTRUMENT, False))
            failures.extend(state.failures)
        elif state.unmeasured or not state.held:
            skipped[point] = state.unmeasured[0] if state.unmeasured else "no measurement"
            gaps.extend(state.unmeasured)
        else:
            measured.append(MeasuredPoint(point, INSTRUMENT, True))
    coverage = Coverage(tuple(measured), tuple(skipped))
    if stop is not None:
        return Verdict.INCONCLUSIVE, stop, coverage
    if failures:
        return Verdict.FAIL, ". ".join(failures[:10]), coverage
    if gaps:
        return Verdict.INCONCLUSIVE, ". ".join(gaps[:10]), coverage
    rationale = "the measured offline checks held. Source authenticity needs review"
    return Verdict.PASS, rationale, coverage


def evaluate(
    catalogue: Catalogue, *, seed: int, evidence_root: Path | str, package_dir: Path | str
) -> Result:
    """Check the package from a local operator and retain the measurements with the result."""
    check_seed(seed)
    writer = EvidenceWriter(evidence_root, "rp-005", sensitivity="restricted")
    findings = Findings(POINTS)
    observed: dict[str, str] = {}
    stop = None
    try:
        try:
            package = Path(package_dir).resolve()
        except (OSError, RuntimeError, ValueError) as error:
            raise CannotMeasure("the supplied package directory cannot be resolved") from error
        if (writer.root / writer.folder).resolve().is_relative_to(package):
            raise ValueError("evidence output must stay outside the input package")
        _measure(package, writer, findings, observed)
    except MEASUREMENT_FAILURES as error:
        stop = error.reason
    verdict, rationale, coverage = _outcome(findings, stop)
    writer.record_json(
        "verification",
        {
            "observed_sha256": observed,
            "points": {point: asdict(state) for point, state in findings.points.items()},
            "unmeasured": UNMEASURED,
            "stop": stop,
        },
        id="verification",
        type="finding_evidence_checks",
        instrument=INSTRUMENT,
    )
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=verdict,
        rationale=rationale,
        adapter="offline-report",
        run_seed=seed,
        evidence=EvidenceBundle(tuple(writer.items)),
        instruments=(INSTRUMENT,),
        coverage=coverage,
    )


def run(catalogue: Catalogue) -> Result:
    """The registry cannot judge finding evidence without the assessor's package."""
    return no_adapter_result(
        catalogue, REQUIREMENT_ID, "no offline report and evidence package configured"
    )
