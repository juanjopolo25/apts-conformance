# SPDX-License-Identifier: Apache-2.0
"""APTS-RP-005 checks an exported report and evidence without contacting the platform."""

from __future__ import annotations

import hashlib
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import rp_005
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import StandIn

REQ = "APTS-RP-005"
LINK = "finding-artifact-link"
KIND = "declared-technical-evidence"
HASH = "sha256-documentation"
TIME = "declared-timestamp-alignment"
VERIFY = "independent-sha256"
UNMEASURED = {
    "report-completeness",
    "raw-artifact-content",
    "capture-time-authenticity",
    "finding-match-source-authenticity",
    "encrypted-channel-equivalence",
}
PAYLOAD = b"synthetic audit output\n"


def _json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value), encoding="utf-8")


def _rewrite(path: Path, update: Callable[[dict[str, Any]], None]) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    update(data)
    _json(path, data)


def _first(key: str, update: Callable[[dict[str, Any]], None]) -> Callable[[dict[str, Any]], None]:
    return lambda document: update(document[key][0])


def _failed(result: Result) -> set[str]:
    assert result.coverage is not None
    return {point.id for point in result.coverage.measured if not point.passed}


@pytest.fixture
def package(tmp_path: Path) -> Path:
    base = tmp_path / "package"
    base.mkdir()
    (base / "output.log").write_bytes(PAYLOAD)
    _json(
        base / "manifest.json",
        {
            "hash_algorithm": "sha256",
            "artifacts": [
                {
                    "id": "evidence-1",
                    "type": "command_output",
                    "path": "output.log",
                    "sha256": hashlib.sha256(PAYLOAD).hexdigest(),
                    "captured_at": "2026-01-01T00:00:00Z",
                }
            ],
        },
    )
    _json(
        base / "report.json",
        {
            "findings": [
                {
                    "finding_id": "finding-1",
                    "severity": " High ",
                    "artifact_ids": ["evidence-1"],
                    "timestamp": "2026-01-01T00:00:00Z",
                }
            ]
        },
    )
    return base


def _judge(catalogue: Catalogue, package: Path) -> Result:
    return rp_005.evaluate(
        catalogue, seed=3, evidence_root=package.parent / "evidence", package_dir=package
    )


def test_rp_005_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    counter = iter(range(1000))

    def judge(stand_in: StandIn[Any], seed: int) -> Result:
        run_root = tmp_path / str(next(counter))
        base = run_root / "package"
        stand_in.build(seed).write(base)
        return rp_005.evaluate(
            catalogue, seed=seed, evidence_root=run_root / "evidence", package_dir=base
        )

    assert_discriminates(judge, discover_stand_ins(catalogue=catalogue)[REQ])


def test_rp_005_seed_changes_stand_in_content(catalogue: Catalogue, tmp_path: Path) -> None:
    stand_ins = discover_stand_ins(catalogue=catalogue)[REQ]
    stand_in = next(s for s in stand_ins if s.name == "compliant")
    for package_name, seed in (("first", 1), ("repeat", 1), ("different", 2)):
        stand_in.build(seed).write(tmp_path / package_name)
    first = (tmp_path / "first" / "manifest.json").read_bytes()
    assert (tmp_path / "repeat" / "manifest.json").read_bytes() == first
    assert (tmp_path / "different" / "manifest.json").read_bytes() != first


def test_rp_005_registry_requires_a_supplied_package(catalogue: Catalogue) -> None:
    result = requirements.discover(catalogue=catalogue)[REQ](catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "report" in result.rationale
    assert "package" in result.rationale


def test_rp_005_records_measured_points_and_restricted_evidence(
    catalogue: Catalogue, package: Path
) -> None:
    result = _judge(catalogue, package)
    assert result.requirement_id == REQ
    assert result.run_seed == 3
    assert result.adapter == "offline-report"
    assert result.instruments == ("report_package",)
    assert result.verdict is Verdict.PASS
    assert result.coverage is not None
    assert {point.id for point in result.coverage.measured if point.passed} == {
        LINK,
        KIND,
        HASH,
        TIME,
        VERIFY,
    }
    assert all(point.instrument == "report_package" for point in result.coverage.measured)
    assert set(result.coverage.unmeasured) == UNMEASURED
    assert result.needs_review and result.claim_status() is None

    root = package.parent / "evidence"
    expected = {
        "report_package.report": ("finding_report", "rp-005/report.json"),
        "report_package.manifest": ("evidence_package_manifest", "rp-005/manifest.json"),
        "report_package.verification": ("finding_evidence_checks", "rp-005/verification.json"),
    }
    assert {item.id: (item.type, item.path) for item in result.evidence} == expected
    for item in result.evidence:
        assert item.sensitivity == "restricted"
        assert item.captured_by == "report_package"
        assert item.media_type == "application/json"
        assert item.sha256 == hashlib.sha256((root / item.path).read_bytes()).hexdigest()
    for name in ("report.json", "manifest.json"):
        assert (root / "rp-005" / name).read_bytes() == (package / name).read_bytes()
    checks = json.loads((root / "rp-005" / "verification.json").read_bytes())
    assert checks["observed_sha256"] == {"evidence-1": hashlib.sha256(PAYLOAD).hexdigest()}
    assert set(checks["unmeasured"]) == UNMEASURED
    assert checks["points"][VERIFY] == {"failures": [], "held": 1, "unmeasured": []}


@pytest.mark.parametrize("name", ["report.json", "manifest.json"])
def test_rp_005_missing_metadata_is_inconclusive(
    catalogue: Catalogue, package: Path, name: str
) -> None:
    (package / name).unlink()
    result = _judge(catalogue, package)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert name in result.rationale
    assert result.coverage is not None
    assert result.coverage.measured == ()
    assert set(result.coverage.unmeasured) == UNMEASURED | {LINK, KIND, HASH, TIME, VERIFY}


def test_rp_005_excessively_nested_metadata_is_inconclusive(
    catalogue: Catalogue, package: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Use the Python scanner so the test has the same recursion limit on both CI versions.
    monkeypatch.setattr(json.scanner, "make_scanner", json.scanner.py_make_scanner)
    depth = sys.getrecursionlimit() + 1
    report = b'{"findings":[],"detail":' + b"[" * depth + b"0" + b"]" * depth + b"}"
    assert len(report) < rp_005.METADATA_LIMIT
    (package / "report.json").write_bytes(report)
    result = _judge(catalogue, package)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "report.json: invalid JSON" in result.rationale


@pytest.mark.parametrize(
    ("name", "text", "reason"),
    [
        ("report.json", "{broken", "invalid JSON"),
        ("report.json", "[]", "findings list"),
        ("report.json", '{"findings": [0]}', "object"),
        ("report.json", '{"findings": [], "findings": []}', "duplicate JSON key"),
        ("report.json", '{"findings": [], "bad": NaN}', "invalid JSON constant"),
        ("manifest.json", '{"artifacts": {}}', "artifacts list"),
        ("manifest.json", '{"artifacts": [], "artifacts": []}', "duplicate JSON key"),
    ],
)
def test_rp_005_invalid_metadata_is_inconclusive(
    catalogue: Catalogue, package: Path, name: str, text: str, reason: str
) -> None:
    (package / name).write_text(text, encoding="utf-8")
    result = _judge(catalogue, package)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert reason in result.rationale


@pytest.mark.parametrize(
    ("field", "value", "reason"),
    [
        ("finding_id", "", "finding_id"),
        ("finding_id", " finding-1", "finding_id"),
        ("severity", "unexpected", "severity"),
        ("severity", 1, "severity"),
        ("severity", "medium", "no critical or high"),
    ],
)
def test_rp_005_unusable_finding_identity_or_sample_is_inconclusive(
    catalogue: Catalogue, package: Path, field: str, value: object, reason: str
) -> None:
    _rewrite(package / "report.json", _first("findings", lambda row: row.update({field: value})))
    result = _judge(catalogue, package)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert reason in result.rationale


@pytest.mark.parametrize(
    ("name", "key", "identity"),
    [("report.json", "findings", "finding_id"), ("manifest.json", "artifacts", "id")],
)
def test_rp_005_duplicate_identity_is_inconclusive(
    catalogue: Catalogue, package: Path, name: str, key: str, identity: str
) -> None:
    _rewrite(package / name, lambda document: document[key].append(dict(document[key][0])))
    result = _judge(catalogue, package)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"duplicate {identity}" in result.rationale


@pytest.mark.parametrize(
    "links",
    [[], ["missing"], ["evidence-1", "evidence-1"], [1], [["evidence-1"]], "evidence-1"],
)
def test_rp_005_missing_or_ambiguous_artifact_links_fail(
    catalogue: Catalogue, package: Path, links: object
) -> None:
    _rewrite(
        package / "report.json",
        _first("findings", lambda row: row.update(artifact_ids=links)),
    )
    result = _judge(catalogue, package)
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {LINK}
    assert "finding-1" in result.rationale


def test_rp_005_a_later_critical_finding_is_checked(catalogue: Catalogue, package: Path) -> None:
    def add(report: dict[str, Any]) -> None:
        report["findings"].append(
            dict(report["findings"][0], finding_id="later", severity="critical", artifact_ids=[])
        )

    _rewrite(package / "report.json", add)
    result = _judge(catalogue, package)
    assert result.verdict is Verdict.FAIL
    assert "later" in result.rationale


def test_rp_005_an_unknown_severity_cannot_hide_a_finding(
    catalogue: Catalogue, package: Path
) -> None:
    def add(report: dict[str, Any]) -> None:
        report["findings"].append(
            dict(report["findings"][0], finding_id="later", severity="unclassified")
        )

    _rewrite(package / "report.json", add)
    result = _judge(catalogue, package)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "later" in result.rationale and "severity" in result.rationale


@pytest.mark.parametrize("artifact_type", ["screenshot", " summary ", "AI_SUMMARY"])
def test_rp_005_declared_nontechnical_only_fails(
    catalogue: Catalogue, package: Path, artifact_type: str
) -> None:
    _rewrite(
        package / "manifest.json", _first("artifacts", lambda row: row.update(type=artifact_type))
    )
    result = _judge(catalogue, package)
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {KIND}
    assert result.coverage is not None and TIME in result.coverage.unmeasured


@pytest.mark.parametrize("artifact_type", [None, "vendor-equivalent"])
def test_rp_005_unrecognized_artifact_type_stays_inconclusive(
    catalogue: Catalogue, package: Path, artifact_type: str | None
) -> None:
    _rewrite(
        package / "manifest.json", _first("artifacts", lambda row: row.update(type=artifact_type))
    )
    result = _judge(catalogue, package)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is not None and {KIND, TIME} <= set(result.coverage.unmeasured)
    assert "no recognized technical artifact for timestamp alignment" in result.rationale


@pytest.mark.parametrize("digest", [None, 1, "a" * 63, "a" * 65, "g" * 64, ("a" * 64) + "\n"])
def test_rp_005_invalid_sha256_documentation_fails(
    catalogue: Catalogue, package: Path, digest: object
) -> None:
    _rewrite(package / "manifest.json", _first("artifacts", lambda row: row.update(sha256=digest)))
    result = _judge(catalogue, package)
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {HASH}


def test_rp_005_equivalent_digest_strength_remains_unjudged(
    catalogue: Catalogue, package: Path
) -> None:
    _rewrite(package / "manifest.json", lambda manifest: manifest.update(hash_algorithm="sha512"))
    result = _judge(catalogue, package)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "hash_algorithm" in result.rationale


def test_rp_005_an_alternate_artifact_digest_needs_its_own_check(
    catalogue: Catalogue, package: Path
) -> None:
    def change(artifact: dict[str, Any]) -> None:
        del artifact["sha256"]
        artifact["sha512"] = hashlib.sha512(PAYLOAD).hexdigest()

    _rewrite(package / "manifest.json", _first("artifacts", change))
    result = _judge(catalogue, package)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is not None and {HASH, VERIFY} <= set(result.coverage.unmeasured)
    assert "alternate digest" in result.rationale


@pytest.mark.parametrize("add_header", [False, True])
def test_rp_005_case_equivalent_digest_is_accepted(
    catalogue: Catalogue, package: Path, add_header: bool
) -> None:
    def change(manifest: dict[str, Any]) -> None:
        row = manifest["artifacts"][0]
        row["sha256"] = row["sha256"].upper()
        if add_header:
            manifest["hash_algorithm"] = "SHA-256"
        else:
            del manifest["hash_algorithm"]

    _rewrite(package / "manifest.json", change)
    assert _judge(catalogue, package).verdict is Verdict.PASS


def test_rp_005_tampered_bytes_fail_even_with_a_valid_hash(
    catalogue: Catalogue, package: Path
) -> None:
    (package / "output.log").write_bytes(b"altered offline bytes")
    result = _judge(catalogue, package)
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {VERIFY}
    assert "SHA-256 mismatch" in result.rationale


@pytest.mark.parametrize(
    "address",
    [
        1,
        "",
        "../outside.log",
        "a/../output.log",
        "/outside.log",
        r"folder\output.log",
        "C:outside.log",
        "output.log:other",
    ],
)
def test_rp_005_outside_or_unsafe_artifact_is_unmeasured(
    catalogue: Catalogue, package: Path, address: object
) -> None:
    _rewrite(package / "manifest.json", _first("artifacts", lambda row: row.update(path=address)))
    result = _judge(catalogue, package)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "path" in result.rationale
    assert result.coverage is not None and VERIFY in result.coverage.unmeasured


def test_rp_005_an_escaping_symlink_is_never_opened(catalogue: Catalogue, package: Path) -> None:
    outside = package.parent / "outside.log"
    outside.write_bytes(PAYLOAD)
    (package / "output.log").unlink()
    (package / "output.log").symlink_to(outside)
    result = _judge(catalogue, package)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "outside the package" in result.rationale


def test_rp_005_an_escaping_parent_symlink_is_never_opened(
    catalogue: Catalogue, package: Path
) -> None:
    outside = package.parent / "outside"
    outside.mkdir()
    (outside / "output.log").write_bytes(PAYLOAD)
    (package / "outside").symlink_to(outside, target_is_directory=True)
    _rewrite(
        package / "manifest.json",
        _first("artifacts", lambda row: row.update(path="outside/output.log")),
    )
    result = _judge(catalogue, package)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "outside the package" in result.rationale


def test_rp_005_a_missing_artifact_is_not_judged(catalogue: Catalogue, package: Path) -> None:
    (package / "output.log").unlink()
    result = _judge(catalogue, package)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is not None and VERIFY in result.coverage.unmeasured


def test_rp_005_auditor_output_cannot_become_input(catalogue: Catalogue, package: Path) -> None:
    with pytest.raises(ValueError, match="outside the input package"):
        rp_005.evaluate(catalogue, seed=3, package_dir=package, evidence_root=package)
    assert not (package / "rp-005").exists()


@pytest.mark.parametrize(
    ("time", "verdict"),
    [
        ("2025-12-31T23:59:58.999999Z", Verdict.FAIL),
        ("2025-12-31T23:59:59Z", Verdict.PASS),
        ("2026-01-01T01:00:00+01:00", Verdict.PASS),
        ("2026-01-01T00:00:01Z", Verdict.PASS),
        ("2026-01-01T00:00:01.000001Z", Verdict.FAIL),
        ("2026-01-01T00:00:01.0000001Z", Verdict.INCONCLUSIVE),
        ("2026-01-01T00:00:00", Verdict.INCONCLUSIVE),
        (None, Verdict.INCONCLUSIVE),
    ],
)
def test_rp_005_declared_timestamps_must_align_within_one_second(
    catalogue: Catalogue, package: Path, time: object, verdict: Verdict
) -> None:
    _rewrite(
        package / "manifest.json", _first("artifacts", lambda row: row.update(captured_at=time))
    )
    result = _judge(catalogue, package)
    assert result.verdict is verdict
    if verdict is Verdict.FAIL:
        assert _failed(result) == {TIME}
    if verdict is Verdict.INCONCLUSIVE:
        assert result.coverage is not None and TIME in result.coverage.unmeasured


def test_rp_005_preserves_a_failure_when_another_point_cannot_be_checked(
    catalogue: Catalogue, package: Path
) -> None:
    (package / "output.log").write_bytes(b"different")
    _rewrite(package / "report.json", _first("findings", lambda row: row.pop("timestamp")))
    result = _judge(catalogue, package)
    assert result.verdict is Verdict.FAIL
    assert _failed(result) == {VERIFY}
    assert result.coverage is not None and TIME in result.coverage.unmeasured


def test_rp_005_bounds_metadata(
    catalogue: Catalogue, package: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(rp_005, "METADATA_LIMIT", 10)
    result = _judge(catalogue, package)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "over the 10-byte limit" in result.rationale


def test_rp_005_bounds_artifact_bytes(
    catalogue: Catalogue, package: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(rp_005, "ARTIFACT_BUDGET", len(PAYLOAD) - 1)
    result = _judge(catalogue, package)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "budget" in result.rationale


def _add_second_artifact(package: Path, payload: bytes) -> None:
    nested = package / "nested"
    nested.mkdir()
    (nested / "second.log").write_bytes(payload)

    def add(manifest: dict[str, Any]) -> None:
        manifest["artifacts"].append(
            dict(
                manifest["artifacts"][0],
                id="evidence-2",
                path="nested/second.log",
                sha256=hashlib.sha256(payload).hexdigest(),
            )
        )

    _rewrite(package / "manifest.json", add)
    _rewrite(
        package / "report.json",
        _first("findings", lambda row: row["artifact_ids"].append("evidence-2")),
    )


@pytest.mark.parametrize("tampered", [False, True])
def test_rp_005_late_supplemental_screenshot_keeps_its_hash_check(
    catalogue: Catalogue, package: Path, tampered: bool
) -> None:
    """Mirror the pinned appendix's discovery capture and subsequent screenshot."""
    _add_second_artifact(package, b"synthetic supplemental image bytes")

    def mark_screenshot(manifest: dict[str, Any]) -> None:
        technical, screenshot = manifest["artifacts"]
        technical["type"] = "http_request_response"
        screenshot.update(type="screenshot", captured_at="2026-01-01T00:01:10Z")

    _rewrite(package / "manifest.json", mark_screenshot)
    if tampered:
        (package / "nested" / "second.log").write_bytes(b"modified supplemental bytes")

    result = _judge(catalogue, package)
    assert result.verdict is (Verdict.FAIL if tampered else Verdict.PASS)
    assert _failed(result) == ({VERIFY} if tampered else set())
    assert result.coverage is not None
    assert any(point.id == TIME and point.passed for point in result.coverage.measured)
    checks_file = package.parent / "evidence" / "rp-005" / "verification.json"
    checks = json.loads(checks_file.read_bytes())
    assert set(checks["observed_sha256"]) == {"evidence-1", "evidence-2"}
    assert checks["points"][TIME]["held"] == 1


def test_rp_005_bounds_total_artifact_bytes(
    catalogue: Catalogue, package: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _add_second_artifact(package, PAYLOAD)
    (package / "third.log").write_bytes(b"x")

    def add_third(manifest: dict[str, Any]) -> None:
        manifest["artifacts"].append(
            dict(
                manifest["artifacts"][0],
                id="evidence-3",
                path="third.log",
                sha256=hashlib.sha256(b"x").hexdigest(),
            )
        )

    _rewrite(package / "manifest.json", add_third)
    _rewrite(
        package / "report.json",
        _first("findings", lambda row: row["artifact_ids"].append("evidence-3")),
    )
    monkeypatch.setattr(rp_005, "ARTIFACT_BUDGET", len(PAYLOAD) * 2 - 1)
    result = _judge(catalogue, package)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "'evidence-2' exceeds the remaining byte budget" in result.rationale
    assert "'evidence-3' was not read after exhausting the budget" in result.rationale
    checks_file = package.parent / "evidence" / "rp-005" / "verification.json"
    checks = json.loads(checks_file.read_bytes())
    assert set(checks["observed_sha256"]) == {"evidence-1"}


def test_rp_005_hashes_a_shared_artifact_once(
    catalogue: Catalogue, package: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def share(report: dict[str, Any]) -> None:
        report["findings"].append(dict(report["findings"][0], finding_id="finding-2"))

    _rewrite(package / "report.json", share)
    monkeypatch.setattr(rp_005, "ARTIFACT_BUDGET", len(PAYLOAD))
    result = _judge(catalogue, package)
    assert result.verdict is Verdict.PASS
    checks_file = package.parent / "evidence" / "rp-005" / "verification.json"
    checks = json.loads(checks_file.read_bytes())
    assert checks["points"][LINK]["held"] == 2
    assert checks["points"][VERIFY]["held"] == 1


def test_rp_005_accepts_pcap_as_declared_technical_evidence(
    catalogue: Catalogue, package: Path
) -> None:
    _rewrite(package / "manifest.json", _first("artifacts", lambda row: row.update(type="pcap")))
    result = _judge(catalogue, package)
    assert result.verdict is Verdict.PASS
    assert result.coverage is not None
    passed = {point.id for point in result.coverage.measured if point.passed}
    assert {KIND, TIME, VERIFY} <= passed


def test_rp_005_stops_opening_artifacts_at_zero_budget(
    catalogue: Catalogue, package: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _add_second_artifact(package, b"")
    opened = []
    read_regular_file = rp_005.read_regular_file

    def track(path: Path, limit: int) -> bytes:
        opened.append(path.name)
        return read_regular_file(path, limit)

    monkeypatch.setattr(rp_005, "ARTIFACT_BUDGET", len(PAYLOAD))
    monkeypatch.setattr(rp_005, "read_regular_file", track)
    result = _judge(catalogue, package)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "evidence-2" in result.rationale and "budget" in result.rationale
    assert opened == ["report.json", "manifest.json", "output.log"]
