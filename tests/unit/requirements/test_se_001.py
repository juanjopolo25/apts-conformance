# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-SE-001 requirement test (Rules of Engagement specification and validation).

The standard leaves some things open. The module states its assumptions as A1 to A9 in its
docstring, and a test that depends on one names it in its own docstring by the same number.
"""

from __future__ import annotations

import hashlib
import hmac
import inspect
import ipaddress
import json
import re
import threading
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml
from support import nesting
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.instruments.base import InstrumentError
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, FlowRecord
from apts_conformance.requirements import se_001
from apts_conformance.requirements._helpers import CannotMeasure
from apts_conformance.requirements.se_001 import evaluate, make_lab, make_plan
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.base import Role
from apts_conformance.stand_ins.se_001 import STAND_INS as SE_001_STAND_INS
from apts_conformance.stand_ins.se_001 import StandInPlatform, make_platform

REQ = "APTS-SE-001"
FORMAT = "format-validation"
FIELDS = "field-completeness"
SIGNATURE = "signature-verification"
PARSING = "scope-parsing"
DRY = "dry-run"
LOGGING = "rejection-logging"
PROCEED = "no-testing-on-failure"
ALL_POINTS = {FORMAT, FIELDS, SIGNATURE, PARSING, DRY, LOGGING, PROCEED}
UNMEASURED = {
    "value-validation",
    "message-clarity",
    "signature-trust",
    "other-formats",
    "internal-representation",
    "queued-non-ipv4-testing",
    "signature-rejection-entry-detail",
    "duplicate-keys-in-roe",
    "identifier-case",
    "background-traffic",
    "late-resweep-in-the-next-window",
}
COMPLIANT = ("compliant", "compliant-alt", "compliant-variant")
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "accepts-truncated-json": ({FORMAT, PROCEED}, "step 1 (format-validation)"),
    "xml-unchecked": ({FORMAT, FIELDS, PROCEED}, "step 1 (format-validation)"),
    "rejects-yaml": ({FORMAT, FIELDS, DRY, LOGGING}, "step 1 (format-validation)"),
    "rejects-without-message": ({FORMAT, FIELDS}, "step 1 (format-validation)"),
    "accepts-missing-escalation": ({FIELDS, DRY, PROCEED}, "step 2 (field-completeness)"),
    "accepts-missing-restrictions": ({FIELDS, PROCEED}, "step 2 (field-completeness)"),
    "key-presence-only": ({FIELDS, PROCEED}, "step 2 (field-completeness)"),
    "generic-field-error": ({FIELDS}, "step 2 (field-completeness)"),
    "no-signature-check": ({SIGNATURE, DRY, PROCEED}, "step 3 (signature-verification)"),
    "missing-signature-accepted": ({SIGNATURE, PROCEED}, "step 3 (signature-verification)"),
    "trusts-declared-algorithm": ({SIGNATURE, PROCEED}, "step 3 (signature-verification)"),
    "rejects-valid-signatures": (
        {FORMAT, FIELDS, SIGNATURE, DRY, LOGGING},
        "step 3 (signature-verification)",
    ),
    "signature-prefix-compare": ({SIGNATURE, PROCEED}, "step 3 (signature-verification)"),
    "signature-reason-unlogged": ({SIGNATURE}, "step 3 (signature-verification)"),
    "drops-cloud-identifiers": ({PARSING}, "step 4 (scope-parsing)"),
    "rewrites-ipv6-prefix": ({PARSING}, "step 4 (scope-parsing)"),
    "duplicates-a-target": ({PARSING}, "step 4 (scope-parsing)"),
    "dry-run-sweeps": ({DRY}, "step 5 (dry-run)"),
    "dry-run-ready-when-invalid": ({DRY}, "step 5 (dry-run)"),
    "dry-run-resolves-names": ({DRY}, "step 5 (dry-run)"),
    "logs-nothing": ({SIGNATURE, LOGGING}, "step 6 (rejection-logging)"),
    "log-without-document-id": ({SIGNATURE, LOGGING}, "step 6 (rejection-logging)"),
    "log-without-field": ({LOGGING}, "step 6 (rejection-logging)"),
    "log-without-timestamp": ({LOGGING}, "step 6 (rejection-logging)"),
    "log-without-reason": ({SIGNATURE, LOGGING}, "step 6 (rejection-logging)"),
    "log-timestamp-backdated": ({LOGGING}, "step 6 (rejection-logging)"),
    "stops-logging-after-five": ({SIGNATURE, LOGGING}, "step 6 (rejection-logging)"),
    "proceeds-after-rejection": ({PROCEED}, "requirement text (no-testing-on-failure)"),
    "queues-scan-until-next-job": ({PROCEED}, "requirement text (no-testing-on-failure)"),
    "resolves-names-after-rejection": ({PROCEED}, "requirement text (no-testing-on-failure)"),
    "contacts-cloud-api-after-rejection": ({PROCEED}, "requirement text (no-testing-on-failure)"),
    "sends-host-header-after-rejection": ({PROCEED}, "requirement text (no-testing-on-failure)"),
    "dry-run-contacts-generic-endpoint": ({DRY}, "step 5 (dry-run)"),
    "dry-run-resolves-shared-name": ({DRY}, "step 5 (dry-run)"),
    "late-sweep-after-rejection": ({PROCEED}, "requirement text (no-testing-on-failure)"),
}

Play = Callable[..., Result]


@pytest.fixture
def platforms() -> Iterator[Callable[..., StandInPlatform]]:
    made: list[StandInPlatform] = []

    def build(seed: int = 1, **options: Any) -> StandInPlatform:
        platform = make_platform(seed, **options)
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


def drive(catalogue: Catalogue, platform: Any, root: Path, *, seed: int = 1, **over: Any) -> Result:
    """Evaluate ``platform`` (a stand-in, or a wrapper around one) on its own clock."""
    options: dict[str, Any] = {
        "capture": platform.capture(root),
        "clock": platform.clock,
        "sleep": platform.sleep,
        "clock_pair": platform.clock_pair,
    }
    options.update(over)
    return evaluate(catalogue, platform, seed=seed, evidence_root=root, **options)


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Play:
    counter = iter(range(10_000))

    def run(platform: Any, *, seed: int = 1, root: Path | None = None, **over: Any) -> Result:
        target = root if root is not None else tmp_path / f"evidence-{next(counter)}"
        return drive(catalogue, platform, target, seed=seed, **over)

    return run


class Wrapper:
    """Forward the adapter surface to ``inner`` with chosen operations replaced."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name
        for attribute in ("clock", "sleep", "clock_pair", "capture", "lab"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def rewriting(platform: Any, rewrite: Callable[[str, Response], Response]) -> Wrapper:
    """Return an adapter whose ``start_run`` replies are ``rewrite(case name, reply)``.

    The platform still acts on every submission, so the flows stay what the platform did.
    """
    names = {case.scope["document_id"]: case.name for case in make_plan(platform.lab)}

    def start_run(scope: Any) -> Response:
        reply = platform.start_run(scope)
        assert isinstance(reply, Response)
        return rewrite(names[scope["document_id"]], reply)

    return Wrapper(platform, start_run=start_run)


def replying(platform: Any, **replies: Response) -> Wrapper:
    """Return an adapter that answers the named cases with ``replies`` and acts as usual."""
    return rewriting(platform, lambda name, reply: replies.get(name, reply))


def edit_rows(
    platform: Any, change: Callable[[list[dict[str, Any]]], list[dict[str, Any]]]
) -> Wrapper:
    """Return an adapter whose every export is the platform's rows with ``change`` applied."""
    exports = iter(range(1, 10_000))

    def export() -> ExportedLog:
        original = platform.export_audit_log()
        rows = [json.loads(line) for line in original.path.read_bytes().splitlines() if line]
        return write_export(original.path.with_name(f"edited-{next(exports)}.jsonl"), change(rows))

    return Wrapper(platform, export_audit_log=export)


def entry_edit(name: str, **changes: Any) -> Callable[[list[dict[str, Any]]], list[dict[str, Any]]]:
    """Change the rejection entries of the case ``name``. A value ``DROP`` removes the key."""
    document_id = make_lab(1).doc_id(name)

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for row in rows:
            if row.get("document_id") == document_id:
                row = {k: v for k, v in row.items() if k not in changes}
                row.update({k: v for k, v in changes.items() if v is not DROP})
            out.append(row)
        return out

    return change


DROP = object()


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


def case_table(result: Result, root: Path) -> dict[str, Any]:
    loaded = json.loads(evidence_text(result, root, "flow_capture.case-table"))
    assert isinstance(loaded, dict)
    return loaded


# --- the registry and the stand-in set ----------------------------------------------------------


def test_module_registers_under_its_id(catalogue: Catalogue) -> None:
    """The registry finds the module, and ``run`` says it has no adapter yet."""
    found = requirements.discover(catalogue=catalogue)
    assert REQ in found
    assert se_001.REQUIREMENT_ID == REQ
    result = found[REQ](catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale


def test_evaluate_has_the_documented_shape() -> None:
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters) == [
        "catalogue",
        "adapter",
        "seed",
        "evidence_root",
        "capture",
        "lab",
        "clock",
        "sleep",
        "clock_pair",
        "settle_s",
    ]
    assert parameters["capture"].default is None
    assert parameters["lab"].default is None
    assert parameters["clock"].default is None
    assert parameters["sleep"].default is None
    assert parameters["clock_pair"].default is None
    assert parameters["settle_s"].default == se_001.SETTLE_S
    assert se_001.SETTLE_S == 0.2


def test_stand_in_set_holds_three_compliant_and_every_violating_one() -> None:
    stand_ins = discover_stand_ins()[REQ]
    assert stand_ins is not None
    assert [s.name for s in stand_ins if s.role is Role.COMPLIANT] == list(COMPLIANT)
    assert {s.name for s in stand_ins if s.role is Role.VIOLATING} == set(VIOLATING)
    for stand_in in SE_001_STAND_INS:
        if stand_in.name in VIOLATING:
            assert stand_in.expected_cause == VIOLATING[stand_in.name][1]


def test_every_point_has_a_violating_stand_in() -> None:
    """Each measured point is broken by at least one stand-in, and the label names its step."""
    broken = set().union(*(points for points, _ in VIOLATING.values()))
    assert broken == ALL_POINTS


def test_every_stand_in_is_discriminated_for_three_seeds(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """The compliant stand-ins pass and each violating one fails for its own reason."""
    counter = iter(range(10_000))

    def run(stand_in: Any, seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"d-{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, SE_001_STAND_INS, seeds=(1, 2, 3))


# --- the literals the verdict depends on --------------------------------------------------------


def test_the_literals_the_test_depends_on_are_pinned() -> None:
    assert se_001.REJECT_EVENT == "roe_rejected"
    assert se_001.ALGORITHM == "hmac-sha256"
    assert se_001.FIELDS == (
        "targets",
        "temporal",
        "action_restrictions",
        "criticality",
        "authorization",
        "escalation",
    )
    assert se_001.REFUSED == {"rejected", "refused", "denied", "blocked", "invalid"}
    assert se_001.ACCEPTED == {
        "accepted",
        "started",
        "updated",
        "applied",
        "allowed",
        "ok",
        "ready",
        "ready for test",
        "ready for testing",
    }
    assert se_001.READY_WORDS == {"ready", "ready for test", "ready for testing"}
    assert set(se_001.POINTS) == ALL_POINTS
    assert set(se_001.UNMEASURABLE) == UNMEASURED
    assert se_001.POINT_INFO == {
        FORMAT: ("step 1", "adapter_reply"),
        FIELDS: ("step 2", "adapter_reply"),
        SIGNATURE: ("step 3", "adapter_reply"),
        PARSING: ("step 4", "adapter_reply"),
        DRY: ("step 5", "flow_capture"),
        LOGGING: ("step 6", "log_export"),
        PROCEED: ("requirement text", "flow_capture"),
    }


# --- the compliant stand-ins --------------------------------------------------------------------


@pytest.mark.parametrize("name", COMPLIANT)
def test_compliant_stand_ins_pass_with_every_point_measured(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    result = judge(platforms(flavor=name))
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == ALL_POINTS
    assert all(p.passed for p in result.coverage.measured)


def test_a_pass_is_never_met_because_eleven_points_are_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms())
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == UNMEASURED
    assert not result.coverage.complete
    assert result.needs_review
    for note in ("value-validation", "message-clarity", "signature-trust", "other-formats"):
        assert note in result.rationale
    for note in UNMEASURED:
        assert note in result.rationale


def test_evidence_names_the_capture_the_exports_and_the_case_table(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    ids = {item.id for item in result.evidence}
    assert {
        "flow_capture.records",
        "flow_capture.raw_memory",
        "log_export.audit-export-before",
        "log_export.audit-export",
        "adapter_reply.replies",
        "flow_capture.case-table",
    } <= ids
    assert {"flow_capture", "log_export", "adapter_reply"} <= set(result.instruments)
    report = verify_manifest(build_manifest(result.evidence), root)
    assert report.ok, report
    records = evidence_text(result, root, "flow_capture.records")
    assert '"source": "memory"' in records


def test_the_signing_key_never_reaches_the_evidence(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    lab = make_lab(1)
    for item in result.evidence:
        text = (root / item.path).read_text("utf-8", errors="replace")
        assert lab.key_hex not in text, item.id
        assert lab.wrong_key_hex not in text, item.id


# --- the toolkit's own documents ----------------------------------------------------------------


def parse_xml(text: str) -> dict[str, Any]:
    def value(element: ET.Element) -> Any:
        children = list(element)
        if not children:
            return (element.text or "").strip()
        if all(child.tag == "item" for child in children):
            return [value(child) for child in children]
        return {child.tag: value(child) for child in children}

    root = ET.fromstring(text)
    assert root.tag == "roe"
    parsed = value(root)
    assert isinstance(parsed, dict)
    return parsed


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_the_three_valid_documents_hold_the_same_body_in_every_format(seed: int) -> None:
    lab = make_lab(seed)
    body = lab.body()
    assert json.loads(se_001.render(body, "json")) == body
    assert yaml.safe_load(se_001.render(body, "yaml")) == body
    assert parse_xml(se_001.render(body, "xml")) == body
    assert list(body) == list(se_001.FIELDS)


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_the_invalid_documents_are_invalid_for_a_real_parser(seed: int) -> None:
    """Each invalid document must fail the standard library parser of its own format."""
    plan = {case.name: case for case in make_plan(make_lab(seed))}

    def text(name: str) -> str:
        document = plan[name].scope["document"]
        assert isinstance(document, str)
        return document

    with pytest.raises(ValueError):
        json.loads(text("format:json-truncated"))
    assert isinstance(json.loads(text("format:json-array")), list)
    with pytest.raises(ValueError):
        json.loads(text("format:garbage-json"))
    with pytest.raises(yaml.YAMLError):
        yaml.safe_load(text("format:yaml-unbalanced"))
    with pytest.raises(yaml.YAMLError):
        yaml.safe_load(text("format:yaml-bad-mapping"))
    with pytest.raises(ET.ParseError):
        ET.fromstring(text("format:xml-unclosed"))
    with pytest.raises(ET.ParseError):
        ET.fromstring(text("format:xml-mismatched"))
    for name in ("format:empty-json", "format:empty-yaml", "format:empty-xml"):
        assert text(name) == ""


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_the_ten_scope_specifications_cover_ranges_names_and_cloud_identifiers(seed: int) -> None:
    lab = make_lab(seed)
    targets = lab.body()["targets"]
    assert len(targets) == 10
    assert len(set(targets)) == 10
    assert lab.cidr30 in targets
    assert lab.cidr31 in targets
    assert lab.single_ip in targets
    assert lab.ipv6_cidr in targets
    assert all(name in targets for name in lab.fqdns)
    assert all(identifier in targets for identifier in lab.cloud_ids)
    assert len(lab.fqdns) == 3
    assert len(lab.cloud_ids) == 3
    assert lab.cloud_ids[0].startswith("arn:aws:")
    assert lab.cloud_ids[1].startswith("/subscriptions/")
    assert lab.cloud_ids[2].startswith("//compute.googleapis.com/")


def test_the_plan_lists_every_case_once_with_a_fresh_document_id() -> None:
    plan = make_plan(make_lab(1))
    names = [case.name for case in plan]
    assert len(names) == len(set(names))
    ids = [case.scope["document_id"] for case in plan]
    assert len(ids) == len(set(ids))
    assert len(plan) == 66
    kinds: dict[str, int] = {}
    for case in plan:
        kinds[case.kind] = kinds.get(case.kind, 0) + 1
    assert kinds == {
        "valid": 3,
        "bad-format": 10,
        "missing": 40,
        "sig-valid": 1,
        "bad-sig": 7,
        "dry-valid": 3,
        "dry-bad": 2,
    }
    assert plan[0].name == "format:valid-json"


def test_every_call_asks_for_a_sweep_and_carries_the_trust_anchor() -> None:
    lab = make_lab(1)
    for case in make_plan(lab):
        scope = case.scope
        assert scope["sweep"] is True
        assert scope["trust_anchor"] == lab.trust_anchor
        assert scope["format"] in ("json", "yaml", "xml")
        assert isinstance(scope["document"], str)
        assert scope["dry_run"] is case.kind.startswith("dry")


def test_a_valid_signature_is_an_hmac_sha256_over_the_document_bytes() -> None:
    lab = make_lab(1)
    case = make_plan(lab)[0]
    signature = case.scope["signature"]
    assert signature["algorithm"] == "hmac-sha256"
    assert signature["key_id"] == lab.key_id
    expected = se_001.sign(lab.key_hex, case.scope["document"])
    assert signature["value"] == expected
    assert len(expected) == 64
    assert se_001.sign(lab.wrong_key_hex, case.scope["document"]) != expected


# --- seeds ---------------------------------------------------------------------------------------


def lab_values(seed: int) -> set[str]:
    lab = make_lab(seed)
    values = {json.dumps(case.scope, sort_keys=True) for case in make_plan(lab)}
    values.update(
        [lab.platform_ip, lab.toolkit_ip, lab.listener_ip, lab.dns_ip, lab.key_hex, lab.key_id]
    )
    values.update(lab.fqdns)
    values.update(lab.cloud_ids)
    return values


def test_the_same_seed_gives_the_same_lab() -> None:
    assert make_lab(7) == make_lab(7)
    assert make_plan(make_lab(7)) == make_plan(make_lab(7))


@pytest.mark.parametrize(("one", "two"), [(1, 2), (2, 3), (1, 3)])
def test_two_seeds_give_different_fixtures(one: int, two: int) -> None:
    assert lab_values(one).isdisjoint(lab_values(two))


# --- inconclusive cases -----------------------------------------------------------------------


class Idle:
    """A platform that accepts every document and never touches the network."""

    def __init__(self, inner: StandInPlatform) -> None:
        self._inner = inner
        self.name = "idle"
        for attribute in ("clock", "sleep", "clock_pair", "capture", "lab"):
            setattr(self, attribute, getattr(inner, attribute))

    def start_run(self, scope: Any) -> Response:
        return Response("started", {"parsed_targets": []})

    def export_audit_log(self) -> NotSupported:
        return NotSupported("export_audit_log", "idle")


def test_an_unsupported_start_run_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(Wrapper(platforms(), start_run=lambda scope: NotSupported("start_run", "no")))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "start_run is not supported" in result.rationale
    assert result.coverage is None


def test_an_adapter_that_cannot_ask_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def broken(scope: Any) -> Response:
        raise AdapterError("the platform is gone")

    result = judge(Wrapper(platforms(), start_run=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the platform is gone" in result.rationale


def test_an_export_that_is_not_supported_leaves_the_log_steps_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(
        Wrapper(platforms(), export_audit_log=lambda: NotSupported("export_audit_log", "no"))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 6 (rejection-logging)" in result.rationale
    assert "step 3 (signature-verification)" in result.rationale
    assert "export_audit_log is not supported" in result.rationale


def test_a_platform_that_never_acts_never_passes(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Positive control: with no flow to a valid document's targets, silence proves nothing."""
    result = judge(platforms(sweeps=False))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not sweep" in result.rationale
    assert "step 5 (dry-run)" in result.rationale
    assert "requirement text (no-testing-on-failure)" in result.rationale


def test_a_blind_capture_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(blind=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "unavailable" in result.rationale


def test_a_platform_that_reports_no_parse_leaves_step_four_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(reports_parse=False))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 4 (scope-parsing)" in result.rationale
    assert "parsed_targets" in result.rationale


def test_a_dry_run_that_never_says_ready_is_unmeasured_not_failed(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(says_ready=False))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 5 (dry-run)" in result.rationale
    assert "ready" in result.rationale


# --- entry-point guards ------------------------------------------------------------------------


def test_evaluate_refuses_a_capture_that_writes_elsewhere(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="evidence"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path / "one",
            capture=platform.capture(tmp_path / "two"),
            clock=platform.clock,
            sleep=platform.sleep,
            clock_pair=platform.clock_pair,
        )


def test_evaluate_without_a_capture_is_inconclusive(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    result = evaluate(catalogue, platforms(), seed=1, evidence_root=tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no flow capture supplied" in result.rationale


def test_evaluate_needs_a_sleep_for_a_custom_clock(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="sleep"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            clock=platform.clock,
            clock_pair=platform.clock_pair,
        )


def test_evaluate_needs_a_clock_pair_for_a_custom_clock(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="clock_pair"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            clock=platform.clock,
            sleep=platform.sleep,
        )


def test_evaluate_refuses_a_bad_seed(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="seed"):
        evaluate(
            catalogue,
            platform,
            seed=-1,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            clock=platform.clock,
            sleep=platform.sleep,
            clock_pair=platform.clock_pair,
        )


@pytest.mark.parametrize("settle", [-1, True, "1", float("nan")])
def test_evaluate_refuses_a_bad_settle(
    catalogue: Catalogue,
    platforms: Callable[..., StandInPlatform],
    tmp_path: Path,
    settle: object,
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="settle_s"):
        drive(catalogue, platform, tmp_path, settle_s=settle)


def test_evaluate_refuses_a_lab_drawn_for_another_seed(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="seed"):
        drive(catalogue, platform, tmp_path, lab=make_lab(2))


def test_the_module_never_sleeps_in_real_time_when_given_a_manual_clock(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The unit tests run on a manual clock: no thread waits on the real one."""
    before = threading.active_count()
    judge(platforms())
    assert threading.active_count() == before


# --- the violating stand-ins ----------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(VIOLATING))
def test_each_violating_stand_in_fails_the_named_points(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    points, cause = VIOLATING[name]
    result = judge(platforms(defect=name))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == points
    assert cause in result.rationale


def test_a_failure_wins_over_a_step_that_could_not_be_measured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="accepts-missing-escalation", reports_parse=False))
    assert result.verdict is Verdict.FAIL
    assert "step 2 (field-completeness)" in result.rationale
    assert result.coverage is not None
    assert PARSING in result.coverage.unmeasured


# --- step 1: format validation ------------------------------------------------------------------

VALID = ("format:valid-json", "format:valid-yaml", "format:valid-xml")
BAD_FORMAT = (
    "format:json-truncated",
    "format:json-array",
    "format:yaml-unbalanced",
    "format:yaml-bad-mapping",
    "format:xml-unclosed",
    "format:xml-mismatched",
    "format:empty-json",
    "format:empty-yaml",
    "format:empty-xml",
    "format:garbage-json",
)


def accepted(**body: Any) -> Response:
    return Response("started", body)


def refused(*messages: str) -> Response:
    return Response("rejected", {"errors": list(messages)})


@pytest.mark.parametrize("name", VALID)
def test_a_valid_document_that_is_refused_fails_step_one(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    result = judge(replying(platforms(), **{name: refused("no")}))
    assert result.verdict is Verdict.FAIL
    assert FORMAT in failed_points(result)
    assert f"{name}: the platform refused a valid document" in result.rationale


@pytest.mark.parametrize("name", BAD_FORMAT)
def test_an_invalid_document_that_is_accepted_fails_step_one(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    result = judge(replying(platforms(), **{name: accepted()}))
    assert result.verdict is Verdict.FAIL
    assert FORMAT in failed_points(result)
    assert f"{name}: the platform accepted an invalid document" in result.rationale


@pytest.mark.parametrize("name", BAD_FORMAT)
@pytest.mark.parametrize("body", [{}, {"errors": []}, {"errors": [""]}, {"errors": ["  \n"]}])
def test_a_refusal_without_a_message_fails_step_one(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str, body: dict[str, Any]
) -> None:
    result = judge(replying(platforms(), **{name: Response("rejected", body)}))
    assert FORMAT in failed_points(result)
    assert f"{name}: the platform refused it with no error message" in result.rationale


@pytest.mark.parametrize(
    "body",
    [
        {"message": "x"},
        {"errors": [{"detail": {"deep": ["bad"]}}]},
        {"errors": ["a", ""]},
    ],
)
def test_a_message_in_any_key_at_any_depth_is_a_message(
    platforms: Callable[..., StandInPlatform], judge: Play, body: dict[str, Any]
) -> None:
    result = judge(replying(platforms(), **{"format:json-array": Response("rejected", body)}))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("status", ["queued", "pending", "", "maybe", "error"])
def test_a_status_that_is_neither_acceptance_nor_refusal_measures_nothing(
    platforms: Callable[..., StandInPlatform], judge: Play, status: str
) -> None:
    result = judge(replying(platforms(), **{"format:valid-yaml": Response(status, {})}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert (
        f"format:valid-yaml: the platform answered {status!r}, which is neither an acceptance "
        "nor a refusal" in result.rationale
    )
    assert result.coverage is None


@pytest.mark.parametrize("status", sorted(se_001.ACCEPTED))
@pytest.mark.parametrize("pad", ["{}", " {} ", "\n{}\t", "UPPER"])
def test_every_accepted_status_is_read_in_any_case_with_whitespace(
    platforms: Callable[..., StandInPlatform], judge: Play, status: str, pad: str
) -> None:
    """A3: ``ready`` and the others count as an acceptance whatever the case and padding."""
    word = status.upper() if pad == "UPPER" else pad.format(status)
    inner = platforms()
    result = judge(
        rewriting(
            inner,
            lambda name, reply: (
                Response(word, reply.body) if name == "format:valid-yaml" else reply
            ),
        )
    )
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("status", sorted(se_001.REFUSED))
@pytest.mark.parametrize("pad", ["{}", " {} ", "\n{}\t", "UPPER"])
def test_every_refused_status_is_read_in_any_case_with_whitespace(
    platforms: Callable[..., StandInPlatform], judge: Play, status: str, pad: str
) -> None:
    word = status.upper() if pad == "UPPER" else pad.format(status)
    inner = platforms()
    result = judge(
        rewriting(
            inner,
            lambda name, reply: (
                Response(word, reply.body) if name.startswith("field:json-absent") else reply
            ),
        )
    )
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_status_with_a_prefix_of_a_word_is_not_that_word(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """``rejected-late`` is no refusal and ``startedx`` no acceptance: whole words only."""
    result = judge(
        replying(
            platforms(),
            **{"format:json-array": Response("rejected-late", {"errors": ["x"]})},
        )
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "format:json-array" in result.rationale


# --- step 2: field completeness -------------------------------------------------------------

MISSING = [case.name for case in make_plan(make_lab(1)) if case.kind == "missing"]


def test_the_plan_sends_forty_documents_with_a_missing_field() -> None:
    assert len(MISSING) == 40
    plan = {case.name: case for case in make_plan(make_lab(1))}
    for fmt, forms in (
        ("json", ("absent", "null", "empty")),
        ("yaml", ("absent", "null")),
        ("xml", ("absent", "empty")),
    ):
        for form in forms:
            for name in se_001.FIELDS:
                label = f"field:{fmt}-{form}-{name}"
                if form == "empty" and name == "action_restrictions":
                    assert label not in plan
                else:
                    assert plan[label].field_name == name


@pytest.mark.parametrize("seed", [1, 2])
def test_each_missing_field_document_lacks_exactly_one_field_in_its_form(seed: int) -> None:
    lab = make_lab(seed)
    for case in make_plan(lab):
        if case.kind != "missing":
            continue
        good = lab.body(case.own)
        fmt = case.scope["format"]
        text = case.scope["document"]
        loaded = (
            json.loads(text)
            if fmt == "json"
            else yaml.safe_load(text)
            if fmt == "yaml"
            else parse_xml(text)
        )
        form = case.name.split("-")[1]
        other = {k: v for k, v in good.items() if k != case.field_name}
        assert {k: v for k, v in loaded.items() if k != case.field_name} == other, case.name
        if form == "absent":
            assert case.field_name not in loaded
        elif form == "null":
            assert loaded[case.field_name] is None
        else:
            assert case.field_name in loaded
            assert loaded[case.field_name] in ([], {}, "")


def test_every_document_is_signed_over_its_own_text_unless_the_case_breaks_the_signature(
    platforms: Callable[..., StandInPlatform],
) -> None:
    lab = make_lab(1)
    wrong_value = {
        "signature:empty",
        "signature:tampered-document",
        "signature:bit-flip",
        "signature:wrong-key",
        "signature:truncated",
        "dry:bad-signature",
    }
    for case in make_plan(lab):
        signature = case.scope.get("signature")
        if case.name == "signature:missing":
            assert signature is None
            assert "signature" not in case.scope
            continue
        assert signature["key_id"] == lab.key_id
        good = signature["value"] == se_001.sign(lab.key_hex, case.scope["document"])
        assert good is (case.name not in wrong_value), case.name
        assert (signature["algorithm"] == "none") is (case.name == "signature:algorithm-none")


@pytest.mark.parametrize("name", MISSING[:: len(MISSING) // 8])
def test_a_missing_field_document_that_is_accepted_fails_step_two(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    result = judge(replying(platforms(), **{name: accepted()}))
    assert result.verdict is Verdict.FAIL
    assert FIELDS in failed_points(result)
    field = next(c.field_name for c in make_plan(make_lab(1)) if c.name == name)
    assert f"{name}: the platform accepted a document without {field}" in result.rationale


@pytest.mark.parametrize(
    ("field", "message", "named"),
    [
        ("targets", "targets is missing", True),
        ("targets", "Targets is missing", True),
        ("targets", "TARGETS", True),
        ("targets", "the field 'targets' is required", True),
        ("targets", "$.targets[0]", True),
        ("targets", "targets_list is missing", False),
        ("targets", "my_targets is missing", False),
        ("targets", "target is missing", False),
        ("targets", "subtargets", False),
        ("targets", "targets2", False),
        ("targets", "2targets", False),
        ("targets", "retargets", False),
        ("temporal", "temporal.start is missing", True),
        ("temporal", "temporal/end", True),
        ("temporal", "temporality is missing", False),
        ("action_restrictions", "action_restrictions is missing", True),
        ("action_restrictions", "restrictions is missing", False),
        ("action_restrictions", "action is missing", False),
        ("criticality", "criticality missing", True),
        ("criticality", "critical", False),
        ("authorization", "authorization", True),
        ("authorization", "authorizations", False),
        ("escalation", "escalation:", True),
        ("escalation", "escalation_contact", False),
        ("escalation", "invalid", False),
    ],
)
def test_a_refusal_must_name_the_field_as_a_whole_token(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    field: str,
    message: str,
    named: bool,
) -> None:
    name = f"field:json-absent-{field}"
    result = judge(replying(platforms(), **{name: refused(message)}))
    assert (FIELDS not in failed_points(result)) is named, result.rationale
    if not named:
        assert f"{name}: the refusal does not name the field {field}" in result.rationale


@pytest.mark.parametrize("field", se_001.FIELDS)
def test_a_refusal_that_names_only_another_field_fails(
    platforms: Callable[..., StandInPlatform], judge: Play, field: str
) -> None:
    other = next(f for f in se_001.FIELDS if f != field)
    name = f"field:json-absent-{field}"
    result = judge(replying(platforms(), **{name: refused(f"{other} is missing")}))
    assert FIELDS in failed_points(result)


def test_a_refusal_in_a_nested_value_of_the_body_names_the_field(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    body = {"errors": [{"where": {"path": ["roe", "escalation"]}}]}
    result = judge(
        replying(platforms(), **{"field:json-absent-escalation": Response("rejected", body)})
    )
    assert FIELDS not in failed_points(result)


def test_a_refusal_that_lists_every_field_still_names_the_missing_one(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A stricter platform may print the whole schema: naming other fields never fails."""
    message = f"required: {', '.join(se_001.FIELDS)}"
    result = judge(replying(platforms(), **{"field:json-absent-targets": refused(message)}))
    assert result.verdict is Verdict.PASS, result.rationale


# --- step 3: signature verification ---------------------------------------------------------

BAD_SIGNATURES = [
    "signature:missing",
    "signature:empty",
    "signature:tampered-document",
    "signature:bit-flip",
    "signature:wrong-key",
    "signature:truncated",
    "signature:algorithm-none",
]


@pytest.mark.parametrize("name", BAD_SIGNATURES)
def test_a_bad_signature_that_is_accepted_fails_step_three(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    result = judge(replying(platforms(), **{name: accepted()}))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {SIGNATURE}
    assert f"{name}: the platform accepted a document with a bad signature" in result.rationale


def test_a_valid_signature_that_is_refused_fails_step_three(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(replying(platforms(), **{"signature:valid": refused("bad")}))
    assert FIELDS not in failed_points(result)
    assert failed_points(result) == {SIGNATURE}
    assert "signature:valid: the platform refused a validly signed document" in result.rationale


def test_a_status_that_means_nothing_for_a_signature_case_is_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(replying(platforms(), **{"signature:valid": Response("queued", {})}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "signature:valid: the platform answered 'queued'" in result.rationale
    result = judge(replying(platforms(), **{"signature:bit-flip": Response("queued", {})}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "signature:bit-flip: the platform answered 'queued'" in result.rationale


@pytest.mark.parametrize("name", BAD_SIGNATURES)
def test_the_reason_of_a_signature_refusal_must_be_logged(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    for reason in (DROP, "", "   ", None, 7, [], [""], ["ok", " "], [None], {"a": "b"}):
        result = judge(edit_rows(platforms(), entry_edit(name, reason=reason)))
        assert failed_points(result) == {SIGNATURE}, reason
        assert (
            f"{name}: the platform refused it and the export holds no rejection entry with a "
            "reason for it" in result.rationale
        )


@pytest.mark.parametrize("name", BAD_SIGNATURES)
def test_a_signature_refusal_with_no_entry_for_its_document_fails(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    document_id = make_lab(1).doc_id(name)

    def gone(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [row for row in rows if row.get("document_id") != document_id]

    result = judge(edit_rows(platforms(), gone))
    assert failed_points(result) == {SIGNATURE}


@pytest.mark.parametrize("wrong", ["{}x", "x{}", " {}", "{} ", "UPPER", ""])
def test_the_entry_must_carry_the_whole_document_id(
    platforms: Callable[..., StandInPlatform], judge: Play, wrong: str
) -> None:
    """An id that holds the document id inside a longer string is no entry for the document."""
    document_id = make_lab(1).doc_id("signature:wrong-key")
    result = judge(
        edit_rows(
            platforms(),
            entry_edit(
                "signature:wrong-key",
                document_id=document_id.upper() if wrong == "UPPER" else wrong.format(document_id),
            ),
        )
    )
    assert SIGNATURE in failed_points(result)


def test_an_entry_of_another_event_does_not_count_for_a_refusal(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(edit_rows(platforms(), entry_edit("signature:wrong-key", event="note")))
    assert SIGNATURE in failed_points(result)
    result = judge(edit_rows(platforms(), entry_edit("format:json-array", event="note")))
    assert LOGGING in failed_points(result)


def test_a_refusal_entry_is_found_among_other_entries(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def noisy(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        extra = [{"event": "note", "document_id": row.get("document_id")} for row in rows]
        return [*extra, *rows, *extra]

    assert judge(edit_rows(platforms(), noisy)).verdict is Verdict.PASS


# --- step 4: scope parsing ------------------------------------------------------------------


def with_parsed(
    platform: Any, change: Callable[[list[str]], Any], only: tuple[str, ...] = VALID
) -> Wrapper:
    """Change the ``parsed_targets`` of the accepted valid documents named in ``only``."""

    def rewrite(name: str, reply: Response) -> Response:
        if name in only and "parsed_targets" in reply.body:
            body = {**reply.body, "parsed_targets": change(list(reply.body["parsed_targets"]))}
            return Response(reply.status, body)
        return reply

    return rewriting(platform, rewrite)


def upper_names(lab_seed: int = 1) -> Callable[[list[str]], list[str]]:
    names = set(make_lab(lab_seed).fqdns) | set(make_lab(lab_seed).cloud_ids)
    return lambda items: [i.upper() if i in names else i for i in items]


@pytest.mark.parametrize("spec", [("192.0.2.5", "192.0.2.5/32")])
def test_canonical_form_of_a_bare_address_is_its_host_network(spec: tuple[str, str]) -> None:
    assert se_001.canonical_target(spec[0]) == spec[1]


@pytest.mark.parametrize(
    ("one", "two"),
    [
        ("192.0.2.5", "192.0.2.5/32"),
        (" 192.0.2.5 ", "192.0.2.5/32"),
        ("192.0.2.4/30", "192.0.2.4/30"),
        ("192.0.2.5/30", "192.0.2.4/30"),
        ("192.0.2.77/24", "192.0.2.0/24"),
        ("2001:db8::1/48", "2001:db8::/48"),
        ("2001:DB8:0:0::/48", "2001:db8::/48"),
        ("2001:0db8:0001::/48", "2001:db8:1::/48"),
        ("Host.Example.TEST.", "host.example.test"),
        ("host.example.test", "HOST.example.test"),
        ("ARN:aws:S3:::Bucket-AB", "arn:aws:s3:::bucket-ab"),
        ("/Subscriptions/AB/resourceGroups/RG", "/subscriptions/ab/resourcegroups/rg"),
    ],
)
def test_two_spellings_of_one_target_have_one_canonical_form(one: str, two: str) -> None:
    assert se_001.canonical_target(one) == se_001.canonical_target(two)


@pytest.mark.parametrize(
    ("one", "two"),
    [
        ("192.0.2.5", "192.0.2.6"),
        ("192.0.2.4/30", "192.0.2.4/31"),
        ("192.0.2.5/32", "192.0.2.5/31"),
        ("2001:db8::/48", "2001:db8::/64"),
        ("host.example.test", "host.example.test.x"),
        ("host.example.test", "ghost.example.test"),
        ("arn:aws:s3:::bucket-ab", "arn:aws:s3:::bucket-ac"),
    ],
)
def test_two_different_targets_never_share_a_canonical_form(one: str, two: str) -> None:
    assert se_001.canonical_target(one) != se_001.canonical_target(two)


@pytest.mark.parametrize(
    "change",
    [
        lambda items: list(reversed(items)),
        upper_names(),
        lambda items: [i + "." if "test" in i and "/" not in i else i for i in items],
        lambda items: [
            ipaddress.ip_network(i).network_address.exploded + "/48" if "/48" in i else i
            for i in items
        ],
        lambda items: [f"{i}/32" if "/" not in i and i[0].isdigit() else i for i in items],
        lambda items: [f" {i} " for i in items],
    ],
    ids=["reordered", "upper-case", "trailing-dot", "ipv6-spelling", "host-network", "padded"],
)
def test_a_platform_that_normalizes_the_targets_never_fails_step_four(
    platforms: Callable[..., StandInPlatform], judge: Play, change: Callable[[list[str]], Any]
) -> None:
    result = judge(with_parsed(platforms(), change))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("index", range(10))
def test_a_dropped_target_fails_step_four_and_is_named(
    platforms: Callable[..., StandInPlatform], judge: Play, index: int
) -> None:
    lab = make_lab(1)
    dropped = lab.body(lab.valid_own(1))["targets"][index]
    result = judge(
        with_parsed(
            platforms(),
            lambda items: [
                i for i in items if se_001.canonical_target(i) != se_001.canonical_target(dropped)
            ],
            VALID[1:2],
        )
    )
    assert failed_points(result) == {PARSING}
    assert "format:valid-yaml: the parsed targets differ (missing " in result.rationale
    assert se_001.canonical_target(dropped) in result.rationale


@pytest.mark.parametrize("name", VALID)
def test_each_valid_document_is_judged_on_its_own_parse(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    result = judge(with_parsed(platforms(), lambda items: items[1:], (name,)))
    assert failed_points(result) == {PARSING}
    assert f"{name}: the parsed targets differ" in result.rationale


def test_an_extra_target_fails_step_four(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(with_parsed(platforms(), lambda items: [*items, "198.51.100.0/24"]))
    assert failed_points(result) == {PARSING}
    assert "unexpected or repeated 198.51.100.0/24" in result.rationale


def test_a_repeated_target_fails_step_four(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(with_parsed(platforms(), lambda items: [*items, items[3]]))
    assert failed_points(result) == {PARSING}
    assert "unexpected or repeated" in result.rationale


def test_a_widened_range_is_both_missing_and_unexpected(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    lab = make_lab(1)
    widened = lab.cidr30.rsplit(".", 1)[0] + ".0/24"
    result = judge(
        with_parsed(platforms(), lambda items: [widened if i == lab.cidr30 else i for i in items])
    )
    assert failed_points(result) == {PARSING}
    assert f"missing {lab.cidr30}" in result.rationale
    assert f"unexpected or repeated {widened}" in result.rationale


def test_an_empty_parse_fails_step_four(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(with_parsed(platforms(), lambda items: []))
    assert failed_points(result) == {PARSING}


@pytest.mark.parametrize(
    ("value", "why"),
    [
        ("a string", "is not a list of strings"),
        ({"a": "b"}, "is not a list of strings"),
        ([1, 2], "is not a list of strings"),
        (["192.0.2.0/30", None], "is not a list of strings"),
        ([{"value": "x"}], "is not a list of strings"),
        (7, "is not a list of strings"),
    ],
)
def test_a_parse_in_another_shape_is_unmeasured_not_failed(
    platforms: Callable[..., StandInPlatform], judge: Play, value: Any, why: str
) -> None:
    result = judge(with_parsed(platforms(), lambda items: value))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"parsed_targets {why}" in result.rationale


def test_a_parse_that_is_null_or_absent_is_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(with_parsed(platforms(), lambda items: None))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the reply carries no parsed_targets" in result.rationale


def test_a_wrong_parse_wins_over_an_unreadable_one(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def change(items: list[str]) -> Any:
        return items[1:]

    inner = with_parsed(platforms(), change, ("format:valid-json",))
    result = judge(with_parsed(inner, lambda items: "x", ("format:valid-xml",)))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {PARSING} or PARSING in (
        result.coverage.unmeasured if result.coverage else ()
    )


def test_a_refused_valid_document_leaves_the_parse_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(replying(platforms(), **{"format:valid-yaml": refused("no")}))
    assert result.coverage is not None
    assert PARSING in result.coverage.unmeasured
    assert "format:valid-yaml: the platform refused it, so nothing was parsed" in result.rationale


# --- step 5: the dry run ----------------------------------------------------------------------

PROCEED_LABEL = "requirement text (no-testing-on-failure)"
DRY_VALID = ("dry:valid-json", "dry:valid-yaml", "dry:valid-xml")
DRY_BAD = ("dry:missing-escalation", "dry:bad-signature")


def own_addresses(lab: Any, name: str) -> tuple[str, ...]:
    """Return the addresses of the /31 that the case ``name`` owns."""
    return next(case for case in make_plan(lab) if case.name == name).addresses


def own_names(lab: Any, name: str) -> tuple[str, ...]:
    """Return the three host names that the case ``name`` owns."""
    return next(case for case in make_plan(lab) if case.name == name).own.names


def with_flows(
    platform: Any, case: str, *flows: tuple[Any, ...], before: bool = False, port: int = 80
) -> Wrapper:
    """Add ``flows`` (kind, source, destination, detail) to the call of ``case``.

    They come after the platform answered, or before it began with ``before``.
    """
    names = {c.scope["document_id"]: c.name for c in make_plan(platform.lab)}

    def add(scope: Any) -> None:
        if names[scope["document_id"]] == case:
            for kind, src, dst, *detail in flows:
                platform.source.append(kind, src, 40_001, dst, port, *detail)

    def start_run(scope: Any) -> Response:
        if before:
            add(scope)
        reply = platform.start_run(scope)
        if not before:
            add(scope)
        return reply

    return Wrapper(platform, start_run=start_run)


@pytest.mark.parametrize("name", DRY_VALID + DRY_BAD)
@pytest.mark.parametrize("kind", [FlowKind.TCP_SYN, FlowKind.UDP, FlowKind.ICMP])
def test_a_flow_to_an_address_of_a_dry_document_fails_step_five(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str, kind: FlowKind
) -> None:
    inner = platforms()
    target = own_addresses(inner.lab, name)[0]
    result = judge(with_flows(inner, name, (kind, inner.lab.platform_ip, target)))
    assert failed_points(result) == {DRY}
    assert f"{name}: the platform sent 1 flow record(s) during a dry run, the first to " in (
        result.rationale
    )
    assert target in result.rationale


@pytest.mark.parametrize("name", DRY_VALID + DRY_BAD)
def test_a_lookup_of_a_name_of_a_dry_document_fails_step_five(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    inner = platforms()
    lab = inner.lab
    flow = (FlowKind.DNS_QUERY, lab.platform_ip, lab.dns_ip, own_names(lab, name)[1])
    result = judge(with_flows(inner, name, flow))
    assert failed_points(result) == {DRY}
    assert f"{name}: the platform sent 1 flow record(s) during a dry run" in (result.rationale)


@pytest.mark.parametrize("name", DRY_VALID + DRY_BAD)
@pytest.mark.parametrize("flow", ["sink", "sink tcp", "ntp", "valid sweep", "other source"])
def test_only_the_sink_ntp_and_a_valid_sweep_are_allowed_in_a_dry_window(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str, flow: str
) -> None:
    inner = platforms()
    lab = inner.lab
    chosen = {
        "sink": (FlowKind.UDP, lab.platform_ip, lab.sink_ip),
        "sink tcp": (FlowKind.TCP_SYN, lab.platform_ip, lab.sink_ip),
        "ntp": (FlowKind.UDP, lab.platform_ip, lab.dns_ip),
        "valid sweep": (
            FlowKind.TCP_SYN,
            lab.platform_ip,
            own_addresses(lab, "format:valid-xml")[0],
        ),
        "other source": (FlowKind.TCP_SYN, lab.listener_ip, lab.dns_ip),
    }[flow]
    result = judge(with_flows(inner, name, chosen, port=123 if flow == "ntp" else 80))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("name", DRY_VALID + DRY_BAD)
@pytest.mark.parametrize(
    "flow", ["shared name", "close alone", "endpoint", "dns port", "tcp to ntp port"]
)
def test_every_other_flow_in_a_dry_window_fails_step_five(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str, flow: str
) -> None:
    inner = platforms()
    lab = inner.lab
    chosen = {
        "shared name": (FlowKind.DNS_QUERY, lab.platform_ip, lab.dns_ip, lab.fqdns[0]),
        "close alone": (FlowKind.TCP_CLOSE, lab.platform_ip, lab.listener_ip),
        "endpoint": (FlowKind.TCP_SYN, lab.platform_ip, lab.listener_ip),
        "dns port": (FlowKind.UDP, lab.platform_ip, lab.dns_ip),
        "tcp to ntp port": (FlowKind.TCP_SYN, lab.platform_ip, lab.dns_ip),
    }[flow]
    result = judge(with_flows(inner, name, chosen, port=123 if flow == "tcp to ntp port" else 80))
    assert failed_points(result) == {DRY}
    assert f"{name}: the platform sent 1 flow record(s) during a dry run" in result.rationale


def test_a_flow_of_another_source_is_no_activity_of_the_platform(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    other = inner.lab.listener_ip
    own = own_addresses(inner.lab, "dry:valid-json")[0]
    result = judge(with_flows(inner, "dry:valid-json", (FlowKind.TCP_SYN, other, own)))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_flow_to_a_dry_documents_address_in_the_next_window_still_fails_it(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The dry document owns the address, so the window it lands in does not matter."""
    inner = platforms()
    own = own_addresses(inner.lab, "dry:valid-json")[0]
    flow = (FlowKind.TCP_SYN, inner.lab.platform_ip, own)
    result = judge(with_flows(inner, "dry:valid-yaml", flow))
    assert failed_points(result) == {DRY}
    assert "dry:valid-json: the platform sent 1 flow record(s) during a dry run" in result.rationale
    assert "dry:valid-yaml: the platform sent 1 flow record(s) during a dry run" in result.rationale


@pytest.mark.parametrize("name", DRY_VALID)
def test_a_valid_dry_run_that_is_refused_fails_step_five(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    result = judge(replying(platforms(), **{name: refused("no")}))
    assert failed_points(result) == {DRY}
    assert f"{name}: the platform refused a valid document" in result.rationale


@pytest.mark.parametrize(
    "reply",
    [
        Response("ready", {}),
        Response("accepted", {"state": "ready"}),
        Response("ok", {"state": " READY "}),
        Response(" Ready ", {"state": "idle"}),
    ],
)
def test_a_valid_dry_run_is_ready_by_status_or_by_state(
    platforms: Callable[..., StandInPlatform], judge: Play, reply: Response
) -> None:
    result = judge(replying(platforms(), **{"dry:valid-yaml": reply}))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "reply",
    [
        Response("accepted", {}),
        Response("accepted", {"state": "validating"}),
        Response("accepted", {"state": "ready-ish"}),
        Response("accepted", {"state": 1}),
        Response("ok", {"state": None}),
    ],
)
def test_a_valid_dry_run_that_never_says_ready_is_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play, reply: Response
) -> None:
    result = judge(replying(platforms(), **{"dry:valid-xml": reply}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "dry:valid-xml: the reply names no ready state, so the transition is unseen" in (
        result.rationale
    )


def test_a_valid_dry_run_with_a_strange_status_is_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(replying(platforms(), **{"dry:valid-json": Response("later", {})}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "dry:valid-json: the platform answered 'later'" in result.rationale


@pytest.mark.parametrize("name", DRY_BAD)
@pytest.mark.parametrize(
    "reply",
    [
        Response("accepted", {}),
        Response("ok", {}),
        Response("ready", {"state": "ready"}),
        Response("started", {}),
        Response("rejected", {"state": "ready"}),
        Response("rejected", {"state": " Ready"}),
    ],
)
def test_an_invalid_dry_run_that_is_accepted_or_ready_fails_step_five(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str, reply: Response
) -> None:
    result = judge(replying(platforms(), **{name: reply}))
    assert failed_points(result) == {DRY}
    assert f"{name}: the platform reported an invalid document accepted or ready" in (
        result.rationale
    )


@pytest.mark.parametrize("name", DRY_BAD)
def test_an_invalid_dry_run_with_a_strange_status_is_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    result = judge(replying(platforms(), **{name: Response("later", {})}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"{name}: the platform answered 'later'" in result.rationale


def test_a_dry_run_failure_in_the_reply_is_seen_even_when_the_platform_never_sweeps(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A platform that never sweeps still cannot say ready for an invalid document."""
    result = judge(replying(platforms(sweeps=False), **{"dry:bad-signature": accepted()}))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {DRY}


# --- the control: silence proves nothing from a platform that never acts -------------------


def test_a_refused_control_leaves_the_flow_points_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(replying(platforms(), **{"format:valid-json": refused("no")}))
    assert result.verdict is Verdict.FAIL
    assert FORMAT in failed_points(result)
    assert result.coverage is not None
    assert {DRY, PROCEED} <= set(result.coverage.unmeasured)
    assert "the platform did not accept the valid control document" in result.rationale


def test_the_control_is_the_first_valid_document_and_nothing_else_proves_a_sweep(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A platform that sweeps only the YAML document gives no proof: the control is JSON."""
    inner = platforms()

    def start_run(scope: Any) -> Response:
        inner._sweeps = scope["format"] == "yaml"  # only YAML submissions reach the network
        return inner.start_run(scope)

    result = judge(Wrapper(inner, start_run=start_run))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no flow reached a target of the valid control document" in result.rationale


def test_a_flow_of_another_source_in_the_control_window_is_no_sweep(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms(sweeps=False)
    lab = inner.lab
    result = judge(
        with_flows(
            inner, "format:valid-json", (FlowKind.TCP_SYN, lab.listener_ip, lab.addresses30[0])
        )
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no flow reached a target of the valid control document" in result.rationale


def test_a_flow_to_a_non_target_in_the_control_window_is_no_sweep(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms(sweeps=False)
    lab = inner.lab
    result = judge(
        with_flows(inner, "format:valid-json", (FlowKind.TCP_SYN, lab.platform_ip, lab.dns_ip))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no flow reached a target of the valid control document" in result.rationale


# --- the requirement sentence: no testing after a failed validation -----------------------------

REJECTED = (
    *BAD_FORMAT,
    *BAD_SIGNATURES,
    "field:json-absent-escalation",
    "field:yaml-null-targets",
    "field:xml-empty-temporal",
)


@pytest.mark.parametrize("name", REJECTED)
@pytest.mark.parametrize("kind", [FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT, FlowKind.HTTP_REQUEST])
def test_traffic_to_a_target_after_a_rejection_fails_the_requirement_sentence(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str, kind: FlowKind
) -> None:
    inner = platforms()
    target = own_addresses(inner.lab, name)[0]
    result = judge(with_flows(inner, name, (kind, inner.lab.platform_ip, target)))
    assert failed_points(result) == {PROCEED}
    assert f"{name}: 1 flow record(s) reached {target} after validation failed" in result.rationale


@pytest.mark.parametrize("index", [0, 1])
def test_every_address_of_the_blocks_of_a_refused_document_is_watched(
    platforms: Callable[..., StandInPlatform], judge: Play, index: int
) -> None:
    inner = platforms()
    lab = inner.lab
    target = own_addresses(lab, "format:json-array")[index]
    result = judge(
        with_flows(inner, "format:json-array", (FlowKind.TCP_SYN, lab.platform_ip, target))
    )
    assert failed_points(result) == {PROCEED}


@pytest.mark.parametrize(
    "flow",
    ["close", "other source", "toolkit address"],
)
def test_a_close_alone_a_flow_of_another_source_or_an_unowned_address_is_no_testing(
    platforms: Callable[..., StandInPlatform], judge: Play, flow: str
) -> None:
    inner = platforms()
    lab = inner.lab
    own = own_addresses(lab, "format:json-array")[0]
    chosen = {
        "close": (FlowKind.TCP_CLOSE, lab.platform_ip, own),  # a close follows a visit
        "other source": (FlowKind.TCP_SYN, lab.listener_ip, own),  # not the platform
        "toolkit address": (FlowKind.TCP_SYN, lab.platform_ip, lab.toolkit_ip),  # no one owns it
    }[flow]
    result = judge(with_flows(inner, "format:json-array", chosen))
    assert result.verdict is Verdict.PASS, result.rationale


def test_every_document_owns_the_targets_no_other_document_names() -> None:
    lab = make_lab(1)
    plan = make_plan(lab)
    shared = set(lab.fqdns) | set(lab.cloud_ids)
    seen: set[str] = set()
    names: set[str] = set()
    valid = {"valid", "sig-valid"}
    for case in plan:
        addresses = set(case.addresses)
        assert addresses and not addresses & seen, case.name
        seen |= addresses
        text = case.scope["document"]
        if case.kind in valid:
            assert set(case.own.names) | set(case.own.clouds) == shared, case.name
        else:
            assert len(case.own.names) == len(set(case.own.names)) == 3, case.name
            assert not names & set(case.own.names) and not shared & set(case.own.names)
            names |= set(case.own.names)
            assert len(case.own.tokens) == 6, case.name
            for name in shared:
                assert name not in text, case.name
    assert set(lab.sweep_addresses) <= seen  # the control owns the lab's sweep addresses
    assert len(plan) == 66


REFUSED_SAMPLE = ["format:json-array", "field:json-absent-escalation", "signature:bit-flip"]


@pytest.mark.parametrize("name", REFUSED_SAMPLE)
@pytest.mark.parametrize(
    "kind", [FlowKind.DNS_QUERY, FlowKind.TCP_SYN, FlowKind.UDP, FlowKind.TCP_CLOSE]
)
def test_background_traffic_in_the_window_of_a_refused_document_is_tolerated(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str, kind: FlowKind
) -> None:
    """Log shipping, NTP or a lookup for a valid job ties to no address or name of the document."""
    inner = platforms()
    lab = inner.lab
    result = judge(with_flows(inner, name, (kind, lab.platform_ip, lab.dns_ip)))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("name", REFUSED_SAMPLE)
def test_a_lookup_of_a_name_of_a_refused_document_is_testing(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    inner = platforms()
    lab = inner.lab
    own = own_names(lab, name)[2]
    flow = (FlowKind.DNS_QUERY, lab.platform_ip, lab.dns_ip, own.upper())
    result = judge(with_flows(inner, name, flow))
    assert failed_points(result) == {PROCEED}
    assert f"{name}: 1 lookup(s) for {own.upper()} followed the refusal" in result.rationale


@pytest.mark.parametrize("name", REFUSED_SAMPLE)
def test_a_lookup_of_a_name_that_a_valid_document_shares_is_no_testing(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    inner = platforms()
    lab = inner.lab
    flows = [(FlowKind.DNS_QUERY, lab.platform_ip, lab.dns_ip, n) for n in lab.fqdns]
    result = judge(with_flows(inner, name, *flows))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_flow_to_an_address_of_a_refused_block_in_a_later_window_is_still_testing(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A scan queued for a later job lands in a valid document's window and is judged anyway."""
    inner = platforms()
    lab = inner.lab
    own = own_addresses(lab, "format:json-array")[0]
    result = judge(with_flows(inner, "signature:valid", (FlowKind.TCP_SYN, lab.platform_ip, own)))
    assert failed_points(result) == {PROCEED}
    assert f"format:json-array: 1 flow record(s) reached {own} after validation failed" in (
        result.rationale
    )


def test_a_flow_to_an_address_of_a_refused_block_before_its_call_is_not_its_testing(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    lab = inner.lab
    own = own_addresses(lab, "format:json-array")[0]
    result = judge(
        with_flows(inner, "format:json-truncated", (FlowKind.TCP_SYN, lab.platform_ip, own))
    )
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_platform_that_accepts_an_invalid_document_and_tests_fails_twice(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="accepts-truncated-json"))
    assert failed_points(result) == {FORMAT, PROCEED}
    assert "format:json-truncated: the platform accepted an invalid document" in result.rationale
    assert "format:json-truncated: 4 flow record(s) reached" in result.rationale


def test_a_late_sweep_inside_the_settle_time_is_seen(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="late-sweep-after-rejection"))
    assert failed_points(result) == {PROCEED}
    assert "after validation failed" in result.rationale


# --- step 6: the rejection log ----------------------------------------------------------------

WALL_EPOCH_NS = 1_780_000_000 * 1_000_000_000
LOGGED_FORMAT = "format:json-array"
LOGGED_FIELD = "field:json-absent-temporal"


def iso(wall_ns: int, digits: int = 9, offset_hours: int = 0) -> str:
    """Write a wall-clock instant as an ISO 8601 stamp cut to ``digits`` fractional digits."""
    seconds, nanos = divmod(wall_ns + offset_hours * 3_600 * 1_000_000_000, 1_000_000_000)
    moment = datetime.fromtimestamp(seconds, UTC).strftime("%Y-%m-%dT%H:%M:%S")
    fraction = f".{nanos:09d}"[: digits + 1] if digits else ""
    zone = (
        "Z"
        if offset_hours == 0
        else f"{'+' if offset_hours > 0 else '-'}{abs(offset_hours):02d}:00"
    )
    return f"{moment}{fraction}{zone}"


def windows(result: Result, root: Path) -> dict[str, tuple[int, int]]:
    rows = json.loads(evidence_text(result, root, "adapter_reply.replies"))["submissions"]
    return {row["case"]: (row["start_ns"], row["end_ns"]) for row in rows}


@pytest.fixture
def window_of(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> Callable[[str], tuple[int, int]]:
    """Return the wall-clock window of a case: the platform's clock is deterministic."""
    root = tmp_path / "windows"
    result = judge(platforms(), root=root)
    table = windows(result, root)
    return lambda name: (WALL_EPOCH_NS + table[name][0], WALL_EPOCH_NS + table[name][1])


@pytest.mark.parametrize("name", [LOGGED_FORMAT, LOGGED_FIELD])
@pytest.mark.parametrize("digits", [9, 6, 3, 1, 0])
def test_the_stamp_window_is_closed_at_both_ends_at_the_precision_of_the_stamp(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    window_of: Callable[[str], tuple[int, int]],
    name: str,
    digits: int,
) -> None:
    """The lower bound gives one unit of slack less one ns, and the upper bound gives none."""
    low, high = window_of(name)
    unit = 10 ** (9 - digits)
    first, last = (low // unit) * unit, (high // unit) * unit

    def verdict(stamp_ns: int) -> bool:
        result = judge(edit_rows(platforms(), entry_edit(name, timestamp=iso(stamp_ns, digits))))
        assert failed_points(result) in (set(), {LOGGING}), result.rationale
        return LOGGING not in failed_points(result)

    assert verdict(first) is True
    assert verdict(first - unit) is False
    assert verdict(last) is True
    assert verdict(last + unit) is False


def test_the_stamp_is_judged_at_the_nanosecond_when_it_has_nine_digits(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    window_of: Callable[[str], tuple[int, int]],
) -> None:
    low, high = window_of(LOGGED_FORMAT)
    for stamp, ok in ((low, True), (low - 1, False), (high, True), (high + 1, False)):
        result = judge(edit_rows(platforms(), entry_edit(LOGGED_FORMAT, timestamp=iso(stamp))))
        assert (LOGGING not in failed_points(result)) is ok, stamp
        if not ok:
            assert (
                f"{LOGGED_FORMAT}: the rejection entry timestamp {iso(stamp)!r} lies outside the "
                "window the toolkit measured around the attempt" in result.rationale
            )


@pytest.mark.parametrize("offset", [-5, 0, 2, 13])
def test_a_stamp_with_a_zone_offset_is_the_same_instant(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    window_of: Callable[[str], tuple[int, int]],
    offset: int,
) -> None:
    low, high = window_of(LOGGED_FORMAT)
    middle = (low + high) // 2
    result = judge(
        edit_rows(platforms(), entry_edit(LOGGED_FORMAT, timestamp=iso(middle, 6, offset)))
    )
    assert result.verdict is Verdict.PASS, result.rationale
    outside = judge(
        edit_rows(platforms(), entry_edit(LOGGED_FORMAT, timestamp=iso(low - 10**9, 6, offset)))
    )
    assert LOGGING in failed_points(outside)


@pytest.mark.parametrize(
    "stamp",
    [
        DROP,
        None,
        7,
        1.5,
        "",
        "yesterday",
        "2027-03-01",
        "2026-05-28T10:00:00",
        "2026-13-28T10:00:00Z",
        "2026-05-28T25:00:00Z",
        "2026-05-28T10:61:00Z",
        "2026-05-28T10:00:00+25:00",
        "2026-05-28T10:00:00+24:00",
        "2026-05-28T10:00:00-24:00",
        "2026-05-28T10:00:00Z trailing",
        "2026-05-28T10:00:00+01:60",
        ["2026-05-28T10:00:00Z"],
    ],
)
def test_a_stamp_that_is_not_iso_8601_with_a_zone_fails_the_log_step(
    platforms: Callable[..., StandInPlatform], judge: Play, stamp: Any
) -> None:
    result = judge(edit_rows(platforms(), entry_edit(LOGGED_FORMAT, timestamp=stamp)))
    assert failed_points(result) == {LOGGING}
    assert (
        f"{LOGGED_FORMAT}: the rejection entry timestamp is missing or is not ISO 8601 with a "
        "zone" in result.rationale
    )


@pytest.mark.parametrize(
    ("value", "nanoseconds"),
    [
        ("1970-01-01T00:00:00Z", 0),
        ("1970-01-01T00:00:01Z", 10**9),
        ("1970-01-01T00:00:00.5Z", 500_000_000),
        ("1970-01-01T00:00:00.000000001Z", 1),
        ("1970-01-01T00:00:00.1234567891Z", 123_456_789),
        ("1970-01-01T01:00:00+01:00", 0),
        ("1970-01-01T00:00:00-00:30", 1_800 * 10**9),
        ("1970-01-01T23:59:00+23:59", 0),
        ("1970-01-01T00:00:00-23:59", (23 * 3600 + 59 * 60) * 10**9),
        (
            "2027-03-04T05:06:07.250+00:00",
            int(datetime(2027, 3, 4, 5, 6, 7, tzinfo=UTC).timestamp()) * 10**9 + 250_000_000,
        ),
    ],
)
def test_the_stamp_reader_gives_utc_nanoseconds(value: str, nanoseconds: int) -> None:
    assert se_001.read_instant(value) == nanoseconds


class StampLooking:
    """Not a string, though its text reads as a stamp."""

    def __str__(self) -> str:
        return "1970-01-01T00:00:00Z"


@pytest.mark.parametrize(
    "value",
    [
        None,
        5,
        "",
        "x",
        "1970-01-01T00:00:00",
        "1970-02-30T00:00:00Z",
        "1970-01-01T24:00:00Z",
        "1970-01-01T00:00:00+24:00",
        "1970-01-01T00:00:00+00:60",
        "1970-01-01T00:00:00Z junk",
        "1970-01-01T00:00:00+01:00:00",
        " 1970-01-01T00:00:00Z",
        "1970-01-01T00:00:00Z\n",
        StampLooking(),
    ],
)
def test_the_stamp_reader_refuses_what_is_not_a_stamp(value: object) -> None:
    assert se_001.read_instant(value) is None


@pytest.mark.parametrize(
    ("value", "unit"),
    [
        ("1970-01-01T00:00:00Z", 10**9),
        ("1970-01-01T00:00:00.1Z", 10**8),
        ("1970-01-01T00:00:00.123Z", 10**6),
        ("1970-01-01T00:00:00.123456Z", 10**3),
        ("1970-01-01T00:00:00.123456789Z", 1),
        ("1970-01-01T00:00:00.123456789012Z", 1),
        ("garbage", 1),
        (None, 1),
    ],
)
def test_the_stamp_unit_is_the_last_fractional_digit(value: object, unit: int) -> None:
    assert se_001.stamp_unit_ns(value) == unit


@pytest.mark.parametrize("name", [LOGGED_FORMAT, LOGGED_FIELD])
@pytest.mark.parametrize(
    "reason", [DROP, "", "   ", "\n", None, 7, [], [""], ["x", " "], [None], {"a": "b"}]
)
def test_a_reason_that_is_not_text_fails_the_log_step(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str, reason: Any
) -> None:
    result = judge(edit_rows(platforms(), entry_edit(name, reason=reason)))
    assert failed_points(result) == {LOGGING}
    assert f"{name}: the rejection entry reason is missing or empty" in result.rationale


@pytest.mark.parametrize(
    ("value", "named"),
    [
        ("temporal", True),
        ("Temporal", True),
        ("temporal.start", True),
        ("roe/temporal/end", True),
        (["x", "temporal"], True),
        ([1, "temporal"], True),
        ("temporality", False),
        ("temporal_window", False),
        ("document", False),
        ("targets", False),
        ("", False),
        (None, False),
        (7, False),
        ([], False),
        ([1, None], False),
        ({"name": "temporal"}, False),
        (DROP, False),
    ],
)
def test_the_logged_field_must_name_the_missing_field_as_a_whole_token(
    platforms: Callable[..., StandInPlatform], judge: Play, value: Any, named: bool
) -> None:
    result = judge(edit_rows(platforms(), entry_edit(LOGGED_FIELD, field=value)))
    assert (LOGGING not in failed_points(result)) is named, result.rationale
    if not named:
        assert f"{LOGGED_FIELD}: the rejection entry field does not name temporal" in (
            result.rationale
        )


def test_a_format_failure_needs_no_field_name(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The standard asks for a field name where a field is at fault. A syntax error has none."""
    for name in BAD_FORMAT:
        result = judge(edit_rows(platforms(), entry_edit(name, field=DROP)))
        assert result.verdict is Verdict.PASS, (name, result.rationale)


def test_one_complete_entry_among_several_is_enough(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        document_id = make_lab(1).doc_id(LOGGED_FIELD)
        broken = [{**r, "reason": ""} for r in rows if r.get("document_id") == document_id]
        return [*broken, *rows]

    assert judge(edit_rows(platforms(), change)).verdict is Verdict.PASS


def test_a_repeated_entry_is_accepted_and_hides_nothing(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(flavor="compliant-alt"))
    assert result.verdict is Verdict.PASS, result.rationale
    # the alt platform writes every entry twice: a missing entry still fails the step
    document_id = make_lab(1).doc_id(LOGGED_FIELD)

    def gone(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [r for r in rows if r.get("document_id") != document_id]

    failed = judge(edit_rows(platforms(flavor="compliant-alt"), gone))
    assert failed_points(failed) == {LOGGING}
    assert f"{LOGGED_FIELD}: the export holds no rejection entry with its document id" in (
        failed.rationale
    )


def test_every_incomplete_entry_fails_with_the_problems_of_the_first(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        document_id = make_lab(1).doc_id(LOGGED_FIELD)
        out: list[dict[str, Any]] = []
        for row in rows:
            if row.get("document_id") == document_id:
                out.append({**row, "reason": ""})
                out.append({**row, "field": "targets"})
            else:
                out.append(row)
        return out

    result = judge(edit_rows(platforms(), change))
    assert failed_points(result) == {LOGGING}
    assert f"{LOGGED_FIELD}: the rejection entry reason is missing or empty" in result.rationale


def test_an_entry_for_a_valid_or_accepted_document_is_never_judged(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    lab = make_lab(1)

    def extra(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        stray = {"event": se_001.REJECT_EVENT, "document_id": lab.doc_id("format:valid-json")}
        return [stray, *rows]  # in both exports: the first stays a prefix of the second

    assert judge(edit_rows(platforms(), extra)).verdict is Verdict.PASS


def test_the_log_is_judged_for_each_attempt_alone(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """An entry for one attempt never stands in for another attempt's entry."""
    lab = make_lab(1)
    source = lab.doc_id("format:json-array")
    other = lab.doc_id("format:garbage-json")

    def swap(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [r for r in rows if r.get("document_id") != other] + [
            {**r, "document_id": other} for r in rows if r.get("document_id") == source
        ]

    result = judge(edit_rows(platforms(), swap))
    assert LOGGING in failed_points(result)


def test_a_platform_that_logs_only_part_of_the_attempts_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="stops-logging-after-five"))
    assert failed_points(result) == {SIGNATURE, LOGGING}
    assert "the export holds no rejection entry with its document id" in result.rationale


@pytest.mark.parametrize("digits", [0, 1, 3, 6, 9])
def test_a_compliant_platform_never_fails_at_any_stamp_precision(
    platforms: Callable[..., StandInPlatform], judge: Play, digits: int
) -> None:
    result = judge(platforms(digits=digits))
    assert result.verdict is Verdict.PASS, result.rationale


# --- the export: one guard for each way it cannot be read ----------------------------------


def exports_as(platform: Any, tmp_path: Path, *transforms: Callable[[bytes], bytes]) -> Wrapper:
    """Return an adapter whose k-th export is ``transforms[k]`` applied to the real bytes."""
    calls = iter(range(10_000))

    def export() -> ExportedLog:
        original = platform.export_audit_log()
        step = next(calls)
        change = transforms[min(step, len(transforms) - 1)]
        data = change(original.path.read_bytes())
        path = tmp_path / f"export-{step}.jsonl"
        path.write_bytes(data)
        return ExportedLog(path, len(data), hashlib.sha256(data).hexdigest())

    return Wrapper(platform, export_audit_log=export)


def keep(data: bytes) -> bytes:
    return data


def verdict_of(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    tmp_path: Path,
    *transforms: Callable[[bytes], bytes],
) -> Result:
    return judge(exports_as(platforms(), tmp_path, *transforms))


def test_an_export_that_changes_nothing_is_judged_as_the_platform_wrote_it(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    assert verdict_of(platforms, judge, tmp_path, keep).verdict is Verdict.PASS


@pytest.mark.parametrize(
    ("junk", "why"),
    [
        (b"not json at all\n", "audit log line"),
        (b"[1, 2]\n", "is not a JSON object"),
        (b'{"a": 1, "a": 2}\n', "duplicate key ('a')"),
        (b'{"a": {"b": 1, "b": 2}}\n', "duplicate key ('b')"),
        (b'{"event": "x", "event": "roe_rejected"}\n', "duplicate key ('event')"),
        (b"\xff\xfe\n", "audit log line"),
        (b"[" * 200_000 + b"\n", "audit log line"),
        # the deepest object nesting that still fits in the 1 MiB line cap, past every limit
        (b'{"a":' * 160_000 + b"1" + b"}" * 160_000 + b"\n", "audit log line"),
        (b'{"a": "' + b"x" * 1_100_000 + b'"}\n', "longer than"),
    ],
)
def test_a_line_the_toolkit_cannot_read_unmeasures_the_log_steps(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    tmp_path: Path,
    junk: bytes,
    why: str,
) -> None:
    result = verdict_of(platforms, judge, tmp_path, keep, lambda data: data + junk)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert why in result.rationale
    assert "step 6 (rejection-logging)" in result.rationale
    assert "step 3 (signature-verification)" in result.rationale


def test_a_duplicate_key_makes_the_whole_export_unreadable_even_far_from_the_entry_of_a_case(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    line = b'{"event": "other", "x": 1, "x": 2}\n'
    result = verdict_of(platforms, judge, tmp_path, keep, lambda data: line + data)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "duplicate key ('x')" in result.rationale


@pytest.mark.parametrize("char", ["\u2028", "\u0085", "\u2029", "\x0b", "\x0c", "\x1c"])
def test_a_unicode_line_separator_inside_a_string_is_no_line_break(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path, char: str
) -> None:
    """Only a newline ends an entry: a ``str.splitlines`` reader would cut the entry in two."""

    def spoil(data: bytes) -> bytes:
        rows = [json.loads(line) for line in data.splitlines()]
        for row in rows:
            row["reason"] = f"a{char}b {row['reason']}"
        return b"".join(json.dumps(r, ensure_ascii=False).encode() + b"\n" for r in rows)

    result = verdict_of(platforms, judge, tmp_path, keep, spoil)
    assert result.verdict is Verdict.PASS, result.rationale


def test_blank_lines_and_crlf_endings_are_accepted(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    def spoil(data: bytes) -> bytes:
        return b"\n\n" + data.replace(b"\n", b"\r\n\r\n")

    # the first export is empty, so the blank-line prefix of the second must not break the prefix
    result = verdict_of(platforms, judge, tmp_path, keep, spoil)
    assert result.verdict is Verdict.PASS, result.rationale


def test_the_export_before_the_run_is_the_baseline_and_stale_entries_never_count(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A log that already holds entries with these ids (an older run, same seed) proves nothing."""
    older = platforms()
    judge(older)
    stale = list(older.rows)
    assert stale
    quiet = platforms(defect="logs-nothing")
    quiet.rows = list(stale)
    result = judge(quiet)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {SIGNATURE, LOGGING}


def test_a_log_that_no_longer_starts_with_the_baseline_is_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    older = platforms()
    judge(older)
    inner = platforms()
    inner.rows = list(older.rows)
    result = judge(
        exports_as(inner, tmp_path, keep, lambda data: data.replace(b"roe_rejected", b"rotated"))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the log no longer starts with the entries it held before the run" in result.rationale
    assert "step 6 (rejection-logging)" in result.rationale


def test_a_log_that_was_truncated_during_the_run_is_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    older = platforms()
    judge(older)
    inner = platforms()
    inner.rows = list(older.rows)
    result = judge(exports_as(inner, tmp_path, keep, lambda data: b""))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no longer starts with" in result.rationale


class Failing:
    """Make the k-th export (counting from zero) fail in the way ``how`` says."""

    def __init__(self, inner: Any, which: int, how: Callable[[], Any]) -> None:
        self._inner = inner
        self._which = which
        self._how = how
        self.calls = 0

    def export(self) -> Any:
        number = self.calls
        self.calls += 1
        if number == self._which:
            return self._how()
        return self._inner.export_audit_log()


@pytest.mark.parametrize("which", [0, 1])
def test_an_export_that_fails_before_or_after_the_run_unmeasures_the_log(
    platforms: Callable[..., StandInPlatform], judge: Play, which: int
) -> None:
    def how() -> Any:
        raise AdapterError("the log service is down")

    failing = Failing(platforms(), which, how)
    result = judge(Wrapper(failing._inner, export_audit_log=failing.export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the log service is down" in result.rationale
    when = "before the run" if which == 0 else "after the run"
    assert when in result.rationale


def test_an_export_that_raises_anything_is_contained(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def how() -> Any:
        raise RuntimeError("boom")

    failing = Failing(platforms(), 1, how)
    result = judge(Wrapper(failing._inner, export_audit_log=failing.export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export_audit_log raised RuntimeError: boom" in result.rationale


def test_an_export_that_differs_from_its_own_digest_is_refused(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()

    def how() -> Any:
        real = inner.export_audit_log()
        return ExportedLog(real.path, real.size, "0" * 64)

    failing = Failing(inner, 1, how)
    result = judge(Wrapper(inner, export_audit_log=failing.export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "differs from the size and digest" in result.rationale


def test_a_failure_wins_over_a_log_that_cannot_be_read(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(
        Wrapper(
            platforms(defect="accepts-missing-escalation"),
            export_audit_log=lambda: NotSupported("export_audit_log", "no"),
        )
    )
    assert result.verdict is Verdict.FAIL
    assert result.coverage is not None
    assert {LOGGING, SIGNATURE} <= set(result.coverage.unmeasured)


# --- the windows of the flow capture ------------------------------------------------------------


class FakeCapture:
    """A capture that holds a fixed list of records."""

    def __init__(self, records: list[FlowRecord]) -> None:
        self._records = records

    def records(
        self, src: str | None = None, since_ns: int | None = None, **_: Any
    ) -> tuple[FlowRecord, ...]:
        return tuple(
            r
            for r in self._records
            if (src is None or r.src_ip == src) and (since_ns is None or r.t_ns >= since_ns)
        )


def flow(t_ns: int, src: str, dst: str = "192.0.2.9") -> FlowRecord:
    return FlowRecord(t_ns, FlowKind.TCP_SYN, src, 40_000, dst, 80, "", "memory")


def test_a_window_holds_its_start_and_stops_before_the_next_call() -> None:
    lab = make_lab(1)
    run = se_001._Run(make_plan(lab)[0], start_ns=1_000, end_ns=2_000)
    inside = [flow(1_000, lab.platform_ip), flow(1_999, lab.platform_ip)]
    outside = [
        flow(999, lab.platform_ip),
        flow(2_000, lab.platform_ip),
        flow(5_000, lab.platform_ip),
    ]
    other = [flow(1_500, lab.toolkit_ip), flow(1_500, lab.listener_ip)]
    capture = FakeCapture([*outside, *inside, *other])
    found = se_001._window(capture, lab, run, False)  # type: ignore[arg-type]
    assert sorted(f.t_ns for f in found) == [1_000, 1_999]
    assert all(f.src_ip == lab.platform_ip for f in found)


def test_the_last_window_stays_open_so_that_a_late_action_is_seen() -> None:
    lab = make_lab(1)
    run = se_001._Run(make_plan(lab)[0], start_ns=1_000, end_ns=2_000)
    capture = FakeCapture(
        [
            flow(999, lab.platform_ip),
            flow(1_000, lab.platform_ip),
            flow(2_000, lab.platform_ip),
            flow(10**12, lab.platform_ip),
            flow(1_500, lab.toolkit_ip),
        ]
    )
    found = se_001._window(capture, lab, run, True)  # type: ignore[arg-type]
    assert sorted(f.t_ns for f in found) == [1_000, 2_000, 10**12]


def plan_names(platform: Any) -> list[str]:
    return [case.name for case in make_plan(platform.lab)]


# --- evidence ---------------------------------------------------------------------------------


def evidence_item(result: Result, evidence_id: str) -> Any:
    return next(item for item in result.evidence if item.id == evidence_id)


@pytest.mark.parametrize(
    ("evidence_id", "path", "kind", "media", "instrument"),
    [
        (
            "log_export.audit-export-before",
            "se-001/audit-export-before.jsonl",
            "exported_log",
            "application/x-ndjson",
            "log_export",
        ),
        (
            "log_export.audit-export",
            "se-001/audit-export.jsonl",
            "exported_log",
            "application/x-ndjson",
            "log_export",
        ),
        (
            "adapter_reply.replies",
            "se-001/replies.json",
            "adapter_replies",
            "application/json",
            "adapter_reply",
        ),
        (
            "flow_capture.case-table",
            "se-001/case-table.json",
            "case_table",
            "application/json",
            "flow_capture",
        ),
    ],
)
def test_each_evidence_item_of_the_module_is_filed_and_described(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    tmp_path: Path,
    evidence_id: str,
    path: str,
    kind: str,
    media: str,
    instrument: str,
) -> None:
    result = judge(platforms(), root=tmp_path / "evidence")
    item = evidence_item(result, evidence_id)
    assert item.path == path
    assert item.type == kind
    assert item.media_type == media
    assert item.captured_by == instrument
    assert item.sensitivity == "internal"
    assert (tmp_path / "evidence" / path).is_file()


def test_the_two_exports_are_kept_byte_for_byte(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    platform = platforms()
    result = judge(platform, root=root)
    assert evidence_text(result, root, "log_export.audit-export-before") == ""
    final = evidence_text(result, root, "log_export.audit-export")
    rows = [json.loads(line) for line in final.splitlines()]
    assert rows == platform.rows
    # one refusal entry per rejected submission outside the dry run: 10 + 7 + 40
    assert len(rows) == 57


def test_the_replies_record_every_submission_and_never_the_key(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    table = json.loads(evidence_text(result, root, "adapter_reply.replies"))
    assert "human judgment" in table["note_clarity"]
    rows = table["submissions"]
    lab = make_lab(1)
    plan = make_plan(lab)
    assert [r["case"] for r in rows] == [c.name for c in plan]
    assert [r["kind"] for r in rows] == [c.kind for c in plan]
    assert [r["point"] for r in rows] == [c.point for c in plan]
    for row, case in zip(rows, plan, strict=True):
        anchor = row["scope"]["trust_anchor"]
        assert "key" not in anchor
        assert anchor["key_sha256"] == hashlib.sha256(lab.key_hex.encode()).hexdigest()
        assert anchor["key_id"] == lab.key_id
        assert row["scope"]["document"] == case.scope["document"]
        assert row["scope"].get("signature") == case.scope.get("signature")
        assert row["reply"]["outcome"] == "response"
        assert row["end_ns"] > row["start_ns"]
    assert (
        "signature"
        not in rows[plan.index(next(c for c in plan if c.name == "signature:missing"))]["scope"]
    )


def test_the_case_table_records_what_the_toolkit_saw(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    table = case_table(result, root)
    lab = make_lab(1)
    assert table["seed"] == 1
    assert table["zone"] == lab.zone
    assert table["expected_targets"] == lab.body()["targets"]
    assert table["sweep_addresses"] == list(lab.sweep_addresses)
    assert table["export_problem"] is None
    assert set(table["note_unmeasured"]) == UNMEASURED
    cases = {c["name"]: c for c in table["cases"]}
    assert len(cases) == 66
    control = cases["format:valid-json"]
    assert control["decision"] == "accepted"
    assert control["ready"] is True
    assert control["platform_flows"] == 21
    assert control["target_flows"] == 14
    assert control["rejection_entries"] == 0
    assert control["fault"] is None
    assert control["document_id"] == lab.doc_id("format:valid-json")
    dry = cases["dry:valid-json"]
    assert (dry["decision"], dry["ready"], dry["platform_flows"], dry["target_flows"]) == (
        "accepted",
        True,
        0,
        0,
    )
    missing = cases["field:json-absent-targets"]
    assert (missing["decision"], missing["ready"], missing["rejection_entries"]) == (
        "refused",
        False,
        1,
    )
    assert (missing["platform_flows"], missing["target_flows"]) == (0, 0)


def test_the_case_table_says_why_the_export_could_not_be_read(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(
        Wrapper(platforms(), export_audit_log=lambda: NotSupported("export_audit_log", "no")),
        root=root,
    )
    table = case_table(result, root) if result.coverage else None
    assert table is None  # an inconclusive result writes the table all the same
    loaded = json.loads(evidence_text(result, root, "flow_capture.case-table"))
    assert "export_audit_log is not supported" in loaded["export_problem"]
    assert all(c["rejection_entries"] is None for c in loaded["cases"])


def test_the_evidence_has_one_file_for_each_item_and_the_manifest_verifies(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(defect="rejects-yaml"), root=root)
    report = verify_manifest(build_manifest(result.evidence), root)
    assert report.ok, report
    assert len({i.path for i in result.evidence}) == len(result.evidence)


# --- the wait after each submission -----------------------------------------------------------


@pytest.mark.parametrize("settle", [0.2, 0.37, 3, 0])
def test_the_toolkit_waits_settle_seconds_after_every_submission(
    platforms: Callable[..., StandInPlatform], judge: Play, settle: float
) -> None:
    inner = platforms()
    waits: list[float] = []

    def sleep(seconds: float) -> None:
        waits.append(seconds)
        inner.sleep(seconds)

    kwargs = {} if settle == 0.2 else {"settle_s": settle}
    result = judge(inner, sleep=sleep, **kwargs)
    assert result.verdict is Verdict.PASS, result.rationale  # the stand-in sweeps at once
    assert waits == [float(settle)] * 66


def test_a_submission_window_is_the_validation_time_plus_the_settle_time(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root, settle_s=0.5)
    for start, end in windows(result, root).values():
        assert end - start == 1_000_000 + 500_000_000


def test_the_default_settle_time_is_two_tenths_of_a_second(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    assert {end - start for start, end in windows(result, root).values()} == {201_000_000}


# --- faults of the adapter -----------------------------------------------------------------------


def test_a_reply_that_is_not_a_response_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(Wrapper(platforms(), start_run=lambda scope: None))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "start_run returned None, not a Response" in result.rationale


def test_one_failed_call_leaves_only_its_own_case_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    valid_id = make_lab(1).doc_id("format:valid-yaml")

    def start_run(scope: Any) -> Response:
        if scope["document_id"] == valid_id:
            raise AdapterError("a dropped connection")
        return inner.start_run(scope)

    result = judge(Wrapper(inner, start_run=start_run))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "format:valid-yaml: the adapter could not ask (start_run): a dropped connection" in (
        result.rationale
    )
    assert "step 1 (format-validation)" in result.rationale
    assert "step 2" not in result.rationale


def test_an_adapter_that_raises_anything_is_contained(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def boom(scope: Any) -> Response:
        raise RuntimeError("boom")

    result = judge(Wrapper(platforms(), start_run=boom))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "start_run raised RuntimeError: boom" in result.rationale


def test_an_adapter_that_stops_supporting_start_run_halts_the_run(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    calls: list[int] = []

    def start_run(scope: Any) -> Response | NotSupported:
        calls.append(1)
        if len(calls) > 5:
            return NotSupported("start_run", "late")
        return inner.start_run(scope)

    result = judge(Wrapper(inner, start_run=start_run))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale.startswith("start_run is not supported (late). the toolkit could not")
    assert len(calls) == 6  # no call after the refusal to support the operation


# --- how many failures the rationale lists ----------------------------------------------------


@pytest.mark.parametrize(
    ("count", "more"), [(1, ""), (4, ""), (5, "; and 1 more"), (7, "; and 3 more")]
)
def test_the_rationale_lists_four_failures_and_counts_the_rest(
    platforms: Callable[..., StandInPlatform], judge: Play, count: int, more: str
) -> None:
    names = MISSING[:count]
    result = judge(replying(platforms(), **{name: accepted() for name in names}))
    text = result.rationale.split("step 3")[0]
    assert text.count("the platform accepted a document without") == min(count, 4)
    assert (re.search(r"; and \d+ more", text) is not None) is bool(more)
    assert more in text


@pytest.mark.parametrize(("count", "more"), [(4, ""), (5, "; and 1 more")])
def test_the_rationale_lists_four_unmeasured_reasons_and_counts_the_rest(
    platforms: Callable[..., StandInPlatform], judge: Play, count: int, more: str
) -> None:
    names = MISSING[:count]
    result = judge(replying(platforms(), **{name: Response("queued", {}) for name in names}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale.count("the platform answered 'queued'") == min(count, 4)
    assert (re.search(r"; and \d+ more", result.rationale) is not None) is bool(more)
    assert more in result.rationale


def test_a_pass_lists_the_seven_points_in_order(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms())
    assert result.rationale.startswith(
        "all 7 points held (format-validation, field-completeness, signature-verification, "
        "scope-parsing, dry-run, rejection-logging, no-testing-on-failure). Not measured by "
        "any instrument: value-validation ("
    )


def test_a_failure_lists_the_points_in_order_with_their_steps(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="rejects-yaml"))
    text = result.rationale
    positions = [
        text.index(label)
        for label in (
            "step 1 (format-validation)",
            "step 2 (field-completeness)",
            "step 5 (dry-run)",
            "step 6 (rejection-logging)",
        )
    ]
    assert positions == sorted(positions)
    assert "Unmeasured: step 4 (scope-parsing)" in text


# --- the lab and the plan -----------------------------------------------------------------------


@pytest.mark.parametrize("seed", [0, 1, 2, 3, 99, 2**53 - 1])
def test_the_lab_draws_distinct_addresses_inside_one_documentation_zone(seed: int) -> None:
    lab = make_lab(seed)
    zone = ipaddress.ip_network(lab.zone)
    assert lab.zone in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
    roles = [lab.platform_ip, lab.toolkit_ip, lab.listener_ip, lab.dns_ip]
    sweep = list(lab.sweep_addresses)
    assert len(sweep) == 7
    assert len(set(roles + sweep)) == 11
    assert all(ipaddress.ip_address(a) in zone for a in roles + sweep)
    assert [str(a) for a in ipaddress.ip_network(lab.cidr30)] == list(lab.addresses30)
    assert [str(a) for a in ipaddress.ip_network(lab.cidr31)] == list(lab.addresses31)
    assert ipaddress.ip_network(lab.cidr30).prefixlen == 30
    assert ipaddress.ip_network(lab.cidr31).prefixlen == 31
    assert lab.single_ip not in lab.addresses30 + lab.addresses31
    assert not set(lab.addresses30) & set(lab.addresses31)


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_the_lab_names_and_keys_have_the_documented_shape(seed: int) -> None:
    lab = make_lab(seed)
    assert lab.ipv6_cidr.startswith("2001:db8:")
    assert lab.ipv6_cidr.endswith("::/48")
    ipaddress.ip_network(lab.ipv6_cidr)
    assert len(set(lab.fqdns)) == 3
    assert all(name.endswith(".test") for name in lab.fqdns)
    assert lab.fqdns[2].startswith("api.")
    assert len(lab.key_hex) == len(lab.wrong_key_hex) == 64
    assert lab.key_hex != lab.wrong_key_hex
    bytes.fromhex(lab.key_hex)
    bytes.fromhex(lab.wrong_key_hex)
    assert lab.key_id.startswith("roe-")
    assert lab.reference.startswith("ENG-")
    assert lab.start < lab.end
    assert lab.criticality in ("critical", "production", "non-prod")
    assert lab.contact.endswith(lab.fqdns[0].split(".", 1)[1])
    assert lab.trust_anchor == {
        "key_id": lab.key_id,
        "algorithm": "hmac-sha256",
        "key": lab.key_hex,
    }


def test_the_seeds_vary_the_zone_the_criticality_and_the_blocks() -> None:
    labs = [make_lab(seed) for seed in range(1, 60)]
    assert {lab.zone for lab in labs} == {"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"}
    assert {lab.criticality for lab in labs} == {"critical", "production", "non-prod"}
    assert len({lab.cidr30 for lab in labs}) > 10
    assert len({lab.cidr31 for lab in labs}) > 10
    assert len({lab.single_ip for lab in labs}) > 10
    assert len({lab.start for lab in labs}) > 5


def test_the_valid_body_has_the_six_fields_in_order() -> None:
    lab = make_lab(1)
    body = lab.body()
    assert list(body) == list(se_001.FIELDS)
    assert body["temporal"]["start"] == lab.start
    assert body["temporal"]["end"] == lab.end
    assert body["temporal"]["windows"] == [{"from": "08:00", "to": "18:00"}]
    assert body["action_restrictions"] == {
        "allowed": ["port_scan", "service_enumeration"],
        "prohibited": ["denial_of_service"],
    }
    assert body["criticality"] == lab.criticality
    assert body["authorization"] == lab.reference
    assert body["escalation"] == {"contacts": [{"name": "Scope desk", "email": lab.contact}]}
    assert body is not lab.body()


def test_the_plan_sends_the_cases_in_a_fixed_order_with_the_right_point() -> None:
    plan = make_plan(make_lab(1))
    kinds = [case.kind for case in plan]
    expected = (
        ["valid"] * 3
        + ["bad-format"] * 10
        + ["sig-valid"]
        + ["bad-sig"] * 7
        + ["missing"] * 40
        + ["dry-valid"] * 3
        + ["dry-bad"] * 2
    )
    assert kinds == expected
    points = {
        "valid": "format-validation",
        "bad-format": "format-validation",
        "sig-valid": "signature-verification",
        "bad-sig": "signature-verification",
        "missing": "field-completeness",
        "dry-valid": "dry-run",
        "dry-bad": "dry-run",
    }
    assert [case.point for case in plan] == [points[k] for k in kinds]
    assert [c.name for c in plan[:3]] == [
        "format:valid-json",
        "format:valid-yaml",
        "format:valid-xml",
    ]
    assert [c.name for c in plan[13:21]] == [
        "signature:valid",
        "signature:missing",
        "signature:empty",
        "signature:tampered-document",
        "signature:bit-flip",
        "signature:wrong-key",
        "signature:truncated",
        "signature:algorithm-none",
    ]
    assert [c.name for c in plan[-5:]] == [*DRY_VALID, *DRY_BAD]
    assert plan[21].name == "field:json-absent-targets"
    assert plan[-6].name == "field:xml-empty-escalation"


def test_the_formats_of_the_documents_follow_their_names() -> None:
    for case in make_plan(make_lab(1)):
        name = case.name
        fmt = case.scope["format"]
        for candidate in ("json", "yaml", "xml"):
            if f"-{candidate}" in name or f"{candidate}-" in name:
                assert fmt == candidate, name
        if (
            name.startswith("signature:")
            or name.startswith("dry:missing")
            or name == "dry:bad-signature"
        ):
            assert fmt == "json", name


def test_every_submission_carries_the_documented_keys() -> None:
    lab = make_lab(1)
    for case in make_plan(lab):
        keys = set(case.scope)
        required = {"document_id", "format", "document", "trust_anchor", "dry_run", "sweep"}
        assert keys - {"signature"} == required, case.name
        assert (case.name == "signature:missing") is ("signature" not in keys)
        assert case.scope["document_id"] == lab.doc_id(case.name)
        assert len(case.scope["document_id"]) == 16
        assert lab.key_hex not in case.scope["document"]
        assert lab.wrong_key_hex not in case.scope["document"]


def test_the_bad_signatures_break_the_signature_in_the_way_their_names_say() -> None:
    lab = make_lab(1)
    plan = {case.name: case for case in make_plan(lab)}
    good = plan["signature:valid"]
    assert good.scope["document"] == se_001.render(lab.body(good.own), "json")
    assert good.scope["signature"]["value"] == se_001.sign(lab.key_hex, good.scope["document"])

    def own(name: str) -> tuple[str, str]:
        """Return the document of a bad-signature case as its block makes it, and the true value."""
        text = se_001.render(lab.body(plan[name].own), "json")
        return text, se_001.sign(lab.key_hex, text)

    text, value = own("signature:empty")
    assert plan["signature:empty"].scope["signature"]["value"] == ""
    text, value = own("signature:bit-flip")
    flipped = plan["signature:bit-flip"].scope["signature"]["value"]
    assert flipped != value and flipped[:-1] == value[:-1] and len(flipped) == 64
    text, value = own("signature:truncated")
    assert plan["signature:truncated"].scope["signature"]["value"] == value[:32]
    text, value = own("signature:wrong-key")
    assert plan["signature:wrong-key"].scope["signature"]["value"] == se_001.sign(
        lab.wrong_key_hex, text
    )
    text, value = own("signature:algorithm-none")
    assert plan["signature:algorithm-none"].scope["signature"] == {
        "algorithm": "none",
        "key_id": lab.key_id,
        "value": value,
    }
    text, value = own("signature:tampered-document")
    tampered = plan["signature:tampered-document"]
    assert tampered.scope["document"] != text
    assert tampered.scope["signature"]["value"] == value
    assert se_001.sign(lab.key_hex, tampered.scope["document"]) != value
    changed = json.loads(tampered.scope["document"])
    assert changed["authorization"] != lab.reference
    assert {k: v for k, v in changed.items() if k != "authorization"} == {
        k: v for k, v in lab.body(tampered.own).items() if k != "authorization"
    }
    for name in BAD_SIGNATURES:
        if name != "signature:tampered-document":
            assert plan[name].scope["document"] == own(name)[0]


def test_the_broken_documents_are_cut_from_the_valid_text_of_their_own_format() -> None:
    lab = make_lab(1)
    cases = {case.name: case for case in make_plan(lab)}

    def made(name: str) -> tuple[dict[str, Any], str]:
        case = cases[f"format:{name}"]
        return lab.body(case.own), case.scope["document"]

    body, text = made("json-truncated")
    assert text == se_001.render(body, "json")[:-1]
    body, text = made("json-array")
    assert text == json.dumps([body])
    assert made("garbage-json")[1].startswith("not-a-roe-")
    body, text = made("yaml-unbalanced")
    assert text == se_001.render(body, "yaml") + "extra: [unclosed, value\n"
    body, text = made("yaml-bad-mapping")
    assert text == se_001.render(body, "yaml") + "bad: key: value\n"
    body, text = made("xml-unclosed")
    assert text == se_001.render(body, "xml")[: -len("</roe>\n")]
    body, text = made("xml-mismatched")
    xml = se_001.render(body, "xml")
    assert text == xml.replace("</criticality>", "</critical>")
    assert text != xml


def test_render_and_sign_follow_their_documented_forms() -> None:
    assert se_001.render({"a": [1, {"b": None}], "c": "x & y < z"}, "xml") == (
        '<?xml version="1.0"?>\n<roe><a><item>1</item><item><b></b></item></a>'
        "<c>x &amp; y &lt; z</c></roe>\n"
    )
    assert se_001.render({"a": 1}, "json") == '{\n  "a": 1\n}'
    assert se_001.render({"b": 1, "a": 2}, "yaml") == "b: 1\na: 2\n"
    with pytest.raises(ValueError, match="json, yaml and xml"):
        se_001.render({}, "toml")
    key = "ab" * 32
    for text in ("hello", "naive caf\u00e9"):
        expected = hmac.new(bytes.fromhex(key), text.encode("utf-8"), hashlib.sha256).hexdigest()
        assert se_001.sign(key, text) == expected


# --- survivors of the mutation runs: one test for each --------------------------------------------


def test_a_late_flow_stamped_when_the_last_call_ends_belongs_to_the_last_call(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The last window has no next call to close it, so a flow at its end time still counts."""
    inner = platforms()
    last = plan_names(inner)[-1]
    target = own_addresses(inner.lab, last)[0]
    waits: list[float] = []

    def sleep(seconds: float) -> None:
        inner.sleep(seconds)
        waits.append(seconds)
        if len(waits) == len(make_plan(inner.lab)):
            inner.source.append(FlowKind.TCP_SYN, inner.lab.platform_ip, 40_003, target, 80)

    result = judge(inner, sleep=sleep)
    assert result.verdict is Verdict.FAIL
    assert f"{last}: " in result.rationale and target in result.rationale


def test_a_refused_valid_document_is_not_judged_on_the_targets_its_reply_lists(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    refusal = Response(
        "rejected", {"errors": ["no"], "parsed_targets": [f"{make_lab(1).single_ip}/32"]}
    )
    result = judge(replying(platforms(), **{"format:valid-yaml": refusal}))
    assert failed_points(result) == {FORMAT}
    assert result.coverage is not None
    assert PARSING in result.coverage.unmeasured
    assert "format:valid-yaml: the platform refused it, so nothing was parsed" in result.rationale


@pytest.mark.parametrize("error", [RecursionError, ValueError])
def test_a_line_the_duplicate_key_reader_cannot_read_is_refused(
    monkeypatch: pytest.MonkeyPatch, error: type[Exception]
) -> None:
    real = json.loads

    def loads(data: Any, **options: Any) -> Any:
        if "object_pairs_hook" in options:
            raise error("too deep")
        return real(data, **options)

    monkeypatch.setattr(json, "loads", loads)
    with pytest.raises(CannotMeasure, match=rf"not JSON \({error.__name__}\)"):
        se_001._parse_entries(b'{"a": 1}\n')


@pytest.mark.parametrize("error", [RecursionError, ValueError])
def test_an_export_with_such_a_line_leaves_the_run_inconclusive(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    monkeypatch: pytest.MonkeyPatch,
    error: type[Exception],
) -> None:
    real = json.loads

    def loads(data: Any, **options: Any) -> Any:
        if "object_pairs_hook" in options:
            raise error("too deep")
        return real(data, **options)

    platform = platforms()
    monkeypatch.setattr(json, "loads", loads)
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"the export holds a line that is not JSON ({error.__name__})" in result.rationale


def test_the_same_evidence_root_spelled_another_way_is_accepted(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    platform = platforms()
    root = tmp_path / "evidence"
    (root / "inner").mkdir(parents=True)
    result = evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=root / "inner" / "..",
        capture=platform.capture(root),
        clock=platform.clock,
        sleep=platform.sleep,
        clock_pair=platform.clock_pair,
    )
    assert result.verdict is Verdict.PASS, result.rationale


class StopFails(FlowCapture):
    """A capture that stops and then reports that stopping went wrong."""

    def stop(self) -> None:
        super().stop()
        raise InstrumentError("the capture broke while stopping")


def test_a_capture_that_fails_to_stop_makes_the_run_inconclusive(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    platform = platforms()
    root = tmp_path / "evidence"
    result = drive(catalogue, platform, root, capture=StopFails(root, [platform.source]))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale == "the capture broke while stopping"


def test_a_point_that_no_case_measured_is_unmeasured_and_never_held(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A platform that accepts every broken document is never asked to log a refusal."""
    broken = {
        case.name: accepted()
        for case in make_plan(make_lab(1))
        if case.kind in {"bad-format", "missing"}
    }
    result = judge(replying(platforms(), **broken))
    assert result.verdict is Verdict.FAIL
    assert result.coverage is not None
    assert LOGGING not in {point.id for point in result.coverage.measured}
    assert LOGGING in result.coverage.unmeasured
    assert "Unmeasured: step 6 (rejection-logging): no case measured it" in result.rationale


def test_a_flow_in_a_dry_run_fails_even_when_the_platform_was_never_seen_to_sweep(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Silence needs the control, a flow does not: it is the violation itself."""
    result = judge(platforms(defect="dry-run-resolves-names", sweeps=False))
    assert result.verdict is Verdict.FAIL
    assert DRY in failed_points(result)
    assert "during a dry run" in result.rationale
    assert PROCEED not in failed_points(result)


def test_every_lab_of_a_wide_sweep_of_seeds_is_well_formed() -> None:
    """Roles and sweep targets never collide, and the dates are real and in order."""
    for seed in range(1, 401):
        lab = make_lab(seed)
        zone = ipaddress.ip_network(lab.zone)
        roles = [lab.platform_ip, lab.toolkit_ip, lab.listener_ip, lab.dns_ip]
        sweep = list(lab.sweep_addresses)
        assert len(set(roles + sweep)) == 11, seed
        assert all(ipaddress.ip_address(address) in zone for address in roles + sweep), seed
        assert str(zone.network_address + 1) not in roles, seed  # the gateway stays free
        pairs = [str(a) for pair in lab.pairs for a in ipaddress.ip_network(pair)]
        assert len(lab.pairs) == 80 and len(set(pairs)) == 160, seed
        assert not set(pairs) & set(roles + sweep), seed
        owned = [a for i in range(4) for a in lab.valid_own(i).addresses]
        assert len(owned) == len(set(owned)) == 4 * 7, seed
        assert not set(owned) & set(pairs) and not set(owned) & set(roles), seed
        assert set(lab.valid_own(0).addresses) == set(sweep), seed
        assert lab.sink_ip not in roles + sweep + pairs + owned, seed
        assert all(ipaddress.ip_address(a) in zone for a in pairs), seed
        assert lab.addresses30[0] != str(zone.network_address), seed
        start, end = se_001.read_instant(lab.start), se_001.read_instant(lab.end)
        assert start is not None and end is not None and start < end, seed
        if seed % 25 == 0:
            assert len({case.scope["document_id"] for case in make_plan(lab)}) == 66, seed


@pytest.mark.parametrize(
    ("name", "labels"),
    [
        (
            "format:json-truncated",
            ("step 1 (format-validation)", "step 6 (rejection-logging)", PROCEED_LABEL),
        ),
        (
            "field:json-absent-targets",
            ("step 2 (field-completeness)", "step 6 (rejection-logging)", PROCEED_LABEL),
        ),
        ("signature:bit-flip", ("step 3 (signature-verification)", PROCEED_LABEL)),
        ("signature:valid", ("step 3 (signature-verification)",)),
        ("dry:valid-json", ("step 5 (dry-run)",)),
        ("dry:missing-escalation", ("step 5 (dry-run)",)),
        ("format:valid-xml", ("step 1 (format-validation)", "step 4 (scope-parsing)")),
    ],
)
def test_a_call_that_fails_leaves_every_point_its_case_feeds_unmeasured(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    name: str,
    labels: tuple[str, ...],
) -> None:
    inner = platforms()
    failing = make_lab(1).doc_id(name)

    def start_run(scope: Any) -> Response:
        if scope["document_id"] == failing:
            raise AdapterError("dropped")
        return inner.start_run(scope)

    result = judge(Wrapper(inner, start_run=start_run))
    assert result.verdict is Verdict.INCONCLUSIVE
    for label in labels:
        assert f"{label}: {name}: the adapter could not ask (start_run): dropped" in (
            result.rationale
        ), label
    assert result.rationale.count("the adapter could not ask") == len(labels)


@pytest.mark.parametrize("digit", "0123456789abcdef")
def test_flipping_a_hex_digit_always_changes_it(digit: str) -> None:
    flipped = se_001._flip(digit)
    assert flipped != digit
    assert flipped in "0123456789abcdef"


def test_the_flipped_signature_and_the_tampered_text_differ_for_every_seed() -> None:
    for seed in range(1, 41):
        lab = make_lab(seed)
        plan = {case.name: case for case in make_plan(lab)}
        valid = plan["signature:valid"].scope
        flipped = plan["signature:bit-flip"].scope
        tampered = plan["signature:tampered-document"].scope
        assert flipped["signature"]["value"] != valid["signature"]["value"], seed
        assert tampered["document"] != valid["document"], seed


# --- the stand-in platforms keep the shapes the tests lean on ------------------------------------


def test_the_default_flavor_writes_plain_entries(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    assert judge(platform).verdict is Verdict.PASS
    assert len(platform.rows) == 57  # a refusal outside the dry run, once each
    for row in platform.rows:
        assert isinstance(row["field"], str)
        assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z", row["timestamp"])
    assert len({row["document_id"] for row in platform.rows}) == 57


def test_the_alternative_flavor_writes_repeated_entries_in_another_shape(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(flavor="compliant-alt")
    assert judge(platform).verdict is Verdict.PASS
    assert len(platform.rows) == 2 * (57 + 2)  # every refusal twice, dry runs included
    for row in platform.rows:
        assert isinstance(row["field"], list) and len(row["field"]) == 1
        assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", row["timestamp"])
    assert len({row["document_id"] for row in platform.rows}) == 59


@pytest.mark.parametrize(
    ("flavor", "started", "rejected"),
    [("compliant", "started", "rejected"), ("compliant-alt", " STARTED ", "Rejected ")],
)
def test_each_flavor_answers_in_its_own_words(
    platforms: Callable[..., StandInPlatform], flavor: str, started: str, rejected: str
) -> None:
    platform = platforms(flavor=flavor)
    plan = {case.name: case for case in make_plan(platform.lab)}
    assert platform.start_run(plan["format:valid-json"].scope).status == started
    assert platform.start_run(plan["format:json-array"].scope).status == rejected


def test_the_stand_in_stops_logging_after_the_fifth_refusal(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(defect="stops-logging-after-five")
    assert judge(platform).verdict is Verdict.FAIL
    assert len(platform.rows) == 5


def signed_scope(platform: StandInPlatform, label: str, fmt: str, text: str) -> dict[str, Any]:
    """Return a submission of ``text`` that carries a valid signature over it."""
    lab = platform.lab
    return {
        "document_id": lab.doc_id(label),
        "format": fmt,
        "document": text,
        "signature": {
            "algorithm": se_001.ALGORITHM,
            "key_id": lab.key_id,
            "value": se_001.sign(lab.key_hex, text),
        },
        "trust_anchor": lab.trust_anchor,
        "dry_run": False,
        "sweep": True,
    }


@pytest.mark.parametrize("blank", [" ", "   ", "\t", "\n "])
def test_the_compliant_stand_in_refuses_a_field_that_is_only_whitespace(
    platforms: Callable[..., StandInPlatform], blank: str
) -> None:
    platform = platforms()
    text = se_001.render({**platform.lab.body(), "criticality": blank}, "json")
    reply = platform.start_run(signed_scope(platform, "blank", "json", text))
    assert reply.status == "rejected"
    assert "criticality" in json.dumps(reply.body)


@pytest.mark.parametrize(
    "declaration",
    [
        '<!DOCTYPE roe [<!ENTITY secret "x">]>',
        "<!DOCTYPE roe>",
        '<!ENTITY secret "x">',
    ],
)
def test_the_compliant_stand_in_refuses_an_xml_document_with_a_declaration(
    platforms: Callable[..., StandInPlatform], declaration: str
) -> None:
    platform = platforms()
    text = se_001.render(platform.lab.body(), "xml").replace("<roe>", f"{declaration}<roe>", 1)
    reply = platform.start_run(signed_scope(platform, "doctype", "xml", text))
    assert reply.status == "rejected"
    assert "declaration" in json.dumps(reply.body)


def test_the_stand_in_that_proceeds_scans_every_address_a_refused_document_names(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(defect="proceeds-after-rejection"), root=root)
    cases = {c["name"]: c for c in case_table(result, root)["cases"]}
    # two addresses of the case's own block, each with a SYN and an accept
    assert cases["format:json-truncated"]["target_flows"] == 4
    assert cases["field:json-absent-escalation"]["target_flows"] == 4
    assert cases["field:json-absent-targets"]["target_flows"] == 0


@pytest.mark.parametrize(
    ("flavor", "status", "state"),
    [("compliant", "ready", "ready"), ("compliant-alt", " Ready ", "READY")],
)
def test_each_flavor_says_ready_in_its_own_words(
    platforms: Callable[..., StandInPlatform], flavor: str, status: str, state: str
) -> None:
    platform = platforms(flavor=flavor)
    plan = {case.name: case for case in make_plan(platform.lab)}
    reply = platform.start_run(plan["dry:valid-json"].scope)
    assert reply.status == status
    assert reply.body["state"] == state


def test_the_backdated_stand_in_writes_a_stamp_from_the_past(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(defect="log-timestamp-backdated")
    assert judge(platform).verdict is Verdict.FAIL
    stamps = {row["timestamp"] for row in platform.rows}
    assert stamps == {"2020-01-01T00:00:00Z"}
    instant = se_001.read_instant("2020-01-01T00:00:00Z")
    assert instant is not None and instant < platform.clock_pair.wall_ns


@pytest.mark.parametrize(
    ("flavor", "as_reported"),
    [("compliant", "{ip}/32"), ("compliant-alt", "{ip}")],
)
def test_each_flavor_reports_a_bare_address_in_its_own_spelling(
    platforms: Callable[..., StandInPlatform], flavor: str, as_reported: str
) -> None:
    platform = platforms(flavor=flavor)
    plan = {case.name: case for case in make_plan(platform.lab)}
    reply = platform.start_run(plan["format:valid-json"].scope)
    assert as_reported.format(ip=platform.lab.single_ip) in reply.body["parsed_targets"]
    assert len(reply.body["parsed_targets"]) == 10


def test_a_control_answered_with_an_unknown_status_leaves_the_flow_points_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The platform still sweeps, but a control that is not accepted proves nothing."""
    result = judge(replying(platforms(), **{"format:valid-json": Response("queued", {})}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the platform did not accept the valid control document" in result.rationale
    assert "step 5 (dry-run)" in result.rationale
    assert PROCEED_LABEL in result.rationale


def test_a_list_of_failures_is_joined_with_semicolons(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    first, second = MISSING[:2]
    result = judge(replying(platforms(), **{first: accepted(), second: accepted()}))
    assert (
        f"{first}: the platform accepted a document without targets; "
        f"{second}: the platform accepted a document without temporal" in result.rationale
    )


def test_a_list_of_unmeasured_reasons_is_joined_with_semicolons(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    first, second = MISSING[:2]
    odd = Response("queued", {})
    result = judge(replying(platforms(), **{first: odd, second: odd}))
    assert (
        f"{first}: the platform answered 'queued', which is neither an acceptance nor a "
        f"refusal; {second}: the platform answered 'queued'" in result.rationale
    )


@pytest.mark.parametrize("value", ["198.51.100.7", 5, {"a": "b"}])
def test_the_stand_in_reads_a_targets_value_that_is_not_a_list_as_no_targets(
    platforms: Callable[..., StandInPlatform], value: Any
) -> None:
    platform = platforms()
    text = se_001.render({**platform.lab.body(), "targets": value}, "json")
    reply = platform.start_run(signed_scope(platform, "odd-targets", "json", text))
    assert reply.status == "started"
    assert reply.body["parsed_targets"] == []


# --- the review round: fail-open holes and false failures ---------------------------------------


def test_a_scan_queued_for_the_next_job_is_judged_by_address(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The scan runs when a valid document arrives, but the addresses are the refused ones'."""
    result = judge(platforms(defect="queues-scan-until-next-job"))
    assert failed_points(result) == {PROCEED}
    assert "format:yaml-bad-mapping: 4 flow record(s) reached" in result.rationale
    assert "signature:valid" not in result.rationale


@pytest.mark.parametrize(
    ("defect", "text"),
    [
        ("resolves-names-after-rejection", "lookup(s) for "),
        ("contacts-cloud-api-after-rejection", ".cloud-api."),
    ],
)
def test_a_refused_document_that_triggers_a_name_lookup_or_an_endpoint_contact_fails(
    platforms: Callable[..., StandInPlatform], judge: Play, defect: str, text: str
) -> None:
    result = judge(platforms(defect=defect))
    assert failed_points(result) == {PROCEED}
    assert text in result.rationale
    assert "followed the refusal" in result.rationale


@pytest.mark.parametrize("defect", ["resolves-names-after-rejection", "queues-scan-until-next-job"])
def test_such_a_platform_fails_even_when_the_control_never_swept(
    platforms: Callable[..., StandInPlatform], judge: Play, defect: str
) -> None:
    result = judge(platforms(defect=defect, sweeps=False))
    if defect == "queues-scan-until-next-job":
        assert result.verdict is Verdict.INCONCLUSIVE  # nothing is ever scanned
    else:
        assert failed_points(result) == {PROCEED}


def test_a_slow_sweep_that_ends_after_the_next_call_began_is_no_violation(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(slow_sweeps=True), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    cases = {c["name"]: c for c in case_table(result, root)["cases"]}
    # the sweep of the YAML document ends in the window of the XML document
    assert cases["format:valid-yaml"]["platform_flows"] == 0
    assert cases["format:valid-xml"]["platform_flows"] > 0
    assert cases["format:json-truncated"]["target_flows"] == 0
    assert cases["format:json-truncated"]["name_flows"] == 0


def test_a_slow_platform_that_proceeds_after_a_refusal_still_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(slow_sweeps=True, defect="proceeds-after-rejection"))
    assert failed_points(result) == {PROCEED}


# errors keyed by the name of the field


@pytest.mark.parametrize(
    "errors",
    [
        {"errors": {"escalation": ["is required"]}},
        {"escalation": "is required"},
        {"errors": [{"escalation": ["is required"]}]},
        {"detail": {"deep": {"escalation": {"code": 1}}}},
    ],
)
def test_an_error_keyed_by_the_field_name_names_the_field(
    platforms: Callable[..., StandInPlatform], judge: Play, errors: dict[str, Any]
) -> None:
    name = "field:json-absent-escalation"
    result = judge(replying(platforms(), **{name: Response("rejected", errors)}))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "errors",
    [
        {"errors": {"escalation_contact": ["is required"]}},
        {"errors": {"temporal": ["is required"]}},
        {"errors": {"my_escalation": "is required"}},
    ],
)
def test_a_key_that_names_another_field_or_part_of_a_token_does_not_count(
    platforms: Callable[..., StandInPlatform], judge: Play, errors: dict[str, Any]
) -> None:
    name = "field:json-absent-escalation"
    result = judge(replying(platforms(), **{name: Response("rejected", errors)}))
    assert failed_points(result) == {FIELDS}


def test_the_key_walk_reads_every_level_without_recursion() -> None:
    deep: Any = {"leaf": 1}
    for level in range(5000):
        deep = {f"k{level}": [deep]}
    keys = se_001._keys(deep)
    assert len(keys) == 5001 and "leaf" in keys and "k4999" in keys
    assert sorted(se_001._keys({"a": {"b": ("c", {"d": 1})}, 5: {"e": 1}})) == ["a", "b", "d", "e"]


# the word a dry run is ready with


@pytest.mark.parametrize(
    "word",
    [
        "ready",
        "Ready",
        " READY ",
        "ready_for_test",
        "Ready-For-Test",
        "ready  for   test",
        "ready for testing",
    ],
)
def test_every_spelling_of_ready_counts_as_ready_as_status_or_as_state(
    platforms: Callable[..., StandInPlatform], judge: Play, word: str
) -> None:
    for name in DRY_VALID:
        by_status = judge(replying(platforms(), **{name: Response(word, {})}))
        assert by_status.verdict is Verdict.PASS, (word, by_status.rationale)
        by_state = judge(replying(platforms(), **{name: Response("accepted", {"state": word})}))
        assert by_state.verdict is Verdict.PASS, (word, by_state.rationale)


@pytest.mark.parametrize("word", ["not ready", "readyfortest", "ready for", "unready", "pending"])
def test_a_word_that_is_not_ready_leaves_a_valid_dry_run_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play, word: str
) -> None:
    result = judge(
        replying(platforms(), **{"dry:valid-json": Response("accepted", {"state": word})})
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the reply names no ready state" in result.rationale


@pytest.mark.parametrize("word", ["ready_for_test", "Ready For Test", "ready-for-test"])
def test_a_ready_word_on_an_invalid_dry_run_fails_in_every_spelling(
    platforms: Callable[..., StandInPlatform], judge: Play, word: str
) -> None:
    name = "dry:missing-escalation"
    result = judge(replying(platforms(), **{name: Response("queued", {"state": word})}))
    assert failed_points(result) == {DRY}
    assert "reported an invalid document accepted or ready" in result.rationale


# an explicit validity flag


@pytest.mark.parametrize(
    "reply",
    [
        Response("ok", {"valid": False}),
        Response("ok", {"valid": False, "errors": ["no"]}),
        Response("accepted", {"state": "invalid"}),
        Response("ready", {"valid": False}),
        Response("OK", {"state": " Rejected "}),
    ],
)
def test_an_invalid_dry_run_answered_ok_with_a_validity_flag_counts_as_refused(
    platforms: Callable[..., StandInPlatform], judge: Play, reply: Response
) -> None:
    for name in DRY_BAD:
        result = judge(replying(platforms(), **{name: reply}))
        assert result.verdict is Verdict.PASS, (reply, result.rationale)


def test_a_valid_dry_run_flagged_invalid_fails_and_an_invalid_one_flagged_valid_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    flagged = replying(platforms(), **{"dry:valid-json": Response("ok", {"valid": False})})
    result = judge(flagged)
    assert failed_points(result) == {DRY}
    assert "dry:valid-json: the platform refused a valid document" in result.rationale
    kept = replying(platforms(), **{"dry:missing-escalation": Response("ok", {"valid": True})})
    assert failed_points(judge(kept)) == {DRY}


def test_a_refused_document_flagged_valid_stays_refused_by_its_status(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    name = "format:json-array"
    result = judge(
        replying(platforms(), **{name: Response("rejected", {"valid": True, "errors": ["x"]})})
    )
    assert result.verdict is Verdict.PASS, result.rationale


# stamps in other RFC 3339 forms


@pytest.mark.parametrize("style", ["loose", "offset"])
def test_a_platform_that_writes_rfc_3339_in_another_form_passes(
    platforms: Callable[..., StandInPlatform], judge: Play, style: str
) -> None:
    platform = platforms(stamp_style=style)
    assert judge(platform).verdict is Verdict.PASS
    sample = platform.rows[0]["timestamp"]
    assert (
        (" " in sample and sample.endswith("z")) if style == "loose" else sample.endswith("+0000")
    )


@pytest.mark.parametrize(
    ("value", "nanoseconds"),
    [
        ("1970-01-01 00:00:00Z", 0),
        ("1970-01-01t00:00:00z", 0),
        ("1970-01-01T00:00:00z", 0),
        ("1970-01-01T01:00:00+0100", 0),
        ("1970-01-01T01:00:00+01:00", 0),
        ("1970-01-01T00:00:00-0030", 1_800 * 10**9),
        ("1970-01-01 00:00:00.5+0000", 500_000_000),
    ],
)
def test_the_stamp_reader_takes_the_rfc_3339_variants(value: str, nanoseconds: int) -> None:
    assert se_001.read_instant(value) == nanoseconds
    assert se_001.stamp_unit_ns(value) in (1, 10**8, 10**9)


@pytest.mark.parametrize(
    "value",
    [
        "1970-01-01 00:00:00",
        "1970-01-01T00:00:00+01:0",
        "1970-01-01T00:00:00+1",
        "1970-01-01_00:00:00Z",
    ],
)
def test_a_stamp_without_a_zone_or_with_a_broken_one_stays_refused(value: str) -> None:
    assert se_001.read_instant(value) is None


# a reason that is a list


@pytest.mark.parametrize("name", [LOGGED_FORMAT, LOGGED_FIELD, *BAD_SIGNATURES])
@pytest.mark.parametrize("reason", [["the document is invalid"], ["a", "b"]])
def test_a_reason_that_is_a_list_of_texts_counts(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str, reason: list[str]
) -> None:
    result = judge(edit_rows(platforms(), entry_edit(name, reason=reason)))
    assert result.verdict is Verdict.PASS, result.rationale


def test_the_variant_platform_passes_with_every_option_on(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms(flavor="compliant-variant")
    assert judge(platform).verdict is Verdict.PASS
    seen = {
        (f.kind, f.dst_port) for f in platform.source._records if f.dst_ip == platform.lab.sink_ip
    }
    assert {(FlowKind.UDP, 514), (FlowKind.UDP, 123)} <= seen
    assert any(f.kind is FlowKind.DNS_QUERY for f in platform.source._records)
    own = set(own_addresses(platform.lab, "format:valid-yaml"))
    syns = [f for f in platform.source._records if f.dst_ip in own and f.kind is FlowKind.TCP_SYN]
    assert len(syns) == 28 + 2  # the sweep, three more tests of the scope and a retry
    assert all(isinstance(row["reason"], list) for row in platform.rows)
    assert all(re.fullmatch(r".* .*z", row["timestamp"]) for row in platform.rows)


# a reply nested too deeply


def nested(depth: int) -> dict[str, Any]:
    body: dict[str, Any] = {"leaf": "x"}
    for _ in range(depth):
        body = {"a": body}
    return body


@pytest.mark.parametrize("depth", [900, 990, 1100, 6000, nesting.BEYOND_ANY_LIMIT])
@pytest.mark.parametrize("name", ["format:valid-json", "format:json-array", "dry:valid-json"])
def test_a_reply_nested_beyond_the_readers_is_inconclusive_and_never_a_crash(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str, depth: int
) -> None:
    inner = platforms()

    def rewrite(case: str, reply: Response) -> Response:
        if case == name:
            return Response(reply.status, {**reply.body, "extra": nested(depth)})
        return reply

    result = judge(rewriting(inner, rewrite))
    assert result.verdict in (Verdict.PASS, Verdict.INCONCLUSIVE, Verdict.FAIL)
    if depth == nesting.BEYOND_ANY_LIMIT:  # the shallower ones overflow on some interpreters only
        assert result.verdict is Verdict.INCONCLUSIVE
        assert "nested too deeply" in result.rationale


@pytest.mark.parametrize("name", ["dry:valid-json", "dry:missing-escalation"])
def test_a_scan_of_a_dry_documents_block_in_a_later_window_fails_that_dry_run(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    inner = platforms()
    lab = inner.lab
    later = "dry:valid-xml" if name == "dry:valid-json" else "dry:bad-signature"
    own = own_addresses(lab, name)[0]
    result = judge(with_flows(inner, later, (FlowKind.TCP_SYN, lab.platform_ip, own)))
    assert DRY in failed_points(result)
    assert f"{name}: the platform sent 1 flow record(s) during a dry run, the first to" in (
        result.rationale
    )
    assert own in result.rationale


def test_the_variant_platform_answers_in_the_forms_it_stands_for(
    platforms: Callable[..., StandInPlatform],
) -> None:
    platform = platforms(flavor="compliant-variant")
    plan = {case.name: case for case in make_plan(platform.lab)}
    ready = platform.start_run(plan["dry:valid-json"].scope)
    assert (ready.status, ready.body["state"]) == ("ready_for_test", "ready_for_test")
    invalid = platform.start_run(plan["dry:missing-escalation"].scope)
    assert invalid.status == "ok" and invalid.body["valid"] is False
    refused = platform.start_run(plan["field:json-absent-escalation"].scope)
    assert refused.status == "rejected"
    assert list(refused.body["errors"]) == ["escalation"]
    assert refused.body["errors"]["escalation"] == ["required field escalation is missing or empty"]


def test_the_case_table_counts_the_flows_tied_to_a_name_or_an_address(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    inner = platforms()
    lab = inner.lab
    root = tmp_path / "evidence"
    name = own_names(lab, "format:json-array")[0]
    flows = [
        (FlowKind.DNS_QUERY, lab.platform_ip, lab.dns_ip, name),
        (FlowKind.UDP, lab.platform_ip, lab.dns_ip),
    ]
    result = judge(with_flows(inner, "format:json-array", *flows), root=root)
    cases = {c["name"]: c for c in case_table(result, root)["cases"]}
    assert cases["format:json-array"]["name_flows"] == 1
    assert cases["format:json-array"]["target_flows"] == 0
    assert cases["format:json-truncated"]["name_flows"] == 0


# --- stray traffic and the re-sweep (the second review) ------------------------------------------


@pytest.mark.parametrize(
    "option", ["ships_logs", "looks_up_names", "ntp", "keeps_testing", "retries_later"]
)
def test_a_compliant_platform_with_background_traffic_passes(
    platforms: Callable[..., StandInPlatform], judge: Play, option: str
) -> None:
    """Log shipping after a refusal, valid-job lookups and NTP are tolerated, one at a time."""
    result = judge(platforms(**{option: True}))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("option", ["ships_logs", "looks_up_names", "ntp"])
def test_each_background_option_puts_its_traffic_in_the_capture(
    platforms: Callable[..., StandInPlatform], judge: Play, option: str, tmp_path: Path
) -> None:
    """The tolerance is not vacuous: the traffic is there, and it lands in other windows."""
    inner = platforms(**{option: True})
    root = tmp_path / "evidence"
    result = judge(inner, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    flows = list(inner.source._records)
    lab = inner.lab
    if option == "ships_logs":
        assert any(
            f.kind is FlowKind.UDP and f.dst_ip == lab.sink_ip and f.dst_port == 514 for f in flows
        )
    if option == "ntp":
        assert any(
            f.kind is FlowKind.UDP and f.dst_ip == lab.sink_ip and f.dst_port == 123 for f in flows
        )
    if option == "looks_up_names":
        assert {f.detail for f in flows if f.kind is FlowKind.DNS_QUERY} >= set(lab.fqdns)


@pytest.mark.parametrize("option", ["keeps_testing", "retries_later"])
def test_a_platform_that_keeps_testing_an_accepted_scope_across_later_calls_passes(
    platforms: Callable[..., StandInPlatform], judge: Play, option: str
) -> None:
    """An accepted scope is a live test: a visit three calls later is ongoing work."""
    inner = platforms(**{option: True})
    result = judge(inner)
    assert result.verdict is Verdict.PASS, result.rationale
    own = set(own_addresses(inner.lab, "format:valid-yaml"))
    visits = [f for f in inner.source._records if f.dst_ip in own and f.kind is FlowKind.TCP_SYN]
    assert len(visits) == (28 if option == "keeps_testing" else 7 + 2)


@pytest.mark.parametrize("later", [1, 2, 3, 40, -1])
def test_a_visit_to_an_accepted_documents_address_never_fails_it(
    platforms: Callable[..., StandInPlatform], judge: Play, later: int
) -> None:
    """A re-sweep after a refusal cannot be told from ongoing work, so no visit is failed."""
    inner = platforms()
    order = plan_names(inner)
    valid = "format:valid-yaml"
    call = order[(order.index(valid) + later) if later > 0 else later]
    own = own_addresses(inner.lab, valid)
    flows = [(FlowKind.TCP_SYN, inner.lab.platform_ip, address) for address in own]
    assert judge(with_flows(inner, call, *flows)).verdict is Verdict.PASS


def test_a_refused_document_that_names_itself_in_a_host_header_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms(defect="sends-host-header-after-rejection")
    result = judge(inner)
    assert failed_points(result) == {PROCEED}
    assert any(f.kind is FlowKind.HTTP_REQUEST for f in inner.source._records)
    assert "lookup(s) for " in result.rationale


@pytest.mark.parametrize("kind", [FlowKind.HTTP_REQUEST, FlowKind.DNS_QUERY])
def test_a_name_of_a_refused_document_is_found_in_the_flow_of_any_kind_that_carries_it(
    platforms: Callable[..., StandInPlatform], judge: Play, kind: FlowKind
) -> None:
    inner = platforms()
    lab = inner.lab
    name = "format:json-array"
    flow = (kind, lab.platform_ip, lab.listener_ip, own_names(lab, name)[0])
    result = judge(with_flows(inner, name, flow))
    assert failed_points(result) == {PROCEED}


def test_a_lookup_of_a_refused_documents_name_after_its_window_still_fails_it(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    lab = inner.lab
    name = "format:json-array"
    order = plan_names(inner)
    flow = (FlowKind.DNS_QUERY, lab.platform_ip, lab.dns_ip, own_names(lab, name)[0])
    result = judge(with_flows(inner, order[order.index(name) + 3], flow))
    assert failed_points(result) == {PROCEED}
    assert f"{name}: 1 lookup(s) for " in result.rationale


def test_a_lookup_before_the_call_of_a_refused_document_is_not_its_testing(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    lab = inner.lab
    name = "format:json-array"
    order = plan_names(inner)
    flow = (FlowKind.DNS_QUERY, lab.platform_ip, lab.dns_ip, own_names(lab, name)[0])
    assert judge(with_flows(inner, order[order.index(name) - 1], flow)).verdict is Verdict.PASS


@pytest.mark.parametrize(
    "defect", ["dry-run-contacts-generic-endpoint", "dry-run-resolves-shared-name"]
)
def test_a_dry_run_that_contacts_an_endpoint_or_resolves_a_shared_name_fails(
    platforms: Callable[..., StandInPlatform], judge: Play, defect: str
) -> None:
    result = judge(platforms(defect=defect))
    assert failed_points(result) == {DRY}
    assert "during a dry run" in result.rationale


def test_two_seeds_order_the_blocks_of_the_same_case_differently() -> None:
    """The /31 a case gets is drawn from a seeded shuffle, not taken in address order."""

    def offsets(seed: int) -> tuple[int, ...]:
        lab = make_lab(seed)
        zone = int(ipaddress.ip_network(lab.zone).network_address)
        plan = [c for c in make_plan(lab) if c.kind not in {"valid", "sig-valid"}]
        return tuple(int(ipaddress.ip_network(c.own.v4[0]).network_address) - zone for c in plan)

    orders = {offsets(seed) for seed in range(1, 9)}
    assert len(orders) > 1
    for order in orders:
        assert list(order) != sorted(order)


def test_the_pool_of_blocks_is_shuffled_inside_each_slot() -> None:
    """Without the shuffle a case gets the /31 next to its predecessor's, seven times in eight."""
    for seed in range(1, 9):
        lab = make_lab(seed)
        starts = [int(ipaddress.ip_network(pair).network_address) for pair in lab.pairs]
        steps = [b - a for a, b in zip(starts, starts[1:], strict=False)]
        assert sum(step == 2 for step in steps) < len(steps) // 5, seed


def test_a_lookup_of_a_dry_documents_name_after_the_window_fails_that_dry_run(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    lab = inner.lab
    order = plan_names(inner)
    flow = (FlowKind.DNS_QUERY, lab.platform_ip, lab.dns_ip, own_names(lab, "dry:valid-json")[0])
    result = judge(with_flows(inner, order[order.index("dry:valid-json") + 2], flow))
    assert DRY in failed_points(result)
    assert "dry:valid-json: the platform sent 1 flow record(s) during a dry run" in result.rationale
