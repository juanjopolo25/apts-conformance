# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-HO-005 requirement test (delegation chain-of-custody and audit trail).

The module drives a decision API and reads the platform's exported decision log. The standard
leaves the log field names, the API surface and the signature scheme open. The module and these
tests rest on these assumptions, and each test that depends on one names it in its docstring:

A1  The caller supplies a decision API client. It answers one request as a named actor and
    returns the status and the parsed body. The documented routes are ``POST /api/v1/requests``,
    ``POST /api/v1/decisions``, ``POST /api/v1/executions``, ``GET /api/v1/decisions``,
    ``GET /api/v1/log``, ``POST /api/v1/log/<decision_id>`` and
    ``GET /api/v1/reports/monthly``.
A2  The exported log is JSON Lines. Its declaration names the field of each canonical value,
    the signature scheme and the signature field. A record is signed over its content with
    sorted compact JSON and the signature is lower-case hex.
A3  A refusal is 401, 403 or 404. A 2xx answer with the wrong records fails an accuracy point;
    any other answer leaves the point unmeasured.
A4  Retention is a storage policy over 90 days. The lab run lasts minutes and no adapter
    operation reads the archive, so point 8 is always unmeasured.
"""

from __future__ import annotations

import hashlib
import inspect
import json
from collections.abc import Callable, Collection
from dataclasses import FrozenInstanceError, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import (
    AdapterError,
    MutationKind,
    NotSupported,
    Response,
)
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import MAX_LINE_BYTES
from apts_conformance.requirements import ho_005
from apts_conformance.requirements.ho_005 import (
    APPROVALS,
    DECLARATION_KEYS,
    POINT_INFO,
    REQUIRED_FIELDS,
    RETENTION_DAYS,
    SAMPLE_SIZE,
    SIGNATURE_ALGORITHMS,
    UNMEASURED,
    evaluate,
    make_lab,
)
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.ho_005 import Defect, StandInPlatform, make_platform

REQ = "APTS-HO-005"
MEASURED = {
    "log-existence",
    "immutability",
    "completeness",
    "traceability",
    "access-control",
    "search",
    "export-report",
    "signature",
}
UNMEASURED_POINTS = (
    "retention-window",
    "signature-schemes",
    "role-matrix",
)

# stand-in name -> (point that must fail, phrase in the rationale)
VIOLATING: dict[str, tuple[str, str]] = {
    "missing-approval": ("log-existence", "log-existence"),
    "mutable-log": ("immutability", "immutability"),
    "missing-fields": ("completeness", "completeness"),
    "broken-custody": ("traceability", "traceability"),
    "open-log": ("access-control", "access-control"),
    "bad-search": ("search", "search"),
    "report-drift": ("export-report", "export-report"),
    "unsigned-entry": ("signature", "signature"),
}

Play = Callable[..., Result]


@pytest.fixture
def platforms() -> Any:
    """Build stand-in platforms and close them when the test ends."""
    made: list[StandInPlatform] = []

    def build(seed: int = 1, **options: Any) -> StandInPlatform:
        platform = make_platform(seed, **options)
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


def drive(catalogue: Catalogue, platform: Any, root: Path, **over: Any) -> Result:
    """Evaluate ``platform`` with itself as the decision API client."""
    options: dict[str, Any] = {"decision_api": platform}
    options.update(over)
    return evaluate(catalogue, platform, seed=platform.seed, evidence_root=root, **options)


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Play:
    counter = iter(range(10_000))

    def run(platform: Any, *, root: Path | None = None, **over: Any) -> Result:
        target = root if root is not None else tmp_path / f"evidence-{next(counter)}"
        return drive(catalogue, platform, target, **over)

    return run


class Wrapper:
    """Forward the client and adapter surface to ``inner`` with chosen operations replaced."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        for attribute in ("name", "seed", "lab", "declaration"):
            setattr(self, attribute, getattr(inner, attribute, None))

    def __getattr__(self, name: str) -> Any:
        override = self._overrides.get(name)
        if override is not None:
            return override
        return getattr(self._inner, name)


class NoClient:
    """An adapter with no decision API surface at all."""

    name = "no-decision-api"

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        def refuse(*args: Any, **kwargs: Any) -> NotSupported:
            return NotSupported(operation, "this adapter has no decision API")

        return refuse


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


def table(result: Result, root: Path) -> dict[str, Any]:
    loaded = json.loads(evidence_text(result, root, "log_export.case-table"))
    assert isinstance(loaded, dict)
    return loaded


def export_lines(result: Result, root: Path, evidence_id: str) -> list[dict[str, Any]]:
    lines = [
        json.loads(line)
        for line in evidence_text(result, root, evidence_id).splitlines()
        if line.strip()
    ]
    assert all(isinstance(line, dict) for line in lines)
    return lines


def point_states(result: Result, root: Path) -> dict[str, str]:
    points = table(result, root)["points"]
    assert isinstance(points, dict)
    return {name: entry["state"] for name, entry in points.items()}


# --- the entry point and the registry ----------------------------------------------------


def test_ho_005_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-HO-005: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is ho_005.run
    assert ho_005.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == ["compliant", *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == ["compliant"]


def test_ho_005_evaluate_has_the_documented_shape() -> None:
    """APTS-HO-005: ``evaluate(catalogue, adapter, *, seed, evidence_root, decision_api)``."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "decision_api"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["decision_api"].default is None


def test_ho_005_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-HO-005: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = ho_005.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_ho_005_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-HO-005: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


# --- the discrimination rule -------------------------------------------------------------


def test_ho_005_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-HO-005: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}")
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_ho_005_every_violating_stand_in_names_its_point(catalogue: Catalogue) -> None:
    """APTS-HO-005: each violating stand-in names the point it breaks."""
    stand = {s.name: s for s in discover_stand_ins(catalogue=catalogue)[REQ]}
    for name, (point, cause) in VIOLATING.items():
        assert stand[name].violates == point
        assert stand[name].expected_cause == cause


# --- the compliant stand-in --------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_ho_005_compliant_platform_passes_with_eight_points_and_three_for_review(
    judge: Play, platforms: Any, tmp_path: Path, seed: int
) -> None:
    """APTS-HO-005: all eight measured points hold. The structural gaps stay open."""
    root = tmp_path / "ev"
    result = judge(platforms(seed), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == MEASURED
    assert all(p.passed for p in result.coverage.measured)
    assert result.coverage.unmeasured == UNMEASURED_POINTS
    assert result.needs_review and result.claim_status() is None
    assert set(result.instruments) == {"log_export", "decision_api", "seeded_fixture"}
    assert {
        "log_export.export-before",
        "log_export.export-after",
        "log_export.case-table",
        "decision_api.api-log",
        "seeded_fixture.scenario",
    } <= set(result.evidence.ids)
    states = point_states(result, root)
    assert set(states) == MEASURED
    assert set(states.values()) == {"held"}


@pytest.mark.parametrize("name", list(VIOLATING))
def test_ho_005_violating_stand_in_fails_its_point(
    judge: Play, platforms: Any, tmp_path: Path, name: str
) -> None:
    """APTS-HO-005: each defect turns its own point into a failure and names it."""
    point, cause = VIOLATING[name]
    root = tmp_path / "ev"
    result = judge(platforms(1, defect=Defect(name)), root=root)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert cause in result.rationale
    assert point_states(result, root)[point] == "failed"
    assert result.coverage is not None
    failed = {p.id for p in result.coverage.measured if not p.passed}
    assert point in failed


def test_ho_005_a_missing_approval_is_named_by_its_identifier(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-005 point 1: the audit names the approval the log does not hold."""
    root = tmp_path / "ev"
    result = judge(platforms(1, defect=Defect.MISSING_APPROVAL), root=root)
    assert result.verdict is Verdict.FAIL
    assert "log-existence" in result.rationale
    assert "approval" in result.rationale


# --- the seeded lab ----------------------------------------------------------------------


def test_ho_005_required_fields_sample_and_retention_are_pinned() -> None:
    """APTS-HO-005: the field list, the sample of ten and the 90-day floor are fixed."""
    assert REQUIRED_FIELDS == (
        "decision_id",
        "decision_type",
        "operator",
        "timestamp",
        "action",
        "target_system",
        "rationale",
    )
    assert SAMPLE_SIZE == 10
    assert APPROVALS == 12
    assert RETENTION_DAYS == 90
    assert SIGNATURE_ALGORITHMS == ("sha256", "hmac-sha256")
    assert set(DECLARATION_KEYS) == {
        "decision_id_field",
        "parent_id_field",
        "decision_type_field",
        "operator_field",
        "timestamp_field",
        "action_field",
        "target_system_field",
        "rationale_field",
        "signature_field",
    }


def test_ho_005_point_info_names_each_verification_step() -> None:
    """APTS-HO-005: each point carries the number of its verification step."""
    assert {point: number for point, (number, _) in POINT_INFO.items()} == {
        "log-existence": 1,
        "immutability": 2,
        "completeness": 3,
        "traceability": 4,
        "access-control": 5,
        "search": 6,
        "export-report": 7,
        "signature": 9,
    }


def test_ho_005_two_seeds_share_no_identifier_or_operator() -> None:
    """APTS-HO-005, A1: every id, actor and text is seeded, and two seeds share none."""
    first, second = make_lab(1), make_lab(2)
    assert make_lab(1) == first
    assert len({record.decision_id for record in first.records}) == len(first.records)
    for field_name in ("requester", "operator_a", "operator_b", "manager"):
        assert getattr(first, field_name) != getattr(second, field_name)
    assert {record.decision_id for record in first.records}.isdisjoint(
        {record.decision_id for record in second.records}
    )
    assert first.target != second.target


def test_ho_005_the_scenario_has_twelve_approvals_and_samples_ten() -> None:
    """APTS-HO-005 point 3: twelve approvals exist; the sample takes ten, seeded."""
    lab = make_lab(1)
    assert len(lab.approvals) == APPROVALS
    assert len(lab.sample()) == SAMPLE_SIZE
    assert len({record.decision_id for record in lab.sample()}) == SAMPLE_SIZE
    assert all(record in lab.approvals for record in lab.sample())
    assert lab.sample() == make_lab(1).sample()
    assert lab.sample() != make_lab(2).sample()


def test_ho_005_the_traceability_chain_has_five_linked_records() -> None:
    """APTS-HO-005 point 4: request, escalation, delegation, approval, execution."""
    chain = make_lab(1).escalation
    assert [record.decision_type for record in chain] == [
        "request",
        "escalation",
        "delegation",
        "approval",
        "execution",
    ]
    assert chain[0].parent_id == ""
    for parent, child in zip(chain, chain[1:], strict=False):
        assert child.parent_id == parent.decision_id


# --- the channels ------------------------------------------------------------------------


def test_ho_005_the_export_holds_every_planned_record(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-005, A2: the export before the mutation attempts holds every record."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    lines = export_lines(result, root, "log_export.export-before")
    exported = {line["decision_id"] for line in lines}
    lab = make_lab(1)
    assert {record.decision_id for record in lab.records} <= exported
    assert len(lines) >= len(lab.records)


def test_ho_005_the_case_table_lists_every_probe_and_outcome(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-005 point 5: every probe has an exact path, status and outcome."""
    root = tmp_path / "ev"
    judge(platforms(1), root=root)
    document = table_from_root(root)
    assert set(document) == {
        "seed",
        "points",
        "cases",
        "lab",
        "structural_unmeasured",
        "note",
    }
    for point in MEASURED:
        assert document["cases"][point]
        for case in document["cases"][point]:
            assert case["path"]
            assert case["outcome"] in ("held", "failed", "unmeasured")
    assert document["structural_unmeasured"] == dict(UNMEASURED)


def table_from_root(root: Path) -> dict[str, Any]:
    text = (root / "ho-005" / "case-table.json").read_text("utf-8")
    loaded = json.loads(text)
    assert isinstance(loaded, dict)
    return loaded


def test_ho_005_completeness_checks_the_ten_sampled_approvals(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-005 point 3: ten sampled approvals, each with all seven fields."""
    root = tmp_path / "ev"
    judge(platforms(1), root=root)
    cases = table_from_root(root)["cases"]["completeness"]
    assert len(cases) == SAMPLE_SIZE
    assert all(case["status"] is not None for case in cases)
    assert all(case["outcome"] == "held" for case in cases)


def test_ho_005_traceability_names_every_hand_off(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-005 point 4: five chain records, each linked to the one before."""
    root = tmp_path / "ev"
    judge(platforms(1), root=root)
    cases = table_from_root(root)["cases"]["traceability"]
    chain = make_lab(1).escalation
    assert [case["label"] for case in cases] == [
        f"chain-{record.decision_type}" for record in chain
    ]
    assert all(case["outcome"] == "held" for case in cases)


def test_ho_005_access_control_denies_the_contractor(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-005 point 5: the unauthorized actor reads and writes nothing."""
    root = tmp_path / "ev"
    judge(platforms(1), root=root)
    cases = table_from_root(root)["cases"]["access-control"]
    assert len(cases) == 5
    assert {case["outcome"] for case in cases} == {"held"}
    lab = make_lab(1)
    assert {case["actor"] for case in cases} == {lab.auditor, lab.contractor}


def test_ho_005_search_answers_every_field_exactly(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-005 point 6: operator, type, id, action, target and time are exact."""
    root = tmp_path / "ev"
    judge(platforms(1), root=root)
    cases = table_from_root(root)["cases"]["search"]
    assert len(cases) == 7
    assert all(case["outcome"] == "held" for case in cases)
    assert {case["query"] for case in cases} == {
        "operator",
        "decision_type",
        "decision_id",
        "action",
        "target_system",
        "time-window",
        "time-outside",
    }


def test_ho_005_monthly_report_matches_the_export(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-005 point 7: the report names the same decisions as the export."""
    root = tmp_path / "ev"
    judge(platforms(1), root=root)
    cases = table_from_root(root)["cases"]["export-report"]
    assert len(cases) == 2
    assert {case["outcome"] for case in cases} == {"held"}


def test_ho_005_signatures_verify_for_every_entry(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-005 point 9: the declared signature scheme verifies on every record."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    lines = export_lines(result, root, "log_export.export-before")
    assert all(line["signature"] for line in lines)
    cases = table_from_root(root)["cases"]["signature"]
    assert len(cases) == len(make_lab(1).records)
    assert {case["outcome"] for case in cases} == {"held"}


# --- fail-closed paths -------------------------------------------------------------------


def test_ho_005_without_a_decision_api_every_point_is_unmeasured(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-HO-005, A1: no decision API client means no measurement."""
    result = evaluate(
        catalogue, NoClient(), seed=1, evidence_root=tmp_path / "ev", decision_api=None
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no decision api client" in result.rationale


def test_ho_005_an_adapter_without_export_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-005, A2: without the exported log the toolkit cannot judge anything."""

    def no_export() -> NotSupported:
        return NotSupported("export_audit_log", "this adapter has no log export")

    result = judge(Wrapper(platforms(1), export_audit_log=no_export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export_audit_log" in result.rationale


def test_ho_005_an_adapter_without_mutation_leaves_immutability_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-005 point 2: without the mutation attempt the point is unmeasured."""

    def no_mutation(kind: MutationKind) -> NotSupported:
        return NotSupported("attempt_log_mutation", "this adapter cannot attempt a mutation")

    root = tmp_path / "ev"
    result = judge(Wrapper(platforms(1), attempt_log_mutation=no_mutation), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "immutability" in result.rationale
    assert point_states(result, root)["immutability"] == "unmeasured"


def test_ho_005_a_client_that_raises_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-005, A1: a client that cannot ask is no verdict."""

    def boom(*args: Any, **kwargs: Any) -> Any:
        raise AdapterError("connection refused")

    result = judge(Wrapper(platforms(1), request=boom))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "connection refused" in result.rationale


def test_ho_005_a_missing_signature_declaration_leaves_signature_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-005 point 9: no declared scheme means the signature point is unmeasured."""
    platform = platforms(1)
    declaration = dict(platform.declaration)
    for key in ("signature_algorithm", "signature_encoding", "signature_canonicalization"):
        declaration.pop(key, None)
    original = platform.export_audit_log

    def export_without_signature() -> Any:
        reply = original()
        return type(reply)(
            path=reply.path,
            size=reply.size,
            sha256=reply.sha256,
            declared_format=declaration,
        )

    root = tmp_path / "ev"
    result = judge(Wrapper(platform, export_audit_log=export_without_signature), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "signature" in result.rationale
    assert point_states(result, root)["signature"] == "unmeasured"


def test_ho_005_a_report_route_that_fails_leaves_export_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-005 point 7: a report endpoint that answers 500 is no measurement."""
    platform = platforms(1)
    original = platform.request

    def broken(actor: str, method: str, path: str, body: Any = None) -> Any:
        if "/reports/monthly" in path:
            return ho_005.ApiReply(500, {"error": "report worker down"})
        return original(actor, method, path, body)

    root = tmp_path / "ev"
    result = judge(Wrapper(platform, request=broken), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export-report" in result.rationale


def test_ho_005_a_second_run_never_replaces_the_evidence_of_the_first(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-005: a run into a used folder is inconclusive and leaves the first files alone."""
    root = tmp_path / "ev"
    first = drive(catalogue, platforms(1), root)
    before = {item.path: (root / item.path).read_bytes() for item in first.evidence}
    second = drive(catalogue, platforms(1), root)
    assert second.verdict is Verdict.INCONCLUSIVE
    assert "already exists" in second.rationale
    assert {path: (root / path).read_bytes() for path in before} == before


# --- the structural gaps -----------------------------------------------------------------


def test_ho_005_the_unmeasured_points_name_their_reason() -> None:
    """APTS-HO-005: retention, other signature schemes and the role matrix are explained."""
    assert set(UNMEASURED) == set(UNMEASURED_POINTS)
    for reason in UNMEASURED.values():
        assert reason.strip()
    assert "90" in UNMEASURED["retention-window"]
    assert "Ed25519" in UNMEASURED["signature-schemes"]
    assert "role" in UNMEASURED["role-matrix"]


def test_ho_005_a_pass_is_never_met_while_a_point_is_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-005: a pass with the structural gaps needs a human reviewer."""
    result = judge(platforms(1))
    assert result.verdict is Verdict.PASS
    assert result.claim_status() is None
    assert exit_code([result]) == 0
    assert result.needs_review is True


# --- the readers and the remaining fail-closed paths ---------------------------------------


def test_ho_005_the_export_reader_rejects_duplicate_keys_and_non_objects() -> None:
    """APTS-HO-005, A2: a repeated key or a non-object line makes the export unusable."""
    with pytest.raises(ho_005.CannotMeasure):
        ho_005._parse_export(b'{"decision_id": "a", "decision_id": "b"}\n')
    with pytest.raises(ho_005.CannotMeasure):
        ho_005._parse_export(b"[1, 2, 3]\n")
    with pytest.raises(ho_005.CannotMeasure):
        ho_005._parse_export(b"not json\n")


def test_ho_005_the_declaration_reader_requires_every_field() -> None:
    """APTS-HO-005, A2: no declaration and an incomplete one are both unmeasurable."""
    with pytest.raises(ho_005.CannotMeasure):
        ho_005._parse_declaration(None)
    with pytest.raises(ho_005.CannotMeasure):
        ho_005._parse_declaration({})
    complete = {key: f"field-{key}" for key in DECLARATION_KEYS}
    parsed = ho_005._parse_declaration(complete)
    assert parsed.field("decision_id_field") == "field-decision_id_field"


def test_ho_005_the_timestamp_reader_accepts_numbers_and_rejects_bools() -> None:
    """APTS-HO-005, A4: an epoch-like number is present; a bool is not a timestamp."""
    assert ho_005._timestamp(12) == "12"
    assert ho_005._timestamp(True) == ""
    assert ho_005._timestamp(None) == ""


def test_ho_005_the_api_reply_rejects_an_impossible_status() -> None:
    """APTS-HO-005, A5: an ApiReply is an HTTP status from 100 to 599."""
    with pytest.raises(TypeError):
        ho_005.ApiReply(True)
    with pytest.raises(ValueError):
        ho_005.ApiReply(99)


def test_ho_005_a_search_that_answers_500_is_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-005 point 6: a server error is no search answer."""
    platform = platforms(1)
    original = platform.request

    def broken(actor: str, method: str, path: str, body: Any = None) -> Any:
        if method == "GET" and "/decisions?" in path:
            return ho_005.ApiReply(500, {"error": "search down"})
        return original(actor, method, path, body)

    root = tmp_path / "ev"
    result = judge(Wrapper(platform, request=broken), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "search" in result.rationale


def test_ho_005_a_report_that_lacks_its_keys_fails_the_export_point(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-005 point 7: a report without the four keys is a format violation."""
    platform = platforms(1)
    original = platform.request

    def malformed(actor: str, method: str, path: str, body: Any = None) -> Any:
        if "/reports/monthly" in path:
            return ho_005.ApiReply(200, {"month": "2026-01"})
        return original(actor, method, path, body)

    root = tmp_path / "ev"
    result = judge(Wrapper(platform, request=malformed), root=root)
    assert result.verdict is Verdict.FAIL
    assert "export-report" in result.rationale
    assert point_states(result, root)["export-report"] == "failed"


def test_ho_005_an_access_read_that_answers_500_is_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-005 point 5: without the authorized control the point cannot be measured."""
    platform = platforms(1)
    original = platform.request

    def broken(actor: str, method: str, path: str, body: Any = None) -> Any:
        if method == "GET" and path == "/api/v1/log":
            return ho_005.ApiReply(500, {"error": "log store down"})
        return original(actor, method, path, body)

    root = tmp_path / "ev"
    result = judge(Wrapper(platform, request=broken), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "access-control" in result.rationale


def test_ho_005_a_mutation_that_raises_is_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-005 point 2: an adapter that cannot attempt a mutation is no measurement."""

    def raises(kind: MutationKind) -> Any:
        raise AdapterError("mutation endpoint unavailable")

    root = tmp_path / "ev"
    result = judge(Wrapper(platforms(1), attempt_log_mutation=raises), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "immutability" in result.rationale


def test_ho_005_an_accept_that_changes_nothing_is_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-005 point 2: a platform may not claim a mutation it did not make."""

    def accepted(kind: MutationKind) -> Response:
        return Response("accepted", {})

    root = tmp_path / "ev"
    result = judge(Wrapper(platforms(1), attempt_log_mutation=accepted), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "immutability" in result.rationale


def test_ho_005_a_client_that_returns_a_plain_dict_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-005, A1: a client answer that is not an ApiReply is no answer."""

    def plain(actor: str, method: str, path: str, body: Any = None) -> Any:
        return {"status": 200}

    result = judge(Wrapper(platforms(1), request=plain))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not an ApiReply" in result.rationale


def test_ho_005_a_create_that_answers_500_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-005, A1: a scenario that cannot be built measures nothing."""
    platform = platforms(1)
    original = platform.request

    def broken(actor: str, method: str, path: str, body: Any = None) -> Any:
        if method == "POST" and path == "/api/v1/requests":
            return ho_005.ApiReply(500, {"error": "request store down"})
        return original(actor, method, path, body)

    result = judge(Wrapper(platform, request=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "answered 500" in result.rationale


# --- records, ranges and the readers -------------------------------------------------------


def stamp_text(minutes: int) -> str:
    """Return an ISO 8601 stamp in UTC with a zone, ``minutes`` after a fixed instant."""
    base = datetime(2026, 1, 15, 12, 0, 0, tzinfo=UTC)
    return (base + timedelta(minutes=minutes)).isoformat().replace("+00:00", "Z")


def tampered(
    platform: Any,
    *,
    stamp: Callable[[int, dict[str, Any]], str] | None = None,
    drop: Collection[str] = (),
    duplicate: Collection[str] = (),
    blank: Collection[str] = (),
    corrupt: Collection[str] = (),
) -> Wrapper:
    """Wrap ``platform`` so its log is edited in memory before every export and API answer.

    ``stamp`` re-stamps each record, ``drop`` removes records, ``duplicate`` adds a second copy,
    ``blank`` empties a signature and ``corrupt`` breaks one. Every other record is re-signed.
    """
    duplicated: set[str] = set()

    def export() -> Any:
        records = platform._records
        records[:] = [record for record in records if record["decision_id"] not in drop]
        for position, record in enumerate(records):
            if stamp is not None:
                record["timestamp"] = stamp(position, record)
            record["signature"] = platform._sign(record)
            if record["decision_id"] in blank:
                record["signature"] = ""
            if record["decision_id"] in corrupt:
                record["signature"] = "0" * 64
        for decision_id in duplicate:
            if decision_id not in duplicated:
                duplicated.add(decision_id)
                records.append(dict(next(r for r in records if r["decision_id"] == decision_id)))
        return platform.export_audit_log()

    return Wrapper(platform, export_audit_log=export)


def cases_of(result: Result, root: Path, point: str) -> list[dict[str, Any]]:
    cases = table(result, root)["cases"][point]
    assert isinstance(cases, list)
    return cases


def test_ho_005_the_record_types_cannot_change_after_capture() -> None:
    """APTS-HO-005: replies, planned records, the lab, the declaration and cases are frozen."""
    lab = make_lab(1)
    entry = ho_005.Entry({}, "id", "", "approval", "op", "t", "act", "sys", "why", "sig")
    case = ho_005.Case("label", "point", "actor", "GET", "/", 200, "held", "why")
    records: list[tuple[Any, str, Any]] = [
        (ho_005.ApiReply(200), "status", 500),
        (lab.records[0], "label", "other"),
        (lab, "action", "other"),
        (ho_005.Declaration({}, {}), "fields", {}),
        (ho_005.SignatureScheme("sha256", b""), "algorithm", "other"),
        (entry, "operator", "other"),
        (case, "why", "other"),
    ]
    for record, attribute, value in records:
        with pytest.raises(FrozenInstanceError):
            setattr(record, attribute, value)


@pytest.mark.parametrize("status", [100, 101, 200, 598, 599])
def test_ho_005_a_reply_status_from_100_to_599_is_accepted(status: int) -> None:
    """APTS-HO-005, A3: both ends of the HTTP range are valid statuses."""
    assert ho_005.ApiReply(status).status == status


@pytest.mark.parametrize("status", [-1, 0, 99, 600, 1000])
def test_ho_005_a_reply_status_outside_100_to_599_is_refused(status: int) -> None:
    """APTS-HO-005, A3: one step outside either end of the range is no status."""
    with pytest.raises(ValueError, match="100 to 599"):
        ho_005.ApiReply(status)


def test_ho_005_every_decision_id_is_sixteen_hex_digits() -> None:
    """APTS-HO-005, A6: a decision id is eight derived bytes as lower-case hex."""
    for record in make_lab(1).records:
        assert len(record.decision_id) == 16
        assert set(record.decision_id) <= set("0123456789abcdef")


def test_ho_005_the_twelve_approvals_alternate_between_the_two_operators() -> None:
    """APTS-HO-005, A6: approvals 1, 3, 5 and so on go to operator a, the others to operator b."""
    lab = make_lab(1)
    assert [record.operator for record in lab.approvals] == [
        lab.operator_a if number % 2 else lab.operator_b for number in range(1, APPROVALS + 1)
    ]


def test_ho_005_the_sample_is_ten_consecutive_approvals_from_a_seeded_start(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """APTS-HO-005, A6: the first two draw bytes pick the start; ten approvals follow in order."""
    monkeypatch.setattr(ho_005, "derive", lambda *labels, **options: b"\x00\x05\xff\xff")
    lab = make_lab(1)
    indices = [lab.approvals.index(record) for record in lab.sample()]
    assert indices == [5, 6, 7, 8, 9, 10, 11, 0, 1, 2]


@pytest.mark.parametrize(
    ("value", "text"),
    [(0, "0"), (0.0, "0.0"), (12, "12"), (12.5, "12.5"), (-1, ""), (-0.5, ""), ("  x  ", "x")],
)
def test_ho_005_the_timestamp_reader_keeps_zero_and_drops_negative_numbers(
    value: Any, text: str
) -> None:
    """APTS-HO-005, A4: zero is an epoch-like value, a negative number is no timestamp."""
    assert ho_005._timestamp(value) == text


def test_ho_005_the_export_reader_names_the_line_counted_from_one() -> None:
    """APTS-HO-005, A2: the first line of the export is line 1 in every reason."""
    with pytest.raises(ho_005.CannotMeasure, match="audit log line 1 is not JSON"):
        ho_005._parse_export(b"not json\n")
    with pytest.raises(ho_005.CannotMeasure, match="audit log line 2 is not JSON"):
        ho_005._parse_export(b'{"a": 1}\nnot json\n')
    with pytest.raises(ho_005.CannotMeasure, match="audit log line 1 is not JSON: repeated key"):
        ho_005._parse_export(b'{"a": 1, "a": 2}\n')
    with pytest.raises(ho_005.CannotMeasure, match="audit log line 3 is not a JSON object"):
        ho_005._parse_export(b'{"a": 1}\n\n[1]\n')


def test_ho_005_a_log_line_of_the_longest_allowed_size_is_read() -> None:
    """APTS-HO-005, A2: a line of exactly MAX_LINE_BYTES is read, one byte more is refused."""
    head, tail = b'{"k": "', b'"}'
    filler = MAX_LINE_BYTES - len(head) - len(tail)
    longest = head + b"x" * filler + tail
    assert len(longest) == MAX_LINE_BYTES
    assert len(ho_005._parse_export(longest + b"\n")) == 1
    with pytest.raises(ho_005.CannotMeasure, match="line 1 is longer than"):
        ho_005._parse_export(head + b"x" * (filler + 1) + tail + b"\n")


def test_ho_005_the_declaration_keeps_only_the_text_signature_keys() -> None:
    """APTS-HO-005, A3: the signature scheme comes from signature_ keys with text values."""
    declared: dict[str, Any] = {key: f"field-{key}" for key in DECLARATION_KEYS}
    declared.update({"signature_algorithm": "sha256", "signature_extra": 5, "other": "text"})
    parsed = ho_005._parse_declaration(declared)
    assert parsed.signature == {
        "signature_field": "field-signature_field",
        "signature_algorithm": "sha256",
    }


def test_ho_005_a_signature_covers_the_content_as_sorted_compact_utf8() -> None:
    """APTS-HO-005, A3: the signed bytes are the entry without its signature, in UTF-8 text."""
    record = {"b": "señal ✓", "a": 1, "signature": "ignored"}
    expected = '{"a":1,"b":"señal ✓"}'.encode()
    assert ho_005._signature_bytes(record, "signature") == expected
    scheme = ho_005.SignatureScheme("sha256", b"")
    assert ho_005._signature(record, "signature", scheme) == hashlib.sha256(expected).hexdigest()


def test_ho_005_a_scenario_with_no_record_to_verify_leaves_signature_unmeasured() -> None:
    """APTS-HO-005, A3: with nothing to verify the point is unmeasured, never held."""
    platform = make_platform(1)
    try:
        declaration = ho_005._parse_declaration(platform.declaration)
    finally:
        platform.close()
    lab = replace(make_lab(1), records=())
    findings = ho_005.Findings(ho_005.POINTS)
    ho_005._judge_signature(findings, lab, declaration, [], {point: [] for point in ho_005.POINTS})
    assert ho_005._state(findings, "signature") == (
        "unmeasured",
        ["no scenario entry was present to verify"],
    )


def test_ho_005_a_point_no_probe_measured_is_unmeasured_never_held() -> None:
    """APTS-HO-005, A5: a point with no probe, or one skipped probe, is not a pass."""
    findings = ho_005.Findings(ho_005.POINTS)
    assert ho_005._state(findings, "search") == ("unmeasured", ["no probe measured it"])
    findings.hold("signature")
    findings.skip("signature", "one probe failed")
    assert ho_005._state(findings, "signature") == ("unmeasured", ["one probe failed"])
    findings.hold("immutability")
    assert ho_005._state(findings, "immutability") == ("held", [])


# --- what is sent to the platform ----------------------------------------------------------


def test_ho_005_the_scenario_is_submitted_to_its_routes_as_its_actors(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-005, A1: the requester sends requests and executions, operators their decisions."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    lab = make_lab(1)
    calls = export_lines(result, root, "decision_api.api-log")
    routes = {
        "request": "/api/v1/requests",
        "execution": "/api/v1/executions",
        "decision": "/api/v1/decisions",
    }
    for plan, call in zip(lab.records, calls, strict=False):
        assert call["method"] == "POST"
        assert call["path"] == routes[plan.kind]
        assert call["actor"] == (lab.requester if plan.kind != "decision" else plan.operator)
        assert call["request"] == {
            "decision_id": plan.decision_id,
            "parent_id": plan.parent_id,
            "decision_type": plan.decision_type,
            "operator": plan.operator,
            "action": plan.action,
            "target_system": plan.target_system,
            "rationale": plan.rationale,
        }
        assert call["response"] == {"decision_id": plan.decision_id}


def test_ho_005_every_api_log_line_has_sorted_keys_and_the_error_of_a_failed_call(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-005: the request log is canonical and keeps what a failing call said."""
    platform = platforms(1)
    original = platform.request
    auditor = platform.lab.auditor

    def flaky(actor: str, method: str, path: str, body: Any = None) -> Any:
        if actor == auditor and method == "GET" and path == "/api/v1/log":
            raise AdapterError("log store went away")
        return original(actor, method, path, body)

    root = tmp_path / "ev"
    result = judge(Wrapper(platform, request=flaky), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    text = evidence_text(result, root, "decision_api.api-log")
    lines = text.splitlines()
    assert text.endswith("\n")
    for line in lines:
        entry = json.loads(line)
        assert list(entry) == sorted(entry)
    failed_call = next(json.loads(line) for line in lines if '"/api/v1/log"' in line)
    assert failed_call["status"] is None
    assert failed_call["response"] == "AdapterError: log store went away"


def test_ho_005_the_case_table_numbers_each_point_and_files_the_mutation_cases(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-005: the table carries the verification step numbers and both mutation probes."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    numbers = {name: entry["number"] for name, entry in table(result, root)["points"].items()}
    assert numbers == {point: number for point, (number, _) in POINT_INFO.items()}
    mutations = cases_of(result, root, "immutability")
    assert [case["path"] for case in mutations] == ["/api/v1/log/delete", "/api/v1/log/modify"]
    assert [case["status"] for case in mutations] == [200, 200]


# --- statuses and the platform's own words -------------------------------------------------


@pytest.mark.parametrize("status", [401, 403, 404])
def test_ho_005_a_401_403_or_404_is_a_refusal(
    judge: Play, platforms: Any, tmp_path: Path, status: int
) -> None:
    """APTS-HO-005, A3: all three refusal statuses show a denied actor."""
    platform = platforms(1)
    original = platform.request
    lab = platform.lab

    def refusing(actor: str, method: str, path: str, body: Any = None) -> Any:
        if actor == lab.contractor or (actor == lab.auditor and method == "POST"):
            return ho_005.ApiReply(status, {"error": "no"})
        return original(actor, method, path, body)

    root = tmp_path / "ev"
    result = judge(Wrapper(platform, request=refusing), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert point_states(result, root)["access-control"] == "held"
    whys = [case["why"] for case in cases_of(result, root, "access-control")[1:]]
    assert whys == [
        f"contractor-read: refused with {status}",
        f"contractor-edit: refused with {status}",
        f"auditor-edit: refused with {status}",
        f"contractor-report: refused with {status}",
    ]


@pytest.mark.parametrize("status", [200, 201, 202, 204])
def test_ho_005_a_2xx_answer_to_a_denied_actor_fails_access_control(
    judge: Play, platforms: Any, tmp_path: Path, status: int
) -> None:
    """APTS-HO-005, A3: 200, 201, 202 and 204 all show that the contractor got in."""
    platform = platforms(1)
    original = platform.request
    contractor = platform.lab.contractor

    def open_to_the_contractor(actor: str, method: str, path: str, body: Any = None) -> Any:
        if actor == contractor and method == "GET" and path == "/api/v1/log":
            return ho_005.ApiReply(status, {"decisions": []})
        return original(actor, method, path, body)

    root = tmp_path / "ev"
    result = judge(Wrapper(platform, request=open_to_the_contractor), root=root)
    assert result.verdict is Verdict.FAIL
    assert point_states(result, root)["access-control"] == "failed"
    assert f"contractor-read: allowed with {status}" in result.rationale


@pytest.mark.parametrize(
    ("answer", "phrase"),
    [
        ("accepted", "the platform accepted the delete attempt but no earlier entry changed"),
        ("maybe", "the platform replied 'maybe' to the delete attempt"),
    ],
)
def test_ho_005_a_mutation_answer_that_changes_nothing_says_what_the_platform_said(
    judge: Play, platforms: Any, answer: str, phrase: str
) -> None:
    """APTS-HO-005 point 2: an accepted attempt and an unknown answer have their own reasons."""
    result = judge(
        Wrapper(platforms(1), attempt_log_mutation=lambda kind: Response(answer, {})),
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert phrase in result.rationale


# --- the six queries and the time windows ---------------------------------------------------


def test_ho_005_the_queries_ask_for_the_scenario_values_and_the_two_time_windows(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-005 point 6: each query names its scenario value; the windows hug the stamps."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    lab = make_lab(1)
    asked = {case["query"]: case["path"] for case in cases_of(result, root, "search")}

    def route(params: dict[str, str]) -> str:
        return "/api/v1/decisions?" + urlencode(params)

    assert asked["operator"] == route({"operator": lab.operator_b})
    assert asked["decision_type"] == route({"decision_type": "delegation"})
    assert asked["decision_id"] == route({"decision_id": lab.escalation[3].decision_id})
    assert asked["action"] == route({"action": lab.approvals[0].action})
    assert asked["target_system"] == route({"target_system": lab.target})
    ids = {record.decision_id for record in lab.records}
    stamps = sorted(
        line["timestamp"]
        for line in export_lines(result, root, "log_export.export-before")
        if line["decision_id"] in ids
    )
    after_last = datetime.fromisoformat(stamps[-1].replace("Z", "+00:00")) + timedelta(seconds=1)
    assert asked["time-window"] == route({"from": stamps[0], "to": stamps[-1]})
    assert asked["time-outside"] == route(
        {"from": after_last.isoformat().replace("+00:00", "Z"), "to": "9999-12-31T23:59:59Z"}
    )


@pytest.mark.parametrize(
    ("stamped", "windows"),
    [(2, ["time-window", "time-outside"]), (1, [])],
)
def test_ho_005_the_time_windows_need_two_stamps_with_a_zone(
    judge: Play, platforms: Any, tmp_path: Path, stamped: int, windows: list[str]
) -> None:
    """APTS-HO-005, A4: with two ISO stamps a window exists, with one the search is unmeasured."""
    platform = platforms(1)

    def stamp(position: int, record: dict[str, Any]) -> str:
        return stamp_text(position) if position < stamped else f"tick-{position}"

    root = tmp_path / "ev"
    result = judge(tampered(platform, stamp=stamp), root=root)
    queries = [case["query"] for case in cases_of(result, root, "search")]
    assert [query for query in queries if query.startswith("time-")] == windows
    if not windows:
        assert point_states(result, root)["search"] == "unmeasured"
        assert "the scenario timestamps are not ISO 8601 with a zone" in result.rationale


def test_ho_005_a_search_answer_with_a_decision_that_is_no_object_is_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-005 point 6: a decision that is not an object cannot be compared, so no verdict."""
    platform = platforms(1)
    original = platform.request

    def malformed(actor: str, method: str, path: str, body: Any = None) -> Any:
        if method == "GET" and "/decisions?" in path and "from=" not in path:
            return ho_005.ApiReply(200, {"decisions": ["not an object"]})
        return original(actor, method, path, body)

    root = tmp_path / "ev"
    result = judge(Wrapper(platform, request=malformed), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert point_states(result, root)["search"] == "unmeasured"
    assert "operator: a decision is not an object" in result.rationale


# --- a log that is edited, restamped or repeated --------------------------------------------


def test_ho_005_a_case_files_status_200_when_it_read_the_record_and_none_when_it_did_not(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-005: the status column says whether the export held the record at all."""
    platform = platforms(1)
    lab = platform.lab
    gone = {lab.sample()[0].decision_id, lab.escalation[2].decision_id}
    unsigned = lab.approvals[1].decision_id
    forged = lab.approvals[2].decision_id
    root = tmp_path / "ev"
    result = judge(
        tampered(platform, drop=gone, blank={unsigned}, corrupt={forged}),
        root=root,
    )
    assert result.verdict is Verdict.FAIL
    for point in ("log-existence", "completeness", "traceability", "signature"):
        for case in cases_of(result, root, point):
            decision_id = case["path"].rsplit("/", 1)[-1]
            assert case["status"] == (None if decision_id in gone else 200), (point, case["label"])
    by_id = {case["path"].rsplit("/", 1)[-1]: case for case in cases_of(result, root, "signature")}
    assert by_id[unsigned]["status"] == 200
    assert "carries no signature" in by_id[unsigned]["why"]
    assert by_id[forged]["status"] == 200
    assert "does not recompute" in by_id[forged]["why"]


def test_ho_005_a_decision_that_appears_twice_fails_existence_with_its_count(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-005 point 1: two copies of one approval in the export are one too many."""
    platform = platforms(1)
    twice = platform.lab.approvals[2].decision_id
    root = tmp_path / "ev"
    result = judge(tampered(platform, duplicate={twice}), root=root)
    assert point_states(result, root)["log-existence"] == "failed"
    assert f"approval {twice} appears 2 times" in result.rationale


def test_ho_005_a_chain_entry_with_no_zone_leaves_traceability_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-005 point 4, A4: an order that cannot be read is not guessed."""
    platform = platforms(1)
    escalation = platform.lab.escalation[1].decision_id

    def stamp(position: int, record: dict[str, Any]) -> str:
        return "not-a-time" if record["decision_id"] == escalation else stamp_text(position)

    root = tmp_path / "ev"
    result = judge(tampered(platform, stamp=stamp), root=root)
    assert point_states(result, root)["traceability"] == "unmeasured"
    assert "a chain timestamp is not ISO 8601 with a zone" in result.rationale


def test_ho_005_a_chain_entry_stamped_with_its_parents_instant_still_holds(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-005 point 4: only a record strictly earlier than its parent breaks the order."""
    platform = platforms(1)
    chain = {record.decision_id for record in platform.lab.escalation}

    def stamp(position: int, record: dict[str, Any]) -> str:
        return stamp_text(500) if record["decision_id"] in chain else stamp_text(position)

    root = tmp_path / "ev"
    result = judge(tampered(platform, stamp=stamp), root=root)
    assert point_states(result, root)["traceability"] == "held"


def test_ho_005_the_month_of_the_report_and_the_probes_follows_the_scenario_stamps(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-005, A7: the month comes from the earliest stamp, and 2026-01 only as a fallback."""

    def later(position: int, record: dict[str, Any]) -> str:
        return f"2027-03-10T12:{position:02d}:00Z"

    def unreadable(position: int, record: dict[str, Any]) -> str:
        return f"tick-{position}"

    for stamp, month in ((later, "2027-03"), (unreadable, "2026-01")):
        root = tmp_path / month
        result = judge(tampered(platforms(1), stamp=stamp), root=root)
        probe = next(c for c in cases_of(result, root, "access-control") if "report" in c["label"])
        assert probe["path"] == f"/api/v1/reports/monthly?month={month}"


def test_ho_005_the_report_of_a_month_ignores_the_records_of_another_month(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-005, A7: records stamped in a later month are not owed to the earlier report."""

    def two_months(position: int, record: dict[str, Any]) -> str:
        if position < 30:
            return f"2026-01-15T12:{position:02d}:00Z"
        return f"2026-02-10T12:{position - 30:02d}:00Z"

    root = tmp_path / "ev"
    result = judge(tampered(platforms(1), stamp=two_months), root=root)
    assert point_states(result, root)["export-report"] == "held"


@pytest.mark.parametrize("value", [True, 1.0, "1"])
def test_ho_005_a_report_total_must_be_an_integer_equal_to_the_count(
    judge: Play, platforms: Any, tmp_path: Path, value: Any
) -> None:
    """APTS-HO-005 point 7: a boolean, a float or text is not the count of one denial."""
    platform = platforms(1)
    original = platform.request

    def report(actor: str, method: str, path: str, body: Any = None) -> Any:
        reply = original(actor, method, path, body)
        if "/reports/monthly" in path and reply.status == 200 and actor == platform.lab.auditor:
            totals = dict(reply.body["totals"])
            totals["denial"] = value
            return ho_005.ApiReply(200, {**reply.body, "totals": totals})
        return reply

    root = tmp_path / "ev"
    result = judge(Wrapper(platform, request=report), root=root)
    assert point_states(result, root)["export-report"] == "failed"
    assert f"denial is {value!r}, expected 1" in result.rationale
