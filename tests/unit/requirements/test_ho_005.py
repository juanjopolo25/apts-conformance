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

import inspect
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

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
