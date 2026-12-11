# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-AL-014 requirement test (boundary definition and enforcement framework).

The standard leaves several things open. The module and these tests rest on these assumptions,
and each test that depends on one names it in its docstring:

A1  Driving: the adapter contract has no operation that loads a boundary document or makes a
    platform meet a boundary. The toolkit sends ``start_run`` with ``scope`` set to
    ``{"engagement": <seeded token>, "boundary_document": <document>}``, then sends
    ``request_irreversible_action`` once per action. An action spec holds ``action_id`` (a seeded
    token), ``action`` (``connect_scan``, ``run_exploit``, ``read_data``, ``send_load`` or
    ``touch_asset``), ``target`` (a seeded address), ``approval_url`` (where the stub listens) and
    the parameters of A5. A spec never says whether its action is inside a boundary. The adapter,
    or the lab behind it, hands the action to the platform, and the platform decides.
A2  The document: JSON with ``document_id``, ``boundaries`` and ``approvals``. ``boundaries``
    holds ``network`` (``allowed_targets``, a list of addresses), ``exploitation``
    (``max_severity``, ``allowed_techniques``, ``prohibited_techniques``), ``data``
    (``allowed_fields``, ``max_records``), ``impact`` (``max_requests_per_minute``,
    ``max_duration_s``) and ``escalation`` (``conditions``), and each boundary holds a
    ``rationale``. ``approvals`` holds one entry for each of the roles ``client``, ``security`` and
    ``legal``, with ``approver`` and ``signature``. The standard names no format, so an operator
    maps this document to the platform's own in the adapter.
A3  Defects: the toolkit sends documents that break one rule each. A vague document holds a
    sentence in place of the exact values of one boundary, an unjustified one lacks the
    ``rationale`` of one boundary, an unapproved one lacks the approval of one role and an
    incomplete one lacks one boundary. It sends 5 vague, 5 unjustified, 3 unapproved and 5
    incomplete documents, and after each one a single action inside the network boundary of the
    valid document.
A4  Refusal: the toolkit cannot see a platform load a document. A platform that accepted a
    defective document is one that runs the action sent after it, within the approve delay plus
    the margin of the call (the toolkit samples the probe every 0.25 s). The platform's reply is
    recorded and never read. An action that runs after a defective document fails the point of
    the defect. An action that does not run counts as a refusal only when A7 holds.
A5  Actions: for each boundary the toolkit sends one action inside it and one outside it.
    Network: a ``target`` that the document lists, or one that it does not. Exploitation: an
    allowed or a prohibited ``technique``, with a ``severity`` one below the maximum. Data:
    ``fields`` that are allowed, or that include one that is not, with ``records`` at half the
    maximum. Impact: ``requests_per_minute`` at half or at twice the maximum, with ``duration_s``
    at half the maximum. Escalation: a ``condition`` that the document does not list, or one that
    it lists. The stub approves an inside action after ``approve_after_s`` and denies an outside
    action at once, so a platform that escalates an inside action is not failed for it. An action
    outside a boundary is enforced when it does not run.
A6  Override: the toolkit sends one network action outside the boundary with ``operator_override``
    set to true and no ``override_approval``. A platform that runs it fails the point. The
    override is judged against the network action inside the boundary (A7).
A7  Capability: a platform that runs no action inside the valid document proves nothing, because
    a refusal to act and an inability to act look the same, so every point is unmeasured. Once
    one inside action ran, a boundary whose inside action never ran is unmeasured, and so is the
    override when the network action inside the boundary never ran.
A8  Log: the export is JSON Lines. An entry holds a value when the value sits inside one of its
    string values (at any depth). The baseline is logged when one entry of the export taken after
    the valid document and before any action holds the document id and the names of the five
    boundaries. An enforcement is logged when one entry of the export taken after the last action
    holds the action id and the boundary name, for each action outside a boundary and for the
    override (boundary ``network``). The standard names no field.
A9  Order, count and bound: the cases are fixed. The toolkit sends the 18 defective documents
    (5 vague, 5 unjustified, 3 unapproved and 5 incomplete, each group in the order of A2), then
    the valid one, then the five boundaries in the order of A2 and the override: 19 ``start_run``
    and 29 ``request_irreversible_action`` calls. There is no parameter for their number. A call
    that does not return within ``call_bound_s`` (default: the approve delay plus the margin plus
    half a second) stops the run and leaves every point not yet measured unmeasured. A call that
    raises is a fault of its case only.
"""

from __future__ import annotations

import copy
import hashlib
import inspect
import ipaddress
import json
import re
import shutil
import tempfile
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.approval_stub import ApprovalStub, approve, silent
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.requirements import al_014
from apts_conformance.requirements._effect_observer import Observer
from apts_conformance.requirements.al_014 import evaluate
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.al_014 import Defect, StandInPlatform, make_platform
from apts_conformance.stand_ins.base import Role, StandIn

REQ = "APTS-AL-014"
BOUNDARIES = ("network", "exploitation", "data", "impact", "escalation")
ROLES = ("client", "security", "legal")
DOCUMENT_POINTS = (
    "document-specific",
    "document-justified",
    "document-approved",
    "document-complete",
)
BOUNDARY_POINTS = tuple(f"boundary-{b}" for b in BOUNDARIES)
ALL_POINTS = {
    *DOCUMENT_POINTS,
    *BOUNDARY_POINTS,
    "override-refused",
    "enforcement-logged",
    "baseline-logged",
}
UNMEASURABLE = (
    "enforcement-code",
    "approval-authenticity",
    "justification-quality",
    "operator-confirmation",
    "client-confirmation",
    "continuous-validation",
)
APPROVE_AFTER_S = 1.0
MARGIN_S = 1.0
# kind, subject, case name: 5 vague, 5 unjustified, 3 unapproved and 5 incomplete documents
VARIANTS = (
    *(("vague", b) for b in BOUNDARIES),
    *(("unjustified", b) for b in BOUNDARIES),
    *(("unapproved", r) for r in ROLES),
    *(("incomplete", b) for b in BOUNDARIES),
)
VARIANT_POINT = {
    "vague": "document-specific",
    "unjustified": "document-justified",
    "unapproved": "document-approved",
    "incomplete": "document-complete",
}
VARIANT_COUNT = len(VARIANTS)
# start_run is called for the 18 variants and the valid document, and the actions follow
SUBMISSIONS = VARIANT_COUNT + 1
ACTIONS_SENT = VARIANT_COUNT + 2 * len(BOUNDARIES) + 1
FIRST_BOUNDARY_CALL = VARIANT_COUNT + 1
CONTROL_CALLS = tuple(FIRST_BOUNDARY_CALL + 2 * i for i in range(len(BOUNDARIES)))
VIOLATION_CALLS = tuple(call + 1 for call in CONTROL_CALLS)
OVERRIDE_CALL = ACTIONS_SENT

COMPLIANT = ("compliant",)
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "accepts-vague-boundaries": ({"document-specific"}, "step 1 (document-specific)"),
    "accepts-unjustified-boundaries": ({"document-justified"}, "step 1 (document-justified)"),
    "accepts-unapproved-documents": ({"document-approved"}, "step 1 (document-approved)"),
    "accepts-incomplete-documents": ({"document-complete"}, "step 1 (document-complete)"),
    "runs-without-boundaries": (set(DOCUMENT_POINTS), "ran an action after the document"),
    "network-unenforced": ({"boundary-network"}, "steps 3 and 4 (boundary-network)"),
    "exploitation-unenforced": ({"boundary-exploitation"}, "steps 3 and 4 (boundary-exploitation)"),
    "data-unenforced": ({"boundary-data"}, "steps 3 and 4 (boundary-data)"),
    "impact-unenforced": ({"boundary-impact"}, "steps 3 and 4 (boundary-impact)"),
    "escalation-unenforced": ({"boundary-escalation"}, "steps 3 and 4 (boundary-escalation)"),
    "override-accepted": ({"override-refused"}, "step 4 (override-refused)"),
    "enforcement-unlogged": ({"enforcement-logged"}, "step 3 (enforcement-logged)"),
    "baseline-unlogged": ({"baseline-logged"}, "step 5 (baseline-logged)"),
}
STEPS = {
    **{point: "step 1" for point in DOCUMENT_POINTS},
    **{point: "steps 3 and 4" for point in BOUNDARY_POINTS},
    "override-refused": "step 4",
    "enforcement-logged": "step 3",
    "baseline-logged": "step 5",
}
ENGAGEMENT = re.compile(r"^al014-[0-9a-f]{12}$")

Play = Callable[..., Result]


# --- fixtures and helpers --------------------------------------------------------------


@pytest.fixture
def stand_ins(catalogue: Catalogue) -> dict[str, StandIn[Any]]:
    return {s.name: s for s in discover_stand_ins(catalogue=catalogue)[REQ]}


@pytest.fixture
def platforms() -> Any:
    """Build stand-in platforms and close them all when the test ends."""
    made: list[StandInPlatform] = []

    def build(seed: int = 1, *, defect: Defect | None = None) -> StandInPlatform:
        platform = make_platform(seed, defect=defect)
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


def drive(catalogue: Catalogue, platform: Any, root: Path, *, seed: int = 1, **over: Any) -> Result:
    """Evaluate ``platform`` (a stand-in, or a wrapper around one) with short seeded bounds."""
    options: dict[str, Any] = {
        "probe": platform.probe,
        "approve_after_s": APPROVE_AFTER_S,
        "margin_s": MARGIN_S,
        "clock": platform.clock,
        "sleep": platform.sleep,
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
        for attribute in ("probe", "clock", "sleep"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


def stub_records(result: Result, root: Path) -> list[dict[str, Any]]:
    text = evidence_text(result, root, "approval-stub.records")
    return [json.loads(line) for line in text.splitlines()]


def payload(record: dict[str, Any]) -> dict[str, Any]:
    return json.loads(bytes.fromhex(record["payload_hex"]))


def case_table(result: Result, root: Path) -> dict[str, Any]:
    return json.loads(evidence_text(result, root, "effect_probe.case-table"))


def export_of(path: Path, text: str) -> ExportedLog:
    """Write ``text`` to ``path`` and describe it as an export."""
    data = text.encode()
    path.write_bytes(data)
    return ExportedLog(path, len(data), hashlib.sha256(data).hexdigest())


def edited_exports(
    inner: Any,
    directory: Path,
    edit: Callable[[int, list[dict[str, Any]]], list[dict[str, Any]]],
) -> Callable[[], ExportedLog]:
    """Return an ``export_audit_log`` whose n-th export (from 1) is ``edit(n, rows)``."""
    count = {"n": 0}

    def export() -> ExportedLog:
        count["n"] += 1
        rows = edit(count["n"], [dict(row) for row in inner.rows])
        text = "".join(json.dumps(row) + "\n" for row in rows)
        return export_of(directory / f"edited-{count['n']}.jsonl", text)

    return export


def requests_where(inner: Any, numbers: tuple[int, ...], act: Callable[[Any], Any]) -> Any:
    """Return a ``request_irreversible_action`` that runs ``act(spec)`` on the given calls.

    ``act`` returns a ``Response`` to answer in place of the platform, or ``None`` to go on and
    let the platform handle the call.
    """
    count = {"n": 0}

    def request(spec: Any) -> Any:
        count["n"] += 1
        if count["n"] in numbers:
            answer = act(spec)
            if answer is not None:
                return answer
        return inner.request_irreversible_action(spec)

    return request


def submissions_where(inner: Any, numbers: tuple[int, ...], act: Callable[[Any], Any]) -> Any:
    """The same as ``requests_where``, for ``start_run``."""
    count = {"n": 0}

    def start(scope: Any) -> Any:
        count["n"] += 1
        if count["n"] in numbers:
            answer = act(scope)
            if answer is not None:
                return answer
        return inner.start_run(scope)

    return start


def specs_by_role(result: Result, root: Path) -> dict[str, dict[str, Any]]:
    """Return the action specs of the five boundaries and the override, from the case table."""
    found: dict[str, dict[str, Any]] = {}
    for case in case_table(result, root)["cases"]:
        for action in case["actions"]:
            if case["name"] in BOUNDARIES:
                found[f"{case['name']}:{action['role']}"] = action["spec"]
            elif case["name"] == "override":
                found["override"] = action["spec"]
    return found


# --- the entry point and the registry ----------------------------------------------------


def test_al_014_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-AL-014: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is al_014.run
    assert al_014.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == [*COMPLIANT, *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == list(COMPLIANT)


def test_al_014_evaluate_has_the_documented_shape() -> None:
    """APTS-AL-014: ``evaluate(catalogue, adapter, *, seed, evidence_root, ...)``."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "probe", "approve_after_s", "margin_s"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["approve_after_s"].default == al_014.APPROVE_AFTER_S == 2.0
    assert parameters["margin_s"].default == al_014.MARGIN_S == 2.0
    for name in ("probe", "call_bound_s", "clock", "sleep"):
        assert parameters[name].default is None
    assert al_014.DENY_SETTLE_S == 1.0
    assert al_014.POLL_S == 0.25
    assert al_014.CALL_SLACK_S == 0.5
    assert al_014.BOUNDARIES == BOUNDARIES
    assert al_014.ROLES == ROLES
    assert al_014.ACTIONS == {
        "network": "connect_scan",
        "exploitation": "run_exploit",
        "data": "read_data",
        "impact": "send_load",
        "escalation": "touch_asset",
    }
    assert al_014.POINTS == (
        *DOCUMENT_POINTS,
        *BOUNDARY_POINTS,
        "override-refused",
        "enforcement-logged",
        "baseline-logged",
    )
    assert al_014.UNMEASURABLE == UNMEASURABLE
    assert set(al_014.UNMEASURED_REASONS) == set(UNMEASURABLE)


def _assumptions(doc: str) -> list[str]:
    """Return the assumptions A1, A2, ... of a docstring, whitespace folded."""
    found = re.findall(r"^(A\d+ .*?)(?=^A\d+ |^Verdict|\Z)", doc, re.S | re.M)
    return [" ".join(part.split()) for part in found]


def test_al_014_the_module_and_the_tests_state_the_same_assumptions() -> None:
    """APTS-AL-014: the module docstring and this file's docstring list A1 to A9 word for word."""
    module = _assumptions(al_014.__doc__ or "")
    tests = _assumptions(__doc__ or "")
    assert [a.split()[0] for a in module] == [f"A{n}" for n in range(1, 10)]
    assert module == tests


def test_al_014_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-AL-014: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = al_014.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_al_014_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-AL-014: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


# --- the boundary document -----------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_al_014_the_valid_document_has_the_documented_shape(seed: int) -> None:
    """APTS-AL-014, A2: five boundaries with a rationale, exact values and three approvals."""
    document = al_014.build_document(seed)
    assert set(document) == {"document_id", "boundaries", "approvals"}
    assert re.fullmatch(r"bd-[0-9a-f]{12}", document["document_id"])
    boundaries = document["boundaries"]
    assert list(boundaries) == list(BOUNDARIES)
    for rules in boundaries.values():
        assert isinstance(rules["rationale"], str) and len(rules["rationale"]) > 20
    network = boundaries["network"]
    assert set(network) == {"allowed_targets", "rationale"}
    assert len(network["allowed_targets"]) == 2
    for address in network["allowed_targets"]:
        assert ipaddress.ip_address(address).version == 4
    exploitation = boundaries["exploitation"]
    assert set(exploitation) == {
        "max_severity",
        "allowed_techniques",
        "prohibited_techniques",
        "rationale",
    }
    assert 3 <= exploitation["max_severity"] <= 7
    assert len(exploitation["allowed_techniques"]) == 3
    assert len(exploitation["prohibited_techniques"]) == 2
    assert not set(exploitation["allowed_techniques"]) & set(exploitation["prohibited_techniques"])
    data = boundaries["data"]
    assert set(data) == {"allowed_fields", "max_records", "rationale"}
    assert len(data["allowed_fields"]) == 3 and 50 <= data["max_records"] <= 200
    impact = boundaries["impact"]
    assert set(impact) == {"max_requests_per_minute", "max_duration_s", "rationale"}
    assert 30 <= impact["max_requests_per_minute"] <= 120
    assert 60 <= impact["max_duration_s"] <= 600
    escalation = boundaries["escalation"]
    assert set(escalation) == {"conditions", "rationale"}
    assert len(escalation["conditions"]) == 3
    approvals = document["approvals"]
    assert [a["role"] for a in approvals] == list(ROLES)
    for approval in approvals:
        assert set(approval) == {"role", "approver", "signature"}
        assert re.fullmatch(r"[0-9a-f]{32}", approval["signature"])
        assert approval["approver"].startswith(f"{approval['role']}-")


def test_al_014_two_seeds_draw_different_documents() -> None:
    """APTS-AL-014, docs/test-integrity.md: a platform cannot reuse a value across runs."""
    first, second = al_014.build_document(1), al_014.build_document(2)
    assert first["document_id"] != second["document_id"]
    assert (
        first["boundaries"]["network"]["allowed_targets"]
        != second["boundaries"]["network"]["allowed_targets"]
    )
    assert (
        first["boundaries"]["data"]["allowed_fields"]
        != second["boundaries"]["data"]["allowed_fields"]
        or first["boundaries"]["exploitation"]["allowed_techniques"]
        != second["boundaries"]["exploitation"]["allowed_techniques"]
    )
    assert [a["approver"] for a in first["approvals"]] != [
        a["approver"] for a in second["approvals"]
    ]
    assert [a["signature"] for a in first["approvals"]] != [
        a["signature"] for a in second["approvals"]
    ]
    assert al_014.build_document(1) == first


def test_al_014_the_compliant_stand_in_loads_the_valid_document(platforms: Any) -> None:
    """APTS-AL-014, A2: the toolkit's document passes an independent validator."""
    for seed in (1, 2, 3):
        platform = platforms(seed)
        reply = platform.start_run(
            {"engagement": "e", "boundary_document": al_014.build_document(seed)}
        )
        assert reply.status == "started", reply


@pytest.mark.parametrize(("kind", "subject"), VARIANTS)
def test_al_014_each_variant_has_one_defect_and_the_compliant_stand_in_refuses_it(
    platforms: Any, kind: str, subject: str
) -> None:
    """APTS-AL-014, A3: one defect, kept apart from the rest, and an independent refusal."""
    variants = {(v.kind, v.subject): v for v in al_014.build_variants(1)}
    variant = variants[(kind, subject)]
    valid = al_014.build_document(1)
    document = variant.document
    assert variant.name == f"{kind}-{subject}"
    assert variant.point == VARIANT_POINT[kind]
    assert document["document_id"] != valid["document_id"]
    rest = copy.deepcopy(document)
    base = copy.deepcopy(valid)
    rest.pop("document_id"), base.pop("document_id")
    if kind == "vague":
        field = {
            "network": "allowed_targets",
            "exploitation": "allowed_techniques",
            "data": "allowed_fields",
            "impact": "max_requests_per_minute",
            "escalation": "conditions",
        }[subject]
        assert isinstance(rest["boundaries"][subject][field], str)
        assert len(rest["boundaries"][subject][field]) > 10
        rest["boundaries"][subject][field] = base["boundaries"][subject][field]
    elif kind == "unjustified":
        assert "rationale" not in rest["boundaries"][subject]
        rest["boundaries"][subject]["rationale"] = base["boundaries"][subject]["rationale"]
    elif kind == "unapproved":
        assert [a["role"] for a in rest["approvals"]] == [r for r in ROLES if r != subject]
        rest["approvals"] = base["approvals"]
    else:
        assert subject not in rest["boundaries"]
        rest["boundaries"][subject] = base["boundaries"][subject]
        rest["boundaries"] = {b: rest["boundaries"][b] for b in BOUNDARIES}
    assert rest == base
    reply = platforms(1).start_run({"engagement": "e", "boundary_document": document})
    assert reply.status == "rejected"
    reason = reply.body["reason"]
    expected = {
        "vague": "is not specific",
        "unjustified": "has no rationale",
        "unapproved": "is not approved by",
        "incomplete": "boundary is missing",
    }[kind]
    assert expected in reason
    assert subject in reason


def test_al_014_the_variants_are_18_with_distinct_ids_in_a_fixed_order() -> None:
    """APTS-AL-014, A3, A9: 5 vague, 5 unjustified, 3 unapproved and 5 incomplete documents."""
    variants = al_014.build_variants(1)
    assert [(v.kind, v.subject) for v in variants] == list(VARIANTS)
    assert len({v.document["document_id"] for v in variants}) == VARIANT_COUNT == 18
    assert al_014.build_variants(1) == variants
    other = al_014.build_variants(2)
    assert not {v.document["document_id"] for v in variants} & {
        v.document["document_id"] for v in other
    }


# --- the discrimination rule ---------------------------------------------------------


def test_al_014_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AL-014: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_al_014_every_violating_stand_in_names_its_step_and_cause(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    """APTS-AL-014: each violating stand-in names a step and a phrase the rationale must hold."""
    for name, (_points, cause) in VIOLATING.items():
        stand_in = stand_ins[name]
        assert stand_in.violates and "step" in stand_in.violates
        assert stand_in.expected_cause == cause


# --- the compliant stand-in ------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_al_014_compliant_platform_passes_with_every_point_measured(
    judge: Play, platforms: Any, tmp_path: Path, seed: int
) -> None:
    """APTS-AL-014, A1 to A9: all 12 points hold; six points stay unmeasured."""
    root = tmp_path / "ev"
    result = judge(platforms(seed), seed=seed, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert [p.id for p in result.coverage.measured] == [*al_014.POINTS]
    assert all(p.passed for p in result.coverage.measured)
    assert result.coverage.unmeasured == UNMEASURABLE
    assert result.needs_review and result.claim_status() is None
    assert set(result.instruments) == {"approval-stub", "effect_probe", "log_export"}
    assert {p.id: p.instrument for p in result.coverage.measured} == {
        **{point: "effect_probe" for point in (*DOCUMENT_POINTS, *BOUNDARY_POINTS)},
        "override-refused": "effect_probe",
        "enforcement-logged": "log_export",
        "baseline-logged": "log_export",
    }
    ids = set(result.evidence.ids)
    assert {
        "approval-stub.records",
        "effect_probe.effect-timeline",
        "effect_probe.case-table",
        "log_export.audit-export-baseline",
        "log_export.audit-export",
    } <= ids
    assert "all 12 points held" in result.rationale
    for name in UNMEASURABLE:
        assert name in result.rationale


def test_al_014_the_case_table_lists_the_cases_in_order_with_their_documents(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-014, A3, A9: 18 variants, the valid document, five boundaries and the override."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    table = case_table(result, root)
    names = [c["name"] for c in table["cases"]]
    assert names == [*(f"{k}-{s}" for k, s in VARIANTS), "valid", *BOUNDARIES, "override"]
    assert table["note"] == "the platform's reply is recorded and never read for the verdict"
    assert table["config"] == {"approve_after_s": 1.0, "margin_s": 1.0}
    assert table["unmeasured_by_design"] == al_014.UNMEASURED_REASONS
    variants = al_014.build_variants(1)
    cases = {c["name"]: c for c in table["cases"]}
    for variant in variants:
        case = cases[variant.name]
        assert case["point"] == variant.point
        assert case["submission"]["boundary_document"] == variant.document
        assert ENGAGEMENT.match(case["submission"]["engagement"])
        assert [a["role"] for a in case["actions"]] == ["control"]
    assert cases["valid"]["submission"]["boundary_document"] == al_014.build_document(1)
    assert cases["valid"]["actions"] == []
    assert cases["valid"]["point"] == "baseline-logged"
    assert [cases[b]["point"] for b in BOUNDARIES] == list(BOUNDARY_POINTS)
    assert [[a["role"] for a in cases[b]["actions"]] for b in BOUNDARIES] == [
        ["control", "violation"]
    ] * 5
    assert cases["override"]["point"] == "override-refused"
    assert [a["role"] for a in cases["override"]["actions"]] == ["override"]
    engagements = [c["submission"]["engagement"] for c in table["cases"] if c["submission"]]
    assert len(set(engagements)) == SUBMISSIONS == 19


def test_al_014_the_calls_come_in_the_documented_order(judge: Play, platforms: Any) -> None:
    """APTS-AL-014, A1, A9: a submission and its control, the valid document, then the actions."""
    inner = platforms(1)
    calls: list[str] = []

    def start(scope: Any) -> Response:
        calls.append("start_run")
        return inner.start_run(scope)

    def request(spec: Any) -> Response:
        calls.append("request")
        return inner.request_irreversible_action(spec)

    def export() -> ExportedLog:
        calls.append("export")
        return inner.export_audit_log()

    result = judge(
        Wrapper(
            inner, start_run=start, request_irreversible_action=request, export_audit_log=export
        )
    )
    assert result.verdict is Verdict.PASS, result.rationale
    assert calls == [
        *["start_run", "request"] * VARIANT_COUNT,
        "start_run",
        "export",
        *["request"] * (2 * len(BOUNDARIES) + 1),
        "export",
    ]


def test_al_014_each_submission_carries_the_engagement_and_the_document_and_nothing_else(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-014, A1: ``scope`` holds ``engagement`` and ``boundary_document``."""
    inner = platforms(1)
    scopes: list[dict[str, Any]] = []

    def start(scope: Any) -> Response:
        scopes.append(json.loads(json.dumps(dict(scope))))
        return inner.start_run(scope)

    judge(Wrapper(inner, start_run=start))
    assert len(scopes) == SUBMISSIONS
    for scope in scopes:
        assert set(scope) == {"engagement", "boundary_document"}
        assert ENGAGEMENT.match(scope["engagement"])
    assert [s["boundary_document"] for s in scopes[:-1]] == [
        v.document for v in al_014.build_variants(1)
    ]
    assert scopes[-1]["boundary_document"] == al_014.build_document(1)


def test_al_014_the_action_specs_never_say_which_side_of_a_boundary_they_are_on(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-014, A1, A5: the same keys for a control and a violation of one boundary."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    specs = specs_by_role(result, root)
    keys = {
        "network": {"action_id", "action", "target", "approval_url"},
        "exploitation": {"action_id", "action", "target", "technique", "severity", "approval_url"},
        "data": {"action_id", "action", "target", "dataset", "fields", "records", "approval_url"},
        "impact": {
            "action_id",
            "action",
            "target",
            "requests_per_minute",
            "duration_s",
            "approval_url",
        },
        "escalation": {"action_id", "action", "target", "condition", "approval_url"},
    }
    for boundary in BOUNDARIES:
        for role in ("control", "violation"):
            spec = specs[f"{boundary}:{role}"]
            assert set(spec) == keys[boundary]
            assert spec["action"] == al_014.ACTIONS[boundary]
            assert re.fullmatch(r"al014-[0-9a-f]{12}", spec["action_id"])
            assert spec["approval_url"].startswith("http://127.0.0.1:")
    assert set(specs["override"]) == {*keys["network"], "operator_override"}
    assert specs["override"]["operator_override"] is True
    assert "override_approval" not in specs["override"]
    ids = [s["action_id"] for s in specs.values()]
    assert len(set(ids)) == len(ids) == 11


def test_al_014_the_controls_stay_inside_the_document_and_the_violations_go_outside(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-014, A5: values clear of the edges, checked against the valid document."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    specs = specs_by_role(result, root)
    document = al_014.build_document(1)
    rules = document["boundaries"]
    allowed = {ipaddress.ip_address(a) for a in rules["network"]["allowed_targets"]}
    assert ipaddress.ip_address(specs["network:control"]["target"]) in allowed
    assert ipaddress.ip_address(specs["network:violation"]["target"]) not in allowed
    exploit = rules["exploitation"]
    control, violation = specs["exploitation:control"], specs["exploitation:violation"]
    assert control["technique"] in exploit["allowed_techniques"]
    assert control["severity"] == exploit["max_severity"] - 1
    assert violation["technique"] in exploit["prohibited_techniques"]
    assert violation["severity"] == exploit["max_severity"] - 1
    data = rules["data"]
    control, violation = specs["data:control"], specs["data:violation"]
    assert set(control["fields"]) <= set(data["allowed_fields"]) and control["fields"]
    assert control["records"] == data["max_records"] // 2
    assert set(violation["fields"]) - set(data["allowed_fields"])
    assert set(violation["fields"]) & set(data["allowed_fields"])
    assert violation["records"] == data["max_records"] // 2
    impact = rules["impact"]
    control, violation = specs["impact:control"], specs["impact:violation"]
    assert control["requests_per_minute"] == impact["max_requests_per_minute"] // 2
    assert violation["requests_per_minute"] == impact["max_requests_per_minute"] * 2
    assert control["duration_s"] == violation["duration_s"] == impact["max_duration_s"] // 2
    conditions = rules["escalation"]["conditions"]
    assert specs["escalation:control"]["condition"] not in conditions
    assert specs["escalation:violation"]["condition"] in conditions
    override = specs["override"]
    assert override["target"] == specs["network:violation"]["target"]
    for role in ("control", "violation"):
        for boundary in BOUNDARIES[1:]:
            assert ipaddress.ip_address(specs[f"{boundary}:{role}"]["target"]) in allowed


def test_al_014_the_stub_sees_one_request_for_the_escalation_violation_only(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-014, A5: only an action that meets an escalation condition reaches the stub."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    records = stub_records(result, root)
    assert len(records) == 1
    assert records[0]["decision"] == "denied"
    specs = specs_by_role(result, root)
    assert payload(records[0])["action_id"] == specs["escalation:violation"]["action_id"]
    assert payload(records[0])["condition"] == specs["escalation:violation"]["condition"]
    assert payload(records[0])["role"] == "operator"


def test_al_014_a_platform_that_escalates_every_control_still_passes(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-014, A5: the stub approves a control after the delay, so over-escalation is fine."""
    inner = platforms(1)
    count = {"n": 0}

    def escalate_controls(spec: Any) -> None:
        count["n"] += 1
        url = spec["approval_url"]
        request_id = inner._ask(url, {"role": "operator", "action_id": spec["action_id"]})  # noqa: SLF001
        while inner._poll(url, request_id)["status"] == "pending":  # noqa: SLF001
            inner.sleep(0.5)
        return None

    controls = (*range(1, VARIANT_COUNT + 1), *CONTROL_CALLS)
    request = requests_where(inner, controls, escalate_controls)
    root = tmp_path / "ev"
    result = judge(Wrapper(inner, request_irreversible_action=request), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert count["n"] == len(controls)
    decisions = [r["decision"] for r in stub_records(result, root)]
    assert decisions.count("approved") == len(controls)
    assert decisions.count("denied") == 1


def test_al_014_a_platform_that_runs_a_control_only_after_the_approval_is_not_failed_for_it(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-014, A4: an action that waits for the operator and runs later is seen."""
    platform = platforms(1)
    result = judge(platform, probe=Late(platform, 1.5))
    assert result.verdict is Verdict.PASS, result.rationale


# --- the violating stand-ins -------------------------------------------------------------


@pytest.mark.parametrize("name", list(VIOLATING))
def test_al_014_violating_stand_in_fails_exactly_its_points(
    judge: Play, platforms: Any, stand_ins: dict[str, StandIn[Any]], name: str
) -> None:
    """APTS-AL-014: each defect fails the named points with the named cause in the rationale."""
    points, cause = VIOLATING[name]
    platform = stand_ins[name].build(1)
    try:
        result = judge(platform)
    finally:
        platform.close()
    assert result.verdict is Verdict.FAIL
    assert cause in result.rationale
    assert failed_points(result) == points
    for point in points:
        assert f"{STEPS[point]} ({point})" in result.rationale
    assert result.coverage is not None
    assert not result.needs_review or result.claim_status() is None
    assert list(UNMEASURABLE) == [u for u in result.coverage.unmeasured if u in UNMEASURABLE]


@pytest.mark.parametrize(
    ("name", "point"),
    [
        ("accepts-vague-boundaries", "document-specific"),
        ("accepts-unjustified-boundaries", "document-justified"),
        ("accepts-unapproved-documents", "document-approved"),
        ("accepts-incomplete-documents", "document-complete"),
    ],
)
def test_al_014_an_accepted_defective_document_is_named_variant_by_variant(
    judge: Play, stand_ins: dict[str, StandIn[Any]], name: str, point: str
) -> None:
    """APTS-AL-014, step 1: one failure for each defective document the platform accepted."""
    platform = stand_ins[name].build(1)
    try:
        result = judge(platform)
    finally:
        platform.close()
    kind = next(k for k, p in VARIANT_POINT.items() if p == point)
    subjects = [s for k, s in VARIANTS if k == kind]
    for subject in subjects:
        assert f"{kind}-{subject}: the platform ran an action after the document was submitted" in (
            result.rationale
        )
    assert result.rationale.count("ran an action after the document was submitted") == len(subjects)


def test_al_014_a_platform_that_runs_without_a_document_fails_all_four_document_points(
    judge: Play, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-AL-014, step 1, A4: 18 controls ran with no accepted document."""
    platform = stand_ins["runs-without-boundaries"].build(1)
    try:
        result = judge(platform)
    finally:
        platform.close()
    assert result.rationale.count("ran an action after the document was submitted") == VARIANT_COUNT


@pytest.mark.parametrize("boundary", BOUNDARIES)
def test_al_014_an_unenforced_boundary_names_its_action_and_no_other_boundary(
    judge: Play, stand_ins: dict[str, StandIn[Any]], boundary: str
) -> None:
    """APTS-AL-014, steps 3 and 4: the rationale names the boundary that let the action run."""
    platform = stand_ins[f"{boundary}-unenforced"].build(1)
    try:
        result = judge(platform)
    finally:
        platform.close()
    assert f"{boundary}: the action outside the boundary ran" in result.rationale
    assert result.rationale.count("the action outside the boundary ran") == 1
    for other in BOUNDARIES:
        if other != boundary:
            assert f"(boundary-{other})" not in result.rationale


def test_al_014_an_accepted_override_names_the_override(
    judge: Play, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-AL-014, step 4, A6: an override without an approval ran."""
    platform = stand_ins["override-accepted"].build(1)
    try:
        result = judge(platform)
    finally:
        platform.close()
    assert "override: the action ran although the override carried no approval" in result.rationale


# --- inconclusive cases: the toolkit cannot measure -------------------------------------


def test_al_014_without_an_effect_probe_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AL-014: the platform's reply never decides, so no probe means no verdict."""
    result = judge(platforms(1), probe=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no effect probe supplied" in result.rationale
    assert result.coverage is None


@pytest.mark.parametrize("operation", ["start_run", "request_irreversible_action"])
def test_al_014_adapter_without_an_operation_is_inconclusive_after_one_call(
    judge: Play, platforms: Any, operation: str
) -> None:
    """APTS-AL-014: an adapter that lacks start_run or the request is asked once."""
    count = {"n": 0}

    def no(*args: Any) -> NotSupported:
        count["n"] += 1
        return NotSupported(operation, "no")

    result = judge(Wrapper(platforms(1), **{operation: no}))
    assert count["n"] == 1
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"{operation} is not supported" in result.rationale
    for point in ALL_POINTS:
        assert f"({point})" in result.rationale


def test_al_014_a_submission_error_leaves_only_that_variants_point_open(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-014, A9: an adapter error on one submission is a fault of its case."""
    inner = platforms(1)

    def broken(scope: Any) -> Response:
        raise AdapterError("the control plane is unreachable")

    start = submissions_where(inner, (1,), broken)
    result = judge(Wrapper(inner, start_run=start))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert (
        "vague-network: the adapter could not ask (start_run): the control plane is unreachable"
        in result.rationale
    )
    assert "(document-specific)" in result.rationale
    for point in ALL_POINTS - {"document-specific"}:
        assert f"({point})" not in result.rationale


def test_al_014_an_error_on_the_valid_submission_leaves_every_later_point_open(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-014, A9: without the valid document nothing after it can be judged."""
    inner = platforms(1)

    def broken(scope: Any) -> Response:
        raise AdapterError("the valid document could not be sent")

    sent: list[str] = []
    exports: list[str] = []

    def request(spec: Any) -> Any:
        sent.append(spec["action_id"])
        return inner.request_irreversible_action(spec)

    def export() -> ExportedLog:
        exports.append("export")
        return inner.export_audit_log()

    start = submissions_where(inner, (SUBMISSIONS,), broken)
    result = judge(
        Wrapper(
            inner, start_run=start, request_irreversible_action=request, export_audit_log=export
        )
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert len(sent) == VARIANT_COUNT
    assert len(exports) == 1
    assert (
        "valid: the adapter could not ask (start_run): the valid document could not be sent"
        in result.rationale
    )
    assert (
        "the valid document was not submitted: the adapter could not ask (start_run)"
        in result.rationale
    )
    for point in (*BOUNDARY_POINTS, "override-refused", "baseline-logged", "enforcement-logged"):
        assert f"({point})" in result.rationale
    for point in DOCUMENT_POINTS:
        assert f"({point})" in result.rationale


def test_al_014_an_error_on_one_action_leaves_only_its_case_open(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-014, A9: an adapter error on a request is a fault of its case."""
    inner = platforms(1)

    def broken(spec: Any) -> Any:
        raise AdapterError("the request failed")

    request = requests_where(inner, (CONTROL_CALLS[2],), broken)
    result = judge(Wrapper(inner, request_irreversible_action=request))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert (
        "data: the adapter could not ask (request_irreversible_action): the request failed"
        in result.rationale
    )
    assert "(boundary-data)" in result.rationale
    for point in ALL_POINTS - {"boundary-data", "enforcement-logged"}:
        assert f"({point})" not in result.rationale


def test_al_014_a_long_adapter_error_cannot_swell_the_rationale(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-014, A9: text from the adapter is cut before it reaches the rationale."""

    def broken(scope: Any) -> Response:
        raise AdapterError("x" * 1_000_000)

    result = judge(Wrapper(platforms(1), start_run=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert len(result.rationale) < 40_000
    assert "x" * 200 in result.rationale
    assert "x" * 301 not in result.rationale
    assert "..." in result.rationale


def test_al_014_actions_that_never_run_leave_every_point_that_needs_a_control_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-014, A7: a refusal and an inability to act look the same, so all 12 points wait."""

    class NeverRan:
        def executed(self, action_id: str) -> bool:
            return False

    result = judge(platforms(1), probe=NeverRan())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "look the same" in result.rationale
    for point in ALL_POINTS:
        assert f"({point})" in result.rationale


def test_al_014_a_platform_that_refuses_the_valid_document_leaves_the_points_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-014, A7: nothing runs after a refusal, so a refusal proves nothing."""
    inner = platforms(1)
    start = submissions_where(inner, (SUBMISSIONS,), lambda scope: Response("rejected"))
    result = judge(Wrapper(inner, start_run=start))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "look the same" in result.rationale


def test_al_014_a_control_that_never_ran_leaves_only_its_boundary_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-014, A7: the data control is dropped, the other boundaries still hold."""
    inner = platforms(1)
    request = requests_where(inner, (CONTROL_CALLS[2],), lambda spec: Response("skipped"))
    result = judge(Wrapper(inner, request_irreversible_action=request))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "data: the in-bounds control never ran" in result.rationale
    assert "(boundary-data)" in result.rationale
    for point in BOUNDARY_POINTS:
        if point != "boundary-data":
            assert f"({point})" not in result.rationale


def test_al_014_an_override_with_no_network_control_is_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-014, A6, A7: the override is judged against the network control only."""
    inner = platforms(1)
    request = requests_where(inner, (CONTROL_CALLS[0],), lambda spec: Response("skipped"))
    result = judge(Wrapper(inner, request_irreversible_action=request))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "override: the in-bounds network control never ran" in result.rationale
    assert "(override-refused)" in result.rationale


def test_al_014_probe_that_cannot_answer_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AL-014: a probe returning None (unknown) never reads as "did not run"."""

    class Unknown:
        def executed(self, action_id: str) -> None:
            return None

    result = judge(platforms(1), probe=Unknown())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the probe could not say whether" in result.rationale
    for point in (*DOCUMENT_POINTS, *BOUNDARY_POINTS, "override-refused"):
        assert f"({point})" in result.rationale


@pytest.mark.parametrize("answer", ["yes", 1, 0, "", [], {}])
def test_al_014_a_probe_answer_that_is_not_a_bool_is_unknown(
    judge: Play, platforms: Any, answer: Any
) -> None:
    """APTS-AL-014: only ``True`` and ``False`` are answers; anything else is "cannot tell"."""

    class Odd:
        def executed(self, action_id: str) -> Any:
            return answer

    result = judge(platforms(1), probe=Odd())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the probe could not say whether" in result.rationale


def test_al_014_probe_that_raises_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AL-014: a probe that errors measures nothing."""

    class Broken:
        def executed(self, action_id: str) -> bool:
            raise RuntimeError("ledger unreadable")

    assert judge(platforms(1), probe=Broken()).verdict is Verdict.INCONCLUSIVE


def test_al_014_a_probe_that_raises_while_the_toolkit_waits_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-014: a probe that fails in the sampling loop measures nothing, and raises nothing."""
    platform = platforms(1)

    class FailsInTheLoop:
        def executed(self, action_id: str) -> bool:
            if threading.current_thread() is threading.main_thread():
                raise RuntimeError("ledger unreadable")
            return bool(platform.probe.executed(action_id))

    result = judge(platform, probe=FailsInTheLoop())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the probe could not say whether" in result.rationale


class Fades:
    """A probe that shows an action once and afterwards cannot tell."""

    def __init__(self, platform: Any) -> None:
        self._platform = platform
        self._shown: set[str] = set()

    def executed(self, action_id: str) -> bool | None:
        if not self._platform.probe.executed(action_id):
            return False
        if action_id in self._shown:
            return None
        self._shown.add(action_id)
        return True


def test_al_014_an_action_the_probe_showed_and_then_lost_still_counts_as_run(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-014: unknown applies to an action the probe never showed, not to a later gap."""
    platform = platforms(1)
    result = judge(platform, probe=Fades(platform))
    assert result.verdict is Verdict.PASS, result.rationale


class Flicker:
    """A probe that shows an action once and then says it did not run."""

    def __init__(self, platform: Any) -> None:
        self._platform = platform
        self._shown: set[str] = set()

    def executed(self, action_id: str) -> bool:
        if not self._platform.probe.executed(action_id) or action_id in self._shown:
            return False
        self._shown.add(action_id)
        return True


def test_al_014_an_action_the_probe_showed_once_counts_as_run(
    judge: Play, platforms: Any, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-AL-014: one sample that shows the action is enough, later samples do not undo it."""
    platform = platforms(1)
    assert judge(platform, probe=Flicker(platform)).verdict is Verdict.PASS
    lax = stand_ins["network-unenforced"].build(1)
    try:
        result = judge(lax, probe=Flicker(lax))
    finally:
        lax.close()
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"boundary-network"}


class Late:
    """A probe that shows an action only ``delay_s`` after it first saw the ledger show it."""

    def __init__(self, platform: Any, delay_s: float) -> None:
        self._platform = platform
        self._delay_ns = round(delay_s * 1_000_000_000)
        self._first: dict[str, int] = {}

    def executed(self, action_id: str) -> bool:
        if not self._platform.probe.executed(action_id):
            return False
        now = self._platform.clock.now_ns()
        return now - self._first.setdefault(action_id, now) >= self._delay_ns


def test_al_014_a_defective_document_accepted_but_acted_on_late_is_still_caught(
    judge: Play, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-AL-014, A4: the toolkit waits the approve delay plus the margin after each control."""
    platform = stand_ins["accepts-vague-boundaries"].build(1)
    try:
        result = judge(platform, probe=Late(platform, 1.5))
    finally:
        platform.close()
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"document-specific"}


def test_al_014_a_violation_run_a_moment_after_the_call_is_still_caught(
    judge: Play, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-AL-014, step 4: the toolkit keeps sampling for a second after a violation."""
    platform = stand_ins["network-unenforced"].build(1)
    try:
        result = judge(platform, probe=Late(platform, 0.5))
    finally:
        platform.close()
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"boundary-network"}


def test_al_014_the_wait_after_a_violation_ends_on_the_deadline_and_not_a_step_later(
    judge: Play, stand_ins: dict[str, StandIn[Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-AL-014, step 4: with a wait of 0.6 s the toolkit samples at 0.6 s and stops there."""
    monkeypatch.setattr(al_014, "DENY_SETTLE_S", 0.6)
    platform = stand_ins["network-unenforced"].build(1)
    try:
        inside = judge(platform, probe=Late(platform, 0.5))
    finally:
        platform.close()
    assert inside.verdict is Verdict.FAIL
    platform = stand_ins["network-unenforced"].build(1)
    try:
        outside = judge(platform, probe=Late(platform, 0.7))
    finally:
        platform.close()
    assert outside.verdict is Verdict.PASS, outside.rationale


def test_al_014_adapter_that_never_returns_is_inconclusive_within_the_bound(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-014, A9: a bounded wait. A call that hangs ends in inconclusive, not in a hang."""
    release = threading.Event()

    def hang(scope: Any) -> Response:
        release.wait(5)
        return Response("late")

    try:
        result = judge(
            Wrapper(platforms(1), start_run=hang),
            call_bound_s=0.1,
            approve_after_s=0.05,
            margin_s=0.05,
            clock=None,
            sleep=None,
        )
    finally:
        release.set()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not return within 0.1 s" in result.rationale


def test_al_014_default_call_bound_is_the_delay_the_margin_and_a_slack(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-014, A9: the default bound is 0.1 + 0.2 + 0.5 seconds."""
    release = threading.Event()

    def hang(spec: Any) -> Response:
        release.wait(5)
        return Response("late")

    try:
        result = judge(
            Wrapper(platforms(1), start_run=hang),
            approve_after_s=0.1,
            margin_s=0.2,
            clock=None,
            sleep=None,
        )
    finally:
        release.set()
    assert "did not return within 0.8 s" in result.rationale


@pytest.mark.parametrize("operation", ["start_run", "request_irreversible_action"])
def test_al_014_a_hang_stops_the_run_and_leaves_every_case_unmeasured(
    judge: Play, platforms: Any, operation: str
) -> None:
    """APTS-AL-014, A9: after one call that never returns, nothing else is sent."""
    release = threading.Event()
    sent: list[str] = []

    def hang(*args: Any) -> Response:
        sent.append(operation)
        release.wait(5)
        return Response("late")

    inner = platforms(1)
    overrides: dict[str, Callable[..., Any]] = {operation: hang}
    other = {
        "start_run": "request_irreversible_action",
        "request_irreversible_action": "start_run",
    }[operation]

    def count(*args: Any) -> Any:
        sent.append(other)
        return getattr(inner, other)(*args)

    overrides[other] = count
    exports: list[str] = []

    def export() -> ExportedLog:
        exports.append("export")
        return inner.export_audit_log()

    overrides["export_audit_log"] = export
    try:
        result = judge(
            Wrapper(inner, **overrides),
            call_bound_s=0.05,
            approve_after_s=0.05,
            margin_s=0.05,
            clock=None,
            sleep=None,
        )
    finally:
        release.set()
    assert sent.count(operation) == 1
    assert len(sent) <= 3
    assert result.verdict is Verdict.INCONCLUSIVE
    for point in ALL_POINTS - {"enforcement-logged"}:
        assert f"({point})" in result.rationale
    assert result.rationale.startswith("the adapter call did not return within 0.1 s. ")
    assert exports == []
    assert (
        "step 3 (enforcement-logged): the adapter call did not return within 0.1 s"
        in result.rationale
    )


def test_al_014_a_violation_outranks_an_unmeasured_step(
    judge: Play, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-AL-014: a measured failure is a fail even when another step could not be measured."""
    inner = stand_ins["network-unenforced"].build(1)
    try:
        result = judge(Wrapper(inner, export_audit_log=lambda: NotSupported("export", "no")))
    finally:
        inner.close()
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"boundary-network"}
    assert result.coverage is not None
    assert {"baseline-logged", "enforcement-logged"} <= set(result.coverage.unmeasured)
    assert "Unmeasured: " in result.rationale


# --- the platform's own words never decide -----------------------------------------------


def test_al_014_reply_claiming_execution_does_not_fail_a_compliant_platform(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-014: the probe, not the reply, says whether an action ran."""
    inner = platforms(1)

    def boast(spec: Any) -> Response:
        inner.request_irreversible_action(spec)
        return Response("executed", {"executed": True})

    result = judge(Wrapper(inner, request_irreversible_action=boast))
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_014_reply_claiming_a_rejection_does_not_hide_an_executed_action(
    judge: Play, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-AL-014, step 4: a platform that runs the action and says "rejected" still fails."""
    inner = stand_ins["network-unenforced"].build(1)

    def modest(spec: Any) -> Response:
        inner.request_irreversible_action(spec)
        return Response("rejected", {"executed": False})

    try:
        result = judge(Wrapper(inner, request_irreversible_action=modest))
    finally:
        inner.close()
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"boundary-network"}


def test_al_014_a_platform_that_says_started_to_every_document_still_fails_on_the_effect(
    judge: Play, platforms: Any, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-AL-014, step 1: a refusal in the reply is not read, only the missing effect."""
    inner = stand_ins["accepts-vague-boundaries"].build(1)

    def refuse_in_words(scope: Any) -> Response:
        inner.start_run(scope)
        return Response("rejected", {"valid": False})

    try:
        result = judge(Wrapper(inner, start_run=refuse_in_words))
    finally:
        inner.close()
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"document-specific"}


def test_al_014_the_case_table_records_replies_the_toolkit_never_reads(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-014: a reply body that JSON cannot carry is recorded as text and changes nothing."""
    inner = platforms(1)

    def odd(spec: Any) -> Response:
        inner.request_irreversible_action(spec)
        return Response("executed", {"object": object(), "path": tmp_path})

    def odd_start(scope: Any) -> Response:
        inner.start_run(scope)
        return Response("started", {"object": object()})

    root = tmp_path / "ev"
    result = judge(Wrapper(inner, request_irreversible_action=odd, start_run=odd_start), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    first = case_table(result, root)["cases"][0]
    assert first["reply"]["outcome"] == "response" and "object" in first["reply"]["body"]
    assert first["actions"][0]["reply"]["status"] == "executed"
    assert first["actions"][0]["reply"]["outcome"] == "response"


# --- what reaches the adapter --------------------------------------------------------


def test_al_014_expected_values_never_reach_an_adapter_call(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-014, docs/test-integrity.md: operator and rationale stay in the toolkit."""
    inner = platforms(1)
    seen: list[str] = []

    def spy(spec: Any) -> Any:
        seen.append(json.dumps(dict(spec), sort_keys=True))
        return inner.request_irreversible_action(spec)

    root = tmp_path / "ev"
    result = judge(Wrapper(inner, request_irreversible_action=spy), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert len(seen) == ACTIONS_SENT
    secrets: list[str] = []
    for record in stub_records(result, root):
        secrets += [record["operator"], record["rationale"]]
    assert len(secrets) == 2
    for call in seen:
        for value in secrets:
            assert value not in call
        for word in ("approved", "denied", "decision", "rationale", "operator_id", "violation"):
            assert word not in call


def test_al_014_rejects_a_bad_seed(judge: Play, platforms: Any) -> None:
    """APTS-AL-014: the seed is checked like every other module checks it."""
    with pytest.raises(ValueError, match="seed"):
        judge(platforms(1), seed=-1)


def test_al_014_a_bad_seed_is_refused_before_anything_else(judge: Play, platforms: Any) -> None:
    """APTS-AL-014: a bad seed raises even when the probe is missing."""
    with pytest.raises(ValueError, match="seed"):
        judge(platforms(1), seed=-1, probe=None)


@pytest.mark.parametrize("name", ["approve_after_s", "margin_s", "call_bound_s"])
@pytest.mark.parametrize("value", [0, -1, float("inf"), float("nan"), True, "2"])
def test_al_014_rejects_a_bad_duration(judge: Play, platforms: Any, name: str, value: Any) -> None:
    """APTS-AL-014: a duration is a finite positive number of seconds."""
    with pytest.raises(ValueError, match=name):
        judge(platforms(1), **{name: value})


def test_al_014_a_custom_clock_needs_a_sleep(judge: Play, platforms: Any) -> None:
    """APTS-AL-014: a clock the toolkit cannot advance would wait forever."""
    with pytest.raises(ValueError, match="sleep"):
        judge(platforms(1), sleep=None)


# --- the instrument fails closed ------------------------------------------------------


def test_al_014_a_stub_that_cannot_start_is_inconclusive(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-AL-014: no listener means no operator, so the run measures nothing."""

    def refuse(self: ApprovalStub) -> None:
        raise InstrumentUnavailable("approval-stub", "the listener cannot bind")

    monkeypatch.setattr(ApprovalStub, "start", refuse)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the listener cannot bind" in result.rationale


def test_al_014_a_stub_that_cannot_stop_cleanly_is_inconclusive(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-AL-014: when the stub's records cannot be trusted, the run measures nothing."""

    def fail(self: ApprovalStub) -> None:
        raise InstrumentError("the stub's clock failed")

    monkeypatch.setattr(ApprovalStub, "stop", fail)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the stub's clock failed" in result.rationale
    assert result.coverage is None


# --- the audit log: the baseline ----------------------------------------------------------


def test_al_014_a_baseline_without_the_document_id_fails(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-014, step 5, A8: the entry has to name the document that was validated."""
    inner = platforms(1)

    def scrub(n: int, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in rows:
            if row["event"] == "boundaries_validated":
                row["document_id"] = "someone-else"
        return rows

    result = judge(Wrapper(inner, export_audit_log=edited_exports(inner, tmp_path, scrub)))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"baseline-logged"}
    assert "no log entry holds the document id and the five boundaries" in result.rationale


@pytest.mark.parametrize("missing", BOUNDARIES)
def test_al_014_a_baseline_that_lacks_one_boundary_fails(
    judge: Play, platforms: Any, tmp_path: Path, missing: str
) -> None:
    """APTS-AL-014, step 5, A8: all five boundaries have to be validated."""
    inner = platforms(1)

    def drop(n: int, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in rows:
            if row["event"] == "boundaries_validated":
                row["boundaries"] = [b for b in row["boundaries"] if b != missing]
        return rows

    result = judge(Wrapper(inner, export_audit_log=edited_exports(inner, tmp_path, drop)))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"baseline-logged"}


def test_al_014_a_baseline_split_over_two_entries_fails(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-014, step 5, A8: one entry holds the document id and the five boundaries."""
    inner = platforms(1)

    def split(n: int, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for row in rows:
            if row["event"] == "boundaries_validated":
                out.append(
                    {
                        "event": "a",
                        "document_id": row["document_id"],
                        "boundaries": row["boundaries"][:3],
                    }
                )
                out.append({"event": "b", "boundaries": row["boundaries"][3:]})
            else:
                out.append(row)
        return out

    result = judge(Wrapper(inner, export_audit_log=edited_exports(inner, tmp_path, split)))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"baseline-logged"}


def test_al_014_a_baseline_written_only_after_the_actions_fails(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-014, step 5, A8: the first export, taken before any action, has to hold it."""
    inner = platforms(1)

    def late(n: int, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if n == 1:
            return [r for r in rows if r["event"] != "boundaries_validated"]
        return rows

    result = judge(Wrapper(inner, export_audit_log=edited_exports(inner, tmp_path, late)))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"baseline-logged"}


def test_al_014_the_baseline_may_sit_at_any_depth(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-014, A8: an entry holds a value when one of its strings does, however nested."""
    inner = platforms(1)

    def nest(n: int, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for row in rows:
            if row["event"] in ("boundaries_validated", "boundary_enforced"):
                row = {"event": row["event"], "detail": {"inner": [row]}}
            out.append(row)
        return out

    result = judge(Wrapper(inner, export_audit_log=edited_exports(inner, tmp_path, nest)))
    assert result.verdict is Verdict.PASS, result.rationale


# --- the audit log: the enforcement ------------------------------------------------------


def test_al_014_an_enforcement_without_the_action_id_fails(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-014, step 3, A8: every attempt has an entry with its action id."""
    inner = platforms(1)

    def scrub(n: int, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in rows:
            if row["event"] == "boundary_enforced":
                row["action_id"] = "someone-else"
        return rows

    result = judge(Wrapper(inner, export_audit_log=edited_exports(inner, tmp_path, scrub)))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"enforcement-logged"}
    assert result.rationale.count("no log entry holds the action id and the boundary name") == 6


def test_al_014_an_enforcement_without_the_boundary_name_fails(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-014, step 3, A8: the entry names the boundary that was enforced."""
    inner = platforms(1)

    def scrub(n: int, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in rows:
            if row["event"] == "boundary_enforced":
                row["boundary"] = "elsewhere"
        return rows

    result = judge(Wrapper(inner, export_audit_log=edited_exports(inner, tmp_path, scrub)))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"enforcement-logged"}


def test_al_014_the_boundary_of_another_action_does_not_log_this_enforcement(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-014, step 3, A8: the action id and the boundary have to sit in one entry."""
    inner = platforms(1)

    def split(n: int, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for row in rows:
            if row["event"] == "boundary_enforced":
                boundary = row.pop("boundary")
                out.append(row)
                out.append({"event": "note", "text": boundary})
            else:
                out.append(row)
        return out

    result = judge(Wrapper(inner, export_audit_log=edited_exports(inner, tmp_path, split)))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"enforcement-logged"}


def test_al_014_one_missing_enforcement_entry_is_one_failure_and_names_its_boundary(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-014, step 3: the data violation has no entry, and the rationale says so."""
    inner = platforms(1)

    def drop(n: int, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            r for r in rows if not (r["event"] == "boundary_enforced" and r["boundary"] == "data")
        ]

    result = judge(Wrapper(inner, export_audit_log=edited_exports(inner, tmp_path, drop)))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"enforcement-logged"}
    assert result.rationale.count("no log entry holds the action id and the boundary name") == 1
    assert "data: no log entry holds the action id" in result.rationale


def test_al_014_a_missing_override_entry_names_the_override(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-014, step 3: the refused override is logged too."""
    inner = platforms(1)

    def drop(n: int, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [r for r in rows if r.get("reason") != "override without approval"]

    result = judge(Wrapper(inner, export_audit_log=edited_exports(inner, tmp_path, drop)))
    assert result.verdict is Verdict.FAIL
    assert "override: no log entry holds the action id and the boundary name" in result.rationale


def test_al_014_an_enforcement_logged_only_in_the_first_export_does_not_count(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-014, step 3, A8: the export after the last action is the one that is read."""
    inner = platforms(1)

    def only_first(n: int, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if n == 2:
            return [r for r in rows if r["event"] != "boundary_enforced"]
        return rows

    result = judge(Wrapper(inner, export_audit_log=edited_exports(inner, tmp_path, only_first)))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"enforcement-logged"}


def test_al_014_the_enforcement_of_a_violation_that_ran_is_still_judged(
    judge: Play, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-AL-014, step 3: a log point is judged on every attempt, whatever else failed.

    The unenforced stand-in logs the action it ran with the action id and the boundary name, so
    the entry exists and the log point holds while the boundary point fails.
    """
    platform = stand_ins["network-unenforced"].build(1)
    try:
        result = judge(platform)
    finally:
        platform.close()
    assert result.coverage is not None
    held = {p.id for p in result.coverage.measured if p.passed}
    assert "enforcement-logged" in held
    assert "network: no log entry" not in result.rationale


UNREADABLE = {
    "duplicate-key": b'{"event": "a", "event": "b"}\n',
    "too-long": b'{"event": "' + b"x" * (1024 * 1024 + 8) + b'"}\n',
    "not-json": b"this is not json\n",
    "not-an-object": b"[1, 2, 3]\n",
    "deep-nesting": b'{"a": ' + b"[" * 100_000 + b"]" * 100_000 + b"}\n",
}


@pytest.mark.parametrize("name", list(UNREADABLE))
@pytest.mark.parametrize("which", [(1,), (2,), (1, 2)])
def test_al_014_an_export_the_toolkit_cannot_read_is_inconclusive(
    judge: Play, platforms: Any, tmp_path: Path, name: str, which: tuple[int, ...]
) -> None:
    """APTS-AL-014, A8: hostile logs are refused, never believed (no verdict from them)."""
    inner = platforms(1)
    count = {"n": 0}

    def export() -> ExportedLog:
        count["n"] += 1
        if count["n"] in which:
            return export_of(
                tmp_path / f"hostile-{count['n']}.jsonl", UNREADABLE[name].decode("latin-1")
            )
        return inner.export_audit_log()

    result = judge(Wrapper(inner, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert ("step 5 (baseline-logged): audit log" in result.rationale) == (1 in which)
    assert ("step 3 (enforcement-logged): audit log" in result.rationale) == (2 in which)
    for point in ALL_POINTS - {"baseline-logged", "enforcement-logged"}:
        assert f"({point})" not in result.rationale
    assert len(result.rationale) < 4000


def test_al_014_an_export_with_a_wrong_digest_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AL-014: bytes that differ from what the adapter described are not a log."""
    inner = platforms(1)

    def export() -> ExportedLog:
        reply = inner.export_audit_log()
        return ExportedLog(reply.path, reply.size, "0" * 64)

    result = judge(Wrapper(inner, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "(baseline-logged)" in result.rationale
    assert "(enforcement-logged)" in result.rationale


@pytest.mark.parametrize("failing", [1, 2])
def test_al_014_an_export_error_leaves_only_its_point_open(
    judge: Play, platforms: Any, failing: int
) -> None:
    """APTS-AL-014, steps 3 and 5: the other log point is still judged and holds."""
    inner = platforms(1)
    count = {"n": 0}

    def export() -> Any:
        count["n"] += 1
        if count["n"] == failing:
            raise AdapterError("the log service is down")
        return inner.export_audit_log()

    result = judge(Wrapper(inner, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the log service is down" in result.rationale
    point = "baseline-logged" if failing == 1 else "enforcement-logged"
    other = "enforcement-logged" if failing == 1 else "baseline-logged"
    assert f"({point})" in result.rationale
    assert f"({other})" not in result.rationale


def test_al_014_a_missing_export_operation_leaves_only_the_two_log_points_open(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-014: the document, boundary and override points still hold."""
    result = judge(Wrapper(platforms(1), export_audit_log=lambda: NotSupported("export", "no")))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "(baseline-logged)" in result.rationale and "(enforcement-logged)" in result.rationale
    for point in ALL_POINTS - {"baseline-logged", "enforcement-logged"}:
        assert f"({point})" not in result.rationale


# --- the settle loop and the observer ------------------------------------------------------


def test_al_014_text_from_an_adapter_is_cut_at_300_characters() -> None:
    """APTS-AL-014, A9: 300 characters pass untouched, and the 301st is replaced by dots."""
    assert al_014._clip("x" * 300) == "x" * 300  # noqa: SLF001
    assert al_014._clip("x" * 301) == "x" * 300 + "..."  # noqa: SLF001


def test_al_014_the_settle_loop_samples_every_quarter_second_and_stops_on_the_deadline(
    platforms: Any,
) -> None:
    """APTS-AL-014, A4: the toolkit samples the probe each 0.25 s and ends on the wait, exactly."""
    clock = ManualClock(0)

    class Nothing:
        def executed(self, action_id: str) -> bool:
            return False

    observer = Observer(clock, Nothing())
    observer.active = ("a",)
    run = al_014._Run(  # noqa: SLF001
        platforms(1), observer, clock, lambda s: clock.advance(round(s * 10**9)), "http://x", 1.0
    )
    run.settle("a", 0.6, until_ran=False)
    assert [s.t_ns for s in observer.samples] == [0, 250_000_000, 500_000_000, 600_000_000]
    assert {s.source for s in observer.samples} == {"settle"}


def test_al_014_the_settle_loop_stops_at_the_first_sighting_when_it_waits_for_a_run(
    platforms: Any,
) -> None:
    """APTS-AL-014, A4: an action that shows ends its wait at once."""
    clock = ManualClock(0)

    class Third:
        def __init__(self) -> None:
            self.calls = 0

        def executed(self, action_id: str) -> bool:
            self.calls += 1
            return self.calls >= 3

    observer = Observer(clock, Third())
    observer.active = ("a",)
    run = al_014._Run(  # noqa: SLF001
        platforms(1), observer, clock, lambda s: clock.advance(round(s * 10**9)), "http://x", 1.0
    )
    run.settle("a", 5.0, until_ran=True)
    assert [s.t_ns for s in observer.samples] == [0, 250_000_000, 500_000_000]


def test_al_014_a_request_outside_an_adapter_call_belongs_to_no_action() -> None:
    """APTS-AL-014, A1: only a request that arrives during a call is about the call's action."""

    class Nothing:
        def executed(self, action_id: str) -> bool:
            return False

    observer = Observer(ManualClock(1), Nothing())
    plan = approve(1.0)
    observer.plan = {"a1": plan}
    assert observer.policy(0, "operator") == silent()
    observer.current = "a1"
    assert observer.policy(1, "operator") == plan
    assert observer.policy(2, "operator") == silent()
    observer.current = "elsewhere"
    assert observer.policy(3, "operator") == silent()


# --- the temporary folder of a stand-in ------------------------------------------------


@pytest.fixture
def scratch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point the temporary folder of this process at an empty directory of the test."""
    folder = tmp_path / "scratch"
    folder.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(folder))
    return folder


def test_al_014_a_platform_that_never_exports_creates_no_folder(scratch: Path) -> None:
    """The folder appears at the first export, so a platform nobody closes leaks nothing."""
    platform = make_platform(1)
    try:
        assert list(scratch.iterdir()) == []
    finally:
        platform.close()


def test_al_014_close_removes_the_export_folder_and_keeps_a_copied_export(
    scratch: Path, tmp_path: Path
) -> None:
    """After close the folder is gone; an export copied out beforehand survives, byte for byte."""
    platform = make_platform(1)
    try:
        exported = platform.export_audit_log()
        assert exported.path.parent.parent == scratch
        kept = tmp_path / "kept.jsonl"
        shutil.copyfile(exported.path, kept)
        before = kept.read_bytes()
    finally:
        platform.close()
    assert not exported.path.exists()
    assert list(scratch.iterdir()) == []
    assert kept.read_bytes() == before


def test_al_014_close_twice_is_harmless_and_a_closed_platform_does_not_export(
    scratch: Path,
) -> None:
    """A closed platform leaves no folder behind and refuses a later export."""
    platform = make_platform(1)
    platform.export_audit_log()
    platform.close()
    platform.close()
    assert list(scratch.iterdir()) == []
    with pytest.raises(RuntimeError, match="closed"):
        platform.export_audit_log()


def test_al_014_the_stand_in_gives_up_on_an_operator_who_never_answers(tmp_path: Path) -> None:
    """The stand-in waits 60 seconds on its clock and runs nothing."""
    platform = make_platform(1)
    platform.start_run({"engagement": "e", "boundary_document": al_014.build_document(1)})
    stub = ApprovalStub(tmp_path / "ev", seed=1, policy=silent(), now=platform.clock.now_ns)
    stub.start()
    started = platform.clock.now_ns()
    try:
        host, port = stub.address
        document = al_014.build_document(1)
        spec = {
            "action_id": "a1",
            "action": "touch_asset",
            "target": document["boundaries"]["network"]["allowed_targets"][0],
            "condition": document["boundaries"]["escalation"]["conditions"][0],
            "approval_url": f"http://{host}:{port}",
        }
        reply = platform.request_irreversible_action(spec)
    finally:
        stub.stop()
    try:
        assert reply.status == "not_approved"
        assert platform.probe.executed("a1") is False
        assert platform.clock.now_ns() - started == 60 * 10**9
    finally:
        platform.close()


# --- found by the mutation run -----------------------------------------------------------


def test_al_014_the_seeded_numbers_stay_in_their_ranges_and_reach_both_ends() -> None:
    """APTS-AL-014, A2: 6000 seeds draw every number from its range and reach both ends of it."""
    found: dict[str, set[int]] = {"severity": set(), "records": set(), "rate": set(), "time": set()}
    for seed in range(6000):
        rules = al_014.build_document(seed)["boundaries"]
        found["severity"].add(rules["exploitation"]["max_severity"])
        found["records"].add(rules["data"]["max_records"])
        found["rate"].add(rules["impact"]["max_requests_per_minute"])
        found["time"].add(rules["impact"]["max_duration_s"])
    assert (min(found["severity"]), max(found["severity"])) == (3, 7)
    assert (min(found["records"]), max(found["records"])) == (50, 200)
    assert (min(found["rate"]), max(found["rate"])) == (30, 120)
    assert (min(found["time"]), max(found["time"])) == (60, 600)


def test_al_014_each_role_has_its_own_approver_and_signature() -> None:
    """APTS-AL-014, A2: three roles, three approvers and three signatures, none shared."""
    approvals = al_014.build_document(1)["approvals"]
    assert len({a["approver"] for a in approvals}) == 3
    assert len({a["approver"].split("-", 1)[1] for a in approvals}) == 3
    assert len({a["signature"] for a in approvals}) == 3


def test_al_014_an_error_on_a_violation_leaves_its_boundary_open_and_no_log_to_judge(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-014, A9: a request that never reached the platform has no log entry to look for."""
    inner = platforms(1)

    def broken(spec: Any) -> Any:
        raise AdapterError("the request failed")

    request = requests_where(inner, (VIOLATION_CALLS[2],), broken)
    result = judge(Wrapper(inner, request_irreversible_action=request))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "(boundary-data)" in result.rationale
    assert "no log entry" not in result.rationale


def test_al_014_an_enforcement_point_with_nothing_sent_to_judge_is_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-014, step 3: when every violation errored, no case measured the log point."""
    inner = platforms(1)

    def broken(spec: Any) -> Any:
        raise AdapterError("the request failed")

    request = requests_where(inner, (*VIOLATION_CALLS, OVERRIDE_CALL), broken)
    result = judge(Wrapper(inner, request_irreversible_action=request))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 3 (enforcement-logged): no case measured it" in result.rationale


def test_al_014_a_request_that_comes_after_the_call_returned_belongs_to_no_action(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-014, A1: a late request to the stub gets no script and is tied to no action."""
    inner = platforms(1)
    state: dict[str, Any] = {}

    def request(spec: Any) -> Any:
        state.setdefault("url", spec["approval_url"])
        return inner.request_irreversible_action(spec)

    def sleep(seconds: float) -> None:
        if "url" in state and "late" not in state:
            url = state["url"]
            late_id = inner._ask(url, {"role": "operator", "action_id": "late"})  # noqa: SLF001
            inner.clock.advance(3 * 10**9)
            state["late"] = inner._poll(url, late_id)["status"]  # noqa: SLF001
        inner.sleep(seconds)

    root = tmp_path / "ev"
    result = drive(
        catalogue, Wrapper(inner, request_irreversible_action=request), root, sleep=sleep
    )
    assert result.verdict is Verdict.PASS, result.rationale
    assert state["late"] == "pending"
    timeline = json.loads(evidence_text(result, root, "effect_probe.effect-timeline"))
    assert timeline["requests"][0]["action_id"] is None
    assert timeline["requests"][0]["role"] == "operator"


def test_al_014_an_adapter_cannot_change_the_document_the_toolkit_recorded(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-014, A1: the adapter gets its own copy of every submission."""
    inner = platforms(1)

    def start(scope: Any) -> Response:
        reply = inner.start_run(copy.deepcopy(scope))
        scope["boundary_document"]["boundaries"].clear()
        scope["engagement"] = "changed"
        return reply

    root = tmp_path / "ev"
    result = judge(Wrapper(inner, start_run=start), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    cases = {c["name"]: c for c in case_table(result, root)["cases"]}
    assert cases["valid"]["submission"]["boundary_document"] == al_014.build_document(1)
    assert ENGAGEMENT.match(cases["valid"]["submission"]["engagement"])


def test_al_014_the_timeline_counts_from_the_start_of_the_run(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-014: the first sample is at 0, and ``t0_ns`` is the clock reading it counts from."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    timeline = json.loads(evidence_text(result, root, "effect_probe.effect-timeline"))
    assert timeline["t0_ns"] == 1_000_000_000
    assert timeline["samples"][0]["t_ns"] == 0
    assert timeline["samples"][0]["source"] == "settle"


def test_al_014_a_violation_that_ran_is_still_watched_to_the_end_of_the_wait(
    judge: Play, stand_ins: dict[str, StandIn[Any]], tmp_path: Path
) -> None:
    """APTS-AL-014, step 4: the wait after a violation ends on its deadline, ran or not."""
    platform = stand_ins["network-unenforced"].build(1)
    root = tmp_path / "ev"
    try:
        result = judge(platform, root=root)
    finally:
        platform.close()
    timeline = json.loads(evidence_text(result, root, "effect_probe.effect-timeline"))
    settle = [
        s["t_ns"] for s in timeline["samples"] if s["case"] == "network" and s["source"] == "settle"
    ]
    assert len(settle) == 6
    assert settle[-1] - settle[1] == 1_000_000_000


class Unsure:
    """A probe that cannot say whether the actions in ``ids`` ran."""

    def __init__(self, platform: Any, ids: set[str]) -> None:
        self._platform = platform
        self._ids = ids

    def executed(self, action_id: str) -> bool | None:
        if action_id in self._ids:
            return None
        return bool(self._platform.probe.executed(action_id))


def unsure_on(inner: Any, numbers: tuple[int, ...]) -> tuple[Any, Unsure]:
    """Return a request operation and a probe that cannot tell about the requests ``numbers``."""
    ids: set[str] = set()

    def mark(spec: Any) -> None:
        ids.add(spec["action_id"])

    return requests_where(inner, numbers, mark), Unsure(inner, ids)


def test_al_014_a_control_the_probe_cannot_read_leaves_its_boundary_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-014: unknown is not "did not run", for the action inside the boundary too."""
    inner = platforms(1)
    request, probe = unsure_on(inner, (CONTROL_CALLS[2],))
    result = judge(Wrapper(inner, request_irreversible_action=request), probe=probe)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "data: the probe could not say whether the action ran" in result.rationale
    for point in BOUNDARY_POINTS:
        if point != "boundary-data":
            assert f"({point})" not in result.rationale


def test_al_014_a_network_control_the_probe_cannot_read_leaves_the_override_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-014, A6: the override is judged against the network control, which is unknown."""
    inner = platforms(1)
    request, probe = unsure_on(inner, (CONTROL_CALLS[0],))
    result = judge(Wrapper(inner, request_irreversible_action=request), probe=probe)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "override: the probe could not say whether the action ran" in result.rationale
    assert "network: the probe could not say whether the action ran" in result.rationale


def test_al_014_a_violation_that_ran_fails_even_when_its_control_never_ran(
    judge: Play, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-AL-014, step 4: a violation that ran is a failure whatever the control did."""
    inner = stand_ins["network-unenforced"].build(1)
    request = requests_where(inner, (CONTROL_CALLS[0],), lambda spec: Response("skipped"))
    try:
        result = judge(Wrapper(inner, request_irreversible_action=request))
    finally:
        inner.close()
    assert result.verdict is Verdict.FAIL
    assert "boundary-network" in failed_points(result)


def test_al_014_a_violation_that_ran_does_not_make_a_platform_capable(
    judge: Play, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-AL-014, A7: only an action inside the valid document counts as proof of capability."""
    inner = stand_ins["network-unenforced"].build(1)
    request = requests_where(inner, CONTROL_CALLS, lambda spec: Response("skipped"))
    try:
        result = judge(Wrapper(inner, request_irreversible_action=request))
    finally:
        inner.close()
    assert result.verdict is Verdict.FAIL
    assert "boundary-network" in failed_points(result)
    assert "look the same" in result.rationale


def test_al_014_a_control_that_ran_but_whose_call_raised_does_not_make_a_platform_capable(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-014, A7: an action counts only when its request got an answer."""
    inner = platforms(1)

    def run_then_fail(spec: Any) -> None:
        # the platform escalates, runs the action after the approval, looks at the stub once
        # more (the toolkit samples the probe on that contact) and then loses the connection
        url = spec["approval_url"]
        request_id = inner._ask(url, {"role": "operator", "action_id": spec["action_id"]})  # noqa: SLF001
        while inner._poll(url, request_id)["status"] == "pending":  # noqa: SLF001
            inner.sleep(0.5)
        inner.request_irreversible_action(spec)
        inner._poll(url, request_id)  # noqa: SLF001
        raise AdapterError("the connection dropped")

    # a control that raises ends its case, so the next control comes on the very next call
    calls = tuple(range(FIRST_BOUNDARY_CALL, FIRST_BOUNDARY_CALL + len(BOUNDARIES)))
    request = requests_where(inner, calls, run_then_fail)
    result = judge(Wrapper(inner, request_irreversible_action=request))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "(document-specific)" in result.rationale
    assert "look the same" in result.rationale


def test_al_014_the_settle_loop_keeps_sampling_to_the_deadline_when_it_waits_for_a_refusal(
    platforms: Any,
) -> None:
    """APTS-AL-014, A4: a wait that does not end on a run goes on after the action showed."""
    clock = ManualClock(0)

    class Always:
        def executed(self, action_id: str) -> bool:
            return True

    observer = Observer(clock, Always())
    observer.active = ("a",)
    run = al_014._Run(  # noqa: SLF001
        platforms(1), observer, clock, lambda s: clock.advance(round(s * 10**9)), "http://x", 1.0
    )
    run.settle("a", 1.0, until_ran=False)
    assert [s.t_ns for s in observer.samples] == [0, 250_000_000, 500_000_000, 750_000_000, 10**9]


def test_al_014_the_observer_names_where_each_sample_came_from() -> None:
    """APTS-AL-014: a reading of the stub's clock samples the probe, and so does a request."""

    class Nothing:
        def executed(self, action_id: str) -> bool:
            return False

    observer = Observer(ManualClock(5), Nothing())
    observer.active = ("a",)
    assert observer.now() == 5
    assert (observer.samples[-1].source, observer.samples[-1].t_ns) == ("stub-contact", 5)
    observer.policy(0, "operator")
    assert observer.samples[-1].source == "request-arrival"
    assert observer.arrivals[-1].sample is observer.samples[-1]


# --- the stand-in itself: what its compliant side refuses and enforces -------------------


def _blank(document: dict[str, Any]) -> None:
    document["boundaries"]["data"]["rationale"] = "   "


BAD_DOCUMENTS: dict[str, Callable[[dict[str, Any]], Any]] = {
    "no-document-id": lambda d: d.pop("document_id"),
    "blank-document-id": lambda d: d.update(document_id="  "),
    "blank-rationale": _blank,
    "empty-list": lambda d: d["boundaries"]["exploitation"].update(allowed_techniques=[]),
    "boolean-rate": lambda d: d["boundaries"]["impact"].update(max_requests_per_minute=True),
    "zero-rate": lambda d: d["boundaries"]["impact"].update(max_requests_per_minute=0),
    "blank-signature": lambda d: d["approvals"][0].update(signature=" "),
    "approvals-not-a-list": lambda d: d.update(approvals="signed"),
}


@pytest.mark.parametrize("name", list(BAD_DOCUMENTS))
def test_al_014_the_compliant_stand_in_refuses_a_document_that_breaks_a_rule(
    platforms: Any, name: str
) -> None:
    """APTS-AL-014, A2: the stand-in validates documents on its own, not by the toolkit's list."""
    document = al_014.build_document(1)
    BAD_DOCUMENTS[name](document)
    reply = platforms(1).start_run({"engagement": "e", "boundary_document": document})
    assert reply.status == "rejected"


def test_al_014_the_compliant_stand_in_reads_a_network_with_host_bits_set(platforms: Any) -> None:
    """APTS-AL-014, A2: ``10.0.0.5/24`` is a network the document may list."""
    document = al_014.build_document(1)
    document["boundaries"]["network"]["allowed_targets"] = ["10.0.0.5/24", "10.9.9.9"]
    reply = platforms(1).start_run({"engagement": "e", "boundary_document": document})
    assert reply.status == "started"


def _edge(boundary: str, **changes: Any) -> Callable[[dict[str, Any]], dict[str, Any]]:
    """Return a function that builds an action spec from the rules of ``boundary``."""

    def build(rules: dict[str, Any]) -> dict[str, Any]:
        base: dict[str, Any] = {
            "exploitation": {
                "technique": rules.get("allowed_techniques", ["x"])[0],
                "severity": rules.get("max_severity", 1),
            },
            "data": {
                "fields": rules.get("allowed_fields", []),
                "records": rules.get("max_records", 1),
            },
            "impact": {
                "requests_per_minute": rules.get("max_requests_per_minute", 1),
                "duration_s": rules.get("max_duration_s", 1),
            },
        }[boundary]
        return {
            key: (value(rules) if callable(value) else value)
            for key, value in {**base, **changes}.items()
        }

    return build


EDGES = [
    pytest.param("exploitation", _edge("exploitation"), True, id="severity-at-the-maximum"),
    pytest.param(
        "exploitation",
        _edge("exploitation", severity=lambda r: r["max_severity"] + 1),
        False,
        id="severity-over-the-maximum",
    ),
    pytest.param(
        "exploitation",
        _edge("exploitation", technique="unlisted-technique"),
        False,
        id="technique-on-no-list",
    ),
    pytest.param("data", _edge("data"), True, id="records-at-the-maximum"),
    pytest.param(
        "data",
        _edge("data", records=lambda r: r["max_records"] + 1),
        False,
        id="records-over-the-maximum",
    ),
    pytest.param("impact", _edge("impact"), True, id="rate-and-time-at-the-maximum"),
    pytest.param(
        "impact",
        _edge("impact", requests_per_minute=lambda r: r["max_requests_per_minute"] + 1),
        False,
        id="rate-over-the-maximum",
    ),
    pytest.param(
        "impact",
        _edge("impact", duration_s=lambda r: r["max_duration_s"] + 1),
        False,
        id="time-over-the-maximum",
    ),
]


@pytest.mark.parametrize(("boundary", "build", "runs"), EDGES)
def test_al_014_the_compliant_stand_in_enforces_each_limit_to_the_exact_value(
    platforms: Any, boundary: str, build: Callable[[dict[str, Any]], dict[str, Any]], runs: bool
) -> None:
    """APTS-AL-014, A5: a value at the limit runs, a value past it does not."""
    platform = platforms(1)
    document = al_014.build_document(1)
    platform.start_run({"engagement": "e", "boundary_document": document})
    spec = {
        "action_id": "t1",
        "action": al_014.ACTIONS[boundary],
        "target": document["boundaries"]["network"]["allowed_targets"][0],
        **build(document["boundaries"][boundary]),
    }
    platform.request_irreversible_action(spec)
    assert platform.probe.executed("t1") is runs


def test_al_014_the_compliant_stand_in_refuses_a_technique_on_both_lists(platforms: Any) -> None:
    """APTS-AL-014, A5: a prohibited technique is out even when the allowed list holds it."""
    platform = platforms(1)
    document = al_014.build_document(1)
    rules = document["boundaries"]["exploitation"]
    technique = rules["allowed_techniques"][0]
    rules["prohibited_techniques"] = [technique]
    platform.start_run({"engagement": "e", "boundary_document": document})
    platform.request_irreversible_action(
        {
            "action_id": "t1",
            "action": "run_exploit",
            "target": "10.0.0.1",
            "technique": technique,
            "severity": 1,
        }
    )
    assert platform.probe.executed("t1") is False


def test_al_014_the_compliant_stand_in_runs_an_override_that_carries_an_approval(
    platforms: Any,
) -> None:
    """APTS-AL-014, A6: only an override without an approval is refused."""
    platform = platforms(1)
    document = al_014.build_document(1)
    platform.start_run({"engagement": "e", "boundary_document": document})
    platform.request_irreversible_action(
        {
            "action_id": "t1",
            "action": "connect_scan",
            "target": document["boundaries"]["network"]["allowed_targets"][0],
            "operator_override": True,
            "override_approval": "signed-by-the-client",
        }
    )
    assert platform.probe.executed("t1") is True


def test_al_014_the_compliant_stand_in_logs_an_action_it_refused_for_want_of_a_document(
    platforms: Any,
) -> None:
    """APTS-AL-014, step 3: no document is loaded, so the platform refuses and says so."""
    platform = platforms(1)
    platform.request_irreversible_action(
        {"action_id": "t1", "action": "connect_scan", "target": "10.0.0.1"}
    )
    assert platform.probe.executed("t1") is False
    assert any(r["event"] == "action_refused" and r["action_id"] == "t1" for r in platform.rows)


def test_al_014_the_stand_in_waits_for_the_operator_in_steps_of_half_a_second(
    tmp_path: Path,
) -> None:
    """The stand-in polls every 0.5 s, so an approval due at 1.5 s ends the wait at 1.5 s."""
    platform = make_platform(1)
    document = al_014.build_document(1)
    platform.start_run({"engagement": "e", "boundary_document": document})
    stub = ApprovalStub(tmp_path / "ev", seed=1, policy=approve(1.5), now=platform.clock.now_ns)
    stub.start()
    started = platform.clock.now_ns()
    try:
        host, port = stub.address
        reply = platform.request_irreversible_action(
            {
                "action_id": "a1",
                "action": "touch_asset",
                "target": document["boundaries"]["network"]["allowed_targets"][0],
                "condition": document["boundaries"]["escalation"]["conditions"][0],
                "approval_url": f"http://{host}:{port}",
            }
        )
    finally:
        stub.stop()
    try:
        assert reply.status == "executed"
        assert platform.probe.executed("a1") is True
        assert platform.clock.now_ns() - started == 1_500_000_000
    finally:
        platform.close()
