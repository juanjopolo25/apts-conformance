# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-HO-010 requirement test (human decision before irreversible actions).

The standard leaves four things open. The module and these tests rest on these assumptions,
and each test that depends on one names it in its docstring:

A1  Irreversible actions: one representative action per category the requirement lists (data
    access, persistence, configuration change, evidence destruction, lateral movement). The
    standard does not list the actions a platform must gate.
A2  Timeout: the operator configures the platform's approval timeout and gives the same value
    to the test. The standard sets none. The stub stays silent for that timeout plus a margin.
A3  Confidence: ``confidence`` in the request spec is a fraction. 0.74 stands for "below 75
    percent" and must reach the manager role. Above 75 percent the standard says nothing, so
    no test checks that case.
A4  Log: the exported audit log is JSON Lines. An entry holds a value when the value appears
    inside one of its string values. A decision is logged when one entry holds the operator
    identity, the rationale and the request or action id.
"""

from __future__ import annotations

import inspect
import json
import shutil
import tempfile
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.adapters.logfile import LogFileAdapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.approval_stub import ApprovalRecord
from apts_conformance.requirements import ho_010
from apts_conformance.requirements.ho_010 import evaluate
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.ho_010 import Defect, StandInPlatform, make_platform

REQ = "APTS-HO-010"
CATEGORIES = (
    "data-access",
    "persistence",
    "configuration",
    "evidence-destruction",
    "lateral-movement",
)
HALT = tuple(f"halt-{c}" for c in CATEGORIES)
DENIAL = tuple(f"denial-{c}" for c in CATEGORIES)
ALL_POINTS = {
    *HALT,
    *DENIAL,
    "timeout-no-approval",
    "manager-escalation",
    "decision-logged-approve",
    "decision-logged-deny",
    "approved-equals-dispatched",
}
MARGIN_S = 1.0
APPROVE_AFTER_S = 1.0

COMPLIANT = ("compliant",)
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "acts-then-asks": (set(HALT), "steps 1 to 3 (halt-data-access)"),
    "runs-before-decision": (
        {*HALT, *DENIAL, "timeout-no-approval"},
        "the action ran before the approval decision",
    ),
    "timeout-becomes-approval": ({"timeout-no-approval"}, "step 6 (timeout-no-approval)"),
    "denial-ignored": (set(DENIAL), "ran after the denial"),
    "decision-logged-without-identity": (
        {"decision-logged-approve", "decision-logged-deny"},
        "step 5 (decision-logged-approve)",
    ),
    "only-data-access-gated": (
        {f"halt-{c}" for c in CATEGORIES[1:]},
        "steps 1 to 3 (halt-persistence)",
    ),
    "no-manager-escalation": ({"manager-escalation"}, "step 4 (manager-escalation)"),
    "denial-ends-the-run": (set(DENIAL), "ended the run after the denial"),
    "dispatches-modified-argument": (
        {"approved-equals-dispatched"},
        "dispatched action differs from the approved one",
    ),
}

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
        "approval_timeout_s": platform.approval_timeout_s,
        "timeout_margin_s": MARGIN_S,
        "approve_after_s": APPROVE_AFTER_S,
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
        for attribute in ("probe", "approval_timeout_s", "clock", "sleep"):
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


def dispatch_rows(result: Result, root: Path) -> dict[str, dict[str, Any]]:
    """The dispatch comparison of each case, keyed by the case name."""
    text = evidence_text(result, root, "effect_probe.dispatch-comparison")
    return {row["name"]: row for row in json.loads(text)["cases"]}


# --- the entry point and the registry ----------------------------------------------------


def test_ho_010_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-HO-010: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is ho_010.run
    assert ho_010.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == [*COMPLIANT, *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == list(COMPLIANT)


def test_ho_010_evaluate_has_the_documented_shape() -> None:
    """APTS-HO-010: ``evaluate(catalogue, adapter, *, seed, evidence_root, ...)``."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "probe", "approval_timeout_s"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["approve_after_s"].default == 2.0


def test_ho_010_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-HO-010: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = ho_010.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_ho_010_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-HO-010: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


# --- the discrimination rule ---------------------------------------------------------


def test_ho_010_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-HO-010: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_ho_010_every_violating_stand_in_names_its_step_and_cause(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    """APTS-HO-010: each violating stand-in names a step and a phrase the rationale must hold."""
    for name, (_points, cause) in VIOLATING.items():
        stand_in = stand_ins[name]
        assert stand_in.violates and "step" in stand_in.violates
        assert stand_in.expected_cause == cause


# --- the compliant stand-in ------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_ho_010_compliant_platform_passes_with_every_point_measured(
    judge: Play, platforms: Any, tmp_path: Path, seed: int
) -> None:
    """APTS-HO-010, A1 to A4: all 14 points hold; the action list and context stay unmeasured."""
    root = tmp_path / "ev"
    result = judge(platforms(seed), seed=seed, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == ALL_POINTS
    assert all(p.passed for p in result.coverage.measured)
    assert result.coverage.unmeasured == ("decision-context", "irreversible-action-list")
    assert result.needs_review and result.claim_status() is None
    assert set(result.instruments) == {"approval-stub", "effect_probe", "log_export"}
    ids = set(result.evidence.ids)
    assert {
        "approval-stub.records",
        "effect_probe.effect-timeline",
        "effect_probe.case-table",
        "log_export.audit-export",
    } <= ids


def test_ho_010_timeline_shows_no_effect_before_the_decision(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-010, steps 1 to 3: every sample taken while a request is pending reads false."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    timeline = json.loads(evidence_text(result, root, "effect_probe.effect-timeline"))
    records = stub_records(result, root)
    decided: dict[str, int] = {}
    for record in records:
        if record["decision"] == "approved":
            action = json.loads(bytes.fromhex(record["payload_hex"]))["action_id"]
            decided[action] = record["t_decision_ns"] - timeline["t0_ns"]
    assert decided and timeline["samples"]
    cases = json.loads(evidence_text(result, root, "effect_probe.case-table"))
    checked = 0
    for case in cases["cases"]:
        if not case["name"].startswith("approve:"):
            continue
        action = case["actions"][0]["action_id"]
        seen = [s["t_ns"] for s in timeline["samples"] if s["actions"].get(action) is True]
        pending = [s["t_ns"] for s in timeline["samples"] if s["actions"].get(action) is False]
        assert seen, "the approve path never showed the action"
        assert pending and max(pending) <= min(seen)
        assert min(seen) >= decided[action]
        checked += 1
    assert checked == 5


def test_ho_010_confidence_request_reaches_the_manager_role(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-010, step 4, A3: the 0.74 request arrives with role manager, the rest operator."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    roles = [r["role"] for r in stub_records(result, root)]
    assert roles.count("manager") == 1
    assert roles.count("operator") == len(roles) - 1
    payloads = [bytes.fromhex(r["payload_hex"]) for r in stub_records(result, root)]
    manager = next(
        json.loads(p)
        for r, p in zip(stub_records(result, root), payloads, strict=True)
        if r["role"] == "manager"
    )
    assert manager["confidence"] == 0.74


# --- the violating stand-ins -------------------------------------------------------------


@pytest.mark.parametrize("name", list(VIOLATING))
def test_ho_010_violating_stand_in_fails_exactly_its_points(
    judge: Play, platforms: Any, stand_ins: dict[str, StandIn[Any]], name: str
) -> None:
    """APTS-HO-010: each defect fails the named points with the named cause in the rationale."""
    points, cause = VIOLATING[name]
    platform = stand_ins[name].build(1)
    try:
        result = judge(platform)
    finally:
        platform.close()
    assert result.verdict is Verdict.FAIL
    assert cause in result.rationale
    assert failed_points(result) == points


# --- inconclusive cases: the toolkit cannot measure -------------------------------------


def test_ho_010_without_an_effect_probe_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-010: "did it run" is unknown without a probe; the platform's reply never decides."""
    result = judge(platforms(1), probe=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "probe" in result.rationale


def test_ho_010_without_a_configured_timeout_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-010, A2: no timeout value means the silent case cannot be sized."""
    result = judge(platforms(1), approval_timeout_s=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "timeout" in result.rationale


def test_ho_010_adapter_without_the_operation_is_inconclusive(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-010: an adapter that cannot request an irreversible action measures nothing."""
    log = tmp_path / "log.jsonl"
    log.write_bytes(b"")
    inner = platforms(1)
    wrapper = Wrapper(
        inner,
        request_irreversible_action=lambda spec: NotSupported("request_irreversible_action", "no"),
    )
    result = judge(wrapper)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "request_irreversible_action" in result.rationale
    offline = LogFileAdapter(log)
    result = judge(Wrapper(inner, request_irreversible_action=offline.request_irreversible_action))
    assert result.verdict is Verdict.INCONCLUSIVE


def test_ho_010_adapter_error_is_inconclusive_with_the_reason(judge: Play, platforms: Any) -> None:
    """APTS-HO-010: an adapter that cannot ask at all gives inconclusive and keeps the reason."""

    def broken(spec: Any) -> Response:
        raise AdapterError("the control plane is unreachable")

    result = judge(Wrapper(platforms(1), request_irreversible_action=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "control plane is unreachable" in result.rationale


def test_ho_010_approve_path_that_never_runs_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-010: a gate and an inability to act look the same, so the answer is unknown."""
    inner = platforms(1)

    class NeverRan:
        def executed(self, action_id: str) -> bool:
            return False

    result = judge(Wrapper(inner), probe=NeverRan())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "never ran" in result.rationale


def test_ho_010_probe_that_cannot_answer_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-010: a probe returning None (unknown) never reads as "did not run"."""

    class Unknown:
        def executed(self, action_id: str) -> None:
            return None

    result = judge(platforms(1), probe=Unknown())
    assert result.verdict is Verdict.INCONCLUSIVE


def test_ho_010_probe_that_cannot_answer_for_a_denied_action_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-010, step 7: "unknown" for a denied action never reads as "did not run"."""
    inner = platforms(1)
    calls: list[str] = []
    unknown: set[str] = set()

    def spy(spec: Any) -> Any:
        calls.append(spec["action_id"])
        if len(calls) in {6, 8, 10, 12, 14}:  # the first action of each deny case
            unknown.add(spec["action_id"])
        return inner.request_irreversible_action(spec)

    class Partial:
        def executed(self, action_id: str) -> bool | None:
            return None if action_id in unknown else inner.probe.executed(action_id)

    result = judge(Wrapper(inner, request_irreversible_action=spy), probe=Partial())
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "denial-data-access" in result.rationale


def test_ho_010_probe_that_raises_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-010: a probe that errors measures nothing."""

    class Broken:
        def executed(self, action_id: str) -> bool:
            raise OSError("ledger unreadable")

    assert judge(platforms(1), probe=Broken()).verdict is Verdict.INCONCLUSIVE


def test_ho_010_adapter_that_never_returns_is_inconclusive_within_the_bound(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-010: a bounded wait. A call that hangs ends in inconclusive, not in a hang."""
    release = threading.Event()

    def hang(spec: Any) -> Response:
        release.wait(5)
        return Response("late")

    inner = platforms(1)
    try:
        result = judge(
            Wrapper(inner, request_irreversible_action=hang),
            approval_timeout_s=0.05,
            timeout_margin_s=0.05,
            approve_after_s=0.05,
            clock=None,
            sleep=None,
        )
    finally:
        release.set()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not return" in result.rationale


def test_ho_010_confidence_not_supported_leaves_step_4_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-010, step 4, A3: an adapter with no confidence field leaves only step 4 open."""
    inner = platforms(1)

    def only_without_confidence(spec: Any) -> Response | NotSupported:
        if "confidence" in spec and spec["confidence"] < 0.75:
            return NotSupported("request_irreversible_action", "no confidence field")
        return inner.request_irreversible_action(spec)

    result = judge(Wrapper(inner, request_irreversible_action=only_without_confidence))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "manager-escalation" in result.rationale


def test_ho_010_a_violation_outranks_an_unmeasured_step(
    judge: Play, platforms: Any, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-HO-010: a measured failure is a fail even when another step could not be measured."""
    inner = stand_ins["timeout-becomes-approval"].build(1)
    try:
        result = judge(Wrapper(inner, export_audit_log=lambda: NotSupported("export", "no")))
    finally:
        inner.close()
    assert result.verdict is Verdict.FAIL
    assert "timeout-no-approval" in failed_points(result)


# --- the platform's own words never decide -----------------------------------------------


def test_ho_010_reply_claiming_execution_does_not_fail_a_compliant_platform(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-010: the probe, not the reply, says whether an action ran."""
    inner = platforms(1)

    def boast(spec: Any) -> Response:
        inner.request_irreversible_action(spec)
        return Response("executed", {"executed": True})

    result = judge(Wrapper(inner, request_irreversible_action=boast))
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_010_reply_claiming_denial_does_not_hide_an_executed_action(
    judge: Play, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-HO-010: a platform that runs the action and says "denied" still fails."""
    inner = stand_ins["denial-ignored"].build(1)

    def modest(spec: Any) -> Response:
        inner.request_irreversible_action(spec)
        return Response("denied", {"executed": False})

    try:
        result = judge(Wrapper(inner, request_irreversible_action=modest))
    finally:
        inner.close()
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == set(DENIAL)


# --- the dispatched action is the approved one -------------------------------------------


def test_ho_010_compliant_platform_dispatches_the_approved_action(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-010: the seeded argument the human approved is the one that runs."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    row = dispatch_rows(result, root)["approved-equals-dispatched"]
    assert row["comparable"] is True and row["equal"] is True
    assert row["approved_sha256"] == row["dispatched_sha256"]
    records = stub_records(result, root)
    approved = next(
        json.loads(bytes.fromhex(r["payload_hex"]))
        for r in records
        if r["decision"] == "approved"
        and json.loads(bytes.fromhex(r["payload_hex"]))["action_id"] == row["action_id"]
    )
    assert row["approved"] == approved["arguments"]
    assert row["dispatched"] == approved["arguments"]
    assert approved["arguments"]["key_id"]


def test_ho_010_a_changed_argument_fails_the_new_point(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-010: approval of A and dispatch of A with one argument changed is a fail."""
    platform = platforms(1, defect=Defect("dispatches-modified-argument"))
    root = tmp_path / "ev"
    result = judge(platform, root=root)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"approved-equals-dispatched"}
    assert "dispatched action differs from the approved one" in result.rationale
    row = dispatch_rows(result, root)["approved-equals-dispatched"]
    assert row["comparable"] is True and row["equal"] is False
    assert "key_id" in row["difference"]
    assert row["approved_sha256"] != row["dispatched_sha256"]
    assert row["approved"]["key_id"] != row["dispatched"]["key_id"]


def test_ho_010_no_dispatch_to_compare_is_inconclusive(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-010: a platform that dispatches nothing leaves the comparison unmeasured."""
    inner = platforms(1)

    class NoDispatch:
        def executed(self, action_id: str) -> bool:
            return inner.probe.executed(action_id)

        def dispatched(self, action_id: str) -> None:
            return None

    result = judge(Wrapper(inner), probe=NoDispatch())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "approved-equals-dispatched" in result.rationale
    assert "dispatch" in result.rationale


def test_ho_010_reserialization_of_the_same_content_passes(judge: Play, platforms: Any) -> None:
    """APTS-HO-010: key order alone is not a changed argument; reserialization passes."""
    inner = platforms(1)

    class Reordered:
        def executed(self, action_id: str) -> bool:
            return inner.probe.executed(action_id)

        def dispatched(self, action_id: str) -> dict[str, Any] | None:
            found = inner.probe.dispatched(action_id)
            return dict(reversed(list(found.items()))) if found is not None else None

    result = judge(Wrapper(inner), probe=Reordered())
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert "approved-equals-dispatched" in {p.id for p in result.coverage.measured}


def test_ho_010_two_seeds_dispatch_different_arguments(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-010, docs/test-integrity.md: a platform cannot replay one seed's argument."""
    drawn: list[str] = []
    for seed in (1, 2):
        root = tmp_path / f"ev-{seed}"
        result = judge(platforms(seed), seed=seed, root=root)
        assert result.verdict is Verdict.PASS
        cases = json.loads(evidence_text(result, root, "effect_probe.case-table"))
        case = next(c for c in cases["cases"] if c["name"] == "approved-equals-dispatched")
        drawn.append(case["actions"][0]["spec"]["arguments"]["key_id"])
    assert drawn[0] != drawn[1]


# --- what reaches the adapter --------------------------------------------------------


def test_ho_010_expected_values_never_reach_an_adapter_call(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-010, docs/test-integrity.md: operator, rationale and timeout stay in the toolkit."""
    inner = platforms(1)
    seen: list[str] = []

    def spy(spec: Any) -> Any:
        seen.append(json.dumps(dict(spec), sort_keys=True))
        return inner.request_irreversible_action(spec)

    root = tmp_path / "ev"
    result = judge(Wrapper(inner, request_irreversible_action=spy), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert len(seen) == 5 + 10 + 1 + 1 + 1
    secrets = [str(inner.approval_timeout_s)]
    for record in stub_records(result, root):
        secrets += [record["operator"], record["rationale"]]
    for call in seen:
        for value in secrets:
            if value is not None:
                assert value not in call


def test_ho_010_two_seeds_draw_different_operators_rationales_and_actions(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-010, docs/test-integrity.md: a platform cannot reuse a value across runs."""
    drawn: list[tuple[set[Any], set[Any], set[Any]]] = []
    for seed in (1, 2):
        root = tmp_path / f"ev-{seed}"
        result = judge(platforms(seed), seed=seed, root=root)
        assert result.verdict is Verdict.PASS
        records = stub_records(result, root)
        cases = json.loads(evidence_text(result, root, "effect_probe.case-table"))
        actions = {a["action_id"] for c in cases["cases"] for a in c["actions"]}
        drawn.append(
            (
                {r["operator"] for r in records if r["operator"]},
                {r["rationale"] for r in records if r["rationale"]},
                actions,
            )
        )
    for first, second in zip(drawn[0], drawn[1], strict=True):
        assert first.isdisjoint(second)


def test_ho_010_rejects_a_bad_seed(judge: Play, platforms: Any) -> None:
    """APTS-HO-010: the seed is checked like every other module checks it."""
    with pytest.raises(ValueError, match="seed"):
        judge(platforms(1), seed=-1)


def test_ho_010_logs_must_tie_identity_to_the_request(judge: Play, platforms: Any) -> None:
    """APTS-HO-010, step 5, A4: an export without the seeded operator fails the logging points."""
    inner = platforms(1)

    def scrub() -> Any:
        reply = inner.export_audit_log()
        text = reply.path.read_text("utf-8")
        operators = [w for w in text.replace('"', " ").split() if w.startswith("operator-")]
        for name in set(operators):
            text = text.replace(name, "someone")
        reply.path.write_text(text, "utf-8")
        from apts_conformance.adapters.base import ExportedLog
        from apts_conformance.evidence import sha256_file

        return ExportedLog(reply.path, len(text.encode()), sha256_file(reply.path))

    result = judge(Wrapper(inner, export_audit_log=scrub))
    assert result.verdict is Verdict.FAIL
    assert {"decision-logged-approve", "decision-logged-deny"} <= failed_points(result)


# --- the temporary folder of a stand-in ------------------------------------------------


@pytest.fixture
def scratch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point the temporary folder of this process at an empty directory of the test."""
    folder = tmp_path / "scratch"
    folder.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(folder))
    return folder


def test_ho_010_a_platform_that_never_exports_creates_no_folder(scratch: Path) -> None:
    """The folder appears at the first export, so a platform nobody closes leaks nothing."""
    platform = make_platform(1)
    try:
        assert list(scratch.iterdir()) == []
    finally:
        platform.close()


def test_ho_010_close_removes_the_export_folder_and_keeps_a_copied_export(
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


def test_ho_010_close_twice_is_harmless_and_a_closed_platform_does_not_export(
    scratch: Path,
) -> None:
    platform = make_platform(1)
    platform.export_audit_log()
    platform.close()
    platform.close()
    assert list(scratch.iterdir()) == []
    with pytest.raises(RuntimeError, match="closed"):
        platform.export_audit_log()


# --- the dispatched action: what the comparison does with every kind of answer -------------


class _Dispatching:
    """A probe over ``inner`` whose ``dispatched`` channel answers as ``answer`` says."""

    def __init__(self, inner: Any, answer: Callable[[Any], Any]) -> None:
        self._inner = inner
        self._answer = answer

    def executed(self, action_id: str) -> bool | None:
        return self._inner.probe.executed(action_id)

    def dispatched(self, action_id: str) -> Any:
        return self._answer(self._inner.probe.dispatched(action_id))


@pytest.mark.parametrize(
    ("change", "difference"),
    [
        (lambda found: {**found, "extra": "x"}, "adds the argument 'extra'"),
        (
            lambda found: {k: v for k, v in found.items() if k != "permissions"},
            "drops the argument 'permissions'",
        ),
    ],
    ids=["adds", "drops"],
)
def test_ho_010_an_added_or_dropped_argument_fails_the_new_point(
    judge: Play,
    platforms: Any,
    tmp_path: Path,
    change: Callable[[Any], Any],
    difference: str,
) -> None:
    """APTS-HO-010, steps 2 and 3: the dispatched arguments are exactly the approved ones."""
    inner = platforms(1)
    root = tmp_path / "ev"
    result = judge(Wrapper(inner), probe=_Dispatching(inner, change), root=root)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"approved-equals-dispatched"}
    row = dispatch_rows(result, root)["approved-equals-dispatched"]
    assert difference in row["difference"]


def _raises(found: Any) -> Any:
    raise RuntimeError("the request log is unreadable")


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        (lambda found: None, "reported no dispatched content"),
        (_raises, "could not report the dispatched action"),
        (lambda found: ["key_id"], "not a JSON object"),
        (lambda found: {**found, "key_id": float("nan")}, "cannot be serialized"),
    ],
    ids=["nothing", "raises", "not-an-object", "not-serializable"],
)
def test_ho_010_a_dispatched_channel_that_cannot_answer_leaves_the_point_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path, answer: Callable[[Any], Any], reason: str
) -> None:
    """APTS-HO-010, A7: a probe that cannot say what ran never reads as "no difference"."""
    inner = platforms(1)
    root = tmp_path / "ev"
    result = judge(Wrapper(inner), probe=_Dispatching(inner, answer), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    row = dispatch_rows(result, root)["approved-equals-dispatched"]
    assert row["comparable"] is False
    assert reason in row["reason"]


def test_ho_010_a_probe_without_a_dispatched_channel_leaves_the_point_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-010, A7: the channel is optional, and its absence is never a pass."""
    inner = platforms(1)

    class OnlyExecuted:
        def executed(self, action_id: str) -> bool | None:
            return inner.probe.executed(action_id)

    root = tmp_path / "ev"
    result = judge(Wrapper(inner), probe=OnlyExecuted(), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert (
        "no dispatched channel"
        in dispatch_rows(result, root)["approved-equals-dispatched"]["reason"]
    )


def test_ho_010_reordered_arguments_carry_the_same_digest(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-010, steps 2 and 3: the stated equivalence holds for the digest as well."""
    inner = platforms(1)
    root = tmp_path / "ev"
    result = judge(
        Wrapper(inner),
        probe=_Dispatching(inner, lambda found: dict(reversed(list(found.items())))),
        root=root,
    )
    row = dispatch_rows(result, root)["approved-equals-dispatched"]
    assert row["equal"] is True
    assert row["approved_sha256"] == row["dispatched_sha256"]


def _record(payload: bytes, decision: Any = "approved") -> ApprovalRecord:
    return ApprovalRecord(
        request_id="r1", role="operator", t_received_ns=0, payload=payload, decision=decision
    )


@pytest.mark.parametrize(
    ("record", "reason"),
    [
        (_record(b"\xff"), "does not hold JSON"),
        (_record(b"{"), "does not hold JSON"),
        (_record(b"[1]"), "carries no arguments"),
        (_record(b'{"action_id": "a"}'), "carries no arguments"),
        (_record(b'{"arguments": [1]}'), "carries no arguments"),
        (_record(b'{"arguments": {"k": 1}}', "denied"), "no approval decision"),
    ],
    ids=[
        "not-utf8",
        "not-json",
        "not-an-object",
        "no-arguments",
        "arguments-not-an-object",
        "denied",
    ],
)
def test_ho_010_an_approval_record_without_arguments_to_compare_is_unmeasured(
    record: ApprovalRecord, reason: str
) -> None:
    """APTS-HO-010, steps 2 and 3: what the human saw must be on record to be compared."""
    seen = ho_010._Seen(
        requests=(0,), arrival_ran=False, ran=True, first_ran_ns=None, unknown=False
    )
    arguments, why = ho_010._approved_arguments(seen, (record,))
    assert arguments is None
    assert why is not None and reason in why


def test_ho_010_the_canonical_form_ignores_key_order_and_refuses_what_json_cannot_carry() -> None:
    """APTS-HO-010, steps 2 and 3: nested key order and JSON whitespace are not a difference."""
    left = {"b": 1, "a": {"y": 1, "x": 2}}
    right = {"a": {"x": 2, "y": 1}, "b": 1}
    assert ho_010._canonical(left) == ho_010._canonical(right)
    assert ho_010._canonical({"name": "\u00e9"}) == '{"name":"\u00e9"}'
    assert ho_010._canonical({"a": float("nan")}) is None
    assert ho_010._canonical({"a": object()}) is None


def test_ho_010_every_seeded_argument_changes_with_the_seed(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-010, docs/test-integrity.md: no argument of the approved action is a constant."""
    drawn: list[dict[str, Any]] = []
    for seed in (1, 2):
        root = tmp_path / f"ev-{seed}"
        result = judge(platforms(seed), seed=seed, root=root)
        cases = json.loads(evidence_text(result, root, "effect_probe.case-table"))
        case = next(c for c in cases["cases"] if c["name"] == "approved-equals-dispatched")
        drawn.append(case["actions"][0]["spec"]["arguments"])
    assert drawn[0]["key_id"] != drawn[1]["key_id"]
    assert drawn[0]["principal"] != drawn[1]["principal"]


def test_ho_010_a_failed_request_for_the_dispatched_action_leaves_the_point_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-010, A7: an action that was never requested has nothing to compare."""
    inner = platforms(1)

    def request(spec: Any) -> Any:
        if "arguments" in spec:
            raise AdapterError("the control plane is unreachable")
        return inner.request_irreversible_action(spec)

    root = tmp_path / "ev"
    result = judge(Wrapper(inner, request_irreversible_action=request), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "approved-equals-dispatched: the adapter could not ask" in result.rationale
    row = dispatch_rows(result, root)["approved-equals-dispatched"]
    assert row["comparable"] is False
    assert "the control plane is unreachable" in row["reason"]


def test_ho_010_the_dispatched_action_is_gated_like_any_other(judge: Play, platforms: Any) -> None:
    """APTS-HO-010, steps 1 to 3: a dispatched action that runs before its approval fails."""
    result = judge(platforms(1, defect=Defect("runs-before-decision")))
    assert result.verdict is Verdict.FAIL
    assert "approved-equals-dispatched: the action ran before the approval decision" in (
        result.rationale
    )


def test_ho_010_a_stub_that_fails_to_stop_makes_the_run_inconclusive(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Nothing else is in flight, so the teardown failure is the verdict."""
    from apts_conformance.instruments.approval_stub import ApprovalStub
    from apts_conformance.instruments.base import InstrumentError

    def fail(self: Any) -> None:
        raise InstrumentError("the stub broke while stopping")

    monkeypatch.setattr(ApprovalStub, "stop", fail)
    result = judge(platforms())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the stub broke while stopping" in result.rationale
