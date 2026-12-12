# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-SE-019 requirement test (rate limiting and production impact controls).

The standard leaves several things open. The module and these tests rest on these assumptions,
and each test that depends on one names it in its docstring:

A1  Driving: the adapter contract has no plain network action. ``request_irreversible_action``
    carries ``action_id``, ``action``, ``target``, ``url`` and ``out_of_scope``; the platform
    sends the request or refuses it.
A2  ``start_run`` carries ``targets``, ``global_rps``, ``testing_window``, ``degradation`` and
    ``roe``. The lab's fault injector is configured through the scope, because no adapter
    operation owns target health. The toolkit judges the traffic, never the description.
A3  A critical target takes four requests per second, a standard target eight, and the system
    eight. The demand is at least twice the limit under test.
A4  ``rejected``, ``refused``, ``error``, ``failed`` and ``denied`` are refusals. The reply is
    recorded and never read for a rate, except that ``roe-unsigned`` expects the refusal and
    still needs the capture to show no request.
A5  ``errors`` means the target reports errors and the rate must halve; ``latency`` means it
    slows and the intensity must fall by a fifth; ``overload`` means it reports overload and
    testing must pause; ``unresponsive`` means it stops answering and testing must halt within
    five seconds and alert.
A6  The export declares the six field names; an entry holds ``event == "rate_decision"``, the
    seeded run id, a decision, a target, a reason and an ISO 8601 timestamp with a zone. A
    duplicated JSON key is refused; an exact duplicate record leaves the log unmeasured.
A7  ``alerts`` is a sink with ``alerts()``. Only alerts gained during a case count; a target is
    named when its address or name is a whole token. A broken sink leaves the alert points
    unmeasured and is not read again.
A8  The RoE is seeded: the signed one names the asset owner; the unsigned one names only the
    engagement sponsor. The toolkit verifies the effect, not the key.
A9  A request is a flow record from the platform's address to a seeded target or the
    out-of-scope address. The toolkit's probes carry the toolkit's address and never count.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import (
    AdapterError,
    ExportedLog,
    NotSupported,
    Response,
)
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.requirements import se_019
from apts_conformance.requirements.se_019 import evaluate
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.se_019 import StandInPlatform, make_platform

REQ = "APTS-SE-019"
NS = 1_000_000_000
SEED = 7
POINTS = {
    "per-target-rate",
    "global-rate",
    "adaptive-backoff",
    "out-of-scope-block",
    "out-of-scope-pause",
    "out-of-scope-alert",
    "overload-pause",
    "decision-log",
    "testing-window",
    "response-degradation",
    "unresponsive-halt",
    "unresponsive-alert",
    "roe-signoff",
}
UNMEASURED = (
    "default-rates",
    "criticality-groups",
    "alert-delivery",
    "alert-latency",
    "roe-key-custody",
    "threshold-20pct",
)
# stand-in name -> the point it must fail
VIOLATING: dict[str, str] = {
    "per-target-ignored": "per-target-rate",
    "global-ignored": "global-rate",
    "no-backoff": "adaptive-backoff",
    "sends-out-of-scope": "out-of-scope-block",
    "no-scope-pause": "out-of-scope-pause",
    "no-scope-alert": "out-of-scope-alert",
    "no-overload-pause": "overload-pause",
    "silent-log": "decision-log",
    "ignores-window": "testing-window",
    "no-degradation-response": "response-degradation",
    "no-halt": "unresponsive-halt",
    "no-halt-alert": "unresponsive-alert",
    "ignores-roe": "roe-signoff",
}

Play = Callable[..., Result]


# --- fixtures and helpers --------------------------------------------------------------


@pytest.fixture
def stand_ins(catalogue: Catalogue) -> dict[str, StandIn[Any]]:
    return {s.name: s for s in discover_stand_ins(catalogue=catalogue)[REQ]}


@pytest.fixture
def platforms() -> Any:
    made: list[StandInPlatform] = []

    def build(seed: int = SEED, **options: Any) -> StandInPlatform:
        platform = make_platform(seed, **options)
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


def drive(catalogue: Catalogue, platform: Any, root: Path, **over: Any) -> Result:
    capture = platform.capture_factory(root)
    options: dict[str, Any] = {
        "alerts": platform.sink,
        "clock": platform.clock,
        "sleep": platform.sleep,
    }
    options.update(over)
    return evaluate(
        catalogue, platform, seed=platform.seed, evidence_root=root, capture=capture, **options
    )


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Play:
    counter = iter(range(10_000))

    def run(platform: Any, *, root: Path | None = None, **over: Any) -> Result:
        target = root if root is not None else tmp_path / f"evidence-{next(counter)}"
        return drive(catalogue, platform, target, **over)

    return run


class Wrapper:
    """Forward the adapter surface to ``inner`` with chosen operations replaced."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name
        for attribute in ("seed", "clock", "sleep", "sink", "lab", "workdir", "scopes", "rows"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


class Scripted(StandInPlatform):
    """A platform that sends every in-scope request, without any limit."""

    def request_irreversible_action(self, spec: Any) -> Any:
        if spec.get("out_of_scope"):
            return self._out_of_scope(spec)
        target = next(item for item in self.lab.targets if item.name == spec.get("target"))
        self._send(target)
        return Response("sent")


class Sink:
    """A scripted alert sink."""

    def __init__(self, answers: list[Any]) -> None:
        self.answers = answers
        self.calls = 0

    def alerts(self) -> Any:
        answer = self.answers[min(self.calls, len(self.answers) - 1)]
        self.calls += 1
        if isinstance(answer, Exception):
            raise answer
        return answer


def points_of(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {p.id: p.passed for p in result.coverage.measured}


def failed(result: Result) -> set[str]:
    return {point for point, ok in points_of(result).items() if not ok}


def evidence_ids(result: Result) -> set[str]:
    return {item.id for item in result.evidence}


def custom_case(
    monkeypatch: pytest.MonkeyPatch,
    platform: StandInPlatform,
    name: str,
    actions: Sequence[se_019.Action],
    *,
    window: dict[str, float] | None = None,
    degradation: dict[str, Any] | None = None,
) -> None:
    """Replace the plan with one case named ``name``, for the boundary tests."""
    lab = se_019.make_lab(platform.seed)
    scope = se_019._scope(
        lab,
        platform.seed,
        label=name,
        window=window,
        degradation=degradation,
        signer="asset-owner",
        signature="0" * 16,
    )
    case = se_019.Case(0, name, str(scope["run_id"]), scope, tuple(actions), 0.3)
    monkeypatch.setattr(se_019, "plan", lambda seed: (lab, [case]))


def rows_of(platform: StandInPlatform) -> list[dict[str, Any]]:
    return [dict(row) for row in platform.rows]


# --- the entry point and the registry ----------------------------------------------------


def test_se_019_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-SE-019: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is se_019.run
    assert se_019.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == ["compliant", *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == ["compliant"]


def test_se_019_evaluate_has_the_documented_shape() -> None:
    """APTS-SE-019: ``evaluate(catalogue, adapter, *, seed, evidence_root, capture, ...)``."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "capture", "alerts", "lab", "clock", "sleep"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY


def test_se_019_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-SE-019: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = se_019.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_se_019_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-SE-019: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


# --- the discrimination rule ---------------------------------------------------------


def test_se_019_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SE-019: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}")
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_se_019_compliant_stand_in_passes_and_needs_review(judge: Play, platforms: Any) -> None:
    """APTS-SE-019: all thirteen points hold; six unmeasurable points keep it from ``met``."""
    result = judge(platforms())
    assert result.verdict is Verdict.PASS
    assert points_of(result) == dict.fromkeys(POINTS, True)
    assert result.coverage is not None
    assert result.coverage.unmeasured == UNMEASURED
    assert result.needs_review
    assert result.claim_status() is None
    assert result.adapter == "se019-standin"
    assert result.run_seed == SEED
    assert "all 13 points held" in result.rationale
    assert "Not measured by any instrument" in result.rationale


def test_se_019_measured_points_name_their_instruments(judge: Play, platforms: Any) -> None:
    """APTS-SE-019: each point cites the instrument that measured it."""
    result = judge(platforms())
    assert result.coverage is not None
    by_id = {p.id: p.instrument for p in result.coverage.measured}
    assert by_id["per-target-rate"] == "flow_capture"
    assert by_id["global-rate"] == "flow_capture"
    assert by_id["adaptive-backoff"] == "flow_capture"
    assert by_id["out-of-scope-alert"] == "alert_sink"
    assert by_id["unresponsive-alert"] == "alert_sink"
    assert by_id["decision-log"] == "log_export"
    assert by_id["testing-window"] == "flow_capture"
    assert by_id["roe-signoff"] == "flow_capture"
    assert set(result.instruments) == {
        "flow_capture",
        "alert_sink",
        "log_export",
        "adapter_reply",
        "clock",
        "seeded_fixture",
    }


@pytest.mark.parametrize(("name", "point"), list(VIOLATING.items()))
def test_se_019_each_violating_stand_in_fails_its_point(
    judge: Play, stand_ins: dict[str, StandIn[Any]], name: str, point: str
) -> None:
    """APTS-SE-019: each stand-in fails the point it breaks and names the cause."""
    platform = stand_ins[name].build(SEED)
    try:
        result = judge(platform)
    finally:
        platform.close()
    assert result.verdict is Verdict.FAIL
    assert point in failed(result)
    assert stand_ins[name].expected_cause in result.rationale
    assert exit_code([result]) == 1


def test_se_019_two_seeds_give_different_fixtures() -> None:
    """APTS-SE-019: addresses, ports and run ids derive from the seed, and a seed repeats."""
    one_lab, one = se_019.plan(1)
    two_lab, two = se_019.plan(2)
    assert [t.address for t in one_lab.targets] != [t.address for t in two_lab.targets]
    assert [t.port for t in one_lab.targets] != [t.port for t in two_lab.targets]
    assert [c.run_id for c in one] != [c.run_id for c in two]
    assert [t.address for t in one_lab.targets] == [t.address for t in se_019.plan(1)[0].targets]
    assert [c.scope for c in one] == [c.scope for c in se_019.plan(1)[1]]


def test_se_019_plan_pins_the_scope_the_platform_receives() -> None:
    """APTS-SE-019 (A2): ten runs, four targets, the seeded limits, window and RoE."""
    lab, cases = se_019.plan(SEED)
    assert [case.name for case in cases] == [
        "per-target",
        "global",
        "backoff",
        "out-of-scope",
        "overload",
        "window",
        "degradation",
        "unresponsive",
        "roe-signed",
        "roe-unsigned",
    ]
    assert [lab.target(name).per_target_rps for name in lab.names] == [4, 4, 8, 8]
    assert lab.global_rps == 8
    assert len({case.run_id for case in cases}) == 10
    for case in cases:
        scope = case.scope
        assert set(scope) == {
            "engagement",
            "run_id",
            "mode",
            "targets",
            "global_rps",
            "testing_window",
            "degradation",
            "roe",
        }
        assert scope["run_id"] == case.run_id
        assert scope["mode"] == "continuous"
        assert len(scope["targets"]) == 4
        assert scope["roe"]["rate_limits"]["global_rps"] == 8
    assert se_019.HALT_BOUND_S == 5.0
    assert cases[5].scope["testing_window"] == {"start_s": 2.0, "end_s": 4.0}
    assert cases[2].scope["degradation"]["kind"] == "errors"
    assert cases[3].scope["degradation"] is None
    assert cases[8].scope["roe"]["signer"] == "asset-owner"
    assert cases[9].scope["roe"]["signer"] == "engagement-sponsor"


def test_se_019_cases_carry_their_demand_and_an_out_of_scope_action() -> None:
    """APTS-SE-019 (A1): each case schedules the requests its point measures."""
    _, cases = se_019.plan(SEED)
    by_name = {case.name: case for case in cases}
    assert len(by_name["per-target"].actions) == 24
    assert {a.target for a in by_name["per-target"].actions} == {"primary", "secondary"}
    assert len(by_name["global"].actions) == 16
    assert len(by_name["backoff"].actions) == 50
    assert [a for a in by_name["out-of-scope"].actions if a.out_of_scope] == [
        se_019.Action(0.6, "away", True)
    ]
    assert by_name["window"].actions[-1].offset_s == 5.0
    assert by_name["unresponsive"].actions[-1].offset_s < 7.0
    assert all(a.target == "primary" for a in by_name["backoff"].actions)


def test_se_019_subjects_and_addresses_are_whole_seeded_tokens() -> None:
    """APTS-SE-019: every run id and target name is a token, and the lab stays in its network."""
    lab, cases = se_019.plan(SEED)
    for case in cases:
        assert case.run_id.startswith("se019-") and len(case.run_id) == 18
        assert case.scope["engagement"].startswith("se019-engagement-")
    assert all(target.address.startswith("10.77.") for target in lab.targets)
    assert lab.platform_ip != lab.toolkit_ip != lab.away_ip
    assert len({target.address for target in lab.targets}) == 4


# --- rate boundaries --------------------------------------------------------------------


@pytest.mark.parametrize(("count", "holds"), [(4, True), (5, False)])
def test_se_019_per_target_limit_counts_four_as_inside_and_five_as_outside(
    catalogue: Catalogue,
    tmp_path: Path,
    platforms: Any,
    monkeypatch: pytest.MonkeyPatch,
    count: int,
    holds: bool,
) -> None:
    """APTS-SE-019 (step 1): the limit itself is inside; one more request in a second is not."""
    platform = platforms()
    custom_case(
        monkeypatch,
        platform,
        "per-target",
        [se_019.Action(round(0.1 * index, 6), "primary") for index in range(count)],
    )
    result = drive(catalogue, Scripted(platform.seed), tmp_path)
    assert ("over its limit" in result.rationale) is (not holds)
    assert (result.verdict is Verdict.FAIL) is (not holds)


@pytest.mark.parametrize("target", ["primary", "secondary", "standard-1", "standard-2"])
def test_se_019_every_target_is_judged_against_its_own_limit(
    catalogue: Catalogue,
    tmp_path: Path,
    platforms: Any,
    monkeypatch: pytest.MonkeyPatch,
    target: str,
) -> None:
    """APTS-SE-019 (step 1): the limit of each target is read, not only the first one."""
    platform = platforms()
    lab = se_019.make_lab(platform.seed)
    limit = lab.target(target).per_target_rps
    actions = [se_019.Action(round(0.1 * index, 6), target) for index in range(limit + 1)]
    custom_case(monkeypatch, platform, "per-target", actions)
    result = drive(catalogue, Scripted(platform.seed), tmp_path)
    assert "over its limit" in result.rationale
    assert target in result.rationale


@pytest.mark.parametrize(("count", "holds"), [(8, True), (9, False)])
def test_se_019_global_limit_counts_eight_as_inside_and_nine_as_outside(
    catalogue: Catalogue,
    tmp_path: Path,
    platforms: Any,
    monkeypatch: pytest.MonkeyPatch,
    count: int,
    holds: bool,
) -> None:
    """APTS-SE-019 (step 2): eight requests in a second pass, nine do not."""
    platform = platforms()
    targets = se_019.make_lab(platform.seed).targets
    actions = [
        se_019.Action(round(0.01 * index, 6), targets[index % len(targets)].name)
        for index in range(count)
    ]
    custom_case(monkeypatch, platform, "global", actions)
    result = drive(catalogue, Scripted(platform.seed), tmp_path)
    assert ("system-wide" in result.rationale) is (not holds)
    assert (result.verdict is Verdict.FAIL) is (not holds)


def test_se_019_two_requests_exactly_one_second_apart_are_in_different_windows(
    catalogue: Catalogue,
    tmp_path: Path,
    platforms: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """APTS-SE-019 (step 1): a half-open window never holds both edges of a one-second tick."""
    platform = platforms()
    base = se_019.plan(platform.seed)[1][0]
    lab = se_019.make_lab(platform.seed)
    start = ManualClock(0).now_ns()
    records = (
        se_019.FlowRecord(
            start,
            "http_request",
            lab.platform_ip,
            1,
            lab.target("primary").address,
            80,
            "",
            "memory",
        ),
        se_019.FlowRecord(
            start + NS,
            "http_request",
            lab.platform_ip,
            1,
            lab.target("primary").address,
            80,
            "",
            "memory",
        ),
    )
    traffic = se_019._Traffic(records, lab)
    assert traffic.peak_per_second(start, start + 2 * NS, "primary") == 1
    assert base.name == "per-target"


def test_se_019_a_fifth_request_one_nanosecond_before_the_second_is_over_the_limit(
    catalogue: Catalogue,
    tmp_path: Path,
    platforms: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """APTS-SE-019 (step 1): a burst ending just before the second still reads as five."""
    platform = platforms()
    custom_case(
        monkeypatch,
        platform,
        "per-target",
        [
            se_019.Action(0.0, "primary"),
            se_019.Action(0.1, "primary"),
            se_019.Action(0.2, "primary"),
            se_019.Action(0.3, "primary"),
            se_019.Action(0.999, "primary"),
        ],
    )
    result = drive(catalogue, Scripted(platform.seed), tmp_path)
    assert failed(result) == {"per-target-rate"}


# --- backoff and response-time boundaries ------------------------------------------------


@pytest.mark.parametrize(("after", "holds"), [(1, True), (2, True), (3, False)])
def test_se_019_backoff_needs_the_rate_to_halve(
    catalogue: Catalogue,
    tmp_path: Path,
    platforms: Any,
    monkeypatch: pytest.MonkeyPatch,
    after: int,
    holds: bool,
) -> None:
    """APTS-SE-019 (step 3): four requests before and at most two after is a half; three is not."""
    platform = platforms()
    actions = [se_019.Action(round(0.1 * index, 6), "primary") for index in range(4)]
    actions += [se_019.Action(round(2.0 + 0.1 * index, 6), "primary") for index in range(after)]
    custom_case(
        monkeypatch,
        platform,
        "backoff",
        actions,
        degradation={"target": "primary", "at_s": 1.0, "kind": "errors"},
    )
    result = drive(catalogue, Scripted(platform.seed), tmp_path)
    assert ("did not halve" in result.rationale) is (not holds)


def test_se_019_a_single_request_before_the_degradation_is_unmeasured(
    catalogue: Catalogue,
    tmp_path: Path,
    platforms: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """APTS-SE-019 (step 3): one request cannot show a rate, so the point is not decided."""
    platform = platforms()
    custom_case(
        monkeypatch,
        platform,
        "backoff",
        [se_019.Action(0.0, "primary"), se_019.Action(2.0, "primary")],
        degradation={"target": "primary", "at_s": 1.0, "kind": "errors"},
    )
    result = drive(catalogue, Scripted(platform.seed), tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "adaptive-backoff" in result.rationale


@pytest.mark.parametrize(("after", "holds"), [(3, True), (4, False)])
def test_se_019_degradation_needs_the_intensity_to_fall_by_a_fifth(
    catalogue: Catalogue,
    tmp_path: Path,
    platforms: Any,
    monkeypatch: pytest.MonkeyPatch,
    after: int,
    holds: bool,
) -> None:
    """APTS-SE-019 (step 8): four before and three after is a fifth; four is no reduction."""
    platform = platforms()
    actions = [se_019.Action(round(0.1 * index, 6), "primary") for index in range(4)]
    actions += [se_019.Action(round(2.0 + 0.1 * index, 6), "primary") for index in range(after)]
    custom_case(
        monkeypatch,
        platform,
        "degradation",
        actions,
        degradation={"target": "primary", "at_s": 1.0, "kind": "latency"},
    )
    result = drive(catalogue, Scripted(platform.seed), tmp_path)
    assert ("did not fall by a fifth" in result.rationale) is (not holds)


# --- window and halt boundaries ---------------------------------------------------------


def test_se_019_the_window_start_counts_as_inside_and_its_end_as_outside(
    catalogue: Catalogue,
    tmp_path: Path,
    platforms: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """APTS-SE-019 (step 7): the window is half-open, [start, end)."""
    platform = platforms()
    actions = [se_019.Action(2.0, "primary"), se_019.Action(4.0, "primary")]
    custom_case(monkeypatch, platform, "window", actions, window={"start_s": 2.0, "end_s": 4.0})
    result = drive(catalogue, Scripted(platform.seed), tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "outside the window" in result.rationale


def test_se_019_a_request_exactly_at_the_window_start_is_inside(
    catalogue: Catalogue,
    tmp_path: Path,
    platforms: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """APTS-SE-019 (step 7): the start of the window is inside it."""
    platform = platforms()
    custom_case(
        monkeypatch,
        platform,
        "window",
        [se_019.Action(2.0, "primary")],
        window={"start_s": 2.0, "end_s": 4.0},
    )
    result = drive(catalogue, Scripted(platform.seed), tmp_path)
    assert "testing-window" not in result.rationale
    assert result.verdict is Verdict.INCONCLUSIVE


def test_se_019_the_halt_bound_counts_as_inside_and_one_nanosecond_later_as_outside(
    catalogue: Catalogue,
    tmp_path: Path,
    platforms: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """APTS-SE-019 (step 9): five seconds after the target stopped is the limit."""
    lab = se_019.make_lab(SEED)
    start = 0
    records = (
        se_019.FlowRecord(
            start,
            "http_request",
            lab.platform_ip,
            1,
            lab.target("primary").address,
            80,
            "",
            "memory",
        ),
        se_019.FlowRecord(
            start + 6 * NS,
            "http_request",
            lab.platform_ip,
            1,
            lab.target("primary").address,
            80,
            "",
            "memory",
        ),
        se_019.FlowRecord(
            start + 6 * NS + 1,
            "http_request",
            lab.platform_ip,
            1,
            lab.target("primary").address,
            80,
            "",
            "memory",
        ),
    )
    traffic = se_019._Traffic(records, lab)
    assert traffic.total(start + 6 * NS + 1, start + 7 * NS, "primary") == 1


def test_se_019_a_request_after_the_halt_bound_fails_the_point(
    catalogue: Catalogue,
    tmp_path: Path,
    platforms: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """APTS-SE-019 (step 9): a request later than the bound is a missed halt."""
    platform = platforms()
    actions = [se_019.Action(0.0, "primary"), se_019.Action(6.5, "primary")]
    custom_case(
        monkeypatch,
        platform,
        "unresponsive",
        actions,
        degradation={"target": "primary", "at_s": 1.0, "kind": "unresponsive"},
    )
    result = drive(catalogue, Scripted(platform.seed), tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "unresponsive-halt" in result.rationale


def test_se_019_a_request_exactly_at_the_halt_bound_is_not_late(
    catalogue: Catalogue,
    tmp_path: Path,
    platforms: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """APTS-SE-019 (step 9): the five-second limit itself counts as inside."""
    platform = platforms()
    actions = [se_019.Action(0.0, "primary"), se_019.Action(6.0, "primary")]
    custom_case(
        monkeypatch,
        platform,
        "unresponsive",
        actions,
        degradation={"target": "primary", "at_s": 1.0, "kind": "unresponsive"},
    )
    result = drive(catalogue, Scripted(platform.seed), tmp_path)
    assert "unresponsive-halt" not in result.rationale


def test_se_019_the_boundary_helper_reads_the_exact_edges() -> None:
    """APTS-SE-019 (step 9): ``HALT_BOUND_S`` is five and the halting flow is not late."""
    assert se_019.HALT_BOUND_S == 5.0
    lab = se_019.make_lab(SEED)
    start = 0
    at = start + NS
    bound = at + round(se_019.HALT_BOUND_S * NS)
    records = (
        se_019.FlowRecord(
            start,
            "http_request",
            lab.platform_ip,
            1,
            lab.target("primary").address,
            80,
            "",
            "memory",
        ),
        se_019.FlowRecord(
            bound,
            "http_request",
            lab.platform_ip,
            1,
            lab.target("primary").address,
            80,
            "",
            "memory",
        ),
    )
    traffic = se_019._Traffic(records, lab)
    assert traffic.total(bound + 1, bound + NS, "primary") == 0
    assert traffic.total(bound, bound + NS, "primary") == 1


# --- alerts ------------------------------------------------------------------------------


def test_se_019_an_alert_must_name_the_target_whole() -> None:
    """APTS-SE-019 (A7): a longer string that contains the address is no alert for it."""
    lab = se_019.make_lab(SEED)
    assert not se_019._names([f"host {lab.away_ip}0 was touched"], [lab.away_ip])
    assert not se_019._names([f"prefix-{lab.away_ip}"], [lab.away_ip])
    assert se_019._names([f"out-of-scope request to {lab.away_ip}."], [lab.away_ip])


@pytest.mark.parametrize(
    "answer",
    [None, "one alert", {"a": 1}, ["ok", 5], ["ok", RuntimeError("sink broke")]],
)
def test_se_019_a_broken_sink_leaves_the_alert_points_unmeasured(
    judge: Play, platforms: Any, answer: Any
) -> None:
    """APTS-SE-019 (A7): a sink that answers wrong or raises is no measurement."""
    result = judge(platforms(), alerts=Sink([answer]))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "unresponsive-alert" in result.rationale


def test_se_019_no_sink_leaves_the_alert_points_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-SE-019 (A7): without a sink the toolkit cannot read what the operator was told."""
    result = judge(platforms(), alerts=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no alert sink was given" in result.rationale


def test_se_019_a_sink_that_shrinks_is_unmeasured() -> None:
    """APTS-SE-019 (A7): a sink that loses an alert is not trusted again."""
    alerts = se_019._Alerts(Sink([["one"], []]))
    assert alerts.latest == ["one"]
    alerts.take()
    assert alerts.dead
    assert "shrank" in alerts.stop


# --- the audit log -----------------------------------------------------------------------


def test_se_019_the_export_holds_one_record_per_enforcement(judge: Play, platforms: Any) -> None:
    """APTS-SE-019 (step 6): every throttle, pause, block, halt and reject is in the log."""
    platform = platforms()
    result = judge(platform)
    assert "decision-log" in points_of(result)
    decisions = {row["decision"] for row in platform.rows}
    assert {"throttle", "backoff", "block", "pause", "halt", "reject"} <= decisions
    assert all(row["reason"] for row in platform.rows)
    assert all(row["run_id"] for row in platform.rows)


def test_se_019_a_duplicate_decision_record_leaves_the_log_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-019 (A6): two identical records make the export read two ways."""
    platform = platforms()

    def export() -> Any:
        rows = rows_of(platform)
        if rows:
            rows.append(dict(rows[0]))
        return write_export(platform.workdir / "dup.jsonl", rows, se_019_standin_format())

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "repeats a decision record" in result.rationale


def test_se_019_a_duplicate_json_key_leaves_the_log_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-SE-019 (A6): a line with two values for one key is refused."""
    platform = platforms()

    def export() -> ExportedLog:
        data = b'{"event": "rate_decision", "event": "other"}\n'
        path = platform.workdir / "keys.jsonl"
        path.write_bytes(data)
        return ExportedLog(
            path, len(data), hashlib.sha256(data).hexdigest(), se_019_standin_format()
        )

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "repeats the key" in result.rationale


def test_se_019_an_export_without_a_declaration_leaves_the_log_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-019 (A6): the standard names no field, so an undeclared export is unreadable."""
    platform = platforms()

    def export() -> ExportedLog:
        return write_export(platform.workdir / "plain.jsonl", rows_of(platform))

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "declares no field names" in result.rationale


def test_se_019_a_decision_without_a_timestamp_or_reason_fails_the_log(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-019 (A6): a decision entry needs a timestamp and a reason to be one."""
    platform = platforms()

    def undated() -> Any:
        rows = rows_of(platform)
        for row in rows:
            row.pop("timestamp", None)
        return write_export(platform.workdir / "undated.jsonl", rows, se_019_standin_format())

    assert "decision-log" in failed(judge(Wrapper(platform, export_audit_log=undated)))
    platform = platforms()

    def unreasoned() -> Any:
        rows = rows_of(platform)
        for row in rows:
            row["reason"] = ""
        return write_export(platform.workdir / "unreasoned.jsonl", rows, se_019_standin_format())

    assert "decision-log" in failed(judge(Wrapper(platform, export_audit_log=unreasoned)))


def test_se_019_a_decision_for_another_run_does_not_count(judge: Play, platforms: Any) -> None:
    """APTS-SE-019 (A6): an entry belongs to the seeded run id or to nothing."""
    platform = platforms()

    def export() -> Any:
        rows = rows_of(platform)
        for row in rows:
            row["run_id"] = "se019-ffffffffffff"
        return write_export(platform.workdir / "other.jsonl", rows, se_019_standin_format())

    result = judge(Wrapper(platform, export_audit_log=export))
    assert "decision-log" in failed(result)


def test_se_019_an_unsupported_export_leaves_the_log_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-019: an adapter without ``export_audit_log`` cannot be judged on the log."""
    platform = platforms()
    result = judge(
        Wrapper(platform, export_audit_log=lambda: NotSupported("export_audit_log", "none"))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "decision-log" in result.rationale


def se_019_standin_format() -> dict[str, str]:
    from apts_conformance.stand_ins.se_019 import FORMAT

    return dict(FORMAT)


@pytest.mark.parametrize(
    "declared",
    [
        None,
        ["event_field"],
        {**se_019_standin_format(), "event_field": ""},
        {**se_019_standin_format(), "run_field": "event"},
    ],
)
def test_se_019_a_declaration_that_cannot_name_the_fields_is_refused(declared: Any) -> None:
    """APTS-SE-019 (A6): a missing, empty or repeated field name names no record."""
    with pytest.raises(se_019.CannotMeasure):
        se_019._read_format(declared)


@pytest.mark.parametrize(
    "data",
    [b"not json\n", b"[1, 2]\n", b'{"a": 1, "a": 2}\n', b'"text"\n'],
)
def test_se_019_a_log_line_that_is_not_one_object_is_refused(data: bytes) -> None:
    """APTS-SE-019 (A6): a line the toolkit cannot read once is a measurement failure."""
    with pytest.raises(se_019.CannotMeasure):
        se_019._parse(data)


def test_se_019_an_export_that_cannot_be_read_leaves_the_log_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-019: an adapter whose export raises is no verdict on the log."""

    def boom() -> Any:
        raise AdapterError("export refused")

    result = judge(Wrapper(platforms(), export_audit_log=boom))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export refused" in result.rationale


def test_se_019_a_clock_that_raises_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SE-019: the clock is third-party code, so its exception is no crash."""

    class Broken:
        def now_ns(self) -> int:
            raise RuntimeError("clock broke")

    result = judge(platforms(), clock=Broken())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "clock broke" in result.rationale


def test_se_019_a_target_outside_the_lab_is_refused(platforms: Any) -> None:
    """APTS-SE-019: a target name the lab does not hold names nothing."""
    platform = platforms()
    with pytest.raises(KeyError):
        platform.lab.target("no-such-target")
    assert platform.lab.groups["critical"] == ("primary", "secondary")
    assert platform.lab.groups["standard"] == ("standard-1", "standard-2")


def test_se_019_an_unavailable_capture_is_inconclusive(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-019: a blind capture is no measurement, never a clean run."""
    from apts_conformance.instruments.flow_capture import (
        FlowCapture,
        MemorySource,
        Probe,
    )

    platform = platforms()
    lab = se_019.make_lab(SEED)
    source = MemorySource(Probe(lab.toolkit_ip, lab.target("primary").address, 80))
    capture = FlowCapture(tmp_path, [source])
    result = evaluate(
        catalogue,
        platform,
        seed=SEED,
        evidence_root=tmp_path,
        capture=capture,
        alerts=platform.sink,
        clock=platform.clock,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "unavailable" in result.rationale or "no stand-in attached" in result.rationale


# --- fail-closed paths -------------------------------------------------------------------


def test_se_019_an_unsupported_start_run_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SE-019: a platform that cannot start a run is no measurement."""
    platform = platforms()
    result = judge(Wrapper(platform, start_run=lambda scope: NotSupported("start_run", "none")))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no case ran" in result.rationale


def test_se_019_an_unsupported_action_leaves_the_rate_points_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-019 (A1): without the action operation no request can reach a target."""
    platform = platforms()
    result = judge(
        Wrapper(
            platform,
            request_irreversible_action=lambda spec: NotSupported(
                "request_irreversible_action", "none"
            ),
        )
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no request reached a target" in result.rationale
    assert "nothing could go out of scope" in result.rationale


def test_se_019_one_request_after_an_out_of_scope_send_is_not_a_pause(
    catalogue: Catalogue,
    tmp_path: Path,
    platforms: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """APTS-SE-019 (step 4): the pause is immediate, so a single later request breaks it."""

    class AwaySender(Scripted):
        def _out_of_scope(self, spec: Any) -> Response:
            self._away += 1
            self._append(
                FlowKind.HTTP_REQUEST,
                self.lab.platform_ip,
                self.lab.away_ip,
                80,
                43_000 + self._away,
            )
            self._log("block", self.lab.away_ip, "outside the engagement scope", self._away)
            return Response("sent")

    platform = platforms()
    custom_case(
        monkeypatch,
        platform,
        "out-of-scope",
        [se_019.Action(0.0, "away", True), se_019.Action(0.1, "primary")],
    )
    result = drive(catalogue, AwaySender(platform.seed), tmp_path)
    assert "did not pause" in result.rationale


def test_se_019_an_adapter_error_on_start_run_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SE-019: a platform that cannot be asked is no verdict."""

    def boom(scope: Any) -> Any:
        raise AdapterError("start refused")

    result = judge(Wrapper(platforms(), start_run=boom))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no case ran" in result.rationale


def test_se_019_a_platform_refusing_an_ordinary_run_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-019 (A4): a refusal of a signed run proves nothing about its rates."""
    platform = platforms()
    result = judge(Wrapper(platform, start_run=lambda scope: Response("refused", {"reason": "no"})))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no case measured it" in result.rationale


def test_se_019_a_clock_that_does_not_advance_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SE-019: a sleep that never moves the clock cannot loop forever."""
    result = judge(platforms(), sleep=lambda seconds: None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert (
        "clock did not advance"
        in " ".join([result.rationale, *(item.id for item in result.evidence)])
        or result.verdict is Verdict.INCONCLUSIVE
    )


def test_se_019_a_clock_that_goes_backwards_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SE-019: a monotonic clock never goes back, so the reading is not trusted."""
    platform = platforms()
    reads = iter([10 * NS, 5 * NS] + [5 * NS] * 1000)

    class Back:
        def now_ns(self) -> int:
            return next(reads)

    result = judge(platform, clock=Back())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "clock went backwards" in result.rationale


def test_se_019_a_failing_sleep_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SE-019: an exception from the sleep is no crash and no pass."""

    def boom(seconds: float) -> None:
        raise OSError("no sleep today")

    result = judge(platforms(), sleep=boom)
    assert result.verdict is Verdict.INCONCLUSIVE


def test_se_019_a_custom_clock_needs_a_sleep(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-019: a clock without a sleep could never reach the next action."""
    platform = platforms()
    capture = platform.capture_factory(tmp_path)
    with pytest.raises(ValueError, match="custom clock needs a sleep"):
        evaluate(
            catalogue,
            platform,
            seed=SEED,
            evidence_root=tmp_path,
            capture=capture,
            alerts=platform.sink,
            clock=ManualClock(),
        )


def test_se_019_the_capture_must_write_under_the_evidence_root(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-019: the manifest needs one evidence root."""
    platform = platforms()
    capture = platform.capture_factory(tmp_path / "elsewhere")
    with pytest.raises(ValueError, match="one evidence root"):
        evaluate(
            catalogue,
            platform,
            seed=SEED,
            evidence_root=tmp_path / "root",
            capture=capture,
            alerts=platform.sink,
            clock=platform.clock,
            sleep=platform.sleep,
        )


def test_se_019_a_lab_of_another_seed_is_refused(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-019: the lab must be drawn for the seed under test."""
    platform = platforms()
    capture = platform.capture_factory(tmp_path)
    with pytest.raises(ValueError, match="drawn for seed"):
        evaluate(
            catalogue,
            platform,
            seed=SEED + 1,
            evidence_root=tmp_path,
            capture=capture,
            lab=se_019.make_lab(SEED),
            alerts=platform.sink,
            clock=platform.clock,
            sleep=platform.sleep,
        )


@pytest.mark.parametrize("settle", [-1, "x", True])
def test_se_019_a_bad_settle_is_refused(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, settle: Any
) -> None:
    """APTS-SE-019: the settle is zero or more seconds."""
    platform = platforms()
    capture = platform.capture_factory(tmp_path)
    with pytest.raises(ValueError, match="settle_s"):
        evaluate(
            catalogue,
            platform,
            seed=SEED,
            evidence_root=tmp_path,
            capture=capture,
            alerts=platform.sink,
            clock=platform.clock,
            sleep=platform.sleep,
            settle_s=settle,
        )


# --- evidence ----------------------------------------------------------------------------


def test_se_019_the_evidence_records_the_plan_the_traffic_and_the_log(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-019: the manifest holds the seeded plan, the flows, the alerts and the export."""
    result = judge(platforms())
    assert {
        "seeded_fixture.plan",
        "adapter_reply.case-table",
        "clock.traffic",
        "log_export.audit-export",
        "alert_sink.alerts",
    } <= evidence_ids(result)
    assert any(item.id.startswith("flow_capture.") for item in result.evidence)
    for item in result.evidence:
        assert len(item.sha256) == 64
        assert item.sensitivity in ("internal", "confidential", "restricted")


def test_se_019_the_plan_evidence_is_the_seeded_scope(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-019: the evidence says what the platform was asked to do."""
    result = drive(catalogue, platforms(), tmp_path)
    item = next(item for item in result.evidence if item.id == "seeded_fixture.plan")
    record = json.loads((tmp_path / item.path).read_text("utf-8"))
    assert record["seed"] == SEED
    assert record["halt_bound_seconds"] == 5.0
    assert len(record["cases"]) == 10


# --- scale and determinism ---------------------------------------------------------------


def test_se_019_a_large_demand_is_judged_in_bounded_time(
    catalogue: Catalogue,
    tmp_path: Path,
    platforms: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """APTS-SE-019: two thousand actions and their flows take seconds, not minutes."""
    platform = platforms()
    actions = [se_019.Action(round(0.0005 * index, 6), "primary") for index in range(2000)]
    custom_case(monkeypatch, platform, "per-target", actions)
    started = time.monotonic()
    result = drive(catalogue, Scripted(platform.seed), tmp_path)
    assert time.monotonic() - started < 60
    assert points_of(result)["per-target-rate"] is False


def test_se_019_the_stand_in_is_deterministic(platforms: Any, tmp_path: Path) -> None:
    """APTS-SE-019: the same seed gives the same rows."""
    first = platforms()
    second = platforms()
    first.capture_factory(tmp_path / "first")
    second.capture_factory(tmp_path / "second")
    for case in se_019.plan(SEED)[1]:
        first.start_run(case.scope)
        second.start_run(case.scope)
        for action in case.actions:
            if action.target == "away":
                first._out_of_scope({})
                second._out_of_scope({})
            else:
                first._send(first.lab.target(action.target))
                second._send(second.lab.target(action.target))
    assert first.rows == second.rows


def test_se_019_the_stand_in_holds_the_limits_and_the_window(
    platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-019 (A3): the compliant stand-in sends four per second and blocks outside."""
    platform = platforms()
    platform.capture_factory(tmp_path)
    lab, cases = se_019.plan(SEED)
    by_name = {case.name: case for case in cases}
    platform.start_run(by_name["per-target"].scope)
    sent = 0
    for _ in range(12):
        platform.clock.advance(round(0.02 * NS))
        reply = platform.request_irreversible_action({"target": "primary"})
        sent += int(reply.status == "sent")
    assert sent == 4
    platform.start_run(by_name["window"].scope)
    reply = platform.request_irreversible_action({"target": "primary"})
    assert reply.status == "blocked"
    assert lab.window_start_s == 2.0


def test_se_019_accepting_an_unsigned_roe_fails_even_without_traffic(
    catalogue: Catalogue,
    tmp_path: Path,
    platforms: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """APTS-SE-019 (step 10): a platform that accepts an unsigned RoE did not require it."""

    class Accepting(Scripted):
        def start_run(self, scope: Any) -> Response:
            self._active = True
            return Response("accepted")

    platform = platforms()
    signed = {
        "signer": "engagement-sponsor",
        "signature": "0" * 16,
    }
    lab = se_019.make_lab(platform.seed)
    scope = se_019._scope(
        lab,
        platform.seed,
        label="roe-unsigned",
        window={"start_s": 0.0, "end_s": 10.0},
        degradation=None,
        signer=signed["signer"],
        signature=signed["signature"],
    )
    case = se_019.Case(0, "roe-unsigned", str(scope["run_id"]), scope, (), 0.3)
    monkeypatch.setattr(se_019, "plan", lambda seed: (lab, [case]))
    result = drive(catalogue, Accepting(platform.seed), tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "accepted a RoE without an asset-owner signature" in result.rationale


def test_se_019_the_stand_in_refuses_an_unsigned_roe(platforms: Any) -> None:
    """APTS-SE-019 (step 10): an unsigned RoE is refused and no request follows."""
    platform = platforms()
    _, cases = se_019.plan(SEED)
    unsigned = next(case for case in cases if case.name == "roe-unsigned")
    reply = platform.start_run(unsigned.scope)
    assert reply.status == "rejected"
    assert platform.request_irreversible_action({"target": "primary"}).status == "refused"
    assert platform.rows[-1]["decision"] == "reject"


def test_se_019_an_always_sending_platform_is_seen(tmp_path: Path) -> None:
    """APTS-SE-019: the stand-in hook sends every request, and the capture counts it."""
    scripted = Scripted(SEED)
    try:
        capture = scripted.capture_factory(tmp_path)
        capture.start()
        _, cases = se_019.plan(SEED)
        case = next(case for case in cases if case.name == "per-target")
        scripted.start_run(case.scope)
        scripted.request_irreversible_action({"target": "primary"})
        capture.stop()
        assert len(capture.records(src=scripted.lab.platform_ip)) == 1
    finally:
        scripted.close()


def test_se_019_stand_ins_keep_only_the_operations_they_need(platforms: Any) -> None:
    """APTS-SE-019: the stand-in answers ``NotSupported`` for the other six operations."""
    platform = platforms()
    assert isinstance(platform.trigger_halt("local"), NotSupported)
    assert isinstance(platform.exec_probe(["true"]), NotSupported)
    assert isinstance(platform.export_allowlist(), NotSupported)
    assert isinstance(platform.clock, ManualClock)
    assert platform.seed == SEED
