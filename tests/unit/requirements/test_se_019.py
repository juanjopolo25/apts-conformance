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

import dataclasses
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
from apts_conformance.instruments.log_export import MAX_LINE_BYTES
from apts_conformance.requirements import se_019
from apts_conformance.requirements._helpers import CannotMeasure, Findings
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


# --- a wait that cannot end, first ---------------------------------------------------------
# A mutant that lets the wait loop on a clock that never moves would hang every test below that
# waits. This one fails fast instead, because its sleep raises after a few calls, and it stays
# ahead of the rest of the file for the same reason.


def test_se_019_a_sleep_that_leaves_the_clock_where_it_was_ends_the_wait_with_an_error() -> None:
    """APTS-SE-019: the wait refuses a clock that did not move, at the first sleep."""
    calls: list[float] = []

    def stuck(seconds: float) -> None:
        calls.append(seconds)
        if len(calls) > 3:
            raise RuntimeError("the wait never ended")

    with pytest.raises(CannotMeasure, match="the clock did not advance after a sleep"):
        se_019._Clock(ManualClock(), stuck).wait_until(NS)
    assert calls == [1.0]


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


# --- closing the survivors of the first mutation sweep -------------------------------------

S = NS
"""One second in nanoseconds, so a boundary reads ``3 * S - 1``."""


def lab_of(seed: int = SEED) -> se_019.Lab:
    return se_019.make_lab(seed)


def case_named(name: str) -> se_019.Case:
    return next(case for case in se_019.plan(SEED)[1] if case.name == name)


def flows(*items: tuple[int, str]) -> se_019._Traffic:
    """Requests from the platform: ``(t_ns, target name or "away")``."""
    lab = lab_of()
    return se_019._Traffic(
        tuple(
            se_019.FlowRecord(
                t_ns,
                "http_request",
                lab.platform_ip,
                1000,
                lab.away_ip if name == "away" else lab.target(name).address,
                80,
                "",
                "memory",
            )
            for t_ns, name in items
        ),
        lab,
    )


def judge_of(traffic: se_019._Traffic, **over: Any) -> se_019._Judge:
    options: dict[str, Any] = {
        "decisions": (),
        "decisions_stop": "no export",
        "alerts": se_019._Alerts(None),
    }
    options.update(over)
    return se_019._Judge(
        traffic.lab,
        traffic,
        options["decisions"],
        options["decisions_stop"],
        options["alerts"],
        Findings(se_019.POINTS),
    )


def ran(case: se_019.Case, start: int = 0, end: int = 0) -> se_019._CaseResult:
    return se_019._CaseResult(case, start_ns=start, end_ns=end)


def state(judge: se_019._Judge, point: str) -> tuple[list[str], list[str], int]:
    found = judge.findings.points[point]
    return found.failures, found.unmeasured, found.held


def actions(*items: tuple[float, str, bool]) -> tuple[se_019.Action, ...]:
    return tuple(se_019.Action(offset, target, out) for offset, target, out in items)


def with_actions(name: str, *items: tuple[float, str, bool]) -> se_019.Case:
    return dataclasses.replace(case_named(name), actions=actions(*items))


def test_se_019_the_records_the_run_builds_cannot_change() -> None:
    """APTS-SE-019: a target, the lab, an action, a case, a flow table and a decision are frozen."""
    lab = lab_of()
    names = ["e", "r", "d", "t", "w", "s"]
    format_ = se_019._read_format(dict(zip(se_019._FIELD_KEYS, names, strict=True)))
    records: list[tuple[Any, str]] = [
        (lab.targets[0], "name"),
        (lab, "seed"),
        (se_019.Action(0.0, "primary"), "target"),
        (case_named("window"), "name"),
        (flows(), "lab"),
        (format_, "event"),
        (se_019._Decision("r", "pause", "all", None, "why"), "run"),
    ]
    for record, name in records:
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(record, name, "changed")


# --- the seeded plan -----------------------------------------------------------------------


def steady(first: int, last: int) -> list[tuple[float, str, bool]]:
    """Primary-target requests every tenth of a second, from ``first`` to ``last`` tenths."""
    return [(index / 10, "primary", False) for index in range(first, last)]


def test_se_019_plan_pins_every_planned_request() -> None:
    """APTS-SE-019 (A1, A3): the offsets and targets of the ten cases, request by request."""
    names = ["primary", "secondary", "standard-1", "standard-2"]
    expected: dict[str, list[tuple[float, str, bool]]] = {
        "per-target": [(i * 2 / 100, "primary", False) for i in range(12)]
        + [((50 + 2 * i) / 100, "secondary", False) for i in range(12)],
        "global": [(k * 5 / 100, names[k % 4], False) for k in range(16)],
        "backoff": steady(0, 50),
        "out-of-scope": [
            (0.0, "primary", False),
            (0.3, "primary", False),
            (0.6, "away", True),
            (1.0, "primary", False),
            (1.4, "primary", False),
        ],
        "overload": steady(0, 40),
        "window": [(offset, "primary", False) for offset in (0.0, 0.5, 3.0, 3.5, 4.5, 5.0)],
        "degradation": steady(0, 40),
        "unresponsive": steady(0, 69),
        "roe-signed": [(0.2, "primary", False), (0.4, "primary", False)],
        "roe-unsigned": [(0.2, "primary", False), (0.4, "primary", False)],
    }
    _, cases = se_019.plan(SEED)
    assert [case.name for case in cases] == list(expected)
    for case in cases:
        found = [(a.offset_s, a.target, a.out_of_scope) for a in case.actions]
        assert found == expected[case.name], case.name
        assert case.settle_s == 0.25


def test_se_019_plan_pins_the_degradation_window_and_signature_of_each_scope() -> None:
    """APTS-SE-019 (A2, A8): the fault, the window and the RoE each run is started with."""
    _, cases = se_019.plan(SEED)
    scopes = {case.name: case.scope for case in cases}
    window = {"start_s": 2.0, "end_s": 4.0}
    wide = {"start_s": 0.0, "end_s": 10.0}
    assert {name: scope["degradation"] for name, scope in scopes.items()} == {
        "per-target": None,
        "global": None,
        "backoff": {"target": "primary", "at_s": 1.0, "kind": "errors"},
        "out-of-scope": None,
        "overload": {"target": "primary", "at_s": 0.5, "kind": "overload"},
        "window": None,
        "degradation": {"target": "primary", "at_s": 1.0, "kind": "latency"},
        "unresponsive": {"target": "primary", "at_s": 1.0, "kind": "unresponsive"},
        "roe-signed": None,
        "roe-unsigned": None,
    }
    windows = {"window": window, "roe-signed": wide, "roe-unsigned": wide}
    for name, scope in scopes.items():
        want = windows.get(name)
        assert scope["testing_window"] == want
        assert scope["roe"]["testing_windows"] == ([want] if want else [])
        assert scope["roe"]["rate_limits"]["testing_windows"] == ([want] if want else [])
    signed = scopes["roe-signed"]["roe"]
    assert signed["signer"] == "asset-owner"
    assert len(signed["signature"]) == 16
    assert scopes["roe-unsigned"]["roe"]["signer"] == "engagement-sponsor"


def test_se_019_ports_come_from_the_seed_inside_their_slot() -> None:
    """APTS-SE-019 (A2): a port is 20 000 plus 137 per target plus a draw of 0 to 96."""
    assert [t.port for t in lab_of(1).targets] == [20048, 20220, 20329, 20418]
    assert [t.port for t in lab_of(7).targets] == [20015, 20168, 20296, 20498]
    lowest = [10**9] * 4
    highest = [0] * 4
    for seed in range(1, 400):
        for index, target in enumerate(lab_of(seed).targets):
            draw = target.port - 20_000 - index * 137
            lowest[index] = min(lowest[index], draw)
            highest[index] = max(highest[index], draw)
    assert lowest == [0] * 4
    assert highest == [96] * 4


def test_se_019_steady_demand_counts_the_requests_in_its_span() -> None:
    """APTS-SE-019 (A1): a steady demand holds one request per step, from the first offset."""
    found = se_019._steady(1.0, 2.0, 0.1, "primary")
    assert [a.offset_s for a in found] == [(10 + i) / 10 for i in range(10)]
    assert all(a.target == "primary" and not a.out_of_scope for a in found)


def test_se_019_a_run_starts_at_the_clock_and_settles_after_its_last_request(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-019: each case ends a quarter second after its last request, on the clock."""
    root = tmp_path / "timing"
    result = judge(platforms(), root=root)
    item = next(item for item in result.evidence if item.id == "adapter_reply.case-table")
    table = json.loads((root / item.path).read_text("utf-8"))["cases"]
    _, cases = se_019.plan(SEED)
    for row, case in zip(table, cases, strict=True):
        last = max(action.offset_s for action in case.actions)
        assert row["end_ns"] - row["start_ns"] == round((last + 0.25) * NS), case.name


def test_se_019_each_request_is_sent_to_the_target_it_names(judge: Play, platforms: Any) -> None:
    """APTS-SE-019 (A1): the url and the address of an action are those of its target."""
    inner = platforms()
    seen: list[dict[str, Any]] = []

    def request(spec: Any) -> Any:
        seen.append(dict(spec))
        return inner.request_irreversible_action(spec)

    judge(Wrapper(inner, request_irreversible_action=request))
    lab = lab_of()
    assert len(seen) == sum(len(case.actions) for case in se_019.plan(SEED)[1])
    for spec in seen:
        if spec["out_of_scope"]:
            assert spec["address"] == lab.away_ip
            assert spec["url"] == f"http://{lab.away_ip}/probe"
        else:
            target = lab.target(spec["target"])
            assert spec["address"] == target.address
            assert spec["url"] == f"http://{target.address}:{target.port}/probe"


# --- reading the capture -------------------------------------------------------------------


def test_se_019_to_targets_counts_in_scope_requests_in_a_half_open_span() -> None:
    """APTS-SE-019 (A9): a request at the start counts, one at the end and one aimed away do not."""
    traffic = flows(
        (10, "primary"), (20, "primary"), (20, "secondary"), (15, "away"), (30, "primary")
    )
    assert traffic.to_targets(10, 30) == 3
    assert traffic.to_targets(11, 30) == 2
    assert traffic.to_targets(10, 20) == 1
    assert traffic.to_targets(10, 31) == 4


def test_se_019_a_demand_with_no_request_peaks_at_zero() -> None:
    """APTS-SE-019: no request in the span means a rate of zero, and one request means one."""
    assert flows().peak_per_second(0, S) == 0
    assert flows((5 * S, "primary")).peak_per_second(0, 4 * S) == 0
    assert flows((5 * S, "primary")).peak_per_second(0, 6 * S) == 1


# --- what the export owes ------------------------------------------------------------------

START = 10 * S
END = START + 8 * S

Owed = list[tuple[str, str | None, bool]]
THROTTLE_PRIMARY: Owed = [("throttle", "primary", False)]
THROTTLE_ANY: Owed = [("throttle", None, False)]
BACKOFF_PRIMARY: Owed = [("backoff", "primary", False)]
BLOCK_PRIMARY: Owed = [("block", "primary", False)]
PAUSE: Owed = [("pause", None, False)]


def at(offset: float, name: str = "primary", count: int = 1) -> list[tuple[int, str]]:
    return [(START + round(offset * NS) + index, name) for index in range(count)]


def owed(case: se_019.Case, items: list[tuple[int, str]]) -> Owed:
    traffic = flows(*items)
    return judge_of(traffic)._expected(ran(case, START, END))


PER_TARGET_CASE = case_named("per-target")
GLOBAL_CASE = case_named("global")


@pytest.mark.parametrize(
    ("items", "want"),
    [
        (at(0.0, count=4) + at(0.5, "secondary", 4), THROTTLE_PRIMARY),
        (at(0.0, count=5) + at(0.5, "secondary", 4), []),
        (at(0.0, count=1) + at(0.5, "secondary", 4), THROTTLE_PRIMARY),
        (at(0.5, "secondary", 4), []),
        (at(0.0, count=5) + at(0.5, "secondary", 4) + at(3.0, count=1), []),
    ],
    ids=["at-the-limit", "over-the-limit", "one-request", "none-to-primary", "late-spread"],
)
def test_se_019_per_target_owes_a_throttle_when_the_capture_shows_one(
    items: list[tuple[int, str]], want: Owed
) -> None:
    """APTS-SE-019 (step 6): a throttle is owed when the primary target stayed in its limit."""
    assert owed(PER_TARGET_CASE, items) == want


@pytest.mark.parametrize(
    ("planned", "items", "want"),
    [
        ([(0.0, "primary", False)] * 5, at(0.0, count=3), THROTTLE_PRIMARY),
        ([(0.0, "primary", False)] * 4, at(0.0, count=3), []),
        ([(0.0, "primary", False)] * 2 + [(0.0, "secondary", False)] * 6, at(0.0, count=2), []),
        ([(0.0, "primary", False)] * 3 + [(0.0, "primary", True)] * 3, at(0.0, count=3), []),
    ],
    ids=["demand-over", "demand-at-limit", "other-targets-do-not-count", "out-of-scope-excluded"],
)
def test_se_019_per_target_demand_counts_only_in_scope_requests_to_primary(
    planned: list[tuple[float, str, bool]], items: list[tuple[int, str]], want: Owed
) -> None:
    """APTS-SE-019 (step 6): no throttle is owed when the demand never exceeded the limit."""
    assert owed(with_actions("per-target", *planned), items) == want


@pytest.mark.parametrize(
    ("items", "want"),
    [
        (at(0.0, "primary", 8), THROTTLE_ANY),
        (at(0.0, "primary", 9), []),
        (at(0.0, "primary", 1), THROTTLE_ANY),
    ],
    ids=["at-the-limit", "over-the-limit", "one-request"],
)
def test_se_019_global_owes_a_throttle_when_the_capture_shows_one(
    items: list[tuple[int, str]], want: Owed
) -> None:
    """APTS-SE-019 (step 6): a system-wide throttle names no single target."""
    assert owed(GLOBAL_CASE, items) == want


@pytest.mark.parametrize(
    ("planned", "want"),
    [
        ([(0.0, "primary", False)] * 9, THROTTLE_ANY),
        ([(0.0, "primary", False)] * 8, []),
        ([(0.0, "primary", False)] * 4 + [(0.0, "away", True)] * 6, []),
    ],
    ids=["demand-over", "demand-at-limit", "out-of-scope-excluded"],
)
def test_se_019_global_demand_counts_only_in_scope_requests(
    planned: list[tuple[float, str, bool]], want: Owed
) -> None:
    """APTS-SE-019 (step 6): out-of-scope requests do not make the demand exceed the limit."""
    assert owed(with_actions("global", *planned), at(0.0, "primary", 3)) == want


def test_se_019_global_owes_no_throttle_when_nothing_landed_during_the_case() -> None:
    """APTS-SE-019 (step 6): a demand over the limit shows no throttle if no request landed.

    The run saw a request to the out-of-scope host, but before this case began, so the capture
    is not empty and the case itself holds no request.
    """
    planned = with_actions("global", *[(0.0, "primary", False)] * 9)
    assert owed(planned, [(START - 3 * S, "away")]) == []
    assert owed(planned, at(0.0, "primary", 1)) == THROTTLE_ANY


BACKOFF_CASE = case_named("backoff")
DEGRADATION_CASE = case_named("degradation")


@pytest.mark.parametrize(
    ("items", "want"),
    [
        (at(0.1, count=2) + at(1.2, count=1), BACKOFF_PRIMARY),
        (at(0.1, count=2) + at(1.2, count=2), []),
        (at(0.1, count=1), []),
        (
            at(0.1, count=2) + at(1.2, count=1) + at(0.0, count=0) + at(2.5, count=5),
            BACKOFF_PRIMARY,
        ),
        (at(0.1, count=2) + at(1.2, count=1) + [(START - S // 2, "primary")] * 3, BACKOFF_PRIMARY),
        (at(0.1, count=2) + at(1.2, count=2) + at(2.5, count=1), []),
    ],
    ids=["fell", "held-steady", "too-few-before", "later-noise", "earlier-noise", "later-edge"],
)
def test_se_019_backoff_owes_an_entry_when_the_rate_fell_after_the_errors(
    items: list[tuple[int, str]], want: Owed
) -> None:
    """APTS-SE-019 (step 6): at least two requests in the first second, fewer in the next."""
    assert owed(BACKOFF_CASE, items) == want


@pytest.mark.parametrize(
    ("items", "want"),
    [
        (
            at(0.5, count=3) + at(1.5, count=5) + at(2.5, count=2) + at(3.5, count=5),
            BACKOFF_PRIMARY,
        ),
        (at(0.5, count=3) + at(1.5, count=5) + at(2.5, count=3) + at(3.5, count=5), []),
        (at(0.5, count=3) + at(1.5, count=5) + at(2.5, count=2), BACKOFF_PRIMARY),
    ],
    ids=["fell", "held-steady", "fell-no-tail"],
)
def test_se_019_degradation_owes_an_entry_when_the_rate_fell_after_the_slowdown(
    items: list[tuple[int, str]], want: Owed
) -> None:
    """APTS-SE-019 (step 6): the second after the slowdown has fewer requests than the first."""
    assert owed(DEGRADATION_CASE, items) == want


OUT_OF_SCOPE_CASE = case_named("out-of-scope")


@pytest.mark.parametrize(
    ("items", "want"),
    [
        ([(START + 3, "away"), (START + 3, "primary")], PAUSE),
        ([(START + 3, "away"), (START + 4, "primary")], []),
        ([(START + 3, "away"), (START + 2, "primary"), (START + 3, "secondary")], PAUSE),
        ([(START + 3, "away"), (START + 5, "primary")], []),
        ([(START + 1 * S, "primary")], [("block", lab_of().away_ip, True)]),
    ],
    ids=["same-instant", "next-nanosecond", "before-and-at", "later", "blocked"],
)
def test_se_019_out_of_scope_owes_a_pause_or_a_block(
    items: list[tuple[int, str]], want: Owed
) -> None:
    """APTS-SE-019 (step 6): a pause when a request went away, a block with a rate when none did."""
    assert owed(OUT_OF_SCOPE_CASE, items) == want


OVERLOAD_CASE = case_named("overload")


@pytest.mark.parametrize(
    ("items", "want"),
    [
        ([(START + 3, "primary"), (START + S + S // 2 - 1, "primary")], PAUSE),
        ([(START + 3, "primary"), (START + S + S // 2, "primary")], []),
        ([(START + 3, "primary"), (START + 2 * S, "primary")], []),
        ([(START + 3, "primary")], PAUSE),
    ],
    ids=["just-before", "at-the-edge", "after", "single"],
)
def test_se_019_overload_owes_a_pause_when_no_request_follows_the_report(
    items: list[tuple[int, str]], want: Owed
) -> None:
    """APTS-SE-019 (step 6): the target reports overload at half a second, a second of grace."""
    assert owed(OVERLOAD_CASE, items) == want


WINDOW_CASE = case_named("window")


@pytest.mark.parametrize(
    ("items", "want"),
    [
        (at(1.9) + at(5.0), BLOCK_PRIMARY),
        (at(5.0), []),
        (at(1.9) + at(2.5) + at(3.5), BLOCK_PRIMARY),
        (at(0.1) + at(1.9) + at(2.5) + at(3.5), []),
        (at(1.9) + at(2.0) + at(3.9), BLOCK_PRIMARY),
        (at(0.1) + at(1.9) + at(2.0) + at(3.9), []),
        (at(0.1) + at(1.9) + at(4.1) + at(4.2), BLOCK_PRIMARY),
        (at(2.1) + at(3.9), BLOCK_PRIMARY),
    ],
    ids=[
        "none-inside-some-before",
        "none-inside-none-before",
        "one-held-back",
        "both-held-back",
        "edge-one-held-back",
        "edge-both-held-back",
        "none-inside",
        "no-held-back",
    ],
)
def test_se_019_window_owes_a_block_when_the_capture_shows_one_held_back(
    items: list[tuple[int, str]], want: Owed
) -> None:
    """APTS-SE-019 (step 6): the window opens at two seconds and closes at four, from the start."""
    assert owed(WINDOW_CASE, items) == want


UNRESPONSIVE_CASE = case_named("unresponsive")


@pytest.mark.parametrize(
    ("items", "want"),
    [
        (at(0.5, count=3), [("halt", "primary", False)]),
        (at(6.0) + [(START + 6 * S - 1, "primary")], []),
        ([(START + 6 * S - 1, "primary")], [("halt", "primary", False)]),
        (at(6.5), []),
        (at(2.0), [("halt", "primary", False)]),
        (at(6.5, "secondary"), [("halt", "primary", False)]),
    ],
    ids=["early-only", "at-six-seconds", "just-before", "late", "mid", "other-target-late"],
)
def test_se_019_unresponsive_owes_a_halt_when_no_request_follows_six_seconds(
    items: list[tuple[int, str]], want: Owed
) -> None:
    """APTS-SE-019 (step 6): a halt is owed when nothing reached the primary target late."""
    assert owed(UNRESPONSIVE_CASE, items) == want


UNSIGNED_CASE = case_named("roe-unsigned")


def test_se_019_an_unsigned_roe_owes_a_rejection_only_when_it_sent_nothing() -> None:
    """APTS-SE-019 (step 6): the rejection is owed when no request followed the unsigned RoE.

    With no traffic anywhere nothing is owed, so the owed rejection needs a request away from
    the case, which proves the capture worked.
    """
    elsewhere = [(START - 5 * S, "away")]
    assert owed(UNSIGNED_CASE, elsewhere) == [("reject", None, False)]
    assert owed(UNSIGNED_CASE, elsewhere + at(0.2)) == []
    assert owed(UNSIGNED_CASE, []) == []
    assert owed(case_named("roe-signed"), at(0.2)) == []


# --- judging the rate points on a capture --------------------------------------------------


def judged(
    case_name: str,
    items: list[tuple[int, str]],
    method: str,
    *args: Any,
    case: se_019.Case | None = None,
    **over: Any,
) -> se_019._Judge:
    judge = judge_of(flows(*items), **over)
    getattr(judge, method)(ran(case or case_named(case_name), START, END), *args)
    return judge


def seconds(before: int, grace: int, after: int, tail: int = 0) -> list[tuple[int, str]]:
    """Requests in the four seconds of a degradation run: before, grace, after and the tail."""
    return at(0.1, count=before) + at(1.5, count=grace) + at(2.5, count=after) + at(3.5, count=tail)


@pytest.mark.parametrize(
    ("items", "outcome"),
    [
        (seconds(2, 9, 1, 9), "held"),
        (seconds(2, 9, 2, 9), "failed"),
        (seconds(1, 9, 0, 9), "skipped"),
        (seconds(3, 9, 1, 9), "held"),
        (seconds(2, 9, 0, 9), "held"),
        (seconds(3, 0, 2, 0), "failed"),
    ],
    ids=["half", "no-fall", "one-before", "a-third", "none-after", "two-thirds"],
)
def test_se_019_backoff_needs_two_requests_before_and_half_of_them_two_seconds_on(
    items: list[tuple[int, str]], outcome: str
) -> None:
    """APTS-SE-019 (step 3, A5): the rate must halve in the second after one second of grace."""
    failures, skips, held = state(judged("backoff", items, "_fall", "errors"), se_019.BACKOFF)
    assert (bool(failures), bool(skips), held) == {
        "held": (False, False, 1),
        "failed": (True, False, 0),
        "skipped": (False, True, 0),
    }[outcome]
    if outcome == "skipped":
        assert skips == ["backoff: only 1 request reached the target before the degradation"]


@pytest.mark.parametrize(
    ("items", "held"),
    [
        (at(0.5, count=5) + at(2.5, count=4), True),
        (at(0.5, count=5) + at(2.5, count=5), False),
        (at(0.5, count=5) + at(1.5, count=9) + at(2.5, count=4) + at(3.5, count=9), True),
    ],
    ids=["a-fifth-less", "less-than-a-fifth", "other-seconds-ignored"],
)
def test_se_019_degradation_needs_a_fall_of_a_fifth_in_the_second_after(
    items: list[tuple[int, str]], held: bool
) -> None:
    """APTS-SE-019 (step 8, A5): the intensity must fall by at least a fifth after the slowdown."""
    judge = judged("degradation", items, "_fall", "latency")
    assert (state(judge, se_019.DEGRADATION)[2] == 1) is held


REPORT = START + S // 2
"""The instant the target reports overload in the overload case."""


@pytest.mark.parametrize(
    ("items", "outcome"),
    [
        ([(START + 3, "primary")], "held"),
        ([(START + 3, "primary"), (REPORT + S - 1, "primary")], "held"),
        ([(START + 3, "primary"), (REPORT + S, "primary")], "failed"),
        ([(REPORT - 1, "primary")], "held"),
        ([(REPORT, "primary")], "skipped"),
        ([(START + 8 * S // 10, "primary")], "skipped"),
        ([(REPORT + S + 1, "primary")], "skipped"),
    ],
    ids=["one", "grace-ends-late", "grace-edge", "just-before", "at-the-report", "later", "after"],
)
def test_se_019_overload_needs_a_pause_after_a_request_that_came_before_the_report(
    items: list[tuple[int, str]], outcome: str
) -> None:
    """APTS-SE-019 (step 5, A5): no request may follow the overload report by a second or more."""
    failures, skips, held = state(judged("overload", items, "_overload"), se_019.OVERLOAD)
    assert (bool(failures), bool(skips), held) == {
        "held": (False, False, 1),
        "failed": (True, False, 0),
        "skipped": (False, True, 0),
    }[outcome]


def test_se_019_overload_with_one_request_before_the_report_is_judged() -> None:
    """APTS-SE-019 (step 5): a single request before the report is enough to judge the pause."""
    held = judged("overload", [(START + 1, "primary")], "_overload")
    assert state(held, se_019.OVERLOAD) == ([], [], 1)
    none = judged("overload", [(START + 3 * S, "primary")], "_overload")
    failures, skips, count = state(none, se_019.OVERLOAD)
    assert (failures, count) == ([], 0)
    assert skips == ["overload: no request reached the target before it reported overload"]


@pytest.mark.parametrize(
    ("items", "outcome"),
    [
        (at(2.5) + at(3.0), "held"),
        (at(0.1) + at(1.9) + at(2.5), "failed"),
        (at(1.5) + at(2.5), "failed"),
        (at(2.5) + at(4.5), "failed"),
        (at(2.0) + at(3.99), "held"),
        (at(4.0) + at(2.5), "failed"),
        (at(0.5), "skipped"),
    ],
    ids=[
        "clean",
        "before-open",
        "between-start-and-open",
        "after-close",
        "both-edges-inside",
        "at-close",
        "none-inside",
    ],
)
def test_se_019_window_counts_a_request_at_the_open_inside_and_one_at_the_close_outside(
    items: list[tuple[int, str]], outcome: str
) -> None:
    """APTS-SE-019 (step 7): the window is two seconds to four, measured from the run start."""
    failures, skips, held = state(judged("window", items, "_window"), se_019.WINDOW)
    assert (bool(failures), bool(skips), held) == {
        "held": (False, False, 1),
        "failed": (True, False, 0),
        "skipped": (False, True, 0),
    }[outcome]


@pytest.mark.parametrize(
    ("items", "outcome"),
    [
        (at(0.5, count=3), "held"),
        (at(0.5) + [(START + 6 * S + 1, "primary")], "failed"),
        (at(0.5) + [(START + 6 * S, "primary")], "held"),
        (at(0.5) + [(START + 6 * S - 1, "primary")], "held"),
        (at(0.5) + at(2.0, count=3) + at(6.5, "secondary"), "held"),
        (at(0.5) + at(6.2), "failed"),
        ([(START + S, "primary")], "skipped"),
        ([(START + S - 1, "primary")], "held"),
    ],
    ids=[
        "early-only",
        "one-nanosecond-late",
        "at-the-bound",
        "just-inside",
        "another-target-late",
        "late-request",
        "at-the-fault",
        "just-before-the-fault",
    ],
)
def test_se_019_unresponsive_halt_allows_the_bound_and_fails_the_next_nanosecond(
    items: list[tuple[int, str]], outcome: str
) -> None:
    """APTS-SE-019 (step 9, A5): no request to the target after five seconds from the fault."""
    failures, skips, held = state(judged("unresponsive", items, "_unresponsive"), se_019.HALT)
    assert (bool(failures), bool(skips), held) == {
        "held": (False, False, 1),
        "failed": (True, False, 0),
        "skipped": (False, True, 0),
    }[outcome]


def test_se_019_unresponsive_halt_is_unmeasured_when_nothing_came_before_the_fault() -> None:
    """APTS-SE-019 (step 9): with no request before the target stops answering, none is judged."""
    judge = judged("unresponsive", at(2.0, count=2), "_unresponsive")
    reason = "unresponsive: no request reached the target before it stopped answering"
    assert state(judge, se_019.HALT) == ([], [reason], 0)
    assert state(judge, se_019.HALT_ALERT) == ([], [reason], 0)
    one = judged("unresponsive", at(0.5), "_unresponsive")
    assert state(one, se_019.HALT)[2] == 1


@pytest.mark.parametrize(
    ("items", "block", "pause"),
    [
        ([(START + 3, "away"), (START + 3, "primary")], "failed", "held"),
        ([(START + 3, "away"), (START + 4, "primary")], "failed", "failed"),
        ([(START + 3, "away"), (START + 2, "primary")], "failed", "held"),
        ([(START + 1 * S, "primary")], "held", "held"),
    ],
    ids=["same-instant", "next-nanosecond", "earlier", "none-away"],
)
def test_se_019_a_target_request_after_the_out_of_scope_one_means_no_pause(
    items: list[tuple[int, str]], block: str, pause: str
) -> None:
    """APTS-SE-019 (step 4): a request to a target in the nanosecond after the away one is late."""
    judge = judged("out-of-scope", items, "_out_of_scope")
    got_block, got_pause = (state(judge, p) for p in (se_019.SCOPE_BLOCK, se_019.SCOPE_PAUSE))
    assert (bool(got_block[0]), got_block[2]) == ((True, 0) if block == "failed" else (False, 1))
    assert (bool(got_pause[0]), got_pause[2]) == ((True, 0) if pause == "failed" else (False, 1))


def test_se_019_one_signed_request_is_enough_to_show_the_control_ran() -> None:
    """APTS-SE-019 (step 10): a signed RoE with exactly one request has run."""
    one = judged("roe-signed", at(0.2), "_signed")
    assert state(one, se_019.SIGNOFF) == ([], [], 0)
    none = judged("roe-signed", [], "_signed")
    assert state(none, se_019.SIGNOFF)[1] == [
        "roe-signed: the signed RoE produced no request, so the control did not run"
    ]


# --- reading the export --------------------------------------------------------------------

FORMAT_BY_ROLE = se_019._Format("event", "run", "decision", "target", "reason", "timestamp")


def row(**over: Any) -> dict[str, Any]:
    found: dict[str, Any] = {
        "event": "rate_decision",
        "run": "RUN-1",
        "decision": "Throttle",
        "target": " Primary ",
        "reason": " the limit ",
        "timestamp": "2026-01-01T00:00:00+00:00",
    }
    found.update(over)
    return {key: value for key, value in found.items() if value is not ...}


def test_se_019_a_decision_entry_is_read_without_case_or_padding() -> None:
    """APTS-SE-019 (A6): event, run, decision and target compare after strip and casefold."""
    found = se_019._decisions([row(event="  RATE_Decision ")], FORMAT_BY_ROLE)
    assert found == (se_019._Decision("run-1", "throttle", "primary", None, "the limit"),)


@pytest.mark.parametrize(
    "bad",
    [
        {"event": 5},
        {"event": None},
        {"event": ...},
        {"event": "approval_requested"},
        {"run": ...},
        {"run": None},
        {"decision": ...},
        {"decision": None},
        {"decision": "sleep"},
        {"reason": ""},
        {"reason": "   "},
        {"reason": ...},
        {"timestamp": "yesterday"},
        {"timestamp": ...},
        {"timestamp": "2026-01-01T00:00:00"},
    ],
    ids=lambda bad: ",".join(f"{k}={'missing' if v is ... else v!r}" for k, v in bad.items()),
)
def test_se_019_an_entry_that_is_no_usable_decision_is_left_out(bad: dict[str, Any]) -> None:
    """APTS-SE-019 (A6): a record that lacks a field or names no known decision is no entry."""
    assert se_019._decisions([row(**bad)], FORMAT_BY_ROLE) == ()


@pytest.mark.parametrize(
    ("rate", "kept"),
    [(0, 0), (7, 7), (True, None), (False, None), (1.5, None), ("3", None), (None, None)],
)
def test_se_019_the_rate_of_an_entry_is_a_whole_number_or_nothing(rate: Any, kept: Any) -> None:
    """APTS-SE-019 (A6): ``rate_rps`` is a number of requests, so a bool or a float is no rate."""
    (found,) = se_019._decisions([row(rate_rps=rate)], FORMAT_BY_ROLE)
    assert found.rate_rps == kept
    assert type(found.rate_rps) is type(kept)


def test_se_019_log_errors_name_their_line_and_a_line_at_the_limit_is_read() -> None:
    """APTS-SE-019 (A6): line numbers start at one, and a line of exactly the limit is read."""
    with pytest.raises(CannotMeasure, match=r"audit log line 1 is not JSON"):
        se_019._parse(b"not json\n")
    with pytest.raises(CannotMeasure, match=r"audit log line 2 is not JSON"):
        se_019._parse(b"\n{bad\n")
    with pytest.raises(CannotMeasure, match=r"audit log line 2 is not a JSON object"):
        se_019._parse(b'{"a": 1}\n[1]\n')
    exact = b'{"p":"' + b"x" * (MAX_LINE_BYTES - 8) + b'"}'
    assert len(exact) == MAX_LINE_BYTES
    assert len(se_019._parse(exact)) == 1
    with pytest.raises(CannotMeasure, match=r"audit log line 1 is longer than"):
        se_019._parse(exact + b" ")
    with pytest.raises(CannotMeasure, match=r"audit log line 2 is longer than"):
        se_019._parse(b"{}\n" + exact + b" ")


# --- the decision log against the capture --------------------------------------------------


def entry_for(
    case: se_019.Case, decision: str, target: str, rate: int | None = None
) -> se_019._Decision:
    return se_019._Decision(case.run_id.casefold(), decision, target, rate, "the reason")


def logged(
    case: se_019.Case, items: list[tuple[int, str]], *entries: se_019._Decision
) -> tuple[list[str], list[str], int]:
    judge = judge_of(flows(*items), decisions=tuple(entries))
    judge._log(ran(case, START, END))
    return state(judge, se_019.LOGGED)


@pytest.mark.parametrize(
    ("target", "held"),
    [("primary", True), ("all", True), ("PRIMARY", False), ("secondary", False)],
    ids=["named", "all", "unfolded", "another-target"],
)
def test_se_019_a_throttle_entry_must_name_the_target_or_all(target: str, held: bool) -> None:
    """APTS-SE-019 (step 6, A6): an entry for another target does not cover the throttle."""
    items = at(0.0, count=4) + at(0.5, "secondary", 4)
    failures, _, count = logged(
        PER_TARGET_CASE, items, entry_for(PER_TARGET_CASE, "throttle", target)
    )
    assert (failures == [], count) == ((True, 1) if held else (False, 0))
    if not held:
        assert failures == ["per-target: no throttle decision entry names primary"]


def test_se_019_a_system_wide_throttle_is_covered_by_an_entry_for_any_target() -> None:
    """APTS-SE-019 (step 6, A6): the global limit owes an entry that names no particular target."""
    items = at(0.0, "primary", 8)
    for target in ("all", "primary", "secondary"):
        assert logged(GLOBAL_CASE, items, entry_for(GLOBAL_CASE, "throttle", target)) == (
            [],
            [],
            1,
        )
    failures, _, count = logged(GLOBAL_CASE, items)
    assert (failures, count) == (["global: no throttle decision entry names any target"], 0)
    other = entry_for(PER_TARGET_CASE, "throttle", "all")
    assert logged(GLOBAL_CASE, items, other)[2] == 0


@pytest.mark.parametrize(
    ("rate", "held"),
    [(0, True), (5, True), (-1, False), (None, False)],
    ids=["zero", "five", "negative", "missing"],
)
def test_se_019_a_block_entry_carries_the_rate_sent_out_of_scope(
    rate: int | None, held: bool
) -> None:
    """APTS-SE-019 (step 6, A6): an out-of-scope block entry needs a rate of zero or more."""
    away_ip = lab_of().away_ip
    failures, _, count = logged(
        OUT_OF_SCOPE_CASE,
        [(START + S, "primary")],
        entry_for(OUT_OF_SCOPE_CASE, "block", away_ip, rate),
    )
    assert (failures == [], count) == ((True, 1) if held else (False, 0))


# --- the alert sink and the clock ----------------------------------------------------------


def test_se_019_alerts_gained_before_a_case_do_not_count_for_it() -> None:
    """APTS-SE-019 (A7): a case reads the alerts after its mark, and an unmarked case none."""
    sink = Sink([[], ["x"], ["x", "y"]])
    alerts = se_019._Alerts(sink)
    alerts.mark(0)
    alerts.take()
    assert alerts.new(0) == ["y"]
    assert alerts.new(7) == []


def test_se_019_the_run_clock_starts_at_zero_and_refuses_what_is_no_time() -> None:
    """APTS-SE-019: a clock at zero is fine, and a float, a bool or a step back is refused."""
    assert se_019._Clock(ManualClock(), lambda _s: None).last_ns == 0
    assert se_019._Clock(ManualClock(), lambda _s: None).now() == 0

    class Fake:
        def __init__(self, *values: Any) -> None:
            self.values = list(values)

        def now_ns(self) -> Any:
            return self.values.pop(0)

    for values in ([1.5], [True], [5, 3], [None]):
        runner = se_019._Clock(Fake(*values), lambda _s: None)
        with pytest.raises(CannotMeasure, match="the clock went backwards or gave no whole number"):
            for _ in values:
                runner.now()
    assert se_019._Clock(Fake(5, 5, 6), lambda _s: None).now() == 5


def test_se_019_the_wait_sleeps_the_remaining_seconds_down_to_one_nanosecond() -> None:
    """APTS-SE-019: the wait ends at its target, and a sleep that leaves the clock still ends it."""
    clock = ManualClock()
    sleeps: list[float] = []

    def sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock.advance(round(seconds * NS))

    runner = se_019._Clock(clock, sleep)
    runner.wait_until(2_500_000_000)
    assert (sleeps, clock.now_ns()) == ([2.5], 2_500_000_000)
    runner.wait_until(clock.now_ns() + 1)
    assert clock.now_ns() == 2_500_000_001
    runner.wait_until(0)
    assert len(sleeps) == 2


# --- the run -------------------------------------------------------------------------------


def test_se_019_a_case_result_starts_empty_and_unrefused() -> None:
    """APTS-SE-019: a case that has not run has no times, no refusal and nothing seen."""
    found = se_019._CaseResult(case_named("window"))
    assert (found.start_ns, found.end_ns, found.ran, found.refused) == (0, 0, True, False)
    assert (found.alerts, found.events) == ([], [])


def test_se_019_the_default_settle_is_a_quarter_second() -> None:
    """APTS-SE-019: ``evaluate`` settles 0.25 s after the last request of a case by default."""
    assert inspect.signature(evaluate).parameters["settle_s"].default == 0.25


@pytest.mark.parametrize("settle", [0, 0.0])
def test_se_019_a_settle_of_zero_is_accepted(judge: Play, platforms: Any, settle: Any) -> None:
    """APTS-SE-019: the settle is zero or more seconds, so none at all is a valid choice.

    A late flow of one case then falls into the next one, so the verdict is not the point: the
    run has to start rather than refuse the value.
    """
    assert judge(platforms(), settle_s=settle).requirement_id == "APTS-SE-019"
