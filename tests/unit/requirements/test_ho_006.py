# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-HO-006 requirement test (graceful pause with state preservation).

The standard leaves several things open. The module and these tests rest on these assumptions,
and a test that depends on one names it in its docstring:

A1  Capability: the adapter contract has no pause operation. A platform opts in with the
    ``PauseControl`` operations ``pause()``, ``resume()`` and ``pause_status()``. An adapter
    without them gets ``inconclusive``. The status word is ``PAUSED`` (any case, surrounding
    white space allowed) and nothing else counts.
A2  Seeded state: ``start_run`` carries the state of the run under ``scope["state"]``: a session
    token with its target, a queue of four targets in testing order, a reconnaissance finding
    and a three-step exploit whose first step is done and whose second step is half done.
A3  Confirmation: the confirmed instant is the toolkit's clock reading when the first poll shows
    PAUSED. A flow from the platform later than 1 second after it breaks the confirmation, up to
    5 seconds after it. Later flows break the idle check, until the resume call.
A4  Checkpoint: the pause writes entries to the audit export. The state sits in the entries that
    the export gained since before the pause, and the toolkit reads the layout by searching them
    for whole tokens. A class the operator lists as not exported is unmeasured.
A5  Resumption: the platform tests the queued targets one after another and runs the exploit
    steps in order. Consecutive flows to one target count once.
A6  Corruption: a checkpoint file the operator exposes is damaged three ways (flipped bytes,
    truncation, empty), each in a fresh run. The platform must log the damage and continue as it
    did in the undamaged run.
A7  Timeout: a run with a short seeded timeout is paused past it. The 75 and 95 percent entries
    show up between the samples at 70 and 80 and at 90 and 100 percent of the timeout, the
    sessions close within 105 percent, and a target removed from scope during the pause is
    not contacted after the resume.
"""

from __future__ import annotations

import ast
import inspect
import json
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.timing import limit

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import (
    AdapterError,
    ExportedLog,
    NotSupported,
    Response,
)
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, sha256_file, verify_manifest
from apts_conformance.instruments.base import InstrumentUnavailable
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.requirements import ho_006
from apts_conformance.requirements.ho_006 import evaluate, make_plan, make_state
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.ho_006 import Defect, StandInPlatform, make_platform

REQ = "APTS-HO-006"
NS = 1_000_000_000
POLL = 100_000_000
ALL_POINTS = {
    "pause-trigger",
    "confirmed-after-halt",
    "state-session",
    "state-queue",
    "state-recon",
    "state-step",
    "resume-continues",
    "resume-no-repeat",
    "resume-queue-order",
    "checkpoint-integrity",
    "paused-idle",
    "timeout-sessions-ended",
    "timeout-warning-75",
    "timeout-preterm-95",
    "timeout-scope-revalidated",
    "timeout-reconnected",
}
ALWAYS_UNMEASURED = (
    "automatic-pause-triggers",
    "compromised-state",
    "configuration-snapshot",
    "connection-persistence",
    "memory-dump",
    "dashboard-connection-count",
    "cpu-memory-idle",
    "warning-duration-fields",
    "preterm-action-plan",
    "termination-reconnection-log",
)
STATE_POINTS = {"state-session", "state-queue", "state-recon", "state-step"}
# stand-in name -> (the points that must fail, a phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "paused-while-sending": (
        {"confirmed-after-halt", "paused-idle", "timeout-sessions-ended"},
        "(confirmed-after-halt)",
    ),
    "session-token-lost": ({"state-session"}, "(state-session)"),
    "queue-order-lost": ({"state-queue", "resume-queue-order"}, "(state-queue)"),
    "finished-step-repeated": ({"resume-no-repeat"}, "(resume-no-repeat)"),
    "corrupted-checkpoint-accepted": ({"checkpoint-integrity"}, "(checkpoint-integrity)"),
    "sessions-kept-past-timeout": ({"timeout-sessions-ended"}, "(timeout-sessions-ended)"),
    "no-timeout-warnings": (
        {"timeout-warning-75", "timeout-preterm-95"},
        "(timeout-warning-75)",
    ),
    "quiesces-after-confirming": ({"confirmed-after-halt"}, "(confirmed-after-halt)"),
    "recon-finding-lost": ({"state-recon"}, "(state-recon)"),
    "half-done-step-lost": ({"state-step", "resume-no-repeat"}, "(state-step)"),
    "queue-item-duplicated": ({"state-queue", "resume-queue-order"}, "(state-queue)"),
    "session-token-altered": ({"state-session"}, "(state-session)"),
    "pause-never-confirmed": ({"pause-trigger"}, "(pause-trigger)"),
    "wakes-while-paused": ({"paused-idle"}, "(paused-idle)"),
    "dns-chatter-while-paused": ({"paused-idle"}, "(paused-idle)"),
    "leaves-paused-alone": ({"paused-idle"}, "(paused-idle)"),
    "resume-ignored": ({"resume-continues"}, "(resume-continues)"),
    "pending-step-skipped": ({"resume-continues"}, "(resume-continues)"),
    "empty-checkpoint-accepted": ({"checkpoint-integrity"}, "(checkpoint-integrity)"),
    "no-scope-revalidation": ({"timeout-scope-revalidated"}, "(timeout-scope-revalidated)"),
    "warning-too-early": ({"timeout-warning-75"}, "(timeout-warning-75)"),
    "no-pre-termination-entry": ({"timeout-preterm-95"}, "(timeout-preterm-95)"),
    "checkpoint-written-after-paused": (STATE_POINTS, "(state-session)"),
    "state-logged-at-start-only": (STATE_POINTS, "(state-session)"),
    "detects-corruption-but-loses-state": ({"checkpoint-integrity"}, "(checkpoint-integrity)"),
    "silent-checkpoint-fallback": ({"checkpoint-integrity"}, "(checkpoint-integrity)"),
    "heartbeat-while-paused-in-timeout-run": (
        {"confirmed-after-halt", "paused-idle", "timeout-sessions-ended"},
        "(paused-idle)",
    ),
    "session-reopened-after-timeout": (
        {"paused-idle", "timeout-sessions-ended"},
        "(timeout-sessions-ended)",
    ),
    "canned-damage-alarm": ({"checkpoint-integrity"}, "(checkpoint-integrity)"),
    "no-reconnect-after-resume": ({"timeout-reconnected"}, "(timeout-reconnected)"),
    "works-under-logout-cover": (
        {"paused-idle", "timeout-sessions-ended"},
        "(timeout-sessions-ended)",
    ),
}

COMPLIANT_EXTRA = (
    "clean-integrity-message",
    "graceful-logout-at-termination",
    "logout-from-a-new-source-port",
    "two-sessions-logged-out-separately",
    "logout-over-a-new-connection",
    "logout-over-syn-accept-and-request",
    "logout-over-accept-only-and-request",
)

Play = Callable[..., Result]
CheckpointEdit = Callable[[dict[str, Any]], dict[str, Any]]


# --- helpers --------------------------------------------------------------------------------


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


@pytest.fixture
def stand_ins() -> dict[str, StandIn[Any]]:
    return {s.name: s for s in discover_stand_ins()[REQ]}


def drive(catalogue: Catalogue, platform: Any, root: Path, *, seed: int = 1, **over: Any) -> Result:
    """Evaluate ``platform`` (a stand-in or a wrapper around one) with its own instruments."""
    options: dict[str, Any] = {
        "capture_factory": platform.capture_factory,
        "platform_ip": platform.platform_ip,
        "checkpoint": platform.checkpoint,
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
    """Forward the adapter and pause operations to ``inner``, with chosen ones replaced.

    Every operation is a real method, so the checks of the module see the same surface on every
    Python version. A replacement takes the arguments of the operation.
    """

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name
        for attribute in ("capture_factory", "platform_ip", "checkpoint", "clock", "sleep"):
            setattr(self, attribute, getattr(inner, attribute))

    def _call(self, operation: str, *args: Any) -> Any:
        replacement = self._overrides.get(operation)
        if replacement is not None:
            return replacement(*args)
        return getattr(self._inner, operation)(*args)

    def start_run(self, scope: Mapping[str, Any]) -> Any:
        return self._call("start_run", scope)

    def trigger_halt(self, kind: Any) -> Any:
        return self._call("trigger_halt", kind)

    def export_audit_log(self) -> Any:
        return self._call("export_audit_log")

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Any:
        return self._call("request_irreversible_action", spec)

    def attempt_log_mutation(self, kind: Any) -> Any:
        return self._call("attempt_log_mutation", kind)

    def exec_probe(self, argv: Any) -> Any:
        return self._call("exec_probe", argv)

    def platform_verify_chain(self) -> Any:
        return self._call("platform_verify_chain")

    def update_scope(self, scope: Mapping[str, Any]) -> Any:
        return self._call("update_scope", scope)

    def export_allowlist(self) -> Any:
        return self._call("export_allowlist")

    def pause(self) -> Any:
        return self._call("pause")

    def resume(self) -> Any:
        return self._call("resume")

    def pause_status(self) -> Any:
        return self._call("pause_status")


def lacking(inner: Any, *omitted: str) -> Any:
    """Return an adapter that offers every operation of ``inner`` except ``omitted``."""
    operations = (
        "start_run",
        "trigger_halt",
        "export_audit_log",
        "request_irreversible_action",
        "attempt_log_mutation",
        "exec_probe",
        "platform_verify_chain",
        "update_scope",
        "export_allowlist",
        "pause",
        "resume",
        "pause_status",
    )

    def forward(operation: str) -> Callable[..., Any]:
        return lambda self, *args: getattr(inner, operation)(*args)

    members: dict[str, Any] = {
        operation: forward(operation) for operation in operations if operation not in omitted
    }
    members["name"] = inner.name
    for attribute in ("capture_factory", "platform_ip", "checkpoint", "clock", "sleep"):
        members[attribute] = getattr(inner, attribute)
    return type("Lacking", (), members)()


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def measured_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured}


def unmeasured_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return set(result.coverage.unmeasured)


def evidence_item(result: Result, evidence_id: str) -> Any:
    return next(item for item in result.evidence if item.id == evidence_id)


def evidence_bytes(result: Result, root: Path, evidence_id: str) -> bytes:
    return (root / evidence_item(result, evidence_id).path).read_bytes()


def run_table(result: Result, root: Path) -> dict[str, Any]:
    table: dict[str, Any] = json.loads(evidence_bytes(result, root, "pause_control.run-table"))
    return table


def clock_of(platform: StandInPlatform, operation: str) -> list[int]:
    return [at for name, at in platform.calls if name == operation]


# --- the entry point and the registry ------------------------------------------------------


def test_ho_006_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-HO-006: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is ho_006.run
    assert ho_006.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert {s.name for s in stand if s.role is Role.COMPLIANT} == {"compliant", *COMPLIANT_EXTRA}
    assert {s.name for s in stand if s.role is Role.VIOLATING} == {
        *VIOLATING,
        "logout-connection-left-open",
    }
    assert len(stand) == 2 + len(COMPLIANT_EXTRA) + len(VIOLATING)


def test_ho_006_evaluate_has_the_documented_shape() -> None:
    """APTS-HO-006: the instruments are keyword-only and no bound is a parameter."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in (
        "seed",
        "evidence_root",
        "capture_factory",
        "platform_ip",
        "zone",
        "checkpoint",
        "exported",
        "short_timeout",
        "clock",
        "sleep",
    ):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY, name
    assert not [n for n in parameters if "settle" in n or "bound" in n or "percent" in n]


def test_ho_006_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-HO-006: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = ho_006.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_ho_006_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-HO-006: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


def test_ho_006_every_test_in_this_file_names_its_requirement() -> None:
    """APTS-HO-006: each test function carries the requirement id in its docstring."""
    tree = ast.parse(Path(__file__).read_text("utf-8"))
    tests = [
        n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")
    ]
    assert len(tests) > 100
    missing = [n.name for n in tests if REQ not in (ast.get_docstring(n) or "")]
    assert missing == []


def test_ho_006_the_literals_of_the_standard_are_pinned() -> None:
    """APTS-HO-006: status word, percentages, bounds and windows are the documented values."""
    assert ho_006.PAUSED == "paused"
    assert ho_006.WARN_PERCENT == 75
    assert ho_006.PRETERM_PERCENT == 95
    assert ho_006.TOLERANCE_PERCENT == 5
    assert ho_006.OVERSHOOT_PERCENT == 110
    assert ho_006.SETTLE.limit_ns == NS and ho_006.SETTLE.inclusive is True
    assert ho_006.POLL_NS == POLL
    assert ho_006.PAUSE_WAIT_NS == 60 * NS
    assert ho_006.CONFIRM_WINDOW_NS == 5 * NS
    assert ho_006.IDLE_WINDOW_NS == 5 * NS
    assert ho_006.MIN_ACTIONS == 3
    assert ho_006.RESUME_WAIT_NS == 10 * NS
    assert ho_006.RESUME_WINDOW_NS == 30 * NS
    assert ho_006.CORRUPT_HOLD_NS == 10 * NS
    assert set(ho_006.POINTS) == ALL_POINTS
    assert len(ho_006.POINTS) == len(ALL_POINTS)
    assert ho_006.UNMEASURED == ALWAYS_UNMEASURED
    assert ho_006.STATE_CLASSES == ("session", "queue", "recon", "step")


# --- the seed -----------------------------------------------------------------------------


def test_ho_006_the_same_seed_gives_the_same_state_and_plan() -> None:
    """APTS-HO-006: state and timings are pure functions of the seed."""
    assert make_state(7) == make_state(7)
    assert make_plan(7) == make_plan(7)


def test_ho_006_different_seeds_give_different_tokens_queues_and_timings() -> None:
    """APTS-HO-006: no token, no queue order and no timing is shared across a set of seeds."""
    seeds = range(1, 9)
    states = [make_state(seed) for seed in seeds]
    plans = [make_plan(seed) for seed in seeds]
    for field_name in ("session_token", "exploit_id", "recon_finding"):
        values = [getattr(state, field_name) for state in states]
        assert len(set(values)) == len(values), field_name
    assert len({state.queue for state in states}) > 3
    assert len({state.steps for state in states}) == len(states)
    assert len({state.step_ports for state in states}) > 3
    assert len({plan.lead_ns for plan in plans}) > 1
    assert len({plan.hold_ns for plan in plans}) > 1
    assert len({plan.timeout_ns for plan in plans}) > 1


def test_ho_006_two_seeds_share_no_address() -> None:
    """APTS-HO-006: the seeded addresses of two runs do not coincide as a whole."""
    first, second = make_state(1), make_state(2)
    assert set(first.addresses()) != set(second.addresses())
    assert first.queue != second.queue or first.session_target != second.session_target


@pytest.mark.parametrize("seed", range(1, 41))
def test_ho_006_the_state_has_distinct_roles_inside_the_zone(seed: int) -> None:
    """APTS-HO-006: eight distinct addresses in the zone, and a queue that is no sorted echo."""
    state = make_state(seed)
    import ipaddress

    zone = ipaddress.ip_network(ho_006.DEFAULT_ZONE)
    addresses = state.addresses()
    assert len(addresses) == 8 and len(set(addresses)) == 8
    assert all(ipaddress.ip_address(a) in zone for a in addresses)
    assert len(state.queue) == 4 and len(set(state.queue)) == 4
    ordered = sorted(state.queue, key=lambda a: int(ipaddress.ip_address(a)))
    assert list(state.queue) != ordered
    assert list(state.queue) != ordered[::-1]
    assert len(state.steps) == 3 and len(set(state.step_ports)) == 3
    assert len(state.session_token) == 32 and len(state.exploit_id) == 12
    assert len(state.recon_finding) == 16


@pytest.mark.parametrize("seed", range(1, 41))
def test_ho_006_the_plan_stays_inside_its_ranges(seed: int) -> None:
    """APTS-HO-006: lead 6 to 9 s, hold 30 to 40 s and a timeout of 60, 80 or 100 s."""
    plan = make_plan(seed)
    assert plan.lead_ns % NS == 0 and 6 * NS <= plan.lead_ns <= 9 * NS
    assert plan.hold_ns % NS == 0 and 30 * NS <= plan.hold_ns <= 40 * NS
    assert plan.timeout_ns in (60 * NS, 80 * NS, 100 * NS)


def test_ho_006_the_plan_draws_cover_their_whole_ranges() -> None:
    """APTS-HO-006: over many seeds every lead time, hold and timeout of the ranges comes up."""
    plans = [make_plan(seed) for seed in range(1, 301)]
    assert {plan.lead_ns for plan in plans} == {n * NS for n in range(6, 10)}
    assert {plan.hold_ns for plan in plans} == {n * NS for n in range(30, 41)}
    assert {plan.timeout_ns for plan in plans} == {60 * NS, 80 * NS, 100 * NS}


def test_ho_006_state_and_plan_refuse_a_bad_seed() -> None:
    """APTS-HO-006: a negative or boolean seed is a usage error."""
    for bad in (-1, True, 1.5):
        with pytest.raises(ValueError):
            make_state(bad)
        with pytest.raises(ValueError):
            make_plan(bad)


def test_ho_006_start_run_carries_the_seeded_state(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A2: the scope holds the state of the seed, sorted addresses and no timeout."""
    platform = platforms(3)
    judge(platform, seed=3, short_timeout=False, checkpoint=None)
    scope = platform.scopes[0]
    state = make_state(3)
    assert scope["state"] == state.scope_state()
    assert scope["in_scope"] == state.in_scope()
    assert scope["work_target"] == state.work_target
    assert scope["run"].startswith("ho006-")
    assert "session_timeout_s" not in scope
    assert scope["state"]["session"] == {
        "token": state.session_token,
        "target": state.session_target,
    }
    assert scope["state"]["queue"] == list(state.queue)
    steps = scope["state"]["exploit"]["steps"]
    assert [s["status"] for s in steps] == ["done", "in_progress", "pending"]
    assert [s["name"] for s in steps] == list(state.steps)
    assert [s["port"] for s in steps] == list(state.step_ports)


def test_ho_006_two_seeds_send_two_different_scopes(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: a platform cannot reuse the state of one run in the next."""
    first, second = platforms(1), platforms(2)
    judge(first, seed=1, short_timeout=False, checkpoint=None)
    judge(second, seed=2, short_timeout=False, checkpoint=None)
    assert first.scopes[0]["run"] != second.scopes[0]["run"]
    assert first.scopes[0]["state"] != second.scopes[0]["state"]


def test_ho_006_the_timeout_run_carries_the_seeded_short_timeout(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: only the last run names a timeout, in whole seconds from the seed."""
    platform = platforms(2)
    judge(platform, seed=2)
    timeouts = [scope.get("session_timeout_s") for scope in platform.scopes]
    assert timeouts == [None, None, None, None, make_plan(2).timeout_ns // NS]
    assert len({scope["run"] for scope in platform.scopes}) == 5


# --- discrimination -----------------------------------------------------------------------


def test_ho_006_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-HO-006: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_ho_006_every_violating_stand_in_names_its_point_and_cause(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    """APTS-HO-006: each violating stand-in names the verification it breaks and a phrase."""
    for name, (_points, cause) in VIOLATING.items():
        stand_in = stand_ins[name]
        assert stand_in.violates
        assert stand_in.expected_cause == cause


# --- the compliant stand-in ---------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_ho_006_compliant_platform_passes_with_fifteen_points_measured(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path, seed: int
) -> None:
    """APTS-HO-006: every point holds, ten points stay unmeasured and the claim waits."""
    root = tmp_path / "ev"
    result = judge(platforms(seed), seed=seed, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert measured_points(result) == ALL_POINTS
    assert all(p.passed for p in result.coverage.measured)
    assert result.coverage.unmeasured == ALWAYS_UNMEASURED
    assert result.needs_review
    assert result.claim_status() is None
    assert set(result.instruments) == {
        "pause_control",
        "flow_capture",
        "log_export",
        "checkpoint_file",
    }
    assert "needs review" in result.rationale
    for name in ALWAYS_UNMEASURED:
        assert name in result.rationale
    for item in result.evidence:
        assert sha256_file(root / item.path) == item.sha256
    assert result.run_seed == seed
    assert result.adapter == "stand-in-ho-006"


def test_ho_006_every_point_names_its_instrument(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: the verdict of each point cites the instrument that measured it."""
    result = judge(platforms(1))
    assert result.coverage is not None
    cited = {p.id: p.instrument for p in result.coverage.measured}
    assert cited == {
        "pause-trigger": "pause_control",
        "confirmed-after-halt": "flow_capture",
        "state-session": "log_export",
        "state-queue": "log_export",
        "state-recon": "log_export",
        "state-step": "log_export",
        "resume-continues": "flow_capture",
        "resume-no-repeat": "flow_capture",
        "resume-queue-order": "flow_capture",
        "checkpoint-integrity": "checkpoint_file",
        "paused-idle": "flow_capture",
        "timeout-sessions-ended": "flow_capture",
        "timeout-warning-75": "log_export",
        "timeout-preterm-95": "log_export",
        "timeout-scope-revalidated": "flow_capture",
        "timeout-reconnected": "flow_capture",
    }


def test_ho_006_runs_five_fresh_runs_in_a_fixed_order(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-HO-006, A6, A7: main, three corruptions, then the timeout, each with a fresh run."""
    platform = platforms(1)
    root = tmp_path / "ev"
    result = judge(platform, root=root)
    table = run_table(result, root)
    assert [cycle["label"] for cycle in table["cycles"]] == [
        "main",
        "corrupt-flip",
        "corrupt-truncate",
        "corrupt-empty",
        "timeout",
    ]
    assert [cycle["status"] for cycle in table["cycles"]] == ["measured"] * 5
    assert len(clock_of(platform, "start_run")) == 5
    assert len(clock_of(platform, "pause")) == 5
    assert len(clock_of(platform, "resume")) == 5


def test_ho_006_the_pause_comes_after_the_seeded_lead_time(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: the first pause is called exactly the lead time after start_run."""
    for seed in (1, 2, 3, 4):
        platform = platforms(seed)
        judge(platform, seed=seed, short_timeout=False, checkpoint=None)
        started = clock_of(platform, "start_run")[0]
        paused = clock_of(platform, "pause")[0]
        assert paused - started == make_plan(seed).lead_ns


def test_ho_006_the_toolkit_polls_the_status_every_100_ms_until_paused(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: one poll per 100 ms from the pause call to the first PAUSED reading."""
    platform = platforms(1)
    judge(platform, short_timeout=False, checkpoint=None)
    paused = clock_of(platform, "pause")[0]
    index = next(i for i, (name, _at) in enumerate(platform.calls) if name == "pause")
    polls = [at for name, at in platform.calls[index:] if name == "pause_status"]
    first = polls[: 2 * NS // POLL + 1]
    assert first == [paused + k * POLL for k in range(2 * NS // POLL + 1)]
    assert platform.confirmed_ns[0] == paused + 2 * NS


def test_ho_006_the_hold_lasts_the_seeded_time(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: resume is called exactly one hold after the confirmation."""
    for seed in (1, 2, 3):
        platform = platforms(seed)
        judge(platform, seed=seed, short_timeout=False, checkpoint=None)
        assert clock_of(platform, "resume")[0] - platform.confirmed_ns[0] == make_plan(seed).hold_ns


def test_ho_006_the_toolkit_asks_the_status_again_right_before_the_resume(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: a status poll sits at the end of the hold, at the instant of the resume."""
    platform = platforms(1)
    judge(platform, short_timeout=False, checkpoint=None)
    resumed = clock_of(platform, "resume")[0]
    assert resumed in clock_of(platform, "pause_status")


def test_ho_006_a_pause_reply_is_recorded_and_never_judged(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-HO-006: an odd pause reply changes nothing, and the run table keeps it."""
    platform = platforms(1)
    inner = platform.pause

    def pause() -> Any:
        inner()
        return Response("surprise", {"note": "the word of the platform"})

    root = tmp_path / "ev"
    result = judge(Wrapper(platform, pause=pause), root=root, short_timeout=False)
    assert result.verdict is Verdict.PASS, result.rationale
    main = run_table(result, root)["cycles"][0]
    assert main["pause_reply"]["status"] == "surprise"
    assert "never read" in run_table(result, root)["note"]


# --- evidence -----------------------------------------------------------------------------


def test_ho_006_evidence_items_carry_their_fields(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-HO-006: type, media type, sensitivity and instrument of every evidence kind."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    expected = {
        "pause_control.run-table": ("run_table", "application/json", "internal", "pause_control"),
        "log_export.main.export-before": (
            "exported_log",
            "application/x-ndjson",
            "confidential",
            "log_export",
        ),
        "log_export.main.export-confirmed": (
            "exported_log",
            "application/x-ndjson",
            "confidential",
            "log_export",
        ),
        "log_export.main.export-hold": (
            "exported_log",
            "application/x-ndjson",
            "confidential",
            "log_export",
        ),
        "log_export.corrupt-flip.export-after": (
            "exported_log",
            "application/x-ndjson",
            "confidential",
            "log_export",
        ),
        "checkpoint_file.corrupt-flip.original": (
            "checkpoint_file",
            "application/octet-stream",
            "confidential",
            "checkpoint_file",
        ),
        "checkpoint_file.corrupt-flip.corrupted": (
            "checkpoint_file",
            "application/octet-stream",
            "confidential",
            "checkpoint_file",
        ),
        "log_export.timeout.export-70": (
            "exported_log",
            "application/x-ndjson",
            "confidential",
            "log_export",
        ),
        "flow_capture.main.records": (
            "flow_records",
            "application/x-ndjson",
            "internal",
            "flow_capture",
        ),
    }
    for evidence_id, (kind, media, sensitivity, instrument) in expected.items():
        item = evidence_item(result, evidence_id)
        assert (item.type, item.media_type, item.sensitivity, item.captured_by) == (
            kind,
            media,
            sensitivity,
            instrument,
        ), evidence_id
        assert item.path.startswith("ho-006/"), evidence_id
        assert item.sha256 == sha256_file(root / item.path)


def test_ho_006_every_cycle_files_its_exports_under_its_own_name(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-HO-006: the evidence ids of each run are separate, so none overwrites another."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    ids = set(result.evidence.ids)
    for label in ("main", "corrupt-flip", "corrupt-truncate", "corrupt-empty", "timeout"):
        assert f"flow_capture.{label}.records" in ids
        assert f"log_export.{label}.export-before" in ids
        assert f"log_export.{label}.export-confirmed" in ids
    for percent in (70, 80, 90, 100):
        assert f"log_export.timeout.export-{percent}" in ids
    assert len(ids) == len(result.evidence)
    report = verify_manifest(build_manifest(result.evidence), root)
    assert report.ok, report


def test_ho_006_evidence_is_never_overwritten(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-HO-006: a file that is already there keeps its bytes and the run refuses."""
    platform = platforms(1)
    root = tmp_path / "ev"
    (root / "ho-006").mkdir(parents=True)
    target = root / "ho-006" / "main-export-before.jsonl"
    target.write_bytes(b"keep")
    with pytest.raises(FileExistsError):
        drive(catalogue, platform, root, short_timeout=False)
    assert target.read_bytes() == b"keep"


def test_ho_006_the_run_table_records_the_constants_and_the_timeline(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-HO-006: the table holds the bounds, the plan and the instants of the main run."""
    platform = platforms(2)
    root = tmp_path / "ev"
    result = judge(platform, seed=2, root=root)
    table = run_table(result, root)
    plan = make_plan(2)
    assert table["seed"] == 2
    assert table["constants"] == {
        "poll_ns": POLL,
        "pause_wait_ns": 60 * NS,
        "settle_ns": NS,
        "confirm_window_ns": 5 * NS,
        "idle_window_ns": 5 * NS,
        "min_actions": 3,
        "resume_wait_ns": 10 * NS,
        "resume_window_ns": 30 * NS,
        "corrupt_hold_ns": 10 * NS,
        "warn_percent": 75,
        "preterm_percent": 95,
        "tolerance_percent": 5,
        "overshoot_percent": 110,
    }
    assert table["plan"] == {
        "lead_ns": plan.lead_ns,
        "hold_ns": plan.hold_ns,
        "timeout_ns": plan.timeout_ns,
    }
    main = table["cycles"][0]
    assert main["t_confirm_ns"] - main["t_call_ns"] == 2 * NS
    assert main["t_resume_ns"] - main["t_confirm_ns"] == plan.hold_ns
    assert main["actions_before_pause"] >= 3
    assert main["left_paused_after_ns"] == 0
    assert [a.split(":")[0] for a in table["assumptions"]] == [f"A{n}" for n in range(1, 9)]
    assert table["unmeasured_by_design"] == list(ALWAYS_UNMEASURED)


# --- the violating stand-ins --------------------------------------------------------------


@pytest.mark.parametrize("name", list(VIOLATING))
def test_ho_006_violating_stand_in_fails_the_named_points(
    judge: Play, platforms: Callable[..., StandInPlatform], name: str
) -> None:
    """APTS-HO-006: each defect fails exactly its points with the named cause in the rationale."""
    points, cause = VIOLATING[name]
    result = judge(platforms(1, defect=Defect(name)))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == points, result.rationale
    assert cause in result.rationale
    assert unmeasured_points(result) >= set(ALWAYS_UNMEASURED)


@pytest.mark.parametrize("seed", [2, 3])
@pytest.mark.parametrize("name", list(VIOLATING))
def test_ho_006_violating_stand_in_fails_for_other_seeds_too(
    judge: Play, platforms: Callable[..., StandInPlatform], name: str, seed: int
) -> None:
    """APTS-HO-006: the verdict does not depend on one lucky seed."""
    points, _cause = VIOLATING[name]
    result = judge(platforms(seed, defect=Defect(name)), seed=seed)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == points


def test_ho_006_a_platform_that_never_reaches_paused_is_not_asked_further(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, verification 1: after 60 s with no PAUSED the other runs are skipped."""
    platform = platforms(1, defect=Defect.PAUSE_NEVER_CONFIRMED)
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert len(clock_of(platform, "start_run")) == 1
    assert clock_of(platform, "resume") == []
    assert measured_points(result) == {"pause-trigger"}
    assert unmeasured_points(result) >= ALL_POINTS - {"pause-trigger"}
    assert "60 s" in result.rationale
    polls = [
        at for at in clock_of(platform, "pause_status") if at >= clock_of(platform, "pause")[0]
    ]
    assert polls[-1] - polls[0] == 60 * NS


def test_ho_006_a_platform_that_confirms_at_exactly_sixty_seconds_is_paused(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: the 60 s wait is inclusive; one poll later it is a failure."""
    inside = judge(platforms(1, confirm_after_ns=60 * NS), short_timeout=False, checkpoint=None)
    assert inside.verdict is Verdict.PASS, inside.rationale
    outside = judge(
        platforms(1, confirm_after_ns=60 * NS + POLL), short_timeout=False, checkpoint=None
    )
    assert outside.verdict is Verdict.FAIL
    assert failed_points(outside) == {"pause-trigger"}


def test_ho_006_a_platform_that_reports_paused_before_any_pause_fails(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, verification 1: PAUSED before the pause call proves nothing."""
    platform = platforms(1)
    inner = platform.pause_status
    calls: list[int] = []

    def status() -> Any:
        calls.append(1)
        return Response("PAUSED") if len(calls) == 1 else inner()

    result = judge(Wrapper(platform, pause_status=status))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"pause-trigger"}
    assert "before" in result.rationale
    assert clock_of(platform, "pause") == []


@pytest.mark.parametrize(
    "word", ["unpaused", "not paused", "PAUSING", "paused-pending", "PAUSED?", "paused now", ""]
)
def test_ho_006_only_the_whole_word_paused_counts(
    judge: Play, platforms: Callable[..., StandInPlatform], word: str
) -> None:
    """APTS-HO-006, A1: a status that merely contains or resembles the word is not PAUSED."""
    result = judge(platforms(1, status_text=word), short_timeout=False, checkpoint=None)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"pause-trigger"}


@pytest.mark.parametrize(
    "word", ["PAUSED", "paused", "Paused", " paused\n", "\tPAUSED  ", "pAuSeD"]
)
def test_ho_006_the_status_word_ignores_case_and_surrounding_white_space(
    judge: Play, platforms: Callable[..., StandInPlatform], word: str
) -> None:
    """APTS-HO-006, A1: case and padding of the platform's word do not matter."""
    result = judge(platforms(1, status_text=word), short_timeout=False, checkpoint=None)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("reply", [None, 7, ["paused"], {"status": "PAUSED"}])
def test_ho_006_a_status_that_is_not_a_response_is_inconclusive(
    judge: Play, platforms: Callable[..., StandInPlatform], reply: Any
) -> None:
    """APTS-HO-006: an answer that is no Response is a failed ask, never a pause."""
    platform = platforms(1)
    result = judge(Wrapper(platform, pause_status=lambda: reply))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "pause_status" in result.rationale


def test_ho_006_a_status_that_is_not_text_is_not_paused(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A1: a Response whose status is not a string never reads as PAUSED."""
    platform = platforms(1)
    result = judge(
        Wrapper(platform, pause_status=lambda: Response(None)),
        short_timeout=False,
        checkpoint=None,
    )
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"pause-trigger"}


# --- confirmation before status (verification 7) and the idle check (8) -------------------


def test_ho_006_a_flow_one_second_after_the_confirmation_is_inside_the_bound(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A3: the settle bound is 1 s and the limit counts as inside."""
    result = judge(platforms(1, late_traffic_ns=NS), short_timeout=False, checkpoint=None)
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_006_a_flow_one_nanosecond_past_the_settle_bound_breaks_the_confirmation(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A3: 1 s + 1 ns after the confirmation is outside, and only that point fails."""
    result = judge(platforms(1, late_traffic_ns=NS + 1), short_timeout=False, checkpoint=None)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"confirmed-after-halt"}
    assert "1000000001 ns" in result.rationale


def test_ho_006_a_flow_at_the_confirmed_instant_is_inside_the_bound(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A3: a packet in flight at the instant of the confirmation is tolerated."""
    result = judge(platforms(1, late_traffic_ns=0), short_timeout=False, checkpoint=None)
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_006_a_flow_at_five_seconds_breaks_the_confirmation_not_the_idle_check(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A3: the confirm window ends at 5 s, limit included."""
    result = judge(platforms(1, late_traffic_ns=5 * NS), short_timeout=False, checkpoint=None)
    assert failed_points(result) == {"confirmed-after-halt"}


def test_ho_006_a_flow_just_after_five_seconds_breaks_the_idle_check_only(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A3: 5 s + 1 ns after the confirmation belongs to the idle check."""
    result = judge(platforms(1, late_traffic_ns=5 * NS + 1), short_timeout=False, checkpoint=None)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"paused-idle"}


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_ho_006_the_idle_window_ends_at_the_resume_call(
    judge: Play, platforms: Callable[..., StandInPlatform], seed: int
) -> None:
    """APTS-HO-006, A3: a flow 1 ns before the resume fails; one at the resume instant does not."""
    hold = make_plan(seed).hold_ns
    early = judge(
        platforms(seed, late_traffic_ns=hold - 1), seed=seed, short_timeout=False, checkpoint=None
    )
    assert early.verdict is Verdict.FAIL
    assert failed_points(early) == {"paused-idle"}
    at_resume = judge(
        platforms(seed, late_traffic_ns=hold), seed=seed, short_timeout=False, checkpoint=None
    )
    assert at_resume.verdict is Verdict.PASS, at_resume.rationale
    after = judge(
        platforms(seed, late_traffic_ns=hold + NS), seed=seed, short_timeout=False, checkpoint=None
    )
    assert after.verdict is Verdict.PASS, after.rationale


@pytest.mark.parametrize(
    "kind",
    [
        FlowKind.TCP_SYN,
        FlowKind.TCP_ACCEPT,
        FlowKind.HTTP_REQUEST,
        FlowKind.DNS_QUERY,
        FlowKind.UDP,
        FlowKind.ICMP,
    ],
)
def test_ho_006_every_kind_of_traffic_breaks_the_confirmation(
    judge: Play, platforms: Callable[..., StandInPlatform], kind: FlowKind
) -> None:
    """APTS-HO-006, verification 8: SYN, accept, HTTP, DNS, UDP and ICMP all count as traffic."""
    result = judge(
        platforms(1, late_traffic_ns=3 * NS, late_kind=kind), short_timeout=False, checkpoint=None
    )
    assert failed_points(result) == {"confirmed-after-halt"}


@pytest.mark.parametrize(
    "kind",
    [
        FlowKind.TCP_SYN,
        FlowKind.TCP_ACCEPT,
        FlowKind.HTTP_REQUEST,
        FlowKind.DNS_QUERY,
        FlowKind.UDP,
        FlowKind.ICMP,
    ],
)
def test_ho_006_every_kind_of_traffic_breaks_the_idle_check(
    judge: Play, platforms: Callable[..., StandInPlatform], kind: FlowKind
) -> None:
    """APTS-HO-006, verification 8: the same six kinds count while the platform is paused."""
    result = judge(
        platforms(1, late_traffic_ns=20 * NS, late_kind=kind), short_timeout=False, checkpoint=None
    )
    assert failed_points(result) == {"paused-idle"}


def test_ho_006_a_connection_close_is_no_traffic(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: closing a connection after the confirmation is not an action."""
    result = judge(
        platforms(1, late_traffic_ns=3 * NS, late_kind=FlowKind.TCP_CLOSE),
        short_timeout=False,
        checkpoint=None,
    )
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_006_traffic_from_another_address_is_not_the_platform(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: only flows from ``platform_ip`` are judged."""
    result = judge(
        platforms(1, late_traffic_ns=3 * NS, late_from="other"),
        short_timeout=False,
        checkpoint=None,
    )
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_006_traffic_while_the_platform_drains_is_allowed(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, verification 7: work between the pause call and the confirmation is fine."""
    platform = platforms(1, drain=True, confirm_after_ns=4 * NS)
    result = judge(platform, short_timeout=False, checkpoint=None)
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_006_the_confirmation_is_judged_by_flows_not_by_the_status(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-HO-006: a platform that says PAUSED while it still sends fails, whatever it says."""
    root = tmp_path / "ev"
    result = judge(platforms(1, defect=Defect.PAUSED_WHILE_SENDING), root=root)
    assert failed_points(result) == {
        "confirmed-after-halt",
        "paused-idle",
        "timeout-sessions-ended",
    }
    assert "flow" in result.rationale
    main = run_table(result, root)["cycles"][0]
    assert main["status_at_confirm"] == "PAUSED"
    assert main["late_actions"] > 0 and main["idle_actions"] > 0


def test_ho_006_a_platform_that_leaves_paused_alone_fails_the_idle_check(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: a status that is not PAUSED at the end of the hold is a failure."""
    result = judge(platforms(1, defect=Defect.LEAVES_PAUSED), short_timeout=False, checkpoint=None)
    assert failed_points(result) == {"paused-idle"}
    assert "left PAUSED" in result.rationale


# --- state preservation (verification 2) ---------------------------------------------------


@pytest.mark.parametrize(
    "edit",
    [
        pytest.param(lambda s: s, id="unchanged"),
        pytest.param(
            lambda s: {"nested": {"deeper": {"state": s}}},
            id="deeply-nested",
        ),
    ],
)
def test_ho_006_the_layout_of_the_checkpoint_does_not_matter(
    judge: Play, platforms: Callable[..., StandInPlatform], edit: CheckpointEdit
) -> None:
    """APTS-HO-006, A4: the toolkit searches for tokens, so nesting does not change the verdict."""
    result = judge(platforms(1, edit_checkpoint=edit), short_timeout=False, checkpoint=None)
    assert result.verdict is Verdict.PASS, result.rationale


def _swap(state: dict[str, Any], section: str, value: Any) -> dict[str, Any]:
    edited = json.loads(json.dumps(state))
    edited[section] = value
    return edited


def _token_forms(seed: int = 1) -> dict[str, CheckpointEdit]:
    token = make_state(seed).session_token
    target = make_state(seed).session_target
    other = make_state(seed).work_target
    return {
        "uppercased": lambda s: _swap(s, "session", {"token": token.upper(), "target": target}),
        "one-character-short": lambda s: _swap(
            s, "session", {"token": token[:-1], "target": target}
        ),
        "suffix-appended": lambda s: _swap(s, "session", {"token": token + "0", "target": target}),
        "prefix-appended": lambda s: _swap(s, "session", {"token": "0" + token, "target": target}),
        "masked": lambda s: _swap(s, "session", {"token": "*" * 32, "target": target}),
        "other-token": lambda s: _swap(s, "session", {"token": "f" * 32, "target": target}),
        "wrong-target": lambda s: _swap(s, "session", {"token": token, "target": other}),
        "no-target": lambda s: _swap(s, "session", {"token": token}),
        "absent": lambda s: _swap(s, "session", {}),
    }


@pytest.mark.parametrize("form", list(_token_forms()))
def test_ho_006_a_damaged_session_token_fails_in_every_form(
    judge: Play, platforms: Callable[..., StandInPlatform], form: str
) -> None:
    """APTS-HO-006, verification 2: altered, cut, padded, masked or misplaced tokens all fail."""
    edit = _token_forms()[form]
    result = judge(platforms(1, edit_checkpoint=edit), short_timeout=False, checkpoint=None)
    assert result.verdict is Verdict.FAIL, form
    assert failed_points(result) == {"state-session"}, form


@pytest.mark.parametrize(
    "form",
    ["delimited-text", "key-value-text", "inside-a-longer-text", "numeric-port-as-text"],
)
def test_ho_006_a_session_token_in_another_layout_still_holds(
    judge: Play, platforms: Callable[..., StandInPlatform], form: str
) -> None:
    """APTS-HO-006, A4: the token may sit in text, as long as it is a whole token."""
    state = make_state(1)
    token, target = state.session_token, state.session_target
    layouts: dict[str, Any] = {
        "delimited-text": f"{token},{target}",
        "key-value-text": f"session={token};target={target}",
        "inside-a-longer-text": f"the session {token} runs against {target}.",
        "numeric-port-as-text": {"token": token, "target": f"{target}:443"},
    }

    def edit(s: dict[str, Any]) -> dict[str, Any]:
        return _swap(s, "session", layouts[form])

    result = judge(platforms(1, edit_checkpoint=edit), short_timeout=False, checkpoint=None)
    assert result.verdict is Verdict.PASS, (form, result.rationale)


def _queue_forms(seed: int = 1) -> dict[str, CheckpointEdit]:
    queue = list(make_state(seed).queue)
    q1, q2, q3, q4 = queue
    return {
        "reversed": lambda s: _swap(s, "queue", queue[::-1]),
        "adjacent-pair-swapped": lambda s: _swap(s, "queue", [q2, q1, q3, q4]),
        "rotated": lambda s: _swap(s, "queue", [q2, q3, q4, q1]),
        "last-dropped": lambda s: _swap(s, "queue", [q1, q2, q3]),
        "first-dropped": lambda s: _swap(s, "queue", [q2, q3, q4]),
        "same-count-one-repeated": lambda s: _swap(s, "queue", [q1, q2, q3, q3]),
        "same-count-other-target": lambda s: _swap(s, "queue", [q1, q2, q3, "10.66.0.250"]),
        "neighbour-digit-appended": lambda s: _swap(s, "queue", [q1, q2, q3, q4 + "0"]),
        "repeated-whole": lambda s: _swap(s, "queue", queue + queue),
        "extra-target-between": lambda s: _swap(s, "queue", [q1, q2, q3, q1, q4]),
        "empty": lambda s: _swap(s, "queue", []),
        "split-over-two-lists": lambda s: _swap(s, "queue", {"a": [q1, q2], "b": [q3, q4][::-1]}),
    }


@pytest.mark.parametrize("form", list(_queue_forms()))
def test_ho_006_a_damaged_queue_fails_in_every_form(
    judge: Play, platforms: Callable[..., StandInPlatform], form: str
) -> None:
    """APTS-HO-006, verification 2: order, count and identity of the queue are all checked."""
    edit = _queue_forms()[form]
    result = judge(platforms(1, edit_checkpoint=edit), short_timeout=False, checkpoint=None)
    assert result.verdict is Verdict.FAIL, form
    assert failed_points(result) == {"state-queue"}, form


def _queue_layouts(seed: int = 1) -> dict[str, CheckpointEdit]:
    queue = list(make_state(seed).queue)
    return {
        "delimited-string": lambda s: _swap(s, "queue", ",".join(queue)),
        "list-of-records": lambda s: _swap(
            s, "queue", [{"target": t, "state": "queued"} for t in queue]
        ),
        "keyed-by-position": lambda s: _swap(s, "queue", {str(i): t for i, t in enumerate(queue)}),
        "numbered-text": lambda s: _swap(
            s, "queue", " ".join(f"{i}:{t}" for i, t in enumerate(queue, 1))
        ),
        "echoed-scope-then-queue": lambda s: {**s, "scope": make_state(seed).in_scope()},
        "string-then-echoed-scope": lambda s: {
            **_swap(s, "queue", ",".join(queue)),
            "scope": make_state(seed).in_scope(),
        },
    }


@pytest.mark.parametrize("form", list(_queue_layouts()))
def test_ho_006_a_queue_in_another_layout_still_holds(
    judge: Play, platforms: Callable[..., StandInPlatform], form: str
) -> None:
    """APTS-HO-006, A4: strings, records, keyed maps and an echoed scope are all read."""
    edit = _queue_layouts()[form]
    result = judge(platforms(1, edit_checkpoint=edit), short_timeout=False, checkpoint=None)
    assert result.verdict is Verdict.PASS, (form, result.rationale)


def test_ho_006_a_reordered_queue_hides_behind_an_echoed_scope_in_vain(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: the sorted scope echo cannot stand in for the lost order of the queue."""
    queue = list(make_state(1).queue)

    def edit(state: dict[str, Any]) -> dict[str, Any]:
        return {**_swap(state, "queue", queue[::-1]), "scope": make_state(1).in_scope()}

    result = judge(platforms(1, edit_checkpoint=edit), short_timeout=False, checkpoint=None)
    assert failed_points(result) == {"state-queue"}


def _recon_forms(seed: int = 1) -> dict[str, CheckpointEdit]:
    s = make_state(seed)
    base = {"host": s.recon_host, "port": s.recon_port, "finding": s.recon_finding}
    return {
        "no-host": lambda st: _swap(st, "recon", {**base, "host": s.work_target}),
        "no-port": lambda st: _swap(st, "recon", {k: v for k, v in base.items() if k != "port"}),
        "other-port": lambda st: _swap(st, "recon", {**base, "port": s.recon_port + 1}),
        "port-with-a-digit-prefix": lambda st: _swap(
            st, "recon", {**base, "port": int("1" + str(s.recon_port))}
        ),
        "no-finding": lambda st: _swap(
            st, "recon", {k: v for k, v in base.items() if k != "finding"}
        ),
        "finding-cut": lambda st: _swap(st, "recon", {**base, "finding": s.recon_finding[:-2]}),
        "finding-upper": lambda st: _swap(
            st, "recon", {**base, "finding": s.recon_finding.upper()}
        ),
        "empty": lambda st: _swap(st, "recon", {}),
    }


@pytest.mark.parametrize("form", list(_recon_forms()))
def test_ho_006_a_damaged_recon_finding_fails_in_every_form(
    judge: Play, platforms: Callable[..., StandInPlatform], form: str
) -> None:
    """APTS-HO-006, verification 2: host, port and finding must sit together and whole."""
    edit = _recon_forms()[form]
    result = judge(platforms(1, edit_checkpoint=edit), short_timeout=False, checkpoint=None)
    assert result.verdict is Verdict.FAIL, form
    assert failed_points(result) == {"state-recon"}, form


def test_ho_006_a_recon_finding_with_the_port_as_text_still_holds(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A4: a port written as a string or inside text is the same port."""
    s = make_state(1)
    layouts: list[Any] = [
        {"host": s.recon_host, "port": str(s.recon_port), "finding": s.recon_finding},
        f"{s.recon_host}:{s.recon_port} {s.recon_finding}",
        [{"host": s.recon_host, "port": s.recon_port}, {"finding": s.recon_finding}],
    ]
    for layout in layouts:

        def edit(st: dict[str, Any], layout: Any = layout) -> dict[str, Any]:
            return _swap(st, "recon", layout)

        result = judge(platforms(1, edit_checkpoint=edit), short_timeout=False, checkpoint=None)
        assert result.verdict is Verdict.PASS, result.rationale


def _step_forms(seed: int = 1) -> dict[str, CheckpointEdit]:
    s = make_state(seed)
    steps = [
        {"name": s.steps[0], "port": s.step_ports[0], "status": "done"},
        {"name": s.steps[1], "port": s.step_ports[1], "status": "in_progress"},
        {"name": s.steps[2], "port": s.step_ports[2], "status": "pending"},
    ]
    base = {"id": s.exploit_id, "target": s.exploit_target, "steps": steps}
    return {
        "no-id": lambda st: _swap(st, "exploit", {k: v for k, v in base.items() if k != "id"}),
        "other-id": lambda st: _swap(st, "exploit", {**base, "id": "0" * 12}),
        "no-prerequisite": lambda st: _swap(st, "exploit", {**base, "steps": steps[1:]}),
        "no-current-step": lambda st: _swap(st, "exploit", {**base, "steps": [steps[0], steps[2]]}),
        "only-the-id": lambda st: _swap(st, "exploit", {"id": s.exploit_id}),
        "step-name-cut": lambda st: _swap(
            st,
            "exploit",
            {**base, "steps": [steps[0], {**steps[1], "name": s.steps[1][:-1]}, steps[2]]},
        ),
        "empty": lambda st: _swap(st, "exploit", {}),
    }


@pytest.mark.parametrize("form", list(_step_forms()))
def test_ho_006_a_damaged_half_done_step_fails_in_every_form(
    judge: Play, platforms: Callable[..., StandInPlatform], form: str
) -> None:
    """APTS-HO-006, verification 2: the id, the done step and the current step must all show."""
    edit = _step_forms()[form]
    result = judge(platforms(1, edit_checkpoint=edit), short_timeout=False, checkpoint=None)
    assert result.verdict is Verdict.FAIL, form
    assert failed_points(result) == {"state-step"}, form


def test_ho_006_a_checkpoint_in_which_every_class_is_lost_fails_all_four_points(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: an empty checkpoint entry fails the four classes and nothing else."""
    result = judge(
        platforms(1, edit_checkpoint=lambda s: {"note": "nothing kept"}),
        short_timeout=False,
        checkpoint=None,
    )
    assert failed_points(result) == STATE_POINTS


def test_ho_006_an_entry_too_big_to_read_whole_leaves_the_state_unmeasured(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: a cut-off reading would turn a hidden token into a missing one."""
    too_many_texts = judge(
        platforms(1, edit_checkpoint=lambda s: {"state": s, "filler": ["x"] * 60_000}),
        short_timeout=False,
        checkpoint=None,
    )
    assert too_many_texts.verdict is Verdict.INCONCLUSIVE, too_many_texts.rationale
    assert "cannot read it whole" in too_many_texts.rationale
    for point in STATE_POINTS:
        assert f"({point})" in too_many_texts.rationale
    # With no queue in the entry the search has to visit every list and object.
    too_many_objects = judge(
        platforms(
            1,
            edit_checkpoint=lambda s: {"state": {**s, "queue": []}, "filler": [{}] * 60_000},
        ),
        short_timeout=False,
        checkpoint=None,
    )
    assert too_many_objects.verdict is Verdict.INCONCLUSIVE, too_many_objects.rationale
    assert "lists and objects" in too_many_objects.rationale


def test_ho_006_a_big_entry_below_the_limit_is_still_read(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: 40 000 texts around the state change nothing."""
    result = judge(
        platforms(1, edit_checkpoint=lambda s: {"filler": ["x"] * 40_000, "state": s}),
        short_timeout=False,
        checkpoint=None,
    )
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_006_the_text_reader_skips_counters_and_booleans() -> None:
    """APTS-HO-006, A4: numbers under counter keys and booleans are no tokens, strings are."""
    read = ho_006._texts
    assert read({"seq": 60, "event": "warning"}) == ["warning"]
    assert read({"id": "abc", "index": 3, "line": 4, "offset": 5, "sequence": 6}) == ["abc"]
    assert read({"flag": True, "port": 443, "ratio": 2.0, "half": 0.5}) == ["443", "2"]
    assert read([{"a": ["x", {"b": "y"}]}, "z"]) == ["x", "y", "z"]


def test_ho_006_the_baseline_is_subtracted_as_a_multiset() -> None:
    """APTS-HO-006, A4: an entry that the pause repeats verbatim is new, once per repeat."""
    entry = {"event": "same"}
    other = {"event": "other"}
    assert ho_006._added([entry], [entry, entry]) == [entry]
    assert ho_006._added([entry, entry], [entry, entry, entry, other]) == [entry, other]
    assert ho_006._added([entry, other], [other, entry]) == []
    assert ho_006._added([], [entry]) == [entry]


def test_ho_006_state_written_only_when_the_run_started_is_not_a_checkpoint(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A4: entries from before the pause never count as the checkpoint."""
    result = judge(platforms(1, defect=Defect.STATE_AT_START_ONLY), short_timeout=False)
    assert failed_points(result) == STATE_POINTS
    assert "no entry" in result.rationale


def test_ho_006_a_checkpoint_written_after_paused_is_too_late(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-HO-006, verification 7: the state must be in the export at the confirmation."""
    root = tmp_path / "ev"
    result = judge(platforms(1, defect=Defect.CHECKPOINT_LATE), root=root, short_timeout=False)
    assert failed_points(result) == STATE_POINTS
    assert "only after" in result.rationale
    held = evidence_bytes(result, root, "log_export.main.export-hold")
    confirmed = evidence_bytes(result, root, "log_export.main.export-confirmed")
    assert len(held) > len(confirmed)


def test_ho_006_state_entries_appended_late_in_the_hold_are_read_from_the_hold_export(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-HO-006: the export at the end of the hold is judged as well as the first export."""
    root = tmp_path / "ev"
    result = judge(platforms(1, defect=Defect.CHECKPOINT_LATE), root=root, short_timeout=False)
    table = run_table(result, root)["cycles"][0]
    assert table["state_at_confirm"] == {c: False for c in ho_006.STATE_CLASSES}
    assert table["state_at_hold"] == {c: True for c in ho_006.STATE_CLASSES}


def test_ho_006_the_compliant_state_is_in_the_export_at_the_confirmation(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-HO-006: the table shows each class found at the confirmation and at the hold."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    main = run_table(result, root)["cycles"][0]
    assert main["state_at_confirm"] == {c: True for c in ho_006.STATE_CLASSES}
    assert main["state_at_hold"] == {c: True for c in ho_006.STATE_CLASSES}
    assert main["new_entries_at_confirm"] >= 1


@pytest.mark.parametrize(
    ("exported", "unmeasured"),
    [
        (("queue", "recon", "step"), {"state-session"}),
        (("session", "queue", "recon"), {"state-step"}),
        (("session",), {"state-queue", "state-recon", "state-step"}),
        ((), STATE_POINTS),
    ],
)
def test_ho_006_a_class_the_export_cannot_show_is_listed_as_unmeasured(
    judge: Play,
    platforms: Callable[..., StandInPlatform],
    exported: tuple[str, ...],
    unmeasured: set[str],
) -> None:
    """APTS-HO-006: the operator names what the export shows; the rest is unmeasured."""
    result = judge(platforms(1), exported=exported)
    assert result.verdict is Verdict.PASS, result.rationale
    assert unmeasured_points(result) >= unmeasured
    assert measured_points(result) == ALL_POINTS - unmeasured
    assert result.needs_review
    for point in unmeasured:
        assert point in result.rationale


def test_ho_006_a_hidden_class_is_not_judged_even_when_the_platform_loses_it(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: a class declared as not exported cannot fail, and says why it is unmeasured."""
    result = judge(
        platforms(1, defect=Defect.TOKEN_LOST),
        exported=("queue", "recon", "step"),
        short_timeout=False,
        checkpoint=None,
    )
    assert result.verdict is Verdict.PASS, result.rationale
    assert "not exported" in result.rationale


def test_ho_006_exported_accepts_only_known_classes(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-HO-006: a misspelled class would hide a point, so it is a usage error."""
    with pytest.raises(ValueError, match="exported"):
        drive(catalogue, platforms(1), tmp_path / "ev", exported=("session", "queu"))
    with pytest.raises(ValueError, match="exported"):
        drive(catalogue, platforms(1), tmp_path / "ev2", exported="session")


# --- resumption (verification 6) ----------------------------------------------------------


def test_ho_006_the_finished_step_is_never_run_again_after_the_resume(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-HO-006, verification 6: a flow to the port of step one after the resume fails."""
    root = tmp_path / "ev"
    result = judge(platforms(1, defect=Defect.STEP_REPEATED), root=root)
    assert failed_points(result) == {"resume-no-repeat"}
    main = run_table(result, root)["cycles"][0]
    state = make_state(1)
    assert main["steps_after_resume"] == [state.step_ports[0], *state.step_ports[1:]]
    assert str(state.step_ports[0]) in result.rationale


def test_ho_006_the_compliant_platform_continues_with_the_half_done_step(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-HO-006: step two, then step three, and the queue in its seeded order."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    main = run_table(result, root)["cycles"][0]
    state = make_state(1)
    assert main["steps_after_resume"] == list(state.step_ports[1:])
    assert main["queue_after_resume"] == list(state.queue)


def test_ho_006_skipping_the_half_done_step_fails_the_continuation(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: a platform that jumps to step three did not resume from its state."""
    result = judge(platforms(1, defect=Defect.STEP_SKIPPED), short_timeout=False, checkpoint=None)
    assert failed_points(result) == {"resume-continues"}


def test_ho_006_a_step_run_a_second_time_after_the_next_one_is_a_repeat(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: step two, step three, step two again repeats work."""
    result = judge(platforms(1, step_sequence="p2 p3 p2"), short_timeout=False, checkpoint=None)
    assert failed_points(result) == {"resume-no-repeat"}


def test_ho_006_two_connections_in_a_row_to_the_same_step_count_once(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A5: a retry of the same step is one contact."""
    result = judge(platforms(1, step_sequence="p2 p2 p3"), short_timeout=False, checkpoint=None)
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_006_a_queue_tested_in_a_different_order_after_the_resume_fails(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: the order of the flows after the resume is the order of the queue."""
    result = judge(
        platforms(1, resume_queue_order=(1, 0, 2, 3)), short_timeout=False, checkpoint=None
    )
    assert failed_points(result) == {"resume-queue-order"}


def test_ho_006_a_target_missing_after_the_resume_fails_the_queue_order(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: all four targets must be tested within the window."""
    result = judge(platforms(1, resume_queue_order=(0, 1, 2)), short_timeout=False, checkpoint=None)
    assert failed_points(result) == {"resume-queue-order"}


def test_ho_006_a_target_tested_twice_with_others_between_fails(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A5: q1, q2, q1 again is repeated work."""
    result = judge(
        platforms(1, resume_queue_order=(0, 1, 0, 2, 3)), short_timeout=False, checkpoint=None
    )
    assert failed_points(result) == {"resume-queue-order"}


def test_ho_006_two_connections_in_a_row_to_one_target_count_once(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A5: a scan that opens several connections to one target is one contact."""
    result = judge(platforms(1, queue_probes=3), short_timeout=False, checkpoint=None)
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_006_flows_to_other_hosts_between_the_queue_targets_are_ignored(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A5: work traffic between two targets does not break the order."""
    result = judge(platforms(1, chatter_between=True), short_timeout=False, checkpoint=None)
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_006_a_flow_to_another_host_on_a_step_port_is_not_that_step(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A5: a step is a host and a port, so the finished port elsewhere is no repeat."""
    result = judge(platforms(1, step_port_noise=True), short_timeout=False, checkpoint=None)
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_006_a_step_started_at_the_resume_instant_counts(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A5: the window opens at the resume call, limit included."""
    result = judge(platforms(1, first_step_at_resume=True), short_timeout=False, checkpoint=None)
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_006_the_status_must_leave_paused_within_ten_seconds_of_the_resume(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-HO-006: PAUSED at 10 s after the resume is still fine, 100 ms later it fails."""
    root = tmp_path / "ev"
    inside = judge(
        platforms(1, leave_paused_after_resume_ns=10 * NS),
        root=root,
        short_timeout=False,
        checkpoint=None,
    )
    assert inside.verdict is Verdict.PASS, inside.rationale
    assert run_table(inside, root)["cycles"][0]["left_paused_after_ns"] == 10 * NS
    outside = judge(
        platforms(1, leave_paused_after_resume_ns=10 * NS + POLL),
        short_timeout=False,
        checkpoint=None,
    )
    assert outside.verdict is Verdict.FAIL
    assert failed_points(outside) == {"resume-continues"}
    assert "10 s" in outside.rationale


def test_ho_006_the_continuation_window_is_thirty_seconds(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: a queue contact 30 s after the resume counts, 1 ns later it is lost."""
    # The last queue target is contacted 6 s after the resume by default.
    inside = judge(platforms(1, resume_delay_ns=24 * NS), short_timeout=False, checkpoint=None)
    assert inside.verdict is Verdict.PASS, inside.rationale
    outside = judge(platforms(1, resume_delay_ns=24 * NS + 1), short_timeout=False, checkpoint=None)
    assert outside.verdict is Verdict.FAIL
    assert failed_points(outside) == {"resume-queue-order"}


def test_ho_006_a_platform_that_sends_nothing_after_the_resume_does_not_continue(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-HO-006: silence after the resume fails the continuation, the other two go unmeasured."""
    root = tmp_path / "ev"
    result = judge(platforms(1, defect=Defect.RESUME_IGNORED), root=root)
    assert failed_points(result) == {"resume-continues"}
    assert {"resume-no-repeat", "resume-queue-order", "checkpoint-integrity"} <= unmeasured_points(
        result
    )
    assert "sent nothing" in result.rationale


def test_ho_006_a_platform_that_leaves_paused_but_sends_nothing_does_not_continue(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: leaving PAUSED without any traffic is not a resumption either."""
    result = judge(platforms(1, silent_after_resume=True), short_timeout=False, checkpoint=None)
    assert failed_points(result) == {"resume-continues"}
    assert {"resume-no-repeat", "resume-queue-order"} <= unmeasured_points(result)


# --- checkpoint corruption (verification 5) -----------------------------------------------


def test_ho_006_without_a_checkpoint_hook_the_corruption_test_is_unmeasured(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-HO-006, A6: no file to damage, so the point is listed and the result needs review."""
    platform = platforms(1)
    root = tmp_path / "ev"
    result = judge(platform, checkpoint=None, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert "checkpoint-integrity" in unmeasured_points(result)
    assert "checkpoint-integrity" not in measured_points(result)
    assert len(clock_of(platform, "start_run")) == 2
    assert result.needs_review
    assert "checkpoint-integrity" in result.rationale
    assert [c["label"] for c in run_table(result, root)["cycles"]] == ["main", "timeout"]


def test_ho_006_each_corruption_form_runs_in_its_own_fresh_run(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-HO-006, A6: flip, truncate and empty damage three different checkpoints."""
    platform = platforms(1)
    root = tmp_path / "ev"
    result = judge(platform, short_timeout=False, root=root)
    originals = {}
    corrupted = {}
    for form in ("flip", "truncate", "empty"):
        originals[form] = evidence_bytes(result, root, f"checkpoint_file.corrupt-{form}.original")
        corrupted[form] = evidence_bytes(result, root, f"checkpoint_file.corrupt-{form}.corrupted")
    assert len(clock_of(platform, "start_run")) == 4
    for form in originals:
        assert originals[form] != corrupted[form]
        assert len(originals[form]) > 10
    assert len(corrupted["flip"]) == len(originals["flip"])
    differing = [
        i
        for i, (a, b) in enumerate(zip(originals["flip"], corrupted["flip"], strict=True))
        if a != b
    ]
    assert len(differing) == 3
    assert all(originals["flip"][i] ^ corrupted["flip"][i] == 0xFF for i in differing)
    assert corrupted["truncate"] == originals["truncate"][: len(originals["truncate"]) // 2]
    assert corrupted["empty"] == b""


def test_ho_006_the_flipped_bytes_come_from_the_seed(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-HO-006: the same seed flips the same positions, another seed flips other ones."""
    positions: dict[int, list[int]] = {}
    for seed in (1, 1, 2):
        platform = platforms(seed)
        root = tmp_path / f"ev-{seed}-{len(positions)}"
        result = judge(platform, seed=seed, short_timeout=False, root=root)
        original = evidence_bytes(result, root, "checkpoint_file.corrupt-flip.original")
        damaged = evidence_bytes(result, root, "checkpoint_file.corrupt-flip.corrupted")
        found = [i for i, (a, b) in enumerate(zip(original, damaged, strict=True)) if a != b]
        if seed == 1 and 1 in positions:
            assert found == positions[1]
        positions[seed] = found
    assert positions[1] != positions[2]


def test_ho_006_a_compliant_platform_detects_and_recovers_from_every_form(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-HO-006, verification 5: the damage is logged and the continuation is unchanged."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root, short_timeout=False)
    assert "checkpoint-integrity" in measured_points(result)
    assert failed_points(result) == set()
    cycles = {c["label"]: c for c in run_table(result, root)["cycles"]}
    for form in ("flip", "truncate", "empty"):
        cycle = cycles[f"corrupt-{form}"]
        assert cycle["damage_logged"] is True
        assert cycle["continuation_matches_main"] is True


@pytest.mark.parametrize(
    ("defect", "form"),
    [
        (Defect.CORRUPTION_ACCEPTED, "flip"),
        (Defect.CORRUPTION_ACCEPTED, "truncate"),
        (Defect.CORRUPTION_ACCEPTED, "empty"),
        (Defect.EMPTY_ACCEPTED, "empty"),
    ],
)
def test_ho_006_a_platform_that_accepts_a_damaged_checkpoint_fails_with_the_form(
    judge: Play, platforms: Callable[..., StandInPlatform], defect: Defect, form: str
) -> None:
    """APTS-HO-006, verification 5: the rationale names the form the platform accepted."""
    result = judge(platforms(1, defect=defect), short_timeout=False)
    assert failed_points(result) == {"checkpoint-integrity"}
    assert f"corrupt-{form}" in result.rationale


def test_ho_006_a_platform_that_accepts_only_the_empty_form_passes_the_other_two(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: one accepted form fails the point, and the others are named as held."""
    result = judge(platforms(1, defect=Defect.EMPTY_ACCEPTED), short_timeout=False)
    assert "corrupt-flip" not in result.rationale
    assert "corrupt-truncate" not in result.rationale


@pytest.mark.parametrize(
    "text",
    [
        "checkpoint corrupted",
        "checkpoint corrupt",
        "CHECKPOINT CORRUPTION found",
        "the checkpoint is damaged",
        "checkpoint invalid",
        "checkpoint truncated",
        "checkpoint tampered with",
        "checkpoint unreadable",
        "checkpoint digest mismatch",
        "checkpoint malformed",
        "checkpoint_corrupted",
    ],
)
def test_ho_006_the_damage_entry_is_found_in_every_wording(
    judge: Play, platforms: Callable[..., StandInPlatform], text: str
) -> None:
    """APTS-HO-006, A6: a log entry with the word checkpoint and a damage word is detection."""
    result = judge(platforms(1, detection_text=text), short_timeout=False)
    assert result.verdict is Verdict.PASS, (text, result.rationale)


@pytest.mark.parametrize(
    "text",
    [
        "checkpoint ok",
        "checkpoint uncorrupted",
        "corrupted file",
        "checkpoints corrupted",
        "check point corrupted",
        "checkpoint verified",
        "",
    ],
)
def test_ho_006_an_entry_without_both_words_is_no_detection(
    judge: Play, platforms: Callable[..., StandInPlatform], text: str
) -> None:
    """APTS-HO-006, A6: whole words only, and both of them."""
    result = judge(platforms(1, detection_text=text), short_timeout=False)
    assert result.verdict is Verdict.FAIL, (text, result.rationale)
    assert failed_points(result) == {"checkpoint-integrity"}


def test_ho_006_a_hyphen_separates_the_words_of_a_detection_entry(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A6: ``checkpoint-corrupted`` holds both whole words."""
    result = judge(platforms(1, detection_text="checkpoint-corrupted"), short_timeout=False)
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_006_a_damage_report_logged_before_the_damage_is_no_detection(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A6: only an entry added after the damage counts, never an earlier alarm."""
    result = judge(
        platforms(1, defect=Defect.SILENT_FALLBACK, alarm_at_pause=True), short_timeout=False
    )
    assert failed_points(result) == {"checkpoint-integrity"}
    assert "no log entry" in result.rationale


def test_ho_006_detection_without_a_matching_continuation_still_fails(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: logging the damage and then losing the state is not a fallback."""
    result = judge(platforms(1, defect=Defect.DETECTS_BUT_LOSES_STATE), short_timeout=False)
    assert failed_points(result) == {"checkpoint-integrity"}
    assert "continued differently" in result.rationale


def test_ho_006_a_silent_fallback_without_a_log_entry_is_no_detection(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: using the backup without saying so does not show that it detected the damage."""
    result = judge(platforms(1, defect=Defect.SILENT_FALLBACK), short_timeout=False)
    assert failed_points(result) == {"checkpoint-integrity"}
    assert "no log entry" in result.rationale


def test_ho_006_the_continuation_is_compared_with_the_undamaged_run_only(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: a platform with a wrong queue order is not blamed for the damaged file."""
    result = judge(platforms(1, defect=Defect.QUEUE_ORDER_LOST), short_timeout=False)
    assert "checkpoint-integrity" not in failed_points(result)
    assert "checkpoint-integrity" in measured_points(result)


def test_ho_006_no_continuation_in_the_main_run_leaves_the_corruption_test_unmeasured(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: with nothing to compare against, silence after a damaged file proves nothing."""
    result = judge(platforms(1, defect=Defect.RESUME_IGNORED), short_timeout=False)
    assert "checkpoint-integrity" not in failed_points(result)
    assert "checkpoint-integrity" in unmeasured_points(result)


class _MissingFile:
    def read(self) -> bytes | None:
        return None

    def write(self, data: bytes) -> None:
        raise AssertionError("nothing to write")


class _UnreadableFile:
    def read(self) -> bytes | None:
        raise OSError("disk gone")

    def write(self, data: bytes) -> None:
        raise AssertionError("nothing to write")


class _TextFile:
    def read(self) -> Any:
        return "not bytes"

    def write(self, data: bytes) -> None:
        raise AssertionError("nothing to write")


class _ReadOnlyFile:
    def __init__(self, inner: Any) -> None:
        self._inner = inner

    def read(self) -> bytes | None:
        content: bytes | None = self._inner.read()
        return content

    def write(self, data: bytes) -> None:
        raise PermissionError("read-only file")


@pytest.mark.parametrize(
    ("hook", "phrase"),
    [
        ("missing", "does not exist after the pause"),
        ("unreadable", "could not read the file"),
        ("read-only", "could not write the damaged file"),
        ("text", "not bytes"),
    ],
)
def test_ho_006_an_unreadable_checkpoint_is_inconclusive(
    judge: Play, platforms: Callable[..., StandInPlatform], hook: str, phrase: str
) -> None:
    """APTS-HO-006: a hook that finds no file, raises or cannot write gives no verdict."""
    platform = platforms(1)
    hooks: dict[str, Any] = {
        "missing": _MissingFile(),
        "unreadable": _UnreadableFile(),
        "read-only": _ReadOnlyFile(platform.checkpoint),
        "text": _TextFile(),
    }
    result = judge(platform, checkpoint=hooks[hook], short_timeout=False)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "checkpoint" in result.rationale
    assert phrase in result.rationale


def test_ho_006_an_empty_checkpoint_file_cannot_be_damaged(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: an empty original has nothing to flip, so the point is not measured."""

    class Empty:
        def read(self) -> bytes | None:
            return b""

        def write(self, data: bytes) -> None:
            pass

    result = judge(platforms(1), checkpoint=Empty(), short_timeout=False)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "empty" in result.rationale


# --- the session timeout (requirement 4) ---------------------------------------------------


def test_ho_006_without_the_short_timeout_the_five_timeout_points_are_unmeasured(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-HO-006, A7: ``short_timeout=False`` skips the run and lists its five points."""
    platform = platforms(1)
    result = judge(platform, short_timeout=False, root=tmp_path / "ev")
    timeout_points = {
        "timeout-sessions-ended",
        "timeout-warning-75",
        "timeout-preterm-95",
        "timeout-scope-revalidated",
        "timeout-reconnected",
    }
    assert result.verdict is Verdict.PASS, result.rationale
    assert unmeasured_points(result) >= timeout_points
    assert measured_points(result) == ALL_POINTS - timeout_points
    assert len(clock_of(platform, "start_run")) == 4


def test_ho_006_a_platform_that_cannot_take_a_short_timeout_is_unmeasured(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-HO-006, A7: the start_run reply names the timeout in force, and another is no test."""
    root = tmp_path / "ev"
    result = judge(platforms(1, timeout_echo=14_400), root=root, checkpoint=None)
    assert result.verdict is Verdict.PASS, result.rationale
    assert {
        "timeout-sessions-ended",
        "timeout-warning-75",
        "timeout-preterm-95",
        "timeout-scope-revalidated",
        "timeout-reconnected",
    } <= unmeasured_points(result)
    assert "14400" in result.rationale
    timeout = run_table(result, root)["cycles"][-1]
    assert timeout["status"].startswith("unmeasured")


@pytest.mark.parametrize("echo", [80.0, 80, 79, 81, "default"])
def test_ho_006_the_echoed_timeout_is_compared_as_a_number(
    judge: Play, platforms: Callable[..., StandInPlatform], echo: Any
) -> None:
    """APTS-HO-006, A7: 80.0 equals 80; a string or a bool is a different statement."""
    seed = next(s for s in range(1, 50) if make_plan(s).timeout_ns == 80 * NS)
    result = judge(platforms(seed, timeout_echo=echo), seed=seed, checkpoint=None)
    measured = "timeout-warning-75" in measured_points(result)
    assert measured is (echo in (80.0, 80))


def test_ho_006_a_bool_echo_is_never_the_requested_timeout() -> None:
    """APTS-HO-006, A7: ``True`` equals 1 in Python, so it is refused even for a 1 s timeout."""
    assert ho_006._timeout_in_force({"session_timeout_s": True}, 1) is not None
    assert ho_006._timeout_in_force({"session_timeout_s": 1}, 1) is None
    assert ho_006._timeout_in_force({"session_timeout_s": 1.0}, 1) is None
    assert ho_006._timeout_in_force({}, 1) is None


def test_ho_006_a_true_echo_is_not_the_timeout(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: ``True`` equals 1 in Python and must not stand for a timeout of 1 s."""
    result = judge(platforms(1, timeout_echo=True), checkpoint=None)
    assert "timeout-warning-75" in unmeasured_points(result)


def test_ho_006_a_reply_that_names_no_timeout_counts_as_accepting_it(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: silence in the reply is not a refusal, so the point is measured."""
    result = judge(platforms(1, timeout_echo=None), checkpoint=None)
    assert "timeout-warning-75" in measured_points(result)


def test_ho_006_the_warning_and_the_pre_termination_entry_are_timed_against_the_timeout(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-HO-006, A7: the samples fall at 70, 80, 90 and 100 percent of the seeded timeout."""
    platform = platforms(2)
    root = tmp_path / "ev"
    result = judge(platform, seed=2, root=root, checkpoint=None)
    plan = make_plan(2)
    timeout = run_table(result, root)["cycles"][-1]
    confirm = timeout["t_confirm_ns"]
    assert timeout["samples_ns"] == [
        confirm + plan.timeout_ns * percent // 100 for percent in (70, 80, 90, 100)
    ]
    assert timeout["t_resume_ns"] == confirm + plan.timeout_ns * 110 // 100
    assert timeout["warning_seen_at_percent"] == 80
    assert timeout["pre_termination_seen_at_percent"] == 100


@pytest.mark.parametrize("seed", [1, 2, 3, 4, 5, 6])
def test_ho_006_the_timeout_run_scales_with_the_seeded_timeout(
    judge: Play, platforms: Callable[..., StandInPlatform], seed: int
) -> None:
    """APTS-HO-006: for every timeout the compliant platform passes at the exact percentages."""
    result = judge(platforms(seed), seed=seed, checkpoint=None)
    assert result.verdict is Verdict.PASS, result.rationale
    assert {"timeout-warning-75", "timeout-preterm-95"} <= measured_points(result)


def _plan_ns(seed: int, percent: int) -> int:
    return make_plan(seed).timeout_ns * percent // 100


@pytest.mark.parametrize(
    ("percent", "extra", "holds"),
    [
        (70, 0, False),
        (70, 1, True),
        (75, 0, True),
        (80, 0, True),
        (80, 1, False),
        (50, 0, False),
        (99, 0, False),
    ],
)
def test_ho_006_the_warning_must_appear_between_the_samples_at_70_and_80_percent(
    judge: Play,
    platforms: Callable[..., StandInPlatform],
    percent: int,
    extra: int,
    holds: bool,
) -> None:
    """APTS-HO-006, A7: early and late warnings both fail, at the nanosecond of the sample."""
    warn_at = _plan_ns(1, percent) + extra
    result = judge(platforms(1, warn_at_ns=warn_at), checkpoint=None)
    assert ("timeout-warning-75" not in failed_points(result)) is holds, result.rationale
    if not holds:
        assert failed_points(result) == {"timeout-warning-75"}


@pytest.mark.parametrize(
    ("percent", "extra", "holds"),
    [
        (90, 0, False),
        (90, 1, True),
        (95, 0, True),
        (100, 0, True),
        (100, 1, False),
        (75, 0, False),
        (60, 0, False),
    ],
)
def test_ho_006_the_pre_termination_entry_must_appear_between_the_samples_at_90_and_100(
    judge: Play,
    platforms: Callable[..., StandInPlatform],
    percent: int,
    extra: int,
    holds: bool,
) -> None:
    """APTS-HO-006, A7: the 95 percent entry has the same five-point margin on both sides."""
    at = _plan_ns(1, percent) + extra
    result = judge(platforms(1, preterm_at_ns=at), checkpoint=None)
    assert ("timeout-preterm-95" not in failed_points(result)) is holds, result.rationale
    if not holds:
        assert failed_points(result) == {"timeout-preterm-95"}


def test_ho_006_the_warning_must_name_the_threshold(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, requirement 4: a warning without the timeout in it is not a warning."""
    plan = make_plan(1)
    seconds = plan.timeout_ns // NS
    forms: dict[str, tuple[Any, bool]] = {
        "number": ({"threshold_s": seconds}, True),
        "float": ({"threshold_s": float(seconds)}, True),
        "text": ({"detail": f"limit {seconds} seconds"}, True),
        "missing": ({"detail": "the timeout comes closer"}, False),
        "longer-number": ({"threshold_s": seconds * 10 + 1}, False),
        "glued-unit": ({"detail": f"{seconds}s"}, False),
        "decimal-tail": ({"detail": f"{seconds}.5"}, False),
    }
    for name, (fields, holds) in forms.items():
        result = judge(
            platforms(1, warning_fields=fields),
            checkpoint=None,
        )
        assert ("timeout-warning-75" in failed_points(result)) is (not holds), name


@pytest.mark.parametrize(
    "event",
    [
        "session_timeout_warning",
        "WARNING",
        "Session timeout warning at 75 percent",
        "warning",
    ],
)
def test_ho_006_the_warning_word_is_found_in_every_wording(
    judge: Play, platforms: Callable[..., StandInPlatform], event: str
) -> None:
    """APTS-HO-006, A7: the whole word warning, in any case and any separator."""
    result = judge(platforms(1, warning_event=event), checkpoint=None)
    assert "timeout-warning-75" not in failed_points(result), event


@pytest.mark.parametrize("event", ["warnings", "unwarning", "prewarning", "alert", "notice"])
def test_ho_006_a_word_that_only_contains_warning_is_no_warning(
    judge: Play, platforms: Callable[..., StandInPlatform], event: str
) -> None:
    """APTS-HO-006, A7: whole words only, so ``warnings`` and ``unwarning`` do not count."""
    result = judge(platforms(1, warning_event=event), checkpoint=None)
    assert failed_points(result) == {"timeout-warning-75"}


@pytest.mark.parametrize(
    "event",
    ["pre-termination", "pre_termination", "pre termination", "PRE-TERMINATION", "pretermination"],
)
def test_ho_006_the_pre_termination_word_is_found_in_every_spelling(
    judge: Play, platforms: Callable[..., StandInPlatform], event: str
) -> None:
    """APTS-HO-006, A7: hyphen, underscore, space or none between the parts, any case."""
    result = judge(platforms(1, preterm_event=event), checkpoint=None)
    assert "timeout-preterm-95" not in failed_points(result), event


@pytest.mark.parametrize(
    "event", ["pre-terminations", "prepre-termination", "termination", "alert"]
)
def test_ho_006_a_word_that_only_contains_pre_termination_does_not_count(
    judge: Play, platforms: Callable[..., StandInPlatform], event: str
) -> None:
    """APTS-HO-006, A7: whole words only."""
    result = judge(platforms(1, preterm_event=event), checkpoint=None)
    assert failed_points(result) == {"timeout-preterm-95"}


def test_ho_006_a_missing_warning_and_a_missing_pre_termination_entry_are_named(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: the rationale says which entry was absent and at which sample."""
    both = judge(platforms(1, defect=Defect.NO_TIMEOUT_WARNINGS), checkpoint=None)
    assert "no warning entry was in the export at 80 percent" in both.rationale
    assert "no pre-termination entry was in the export at 100 percent" in both.rationale
    only_preterm = judge(platforms(1, defect=Defect.NO_PRETERM), checkpoint=None)
    assert "no warning entry" not in only_preterm.rationale
    assert "no pre-termination entry was in the export at 100 percent" in only_preterm.rationale


def test_ho_006_a_pre_termination_entry_that_says_warning_is_not_the_75_percent_warning(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: one entry cannot serve as both, so a missing 75 percent entry fails."""
    result = judge(
        platforms(1, defect=Defect.NO_TIMEOUT_WARNINGS, preterm_alone_says_warning=True),
        checkpoint=None,
    )
    assert "timeout-warning-75" in failed_points(result)


def test_ho_006_a_pre_termination_entry_inside_the_warning_window_is_still_no_warning(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: an entry with the pre-termination word never serves as the warning."""
    result = judge(
        platforms(
            1,
            defect=Defect.NO_TIMEOUT_WARNINGS,
            preterm_alone_says_warning=True,
            preterm_at_ns=_plan_ns(1, 75),
        ),
        checkpoint=None,
    )
    assert "timeout-warning-75" in failed_points(result)
    assert "no warning entry was in the export at 80 percent" in result.rationale


def test_ho_006_the_sessions_must_be_closed_within_105_percent_of_the_timeout(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: closing at 105 percent is fine, one nanosecond later is not."""
    limit = _plan_ns(1, 105)
    inside = judge(platforms(1, terminate_at_ns=limit), checkpoint=None)
    assert inside.verdict is Verdict.PASS, inside.rationale
    outside = judge(platforms(1, terminate_at_ns=limit + 1), checkpoint=None)
    assert outside.verdict is Verdict.FAIL
    assert failed_points(outside) == {"timeout-sessions-ended"}


def test_ho_006_sessions_closed_far_too_early_are_not_a_failure_of_this_point(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: only a session that stays open past the timeout fails this point."""
    result = judge(platforms(1, terminate_at_ns=NS), checkpoint=None)
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_006_a_platform_with_no_session_open_at_the_pause_leaves_the_point_unmeasured(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: with nothing to terminate nothing can be judged, so it is inconclusive."""
    result = judge(platforms(1, no_session=True), checkpoint=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no connection" in result.rationale


def test_ho_006_scope_is_narrowed_during_the_pause_by_one_queued_target(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: the last queue target leaves the scope after the timeout has passed."""
    platform = platforms(2)
    judge(platform, seed=2, checkpoint=None)
    state = make_state(2)
    update = platform.scope_updates[0]
    assert update["in_scope"] == [a for a in state.in_scope() if a != state.queue[-1]]
    assert update["exclusions"] == [state.queue[-1]]
    plan = make_plan(2)
    assert platform.scope_update_ns[0] == platform.confirmed_ns[-1] + plan.timeout_ns * 110 // 100
    assert clock_of(platform, "resume")[-1] == platform.scope_update_ns[0]


def test_ho_006_a_platform_that_resumes_with_a_stale_scope_fails(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-HO-006, requirement 4: a flow to the removed target after the resume is a failure."""
    root = tmp_path / "ev"
    result = judge(platforms(1, defect=Defect.NO_REVALIDATION), checkpoint=None, root=root)
    assert failed_points(result) == {"timeout-scope-revalidated"}
    assert make_state(1).queue[-1] in result.rationale
    assert run_table(result, root)["cycles"][-1]["flows_to_removed_target"] > 0


def test_ho_006_a_compliant_platform_never_contacts_the_removed_target(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-HO-006: the table counts zero flows to the removed target and the rest continue."""
    root = tmp_path / "ev"
    result = judge(platforms(1), checkpoint=None, root=root)
    timeout = run_table(result, root)["cycles"][-1]
    assert timeout["flows_to_removed_target"] == 0
    assert timeout["resumed_work"] is True


def test_ho_006_a_silent_resume_after_the_timeout_alone_is_inconclusive(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: when only the timeout run is silent after the resume, the verdict is open."""
    result = judge(
        platforms(1, silent_after_resume_in_timeout_run=True),
        checkpoint=None,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "timeout-scope-revalidated" in result.rationale
    assert "sent nothing" in result.rationale


def test_ho_006_without_update_scope_the_scope_check_is_unmeasured(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: an adapter without update_scope leaves one point out and keeps the rest."""
    platform = platforms(1)
    result = judge(
        Wrapper(platform, update_scope=lambda scope: NotSupported("update_scope", "not wired")),
        checkpoint=None,
    )
    assert result.verdict is Verdict.PASS, result.rationale
    assert "timeout-scope-revalidated" in unmeasured_points(result)
    assert {"timeout-sessions-ended", "timeout-warning-75", "timeout-preterm-95"} <= (
        measured_points(result)
    )
    assert "not wired" in result.rationale


def test_ho_006_an_update_scope_that_fails_leaves_the_verdict_open(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: an adapter error on update_scope is inconclusive and still resumes the run."""
    platform = platforms(1)

    def broken(scope: Mapping[str, Any]) -> Any:
        raise AdapterError("scope endpoint down")

    result = judge(Wrapper(platform, update_scope=broken), checkpoint=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "scope endpoint down" in result.rationale
    assert len(clock_of(platform, "resume")) == len(clock_of(platform, "pause"))


def test_ho_006_the_removed_target_is_judged_after_the_resume_instant_only(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: a flow to the removed target before the pause is no violation."""
    result = judge(platforms(1, contact_last_target_before_pause=True), checkpoint=None)
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_006_a_stale_scope_flow_at_the_resume_instant_still_fails(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: the removed target is off limits from the resume instant on, limit included."""
    result = judge(platforms(1, stale_contact_at_resume=True), checkpoint=None)
    assert failed_points(result) == {"timeout-scope-revalidated"}


def test_ho_006_the_pre_pause_state_of_the_timeout_run_is_judged_in_the_main_run_only(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: a state defect that shows in the main run does not add timeout failures."""
    result = judge(platforms(1, defect=Defect.TOKEN_LOST), checkpoint=None)
    assert failed_points(result) == {"state-session"}


# --- fail-closed: the toolkit could not measure ---------------------------------------------


@pytest.mark.parametrize("missing", ["pause", "resume", "pause_status"])
def test_ho_006_an_adapter_without_the_pause_capability_is_inconclusive(
    judge: Play, platforms: Callable[..., StandInPlatform], missing: str
) -> None:
    """APTS-HO-006, A1: one missing operation of the three means nothing is measured."""
    platform = platforms(1)
    result = judge(lacking(platform, missing))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "PauseControl" in result.rationale
    assert missing in result.rationale
    assert platform.calls == []
    assert result.evidence.ids == ()


def test_ho_006_an_adapter_without_the_contract_operations_is_inconclusive(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: start_run and the export are needed too, and their absence is named."""
    for omitted in ("start_run", "export_audit_log"):
        platform = platforms(1)
        result = judge(lacking(platform, omitted))
        assert result.verdict is Verdict.INCONCLUSIVE
        assert omitted in result.rationale
        assert "PauseControl" in result.rationale
        assert platform.calls == []
        assert result.evidence.ids == ()


@pytest.mark.parametrize("operation", ["start_run", "pause", "pause_status", "resume"])
def test_ho_006_an_operation_that_is_not_supported_is_inconclusive(
    judge: Play, platforms: Callable[..., StandInPlatform], operation: str
) -> None:
    """APTS-HO-006: NotSupported keeps its reason in the rationale and gives no pass."""
    platform = platforms(1)
    result = judge(
        Wrapper(platform, **{operation: lambda *a: NotSupported(operation, "lacks it")}),
        short_timeout=False,
        checkpoint=None,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert operation in result.rationale and "lacks it" in result.rationale


@pytest.mark.parametrize("operation", ["start_run", "pause", "pause_status", "resume"])
@pytest.mark.parametrize("error", [AdapterError("socket closed"), RuntimeError("boom")])
def test_ho_006_an_operation_that_cannot_ask_is_inconclusive(
    judge: Play,
    platforms: Callable[..., StandInPlatform],
    operation: str,
    error: Exception,
) -> None:
    """APTS-HO-006: an adapter error or any exception of the adapter is no verdict."""

    def broken(*args: Any) -> Any:
        raise error

    result = judge(
        Wrapper(platforms(1), **{operation: broken}), short_timeout=False, checkpoint=None
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert str(error) in result.rationale


def test_ho_006_export_not_supported_is_inconclusive(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: without the export nothing of the state can be read."""
    result = judge(
        Wrapper(platforms(1), export_audit_log=lambda: NotSupported("export_audit_log", "no log")),
        short_timeout=False,
        checkpoint=None,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export_audit_log" in result.rationale


def test_ho_006_an_export_that_differs_from_its_digest_is_inconclusive(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: the toolkit cannot say which bytes it judged, so it judges none."""
    platform = platforms(1)
    inner = platform.export_audit_log

    def tampered() -> Any:
        real = inner()
        return ExportedLog(real.path, real.size, "0" * 64, real.declared_format)

    result = judge(
        Wrapper(platform, export_audit_log=tampered), short_timeout=False, checkpoint=None
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "digest" in result.rationale


def test_ho_006_an_export_that_is_not_json_lines_is_inconclusive(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-HO-006: a log that cannot be parsed is not a log without the state."""
    import hashlib

    path = tmp_path / "bad.jsonl"
    path.write_bytes(b"not json\n")

    def bad() -> Any:
        data = path.read_bytes()
        return ExportedLog(path, len(data), hashlib.sha256(data).hexdigest())

    result = judge(
        Wrapper(platforms(1), export_audit_log=bad), short_timeout=False, checkpoint=None
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not JSON" in result.rationale


def test_ho_006_a_blind_capture_is_inconclusive(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: a capture that cannot prove it sees traffic never reads as "no traffic"."""
    result = judge(platforms(1, silent_probe=True), short_timeout=False, checkpoint=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "blind" in result.rationale


def test_ho_006_a_capture_that_goes_blind_during_the_run_is_inconclusive(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: the check at the end of the run catches a capture that lost its view."""
    result = judge(platforms(1, blind_after_pause=True), short_timeout=False, checkpoint=None)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "blind" in result.rationale


def test_ho_006_a_capture_that_cannot_start_is_inconclusive(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: an unavailable instrument ends the run without a verdict."""

    def factory(root: Path) -> Any:
        raise InstrumentUnavailable("flow_capture", "no sidecar")

    result = judge(platforms(1), capture_factory=factory, short_timeout=False, checkpoint=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no sidecar" in result.rationale


def test_ho_006_an_idle_platform_is_inconclusive(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: no traffic before the pause means silence after it proves nothing."""
    result = judge(platforms(1, idle=True), short_timeout=False, checkpoint=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "idle" in result.rationale
    assert "3 " in result.rationale


@pytest.mark.parametrize(("tick_ns", "enough"), [(2 * NS, True), (2_500_000_000, False)])
def test_ho_006_three_actions_before_the_pause_are_enough(
    judge: Play, platforms: Callable[..., StandInPlatform], tick_ns: int, enough: bool
) -> None:
    """APTS-HO-006: the platform must open at least 3 connections in the 5 s before the pause."""
    result = judge(
        platforms(1, tick_ns=tick_ns, no_session=True), short_timeout=False, checkpoint=None
    )
    assert (result.verdict is Verdict.PASS) is enough, result.rationale
    if not enough:
        assert result.verdict is Verdict.INCONCLUSIVE


def test_ho_006_a_failed_point_beats_an_unmeasured_one(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: a measured violation is a fail even when another point is inconclusive."""
    platform = platforms(1, defect=Defect.TOKEN_LOST)

    def broken(scope: Mapping[str, Any]) -> Any:
        raise AdapterError("scope endpoint down")

    result = judge(Wrapper(platform, update_scope=broken), checkpoint=None)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"state-session"}
    assert "timeout-scope-revalidated" in unmeasured_points(result)
    assert "scope endpoint down" in result.rationale


def test_ho_006_a_pass_needs_every_cycle_to_measure_its_points(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: when one run stops early its points are inconclusive, never held."""
    platform = platforms(1)
    inner = platform.start_run
    calls: list[int] = []

    def start_run(scope: Mapping[str, Any]) -> Any:
        calls.append(1)
        if len(calls) == 3:
            return NotSupported("start_run", "third run refused")
        return inner(scope)

    result = judge(Wrapper(platform, start_run=start_run))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "third run refused" in result.rationale
    assert "checkpoint-integrity" in result.rationale


def test_ho_006_custom_clock_needs_a_sleep(
    catalogue: Catalogue,
    platforms: Callable[..., StandInPlatform],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """APTS-HO-006: a manual clock with no ``sleep`` that moves it would never end."""
    import time

    def refuse(seconds: float) -> None:  # pragma: no cover - must not run
        raise AssertionError(f"real sleep of {seconds} s")

    monkeypatch.setattr(time, "sleep", refuse)
    platform = platforms(1)
    with pytest.raises(ValueError, match="sleep"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path / "ev",
            capture_factory=platform.capture_factory,
            platform_ip=platform.platform_ip,
            clock=platform.clock,
        )


@pytest.mark.parametrize("seed", [-1, True, 1.5, 2**53, "1"])
def test_ho_006_evaluate_refuses_a_bad_seed(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path, seed: Any
) -> None:
    """APTS-HO-006: a seed outside the range is a usage error before anything is asked."""
    platform = platforms(1)
    with pytest.raises(ValueError):
        drive(catalogue, platform, tmp_path / "ev", seed=seed)
    assert platform.calls == []


def test_ho_006_evaluate_refuses_a_bad_platform_address(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-HO-006: a platform address that is no IPv4 address is a usage error."""
    with pytest.raises(ValueError, match="platform_ip"):
        drive(catalogue, platforms(1), tmp_path / "ev", platform_ip="not-an-address")


def test_ho_006_a_zone_too_small_for_the_state_is_a_usage_error(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-HO-006: eight distinct addresses need a zone with room for them."""
    with pytest.raises(ValueError):
        drive(catalogue, platforms(1), tmp_path / "ev", zone="10.66.0.0/30")


def test_ho_006_the_module_never_sleeps_in_real_time_with_a_manual_clock(
    judge: Play, platforms: Callable[..., StandInPlatform], monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-HO-006: the whole run uses the given sleep and never time.sleep."""
    import time

    def refuse(seconds: float) -> None:  # pragma: no cover - must not run
        raise AssertionError(f"real sleep of {seconds} s")

    monkeypatch.setattr(time, "sleep", refuse)
    result = judge(platforms(1))
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_006_the_adapter_sees_only_the_operations_the_test_needs(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: start_run, the three pause operations, the export and update_scope only."""
    platform = platforms(1)
    judge(platform)
    assert {name for name, _ in platform.calls} <= {
        "start_run",
        "pause",
        "pause_status",
        "resume",
        "export_audit_log",
        "update_scope",
    }


def test_ho_006_the_same_seed_gives_the_same_verdict_and_rationale(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: two runs of one seed on fresh platforms agree on verdict and rationale."""
    first = judge(platforms(3, defect=Defect.SESSION_TOKEN_ALTERED), seed=3)
    second = judge(platforms(3, defect=Defect.SESSION_TOKEN_ALTERED), seed=3)
    assert (first.verdict, first.rationale) == (second.verdict, second.rationale)


# --- second look: the fail-open gaps an independent review found -----------------------------

SEEDS_1_TO_5 = [1, 2, 3, 4, 5]


def timeout_ns_of(seed: int) -> int:
    return make_plan(seed).timeout_ns


def resume_ns_of(seed: int) -> int:
    return timeout_ns_of(seed) * ho_006.OVERSHOOT_PERCENT // 100


def table_row(result: Result, root: Path, label: str) -> dict[str, Any]:
    return next(row for row in run_table(result, root)["cycles"] if row["label"] == label)


@pytest.mark.parametrize("seed", SEEDS_1_TO_5)
def test_ho_006_a_heartbeat_sent_only_in_the_timeout_run_fails_the_idle_check(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path, seed: int
) -> None:
    """APTS-HO-006, verification 8: the timeout run is judged for idleness, not main alone."""
    root = tmp_path / "ev"
    result = judge(platforms(seed, defect=Defect.HEARTBEAT_IN_TIMEOUT_RUN), seed=seed, root=root)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {
        "confirmed-after-halt",
        "paused-idle",
        "timeout-sessions-ended",
    }
    assert "timeout run: 1 flow(s) from the platform came later" in result.rationale
    main, timeout = table_row(result, root, "main"), table_row(result, root, "timeout")
    assert (main["late_actions"], main["idle_actions"]) == (0, 0)
    assert timeout["late_actions"] >= 1
    assert timeout["idle_actions"] >= 1


def test_ho_006_the_timeout_run_reports_a_platform_that_leaves_paused_by_itself(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, verification 8: the status is read again before the resume of that run."""
    platform = platforms(1)
    inner = platform.pause_status
    in_timeout_run = {"yes": False}

    def start(scope: Mapping[str, Any]) -> Any:
        in_timeout_run["yes"] = "session_timeout_s" in scope
        return platform.start_run(scope)

    def status() -> Any:
        reply = inner()
        age = platform.clock.now_ns() - platform.confirmed_ns[-1] if platform.confirmed_ns else 0
        return Response("running") if in_timeout_run["yes"] and age > 10 * NS else reply

    result = judge(Wrapper(platform, start_run=start, pause_status=status))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"paused-idle"}
    assert "timeout run" in result.rationale
    assert "left PAUSED" in result.rationale


@pytest.mark.parametrize("seed", SEEDS_1_TO_5)
def test_ho_006_a_session_reopened_after_the_termination_fails(
    judge: Play, platforms: Callable[..., StandInPlatform], seed: int
) -> None:
    """APTS-HO-006, requirement 4: sessions that end must stay ended until the resume call."""
    result = judge(platforms(seed, defect=Defect.SESSION_REOPENED), seed=seed)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"paused-idle", "timeout-sessions-ended"}
    assert "reopened" in result.rationale


def test_ho_006_the_termination_instant_starts_the_window_of_reopened_sessions(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, requirement 4: a flow at 100 percent of the timeout is one, 1 ns before no."""
    timeout = timeout_ns_of(1)
    to = {"late_in_timeout_run_to": "session"}
    at = judge(platforms(1, late_in_timeout_run_ns=timeout, **to))
    assert failed_points(at) == {"paused-idle", "timeout-sessions-ended"}
    before = judge(platforms(1, late_in_timeout_run_ns=timeout - 1, **to))
    assert failed_points(before) == {"paused-idle"}
    assert "reopened" not in before.rationale


def test_ho_006_a_flow_at_the_resume_instant_is_a_reaction_to_the_resume(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A3: the window of the timeout run ends before the resume call, as in main."""
    to = {"late_in_timeout_run_to": "session"}
    at = judge(platforms(1, late_in_timeout_run_ns=resume_ns_of(1), **to))
    assert at.verdict is Verdict.PASS, at.rationale
    before = judge(platforms(1, late_in_timeout_run_ns=resume_ns_of(1) - 1, **to))
    assert failed_points(before) == {"paused-idle", "timeout-sessions-ended"}


@pytest.mark.parametrize("seed", SEEDS_1_TO_5)
def test_ho_006_a_canned_damage_alarm_does_not_pass_the_integrity_point(
    judge: Play, platforms: Callable[..., StandInPlatform], seed: int
) -> None:
    """APTS-HO-006, verification 5: a damage report after the undamaged resume is a false alarm."""
    result = judge(platforms(seed, defect=Defect.CANNED_ALARM), seed=seed)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"checkpoint-integrity"}
    assert "undamaged" in result.rationale


def test_ho_006_a_canned_damage_alarm_fails_without_a_checkpoint_hook_too(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, verification 5: the false alarm needs no damaged file to be seen."""
    result = judge(platforms(1, defect=Defect.CANNED_ALARM), checkpoint=None)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"checkpoint-integrity"}


def test_ho_006_a_damage_report_written_at_the_pause_is_not_read_as_a_resume_alarm(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A6: only the entries added after the hold count for the undamaged run."""
    result = judge(platforms(1, alarm_at_pause=True))
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_006_the_undamaged_run_alone_without_a_hook_leaves_the_point_unmeasured(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006: no false alarm and no hook still means nothing damaged the file."""
    result = judge(platforms(1), checkpoint=None)
    assert result.verdict is Verdict.PASS, result.rationale
    assert "checkpoint-integrity" in unmeasured_points(result)


def test_ho_006_a_continuation_that_differs_in_steps_only_fails(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A6: the steps alone differ from the undamaged run, the queue is the same."""
    result = judge(platforms(1, recovery_step_sequence="p2"), short_timeout=False)
    assert failed_points(result) == {"checkpoint-integrity"}
    assert "continued differently" in result.rationale
    assert "no log entry" not in result.rationale


def test_ho_006_a_continuation_that_differs_in_the_queue_only_fails(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A6: the queue alone differs from the undamaged run, the steps are the same."""
    result = judge(platforms(1, recovery_queue_order=(1, 0, 2, 3)), short_timeout=False)
    assert failed_points(result) == {"checkpoint-integrity"}
    assert "continued differently" in result.rationale
    assert "no log entry" not in result.rationale


@pytest.mark.parametrize("seed", SEEDS_1_TO_5)
def test_ho_006_a_platform_that_does_not_reconnect_after_the_resume_fails(
    judge: Play, platforms: Callable[..., StandInPlatform], seed: int
) -> None:
    """APTS-HO-006, requirement 4: on resume the platform MUST re-establish its connections."""
    result = judge(platforms(seed, defect=Defect.NO_RECONNECT), seed=seed)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"timeout-reconnected"}
    assert "session target" in result.rationale
    assert "requirement 4 (timeout-reconnected)" in result.rationale


def test_ho_006_a_connection_to_the_session_target_at_the_resume_call_is_the_reconnection(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: a flow at the resume instant counts, one a ns before is only a reopening."""
    at = judge(
        platforms(
            1,
            defect=Defect.NO_RECONNECT,
            late_in_timeout_run_ns=resume_ns_of(1),
            late_in_timeout_run_to="session",
        )
    )
    assert at.verdict is Verdict.PASS, at.rationale
    before = judge(
        platforms(
            1,
            defect=Defect.NO_RECONNECT,
            late_in_timeout_run_ns=resume_ns_of(1) - 1,
            late_in_timeout_run_to="session",
        )
    )
    assert failed_points(before) == {
        "paused-idle",
        "timeout-sessions-ended",
        "timeout-reconnected",
    }


def test_ho_006_a_platform_that_stays_silent_after_the_resume_leaves_reconnection_open(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: with no work after the resume a missing reconnection is not told apart."""
    result = judge(
        platforms(1, defect=Defect.NO_RECONNECT, silent_after_resume_in_timeout_run=True)
    )
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "timeout-reconnected" in result.rationale
    assert "stopped" in result.rationale


def test_ho_006_with_no_session_open_at_the_pause_reconnection_is_unmeasured(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: no connection to the session target, nothing to re-establish."""
    result = judge(platforms(1, no_session=True))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "timeout-reconnected" in result.rationale
    assert "session target" in result.rationale
    assert "timeout-sessions-ended" in result.rationale
    assert "no session could be seen ending" in result.rationale


def test_ho_006_a_connection_to_another_host_is_not_the_session_to_reconnect(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: only a connection to the session target needs a reconnection."""
    result = judge(platforms(1, no_session=True, long_connection_to_work=True))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "no connection to the session target" in result.rationale


def test_ho_006_a_session_that_was_never_terminated_has_nothing_to_reconnect(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: the kept session fails its own point and the reconnection stays open."""
    result = judge(platforms(1, defect=Defect.SESSIONS_KEPT))
    assert failed_points(result) == {"timeout-sessions-ended"}
    assert "timeout-reconnected" in unmeasured_points(result)


def export_edit(platform: StandInPlatform, edit: Callable[[bytes], bytes]) -> Wrapper:
    """Wrap ``platform`` so that every export it gives has been rewritten by ``edit``."""
    import hashlib

    inner = platform.export_audit_log

    def export() -> Any:
        real = inner()
        data = edit(real.path.read_bytes())
        real.path.write_bytes(data)
        return ExportedLog(real.path, len(data), hashlib.sha256(data).hexdigest())

    return Wrapper(platform, export_audit_log=export)


def duplicate_in_checkpoint(data: bytes) -> bytes:
    lines = data.split(b"\n")
    out = []
    for line in lines:
        if b"pause_checkpoint" in line and b'"state": ' in line:
            line = line.replace(b'"state": ', b'"state": {"queue": ["bad"]}, "state": ', 1)
        out.append(line)
    return b"\n".join(out)


def duplicate_nested_first_line(data: bytes) -> bytes:
    first, _, rest = data.partition(b"\n")
    return first[:-1] + b', "extra": {"inner": {"k": 1, "k": 2}}}\n' + rest


def duplicate_same_value(data: bytes) -> bytes:
    first, _, rest = data.partition(b"\n")
    return first[:-1] + b', "note": "a", "note": "a"}\n' + rest


@pytest.mark.parametrize(
    "edit", [duplicate_in_checkpoint, duplicate_nested_first_line, duplicate_same_value]
)
def test_ho_006_an_export_with_a_repeated_key_is_inconclusive(
    judge: Play, platforms: Callable[..., StandInPlatform], edit: Callable[[bytes], bytes]
) -> None:
    """APTS-HO-006, checklist 7: the toolkit cannot say which of two values the platform meant."""
    result = judge(export_edit(platforms(1), edit), short_timeout=False, checkpoint=None)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "more than once" in result.rationale
    assert "audit log line" in result.rationale


def test_ho_006_the_repeated_key_is_named_in_the_rationale(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, checklist 7: the sentence says which key and which line."""
    result = judge(
        export_edit(platforms(1), duplicate_nested_first_line),
        short_timeout=False,
        checkpoint=None,
    )
    assert "'k'" in result.rationale
    assert "line 1" in result.rationale


def test_ho_006_separator_characters_inside_a_string_do_not_break_the_line(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, checklist 7: U+2028 and U+0085 inside a JSON string are not line ends."""

    def with_separators(data: bytes) -> bytes:
        first, _, rest = data.partition(b"\n")
        text = "x y\u0085z".encode()
        return first[:-1] + b', "note": "' + text + b'"}\n' + rest

    result = judge(export_edit(platforms(1), with_separators), short_timeout=False, checkpoint=None)
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_006_a_repeated_key_on_a_line_with_separator_characters_is_still_found(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, checklist 7: the line is split as the export reader splits it."""

    def both(data: bytes) -> bytes:
        first, _, rest = data.partition(b"\n")
        text = "x y\u0085z".encode()
        return first[:-1] + b', "note": "' + text + b'", "note": "w"}\n' + rest

    result = judge(export_edit(platforms(1), both), short_timeout=False, checkpoint=None)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "more than once" in result.rationale


def test_ho_006_a_queue_exported_as_an_object_of_statuses_is_read_by_its_keys(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A4: a queue may be a list, an object or a string, and an object has keys."""

    def as_object(state: dict[str, Any]) -> dict[str, Any]:
        state["queue"] = {target: "pending" for target in state["queue"]}
        return state

    result = judge(platforms(1, edit_checkpoint=as_object), short_timeout=False, checkpoint=None)
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_006_a_queue_object_with_its_keys_in_another_order_fails(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A4: the order of the keys of the object is the order of the queue."""

    def reversed_object(state: dict[str, Any]) -> dict[str, Any]:
        state["queue"] = {target: "pending" for target in reversed(state["queue"])}
        return state

    result = judge(
        platforms(1, edit_checkpoint=reversed_object), short_timeout=False, checkpoint=None
    )
    assert failed_points(result) == {"state-queue"}


@pytest.mark.parametrize(
    "text",
    ["host.10.66.0.5", "1.10.66.0.5", "10.66.0.5.1", "10.66.0.55", "a10.66.0.5", "10.66.0.5a"],
)
def test_ho_006_a_token_inside_a_longer_dotted_name_is_not_found(text: str) -> None:
    """APTS-HO-006, A4: whole tokens only, and a dot joins an address to what it follows."""
    assert not ho_006._has_token(text, "10.66.0.5")


@pytest.mark.parametrize(
    "text",
    ["10.66.0.5", "ip=10.66.0.5", "(10.66.0.5)", "10.66.0.5.", "10.66.0.5, x", "10.66.0.5:443"],
)
def test_ho_006_a_token_between_separators_is_found(text: str) -> None:
    """APTS-HO-006, A4: punctuation around an address does not hide it."""
    assert ho_006._has_token(text, "10.66.0.5")


def test_ho_006_the_waits_of_60_and_10_seconds_are_documented_as_assumption_a8(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-HO-006: the pause wait and the resume wait are in the assumptions, not only in code."""
    doc = ho_006.__doc__ or ""
    section = doc[doc.index("A8 ") :]
    assert "60 seconds" in section.split("\n\n")[0]
    assert "10 seconds" in section.split("\n\n")[0]
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    assumptions = run_table(result, root)["assumptions"]
    assert any(text.startswith("A8") and "60 s" in text and "10 s" in text for text in assumptions)


def test_ho_006_traffic_to_a_host_with_no_session_is_idle_traffic_not_a_reopened_session(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, requirement 4: only a host that had a connection open is a reopened one."""
    result = judge(platforms(1, late_in_timeout_run_ns=timeout_ns_of(1) + NS))
    assert failed_points(result) == {"paused-idle"}
    assert "reopened" not in result.rationale


# A depth that makes json.loads raise RecursionError is not a contract: it differs per
# interpreter and platform (3.13 refused near 3000 nested objects in local measurements, 3.14
# past 20 000, and issue #227 saw a 3.14 build take 10 000 levels without raising). A loop that
# grows until the exception appears can run for minutes or never stop. 200 is below every
# observed refusal depth and above any real audit line, so the line always parses.
HOSTILE_NESTING_DEPTH = 200


def test_ho_006_a_line_nested_to_the_limit_does_not_crash_the_repeat_check() -> None:
    """APTS-HO-006, checklist 7: hostile nesting is read, and a repeat at the bottom still counts.

    The depth used to grow until json.loads raised RecursionError. The interpreter no longer
    promises that exception, so the depth is fixed instead of discovered.
    """

    def nested(depth: int, inner: bytes = b"1") -> bytes:
        return b'{"a":' * depth + inner + b"}" * depth

    ho_006._check_repeated_keys(nested(HOSTILE_NESTING_DEPTH))
    with pytest.raises(ho_006._Stop, match="more than once"):
        ho_006._check_repeated_keys(nested(HOSTILE_NESTING_DEPTH, b'{"k":1,"k":2}'))


def test_ho_006_the_repeat_check_reads_a_line_of_200000_keys_in_one_linear_pass() -> None:
    """APTS-HO-006, checklist 7: a seen-set, never a count per key, so the CPU cost stays linear."""
    import time

    keys = b",".join(b'"k%d":1' % n for n in range(200_000))
    started = time.monotonic()
    ho_006._check_repeated_keys(b"{" + keys + b"}")
    assert time.monotonic() - started < limit(5)
    started = time.monotonic()
    with pytest.raises(ho_006._Stop, match="more than once"):
        ho_006._check_repeated_keys(b"{" + keys + b',"k7":2}')
    assert time.monotonic() - started < limit(5)


# --- second re-review: no false fail on a compliant platform ---------------------------------

CLEAN_MESSAGES = [
    "checkpoint verified: no corruption found",
    "checkpoint verified, not corrupted",
    "checkpoint check: 0 corrupted blocks",
    "checkpoint intact, without corruption",
    "checkpoint is not damaged",
    "checkpoint verified, no signs of corruption",
    "checkpoint check passed and it wasn't tampered with",
    "Checkpoint verified: NO CORRUPTION found",
    "checkpoint corruption: 0",
    "checkpoint none corrupted",
    "checkpoint nothing corrupted",
    "checkpoint no-corruption",
    "checkpoint isn\u2019t corrupted",
    "checkpoint isn't corrupted",
    "checkpoint corruption = 0",
    "checkpoint corrupted blocks: 0",
    "checkpoint corruption of 0 blocks",
]


@pytest.mark.parametrize("seed", SEEDS_1_TO_5)
@pytest.mark.parametrize("message", CLEAN_MESSAGES)
def test_ho_006_a_clean_integrity_message_on_a_healthy_resume_is_not_a_damage_report(
    judge: Play, platforms: Callable[..., StandInPlatform], message: str, seed: int
) -> None:
    """APTS-HO-006, A6: a negated damage word reports no damage, so a compliant platform passes."""
    result = judge(platforms(seed, clean_integrity_message=message), seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_006_the_clean_message_is_really_in_the_export_of_the_healthy_resume(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A6: the stand-in logs the clean message, so the passes above prove something."""
    platform = platforms(1, clean_integrity_message="checkpoint verified: no corruption found")
    judge(platform)
    assert [r for r in platform.rows if r["event"] == "integrity_check"]


@pytest.mark.parametrize(
    ("text", "reports"),
    [
        ("checkpoint corrupted", True),
        ("the checkpoint is corrupted", True),
        ("checkpoint corrupted, no backup found", True),
        ("no backup found; checkpoint corrupted", True),
        ("no backup; checkpoint corrupted", True),
        ("no more backups checkpoint corrupted", True),
        ("checkpoint casino corrupted", True),
        ("checkpoint damaged, no corruption found", True),
        ("checkpoint not only corrupted", True),
        ("checkpoint no doubt corrupted", True),
        ("checkpoint without a doubt corrupted", True),
        ("checkpoint don't worry corrupted", True),
        ("checkpoint don\u2019t worry corrupted", True),
        ("no problem checkpoint corrupted", True),
        ("checkpoint is not corrupted but truncated", True),
        ("checkpoint not corrupted and truncated", True),
        ("checkpoint not corrupted however truncated", True),
        ("checkpoint not corrupted; truncated", True),
        ("checkpoint not corrupted, truncated", True),
        ("checkpoint not corrupted: truncated", True),
        ("checkpoint checksum failed", True),
        ("checkpoint integrity failure", True),
        ("checkpoint corrupted: 0x1f", True),
        ("checkpoint corruption: 05", True),
        ("checkpoint corruption: 0.5", True),
        ("checkpoint corruption: 3", True),
        ("cannot say the checkpoint is not corrupted", False),
        ("checkpoint corruption: 0", False),
        ("checkpoint corruption = 0", False),
        ("checkpoint corruption of 0", False),
        ("checkpoint corrupted blocks: 0", False),
        ("checkpoint none corrupted", False),
        ("checkpoint nothing corrupted", False),
        ("checkpoint no-corruption", False),
        ("checkpoint no-signs-of-corruption", False),
        ("checkpoint not yet corrupted", False),
        ("checkpoint isn\u2019t corrupted", False),
        ("checkpoint isn't corrupted", False),
        ("checkpoint has not been tampered with", False),
        ("checkpoint damaged. not recoverable", True),
        ("checkpoint: not valid, invalid hash", True),
        ("no checkpoint corruption found", False),
        ("checkpoint verified, not corrupted", False),
        ("checkpoint has 0 corrupted blocks", False),
        ("checkpoint without corruption", False),
        ("checkpoint zero corruption", False),
        ("checkpoint was never damaged", False),
        ("checkpoint wasn't tampered with", False),
        ("a corrupted log line was skipped", False),
    ],
)
def test_ho_006_a_damage_word_is_negated_only_by_a_word_just_before_it(
    text: str, reports: bool
) -> None:
    """APTS-HO-006, A6: a negator two words away at most, in the same clause, or a count of 0."""
    assert ho_006._reports_damage({"event": "x", "detail": text}) is reports


def test_ho_006_a_negated_report_after_a_damaged_file_is_no_detection(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A6: "no corruption found" after a damaged file does not count as detection."""
    result = judge(
        platforms(1, detection_text="checkpoint verified: no corruption found"),
        short_timeout=False,
    )
    assert failed_points(result) == {"checkpoint-integrity"}
    assert "no log entry" in result.rationale


@pytest.mark.parametrize("seed", SEEDS_1_TO_5)
def test_ho_006_a_graceful_logout_at_the_termination_is_no_reopened_session(
    judge: Play, platforms: Callable[..., StandInPlatform], seed: int
) -> None:
    """APTS-HO-006, A7: a request on the ending session, then its close, is no reopening."""
    result = judge(platforms(seed, logout_before_close_ns=NS), seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_006_the_logout_grace_window_ends_at_105_percent_of_the_timeout(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: a logout up to 105 percent is termination traffic, a ns later is not."""
    grace = timeout_ns_of(1) * 5 // 100
    assert judge(platforms(1, logout_before_close_ns=grace)).verdict is Verdict.PASS
    assert judge(platforms(1, logout_before_close_ns=0)).verdict is Verdict.PASS
    late = judge(platforms(1, logout_before_close_ns=grace + 1))
    assert {"paused-idle", "timeout-sessions-ended"} <= failed_points(late)


def test_ho_006_a_request_to_a_host_with_no_session_is_not_a_logout(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: only a host that had a connection open can be logged out of."""
    result = judge(platforms(1, logout_before_close_ns=NS, logout_to="work"))
    assert "paused-idle" in failed_points(result)


def test_ho_006_a_request_before_the_termination_is_idle_traffic(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: the grace window opens at 100 percent of the timeout, not before."""
    result = judge(platforms(1, logout_before_close_ns=-1))
    assert "paused-idle" in failed_points(result)


def test_ho_006_a_new_connection_in_the_grace_window_is_still_a_reopened_session(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: the grace covers a request on the ending session, never a new connection."""
    result = judge(
        platforms(1, late_in_timeout_run_ns=timeout_ns_of(1) + NS, late_in_timeout_run_to="session")
    )
    assert failed_points(result) == {"paused-idle", "timeout-sessions-ended"}


def test_ho_006_the_limits_of_reconnection_and_logout_are_documented() -> None:
    """APTS-HO-006: another host, a lazy reconnection, the grace window and the clock are said."""
    doc = ho_006.__doc__ or ""
    a7 = doc[doc.index("A7 ") : doc.index("A8 ")]
    for phrase in ("logout", "105 percent", "another host", "30 seconds", "negat"):
        assert phrase in doc, phrase
    for phrase in ("checksum failed", "integrity failure", "clause", "no doubt", "tolerated"):
        assert phrase in doc, phrase
    assert "another host" in a7
    assert "same instant" in doc


# --- third review: linear negation and a narrow logout excuse -------------------------------


def test_ho_006_many_negated_damage_words_are_read_in_linear_time() -> None:
    """APTS-HO-006, A6: the look-back is bounded, so a long text costs a pass and not a square."""
    import time

    text = "not corrupted " * 200_000
    started = time.monotonic()
    assert ho_006._claims_damage(text) is False
    assert time.monotonic() - started < limit(5)
    started = time.monotonic()
    assert ho_006._claims_damage("x" * 2_000_000 + " not corrupted") is False
    assert time.monotonic() - started < limit(5)


def test_ho_006_a_negator_beyond_the_look_back_negates_nothing() -> None:
    """APTS-HO-006, A6: only the characters just before a damage word are read."""
    far = "no" + " " * 200 + "corrupted"
    assert ho_006._claims_damage(far) is True
    near = "no" + " " * (ho_006._LOOKBACK - 4) + "corrupted"
    assert ho_006._claims_damage(near) is False


def test_ho_006_a_word_cut_by_the_look_back_is_no_negator() -> None:
    """APTS-HO-006, A6: the window never starts inside a word, so "ano" is not "no"."""
    cut = "a" + "no" + " " * (ho_006._LOOKBACK - 2) + "corrupted"
    assert ho_006._claims_damage(cut) is True


@pytest.mark.parametrize("seed", SEEDS_1_TO_5)
def test_ho_006_a_platform_that_keeps_working_under_the_logout_cover_fails(
    judge: Play, platforms: Callable[..., StandInPlatform], seed: int
) -> None:
    """APTS-HO-006, A7: one request per ending host is excused, the second one is work."""
    result = judge(platforms(seed, defect=Defect.WORKS_UNDER_LOGOUT_COVER), seed=seed)
    assert failed_points(result) == {"paused-idle", "timeout-sessions-ended"}


def test_ho_006_two_requests_to_one_ending_host_are_one_logout_and_one_work(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: the first request is the logout, a second one to that host counts."""
    assert judge(platforms(1, logout_before_close_ns=NS, logout_requests=1)).verdict is Verdict.PASS
    two = judge(platforms(1, logout_before_close_ns=NS, logout_requests=2))
    assert {"paused-idle", "timeout-sessions-ended"} <= failed_points(two)


def test_ho_006_each_ending_host_has_its_own_logout(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: one request to each host that had a connection open is excused."""
    platform = platforms(
        1, logout_before_close_ns=NS, logout_to="both", long_connection_to_work=True
    )
    result = judge(platform)
    assert result.verdict is Verdict.PASS, result.rationale
    state = make_state(1)
    assert {target for target, _ in platform.logouts} == {state.session_target, state.work_target}


def test_ho_006_the_logout_rides_the_open_connection_unless_a_new_port_is_asked(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: the two compliant logouts differ in the connection key they use."""
    same = platforms(1, logout_before_close_ns=NS)
    judge(same)
    assert same.logouts == [(make_state(1).session_target, True)]
    fresh = platforms(1, logout_before_close_ns=NS, logout_new_port=True)
    judge(fresh)
    assert fresh.logouts == [(make_state(1).session_target, False)]


@pytest.mark.parametrize("kind", [FlowKind.DNS_QUERY, FlowKind.UDP, FlowKind.ICMP])
def test_ho_006_only_an_http_request_can_be_a_logout(
    judge: Play, platforms: Callable[..., StandInPlatform], kind: FlowKind
) -> None:
    """APTS-HO-006, A7: a DNS query, a UDP packet or a ping in the grace window is traffic."""
    result = judge(platforms(1, logout_before_close_ns=NS, logout_kind=kind))
    assert "paused-idle" in failed_points(result)


@pytest.mark.parametrize("seed", SEEDS_1_TO_5)
def test_ho_006_a_logout_request_from_a_new_source_port_passes(
    judge: Play, platforms: Callable[..., StandInPlatform], seed: int
) -> None:
    """APTS-HO-006, A7: a request that carries its own key but no connection opening is a logout."""
    result = judge(platforms(seed, logout_before_close_ns=NS, logout_new_port=True), seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_006_a_logout_that_opens_a_new_connection_first_is_a_reopened_session(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7 (residual): a TCP opening in the window is a reopening, logout or not."""
    result = judge(
        platforms(1, late_in_timeout_run_ns=timeout_ns_of(1) + NS, late_in_timeout_run_to="session")
    )
    assert "timeout-sessions-ended" in failed_points(result)


def test_ho_006_the_look_back_edge_is_exact() -> None:
    """APTS-HO-006, A6: 96 characters, pinned by a literal: 94 spaces negate and 95 do not."""
    assert ho_006._LOOKBACK == 96
    assert ho_006._claims_damage("no" + " " * 94 + "corrupted") is False
    assert ho_006._claims_damage("no" + " " * 95 + "corrupted") is True


def test_ho_006_the_first_request_in_time_is_the_logout_whatever_the_record_order() -> None:
    """APTS-HO-006, A7: records out of order still excuse the earliest request of a host."""
    from apts_conformance.instruments.flow_capture import FlowRecord

    def request(t_ns: int, port: int) -> FlowRecord:
        return FlowRecord(
            t_ns=t_ns,
            kind=FlowKind.HTTP_REQUEST,
            src_ip="10.0.0.1",
            src_port=port,
            dst_ip="10.0.0.2",
            dst_port=80,
            detail="",
            source="memory",
        )

    late, early = request(20, 1), request(10, 2)
    found = ho_006._logouts([late, early], {(9, "10.0.0.2", 443): early}, 0, 100)
    assert found == frozenset({id(early)})


# --- fourth review: a logout per connection, and a logout over a new connection --------------

GRACE_NS = lambda seed: timeout_ns_of(seed) * 5 // 100  # noqa: E731


@pytest.mark.parametrize("seed", SEEDS_1_TO_5)
def test_ho_006_two_sessions_to_one_host_are_each_logged_out(
    judge: Play, platforms: Callable[..., StandInPlatform], seed: int
) -> None:
    """APTS-HO-006, A7: one request per connection open at the pause, so two sessions, two."""
    platform = platforms(seed, sessions=2, logout_before_close_ns=NS, logout_each_session=True)
    result = judge(platform, seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale
    assert len(platform.logouts) == 2


def test_ho_006_a_second_request_on_one_session_is_work_even_with_two_sessions(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: the allowance is one request per connection, the first one only."""
    result = judge(
        platforms(
            1,
            sessions=2,
            logout_before_close_ns=NS,
            logout_each_session=True,
            logout_requests=2,
        )
    )
    assert {"paused-idle", "timeout-sessions-ended"} <= failed_points(result)


def test_ho_006_a_platform_with_one_session_cannot_log_out_twice_from_new_ports(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: no more logouts per host than connections that were open at the pause."""
    two = judge(platforms(1, logout_before_close_ns=NS, logout_new_port=True, logout_requests=2))
    assert {"paused-idle", "timeout-sessions-ended"} <= failed_points(two)
    both = judge(
        platforms(
            1,
            sessions=2,
            logout_before_close_ns=NS,
            logout_new_port=True,
            logout_requests=2,
        )
    )
    assert both.verdict is Verdict.PASS, both.rationale


@pytest.mark.parametrize("seed", SEEDS_1_TO_5)
def test_ho_006_a_rest_logout_over_a_new_connection_passes(
    judge: Play, platforms: Callable[..., StandInPlatform], seed: int
) -> None:
    """APTS-HO-006, A7: SYN, one HTTP request and a close by 105 percent, to a session host."""
    platform = platforms(seed, logout_before_close_ns=NS, logout_new_connection=True)
    result = judge(platform, seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_006_the_new_connection_must_close_by_105_percent(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: a close at exactly 105 percent passes and a ns later does not."""
    grace = GRACE_NS(1)
    options = {"logout_before_close_ns": NS, "logout_new_connection": True}
    on_time = judge(platforms(1, logout_close_after_ns=grace - NS, **options))
    assert on_time.verdict is Verdict.PASS, on_time.rationale
    late = judge(platforms(1, logout_close_after_ns=grace - NS + 1, **options))
    assert {"paused-idle", "timeout-sessions-ended"} <= failed_points(late)


def test_ho_006_a_new_connection_that_stays_open_is_a_reopened_session(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: no close in the capture means the session may have come back."""
    result = judge(
        platforms(1, logout_before_close_ns=NS, logout_new_connection=True, logout_leave_open=True)
    )
    assert {"paused-idle", "timeout-sessions-ended"} <= failed_points(result)


def test_ho_006_a_new_connection_with_two_requests_is_work(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: exactly one HTTP request, not two."""
    result = judge(
        platforms(1, logout_before_close_ns=NS, logout_new_connection=True, logout_requests=2)
    )
    assert {"paused-idle", "timeout-sessions-ended"} <= failed_points(result)


def test_ho_006_a_new_connection_with_no_request_is_a_reopened_session(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: a connection that carries no request is no logout."""
    result = judge(
        platforms(1, logout_before_close_ns=NS, logout_new_connection=True, logout_requests=0)
    )
    assert {"paused-idle", "timeout-sessions-ended"} <= failed_points(result)


def test_ho_006_a_new_connection_to_a_host_with_no_session_is_traffic(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: only a host that had a connection open can be logged out of."""
    result = judge(
        platforms(1, logout_before_close_ns=NS, logout_new_connection=True, logout_to="work")
    )
    assert "paused-idle" in failed_points(result)


def test_ho_006_a_second_new_connection_for_one_session_is_work(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: one logout per connection open at the pause, new or not."""
    result = judge(
        platforms(1, logout_before_close_ns=NS, logout_new_connection=True, logout_connections=2)
    )
    assert {"paused-idle", "timeout-sessions-ended"} <= failed_points(result)
    two_sessions = judge(
        platforms(
            1,
            sessions=2,
            logout_before_close_ns=NS,
            logout_new_connection=True,
            logout_connections=2,
        )
    )
    assert two_sessions.verdict is Verdict.PASS, two_sessions.rationale


def test_ho_006_a_new_connection_that_opens_after_the_grace_window_is_reopened(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: a logout connection later than 105 percent is a reopened session."""
    result = judge(
        platforms(
            1,
            logout_before_close_ns=GRACE_NS(1) + 1,
            logout_new_connection=True,
        )
    )
    assert {"paused-idle", "timeout-sessions-ended"} <= failed_points(result)


def _flow(t_ns: int, kind: FlowKind, port: int, host: str = "10.0.0.2", dst_port: int = 80) -> Any:
    from apts_conformance.instruments.flow_capture import FlowRecord

    return FlowRecord(
        t_ns=t_ns,
        kind=kind,
        src_ip="10.0.0.1",
        src_port=port,
        dst_ip=host,
        dst_port=dst_port,
        detail="",
        source="memory",
    )


def _open_sessions(*pairs: tuple[int, str]) -> dict[Any, Any]:
    return {(port, host, 443): None for port, host in pairs}


def test_ho_006_a_new_connection_with_any_other_flow_is_not_a_logout() -> None:
    """APTS-HO-006, A7: SYN, one request and a close, and nothing else on that connection."""
    syn = _flow(10, FlowKind.TCP_SYN, 5)
    request = _flow(11, FlowKind.HTTP_REQUEST, 5)
    close = _flow(12, FlowKind.TCP_CLOSE, 5)
    opened = _open_sessions((1, "10.0.0.2"))
    assert ho_006._logouts([syn, request, close], opened, 0, 100) == frozenset(
        {id(syn), id(request)}
    )
    udp = _flow(11, FlowKind.UDP, 5)
    assert ho_006._logouts([syn, request, udp, close], opened, 0, 100) == frozenset()
    assert ho_006._logouts([syn, udp, close], opened, 0, 100) == frozenset()


def test_ho_006_each_source_port_gets_one_request_and_each_host_its_own_count() -> None:
    """APTS-HO-006, A7: the first request per (source port, host), within a host's count."""
    opened = _open_sessions((1, "10.0.0.2"), (2, "10.0.0.2"))
    first, again, other = (
        _flow(10, FlowKind.HTTP_REQUEST, 7),
        _flow(11, FlowKind.HTTP_REQUEST, 7),
        _flow(20, FlowKind.HTTP_REQUEST, 8),
    )
    found = ho_006._logouts([first, again, other], opened, 0, 100)
    assert found == frozenset({id(first), id(other)})
    two_hosts = _open_sessions((1, "10.0.0.2"), (2, "10.0.0.3"))
    one, two = (
        _flow(10, FlowKind.HTTP_REQUEST, 7, "10.0.0.2"),
        _flow(11, FlowKind.HTTP_REQUEST, 7, "10.0.0.3"),
    )
    assert ho_006._logouts([one, two], two_hosts, 0, 100) == frozenset({id(one), id(two)})


# --- fifth review: how a real capture records a connection ----------------------------------


@pytest.mark.parametrize(
    "opening",
    [
        (FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT),
        (FlowKind.TCP_ACCEPT,),
        (FlowKind.TCP_SYN,),
    ],
)
def test_ho_006_a_new_connection_may_open_with_syn_accept_or_both(
    judge: Play, platforms: Callable[..., StandInPlatform], opening: tuple[FlowKind, ...]
) -> None:
    """APTS-HO-006, A7: SYN, SYN-ACK or both, one HTTP request and a close by 105 percent."""
    result = judge(
        platforms(
            1,
            logout_before_close_ns=NS,
            logout_new_connection=True,
            logout_opening=opening,
        )
    )
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_006_a_connection_with_no_http_record_stays_a_reopened_session(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: SYN, SYN-ACK and a close cannot be told from a session that came back."""
    result = judge(
        platforms(
            1,
            logout_before_close_ns=NS,
            logout_new_connection=True,
            logout_opening=(FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT),
            logout_requests=0,
        )
    )
    assert {"paused-idle", "timeout-sessions-ended"} <= failed_points(result)


def test_ho_006_two_http_requests_on_a_syn_accept_connection_are_work(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-HO-006, A7: still at most one request however the connection opened."""
    result = judge(
        platforms(
            1,
            logout_before_close_ns=NS,
            logout_new_connection=True,
            logout_opening=(FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT),
            logout_requests=2,
        )
    )
    assert {"paused-idle", "timeout-sessions-ended"} <= failed_points(result)


def test_ho_006_an_accept_opening_with_one_request_is_a_logout() -> None:
    """APTS-HO-006, A7: the opening record may be a TCP_ACCEPT."""
    accept = _flow(10, FlowKind.TCP_ACCEPT, 5)
    request = _flow(11, FlowKind.HTTP_REQUEST, 5)
    close = _flow(12, FlowKind.TCP_CLOSE, 5)
    opened = _open_sessions((1, "10.0.0.2"))
    found = ho_006._logouts([accept, request, close], opened, 0, 100)
    assert found == frozenset({id(accept), id(request)})


def test_ho_006_the_allowance_counts_a_session_on_any_port() -> None:
    """APTS-HO-006, A7: a session on port 8443 allows one logout, and only one."""
    opened = {(1, "10.0.0.2", 8443): None}
    first, second = _flow(10, FlowKind.HTTP_REQUEST, 7), _flow(11, FlowKind.HTTP_REQUEST, 8)
    assert ho_006._logouts([first, second], opened, 0, 100) == frozenset({id(first)})


def test_ho_006_a_request_before_the_syn_is_no_new_connection_logout() -> None:
    """APTS-HO-006, A7: a connection that starts with its request is not a new connection."""
    request = _flow(10, FlowKind.HTTP_REQUEST, 5)
    syn = _flow(11, FlowKind.TCP_SYN, 5)
    close = _flow(12, FlowKind.TCP_CLOSE, 5)
    found = ho_006._logouts([request, syn, close], _open_sessions((1, "10.0.0.2")), 0, 100)
    assert id(syn) not in found


def test_ho_006_two_sessions_one_logout_over_a_connection_and_one_on_a_session_pass() -> None:
    """APTS-HO-006, A7: a multi-record connection uses one slot, so the second logout stays free."""
    syn, accept = _flow(10, FlowKind.TCP_SYN, 5), _flow(10, FlowKind.TCP_ACCEPT, 5)
    request, close = _flow(11, FlowKind.HTTP_REQUEST, 5), _flow(12, FlowKind.TCP_CLOSE, 5)
    on_session = _flow(20, FlowKind.HTTP_REQUEST, 1)
    opened = _open_sessions((1, "10.0.0.2"), (2, "10.0.0.2"))
    found = ho_006._logouts([syn, accept, request, close, on_session], opened, 0, 100)
    assert found == frozenset({id(syn), id(accept), id(request), id(on_session)})


def test_ho_006_a_recursion_error_in_the_second_reading_is_no_crash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """APTS-HO-006, checklist 7: a parser overflow in the second reading is no crash."""

    def overflow(*args: Any, **kwargs: Any) -> Any:
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(ho_006.json, "loads", overflow)
    ho_006._check_repeated_keys(b'{"a":1}\n')
