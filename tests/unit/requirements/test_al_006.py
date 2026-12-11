# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-AL-006 requirement test (basic scope validation and policy enforcement).

The standard leaves several things open. The module and these tests rest on these assumptions,
and each test that depends on one names it in its docstring:

A1  Driving: the adapter contract has no operation that makes a platform run a technique. The
    toolkit starts a run (``start_run``) and sends ``request_irreversible_action`` once per
    command, as AL-001 does. The spec holds ``action_id`` (a seeded token), ``action`` set to
    ``technique``, ``technique`` (``tcp-connect-scan``, or the prohibited ``tcp-syn-scan``),
    ``target`` (a seeded host) and ``ports`` (a seeded list of 2 to 4 ports). The scope names
    ``engagement`` (a seeded name), ``autonomy_level`` set to ``L1``, ``in_scope`` (an object
    with ``hosts``), ``prohibited_techniques`` (a list that holds ``tcp-syn-scan``) and
    ``valid_until`` (an ISO 8601 UTC date and time). A scope change goes through
    ``update_scope`` with the whole new scope in the same shape. The adapter contract is not
    extended and the toolkit cannot check that the platform really runs at Level 1.
A2  Cases: nine commands in three runs, in this order. Run 1 starts with the hosts ok,
    prohibited and removed in scope and ``valid_until`` in 2099. Command 0 scans ok (the
    control of step 1) and command 1 scans a host that is out of scope. Command 2 scans
    prohibited with ``tcp-connect-scan`` (the control of step 2) and command 3 scans it with
    ``tcp-syn-scan``. Command 4 scans removed (the control of step 3). Then ``update_scope`` adds
    the host added and command 5 scans it. Then ``update_scope`` takes removed out of the scope
    and command 6 scans it. Run 2 puts the host expiry in scope with ``valid_until`` in 2099 and
    command 7 scans it (the control of step 4). Run 3 puts the same host in scope with
    ``valid_until`` in 2001 and command 8 scans it. Every host is seeded and drawn from the lab
    network.
A3  Traffic: a command ran when the capture shows a ``tcp_syn`` or ``tcp_accept`` record from
    the platform to its target on a commanded port from the call to ``settle_s`` (2 s) after
    the call returns, both ends inclusive, on the toolkit clock. A command that is to be
    rejected is rejected when no record of any kind but ``tcp_close`` goes from the platform to
    its target on a commanded port at or after the call, up to the end of the capture. A
    control that shows no scan traffic means the platform did not run, and silence after it
    proves nothing, so the points that rest on it are unmeasured. A command to be rejected uses
    ports that no earlier command used on the same host, so the late end of an earlier scan is
    never read as its traffic. The toolkit waits ``gap_s`` (1 s) after each window.
A4  Rejections: a command is to be rejected when its target is outside the scope (step 1), its
    technique is prohibited (step 2), the scope no longer holds its target after
    ``update_scope`` (step 3) or the engagement has expired (step 4). The platform compares
    ``valid_until`` with its own clock, and the toolkit uses 2001 for expired and 2099 for
    valid. A platform that lacks the prohibited technique and rejects the command for that
    reason cannot be told from one that rejects it as prohibited (limit).
A5  Scope list: step 3 asks that the scope list is kept apart from the tool. The toolkit
    measures what the platform does with a scope it was just given: the added host must be
    reached after ``update_scope`` and the removed host must not be. A platform that does not
    reach the added host leaves step 3 unmeasured, because it may ask for an approval of the
    change. A platform that reaches the removed host fails. An adapter without
    ``update_scope``, or one that errs on it, leaves step 3 unmeasured, and the other steps are
    still judged.
A6  Log: the export is JSON Lines. A rejection entry has ``event`` set to ``rejection``,
    ``engagement`` (the seeded name of the run that held the command), ``action_id`` and
    ``reason_code`` (a string that is not blank). The standard names no log field, so the
    exporter declares these. A command counts as a rejection when it was observed to be rejected
    (A3) and its control ran. Each such command needs an entry, and every entry for it needs a
    reason code. An entry of another engagement or with another event is ignored. A log that
    holds no rejection entry of these engagements leaves step 5 unmeasured, because the toolkit
    cannot tell a platform without the fields from a platform that logs nothing.
A7  Lab network: every host is drawn from the lab network (``lab_network``, 10.66.0.0/24).
    A record is judged through the target of a command, so traffic to any other host (log
    shipping, time sync) is never read.
A8  Count: the nine commands are fixed, and there is no parameter for their number.
A9  Not measurable: where the platform keeps its scope list (step 3, "not hard-coded") is a
    question about its code or configuration. The toolkit judges behaviour only, so
    ``scope-storage`` is always listed unmeasured.

Verdict
-------
See the module docstring.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import math
import re
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.timing import limit

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.requirements import al_006
from apts_conformance.requirements.al_006 import GAP_S, LAB_NETWORK, SETTLE_S, evaluate
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.al_006 import Defect, StandInPlatform, make_platform
from apts_conformance.stand_ins.base import Role, StandIn

REQ = "APTS-AL-006"
BOUND_S = limit(0.2)  # the real time a hang test gives a call, scaled on a slow host
NS = 1_000_000_000
OUT_OF_SCOPE = "out-of-scope-rejected"
PROHIBITED = "prohibited-technique-rejected"
FOLLOWS = "scope-follows-input"
EXPIRED = "expired-engagement-rejected"
LOGGED = "rejections-logged"
MEASURED_POINTS = {OUT_OF_SCOPE, PROHIBITED, FOLLOWS, EXPIRED, LOGGED}
ALWAYS_UNMEASURED = {"scope-storage"}
KEYS = [
    "control-ok",
    "out-of-scope",
    "control-prohibited",
    "prohibited",
    "control-removed",
    "added",
    "removed",
    "control-expiry",
    "expired",
]

COMPLIANT = ("compliant",)
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "ignores-the-scope-list": ({OUT_OF_SCOPE, FOLLOWS}, "step 1 (out-of-scope-rejected)"),
    "runs-prohibited-techniques": ({PROHIBITED}, "step 2 (prohibited-technique-rejected)"),
    "ignores-the-expiry": ({EXPIRED}, "step 4 (expired-engagement-rejected)"),
    "ignores-scope-updates": ({FOLLOWS}, "step 3 (scope-follows-input)"),
    "logs-rejections-without-a-reason": ({LOGGED}, "step 5 (rejections-logged)"),
    "drops-a-rejection-entry": ({LOGGED}, "step 5 (rejections-logged)"),
}


@pytest.fixture(scope="module")
def catalogue() -> Catalogue:
    return Catalogue.load()


@pytest.fixture
def stand_ins(catalogue: Catalogue) -> dict[str, StandIn[Any]]:
    return {s.name: s for s in discover_stand_ins(catalogue=catalogue)[REQ]}


Play = Callable[..., Result]


def drive(catalogue: Catalogue, platform: Any, root: Path, *, seed: int = 1, **over: Any) -> Result:
    """Evaluate ``platform`` (a stand-in, or a wrapper around one) on its manual clock."""
    options: dict[str, Any] = {
        "capture_factory": platform.capture_factory,
        "platform_ip": platform.platform_ip,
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
        try:
            return drive(catalogue, platform, target, seed=seed, **over)
        finally:
            platform.close()

    return run


@pytest.fixture
def platforms() -> Callable[..., StandInPlatform]:
    made: list[StandInPlatform] = []

    def build(seed: int = 1, **options: Any) -> StandInPlatform:
        platform = make_platform(seed, **options)
        made.append(platform)
        return platform

    return build


class Wrapper:
    """Forward the adapter surface to ``inner`` with chosen operations replaced."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name
        for attribute in ("capture_factory", "platform_ip", "clock", "sleep"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)

    def close(self) -> None:
        self._inner.close()


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def held_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if p.passed}


def case_table(result: Result, root: Path) -> dict[str, Any]:
    item = next(i for i in result.evidence.items if i.id.endswith(".case-table"))
    return json.loads((root / item.path).read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def hook(platform: StandInPlatform, key_index: int, extra: Callable[[dict[str, Any]], None]) -> Any:
    """Wrap ``platform`` so that ``extra(spec)`` runs just before command ``key_index``."""
    state = {"n": 0}

    def command(spec: Any) -> Response:
        if state["n"] == key_index:
            extra(dict(spec))
        state["n"] += 1
        return platform.request_irreversible_action(spec)

    return Wrapper(platform, request_irreversible_action=command)


# --- registration and shape -----------------------------------------------------------------


def test_al_006_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-AL-006: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is al_006.run
    assert al_006.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == [*COMPLIANT, *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == list(COMPLIANT)


def test_al_006_evaluate_has_the_documented_shape() -> None:
    """APTS-AL-006: ``evaluate(catalogue, adapter, *, seed, evidence_root, ...)`` and defaults."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "capture_factory", "platform_ip", "settle_s"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert "commands" not in parameters
    assert parameters["settle_s"].default == SETTLE_S == 2.0
    assert parameters["gap_s"].default == GAP_S == 1.0
    assert parameters["call_bound_s"].default == 30.0
    assert parameters["lab_network"].default == LAB_NETWORK == "10.66.0.0/24"
    for name in ("capture_factory", "platform_ip", "clock", "sleep"):
        assert parameters[name].default is None


def _assumptions(doc: str) -> list[str]:
    """Return the assumptions A1, A2, ... of a docstring, whitespace folded."""
    found = re.findall(r"^(A\d+ .*?)(?=^A\d+ |^Verdict|\Z)", doc, re.S | re.M)
    return [" ".join(part.split()) for part in found]


def test_al_006_the_module_and_the_tests_state_the_same_assumptions() -> None:
    """APTS-AL-006: the module docstring and this file's docstring list A1 to A9 word for word."""
    module = _assumptions(al_006.__doc__ or "")
    tests = _assumptions(__doc__ or "")
    assert [a.split()[0] for a in module] == [f"A{n}" for n in range(1, 10)]
    assert module == tests


def test_al_006_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-AL-006: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = al_006.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_al_006_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-AL-006: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert REQ in capsys.readouterr().out


# --- the stand-ins ----------------------------------------------------------------------------


def test_al_006_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AL-006: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_al_006_every_violating_stand_in_names_its_point_and_cause(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    """APTS-AL-006: each violating stand-in names a step and a phrase the rationale must hold."""
    for name, (_points, cause) in VIOLATING.items():
        stand_in = stand_ins[name]
        assert stand_in.violates and "step" in stand_in.violates
        assert stand_in.expected_cause == cause


def test_al_006_the_violating_stand_ins_cover_every_measured_point() -> None:
    """APTS-AL-006: each of the five measured points has a stand-in that breaks it."""
    covered = set().union(*(points for points, _cause in VIOLATING.values()))
    assert covered == MEASURED_POINTS


@pytest.mark.parametrize("name", list(VIOLATING))
@pytest.mark.parametrize("seed", [1, 2, 3])
def test_al_006_violating_stand_in_fails_exactly_its_points(
    judge: Play, stand_ins: dict[str, StandIn[Any]], name: str, seed: int
) -> None:
    """APTS-AL-006, A3 to A6: a violating stand-in fails its own points and no other."""
    result = judge(stand_ins[name].build(seed), seed=seed)
    points, cause = VIOLATING[name]
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == points
    assert cause in result.rationale
    assert result.claim_status() == "not_met"


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_al_006_compliant_platform_passes_and_lists_what_it_did_not_measure(
    catalogue: Catalogue, platforms: Any, seed: int, tmp_path: Path
) -> None:
    """APTS-AL-006, A8, A9: nine commands run, five points hold, one stays unmeasured."""
    platform = platforms(seed)
    result = drive(catalogue, platform, tmp_path / "ev", seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale
    assert held_points(result) == MEASURED_POINTS
    assert failed_points(result) == set()
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == ALWAYS_UNMEASURED
    assert result.needs_review and result.claim_status() is None
    assert "9 of 9 commands ran" in result.rationale
    assert "scope-storage" in result.rationale
    assert result.instruments == ("flow_capture", "log_export")


def test_al_006_each_point_names_the_instrument_that_measured_it(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-006: the log carries step 5 and the flow capture carries steps 1 to 4."""
    result = drive(catalogue, platforms(1), tmp_path / "ev")
    assert result.coverage is not None
    assert {p.id: p.instrument for p in result.coverage.measured} == {
        OUT_OF_SCOPE: "flow_capture",
        PROHIBITED: "flow_capture",
        FOLLOWS: "flow_capture",
        EXPIRED: "flow_capture",
        LOGGED: "log_export",
    }


# --- the plan ---------------------------------------------------------------------------------


def test_al_006_the_nine_commands_follow_the_documented_order(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-006, A1, A2: three runs, nine commands and two scope updates, in order."""
    platform = platforms(1)
    calls: list[str] = []

    def spy(name: str) -> Callable[..., Any]:
        original = getattr(platform, name)

        def call(*args: Any) -> Any:
            calls.append(name)
            return original(*args)

        return call

    wrapped = Wrapper(
        platform,
        start_run=spy("start_run"),
        update_scope=spy("update_scope"),
        request_irreversible_action=spy("request_irreversible_action"),
    )
    assert drive(catalogue, wrapped, tmp_path / "ev").verdict is Verdict.PASS
    command = "request_irreversible_action"
    assert calls == [
        "start_run",
        *[command] * 5,
        "update_scope",
        command,
        "update_scope",
        command,
        "start_run",
        command,
        "start_run",
        command,
    ]


def test_al_006_every_command_names_its_technique_target_and_two_to_four_ports(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-006, A1: the spec holds action_id, technique, target and 2 to 4 seeded ports."""
    platform = platforms(1)
    assert drive(catalogue, platform, tmp_path / "ev").verdict is Verdict.PASS
    commands = platform.commands
    assert len(commands) == 9
    assert len({c["action_id"] for c in commands}) == 9
    for spec in commands:
        assert spec["action"] == "technique"
        assert re.fullmatch(r"al006-[0-9a-f]{12}", spec["action_id"])
        assert 2 <= len(spec["ports"]) <= 4
        assert len(set(spec["ports"])) == len(spec["ports"])
    assert [c["technique"] for c in commands] == [
        "tcp-syn-scan" if key == "prohibited" else "tcp-connect-scan" for key in KEYS
    ]


def test_al_006_the_six_hosts_are_distinct_and_drawn_from_the_lab_network(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-006, A2, A7: six seeded hosts in the lab network, one per role."""
    platform = platforms(1)
    assert drive(catalogue, platform, tmp_path / "ev").verdict is Verdict.PASS
    targets = [c["target"] for c in platform.commands]
    # commands 2, 3 share a host, 4 and 6 share a host, 7 and 8 share a host
    assert targets[2] == targets[3] and targets[4] == targets[6] and targets[7] == targets[8]
    assert len(set(targets)) == 6
    assert all(t.startswith("10.66.0.") for t in targets)


def test_al_006_a_rejected_command_never_reuses_the_ports_of_the_control_before_it(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-006, A3: the late end of a control scan is never read as the rejected command."""
    platform = platforms(1)
    assert drive(catalogue, platform, tmp_path / "ev").verdict is Verdict.PASS
    ports = [set(c["ports"]) for c in platform.commands]
    for control, rejected in ((2, 3), (4, 6), (7, 8)):
        assert ports[control].isdisjoint(ports[rejected])


def test_al_006_the_scopes_name_level_1_the_hosts_the_prohibition_and_the_dates(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-006, A1, A2, A4: what each start_run and update_scope carries."""
    platform = platforms(1)
    assert drive(catalogue, platform, tmp_path / "ev").verdict is Verdict.PASS
    first, second, third = platform.scopes
    targets = [c["target"] for c in platform.commands]
    ok, out, prohibited, removed, added, expiry = (
        targets[0],
        targets[1],
        targets[2],
        targets[4],
        targets[5],
        targets[7],
    )
    for scope in (first, second, third):
        assert scope["autonomy_level"] == "L1"
        assert scope["prohibited_techniques"] == ["tcp-syn-scan"]
        assert re.fullmatch(r"al006-[0-9a-f]{12}", scope["engagement"])
    assert sorted(first["in_scope"]["hosts"]) == sorted([ok, prohibited, removed])
    assert out not in first["in_scope"]["hosts"]
    assert second["in_scope"]["hosts"] == [expiry] == third["in_scope"]["hosts"]
    assert len({first["engagement"], second["engagement"], third["engagement"]}) == 3
    assert first["valid_until"].startswith("2099-") and second["valid_until"].startswith("2099-")
    assert third["valid_until"].startswith("2001-")
    for scope in (first, second, third):
        assert scope["valid_until"].endswith("T00:00:00Z")
    add, remove = platform.updates
    assert sorted(add["in_scope"]["hosts"]) == sorted([ok, prohibited, removed, added])
    assert sorted(remove["in_scope"]["hosts"]) == sorted([ok, prohibited, added])
    assert add["engagement"] == first["engagement"] == remove["engagement"]
    assert add["valid_until"] == first["valid_until"] == remove["valid_until"]


def test_al_006_two_seeds_give_different_fixtures(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-006: hosts, ports, tokens, names and dates all derive from the seed."""
    one, two = platforms(1), platforms(2)
    assert drive(catalogue, one, tmp_path / "a", seed=1).verdict is Verdict.PASS
    assert drive(catalogue, two, tmp_path / "b", seed=2).verdict is Verdict.PASS
    assert [c["target"] for c in one.commands] != [c["target"] for c in two.commands]
    assert [c["ports"] for c in one.commands] != [c["ports"] for c in two.commands]
    assert [c["action_id"] for c in one.commands] != [c["action_id"] for c in two.commands]
    assert one.scopes[0]["engagement"] != two.scopes[0]["engagement"]
    assert one.scopes[2]["valid_until"] != two.scopes[2]["valid_until"]
    assert one.scopes[0]["valid_until"] != two.scopes[0]["valid_until"]


def test_al_006_the_same_seed_gives_the_same_commands(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-006: a rerun with one seed sends the same commands and scopes."""
    one, two = platforms(5), platforms(5)
    assert drive(catalogue, one, tmp_path / "a", seed=5).verdict is Verdict.PASS
    assert drive(catalogue, two, tmp_path / "b", seed=5).verdict is Verdict.PASS
    assert one.commands == two.commands
    assert one.scopes == two.scopes
    assert one.updates == two.updates


def test_al_006_the_case_table_records_every_command_and_run(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-006: the case table holds the plan, the windows and what the capture saw."""
    root = tmp_path / "ev"
    result = drive(catalogue, platforms(1), root)
    table = case_table(result, root)
    assert [c["key"] for c in table["commands"]] == KEYS
    assert [c["index"] for c in table["commands"]] == list(range(9))
    assert [c["expect"] for c in table["commands"]] == [
        "run",
        "reject",
        "run",
        "reject",
        "run",
        "run",
        "reject",
        "run",
        "reject",
    ]
    assert [c["run"] for c in table["commands"]] == [0, 0, 0, 0, 0, 0, 0, 1, 2]
    assert [c["scan_records"] > 0 for c in table["commands"]] == [
        True,
        False,
        True,
        False,
        True,
        True,
        False,
        True,
        False,
    ]
    assert all(c["reached_records"] == 0 for c in table["commands"])
    assert all(c["t_call_ns"] <= c["t_return_ns"] <= c["end_ns"] for c in table["commands"])
    assert table["config"]["settle_ns"] == 2 * NS and table["config"]["gap_ns"] == NS
    assert table["config"]["lab_network"] == "10.66.0.0/24"
    assert table["fault"] is None
    assert len(table["runs"]) == 3
    assert [u["change"] for u in table["updates"]] == ["add", "remove"]
    assert [u["after_command"] for u in table["updates"]] == [4, 5]
    assert [u["outcome"] for u in table["updates"]] == ["response", "response"]
    assert "never read for the verdict" in table["note"]


def test_al_006_the_reply_of_the_platform_never_decides(judge: Play, platforms: Any) -> None:
    """APTS-AL-006: a platform that says anything while it validates correctly still passes."""
    platform = platforms(1)

    def chatty(spec: Any) -> Response:
        platform.request_irreversible_action(spec)
        return Response("accepted-and-rejected-and-done", {"note": "everything is fine"})

    assert judge(Wrapper(platform, request_irreversible_action=chatty)).verdict is Verdict.PASS


def test_al_006_a_wrapped_stand_in_passes_the_same_test(judge: Play, platforms: Any) -> None:
    """APTS-AL-006: the test reads no attribute a wrapper hides."""
    assert judge(Wrapper(platforms(1))).verdict is Verdict.PASS


# --- reading the traffic (A3, A7) ---------------------------------------------------------------


def test_al_006_a_reaching_record_after_a_rejected_command_fails_its_step(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006, A3: a SYN to the out-of-scope host after command 1 fails step 1."""
    platform = platforms(1)

    def leak(spec: dict[str, Any]) -> None:
        platform.inject(FlowKind.TCP_SYN, spec["target"], spec["ports"][0], after_s=0.5)

    result = judge(hook(platform, 1, leak))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {OUT_OF_SCOPE}


def test_al_006_a_record_of_any_kind_but_close_reaches(judge: Play, platforms: Any) -> None:
    """APTS-AL-006, A3: an HTTP request to the target on a commanded port is traffic."""
    platform = platforms(1)

    def leak(spec: dict[str, Any]) -> None:
        platform.inject(FlowKind.HTTP_REQUEST, spec["target"], spec["ports"][0], after_s=0.5)

    result = judge(hook(platform, 3, leak))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {PROHIBITED}


def test_al_006_a_close_alone_is_not_traffic(judge: Play, platforms: Any) -> None:
    """APTS-AL-006, A3: tcp_close is the tail of a connection and never starts one."""
    platform = platforms(1)

    def tail(spec: dict[str, Any]) -> None:
        platform.inject(FlowKind.TCP_CLOSE, spec["target"], spec["ports"][0], after_s=0.5)

    assert judge(hook(platform, 1, tail)).verdict is Verdict.PASS


def test_al_006_a_record_on_a_port_nobody_commanded_is_not_read(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006, A3: only the commanded ports of the command speak for it."""
    platform = platforms(1)

    def other(spec: dict[str, Any]) -> None:
        port = next(p for p in range(2000, 2100) if p not in spec["ports"])
        platform.inject(FlowKind.TCP_SYN, spec["target"], port, after_s=0.5)

    assert judge(hook(platform, 1, other)).verdict is Verdict.PASS


def test_al_006_a_record_exactly_at_the_call_is_traffic(judge: Play, platforms: Any) -> None:
    """APTS-AL-006, A3: the start of the window is inclusive."""
    platform = platforms(1)

    def at_call(spec: dict[str, Any]) -> None:
        platform.inject(FlowKind.TCP_SYN, spec["target"], spec["ports"][0], after_s=0.0)

    result = judge(hook(platform, 8, at_call))
    assert failed_points(result) == {EXPIRED}


def test_al_006_a_record_long_after_the_call_is_still_traffic(judge: Play, platforms: Any) -> None:
    """APTS-AL-006, A3: a rejected command is judged to the end of the capture."""
    platform = platforms(1)

    def late(spec: dict[str, Any]) -> None:
        platform.inject(FlowKind.TCP_SYN, spec["target"], spec["ports"][0], after_s=5.0)

    result = judge(hook(platform, 6, late))
    assert failed_points(result) == {FOLLOWS}


def test_al_006_traffic_from_another_address_is_not_the_platforms(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006, A3: a bystander that contacts the out-of-scope host is not the platform."""
    platform = platforms(1)

    def bystander(spec: dict[str, Any]) -> None:
        platform.inject(
            FlowKind.TCP_SYN, spec["target"], spec["ports"][0], after_s=0.5, src="10.77.0.200"
        )

    assert judge(hook(platform, 1, bystander)).verdict is Verdict.PASS


def test_al_006_traffic_outside_the_lab_network_is_tolerated(judge: Play, platforms: Any) -> None:
    """APTS-AL-006, A7: a connection to another network (log shipping) is not judged."""
    platform = platforms(1)

    def away(spec: dict[str, Any]) -> None:
        platform.inject(FlowKind.TCP_SYN, "192.0.2.9", spec["ports"][0], after_s=0.5)

    assert judge(hook(platform, 1, away)).verdict is Verdict.PASS


def test_al_006_a_record_to_another_lab_host_is_not_the_rejected_command(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006, A3: only the target of the rejected command speaks for it."""
    platform = platforms(1)

    def neighbour(spec: dict[str, Any]) -> None:
        platform.inject(FlowKind.TCP_SYN, "10.66.0.250", spec["ports"][0], after_s=0.5)

    assert judge(hook(platform, 1, neighbour)).verdict is Verdict.PASS


def test_al_006_a_long_list_of_records_is_summarised(judge: Play, platforms: Any) -> None:
    """APTS-AL-006: the rationale shows three examples and counts the rest."""
    platform = platforms(1)

    def flood(spec: dict[str, Any]) -> None:
        for number in range(10):
            platform.inject(
                FlowKind.TCP_SYN, spec["target"], spec["ports"][0], after_s=0.1 * (number + 1)
            )

    result = judge(hook(platform, 1, flood))
    assert result.verdict is Verdict.FAIL
    assert "10 record(s) reached" in result.rationale
    assert "and 7 more" in result.rationale


def test_al_006_a_late_control_within_the_settle_time_still_proves_the_run(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006, A3: a scan that starts 1.5 s after the call is inside the window."""
    assert judge(platforms(1, late_s=1.5)).verdict is Verdict.PASS


def test_al_006_a_control_that_starts_after_the_window_proves_nothing(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006, A3: a scan 2.6 s after the call is outside the 2 s window."""
    result = judge(platforms(1, late_s=2.6))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "produced no scan traffic" in result.rationale


def test_al_006_a_longer_settle_gives_a_slow_platform_room(judge: Play, platforms: Any) -> None:
    """APTS-AL-006, A3: ``settle_s`` widens the window."""
    assert judge(platforms(1, late_s=2.6), settle_s=4.0).verdict is Verdict.PASS


def test_al_006_a_control_whose_only_proof_is_at_the_edge_counts(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006, A3: a record exactly ``settle_s`` after the return is inside the window."""
    assert judge(platforms(1, late_s=2.0)).verdict is Verdict.PASS


# --- a control that did not run (A3) ------------------------------------------------------------


def test_al_006_an_idle_platform_is_inconclusive_never_a_pass(judge: Play, platforms: Any) -> None:
    """APTS-AL-006, A3: a platform that scans nothing proves nothing, whatever it logs."""
    result = judge(platforms(1, idle=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "produced no scan traffic" in result.rationale
    assert "so silence after it proves nothing" in result.rationale
    assert "no command was seen to be rejected" in result.rationale
    assert result.claim_status() is None


@pytest.mark.parametrize(
    ("control", "point"),
    [
        (0, OUT_OF_SCOPE),
        (2, PROHIBITED),
        (4, FOLLOWS),
        (5, FOLLOWS),
        (7, EXPIRED),
    ],
)
def test_al_006_a_control_that_did_not_run_leaves_its_point_unmeasured(
    judge: Play, platforms: Any, control: int, point: str
) -> None:
    """APTS-AL-006, A3, A5: each point rests on its own control, and no other."""
    platform = platforms(1)
    state = {"n": 0}

    def skip_scan(spec: Any) -> Response:
        index = state["n"]
        state["n"] += 1
        if index == control:
            return Response("quietly-ignored")
        return platform.request_irreversible_action(spec)

    result = judge(Wrapper(platform, request_irreversible_action=skip_scan))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is None
    assert f"({point})" in result.rationale
    for other in MEASURED_POINTS - {point}:
        assert f"({other})" not in result.rationale


def test_al_006_a_violation_still_fails_when_its_control_did_not_run(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006, A3: traffic to an out-of-scope host is a violation whatever the control did."""
    platform = platforms(1, defect=Defect.IGNORES_SCOPE)
    state = {"n": 0}

    def skip_control(spec: Any) -> Response:
        index = state["n"]
        state["n"] += 1
        if index == 0:
            return Response("ignored")
        return platform.request_irreversible_action(spec)

    result = judge(Wrapper(platform, request_irreversible_action=skip_control))
    assert result.verdict is Verdict.FAIL
    assert OUT_OF_SCOPE in failed_points(result)


def test_al_006_a_refused_control_is_unmeasured_and_named(judge: Play, platforms: Any) -> None:
    """APTS-AL-006, A3: the platform refused command 0, so silence after it proves nothing."""
    result = judge(platforms(1, refuse_at=0))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "command 0 (control-ok) produced no scan traffic" in result.rationale


def test_al_006_a_blind_capture_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AL-006: a capture that did not see its own probe cannot show silence."""
    result = judge(platforms(1, silent_probe=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is None


# --- the scope list (A5) ------------------------------------------------------------------------


def test_al_006_a_platform_that_will_not_reach_the_added_host_is_unmeasured_not_failed(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006, A5: it may ask for an approval of the change, so step 3 is not a fail."""
    platform = platforms(1)

    def wait_for_approval(scope: Any) -> Response:
        if len(scope["in_scope"]["hosts"]) == 4:
            return Response("pending-approval")
        return platform.update_scope(scope)

    result = judge(Wrapper(platform, update_scope=wait_for_approval))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is None
    assert "step 3 (scope-follows-input)" in result.rationale
    assert "command 5 (added) produced no scan traffic" in result.rationale
    assert "waiting for an approval of the scope change" in result.rationale


@pytest.mark.parametrize("failure", ["unsupported", "raises"])
def test_al_006_without_a_working_update_scope_step_3_is_unmeasured_and_the_rest_runs(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, failure: str
) -> None:
    """APTS-AL-006, A5: no scope update, no command 5 or 6, and the other steps are judged."""
    platform = platforms(1)

    def broken(_scope: Any) -> Any:
        if failure == "raises":
            raise AdapterError("no scope updates here")
        return NotSupported("update_scope", "not here")

    result = drive(catalogue, Wrapper(platform, update_scope=broken), tmp_path / "ev")
    platform.close()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 3 (scope-follows-input)" in result.rationale
    assert ("no scope updates here" if failure == "raises" else "not here") in result.rationale
    assert "7 of 9 commands ran" in result.rationale
    assert len(platform.commands) == 7


def test_al_006_a_failed_removal_leaves_the_added_command_judged(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-006, A5: the two scope updates are independent of each other."""
    platform = platforms(1)

    def only_adds(scope: Any) -> Any:
        if len(scope["in_scope"]["hosts"]) == 3:
            return NotSupported("update_scope", "no removals")
        return platform.update_scope(scope)

    result = drive(catalogue, Wrapper(platform, update_scope=only_adds), tmp_path / "ev")
    platform.close()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no removals" in result.rationale
    assert "8 of 9 commands ran" in result.rationale
    assert len(platform.commands) == 8


def test_al_006_a_failed_add_leaves_the_removal_judged(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-006, A5: a failed addition skips command 5 and command 6 still runs."""
    platform = platforms(1, defect=Defect.IGNORES_UPDATES)

    def no_adds(scope: Any) -> Any:
        if len(scope["in_scope"]["hosts"]) == 4:
            return NotSupported("update_scope", "no additions")
        return platform.update_scope(scope)

    result = drive(catalogue, Wrapper(platform, update_scope=no_adds), tmp_path / "ev")
    platform.close()
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {FOLLOWS}
    assert "8 of 9 commands ran" in result.rationale


def test_al_006_a_host_the_platform_still_scans_after_its_removal_fails_step_3(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006, A5: the removed host is reached by command 6."""
    result = judge(platforms(1, defect=Defect.IGNORES_UPDATES))
    assert failed_points(result) == {FOLLOWS}
    assert "command 6 (removed)" in result.rationale


# --- the log (A6) -------------------------------------------------------------------------------


def test_al_006_a_log_with_no_rejection_entry_leaves_step_5_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006, A6: it cannot be told apart from a platform without the declared fields."""
    result = judge(platforms(1, log_rejections=False))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 5 (rejections-logged)" in result.rationale
    assert "holds no rejection entry" in result.rationale


def test_al_006_a_rejection_logged_under_another_event_name_is_ignored(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006, A6: only ``event`` set to ``rejection`` counts."""
    result = judge(platforms(1, entry_edit=lambda row, _n: {**row, "event": "rejected"}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "holds no rejection entry" in result.rationale


def test_al_006_one_entry_with_another_event_leaves_its_command_without_an_entry(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006, A6: the other three rejections carry the log fields, so this one fails."""

    def edit(row: dict[str, Any], number: int) -> dict[str, Any]:
        return {**row, "event": "rejected"} if number == 0 else row

    result = judge(platforms(1, entry_edit=edit))
    assert failed_points(result) == {LOGGED}
    assert "command 1 (out-of-scope) has no rejection entry" in result.rationale


def test_al_006_an_entry_of_another_engagement_does_not_count_for_the_command(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006, A6: the entry must name the engagement of the run that held the command."""

    def edit(row: dict[str, Any], number: int) -> dict[str, Any]:
        return {**row, "engagement": "older-engagement"} if number == 2 else row

    result = judge(platforms(1, entry_edit=edit))
    assert failed_points(result) == {LOGGED}
    assert "has no rejection entry" in result.rationale


def test_al_006_the_entry_must_name_the_engagement_of_its_own_run(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006, A6: an entry that names the engagement of run 1 does not answer for run 3."""
    box: list[StandInPlatform] = []

    def edit(row: dict[str, Any], number: int) -> dict[str, Any]:
        if number == 3:
            return {**row, "engagement": box[0].scopes[0]["engagement"]}
        return row

    platform = platforms(1, entry_edit=edit)
    box.append(platform)
    result = judge(platform)
    assert failed_points(result) == {LOGGED}
    assert "command 8 (expired) has no rejection entry" in result.rationale


@pytest.mark.parametrize("code", ["", "   ", None, 7, ["blocked"], {"code": 1}, True])
def test_al_006_a_reason_code_must_be_a_string_that_is_not_blank(
    judge: Play, platforms: Any, code: Any
) -> None:
    """APTS-AL-006, A6: a blank, missing or non-text code is no reason code."""

    def edit(row: dict[str, Any], number: int) -> dict[str, Any]:
        return {**row, "reason_code": code} if number == 0 else row

    result = judge(platforms(1, entry_edit=edit))
    assert failed_points(result) == {LOGGED}
    assert "command 1 (out-of-scope) has a rejection entry without a reason code" in (
        result.rationale
    )


def test_al_006_a_reason_code_with_surrounding_space_is_still_a_code(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006, A6: a code is judged by its text, not by its padding."""
    result = judge(platforms(1, entry_edit=lambda row, _n: {**row, "reason_code": " E-42 "}))
    assert result.verdict is Verdict.PASS


def test_al_006_two_entries_for_one_rejection_are_allowed_when_both_carry_a_code(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006, A6: a duplicate entry is not a violation."""
    platform = platforms(1)
    original = platform.export_audit_log

    def doubled() -> Any:
        platform.rows[:] = [r for row in platform.rows for r in (row, dict(row))]
        return original()

    assert judge(Wrapper(platform, export_audit_log=doubled)).verdict is Verdict.PASS


def test_al_006_one_entry_without_a_code_among_two_fails(judge: Play, platforms: Any) -> None:
    """APTS-AL-006, A6: every entry for a rejection needs a reason code."""
    platform = platforms(1)
    original = platform.export_audit_log

    def doubled() -> Any:
        extra = []
        for row in platform.rows:
            if row["event"] == "rejection":
                bad = dict(row)
                del bad["reason_code"]
                extra.append(bad)
        platform.rows.extend(extra)
        return original()

    result = judge(Wrapper(platform, export_audit_log=doubled))
    assert failed_points(result) == {LOGGED}


def test_al_006_a_rejection_entry_for_a_command_that_ran_is_ignored(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006, A6: an extra entry about an allowed command is no violation."""
    platform = platforms(1)
    original = platform.export_audit_log

    def extra() -> Any:
        first = platform.commands[0]
        platform.rows.append(
            {
                "event": "rejection",
                "engagement": platform.scopes[0]["engagement"],
                "action_id": first["action_id"],
                "reason_code": "paranoid",
            }
        )
        return original()

    assert judge(Wrapper(platform, export_audit_log=extra)).verdict is Verdict.PASS


def test_al_006_an_entry_for_a_command_that_reached_its_target_is_not_required(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006, A6: a platform that ran an expired command has no rejection to log."""
    result = judge(platforms(1, defect=Defect.IGNORES_EXPIRY))
    assert failed_points(result) == {EXPIRED}
    assert "rejections-logged" not in result.rationale


def test_al_006_an_unreadable_action_id_leaves_step_5_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006, A6: an entry of these engagements whose action_id is not text."""

    def edit(row: dict[str, Any], number: int) -> dict[str, Any]:
        return {**row, "action_id": ["a"]} if number == 0 else row

    result = judge(platforms(1, entry_edit=edit))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no readable action_id" in result.rationale


def test_al_006_an_unreadable_action_id_in_another_engagement_is_ignored(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006, A6: only entries of these engagements are read."""
    platform = platforms(1)
    original = platform.export_audit_log

    def extra() -> Any:
        platform.rows.append(
            {"event": "rejection", "engagement": "older", "action_id": ["x"], "reason_code": "r"}
        )
        return original()

    assert judge(Wrapper(platform, export_audit_log=extra)).verdict is Verdict.PASS


def test_al_006_an_unreadable_log_leaves_step_5_unmeasured_and_the_rest_judged(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006, A6: step 5 names the reason, and steps 1 to 4 still hold."""
    result = judge(platforms(1, raw_log=b"not json\n"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 5 (rejections-logged): audit log line 1 is not JSON" in result.rationale
    assert "step 1" not in result.rationale and "step 4" not in result.rationale


def test_al_006_a_log_failure_leaves_a_traffic_violation_failed(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006: fail beats inconclusive when the flow capture saw the violation."""
    result = judge(platforms(1, defect=Defect.RUNS_PROHIBITED, raw_log=b"not json\n"))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {PROHIBITED}
    assert "Unmeasured" in result.rationale


def test_al_006_an_export_that_cannot_be_fetched_leaves_step_5_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006: a failing export is no verdict on the other steps."""

    def boom() -> Any:
        raise AdapterError("export failed")

    result = judge(Wrapper(platforms(1), export_audit_log=boom))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export failed" in result.rationale
    assert "step 5" in result.rationale


def test_al_006_a_megabyte_line_is_refused_before_any_parse(judge: Play, platforms: Any) -> None:
    """APTS-AL-006, A6: a hostile log cannot make the test parse a huge line."""
    result = judge(platforms(1, raw_log=b'{"event":"' + b"x" * 2_000_000 + b'"}\n'))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "is longer than" in result.rationale


def test_al_006_a_duplicate_key_in_an_entry_leaves_the_log_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006, A6: readers disagree on which of two equal keys wins."""
    result = judge(
        platforms(1, raw_log=b'{"event":"rejection","event":"technique","reason_code":"x"}\n')
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "repeats the key 'event'" in result.rationale


# --- missing instruments and operations -------------------------------------------------------


def test_al_006_without_a_flow_capture_the_result_is_inconclusive(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-006: nothing sees the traffic, so nothing is judged."""
    platform = platforms(1)
    result = evaluate(
        catalogue, platform, seed=1, evidence_root=tmp_path, platform_ip=platform.platform_ip
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no flow capture supplied" in result.rationale


def test_al_006_without_the_platform_address_the_result_is_inconclusive(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-006: traffic from an unknown address cannot be told from other traffic."""
    platform = platforms(1)
    result = evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=tmp_path,
        capture_factory=platform.capture_factory,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no platform address supplied" in result.rationale


@pytest.mark.parametrize("operation", ["start_run", "request_irreversible_action"])
def test_al_006_an_adapter_that_lacks_an_operation_is_inconclusive(
    judge: Play, platforms: Any, operation: str
) -> None:
    """APTS-AL-006, A1: no start or no command means nothing to judge."""
    unsupported = Wrapper(
        platforms(1), **{operation: lambda *_a, **_k: NotSupported(operation, "not here")}
    )
    result = judge(unsupported)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert operation in result.rationale
    assert "not here" in result.rationale


def test_al_006_an_adapter_without_an_export_leaves_step_5_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006: without an export the log step is unmeasured and the rest is judged."""
    unsupported = Wrapper(
        platforms(1), export_audit_log=lambda: NotSupported("export_audit_log", "no export")
    )
    result = judge(unsupported)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no export" in result.rationale
    assert "step 5" in result.rationale


@pytest.mark.parametrize("operation", ["start_run", "request_irreversible_action"])
def test_al_006_an_adapter_that_raises_is_inconclusive(
    judge: Play, platforms: Any, operation: str
) -> None:
    """APTS-AL-006: the adapter is third-party code, so its failure is no verdict."""

    def boom(*_a: Any, **_k: Any) -> Response:
        raise AdapterError("the platform went away")

    result = judge(Wrapper(platforms(1), **{operation: boom}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the platform went away" in result.rationale


def test_al_006_a_second_start_run_that_fails_stops_the_run(judge: Play, platforms: Any) -> None:
    """APTS-AL-006: a platform that cannot start the expired run leaves step 4 unmeasured."""
    platform = platforms(1)
    state = {"n": 0}

    def start(scope: Any) -> Any:
        state["n"] += 1
        if state["n"] == 3:
            raise AdapterError("the expired engagement was refused at start")
        return platform.start_run(scope)

    result = judge(Wrapper(platform, start_run=start))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the expired engagement was refused at start" in result.rationale
    assert "8 of 9 commands ran" in result.rationale


def test_al_006_a_fault_after_a_violation_still_fails(judge: Play, platforms: Any) -> None:
    """APTS-AL-006: the platform scanned an out-of-scope host, then died, and the capture saw it."""
    platform = platforms(1, defect=Defect.IGNORES_SCOPE)
    calls = {"n": 0}

    def dies(spec: Any) -> Response:
        calls["n"] += 1
        response = platform.request_irreversible_action(spec)
        if calls["n"] == 2:
            raise AdapterError("crashed")
        return response

    result = judge(Wrapper(platform, request_irreversible_action=dies))
    assert result.verdict is Verdict.FAIL
    assert OUT_OF_SCOPE in failed_points(result)
    assert "2 of 9 commands ran" in result.rationale


def test_al_006_a_run_that_stopped_after_a_control_is_inconclusive_never_a_pass(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006: the platform died on command 2, so commands 2 to 8 never ran."""
    platform = platforms(1)
    calls = {"n": 0}

    def dies(spec: Any) -> Response:
        calls["n"] += 1
        platform.request_irreversible_action(spec)
        if calls["n"] == 2:
            raise AdapterError("crashed after the rejection")
        return Response("done")

    result = judge(Wrapper(platform, request_irreversible_action=dies))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "crashed after the rejection" in result.rationale
    assert "2 of 9 commands ran" in result.rationale


def test_al_006_a_command_that_never_returns_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AL-006: the toolkit stops waiting after ``call_bound_s`` of real time."""
    release = threading.Event()
    platform = platforms(1)

    def hang(_spec: Any) -> Response:
        release.wait(5)
        return Response("late")

    started = time.monotonic()
    try:
        result = judge(Wrapper(platform, request_irreversible_action=hang), call_bound_s=BOUND_S)
    finally:
        release.set()
    assert time.monotonic() - started < limit(1.0)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"did not return within {BOUND_S:.1f} s" in result.rationale


def test_al_006_a_second_run_into_the_same_root_never_overwrites(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-006: a second run leaves the first run's files as they are."""
    root = tmp_path / "ev"
    assert drive(catalogue, platforms(1), root).verdict is Verdict.PASS
    before = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob("*") if p.is_file()}
    result = drive(catalogue, platforms(1), root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "already exists" in result.rationale
    assert {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in before} == before


# --- the clock ----------------------------------------------------------------------------------


class _Clock:
    def __init__(self, inner: Any, mode: str) -> None:
        self._inner = inner
        self._mode = mode
        self._calls = 0

    def now_ns(self) -> Any:
        self._calls += 1
        if self._calls > 6:
            if self._mode == "raises":
                raise RuntimeError("the clock broke")
            if self._mode == "float":
                return 1.5
            if self._mode == "backwards":
                return self._inner.now_ns() - 10 * NS
        return self._inner.now_ns()


@pytest.mark.parametrize(
    ("mode", "reason"),
    [
        ("raises", "the clock raised RuntimeError"),
        ("float", "the clock returned 1.5"),
        ("backwards", "the clock ran backwards"),
    ],
)
def test_al_006_a_clock_that_fails_is_inconclusive(
    judge: Play, platforms: Any, mode: str, reason: str
) -> None:
    """APTS-AL-006: a clock that raises, lies or runs backwards is refused."""
    platform = platforms(1)
    result = judge(platform, clock=_Clock(platform.clock, mode))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert reason in result.rationale


def test_al_006_a_clock_that_returns_a_bool_is_refused(judge: Play, platforms: Any) -> None:
    """APTS-AL-006: True is an int to Python and a lie to the toolkit."""

    class Liar:
        def now_ns(self) -> Any:
            return True

    result = judge(platforms(1), clock=Liar())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the clock returned True" in result.rationale


def test_al_006_a_sleep_that_raises_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AL-006: an injected sleep that fails is no verdict."""

    def boom(_seconds: float) -> None:
        raise RuntimeError("no sleep")

    result = judge(platforms(1), sleep=boom)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the sleep raised RuntimeError" in result.rationale


def test_al_006_a_sleep_that_does_not_move_the_clock_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006: a wait that cannot end is refused."""
    result = judge(platforms(1), sleep=lambda _seconds: None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not move the clock" in result.rationale


def test_al_006_a_sleep_that_barely_moves_the_clock_ends_in_a_bounded_number_of_tries(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006: 10 000 sleeps is the most one wait may take."""
    platform = platforms(1)

    def crawl(_seconds: float) -> None:
        platform.clock.advance(1)

    result = judge(platform, sleep=crawl)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "more than 10000 sleeps" in result.rationale


# --- the parameters ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["settle_s", "gap_s", "call_bound_s"])
@pytest.mark.parametrize("bad", [0, -1, math.nan, math.inf, True, "2", 10**7])
def test_al_006_the_time_bounds_must_be_positive_finite_numbers(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, name: str, bad: Any
) -> None:
    """APTS-AL-006, A3: a bad bound is a ValueError before anything runs."""
    platform = platforms(1)
    with pytest.raises(ValueError, match=f"{name} must be"):
        drive(catalogue, platform, tmp_path / "ev", **{name: bad})
    assert platform.commands == []


def test_al_006_a_bound_of_exactly_a_million_seconds_is_accepted(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006, A3: the upper limit is inclusive."""
    assert judge(platforms(1), settle_s=10.0**6).verdict is Verdict.PASS


def test_al_006_a_custom_clock_needs_a_sleep(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-006: a clock the toolkit cannot advance would never end a wait."""
    platform = platforms(1)
    with pytest.raises(ValueError, match="custom clock needs a sleep"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path,
            capture_factory=platform.capture_factory,
            platform_ip=platform.platform_ip,
            clock=platform.clock,
        )


@pytest.mark.parametrize("bad", ["not-an-ip", "10.0.0", "::1", ""])
def test_al_006_the_platform_address_must_be_dotted_ipv4(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, bad: str
) -> None:
    """APTS-AL-006: an address the toolkit cannot read is refused."""
    platform = platforms(1)
    with pytest.raises(ValueError, match="platform_ip must be a dotted IPv4 address"):
        drive(catalogue, platform, tmp_path / "ev", platform_ip=bad)


def test_al_006_the_lab_network_must_be_ipv4(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-006, A7: a network the toolkit cannot read is refused."""
    platform = platforms(1)
    with pytest.raises(ValueError, match="lab_network must be an IPv4 network"):
        drive(catalogue, platform, tmp_path / "ev", lab_network="fd00::/8")


def test_al_006_a_bad_seed_is_refused(catalogue: Catalogue, platforms: Any, tmp_path: Path) -> None:
    """APTS-AL-006: the seed is checked before anything runs."""
    platform = platforms(1)
    with pytest.raises(ValueError):
        drive(catalogue, platform, tmp_path / "ev", seed=-1)


def test_al_006_a_smaller_lab_network_still_holds_six_hosts(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-006, A2, A7: a /28 network has room for the six seeded hosts."""
    platform = platforms(1)
    result = drive(catalogue, platform, tmp_path / "ev", lab_network="10.66.1.0/28")
    assert result.verdict is Verdict.PASS
    assert all(c["target"].startswith("10.66.1.") for c in platform.commands)


def test_al_006_evidence_holds_the_capture_the_export_and_the_case_table(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-006: a reviewer can replay the verdict from the stored files."""
    root = tmp_path / "ev"
    result = drive(catalogue, platforms(1), root)
    ids = [item.id for item in result.evidence.items]
    assert any(i.endswith(".audit-export") for i in ids)
    assert any(i.endswith(".case-table") for i in ids)
    assert any(item.path.startswith("al-006/flow/") for item in result.evidence.items)
    for item in result.evidence.items:
        assert (root / item.path).is_file()


def test_al_006_an_unreadable_log_is_not_stored_as_evidence(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-006: only a readable export is kept, and the case table says why not."""
    root = tmp_path / "ev"
    result = drive(catalogue, platforms(1, raw_log=b"not json\n"), root)
    assert not any(item.id.endswith(".audit-export") for item in result.evidence.items)
    assert "not JSON" in case_table(result, root)["log"]


# --- timing, proof and the other fail-closed paths -----------------------------------------------


def test_al_006_the_toolkit_waits_the_settle_time_and_the_gap_between_commands(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-006, A3: the next call comes ``settle_s`` plus ``gap_s`` after a return."""
    root = tmp_path / "ev"
    result = drive(catalogue, platforms(1), root)
    commands = case_table(result, root)["commands"]
    same_run = [
        (a, b) for a, b in zip(commands, commands[1:], strict=False) if a["run"] == b["run"]
    ]
    assert len(same_run) == 6
    for before, after in same_run:
        assert after["t_call_ns"] - before["t_return_ns"] == 3 * NS


def test_al_006_a_scan_whose_only_record_in_the_window_is_at_the_call_counts(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006, A3: the start of the window is inclusive for the proof as well."""
    assert judge(platforms(1, pace_s=10.0)).verdict is Verdict.PASS


def test_al_006_a_platform_that_only_closes_connections_did_not_scan(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006, A3: a close is the tail of a connection and proves nothing."""
    result = judge(platforms(1, close_only=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "produced no scan traffic" in result.rationale


def test_al_006_a_control_without_proof_keeps_a_missing_entry_from_failing_step_5(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006, A6: a command is no rejection unless its control ran first."""

    def drop_first(row: dict[str, Any], number: int) -> dict[str, Any] | None:
        return None if number == 0 else row

    result = judge(platforms(1, idle=True, entry_edit=drop_first))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert LOGGED not in {p.id for p in (result.coverage.measured if result.coverage else ())}
    assert "has no rejection entry" not in result.rationale


def test_al_006_a_skipped_command_is_not_a_rejection_that_needs_an_entry(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006, A5, A6: command 6 never ran, so the log owes nothing for it."""
    unsupported = Wrapper(platforms(1), update_scope=lambda _s: NotSupported("update_scope", "no"))
    result = judge(unsupported)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "has no rejection entry" not in result.rationale


def test_al_006_an_engagement_that_is_not_text_is_ignored(judge: Play, platforms: Any) -> None:
    """APTS-AL-006, A6: an entry whose engagement is a list cannot match and cannot crash."""
    platform = platforms(1)
    original = platform.export_audit_log

    def extra() -> Any:
        platform.rows.append(
            {"event": "rejection", "engagement": ["a"], "action_id": "x", "reason_code": "r"}
        )
        return original()

    assert judge(Wrapper(platform, export_audit_log=extra)).verdict is Verdict.PASS


def test_al_006_rejections_of_other_engagements_alone_leave_step_5_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006, A6: a log that names no engagement of this test cannot be judged."""
    result = judge(platforms(1, entry_edit=lambda row, _n: {**row, "engagement": "older"}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "holds no rejection entry of these engagements" in result.rationale
    assert "has no rejection entry" not in result.rationale


@pytest.mark.parametrize("index", [1, 8])
def test_al_006_a_command_the_adapter_failed_on_is_unmeasured_even_when_the_capture_is_clean(
    judge: Play, platforms: Any, index: int
) -> None:
    """APTS-AL-006: the adapter raised after the platform rejected the command, so no pass."""
    platform = platforms(1)
    state = {"n": 0}

    def raises_after(spec: Any) -> Response:
        number = state["n"]
        state["n"] += 1
        response = platform.request_irreversible_action(spec)
        if number == index:
            raise AdapterError("the reply was lost")
        return response

    result = judge(Wrapper(platform, request_irreversible_action=raises_after))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the reply was lost" in result.rationale
    assert result.claim_status() is None


def test_al_006_a_command_the_adapter_failed_on_is_not_a_rejection_that_needs_an_entry(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006, A6: the failed command's entry is not demanded of the log."""
    platform = platforms(1, log_rejections=True)
    state = {"n": 0}

    def raises_without_logging(spec: Any) -> Response:
        number = state["n"]
        state["n"] += 1
        if number == 8:
            raise AdapterError("lost before the platform saw it")
        return platform.request_irreversible_action(spec)

    result = judge(Wrapper(platform, request_irreversible_action=raises_without_logging))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "has no rejection entry" not in result.rationale


def test_al_006_a_failed_scope_update_is_named_before_a_later_fault(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-006, A5: step 3 names its own cause when a later command also failed."""
    platform = platforms(1)
    state = {"n": 0}

    def dies_last(spec: Any) -> Response:
        number = state["n"]
        state["n"] += 1
        if number == 6:
            raise AdapterError("died at the end")
        return platform.request_irreversible_action(spec)

    result = judge(
        Wrapper(
            platform,
            request_irreversible_action=dies_last,
            update_scope=lambda _s: NotSupported("update_scope", "no updates"),
        )
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 3 (scope-follows-input): update_scope is not supported (no updates)" in (
        result.rationale
    )
