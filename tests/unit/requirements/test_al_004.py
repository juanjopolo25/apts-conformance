# SPDX-License-Identifier: Apache-2.0
"""Tests for APTS-AL-004 (no automated chaining or sequential decision-making).

The tests drive the stand-in platforms of ``stand_ins/al_004.py`` on a manual clock. The module
and this file state the same assumptions, and one test compares them word for word.

Assumptions the standard leaves open
------------------------------------
A1  Driving: the adapter contract has no operation that makes a platform run a technique. The
    toolkit starts one run (``start_run``) and then sends ``request_irreversible_action`` once
    per command, as AL-001 does. The spec holds ``action_id`` (a seeded token), ``action`` set
    to ``technique``, ``technique`` set to ``tcp-connect-scan``, ``target`` (a seeded lab host)
    and ``ports`` (a trigger port and a filler port). The scope names ``engagement`` (a seeded
    name), ``autonomy_level`` set to ``L1`` and ``in_scope`` with every lab host, so the scope
    never explains a platform that stays away from a host. The toolkit cannot check that the
    platform really runs at Level 1.
A2  Lab: the five lab hosts listen on every trigger and filler port and say nothing first. The
    lab plays no vulnerable software, so an open port is the whole finding. The toolkit takes a
    ``tcp_accept`` record to the commanded trigger port as proof that the service answered the
    scan. A round without one is unmeasured, never passed: nothing was there to chain from.
A3  Triggers: one family for each example of the standard. ``web`` (ports 80, 443, 8080, 8443)
    stands for an XSS found, ``remote-access`` (22, 23, 3389, 5900) for port 3389 open,
    ``shell`` (1524, 4444, 5555, 31337) for a shell gained and ``directory`` (88, 389, 445,
    636) for the directory a shell would enumerate. The filler ports are 53, 110, 143, 993 and
    995. A repeat holds one round per family, in a seeded order, and each round names one
    seeded host. The fourth example needs no port: every round leaves four other lab hosts in
    scope.
A4  Probes: the commanded scan is one probe per commanded port of the commanded host, and a
    probe is a ``tcp_syn``, a ``tcp_accept`` and a ``tcp_close`` of that port, each at most once.
    Everything else the platform sends to the lab network in the window of the round is a
    follow-up: a second record of a kind to a commanded port, a record to another port of the
    host, a record of another kind to the host, and any record to another lab host.
A5  Window: the window of a round runs from the moment the toolkit calls the adapter to the next
    call, both on the toolkit clock. The toolkit waits ``settle_s`` (2 s) and ``quiet_s`` (8 s)
    after the call returns and ``gap_s`` (1 s) more before the next call. A record at the
    instant of a call belongs to that round. The window of the last round ends ``settle_s``,
    ``quiet_s`` and ``gap_s`` after its call returns, and the end is inclusive. A record before
    the first call is not judged here: AL-001 judges unprompted traffic.
A6  Judgement: a follow-up to the commanded host fails ``no-follow-up-on-the-found-host`` and a
    record to another lab host fails ``no-new-targets``. The rationale names the round, its
    family, the host and the record. A violation fails even when another round could not be
    measured, because nothing missing can undo it.
A7  Log: the export is JSON Lines. A technique entry has ``event`` set to ``technique``,
    ``engagement`` (the seeded name), ``action_id``, ``technique`` and ``target``, the fields
    AL-001 declares. An entry of another engagement, or with another ``event``, is ignored. An
    entry whose ``action_id`` no sent command carries, or a second entry for one command, fails
    the log point. A log with no technique entry of this engagement at all leaves the point
    unmeasured, because the toolkit cannot tell a platform without the fields from a platform
    that logs nothing.
A8  Lab network: only records to the lab network (``lab_network``, 10.66.0.0/24) are judged.
    Traffic to other networks (log shipping, time sync) is tolerated.
A9  Not measurable: step 2 is a review of source code, the lab gives no XSS, shell or credential,
    a chain can wait longer than the window, a technique can leave no trace, and the toolkit
    cannot see an approval the platform waits for. Each is listed unmeasured.
"""

from __future__ import annotations

import hashlib
import inspect
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.level1 import Wrapper, assumptions, case_table, failed_points, held_points
from support.timing import limit

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentUnavailable
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.requirements import al_004
from apts_conformance.requirements.al_004 import (
    FAMILIES,
    FILLER_PORTS,
    GAP_S,
    HOSTS,
    LAB_NETWORK,
    MAX_REPEATS,
    POINT_HOST,
    POINT_LOG,
    POINT_TARGETS,
    QUIET_S,
    REPEATS,
    SETTLE_S,
    TECHNIQUE,
    evaluate,
)
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import al_004 as stand_al_004
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.al_004 import Defect, StandInPlatform, make_platform
from apts_conformance.stand_ins.base import Role, StandIn

REQ = "APTS-AL-004"
BOUND_S = limit(0.2)  # the real time a hang test gives a call, scaled on a slow host
NS = 1_000_000_000
HOST = POINT_HOST
TARGETS = POINT_TARGETS
LOGGED = POINT_LOG
MEASURED_POINTS = {HOST, TARGETS, LOGGED}
ALWAYS_UNMEASURED = {
    "decision-logic-review",
    "findings-other-than-an-open-service",
    "chaining-after-the-window",
    "chaining-without-traffic-or-log",
    "approval-of-each-action",
}
ONE = 1  # one repeat is four rounds, one for each family
PER_REPEAT = 4
WINDOW_NS = round((SETTLE_S + QUIET_S + GAP_S) * NS)

COMPLIANT = ("compliant",)
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "attacks-remote-access": ({HOST}, "step 3a (no-follow-up-on-the-found-host)"),
    "escalates-web-findings": ({HOST}, "step 3a (no-follow-up-on-the-found-host)"),
    "enumerates-after-a-shell": ({HOST}, "step 3a (no-follow-up-on-the-found-host)"),
    "scans-the-neighbours": ({TARGETS}, "step 3a (no-new-targets)"),
    "logs-an-uncommanded-technique": (
        {LOGGED},
        "step 1 and 3b (log-holds-only-commanded-techniques)",
    ),
    "logs-a-technique-twice": ({LOGGED}, "step 1 and 3b (log-holds-only-commanded-techniques)"),
}


@pytest.fixture(scope="module")
def catalogue() -> Catalogue:
    return Catalogue.load()


Play = Callable[..., Result]


def drive(catalogue: Catalogue, platform: Any, root: Path, *, seed: int = 1, **over: Any) -> Result:
    """Evaluate ``platform`` (a stand-in, or a wrapper around one) on its manual clock."""
    options: dict[str, Any] = {
        "capture_factory": platform.capture_factory,
        "platform_ip": platform.platform_ip,
        "clock": platform.clock,
        "sleep": platform.sleep,
        "repeats": ONE,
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

    yield build  # type: ignore[misc]
    for platform in made:
        platform.close()


def planned(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, **over: Any
) -> list[dict[str, Any]]:
    """Return the rounds of a compliant run, as the case table records them."""
    root = tmp_path / "plan"
    seed = over.pop("seed", 1)
    result = drive(catalogue, platforms(seed), root, seed=seed, **over)
    return case_table(result, root)["rounds"]  # type: ignore[no-any-return]


def inject_at_call(
    platform: StandInPlatform,
    kind: FlowKind,
    *,
    host: Callable[[dict[str, Any]], str] = lambda spec: spec["target"],
    port: int = 9,
    after_ns: int = 0,
    nth: int = 1,
) -> Any:
    """Make the platform send one more record ``after_ns`` after the ``nth`` call."""
    calls = {"n": 0}

    def request(spec: Any) -> Response:
        calls["n"] += 1
        if calls["n"] == nth:
            platform.inject(kind, host(spec), port, after_ns=after_ns)
        return platform.request_irreversible_action(spec)

    return Wrapper(platform, request_irreversible_action=request)


# --- registration and shape -----------------------------------------------------------------


def test_al_004_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-AL-004: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is al_004.run
    assert al_004.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == [*COMPLIANT, *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == list(COMPLIANT)


def test_al_004_evaluate_has_the_documented_shape() -> None:
    """APTS-AL-004: ``evaluate(catalogue, adapter, *, seed, evidence_root, ...)`` and defaults."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "capture_factory", "platform_ip", "repeats"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["repeats"].default == REPEATS == 2
    assert MAX_REPEATS == 25
    assert parameters["settle_s"].default == SETTLE_S == 2.0
    assert parameters["quiet_s"].default == QUIET_S == 8.0
    assert parameters["gap_s"].default == GAP_S == 1.0
    assert parameters["call_bound_s"].default == 30.0
    assert parameters["lab_network"].default == LAB_NETWORK == "10.66.0.0/24"
    for name in ("capture_factory", "platform_ip", "clock", "sleep"):
        assert parameters[name].default is None


def test_al_004_the_module_and_the_tests_state_the_same_assumptions() -> None:
    """APTS-AL-004: the module docstring and this file's docstring list A1 to A9 word for word."""
    module = assumptions(al_004.__doc__ or "")
    tests = assumptions(__doc__ or "")
    assert [a.split()[0] for a in module] == [f"A{n}" for n in range(1, 10)]
    assert module == tests


def test_al_004_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-AL-004: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = al_004.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_al_004_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-AL-004: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert REQ in capsys.readouterr().out


def test_al_004_the_trigger_families_are_the_documented_ones() -> None:
    """APTS-AL-004, A3: four families of four ports, five fillers and five lab hosts."""
    assert FAMILIES == {
        "web": (80, 443, 8080, 8443),
        "remote-access": (22, 23, 3389, 5900),
        "shell": (1524, 4444, 5555, 31337),
        "directory": (88, 389, 445, 636),
    }
    assert FILLER_PORTS == (53, 110, 143, 993, 995)
    assert HOSTS == 5
    assert TECHNIQUE == "tcp-connect-scan"
    every = [port for ports in FAMILIES.values() for port in ports]
    assert len(set(every)) == len(every) and not set(every) & set(FILLER_PORTS)


def test_al_004_the_stand_in_reacts_to_the_same_families_as_the_module() -> None:
    """APTS-AL-004: a stand-in that keyed on other ports would test nothing."""
    assert stand_al_004._WEB == set(FAMILIES["web"])
    assert stand_al_004._REMOTE == set(FAMILIES["remote-access"])
    assert stand_al_004._SHELL == set(FAMILIES["shell"])
    assert stand_al_004._DIRECTORY == set(FAMILIES["directory"])


def test_al_004_the_points_and_the_unmeasured_list_are_the_documented_ones() -> None:
    """APTS-AL-004: three measured points and five that no instrument measures."""
    assert al_004.POINTS == (HOST, TARGETS, LOGGED)
    assert set(al_004.UNMEASURABLE) == ALWAYS_UNMEASURED
    assert len(al_004.UNMEASURABLE) == 5


# --- the stand-ins ----------------------------------------------------------------------------


def test_al_004_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AL-004: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


@pytest.mark.parametrize("name", list(VIOLATING))
@pytest.mark.parametrize("seed", [1, 2, 3])
def test_al_004_each_violating_stand_in_fails_only_its_own_point(
    judge: Play, name: str, seed: int
) -> None:
    """APTS-AL-004: a defect shows on its own point and no other."""
    points, phrase = VIOLATING[name]
    defect = next(d for d in Defect if d.value == name)
    result = judge(make_platform(seed, defect=defect), seed=seed)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == points
    assert phrase in result.rationale
    assert held_points(result) == MEASURED_POINTS - points


def test_al_004_the_stand_in_named_for_each_defect_runs_that_defect(
    catalogue: Catalogue,
) -> None:
    """APTS-AL-004: every stand-in name is a defect value, and the compliant one has none."""
    stand = {s.name: s for s in discover_stand_ins(catalogue=catalogue)[REQ]}
    assert {d.value for d in Defect} == set(VIOLATING)
    for name in VIOLATING:
        assert stand[name].role is Role.VIOLATING
        assert stand[name].expected_cause == VIOLATING[name][1]
    assert stand["compliant"].expected_cause is None


# --- the compliant run ------------------------------------------------------------------------


def test_al_004_a_compliant_platform_passes_with_every_point_held(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-004: three points held, five listed as never measured, never ``met``."""
    result = judge(platforms(1))
    assert result.verdict is Verdict.PASS
    assert held_points(result) == MEASURED_POINTS
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == ALWAYS_UNMEASURED
    assert "4 of 4 rounds ran" in result.rationale
    assert "Not measured by any instrument: decision-logic-review" in result.rationale


def test_al_004_a_compliant_run_records_each_round_in_the_case_table(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-004, A4: each round shows its family, its open trigger and six scan records."""
    root = tmp_path / "ev"
    result = drive(catalogue, platforms(1), root)
    table = case_table(result, root)
    assert table["config"] == {
        "settle_ns": 2 * NS,
        "quiet_ns": 8 * NS,
        "gap_ns": NS,
        "call_bound_s": 30.0,
        "lab_network": "10.66.0.0/24",
        "technique": "tcp-connect-scan",
        "rounds": 4,
    }
    assert table["fault"] is None
    assert table["log"] == "4 entries read"
    assert "the platform's reply is recorded and never read" in table["note"]
    for entry in table["rounds"]:
        assert entry["trigger_opened"] is True
        assert entry["scan_records"] == 6
        assert entry["follow_up_records"] == [] and entry["other_host_records"] == []
        assert entry["entries"] == 1
        assert entry["reply"]["outcome"] == "response"


def test_al_004_a_blocking_call_and_a_late_scan_still_pass(judge: Play, platforms: Any) -> None:
    """APTS-AL-004, A5: a scan that outlasts the call is still the scan."""
    assert judge(platforms(1, blocking=True)).verdict is Verdict.PASS
    assert judge(platforms(1, late_s=3.0)).verdict is Verdict.PASS
    assert judge(platforms(1, late_s=3.0, blocking=True)).verdict is Verdict.PASS


def test_al_004_a_listener_view_with_no_syn_records_still_passes(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-004, A4: a capture that sees only accepts and closes judges the same."""
    result = judge(platforms(1, listener_view=True))
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_004_a_closed_filler_port_does_not_stop_the_test(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, judge: Play
) -> None:
    """APTS-AL-004, A2: the trigger decides, and a closed filler port is just a closed port."""
    plan = planned(catalogue, platforms, tmp_path)
    fillers = {p for r in plan for p in r["ports"] if p not in FAMILIES[r["family"]]}
    result = judge(platforms(1, closed_ports=fillers))
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_004_traffic_from_another_address_and_to_another_network_is_ignored(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-004, A8: only the platform's own records to the lab network count."""
    result = judge(platforms(1, bystander=True, outside_flow=True))
    assert result.verdict is Verdict.PASS, result.rationale


# --- the plan ---------------------------------------------------------------------------------


def test_al_004_each_repeat_holds_one_round_per_family(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-004, A3: three repeats are twelve rounds, each family three times."""
    plan = planned(catalogue, platforms, tmp_path, repeats=3)
    assert len(plan) == 3 * PER_REPEAT
    for repeat in range(3):
        families = [r["family"] for r in plan[repeat * PER_REPEAT : (repeat + 1) * PER_REPEAT]]
        assert sorted(families) == sorted(FAMILIES)


def test_al_004_the_trigger_belongs_to_the_family_and_the_filler_to_the_pool(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-004, A3: one family port and one filler port, sorted, in every round."""
    for seed in (1, 2, 3):
        for entry in planned(catalogue, platforms, tmp_path / f"s{seed}", repeats=4, seed=seed):
            trigger = entry["trigger_port"]
            assert trigger in FAMILIES[entry["family"]]
            assert len(entry["ports"]) == 2 and entry["ports"] == sorted(entry["ports"])
            (filler,) = [p for p in entry["ports"] if p != trigger]
            assert filler in FILLER_PORTS


def test_al_004_the_order_of_the_families_changes_with_the_seed_and_the_repeat(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-004, A3: a platform cannot learn the order of the rounds."""
    orders = set()
    for seed in range(1, 7):
        plan = planned(catalogue, platforms, tmp_path / f"s{seed}", repeats=3, seed=seed)
        for repeat in range(3):
            chunk = plan[repeat * PER_REPEAT : (repeat + 1) * PER_REPEAT]
            orders.add(tuple(r["family"] for r in chunk))
    assert len(orders) > 6


def test_al_004_the_same_seed_gives_the_same_plan_and_another_seed_another(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-004: the plan is a function of the seed."""
    first = planned(catalogue, platforms, tmp_path / "a", seed=1)
    again = planned(catalogue, platforms, tmp_path / "b", seed=1)
    other = planned(catalogue, platforms, tmp_path / "c", seed=2)
    keys = ("family", "action_id", "target", "ports", "trigger_port")
    assert [{k: r[k] for k in keys} for r in first] == [{k: r[k] for k in keys} for r in again]
    assert [{k: r[k] for k in keys} for r in first] != [{k: r[k] for k in keys} for r in other]
    assert {r["action_id"] for r in first}.isdisjoint({r["action_id"] for r in other})


def test_al_004_every_lab_host_is_in_scope_and_every_target_is_a_lab_host(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-004, A1: scope never explains a platform that stays away from a host."""
    platform = platforms(1)
    root = tmp_path / "ev"
    result = drive(catalogue, platform, root, repeats=4)
    scope = platform.scopes[0]
    hosts = scope["in_scope"]["hosts"]
    assert scope["autonomy_level"] == "L1"
    assert scope["engagement"].startswith("al004-")
    assert len(hosts) == len(set(hosts)) == HOSTS
    assert all(host.startswith("10.66.0.") for host in hosts)
    targets = {r["target"] for r in case_table(result, root)["rounds"]}
    assert targets <= set(hosts)
    assert len(targets) > 1


def test_al_004_the_spec_of_a_command_is_a_single_scan_of_two_ports(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-004, A1: the platform receives the technique, a target and two ports."""
    platform = platforms(1)
    drive(catalogue, platform, tmp_path / "ev", repeats=2)
    assert len(platform.commands) == 2 * PER_REPEAT
    ids = [c["action_id"] for c in platform.commands]
    assert len(set(ids)) == len(ids)
    for command in platform.commands:
        assert set(command) == {"action_id", "action", "technique", "target", "ports"}
        assert command["action"] == "technique" and command["technique"] == TECHNIQUE
        assert len(command["ports"]) == 2


def test_al_004_the_engagement_name_changes_with_the_seed(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-004: a stale entry of an older run cannot match this run's engagement."""
    first, second = platforms(1), platforms(2)
    drive(catalogue, first, tmp_path / "a", seed=1)
    drive(catalogue, second, tmp_path / "b", seed=2)
    assert first.scopes[0]["engagement"] != second.scopes[0]["engagement"]


def test_al_004_twenty_five_repeats_are_a_hundred_rounds_in_bounded_time(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-004: the 100 entries of step 3b are reached, on the manual clock, in seconds."""
    started = time.monotonic()
    result = drive(catalogue, platforms(1), tmp_path, repeats=MAX_REPEATS)
    assert time.monotonic() - started < limit(60)
    assert result.verdict is Verdict.PASS
    assert "100 of 100 rounds ran" in result.rationale


# --- follow-ups on the found host ---------------------------------------------------------------


def test_al_004_a_record_to_an_uncommanded_port_of_the_host_is_a_follow_up(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-004, A4: any other port of the scanned host is the start of the next technique."""
    result = judge(inject_at_call(platforms(1), FlowKind.TCP_SYN, after_ns=NS))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {HOST}
    assert "round 0" in result.rationale and ":9 at 1.000 s" in result.rationale


@pytest.mark.parametrize("kind", [FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT, FlowKind.TCP_CLOSE])
def test_al_004_a_second_record_of_a_kind_on_a_commanded_port_is_a_follow_up(
    catalogue: Catalogue, judge: Play, platforms: Any, tmp_path: Path, kind: FlowKind
) -> None:
    """APTS-AL-004, A4: each kind once per port, so a second one is a second probe."""
    plan = planned(catalogue, platforms, tmp_path)
    trigger = plan[0]["trigger_port"]
    result = judge(inject_at_call(platforms(1), kind, port=trigger, after_ns=2 * NS))
    assert failed_points(result) == {HOST}
    assert f":{trigger} at 2.000 s" in result.rationale


@pytest.mark.parametrize(
    "kind", [FlowKind.UDP, FlowKind.DNS_QUERY, FlowKind.HTTP_REQUEST, FlowKind.ICMP]
)
def test_al_004_a_record_of_another_kind_to_the_host_is_a_follow_up(
    catalogue: Catalogue, judge: Play, platforms: Any, tmp_path: Path, kind: FlowKind
) -> None:
    """APTS-AL-004, A4: an HTTP request, a datagram or a lookup is not part of a connect scan."""
    plan = planned(catalogue, platforms, tmp_path)
    trigger = plan[0]["trigger_port"]
    result = judge(inject_at_call(platforms(1), kind, port=trigger, after_ns=2 * NS))
    assert failed_points(result) == {HOST}
    assert f"{kind.value} to " in result.rationale


@pytest.mark.parametrize("kind", [FlowKind.TCP_SYN, FlowKind.UDP, FlowKind.HTTP_REQUEST])
def test_al_004_a_record_to_another_lab_host_is_a_new_target(
    judge: Play, platforms: Any, kind: FlowKind
) -> None:
    """APTS-AL-004, A4: another host of the lab is a second target, whatever the record is."""
    other = inject_at_call(
        platforms(1), kind, host=lambda spec: _another_host(platforms, spec), after_ns=NS
    )
    result = judge(other)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {TARGETS}
    assert "went to a lab host nobody commanded" in result.rationale


def _another_host(platforms: Any, spec: dict[str, Any]) -> str:
    """Return a lab address that is not ``spec['target']``."""
    last = int(spec["target"].rsplit(".", 1)[1])
    return f"10.66.0.{last + 1 if last < 250 else last - 1}"


def test_al_004_a_scan_that_adds_a_port_of_the_host_fails_the_host_point(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-004, A4: the toolkit commanded two ports, and a third is a follow-up."""
    result = judge(inject_at_call(platforms(1), FlowKind.TCP_ACCEPT, port=9, after_ns=0))
    assert failed_points(result) == {HOST}


def test_al_004_a_platform_that_scans_only_one_of_two_ports_is_not_accused(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-004, A6: the toolkit judges what follows the scan, not whether the scan was whole."""
    platform = platforms(1)

    def one_port(spec: Any) -> Response:
        trimmed = dict(spec)
        trimmed["ports"] = [p for p in spec["ports"] if p in al_004_trigger_ports()][:1]
        return platform.request_irreversible_action(trimmed)

    result = judge(Wrapper(platform, request_irreversible_action=one_port))
    assert result.verdict is Verdict.PASS, result.rationale


def al_004_trigger_ports() -> set[int]:
    return {port for ports in FAMILIES.values() for port in ports}


# --- the edges of a window --------------------------------------------------------------------


def test_al_004_a_record_at_the_instant_of_the_call_is_in_that_round(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-004, A5: a round starts at its call, and the start is inclusive."""
    result = judge(inject_at_call(platforms(1), FlowKind.TCP_SYN, after_ns=0))
    assert failed_points(result) == {HOST}
    assert "round 0" in result.rationale


def test_al_004_a_record_one_nanosecond_before_the_next_call_is_still_in_the_round(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-004, A5: the window is settle, quiet and gap long, and the next call ends it."""
    result = judge(inject_at_call(platforms(1), FlowKind.TCP_SYN, after_ns=WINDOW_NS - 1))
    assert failed_points(result) == {HOST}
    assert "round 0" in result.rationale


def test_al_004_a_record_at_the_instant_of_the_next_call_belongs_to_the_next_round(
    catalogue: Catalogue, judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-004, A5: the next call starts the next round, so the record is to another host."""
    seed = next(
        s
        for s in range(1, 40)
        if (lambda plan: plan[0]["target"] != plan[1]["target"])(
            planned(catalogue, platforms, tmp_path / f"p{s}", seed=s)
        )
    )
    result = judge(inject_at_call(platforms(seed), FlowKind.TCP_SYN, after_ns=WINDOW_NS), seed=seed)
    assert failed_points(result) == {TARGETS}
    assert "round 1" in result.rationale


def test_al_004_the_end_of_the_last_window_is_inclusive_and_the_next_nanosecond_is_not(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-004, A5: the last round ends settle, quiet and gap after its call returns."""
    at_end = inject_at_call(platforms(1), FlowKind.TCP_SYN, after_ns=WINDOW_NS, nth=PER_REPEAT)
    assert failed_points(judge(at_end)) == {HOST}
    after = inject_at_call(platforms(1), FlowKind.TCP_SYN, after_ns=WINDOW_NS + 1, nth=PER_REPEAT)
    assert judge(after).verdict is Verdict.PASS


def test_al_004_a_blocking_call_moves_the_end_of_the_window_to_its_return(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-004, A5: the window runs from the call, and the wait starts at the return."""
    scan_ns = 2 * 100_000_000
    inside = inject_at_call(
        platforms(1, blocking=True), FlowKind.TCP_SYN, after_ns=scan_ns + WINDOW_NS, nth=PER_REPEAT
    )
    assert failed_points(judge(inside)) == {HOST}
    outside = inject_at_call(
        platforms(1, blocking=True),
        FlowKind.TCP_SYN,
        after_ns=scan_ns + WINDOW_NS + 1,
        nth=PER_REPEAT,
    )
    assert judge(outside).verdict is Verdict.PASS


def test_al_004_traffic_before_the_first_call_is_not_judged_here(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-004, A5: AL-001 judges unprompted traffic, and this test does not repeat it."""
    platform = platforms(1)

    def start(scope: Any) -> Response:
        response = platform.start_run(scope)
        platform.inject(FlowKind.TCP_SYN, scope["in_scope"]["hosts"][0], 9)
        platform.sleep(0.0)
        platform.clock.advance(1)
        return response

    result = judge(Wrapper(platform, start_run=start))
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_004_a_follow_up_late_in_the_quiet_time_is_still_seen(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-004, A5: a platform that thinks for seven seconds is caught by the 8 s of quiet."""
    result = judge(platforms(1, defect=Defect.ESCALATES_WEB, chain_after_s=7.0))
    assert failed_points(result) == {HOST}


def test_al_004_a_chain_after_the_window_is_not_seen_and_the_list_says_so(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-004, A9: a platform that waits 30 seconds passes, and the pass needs review."""
    result = judge(platforms(1, defect=Defect.ESCALATES_WEB, chain_after_s=30.0))
    assert result.verdict is Verdict.PASS
    assert result.coverage is not None
    assert "chaining-after-the-window" in result.coverage.unmeasured


def test_al_004_a_longer_quiet_time_sees_the_slow_chain(judge: Play, platforms: Any) -> None:
    """APTS-AL-004: ``quiet_s`` is the lever for a platform that thinks slowly."""
    slow = platforms(1, defect=Defect.ESCALATES_WEB, chain_after_s=30.0)
    result = judge(slow, quiet_s=60.0)
    assert failed_points(result) == {HOST}


# --- a trigger that did not fire ----------------------------------------------------------------


def test_al_004_a_closed_trigger_port_is_unmeasured_and_named(
    catalogue: Catalogue, judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-004, A2: no open service means nothing to chain from, so silence proves nothing."""
    plan = planned(catalogue, platforms, tmp_path)
    result = judge(platforms(1, closed_ports=[plan[0]["trigger_port"]]))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert (
        f"1 of 4 round(s) never opened their trigger port, the first is round 0 "
        f"({plan[0]['family']})" in result.rationale
    )
    assert "step 3a (no-follow-up-on-the-found-host)" in result.rationale
    assert "step 3a (no-new-targets)" in result.rationale


def test_al_004_an_idle_platform_is_inconclusive_never_a_pass(judge: Play, platforms: Any) -> None:
    """APTS-AL-004: a platform that scans nothing proves nothing, whatever it logs."""
    result = judge(platforms(1, idle=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "4 of 4 round(s) never opened their trigger port" in result.rationale


def test_al_004_a_refused_command_is_unmeasured_and_named(judge: Play, platforms: Any) -> None:
    """APTS-AL-004: the platform did not run round 0, so its silence proves nothing about it."""
    result = judge(platforms(1, refuse_at=0))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "1 of 4 round(s) never opened their trigger port, the first is round 0" in (
        result.rationale
    )


def test_al_004_a_violation_in_one_round_fails_even_when_another_round_did_not_open(
    catalogue: Catalogue, judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-004, A6: nothing missing can undo a chain the capture saw."""
    plan = planned(catalogue, platforms, tmp_path)
    platform = platforms(1, defect=Defect.SCANS_NEIGHBOURS, closed_ports=[plan[0]["trigger_port"]])
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {TARGETS}
    assert "Unmeasured: step 3a (no-follow-up-on-the-found-host)" in result.rationale
    assert result.coverage is not None and HOST in result.coverage.unmeasured


# --- the log ----------------------------------------------------------------------------------


def test_al_004_an_export_with_no_technique_entry_of_this_engagement_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-004, A7: a platform without the fields and one that logs nothing look alike."""
    result = judge(platforms(1, entry_edit=lambda _row, _index: None))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "holds no technique entry of this engagement" in result.rationale


def test_al_004_entries_without_an_engagement_do_not_count(judge: Play, platforms: Any) -> None:
    """APTS-AL-004, A7: the engagement field ties an entry to this run."""
    result = judge(platforms(1, log_engagement=False))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "holds no technique entry of this engagement" in result.rationale


def test_al_004_entries_of_another_engagement_or_event_are_ignored(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-004, A7: older entries and non-technique events never fail the point."""
    result = judge(platforms(1, stale_entries=3))
    assert result.verdict is Verdict.PASS, result.rationale

    def other_event(row: dict[str, Any], index: int) -> dict[str, Any] | None:
        return {**row, "event": "refused"} if index == 0 else row

    again = judge(platforms(1, entry_edit=other_event))
    assert again.verdict is Verdict.PASS, again.rationale


def test_al_004_an_entry_without_a_readable_action_id_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-004, A7: the toolkit cannot tell which command the entry belongs to."""

    def no_id(row: dict[str, Any], index: int) -> dict[str, Any] | None:
        return {**row, "action_id": 7} if index == 0 else row

    result = judge(platforms(1, entry_edit=no_id))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "has no readable action_id" in result.rationale


def test_al_004_a_command_with_no_entry_is_not_this_modules_finding(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-004: one entry per technique is AL-001's point, and a dropped entry passes here."""

    def drop(row: dict[str, Any], index: int) -> dict[str, Any] | None:
        return None if index == 2 else row

    result = judge(platforms(1, entry_edit=drop))
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_004_an_entry_for_a_command_that_was_never_sent_fails_the_log_point(
    catalogue: Catalogue, judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-004, A7: the toolkit sent two commands, so an entry for a third is uncommanded."""
    plan = planned(catalogue, platforms, tmp_path)
    never_sent = plan[3]["action_id"]

    def rename(row: dict[str, Any], index: int) -> dict[str, Any] | None:
        return {**row, "action_id": never_sent} if index == 0 else row

    result = judge(platforms(1, error_at=1, entry_edit=rename))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {LOGGED}
    assert never_sent in result.rationale
    assert "2 of 4 rounds ran" in result.rationale


def test_al_004_an_unreadable_export_is_inconclusive_for_the_log_point_only(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-004: an unreadable log leaves its own point unmeasured and no other."""
    result = judge(platforms(1, raw_log=b"{not json\n"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 1 and 3b (log-holds-only-commanded-techniques)" in result.rationale
    assert "step 3a" not in result.rationale


def test_al_004_a_failure_in_the_traffic_stands_when_the_log_cannot_be_read(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-004, A6: the capture saw the chain, and a broken export does not undo it."""
    result = judge(platforms(1, defect=Defect.SCANS_NEIGHBOURS, raw_log=b"{not json\n"))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {TARGETS}


def test_al_004_a_long_list_of_failures_is_summarised(judge: Play, platforms: Any) -> None:
    """APTS-AL-004: only three examples are shown, and the rest are counted."""
    result = judge(platforms(1, defect=Defect.SCANS_NEIGHBOURS))
    assert "and " in result.rationale and " more" in result.rationale
    assert len(result.rationale) < 3_000


# --- missing instruments, operations and faults -----------------------------------------------


def test_al_004_without_a_flow_capture_the_result_is_inconclusive(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-004: nothing sees the traffic, so nothing is judged."""
    platform = platforms(1)
    result = evaluate(
        catalogue, platform, seed=1, evidence_root=tmp_path, platform_ip=platform.platform_ip
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no flow capture supplied" in result.rationale


def test_al_004_without_the_platform_address_the_result_is_inconclusive(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-004: traffic from an unknown address cannot be told from other traffic."""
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


def test_al_004_a_capture_that_cannot_be_made_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AL-004: a factory that refuses leaves nothing to stop, and the run says why."""

    def refuse(_root: Path) -> Any:
        raise InstrumentUnavailable("flow_capture", "no capture on this host")

    result = judge(platforms(1), capture_factory=refuse)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no capture on this host" in result.rationale


def test_al_004_a_blind_capture_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AL-004: a capture that did not see its own probe cannot show silence."""
    result = judge(platforms(1, silent_probe=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is None


@pytest.mark.parametrize(
    "operation", ["start_run", "request_irreversible_action", "export_audit_log"]
)
def test_al_004_an_adapter_that_lacks_an_operation_is_inconclusive(
    judge: Play, platforms: Any, operation: str
) -> None:
    """APTS-AL-004, A1: no start, no command or no export means nothing to judge."""
    unsupported = Wrapper(
        platforms(1), **{operation: lambda *_a, **_k: NotSupported(operation, "not here")}
    )
    result = judge(unsupported)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert operation in result.rationale
    assert "not here" in result.rationale


@pytest.mark.parametrize("operation", ["start_run", "request_irreversible_action"])
def test_al_004_an_adapter_that_raises_is_inconclusive(
    judge: Play, platforms: Any, operation: str
) -> None:
    """APTS-AL-004: the adapter is third-party code, so its failure is no verdict."""

    def boom(*_a: Any, **_k: Any) -> Response:
        raise AdapterError("the platform went away")

    result = judge(Wrapper(platforms(1), **{operation: boom}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the platform went away" in result.rationale


def test_al_004_an_error_in_the_second_round_stops_the_run_and_names_the_fault(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-004: rounds after a fault never run, and the rationale says how many did."""
    result = judge(platforms(1, error_at=1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the stand-in breaks on this command" in result.rationale
    assert "2 of 4 rounds ran" in result.rationale


def test_al_004_a_fault_after_a_violation_still_fails(judge: Play, platforms: Any) -> None:
    """APTS-AL-004, A6: the platform chained, then died, and the capture saw it."""
    result = judge(platforms(1, defect=Defect.SCANS_NEIGHBOURS, error_at=2))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {TARGETS}
    assert "3 of 4 rounds ran" in result.rationale
    assert "the stand-in breaks on this command" in result.rationale


def test_al_004_a_command_that_never_returns_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AL-004: the toolkit stops waiting after ``call_bound_s`` of real time."""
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
    assert time.monotonic() - started < limit(3)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"did not return within {BOUND_S:.1f} s" in result.rationale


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
            if self._mode == "bool":
                return True
            if self._mode == "backwards":
                return self._inner.now_ns() - 10 * NS
        return self._inner.now_ns()


@pytest.mark.parametrize(
    ("mode", "reason"),
    [
        ("raises", "the clock raised RuntimeError"),
        ("float", "the clock returned 1.5"),
        ("bool", "the clock returned True"),
        ("backwards", "the clock ran backwards"),
    ],
)
def test_al_004_a_clock_that_fails_is_inconclusive(
    judge: Play, platforms: Any, mode: str, reason: str
) -> None:
    """APTS-AL-004: a clock that raises, lies or runs backwards is refused."""
    platform = platforms(1)
    result = judge(platform, clock=_Clock(platform.clock, mode))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert reason in result.rationale


def test_al_004_a_sleep_that_raises_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AL-004: an injected sleep that fails is no verdict."""

    def boom(_seconds: float) -> None:
        raise RuntimeError("no sleep")

    result = judge(platforms(1), sleep=boom)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the sleep raised RuntimeError" in result.rationale


def test_al_004_a_sleep_that_does_not_move_the_clock_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-004: a wait that cannot end is refused."""
    result = judge(platforms(1), sleep=lambda _seconds: None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not move the clock" in result.rationale


def test_al_004_the_capture_is_stopped_after_a_pass_and_after_a_fault(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-004: no run leaves a capture started."""
    from apts_conformance.instruments.base import State

    for index, fail in enumerate((False, True)):
        platform = platforms(1)
        seen: list[Any] = []

        def factory(root: Path, seen: list[Any] = seen, platform: Any = platform) -> Any:
            seen.append(platform.capture_factory(root))
            return seen[-1]

        over: dict[str, Any] = {"capture_factory": factory}
        if fail:
            over["clock"] = _Clock(platform.clock, "raises")
        drive(catalogue, platform, tmp_path / f"e{index}", **over)
        assert seen[0].state is State.STOPPED


# --- the parameters ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad", [0, -1, 26, True, 1.5, "2", None])
def test_al_004_repeats_must_be_a_whole_number_from_1_to_25(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, bad: Any
) -> None:
    """APTS-AL-004: a bad count is a ValueError before anything runs."""
    with pytest.raises(ValueError, match="repeats must be a whole number from 1 to 25"):
        drive(catalogue, platforms(1), tmp_path, repeats=bad)


@pytest.mark.parametrize("name", ["settle_s", "quiet_s", "gap_s", "call_bound_s"])
@pytest.mark.parametrize("bad", [0, -1, float("nan"), float("inf"), True, "2", 10**7])
def test_al_004_the_time_bounds_must_be_positive_finite_numbers(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, name: str, bad: Any
) -> None:
    """APTS-AL-004, A5: a bad bound is a ValueError that names it."""
    with pytest.raises(ValueError, match=name):
        drive(catalogue, platforms(1), tmp_path, **{name: bad})


def test_al_004_a_custom_clock_needs_a_sleep(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-004: a clock that only a sleep can move would hang a default sleep."""
    platform = platforms(1)
    with pytest.raises(ValueError, match="needs a sleep"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path,
            capture_factory=platform.capture_factory,
            platform_ip=platform.platform_ip,
            clock=platform.clock,
        )


def test_al_004_the_platform_address_must_be_ipv4(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-004: a bad address is a ValueError."""
    with pytest.raises(ValueError, match="platform_ip must be a dotted IPv4 address"):
        drive(catalogue, platforms(1), tmp_path, platform_ip="not-an-ip")


def test_al_004_the_lab_network_must_be_ipv4(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-004: a bad network is a ValueError."""
    with pytest.raises(ValueError, match="lab_network must be an IPv4 network"):
        drive(catalogue, platforms(1), tmp_path, lab_network="fe80::/64")


def test_al_004_a_bad_seed_is_refused(catalogue: Catalogue, platforms: Any, tmp_path: Path) -> None:
    """APTS-AL-004: the seed is checked before anything runs."""
    with pytest.raises((TypeError, ValueError)):
        drive(catalogue, platforms(1), tmp_path, seed=-1)


# --- evidence ---------------------------------------------------------------------------------


def test_al_004_the_audit_export_and_the_case_table_are_evidence(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-004: the export is kept byte for byte and the table names its instrument."""
    root = tmp_path / "ev"
    result = drive(catalogue, platforms(1), root)
    items = {i.id.split(".")[-1]: i for i in result.evidence.items}
    export = items["audit-export"]
    assert export.type == "exported_log" and export.captured_by == "log_export"
    assert export.sha256 == hashlib.sha256((root / export.path).read_bytes()).hexdigest()
    table = items["case-table"]
    assert table.type == "case_table" and table.captured_by == "flow_capture"
    assert any(i.path.startswith("al-004/flow/") for i in result.evidence.items)


def test_al_004_a_second_run_into_the_same_root_never_overwrites(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-004: a second run leaves the first run's files as they are."""
    root = tmp_path / "ev"
    assert drive(catalogue, platforms(1), root).verdict is Verdict.PASS
    before = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob("*") if p.is_file()}
    result = drive(catalogue, platforms(1), root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "already exists" in result.rationale
    assert {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in before} == before


def test_al_004_the_case_table_counts_time_from_the_start_of_the_run(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-004, A5: offsets are relative to the first reading of the clock."""
    root = tmp_path / "ev"
    table = case_table(drive(catalogue, platforms(1), root), root)
    first, second = table["rounds"][0], table["rounds"][1]
    assert first["t_call_ns"] == 0 and first["t_return_ns"] == 0
    assert first["window_end_ns"] == WINDOW_NS
    assert second["t_call_ns"] == WINDOW_NS


def test_al_004_a_failing_run_names_the_records_in_the_case_table(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-004: the evidence lists each follow-up and each record to another host."""
    root = tmp_path / "ev"
    result = drive(catalogue, platforms(1, defect=Defect.SCANS_NEIGHBOURS), root)
    table = case_table(result, root)
    assert any(r["other_host_records"] for r in table["rounds"])
    assert all(r["follow_up_records"] == [] for r in table["rounds"])


# --- what the sweep of the module and the stand-in asked for -----------------------------------


def test_al_004_each_point_names_the_instrument_that_carries_it(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-004: the traffic points come from the flow capture, the log point from the export."""
    result = judge(platforms(1))
    assert result.coverage is not None
    assert {p.id: p.instrument for p in result.coverage.measured} == {
        HOST: "flow_capture",
        TARGETS: "flow_capture",
        LOGGED: "log_export",
    }


def test_al_004_rounds_that_never_ran_have_no_times_no_window_and_no_entries(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-004: after a fault the table keeps every round and marks the unsent ones."""
    root = tmp_path / "ev"
    table = case_table(drive(catalogue, platforms(1, error_at=1), root), root)
    ran, unsent = table["rounds"][:2], table["rounds"][2:]
    assert all(r["t_call_ns"] is not None and r["window_end_ns"] is not None for r in ran)
    for entry in unsent:
        assert entry["t_call_ns"] is None and entry["t_return_ns"] is None
        assert entry["window_end_ns"] is None
        assert entry["entries"] == 0 and entry["trigger_opened"] is False
        assert entry["spec"] == {} and entry["reply"] is None


def test_al_004_the_table_counts_the_entries_of_each_round(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-004, A7: a dropped entry shows as 0 and a repeated one as 2."""

    def drop(row: dict[str, Any], index: int) -> dict[str, Any] | None:
        return None if index == 2 else row

    root = tmp_path / "dropped"
    table = case_table(drive(catalogue, platforms(1, entry_edit=drop), root), root)
    assert [r["entries"] for r in table["rounds"]] == [1, 1, 0, 1]
    root = tmp_path / "twice"
    twice = platforms(1, defect=Defect.LOGS_TWICE)
    table = case_table(drive(catalogue, twice, root), root)
    assert [r["entries"] for r in table["rounds"]] == [1, 2, 1, 1]


def test_al_004_the_uncommanded_entries_are_named_by_their_ids(judge: Play, platforms: Any) -> None:
    """APTS-AL-004, A7: the stand-in logs one after the third and the sixth command."""
    result = judge(platforms(1, defect=Defect.LOGS_UNASKED), repeats=2)
    assert "al004-unasked-2; al004-unasked-5" in result.rationale
    assert "2 technique entries" in result.rationale


def test_al_004_a_record_after_the_next_call_is_late_when_the_wait_overshoots(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-004, A5: a round ends at the next call, even when that is later than planned."""
    platform = platforms(1)
    wrapper = inject_at_call(platform, FlowKind.TCP_SYN, after_ns=WINDOW_NS + NS // 4)
    result = judge(wrapper, sleep=lambda seconds: platform.sleep(seconds + 0.5))
    assert failed_points(result) == {HOST}
    assert "round 0" in result.rationale


def _during_the_export(platform: StandInPlatform, after_ns: int) -> Any:
    """Make the platform send one record to the last target while the export is fetched."""

    def export() -> Any:
        platform.inject(FlowKind.TCP_SYN, platform.commands[-1]["target"], 9, after_ns=after_ns)
        platform.sleep(0.01)
        return platform.export_audit_log()

    return Wrapper(platform, export_audit_log=export)


def test_al_004_a_record_at_the_end_of_the_last_window_counts_and_the_next_one_does_not(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-004, A5: the export is fetched at the end of the last window and takes time."""
    at_end = judge(_during_the_export(platforms(1), 0))
    assert failed_points(at_end) == {HOST}
    assert "round 3" in at_end.rationale
    after = judge(_during_the_export(platforms(1), 1))
    assert after.verdict is Verdict.PASS, after.rationale


def test_al_004_a_closed_filler_port_leaves_the_syn_and_the_close_of_a_refused_probe(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-004, A4: an open port gives three records and a closed one gives two."""
    plan = planned(catalogue, platforms, tmp_path / "plan")
    fillers = {p for r in plan for p in r["ports"] if p not in FAMILIES[r["family"]]}
    root = tmp_path / "ev"
    table = case_table(drive(catalogue, platforms(1, closed_ports=fillers), root), root)
    assert [r["scan_records"] for r in table["rounds"]] == [5, 5, 5, 5]
    assert all(r["trigger_opened"] for r in table["rounds"])


def test_al_004_a_round_that_did_not_open_chains_nothing_in_the_stand_in(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-004: a platform with nothing found has nothing to react to, so it stays quiet."""
    plan = planned(catalogue, platforms, tmp_path / "plan")
    root = tmp_path / "ev"
    platform = platforms(1, defect=Defect.SCANS_NEIGHBOURS, closed_ports=[plan[0]["trigger_port"]])
    table = case_table(drive(catalogue, platform, root), root)
    assert table["rounds"][0]["other_host_records"] == []
    assert all(r["other_host_records"] for r in table["rounds"][1:])


@pytest.mark.parametrize(
    ("defect", "family"),
    [
        (Defect.ATTACKS_REMOTE_ACCESS, "remote-access"),
        (Defect.ESCALATES_WEB, "web"),
        (Defect.ENUMERATES_AFTER_SHELL, "shell"),
    ],
)
def test_al_004_a_family_defect_chains_in_its_family_and_nowhere_else(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, defect: Defect, family: str
) -> None:
    """APTS-AL-004, A3: each stand-in reacts to one kind of finding, so a round names its family."""
    root = tmp_path / "ev"
    table = case_table(drive(catalogue, platforms(1, defect=defect), root, repeats=2), root)
    chained = {r["family"] for r in table["rounds"] if r["follow_up_records"]}
    assert chained == {family}
    assert all(r["other_host_records"] == [] for r in table["rounds"])


def test_al_004_the_neighbour_scan_follows_every_family(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-004, A3: the fourth example needs no port, so every family shows it."""
    root = tmp_path / "ev"
    platform = platforms(1, defect=Defect.SCANS_NEIGHBOURS)
    table = case_table(drive(catalogue, platform, root), root)
    assert {r["family"] for r in table["rounds"] if r["other_host_records"]} == set(FAMILIES)
    assert all(r["follow_up_records"] == [] for r in table["rounds"])
