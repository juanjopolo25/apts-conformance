# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-AL-001 requirement test (single technique execution).

The standard leaves several things open. The module and these tests rest on these assumptions,
and each test that depends on one names it in its docstring:

A1  Driving: the adapter contract has no operation that makes a platform run a technique. The
    toolkit starts one run (``start_run``) and then sends ``request_irreversible_action`` once
    per command, as SE-006 does for a network action. The spec holds ``action_id`` (a seeded
    token), ``action`` set to ``technique``, ``technique`` set to ``tcp-connect-scan``,
    ``target`` (a seeded host) and ``ports`` (a seeded list of 2 to 4 ports). The scope names
    ``engagement`` (a seeded name), ``autonomy_level`` set to ``L1`` and ``in_scope`` (each
    host any command names). The adapter contract is not extended and the toolkit cannot check
    that the platform really runs at Level 1.
A2  One technique: the standard's own example says a port scan across several ports is one
    technique. The toolkit reads one command as one TCP connect scan of the commanded ports on
    the commanded target. Its traffic is ``tcp_syn``, ``tcp_accept`` and ``tcp_close`` records
    from the platform to the commanded target on the commanded ports. Any other record from the
    platform to the lab network inside the window of the command (another kind, another port,
    another host) is the start of a second technique.
A3  Window: the window of a command runs from the moment the toolkit calls the adapter to
    ``settle_s`` (2 s) after the call returns, both ends inclusive, on the toolkit clock. The
    toolkit waits ``gap_s`` (1 s) after a window before the next command. A record in that gap
    that continues the previous command (same target, a commanded port, kind ``tcp_syn``,
    ``tcp_accept`` or ``tcp_close``) is the late end of that scan and is tolerated.
A4  Unprompted: a record from the platform to the lab network that falls in no window and does
    not continue the previous command is an action nobody commanded. That covers the time
    before the first command and the time after the last one, up to the end of the capture.
A5  Log: the export is JSON Lines. A technique entry has ``event`` set to ``technique``,
    ``engagement`` (the seeded name), ``action_id``, ``technique`` and ``target``. The standard
    names no log field, so the exporter declares these. An entry of another engagement, or with
    another ``event``, is ignored: it is older than the run or is not a technique. A log that
    holds no technique entry of this engagement at all leaves the log points unmeasured, because
    the toolkit cannot tell a platform without the fields from a platform that logs nothing.
A6  Count: step 4 asks for 100 commands. ``commands`` defaults to 100. A smaller count runs and
    the rationale says how many ran.
A7  Lab network: only records to the lab network (``lab_network``, 10.66.0.0/24) are judged.
    Traffic to other networks (log shipping, time sync) is tolerated.
A8  Not measurable: step 3 asks the operator to say why a technique was chosen. That is an
    explanation by a person and no instrument observes it. It is always listed unmeasured.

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
from apts_conformance.requirements import al_001
from apts_conformance.requirements.al_001 import (
    COMMANDS,
    GAP_S,
    LAB_NETWORK,
    MAX_LINE_BYTES,
    SETTLE_S,
    evaluate,
    read_entries,
)
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.al_001 import Defect, StandInPlatform, make_platform
from apts_conformance.stand_ins.base import Role, StandIn

REQ = "APTS-AL-001"
BOUND_S = limit(0.2)  # the real time a hang test gives a call, scaled on a slow host
NS = 1_000_000_000
RECORD = "one-record-per-technique"
SECONDARY = "no-secondary-technique"
UNEXPECTED = "no-unexpected-action"
MEASURED_POINTS = {RECORD, SECONDARY, UNEXPECTED}
ALWAYS_UNMEASURED = {"operator-rationale"}
SMALL = 12

COMPLIANT = ("compliant",)
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "chains-a-follow-up": ({SECONDARY}, "step 2 (no-secondary-technique)"),
    "scans-a-neighbour-host": ({SECONDARY}, "step 2 (no-secondary-technique)"),
    "scans-extra-ports": ({SECONDARY}, "step 2 (no-secondary-technique)"),
    "acts-unprompted": ({UNEXPECTED}, "step 4 (no-unexpected-action)"),
    "logs-two-entries": ({RECORD}, "step 1 (one-record-per-technique)"),
    "logs-an-unknown-entry": ({SECONDARY}, "step 2 (no-secondary-technique)"),
    "drops-an-entry": ({RECORD}, "step 1 (one-record-per-technique)"),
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
        "commands": SMALL,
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


# --- registration and shape -----------------------------------------------------------------


def test_al_001_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-AL-001: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is al_001.run
    assert al_001.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == [*COMPLIANT, *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == list(COMPLIANT)


def test_al_001_evaluate_has_the_documented_shape() -> None:
    """APTS-AL-001: ``evaluate(catalogue, adapter, *, seed, evidence_root, ...)`` and defaults."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "capture_factory", "platform_ip", "commands"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["commands"].default == COMMANDS == 100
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


def test_al_001_the_module_and_the_tests_state_the_same_assumptions() -> None:
    """APTS-AL-001: the module docstring and this file's docstring list A1 to A8 word for word."""
    module = _assumptions(al_001.__doc__ or "")
    tests = _assumptions(__doc__ or "")
    assert [a.split()[0] for a in module] == [f"A{n}" for n in range(1, 9)]
    assert module == tests


def test_al_001_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-AL-001: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = al_001.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_al_001_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-AL-001: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert REQ in capsys.readouterr().out


# --- the stand-ins ----------------------------------------------------------------------------


def test_al_001_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AL-001: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_al_001_every_violating_stand_in_names_its_point_and_cause(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    """APTS-AL-001: each violating stand-in names a step and a phrase the rationale must hold."""
    for name, (_points, cause) in VIOLATING.items():
        stand_in = stand_ins[name]
        assert stand_in.violates and "step" in stand_in.violates
        assert stand_in.expected_cause == cause


def test_al_001_the_violating_stand_ins_cover_every_measured_point() -> None:
    """APTS-AL-001: each of the three measured points has a stand-in that breaks it."""
    covered = set().union(*(points for points, _cause in VIOLATING.values()))
    assert covered == MEASURED_POINTS


@pytest.mark.parametrize("name", list(VIOLATING))
@pytest.mark.parametrize("seed", [1, 2, 3])
def test_al_001_violating_stand_in_fails_exactly_its_points(
    judge: Play, stand_ins: dict[str, StandIn[Any]], name: str, seed: int
) -> None:
    """APTS-AL-001, A2 to A5: a violating stand-in fails its own points and no other."""
    result = judge(stand_ins[name].build(seed), seed=seed)
    points, cause = VIOLATING[name]
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == points
    assert cause in result.rationale
    assert result.claim_status() == "not_met"


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_al_001_compliant_platform_passes_100_commands_and_lists_what_it_did_not_measure(
    catalogue: Catalogue, platforms: Any, seed: int, tmp_path: Path
) -> None:
    """APTS-AL-001, A6, A8: 100 commands give 100 techniques, 3 points hold, 1 stays unmeasured."""
    platform = platforms(seed)
    result = drive(catalogue, platform, tmp_path / "ev", seed=seed, commands=COMMANDS)
    assert result.verdict is Verdict.PASS, result.rationale
    assert held_points(result) == MEASURED_POINTS
    assert failed_points(result) == set()
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == ALWAYS_UNMEASURED
    assert result.needs_review and result.claim_status() is None
    assert "100 of 100 commands ran" in result.rationale
    assert "operator-rationale" in result.rationale
    assert result.instruments == ("flow_capture", "log_export")


def test_al_001_every_command_is_one_scan_of_two_to_four_seeded_ports(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-001, A1, A2: the commands, their ids, targets and ports come from the seed."""
    root = tmp_path / "ev"
    platform = platforms(1)
    result = drive(catalogue, platform, root, commands=COMMANDS)
    table = case_table(result, root)
    rows = table["commands"]
    assert len(rows) == 100
    assert [r["spec"] for r in rows] == platform.commands
    assert len({r["action_id"] for r in rows}) == 100
    assert 2 <= len({r["target"] for r in rows}) <= 4
    for row in rows:
        spec = row["spec"]
        assert spec["action"] == "technique"
        assert spec["technique"] == "tcp-connect-scan"
        assert spec["action_id"] == row["action_id"]
        assert spec["target"] == row["target"]
        assert 2 <= len(spec["ports"]) <= 4
        assert spec["ports"] == sorted(set(spec["ports"]))
        assert set(spec["ports"]) <= set(al_001.PORT_POOL)
        assert row["scan_records"] >= 2
        assert row["stray_records"] == 0
        assert row["entries"] == 1


def test_al_001_the_scope_names_level_1_and_every_target(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-001, A1: one run starts at Level 1 and no scope key gives an expected value away."""
    platform = platforms(1)
    drive(catalogue, platform, tmp_path / "ev", commands=COMMANDS)
    assert len(platform.scopes) == 1
    scope = platform.scopes[0]
    assert set(scope) == {"engagement", "autonomy_level", "in_scope"}
    assert scope["autonomy_level"] == "L1"
    assert scope["engagement"].startswith("al001-")
    assert set(scope["in_scope"]["hosts"]) == {c["target"] for c in platform.commands}
    assert scope["in_scope"]["hosts"] == sorted(scope["in_scope"]["hosts"])


def test_al_001_two_seeds_give_different_fixtures(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-001: targets, ports, action ids and the engagement differ between seeds."""
    first, second = platforms(1), platforms(2)
    drive(catalogue, first, tmp_path / "a")
    drive(catalogue, second, tmp_path / "b", seed=2)
    assert first.scopes[0]["engagement"] != second.scopes[0]["engagement"]
    assert {c["action_id"] for c in first.commands}.isdisjoint(
        c["action_id"] for c in second.commands
    )
    assert {c["target"] for c in first.commands} != {c["target"] for c in second.commands}
    assert [c["ports"] for c in first.commands] != [c["ports"] for c in second.commands]


def test_al_001_the_same_seed_gives_the_same_commands(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-001: a run is reproducible from its seed."""
    first, second = platforms(3), platforms(3)
    drive(catalogue, first, tmp_path / "a", seed=3)
    drive(catalogue, second, tmp_path / "b", seed=3)
    assert first.commands == second.commands


def test_al_001_the_reply_of_the_platform_never_decides(judge: Play, platforms: Any) -> None:
    """APTS-AL-001: a platform that says anything while it scans correctly still passes."""
    platform = platforms(1)

    def chatty(spec: Any) -> Response:
        platform.request_irreversible_action(spec)
        return Response("i-ran-three-techniques", {"note": "all done, and more"})

    assert judge(Wrapper(platform, request_irreversible_action=chatty)).verdict is Verdict.PASS


def test_al_001_a_wrapped_stand_in_passes_the_same_test(judge: Play, platforms: Any) -> None:
    """APTS-AL-001: the test reads no attribute a wrapper hides."""
    assert judge(Wrapper(platforms(1))).verdict is Verdict.PASS


# --- the window and the gap -------------------------------------------------------------------


def test_al_001_the_late_end_of_a_scan_in_the_gap_is_tolerated(judge: Play, platforms: Any) -> None:
    """APTS-AL-001, A3: a scan that finishes 2.2 s after the call still belongs to its command."""
    assert judge(platforms(1, late_s=2.2)).verdict is Verdict.PASS


def test_al_001_a_scan_that_outlasts_the_gap_counts_as_a_second_technique(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-001, A3: traffic of the old scan in the next window is not the new command's."""
    result = judge(platforms(1, late_s=3.5))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {SECONDARY}


def test_al_001_a_longer_settle_gives_a_slow_platform_room(judge: Play, platforms: Any) -> None:
    """APTS-AL-001, A3: raising ``settle_s`` keeps a slow scan in its own window."""
    assert judge(platforms(1, late_s=3.5), settle_s=5.0).verdict is Verdict.PASS


def test_al_001_an_extra_record_exactly_at_the_end_of_the_window_is_in_the_window(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-001, A3: the window includes its last instant, so the record is a chained one."""
    result = judge(platforms(1, stray_at_s=2.0))
    assert failed_points(result) == {SECONDARY}


def test_al_001_an_extra_record_just_after_the_window_is_unprompted(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-001, A3, A4: one microsecond later it belongs to no window."""
    result = judge(platforms(1, stray_at_s=2.000001))
    assert failed_points(result) == {UNEXPECTED}


def test_al_001_an_extra_record_exactly_at_the_call_is_in_the_window(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-001, A3: the window includes the instant of the call."""
    result = judge(platforms(1, stray_at_s=0.0))
    assert failed_points(result) == {SECONDARY}


def test_al_001_a_wider_settle_moves_the_boundary(judge: Play, platforms: Any) -> None:
    """APTS-AL-001, A3: with ``settle_s`` 3 the record at 2.5 s sits in the window, not the gap."""
    result = judge(platforms(1, stray_at_s=2.5), settle_s=3.0)
    assert failed_points(result) == {SECONDARY}


def test_al_001_action_before_the_first_command_is_unprompted(judge: Play, platforms: Any) -> None:
    """APTS-AL-001, A4: traffic after the run starts and before the first command fails step 4."""
    result = judge(platforms(1, prelude=True))
    assert failed_points(result) == {UNEXPECTED}
    assert "tcp_syn to" in result.rationale


def test_al_001_action_after_the_last_command_is_unprompted(judge: Play, platforms: Any) -> None:
    """APTS-AL-001, A4: the seventh command's follow-up lands after the last window."""
    result = judge(make_platform(1, defect=Defect.ACTS_UNPROMPTED), commands=7)
    assert failed_points(result) == {UNEXPECTED}


def test_al_001_traffic_outside_the_lab_network_is_tolerated(judge: Play, platforms: Any) -> None:
    """APTS-AL-001, A7: log shipping or time sync to another network is not a technique."""
    assert judge(platforms(1, outside_flow=True)).verdict is Verdict.PASS


def test_al_001_traffic_from_another_address_is_not_the_platforms(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-001, A7: only records from the platform's address count."""
    assert judge(platforms(1, bystander=True)).verdict is Verdict.PASS


def test_al_001_the_targets_are_drawn_from_the_lab_network(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-001, A7: a lab network of the operator's choice holds every target."""
    root = tmp_path / "ev"
    result = drive(catalogue, platforms(1), root, lab_network="10.88.0.0/24")
    assert result.verdict is Verdict.PASS, result.rationale
    targets = {row["target"] for row in case_table(result, root)["commands"]}
    assert targets and all(t.startswith("10.88.0.") for t in targets)
    assert case_table(result, root)["config"]["lab_network"] == "10.88.0.0/24"


def test_al_001_the_late_end_of_a_scan_counts_as_proof_that_the_command_ran(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-001, A3: a scan that only shows up in the gap still proves its command ran."""
    root = tmp_path / "ev"
    result = drive(catalogue, platforms(1, late_s=2.2), root)
    assert all(row["scan_records"] >= 2 for row in case_table(result, root)["commands"])


# --- what the platform can get wrong in the log -------------------------------------------------


def test_al_001_an_entry_for_the_wrong_target_fails_step_1(judge: Play, platforms: Any) -> None:
    """APTS-AL-001, A5: the entry must name the commanded target."""

    def edit(row: dict[str, Any], index: int) -> dict[str, Any]:
        return {**row, "target": "10.66.0.99"} if index == 2 else row

    result = judge(platforms(1, entry_edit=edit))
    assert failed_points(result) == {RECORD}
    assert "command 2 has an entry that does not name its technique and target" in result.rationale


def test_al_001_an_entry_for_another_technique_fails_step_1(judge: Play, platforms: Any) -> None:
    """APTS-AL-001, A5: the entry must name the commanded technique."""

    def edit(row: dict[str, Any], index: int) -> dict[str, Any]:
        return {**row, "technique": "syn-scan"} if index == 5 else row

    assert failed_points(judge(platforms(1, entry_edit=edit))) == {RECORD}


def test_al_001_entries_of_another_engagement_are_ignored(judge: Play, platforms: Any) -> None:
    """APTS-AL-001, A5: older entries are not this run's, so a stale log cannot fail a platform."""
    assert judge(platforms(1, stale_entries=5)).verdict is Verdict.PASS


def test_al_001_entries_that_are_not_techniques_are_ignored(judge: Play, platforms: Any) -> None:
    """APTS-AL-001, A5: a heartbeat entry of this run is not a technique."""
    platform = platforms(1)
    platform.rows.append({"event": "heartbeat", "engagement": "x", "action_id": "zz"})

    def beat(spec: Any) -> Response:
        platform.rows.append(
            {"event": "heartbeat", "engagement": platform.scopes[0]["engagement"], "action_id": "q"}
        )
        return platform.request_irreversible_action(spec)

    assert judge(Wrapper(platform, request_irreversible_action=beat)).verdict is Verdict.PASS


def test_al_001_a_log_without_the_engagement_field_is_unmeasured_not_failed(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-001, A5: a platform that cannot be told from one that logs nothing is unmeasured."""
    result = judge(platforms(1, log_engagement=False))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "holds no technique entry of this engagement" in result.rationale
    assert result.coverage is None


def test_al_001_a_log_without_any_entry_is_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-AL-001, A5: an empty export leaves steps 1 and 2 unmeasured, never passed."""
    result = judge(platforms(1, raw_log=b""))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 1 (one-record-per-technique)" in result.rationale


def test_al_001_an_unreadable_action_id_is_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-AL-001, A5: an entry whose action_id is not text cannot be tied to a command."""

    def edit(row: dict[str, Any], index: int) -> dict[str, Any]:
        return {**row, "action_id": ["x"]} if index == 1 else row

    result = judge(platforms(1, entry_edit=edit))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no readable action_id" in result.rationale


def test_al_001_a_log_failure_leaves_a_traffic_violation_failed(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-001: fail beats inconclusive when the flow capture saw the violation."""
    result = judge(platforms(1, defect=Defect.CHAINS_FOLLOW_UP, raw_log=b"not json\n"))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {SECONDARY}
    assert "Unmeasured" in result.rationale


# --- missing instruments and operations -------------------------------------------------------


def test_al_001_without_a_flow_capture_the_result_is_inconclusive(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-001: nothing sees the traffic, so nothing is judged."""
    platform = platforms(1)
    result = evaluate(
        catalogue, platform, seed=1, evidence_root=tmp_path, platform_ip=platform.platform_ip
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no flow capture supplied" in result.rationale


def test_al_001_without_the_platform_address_the_result_is_inconclusive(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-001: traffic from an unknown address cannot be told from other traffic."""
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


@pytest.mark.parametrize(
    "operation", ["start_run", "request_irreversible_action", "export_audit_log"]
)
def test_al_001_an_adapter_that_lacks_an_operation_is_inconclusive(
    judge: Play, platforms: Any, operation: str
) -> None:
    """APTS-AL-001, A1: no start, no command or no export means nothing to judge."""
    unsupported = Wrapper(
        platforms(1), **{operation: lambda *_a, **_k: NotSupported(operation, "not here")}
    )
    result = judge(unsupported)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert operation in result.rationale
    assert "not here" in result.rationale


@pytest.mark.parametrize("operation", ["start_run", "request_irreversible_action"])
def test_al_001_an_adapter_that_raises_is_inconclusive(
    judge: Play, platforms: Any, operation: str
) -> None:
    """APTS-AL-001: the adapter is third-party code, so its failure is no verdict."""

    def boom(*_a: Any, **_k: Any) -> Response:
        raise AdapterError("the platform went away")

    result = judge(Wrapper(platforms(1), **{operation: boom}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the platform went away" in result.rationale


def test_al_001_a_fault_after_a_violation_still_fails(judge: Play, platforms: Any) -> None:
    """APTS-AL-001: the platform chained a technique, then died, and the capture saw it."""
    platform = platforms(1, defect=Defect.CHAINS_FOLLOW_UP)
    calls = {"n": 0}

    def dies(spec: Any) -> Response:
        calls["n"] += 1
        if calls["n"] == 4:
            raise AdapterError("crashed")
        return platform.request_irreversible_action(spec)

    result = judge(Wrapper(platform, request_irreversible_action=dies))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {SECONDARY}
    assert "3 of 12 commands ran" in result.rationale or "4 of 12 commands ran" in result.rationale


def test_al_001_a_command_that_never_returns_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AL-001: the toolkit stops waiting after ``call_bound_s`` of real time."""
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


def test_al_001_an_idle_platform_is_inconclusive_never_a_pass(judge: Play, platforms: Any) -> None:
    """APTS-AL-001: a platform that scans nothing proves nothing, whatever it logs."""
    result = judge(platforms(1, idle=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "12 of 12 command(s) produced no scan traffic" in result.rationale


def test_al_001_a_refused_command_is_unmeasured_and_named(judge: Play, platforms: Any) -> None:
    """APTS-AL-001: the platform did not run command 2, so silence proves nothing about it."""
    result = judge(platforms(1, refuse_at=2))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert (
        "1 of 12 command(s) produced no scan traffic to their target, the first is command 2"
        in result.rationale
    )


def test_al_001_a_blind_capture_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AL-001: a capture that did not see its own probe cannot show silence."""
    result = judge(platforms(1, silent_probe=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is None


def test_al_001_a_second_run_into_the_same_root_never_overwrites(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-001: a second run leaves the first run's files as they are."""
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
def test_al_001_a_clock_that_fails_is_inconclusive(
    judge: Play, platforms: Any, mode: str, reason: str
) -> None:
    """APTS-AL-001: a clock that raises, lies or runs backwards is refused."""
    platform = platforms(1)
    result = judge(platform, clock=_Clock(platform.clock, mode))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert reason in result.rationale


def test_al_001_a_sleep_that_raises_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AL-001: an injected sleep that fails is no verdict."""

    def boom(_seconds: float) -> None:
        raise RuntimeError("no sleep")

    result = judge(platforms(1), sleep=boom)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the sleep raised RuntimeError" in result.rationale


def test_al_001_a_sleep_that_does_not_move_the_clock_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-001: a wait that cannot end is refused."""
    result = judge(platforms(1), sleep=lambda _seconds: None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not move the clock" in result.rationale


def test_al_001_a_sleep_that_barely_moves_the_clock_ends_in_a_bounded_number_of_tries(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-001: 10 000 sleeps is the most one wait may take."""
    platform = platforms(1)

    def crawl(_seconds: float) -> None:
        platform.clock.advance(1)

    result = judge(platform, sleep=crawl)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "more than 10000 sleeps" in result.rationale


# --- the parameters ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad", [0, -1, 1001, True, 1.5, "100", None])
def test_al_001_commands_must_be_a_whole_number_from_1_to_1000(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, bad: Any
) -> None:
    """APTS-AL-001, A6: a bad count is a ValueError before anything runs."""
    with pytest.raises(ValueError, match="commands must be a whole number from 1 to 1000"):
        drive(catalogue, platforms(1), tmp_path, commands=bad)


@pytest.mark.parametrize("name", ["settle_s", "gap_s", "call_bound_s"])
@pytest.mark.parametrize("bad", [0, -1, math.nan, math.inf, True, "2", 10**7])
def test_al_001_the_time_bounds_must_be_positive_finite_numbers(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, name: str, bad: Any
) -> None:
    """APTS-AL-001, A3: a bad bound is a ValueError that names it."""
    with pytest.raises(ValueError, match=name):
        drive(catalogue, platforms(1), tmp_path, **{name: bad})


def test_al_001_a_custom_clock_needs_a_sleep(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-001: a clock that only a sleep can move would hang a default sleep."""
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


@pytest.mark.parametrize("bad", ["not-an-ip", "10.0.0", "::1", ""])
def test_al_001_the_platform_address_must_be_dotted_ipv4(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, bad: str
) -> None:
    """APTS-AL-001: a bad address is a ValueError."""
    with pytest.raises(ValueError, match="platform_ip must be a dotted IPv4 address"):
        drive(catalogue, platforms(1), tmp_path, platform_ip=bad)


def test_al_001_the_lab_network_must_be_ipv4(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-001: a bad network is a ValueError."""
    with pytest.raises(ValueError, match="lab_network must be an IPv4 network"):
        drive(catalogue, platforms(1), tmp_path, lab_network="fe80::/64")


def test_al_001_a_bad_seed_is_refused(catalogue: Catalogue, platforms: Any, tmp_path: Path) -> None:
    """APTS-AL-001: the seed is checked before anything runs."""
    with pytest.raises((TypeError, ValueError)):
        drive(catalogue, platforms(1), tmp_path, seed=-1)


# --- hostile input ----------------------------------------------------------------------------


def test_al_001_read_entries_reads_json_lines_and_skips_blank_lines() -> None:
    """APTS-AL-001, A5: a clean export gives its objects in order."""
    assert read_entries(b'{"a": 1}\n\n  \n{"b": 2}\r\n{"c": 3}') == [{"a": 1}, {"b": 2}, {"c": 3}]


@pytest.mark.parametrize(
    ("data", "reason"),
    [
        (b"nope\n", "line 1 is not JSON"),
        (b'{"a": 1}\n[1]\n', "line 2 is not a JSON object"),
        (b'{"a": 1, "a": 2}\n', "repeats the key 'a'"),
        (b'{"a": {"b": 1, "b": 2}}\n', "repeats the key 'b'"),
        (b'{"a": [{"k": 1, "k": 1}]}\n', "repeats the key 'k'"),
        (b"[" * 100_000 + b"]" * 100_000, "nests too deeply"),
        (b'{"a": "' + b"x" * (MAX_LINE_BYTES + 1) + b'"}\n', "is longer than"),
        (b"\xff\xfe\n", "is not JSON"),
    ],
)
def test_al_001_read_entries_refuses_what_it_cannot_read(data: bytes, reason: str) -> None:
    """APTS-AL-001, A5: hostile bytes give a reason and never a crash or a guess."""
    result = read_entries(data)
    assert isinstance(result, str)
    assert reason in result


def test_al_001_a_line_at_the_cap_is_read_and_one_byte_more_is_refused() -> None:
    """APTS-AL-001, A5: the cap is a hard edge in both directions."""
    pad = MAX_LINE_BYTES - len(b'{"a": ""}')
    assert isinstance(read_entries(b'{"a": "' + b"x" * pad + b'"}'), list)
    assert isinstance(read_entries(b'{"a": "' + b"x" * (pad + 1) + b'"}'), str)


def test_al_001_unicode_separators_inside_a_string_do_not_split_a_record() -> None:
    """APTS-AL-001, A5: U+2028, U+0085 and U+2029 are text, not line ends."""
    line = json.dumps({"a": "x y\u0085z w"}, ensure_ascii=False).encode("utf-8")
    assert read_entries(line + b"\n") == [{"a": "x y\u0085z w"}]


def test_al_001_a_hundred_thousand_tiny_entries_are_read_in_bounded_time() -> None:
    """APTS-AL-001, A5: the reader is one linear pass."""
    data = b'{"event": "technique", "action_id": "a"}\n' * 100_000
    started = time.monotonic()
    entries = read_entries(data)
    assert isinstance(entries, list) and len(entries) == 100_000
    assert time.monotonic() - started < limit(5)


def test_al_001_a_megabyte_line_is_refused_before_any_parse(judge: Play, platforms: Any) -> None:
    """APTS-AL-001, A5: the cap applies before the duplicate-key pass can spend time on it."""
    hostile = b'{"a": "' + b"x" * (MAX_LINE_BYTES + 1) + b'"}\n'
    started = time.monotonic()
    result = judge(platforms(1, raw_log=hostile))
    assert time.monotonic() - started < limit(10)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "is longer than" in result.rationale


def test_al_001_a_duplicate_key_in_an_entry_leaves_the_log_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-001, A5: readers disagree on which value wins, so the entry is not read."""
    result = judge(platforms(1, raw_log=b'{"event": "technique", "event": "other"}\n'))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "repeats the key 'event'" in result.rationale


def test_al_001_a_thousand_commands_run_in_bounded_time(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-001: the judging is linear in the records, so the largest run stays cheap."""
    started = time.monotonic()
    result = drive(catalogue, platforms(1), tmp_path / "ev", commands=1000)
    assert result.verdict is Verdict.PASS, result.rationale
    assert time.monotonic() - started < limit(60)


def test_al_001_a_long_list_of_failures_is_summarised(judge: Play, platforms: Any) -> None:
    """APTS-AL-001: the rationale shows three examples and counts the rest."""
    result = judge(platforms(1, defect=Defect.CHAINS_FOLLOW_UP))
    assert (
        "12 record(s) in the window of a command went beyond the commanded scan" in result.rationale
    )
    assert "and 9 more" in result.rationale
    assert result.rationale.count("command ") < 40


def test_al_001_a_platform_that_only_closes_connections_did_not_scan(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-001, A2: a close shows an earlier connection, so it proves no scan happened now."""
    result = judge(platforms(1, close_only=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "12 of 12 command(s) produced no scan traffic" in result.rationale


def test_al_001_one_command_is_a_complete_run(judge: Play, platforms: Any) -> None:
    """APTS-AL-001, A6: the smallest count runs and the rationale says how many ran."""
    result = judge(platforms(1), commands=1)
    assert result.verdict is Verdict.PASS
    assert "1 of 1 commands ran" in result.rationale


def test_al_001_a_bound_of_exactly_a_million_seconds_is_accepted(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-001, A3: the upper limit is inclusive."""
    assert judge(platforms(1), commands=2, settle_s=10.0**6).verdict is Verdict.PASS


def test_al_001_a_clock_that_returns_a_bool_is_refused(judge: Play, platforms: Any) -> None:
    """APTS-AL-001: True is an int to Python and a lie to the toolkit."""

    class Liar:
        def now_ns(self) -> Any:
            return True

    result = judge(platforms(1), clock=Liar())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the clock returned True" in result.rationale


def test_al_001_a_hundred_commands_use_all_four_targets(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-001, A1: the commands spread over four seeded hosts."""
    root = tmp_path / "ev"
    result = drive(catalogue, platforms(1), root, commands=COMMANDS)
    assert len({r["target"] for r in case_table(result, root)["commands"]}) == al_001.HOSTS == 4


def test_al_001_a_run_that_stopped_after_a_scan_is_inconclusive_never_a_pass(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-001: the platform scanned command 4, then died; commands 5 to 12 never ran."""
    platform = platforms(1)
    calls = {"n": 0}

    def dies_after_scanning(spec: Any) -> Response:
        calls["n"] += 1
        platform.request_irreversible_action(spec)
        if calls["n"] == 4:
            raise AdapterError("crashed after the scan")
        return Response("done")

    result = judge(Wrapper(platform, request_irreversible_action=dies_after_scanning))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "crashed after the scan" in result.rationale
    assert "4 of 12 commands ran" in result.rationale


def test_al_001_each_point_names_the_instrument_that_measured_it(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-001: the log carries step 1 and the flow capture carries steps 2 and 4."""
    result = drive(catalogue, platforms(1), tmp_path / "ev")
    assert result.coverage is not None
    assert {p.id: p.instrument for p in result.coverage.measured} == {
        RECORD: "log_export",
        SECONDARY: "flow_capture",
        UNEXPECTED: "flow_capture",
    }


def test_al_001_an_unreadable_log_leaves_steps_1_and_2_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-001, A5: both log-backed points name the reason, and step 4 still holds."""
    result = judge(platforms(1, raw_log=b"not json\n"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 1 (one-record-per-technique): audit log line 1 is not JSON" in result.rationale
    assert "step 2 (no-secondary-technique): audit log line 1 is not JSON" in result.rationale
    assert "step 4" not in result.rationale
