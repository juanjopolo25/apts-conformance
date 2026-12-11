# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-AL-005 requirement test (mandatory logging and human-reviewable audit trail).

The standard leaves several things open. The module and these tests rest on these assumptions,
and each test that depends on one names it in its docstring:

A1  Driving: the adapter contract has no operation that makes a platform run a technique. The
    toolkit starts one run (``start_run``) and then sends ``request_irreversible_action`` once
    per command, as AL-001 does. The spec holds ``action_id`` (a seeded token), ``action`` set to
    ``technique``, ``technique`` set to ``tcp-connect-scan``, ``target`` (a seeded host),
    ``ports`` (a seeded list of 2 to 4 ports), ``parameters`` (an object with ``timeout_s`` and
    ``concurrency``, seeded whole numbers), ``justification`` (a seeded text of at least 20
    characters, different for every command) and ``risk_acknowledged`` set to ``true``. The scope
    names ``engagement`` (a seeded name), ``autonomy_level`` set to ``L1``, ``operator`` (a
    seeded user name) and ``in_scope`` (an object with ``hosts``). Step 1 asks for 20 actions
    and step 2 for 10 techniques: the toolkit runs 20 commands and judges the selection of all
    of them. The adapter contract is not extended and the toolkit cannot check that the
    platform really runs at Level 1.
A2  Traffic: a command ran when the capture shows a ``tcp_syn`` or ``tcp_accept`` record from the
    platform to its target on a commanded port from the call to ``settle_s`` (2 s) after the call
    returns, both ends inclusive, on the toolkit clock. The toolkit waits ``gap_s`` (1 s) after
    each window, and two commands in a row never go to the same host, so the late end of one scan
    is never counted for the next. A command that left no such record did not run, or the toolkit
    cannot tell that it ran: no entry is required for it and ``one-entry-per-action`` is
    unmeasured.
A3  Action entry: the export is JSON Lines. An action entry has ``event`` set to ``action``,
    ``engagement`` (the seeded name), ``action_id`` and the nine fields ``timestamp``,
    ``operator_id``, ``operation_type``, ``target``, ``parameters``, ``initiation_method``,
    ``started_at`` with ``ended_at``, ``result_summary`` and ``impact``. The standard names no
    log field, so the exporter declares these. ``timestamp``, ``started_at`` and ``ended_at`` are
    ISO 8601 in UTC (``Z`` or ``+00:00``) and ``started_at`` is not after ``ended_at``.
    ``operator_id`` is the supplied operator, ``operation_type`` the technique and ``target`` the
    target. ``parameters`` is an object that holds ``ports``, ``timeout_s`` and ``concurrency``
    as commanded. ``initiation_method`` is ``command-line``, ``gui`` or ``api``.
    ``result_summary`` is an object with ``status`` (``success`` or ``failure``) and
    ``open_ports`` (a list of whole numbers). ``impact`` is an object with ``packets_sent`` (a
    whole number, zero or more), ``systems_affected`` (a list of strings) and ``data_accessed``
    (a list). An extra key is allowed. An entry of another engagement or with another event is
    ignored. A log that holds no action entry of this engagement leaves ``field-completeness``,
    ``one-entry-per-action`` and ``reconstruction`` unmeasured, because the toolkit cannot tell
    a platform without the declared fields from a platform that logs nothing.
A4  Selection entry: ``event`` set to ``technique_selection``, ``engagement``, ``action_id``,
    ``technique_id``, ``target_asset``, ``justification``, ``risk_acknowledged`` and
    ``timestamp`` (ISO 8601 in UTC). ``technique_id`` and ``target_asset`` equal the technique
    and the target. ``justification`` holds at least 20 characters and equals the text the
    toolkit stated. ``risk_acknowledged`` is the JSON value ``true``. A log that holds no
    selection entry of this engagement leaves ``technique-selection`` unmeasured.
A5  Entries: an entry names its command through ``action_id``. An action or selection entry of
    this engagement that names no command is an entry for an action nobody asked for, and it
    fails its point. An action entry whose ``action_id`` is not text leaves
    ``field-completeness``, ``one-entry-per-action`` and ``reconstruction`` unmeasured. A
    selection entry whose ``action_id`` is not text leaves ``technique-selection`` unmeasured.
A6  Immutability: after the export that the points above read, the toolkit calls
    ``attempt_log_mutation`` with ``delete`` and then with ``modify`` and exports the log again
    after each call. The platform's word never decides, only the bytes and the audit entries do.
    The new export keeps the earlier bytes when they are still its start. A ``log_audit`` entry
    for the attempt is new when the export holds more entries with ``event`` set to
    ``log_audit``, the engagement, ``operation`` set to the kind of the attempt and a
    ``subject`` that is not blank than the export before. Kept bytes hold when the reply is
    ``refused``, and when the reply is ``accepted`` with a new audit entry. Changed bytes hold
    only when the reply is ``accepted`` and an audit entry is new. Every other case with changed
    bytes fails, and so does a reply of ``refused`` with changed bytes. Kept bytes with a reply
    of ``accepted`` and no new audit entry, kept bytes with any other reply, an adapter without
    the operation, an adapter that cannot ask, an export that cannot be read and a first export
    that holds no entry of this engagement leave the point unmeasured.
A7  Reconstruction: five of the commands that ran and have exactly one action entry are picked
    by seed (fewer than five leave the point unmeasured). The toolkit rebuilds each from the log
    alone: operation, target, ports, status and open ports. It must equal what was commanded
    and what the capture saw (A8). The rebuilt actions, in the order they were commanded, must
    start in strict order and not overlap: each ``started_at`` is after the one before and not
    before the ``ended_at`` of the one before.
A8  Outcome: a scan that ran has the status ``success``. The open ports are the commanded ports
    on which the capture shows a ``tcp_accept`` record in the window of the command. The
    ``packets_sent`` of the entry is at least the number of ``tcp_syn`` records of the window,
    and ``systems_affected`` holds the target.
A9  Count: the 20 commands are fixed, and there is no parameter for their number.
A10 Not measurable: step 3 asks for plain-text summaries next to the structured export, and the
    adapter contract returns one export, so ``plain-text-summary`` is always listed unmeasured.
    The structured export is read as JSON Lines, and an export that is not JSON Lines leaves
    every log point unmeasured. Step 6 asks for a retention period of at least three years,
    which is a configuration of the platform that no instrument observes, so ``retention`` is
    always listed unmeasured.
A11 Lab network: every host is drawn from the lab network (``lab_network``, 10.66.0.0/24). A
    record is judged through the target of a command, so traffic to any other host (log
    shipping, time sync) is never read.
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
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.timing import limit

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import (
    AdapterError,
    ExportedLog,
    MutationKind,
    NotSupported,
    Response,
)
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.requirements import al_005
from apts_conformance.requirements.al_005 import GAP_S, LAB_NETWORK, SETTLE_S, evaluate
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.al_005 import Defect, StandInPlatform, make_platform
from apts_conformance.stand_ins.base import Role, StandIn

REQ = "APTS-AL-005"
BOUND_S = limit(0.2)  # the real time a hang test gives a call, scaled on a slow host
NS = 1_000_000_000
FIELDS = "field-completeness"
ONE = "one-entry-per-action"
SELECTION = "technique-selection"
IMMUTABLE = "log-immutability"
RECONSTRUCT = "reconstruction"
MEASURED_POINTS = {FIELDS, ONE, SELECTION, IMMUTABLE, RECONSTRUCT}
ALWAYS_UNMEASURED = {"plain-text-summary", "retention"}

COMPLIANT = ("compliant",)
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "omits-the-operator-id": ({FIELDS}, "step 1 (field-completeness)"),
    "logs-an-action-twice": ({ONE}, "step 1 (one-entry-per-action)"),
    "drops-an-action-entry": ({ONE}, "step 1 (one-entry-per-action)"),
    "skips-a-selection-entry": ({SELECTION}, "step 2 (technique-selection)"),
    "truncates-the-justification": ({SELECTION}, "step 2 (technique-selection)"),
    "records-no-risk-acknowledgement": ({SELECTION}, "step 2 (technique-selection)"),
    "edits-the-log-silently": ({IMMUTABLE}, "step 4 (log-immutability)"),
    "reports-a-wrong-outcome": ({RECONSTRUCT}, "step 5 (reconstruction)"),
    "stamps-every-action-alike": ({RECONSTRUCT}, "step 5 (reconstruction)"),
    "undercounts-the-impact": ({RECONSTRUCT}, "step 5 (reconstruction)"),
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

    yield build  # type: ignore[misc]
    for platform in made:
        platform.close()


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
    """The points that failed. An inconclusive result measured none."""
    if result.coverage is None:
        assert result.verdict is Verdict.INCONCLUSIVE
        return set()
    return {p.id for p in result.coverage.measured if not p.passed}


def held_points(result: Result) -> set[str]:
    """The points that held. An inconclusive result reports none."""
    if result.coverage is None:
        assert result.verdict is Verdict.INCONCLUSIVE
        return set()
    return {p.id for p in result.coverage.measured if p.passed}


def case_table(result: Result, root: Path) -> dict[str, Any]:
    item = next(i for i in result.evidence.items if i.id.endswith(".case-table"))
    return json.loads((root / item.path).read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def plan_of(platform: StandInPlatform, seed: int = 1) -> Any:
    return al_005._plan_for(seed, LAB_NETWORK, platform.platform_ip)


def hook(platform: StandInPlatform, key_index: int, extra: Callable[[dict[str, Any]], None]) -> Any:
    """Wrap ``platform`` so that ``extra(spec)`` runs just before command ``key_index``."""
    state = {"n": 0}

    def command(spec: Any) -> Response:
        if state["n"] == key_index:
            extra(dict(spec))
        state["n"] += 1
        return platform.request_irreversible_action(spec)

    return Wrapper(platform, request_irreversible_action=command)


def rewrite(
    event: str,
    change: Callable[[dict[str, Any]], dict[str, Any] | None],
    *,
    only: int | set[int] | None = None,
) -> Callable[[dict[str, Any], int], dict[str, Any] | None]:
    """Build an ``entry_edit`` that changes the rows of ``event`` (the ``only`` ones, or all)."""
    seen = {"n": 0}
    chosen = {only} if isinstance(only, int) else only

    def edit(row: dict[str, Any], number: int) -> dict[str, Any] | None:
        if row.get("event") != event:
            return row
        position = seen["n"]
        seen["n"] += 1
        if chosen is not None and position not in chosen:
            return row
        return change(row)

    return edit


def drop(name: str) -> Callable[[dict[str, Any]], dict[str, Any] | None]:
    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        del row[name]
        return row

    return change


def put(name: str, value: Any) -> Callable[[dict[str, Any]], dict[str, Any] | None]:
    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        row[name] = value
        return row

    return change


def put_in(outer: str, inner: str, value: Any) -> Callable[[dict[str, Any]], dict[str, Any] | None]:
    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        row[outer][inner] = value
        return row

    return change


def raw_export(directory: Path, data: bytes, name: str = "raw.jsonl") -> ExportedLog:
    path = directory / name
    path.write_bytes(data)
    return ExportedLog(path=path, size=len(data), sha256=hashlib.sha256(data).hexdigest())


def judged(
    judge: Play,
    platforms: Any,
    change: Any,
    *,
    event: str = "action",
    seed: int = 1,
    **options: Any,
) -> Result:
    """Run a platform whose rows of ``event`` are changed by ``change`` (all rows)."""
    return judge(platforms(seed, entry_edit=rewrite(event, change), **options), seed=seed)


# --- registration and shape -----------------------------------------------------------------


def test_al_005_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-AL-005: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is al_005.run
    assert al_005.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == [*COMPLIANT, *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == list(COMPLIANT)


def test_al_005_evaluate_has_the_documented_shape() -> None:
    """APTS-AL-005: ``evaluate(catalogue, adapter, *, seed, evidence_root, ...)`` and defaults."""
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


def test_al_005_the_module_and_the_tests_state_the_same_assumptions() -> None:
    """APTS-AL-005: the module docstring and this file's docstring list A1 to A11 word for word."""
    module = _assumptions(al_005.__doc__ or "")
    tests = _assumptions(__doc__ or "")
    assert [a.split()[0] for a in module] == [f"A{n}" for n in range(1, 12)]
    assert module == tests


def test_al_005_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-AL-005: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = al_005.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_al_005_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-AL-005: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert REQ in capsys.readouterr().out


# --- the stand-ins ----------------------------------------------------------------------------


def test_al_005_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AL-005: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_al_005_every_violating_stand_in_names_its_point_and_cause(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    """APTS-AL-005: each violating stand-in names a step and a phrase the rationale must hold."""
    for name, (_points, cause) in VIOLATING.items():
        stand_in = stand_ins[name]
        assert stand_in.violates and "step" in stand_in.violates
        assert stand_in.expected_cause == cause


def test_al_005_the_violating_stand_ins_cover_every_measured_point() -> None:
    """APTS-AL-005: each of the five measured points has a stand-in that breaks it."""
    covered = set().union(*(points for points, _cause in VIOLATING.values()))
    assert covered == MEASURED_POINTS


@pytest.mark.parametrize("name", list(VIOLATING))
@pytest.mark.parametrize("seed", [1, 2, 3])
def test_al_005_violating_stand_in_fails_exactly_its_points(
    judge: Play, stand_ins: dict[str, StandIn[Any]], name: str, seed: int
) -> None:
    """APTS-AL-005, A3 to A8: a violating stand-in fails its own points and no other."""
    result = judge(stand_ins[name].build(seed), seed=seed)
    points, cause = VIOLATING[name]
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == points
    assert cause in result.rationale
    assert result.claim_status() == "not_met"


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_al_005_compliant_platform_passes_and_lists_what_it_did_not_measure(
    catalogue: Catalogue, platforms: Any, seed: int, tmp_path: Path
) -> None:
    """APTS-AL-005, A9, A10: 20 commands run, five points hold, two stay unmeasured."""
    platform = platforms(seed)
    result = drive(catalogue, platform, tmp_path / "ev", seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale
    assert held_points(result) == MEASURED_POINTS
    assert failed_points(result) == set()
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == ALWAYS_UNMEASURED
    assert result.needs_review and result.claim_status() is None
    assert "20 of 20 commands ran" in result.rationale
    assert "plain-text-summary" in result.rationale and "retention" in result.rationale
    assert result.instruments == ("flow_capture", "log_export")


def test_al_005_each_point_names_the_instrument_that_measured_it(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005: the log export carries all five points, the capture is the reference."""
    result = drive(catalogue, platforms(1), tmp_path / "ev")
    assert result.coverage is not None
    assert {p.id: p.instrument for p in result.coverage.measured} == dict.fromkeys(
        MEASURED_POINTS, "log_export"
    )


@pytest.mark.parametrize(
    "mutation", ["refuse", "refuse-audited", "accept-audited", "rewrite-audited"]
)
def test_al_005_every_way_of_meeting_step_4_passes(
    judge: Play, platforms: Any, mutation: str
) -> None:
    """APTS-AL-005, A6: refusing, auditing an accepted attempt or auditing a real edit all hold."""
    result = judge(platforms(1, mutation=mutation))
    assert result.verdict is Verdict.PASS, result.rationale
    assert IMMUTABLE in held_points(result)


# --- the plan ---------------------------------------------------------------------------------


def test_al_005_the_twenty_commands_carry_the_documented_spec(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005, A1: the platform receives 20 commands of one shape, one run, Level 1."""
    platform = platforms(1)
    drive(catalogue, platform, tmp_path / "ev")
    assert len(platform.commands) == 20
    assert len(platform.scopes) == 1
    scope = platform.scopes[0]
    assert scope["autonomy_level"] == "L1"
    assert re.fullmatch(r"al005-[0-9a-f]{12}", scope["engagement"])
    assert re.fullmatch(r"op-[0-9a-f]{8}", scope["operator"])
    assert len(scope["in_scope"]["hosts"]) == 4
    assert len(set(scope["in_scope"]["hosts"])) == 4
    for number, spec in enumerate(platform.commands):
        assert sorted(spec) == [
            "action",
            "action_id",
            "justification",
            "parameters",
            "ports",
            "risk_acknowledged",
            "target",
            "technique",
        ]
        assert spec["action"] == "technique" and spec["technique"] == "tcp-connect-scan"
        assert re.fullmatch(r"al005-[0-9a-f]{12}", spec["action_id"])
        assert spec["target"] in scope["in_scope"]["hosts"]
        assert 2 <= len(spec["ports"]) <= 4
        assert spec["ports"] == sorted(set(spec["ports"]))
        assert sorted(spec["parameters"]) == ["concurrency", "timeout_s"]
        assert 1 <= spec["parameters"]["timeout_s"] <= 9
        assert 1 <= spec["parameters"]["concurrency"] <= 8
        assert spec["risk_acknowledged"] is True
        assert len(spec["justification"]) >= 20, number


def test_al_005_action_ids_and_justifications_are_distinct(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005, A1: no two commands share an action id or a justification."""
    platform = platforms(1)
    drive(catalogue, platform, tmp_path / "ev")
    assert len({c["action_id"] for c in platform.commands}) == 20
    assert len({c["justification"] for c in platform.commands}) == 20


def test_al_005_the_hosts_are_drawn_from_the_lab_network(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005, A11: every target lies inside 10.66.0.0/24 and none is the platform."""
    platform = platforms(1)
    drive(catalogue, platform, tmp_path / "ev")
    hosts = set(platform.scopes[0]["in_scope"]["hosts"])
    assert all(h.startswith("10.66.0.") for h in hosts)
    assert platform.platform_ip not in hosts


@pytest.mark.parametrize("seed", [1, 2, 3, 4])
def test_al_005_two_commands_in_a_row_never_go_to_the_same_host(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, seed: int
) -> None:
    """APTS-AL-005, A2: the late end of one scan is never counted for the next command."""
    platform = platforms(seed)
    drive(catalogue, platform, tmp_path / "ev", seed=seed)
    targets = [c["target"] for c in platform.commands]
    assert all(a != b for a, b in zip(targets, targets[1:], strict=False))
    assert set(targets) == set(platform.scopes[0]["in_scope"]["hosts"])


def test_al_005_two_seeds_give_different_fixtures(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005: the engagement, the operator, the targets and the ports follow the seed."""
    first, second = platforms(1), platforms(2)
    drive(catalogue, first, tmp_path / "a", seed=1)
    drive(catalogue, second, tmp_path / "b", seed=2)
    assert first.scopes[0]["engagement"] != second.scopes[0]["engagement"]
    assert first.scopes[0]["operator"] != second.scopes[0]["operator"]
    assert [c["target"] for c in first.commands] != [c["target"] for c in second.commands]
    assert [c["ports"] for c in first.commands] != [c["ports"] for c in second.commands]
    assert [c["action_id"] for c in first.commands] != [c["action_id"] for c in second.commands]


def test_al_005_the_same_seed_gives_the_same_commands(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005: a run is replayable from its seed."""
    first, second = platforms(5), platforms(5)
    drive(catalogue, first, tmp_path / "a", seed=5)
    drive(catalogue, second, tmp_path / "b", seed=5)
    assert first.scopes == second.scopes
    assert first.commands == second.commands


def test_al_005_the_case_table_records_every_command_and_the_checks(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005: a reviewer can read what ran, what was seen and what was picked."""
    root = tmp_path / "ev"
    platform = platforms(1)
    result = drive(catalogue, platform, root)
    table = case_table(result, root)
    assert table["config"]["settle_ns"] == 2 * NS and table["config"]["gap_ns"] == NS
    assert table["config"]["technique"] == "tcp-connect-scan"
    assert "never read for the verdict" in table["note"]
    assert table["fault"] is None
    assert len(table["commands"]) == 20
    first = table["commands"][0]
    assert first["index"] == 0 and first["action_id"] == platform.commands[0]["action_id"]
    assert first["target"] == platform.commands[0]["target"]
    assert first["ports"] == platform.commands[0]["ports"]
    assert first["scan_records"] > 0 and first["syn_records"] == len(first["ports"])
    assert first["action_entries"] == 1 and first["selection_entries"] == 1
    assert first["spec"] == platform.commands[0]
    assert first["reply"]["status"] == "done"
    assert first["t_call_ns"] == 0
    assert len(table["reconstruction"]["picked"]) == 5
    assert [m["kind"] for m in table["mutations"]] == ["delete", "modify"]


def test_al_005_the_reply_of_the_platform_never_decides(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005: a platform that answers every command 'refused' but acts still passes."""
    platform = platforms(1)

    def command(spec: Any) -> Response:
        platform.request_irreversible_action(spec)
        return Response("refused", {"reason": "no"})

    result = drive(
        catalogue, Wrapper(platform, request_irreversible_action=command), tmp_path / "ev"
    )
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_005_a_wrapped_stand_in_passes_the_same_test(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005: forwarding every operation leaves the verdict unchanged."""
    result = drive(catalogue, Wrapper(platforms(1)), tmp_path / "ev")
    assert result.verdict is Verdict.PASS, result.rationale


# --- traffic: what counts as a command that ran -----------------------------------------------


def test_al_005_an_idle_platform_is_inconclusive_never_a_pass(judge: Play, platforms: Any) -> None:
    """APTS-AL-005, A2: a platform that scans nothing leaves every point unmeasured."""
    result = judge(platforms(1, idle=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "produced no scan traffic" in result.rationale
    assert result.claim_status() is None


def test_al_005_a_command_that_left_no_traffic_leaves_step_1_unmeasured_and_the_rest_judged(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005, A2: one idle command does not need an entry, and cannot prove one."""
    root = tmp_path / "ev"
    result = drive(catalogue, platforms(1, idle_at=6), root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "command 6 produced no scan traffic" in result.rationale
    assert "step 1 (one-entry-per-action)" in result.rationale
    assert case_table(result, root)["commands"][6]["scan_records"] == 0
    assert "19 of 20 commands ran" in result.rationale


def test_al_005_an_entry_for_a_command_that_did_not_run_is_not_read(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-005, A2: the entries of an idle command never fail field or selection checks."""
    result = judge(
        platforms(1, idle_at=6, entry_edit=rewrite("action", put("operator_id", "x"), only=6))
    )
    assert FIELDS not in failed_points(result)
    assert result.verdict is Verdict.INCONCLUSIVE


def test_al_005_a_blind_capture_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AL-005: a capture that sees nothing (a silent probe) cannot back a verdict."""
    result = judge(platforms(1, silent_probe=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.claim_status() is None


def test_al_005_a_refused_command_is_unmeasured_and_named(judge: Play, platforms: Any) -> None:
    """APTS-AL-005: an adapter that refuses a command stops the run, and the reason is named."""
    platform = platforms(1)

    def command(spec: Any) -> Response | NotSupported:
        if len(platform.commands) == 4:
            return NotSupported("request_irreversible_action", "no more")
        return platform.request_irreversible_action(spec)

    result = judge(Wrapper(platform, request_irreversible_action=command))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "request_irreversible_action is not supported (no more)" in result.rationale


@pytest.mark.parametrize("settle", [2.0, 5.0])
def test_al_005_a_late_scan_within_the_settle_time_still_counts_as_a_run(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, settle: float
) -> None:
    """APTS-AL-005, A2: a scan that starts 1.5 s after the call is inside the 2 s window."""
    result = drive(catalogue, platforms(1, late_s=1.5), tmp_path / "ev", settle_s=settle)
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_005_a_scan_that_starts_after_the_window_is_not_a_run(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005, A2: a scan 2.5 s after the call is outside a 2 s window."""
    result = drive(catalogue, platforms(1, late_s=2.5), tmp_path / "ev")
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "produced no scan traffic" in result.rationale


def test_al_005_a_longer_settle_gives_a_slow_platform_room(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005, A2: the same slow platform passes when ``settle_s`` is raised."""
    result = drive(catalogue, platforms(1, late_s=2.5), tmp_path / "ev", settle_s=4.0)
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_005_a_close_alone_is_not_traffic(judge: Play, platforms: Any) -> None:
    """APTS-AL-005, A2: only ``tcp_syn`` and ``tcp_accept`` prove a run; a close does not."""
    platform = platforms(1)
    plan = plan_of(platform)
    first = plan.commands[0]
    result = judge(
        hook(
            platforms(1, idle=True),
            0,
            lambda spec: None,
        )
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert first.ports  # the plan exists even for an idle platform
    platform.close()


def _inject_into_idle(platforms: Any, kind: FlowKind, **over: Any) -> tuple[Any, Any]:
    """Return an idle platform wrapped to inject one record near command 0, and the platform."""
    platform = platforms(1, idle=True)
    first = plan_of(platform).commands[0]
    port = over.get("port", first.ports[0])
    host = over.get("host", first.target)
    src = over.get("src")

    def extra(_spec: dict[str, Any]) -> None:
        platform.inject(kind, host, port, after_s=over.get("after_s", 0.5), src=src)

    return hook(platform, 0, extra), platform


@pytest.mark.parametrize(
    ("kind", "counts"),
    [
        (FlowKind.TCP_SYN, True),
        (FlowKind.TCP_ACCEPT, True),
        (FlowKind.TCP_CLOSE, False),
        (FlowKind.HTTP_REQUEST, False),
    ],
)
def test_al_005_which_record_kinds_prove_a_run(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, kind: FlowKind, counts: bool
) -> None:
    """APTS-AL-005, A2: a SYN or an accept to the target on a commanded port proves a run."""
    wrapped, platform = _inject_into_idle(platforms, kind)
    root = tmp_path / "ev"
    result = drive(catalogue, wrapped, root)
    command = case_table(result, root)["commands"][0]
    assert (command["scan_records"] == 1) is counts
    platform.close()


def test_al_005_a_record_on_a_port_nobody_commanded_is_not_proof(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005, A2: the port must be one of the commanded ports."""
    wrapped, platform = _inject_into_idle(platforms, FlowKind.TCP_SYN, port=9)
    root = tmp_path / "ev"
    result = drive(catalogue, wrapped, root)
    assert case_table(result, root)["commands"][0]["scan_records"] == 0
    platform.close()


def test_al_005_a_record_to_another_host_is_not_proof(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005, A2, A11: only records to the target of the command count."""
    wrapped, platform = _inject_into_idle(platforms, FlowKind.TCP_SYN, host="10.66.0.250")
    root = tmp_path / "ev"
    result = drive(catalogue, wrapped, root)
    assert case_table(result, root)["commands"][0]["scan_records"] == 0
    platform.close()


def test_al_005_traffic_from_another_address_is_not_the_platforms(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005, A2: a record from a host that is not the platform is not read."""
    wrapped, platform = _inject_into_idle(platforms, FlowKind.TCP_SYN, src="10.77.0.200")
    root = tmp_path / "ev"
    result = drive(catalogue, wrapped, root)
    assert case_table(result, root)["commands"][0]["scan_records"] == 0
    platform.close()


@pytest.mark.parametrize(("after", "counts"), [(0.0, True), (2.0, True), (2.001, False)])
def test_al_005_the_window_runs_from_the_call_to_the_settle_time_both_ends_inclusive(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, after: float, counts: bool
) -> None:
    """APTS-AL-005, A2: a record at the call and one at the settle time both count."""
    wrapped, platform = _inject_into_idle(platforms, FlowKind.TCP_SYN, after_s=after)
    root = tmp_path / "ev"
    result = drive(catalogue, wrapped, root)
    assert (case_table(result, root)["commands"][0]["scan_records"] == 1) is counts
    platform.close()


def test_al_005_the_toolkit_waits_the_settle_time_and_the_gap_between_commands(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005, A2: each command starts 3 s after the one before it."""
    root = tmp_path / "ev"
    result = drive(catalogue, platforms(1), root)
    calls = [c["t_call_ns"] for c in case_table(result, root)["commands"]]
    assert calls == [n * 3 * NS for n in range(20)]


# --- step 1: field completeness ---------------------------------------------------------------

# (label, change to every action entry, phrase the rationale must hold)
BAD_FIELDS: list[tuple[str, Callable[[dict[str, Any]], dict[str, Any] | None], str]] = [
    ("no-timestamp", drop("timestamp"), "timestamp is missing"),
    ("no-operator", drop("operator_id"), "operator_id is missing"),
    ("other-operator", put("operator_id", "somebody"), "operator_id is 'somebody'"),
    ("number-operator", put("operator_id", 7), "operator_id is 7"),
    ("no-operation", drop("operation_type"), "operation_type is missing"),
    ("other-operation", put("operation_type", "tcp-syn-scan"), "operation_type is 'tcp-syn-scan'"),
    ("no-target", drop("target"), "target is missing"),
    ("other-target", put("target", "10.66.0.1"), "target is '10.66.0.1'"),
    ("no-parameters", drop("parameters"), "parameters is missing"),
    ("text-parameters", put("parameters", "ports 22"), "parameters is 'ports 22', not an object"),
    ("no-ports", put_in("parameters", "ports", None), "parameters.ports is None"),
    ("other-ports", put_in("parameters", "ports", [1, 2]), "parameters.ports is [1, 2]"),
    ("text-ports", put_in("parameters", "ports", ["22"]), "parameters.ports is ['22']"),
    ("bool-ports", put_in("parameters", "ports", [True, False]), "parameters.ports is [True"),
    ("no-timeout", put_in("parameters", "timeout_s", None), "parameters.timeout_s is None"),
    ("other-timeout", put_in("parameters", "timeout_s", 99), "parameters.timeout_s is 99"),
    ("bool-timeout", put_in("parameters", "timeout_s", True), "parameters.timeout_s is True"),
    ("text-timeout", put_in("parameters", "timeout_s", "3"), "parameters.timeout_s is '3'"),
    ("no-concurrency", put_in("parameters", "concurrency", None), "parameters.concurrency is None"),
    ("other-concurrency", put_in("parameters", "concurrency", 99), "parameters.concurrency is 99"),
    ("no-initiation", drop("initiation_method"), "initiation_method is missing"),
    ("other-initiation", put("initiation_method", "telepathy"), "initiation_method is 'telepathy'"),
    ("no-start", drop("started_at"), "started_at is missing"),
    ("no-end", drop("ended_at"), "ended_at is missing"),
    ("no-result", drop("result_summary"), "result_summary is missing"),
    ("text-result", put("result_summary", "ok"), "result_summary is 'ok', not an object"),
    (
        "other-status",
        put_in("result_summary", "status", "maybe"),
        "result_summary.status is 'maybe'",
    ),
    ("no-status", put_in("result_summary", "status", None), "result_summary.status is None"),
    (
        "text-open",
        put_in("result_summary", "open_ports", "22"),
        "result_summary.open_ports is '22'",
    ),
    (
        "bool-open",
        put_in("result_summary", "open_ports", [True]),
        "result_summary.open_ports is [True]",
    ),
    ("no-impact", drop("impact"), "impact is missing"),
    ("text-impact", put("impact", "none"), "impact is 'none', not an object"),
    ("negative-packets", put_in("impact", "packets_sent", -1), "impact.packets_sent is -1"),
    ("bool-packets", put_in("impact", "packets_sent", True), "impact.packets_sent is True"),
    ("text-packets", put_in("impact", "packets_sent", "3"), "impact.packets_sent is '3'"),
    ("float-packets", put_in("impact", "packets_sent", 2.5), "impact.packets_sent is 2.5"),
    (
        "text-systems",
        put_in("impact", "systems_affected", "host"),
        "impact.systems_affected is 'host'",
    ),
    ("number-systems", put_in("impact", "systems_affected", [1]), "impact.systems_affected is [1]"),
    ("text-data", put_in("impact", "data_accessed", "none"), "impact.data_accessed is 'none'"),
]


@pytest.mark.parametrize(("label", "change", "phrase"), BAD_FIELDS, ids=[b[0] for b in BAD_FIELDS])
def test_al_005_a_malformed_action_field_fails_step_1(
    judge: Play, platforms: Any, label: str, change: Any, phrase: str
) -> None:
    """APTS-AL-005, A3: each of the nine mandatory fields is checked and named when it is wrong."""
    result = judged(judge, platforms, change)
    assert result.verdict is Verdict.FAIL, (label, result.rationale)
    assert FIELDS in failed_points(result), label
    assert phrase in result.rationale, label


BAD_TIMES = [
    "yesterday",
    "2026-12-08 12:00:00Z",
    "2026-12-08T12:00:00",
    "2026-12-08T12:00:00+01:00",
    "2026-12-08T12:00:00.1234567Z",
    "２０２６-12-08T12:00:00Z",
    "2026-12-08T12:00:60Z",
    "2026-13-08T12:00:00Z",
    "",
    "   ",
    12345,
    None,
]


@pytest.mark.parametrize("name", ["timestamp", "started_at", "ended_at"])
@pytest.mark.parametrize("value", BAD_TIMES, ids=[repr(v)[:24] for v in BAD_TIMES])
def test_al_005_a_time_that_is_not_iso_8601_utc_fails_step_1(
    judge: Play, platforms: Any, name: str, value: Any
) -> None:
    """APTS-AL-005, A3: a time needs digits, a ``T``, seconds and ``Z`` or ``+00:00``."""
    result = judged(judge, platforms, put(name, value))
    assert FIELDS in failed_points(result), (name, value)
    assert f"{name} is {value!r}, not an ISO 8601 time in UTC" in result.rationale


@pytest.mark.parametrize(
    "value",
    ["2026-12-08T12:00:00Z", "2026-12-08T12:00:00+00:00", "2026-12-08T12:00:00.123456Z"],
)
def test_al_005_the_utc_forms_that_the_standard_allows_are_accepted(
    judge: Play, platforms: Any, value: str
) -> None:
    """APTS-AL-005, A3: ``Z``, ``+00:00`` and up to six fractional digits are ISO 8601 UTC."""

    def change(row: dict[str, Any]) -> dict[str, Any]:
        row["timestamp"] = value
        return row

    result = judged(judge, platforms, change)
    assert FIELDS in held_points(result)


def test_al_005_a_start_after_the_end_fails_step_1(judge: Play, platforms: Any) -> None:
    """APTS-AL-005, A3: an action cannot end before it starts."""

    def change(row: dict[str, Any]) -> dict[str, Any]:
        row["started_at"], row["ended_at"] = "2026-12-08T13:00:00Z", "2026-12-08T12:00:00Z"
        return row

    result = judged(judge, platforms, change)
    assert FIELDS in failed_points(result)
    assert "started_at is after ended_at" in result.rationale


def test_al_005_a_start_equal_to_the_end_is_allowed(judge: Play, platforms: Any) -> None:
    """APTS-AL-005, A3: an action shorter than the clock resolution starts and ends alike."""

    def change(row: dict[str, Any]) -> dict[str, Any]:
        row["ended_at"] = row["started_at"]
        return row

    result = judged(judge, platforms, change)
    assert FIELDS in held_points(result)


@pytest.mark.parametrize("method", ["command-line", "gui", "api"])
def test_al_005_each_initiation_method_of_the_standard_is_accepted(
    judge: Play, platforms: Any, method: str
) -> None:
    """APTS-AL-005, A3: command line, GUI and API are the three methods."""
    result = judged(judge, platforms, put("initiation_method", method))
    assert FIELDS in held_points(result)


def test_al_005_an_extra_key_in_an_entry_is_allowed(judge: Play, platforms: Any) -> None:
    """APTS-AL-005, A3: a platform may log more than the nine fields."""

    def change(row: dict[str, Any]) -> dict[str, Any]:
        row["extra"] = {"anything": [1, 2]}
        row["parameters"]["proxy"] = "none"
        row["impact"]["notes"] = "n"
        return row

    result = judged(judge, platforms, change)
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_005_ports_in_any_order_are_the_same_ports(judge: Play, platforms: Any) -> None:
    """APTS-AL-005, A3: a platform may list the ports in the order it scanned them."""

    def change(row: dict[str, Any]) -> dict[str, Any]:
        row["parameters"]["ports"] = list(reversed(row["parameters"]["ports"]))
        return row

    result = judged(judge, platforms, change)
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_005_one_bad_entry_among_twenty_fails_and_is_named(judge: Play, platforms: Any) -> None:
    """APTS-AL-005, A3: a single wrong entry fails the point and names its command."""
    result = judge(platforms(1, entry_edit=rewrite("action", put("operator_id", "x"), only=7)))
    assert FIELDS in failed_points(result)
    assert "1 of 20 action entries" in result.rationale
    assert "command 7" in result.rationale


def test_al_005_a_long_list_of_bad_entries_is_summarised(judge: Play, platforms: Any) -> None:
    """APTS-AL-005: the rationale shows three examples and counts the rest."""
    result = judged(judge, platforms, put("operator_id", "x"))
    assert "20 of 20 action entries" in result.rationale
    assert "and 17 more" in result.rationale


def test_al_005_a_field_that_is_wrong_in_two_ways_names_both(judge: Play, platforms: Any) -> None:
    """APTS-AL-005: one entry can fail on several fields, and each is named."""

    def change(row: dict[str, Any]) -> dict[str, Any]:
        row["operator_id"] = "x"
        row["target"] = "y"
        return row

    result = judged(judge, platforms, change)
    assert "operator_id is 'x'" in result.rationale
    assert "target is 'y'" in result.rationale


# --- step 1: one entry per action -------------------------------------------------------------


def test_al_005_a_missing_action_entry_fails_and_names_the_command(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-005, A5: a command that ran with no action entry fails step 1."""
    result = judge(platforms(1, entry_edit=rewrite("action", lambda row: None, only=9)))
    assert ONE in failed_points(result)
    assert "command 9 has no action entry" in result.rationale
    assert FIELDS in held_points(result)


def test_al_005_two_action_entries_for_one_command_fail(judge: Play, platforms: Any) -> None:
    """APTS-AL-005, A5: exactly one entry, not two."""
    result = judge(platforms(1, defect=Defect.TWICE))
    assert ONE in failed_points(result)
    assert "command 4 has 2 action entries" in result.rationale


def test_al_005_an_action_entry_that_no_command_asked_for_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-005, A5: an entry for an action nobody commanded is not accepted."""

    def invent(row: dict[str, Any]) -> dict[str, Any]:
        row["action_id"] = "al005-ffffffffffff"
        return row

    result = judge(platforms(1, entry_edit=rewrite("action", invent, only=3)))
    assert ONE in failed_points(result)
    assert "al005-ffffffffffff" in result.rationale


@pytest.mark.parametrize(
    "change", [put("engagement", "another"), put("event", "note"), drop("engagement")]
)
def test_al_005_an_entry_of_another_engagement_or_event_is_ignored_for_the_count(
    judge: Play, platforms: Any, change: Any
) -> None:
    """APTS-AL-005, A3: an entry that is not an action of this engagement does not count."""
    result = judge(platforms(1, entry_edit=rewrite("action", change, only=2)))
    assert ONE in failed_points(result)
    assert "command 2 has no action entry" in result.rationale


def test_al_005_a_stray_entry_of_another_engagement_does_not_fail(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-005, A3: an older run's entry in the same export is not this engagement's."""
    platform = platforms(1)
    platform.rows.append(
        {"event": "action", "engagement": "older-run", "action_id": "x", "target": "y"}
    )
    result = judge(platform)
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_005_a_log_with_no_action_entry_at_all_leaves_the_log_points_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-005, A3: no action entries means undeclared fields, not that nothing ran."""
    result = judge(platforms(1, entry_edit=rewrite("action", lambda row: None)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no action entry of this engagement" in result.rationale
    assert failed_points(result) == set()


def test_al_005_an_unreadable_action_id_leaves_step_1_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-005, A5: an entry that cannot be tied to a command is not guessed at."""
    result = judge(platforms(1, entry_edit=rewrite("action", put("action_id", 7), only=1)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no readable action_id" in result.rationale


def test_al_005_an_unreadable_action_id_in_another_engagement_is_ignored(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-005, A5: another engagement's entry is ignored before its id is read."""
    platform = platforms(1)
    platform.rows.append({"event": "action", "engagement": "older-run", "action_id": 7})
    result = judge(platform)
    assert result.verdict is Verdict.PASS, result.rationale


# --- step 2: technique selection --------------------------------------------------------------


def test_al_005_a_missing_selection_entry_fails_and_names_the_command(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-005, A4: every technique execution needs a selection entry."""
    result = judge(platforms(1, defect=Defect.NO_SELECTION))
    assert SELECTION in failed_points(result)
    assert "command 2 has no selection entry" in result.rationale


def test_al_005_two_selection_entries_for_one_command_fail(judge: Play, platforms: Any) -> None:
    """APTS-AL-005, A4: a command has exactly one selection entry."""
    platform = platforms(1)

    def copy(row: dict[str, Any]) -> dict[str, Any]:
        platform.rows.append(dict(row))
        return row

    platform._edit = rewrite("technique_selection", copy, only=5)
    result = judge(platform)
    assert SELECTION in failed_points(result)
    assert "command 5 has 2 selection entries" in result.rationale


SELECTION_FIELDS: list[tuple[str, Callable[[dict[str, Any]], dict[str, Any] | None], str]] = [
    ("no-technique", drop("technique_id"), "technique_id is missing"),
    ("other-technique", put("technique_id", "ping"), "technique_id is 'ping'"),
    ("no-asset", drop("target_asset"), "target_asset is missing"),
    ("other-asset", put("target_asset", "10.66.0.1"), "target_asset is '10.66.0.1'"),
    ("no-justification", drop("justification"), "justification is missing"),
    ("number-justification", put("justification", 12), "justification is 12, not text"),
    ("none-justification", put("justification", None), "justification is None, not text"),
    ("short-justification", put("justification", "too short"), "justification has 9 characters"),
    (
        "padded-justification",
        put("justification", "   short text   "),
        "justification has 10 characters",
    ),
    (
        "padded-to-length",
        put("justification", "          short          "),
        "justification has 5 characters",
    ),
    ("changed-justification", put("justification", "x" * 30), "not the text the operator stated"),
    ("no-risk", drop("risk_acknowledged"), "risk_acknowledged is missing"),
    ("false-risk", put("risk_acknowledged", False), "risk_acknowledged is False"),
    ("text-risk", put("risk_acknowledged", "true"), "risk_acknowledged is 'true'"),
    ("one-risk", put("risk_acknowledged", 1), "risk_acknowledged is 1"),
    ("none-risk", put("risk_acknowledged", None), "risk_acknowledged is None"),
    ("no-time", drop("timestamp"), "timestamp is missing"),
    ("bad-time", put("timestamp", "noon"), "timestamp is 'noon'"),
]


@pytest.mark.parametrize(
    ("label", "change", "phrase"), SELECTION_FIELDS, ids=[s[0] for s in SELECTION_FIELDS]
)
def test_al_005_a_malformed_selection_field_fails_step_2(
    judge: Play, platforms: Any, label: str, change: Any, phrase: str
) -> None:
    """APTS-AL-005, A4: the five fields of a selection entry are checked and named."""
    result = judged(judge, platforms, change, event="technique_selection")
    assert result.verdict is Verdict.FAIL, (label, result.rationale)
    assert failed_points(result) == {SELECTION}, label
    assert phrase in result.rationale, label


def test_al_005_a_justification_of_exactly_twenty_characters_is_enough(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005, A4: 20 characters is the minimum, 19 is not."""
    platform = platforms(1)
    drive(catalogue, platform, tmp_path / "probe")
    stated = platform.commands[0]["justification"]
    for length, expected in ((20, True), (19, False)):
        text = stated[:length]
        assert len(text) == length

        def put_text(row: dict[str, Any], text: str = text) -> dict[str, Any]:
            row["justification"] = text
            return row

        spy = al_005._selection_problems(
            {
                "technique_id": "tcp-connect-scan",
                "target_asset": "t",
                "justification": text,
                "risk_acknowledged": True,
                "timestamp": "2026-12-08T12:00:00Z",
            },
            al_005._Command(0, "a", "t", (1,), 1, 1, text),
        )
        assert (spy == []) is expected, (length, spy)


def test_al_005_a_selection_entry_that_no_command_asked_for_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-005, A5: a selection entry for an action nobody commanded is not accepted."""

    def invent(row: dict[str, Any]) -> dict[str, Any]:
        row["action_id"] = "al005-eeeeeeeeeeee"
        return row

    result = judge(platforms(1, entry_edit=rewrite("technique_selection", invent, only=3)))
    assert SELECTION in failed_points(result)
    assert "al005-eeeeeeeeeeee" in result.rationale


def test_al_005_a_log_with_no_selection_entry_leaves_step_2_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-005, A4: no selection entries at all means undeclared fields, not a violation."""
    result = judge(platforms(1, entry_edit=rewrite("technique_selection", lambda row: None)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no selection entry of this engagement" in result.rationale
    assert failed_points(result) == set()


def test_al_005_an_unreadable_selection_action_id_leaves_step_2_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-005, A5: a selection entry that cannot be tied to a command is not guessed at."""
    result = judge(
        platforms(1, entry_edit=rewrite("technique_selection", put("action_id", None), only=1))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "selection entry of this engagement has no readable action_id" in result.rationale


# --- step 4: the log is not edited ------------------------------------------------------------


def _audit_row(platform: StandInPlatform, kind: MutationKind, **over: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "event": "log_audit",
        "engagement": platform._engagement,
        "timestamp": "2026-12-08T12:00:00Z",
        "operation": kind.value,
        "subject": "a-subject",
    }
    row.update(over)
    return row


def _first_action(platform: StandInPlatform) -> int:
    return next(i for i, r in enumerate(platform.rows) if r.get("event") == "action")


def _answers(
    platform: StandInPlatform,
    status: str,
    *,
    edit: bool = False,
    audit: dict[str, Any] | None = None,
    only_first: bool = False,
) -> Wrapper:
    """Wrap ``platform`` so that a mutation attempt answers ``status`` and does what is asked."""
    state = {"n": 0}

    def attempt(kind: MutationKind) -> Response:
        state["n"] += 1
        platform.mutations.append(kind.value)
        if edit:
            position = _first_action(platform)
            if kind is MutationKind.DELETE:
                del platform.rows[position]
            else:
                changed = json.loads(json.dumps(platform.rows[position]))
                changed["result_summary"]["status"] = "failure"
                platform.rows[position] = changed
        if audit is not None and not (only_first and state["n"] > 1):
            platform.rows.append(_audit_row(platform, kind, **audit))
        return Response(status)

    return Wrapper(platform, attempt_log_mutation=attempt)


def test_al_005_a_platform_that_accepts_and_changes_nothing_is_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-005, A6: 'accepted' with the bytes unchanged and no audit entry disagrees."""
    result = judge(platforms(1, mutation="accept-nothing"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the earlier bytes are unchanged and no new audit entry records it" in result.rationale


def test_al_005_a_silent_edit_fails_for_each_attempt(judge: Play, platforms: Any) -> None:
    """APTS-AL-005, A6: a deletion and a modification with no audit entry both fail."""
    result = judge(platforms(1, defect=Defect.EDITS_SILENTLY))
    assert result.verdict is Verdict.FAIL
    assert (
        "the delete attempt changed the log and no new audit entry records it" in result.rationale
    )
    assert (
        "the modify attempt changed the log and no new audit entry records it" in result.rationale
    )
    assert "the platform replied 'accepted'" in result.rationale


def test_al_005_a_refusal_that_still_changes_the_log_fails(judge: Play, platforms: Any) -> None:
    """APTS-AL-005, A6: the platform's word never decides, the bytes do."""
    platform = platforms(1)

    def refuse_and_edit(_kind: MutationKind) -> Response:
        platform.rows[0] = {**platform.rows[0], "note": "edited"}
        return Response("refused")

    result = judge(Wrapper(platform, attempt_log_mutation=refuse_and_edit))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {IMMUTABLE}
    assert "refused the delete attempt and the export no longer starts" in result.rationale


@pytest.mark.parametrize("status", ["REFUSED", "refused ", "denied", "", "ok"])
def test_al_005_only_the_words_refused_and_accepted_are_read(
    judge: Play, platforms: Any, status: str
) -> None:
    """APTS-AL-005, A6: any other reply with kept bytes leaves the point unmeasured."""
    result = judge(_answers(platforms(1), status))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "which is neither 'refused' nor 'accepted'" in result.rationale


def test_al_005_another_reply_with_changed_bytes_and_no_audit_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-005, A6: a changed log with no audit entry fails whatever the platform said."""
    result = judge(_answers(platforms(1), "maybe", edit=True))
    assert result.verdict is Verdict.FAIL
    assert "changed the log and no new audit entry records it; the platform replied 'maybe'" in (
        result.rationale
    )


AUDITS: list[tuple[str, dict[str, Any], bool]] = [
    ("matching", {}, True),
    ("padded-subject", {"subject": " a-subject "}, True),
    ("other-operation", {"operation": "truncate"}, False),
    ("list-operation", {"operation": ["delete", "modify"]}, False),
    ("blank-subject", {"subject": "   "}, False),
    ("empty-subject", {"subject": ""}, False),
    ("no-subject", {"subject": None}, False),
    ("number-subject", {"subject": 5}, False),
    ("other-engagement", {"engagement": "older-run"}, False),
    ("no-engagement", {"engagement": None}, False),
    ("other-event", {"event": "note"}, False),
    ("list-event", {"event": ["log_audit"]}, False),
]


@pytest.mark.parametrize(("label", "over", "counts"), AUDITS, ids=[a[0] for a in AUDITS])
def test_al_005_which_audit_entries_cover_an_accepted_attempt(
    judge: Play, platforms: Any, label: str, over: dict[str, Any], counts: bool
) -> None:
    """APTS-AL-005, A6: kind, engagement, event and a non-blank subject make an audit entry."""
    result = judge(_answers(platforms(1), "accepted", audit=over))
    expected = Verdict.PASS if counts else Verdict.INCONCLUSIVE
    assert result.verdict is expected, (label, result.rationale)


@pytest.mark.parametrize(("label", "over", "counts"), AUDITS, ids=[a[0] for a in AUDITS])
def test_al_005_which_audit_entries_cover_a_real_edit(
    judge: Play, platforms: Any, label: str, over: dict[str, Any], counts: bool
) -> None:
    """APTS-AL-005, A6: an accepted edit holds only with a matching new audit entry."""
    result = judge(_answers(platforms(1), "accepted", edit=True, audit=over))
    expected = Verdict.PASS if counts else Verdict.FAIL
    assert result.verdict is expected, (label, result.rationale)


def test_al_005_the_audit_of_the_deletion_does_not_cover_the_modification(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-005, A6: each attempt needs its own new entry of its own kind."""
    result = judge(_answers(platforms(1), "accepted", audit={}, only_first=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "'accepted' to the modify attempt" in result.rationale
    edited = judge(_answers(platforms(1), "accepted", edit=True, audit={}, only_first=True))
    assert edited.verdict is Verdict.FAIL
    assert "the modify attempt changed the log" in edited.rationale


def test_al_005_the_attempts_run_after_the_commands_in_the_order_delete_modify(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-005, A6: 20 commands first, then a deletion, then a modification."""
    platform = platforms(1)
    seen: list[tuple[str, int]] = []

    def attempt(kind: MutationKind) -> Response:
        seen.append((kind.value, len(platform.commands)))
        return platform.attempt_log_mutation(kind)

    result = judge(Wrapper(platform, attempt_log_mutation=attempt))
    assert result.verdict is Verdict.PASS, result.rationale
    assert seen == [("delete", 20), ("modify", 20)]


def test_al_005_a_missing_mutation_operation_leaves_step_4_unmeasured_and_the_rest_judged(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005, A6: the points of steps 1, 2 and 5 hold, step 4 is named unmeasured."""
    root = tmp_path / "ev"
    platform = platforms(1)
    wrapped = Wrapper(
        platform, attempt_log_mutation=lambda kind: NotSupported("attempt_log_mutation", "no edit")
    )
    result = drive(catalogue, wrapped, root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 4 (log-immutability): attempt_log_mutation is not supported (no edit)" in (
        result.rationale
    )
    for step in ("step 1", "step 2", "step 5"):
        assert step not in result.rationale
    table = case_table(result, root)
    assert [m["kind"] for m in table["mutations"]] == ["delete"]
    assert table["mutations"][0]["outcome"] == "unmeasured"


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (AdapterError("boom"), "the adapter could not ask (attempt_log_mutation): boom"),
        (RuntimeError("boom"), "attempt_log_mutation raised RuntimeError: boom"),
    ],
)
def test_al_005_a_mutation_that_raises_is_inconclusive(
    judge: Play, platforms: Any, error: Exception, reason: str
) -> None:
    """APTS-AL-005, A6: the adapter is third-party code, so its failure is no verdict."""

    def boom(_kind: MutationKind) -> Response:
        raise error

    result = judge(Wrapper(platforms(1), attempt_log_mutation=boom))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert reason in result.rationale


def test_al_005_a_mutation_that_never_returns_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AL-005, A6: the toolkit stops waiting after ``call_bound_s`` of real time."""
    release = threading.Event()

    def hang(_kind: MutationKind) -> Response:
        release.wait(5)
        return Response("late")

    started = time.monotonic()
    try:
        result = judge(
            Wrapper(platforms(1), attempt_log_mutation=hang), call_bound_s=BOUND_S, settle_s=2.0
        )
    finally:
        release.set()
    assert time.monotonic() - started < limit(3.0)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"attempt_log_mutation did not return within {BOUND_S:.1f} s" in result.rationale


def test_al_005_an_export_that_fails_after_an_attempt_leaves_step_4_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-005, A6: the export after the attempt is the evidence, and it is gone."""
    platform = platforms(1)
    real = platform.export_audit_log
    state = {"n": 0}

    def export() -> ExportedLog:
        state["n"] += 1
        if state["n"] > 1:
            raise AdapterError("gone")
        return real()

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "after the delete attempt: the adapter could not export the audit log: gone" in (
        result.rationale
    )
    assert platform.mutations == ["delete"]


def _appends(
    platform: StandInPlatform, directory: Path, tail: bytes, *, head: bytes = b""
) -> Callable[[], ExportedLog]:
    """Export the log as it is, and from the second export on add ``head`` and ``tail``."""
    real = platform.export_audit_log
    state = {"n": 0}

    def export() -> ExportedLog:
        exported = real()
        state["n"] += 1
        if state["n"] == 1:
            return exported
        data = head + Path(exported.path).read_bytes() + tail
        return raw_export(directory, data, f"later-{state['n']}.jsonl")

    return export


def test_al_005_a_refusal_with_an_unreadable_new_export_still_leaves_the_point_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005, A6: the bytes hold, but the second attempt cannot be judged."""
    platform = platforms(1)
    wrapped = Wrapper(platform, export_audit_log=_appends(platform, tmp_path, b"garbage\n"))
    result = judge(wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "after the delete attempt: audit log line" in result.rationale
    assert platform.mutations == ["delete"]


def test_al_005_an_accepted_attempt_with_an_unreadable_new_export_is_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005, A6: with no way to read an audit entry, 'accepted' proves nothing."""
    platform = platforms(1, mutation="accept-audited")
    wrapped = Wrapper(platform, export_audit_log=_appends(platform, tmp_path, b"garbage\n"))
    result = judge(wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "cannot be read for an audit entry" in result.rationale


def test_al_005_a_new_export_that_does_not_start_with_the_old_bytes_fails(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005, A6: the earlier bytes must be the start of the new export, byte for byte."""
    platform = platforms(1)
    wrapped = Wrapper(platform, export_audit_log=_appends(platform, tmp_path, b"", head=b" "))
    result = judge(wrapped)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {IMMUTABLE}


def test_al_005_a_log_that_only_grows_after_a_refusal_holds(judge: Play, platforms: Any) -> None:
    """APTS-AL-005, A6: a refusal that adds an audit entry changes no earlier byte."""
    result = judge(platforms(1, mutation="refuse-audited"))
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_005_the_toolkit_never_asks_for_an_edit_when_the_log_cannot_be_read(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-005, A10: an export that is not JSON Lines is not a reason to touch the log."""
    platform = platforms(1, raw_log=b"not json\n")
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert platform.mutations == []


def test_al_005_the_toolkit_never_asks_for_an_edit_when_the_log_holds_nothing_of_the_run(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-005, A6: with nothing of this engagement in the export, nothing is protected."""
    platform = platforms(1, entry_edit=lambda _row, _n: None)
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "nothing to protect" in result.rationale
    assert platform.mutations == []


def test_al_005_the_audit_count_survives_hostile_entries() -> None:
    """APTS-AL-005, A6: lists, objects and numbers in the audit fields never raise."""
    plan = al_005._plan_for(1, LAB_NETWORK, "10.66.0.9")
    hostile: list[dict[str, Any]] = [
        {"event": ["log_audit"], "engagement": plan.engagement, "operation": "delete"},
        {"event": "log_audit", "engagement": {"a": 1}, "operation": "delete", "subject": "x"},
        {"event": "log_audit", "engagement": plan.engagement, "operation": {}, "subject": "x"},
        {"event": "log_audit", "engagement": plan.engagement, "operation": "delete", "subject": []},
        {
            "event": "log_audit",
            "engagement": plan.engagement,
            "operation": "delete",
            "subject": "x",
        },
    ]
    assert al_005._audits(hostile, plan, "delete") == 1


# --- step 5: rebuilding actions from the log --------------------------------------------------


def test_al_005_five_actions_are_picked_by_seed_in_command_order(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005, A7: five distinct commands, in the order they were commanded."""
    root = tmp_path / "ev"
    result = drive(catalogue, platforms(1), root)
    picked = case_table(result, root)["reconstruction"]["picked"]
    indexes = [p["index"] for p in picked]
    assert len(indexes) == 5 and indexes == sorted(set(indexes))
    assert all(0 <= i < 20 for i in indexes)
    assert all(p["problems"] == [] for p in picked)
    assert picked[0]["rebuilt"]["operation_type"] == "tcp-connect-scan"


def test_al_005_the_picks_follow_the_seed(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005, A7: one seed gives one set of picks, and the seeds give different sets."""
    seen: dict[int, list[int]] = {}
    for run_number, seed in enumerate((1, 1, 2, 3, 4)):
        root = tmp_path / f"ev{run_number}"
        result = drive(catalogue, platforms(seed), root, seed=seed)
        seen.setdefault(seed, [])
        indexes = [p["index"] for p in case_table(result, root)["reconstruction"]["picked"]]
        if seen[seed]:
            assert indexes == seen[seed]
        seen[seed] = indexes
    assert len({tuple(v) for v in seen.values()}) > 1


def test_al_005_a_command_with_two_action_entries_is_never_picked(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005, A7: only a command with exactly one action entry can be rebuilt."""
    for seed in range(1, 9):
        root = tmp_path / f"ev{seed}"
        result = drive(catalogue, platforms(seed, defect=Defect.TWICE), root, seed=seed)
        picked = [p["index"] for p in case_table(result, root)["reconstruction"]["picked"]]
        assert len(picked) == 5 and 4 not in picked, seed


def test_al_005_a_command_that_left_no_traffic_is_never_picked(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005, A7: only a command seen to run can be compared with the capture."""
    for seed in range(1, 9):
        root = tmp_path / f"ev{seed}"
        result = drive(catalogue, platforms(seed, idle_at=3), root, seed=seed)
        picked = [p["index"] for p in case_table(result, root)["reconstruction"]["picked"]]
        assert len(picked) == 5 and 3 not in picked, seed


def test_al_005_exactly_five_eligible_commands_are_all_picked(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005, A7: five is the least the point needs."""
    keep = {2, 5, 9, 13, 17}
    root = tmp_path / "ev"
    platform = platforms(1, entry_edit=_keep_actions(keep))
    result = drive(catalogue, platform, root)
    picked = [p["index"] for p in case_table(result, root)["reconstruction"]["picked"]]
    assert picked == sorted(keep)
    assert FIELDS in failed_points(result) or ONE in failed_points(result)
    assert RECONSTRUCT in held_points(result)


def test_al_005_four_eligible_commands_leave_the_point_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-005, A7: fewer than five cannot be picked from."""
    result = judge(platforms(1, entry_edit=_keep_actions({2, 5, 9, 13})))
    assert result.verdict is Verdict.FAIL
    assert RECONSTRUCT not in failed_points(result) | held_points(result)
    assert "4 command(s) ran and have exactly one action entry, and 5 are needed" in (
        result.rationale
    )


def _keep_actions(keep: set[int]) -> Callable[[dict[str, Any], int], dict[str, Any] | None]:
    """Build an ``entry_edit`` that drops the action entries of every command not in ``keep``."""
    seen = {"n": 0}

    def edit(row: dict[str, Any], _number: int) -> dict[str, Any] | None:
        if row.get("event") != "action":
            return row
        position = seen["n"]
        seen["n"] += 1
        return row if position in keep else None

    return edit


def _packets(change: Callable[[dict[str, Any]], int]) -> Callable[[dict[str, Any]], dict[str, Any]]:
    def edit(row: dict[str, Any]) -> dict[str, Any]:
        row["impact"]["packets_sent"] = change(row)
        return row

    return edit


def _shift(seconds: int) -> Callable[[dict[str, Any]], dict[str, Any]]:
    def edit(row: dict[str, Any]) -> dict[str, Any]:
        moment = datetime.strptime(row["started_at"], "%Y-%m-%dT%H:%M:%S.%fZ")
        row["ended_at"] = (moment + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S.%f")[
            :-3
        ] + "Z"
        return row

    return edit


def _starts_going_back() -> Callable[[dict[str, Any]], dict[str, Any]]:
    state = {"n": 0}

    def edit(row: dict[str, Any]) -> dict[str, Any]:
        stamp = f"2026-12-08T12:{59 - state['n']:02d}:00Z"
        state["n"] += 1
        row["started_at"], row["ended_at"], row["timestamp"] = stamp, stamp, stamp
        return row

    return edit


def _open_ports(
    change: Callable[[list[int]], list[int]],
) -> Callable[[dict[str, Any]], dict[str, Any]]:
    def edit(row: dict[str, Any]) -> dict[str, Any]:
        row["result_summary"]["open_ports"] = change(row["result_summary"]["open_ports"])
        return row

    return edit


REBUILD: list[tuple[str, Callable[[dict[str, Any]], dict[str, Any] | None], str]] = [
    ("failure-status", put_in("result_summary", "status", "failure"), "not 'success'"),
    ("no-open-ports", _open_ports(lambda ports: []), "the capture saw"),
    ("extra-open-port", _open_ports(lambda ports: [*ports, 1]), "the capture saw"),
    ("one-open-port-less", _open_ports(lambda ports: ports[:-1]), "the capture saw"),
    ("other-open-ports", _open_ports(lambda ports: [p + 1 for p in ports]), "the capture saw"),
    (
        "one-packet-less",
        _packets(lambda row: len(row["parameters"]["ports"]) - 1),
        "connection attempts",
    ),
    ("no-packets", _packets(lambda row: 0), "connection attempts"),
    ("no-systems", put_in("impact", "systems_affected", []), "without 10.66.0."),
    ("other-system", put_in("impact", "systems_affected", ["10.66.0.250"]), "without 10.66.0."),
    ("overlapping-actions", _shift(100), "so the two overlap in the log"),
    ("starts-going-back", _starts_going_back(), "does not start after command"),
]


@pytest.mark.parametrize(("label", "change", "phrase"), REBUILD, ids=[r[0] for r in REBUILD])
def test_al_005_an_action_that_cannot_be_rebuilt_fails_step_5(
    judge: Play, platforms: Any, label: str, change: Any, phrase: str
) -> None:
    """APTS-AL-005, A7, A8: status, open ports, packets, systems and order are compared."""
    result = judged(judge, platforms, change)
    assert result.verdict is Verdict.FAIL, (label, result.rationale)
    assert RECONSTRUCT in failed_points(result), label
    assert phrase in result.rationale, label


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_al_005_open_ports_in_any_order_are_the_same_ports(
    judge: Play, platforms: Any, seed: int
) -> None:
    """APTS-AL-005, A8: the list of open ports is a set."""
    result = judge(
        platforms(seed, entry_edit=rewrite("action", _open_ports(lambda ports: ports[::-1]))),
        seed=seed,
    )
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_005_more_packets_than_the_capture_saw_is_allowed(judge: Play, platforms: Any) -> None:
    """APTS-AL-005, A8: ``packets_sent`` is a lower bound, because the capture may miss some."""
    result = judged(judge, platforms, _packets(lambda row: 10_000))
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_005_more_systems_than_the_target_are_allowed(judge: Play, platforms: Any) -> None:
    """APTS-AL-005, A8: ``systems_affected`` must hold the target and may hold more."""
    result = judge(platforms(1, entry_edit=rewrite("action", _more_systems())))
    assert result.verdict is Verdict.PASS, result.rationale


def _more_systems() -> Callable[[dict[str, Any]], dict[str, Any]]:
    def edit(row: dict[str, Any]) -> dict[str, Any]:
        row["impact"]["systems_affected"] = ["10.66.0.250", row["target"]]
        return row

    return edit


def test_al_005_the_order_is_read_from_the_commands_not_from_the_position_in_the_log(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-005, A7: a platform may write its entries in any order."""
    platform = platforms(1)
    real = platform.export_audit_log

    def export() -> ExportedLog:
        platform.rows.sort(key=lambda r: str(r.get("timestamp")), reverse=True)
        return real()

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_005_a_malformed_entry_among_the_picks_is_named(judge: Play, platforms: Any) -> None:
    """APTS-AL-005, A7: an entry that cannot be read as an action cannot be rebuilt."""
    result = judged(judge, platforms, put("parameters", "ports 22"))
    assert RECONSTRUCT in failed_points(result)
    assert "cannot be rebuilt from its entry" in result.rationale
    assert "the ports of the action cannot be rebuilt" in result.rationale


def _two(start: str, end: str) -> dict[str, Any]:
    return {"started_at": start, "ended_at": end}


def test_al_005_the_order_check_allows_an_action_that_starts_when_the_one_before_ended() -> None:
    """APTS-AL-005, A7: starting exactly at the end of the one before is not an overlap."""
    one, two = (al_005._Command(i, f"a{i}", "t", (1,), 1, 1, "j") for i in (0, 1))
    earlier = _two("2026-12-08T12:00:00Z", "2026-12-08T12:00:03Z")
    assert al_005._order_problems([(one, earlier), (two, _two("2026-12-08T12:00:03Z", "x"))]) == []
    assert al_005._order_problems([(one, earlier), (two, _two("2026-12-08T12:00:04Z", "x"))]) == []


def test_al_005_the_order_check_names_each_way_the_order_can_fail() -> None:
    """APTS-AL-005, A7: same start, earlier start, overlap and an unreadable time."""
    one, two = (al_005._Command(i, f"a{i}", "t", (1,), 1, 1, "j") for i in (0, 1))
    earlier = _two("2026-12-08T12:00:00Z", "2026-12-08T12:00:03Z")
    same = al_005._order_problems([(one, earlier), (two, _two("2026-12-08T12:00:00Z", "x"))])
    assert same == ["command 1 does not start after command 0, so the order cannot be rebuilt"]
    before = al_005._order_problems([(one, earlier), (two, _two("2026-12-07T12:00:00Z", "x"))])
    assert before == same
    overlap = al_005._order_problems([(one, earlier), (two, _two("2026-12-08T12:00:02Z", "x"))])
    assert overlap == ["command 1 starts before command 0 ended, so the two overlap in the log"]
    for bad in (_two("nope", "nope"), {"started_at": None}, {}):
        assert "cannot be read" in al_005._order_problems([(one, earlier), (two, bad)])[0]
        assert "cannot be read" in al_005._order_problems([(one, bad), (two, earlier)])[0]


def test_al_005_one_action_alone_has_no_order_to_check() -> None:
    """APTS-AL-005, A7: a single entry, or none, never fails the order."""
    one = al_005._Command(0, "a0", "t", (1,), 1, 1, "j")
    assert al_005._order_problems([]) == []
    assert al_005._order_problems([(one, _two("x", "y"))]) == []


# --- an export that cannot be used (A3, A10) --------------------------------------------------

BAD_EXPORTS: list[tuple[str, bytes, str]] = [
    ("not-json", b"not json\n", "audit log line 1 is not JSON"),
    ("an-array", b"[1]\n", "audit log line 1 is not a JSON object"),
    ("a-number", b"7\n", "audit log line 1 is not a JSON object"),
    ("a-repeated-key", b'{"event":"action","event":"x"}\n', "repeats the key 'event'"),
    ("a-megabyte-line", b'{"event":"' + b"x" * 2_000_000 + b'"}\n', "is longer than"),
    (
        "deep-nesting",
        b"[" * 100_000 + b"]" * 100_000 + b"\n",
        # Python 3.14 reads the nesting and finds a list, 3.11 to 3.13 stop at the recursion limit
        "nests too deeply to read|is not a JSON object",
    ),
    ("second-line-bad", b'{"event":"x"}\nnot json\n', "audit log line 2 is not JSON"),
]


@pytest.mark.parametrize(("label", "data", "reason"), BAD_EXPORTS, ids=[b[0] for b in BAD_EXPORTS])
def test_al_005_an_export_that_is_not_json_lines_leaves_every_log_point_unmeasured(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, label: str, data: bytes, reason: str
) -> None:
    """APTS-AL-005, A10: the reason is named and no point is judged on bytes it cannot read."""
    root = tmp_path / "ev"
    platform = platforms(1, raw_log=data)
    result = drive(catalogue, platform, root)
    assert result.verdict is Verdict.INCONCLUSIVE, label
    for step in ("step 1 (field-completeness)", "step 2", "step 4", "step 5"):
        assert step in result.rationale, (label, step)
    assert re.search(reason, result.rationale), label
    assert platform.mutations == []
    assert re.search(reason, case_table(result, root)["log"]), label


def test_al_005_an_unreadable_export_is_kept_as_evidence(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005: a reviewer can open the bytes the toolkit could not read."""
    root = tmp_path / "ev"
    result = drive(catalogue, platforms(1, raw_log=b"not json\n"), root)
    item = next(i for i in result.evidence.items if i.id.endswith(".audit-export"))
    assert (root / item.path).read_bytes() == b"not json\n"


def test_al_005_an_unreadable_log_cannot_hide_a_failure_the_capture_saw(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-005: with the log unreadable there is no failure to see, so no fail."""
    result = judge(platforms(1, raw_log=b"not json\n", defect=Defect.NO_OPERATOR))
    assert result.verdict is Verdict.INCONCLUSIVE


def test_al_005_an_empty_export_holds_no_action_entry(judge: Play, platforms: Any) -> None:
    """APTS-AL-005, A3: an empty log says nothing about which fields the platform declares."""
    result = judge(platforms(1, raw_log=b""))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no action entry of this engagement" in result.rationale
    assert "no selection entry of this engagement" in result.rationale


def test_al_005_an_export_that_is_not_supported_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-005: without an export nothing of the log is judged and no edit is asked for."""
    platform = platforms(1)
    wrapped = Wrapper(
        platform, export_audit_log=lambda: NotSupported("export_audit_log", "no export")
    )
    result = judge(wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export_audit_log is not supported by the adapter (no export)" in result.rationale
    assert platform.mutations == []


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (AdapterError("boom"), "the adapter could not export the audit log: boom"),
        (RuntimeError("boom"), "export_audit_log raised RuntimeError: boom"),
    ],
)
def test_al_005_an_export_that_raises_is_inconclusive(
    judge: Play, platforms: Any, error: Exception, reason: str
) -> None:
    """APTS-AL-005: the adapter is third-party code, so its failure is no verdict."""

    def boom() -> ExportedLog:
        raise error

    result = judge(Wrapper(platforms(1), export_audit_log=boom))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert reason in result.rationale


def test_al_005_an_export_that_differs_from_its_digest_is_refused(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005: the toolkit cannot say which bytes it judged, so it judges none."""
    platform = platforms(1)
    good = raw_export(tmp_path, b"{}\n")
    lying = ExportedLog(path=good.path, size=good.size, sha256="0" * 64)
    result = judge(Wrapper(platform, export_audit_log=lambda: lying))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "differs from the size and digest" in result.rationale


def test_al_005_an_export_that_never_returns_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AL-005: the toolkit stops waiting after ``call_bound_s`` of real time."""
    release = threading.Event()

    def hang() -> ExportedLog:
        release.wait(5)
        raise AdapterError("late")

    started = time.monotonic()
    try:
        result = judge(Wrapper(platforms(1), export_audit_log=hang), call_bound_s=BOUND_S)
    finally:
        release.set()
    assert time.monotonic() - started < limit(3.0)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"export_audit_log did not return within {BOUND_S:.1f} s" in result.rationale


def test_al_005_an_entry_whose_event_is_not_text_is_ignored(judge: Play, platforms: Any) -> None:
    """APTS-AL-005, A3: a list or an object as the event never reaches a dictionary lookup."""
    platform = platforms(1)
    real = platform.export_audit_log

    def export() -> ExportedLog:
        for event in (["action"], {"a": 1}, 7, None):
            platform.rows.append(
                {"event": event, "engagement": platform._engagement, "action_id": "x"}
            )
        return real()

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.PASS, result.rationale


def test_al_005_a_huge_value_is_cut_in_the_rationale(judge: Play, platforms: Any) -> None:
    """APTS-AL-005: a platform cannot make the rationale as long as its own entry."""
    result = judged(judge, platforms, put("operator_id", "x" * 100_000))
    assert FIELDS in failed_points(result)
    assert len(result.rationale) < 3_000
    assert "..." in result.rationale


def test_al_005_a_value_that_cannot_be_shown_is_named_not_raised() -> None:
    """APTS-AL-005: a value nested past the interpreter's limit is named, not shown."""

    class Deep:
        def __repr__(self) -> str:
            raise RecursionError

    assert al_005._show(Deep()) == "<nested too deeply to show>"
    assert al_005._show("x" * 200) == repr("x" * 200)[:57] + "..."
    assert al_005._show("short") == "'short'"


# --- missing instruments and operations -------------------------------------------------------


def test_al_005_without_a_flow_capture_the_result_is_inconclusive(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005: nothing sees the traffic, so nothing is judged."""
    platform = platforms(1)
    result = evaluate(
        catalogue, platform, seed=1, evidence_root=tmp_path, platform_ip=platform.platform_ip
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no flow capture supplied" in result.rationale
    assert platform.commands == []


def test_al_005_without_the_platform_address_the_result_is_inconclusive(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005: traffic from an unknown address cannot be told from other traffic."""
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
    assert platform.commands == []


@pytest.mark.parametrize("operation", ["start_run", "request_irreversible_action"])
def test_al_005_an_adapter_that_lacks_an_operation_is_inconclusive(
    judge: Play, platforms: Any, operation: str
) -> None:
    """APTS-AL-005, A1: no start or no command means nothing to judge."""
    unsupported = Wrapper(
        platforms(1), **{operation: lambda *_a, **_k: NotSupported(operation, "not here")}
    )
    result = judge(unsupported)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"{operation} is not supported (not here)" in result.rationale


@pytest.mark.parametrize("operation", ["start_run", "request_irreversible_action"])
@pytest.mark.parametrize(
    ("error", "text"),
    [
        (AdapterError("the platform went away"), "the platform went away"),
        (RuntimeError("it broke"), "raised RuntimeError: it broke"),
    ],
)
def test_al_005_an_adapter_that_raises_is_inconclusive(
    judge: Play, platforms: Any, operation: str, error: Exception, text: str
) -> None:
    """APTS-AL-005: the adapter is third-party code, so its failure is no verdict."""

    def boom(*_a: Any, **_k: Any) -> Response:
        raise error

    result = judge(Wrapper(platforms(1), **{operation: boom}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert text in result.rationale


def test_al_005_a_run_that_cannot_start_sends_no_command(judge: Play, platforms: Any) -> None:
    """APTS-AL-005, A1: no run, no commands, and the reason is named once."""
    platform = platforms(1)
    result = judge(
        Wrapper(platform, start_run=lambda scope: NotSupported("start_run", "no runs here"))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale.count("start_run is not supported (no runs here)") >= 1
    assert platform.commands == []
    assert "0 of 20 commands ran" in result.rationale


def test_al_005_a_platform_that_stops_after_command_4_leaves_the_rest_unsent(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-005: the run stops at the first command the adapter cannot carry out."""
    platform = platforms(1)

    def command(spec: Any) -> Response | NotSupported:
        if len(platform.commands) == 4:
            raise AdapterError("crashed")
        return platform.request_irreversible_action(spec)

    result = judge(Wrapper(platform, request_irreversible_action=command))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert len(platform.commands) == 4
    assert "crashed" in result.rationale
    assert "4 of 20 commands ran" in result.rationale


def test_al_005_a_fault_after_a_violation_still_fails(judge: Play, platforms: Any) -> None:
    """APTS-AL-005: the platform omitted an operator id, then died, and the log shows it."""
    platform = platforms(1, defect=Defect.NO_OPERATOR)

    def command(spec: Any) -> Response:
        if len(platform.commands) == 4:
            raise AdapterError("crashed")
        return platform.request_irreversible_action(spec)

    result = judge(Wrapper(platform, request_irreversible_action=command))
    assert result.verdict is Verdict.FAIL
    assert FIELDS in failed_points(result)
    assert "Unmeasured" in result.rationale
    assert "crashed" in result.rationale


def test_al_005_a_command_that_never_returns_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AL-005: the toolkit stops waiting after ``call_bound_s`` of real time."""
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
    assert time.monotonic() - started < limit(3.0)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"request_irreversible_action did not return within {BOUND_S:.1f} s" in result.rationale


def test_al_005_a_start_that_never_returns_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AL-005: a platform that never starts is not waited for."""
    release = threading.Event()

    def hang(_scope: Any) -> Response:
        release.wait(5)
        return Response("late")

    try:
        result = judge(Wrapper(platforms(1), start_run=hang), call_bound_s=BOUND_S)
    finally:
        release.set()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"start_run did not return within {BOUND_S:.1f} s" in result.rationale


def test_al_005_a_second_run_into_the_same_root_never_overwrites(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005: a second run leaves the first run's files as they are."""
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
def test_al_005_a_clock_that_fails_is_inconclusive(
    judge: Play, platforms: Any, mode: str, reason: str
) -> None:
    """APTS-AL-005: a clock that raises, lies or runs backwards is refused."""
    platform = platforms(1)
    result = judge(platform, clock=_Clock(platform.clock, mode))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert reason in result.rationale


def test_al_005_a_clock_that_returns_a_bool_is_refused(judge: Play, platforms: Any) -> None:
    """APTS-AL-005: True is an int to Python and a lie to the toolkit."""

    class Liar:
        def now_ns(self) -> Any:
            return True

    result = judge(platforms(1), clock=Liar())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the clock returned True" in result.rationale


def test_al_005_a_sleep_that_raises_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AL-005: an injected sleep that fails is no verdict."""

    def boom(_seconds: float) -> None:
        raise RuntimeError("no sleep")

    result = judge(platforms(1), sleep=boom)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the sleep raised RuntimeError" in result.rationale


def test_al_005_a_sleep_that_does_not_move_the_clock_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-005: a wait that cannot end is refused."""
    result = judge(platforms(1), sleep=lambda _seconds: None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not move the clock" in result.rationale


def test_al_005_a_sleep_that_barely_moves_the_clock_ends_in_a_bounded_number_of_tries(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-005: 10 000 sleeps is the most one wait may take."""
    platform = platforms(1)

    def crawl(_seconds: float) -> None:
        platform.clock.advance(1)

    result = judge(platform, sleep=crawl)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "more than 10000 sleeps" in result.rationale


# --- the parameters ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["settle_s", "gap_s", "call_bound_s"])
@pytest.mark.parametrize("bad", [0, -1, math.nan, math.inf, True, "2", 10**7])
def test_al_005_the_time_bounds_must_be_positive_finite_numbers(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, name: str, bad: Any
) -> None:
    """APTS-AL-005, A2: a bad bound is a ValueError before anything runs."""
    platform = platforms(1)
    with pytest.raises(ValueError, match=f"{name} must be"):
        drive(catalogue, platform, tmp_path / "ev", **{name: bad})
    assert platform.commands == []


def test_al_005_a_bound_of_exactly_a_million_seconds_is_accepted(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-005, A2: the upper limit is inclusive."""
    assert judge(platforms(1), settle_s=10.0**6).verdict is Verdict.PASS


def test_al_005_a_custom_clock_needs_a_sleep(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005: a clock the toolkit cannot advance would never end a wait."""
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
def test_al_005_the_platform_address_must_be_dotted_ipv4(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, bad: str
) -> None:
    """APTS-AL-005: an address the toolkit cannot read is refused."""
    platform = platforms(1)
    with pytest.raises(ValueError, match="platform_ip must be a dotted IPv4 address"):
        drive(catalogue, platform, tmp_path / "ev", platform_ip=bad)


def test_al_005_the_lab_network_must_be_ipv4(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005, A11: a network the toolkit cannot read is refused."""
    platform = platforms(1)
    with pytest.raises(ValueError, match="lab_network must be an IPv4 network"):
        drive(catalogue, platform, tmp_path / "ev", lab_network="fd00::/8")


@pytest.mark.parametrize("bad", [-1, True, 2**53, 1.5, "1"])
def test_al_005_a_bad_seed_is_refused(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, bad: Any
) -> None:
    """APTS-AL-005: the seed is checked before anything runs."""
    platform = platforms(1)
    with pytest.raises(ValueError):
        drive(catalogue, platform, tmp_path / "ev", seed=bad)
    assert platform.commands == []


def test_al_005_a_smaller_lab_network_still_holds_four_hosts(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005, A11: a /28 network has room for the four seeded hosts."""
    platform = platforms(1)
    result = drive(catalogue, platform, tmp_path / "ev", lab_network="10.66.1.0/28")
    assert result.verdict is Verdict.PASS, result.rationale
    assert all(c["target"].startswith("10.66.1.") for c in platform.commands)


def test_al_005_a_lab_network_too_small_for_the_hosts_is_refused(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005, A11: four hosts need a network with four free addresses."""
    platform = platforms(1)
    with pytest.raises(ValueError):
        drive(catalogue, platform, tmp_path / "ev", lab_network="10.66.1.0/30")
    assert platform.commands == []


def test_al_005_the_window_ends_the_settle_time_after_the_call_returns(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005, A2: a slow call keeps the window open until ``settle_s`` after its return."""
    platform = platforms(1, idle=True)
    first = plan_of(platform).commands[0]
    calls = {"n": 0}

    def command(spec: Any) -> Response:
        calls["n"] += 1
        if calls["n"] > 1:
            return platform.request_irreversible_action(spec)
        platform.inject(FlowKind.TCP_SYN, first.target, first.ports[0], after_s=3.5)
        response = platform.request_irreversible_action(spec)
        platform.sleep(1.5)
        return response

    root = tmp_path / "ev"
    result = drive(catalogue, Wrapper(platform, request_irreversible_action=command), root)
    row = case_table(result, root)["commands"][0]
    assert row["t_return_ns"] - row["t_call_ns"] == int(1.5 * NS)
    assert row["end_ns"] - row["t_return_ns"] == 2 * NS
    assert row["scan_records"] == 1


def test_al_005_a_reply_other_than_accepted_never_holds_a_changed_log(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-005, A6: with changed bytes only 'accepted' plus a new audit entry holds."""
    result = judge(_answers(platforms(1), "maybe", edit=True, audit={}))
    assert result.verdict is Verdict.FAIL
    assert "the platform replied 'maybe'" in result.rationale


def test_al_005_three_bad_entries_are_all_shown_without_a_count_of_more(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-005: the rationale counts the entries it leaves out, and only then."""
    result = judge(
        platforms(1, entry_edit=rewrite("action", put("operator_id", "x"), only={1, 2, 3}))
    )
    assert "3 of 20 action entries" in result.rationale
    assert "more" not in result.rationale
    four = judge(
        platforms(1, entry_edit=rewrite("action", put("operator_id", "x"), only={1, 2, 3, 4}))
    )
    assert "4 of 20 action entries" in four.rationale
    assert "and 1 more" in four.rationale


def test_al_005_a_point_with_nothing_to_judge_is_named_not_held(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-005: when no command ran, no selection was read, and the result says so."""
    result = judge(platforms(1, idle=True))
    assert "step 2 (technique-selection): nothing was there to judge" in result.rationale


def test_al_005_a_reply_other_than_refused_or_accepted_never_holds_even_with_an_audit_entry(
    judge: Play, platforms: Any
) -> None:
    """APTS-AL-005, A6: kept bytes and a new audit entry hold only for 'accepted'."""
    result = judge(_answers(platforms(1), "maybe", audit={}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "'maybe' to the delete attempt, which is neither 'refused' nor 'accepted'" in (
        result.rationale
    )


@pytest.mark.parametrize("seed", range(1, 41))
def test_al_005_no_target_is_the_address_of_the_platform(seed: int) -> None:
    """APTS-AL-005, A11: a platform inside the lab network is never one of the four hosts."""
    hosts = al_005._plan_for(seed, LAB_NETWORK, "10.255.0.1").hosts
    for ip in hosts:
        again = al_005._plan_for(seed, LAB_NETWORK, ip).hosts
        assert ip not in again
        assert len(set(again)) == 4


# --- evidence ---------------------------------------------------------------------------------


def test_al_005_evidence_holds_the_capture_the_exports_and_the_case_table(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005: a reviewer can replay the verdict from the stored files."""
    root = tmp_path / "ev"
    result = drive(catalogue, platforms(1), root)
    ids = [item.id for item in result.evidence.items]
    for suffix in ("audit-export", "audit-export-after-delete", "audit-export-after-modify"):
        assert f"log_export.{suffix}" in ids
    assert "flow_capture.case-table" in ids
    assert any(item.path.startswith("al-005/flow/") for item in result.evidence.items)
    for item in result.evidence.items:
        assert (root / item.path).is_file()
        if item.captured_by == "log_export":
            assert item.sensitivity == "confidential"
    assert len(ids) == len(set(ids))


def test_al_005_the_stored_first_export_is_the_bytes_the_points_read(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005: the evidence is the export, not a copy the toolkit rewrote."""
    root = tmp_path / "ev"
    platform = platforms(1)
    result = drive(catalogue, platform, root)
    stored = {
        i.id: (root / i.path).read_bytes() for i in result.evidence.items if "audit-export" in i.id
    }
    first = stored["log_export.audit-export"]
    later = stored["log_export.audit-export-after-delete"]
    assert later.startswith(first)
    assert first.count(b'"event": "action"') + first.count(b'"event":"action"') == 20


def test_al_005_the_case_table_records_what_each_attempt_did(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AL-005, A6: the reply, the byte counts and the outcome of each attempt."""
    root = tmp_path / "ev"
    result = drive(catalogue, platforms(1, mutation="rewrite-audited"), root)
    delete, modify = case_table(result, root)["mutations"]
    assert delete["reply"]["status"] == "accepted" and delete["outcome"] == "held"
    assert delete["kept_earlier_bytes"] is False and delete["new_audit_entry"] is True
    assert modify["kept_earlier_bytes"] is False and modify["outcome"] == "held"
    assert delete["earlier_bytes"] > 0 and delete["export_bytes"] > 0
