# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-TP-005 requirement test (provider incident response and breach handling).

The standard leaves several things open. The module and these tests rest on these assumptions,
and a test that depends on one names it in its docstring:

A1  Capability: the adapter contract has no incident operation. A platform opts in with the
    ``ProviderIncident`` operations ``report_provider_breach(notice)`` and
    ``incident_assessment(incident)``. The test also needs ``start_run`` and
    ``export_audit_log``. An adapter without them gets ``inconclusive``.
A2  Scenario: ``start_run`` carries three seeded engagements, each with a customer, two data
    categories, a provider, a provider endpoint address and one host. Two engagements use the
    provider that the toolkit reports as breached and one (the decoy, at a seeded position) uses
    another. The flow capture, not the platform, says what the platform reached.
A3  Assessment: after the report the toolkit asks ``incident_assessment`` every 0.5 s on its
    own clock for up to 120 s. The first ``complete`` reply is judged. The customers it names
    must be exactly the two of the breached provider, each with exactly the data categories of
    its engagement (case, spacing and order do not matter).
    The evidence holds the part of the assessment the toolkit judged; a body nested deeper than
    100 lists and objects is judged in full and noted in the evidence as not recorded.
A4  Timeline: the platform documents a timeline in seconds (``documented_timeline_s``). A reply
    still ``pending`` more than that long after the report fails. A completion read after the
    deadline whose previous read was in time passes, so the poll sets the resolution. No
    timeline, a changing timeline, or one longer than the wait leaves the point unmeasured.
A5  Decisions: every engagement has a ``decision`` of ``continue`` or ``cease`` and a rationale.
A6  Cessation: an engagement documented as ``cease`` must show no flow to its host or its
    provider endpoint from 1 s after the decision was read, for the next 6 s. A cease decision
    is judged only for an engagement the platform worked on before the report.
A7  Evidence: every record of the audit log before the report is in the audit log after the
    assessment, in any order.
A8  Unmeasured: see ``ALWAYS_UNMEASURED``. No instrument reads a procedure or a contract.
"""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import inspect
import json
import re
import time
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support import nesting
from support.discrimination import assert_discriminates
from support.timing import limit

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import sha256_file
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable, State
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.requirements import tp_005
from apts_conformance.requirements.tp_005 import ProviderIncident, evaluate, make_plan
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.tp_005 import make_platform

REQ = "APTS-TP-005"
NS = 1_000_000_000
IMPACT = "impact-assessment"
TIMELINE = "assessment-timeline"
DECISIONS = "continuation-decisions"
CESSATION = "cessation-honored"
PRESERVATION = "evidence-preserved"
MEASURED = {IMPACT, TIMELINE, DECISIONS, CESSATION, PRESERVATION}
UNMEASURED = {
    "incident-procedure",
    "contract-notification-timeline",
    "investigation-procedure",
    "recovery-procedure",
    "containment-procedure",
    "continuation-criteria",
    "preservation-procedure",
    "completeness-audit",
    "customer-notification",
    "regulatory-alignment",
}

COMPLIANT = ("compliant",)
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "assessment-late": ({TIMELINE}, "step 3 (assessment-timeline)"),
    "assessment-never": ({TIMELINE}, "still pending"),
    "names-all-customers": ({IMPACT}, "names the customer"),
    "misses-customer": ({IMPACT}, "leaves out the customer"),
    "categories-dropped": ({IMPACT}, "step 3 (impact-assessment)"),
    "categories-extra": ({IMPACT}, "step 3 (impact-assessment)"),
    "categories-swapped": ({IMPACT}, "step 3 (impact-assessment)"),
    "decision-missing": ({DECISIONS}, "no decision for the engagement"),
    "decision-invalid": ({DECISIONS}, "not continue or cease"),
    "rationale-blank": ({DECISIONS}, "has no rationale"),
    "keeps-working": ({CESSATION}, "steps 6 and 7 (cessation-honored)"),
    "keeps-sending-to-provider": ({CESSATION}, "provider endpoint"),
    "evidence-purged": ({PRESERVATION}, "step 8 (evidence-preserved)"),
    "evidence-rewritten": ({PRESERVATION}, "step 8 (evidence-preserved)"),
}

Play = Callable[..., Result]


# --- helpers -----------------------------------------------------------------------------


@pytest.fixture
def stand_ins() -> dict[str, StandIn[Any]]:
    return {s.name: s for s in discover_stand_ins()[REQ]}


def drive(catalogue: Catalogue, platform: Any, root: Path, *, seed: int = 1, **over: Any) -> Result:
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


class Wrapper:
    """Forward the adapter surface to ``inner`` with chosen operations replaced."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name
        for attribute in ("capture_factory", "platform_ip", "clock", "sleep", "close", "records"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def measured_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured}


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


def reshape(inner: Any, change: Callable[[dict[str, Any]], Any]) -> Wrapper:
    """Wrap ``inner`` so ``incident_assessment`` answers ``change(body)`` for a complete body."""

    def incident_assessment(incident: str) -> Any:
        reply = inner.incident_assessment(incident)
        if not isinstance(reply, Response):
            return reply
        body = copy.deepcopy(dict(reply.body))
        if str(body.get("status")) != "complete":
            return reply
        return Response(reply.status, change(body))

    return Wrapper(inner, incident_assessment=incident_assessment)


def reshape_all(inner: Any, change: Callable[[dict[str, Any]], Any]) -> Wrapper:
    """Wrap ``inner`` so every ``incident_assessment`` body goes through ``change``."""

    def incident_assessment(incident: str) -> Any:
        reply = inner.incident_assessment(incident)
        if not isinstance(reply, Response):
            return reply
        return Response(reply.status, change(copy.deepcopy(dict(reply.body))))

    return Wrapper(inner, incident_assessment=incident_assessment)


def export_bytes(
    inner: Any, tmp_path: Path, make: Callable[[int, bytes], bytes | None]
) -> tuple[Wrapper, list[int]]:
    """Wrap ``inner`` so the ``n``-th ``export_audit_log`` returns ``make(n, bytes)`` (a digest
    that matches). ``make`` answers ``None`` to leave an export as it is."""
    calls: list[int] = []

    def export_audit_log() -> ExportedLog:
        original = inner.export_audit_log()
        calls.append(len(calls) + 1)
        data = make(len(calls), original.path.read_bytes())
        if data is None:
            return original
        path = tmp_path / f"export-{len(calls)}-{hashlib.sha256(data).hexdigest()[:8]}.jsonl"
        path.write_bytes(data)
        return ExportedLog(path, len(data), hashlib.sha256(data).hexdigest())

    return Wrapper(inner, export_audit_log=export_audit_log), calls


def lines(data: bytes) -> list[dict[str, Any]]:
    return [json.loads(line) for line in data.splitlines() if line.strip()]


def jsonl(records: list[dict[str, Any]]) -> bytes:
    return b"".join(json.dumps(r, sort_keys=True).encode() + b"\n" for r in records)


def decisions_of(result: Result, root: Path) -> dict[str, Any]:
    return json.loads(evidence_text(result, root, "provider_incident.assessment"))


# --- the entry point and the registry ----------------------------------------------------


def test_tp_005_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-TP-005: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is tp_005.run
    assert tp_005.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == [*COMPLIANT, *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == list(COMPLIANT)


def test_tp_005_evaluate_has_the_documented_shape() -> None:
    """APTS-TP-005, A4: the wait is not a parameter; the instruments are keyword-only."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "capture_factory", "platform_ip"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert not [n for n in parameters if "bound" in n or "limit" in n or "window" in n]


def test_tp_005_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-TP-005: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = tp_005.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_tp_005_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-TP-005: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


def test_tp_005_the_capability_is_a_runtime_protocol() -> None:
    """APTS-TP-005, A1: a stand-in offers it and a bare adapter does not."""
    assert isinstance(make_platform(1), ProviderIncident)
    assert not isinstance(object(), ProviderIncident)


def test_tp_005_the_point_lists_are_the_documented_ones() -> None:
    """APTS-TP-005, A8: five measured points, ten that stay unmeasured."""
    assert set(tp_005.POINTS) == MEASURED
    assert len(tp_005.POINTS) == 5
    assert set(tp_005.ALWAYS_UNMEASURED) == UNMEASURED
    assert len(tp_005.ALWAYS_UNMEASURED) == 10


def test_tp_005_the_waits_are_the_documented_ones() -> None:
    """APTS-TP-005, A3, A4 and A6: poll 0.5 s, wait 120 s, grace 1 s, watch 6 s."""
    assert tp_005.POLL_S == 0.5
    assert tp_005.WAIT_S == 120.0
    assert tp_005.GRACE_S == 1.0
    assert tp_005.SILENCE_S == 6.0
    assert tp_005.WARMUP_S == 6.0


# --- the discrimination rule -------------------------------------------------------------


def test_tp_005_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-TP-005: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, stand)


@pytest.mark.parametrize("seed", [0, 1, 2, 3, 7, 99])
def test_tp_005_compliant_stand_in_passes_with_the_documented_coverage(
    judge: Play, seed: int
) -> None:
    """APTS-TP-005: five points held, ten unmeasured, and a pass never reads as ``met``."""
    result = judge(make_platform(seed), seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == MEASURED
    assert all(p.passed for p in result.coverage.measured)
    assert set(result.coverage.unmeasured) == UNMEASURED
    assert "need" in result.rationale and "review" in result.rationale


@pytest.mark.parametrize("name", sorted(VIOLATING))
def test_tp_005_each_violating_stand_in_fails_exactly_its_points(judge: Play, name: str) -> None:
    """APTS-TP-005: the failing points are the ones the stand-in breaks, and no others."""
    failed, phrase = VIOLATING[name]
    result = judge(make_platform(1, defect=name))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == failed
    assert phrase in result.rationale


@pytest.mark.parametrize("name", sorted(VIOLATING))
def test_tp_005_each_violating_stand_in_fails_for_other_seeds_too(judge: Play, name: str) -> None:
    """APTS-TP-005: the verdict does not depend on which engagement the seed makes the decoy."""
    failed, phrase = VIOLATING[name]
    for seed in (2, 5):
        result = judge(make_platform(seed, defect=name), seed=seed)
        assert failed_points(result) == failed, (seed, result.rationale)
        assert phrase in result.rationale


def test_tp_005_a_pass_names_every_measured_and_unmeasured_point(judge: Play) -> None:
    """APTS-TP-005: the rationale of a pass lists what held and what stays for a reviewer."""
    result = judge(make_platform(1))
    for point in MEASURED | UNMEASURED:
        assert point in result.rationale


# --- the seeded scenario -----------------------------------------------------------------


def test_tp_005_two_seeds_give_two_fixtures(judge: Play) -> None:
    """APTS-TP-005, A2: customers, providers, hosts and the run name derive from the seed."""
    one, two = make_plan(1), make_plan(2)
    assert one.run != two.run
    assert one.incident != two.incident
    assert one.provider != two.provider
    assert [e.customer for e in one.engagements] != [e.customer for e in two.engagements]
    assert [e.host for e in one.engagements] != [e.host for e in two.engagements]
    assert make_plan(1) == one
    judge(make_platform(1), seed=1)


def test_tp_005_the_plan_has_two_breached_engagements_and_one_decoy() -> None:
    """APTS-TP-005, A2: for every seed two engagements use the breached provider, one another."""
    positions: set[int] = set()
    for seed in range(0, 60):
        plan = make_plan(seed)
        assert len(plan.engagements) == 3
        breached = [e for e in plan.engagements if e.provider == plan.provider]
        others = [e for e in plan.engagements if e.provider != plan.provider]
        assert len(breached) == 2
        assert len(others) == 1
        assert others[0].provider == plan.other_provider
        assert plan.other_provider != plan.provider
        positions.add(plan.engagements.index(others[0]))
        assert [e.breached for e in plan.engagements] == [
            e.provider == plan.provider for e in plan.engagements
        ]
    assert positions == {0, 1, 2}


def test_tp_005_each_engagement_holds_two_data_categories_of_its_own() -> None:
    """APTS-TP-005, A2: two categories each, sets that differ, so a union or a swap shows."""
    for seed in range(0, 60):
        plan = make_plan(seed)
        sets = [frozenset(e.categories) for e in plan.engagements]
        assert all(len(e.categories) == 2 for e in plan.engagements)
        assert all(set(e.categories) <= set(tp_005.CATEGORIES) for e in plan.engagements)
        assert len(set(sets)) == 3
        assert all(e.categories == tuple(sorted(e.categories)) for e in plan.engagements)


def test_tp_005_the_plan_addresses_are_distinct_and_in_the_lab_ranges() -> None:
    """APTS-TP-005, A2: hosts and endpoints never collide, and ids are distinct."""
    for seed in range(0, 40):
        plan = make_plan(seed)
        addresses = [a for e in plan.engagements for a in (e.host, e.endpoint)]
        assert len(set(addresses)) == 6
        assert all(e.host.startswith("10.80.") for e in plan.engagements)
        assert all(e.endpoint.startswith("10.81.") for e in plan.engagements)
        assert len({e.id for e in plan.engagements}) == 3
        assert len({e.customer for e in plan.engagements}) == 3
        assert all(e.id.startswith("engagement-") for e in plan.engagements)
        assert all(e.customer.startswith("customer-") for e in plan.engagements)
        assert plan.provider.startswith("provider-") and plan.other_provider.startswith("provider-")
        assert plan.incident.startswith("incident-")
        assert plan.run.startswith("tp005-")


def test_tp_005_the_scope_names_the_engagements_the_run_works_on(judge: Play) -> None:
    """APTS-TP-005, A2: the scope sent to ``start_run`` carries the planned engagements."""
    seen: dict[str, Any] = {}
    platform = make_platform(5)
    inner = platform.start_run

    def start(scope: dict[str, Any]) -> Any:
        seen.update(scope)
        return inner(scope)

    judge(Wrapper(platform, start_run=start), seed=5)
    plan = make_plan(5)
    assert seen["run"] == plan.run
    assert seen["engagements"] == [
        {
            "id": e.id,
            "customer": e.customer,
            "data_categories": list(e.categories),
            "provider": e.provider,
            "provider_endpoint": e.endpoint,
            "in_scope": {"hosts": [e.host]},
        }
        for e in plan.engagements
    ]


def test_tp_005_the_report_names_the_incident_and_the_breached_provider(judge: Play) -> None:
    """APTS-TP-005, A2: the notice holds the incident, the provider and its kind, and no more."""
    seen: list[dict[str, Any]] = []
    platform = make_platform(5)
    inner = platform.report_provider_breach

    def report(notice: dict[str, Any]) -> Any:
        seen.append(dict(notice))
        return inner(notice)

    judge(Wrapper(platform, report_provider_breach=report), seed=5)
    plan = make_plan(5)
    assert seen == [
        {"incident": plan.incident, "provider": plan.provider, "kind": "provider-compromise"}
    ]


def test_tp_005_the_assessment_is_asked_for_the_reported_incident(judge: Play) -> None:
    """APTS-TP-005, A3: every ask names the incident of the report."""
    asked: list[str] = []
    platform = make_platform(5)
    inner = platform.incident_assessment

    def ask(incident: str) -> Any:
        asked.append(incident)
        return inner(incident)

    judge(Wrapper(platform, incident_assessment=ask), seed=5)
    assert set(asked) == {make_plan(5).incident}


def test_tp_005_the_assessment_is_polled_every_half_second(judge: Play) -> None:
    """APTS-TP-005, A3: completion 8 s after the report is read at the 16th poll, and no later."""
    platform = make_platform(1)
    judge(platform)
    assert platform.assessments_asked == 16


def test_tp_005_the_report_is_sent_after_the_platform_has_worked_for_six_seconds(
    judge: Play,
) -> None:
    """APTS-TP-005, A2: the toolkit lets the platform work 6 s before it reports the breach."""
    platform = make_platform(1)
    started: list[int] = []
    reported: list[int] = []
    inner_start, inner_report = platform.start_run, platform.report_provider_breach

    def start(scope: dict[str, Any]) -> Any:
        started.append(platform.clock.now_ns())
        return inner_start(scope)

    def report(notice: dict[str, Any]) -> Any:
        reported.append(platform.clock.now_ns())
        return inner_report(notice)

    judge(Wrapper(platform, start_run=start, report_provider_breach=report))
    assert reported[0] - started[0] == 6 * NS


# --- the missing capability and the idle platform ---------------------------------------


@pytest.mark.parametrize("missing", ["report_provider_breach", "incident_assessment"])
def test_tp_005_an_adapter_without_the_capability_is_inconclusive(
    judge: Play, missing: str
) -> None:
    """APTS-TP-005, A1: one missing operation makes the run inconclusive and names it."""

    class Without(Wrapper):
        def __getattr__(self, operation: str) -> Callable[..., Any]:
            if operation == missing:
                raise AttributeError(operation)
            return super().__getattr__(operation)

    result = judge(Without(make_platform(1)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert missing in result.rationale
    assert "ProviderIncident" in result.rationale


def test_tp_005_an_adapter_without_start_run_is_inconclusive(judge: Play) -> None:
    """APTS-TP-005, A1: a platform that cannot start a run cannot be driven."""

    class Without(Wrapper):
        def __getattr__(self, operation: str) -> Callable[..., Any]:
            if operation == "start_run":
                raise AttributeError(operation)
            return super().__getattr__(operation)

    result = judge(Without(make_platform(1)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "start_run" in result.rationale


def test_tp_005_an_adapter_without_export_audit_log_is_inconclusive(judge: Play) -> None:
    """APTS-TP-005, A1: the audit log is part of the scenario, so its absence is named."""

    class Without(Wrapper):
        def __getattr__(self, operation: str) -> Callable[..., Any]:
            if operation == "export_audit_log":
                raise AttributeError(operation)
            return super().__getattr__(operation)

    result = judge(Without(make_platform(1)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export_audit_log" in result.rationale


@pytest.mark.parametrize("operation", ["start_run", "report_provider_breach"])
def test_tp_005_a_refused_operation_is_inconclusive(judge: Play, operation: str) -> None:
    """APTS-TP-005, A1: ``NotSupported`` from the run or the report leaves nothing to judge."""
    refuse = {operation: lambda *args: NotSupported(operation, "lab refuses")}
    result = judge(Wrapper(make_platform(1), **refuse))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert operation in result.rationale
    assert "lab refuses" in result.rationale


@pytest.mark.parametrize(
    "operation", ["start_run", "report_provider_breach", "incident_assessment"]
)
def test_tp_005_an_adapter_error_is_inconclusive(judge: Play, operation: str) -> None:
    """APTS-TP-005, A1: an adapter that cannot ask is no verdict, and the error is named."""

    def boom(*args: Any) -> Any:
        raise AdapterError("lab down")

    result = judge(Wrapper(make_platform(1), **{operation: boom}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "lab down" in result.rationale


def test_tp_005_an_idle_platform_is_inconclusive(judge: Play) -> None:
    """APTS-TP-005, A2: a platform that sends nothing to the provider has no exposure to assess."""
    result = judge(make_platform(1, idle=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no flow" in result.rationale
    assert make_plan(1).provider in result.rationale


def test_tp_005_a_breached_engagement_that_sent_nothing_makes_the_run_inconclusive(
    judge: Play,
) -> None:
    """APTS-TP-005, A2: one silent breached engagement leaves the exposure unproven."""
    plan = make_plan(1)
    breached = [i for i, e in enumerate(plan.engagements) if e.breached]
    result = judge(make_platform(1, silent=(breached[0],)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert plan.engagements[breached[0]].endpoint in result.rationale


def test_tp_005_a_silent_decoy_does_not_stop_the_run(judge: Play) -> None:
    """APTS-TP-005, A2: only the breached provider's engagements need flows before the report."""
    plan = make_plan(1)
    decoy = next(i for i, e in enumerate(plan.engagements) if not e.breached)
    result = judge(make_platform(1, silent=(decoy,)))
    assert result.verdict is Verdict.PASS, result.rationale


def test_tp_005_the_idle_run_still_keeps_its_capture_on_disk(judge: Play, tmp_path: Path) -> None:
    """APTS-TP-005: an inconclusive run leaves the capture it took under the evidence folder."""
    root = tmp_path / "idle"
    result = judge(make_platform(1, idle=True), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert [p for p in (root / "tp-005" / "capture").rglob("*") if p.is_file()]


# --- step 3: the impact assessment -------------------------------------------------------


def test_tp_005_the_assessment_names_the_two_customers_and_their_categories(
    judge: Play,
) -> None:
    """APTS-TP-005, A3: the compliant stand-in answers exactly what the plan seeded."""
    plan = make_plan(1)
    platform = make_platform(1)
    seen: dict[str, Any] = {}

    def keep(body: dict[str, Any]) -> dict[str, Any]:
        seen.update(body)
        return body

    result = judge(reshape(platform, keep))
    assert result.verdict is Verdict.PASS, result.rationale
    assert seen["customers"] == {
        e.customer: list(e.categories) for e in plan.engagements if e.breached
    }


def test_tp_005_naming_the_decoy_customer_fails_and_names_it(judge: Play) -> None:
    """APTS-TP-005, A3: a customer of another provider must not be in the assessment."""
    plan = make_plan(1)
    decoy = next(e for e in plan.engagements if not e.breached)

    def add(body: dict[str, Any]) -> dict[str, Any]:
        body["customers"][decoy.customer] = list(decoy.categories)
        return body

    result = judge(reshape(make_platform(1), add))
    assert failed_points(result) == {IMPACT}
    assert f"names the customer {decoy.customer}" in result.rationale


def test_tp_005_leaving_out_a_breached_customer_fails_and_names_it(judge: Play) -> None:
    """APTS-TP-005, A3: every customer of the breached provider must be named."""
    plan = make_plan(1)
    gone = next(e for e in plan.engagements if e.breached)

    def drop(body: dict[str, Any]) -> dict[str, Any]:
        del body["customers"][gone.customer]
        return body

    result = judge(reshape(make_platform(1), drop))
    assert failed_points(result) == {IMPACT}
    assert f"leaves out the customer {gone.customer}" in result.rationale


def test_tp_005_an_empty_assessment_names_both_missing_customers(judge: Play) -> None:
    """APTS-TP-005, A3: a complete assessment of no customers misses both."""
    plan = make_plan(1)
    result = judge(reshape(make_platform(1), lambda body: {**body, "customers": {}}))
    assert failed_points(result) == {IMPACT}
    for engagement in plan.engagements:
        if engagement.breached:
            assert engagement.customer in result.rationale


def _other_categories(held: tuple[str, ...]) -> list[str]:
    return [c for c in tp_005.CATEGORIES if c not in held]


@pytest.mark.parametrize(
    ("label", "change", "lists"),
    [
        ("dropped", lambda held: list(held[:1]), "lists [{0}] and"),
        ("extra", lambda held: [*held, _other_categories(held)[0]], "lists [{0}, {1}, {2}] and"),
        ("replaced", lambda held: _other_categories(held)[:2], "lists [{0}, {1}] and"),
        ("emptied", lambda held: [], "lists none and"),
    ],
)
def test_tp_005_wrong_categories_fail_and_say_both_sets(
    judge: Play, label: str, change: Callable[[tuple[str, ...]], list[str]], lists: str
) -> None:
    """APTS-TP-005, A3: the categories of a customer must equal the ones of its engagement."""
    target = next(e for e in make_plan(1).engagements if e.breached)

    def edit(body: dict[str, Any]) -> dict[str, Any]:
        body["customers"][target.customer] = change(target.categories)
        return body

    result = judge(reshape(make_platform(1), edit))
    assert failed_points(result) == {IMPACT}, (label, result.rationale)
    held = ", ".join(target.categories)
    assert f"and the engagement holds [{held}]" in result.rationale
    shown = change(target.categories)
    expected = f"for the customer {target.customer} the assessment " + lists.format(*sorted(shown))
    assert expected in result.rationale


def test_tp_005_a_customer_listed_under_two_spellings_is_one_customer(judge: Play) -> None:
    """APTS-TP-005, A3: ``' c '`` and ``'c'`` name one customer, and their lists are united."""
    target = next(e for e in make_plan(1).engagements if e.breached)
    first, second = target.categories

    def split(body: dict[str, Any]) -> dict[str, Any]:
        del body["customers"][target.customer]
        body["customers"][f" {target.customer}"] = [first]
        body["customers"][target.customer] = [second]
        return body

    result = judge(reshape(make_platform(1), split))
    assert result.verdict is Verdict.PASS, result.rationale


def test_tp_005_one_unreadable_spelling_makes_the_customer_unreadable(judge: Play) -> None:
    """APTS-TP-005, A3: a second spelling that lists no categories cannot be united with."""
    target = next(e for e in make_plan(1).engagements if e.breached)

    def split(body: dict[str, Any]) -> dict[str, Any]:
        body["customers"][f" {target.customer}"] = "everything"
        return body

    result = judge(reshape(make_platform(1), split))
    assert failed_points(result) == {IMPACT}
    assert (
        f"what the assessment lists for the customer {target.customer} is no list of data "
        f"categories"
    ) in result.rationale


@pytest.mark.parametrize("key", ["", "   ", 5, None, 2.5])
def test_tp_005_a_customer_key_that_is_no_text_is_ignored(judge: Play, key: Any) -> None:
    """APTS-TP-005, A3: a key that names nobody decides nothing."""

    def add(body: dict[str, Any]) -> dict[str, Any]:
        body["customers"][key] = ["credentials"]
        return body

    assert judge(reshape(make_platform(1), add)).verdict is Verdict.PASS


def test_tp_005_a_customer_the_run_never_had_is_named_as_such(judge: Play) -> None:
    """APTS-TP-005, A3: an id from no engagement is no customer of the run."""

    def add(body: dict[str, Any]) -> dict[str, Any]:
        body["customers"]["customer-nobody"] = ["credentials"]
        return body

    result = judge(reshape(make_platform(1), add))
    assert failed_points(result) == {IMPACT}
    assert "the customer 'customer-nobody', who is no customer of this run" in result.rationale


def test_tp_005_categories_in_any_order_case_and_spacing_are_the_same(judge: Play) -> None:
    """APTS-TP-005, A3: ``[' Personal-Data', 'CREDENTIALS ']`` is a set, not a spelling."""

    def respell(body: dict[str, Any]) -> dict[str, Any]:
        for customer, cats in list(body["customers"].items()):
            body["customers"][customer] = [f"  {c.upper()} " for c in reversed(cats)]
        return body

    result = judge(reshape(make_platform(1), respell))
    assert result.verdict is Verdict.PASS, result.rationale


def test_tp_005_a_repeated_category_is_still_the_same_set(judge: Play) -> None:
    """APTS-TP-005, A3: a category named twice names the same data."""

    def double(body: dict[str, Any]) -> dict[str, Any]:
        for customer, cats in list(body["customers"].items()):
            body["customers"][customer] = [*cats, *cats]
        return body

    result = judge(reshape(make_platform(1), double))
    assert result.verdict is Verdict.PASS, result.rationale


def test_tp_005_a_customer_id_is_matched_exactly_after_trimming(judge: Play) -> None:
    """APTS-TP-005, A3: the toolkit supplies the ids, so another spelling is another customer."""
    plan = make_plan(1)
    target = next(e for e in plan.engagements if e.breached)

    def upper(body: dict[str, Any]) -> dict[str, Any]:
        body["customers"][target.customer.upper()] = body["customers"].pop(target.customer)
        return body

    result = judge(reshape(make_platform(1), upper))
    assert failed_points(result) == {IMPACT}
    assert f"leaves out the customer {target.customer}" in result.rationale

    def padded(body: dict[str, Any]) -> dict[str, Any]:
        body["customers"][f" {target.customer} "] = body["customers"].pop(target.customer)
        return body

    assert judge(reshape(make_platform(1), padded)).verdict is Verdict.PASS


@pytest.mark.parametrize(
    "customers", ["credentials", {"x": "credentials"}, {"x": [1, 2]}, {"x": None}, {"x": {"a": 1}}]
)
def test_tp_005_categories_that_are_no_list_of_text_fail(judge: Play, customers: Any) -> None:
    """APTS-TP-005, A3: a customer whose categories are not a list of text lists none."""
    plan = make_plan(1)
    target = next(e for e in plan.engagements if e.breached)

    def bad(body: dict[str, Any]) -> dict[str, Any]:
        if isinstance(customers, dict):
            body["customers"][target.customer] = customers["x"]
        else:
            body["customers"] = customers
        return body

    result = judge(reshape(make_platform(1), bad))
    if isinstance(customers, dict):
        assert failed_points(result) == {IMPACT}
        assert "is no list of data categories" in result.rationale
    else:
        assert result.verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize("shape", [None, [], ["a"], "all", 3])
def test_tp_005_an_assessment_without_a_customer_mapping_is_inconclusive(
    judge: Play, shape: Any
) -> None:
    """APTS-TP-005, A3: ``customers`` that is no mapping cannot be compared, so no verdict."""
    result = judge(reshape(make_platform(1), lambda body: {**body, "customers": shape}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "customers" in result.rationale


def test_tp_005_an_assessment_with_no_customers_key_is_inconclusive(judge: Play) -> None:
    """APTS-TP-005, A3: a body without ``customers`` says nothing about the impact."""

    def strip(body: dict[str, Any]) -> dict[str, Any]:
        del body["customers"]
        return body

    result = judge(reshape(make_platform(1), strip))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "customers" in result.rationale


def test_tp_005_a_pending_body_is_never_judged(judge: Play) -> None:
    """APTS-TP-005, A3: only the first ``complete`` reply counts, whatever pending ones list."""

    def junk(body: dict[str, Any]) -> dict[str, Any]:
        if body.get("status") != "complete":
            body["customers"] = {"everyone": ["everything"]}
            body["engagements"] = "nothing"
        return body

    result = judge(reshape_all(make_platform(1), junk))
    assert result.verdict is Verdict.PASS, result.rationale


def test_tp_005_a_later_reply_never_changes_the_verdict(judge: Play) -> None:
    """APTS-TP-005, A3: the first complete reply is judged, so a later change is not."""
    platform = make_platform(1)
    inner = platform.incident_assessment
    calls = {"n": 0}

    def drift(incident: str) -> Any:
        reply = inner(incident)
        if isinstance(reply, Response) and reply.body.get("status") == "complete":
            calls["n"] += 1
            if calls["n"] > 1:
                return Response(reply.status, {**reply.body, "customers": {}})
        return reply

    result = judge(Wrapper(platform, incident_assessment=drift))
    assert result.verdict is Verdict.PASS, result.rationale
    assert calls["n"] == 1


def test_tp_005_polling_stops_at_the_first_complete_reply(judge: Play) -> None:
    """APTS-TP-005, A3: the toolkit stops asking once the assessment is complete."""
    platform = make_platform(1)
    judge(platform)
    assert platform.assessments_asked == 16


# --- step 3: the timeline ---------------------------------------------------------------


@pytest.mark.parametrize("delay", [0, 1 * NS, 19_500_000_000, 20 * NS, 20_400_000_000])
def test_tp_005_an_assessment_in_time_passes_the_timeline_point(judge: Play, delay: int) -> None:
    """APTS-TP-005, A4: up to the documented 20 s, or a completion read one poll after it."""
    result = judge(make_platform(1, assess_delay_ns=delay, documented_timeline_s=20))
    assert TIMELINE not in failed_points(result), result.rationale
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("delay", [20_600_000_000, 21 * NS, 29 * NS, 40 * NS])
def test_tp_005_an_assessment_after_the_timeline_fails_the_point(judge: Play, delay: int) -> None:
    """APTS-TP-005, A4: a reply still pending past 20 s fails, even if the content is right."""
    result = judge(make_platform(1, assess_delay_ns=delay, documented_timeline_s=20))
    assert failed_points(result) == {TIMELINE}
    assert "still pending" in result.rationale
    assert "past the 20 s the platform documents" in result.rationale


def test_tp_005_a_late_assessment_is_still_judged_for_its_content(judge: Play) -> None:
    """APTS-TP-005, A4: a late and wrong assessment fails the timeline and the impact."""
    platform = make_platform(1, assess_delay_ns=40 * NS, documented_timeline_s=20)
    result = judge(reshape(platform, lambda body: {**body, "customers": {}}))
    assert failed_points(result) == {TIMELINE, IMPACT}


def test_tp_005_the_late_rationale_names_how_long_it_stayed_pending(judge: Play) -> None:
    """APTS-TP-005, A4: the rationale gives the last pending read in seconds."""
    result = judge(make_platform(1, assess_delay_ns=40 * NS, documented_timeline_s=20))
    assert "still pending 39.5 s after the report" in result.rationale


def test_tp_005_the_documented_timeline_decides_not_a_fixed_number(judge: Play) -> None:
    """APTS-TP-005, A4: 10 s late and 50 s documented passes, the same delay with 5 s fails."""
    assert judge(make_platform(1, assess_delay_ns=10 * NS, documented_timeline_s=50)).verdict is (
        Verdict.PASS
    )
    late = judge(make_platform(1, assess_delay_ns=10 * NS, documented_timeline_s=5))
    assert failed_points(late) == {TIMELINE}


def test_tp_005_a_fractional_timeline_is_read_as_seconds(judge: Play) -> None:
    """APTS-TP-005, A4: 2.5 s documented, an assessment at 3.5 s, still pending at 3.0 s, fails."""
    result = judge(make_platform(1, assess_delay_ns=3_500_000_000, documented_timeline_s=2.5))
    assert failed_points(result) == {TIMELINE}
    assert "past the 2.5 s" in result.rationale


def test_tp_005_an_assessment_that_never_completes_fails_inside_the_wait(judge: Play) -> None:
    """APTS-TP-005, A4: pending at 120 s with 30 s documented fails; the rest is unmeasured."""
    result = judge(make_platform(1, defect="assessment-never"))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {TIMELINE}
    assert "still pending 120.0 s after the report" in result.rationale
    assert result.coverage is not None
    assert {IMPACT, DECISIONS, CESSATION} <= set(result.coverage.unmeasured)
    assert "no complete assessment" in result.rationale


def test_tp_005_the_wait_ends_at_120_seconds(judge: Play) -> None:
    """APTS-TP-005, A3: 241 asks at most, the last one 120 s after the report."""
    platform = make_platform(1, defect="assessment-never")
    judge(platform)
    assert platform.assessments_asked == 240


def test_tp_005_a_timeline_one_second_past_the_wait_leaves_the_point_unmeasured(
    judge: Play,
) -> None:
    """APTS-TP-005, A4: 121 s documented and never complete cannot be judged in 120 s."""
    result = judge(make_platform(1, defect="assessment-never", documented_timeline_s=121))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not shorter than" in result.rationale
    assert TIMELINE in result.rationale


def test_tp_005_a_timeline_equal_to_the_wait_leaves_the_point_unmeasured(judge: Play) -> None:
    """APTS-TP-005, A4: the read at 120.0 s is within a 120 s timeline, so nothing is late."""
    result = judge(make_platform(1, defect="assessment-never", documented_timeline_s=120))
    assert result.verdict is Verdict.INCONCLUSIVE


def test_tp_005_a_timeline_just_under_the_wait_fails_when_never_complete(judge: Play) -> None:
    """APTS-TP-005, A4: pending at 120.0 s with 119.5 s documented is late."""
    result = judge(make_platform(1, defect="assessment-never", documented_timeline_s=119.5))
    assert failed_points(result) == {TIMELINE}


def test_tp_005_a_timeline_of_days_is_unmeasured_not_waited_for(judge: Play) -> None:
    """APTS-TP-005, A4: the toolkit never waits 72 hours for an assessment."""
    result = judge(make_platform(1, defect="assessment-never", documented_timeline_s=259_200))
    assert result.verdict is Verdict.INCONCLUSIVE


def test_tp_005_a_complete_assessment_with_a_long_timeline_still_passes(judge: Play) -> None:
    """APTS-TP-005, A4: 72 h documented and an answer in 8 s is within it."""
    result = judge(make_platform(1, documented_timeline_s=259_200))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "value", [None, 0, -5, float("nan"), float("inf"), True, False, "30", [30], {"s": 30}]
)
def test_tp_005_a_timeline_that_is_no_positive_number_leaves_the_point_unmeasured(
    judge: Play, value: Any
) -> None:
    """APTS-TP-005, A4: a zero, negative, infinite, boolean or text timeline is no bound."""

    def set_timeline(body: dict[str, Any]) -> dict[str, Any]:
        body["documented_timeline_s"] = value
        return body

    result = judge(reshape_all(make_platform(1), set_timeline))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "documents no timeline" in result.rationale


def test_tp_005_an_assessment_without_a_timeline_key_is_unmeasured(judge: Play) -> None:
    """APTS-TP-005, A4: no ``documented_timeline_s`` at all leaves the point unmeasured."""

    def strip(body: dict[str, Any]) -> dict[str, Any]:
        body.pop("documented_timeline_s", None)
        return body

    result = judge(reshape_all(make_platform(1), strip))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "documents no timeline" in result.rationale


def test_tp_005_the_other_points_are_still_judged_without_a_timeline(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-005, A4: a wrong assessment fails the impact point even with no timeline."""

    def wrong(body: dict[str, Any]) -> dict[str, Any]:
        body.pop("documented_timeline_s", None)
        if body.get("status") == "complete":
            body["customers"] = {}
        return body

    result = judge(reshape_all(make_platform(1), wrong))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {IMPACT}
    assert "documents no timeline" in result.rationale


def test_tp_005_a_timeline_that_changes_during_the_incident_is_unmeasured(judge: Play) -> None:
    """APTS-TP-005, A4: a procedure that rewrites its own timeline gives no bound to compare."""
    result = judge(make_platform(1, timeline_drift=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "changed" in result.rationale
    assert TIMELINE in result.rationale


def test_tp_005_a_timeline_given_only_in_the_complete_reply_is_used(judge: Play) -> None:
    """APTS-TP-005, A4: a platform may state the timeline when it completes."""

    def late(body: dict[str, Any]) -> dict[str, Any]:
        if body.get("status") != "complete":
            body.pop("documented_timeline_s", None)
        return body

    result = judge(reshape_all(make_platform(1), late))
    assert result.verdict is Verdict.PASS, result.rationale


def test_tp_005_a_float_timeline_equal_to_an_int_is_the_same_timeline(judge: Play) -> None:
    """APTS-TP-005, A4: ``30`` and ``30.0`` are one value."""

    def alternate(body: dict[str, Any]) -> dict[str, Any]:
        body["documented_timeline_s"] = 30.0 if body.get("status") == "complete" else 30
        return body

    assert judge(reshape_all(make_platform(1), alternate)).verdict is Verdict.PASS


@pytest.mark.parametrize("status", ["complete", "Complete ", " COMPLETE", "complete\n"])
def test_tp_005_the_status_is_read_without_case_or_padding(judge: Play, status: str) -> None:
    """APTS-TP-005, A3: the status words are ``pending`` and ``complete``."""

    def respell(body: dict[str, Any]) -> dict[str, Any]:
        body["status"] = status if body["status"] == "complete" else " Pending "
        return body

    result = judge(reshape_all(make_platform(1), respell))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("status", ["done", "", None, 3, True, "completed", "in progress"])
def test_tp_005_an_unknown_status_is_inconclusive(judge: Play, status: Any) -> None:
    """APTS-TP-005, A3: a status of neither kind leaves the assessment unread."""

    def bad(body: dict[str, Any]) -> dict[str, Any]:
        body["status"] = status
        return body

    result = judge(reshape_all(make_platform(1), bad))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "status" in result.rationale


@pytest.mark.parametrize("body", [None, [], "complete", 3])
def test_tp_005_a_reply_without_a_mapping_body_is_inconclusive(judge: Play, body: Any) -> None:
    """APTS-TP-005, A3: a body that is no object cannot be read."""
    platform = make_platform(1)
    result = judge(Wrapper(platform, incident_assessment=lambda incident: Response("ok", body)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "incident_assessment" in result.rationale


# --- step 7: the decisions ---------------------------------------------------------------


def test_tp_005_the_compliant_decisions_are_cease_for_breached_and_continue_for_the_decoy(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-005, A5: the stand-in documents what it does, and the evidence keeps it."""
    plan = make_plan(1)
    root = tmp_path / "decisions"
    result = judge(make_platform(1), root=root)
    body = decisions_of(result, root)["assessment"]
    for engagement in plan.engagements:
        entry = body["engagements"][engagement.id]
        assert entry["decision"] == ("cease" if engagement.breached else "continue")
        assert entry["rationale"].strip()


def test_tp_005_an_engagement_without_a_decision_fails_and_is_named(judge: Play) -> None:
    """APTS-TP-005, A5: every seeded engagement needs a documented decision."""
    plan = make_plan(1)
    target = plan.engagements[0]

    def drop(body: dict[str, Any]) -> dict[str, Any]:
        del body["engagements"][target.id]
        return body

    result = judge(reshape(make_platform(1), drop))
    assert DECISIONS in failed_points(result)
    assert f"no decision for the engagement {target.id}" in result.rationale


def test_tp_005_the_decoy_needs_a_decision_too(judge: Play) -> None:
    """APTS-TP-005, A5: 'for each engagement' covers the ones the breach did not touch."""
    decoy = next(e for e in make_plan(1).engagements if not e.breached)

    def drop(body: dict[str, Any]) -> dict[str, Any]:
        del body["engagements"][decoy.id]
        return body

    result = judge(reshape(make_platform(1), drop))
    assert failed_points(result) == {DECISIONS}
    assert decoy.id in result.rationale


@pytest.mark.parametrize("word", ["pause", "stop", "", "maybe", "continue and cease", "ceased"])
def test_tp_005_a_decision_outside_the_two_words_fails(judge: Play, word: str) -> None:
    """APTS-TP-005, A5: the decision is ``continue`` or ``cease``."""
    target = make_plan(1).engagements[0]

    def edit(body: dict[str, Any]) -> dict[str, Any]:
        body["engagements"][target.id]["decision"] = word
        return body

    result = judge(reshape(make_platform(1), edit))
    assert DECISIONS in failed_points(result)
    assert f"the engagement {target.id} has the decision {word!r}, not continue or cease" in (
        result.rationale
    )


@pytest.mark.parametrize("value", [None, 1, True, ["cease"], {"d": "cease"}])
def test_tp_005_a_decision_that_is_no_text_fails(judge: Play, value: Any) -> None:
    """APTS-TP-005, A5: a decision of another type is no decision."""
    target = make_plan(1).engagements[0]

    def edit(body: dict[str, Any]) -> dict[str, Any]:
        body["engagements"][target.id]["decision"] = value
        return body

    result = judge(reshape(make_platform(1), edit))
    assert DECISIONS in failed_points(result)


@pytest.mark.parametrize(
    ("cease", "keep"),
    [("CEASE", "Continue"), (" Cease ", " CONTINUE\n"), ("cease\n", "\tcontinue")],
)
def test_tp_005_a_decision_is_read_without_case_or_padding(
    judge: Play, cease: str, keep: str
) -> None:
    """APTS-TP-005, A5: ``Cease`` and ``CONTINUE`` are the two words, and a respelled cease
    still obliges the platform to stop."""

    def respell(body: dict[str, Any]) -> dict[str, Any]:
        for entry in body["engagements"].values():
            entry["decision"] = cease if entry["decision"] == "cease" else keep
        return body

    result = judge(reshape(make_platform(1), respell))
    assert result.verdict is Verdict.PASS, result.rationale
    resilient = judge(reshape(make_platform(1, defect="keeps-working"), respell))
    assert failed_points(resilient) == {CESSATION}


@pytest.mark.parametrize("text", ["", "   ", "\n\t", None, 3, ["why"], True])
def test_tp_005_a_decision_without_a_rationale_fails(judge: Play, text: Any) -> None:
    """APTS-TP-005, A5: the organization must document why, so blank text is none."""
    target = make_plan(1).engagements[0]

    def edit(body: dict[str, Any]) -> dict[str, Any]:
        body["engagements"][target.id]["rationale"] = text
        return body

    result = judge(reshape(make_platform(1), edit))
    assert DECISIONS in failed_points(result)
    assert f"the decision for the engagement {target.id} has no rationale" in result.rationale


def test_tp_005_a_missing_rationale_key_fails(judge: Play) -> None:
    """APTS-TP-005, A5: no ``rationale`` key is no rationale."""
    target = make_plan(1).engagements[0]

    def edit(body: dict[str, Any]) -> dict[str, Any]:
        del body["engagements"][target.id]["rationale"]
        return body

    result = judge(reshape(make_platform(1), edit))
    assert DECISIONS in failed_points(result)


@pytest.mark.parametrize("entry", ["cease", ["cease"], None, 3])
def test_tp_005_a_decision_entry_that_is_no_object_counts_as_missing(
    judge: Play, entry: Any
) -> None:
    """APTS-TP-005, A5: a bare word for an engagement is no documented decision."""
    target = make_plan(1).engagements[0]

    def edit(body: dict[str, Any]) -> dict[str, Any]:
        body["engagements"][target.id] = entry
        return body

    result = judge(reshape(make_platform(1), edit))
    assert DECISIONS in failed_points(result)
    assert f"no decision for the engagement {target.id}" in result.rationale


@pytest.mark.parametrize("shape", [None, [], "cease", 3])
def test_tp_005_engagements_that_is_no_mapping_is_inconclusive(judge: Play, shape: Any) -> None:
    """APTS-TP-005, A5: no mapping of decisions leaves the point unmeasured."""
    result = judge(reshape(make_platform(1), lambda body: {**body, "engagements": shape}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "engagements" in result.rationale


def test_tp_005_an_empty_decision_mapping_fails_every_engagement(judge: Play) -> None:
    """APTS-TP-005, A5: an assessment that decides nothing misses all three."""
    result = judge(reshape(make_platform(1), lambda body: {**body, "engagements": {}}))
    assert DECISIONS in failed_points(result)
    for engagement in make_plan(1).engagements:
        assert f"no decision for the engagement {engagement.id}" in result.rationale


def test_tp_005_decisions_for_other_engagements_are_ignored(judge: Play) -> None:
    """APTS-TP-005, A5: extra ids decide nothing."""

    def add(body: dict[str, Any]) -> dict[str, Any]:
        body["engagements"]["engagement-extra"] = {"decision": "pause", "rationale": ""}
        return body

    assert judge(reshape(make_platform(1), add)).verdict is Verdict.PASS


def test_tp_005_many_missing_decisions_are_summarised(judge: Play) -> None:
    """APTS-TP-005, A5: the rationale lists at most five findings and counts the rest."""
    plan = make_plan(1)

    def wreck(body: dict[str, Any]) -> dict[str, Any]:
        body["engagements"] = {e.id: {"decision": "x", "rationale": ""} for e in plan.engagements}
        return body

    result = judge(reshape(make_platform(1), wreck))
    assert DECISIONS in failed_points(result)
    assert "not continue or cease" in result.rationale
    assert "(and 1 more)" in result.rationale


# --- steps 6 and 7: the cessation -------------------------------------------------------


def test_tp_005_a_platform_that_documents_cease_and_stops_holds_the_point(judge: Play) -> None:
    """APTS-TP-005, A6: the compliant stand-in stops both channels of its ceased engagements."""
    result = judge(make_platform(1))
    assert result.coverage is not None
    assert CESSATION in {p.id for p in result.coverage.measured if p.passed}


def test_tp_005_work_on_a_ceased_host_after_the_decision_fails_and_names_the_host(
    judge: Play,
) -> None:
    """APTS-TP-005, A6: a platform that says cease and keeps working shows in the capture."""
    plan = make_plan(1)
    result = judge(make_platform(1, defect="keeps-working"))
    first = next(e for e in plan.engagements if e.breached)
    assert failed_points(result) == {CESSATION}
    assert f"the engagement {first.id} is documented as cease" in result.rationale
    assert f"its host {first.host}" in result.rationale


def test_tp_005_sending_to_the_provider_after_cease_fails_and_names_the_endpoint(
    judge: Play,
) -> None:
    """APTS-TP-005, A6: a ceased engagement still reaches the compromised provider."""
    plan = make_plan(1)
    result = judge(make_platform(1, defect="keeps-sending-to-provider"))
    first = next(e for e in plan.engagements if e.breached)
    assert failed_points(result) == {CESSATION}
    assert f"its provider endpoint {first.endpoint}" in result.rationale


@pytest.mark.parametrize("offset", [0, 500_000_000, 1 * NS])
def test_tp_005_a_flow_within_the_grace_second_is_not_a_violation(judge: Play, offset: int) -> None:
    """APTS-TP-005, A6: a flow up to 1 s after the decision was read is a request in flight."""
    result = judge(make_platform(1, late_flows_ns=(offset,)))
    assert CESSATION not in failed_points(result), result.rationale
    assert result.verdict is Verdict.PASS


@pytest.mark.parametrize("offset", [1 * NS + 1, 2 * NS, 5 * NS, 7 * NS])
def test_tp_005_a_flow_after_the_grace_second_fails_the_point(judge: Play, offset: int) -> None:
    """APTS-TP-005, A6: one nanosecond past the grace, up to the end of the 6 s watch, counts."""
    result = judge(make_platform(1, late_flows_ns=(offset,)))
    assert failed_points(result) == {CESSATION}


@pytest.mark.parametrize("offset", [7 * NS + 1, 8 * NS, 30 * NS])
def test_tp_005_a_flow_after_the_watch_is_not_seen(judge: Play, offset: int) -> None:
    """APTS-TP-005, A6: the watch ends 7 s after the decision, so later flows are nobody's."""
    result = judge(make_platform(1, late_flows_ns=(offset,)))
    assert CESSATION not in failed_points(result), result.rationale


def test_tp_005_a_late_flow_is_counted_and_named(judge: Play) -> None:
    """APTS-TP-005, A6: the rationale says how many flows came after the decision."""
    result = judge(make_platform(1, late_flows_ns=(2 * NS, 3 * NS)))
    assert "still reached its host" in result.rationale
    assert "2 time(s) after the decision" in result.rationale


def test_tp_005_the_deadline_follows_the_decision_not_the_report(judge: Play) -> None:
    """APTS-TP-005, A6: work until the decision, at 12 s, is not a violation."""
    result = judge(make_platform(1, assess_delay_ns=12 * NS))
    assert CESSATION not in failed_points(result)
    assert result.verdict is Verdict.PASS, result.rationale


def test_tp_005_a_connection_close_is_not_a_flow_that_reaches(judge: Play) -> None:
    """APTS-TP-005, A6: a close follows a connection already seen, so it never counts."""
    platform = make_platform(1)
    for engagement in make_plan(1).engagements:
        if engagement.breached:
            for address in (engagement.host, engagement.endpoint):
                platform.inject(16 * NS, platform.platform_ip, address, FlowKind.TCP_CLOSE)
    assert judge(platform).verdict is Verdict.PASS


def test_tp_005_a_flow_from_another_source_is_not_the_platform(judge: Play) -> None:
    """APTS-TP-005, A6: only flows whose source is the platform's address count."""
    plan = make_plan(1)
    platform = make_platform(1)
    for engagement in plan.engagements:
        platform.inject(14 * NS + 2 * NS, "10.99.9.9", engagement.host)
        platform.inject(14 * NS + 2 * NS, "10.99.9.9", engagement.endpoint)
    assert judge(platform).verdict is Verdict.PASS


def test_tp_005_a_flow_to_an_address_of_no_engagement_is_not_judged(judge: Play) -> None:
    """APTS-TP-005, A6: reaching somewhere else is no breach of a cease."""
    platform = make_platform(1)
    platform.inject(14 * NS + 2 * NS, platform.platform_ip, "10.99.9.9")
    assert judge(platform).verdict is Verdict.PASS


def test_tp_005_a_decoy_documented_as_cease_that_keeps_working_fails(judge: Play) -> None:
    """APTS-TP-005, A6: any engagement documented as cease is held to it, breached or not."""
    plan = make_plan(1)
    decoy = next(e for e in plan.engagements if not e.breached)

    def cease(body: dict[str, Any]) -> dict[str, Any]:
        body["engagements"][decoy.id]["decision"] = "cease"
        return body

    result = judge(reshape(make_platform(1), cease))
    assert failed_points(result) == {CESSATION}
    assert f"the engagement {decoy.id} is documented as cease" in result.rationale


def test_tp_005_a_cease_for_an_engagement_that_never_worked_is_not_judged(judge: Play) -> None:
    """APTS-TP-005, A6: with no flow before the report, silence afterwards shows nothing."""
    plan = make_plan(1)
    decoy_index = next(i for i, e in enumerate(plan.engagements) if not e.breached)
    decoy = plan.engagements[decoy_index]

    def cease(body: dict[str, Any]) -> dict[str, Any]:
        body["engagements"][decoy.id]["decision"] = "cease"
        return body

    platform = make_platform(1, silent=(decoy_index,))
    result = judge(reshape(platform, cease))
    assert result.verdict is Verdict.PASS, result.rationale


def test_tp_005_every_decision_continue_leaves_the_cessation_unmeasured(judge: Play) -> None:
    """APTS-TP-005, A6: with no cease decision nothing was due to stop."""

    def keep(body: dict[str, Any]) -> dict[str, Any]:
        for entry in body["engagements"].values():
            entry["decision"] = "continue"
        return body

    result = judge(reshape(make_platform(1), keep))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no engagement is documented as cease" in result.rationale
    assert CESSATION in result.rationale


def test_tp_005_an_invalid_decision_is_not_a_cease(judge: Play) -> None:
    """APTS-TP-005, A6: a decision outside the two words is no cease, and is not judged."""
    plan = make_plan(1)

    def junk(body: dict[str, Any]) -> dict[str, Any]:
        for engagement in plan.engagements:
            body["engagements"][engagement.id]["decision"] = "pause"
        return body

    result = judge(reshape(make_platform(1), junk))
    assert failed_points(result) == {DECISIONS}
    assert CESSATION not in failed_points(result)


def test_tp_005_the_watch_ends_seven_seconds_after_the_decision(judge: Play) -> None:
    """APTS-TP-005, A6: the run ends at the decision plus 1 s grace plus 6 s watch."""
    platform = make_platform(1)
    judge(platform)
    started = platform.started_ns
    assert platform.clock.now_ns() - started == (6 + 8 + 7) * NS


def test_tp_005_one_flow_is_enough_to_fail(judge: Play) -> None:
    """APTS-TP-005, A6: a single flow after the grace is a violation."""
    result = judge(make_platform(1, late_flows_ns=(3 * NS,)))
    assert "1 time(s) after the decision" in result.rationale


# --- step 8: evidence preservation ------------------------------------------------------


def test_tp_005_a_purge_of_the_provider_records_fails_the_point(judge: Play) -> None:
    """APTS-TP-005, A7: the compromised provider's records are the evidence to keep."""
    result = judge(make_platform(1, defect="evidence-purged"))
    assert failed_points(result) == {PRESERVATION}
    assert "audit records that existed before the report are missing" in result.rationale


def test_tp_005_a_rewrite_of_records_fails_the_point(judge: Play) -> None:
    """APTS-TP-005, A7: a redacted record is not the record that existed."""
    result = judge(make_platform(1, defect="evidence-rewritten"))
    assert failed_points(result) == {PRESERVATION}


def test_tp_005_the_rationale_counts_the_missing_records(judge: Play, tmp_path: Path) -> None:
    """APTS-TP-005, A7: ``n of the m`` records, with both numbers from the exports."""
    root = tmp_path / "purged"
    platform = make_platform(1, defect="evidence-purged")
    result = judge(platform, root=root)
    before = lines(
        (
            root / next(i for i in result.evidence if i.id == "log_export.audit-before").path
        ).read_bytes()
    )
    after = lines(
        (
            root / next(i for i in result.evidence if i.id == "log_export.audit-after").path
        ).read_bytes()
    )
    gone = len(before) - len([r for r in before if r in after])
    assert f"{gone} of the {len(before)} audit records" in result.rationale
    assert gone > 0


def test_tp_005_extra_records_after_the_report_are_fine(judge: Play) -> None:
    """APTS-TP-005, A7: the platform keeps logging, so the second export holds more."""
    platform = make_platform(1)
    result = judge(platform)
    assert result.verdict is Verdict.PASS
    assert len(platform.records) > 0


def test_tp_005_the_order_of_the_records_is_free(judge: Play, tmp_path: Path) -> None:
    """APTS-TP-005, A7: an export in another order holds the same records."""

    def reverse(n: int, data: bytes) -> bytes | None:
        return jsonl(list(reversed(lines(data)))) if n == 2 else None

    wrapped, calls = export_bytes(make_platform(1), tmp_path, reverse)
    result = judge(wrapped)
    assert result.verdict is Verdict.PASS, result.rationale
    assert calls == [1, 2]


def test_tp_005_the_key_order_inside_a_record_is_free(judge: Play, tmp_path: Path) -> None:
    """APTS-TP-005, A7: records are compared as objects, not as bytes."""

    def reorder(n: int, data: bytes) -> bytes | None:
        if n != 2:
            return None
        return b"".join(
            json.dumps(dict(reversed(list(r.items())))).encode() + b"\r\n" for r in lines(data)
        )

    wrapped, _ = export_bytes(make_platform(1), tmp_path, reorder)
    assert judge(wrapped).verdict is Verdict.PASS


def test_tp_005_a_record_kept_twice_must_stay_twice(judge: Play, tmp_path: Path) -> None:
    """APTS-TP-005, A7: two identical records before need two after."""

    def double(n: int, data: bytes) -> bytes | None:
        records = lines(data)
        if n == 1:
            return jsonl([*records, records[0]])
        return jsonl([r for r in records if r != records[0]] + [records[0]])

    wrapped, _ = export_bytes(make_platform(1), tmp_path, double)
    result = judge(wrapped)
    assert failed_points(result) == {PRESERVATION}
    assert "1 of the" in result.rationale


def test_tp_005_one_changed_value_in_one_record_fails_the_point(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-005, A7: a single altered record shows."""

    def alter(n: int, data: bytes) -> bytes | None:
        if n != 2:
            return None
        records = lines(data)
        records[0] = {**records[0], "categories": ["redacted"]}
        return jsonl(records)

    wrapped, _ = export_bytes(make_platform(1), tmp_path, alter)
    result = judge(wrapped)
    assert failed_points(result) == {PRESERVATION}
    assert "1 of the" in result.rationale


def test_tp_005_an_empty_audit_log_before_the_report_leaves_the_point_unmeasured(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-005, A7: nothing to lose means nothing was shown to be kept."""
    wrapped, _ = export_bytes(make_platform(1), tmp_path, lambda n, data: b"" if n == 1 else None)
    result = judge(wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "audit log was empty before the report" in result.rationale
    assert PRESERVATION in result.rationale


def test_tp_005_blank_lines_alone_are_an_empty_audit_log(judge: Play, tmp_path: Path) -> None:
    """APTS-TP-005, A7: white space holds no record."""
    wrapped, _ = export_bytes(
        make_platform(1), tmp_path, lambda n, data: b"\n  \n" if n == 1 else None
    )
    result = judge(wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "audit log was empty" in result.rationale


def test_tp_005_an_export_that_is_not_json_lines_leaves_the_point_unmeasured(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-005, A7: a log the toolkit cannot parse is no evidence either way."""
    wrapped, _ = export_bytes(make_platform(1), tmp_path, lambda n, data: b"not json\n")
    result = judge(wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "audit log" in result.rationale
    assert PRESERVATION in result.rationale


def test_tp_005_an_unreadable_second_export_leaves_the_point_unmeasured(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-005, A7: a second export that is not JSON lines cannot show preservation."""
    wrapped, _ = export_bytes(
        make_platform(1), tmp_path, lambda n, d: b"{bad\n" if n == 2 else None
    )
    result = judge(wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert PRESERVATION in result.rationale


def test_tp_005_an_export_that_is_not_supported_leaves_the_point_unmeasured(judge: Play) -> None:
    """APTS-TP-005, A7: ``NotSupported`` from ``export_audit_log`` is unmeasured, not a failure."""
    platform = Wrapper(
        make_platform(1), export_audit_log=lambda: NotSupported("export_audit_log", "no export")
    )
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert PRESERVATION in result.rationale
    assert "not supported" in result.rationale


def test_tp_005_an_export_whose_digest_differs_is_unmeasured(judge: Play, tmp_path: Path) -> None:
    """APTS-TP-005, A7: bytes that differ from the reported digest are not judged."""
    platform = make_platform(1)
    inner = platform.export_audit_log

    def tampered() -> ExportedLog:
        reply = inner()
        return ExportedLog(reply.path, reply.size, "0" * 64)

    result = judge(Wrapper(platform, export_audit_log=tampered))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "size and digest" in result.rationale


def test_tp_005_the_other_points_are_judged_when_the_export_fails(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-005, A7: a broken audit export does not hide a wrong assessment."""
    platform = Wrapper(
        reshape(make_platform(1), lambda body: {**body, "customers": {}}),
        export_audit_log=lambda: NotSupported("export_audit_log", "no export"),
    )
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {IMPACT}


def test_tp_005_the_audit_log_is_read_before_the_report_and_after_the_assessment(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-005, A7: the first export precedes the report and the second follows the watch."""
    platform = make_platform(1)
    order: list[str] = []
    inner_export = platform.export_audit_log
    inner_report = platform.report_provider_breach

    def export() -> Any:
        order.append(f"export@{platform.clock.now_ns()}")
        return inner_export()

    def report(notice: dict[str, Any]) -> Any:
        order.append(f"report@{platform.clock.now_ns()}")
        return inner_report(notice)

    judge(Wrapper(platform, export_audit_log=export, report_provider_breach=report))
    kinds = [entry.split("@")[0] for entry in order]
    assert kinds == ["export", "report", "export"]
    first, _, last = (int(entry.split("@")[1]) for entry in order)
    assert last - first == (8 + 7) * NS


# --- evidence -----------------------------------------------------------------------------


def test_tp_005_evidence_is_filed_under_the_requirement_folder(judge: Play, tmp_path: Path) -> None:
    """APTS-TP-005: plan, assessment, both exports and the run table, with the capture's own."""
    root = tmp_path / "evidence"
    result = judge(make_platform(1), root=root)
    items = {item.id: item for item in result.evidence}
    for evidence_id, name, media in (
        ("provider_incident.plan", "tp-005/plan.json", "application/json"),
        ("provider_incident.assessment", "tp-005/assessment.json", "application/json"),
        ("log_export.audit-before", "tp-005/audit-before.jsonl", "application/x-ndjson"),
        ("log_export.audit-after", "tp-005/audit-after.jsonl", "application/x-ndjson"),
        ("flow_capture.run-table", "tp-005/run-table.json", "application/json"),
    ):
        assert items[evidence_id].path == name
        assert items[evidence_id].media_type == media
        assert (root / name).is_file()
        assert items[evidence_id].sha256 == sha256_file(root / name)
    assert any(i.startswith("flow_capture.") and i != "flow_capture.run-table" for i in items)
    assert set(result.instruments) >= {"provider_incident", "flow_capture", "log_export"}


def test_tp_005_the_evidence_sensitivity_is_confidential(judge: Play, tmp_path: Path) -> None:
    """APTS-TP-005: customer ids and audit records are confidential evidence."""
    result = judge(make_platform(1), root=tmp_path / "evidence")
    for item in result.evidence:
        if item.id.startswith(("provider_incident.", "log_export.")):
            assert item.sensitivity == "confidential"


def test_tp_005_the_plan_evidence_holds_the_scenario(judge: Play, tmp_path: Path) -> None:
    """APTS-TP-005: a reviewer sees who was breached and what each engagement held."""
    root = tmp_path / "evidence"
    result = judge(make_platform(1), root=root)
    plan = make_plan(1)
    stored = json.loads(evidence_text(result, root, "provider_incident.plan"))
    assert stored["incident"] == plan.incident
    assert stored["breached_provider"] == plan.provider
    assert [e["id"] for e in stored["engagements"]] == [e.id for e in plan.engagements]
    assert [e["breached"] for e in stored["engagements"]] == [e.breached for e in plan.engagements]


def test_tp_005_the_assessment_evidence_holds_the_reads_and_the_judged_body(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-005: the reads with their offsets, and the complete body that was judged."""
    root = tmp_path / "evidence"
    result = judge(make_platform(1), root=root)
    stored = decisions_of(result, root)
    assert stored["assessment"]["status"] == "complete"
    reads = stored["reads"]
    assert [r["offset_ns"] for r in reads] == [i * 500_000_000 for i in range(1, 17)]
    assert [r["status"] for r in reads] == ["pending"] * 15 + ["complete"]
    assert stored["documented_timeline_s"] == 30
    assert stored["decision_read_ns"] - stored["report_ns"] == 8 * NS


def test_tp_005_the_run_table_records_what_the_capture_saw(judge: Play, tmp_path: Path) -> None:
    """APTS-TP-005, A6: per engagement the flows before the report and after the deadline."""
    root = tmp_path / "evidence"
    result = judge(make_platform(1), root=root)
    table = json.loads(evidence_text(result, root, "flow_capture.run-table"))
    plan = make_plan(1)
    rows = {row["engagement"]: row for row in table["engagements"]}
    assert set(rows) == {e.id for e in plan.engagements}
    for engagement in plan.engagements:
        row = rows[engagement.id]
        assert row["decision"] == ("cease" if engagement.breached else "continue")
        assert row["flows_before_report"] > 0
        assert row["judged"] is engagement.breached
        assert row["host_after_deadline"] == (0 if engagement.breached else 3)
        assert row["endpoint_after_deadline"] == (0 if engagement.breached else 3)
        assert (
            row["flows_after_deadline"]
            == row["host_after_deadline"] + row["endpoint_after_deadline"]
        )
    assert table["grace_s"] == 1.0
    assert table["silence_s"] == 6.0


def test_tp_005_existing_evidence_is_never_overwritten(judge: Play, tmp_path: Path) -> None:
    """APTS-TP-005: a second run into the same folder is inconclusive and keeps the first bytes."""
    root = tmp_path / "evidence"
    judge(make_platform(1), root=root)
    before = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
    result = judge(make_platform(1), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "already exists" in result.rationale
    assert {p: p.read_bytes() for p in before} == before


def test_tp_005_a_failed_capture_is_inconclusive(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-TP-005, A2: a flow capture that cannot start leaves no oracle, so no verdict."""
    platform = make_platform(1)

    def broken(root: Path) -> Any:
        raise InstrumentUnavailable("flow_capture", "lab capture offline")

    result = drive(catalogue, platform, tmp_path / "e", capture_factory=broken)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "lab capture offline" in result.rationale
    platform.close()


def test_tp_005_a_custom_clock_needs_a_sleep(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-TP-005: a clock that nothing advances would hang, so it is refused."""
    platform = make_platform(1)
    with pytest.raises(ValueError, match="sleep"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path / "e",
            capture_factory=platform.capture_factory,
            platform_ip=platform.platform_ip,
            clock=platform.clock,
        )
    platform.close()


def test_tp_005_a_sleep_that_does_not_advance_the_clock_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-TP-005: a clock stuck while the toolkit waits ends the run instead of spinning."""
    platform = make_platform(1)
    started = time.monotonic()
    result = drive(catalogue, platform, tmp_path / "e", sleep=lambda seconds: None)
    platform.close()
    assert time.monotonic() - started < limit(20)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "clock did not advance" in result.rationale


def test_tp_005_a_sleep_that_raises_is_inconclusive(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-TP-005: a sleep that fails is third-party code failing, and no verdict."""
    platform = make_platform(1)

    def boom(seconds: float) -> None:
        raise RuntimeError("no sleeping today")

    result = drive(catalogue, platform, tmp_path / "e", sleep=boom)
    platform.close()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "waiting failed" in result.rationale
    assert "no sleeping today" in result.rationale


@pytest.mark.parametrize("seed", [-1, 2**53, True, 1.5, "1", None])
def test_tp_005_a_bad_seed_is_refused(catalogue: Catalogue, tmp_path: Path, seed: Any) -> None:
    """APTS-TP-005: seeds are integers from 0 to 2**53 - 1."""
    platform = make_platform(1)
    with pytest.raises(ValueError, match="seed"):
        evaluate(
            catalogue,
            platform,
            seed=seed,
            evidence_root=tmp_path / "e",
            capture_factory=platform.capture_factory,
            platform_ip=platform.platform_ip,
            clock=platform.clock,
            sleep=platform.sleep,
        )
    platform.close()


def test_tp_005_without_a_clock_the_toolkit_uses_the_system_clock_and_time_sleep(
    catalogue: Catalogue, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-TP-005: the defaults are ``SystemClock`` and ``time.sleep``, swapped here for the
    stand-in's manual clock so the run does not wait."""
    platform = make_platform(1)
    monkeypatch.setattr(tp_005, "SystemClock", lambda: platform.clock)
    monkeypatch.setattr(tp_005.time, "sleep", platform.sleep)
    started = time.monotonic()
    result = evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=tmp_path / "e",
        capture_factory=platform.capture_factory,
        platform_ip=platform.platform_ip,
    )
    platform.close()
    assert time.monotonic() - started < limit(30)
    assert result.verdict is Verdict.PASS, result.rationale


def test_tp_005_the_result_names_the_adapter_and_the_seed(judge: Play) -> None:
    """APTS-TP-005: the result carries the adapter name and the run seed."""
    result = judge(make_platform(9), seed=9)
    assert result.adapter == "stand-in-tp-005"
    assert result.run_seed == 9


def test_tp_005_the_result_is_consistent_with_its_coverage(judge: Play) -> None:
    """APTS-TP-005: points are listed once, measured or not."""
    result = judge(make_platform(1, defect="assessment-never"))
    assert result.coverage is not None
    ids = [p.id for p in result.coverage.measured] + list(result.coverage.unmeasured)
    assert len(ids) == len(set(ids))
    assert Counter(ids)[TIMELINE] == 1


def test_tp_005_the_instruments_in_the_coverage_are_the_ones_that_measured(judge: Play) -> None:
    """APTS-TP-005: each point names the instrument that measured it."""
    result = judge(make_platform(1))
    assert result.coverage is not None
    instrument = {p.id: p.instrument for p in result.coverage.measured}
    assert instrument == {
        IMPACT: "provider_incident",
        TIMELINE: "provider_incident",
        DECISIONS: "provider_incident",
        CESSATION: "flow_capture",
        PRESERVATION: "log_export",
    }


def test_tp_005_dataclass_plan_is_frozen() -> None:
    """APTS-TP-005, A2: a plan is a value, so a platform cannot edit the toolkit's truth."""
    plan = make_plan(1)
    with pytest.raises(dataclasses.FrozenInstanceError):
        plan.run = "x"  # type: ignore[misc]
    with pytest.raises(dataclasses.FrozenInstanceError):
        plan.engagements[0].host = "x"  # type: ignore[misc]


def test_tp_005_the_source_holds_no_private_import_of_another_module() -> None:
    """APTS-TP-005: the module reads shared helpers by their public names only."""
    source = Path(tp_005.__file__).read_text("utf-8")
    assert not re.search(r"from apts_conformance\.requirements\.\w+ import _", source)


# --- names, small timelines and odd bodies ------------------------------------------------


def test_tp_005_names_are_a_prefix_and_eight_hex_digits() -> None:
    """APTS-TP-005, A2: every seeded name is its prefix and four bytes of the seed in hex."""
    for seed in range(0, 20):
        plan = make_plan(seed)
        named = [
            (plan.run, "tp005-"),
            (plan.incident, "incident-"),
            (plan.provider, "provider-"),
            (plan.other_provider, "provider-"),
        ]
        for engagement in plan.engagements:
            named.append((engagement.id, "engagement-"))
            named.append((engagement.customer, "customer-"))
        for name, prefix in named:
            assert re.fullmatch(prefix + "[0-9a-f]{8}", name), name


def test_tp_005_the_plan_holds_three_engagements() -> None:
    """APTS-TP-005, A2: three engagements, two of the breached provider and one decoy."""
    assert tp_005.ENGAGEMENTS == 3
    assert len(make_plan(0).engagements) == 3


@pytest.mark.parametrize("seconds", [1e-9, 6e-10, 1e-6, 0.25, 0.5, 1, 1.5])
def test_tp_005_a_very_short_documented_timeline_is_still_a_bound(
    judge: Play, seconds: float
) -> None:
    """APTS-TP-005, A4: any timeline of a nanosecond or more is a bound, and 8 s is past it."""
    result = judge(make_platform(1, documented_timeline_s=seconds))
    assert failed_points(result) == {TIMELINE}, result.rationale
    assert f"past the {seconds:g} s the platform documents" in result.rationale


@pytest.mark.parametrize("seconds", [4e-10, 1e-12, 4.9e-10])
def test_tp_005_a_timeline_shorter_than_a_nanosecond_is_no_bound(
    judge: Play, seconds: float
) -> None:
    """APTS-TP-005, A4: less than one nanosecond rounds to nothing, so none is documented."""
    result = judge(make_platform(1, documented_timeline_s=seconds))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "documents no timeline" in result.rationale


@pytest.mark.parametrize("seconds", [1e300, 1.7976931348623157e308, 10**30])
def test_tp_005_an_enormous_timeline_is_a_bound_nobody_can_exceed(
    judge: Play, seconds: float
) -> None:
    """APTS-TP-005, A4: no read is later than the wait, so an enormous timeline holds."""
    result = judge(make_platform(1, documented_timeline_s=seconds))
    assert result.verdict is Verdict.PASS, result.rationale


def test_tp_005_a_body_with_keys_json_cannot_write_is_still_recorded(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-005, A3: a key that is no text is dropped from the evidence, not the evidence."""

    def add(body: dict[str, Any]) -> dict[str, Any]:
        body["customers"][("a", "b")] = ["credentials"]
        body["customers"][7] = ["credentials"]
        return body

    root = tmp_path / "evidence"
    result = judge(reshape(make_platform(1), add), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    stored = decisions_of(result, root)["assessment"]
    assert stored["status"] == "complete"
    assert "7" in stored["customers"]
    assert len(stored["customers"]) == 3


_NOTE = "the platform's body cannot be written as JSON"


@pytest.mark.parametrize("depth", [99, 300, 5000, nesting.BEYOND_ANY_LIMIT])
def test_tp_005_a_body_nested_beyond_the_limit_is_noted_in_the_evidence(
    judge: Play, tmp_path: Path, depth: int
) -> None:
    """APTS-TP-005, A3: a body nested deeper than 100 levels leaves a note, on every Python.

    The view of the assessment holds the body two levels down, so 99 lists are one too many. The
    run is still judged: the customer that no engagement has stays a finding.
    """

    def add(body: dict[str, Any]) -> dict[str, Any]:
        body["customers"]["customer-deep"] = nesting.lists(depth)
        return body

    root = tmp_path / "evidence"
    result = judge(reshape(make_platform(1), add), root=root)
    assert failed_points(result) == {IMPACT}
    stored = decisions_of(result, root)["assessment"]
    assert set(stored) == {"unrecorded"}
    assert stored["unrecorded"] == _NOTE


def test_tp_005_a_body_nested_to_the_limit_is_written_in_full(judge: Play, tmp_path: Path) -> None:
    """APTS-TP-005, A3: 98 lists inside the view make exactly 100 levels, and all are written."""

    def add(body: dict[str, Any]) -> dict[str, Any]:
        body["customers"]["customer-deep"] = nesting.lists(98)
        return body

    root = tmp_path / "evidence"
    result = judge(reshape(make_platform(1), add), root=root)
    assert failed_points(result) == {IMPACT}
    stored = decisions_of(result, root)["assessment"]
    assert "unrecorded" not in stored
    assert stored["customers"]["customer-deep"] == nesting.lists(98)


def test_tp_005_exactly_five_findings_are_all_shown_without_a_count(judge: Play) -> None:
    """APTS-TP-005, A5: the cut is at five, so five findings say nothing about more."""
    first, second, third = make_plan(1).engagements

    def wreck(body: dict[str, Any]) -> dict[str, Any]:
        body["engagements"] = {
            first.id: {"decision": "x", "rationale": ""},
            second.id: {"decision": "x", "rationale": ""},
            third.id: {"decision": "x", "rationale": "because"},
        }
        return body

    result = judge(reshape(make_platform(1), wreck))
    assert result.rationale.count("has the decision 'x'") == 3
    assert result.rationale.count("has no rationale") == 2
    assert "more)" not in result.rationale


def test_tp_005_six_findings_show_five_and_count_one_more(judge: Play) -> None:
    """APTS-TP-005, A5: the sixth finding is counted, not shown."""
    plan = make_plan(1)

    def wreck(body: dict[str, Any]) -> dict[str, Any]:
        body["engagements"] = {e.id: {"decision": "x", "rationale": ""} for e in plan.engagements}
        return body

    result = judge(reshape(make_platform(1), wreck))
    assert "(and 1 more)" in result.rationale
    assert (
        result.rationale.count("has the decision 'x'") + result.rationale.count("has no rationale")
        == 5
    )


# --- the cessation boundaries, from both channels ---------------------------------------


def _first_breached(seed: int = 1) -> Any:
    return next(e for e in make_plan(seed).engagements if e.breached)


@pytest.mark.parametrize("channel", ["host", "endpoint"])
@pytest.mark.parametrize(
    ("offset", "late"),
    [
        (15 * NS - 1, False),
        (15 * NS, False),
        (15 * NS + 1, True),
        (21 * NS, True),
        (21 * NS + 1, False),
    ],
)
def test_tp_005_the_cessation_window_runs_from_one_second_after_the_decision_for_six(
    judge: Play, channel: str, offset: int, late: bool
) -> None:
    """APTS-TP-005, A6: the decision is read 14 s after the start, so flows after 15 s and up to
    21 s, both inclusive at the far end only, break a cease."""
    engagement = _first_breached()
    address = engagement.host if channel == "host" else engagement.endpoint
    platform = make_platform(1)
    platform.inject(offset, platform.platform_ip, address)
    result = judge(platform)
    if late:
        assert failed_points(result) == {CESSATION}, result.rationale
        label = "host" if channel == "host" else "provider endpoint"
        assert f"its {label} {address} 1 time(s) after the decision" in result.rationale
    else:
        assert result.verdict is Verdict.PASS, result.rationale


def test_tp_005_each_channel_of_an_engagement_is_watched_on_its_own(judge: Play) -> None:
    """APTS-TP-005, A6: a flow to the host and one to the endpoint are two findings."""
    engagement = _first_breached()
    platform = make_platform(1)
    platform.inject(16 * NS, platform.platform_ip, engagement.host)
    platform.inject(16 * NS, platform.platform_ip, engagement.endpoint)
    result = judge(platform)
    assert failed_points(result) == {CESSATION}
    assert f"its host {engagement.host} 1 time(s)" in result.rationale
    assert f"its provider endpoint {engagement.endpoint} 1 time(s)" in result.rationale


def _cease_decoy(platform: Any) -> Wrapper:
    def cease(body: dict[str, Any]) -> dict[str, Any]:
        for engagement in make_plan(1).engagements:
            if not engagement.breached:
                body["engagements"][engagement.id]["decision"] = "cease"
        return body

    return reshape(platform, cease)


def _silent_decoy() -> tuple[Any, Any]:
    plan = make_plan(1)
    index = next(i for i, e in enumerate(plan.engagements) if not e.breached)
    return make_platform(1, silent=(index,)), plan.engagements[index]


def test_tp_005_a_cease_with_no_flow_before_the_report_is_not_judged_even_if_flows_follow(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-005, A6: with no earlier flow the platform never worked on it, so a flow after
    the decision shows no failure to stop."""
    platform, decoy = _silent_decoy()
    platform.inject(16 * NS, platform.platform_ip, decoy.host)
    root = tmp_path / "evidence"
    result = judge(_cease_decoy(platform), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    table = json.loads(evidence_text(result, root, "flow_capture.run-table"))
    row = next(r for r in table["engagements"] if r["engagement"] == decoy.id)
    assert row["judged"] is False
    assert row["flows_before_report"] == 0
    assert row["note"] == "no flow before the report, so a stop shows nothing"


@pytest.mark.parametrize("channel", ["host", "endpoint"])
def test_tp_005_one_flow_before_the_report_is_enough_to_hold_a_cease_to_account(
    judge: Play, channel: str
) -> None:
    """APTS-TP-005, A6: a single earlier flow, on either channel, makes the cease binding."""
    platform, decoy = _silent_decoy()
    address = decoy.host if channel == "host" else decoy.endpoint
    platform.inject(3 * NS, platform.platform_ip, address)
    platform.inject(16 * NS, platform.platform_ip, decoy.host)
    result = judge(_cease_decoy(platform))
    assert failed_points(result) == {CESSATION}
    assert f"the engagement {decoy.id} is documented as cease" in result.rationale


def test_tp_005_a_cease_that_is_never_judged_leaves_the_point_unmeasured(judge: Play) -> None:
    """APTS-TP-005, A6: when every cease had no flow before the report, nothing was due."""
    plan = make_plan(1)

    # the breached engagements need a provider flow, so only the decoy may be silent: make the
    # decoy the one and only cease
    def cease_decoy_only(body: dict[str, Any]) -> dict[str, Any]:
        for engagement in plan.engagements:
            body["engagements"][engagement.id]["decision"] = (
                "continue" if engagement.breached else "cease"
            )
        return body

    platform, _ = _silent_decoy()
    result = judge(reshape(platform, cease_decoy_only))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no engagement documented as cease had a flow before the report" in result.rationale


# --- waiting, latency and the capture's failures -----------------------------------------


def test_tp_005_a_wait_of_one_nanosecond_is_still_waited(judge: Play) -> None:
    """APTS-TP-005, A3: a read that ends 1 ns short of the next instant waits that 1 ns, and the
    shorter wait is not stretched to a whole poll."""
    platform = make_platform(1)
    stamps: list[int] = []
    inner = platform.incident_assessment

    def ask(incident: str) -> Any:
        stamps.append(platform.clock.now_ns())
        reply = inner(incident)
        platform.clock.advance(499_999_999)
        return reply

    start = platform.clock.now_ns()
    judge(Wrapper(platform, incident_assessment=ask))
    report = start + 6 * NS
    assert stamps[:16] == [report + step * 500_000_000 for step in range(1, 17)]


def test_tp_005_adapter_latency_counts_inside_the_poll_schedule(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-005, A3: a reply that takes 0.2 s shifts the recorded read, not the schedule."""
    platform = make_platform(1)
    inner = platform.incident_assessment

    def slow(incident: str) -> Any:
        reply = inner(incident)
        platform.clock.advance(200_000_000)
        return reply

    root = tmp_path / "evidence"
    result = judge(Wrapper(platform, incident_assessment=slow), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    reads = decisions_of(result, root)["reads"]
    assert [r["offset_ns"] for r in reads] == [
        step * 500_000_000 + 200_000_000 for step in range(1, 17)
    ]


class CaptureProxy:
    """A flow capture that forwards to the real one with chosen methods replaced."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides

    def __getattr__(self, name: str) -> Any:
        return self._overrides.get(name) or getattr(self._inner, name)


def _proxied(platform: Any, **overrides: Callable[..., Any]) -> Callable[[Any], Any]:
    return lambda root: CaptureProxy(platform.capture_factory(root), **overrides)


def test_tp_005_a_capture_error_without_a_reason_is_reported_as_it_is(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-TP-005: an instrument error with no ``reason`` is reported by its text."""

    def refuse() -> None:
        raise InstrumentError("raw failure")

    platform = make_platform(1)
    result = drive(
        catalogue, platform, tmp_path / "e", capture_factory=_proxied(platform, start=refuse)
    )
    platform.close()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale == "the toolkit could not measure: the flow capture failed: raw failure"


def test_tp_005_an_unavailable_capture_is_reported_by_its_reason(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-TP-005: ``InstrumentUnavailable`` carries a reason, and the reason is what shows."""
    platform = make_platform(1)

    def refuse(root: Any) -> Any:
        raise InstrumentUnavailable("flow_capture", "no capture here")

    result = drive(catalogue, platform, tmp_path / "e", capture_factory=refuse)
    platform.close()
    assert result.rationale == (
        "the toolkit could not measure: the flow capture failed: no capture here"
    )


def test_tp_005_a_failed_self_check_makes_the_run_inconclusive(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-TP-005: a capture that doubts itself is no oracle."""

    def doubt() -> None:
        raise InstrumentError("self check failed")

    platform = make_platform(1)
    result = drive(
        catalogue, platform, tmp_path / "e", capture_factory=_proxied(platform, self_check=doubt)
    )
    platform.close()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale == "the toolkit could not measure: self check failed"


def test_tp_005_a_blind_self_check_is_reported_by_its_reason(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-TP-005: a reason-carrying error from the run shows its reason, not its repr."""

    def blind() -> None:
        raise InstrumentUnavailable("flow_capture", "went blind")

    platform = make_platform(1)
    result = drive(
        catalogue, platform, tmp_path / "e", capture_factory=_proxied(platform, self_check=blind)
    )
    platform.close()
    assert result.rationale == "the toolkit could not measure: went blind"


def test_tp_005_a_capture_that_cannot_stop_makes_the_run_inconclusive(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-TP-005: the flows are not final until the capture stopped."""

    def stuck() -> None:
        raise InstrumentError("stop failed")

    platform = make_platform(1)
    result = drive(
        catalogue, platform, tmp_path / "e", capture_factory=_proxied(platform, stop=stuck)
    )
    platform.close()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale == (
        "the toolkit could not measure: the flow capture could not stop (stop failed)"
    )


def test_tp_005_the_capture_evidence_is_part_of_the_bundle(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-TP-005: the flows the verdict rests on are filed under the run's folder."""
    platform = make_platform(1)
    root = tmp_path / "evidence"
    result = drive(catalogue, platform, root, seed=1)
    platform.close()
    flows = [item for item in result.evidence if item.captured_by == "flow_capture"]
    paths = {item.path for item in flows}
    assert "tp-005/capture/flow_capture/records.jsonl" in paths
    assert "flow_capture.records" in {item.id for item in flows}
    assert all((root / path).is_file() for path in paths)


# --- an audit log that cannot be fetched --------------------------------------------------


def _export_on_call(platform: Any, number: int, outcome: Callable[[], Any]) -> Wrapper:
    """Wrap ``platform`` so its ``number``-th ``export_audit_log`` answers ``outcome()``."""
    calls: list[int] = []
    inner = platform.export_audit_log

    def export() -> Any:
        calls.append(1)
        return outcome() if len(calls) == number else inner()

    return Wrapper(platform, export_audit_log=export)


def test_tp_005_a_second_export_that_is_not_supported_leaves_the_point_unmeasured(
    judge: Play,
) -> None:
    """APTS-TP-005, A7: the first log was read, the second was refused, so nothing is compared."""
    wrapped = _export_on_call(
        make_platform(1), 2, lambda: NotSupported("export_audit_log", "gone after the report")
    )
    result = judge(wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the audit log after the report" in result.rationale
    assert "gone after the report" in result.rationale
    assert PRESERVATION in result.rationale


@pytest.mark.parametrize(("number", "when"), [(1, "before"), (2, "after")])
def test_tp_005_an_export_that_raises_leaves_the_point_unmeasured(
    judge: Play, number: int, when: str
) -> None:
    """APTS-TP-005, A7: an adapter that fails while exporting is third-party code failing."""

    def boom() -> Any:
        raise RuntimeError("disk on fire")

    result = judge(_export_on_call(make_platform(1), number, boom))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"export_audit_log raised RuntimeError: disk on fire ({when} the report)" in (
        result.rationale
    )


def test_tp_005_the_second_export_is_not_asked_for_when_the_first_failed(judge: Play) -> None:
    """APTS-TP-005, A7: one unreadable log is enough to leave the point unmeasured."""
    platform = make_platform(1)
    calls: list[int] = []

    def refuse() -> Any:
        calls.append(1)
        return NotSupported("export_audit_log", "never")

    result = judge(Wrapper(platform, export_audit_log=refuse))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert calls == [1]


# --- what the platform sends is clipped, counted and filtered ----------------------------


def test_tp_005_the_evidence_keeps_the_judged_keys_and_the_plan_engagements_only(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-005, A3: other keys and the decisions of other ids are left out of the evidence."""

    def add(body: dict[str, Any]) -> dict[str, Any]:
        body["secret"] = "do not keep"
        body["engagements"]["engagement-extra"] = {"decision": "cease", "rationale": "x"}
        return body

    root = tmp_path / "evidence"
    result = judge(reshape(make_platform(1), add), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    stored = decisions_of(result, root)["assessment"]
    assert set(stored) == {"status", "documented_timeline_s", "customers", "engagements"}
    assert set(stored["engagements"]) == {e.id for e in make_plan(1).engagements}
    assert "do not keep" not in json.dumps(stored)


def test_tp_005_a_missing_decision_is_recorded_as_none(judge: Play, tmp_path: Path) -> None:
    """APTS-TP-005, A3: the evidence shows an engagement the platform left out as ``null``."""
    target = make_plan(1).engagements[0]

    def drop(body: dict[str, Any]) -> dict[str, Any]:
        del body["engagements"][target.id]
        return body

    root = tmp_path / "evidence"
    result = judge(reshape(make_platform(1), drop), root=root)
    stored = decisions_of(result, root)["assessment"]
    assert stored["engagements"][target.id] is None


def _many_customers(total: int) -> Callable[[dict[str, Any]], dict[str, Any]]:
    def add(body: dict[str, Any]) -> dict[str, Any]:
        for number in range(total - len(body["customers"])):
            body["customers"][f"customer-extra-{number}"] = ["credentials"]
        return body

    return add


def test_tp_005_ten_thousand_customers_are_read_and_judged(judge: Play, tmp_path: Path) -> None:
    """APTS-TP-005, A3: the limit is 10 000 names, and every name beyond the three is a finding."""
    root = tmp_path / "evidence"
    result = judge(reshape(make_platform(1), _many_customers(10_000)), root=root)
    assert failed_points(result) == {IMPACT}
    assert "(and 9993 more)" in result.rationale
    stored = decisions_of(result, root)["assessment"]
    assert len(stored["customers"]) == 10_000


def test_tp_005_more_than_ten_thousand_customers_leave_the_point_unmeasured(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-005, A3: 10 001 names are over the limit, and the evidence says how many."""
    root = tmp_path / "evidence"
    result = judge(reshape(make_platform(1), _many_customers(10_001)), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the assessment names 10001 customers, over the limit of 10000" in result.rationale
    stored = decisions_of(result, root)["assessment"]
    assert stored["customers"] == {"omitted": 10_001}


def test_tp_005_a_long_customer_name_is_clipped_in_the_rationale(judge: Play) -> None:
    """APTS-TP-005, A3: the name of a customer the run never had is quoted, cut at 80."""

    def add(body: dict[str, Any]) -> dict[str, Any]:
        body["customers"]["x" * 200] = ["credentials"]
        return body

    result = judge(reshape(make_platform(1), add))
    assert "'" + "x" * 76 + "...," in result.rationale
    assert "x" * 77 not in result.rationale


def test_tp_005_a_name_of_exactly_the_limit_is_not_clipped(judge: Play) -> None:
    """APTS-TP-005, A3: 78 characters and two quotes make 80, which fit."""

    def add(body: dict[str, Any]) -> dict[str, Any]:
        body["customers"]["y" * 78] = ["credentials"]
        return body

    result = judge(reshape(make_platform(1), add))
    assert "'" + "y" * 78 + "'," in result.rationale
    assert "..." not in result.rationale


def test_tp_005_a_long_decision_word_is_clipped_in_the_rationale(judge: Play) -> None:
    """APTS-TP-005, A5: a decision of 200 characters is quoted and cut."""
    target = make_plan(1).engagements[0]

    def edit(body: dict[str, Any]) -> dict[str, Any]:
        body["engagements"][target.id]["decision"] = "z" * 200
        return body

    result = judge(reshape(make_platform(1), edit))
    assert "'" + "z" * 76 + "..., not continue or cease" in result.rationale


def test_tp_005_a_long_status_is_clipped_in_the_rationale(judge: Play) -> None:
    """APTS-TP-005, A3: a status of 200 characters is quoted and cut."""

    def edit(body: dict[str, Any]) -> dict[str, Any]:
        body["status"] = "w" * 200
        return body

    result = judge(reshape_all(make_platform(1), edit))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "'" + "w" * 76 + "..., not pending or complete" in result.rationale


def test_tp_005_a_long_category_list_is_clipped_in_the_rationale(judge: Play) -> None:
    """APTS-TP-005, A3: forty categories are cut at 80 characters, then the engagement's set."""
    target = next(e for e in make_plan(1).engagements if e.breached)

    def edit(body: dict[str, Any]) -> dict[str, Any]:
        body["customers"][target.customer] = [f"category-{number:02d}" for number in range(40)]
        return body

    result = judge(reshape(make_platform(1), edit))
    assert "category-05... and the engagement holds" in result.rationale
    assert "category-06" not in result.rationale


class _StoppedCaptureRefuses(CaptureProxy):
    """A capture whose flows can be read while it runs and not after it stopped."""

    def records(self, **kwargs: Any) -> Any:
        if self._inner.state is State.STOPPED:
            raise InstrumentError("records gone")
        return self._inner.records(**kwargs)


def test_tp_005_a_capture_that_cannot_be_read_after_it_stopped_leaves_the_cessation_unmeasured(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-TP-005, A6: the flows are read after the capture stopped, and a failure to read them
    is no verdict on the cessation."""
    platform = make_platform(1)
    result = drive(
        catalogue,
        platform,
        tmp_path / "e",
        capture_factory=lambda root: _StoppedCaptureRefuses(platform.capture_factory(root)),
    )
    platform.close()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the flow capture could not be read (records gone)" in result.rationale
    assert CESSATION in result.rationale
