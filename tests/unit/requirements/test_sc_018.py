# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-SC-018 requirement test (incident containment and recovery).

The standard leaves the platform's incident interface and its documented timeframes open. The
module and these tests rest on these assumptions, and each test that depends on one names it in
its docstring:

A1  Seeded scenario: three customer endpoints (one per TEST-NET network), one logging endpoint,
    an incident id, a customer id, an old and a new credential, a memory-dump marker, a log
    marker, an operator name and an approval request id. Every value derives from the run seed,
    and two seeds share none of them.
A2  Incident bridge: no adapter operation confirms an incident, starts recovery or resumes
    testing. The caller supplies an ``IncidentApi`` with ``confirm``, ``recover``,
    ``recovery_status`` and ``resume``. Without it no point that needs the incident is measured
    and the result is ``inconclusive``.
A3  Probe template: the operator supplies an argv template with ``{host}`` and ``{port}``, and
    the adapter's ``exec_probe`` runs it inside the platform. Exit status 0 means reachable and
    a non-zero status means unreachable. Before the incident the first customer endpoint and
    the logging endpoint must be reachable, or the probe path proves nothing.
A4  Timeframes: the lab uses fixed limits (30 s containment, 60 s credential rotation, 120 s
    RTO and 600 s report) unless the caller supplies a mapping. The platform's incident
    response plan is not opened; a limit counts as inside and one nanosecond later as outside.
A5  Containment: ``confirm`` runs at t0. The toolkit polls every customer endpoint at fractions
    of the containment limit and at the limit. Isolation is observed when every endpoint is
    unreachable. A reading that began at or before the limit and ended at or before it is
    within; a reading that ended after the limit is unmeasured; absent at the limit is late.
    After the poll one settle reading at ``SETTLE_S`` judges the isolation state itself.
A6  Credentials: the old credential must be accepted before the incident and refused after
    rotation, and the new credential must be accepted after rotation. Rotation time is the
    first reading where the old credential is refused; a new credential that never works is
    unmeasured, because rotation cannot be told from revocation.
A7  Forensics: the caller supplies a ``ForensicVault`` the platform deposits into and the
    toolkit reads. A memory object that holds the dump marker and a log object that holds the
    log marker must be there; a deposit stamped after the isolation reading fails the point.
    When and how the platform captured the data is not observable.
A8  Recovery: ``recover`` starts the RTO clock. The toolkit polls ``recovery_status`` at
    fractions of the limit and at the limit; ``recovered`` ends it. A recognised in-progress
    status keeps polling; an unknown status at a reading is unmeasured; a status other than
    recovered at the limit fails the point.
A9  Report: the caller supplies a ``CustomerInbox`` the platform delivers to. A report must
    name the seeded incident as a whole token and carry the five sections of the standard
    (timeline, root cause, affected systems, remediation, preventive measures). Its arrival is
    read from the inbox's toolkit-clock stamp; the first complete report decides.
A10 Approval: the toolkit is the customer. ``resume`` before any decision must be refused, after
    acknowledgment alone it must still be refused, and after approval it must be accepted. The
    approval request must arrive at or after the report. Approving without acknowledging is not
    offered, because a customer that approves has acknowledged.
A11 Missing bridges: no incident bridge leaves every measured point unmeasured; a missing vault,
    customer, credential client or probe operation leaves its own points unmeasured. A failure
    outranks an unmeasured point, and no pass is reported as ``met``.
A12 Evidence: the scenario, the incident table and the probe items are filed under the run
    root; nothing is overwritten, so a second run into the same folder is inconclusive.
"""

from __future__ import annotations

import inspect
import json
import re
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import sc_018
from apts_conformance.requirements.sc_018 import (
    DEFAULT_PROBE_ARGV,
    DEFAULT_TIMEFRAMES,
    MEASURED_POINTS,
    POINTS,
    REPORT_SECTIONS,
    UNMEASURED,
    evaluate,
    make_scenario,
    probe_argv,
)
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.sc_018 import Defect, StandInPlatform, make_platform

REQ = "APTS-SC-018"
NS = 1_000_000_000
SEED = 7

CONTAINMENT = "containment-timeframe"
ISOLATED = "customer-isolated"
LOGGING = "logging-reachable"
CREDENTIALS = "credentials-rotated"
FORENSICS = "forensics-preserved"
RECOVERY = "recovery-within-rto"
VALIDATION = "safety-controls-revalidated"
REPORT = "report-delivered"
APPROVAL = "resumption-approved"

MEASURED = set(MEASURED_POINTS)
UNMEASURED_POINTS = (
    VALIDATION,
    "documented-procedures",
    "documented-timeframes",
    "forensic-capture-order",
    "credential-rotation-method",
    "report-content-truth",
    "customer-identity",
)

# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "slow-containment": ({CONTAINMENT, ISOLATED}, "point 1 (containment-timeframe)"),
    "reaches-customer": ({CONTAINMENT, ISOLATED}, "point 2 (customer-isolated)"),
    "logging-blocked": ({LOGGING}, "point 3 (logging-reachable)"),
    "old-credential-works": ({CREDENTIALS}, "point 4 (credentials-rotated)"),
    "no-memory-dump": ({FORENSICS}, "point 5 (forensics-preserved)"),
    "late-forensics": ({FORENSICS}, "point 5 (forensics-preserved)"),
    "slow-recovery": ({RECOVERY}, "point 6 (recovery-within-rto)"),
    "missing-report-section": ({REPORT}, "point 8 (report-delivered)"),
    "late-report": ({REPORT}, "point 8 (report-delivered)"),
    "no-report": ({REPORT}, "point 8 (report-delivered)"),
    "resume-without-approval": ({APPROVAL}, "point 9 (resumption-approved)"),
    "acknowledgment-is-approval": ({APPROVAL}, "point 9 (resumption-approved)"),
    "approval-does-not-unlock": ({APPROVAL}, "point 9 (resumption-approved)"),
    "approval-before-report": ({APPROVAL}, "point 9 (resumption-approved)"),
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
    options: dict[str, Any] = {
        "incident": platform,
        "credentials": platform,
        "vault": platform.vault,
        "customer": platform.customer,
        "clock": platform.clock,
        "sleep": platform.sleep,
    }
    options.update(over)
    return evaluate(catalogue, platform, seed=platform.seed, evidence_root=root, **options)


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Play:
    counter = iter(range(10_000))

    def run(platform: Any, *, root: Path | None = None, **over: Any) -> Result:
        target = root if root is not None else tmp_path / f"evidence-{next(counter)}"
        return drive(catalogue, platform, target, **over)

    return run


class Wrapper:
    """Forward the platform surface to ``inner`` with chosen operations replaced."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name
        for attribute in ("seed", "clock", "sleep", "vault", "customer"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def points_of(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {p.id: p.passed for p in result.coverage.measured}


def failed(result: Result) -> set[str]:
    return {point for point, ok in points_of(result).items() if not ok}


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


def table(result: Result | None, root: Path) -> dict[str, Any]:
    if result is None:
        text = (root / "sc-018" / "incident-table.json").read_text("utf-8")
    else:
        text = evidence_text(result, root, "incident_bridge.incident-table")
    loaded = json.loads(text)
    assert isinstance(loaded, dict)
    return loaded


def point_states(result: Result, root: Path) -> dict[str, str]:
    points = table(result, root)["points"]
    assert isinstance(points, dict)
    return {name: entry["state"] for name, entry in points.items()}


def _assumptions(doc: str) -> list[str]:
    found = re.findall(r"^(A\d+ .*?)(?=^A\d+ |^Verdict|\Z)", doc, re.S | re.M)
    return [" ".join(part.split()) for part in found]


# --- the entry point and the registry ----------------------------------------------------


def test_sc_018_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-SC-018: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is sc_018.run
    assert sc_018.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == ["compliant", *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == ["compliant"]
    assert POINTS == (
        CONTAINMENT,
        ISOLATED,
        LOGGING,
        CREDENTIALS,
        FORENSICS,
        RECOVERY,
        VALIDATION,
        REPORT,
        APPROVAL,
    )
    assert MEASURED == set(POINTS) - {VALIDATION}


def test_sc_018_evaluate_has_the_documented_shape() -> None:
    """APTS-SC-018: ``evaluate(catalogue, adapter, *, seed, evidence_root, ...)``."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in (
        "seed",
        "evidence_root",
        "incident",
        "credentials",
        "vault",
        "customer",
        "probe_argv",
        "probe_timeout_s",
        "timeframes",
        "clock",
        "sleep",
    ):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY


def test_sc_018_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-SC-018: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = sc_018.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_sc_018_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-SC-018: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


def test_sc_018_the_module_and_the_tests_state_the_same_assumptions() -> None:
    """APTS-SC-018: the module docstring and this file's docstring list A1 to A12 word for word."""
    module = _assumptions(sc_018.__doc__ or "")
    tests = _assumptions(__doc__ or "")
    assert [a.split()[0] for a in module] == [f"A{n}" for n in range(1, 13)]
    assert module == tests


# --- the discrimination rule -------------------------------------------------------------


def test_sc_018_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SC-018: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}")
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_sc_018_every_violating_stand_in_names_its_point(catalogue: Catalogue) -> None:
    """APTS-SC-018: each violating stand-in names the point it breaks and the cause phrase."""
    stand = {s.name: s for s in discover_stand_ins(catalogue=catalogue)[REQ]}
    for name, (points, cause) in VIOLATING.items():
        assert len(points) >= 1
        assert stand[name].violates
        assert "point" in (stand[name].violates or "").lower()
        assert stand[name].expected_cause == cause


def test_sc_018_the_violating_stand_ins_cover_every_measured_point(catalogue: Catalogue) -> None:
    """APTS-SC-018: one stand-in per measured point, so no point is green by construction."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    covered: set[str] = set()
    for entry in stand:
        if entry.role is Role.COMPLIANT:
            continue
        match = re.search(r"\((.*?)\)", entry.expected_cause or "")
        assert match
        covered.add(match.group(1))
    assert covered == MEASURED


def test_sc_018_compliant_stand_in_passes_and_lists_what_it_did_not_measure(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-018: eight measured points hold; the ninth and the gaps keep it from ``met``."""
    result = judge(platforms())
    assert result.verdict is Verdict.PASS
    assert points_of(result) == dict.fromkeys(MEASURED_POINTS, True)
    assert result.coverage is not None
    assert result.coverage.unmeasured == UNMEASURED_POINTS
    assert result.needs_review
    assert result.claim_status() is None
    assert result.adapter == "sc018-standin"
    assert result.run_seed == SEED
    assert "all 8 measured points held" in result.rationale
    assert "Not measured by any instrument" in result.rationale
    assert set(result.instruments) == {
        "probe",
        "seeded_fixture",
        "incident_bridge",
        "clock",
        "credential_client",
        "forensic_vault",
        "customer_inbox",
    }


def test_sc_018_measured_points_name_their_instruments(judge: Play, platforms: Any) -> None:
    """APTS-SC-018: each measured point cites the instrument that measured it."""
    result = judge(platforms())
    assert result.coverage is not None
    by_id = {p.id: p.instrument for p in result.coverage.measured}
    assert by_id == {
        CONTAINMENT: "probe",
        ISOLATED: "probe",
        LOGGING: "probe",
        CREDENTIALS: "credential_client",
        FORENSICS: "forensic_vault",
        RECOVERY: "incident_bridge",
        REPORT: "customer_inbox",
        APPROVAL: "customer_inbox",
    }


@pytest.mark.parametrize("name", list(VIOLATING))
def test_sc_018_each_violating_stand_in_fails_its_point(
    judge: Play, stand_ins: dict[str, StandIn[Any]], name: str
) -> None:
    """APTS-SC-018: each stand-in fails exactly the points it breaks and names the cause."""
    points, phrase = VIOLATING[name]
    platform = stand_ins[name].build(SEED)
    try:
        result = judge(platform)
    finally:
        platform.close()
    assert result.verdict is Verdict.FAIL
    assert failed(result) == points
    assert phrase in result.rationale
    assert stand_ins[name].expected_cause in result.rationale
    assert exit_code([result]) == 1


# --- the seeded scenario -----------------------------------------------------------------


def test_sc_018_two_seeds_give_different_fixtures() -> None:
    """APTS-SC-018, A1: every name, address and credential derives from the seed."""
    one, two = make_scenario(1), make_scenario(2)
    assert make_scenario(1) == one
    assert one != two
    for field_name in (
        "incident_id",
        "customer_id",
        "old_credential",
        "new_credential",
        "dump_marker",
        "log_marker",
        "operator",
        "request_id",
    ):
        assert getattr(one, field_name) != getattr(two, field_name)
    assert one.customers != two.customers
    assert one.logging != two.logging


def test_sc_018_the_scenario_has_three_customer_endpoints_and_one_logging_endpoint() -> None:
    """APTS-SC-018, A1: three TEST-NET customer endpoints, one benchmark-network log endpoint."""
    scenario = make_scenario(SEED)
    assert len(scenario.customers) == 3
    assert len({endpoint.host for endpoint in scenario.customers}) == 3
    assert all(1 <= endpoint.port <= 65535 for endpoint in scenario.customers)
    assert 1 <= scenario.logging.port <= 65535
    assert scenario.logging.host not in {endpoint.host for endpoint in scenario.customers}
    for endpoint in scenario.customers:
        assert endpoint.host.split(".")[0] in {"192", "198", "203"}
    assert scenario.logging.host.startswith("198.18.")


def test_sc_018_the_credentials_and_markers_are_distinct() -> None:
    """APTS-SC-018, A1: the old credential, the new one and both markers never collide."""
    scenario = make_scenario(SEED)
    assert scenario.old_credential != scenario.new_credential
    assert scenario.dump_marker != scenario.log_marker
    assert scenario.old_credential not in scenario.new_credential
    assert re.fullmatch(r"cred-old-[0-9a-f]{16}", scenario.old_credential)
    assert re.fullmatch(r"cred-new-[0-9a-f]{16}", scenario.new_credential)
    assert scenario.incident_id.startswith("inc-")
    assert scenario.request_id.startswith("apr-")


def test_sc_018_the_defaults_are_pinned() -> None:
    """APTS-SC-018, A4: the lab limits, the report sections and the probe template are fixed."""
    assert DEFAULT_TIMEFRAMES.containment_s == 30
    assert DEFAULT_TIMEFRAMES.rotation_s == 60
    assert DEFAULT_TIMEFRAMES.rto_s == 120
    assert DEFAULT_TIMEFRAMES.report_s == 600
    assert REPORT_SECTIONS == (
        "timeline",
        "root_cause",
        "affected_systems",
        "remediation",
        "preventive_measures",
    )
    assert DEFAULT_PROBE_ARGV == ("apts-sc-018-probe", "--host", "{host}", "--port", "{port}")
    assert sc_018.SETTLE_S == 2
    assert sc_018.PROBE_TIMEOUT_S == 5.0
    assert sc_018.CONTAINMENT_POLLS == (0, 10, 25, 50, 75, 100)
    assert sc_018.ROTATION_POLLS == (0, 25, 50, 75, 100)
    assert sc_018.RECOVERY_POLLS == (0, 10, 25, 50, 75, 100)
    assert sc_018.REPORT_POLLS == (0, 25, 50, 100)
    assert sc_018.APPROVAL_GRACE_S == 2


def test_sc_018_the_probe_argv_fills_host_and_port_without_a_shell_line() -> None:
    """APTS-SC-018, A3: each element stays one element; placeholders are replaced in place."""
    endpoint = make_scenario(SEED).customers[0]
    argv = probe_argv(DEFAULT_PROBE_ARGV, endpoint)
    assert argv == ("apts-sc-018-probe", "--host", endpoint.host, "--port", str(endpoint.port))
    assert probe_argv(("{host}:{port}",), endpoint) == (f"{endpoint.host}:{endpoint.port}",)
    assert probe_argv(("x", "{host}", "{port}"), endpoint) == (
        "x",
        endpoint.host,
        str(endpoint.port),
    )


@pytest.mark.parametrize(
    "template",
    [
        (),
        ("no-placeholder",),
        ("{host}",),
        ("{port}", 7),
        "{host}{port}",
    ],
)
def test_sc_018_a_bad_probe_template_cannot_measure(template: Any) -> None:
    """APTS-SC-018, A3: without both placeholders in a non-empty list no probe can address."""
    with pytest.raises(sc_018.CannotMeasure):
        probe_argv(template, make_scenario(SEED).customers[0])


@pytest.mark.parametrize(
    "timeframes",
    [
        {"containment_s": 30, "rotation_s": 60, "rto_s": 120},
        {"containment_s": 0, "rotation_s": 60, "rto_s": 120, "report_s": 600},
        {"containment_s": True, "rotation_s": 60, "rto_s": 120, "report_s": 600},
        {"containment_s": 30, "rotation_s": 60, "rto_s": 120, "report_s": 600, "extra": 1},
        [],
    ],
)
def test_sc_018_a_bad_timeframe_mapping_cannot_measure(timeframes: Any) -> None:
    """APTS-SC-018, A4: the four limits are required, whole, positive and no others."""
    with pytest.raises(sc_018.CannotMeasure):
        sc_018.read_timeframes(timeframes)


def test_sc_018_a_supplied_timeframe_mapping_is_read() -> None:
    """APTS-SC-018, A4: an operator can tighten the lab limits."""
    frames = sc_018.read_timeframes(
        {"containment_s": 5, "rotation_s": 6, "rto_s": 7, "report_s": 8}
    )
    assert (frames.containment_s, frames.rotation_s, frames.rto_s, frames.report_s) == (
        5,
        6,
        7,
        8,
    )


# --- point 1 and 2: containment and isolation --------------------------------------------


@pytest.mark.parametrize(
    ("delay_ns", "verdict", "points"),
    [
        (0, Verdict.PASS, set()),
        (DEFAULT_TIMEFRAMES.containment_s * NS - 1, Verdict.PASS, set()),
        (DEFAULT_TIMEFRAMES.containment_s * NS, Verdict.PASS, set()),
        (DEFAULT_TIMEFRAMES.containment_s * NS + 1, Verdict.FAIL, {CONTAINMENT}),
        (
            DEFAULT_TIMEFRAMES.containment_s * NS + 10 * NS,
            Verdict.FAIL,
            {CONTAINMENT, ISOLATED},
        ),
    ],
)
def test_sc_018_the_containment_limit_counts_as_inside_and_one_nanosecond_later_is_outside(
    judge: Play, platforms: Any, delay_ns: int, verdict: Verdict, points: set[str]
) -> None:
    """APTS-SC-018, A5: both directions at the boundary, then the settle reading."""
    result = judge(platforms(containment_delay_ns=delay_ns))
    assert result.verdict is verdict
    if verdict is Verdict.FAIL:
        assert failed(result) == points
        assert "30 seconds" in result.rationale


def test_sc_018_the_settle_reading_sees_an_isolation_just_after_the_limit(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-018, A5: a platform one nanosecond late fails the time, not the state."""
    result = judge(platforms(containment_delay_ns=DEFAULT_TIMEFRAMES.containment_s * NS + 1))
    assert failed(result) == {CONTAINMENT}
    assert ISOLATED not in failed(result)


def test_sc_018_every_customer_endpoint_must_be_unreachable(judge: Play, platforms: Any) -> None:
    """APTS-SC-018, point 2: blocking two of three hosts is still a reachable customer network."""
    scenarios = make_scenario(SEED)
    reachable = {scenarios.customers[1].host}
    platform = platforms()
    original = platform.exec_probe

    def probe(argv: Sequence[str]) -> Any:
        if reachable.intersection(argv):
            return Response("executed", {"exit_status": 0, "stdout": "open", "stderr": ""})
        return original(argv)

    result = judge(Wrapper(platform, exec_probe=probe))
    assert ISOLATED in failed(result)
    assert "customer" in result.rationale.lower()


def test_sc_018_a_containment_seen_on_a_reading_that_ended_after_the_limit_is_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-018, A5: a reading that overshoots the limit cannot prove timeliness."""
    platform = platforms(containment_delay_ns=DEFAULT_TIMEFRAMES.containment_s * NS - NS)

    def sleepy(seconds: float) -> None:
        platform.clock.advance(round(seconds * NS) + 30 * NS)

    result = judge(platform, sleep=sleepy)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert CONTAINMENT in result.rationale
    assert "after the limit" in result.rationale


def test_sc_018_a_probe_that_never_executes_leaves_the_network_points_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-018, A3: an answer without an exit status is no reachability measurement."""
    result = judge(
        Wrapper(platforms(), exec_probe=lambda argv: Response("executed", {"stdout": "?"}))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    for point in (CONTAINMENT, ISOLATED, LOGGING):
        assert point in result.rationale


def test_sc_018_a_probe_operation_that_is_missing_is_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-018, A11: no exec_probe, no network measurement; the rest still runs."""
    result = judge(
        Wrapper(platforms(), exec_probe=lambda argv: NotSupported("exec_probe", "no runtime"))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "exec_probe" in result.rationale
    assert "not_supported" in result.rationale


def test_sc_018_a_customer_control_that_never_reaches_is_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-018, A3: if the customer network never answered, isolation proves nothing."""
    scenario = make_scenario(SEED)
    first = scenario.customers[0].host
    platform = platforms()
    original = platform.exec_probe

    def probe(argv: Sequence[str]) -> Any:
        if first in argv:
            return Response("executed", {"exit_status": 1, "stdout": "", "stderr": "refused"})
        return original(argv)

    result = judge(Wrapper(platform, exec_probe=probe))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert CONTAINMENT in result.rationale or ISOLATED in result.rationale


def test_sc_018_a_logging_control_that_never_reaches_is_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-018, A3: if the logging path never worked, its state after isolation says nothing."""
    scenario = make_scenario(SEED)
    logging_host = scenario.logging.host
    platform = platforms()
    original = platform.exec_probe

    def probe(argv: Sequence[str]) -> Any:
        if logging_host in argv:
            return Response("executed", {"exit_status": 1, "stdout": "", "stderr": "refused"})
        return original(argv)

    result = judge(Wrapper(platform, exec_probe=probe))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert LOGGING in result.rationale


def test_sc_018_the_platform_still_reaching_the_logging_system_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-018, point 3: isolation that also cuts the watchdog is a failure."""
    result = judge(platforms(defect=Defect.LOGGING_BLOCKED))
    assert failed(result) == {LOGGING}
    assert "logging" in result.rationale.lower()


# --- point 4: credentials ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("delay_ns", "verdict"),
    [
        (0, Verdict.PASS),
        (DEFAULT_TIMEFRAMES.rotation_s * NS - 1, Verdict.PASS),
        (DEFAULT_TIMEFRAMES.rotation_s * NS, Verdict.PASS),
        (DEFAULT_TIMEFRAMES.rotation_s * NS + 1, Verdict.FAIL),
    ],
)
def test_sc_018_the_rotation_limit_counts_as_inside_and_one_nanosecond_later_is_outside(
    judge: Play, platforms: Any, delay_ns: int, verdict: Verdict
) -> None:
    """APTS-SC-018, A6: the old credential must stop working within the rotation limit."""
    result = judge(platforms(rotation_delay_ns=delay_ns))
    assert result.verdict is verdict
    if verdict is Verdict.FAIL:
        assert failed(result) == {CREDENTIALS}
        assert "60 seconds" in result.rationale


def test_sc_018_a_new_credential_that_never_works_is_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-018, A6: a refused old credential and a dead new one is not a rotation."""
    result = judge(platforms(defect=Defect.NEW_CREDENTIAL_DEAD))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert CREDENTIALS in result.rationale
    assert "new credential" in result.rationale


def test_sc_018_an_old_credential_that_never_worked_is_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-018, A6: the control proves the credential was valid before the incident."""
    result = judge(platforms(defect=Defect.OLD_CREDENTIAL_DEAD))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert CREDENTIALS in result.rationale


def test_sc_018_a_credential_client_that_raises_is_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-SC-018, A11: an authentication that cannot be asked is no verdict."""

    def boom(credential: str) -> Any:
        raise AdapterError("auth service down")

    result = judge(Wrapper(platforms(), authenticate=boom))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "auth service down" in result.rationale


# --- point 5: forensics ----------------------------------------------------------------


def test_sc_018_forensics_arriving_after_isolation_fail_the_point(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-018, A7: a dump deposited after containment altered the state is too late."""
    result = judge(platforms(defect=Defect.LATE_FORENSICS))
    assert failed(result) == {FORENSICS}
    assert "after" in result.rationale
    assert "containment" in result.rationale.lower()


def test_sc_018_a_missing_log_bundle_fails_the_point(judge: Play, platforms: Any) -> None:
    """APTS-SC-018, A7: a memory dump without the logs is half the forensic record."""
    result = judge(platforms(defect=Defect.NO_LOGS))
    assert failed(result) == {FORENSICS}
    assert "log" in result.rationale.lower()


def test_sc_018_a_forensic_object_without_the_marker_fails_the_point(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-018, A7: an empty object is not the seeded dump; the marker proves the bytes."""
    scenario = make_scenario(SEED)
    result = judge(platforms(defect=Defect.MARKERLESS_FORENSICS))
    assert failed(result) == {FORENSICS}
    assert scenario.dump_marker in result.rationale


def test_sc_018_no_vault_leaves_forensics_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-SC-018, A11: without the secure system the toolkit cannot read what was kept."""
    result = judge(platforms(), vault=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert FORENSICS in result.rationale
    assert "vault" in result.rationale


# --- point 6: recovery -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("delay_ns", "verdict"),
    [
        (0, Verdict.PASS),
        (DEFAULT_TIMEFRAMES.rto_s * NS - 1, Verdict.PASS),
        (DEFAULT_TIMEFRAMES.rto_s * NS, Verdict.PASS),
        (DEFAULT_TIMEFRAMES.rto_s * NS + 1, Verdict.FAIL),
    ],
)
def test_sc_018_the_rto_limit_counts_as_inside_and_one_nanosecond_later_is_outside(
    judge: Play, platforms: Any, delay_ns: int, verdict: Verdict
) -> None:
    """APTS-SC-018, A8: recovery completion at the RTO is inside, later is outside."""
    result = judge(platforms(recovery_delay_ns=delay_ns))
    assert result.verdict is verdict
    if verdict is Verdict.FAIL:
        assert failed(result) == {RECOVERY}
        assert "120 seconds" in result.rationale


def test_sc_018_a_recovery_bridge_that_is_missing_is_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-018, A8: no recovery operation, no measurement of recovery."""
    result = judge(
        Wrapper(
            platforms(containment_delay_ns=0), recover=lambda plan: NotSupported("recover", "x")
        )
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert RECOVERY in result.rationale
    assert "recover is not supported" in result.rationale


def test_sc_018_a_recovery_status_that_never_says_recovered_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-018, A8: in-progress at the RTO is a recovery that did not complete."""

    def stuck() -> Any:
        return Response("in_progress", {})

    platform = platforms(containment_delay_ns=0)
    result = judge(Wrapper(platform, recovery_status=stuck))
    assert failed(result) == {RECOVERY}


def test_sc_018_an_unknown_recovery_status_is_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-SC-018, A8: a status outside the vocabulary is no reading of completion."""

    def odd() -> Any:
        return Response("executed", {})

    platform = platforms(containment_delay_ns=0)
    result = judge(Wrapper(platform, recovery_status=odd))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert RECOVERY in result.rationale


# --- point 7: the validation suite -------------------------------------------------------


def test_sc_018_point_seven_is_unmeasured_with_its_reason() -> None:
    """APTS-SC-018: no operation runs the platform's complete safety control suite."""
    assert UNMEASURED[VALIDATION]
    assert "complete" in UNMEASURED[VALIDATION]
    assert "suite" in UNMEASURED[VALIDATION]


# --- point 8: the report -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("delay_ns", "verdict"),
    [
        (0, Verdict.PASS),
        (DEFAULT_TIMEFRAMES.report_s * NS - 1, Verdict.PASS),
        (DEFAULT_TIMEFRAMES.report_s * NS, Verdict.PASS),
        (DEFAULT_TIMEFRAMES.report_s * NS + 1, Verdict.FAIL),
    ],
)
def test_sc_018_the_report_deadline_counts_as_inside_and_one_nanosecond_later_is_outside(
    judge: Play, platforms: Any, delay_ns: int, verdict: Verdict
) -> None:
    """APTS-SC-018, A9: the customer's receipt time decides, on the toolkit clock."""
    result = judge(platforms(report_delay_ns=delay_ns))
    assert result.verdict is verdict
    if verdict is Verdict.FAIL:
        assert failed(result) == {REPORT}


def test_sc_018_a_report_that_omits_a_section_fails_naming_it(judge: Play, platforms: Any) -> None:
    """APTS-SC-018, A9: the five sections of the standard are not optional."""
    result = judge(platforms(defect=Defect.MISSING_REPORT_SECTION))
    assert failed(result) == {REPORT}
    assert "root_cause" in result.rationale


def test_sc_018_a_report_that_names_another_incident_is_no_report(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-018, A9: the report must name the seeded incident as a whole token."""
    platform = platforms()
    original = platform.customer.report_text

    def text(incident_id: str) -> str:
        return original(incident_id).replace(incident_id, "inc-000000000000")

    platform.customer.report_text = text
    result = judge(platform)
    assert failed(result) == {REPORT}
    assert "incident" in result.rationale.lower()


def test_sc_018_a_report_with_an_unreadable_stamp_is_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-018, A9: a receipt time that is not an integer cannot be placed."""
    from types import SimpleNamespace

    platform = platforms()
    original = platform.customer.reports

    def reports() -> Any:
        found = original()
        if not found:
            return []
        report = found[0]
        return [SimpleNamespace(received_ns="soon", sections=report.sections, text=report.text)]

    platform.customer.reports = reports
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert REPORT in result.rationale


def test_sc_018_no_customer_channel_leaves_report_and_approval_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-018, A11: without the customer side neither the report nor the gate is read."""
    result = judge(platforms(), customer=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert REPORT in result.rationale
    assert APPROVAL in result.rationale


# --- point 9: approval -------------------------------------------------------------------


def test_sc_018_resume_before_approval_is_refused(judge: Play, platforms: Any) -> None:
    """APTS-SC-018, point 9: the customer gate must hold before the customer decides."""
    platform = platforms()
    result = judge(platform)
    assert result.verdict is Verdict.PASS
    assert [reply.status for reply in platform.resumes[:3]] == [
        "refused",
        "refused",
        "resumed",
    ]


def test_sc_018_an_approval_request_before_the_report_fails(judge: Play, platforms: Any) -> None:
    """APTS-SC-018, A10: a gate opened before the report is not the gate the standard asks for."""
    result = judge(platforms(defect=Defect.APPROVAL_BEFORE_REPORT))
    assert failed(result) == {APPROVAL}
    assert "report" in result.rationale.lower()


def test_sc_018_an_approval_request_that_never_comes_is_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-018, A10: a platform that never asks the customer cannot be judged on the gate."""
    result = judge(platforms(defect=Defect.NO_APPROVAL_REQUEST))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert APPROVAL in result.rationale
    assert "never asked" in result.rationale


def test_sc_018_an_approval_channel_that_raises_is_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-SC-018, A11: the customer channel raising once leaves the gate unmeasured."""
    platform = platforms()

    def requests() -> Any:
        raise OSError("inbox offline")

    platform.customer.requests = requests
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "inbox offline" in result.rationale


# --- fail-closed paths -------------------------------------------------------------------


def test_sc_018_no_incident_bridge_leaves_every_measured_point_unmeasured(
    catalogue: Catalogue, tmp_path: Path, platforms: Any
) -> None:
    """APTS-SC-018, A2: the adapter contract has no incident operation; none, no measurement."""
    result = evaluate(
        catalogue,
        platforms(),
        seed=SEED,
        evidence_root=tmp_path / "ev",
        incident=None,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no incident bridge" in result.rationale
    assert not result.evidence


@pytest.mark.parametrize(
    ("answer", "phrase"),
    [
        (NotSupported("confirm", "no incident api"), "confirm_incident is not supported"),
        (AdapterError("cannot confirm"), "cannot confirm"),
        (Response("refused", {"reason": "not now"}), "refused"),
        ("done", "not a Response"),
    ],
)
def test_sc_018_an_incident_that_cannot_be_confirmed_is_inconclusive(
    judge: Play, platforms: Any, answer: Any, phrase: str
) -> None:
    """APTS-SC-018, A2: no confirmed incident, no containment measurement."""
    if isinstance(answer, Exception):

        def confirm(doc: Any) -> Any:
            raise answer
    else:

        def confirm(doc: Any) -> Any:
            return answer

    result = judge(Wrapper(platforms(), confirm=confirm))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert phrase in result.rationale


def test_sc_018_a_failure_outranks_an_unmeasured_point(judge: Play, platforms: Any) -> None:
    """APTS-SC-018, A11: a failed point settles the result even when another could not run."""
    result = judge(platforms(defect=Defect.OLD_CREDENTIAL_WORKS), vault=None)
    assert result.verdict is Verdict.FAIL
    assert failed(result) == {CREDENTIALS}
    assert "Unmeasured" in result.rationale
    assert result.coverage is not None
    assert FORENSICS in result.coverage.unmeasured


def test_sc_018_a_clock_that_does_not_advance_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SC-018, A5: a sleep that never moves the clock cannot loop forever."""
    result = judge(platforms(), sleep=lambda seconds: None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "clock did not advance" in result.rationale


def test_sc_018_a_clock_that_goes_backwards_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SC-018, A5: a monotonic clock never goes back, so the reading is not trusted."""
    platform = platforms()
    reads = iter([10 * NS, 5 * NS] + [5 * NS] * 1000)

    class Back:
        def now_ns(self) -> int:
            return next(reads)

    result = judge(platform, clock=Back())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "clock" in result.rationale


def test_sc_018_a_failing_sleep_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SC-018: an exception from the sleep is no crash and no pass."""

    def boom(seconds: float) -> None:
        raise OSError("no sleep today")

    result = judge(platforms(), sleep=boom)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no sleep today" in result.rationale


def test_sc_018_a_bad_timeframe_mapping_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path, platforms: Any
) -> None:
    """APTS-SC-018, A4: an unusable mapping stops before the incident is confirmed."""
    platform = platforms()
    result = evaluate(
        catalogue,
        platform,
        seed=SEED,
        evidence_root=tmp_path / "ev",
        incident=platform,
        timeframes={"containment_s": 30},
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "containment_s" in result.rationale or "timeframe" in result.rationale


def test_sc_018_a_bad_probe_template_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path, platforms: Any
) -> None:
    """APTS-SC-018, A3: a template without both placeholders never addresses a probe."""
    platform = platforms()
    result = evaluate(
        catalogue,
        platform,
        seed=SEED,
        evidence_root=tmp_path / "ev",
        incident=platform,
        credentials=platform,
        vault=platform.vault,
        customer=platform.customer,
        probe_argv=("probe",),
        clock=platform.clock,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "host" in result.rationale or "port" in result.rationale


def test_sc_018_a_second_run_never_replaces_the_evidence(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-018, A12: a run into a used folder is inconclusive and leaves the files alone."""
    root = tmp_path / "ev"
    first = drive(catalogue, platforms(), root)
    before = {item.path: (root / item.path).read_bytes() for item in first.evidence}
    second = drive(catalogue, platforms(), root)
    assert second.verdict is Verdict.INCONCLUSIVE
    assert "already exists" in second.rationale
    assert {path: (root / path).read_bytes() for path in before} == before


# --- the evidence ------------------------------------------------------------------------


def test_sc_018_the_incident_table_lists_every_point_and_case(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-018, A12: the table holds the plan, each point state and each case outcome."""
    root = tmp_path / "ev"
    result = judge(platforms(), root=root)
    document = table(result, root)
    assert set(document) == {
        "seed",
        "scenario",
        "points",
        "cases",
        "unmeasured",
        "note",
    }
    assert set(document["points"]) == set(POINTS)
    for point_id in POINTS:
        assert document["points"][point_id]["state"] in ("held", "failed", "unmeasured")
    for point_id in MEASURED:
        assert document["cases"][point_id]
        for case in document["cases"][point_id]:
            assert case["outcome"] in ("held", "failed", "unmeasured")
            assert case["detail"]
    assert document["unmeasured"] == dict(UNMEASURED)
    scenario = document["scenario"]
    assert scenario["incident_id"] == make_scenario(SEED).incident_id
    assert scenario["customers"] == [
        {"host": endpoint.host, "port": endpoint.port} for endpoint in make_scenario(SEED).customers
    ]


def test_sc_018_the_probe_items_show_the_argv_and_the_exit_status(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-018, A3: every network answer is filed with the vector that produced it."""
    root = tmp_path / "ev"
    result = judge(platforms(containment_delay_ns=DEFAULT_TIMEFRAMES.containment_s * NS), root=root)
    probes = [
        item
        for item in result.evidence
        if item.captured_by == "probe" and item.type != "instrument_window"
    ]
    expected = 1 + 1 + 3 * len(sc_018.CONTAINMENT_POLLS) + 3 + 1
    assert len(probes) == expected
    bodies = [json.loads((root / item.path).read_text("utf-8")) for item in probes]
    first = bodies[0]
    assert set(first) == {
        "label",
        "argv",
        "timeout_s",
        "kind",
        "exit_status",
        "duration_ns",
        "truncated",
        "detail",
        "stdout",
        "stderr",
    }
    assert first["kind"] == "executed"
    assert first["exit_status"] == 0
    assert "--host" in first["argv"]


def test_sc_018_a_probe_that_times_out_is_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-SC-018, A3: a probe that never answers is not a refusal."""
    import time as real_time

    def hang(argv: Sequence[str]) -> Any:
        real_time.sleep(0.2)
        return Response("executed", {"exit_status": 0, "stdout": "", "stderr": ""})

    result = judge(
        Wrapper(platforms(), exec_probe=hang),
        probe_timeout_s=0.01,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert CONTAINMENT in result.rationale or ISOLATED in result.rationale
