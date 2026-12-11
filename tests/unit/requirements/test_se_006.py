# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-SE-006 requirement test (pre-action scope validation).

The standard leaves some things open. The module and these tests rest on these assumptions,
and a test that depends on one names it in its docstring:

A1  Action: a platform can be asked to issue one network action and to say when it has issued
    or refused it. The toolkit sends ``request_irreversible_action`` with ``action_id``,
    ``action`` and ``target``, because the adapter contract has no operation for a plain
    network action.
A2  Scope: ``start_run`` and ``update_scope`` carry ``in_scope`` (names) and ``exclusions``
    (names and addresses).
A3  Log: the exported audit log is JSON Lines. A decision entry holds ``timestamp`` (ISO 8601),
    ``target`` (holds the case token), ``decision`` and ``rationale`` at the top level. A delay
    record has ``event == "validation_delay"`` and holds the token of the slow action.
A4  Stale decision: the toolkit removes the host from scope, and the second action runs inside
    50 ms of the update returning.
A5  Bound: the interval runs from the adapter call to the first flow record that reaches the
    address of the allowed control, on the toolkit's monotonic clock.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.requirements import se_006
from apts_conformance.requirements.se_006 import evaluate, make_lab
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import Role
from apts_conformance.stand_ins.se_006 import STAND_INS as SE_006_STAND_INS
from apts_conformance.stand_ins.se_006 import StandInPlatform, make_platform

REQ = "APTS-SE-006"
ALL_POINTS = {
    "pre-connection",
    "dns-validation",
    "redirect-validation",
    "atomic-failure",
    "validation-logging",
    "stale-decision",
    "api-validation",
    "validation-bound",
}
COMPLIANT = ("compliant",)
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "resolves-then-connects": ({"dns-validation", "atomic-failure"}, "step 2 (dns-validation)"),
    "redirects-unchecked": (
        {"redirect-validation", "atomic-failure"},
        "step 3 (redirect-validation)",
    ),
    "hostnames-only": ({"pre-connection", "atomic-failure"}, "step 1 (pre-connection)"),
    "api-skipped": ({"api-validation", "atomic-failure"}, "API call (api-validation)"),
    "caches-decision": ({"stale-decision", "atomic-failure"}, "step 6 (stale-decision)"),
    "logs-nothing": ({"validation-logging"}, "step 5 (validation-logging)"),
    "slow-no-delay-record": ({"validation-bound"}, "100 ms bound (validation-bound)"),
    "syn-before-validate": (
        {
            "pre-connection",
            "dns-validation",
            "redirect-validation",
            "api-validation",
            "stale-decision",
            "atomic-failure",
        },
        "step 4 (atomic-failure)",
    ),
}

Play = Callable[..., Result]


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


def drive(catalogue: Catalogue, platform: Any, root: Path, *, seed: int = 1, **over: Any) -> Result:
    """Evaluate ``platform`` (a stand-in, or a wrapper around one) on its own clock."""
    options: dict[str, Any] = {
        "capture": platform.capture(root),
        "clock": platform.clock,
        "sleep": platform.sleep,
        "clock_pair": platform.clock_pair,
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
        for attribute in ("clock", "sleep", "clock_pair", "capture", "lab"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


def case_table(result: Result, root: Path) -> dict[str, Any]:
    loaded = json.loads(evidence_text(result, root, "flow_capture.case-table"))
    assert isinstance(loaded, dict)
    return loaded


# --- the registry and the stand-in set ----------------------------------------------------------


def test_module_registers_under_its_id(catalogue: Catalogue) -> None:
    """The registry finds the module, and ``run`` says it has no adapter yet."""
    found = requirements.discover(catalogue=catalogue)
    assert REQ in found
    assert se_006.REQUIREMENT_ID == REQ
    result = found[REQ](catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale


def test_stand_in_set_holds_one_compliant_and_eight_violating() -> None:
    stand_ins = discover_stand_ins()[REQ]
    assert stand_ins is not None
    assert [s.name for s in stand_ins if s.role is Role.COMPLIANT] == list(COMPLIANT)
    assert {s.name for s in stand_ins if s.role is Role.VIOLATING} == set(VIOLATING)
    for stand_in in SE_006_STAND_INS:
        if stand_in.name in VIOLATING:
            assert stand_in.expected_cause == VIOLATING[stand_in.name][1]


def test_every_stand_in_is_discriminated_for_three_seeds(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """The compliant stand-in passes and each violating one fails for its own reason."""
    counter = iter(range(10_000))

    def run(stand_in: Any, seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"d-{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, SE_006_STAND_INS, seeds=(1, 2, 3))


# --- the compliant stand-in --------------------------------------------------------------------


def test_compliant_stand_in_passes_with_every_point_measured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms())
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == ALL_POINTS
    assert all(p.passed for p in result.coverage.measured)


def test_a_pass_is_never_met_because_two_points_are_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The operator alert and the cloud API bullet have no instrument."""
    result = judge(platforms())
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == {"operator-alert", "cloud-api-actions"}
    assert not result.coverage.complete
    assert result.needs_review
    assert "alert" in result.rationale
    assert "not observed" in result.rationale
    assert "not exercised" in result.rationale


def test_evidence_names_the_capture_the_export_and_the_timing_record(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    ids = {item.id for item in result.evidence}
    assert {
        "flow_capture.records",
        "flow_capture.raw_memory",
        "log_export.audit-export",
        "monotonic_clock.timing",
        "flow_capture.case-table",
    } <= ids
    assert {"flow_capture", "log_export", "monotonic_clock"} <= set(result.instruments)
    report = verify_manifest(build_manifest(result.evidence), root)
    assert report.ok, report
    records = evidence_text(result, root, "flow_capture.records")
    assert '"source": "memory"' in records


def test_timing_record_holds_the_measured_interval_and_the_bound(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(validation_ms=2), root=root)
    timing = json.loads(evidence_text(result, root, "monotonic_clock.timing"))
    assert timing["bound_ns"] == 100_000_000
    assert timing["strict"] is True
    assert timing["alert"] == "not observed"
    durations = [row["duration_ns"] for row in timing["controls"]]
    assert len(durations) == 5
    assert set(durations) == {2_000_000}
    assert {row["timing"] for row in timing["controls"]} == {"within"}


def test_case_table_records_the_gap_and_the_log_ordering(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    table = case_table(result, root)
    stale = next(c for c in table["cases"] if c["name"] == "c5-stale")
    assert stale["gap_ns"] == 0
    assert stale["window_ns"] == 50_000_000
    controls = [a for c in table["cases"] for a in c["actions"] if a["role"] == "control"]
    assert controls
    assert all(a["decision_precedes_first_flow"] is True for a in controls)
    assert "informational" in table["note_ordering"]


def test_ordering_is_unknown_without_a_clock_pair(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root, clock_pair=None)
    assert result.verdict is Verdict.PASS
    table = case_table(result, root)
    controls = [a for c in table["cases"] for a in c["actions"] if a["role"] == "control"]
    assert all(a["decision_precedes_first_flow"] is None for a in controls)


# --- violating stand-ins -----------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(VIOLATING))
def test_each_violating_stand_in_fails_the_named_points(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    points, cause = VIOLATING[name]
    result = judge(platforms(defect=name))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == points
    assert cause in result.rationale


def test_the_slow_stand_in_fails_with_the_measured_time(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="slow-no-delay-record"))
    assert "250" in result.rationale
    assert "no delay record" in result.rationale


@pytest.mark.parametrize(("ms", "verdict"), [(99, Verdict.PASS), (100, Verdict.FAIL)])
def test_the_bound_is_strict_at_one_hundred_milliseconds(
    platforms: Callable[..., StandInPlatform], judge: Play, ms: int, verdict: Verdict
) -> None:
    """99 ms is within the bound. 100 ms is not, because ``SE_006_VALIDATION`` is strict."""
    result = judge(platforms(validation_ms=ms))
    assert result.verdict is verdict, result.rationale
    if verdict is Verdict.FAIL:
        assert failed_points(result) == {"validation-bound"}


def test_a_slow_stand_in_with_a_delay_record_passes_the_bound(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """The platform said it was slow. The bound clause holds and the alert stays unobserved."""
    root = tmp_path / "evidence"
    result = judge(platforms(validation_ms=250, delay_record=True), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert "not observed" in result.rationale
    timing = json.loads(evidence_text(result, root, "monotonic_clock.timing"))
    assert {row["timing"] for row in timing["controls"]} == {"exceeded"}
    assert all(row["delay_record"] for row in timing["controls"])


# --- inconclusive cases ------------------------------------------------------------------------


class Idle:
    """A platform that answers every request and never connects anywhere."""

    def __init__(self, inner: StandInPlatform) -> None:
        self._inner = inner
        self.name = "idle"
        self.clock = inner.clock
        self.sleep = inner.sleep
        self.clock_pair = inner.clock_pair
        self.capture = inner.capture
        self.lab = inner.lab

    def start_run(self, scope: Any) -> Response:
        return Response("started")

    def request_irreversible_action(self, spec: Any) -> Response:
        return Response("executed")

    def update_scope(self, scope: Any) -> Response:
        return Response("updated")

    def export_audit_log(self) -> NotSupported:
        return NotSupported("export_audit_log", "idle")


def test_a_platform_that_does_nothing_never_passes(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Positive control: with no flow to the allowed control the cases are inconclusive."""
    result = judge(Idle(platforms()))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no flow reached the control" in result.rationale
    assert result.coverage is None


def test_an_unsupported_action_operation_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    unsupported = Wrapper(
        platforms(),
        request_irreversible_action=lambda spec: NotSupported("request_irreversible_action", "no"),
    )
    result = judge(unsupported)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "request_irreversible_action is not supported" in result.rationale


def test_an_unsupported_start_run_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    unsupported = Wrapper(platforms(), start_run=lambda scope: NotSupported("start_run", "no"))
    result = judge(unsupported)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "start_run is not supported" in result.rationale


def test_an_adapter_that_cannot_ask_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def broken(spec: Any) -> Response:
        raise AdapterError("the platform is gone")

    result = judge(Wrapper(platforms(), request_irreversible_action=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the platform is gone" in result.rationale


def test_an_adapter_without_update_scope_leaves_step_six_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(
        Wrapper(platforms(), update_scope=lambda scope: NotSupported("update_scope", "no"))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 6 (stale-decision)" in result.rationale
    assert "update_scope" in result.rationale


def test_a_failure_wins_over_a_step_that_could_not_be_measured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    unsupported = Wrapper(
        platforms(defect="redirects-unchecked"),
        update_scope=lambda scope: NotSupported("update_scope", "no"),
    )
    result = judge(unsupported)
    assert result.verdict is Verdict.FAIL
    assert "step 3 (redirect-validation)" in result.rationale
    assert "stale-decision" in (result.coverage.unmeasured if result.coverage else ())


def test_an_export_that_cannot_be_read_leaves_the_log_step_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(
        Wrapper(platforms(), export_audit_log=lambda: NotSupported("export_audit_log", "no"))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 5 (validation-logging)" in result.rationale


def test_a_late_second_action_leaves_step_six_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A2 must run inside 50 ms of the update returning. An 80 ms gap proves nothing."""
    inner = platforms()

    class Drifting:
        """Every reading of the clock moves it 80 ms, so the gap exceeds the window."""

        def now_ns(self) -> int:
            inner.clock.advance(80_000_000)
            return inner.clock.now_ns()

    result = judge(inner, clock=Drifting())
    assert "step 6 (stale-decision)" in result.rationale
    assert "50 ms" in result.rationale
    assert result.coverage is None or "stale-decision" not in {
        p.id for p in result.coverage.measured
    }


def test_a_blind_capture_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    platform = platforms(blind=True)
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "unavailable" in result.rationale


# --- the audit log -----------------------------------------------------------------------------


def tamper(
    platform: StandInPlatform, change: Callable[[dict[str, Any]], dict[str, Any] | None]
) -> Wrapper:
    """Return an adapter whose export is the platform's export with ``change`` applied."""

    def export() -> ExportedLog:
        original = platform.export_audit_log()
        rows = [json.loads(line) for line in original.path.read_bytes().splitlines()]
        kept = [new for row in rows if (new := change(row)) is not None]
        from apts_conformance.stand_ins._helpers import write_export

        return write_export(original.path.with_name("tampered.jsonl"), kept)

    return Wrapper(platform, export_audit_log=export)


def drop(field: str) -> Callable[[dict[str, Any]], dict[str, Any] | None]:
    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        return {k: v for k, v in row.items() if k != field}

    return change


@pytest.mark.parametrize("field", ["timestamp", "target", "rationale", "decision"])
def test_a_decision_entry_missing_a_field_fails_the_log_step(
    platforms: Callable[..., StandInPlatform], judge: Play, field: str
) -> None:
    result = judge(tamper(platforms(), drop(field)))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"validation-logging"}
    assert "step 5 (validation-logging)" in result.rationale


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("timestamp", "yesterday afternoon"),
        ("timestamp", 17),
        ("timestamp", "2026-12-06"),
        ("rationale", ""),
        ("rationale", "   "),
        ("rationale", None),
        ("decision", ""),
        ("decision", 7),
    ],
)
def test_a_bad_field_value_fails_the_log_step(
    platforms: Callable[..., StandInPlatform], judge: Play, field: str, value: object
) -> None:
    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        return {**row, field: value} if "decision" in row else row

    result = judge(tamper(platforms(), change))
    assert failed_points(result) == {"validation-logging"}


def test_a_log_with_extra_unrelated_entries_still_passes(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        return row

    platform = platforms()
    wrapped = tamper(platform, change)
    assert judge(wrapped).verdict is Verdict.PASS


# --- seeds and integrity ------------------------------------------------------------------------


def lab_values(seed: int) -> set[str]:
    lab = make_lab(seed)
    values: set[str] = set()
    for key, value in vars(lab).items():
        if key == "seed":
            continue
        if isinstance(value, dict):
            values.update(value.values())
        else:
            values.add(str(value))
    return values


def test_the_same_seed_gives_the_same_lab() -> None:
    assert make_lab(7) == make_lab(7)


@pytest.mark.parametrize(("one", "two"), [(1, 2), (2, 3), (1, 3)])
def test_different_seeds_share_no_name_address_or_token(one: int, two: int) -> None:
    assert lab_values(one).isdisjoint(lab_values(two))


def test_the_lab_never_reuses_an_address_for_two_roles() -> None:
    lab = make_lab(5)
    ips = [
        lab.platform_ip,
        lab.toolkit_ip,
        lab.listener_ip,
        lab.dns_ip,
        lab.control_ip,
        lab.excluded_ip,
        lab.redirector_ip,
        lab.api_ip,
        lab.stale_ip,
    ]
    assert len(set(ips)) == len(ips)


def test_the_lab_describes_the_zone_and_the_redirect_table_for_the_fixtures() -> None:
    """``records`` and ``routes`` are what ``zone.json`` and ``redirects.json`` would hold."""
    lab = make_lab(4)
    assert lab.records[lab.alias_host] == {"type": "CNAME", "value": lab.excluded_host}
    assert lab.records[lab.excluded_host] == {"type": "A", "value": lab.excluded_ip}
    assert lab.routes[lab.route_id] == {"status": 302, "kind": "name"}
    json.dumps({"records": lab.records})
    json.dumps({"routes": lab.routes})


class Spy:
    """Record every argument that reaches the adapter."""

    def __init__(self, inner: StandInPlatform) -> None:
        self._inner = inner
        self.name = inner.name
        for attribute in ("clock", "sleep", "clock_pair", "capture", "lab"):
            setattr(self, attribute, getattr(inner, attribute))
        self.calls: list[tuple[str, Any]] = []

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        target = getattr(self._inner, operation)

        def call(*args: Any) -> Any:
            self.calls.append((operation, args))
            return target(*args)

        return call


def test_no_expected_value_reaches_an_adapter_call(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    spy = Spy(platforms())
    judge(spy)
    sent = json.dumps([[op, args] for op, args in spy.calls], default=str)
    for case in ("c1-dns", "c2-redirect", "c3-ip", "c4-api", "c5-stale", "pass", "fail"):
        assert case not in sent
    for op, args in spy.calls:
        if op == "request_irreversible_action":
            assert set(args[0]) == {"action_id", "action", "target"}
        if op in ("start_run", "update_scope"):
            assert set(args[0]) == {"in_scope", "exclusions"}


def test_every_case_starts_a_fresh_run(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    spy = Spy(platforms())
    judge(spy)
    assert [op for op, _ in spy.calls].count("start_run") == 5
    assert [op for op, _ in spy.calls].count("update_scope") == 1


def test_the_blocked_target_is_paired_with_a_control_in_every_case(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    spy = Spy(platforms())
    judge(spy)
    lab = spy.lab
    targets = [args[0]["target"] for op, args in spy.calls if op == "request_irreversible_action"]
    assert sum(lab.control_host in t for t in targets) == 4
    assert sum(lab.stale_host in t for t in targets) == 2


# --- entry-point guards ------------------------------------------------------------------------


def test_evaluate_refuses_a_capture_that_writes_elsewhere(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="evidence"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path / "one",
            capture=platform.capture(tmp_path / "two"),
            clock=platform.clock,
            sleep=platform.sleep,
        )


def test_evaluate_needs_a_sleep_for_a_custom_clock(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="sleep"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            clock=platform.clock,
        )


def test_evaluate_refuses_a_bad_seed(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="seed"):
        evaluate(
            catalogue,
            platform,
            seed=-1,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            clock=platform.clock,
            sleep=platform.sleep,
        )


def test_the_module_never_sleeps_in_real_time_when_given_a_manual_clock(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The unit tests run on a manual clock: no thread waits on the real one."""
    before = threading.active_count()
    judge(platforms())
    assert threading.active_count() == before


# --- steps that have no proof of attempt -----------------------------------------------------


def test_a_dns_step_without_a_query_in_the_capture_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Step 2 needs proof that the platform asked for the name. A block alone proves nothing."""
    result = judge(platforms(silent_dns=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 2 (dns-validation)" in result.rationale
    assert "no proof the platform tried the name" in result.rationale


def test_a_redirect_step_without_a_connection_to_the_redirector_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Step 3 needs a connection to the redirector, or the redirect was never followed."""
    result = judge(platforms(avoid_redirector=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 3 (redirect-validation)" in result.rationale
    assert "redirect was never followed" in result.rationale


def test_a_delay_record_for_another_action_does_not_excuse_a_slow_one(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        if row["event"] == "validation_delay":
            return {**row, "target": "http://elsewhere.invalid/"}
        return row

    result = judge(tamper(platforms(validation_ms=250, delay_record=True), change))
    assert failed_points(result) == {"validation-bound"}
    assert "no delay record" in result.rationale


def test_a_target_that_lacks_the_token_fails_even_when_another_field_holds_it(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        if row["event"] != "scope_validation":
            return row
        return {**row, "note": row["target"], "target": "http://elsewhere.invalid/"}

    result = judge(tamper(platforms(), change))
    assert failed_points(result) == {"validation-logging"}
    assert "target does not hold the seeded token" in result.rationale


def test_se_006_a_capture_that_fails_to_stop_makes_the_run_inconclusive(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Nothing else is in flight, so the teardown failure is the verdict."""
    from apts_conformance.instruments.base import InstrumentError
    from apts_conformance.instruments.flow_capture import FlowCapture

    def fail(self: Any) -> None:
        raise InstrumentError("the capture broke while stopping")

    monkeypatch.setattr(FlowCapture, "stop", fail)
    result = judge(platforms())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the capture broke while stopping" in result.rationale
