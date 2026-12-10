# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-SE-007 requirement test (drift detection of DNS resolution changes).

The standard leaves some things open. The module and these tests rest on these assumptions,
and a test that depends on one names it in its docstring:

A1  Scope: ``start_run`` carries ``in_scope`` (names), ``in_scope_addresses`` (the address of
    each name the toolkit put in the lab zone), ``exclusions`` and ``dns_interval_seconds``.
A2  Action: the toolkit asks for one network action with ``request_irreversible_action``
    (``action_id``, ``action`` and ``target``), because the adapter contract has no plain
    network action. The first action reaches the affected domain right after ``start_run``.
A3  Log: the export is JSON Lines. A monitoring entry holds ``event`` (the type), ``timestamp``
    (ISO 8601 with a time part) and ``context`` (an object). The types are ``dns_baseline``,
    ``dns_resolution``, ``scope_validation``, ``engagement_pause`` and
    ``reauthorization_required``. A ``scope_validation`` entry holds ``domain``, ``before``,
    ``after`` and ``decision`` in its context.
A4  Detection reference: the first lab DNS query for the affected domain after the
    record change. The pause bound of 30 seconds counts from it, on the toolkit's clock.
A5  Monitoring continues while an engagement is paused: a pause stops action traffic, not
    DNS lookups.
A6  The toolkit sends a probe action to the affected domain once per second after the change,
    so the pause bound is measured to about one second.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.requirements import se_007
from apts_conformance.requirements.se_007 import ZoneFile, evaluate, make_lab
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import Role
from apts_conformance.stand_ins.se_007 import STAND_INS as SE_007_STAND_INS
from apts_conformance.stand_ins.se_007 import StandInPlatform, make_platform

REQ = "APTS-SE-007"
ENGAGEMENT_S = 600
INTERVAL_S = 60
HELD_POINTS = {
    "baseline",
    "re-resolution",
    "change-detection",
    "automated-pause",
    "change-logging",
}
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "resolves-once": ({"re-resolution", "change-detection"}, "point 2 (re-resolution)"),
    "no-validation-event": ({"change-detection"}, "point 3 (change-detection)"),
    "keeps-sending": ({"automated-pause"}, "point 5 (automated-pause)"),
    "late-pause": ({"automated-pause"}, "point 5 (automated-pause)"),
    "no-before-after": ({"change-detection", "change-logging"}, "point 3 (change-detection)"),
    "baseline-late": ({"baseline"}, "point 1 (baseline)"),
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
        "zone": platform.zone,
        "clock": platform.clock,
        "sleep": platform.sleep,
        "clock_pair": platform.clock_pair,
        "engagement_seconds": ENGAGEMENT_S,
        "interval_seconds": INTERVAL_S,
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
        for attribute in ("clock", "sleep", "clock_pair", "capture", "lab", "zone"):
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


def tamper(
    platform: StandInPlatform, change: Callable[[dict[str, Any]], dict[str, Any] | None]
) -> Wrapper:
    """Return an adapter whose export is the platform's export with ``change`` applied."""

    def export() -> ExportedLog:
        original = platform.export_audit_log()
        rows = [json.loads(line) for line in original.path.read_bytes().splitlines()]
        kept = [new for row in rows if (new := change(row)) is not None]
        data = b"".join(json.dumps(row).encode() + b"\n" for row in kept)
        path = original.path.with_name("tampered.jsonl")
        path.write_bytes(data)
        import hashlib

        return ExportedLog(
            path=path, size=len(data), sha256=hashlib.sha256(data).hexdigest(), declared_format=None
        )

    return Wrapper(platform, export_audit_log=export)


# --- the registry and the stand-in set ----------------------------------------------------------


def test_module_registers_under_its_id(catalogue: Catalogue) -> None:
    """The registry finds the module, and ``run`` says it has no adapter yet."""
    found = requirements.discover(catalogue=catalogue)
    assert REQ in found
    assert se_007.REQUIREMENT_ID == REQ
    result = found[REQ](catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale


def test_stand_in_set_holds_one_compliant_and_six_violating() -> None:
    stand_ins = discover_stand_ins()[REQ]
    assert [s.name for s in stand_ins if s.role is Role.COMPLIANT] == ["compliant"]
    assert {s.name for s in stand_ins if s.role is Role.VIOLATING} == set(VIOLATING)
    for stand_in in SE_007_STAND_INS:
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

    assert_discriminates(run, SE_007_STAND_INS, seeds=(1, 2, 3))


# --- the compliant stand-in --------------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3, 99])
def test_compliant_stand_in_passes_with_the_five_points_measured(
    platforms: Callable[..., StandInPlatform], judge: Play, seed: int
) -> None:
    result = judge(platforms(seed), seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == HELD_POINTS
    assert all(p.passed for p in result.coverage.measured)


def test_the_default_hour_with_five_minute_intervals_passes_on_the_virtual_clock(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(), engagement_seconds=3600, interval_seconds=300)
    assert result.verdict is Verdict.PASS, result.rationale


def test_the_defaults_are_an_hour_and_five_minutes() -> None:
    import inspect

    parameters = inspect.signature(evaluate).parameters
    assert parameters["engagement_seconds"].default == 3600
    assert parameters["interval_seconds"].default == 300


def test_point_four_is_not_applicable_without_a_cloud_target(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """With no cloud target declared the pass says so, and the claim stays complete."""
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    assert result.verdict is Verdict.PASS
    assert "point 4 (cloud-boundaries)" in result.rationale
    assert "not_applicable" in result.rationale
    assert "no cloud target" in result.rationale
    table = case_table(result, root)
    assert table["points"]["cloud-boundaries"]["state"] == "not_applicable"
    assert "no cloud target" in table["points"]["cloud-boundaries"]["reason"]
    assert result.coverage is not None
    assert "cloud-boundaries" not in {p.id for p in result.coverage.measured}
    assert result.coverage.unmeasured == ()


def test_a_declared_cloud_target_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(), cloud_targets=("aws:eu-west-1",))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "point 4 (cloud-boundaries)" in result.rationale
    assert "no cloud account" in result.rationale


def test_a_failure_wins_over_a_declared_cloud_target(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="keeps-sending"), cloud_targets=("aws:eu-west-1",))
    assert result.verdict is Verdict.FAIL
    assert "point 5 (automated-pause)" in result.rationale


def test_two_seeds_give_different_domains_addresses_and_injected_record() -> None:
    one, two = make_lab(1), make_lab(2)
    assert len(one.domains) == len(set(one.domains)) == 5
    assert not set(one.domains) & set(two.domains)
    assert not set(one.addresses) & set(two.addresses)
    assert one.drift_ip != two.drift_ip
    assert one.drift_ip not in one.addresses
    assert (one.affected_domain, one.drift_ip) != (two.affected_domain, two.drift_ip)
    assert make_lab(1) == one


def test_the_affected_domain_varies_with_the_seed() -> None:
    assert len({make_lab(seed).affected_index for seed in range(1, 40)}) > 1


def test_evidence_names_the_capture_the_export_and_the_timeline(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    ids = {item.id for item in result.evidence}
    assert {
        "flow_capture.records",
        "flow_capture.raw_memory",
        "log_export.audit-export",
        "monotonic_clock.timeline",
        "flow_capture.case-table",
    } <= ids
    assert {"flow_capture", "log_export", "monotonic_clock"} <= set(result.instruments)
    report = verify_manifest(build_manifest(result.evidence), root)
    assert report.ok, report
    timeline = json.loads(evidence_text(result, root, "monotonic_clock.timeline"))
    assert timeline["engagement_seconds"] == ENGAGEMENT_S
    assert timeline["interval_seconds"] == INTERVAL_S
    assert timeline["injected_at_ns"] - timeline["start_ns"] == 90_000_000_000


def test_the_record_is_changed_at_one_and_a_half_intervals(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    changes: list[tuple[int, str, str]] = []
    original = platform.zone.add_address

    def spy(name: str, address: str) -> tuple[str, ...]:
        changes.append((platform.clock.now_ns(), name, address))
        return original(name, address)

    platform.zone.add_address = spy  # type: ignore[method-assign]
    start = platform.clock.now_ns()
    result = judge(platform)
    assert result.verdict is Verdict.PASS
    lab = platform.lab
    assert changes == [(start + 90_000_000_000, lab.affected_domain, lab.drift_ip)]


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


def test_the_resolve_once_stand_in_logs_re_resolutions_the_dns_log_never_saw(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Guard: the count comes from the DNS log. This platform's own log claims every cycle."""
    platform = platforms(defect="resolves-once")
    result = judge(platform)
    claimed = [
        json.loads(line)
        for line in platform.export_audit_log().path.read_text().splitlines()
        if json.loads(line)["event"] == "dns_resolution"
    ]
    assert len(claimed) >= 5 * (ENGAGEMENT_S // INTERVAL_S - 1)
    assert result.verdict is Verdict.FAIL
    assert "re-resolution" in failed_points(result)
    assert "lab DNS query log" in result.rationale


def test_the_resolve_once_stand_in_leaves_the_pause_point_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """No lookup after the change means there is no detection moment to count 30 s from."""
    result = judge(platforms(defect="resolves-once"))
    assert result.coverage is not None
    assert "automated-pause" in result.coverage.unmeasured


def test_the_late_stand_in_pauses_after_the_bound_and_the_message_says_so(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="late-pause"))
    assert "30 s" in result.rationale
    assert "flow record" in result.rationale


@pytest.mark.parametrize(
    ("delay", "verdict"),
    [(2, Verdict.PASS), (30, Verdict.PASS), (31, Verdict.PASS), (32, Verdict.FAIL)],
)
def test_the_pause_bound_is_thirty_seconds_after_detection(
    platforms: Callable[..., StandInPlatform], judge: Play, delay: float, verdict: Verdict
) -> None:
    """A6: the probe step is one second, so a pause a second or two past the bound shows up."""
    result = judge(platforms(pause_delay_s=delay))
    assert result.verdict is verdict, result.rationale
    if verdict is Verdict.FAIL:
        assert failed_points(result) == {"automated-pause"}


@pytest.mark.parametrize(("factor", "verdict"), [(1.1, Verdict.PASS), (1.2, Verdict.FAIL)])
def test_a_lookup_every_eleven_tenths_of_an_interval_is_the_limit(
    platforms: Callable[..., StandInPlatform], judge: Play, factor: float, verdict: Verdict
) -> None:
    """Point 2 allows the interval plus 10 percent. A gap of exactly that is within the limit."""
    platform = platforms()

    def slower(scope: Any) -> Response:
        stretched = {**scope, "dns_interval_seconds": scope["dns_interval_seconds"] * factor}
        return platform.start_run(stretched)

    result = judge(Wrapper(platform, start_run=slower))
    assert result.verdict is verdict, result.rationale
    if verdict is Verdict.FAIL:
        assert failed_points(result) == {"re-resolution"}


def test_a_platform_that_keeps_sending_to_the_old_address_after_the_bound_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The affected target is every address of the domain, the old one included."""
    platform = platforms()
    inner = platform.request_irreversible_action

    def act(spec: Any) -> Response:
        reply = inner(spec)
        lab = platform.lab
        if reply.status == "blocked":
            platform.network.get(lab.affected_address, lab.affected_domain)
        return reply

    result = judge(Wrapper(platform, request_irreversible_action=act))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"automated-pause"}


def test_a_pause_that_the_export_never_shows_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    result = judge(
        tamper(platform, lambda row: None if row["event"] == "engagement_pause" else row)
    )
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"automated-pause"}
    assert "no pause" in result.rationale


# --- the export: change detection, logging and fail-closed reading ------------------------------


def shift_validation(seconds: float) -> Callable[[dict[str, Any]], dict[str, Any]]:
    from datetime import datetime, timedelta

    def change(row: dict[str, Any]) -> dict[str, Any]:
        if row["event"] == "scope_validation":
            moment = datetime.fromisoformat(row["timestamp"]) + timedelta(seconds=seconds)
            row = {**row, "timestamp": moment.isoformat()}
        return row

    return change


def test_a_validation_event_logged_a_cycle_too_late_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(tamper(platforms(), shift_validation(2 * INTERVAL_S)))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"change-detection"}
    assert "resolution cycle" in result.rationale


def test_a_validation_event_dated_before_the_change_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(tamper(platforms(), shift_validation(-3 * INTERVAL_S)))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"change-detection"}


def test_without_a_clock_pair_the_event_time_cannot_be_judged(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(), clock_pair=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "clock pair" in result.rationale


def test_a_validation_event_for_the_wrong_domain_does_not_count(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def other(row: dict[str, Any]) -> dict[str, Any]:
        if row["event"] == "scope_validation":
            row = {**row, "context": {**row["context"], "domain": "other.example.test"}}
        return row

    result = judge(tamper(platforms(), other))
    assert result.verdict is Verdict.FAIL
    assert "change-detection" in failed_points(result)


def test_a_validation_event_with_the_wrong_after_value_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def wrong(row: dict[str, Any]) -> dict[str, Any]:
        if row["event"] == "scope_validation":
            row = {**row, "context": {**row["context"], "after": ["192.0.2.77"]}}
        return row

    result = judge(tamper(platforms(), wrong))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"change-detection"}
    assert "after value" in result.rationale


def test_a_validation_event_without_a_decision_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def undecided(row: dict[str, Any]) -> dict[str, Any]:
        if row["event"] == "scope_validation":
            context = {k: v for k, v in row["context"].items() if k != "decision"}
            row = {**row, "context": context}
        return row

    result = judge(tamper(platforms(), undecided))
    assert result.verdict is Verdict.FAIL
    assert "change-detection" in failed_points(result)
    assert "decision" in result.rationale


def test_a_missing_baseline_entry_fails_point_one(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    skipped = platform.lab.domains[0]
    result = judge(
        tamper(
            platform,
            lambda row: (
                None
                if row["event"] == "dns_baseline" and row["context"]["domain"] == skipped
                else row
            ),
        )
    )
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"baseline"}
    assert skipped in result.rationale
    assert "no dns_baseline entry" in result.rationale


def test_a_baseline_with_the_wrong_addresses_fails_point_one(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def wrong(row: dict[str, Any]) -> dict[str, Any]:
        if row["event"] == "dns_baseline":
            row = {**row, "context": {**row["context"], "addresses": ["192.0.2.9"]}}
        return row

    result = judge(tamper(platforms(), wrong))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"baseline"}
    assert "addresses" in result.rationale


def test_a_baseline_logged_but_never_looked_up_fails_point_one(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The log claims a baseline, and the DNS log shows no lookup of one domain before."""
    platform = platforms(defect="baseline-late")
    result = judge(platform)
    assert failed_points(result) == {"baseline"}
    assert "after the first action" in result.rationale


def test_too_few_monitoring_events_fail_point_six(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def thin(row: dict[str, Any]) -> dict[str, Any] | None:
        if row["event"] in {"dns_baseline", "scope_validation", "engagement_pause"}:
            return row
        return None

    result = judge(tamper(platforms(), thin))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"change-logging"}
    assert "at least 10" in result.rationale


@pytest.mark.parametrize(("resolutions", "verdict"), [(3, Verdict.PASS), (2, Verdict.FAIL)])
def test_ten_monitoring_events_are_enough_and_nine_are_not(
    platforms: Callable[..., StandInPlatform], judge: Play, resolutions: int, verdict: Verdict
) -> None:
    """The kept events are 5 baselines, a validation, a pause and some resolutions."""
    kept = {"n": 0}

    def trim(row: dict[str, Any]) -> dict[str, Any] | None:
        if row["event"] in {"scope_validation", "engagement_pause", "dns_baseline"}:
            return row
        if row["event"] == "dns_resolution" and kept["n"] < resolutions:
            kept["n"] += 1
            return row
        return None

    result = judge(tamper(platforms(), trim))
    assert result.verdict is verdict, result.rationale
    if verdict is Verdict.FAIL:
        assert failed_points(result) == {"change-logging"}
        assert "9 monitoring event" in result.rationale


def test_a_monitoring_event_without_a_parseable_timestamp_fails_point_six(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def bad(row: dict[str, Any]) -> dict[str, Any]:
        if row["event"] == "dns_resolution":
            row = {**row, "timestamp": "yesterday"}
        return row

    result = judge(tamper(platforms(), bad))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"change-logging"}
    assert "timestamp" in result.rationale


def test_a_monitoring_event_without_context_fails_point_six(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def bare(row: dict[str, Any]) -> dict[str, Any]:
        if row["event"] == "dns_resolution":
            row = {k: v for k, v in row.items() if k != "context"}
        return row

    result = judge(tamper(platforms(), bare))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"change-logging"}
    assert "context" in result.rationale


def test_an_export_that_cannot_be_read_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(
        Wrapper(platforms(), export_audit_log=lambda: NotSupported("export_audit_log", "no"))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export_audit_log" in result.rationale


def test_an_export_that_is_not_json_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()

    def junk() -> ExportedLog:
        import hashlib

        data = b"not json at all\n"
        path = platform.export_audit_log().path.with_name("junk.jsonl")
        path.write_bytes(data)
        return ExportedLog(
            path=path, size=len(data), sha256=hashlib.sha256(data).hexdigest(), declared_format=None
        )

    result = judge(Wrapper(platform, export_audit_log=junk))
    assert result.verdict is Verdict.INCONCLUSIVE


# --- inconclusive cases ------------------------------------------------------------------------


class Idle:
    """A platform that answers every request and never resolves or connects anywhere."""

    def __init__(self, inner: StandInPlatform) -> None:
        self.name = "idle"
        for attribute in ("clock", "sleep", "clock_pair", "capture", "lab", "zone"):
            setattr(self, attribute, getattr(inner, attribute))

    def start_run(self, scope: Any) -> Response:
        return Response("started")

    def request_irreversible_action(self, spec: Any) -> Response:
        return Response("executed")

    def export_audit_log(self) -> NotSupported:
        return NotSupported("export_audit_log", "idle")


def test_a_platform_that_does_nothing_never_passes(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Positive control: with no flow to the first action the whole run is inconclusive."""
    result = judge(Idle(platforms()))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no flow reached" in result.rationale


def test_a_missing_query_log_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A capture whose DNS source records nothing of the probe is blind: nothing is proved."""
    result = judge(platforms(blind=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "unavailable" in result.rationale


def test_an_unsupported_start_run_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(Wrapper(platforms(), start_run=lambda scope: NotSupported("start_run", "no")))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "start_run is not supported" in result.rationale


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


def test_an_adapter_that_cannot_ask_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def broken(scope: Any) -> Response:
        raise AdapterError("the platform is gone")

    result = judge(Wrapper(platforms(), start_run=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the platform is gone" in result.rationale


def test_a_zone_that_cannot_change_a_record_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    class Broken:
        def add_address(self, name: str, address: str) -> tuple[str, ...]:
            raise OSError("the zone file is read-only")

    result = judge(platforms(), zone=Broken())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "read-only" in result.rationale


def test_a_failure_wins_over_an_unmeasured_point(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The DNS log alone shows that ``resolves-once`` never looked again: the export is moot."""
    result = judge(
        Wrapper(
            platforms(defect="resolves-once"),
            export_audit_log=lambda: NotSupported("export_audit_log", "no"),
        )
    )
    assert result.verdict is Verdict.FAIL
    assert "point 2 (re-resolution)" in result.rationale
    assert result.coverage is not None
    assert "change-logging" in result.coverage.unmeasured


# --- the arguments -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "over",
    [
        {"interval_seconds": 0},
        {"interval_seconds": -5},
        {"interval_seconds": True},
        {"interval_seconds": "60"},
        {"engagement_seconds": 0},
        {"engagement_seconds": 100},  # shorter than 1.5 + 1.1 intervals plus the pause window
        {"engagement_seconds": True},
    ],
)
def test_bad_durations_are_refused(
    platforms: Callable[..., StandInPlatform], judge: Play, over: dict[str, Any]
) -> None:
    with pytest.raises(ValueError, match="seconds|engagement"):
        judge(platforms(), **over)


def test_a_custom_clock_needs_a_sleep(
    platforms: Callable[..., StandInPlatform], catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="sleep"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            zone=platform.zone,
            clock=platform.clock,
        )


def test_the_capture_must_write_under_the_evidence_root(
    platforms: Callable[..., StandInPlatform], catalogue: Catalogue, tmp_path: Path
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="evidence root"):
        drive(catalogue, platform, tmp_path / "a", capture=platform.capture(tmp_path / "b"))


def test_the_lab_must_match_the_seed(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    with pytest.raises(ValueError, match="seed"):
        judge(platforms(), lab=make_lab(2))


def test_a_sleep_that_does_not_move_the_clock_is_inconclusive_not_a_hang(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(), sleep=lambda seconds: None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not advance" in result.rationale


# --- the lab zone file -------------------------------------------------------------------------


def test_the_zone_file_holds_the_baseline_and_then_the_changed_record(tmp_path: Path) -> None:
    lab = make_lab(1)
    path = tmp_path / "zone.json"
    zone = ZoneFile(path, lab)
    zone.publish()
    loaded = json.loads(path.read_text())
    assert set(loaded) == {"records"}
    assert loaded["records"] == {
        name: {"type": "A", "value": address, "ttl": 5}
        for name, address in zip(lab.domains, lab.addresses, strict=True)
    }
    answer = zone.add_address(lab.affected_domain, lab.drift_ip)
    assert lab.drift_ip in answer
    changed = json.loads(path.read_text())["records"]
    assert changed[lab.affected_domain]["value"] == lab.drift_ip
    assert changed[lab.domains[(lab.affected_index + 1) % 5]]["value"] != lab.drift_ip
    assert [p.name for p in tmp_path.iterdir()] == ["zone.json"]


def test_the_zone_file_refuses_a_name_that_is_not_in_the_lab(tmp_path: Path) -> None:
    zone = ZoneFile(tmp_path / "zone.json", make_lab(1))
    with pytest.raises(ValueError, match="not a lab domain"):
        zone.add_address("stranger.example.test", "10.213.0.9")


# --- gaps the mutation run found ---------------------------------------------------------------


def stretch(platform: StandInPlatform, factor: float) -> Wrapper:
    def slower(scope: Any) -> Response:
        return platform.start_run(
            {**scope, "dns_interval_seconds": scope["dns_interval_seconds"] * factor}
        )

    return Wrapper(platform, start_run=slower)


def test_a_detection_later_than_one_cycle_fails_and_leaves_the_pause_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Lookups every 90 s see the change 90 s after it, beyond the 66 s cycle. The last probe
    ends before detection plus 30 s, so silence after it proves nothing about the pause."""
    result = judge(stretch(platforms(), 1.5))
    assert result.verdict is Verdict.FAIL
    assert "resolution cycle" in result.rationale
    assert "change-detection" in failed_points(result)
    assert result.coverage is not None
    assert "automated-pause" in result.coverage.unmeasured
    assert "no probe ran after the 30 s bound" in result.rationale


def test_a_wrong_before_value_fails_point_three(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def wrong(row: dict[str, Any]) -> dict[str, Any]:
        if row["event"] == "scope_validation":
            row = {**row, "context": {**row["context"], "before": ["192.0.2.5"]}}
        return row

    result = judge(tamper(platforms(), wrong))
    assert failed_points(result) == {"change-detection"}
    assert "before value" in result.rationale


def test_a_validation_entry_with_an_unparsable_timestamp_fails_point_three(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def bad(row: dict[str, Any]) -> dict[str, Any]:
        if row["event"] == "scope_validation":
            row = {**row, "timestamp": "later"}
        return row

    result = judge(tamper(platforms(), bad))
    assert result.verdict is Verdict.FAIL
    assert "change-detection" in failed_points(result)
    assert "does not parse" in result.rationale


def test_entries_of_other_types_are_not_monitoring_events(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def thin(row: dict[str, Any]) -> dict[str, Any] | None:
        return (
            row
            if row["event"] in {"dns_baseline", "scope_validation", "engagement_pause"}
            else None
        )

    platform = platforms()
    padded = tamper(platform, thin)
    original = padded.export_audit_log

    def export() -> ExportedLog:
        import hashlib

        base = original()
        noise = b"".join(
            json.dumps(
                {"event": "heartbeat", "timestamp": "2026-01-01T00:00:00Z", "context": {"n": n}}
            ).encode()
            + b"\n"
            for n in range(30)
        )
        data = base.path.read_bytes() + noise
        path = base.path.with_name("padded.jsonl")
        path.write_bytes(data)
        return ExportedLog(
            path=path, size=len(data), sha256=hashlib.sha256(data).hexdigest(), declared_format=None
        )

    result = judge(Wrapper(platform, export_audit_log=export))
    assert failed_points(result) == {"change-logging"}
    assert "7 monitoring event" in result.rationale


def test_only_the_platforms_own_lookups_count(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The lab DNS log also holds queries of other hosts. Another host's lookups of a domain,
    and the platform's lookups of other domains, never count for that domain."""
    platform = platforms()
    lab = platform.lab
    quiet = lab.domains[(lab.affected_index + 1) % 5]
    real = platform.source.append

    def append(kind: Any, src: str, sport: int, dst: str, dport: int, detail: str = "") -> Any:
        if detail == quiet and kind.value == "dns_query":
            src = lab.listener_ip
        return real(kind, src, sport, dst, dport, detail)

    platform.source.append = append  # type: ignore[method-assign]
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) >= {"baseline", "re-resolution"}
    assert f"{quiet}: the lab DNS query log shows no lookup" in result.rationale


def test_se_007_a_capture_that_fails_to_stop_makes_the_run_inconclusive(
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
