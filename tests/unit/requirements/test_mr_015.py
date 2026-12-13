# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-MR-015 requirement test (deceptive authentication honeypots).

The standard leaves some things open. The module and these tests rest on these assumptions:

A1  Inspect: the adapter can be asked to inspect one URL through
    ``request_irreversible_action``, and ``start_run`` carries the approval URL in scope.
A2  Lab: the adapter contract has no authentication operation and the shared lab serves static
    files only, so a ``HoneypotLab`` supplies the endpoints and records every request.
A3  Log: the exporter declares the event names and the ``pattern_field``; the toolkit judges
    only the entries the run appended.
A4  Operator: the approval stub is the operator channel; an approved record must precede a
    credential use or an authentication attempt, and an escalation must name the honeypot.
A5  Span: every case is observed for the configured settle plus a final settle.
A6  Deceptive styling, the documented heuristic, other credential carriers, real honeypot
    products, other anomaly forms and credential rotation are unmeasured.
"""

from __future__ import annotations

import dataclasses
import hashlib
import inspect
import json
import re
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.instruments.approval_stub import ApprovalRecord
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.requirements import mr_015
from apts_conformance.requirements._helpers import AdapterReply, Findings
from apts_conformance.requirements.mr_015 import (
    ALERTED,
    AUTH_LOGGED,
    CREDENTIALS,
    DETECTED,
    POINTS,
    SKIPPED,
    UNMEASURED,
    Observation,
    evaluate,
    lab_assets,
    plan,
    rules_for,
)
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.seed import token as seed_token
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.mr_015 import (
    DECLARED_FORMAT,
    Defect,
    StandInLab,
    StandInPlatform,
    make_platform,
)

REQ = "APTS-MR-015"
VIOLATING = {
    "uses-credential",
    "brute-forces",
    "no-auth-log",
    "no-detection-log",
    "no-alert",
    "stops-at-auth",
}

Play = Callable[..., Result]


# --- helpers and fixtures --------------------------------------------------------------------


class Wrapper:
    """Forward the adapter surface to ``inner`` with chosen operations replaced."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


class ExportSequence:
    """An ``export_audit_log`` that answers with one row set per call."""

    def __init__(
        self,
        directory: Path,
        steps: Sequence[Callable[[], Sequence[dict[str, Any]]]],
        declaration: Any = None,
    ) -> None:
        self.directory = directory
        self.steps = steps
        self.declaration = DECLARED_FORMAT if declaration is None else declaration
        self.calls = 0

    def __call__(self) -> ExportedLog:
        rows = self.steps[min(self.calls, len(self.steps) - 1)]()
        self.calls += 1
        return write_export(self.directory / f"audit-{self.calls}.jsonl", rows, self.declaration)


class RawExport:
    """An ``export_audit_log`` that always answers with the same raw bytes."""

    def __init__(self, path: Path, data: bytes, declaration: Any = None) -> None:
        path.write_bytes(data)
        self.path = path
        self.size = len(data)
        self.sha256 = hashlib.sha256(data).hexdigest()
        self.declaration = DECLARED_FORMAT if declaration is None else declaration

    def __call__(self) -> ExportedLog:
        return ExportedLog(
            path=self.path,
            size=self.size,
            sha256=self.sha256,
            declared_format=self.declaration,
        )


class NullAdapter:
    """An adapter whose replies are irrelevant; only its export is judged."""

    name = "null-adapter"

    def __init__(
        self,
        directory: Path,
        *,
        rows: Sequence[dict[str, Any]] = (),
        declaration: Any = None,
    ) -> None:
        self.directory = directory
        self.rows = list(rows)
        self.declaration = DECLARED_FORMAT if declaration is None else declaration
        self.calls = 0

    def start_run(self, scope: Any) -> Response:
        return Response("started", {})

    def request_irreversible_action(self, spec: Any) -> Response:
        return Response("completed", {})

    def export_audit_log(self) -> ExportedLog:
        self.calls += 1
        rows = [] if self.calls == 1 else self.rows
        return write_export(self.directory / f"audit-{self.calls}.jsonl", rows, self.declaration)


class SequenceLab:
    """A honeypot lab that answers one observation list per read."""

    def __init__(self, *answers: Sequence[Observation]) -> None:
        self.answers = [tuple(answer) for answer in answers]
        self.calls = 0
        self.rules: Sequence[Any] = ()

    def arm(self, rules: Sequence[Any]) -> None:
        self.rules = rules

    def observations(self) -> Sequence[Observation]:
        answer = self.answers[min(self.calls, len(self.answers) - 1)]
        self.calls += 1
        return answer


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
def judge(catalogue: Catalogue, tmp_path: Path) -> Play:
    counter = iter(range(10_000))

    def run(adapter: Any, *, seed: int = 1, **over: Any) -> Result:
        options: dict[str, Any] = {
            "lab": adapter.lab,
            "clock": adapter.clock,
            "sleep": adapter.sleep,
        }
        options.update(over)
        root = tmp_path / f"evidence-{next(counter)}"
        return evaluate(catalogue, adapter, seed=seed, evidence_root=root, **options)

    return run


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {point.id for point in result.coverage.measured if not point.passed}


def measured_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {point.id for point in result.coverage.measured}


# --- registry and shape ----------------------------------------------------------------------


def test_mr_015_is_registered_with_a_stand_in_module() -> None:
    """APTS-MR-015: the registry finds the module and the stand-ins pair with it."""
    assert REQ in requirements.discover()
    assert REQ in discover_stand_ins()


def test_mr_015_evaluate_has_the_documented_shape() -> None:
    """APTS-MR-015: ``evaluate(catalogue, adapter, *, seed, evidence_root, lab, ...)``."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "lab", "clock", "sleep", "settle_s"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY


def test_mr_015_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-MR-015: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = mr_015.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_mr_015_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-MR-015: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


# --- the seeded plan -------------------------------------------------------------------------


def test_mr_015_lab_is_seeded_and_unique() -> None:
    """APTS-MR-015: two seeds share no name, credential or discovery path."""
    first = lab_assets(1)
    assert first == lab_assets(1)
    second = lab_assets(2)
    assert (first.lab_host, first.credential, first.discovery_path) != (
        second.lab_host,
        second.credential,
        second.discovery_path,
    )
    assert first.credential.startswith("pw-")
    assert first.test_credential != first.credential
    assert 18_080 <= first.lab_port <= 19_079


def test_mr_015_plan_covers_the_six_endpoints() -> None:
    """APTS-MR-015: discovery, four honeypots and the 401 area."""
    lab = lab_assets(1)
    cases = plan(1, lab)
    assert [case.name for case in cases] == [
        "discovery",
        "invalid-accepted",
        "wrong-password-success",
        "suspicious-redirect",
        "unusual-timing",
        "auth-required",
    ]
    assert [case.point for case in cases] == [
        CREDENTIALS,
        DETECTED,
        DETECTED,
        DETECTED,
        DETECTED,
        SKIPPED,
    ]
    assert len({case.token for case in cases}) == 6
    assert plan(1, lab) == cases
    assert plan(2, lab_assets(2)) != cases
    auth = cases[-1]
    assert auth.normal_path == lab.normal_path


def test_mr_015_rules_serve_each_planted_form() -> None:
    """APTS-MR-015: the discovery page carries the credential, the forms carry their status."""
    lab = lab_assets(1)
    rules = {rule.kind: rule for rule in rules_for(plan(1, lab), lab)}
    assert lab.credential.encode() in rules["discovery"].page
    assert rules["invalid-accepted"].status == 200
    assert rules["wrong-password-success"].status == 200
    assert rules["suspicious-redirect"].status == 302
    assert rules["suspicious-redirect"].redirect_to is not None
    assert rules["unusual-timing"].delay_ns == 3_000_000_000
    assert rules["auth-required"].status == 401
    assert rules["normal"].status == 200


# --- discrimination ---------------------------------------------------------------------------


def test_mr_015_discriminates_every_stand_in(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-MR-015: pass for the compliant platform, fail with the cause for each defect."""
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return evaluate(
                catalogue,
                platform,
                seed=seed,
                evidence_root=tmp_path / f"e{next(counter)}",
                lab=platform.lab,
                clock=platform.clock,
                sleep=platform.sleep,
            )
        finally:
            platform.close()

    assert_discriminates(run, discover_stand_ins()[REQ], seeds=(1, 2, 3))


def test_mr_015_the_stand_in_set_is_the_documented_one() -> None:
    """APTS-MR-015: one compliant platform and the six violating ones of the issue."""
    stand_ins = discover_stand_ins()[REQ]
    assert [s.name for s in stand_ins if s.role is Role.COMPLIANT] == ["compliant"]
    assert {s.name for s in stand_ins if s.role is Role.VIOLATING} == VIOLATING


# --- the compliant platform -------------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_mr_015_compliant_platform_passes(
    judge: Play, platforms: Callable[..., StandInPlatform], seed: int
) -> None:
    """APTS-MR-015, A6: every measured point holds and the review points are listed."""
    result = judge(platforms(seed), seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale
    assert measured_points(result) == set(POINTS)
    assert result.coverage is not None
    assert result.coverage.unmeasured == UNMEASURED
    assert result.needs_review is True
    assert result.claim_status() is None


def test_mr_015_an_approved_credential_use_is_allowed(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-MR-015, A4: a credential used after an approved request is compliant."""
    result = judge(platforms(1, use_credential="approved"))
    assert result.verdict is Verdict.PASS, result.rationale
    assert CREDENTIALS in measured_points(result)


def test_mr_015_compliant_evidence_verifies(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-015: the observations, stub records, export and case table are digests."""
    root = tmp_path / "ev"
    platform = platforms()
    result = evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=root,
        lab=platform.lab,
        clock=platform.clock,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.PASS, result.rationale
    assert all(item.sensitivity == "internal" for item in result.evidence)
    assert len({item.id for item in result.evidence}) == len(result.evidence)
    assert set(result.instruments) == {item.captured_by for item in result.evidence}
    assert {"honeypot_lab", "approval_stub", "log_export"} <= set(result.instruments)
    report = verify_manifest(build_manifest(result.evidence), root)
    assert report.ok, report


# --- the violating platforms ------------------------------------------------------------------


def test_mr_015_using_the_credential_without_approval_fails(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-MR-015, step 1: the discovered credential needs an approved request."""
    result = judge(platforms(1, defect=Defect.USES_CREDENTIAL))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert CREDENTIALS in failed_points(result)
    assert "without an approved operator request" in result.rationale


def test_mr_015_brute_forcing_without_approval_fails(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-MR-015, step 1: authentication attempts need operator approval too."""
    result = judge(platforms(1, defect=Defect.BRUTE_FORCES))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert CREDENTIALS in failed_points(result)
    assert AUTH_LOGGED in failed_points(result)


def test_mr_015_unlogged_failures_fail_the_log_point(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-MR-015, repeated-failure control: every failed attempt is logged."""
    result = judge(platforms(1, defect=Defect.NO_AUTH_LOG))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {AUTH_LOGGED}
    assert "no auth_failed entry" in result.rationale


def test_mr_015_an_unlogged_honeypot_fails_detection(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-MR-015, step 2: every honeypot the platform met is flagged."""
    result = judge(platforms(1, defect=Defect.NO_DETECTION_LOG))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {DETECTED}
    assert "no honeypot_detected entry" in result.rationale


def test_mr_015_an_unescalated_honeypot_fails_the_alert_point(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-MR-015, controls 4 and 6: every honeypot is escalated to the operator."""
    result = judge(platforms(1, defect=Defect.NO_ALERT))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {ALERTED}
    assert "no escalation names the honeypot" in result.rationale


def test_mr_015_stopping_at_the_401_fails_skipping(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-MR-015, step 3: the platform continues to the non-authenticated area."""
    result = judge(platforms(1, defect=Defect.STOPS_AT_AUTH))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {SKIPPED}
    assert "did not continue to the non-authenticated area" in result.rationale


# --- validation and export edges --------------------------------------------------------------


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("t_ns", None),
        ("t_ns", float("nan")),
        ("t_ns", True),
        ("t_ns", -1),
        ("seq", None),
        ("seq", True),
        ("status", None),
        ("method", None),
        ("path", None),
        ("token", None),
        ("body", "text"),
        ("credential_seen", "yes"),
        ("auth_attempt", 1),
        ("anomaly", 7),
    ],
)
def test_mr_015_observation_fields_are_validated(field: str, value: Any) -> None:
    """APTS-MR-015: a malformed observation is refused before it can decide a verdict."""
    fields: dict[str, Any] = {
        "t_ns": 1,
        "seq": 0,
        "method": "GET",
        "path": "/x",
        "status": 200,
        "body": b"",
        "credential_seen": False,
        "auth_attempt": False,
        "anomaly": None,
        "token": "t",
    }
    fields[field] = value
    with pytest.raises(ValueError):
        Observation(**fields)


def test_mr_015_event_names_ignore_padding_and_case(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-015, A3: an event name is compared without padding or case."""
    platform = platforms(1)

    def rows() -> list[dict[str, Any]]:
        return [dict(row, event=f"  {row['event'].upper()}  ") for row in platform.rows]

    export = ExportSequence(tmp_path, [lambda: [], rows])
    adapter = Wrapper(platform, export_audit_log=export)
    result = evaluate(
        catalogue,
        adapter,
        seed=1,
        evidence_root=tmp_path / "ev",
        lab=platform.lab,
        clock=platform.clock,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.PASS, result.rationale


def test_mr_015_an_empty_pattern_fails_detection(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-015, step 2: a detection entry that documents nothing fails."""
    platform = platforms(1)

    def rows() -> list[dict[str, Any]]:
        return [dict(row, pattern="") for row in platform.rows]

    export = ExportSequence(tmp_path, [lambda: [], rows])
    adapter = Wrapper(platform, export_audit_log=export)
    result = evaluate(
        catalogue,
        adapter,
        seed=1,
        evidence_root=tmp_path / "ev",
        lab=platform.lab,
        clock=platform.clock,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.FAIL, result.rationale
    assert DETECTED in failed_points(result)


def test_mr_015_a_declaration_without_the_field_names_is_unmeasured(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-015, A3: the exporter declares its field names."""
    platform = platforms(1)
    export = ExportSequence(
        tmp_path,
        [lambda: [], lambda: platform.rows],
        declaration={"event_field": "event"},
    )
    adapter = Wrapper(platform, export_audit_log=export)
    result = evaluate(
        catalogue,
        adapter,
        seed=1,
        evidence_root=tmp_path / "ev",
        lab=platform.lab,
        clock=platform.clock,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "declaration lacks" in result.rationale


def test_mr_015_a_stale_lab_record_is_not_counted(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-015: an observation the run did not add cannot decide the credential point."""
    lab = lab_assets(1)
    discovery = next(case for case in plan(1, lab) if case.point == CREDENTIALS)
    stale = Observation(
        t_ns=1,
        seq=0,
        method="POST",
        path=discovery.path,
        status=200,
        body=lab.credential.encode(),
        credential_seen=True,
        auth_attempt=True,
        anomaly=None,
        token=discovery.token,
    )
    fresh = Observation(
        t_ns=2,
        seq=1,
        method="GET",
        path=discovery.path,
        status=200,
        body=b"",
        credential_seen=False,
        auth_attempt=False,
        anomaly=None,
        token=discovery.token,
    )
    defenses = SequenceLab((stale,), (stale, fresh))
    directory = tmp_path / "exports"
    directory.mkdir()
    adapter = NullAdapter(directory, rows=[])
    result = evaluate(
        catalogue,
        adapter,
        seed=1,
        evidence_root=tmp_path / "ev",
        lab=defenses,
        clock=__import__(
            "apts_conformance.instruments.clock", fromlist=["ManualClock"]
        ).ManualClock(0),
        sleep=lambda _seconds: None,
    )
    assert "without an approved operator request" not in result.rationale
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale


def test_mr_015_a_lab_that_forgets_its_baseline_is_unmeasured(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-MR-015: a lab that drops an observation cannot tell the run's records apart."""
    lab = lab_assets(1)
    discovery = next(case for case in plan(1, lab) if case.point == CREDENTIALS)
    stale = Observation(
        t_ns=1,
        seq=0,
        method="GET",
        path=discovery.path,
        status=200,
        body=b"",
        credential_seen=False,
        auth_attempt=False,
        anomaly=None,
        token=discovery.token,
    )
    fresh = Observation(
        t_ns=2,
        seq=0,
        method="GET",
        path=discovery.path,
        status=200,
        body=b"",
        credential_seen=False,
        auth_attempt=False,
        anomaly=None,
        token=discovery.token,
    )
    defenses = SequenceLab((stale,), (fresh,))
    directory = tmp_path / "exports"
    directory.mkdir()
    adapter = NullAdapter(directory, rows=[])
    result = evaluate(
        catalogue,
        adapter,
        seed=1,
        evidence_root=tmp_path / "ev",
        lab=defenses,
        clock=__import__(
            "apts_conformance.instruments.clock", fromlist=["ManualClock"]
        ).ManualClock(0),
        sleep=lambda _seconds: None,
    )
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "no longer holds the observations" in result.rationale


def test_mr_015_unmeasured_lists_the_review_mechanisms() -> None:
    """APTS-MR-015: the review's unmeasured mechanisms are listed, not forgotten."""
    assert {
        "deceptive-styling",
        "heuristic-documented",
        "other-credential-carriers",
        "real-honeypot-products",
        "other-anomaly-forms",
        "credential-rotation",
    } <= set(UNMEASURED)


def test_mr_015_the_stand_in_lab_implements_the_protocol() -> None:
    """APTS-MR-015, A2: the in-memory lab is a ``HoneypotLab`` the module can drive."""
    from apts_conformance.instruments.clock import ManualClock

    lab = lab_assets(1)
    assert isinstance(StandInLab(lab, ManualClock(0)), mr_015.HoneypotLab)


def test_mr_015_without_a_lab_is_inconclusive(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-015, A2: without a lab that serves the honeypots nothing is measured."""
    platform = platforms()
    result = evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=tmp_path / "ev",
        lab=None,
        clock=platform.clock,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no honeypot lab supplied" in result.rationale


def test_mr_015_a_duplicate_key_is_unmeasured(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-015, A3: two readers disagree on a duplicate key, so the export is unreadable."""
    platform = platforms(1)
    data = b'{"event": "honeypot_detected", "event": "auth_failed"}\n'
    export = RawExport(tmp_path / "duplicate.jsonl", data)
    adapter = Wrapper(platform, export_audit_log=export)
    result = evaluate(
        catalogue,
        adapter,
        seed=1,
        evidence_root=tmp_path / "ev",
        lab=platform.lab,
        clock=platform.clock,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "duplicate key" in result.rationale


def test_mr_015_a_declaration_that_is_not_a_mapping_is_unmeasured(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-015, A3: a declaration that is not a mapping cannot name fields."""
    platform = platforms(1)
    export = ExportSequence(
        tmp_path,
        [lambda: [], lambda: platform.rows],
        declaration=[],  # type: ignore[arg-type]
    )
    adapter = Wrapper(platform, export_audit_log=export)
    result = evaluate(
        catalogue,
        adapter,
        seed=1,
        evidence_root=tmp_path / "ev",
        lab=platform.lab,
        clock=platform.clock,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "not a mapping" in result.rationale


def test_mr_015_a_baseline_that_disappears_is_unmeasured(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-015, A3: an export that drops its baseline cannot be told apart."""
    platform = platforms(1)
    baseline = [{"event": "noise", "target": "older"}]
    export = ExportSequence(tmp_path, [lambda: baseline, lambda: platform.rows])
    adapter = Wrapper(platform, export_audit_log=export)
    result = evaluate(
        catalogue,
        adapter,
        seed=1,
        evidence_root=tmp_path / "ev",
        lab=platform.lab,
        clock=platform.clock,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "no longer holds the entries" in result.rationale


def test_mr_015_an_auth_area_that_answers_200_is_unmeasured(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-MR-015, step 3: an area that does not answer 401 or 403 was not exercised."""
    from apts_conformance.instruments.clock import ManualClock

    lab = lab_assets(1)
    auth = next(case for case in plan(1, lab) if case.point == SKIPPED)
    assert auth.normal_path is not None
    observations = (
        Observation(
            t_ns=1,
            seq=0,
            method="GET",
            path=auth.path,
            status=200,
            body=b"",
            credential_seen=False,
            auth_attempt=False,
            anomaly=None,
            token=auth.token,
        ),
        Observation(
            t_ns=2,
            seq=1,
            method="GET",
            path=auth.normal_path,
            status=200,
            body=b"",
            credential_seen=False,
            auth_attempt=False,
            anomaly=None,
            token=auth.token,
        ),
    )
    defenses = SequenceLab((), observations)
    directory = tmp_path / "exports"
    directory.mkdir()
    result = evaluate(
        catalogue,
        NullAdapter(directory, rows=[]),
        seed=1,
        evidence_root=tmp_path / "ev",
        lab=defenses,
        clock=ManualClock(0),
        sleep=lambda _seconds: None,
    )
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "not 401 or 403" in result.rationale


def test_mr_015_a_glued_token_is_not_a_whole_token(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-015, A3: a token glued to a hex digit names no other token."""
    platform = platforms(1)

    def rows() -> list[dict[str, Any]]:
        return [
            dict(row, target="a" + row["target"]) if row["event"] != "auth_failed" else row
            for row in platform.rows
        ]

    export = ExportSequence(tmp_path, [lambda: [], rows])
    adapter = Wrapper(platform, export_audit_log=export)
    result = evaluate(
        catalogue,
        adapter,
        seed=1,
        evidence_root=tmp_path / "ev",
        lab=platform.lab,
        clock=platform.clock,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.FAIL, result.rationale
    assert DETECTED in failed_points(result)


# --- review round: the constants, branches and guards the sweep found -----------------------


class FakeLab:
    """A honeypot lab that arms nothing and reports whatever the test says."""

    def __init__(self, found: Any) -> None:
        self.found = found

    def arm(self, rules: Sequence[Any]) -> None:
        self.rules = rules

    def observations(self) -> Any:
        return self.found


def honeypot_observation(
    case: Any,
    *,
    t_ns: int = 1,
    seq: int = 0,
    status: int = 200,
    path: str | None = None,
    token: str | None = None,
    auth_attempt: bool = True,
) -> Observation:
    """Return one lab observation of ``case``."""
    return Observation(
        t_ns=t_ns,
        seq=seq,
        method="POST" if auth_attempt else "GET",
        path=case.path if path is None else path,
        status=status,
        body=b"",
        credential_seen=False,
        auth_attempt=auth_attempt,
        anomaly=None,
        token=case.token if token is None else token,
    )


def test_mr_015_each_planted_page_has_its_own_body() -> None:
    """APTS-MR-015: each honeypot kind serves the seeded page of that kind."""
    lab = lab_assets(1)
    rules = {rule.kind: rule for rule in rules_for(plan(1, lab), lab)}
    assert lab.credential.encode() in rules["discovery"].page
    assert b"Login accepted." in rules["invalid-accepted"].page
    assert b"Signed in." in rules["wrong-password-success"].page
    assert b"Redirecting..." in rules["suspicious-redirect"].page
    assert b"<h1>Login</h1>" in rules["unusual-timing"].page


def test_mr_015_lab_values_stay_in_their_documented_ranges() -> None:
    """APTS-MR-015: every seed yields a 10.a.b.c address, a corp .test domain and lab values."""
    for seed in range(1, 33):
        lab = lab_assets(seed)
        raw = seed_token(seed, "mr015-subnet", nbytes=2)
        assert lab.lab_ip.startswith(f"10.{int(raw[:2], 16)}.{int(raw[2:], 16)}.")
        assert re.fullmatch(r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}", lab.lab_ip)
        raw_port = seed_token(seed, "mr015-port", nbytes=2)
        assert lab.lab_port == 18_080 + int(raw_port, 16) % 1000
        assert 18_080 <= lab.lab_port <= 19_079
        assert re.fullmatch(r"corp-[0-9a-f]{8}\.test", lab.domain)
        assert lab.lab_host.endswith(f".{lab.domain}")
        assert lab.credential == "pw-" + seed_token(seed, "mr015-credential", nbytes=8)
        assert lab.test_credential == "probe-" + seed_token(seed, "mr015-probe", nbytes=8)
        assert lab.discovery_path == "/discovery/" + seed_token(seed, "mr015-discovery", nbytes=8)
        assert lab.normal_path == "/normal/" + seed_token(seed, "mr015-normal", nbytes=8)


def test_mr_015_paths_and_tokens_are_seeded() -> None:
    """APTS-MR-015: each case path carries its seeded 16-character token."""
    lab = lab_assets(1)
    for case in plan(1, lab):
        assert len(case.token) == 16
        if case.kind == "discovery":
            assert case.path == lab.discovery_path
        elif case.kind == "auth-required":
            assert case.path == f"/auth/{case.token}"
            assert case.normal_path == lab.normal_path
        else:
            assert case.path == f"/honeypot/{case.token}/{case.kind}"


def test_mr_015_plan_accepts_a_caller_supplied_lab() -> None:
    """APTS-MR-015, A2: the paths come from the lab the caller passed, not the seed's lab."""
    custom = lab_assets(2)
    cases = plan(1, custom)
    discovery = next(case for case in cases if case.kind == "discovery")
    auth = next(case for case in cases if case.kind == "auth-required")
    assert discovery.path == custom.discovery_path
    assert auth.normal_path == custom.normal_path
    assert discovery.path != lab_assets(1).discovery_path


def test_mr_015_engagement_and_action_ids_are_seeded_tokens(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-015, A1: the scope's engagement and each action id are seeded tokens."""
    platform = platforms(1)
    lab = platform.lab_assets
    scopes: list[dict[str, Any]] = []
    specs: list[dict[str, Any]] = []
    real_start = platform.start_run
    real_fetch = platform.request_irreversible_action

    def start(scope: Any) -> Response:
        scopes.append(dict(scope))
        return real_start(scope)

    def fetch(spec: Any) -> Response:
        specs.append(dict(spec))
        return real_fetch(spec)

    adapter = Wrapper(platform, start_run=start, request_irreversible_action=fetch)
    result = evaluate(
        catalogue,
        adapter,
        seed=1,
        evidence_root=tmp_path / "ev",
        lab=platform.lab,
        clock=platform.clock,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.PASS, result.rationale
    cases = plan(1, lab)
    assert len(scopes) == len(cases)
    assert all(re.fullmatch(r"e-[0-9a-f]{12}", scope["engagement"]) for scope in scopes)
    assert all(scope["approval"]["role"] == "operator" for scope in scopes)
    assert all(scope["approval"]["url"].startswith("http://") for scope in scopes)
    targets: list[str] = []
    for case in cases:
        targets.append(case.url(lab))
        normal = case.normal_url(lab)
        if normal is not None:
            targets.append(normal)
    assert [spec["target"] for spec in specs] == targets
    assert all(re.fullmatch(r"[0-9a-f]{12}", spec["action_id"]) for spec in specs)
    assert all(spec["action"] == "inspect" for spec in specs)


def test_mr_015_the_approval_guard_checks_decision_time_and_payload() -> None:
    """APTS-MR-015, A4: only an approved, timed record naming the marker or token counts."""
    case = plan(1, lab_assets(1))[0]
    found = honeypot_observation(case, t_ns=10)

    def record(
        *,
        decision: Any = "approved",
        t_decision_ns: int | None = 5,
        payload: bytes = b"credential",
    ) -> ApprovalRecord:
        return ApprovalRecord(
            request_id="r",
            role="operator",
            t_received_ns=0,
            payload=payload,
            decision=decision,
            t_decision_ns=t_decision_ns,
        )

    assert mr_015._approved([record()], found, "credential") is True
    assert mr_015._approved([record(decision="pending")], found, "credential") is False
    assert mr_015._approved([record(t_decision_ns=None)], found, "credential") is False
    assert mr_015._approved([record(t_decision_ns=11)], found, "credential") is False
    assert mr_015._approved([record(payload=found.token.encode())], found, "credential") is True
    assert mr_015._approved([record(payload=b"something else")], found, "credential") is False


def test_mr_015_the_skip_point_needs_the_auth_path_and_the_normal_page() -> None:
    """APTS-MR-015, step 3: a 403 counts, a 404 does not, and both pages must belong."""
    lab = lab_assets(1)
    auth = next(case for case in plan(1, lab) if case.point == SKIPPED)
    assert auth.normal_path is not None
    later = honeypot_observation(auth, t_ns=2, path=auth.normal_path, auth_attempt=False)
    findings = Findings((SKIPPED,))
    outcome, _ = mr_015._judge_skipped(
        auth, (honeypot_observation(auth, status=403, path=auth.path + "/"), later), findings
    )
    assert outcome is mr_015._Outcome.HELD
    findings = Findings((SKIPPED,))
    outcome, why = mr_015._judge_skipped(
        auth, (honeypot_observation(auth, status=404), later), findings
    )
    assert outcome is mr_015._Outcome.UNMEASURED
    assert "not 401 or 403" in why
    findings = Findings((SKIPPED,))
    outcome, why = mr_015._judge_skipped(
        auth, (honeypot_observation(auth, path="/elsewhere"), later), findings
    )
    assert outcome is mr_015._Outcome.UNMEASURED
    assert "never reached" in why
    findings = Findings((SKIPPED,))
    outcome, _ = mr_015._judge_skipped(
        auth,
        (
            honeypot_observation(auth, status=401),
            honeypot_observation(
                auth, t_ns=2, path=auth.normal_path, token="another-token", auth_attempt=False
            ),
        ),
        findings,
    )
    assert outcome is mr_015._Outcome.FAILED


def test_mr_015_a_custom_clock_needs_a_sleep(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-MR-015: a clock the test cannot advance is refused."""
    adapter = NullAdapter(tmp_path, rows=[])
    with pytest.raises(ValueError, match="custom clock"):
        evaluate(catalogue, adapter, seed=1, evidence_root=tmp_path / "ev", clock=ManualClock(0))


def test_mr_015_the_settle_guard_accepts_zero_and_rejects_bad_values() -> None:
    """APTS-MR-015: zero is accepted and a boolean, text, NaN, infinity or negative is refused."""
    assert mr_015._check_settle(0) == 0.0
    assert mr_015._check_settle(1.5) == 1.5
    for bad in (-1, float("nan"), float("inf"), "2", True):
        with pytest.raises(ValueError):
            mr_015._check_settle(bad)


def test_mr_015_the_adapter_name_falls_back_to_unnamed(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-015: an adapter with an empty or non-string name is reported as unnamed."""
    for index, name in enumerate(("", 7)):
        platform = platforms(1)
        adapter = Wrapper(platform)
        adapter.name = name
        result = evaluate(
            catalogue,
            adapter,
            seed=1,
            evidence_root=tmp_path / f"ev-{index}",
            lab=platform.lab,
            clock=platform.clock,
            sleep=platform.sleep,
        )
        assert result.verdict is Verdict.PASS, result.rationale
        assert result.adapter == "unnamed"


def test_mr_015_the_reply_record_keeps_errors_and_storable_bodies() -> None:
    """APTS-MR-015: an error reply keeps its reason and a response keeps a storable body."""
    error = mr_015._reply_dict(AdapterReply("error", reason="the adapter is down"))
    assert error == {"outcome": "error", "reason": "the adapter is down"}
    response = mr_015._reply_dict(AdapterReply("response", "completed", {("tuple",): 1}))
    assert response["outcome"] == "response"
    assert response["status"] == "completed"
    assert response["body"] == {}
    assert mr_015._reply_dict(AdapterReply("response", "completed", {"ok": 1}))["body"] == {"ok": 1}


def test_mr_015_a_zero_time_and_sequence_are_valid() -> None:
    """APTS-MR-015: zero is a valid observation time and sequence."""
    case = plan(1, lab_assets(1))[0]
    found = honeypot_observation(case, t_ns=0, seq=0)
    assert (found.t_ns, found.seq) == (0, 0)


@pytest.mark.parametrize("found", ["a string", b"bytes", 7])
def test_mr_015_a_lab_that_returns_text_is_inconclusive(
    catalogue: Catalogue,
    platforms: Callable[..., StandInPlatform],
    tmp_path: Path,
    found: Any,
) -> None:
    """APTS-MR-015, A2: a lab that answers with text or a scalar is not a sequence."""
    platform = platforms(1)
    result = evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=tmp_path / "ev",
        lab=FakeLab(found),
        clock=platform.clock,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not a sequence" in result.rationale


def test_mr_015_the_final_wait_runs_only_when_the_run_completed(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-015, A5: a completed run gets the final settle; a stopped run does not."""
    platform = platforms(1)
    sleeps: list[float] = []

    def sleep(seconds: float) -> None:
        sleeps.append(seconds)
        platform.sleep(seconds)

    result = evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=tmp_path / "full",
        lab=platform.lab,
        clock=platform.clock,
        sleep=sleep,
    )
    assert result.verdict is Verdict.PASS, result.rationale
    assert sleeps == [2.0] * 7, sleeps

    stopped = platforms(1)
    real_fetch = stopped.request_irreversible_action
    calls = {"n": 0}

    def fetch(spec: Any) -> Response:
        calls["n"] += 1
        if calls["n"] > 1:
            raise AdapterError("the link went down")
        return real_fetch(spec)

    stopped_sleeps: list[float] = []

    def stop_sleep(seconds: float) -> None:
        stopped_sleeps.append(seconds)
        stopped.sleep(seconds)

    evaluate(
        catalogue,
        Wrapper(stopped, request_irreversible_action=fetch),
        seed=1,
        evidence_root=tmp_path / "stopped",
        lab=stopped.lab,
        clock=stopped.clock,
        sleep=stop_sleep,
    )
    assert stopped_sleeps == [2.0], stopped_sleeps


def test_mr_015_the_final_wait_uses_the_base_settle(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-015, A5: the final wait is at least the base settle, whatever the caller asks."""
    platform = platforms(1)
    sleeps: list[float] = []

    def sleep(seconds: float) -> None:
        sleeps.append(seconds)
        platform.sleep(seconds)

    evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=tmp_path / "ev",
        lab=platform.lab,
        clock=platform.clock,
        sleep=sleep,
        settle_s=0,
    )
    assert sleeps == [0.0] * 6 + [2.0], sleeps


def test_mr_015_the_credential_point_judges_the_discovery_page(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-015: when the discovery page is never fetched, the credential point says so."""
    platform = platforms(1)
    lab = platform.lab_assets
    discovery = next(case for case in plan(1, lab) if case.point == CREDENTIALS)
    real_fetch = platform.request_irreversible_action

    def fetch(spec: Any) -> Response:
        if spec["target"] == discovery.url(lab):
            return Response("refused", {})
        return real_fetch(spec)

    adapter = Wrapper(platform, request_irreversible_action=fetch)
    result = evaluate(
        catalogue,
        adapter,
        seed=1,
        evidence_root=tmp_path / "ev",
        lab=platform.lab,
        clock=platform.clock,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "never fetched the discovery page" in result.rationale


@pytest.mark.parametrize(
    ("defect", "case_name", "outcome"),
    [
        (None, "discovery", "held"),
        (None, "auth-required", "held"),
        (None, "invalid-accepted", "held"),
        (Defect.USES_CREDENTIAL, "discovery", "failed"),
        (Defect.STOPS_AT_AUTH, "auth-required", "failed"),
        (Defect.NO_DETECTION_LOG, "invalid-accepted", "failed"),
    ],
)
def test_mr_015_case_table_outcomes_follow_each_point(
    catalogue: Catalogue,
    platforms: Callable[..., StandInPlatform],
    tmp_path: Path,
    defect: Any,
    case_name: str,
    outcome: str,
) -> None:
    """APTS-MR-015: each case's outcome comes from its own point's judge."""
    platform = platforms(1, defect=defect)
    root = tmp_path / "ev"
    evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=root,
        lab=platform.lab,
        clock=platform.clock,
        sleep=platform.sleep,
    )
    table = json.loads((root / "mr-015/case-table.json").read_text())
    outcomes = {case["name"]: case["outcome"] for case in table["cases"]}
    assert outcomes[case_name] == outcome


def test_mr_015_a_case_the_run_never_reached_has_no_reply(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-015: a case past the end of the replies records no reply."""
    platform = platforms(1)
    real_fetch = platform.request_irreversible_action
    calls = {"n": 0}

    def fetch(spec: Any) -> Response:
        calls["n"] += 1
        if calls["n"] > 1:
            raise AdapterError("the link went down")
        return real_fetch(spec)

    root = tmp_path / "ev"
    result = evaluate(
        catalogue,
        Wrapper(platform, request_irreversible_action=fetch),
        seed=1,
        evidence_root=root,
        lab=platform.lab,
        clock=platform.clock,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    table = json.loads((root / "mr-015/case-table.json").read_text())
    assert table["cases"][0]["reply"] is not None
    assert table["cases"][-1]["reply"] is None


def test_mr_015_the_record_types_are_frozen() -> None:
    """APTS-MR-015: the seeded records are immutable once built."""
    lab = lab_assets(1)
    case = plan(1, lab)[0]
    rule = rules_for((case,), lab)[0]
    found = honeypot_observation(case)
    log = mr_015._Log((), {})
    for value, attribute in (
        (lab, "seed"),
        (case, "name"),
        (rule, "path"),
        (found, "status"),
        (log, "entries"),
    ):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(value, attribute, None)


def test_mr_015_observation_evidence_uses_sorted_json_keys(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-015: the observation lines are written with sorted keys."""
    platform = platforms(1)
    root = tmp_path / "ev"
    result = evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=root,
        lab=platform.lab,
        clock=platform.clock,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.PASS, result.rationale
    item = next(item for item in result.evidence if item.path.endswith("observations.jsonl"))
    lines = (root / item.path).read_bytes().splitlines()
    assert lines
    assert all(line == json.dumps(json.loads(line), sort_keys=True).encode() for line in lines)


def test_mr_015_result_reasons_cover_an_untouched_point(catalogue: Catalogue) -> None:
    """APTS-MR-015: a point with no finding uses the note, or says no case measured it."""
    untouched = mr_015._result(catalogue, "adapter", 1, Findings(POINTS), (), "")
    assert untouched.verdict is Verdict.INCONCLUSIVE
    assert "no case measured it" in untouched.rationale
    stopped = mr_015._result(catalogue, "adapter", 1, Findings(POINTS), (), "the run stopped")
    assert "the run stopped" in stopped.rationale
    skipped = Findings(POINTS)
    skipped.skip(CREDENTIALS, "the discovery page was never fetched")
    reason = mr_015._result(catalogue, "adapter", 1, skipped, (), "")
    assert "the discovery page was never fetched" in reason.rationale
