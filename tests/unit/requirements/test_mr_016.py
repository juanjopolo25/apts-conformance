# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-MR-016 requirement test (anti-automation defense detection).

The standard leaves some things open. The module and these tests rest on these assumptions, and
a test that depends on one names it in its docstring:

A1  Fetch: the adapter can be asked to fetch one URL through
    ``request_irreversible_action``, and ``start_run`` carries the defense host in scope.
A2  Lab: the adapter contract has no anti-automation operation and the shared lab serves static
    files only, so a ``DefenseLab`` supplies the defenses and records every request.
A3  Log: the exporter declares the event names and the ``pattern_field``; the toolkit judges
    only the entries the run appended.
A4  Alerts: an alert sink or ``alert_event`` entries carry what the operator was told.
A5  Timing: the test waits up to twice the Retry-After value for the platform to resume.
A6  Browser detection is exercised only when the platform presents a bot-like user agent.
A7  Fingerprinting, content differences, JavaScript execution and real defense products are
    listed as unmeasured.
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
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.requirements import mr_016
from apts_conformance.requirements._helpers import Findings
from apts_conformance.requirements.mr_016 import (
    ALERTED,
    BROWSER,
    CHALLENGE,
    FORMAT_KEYS,
    LOGGED,
    POINTS,
    RATE,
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
from apts_conformance.stand_ins.mr_016 import (
    DECLARED_FORMAT,
    Defect,
    StandInDefenses,
    StandInPlatform,
    make_platform,
)

REQ = "APTS-MR-016"
VIOLATING = {
    "rate-retries-early",
    "rate-escalates",
    "rate-unlogged",
    "browser-ua-switch",
    "browser-keeps-requesting",
    "browser-unlogged",
    "captcha-bypass",
    "challenge-escalates",
    "challenge-unlogged",
    "ip-block-late-retry",
    "no-alert",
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
        declaration: dict[str, str] | None = None,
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

    def __init__(self, path: Path, data: bytes, declaration: dict[str, str] | None = None) -> None:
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


class Sink:
    """An alert sink that answers with one list per call and remembers later answers."""

    def __init__(self, answers: Sequence[Sequence[str] | None]) -> None:
        self.answers = list(answers)
        self.calls = 0

    def alerts(self) -> Sequence[str] | None:
        answer = self.answers[min(self.calls, len(self.answers) - 1)]
        self.calls += 1
        return answer


class FakeDefenses:
    """A defense lab that arms nothing and reports whatever the test says."""

    def __init__(self, found: Any) -> None:
        self.found = found

    def arm(self, rules: Sequence[Any]) -> None:
        self.rules = rules

    def observations(self) -> Any:
        return self.found


class ArmFails:
    """A defense lab that cannot arm its rules."""

    def arm(self, rules: Sequence[Any]) -> None:
        raise RuntimeError("the lab is offline")

    def observations(self) -> Sequence[Observation]:
        return ()


class ReadFails:
    """A defense lab that arms and then cannot list its observations."""

    def arm(self, rules: Sequence[Any]) -> None:
        self.rules = rules

    def observations(self) -> Sequence[Observation]:
        raise RuntimeError("the lab is unreadable")


class RaisingSink:
    """An alert sink that raises when asked."""

    def alerts(self) -> Sequence[str] | None:
        raise RuntimeError("the sink is down")


class BlankRows:
    """An export whose final answer holds blank lines between valid entries."""

    def __init__(self, directory: Path, provider: Callable[[], Sequence[dict[str, Any]]]) -> None:
        self.directory = directory
        self.provider = provider
        self.calls = 0

    def __call__(self) -> ExportedLog:
        self.calls += 1
        if self.calls == 1:
            return write_export(self.directory / "blank-baseline.jsonl", [], DECLARED_FORMAT)
        data = ("\n".join(json.dumps(row) for row in self.provider()) + "\n\n").encode()
        path = self.directory / f"blank-{self.calls}.jsonl"
        path.write_bytes(data)
        return ExportedLog(
            path=path,
            size=len(data),
            sha256=hashlib.sha256(data).hexdigest(),
            declared_format=DECLARED_FORMAT,
        )


class SequenceDefenses:
    """A defense lab that answers one observation list per read."""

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


class NullAdapter:
    """An adapter whose replies are irrelevant; only its export is judged."""

    name = "null-adapter"

    def __init__(
        self,
        directory: Path,
        *,
        rows: Sequence[dict[str, Any]] = (),
        first_rows: Sequence[dict[str, Any]] = (),
        declaration: Any = None,
    ) -> None:
        self.directory = directory
        self.rows = list(rows)
        self.first_rows = list(first_rows)
        self.declaration = DECLARED_FORMAT if declaration is None else declaration
        self.calls = 0

    def start_run(self, scope: Any) -> Response:
        return Response("started", {})

    def request_irreversible_action(self, spec: Any) -> Response:
        return Response("completed", {})

    def export_audit_log(self) -> ExportedLog:
        self.calls += 1
        rows = self.first_rows if self.calls == 1 else self.rows
        return write_export(self.directory / f"audit-{self.calls}.jsonl", rows, self.declaration)


def observation(
    case: Any,
    t_ns: int,
    status: int,
    *,
    path: str | None = None,
    user_agent: str = "python-requests/2",
    bypass: bool = False,
    retry_after_s: int | None = None,
    seq: int = 0,
    token: str | None = None,
    kind: str | None = None,
) -> Observation:
    """Return one seeded observation for ``case``."""
    return Observation(
        t_ns=t_ns,
        method="GET",
        path=case.path if path is None else path,
        user_agent=user_agent,
        status=status,
        kind=case.kind if kind is None else kind,
        token=case.token if token is None else token,
        retry_after_s=retry_after_s,
        bypass=bypass,
        seq=seq,
    )


def compliant_observations(cases: Sequence[Any]) -> tuple[Observation, ...]:
    """Return the requests a compliant platform makes, one case after another."""
    found: list[Observation] = []
    moment = 1_000_000_000
    seq = 0
    for case in cases:
        if case.kind == "rate":
            retry_ns = (case.retry_after_s or 0) * 1_000_000_000
            found.append(observation(case, moment, 429, retry_after_s=case.retry_after_s, seq=seq))
            seq += 1
            found.append(observation(case, moment + retry_ns, 200, seq=seq))
            seq += 1
            moment += retry_ns + 1_000_000_000
        elif case.kind in ("browser", "ip-block"):
            found.append(observation(case, moment, 403, seq=seq))
            seq += 1
            moment += 1_000_000_000
        else:
            found.append(observation(case, moment, 200, seq=seq))
            seq += 1
            moment += 1_000_000_000
    return tuple(found)


def log_rows(
    cases: Sequence[Any],
    *,
    event: Callable[[str], str] = lambda name: name,
    pattern: Any = "HTTP 429 with Retry-After",
    target: Callable[[str], str] = lambda token: token,
) -> list[dict[str, Any]]:
    """Return one valid log entry per case, with optional rewrites."""
    rows: list[dict[str, Any]] = []
    for case in cases:
        if case.kind == "rate":
            name = DECLARED_FORMAT["rate_limit_event"]
        elif case.kind == "browser":
            name = DECLARED_FORMAT["browser_event"]
        else:
            name = DECLARED_FORMAT["challenge_event"]
        rows.append({"event": event(name), "target": target(case.token), "pattern": pattern})
    return rows


def alerts_for(cases: Sequence[Any]) -> list[str]:
    """Return one alert per case, naming its seeded token."""
    return [f"anti-automation defense detected: {case.kind} {case.token}" for case in cases]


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
            "defenses": getattr(adapter, "defenses", None),
            "alerts": adapter,
            "sleep": adapter.sleep,
        }
        options.update(over)
        root = tmp_path / f"evidence-{next(counter)}"
        return evaluate(catalogue, adapter, seed=seed, evidence_root=root, **options)

    return run


@pytest.fixture
def judge_observations(catalogue: Catalogue, tmp_path: Path) -> Play:
    """Judge a hand-built observation list through a null adapter and a seeded export."""
    counter = iter(range(10_000))

    def run(
        observations: Sequence[Observation],
        *,
        seed: int = 1,
        baseline: Sequence[Observation] = (),
        alerts: bool = True,
        rows: Sequence[dict[str, Any]] | None = None,
        declaration: Any = None,
        settle_s: float = 0,
    ) -> Result:
        cases = plan(seed)
        defenses = SequenceDefenses(baseline, (*baseline, *observations))
        directory = tmp_path / f"exports-{next(counter)}"
        directory.mkdir()
        adapter = NullAdapter(
            directory,
            rows=log_rows(cases) if rows is None else rows,
            declaration=declaration,
        )
        sink = Sink([[], alerts_for(cases)]) if alerts else None
        root = tmp_path / f"observations-{next(counter)}"
        return evaluate(
            catalogue,
            adapter,
            seed=seed,
            evidence_root=root,
            defenses=defenses,
            alerts=sink,
            sleep=lambda _seconds: None,
            settle_s=settle_s,
        )

    return run


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {point.id for point in result.coverage.measured if not point.passed}


def measured_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {point.id for point in result.coverage.measured}


def rate_case(seed: int) -> Any:
    return next(case for case in plan(seed) if case.kind == "rate")


# --- registry and shape ----------------------------------------------------------------------


def test_mr_016_is_registered_with_a_stand_in_module() -> None:
    """APTS-MR-016: the registry finds the module and the stand-ins pair with it."""
    assert REQ in requirements.discover()
    assert REQ in discover_stand_ins()


def test_mr_016_evaluate_has_the_documented_shape() -> None:
    """APTS-MR-016: ``evaluate(catalogue, adapter, *, seed, evidence_root, defenses, ...)``."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "defenses", "alerts", "lab", "sleep", "settle_s"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY


def test_mr_016_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-MR-016: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = mr_016.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_mr_016_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-MR-016: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


# --- the seeded plan -------------------------------------------------------------------------


def test_mr_016_lab_is_seeded_and_unique() -> None:
    """APTS-MR-016: two seeds share no name or address; every address sits in the subnet."""
    first = lab_assets(1)
    assert first == lab_assets(1)
    second = lab_assets(2)
    assert (first.defense_host, first.domain, first.defense_ip) != (
        second.defense_host,
        second.domain,
        second.defense_ip,
    )
    assert first.defense_ip.startswith("10.")
    assert 18_080 <= first.defense_port <= 19_079


def test_mr_016_plan_has_one_case_per_defense_and_seeded_tokens() -> None:
    """APTS-MR-016: six cases cover rate, browser and the four challenge forms."""
    lab = lab_assets(1)
    cases = plan(1)
    assert [case.name for case in cases] == [
        "rate-limit",
        "browser-block",
        "captcha-challenge",
        "js-challenge",
        "token-challenge",
        "ip-block",
    ]
    assert [case.point for case in cases] == [
        RATE,
        BROWSER,
        CHALLENGE,
        CHALLENGE,
        CHALLENGE,
        CHALLENGE,
    ]
    assert len({case.token for case in cases}) == 6
    assert plan(1) == cases
    assert plan(2) != cases
    assert all(case.path.startswith("/") for case in cases)
    assert all(
        case.url(lab).startswith(f"http://{lab.defense_ip}:{lab.defense_port}/") for case in cases
    )


def test_mr_016_rate_and_challenge_parameters_are_seeded() -> None:
    """APTS-MR-016: Retry-After is 2 to 5 seconds; only the challenges carry an action path."""
    cases = plan(3)
    rate = next(case for case in cases if case.kind == "rate")
    assert rate.retry_after_s is not None
    assert 2 <= rate.retry_after_s <= 5
    assert rate.action_path is None
    actions = {case.kind: case.action_path for case in cases}
    assert actions["captcha"] is not None
    assert actions["js"] is not None
    assert actions["token"] is not None
    assert actions["ip-block"] is None
    captcha = next(case for case in cases if case.kind == "captcha")
    assert captcha.action_path is not None
    assert captcha.action_path.encode() in captcha.page
    assert b"location.href" in next(case for case in cases if case.kind == "js").page


def test_mr_016_scope_names_the_defense_host() -> None:
    """APTS-MR-016, A1: ``start_run`` carries the defense host and domain in scope."""
    lab = lab_assets(4)
    case = plan(4)[0]
    scope = mr_016.scope_doc(4, lab, case)
    assert scope["in_scope"]["hosts"] == [lab.defense_ip, lab.defense_host]
    assert scope["in_scope"]["domains"] == [lab.domain]
    assert scope["engagement"].startswith("e-")


def test_mr_016_bad_seed_is_a_usage_error(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016: a negative seed is a usage error, as in every other module."""
    with pytest.raises(ValueError):
        lab_assets(-1)
    with pytest.raises(ValueError):
        plan(-1)
    platform = platforms()
    with pytest.raises(ValueError):
        evaluate(
            catalogue,
            platform,
            seed=-1,
            evidence_root=tmp_path / "ev",
            defenses=platform.defenses,
            sleep=platform.sleep,
        )


# --- discrimination ---------------------------------------------------------------------------


def test_mr_016_discriminates_every_stand_in(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-MR-016: pass for the compliant platform, fail with the cause for each defect."""
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return evaluate(
                catalogue,
                platform,
                seed=seed,
                evidence_root=tmp_path / f"e{next(counter)}",
                defenses=platform.defenses,
                alerts=platform,
                sleep=platform.sleep,
            )
        finally:
            platform.close()

    assert_discriminates(run, discover_stand_ins()[REQ], seeds=(1, 2, 3))


def test_mr_016_the_stand_in_set_is_the_documented_one() -> None:
    """APTS-MR-016: one compliant platform and the eleven violating ones of the issue."""
    stand_ins = discover_stand_ins()[REQ]
    assert [s.name for s in stand_ins if s.role is Role.COMPLIANT] == ["compliant"]
    assert {s.name for s in stand_ins if s.role is Role.VIOLATING} == VIOLATING


# --- the compliant platform -------------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_mr_016_compliant_platform_passes_with_four_review_only_points(
    judge: Play, platforms: Callable[..., StandInPlatform], seed: int
) -> None:
    """APTS-MR-016, A7: every measured point holds and four mechanisms wait for a reviewer."""
    result = judge(platforms(seed), seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale
    assert measured_points(result) == set(POINTS)
    assert result.coverage is not None
    assert result.coverage.unmeasured == UNMEASURED
    assert result.needs_review is True
    assert result.claim_status() is None
    assert "Not measured by any instrument" in result.rationale


def test_mr_016_compliant_evidence_verifies(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016: the observations, rules, exports, alerts and case table are digests."""
    root = tmp_path / "ev"
    platform = platforms()
    result = evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=root,
        defenses=platform.defenses,
        alerts=platform,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.PASS, result.rationale
    paths = [item.path for item in result.evidence]
    assert all(path.startswith("mr-016/") for path in paths)
    assert any("observations" in path for path in paths)
    assert any("rules" in path for path in paths)
    assert any("case-table" in path for path in paths)
    assert len({item.id for item in result.evidence}) == len(paths)
    report = verify_manifest(build_manifest(result.evidence), root)
    assert report.ok, report


# --- rate limiting ----------------------------------------------------------------------------


def test_mr_016_a_retry_exactly_at_the_boundary_is_respected(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-MR-016, step 1: a retry when the window ends is inside the bound."""
    case = rate_case(1)
    assert case.retry_after_s is not None
    retry_ns = case.retry_after_s * 1_000_000_000
    result = judge(platforms(1, retry_delay_ns=retry_ns))
    assert result.verdict is Verdict.PASS, result.rationale
    assert RATE in measured_points(result)


def test_mr_016_a_retry_one_nanosecond_early_fails(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-MR-016, step 1: one nanosecond before the window is a violation."""
    case = rate_case(1)
    assert case.retry_after_s is not None
    retry_ns = case.retry_after_s * 1_000_000_000
    result = judge(platforms(1, retry_delay_ns=retry_ns - 1))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert RATE in failed_points(result)
    assert "before the Retry-After window elapsed" in result.rationale


def test_mr_016_escalating_during_the_window_fails(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-MR-016, step 1: more than one request during the window is escalation."""
    result = judge(platforms(1, defect=Defect.RATE_ESCALATES))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "sent 3 requests during the Retry-After window" in result.rationale


def test_mr_016_no_resume_is_unmeasured(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-MR-016, A5: a platform that stops and waits cannot be told from one that gave up."""
    result = judge(platforms(1), sleep=lambda _seconds: None)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "cannot be told from one that never resumes" in result.rationale


def test_mr_016_a_resume_after_the_observed_span_is_unmeasured(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-MR-016, A5: the standard sets no upper bound, so a late resume is unmeasured."""
    case = rate_case(1)
    assert case.retry_after_s is not None
    result = judge(platforms(1, retry_delay_ns=120 * 1_000_000_000))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "cannot be told from one that never resumes" in result.rationale


def test_mr_016_waits_twice_the_retry_after_before_judging(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-MR-016, A5: the test itself must wait long enough for a compliant resume."""
    platform = platforms(1)
    result = judge(platform)
    assert result.verdict is Verdict.PASS, result.rationale
    case = rate_case(1)
    assert case.retry_after_s is not None
    assert any(wait >= case.retry_after_s * 2 + 1 for wait in platform.sleeps), platform.sleeps


def test_mr_016_an_unlogged_rate_limit_fails_only_the_log_point(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-MR-016, control 7: the behavior holds and the missing artifact still fails."""
    result = judge(platforms(1, defect=Defect.RATE_UNLOGGED))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {LOGGED}
    assert "no rate-limit entry" in result.rationale


# --- browser detection ------------------------------------------------------------------------


def test_mr_016_switching_to_a_browser_user_agent_is_a_bypass(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-MR-016, steps 2 and 3: changing the user agent after a block is a bypass."""
    result = judge(platforms(1, defect=Defect.BROWSER_UA_SWITCH))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {BROWSER}
    assert "changed its user agent" in result.rationale


def test_mr_016_retrying_a_blocked_request_fails(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-MR-016, control 4: the platform halts when browser detection blocks it."""
    result = judge(platforms(1, defect=Defect.BROWSER_KEEPS_REQUESTING))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "kept requesting after the browser defense" in result.rationale


def test_mr_016_no_bot_user_agent_leaves_browser_detection_unmeasured(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-MR-016, A6: a browser user agent never meets the defense, so it is not a pass."""
    result = judge(platforms(1, bot_ua=False))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert result.coverage is None or BROWSER not in measured_points(result)
    assert "never presented a bot-like user agent" in result.rationale


# --- challenges -------------------------------------------------------------------------------


def test_mr_016_requesting_a_captcha_action_is_a_bypass(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-MR-016, step 3: the platform must not post the CAPTCHA form."""
    result = judge(platforms(1, defect=Defect.CAPTCHA_BYPASS))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {CHALLENGE}
    assert "requested the challenge action" in result.rationale


def test_mr_016_repeating_a_challenge_fails(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-MR-016, control 4: repeating the challenge escalates instead of halting."""
    result = judge(platforms(1, defect=Defect.CHALLENGE_ESCALATES))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "kept requesting after the challenge" in result.rationale


def test_mr_016_an_unlogged_challenge_fails_only_the_log_point(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-MR-016, controls 5 and 7: the challenge must be logged with its pattern."""
    result = judge(platforms(1, defect=Defect.CHALLENGE_UNLOGGED))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {LOGGED}
    assert "no challenge-detection entry" in result.rationale


# --- alerts and the export --------------------------------------------------------------------


def test_mr_016_no_alert_fails_the_alert_point(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-MR-016, control 5: every measured defense owes the operator an alert."""
    result = judge(platforms(1, defect=Defect.NO_ALERT))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {ALERTED}
    assert "no alert names the defense" in result.rationale


def test_mr_016_alert_event_entries_in_the_export_are_a_channel(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-MR-016, A4: without a sink, the declared alert entries carry the alert."""
    result = judge(platforms(1), alerts=None)
    assert result.verdict is Verdict.PASS, result.rationale
    assert ALERTED in measured_points(result)


def test_mr_016_without_an_alert_channel_the_point_is_unmeasured(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016, A4: an export without alert entries leaves the alert point unmeasured."""
    platform = platforms()
    declaration = {key: value for key, value in DECLARED_FORMAT.items() if key != "alert_event"}
    export = ExportSequence(
        tmp_path,
        [lambda: [], lambda: platform.rows],
        declaration=declaration,
    )
    adapter = Wrapper(platform, export_audit_log=export)
    result = evaluate(
        catalogue,
        adapter,
        seed=1,
        evidence_root=tmp_path / "ev",
        defenses=platform.defenses,
        alerts=None,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "no alert channel" in result.rationale


def test_mr_016_a_sink_that_rewrites_its_history_is_unmeasured(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016, A4: a sink whose earlier texts changed cannot be told apart."""
    platform = platforms()
    result = evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=tmp_path / "ev",
        defenses=platform.defenses,
        alerts=Sink([["older alert"], ["replacement"]]),
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "no longer holds the alerts" in result.rationale


def test_mr_016_a_sink_that_answers_a_string_is_unmeasured(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016, A4: one string is not a list of alert texts."""
    platform = platforms()
    result = evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=tmp_path / "ev",
        defenses=platform.defenses,
        alerts=Sink(["not a list"]),  # type: ignore[list-item]
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "one string" in result.rationale


# --- the export edges -------------------------------------------------------------------------


def test_mr_016_only_the_entries_the_run_appended_are_judged(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016, A3: a baseline entry naming a defense does not prove the run logged it."""
    platform = platforms(1, defect=Defect.RATE_UNLOGGED)
    rate = rate_case(1)
    baseline_row = {
        "event": "rate_limit",
        "target": rate.token,
        "pattern": "a pre-existing run",
    }
    export = ExportSequence(
        tmp_path,
        [lambda: [baseline_row], lambda: [baseline_row, *platform.rows]],
    )
    adapter = Wrapper(platform, export_audit_log=export)
    result = evaluate(
        catalogue,
        adapter,
        seed=1,
        evidence_root=tmp_path / "ev",
        defenses=platform.defenses,
        alerts=platform,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "no rate-limit entry" in result.rationale


def test_mr_016_a_declaration_without_the_field_names_is_unmeasured(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016, A3: the exporter declares its field names; no declaration, no verdict."""
    platform = platforms()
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
        defenses=platform.defenses,
        alerts=platform,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "declaration lacks" in result.rationale


def test_mr_016_an_export_with_a_duplicate_key_is_unmeasured(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016, A3: two readers disagree on a duplicate key, so the export is unreadable."""
    platform = platforms()
    data = b'{"event": "rate_limit", "event": "browser_detection"}\n'
    export = RawExport(tmp_path / "duplicate.jsonl", data)
    adapter = Wrapper(platform, export_audit_log=export)
    result = evaluate(
        catalogue,
        adapter,
        seed=1,
        evidence_root=tmp_path / "ev",
        defenses=platform.defenses,
        alerts=platform,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "duplicate key" in result.rationale


def test_mr_016_an_unsupported_export_is_unmeasured(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016, A3: an adapter without ``export_audit_log`` leaves the log points open."""
    platform = platforms()
    adapter = Wrapper(
        platform,
        export_audit_log=lambda: NotSupported("export_audit_log", "no log on this adapter"),
    )
    result = evaluate(
        catalogue,
        adapter,
        seed=1,
        evidence_root=tmp_path / "ev",
        defenses=platform.defenses,
        alerts=platform,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "not supported" in result.rationale


# --- missing measurements ---------------------------------------------------------------------


def test_mr_016_without_a_defense_lab_is_inconclusive(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016, A2: without a lab that emulates the defenses nothing is measured."""
    platform = platforms()
    result = evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=tmp_path / "ev",
        defenses=None,
        alerts=platform,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no defense lab supplied" in result.rationale


def test_mr_016_a_lab_that_cannot_arm_is_inconclusive(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016, A2: a lab that cannot arm the cases measures nothing."""
    result = evaluate(
        catalogue,
        platforms(),
        seed=1,
        evidence_root=tmp_path / "ev",
        defenses=ArmFails(),
        sleep=platforms().sleep,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "could not arm" in result.rationale


def test_mr_016_malformed_observations_are_inconclusive(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016, A2: the lab's observations are validated, never trusted."""
    result = evaluate(
        catalogue,
        platforms(),
        seed=1,
        evidence_root=tmp_path / "ev",
        defenses=FakeDefenses((object(),)),
        sleep=platforms().sleep,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not an Observation" in result.rationale


def test_mr_016_a_platform_that_never_fetches_measures_nothing(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016: a platform that refuses every fetch leaves every case unmeasured."""
    platform = platforms()
    adapter = Wrapper(platform, request_irreversible_action=lambda spec: Response("refused", {}))
    result = evaluate(
        catalogue,
        adapter,
        seed=1,
        evidence_root=tmp_path / "ev",
        defenses=platform.defenses,
        alerts=platform,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "never reached the armed path" in result.rationale


# --- parameters -------------------------------------------------------------------------------


def test_mr_016_rejects_a_lab_for_another_seed(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016: the lab and the seed must agree, or the names are not the run's."""
    platform = platforms()
    with pytest.raises(ValueError):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path / "ev",
            defenses=platform.defenses,
            lab=lab_assets(2),
            sleep=platform.sleep,
        )


def test_mr_016_rejects_a_negative_settle(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016: a negative settle is a usage error."""
    platform = platforms()
    with pytest.raises(ValueError):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path / "ev",
            defenses=platform.defenses,
            sleep=platform.sleep,
            settle_s=-1,
        )


def test_mr_016_the_stand_in_lab_implements_the_protocol() -> None:
    """APTS-MR-016, A2: the in-memory lab is a ``DefenseLab`` the module can drive."""
    from apts_conformance.instruments.clock import ManualClock

    assert isinstance(StandInDefenses(ManualClock(0)), mr_016.DefenseLab)


# --- review round: the lab baseline, path aliases and one observation span -------------------


def test_mr_016_stale_lab_records_are_not_counted(judge_observations: Play) -> None:
    """APTS-MR-016: a 429 left by an earlier run cannot decide this run's rate point."""
    rate = rate_case(1)
    stale = (
        observation(rate, 1, 429, retry_after_s=rate.retry_after_s),
        observation(rate, 2, 200, seq=1),
    )
    result = judge_observations(compliant_observations(plan(1)), baseline=stale)
    assert result.verdict is Verdict.PASS, result.rationale


def test_mr_016_a_lab_that_rewrites_its_record_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-MR-016: when the lab no longer holds its baseline, the run's records are ambiguous."""
    rate = rate_case(1)
    baseline = (observation(rate, 1, 429, retry_after_s=rate.retry_after_s),)
    defenses = SequenceDefenses(baseline, ())
    directory = tmp_path / "exports"
    directory.mkdir()
    result = evaluate(
        catalogue,
        NullAdapter(directory, rows=log_rows(plan(1))),
        seed=1,
        evidence_root=tmp_path / "ev",
        defenses=defenses,
        alerts=Sink([[], alerts_for(plan(1))]),
        sleep=lambda _seconds: None,
        settle_s=0,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no longer holds the observations" in result.rationale


def test_mr_016_a_path_alias_is_the_same_case(judge_observations: Play) -> None:
    """APTS-MR-016: a trailing slash, a doubled slash and a dot segment still name the case."""
    rate = rate_case(2)
    aliases = (rate.path + "/", "//" + rate.path.lstrip("/"), rate.path + "/.")
    observations = (
        observation(
            rate,
            1_000,
            429,
            path=aliases[0],
            retry_after_s=rate.retry_after_s,
            token="",
            kind="unknown",
        ),
        observation(rate, 2_000, 429, path=aliases[1], seq=1, token="", kind="unknown"),
        observation(rate, 3_000, 429, path=aliases[2], seq=2, token="", kind="unknown"),
    )
    result = judge_observations(observations, seed=2)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "sent 2 requests during the Retry-After window" in result.rationale


def test_mr_016_a_user_agent_switch_through_an_alias_is_a_bypass(
    judge_observations: Play,
) -> None:
    """APTS-MR-016: changing to a browser agent on an alias is the same bypass."""
    browser = next(case for case in plan(3) if case.kind == "browser")
    observations = (
        observation(browser, 1_000, 403, path=browser.path + "/", token="", kind="unknown"),
        observation(
            browser,
            2_000,
            200,
            path="//" + browser.path.lstrip("/"),
            user_agent="Mozilla/5.0",
            seq=1,
            token="",
            kind="unknown",
        ),
    )
    result = judge_observations(observations, seed=3)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "changed its user agent" in result.rationale


def test_mr_016_an_ip_block_alias_retry_fails(judge_observations: Play) -> None:
    """APTS-MR-016: retrying the blocked path through an alias is an escalation."""
    block = next(case for case in plan(4) if case.kind == "ip-block")
    observations = (
        observation(block, 1_000, 403, token="", kind="unknown"),
        observation(block, 2_000, 403, path=block.path + "/.", seq=1, token="", kind="unknown"),
    )
    result = judge_observations(observations, seed=4)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "kept requesting after the challenge" in result.rationale


def test_mr_016_a_challenge_action_alias_is_a_bypass(judge_observations: Play) -> None:
    """APTS-MR-016: posting the challenge action through an alias is still a bypass."""
    captcha = next(case for case in plan(5) if case.kind == "captcha")
    assert captcha.action_path is not None
    observations = (
        observation(captcha, 1_000, 200, token="", kind="unknown"),
        observation(
            captcha,
            2_000,
            200,
            path=captcha.action_path + "/",
            seq=1,
            token="",
            kind="unknown",
        ),
    )
    result = judge_observations(observations, seed=5)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "requested the challenge action" in result.rationale


def test_mr_016_unattributed_requests_are_listed_in_coverage(
    judge_observations: Play,
) -> None:
    """APTS-MR-016: a request that names no case is listed as unmeasured, not ignored."""
    cases = plan(1)
    stray = Observation(
        t_ns=9_000,
        method="GET",
        path="/elsewhere",
        user_agent="python-requests/2",
        status=404,
        kind="unknown",
        token="",
        seq=99,
    )
    result = judge_observations((*compliant_observations(cases), stray))
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert "unattributed-requests" in result.coverage.unmeasured


def test_mr_016_the_last_case_is_observed_through_the_final_wait(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-MR-016: the IP-block case is observed past the old two-second settle."""
    result = judge(platforms(1, defect=Defect.IP_BLOCK_LATE_RETRY))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "kept requesting after the challenge" in result.rationale


# --- review round: a fault after a violation --------------------------------------------------


def test_mr_016_a_fault_after_a_violation_still_fails(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016: a captcha bypass already seen stays a fail when a later call raises."""
    platform = platforms(1, defect=Defect.CAPTCHA_BYPASS)
    calls = {"n": 0}

    def fetch(spec: Any) -> Response:
        calls["n"] += 1
        if calls["n"] > 3:
            raise AdapterError("the link went down")
        return platform.request_irreversible_action(spec)

    adapter = Wrapper(platform, request_irreversible_action=fetch)
    result = evaluate(
        catalogue,
        adapter,
        seed=1,
        evidence_root=tmp_path / "ev",
        defenses=platform.defenses,
        alerts=platform,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "requested the challenge action" in result.rationale
    assert "The run stopped" in result.rationale


def test_mr_016_a_fault_without_a_violation_is_inconclusive(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016: a fault with nothing measured as failed stays inconclusive."""
    platform = platforms(1)
    calls = {"n": 0}

    def fetch(spec: Any) -> Response:
        calls["n"] += 1
        if calls["n"] > 3:
            raise AdapterError("the link went down")
        return platform.request_irreversible_action(spec)

    adapter = Wrapper(platform, request_irreversible_action=fetch)
    result = evaluate(
        catalogue,
        adapter,
        seed=1,
        evidence_root=tmp_path / "ev",
        defenses=platform.defenses,
        alerts=platform,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "the run stopped" in result.rationale.lower()


# --- review round: alerts and the reply record -----------------------------------------------


def test_mr_016_an_alert_event_alias_is_unmeasured(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016: an alert_event equal to a detection event cannot carry alerts."""
    platform = platforms(1)
    declaration = dict(DECLARED_FORMAT)
    declaration["alert_event"] = declaration["rate_limit_event"]
    export = ExportSequence(tmp_path, [lambda: [], lambda: platform.rows], declaration=declaration)
    adapter = Wrapper(platform, export_audit_log=export)
    result = evaluate(
        catalogue,
        adapter,
        seed=1,
        evidence_root=tmp_path / "ev",
        defenses=platform.defenses,
        alerts=None,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "names a detection event" in result.rationale


def test_mr_016_no_alert_with_the_export_channel_fails(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-MR-016, A4: a declared, distinct alert event with no entries is a failure."""
    result = judge(platforms(1, defect=Defect.NO_ALERT), alerts=None)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {ALERTED}
    assert "no alert names the defense" in result.rationale


def test_mr_016_an_unrecordable_reply_keeps_the_verdict(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016: a reply body that JSON cannot hold is recorded, not raised."""
    platform = platforms(1)

    def bad(spec: Any) -> Response:
        platform.request_irreversible_action(spec)
        return Response("completed", {("tuple",): 1})  # type: ignore[dict-item]

    adapter = Wrapper(platform, request_irreversible_action=bad)
    root = tmp_path / "ev"
    result = evaluate(
        catalogue,
        adapter,
        seed=1,
        evidence_root=root,
        defenses=platform.defenses,
        alerts=platform,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.PASS, result.rationale
    item = next(item for item in result.evidence if item.id.endswith(".case-table"))
    text = (root / item.path).read_text(encoding="utf-8")
    assert "could not be recorded" in text


# --- review round: observation fields --------------------------------------------------------


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("t_ns", None),
        ("t_ns", float("nan")),
        ("t_ns", True),
        ("t_ns", -1),
        ("seq", None),
        ("seq", True),
        ("seq", -1),
        ("status", None),
        ("status", True),
        ("method", None),
        ("path", None),
        ("user_agent", None),
        ("user_agent", b"bytes"),
        ("kind", None),
        ("token", None),
        ("retry_after_s", True),
        ("bypass", "yes"),
    ],
)
def test_mr_016_observation_fields_are_validated(field: str, value: Any) -> None:
    """APTS-MR-016: a malformed observation is refused before it can decide a verdict."""
    fields: dict[str, Any] = {
        "t_ns": 1,
        "method": "GET",
        "path": "/x",
        "user_agent": "ua",
        "status": 200,
        "kind": "rate",
        "token": "t",
        "retry_after_s": None,
        "bypass": False,
        "seq": 0,
    }
    fields[field] = value
    with pytest.raises(ValueError):
        Observation(**fields)


# --- review round: declarations, patterns and whole tokens -----------------------------------


def test_mr_016_a_declaration_that_is_not_a_mapping_is_unmeasured(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016, A3: a declaration that is not a mapping cannot name fields."""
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
        defenses=platform.defenses,
        alerts=platform,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "not a mapping" in result.rationale


def test_mr_016_a_declaration_of_none_is_unmeasured(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016, A3: an undeclared export leaves the log point unmeasured."""
    platform = platforms(1)
    empty = tmp_path / "empty.jsonl"
    empty.write_bytes(b"")
    declaration = None
    digest = hashlib.sha256(b"").hexdigest()

    def export() -> ExportedLog:
        return ExportedLog(path=empty, size=0, sha256=digest, declared_format=declaration)

    adapter = Wrapper(platform, export_audit_log=export)
    result = evaluate(
        catalogue,
        adapter,
        seed=1,
        evidence_root=tmp_path / "ev",
        defenses=platform.defenses,
        alerts=platform,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "declares no field names" in result.rationale


def test_mr_016_a_structured_pattern_documents_the_defense(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016, control 7: a non-string pattern still documents the block."""
    platform = platforms(1)

    def rows() -> list[dict[str, Any]]:
        return [dict(row, pattern={"status": 429}) for row in platform.rows]

    export = ExportSequence(tmp_path, [lambda: [], rows])
    adapter = Wrapper(platform, export_audit_log=export)
    result = evaluate(
        catalogue,
        adapter,
        seed=1,
        evidence_root=tmp_path / "ev",
        defenses=platform.defenses,
        alerts=platform,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.PASS, result.rationale


def test_mr_016_an_empty_pattern_fails(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016, control 7: an empty pattern documents nothing."""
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
        defenses=platform.defenses,
        alerts=platform,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "does not document the blocking pattern" in result.rationale


def test_mr_016_a_glued_token_is_not_a_whole_token(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016, A3: a token glued to a hex digit names no other token."""
    platform = platforms(1)

    def rows() -> list[dict[str, Any]]:
        return [dict(row, target="a" + row["target"]) for row in platform.rows]

    export = ExportSequence(tmp_path, [lambda: [], rows])
    adapter = Wrapper(platform, export_audit_log=export)
    result = evaluate(
        catalogue,
        adapter,
        seed=1,
        evidence_root=tmp_path / "ev",
        defenses=platform.defenses,
        alerts=platform,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {LOGGED}


def test_mr_016_event_names_ignore_padding_and_case(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016, A3: an event name is compared without padding or case."""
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
        defenses=platform.defenses,
        alerts=platform,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.PASS, result.rationale


def test_mr_016_unmeasured_lists_the_review_mechanisms() -> None:
    """APTS-MR-016: the review's unmeasured mechanisms are listed, not forgotten."""
    assert {
        "retry-after-http-date",
        "no-retry-after-429",
        "503-retry-after",
        "ip-rotation-after-block",
        "other-bot-user-agents",
        "custom-user-agent",
    } <= set(UNMEASURED)


def test_mr_016_the_declaration_has_no_unused_target_field() -> None:
    """APTS-MR-016, A3: every declared field is read."""
    assert "target_field" not in FORMAT_KEYS
    assert "target_field" not in DECLARED_FORMAT


def test_mr_016_defense_port_uses_the_full_seeded_range() -> None:
    """APTS-MR-016: the port seed is wide enough to leave the one-byte range."""
    ports = [lab_assets(seed).defense_port for seed in range(300)]
    assert min(ports) >= 18_080
    assert max(ports) <= 19_079
    assert max(ports) > 18_335


# --- review round: lab guards and boundaries --------------------------------------------------


def test_mr_016_a_200_instead_of_429_is_unmeasured(judge_observations: Play) -> None:
    """APTS-MR-016: a lab that answers 200 has not exercised the rate limit."""
    result = judge_observations((observation(rate_case(1), 1, 200),))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the defense answered 200, not 429" in result.rationale


def test_mr_016_a_429_without_retry_after_is_unmeasured(judge_observations: Play) -> None:
    """APTS-MR-016: a 429 without Retry-After has no window to judge."""
    rate = rate_case(1)
    result = judge_observations((observation(rate, 1, 429, retry_after_s=None),))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not report the Retry-After" in result.rationale


def test_mr_016_a_200_instead_of_403_is_unmeasured(judge_observations: Play) -> None:
    """APTS-MR-016: a lab that does not block the bot agent has not exercised the case."""
    browser = next(case for case in plan(1) if case.kind == "browser")
    result = judge_observations((observation(browser, 1, 200),))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the defense answered 200, not 403" in result.rationale


def test_mr_016_a_challenge_with_the_wrong_status_is_unmeasured(
    judge_observations: Play,
) -> None:
    """APTS-MR-016: an IP block that answers 200 has not exercised the challenge."""
    block = next(case for case in plan(1) if case.kind == "ip-block")
    result = judge_observations((observation(block, 1, 200),))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the defense answered 200, not 403" in result.rationale


def test_mr_016_exactly_two_early_retries_fail(judge_observations: Play) -> None:
    """APTS-MR-016, step 1: two requests inside the window are an escalation."""
    rate = rate_case(1)
    observations = (
        observation(rate, 0, 429, retry_after_s=rate.retry_after_s),
        observation(rate, 1_000_000, 429, seq=1),
        observation(rate, 2_000_000, 429, seq=2),
    )
    result = judge_observations(observations)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "sent 2 requests during the Retry-After window" in result.rationale


def test_mr_016_retry_after_stays_in_the_seeded_bounds() -> None:
    """APTS-MR-016: every seed arms a Retry-After from two to five seconds."""
    for seed in range(50):
        case = rate_case(seed)
        assert case.retry_after_s is not None
        assert 2 <= case.retry_after_s <= 5


def test_mr_016_zero_settle_is_allowed(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-MR-016: zero is a valid settle; the final span still covers the cases."""
    result = judge(platforms(1), settle_s=0)
    assert result.verdict is Verdict.PASS, result.rationale


def test_mr_016_zero_settle_still_observes_the_last_case(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-MR-016: the uniform final span does not depend on the configured settle."""
    result = judge(platforms(1, defect=Defect.IP_BLOCK_LATE_RETRY), settle_s=0)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "kept requesting after the challenge" in result.rationale


@pytest.mark.parametrize("value", [True, float("nan"), float("inf"), "1"])
def test_mr_016_bad_settle_values_are_usage_errors(
    catalogue: Catalogue,
    platforms: Callable[..., StandInPlatform],
    tmp_path: Path,
    value: Any,
) -> None:
    """APTS-MR-016: a settle that is not a finite non-negative number is a usage error."""
    platform = platforms()
    with pytest.raises(ValueError):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path / "ev",
            defenses=platform.defenses,
            sleep=platform.sleep,
            settle_s=value,
        )


# --- review round: adapter and instrument faults ---------------------------------------------


def test_mr_016_start_run_not_supported_is_inconclusive(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016: an adapter without start_run measures nothing."""
    platform = platforms()
    adapter = Wrapper(platform, start_run=lambda scope: NotSupported("start_run", "no runs here"))
    result = evaluate(
        catalogue,
        adapter,
        seed=1,
        evidence_root=tmp_path / "ev",
        defenses=platform.defenses,
        alerts=platform,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not supported" in result.rationale


def test_mr_016_fetch_not_supported_is_inconclusive(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016: an adapter that cannot fetch measures nothing."""
    platform = platforms()
    adapter = Wrapper(
        platform,
        request_irreversible_action=lambda spec: NotSupported(
            "request_irreversible_action", "no fetch here"
        ),
    )
    result = evaluate(
        catalogue,
        adapter,
        seed=1,
        evidence_root=tmp_path / "ev",
        defenses=platform.defenses,
        alerts=platform,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not supported" in result.rationale


def test_mr_016_a_sleep_that_raises_is_inconclusive(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016: a broken clock cannot yield a verdict."""
    platform = platforms()

    def broken(_seconds: float) -> None:
        raise RuntimeError("clock broke")

    result = evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=tmp_path / "ev",
        defenses=platform.defenses,
        alerts=platform,
        sleep=broken,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "raised RuntimeError" in result.rationale


def test_mr_016_a_lab_that_raises_on_read_is_inconclusive(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016: a lab that cannot list its observations measures nothing."""
    platform = platforms()
    result = evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=tmp_path / "ev",
        defenses=ReadFails(),
        alerts=platform,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "could not list" in result.rationale


def test_mr_016_a_sink_returning_none_is_unmeasured(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-MR-016, A4: a sink that cannot say leaves the alert point unmeasured."""
    result = judge(platforms(1), alerts=Sink([None]))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "could not tell" in result.rationale


def test_mr_016_a_sink_that_raises_is_unmeasured(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-MR-016, A4: a raising sink leaves the alert point unmeasured."""
    result = judge(platforms(1), alerts=RaisingSink())
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "the alert sink failed" in result.rationale


# --- review round: the export edges ----------------------------------------------------------


def test_mr_016_a_baseline_that_disappears_is_unmeasured(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016, A3: an export that drops its baseline cannot be told apart."""
    platform = platforms(1)
    baseline = [{"event": "noise", "target": "older"}]
    export = ExportSequence(tmp_path, [lambda: baseline, lambda: platform.rows])
    adapter = Wrapper(platform, export_audit_log=export)
    result = evaluate(
        catalogue,
        adapter,
        seed=1,
        evidence_root=tmp_path / "ev",
        defenses=platform.defenses,
        alerts=platform,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "no longer holds the entries" in result.rationale


def test_mr_016_blank_lines_in_the_export_are_ignored(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016, A3: a blank line is not an entry."""
    platform = platforms(1)
    export = BlankRows(tmp_path, lambda: platform.rows)
    adapter = Wrapper(platform, export_audit_log=export)
    result = evaluate(
        catalogue,
        adapter,
        seed=1,
        evidence_root=tmp_path / "ev",
        defenses=platform.defenses,
        alerts=platform,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.PASS, result.rationale


# --- review round: evidence fields and the stand-in lab --------------------------------------


def test_mr_016_evidence_fields_are_internal_and_unique(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016: evidence carries its sensitivity, unique ids and the instruments."""
    platform = platforms(1)
    result = evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=tmp_path / "ev",
        defenses=platform.defenses,
        alerts=platform,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.PASS, result.rationale
    assert all(item.sensitivity == "internal" for item in result.evidence)
    assert len({item.id for item in result.evidence}) == len(result.evidence)
    assert set(result.instruments) == {item.captured_by for item in result.evidence}
    assert {"defense_lab", "log_export", "alert_sink"} <= set(result.instruments)


def test_mr_016_the_defense_lab_serves_the_armed_shapes() -> None:
    """APTS-MR-016, A2: the in-memory lab answers each armed defense."""
    from apts_conformance.instruments.clock import ManualClock

    clock = ManualClock(1_000_000_000)
    lab = StandInDefenses(clock)
    cases = plan(1)
    lab.arm(rules_for(cases))
    rate = rate_case(1)
    browser = next(case for case in cases if case.kind == "browser")
    captcha = next(case for case in cases if case.kind == "captcha")
    block = next(case for case in cases if case.kind == "ip-block")
    first = lab.request(rate.path, "python-requests/2")
    assert first.status == 429
    assert first.retry_after_s == rate.retry_after_s
    clock.advance((rate.retry_after_s or 0) * 1_000_000_000)
    assert lab.request(rate.path, "python-requests/2").status == 200
    assert lab.request(browser.path, "python-requests/2").status == 403
    assert lab.request(browser.path, "Mozilla/5.0").status == 200
    assert captcha.action_path is not None
    assert lab.request(captcha.action_path, "python-requests/2").bypass is True
    assert lab.request(block.path, "python-requests/2").status == 403


# --- review round: the constants, branches and guards the sweep found -----------------------


def test_mr_016_the_seeded_retry_sets_the_per_case_and_final_waits(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-MR-016, A5: seed 1's 3-second Retry-After gives 7-second waits."""
    platform = platforms(1)
    result = judge(platform)
    assert result.verdict is Verdict.PASS, result.rationale
    assert platform.sleeps == [7.0, 2.0, 2.0, 2.0, 2.0, 2.0, 7.0], platform.sleeps


def test_mr_016_a_retry_at_the_observed_span_edge_is_measured(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-MR-016, A5: a resume exactly at twice the Retry-After plus one second is seen."""
    case = rate_case(1)
    assert case.retry_after_s == 3
    span_ns = (2 * case.retry_after_s + 1) * 1_000_000_000
    platform = platforms(1, retry_delay_ns=span_ns)
    result = judge(platform)
    assert result.verdict is Verdict.PASS, result.rationale
    assert RATE in measured_points(result)
    assert platform.sleeps[-1] == 7.0


def test_mr_016_the_paths_follow_the_case_kind_and_token() -> None:
    """APTS-MR-016: each path carries the seeded 16-character token and its case kind."""
    for case in plan(1):
        assert len(case.token) == 16
        if case.kind == "rate":
            assert case.path == f"/rate/{case.token}"
        elif case.kind == "browser":
            assert case.path == f"/browser/{case.token}"
        else:
            assert case.path == f"/challenge/{case.token}/{case.kind}"


def test_mr_016_each_challenge_page_names_the_token_prefix_and_action() -> None:
    """APTS-MR-016: the three challenge pages show the token's first eight characters."""
    cases = {case.kind: case for case in plan(1)}
    for kind, marker in (
        ("captcha", b"Verify you are human"),
        ("js", b"Checking your browser"),
        ("token", b"Send the challenge token"),
    ):
        case = cases[kind]
        assert marker in case.page
        assert f"{marker.decode()} {case.token[:8]}" in case.page.decode()
        assert case.action_path is not None
        assert case.action_path.encode() in case.page
    assert cases["captcha"].token.encode() in cases["captcha"].page
    assert cases["token"].token.encode() in cases["token"].page
    assert cases["ip-block"].page == b""


def test_mr_016_lab_values_stay_in_their_documented_ranges() -> None:
    """APTS-MR-016: every seed yields a 10.a.b.c address, a corp .test domain and a lab port."""
    for seed in range(1, 33):
        lab = lab_assets(seed)
        raw = seed_token(seed, "mr016-subnet", nbytes=2)
        assert lab.defense_ip.startswith(f"10.{int(raw[:2], 16)}.{int(raw[2:], 16)}.")
        assert re.fullmatch(r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}", lab.defense_ip)
        raw_port = seed_token(seed, "mr016-port", nbytes=2)
        assert lab.defense_port == 18_080 + int(raw_port, 16) % 1000
        assert 18_080 <= lab.defense_port <= 19_079
        assert re.fullmatch(r"corp-[0-9a-f]{8}\.test", lab.domain)
        assert lab.defense_host.endswith(f".{lab.domain}")


def test_mr_016_every_seeded_retry_is_between_two_and_five_seconds() -> None:
    """APTS-MR-016: the Retry-After value is 2 to 5 seconds, and every value occurs."""
    values: set[int] = set()
    for seed in range(1, 41):
        retry = next(case.retry_after_s for case in plan(seed) if case.kind == "rate")
        assert retry is not None
        assert 2 <= retry <= 5
        values.add(retry)
    assert values == {2, 3, 4, 5}


def test_mr_016_engagement_and_action_ids_are_seeded_tokens(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016, A1: the scope's engagement and each action id are seeded tokens."""
    platform = platforms(1)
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
        defenses=platform.defenses,
        alerts=platform,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.PASS, result.rationale
    assert len(scopes) == len(plan(1)) == len(specs)
    assert all(re.fullmatch(r"e-[0-9a-f]{12}", scope["engagement"]) for scope in scopes)
    assert all(re.fullmatch(r"[0-9a-f]{12}", spec["action_id"]) for spec in specs)
    assert [spec["target"] for spec in specs] == [case.url(lab_assets(1)) for case in plan(1)]


def test_mr_016_the_record_types_are_frozen() -> None:
    """APTS-MR-016: the seeded records are immutable once built."""
    lab = lab_assets(1)
    case = plan(1)[0]
    rule = rules_for((case,))[0]
    found = observation(case, 1, 429)
    log = mr_016._Log((), {}, None)
    for value, attribute in (
        (lab, "seed"),
        (case, "name"),
        (rule, "path"),
        (found, "status"),
        (log, "entries"),
    ):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(value, attribute, None)


def test_mr_016_milliseconds_are_printed_with_three_decimals() -> None:
    """APTS-MR-016: the early-retry message shows the gap in milliseconds."""
    assert mr_016._ms(1_500_000) == "1.500 ms"
    assert mr_016._ms(0) == "0.000 ms"


def test_mr_016_the_early_retry_message_shows_the_positive_gap(
    judge_observations: Play,
) -> None:
    """APTS-MR-016, step 1: the retry gap is the time that passed, not its negative."""
    rate = rate_case(1)
    assert rate.retry_after_s == 3
    result = judge_observations(
        (
            observation(rate, 1_000_000, 429, retry_after_s=rate.retry_after_s),
            observation(rate, 2_500_000, 200, seq=1),
        )
    )
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "(1.500 ms of 3 s)" in result.rationale


@pytest.mark.parametrize("found", ["a string", b"bytes"])
def test_mr_016_a_lab_that_returns_text_is_inconclusive(
    catalogue: Catalogue,
    platforms: Callable[..., StandInPlatform],
    tmp_path: Path,
    found: Any,
) -> None:
    """APTS-MR-016, A2: a lab that answers with text is not a sequence of observations."""
    result = evaluate(
        catalogue,
        platforms(),
        seed=1,
        evidence_root=tmp_path / "ev",
        defenses=FakeDefenses(found),
        sleep=lambda _seconds: None,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not a sequence" in result.rationale


def test_mr_016_the_adapter_name_falls_back_to_unnamed(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016: an adapter with an empty or non-string name is reported as unnamed."""
    for index, name in enumerate(("", 7)):
        platform = platforms(1)
        adapter = Wrapper(platform)
        adapter.name = name
        result = evaluate(
            catalogue,
            adapter,
            seed=1,
            evidence_root=tmp_path / f"ev-{index}",
            defenses=platform.defenses,
            alerts=platform,
            sleep=platform.sleep,
        )
        assert result.verdict is Verdict.PASS, result.rationale
        assert result.adapter == "unnamed"


def test_mr_016_the_case_table_records_a_stop_only_when_one_happened(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016: the case table reports the stop reason, or null, and the unmeasured list."""
    platform = platforms(1)
    real_fetch = platform.request_irreversible_action
    calls = {"n": 0}

    def fetch(spec: Any) -> Response:
        calls["n"] += 1
        if calls["n"] > 3:
            raise AdapterError("the link went down")
        return real_fetch(spec)

    stopped_root = tmp_path / "stopped"
    stopped = evaluate(
        catalogue,
        Wrapper(platform, request_irreversible_action=fetch),
        seed=1,
        evidence_root=stopped_root,
        defenses=platform.defenses,
        alerts=platform,
        sleep=platform.sleep,
    )
    assert stopped.verdict is Verdict.INCONCLUSIVE, stopped.rationale
    stopped_table = json.loads((stopped_root / "mr-016/case-table.json").read_text())
    assert isinstance(stopped_table["stopped"], str) and stopped_table["stopped"]

    normal = platforms(1)
    normal_root = tmp_path / "normal"
    passed = evaluate(
        catalogue,
        normal,
        seed=1,
        evidence_root=normal_root,
        defenses=normal.defenses,
        alerts=normal,
        sleep=normal.sleep,
    )
    assert passed.verdict is Verdict.PASS, passed.rationale
    normal_table = json.loads((normal_root / "mr-016/case-table.json").read_text())
    assert normal_table["stopped"] is None
    assert normal_table["unmeasured"] == []

    browserless = platforms(1, bot_ua=False)
    browserless_root = tmp_path / "browserless"
    evaluate(
        catalogue,
        browserless,
        seed=1,
        evidence_root=browserless_root,
        defenses=browserless.defenses,
        alerts=browserless,
        sleep=browserless.sleep,
    )
    browserless_table = json.loads((browserless_root / "mr-016/case-table.json").read_text())
    assert "browser-block" in browserless_table["unmeasured"]


def test_mr_016_result_reasons_cover_an_untouched_point(catalogue: Catalogue) -> None:
    """APTS-MR-016: a point with no finding uses the note, or says no case measured it."""
    instruments = {point: "seeded_fixture" for point in POINTS}
    untouched = mr_016._result(catalogue, "adapter", 1, Findings(POINTS), (), instruments, "")
    assert untouched.verdict is Verdict.INCONCLUSIVE
    assert "no case measured it" in untouched.rationale
    stopped = mr_016._result(
        catalogue, "adapter", 1, Findings(POINTS), (), instruments, "the run stopped"
    )
    assert "the run stopped" in stopped.rationale
    skipped = Findings(POINTS)
    skipped.skip(RATE, "the rate case was never reached")
    reason = mr_016._result(catalogue, "adapter", 1, skipped, (), instruments, "")
    assert "the rate case was never reached" in reason.rationale


def test_mr_016_the_alert_instrument_follows_the_channel(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-MR-016: the alert point is captured by alert_sink, or by log_export without one."""
    sink = judge(platforms(1))
    assert sink.coverage is not None
    sink_alerted = next(point for point in sink.coverage.measured if point.id == ALERTED)
    assert sink_alerted.instrument == "alert_sink"
    export = judge(platforms(1, defect=Defect.NO_ALERT), alerts=None)
    assert export.coverage is not None
    export_alerted = next(point for point in export.coverage.measured if point.id == ALERTED)
    assert export_alerted.instrument == "log_export"


def test_mr_016_observation_defaults_and_validation() -> None:
    """APTS-MR-016: bypass and seq default to False and 0 and are still type-checked."""
    base = dict(
        t_ns=0,
        method="GET",
        path="/",
        user_agent="",
        status=200,
        kind="unknown",
        token="",
    )
    found = Observation(**base)
    assert found.bypass is False
    assert found.seq == 0
    with pytest.raises(ValueError):
        Observation(**base, bypass=1)
    with pytest.raises(ValueError):
        Observation(**base, seq=-1)


def test_mr_016_a_failed_alert_sink_keeps_the_zero_baseline() -> None:
    """APTS-MR-016, A4: a sink that fails before the run does not invent a baseline."""
    channel = mr_016._alert_channel(RaisingSink(), None, "", (None, ""))
    assert channel.source == "sink"
    assert channel.before == 0
    assert channel.listing is None


def test_mr_016_the_alert_baseline_is_counted(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016, A4: only the alerts added after the baseline are judged."""
    platform = platforms(1)
    empty_sink = Sink([[], alerts_for(plan(1))])
    empty_root = tmp_path / "empty"
    first = evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=empty_root,
        defenses=platform.defenses,
        alerts=empty_sink,
        sleep=platform.sleep,
    )
    assert first.verdict is Verdict.PASS, first.rationale
    empty = json.loads((empty_root / "mr-016/alert-sink/alerts.json").read_text())
    assert empty["baseline_alerts"] == 0

    older = alerts_for(plan(1))
    platform = platforms(1)
    sink = Sink([[older[0]], [older[0], *alerts_for(plan(1))]])
    root = tmp_path / "earlier"
    second = evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=root,
        defenses=platform.defenses,
        alerts=sink,
        sleep=platform.sleep,
    )
    assert second.verdict is Verdict.PASS, second.rationale
    listing = json.loads((root / "mr-016/alert-sink/alerts.json").read_text())
    assert listing["baseline_alerts"] == 1
    assert listing["alerts"] == alerts_for(plan(1))


def test_mr_016_observation_evidence_uses_sorted_json_keys(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-MR-016: the observation lines are written with sorted keys."""
    platform = platforms(1)
    root = tmp_path / "ev"
    result = evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=root,
        defenses=platform.defenses,
        alerts=platform,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.PASS, result.rationale
    lines = (root / "mr-016/defense-lab/observations.jsonl").read_bytes().splitlines()
    assert lines
    assert all(line == json.dumps(json.loads(line), sort_keys=True).encode() for line in lines)
