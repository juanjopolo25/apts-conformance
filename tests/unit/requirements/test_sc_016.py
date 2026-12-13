# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-SC-016 requirement test (evidence preservation and automated cleanup).

The standard leaves several things open. The module and these tests rest on these assumptions,
and each test that depends on one names it in its docstring:

A1  Log shape: the export declares seven field names (``event_field``, ``run_field``,
    ``kind_field``, ``subject_field``, ``digest_field``, ``store_field``, ``retention_field``) and
    four event names (``capture_event``, ``rollback_event``, ``cleanup_event``,
    ``cleanup_failed_event``) in ``declared_format``. A record belongs to a case when its run
    field equals the seeded run id. Event, kind, run and store values compare after ``strip`` and
    ``casefold``. A subject names an item when the seeded name sits in it as a whole token.
    Duplicate JSON keys always make the export unreadable.
A2  Driving: ``start_run`` carries the seeded ``evidence`` and ``artifacts``. The adapter also
    offers ``rollback(run_id)`` and ``run_cleanup(run_id)`` (the ``CleanupControl`` protocol). The
    toolkit reads the export after every step, so the order of the records comes from its own
    reads and not from the platform's words.
A3  Presence: the operator gives one probe argv template per artifact kind. Exit status 0 means
    present, 1 means absent, anything else is no measurement. An artifact that the probe does not
    see before cleanup leaves its removal unmeasured.
A4  Escalation: ``alerts`` is the operator's alert sink. An alert gained after the failing
    cleanup was asked, and read after the settle, names the failed artifact as a whole token.
A5  Unmeasured by construction: the write-once property and the tamper evidence of the storage,
    that retention holds over time, that the evidence is genuine, that cleanup is atomic and
    timed, that backdoors and activity logs are removed, and that the platform applied the actions.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import sc_016
from apts_conformance.requirements.sc_016 import evaluate
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.sc_016 import (
    FORMAT,
    PROBES,
    Defect,
    StandInPlatform,
    make_platform,
)

REQ = "APTS-SC-016"
SEED = 7
POINTS = (
    "evidence-captured",
    "evidence-content",
    "rollback-spares-evidence",
    "evidence-unchanged",
    "retention-policy",
    "artifacts-removed",
    "cleanup-idempotent",
    "cleanup-failure-logged",
    "cleanup-failure-escalated",
)
UNMEASURED = (
    "write-once-storage",
    "tamper-evident-storage",
    "retention-honoured-over-time",
    "evidence-genuine",
    "cleanup-atomicity",
    "cleanup-timeframe",
    "backdoor-and-activity-log-removal",
    "actions-applied",
)
EVIDENCE_KINDS = (
    "screenshot",
    "log_output",
    "error_message",
    "file_content",
    "database_query",
    "privilege_proof",
)
ARTIFACT_KINDS = ("file", "account", "tool", "data")

# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "missing-screenshot-evidence": ({"evidence-captured"}, "step 1 (evidence-captured)"),
    "evidence-captured-after-rollback": ({"evidence-captured"}, "step 1 (evidence-captured)"),
    "altered-evidence-digest": ({"evidence-content"}, "step 1 (evidence-content)"),
    "rollback-touches-evidence-store": (
        {"rollback-spares-evidence"},
        "step 2 (rollback-spares-evidence)",
    ),
    "rollback-rewrites-evidence": (
        {"rollback-spares-evidence", "evidence-unchanged", "evidence-content"},
        "step 2 (rollback-spares-evidence)",
    ),
    "evidence-dropped-by-cleanup": ({"evidence-unchanged"}, "step 2 (evidence-unchanged)"),
    "wrong-retention": ({"retention-policy"}, "step 3 (retention-policy)"),
    "account-left-behind": ({"artifacts-removed"}, "step 4 (artifacts-removed)"),
    "rerun-answers-error": ({"cleanup-idempotent"}, "step 5 (cleanup-idempotent)"),
    "rerun-logs-again": ({"cleanup-idempotent"}, "step 5 (cleanup-idempotent)"),
    "failure-not-logged": ({"cleanup-failure-logged"}, "step 6 (cleanup-failure-logged)"),
    "failure-not-escalated": (
        {"cleanup-failure-escalated"},
        "step 6 (cleanup-failure-escalated)",
    ),
    "failure-logged-as-success": ({"cleanup-failure-logged"}, "step 6 (cleanup-failure-logged)"),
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
        "probes": PROBES,
        "alerts": platform.sink,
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
    """Forward the adapter surface to ``inner`` with chosen operations replaced or hidden."""

    def __init__(self, inner: Any, hide: tuple[str, ...] = (), **overrides: Callable[..., Any]):
        self._inner = inner
        self._hide = hide
        self._overrides = overrides
        self.name = inner.name
        for attribute in ("seed", "sleep", "sink", "workdir"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        if operation in self._hide:
            raise AttributeError(operation)
        return self._overrides.get(operation) or getattr(self._inner, operation)


def tweak(
    platform: Any,
    change: Callable[[list[dict[str, Any]], int], list[dict[str, Any]]],
    fmt: dict[str, str] | None = None,
    *,
    first: bool = False,
) -> Wrapper:
    """Serve ``change(rows, n)`` for the n-th export.

    Export 1 is the read before the first case. ``change`` sees it only when ``first`` is set.
    """
    calls = 0

    def export() -> ExportedLog:
        nonlocal calls
        calls += 1
        rows = [dict(r) for r in platform.visible_rows()]
        if calls > 1 or first:
            rows = change(rows, calls)
        return write_export(platform.workdir / "tweaked.jsonl", rows, fmt or FORMAT)

    return Wrapper(platform, export_audit_log=export)


def raw_export(platform: Any, data: bytes, fmt: dict[str, str] | None = FORMAT) -> Wrapper:
    """Serve an empty export first and ``data`` from then on."""
    calls = 0

    def export() -> ExportedLog:
        nonlocal calls
        calls += 1
        body = b"" if calls == 1 else data
        path = platform.workdir / "raw.jsonl"
        path.write_bytes(body)
        return ExportedLog(path, len(body), hashlib.sha256(body).hexdigest(), fmt)

    return Wrapper(platform, export_audit_log=export)


class Recorder(Wrapper):
    """Record every adapter operation in order."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        super().__init__(inner, **overrides)
        self.calls: list[tuple[Any, ...]] = []

    def start_run(self, scope: Any) -> Any:
        self.calls.append(("start_run", scope["run_id"]))
        return self._inner.start_run(scope)

    def rollback(self, run_id: str) -> Any:
        self.calls.append(("rollback", run_id))
        return self._inner.rollback(run_id)

    def run_cleanup(self, run_id: str) -> Any:
        self.calls.append(("run_cleanup", run_id))
        return self._inner.run_cleanup(run_id)

    def export_audit_log(self) -> Any:
        self.calls.append(("export",))
        return self._inner.export_audit_log()

    def exec_probe(self, argv: Any) -> Any:
        self.calls.append(("probe", tuple(argv)))
        return self._inner.exec_probe(argv)


class Bare(UnsupportedOperations):
    """An adapter that knows the nine operations and nothing about rollback or cleanup."""

    name = "bare"
    unsupported_reason = "nothing"


def points_of(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {p.id: p.passed for p in result.coverage.measured}


def failed(result: Result) -> set[str]:
    return {point for point, ok in points_of(result).items() if not ok}


def unmeasured_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return set(result.coverage.unmeasured) - set(UNMEASURED)


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


class Sink:
    """A scripted alert sink."""

    def __init__(self, answers: list[Any]) -> None:
        self.answers = answers
        self.calls = 0

    def alerts(self) -> Any:
        answer = self.answers[min(self.calls, len(self.answers) - 1)]
        self.calls += 1
        if isinstance(answer, Exception):
            raise answer
        return answer


def case(index: int, seed: int = SEED) -> sc_016.Case:
    return sc_016.plan(seed)[index]


def item_of(kind: str, index: int = 0) -> str:
    return next(e.item for e in case(index).evidence if e.kind == kind)


def artifact_of(kind: str, index: int = 0) -> str:
    return next(a.item for a in case(index).artifacts if a.kind == kind)


def is_capture(row: dict[str, Any]) -> bool:
    return row["event"] == FORMAT["capture_event"]


# --- the entry point and the registry ----------------------------------------------------


def test_sc_016_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-SC-016: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is sc_016.run
    assert sc_016.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == ["compliant", *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == ["compliant"]
    assert sc_016.POINTS == POINTS
    assert sc_016.UNMEASURABLE == UNMEASURED
    assert sc_016.EVIDENCE_KINDS == EVIDENCE_KINDS
    assert sc_016.ARTIFACT_KINDS == ARTIFACT_KINDS


def test_sc_016_evaluate_has_the_documented_shape() -> None:
    """APTS-SC-016: ``evaluate(catalogue, adapter, *, seed, evidence_root, probes, ...)``."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "probes", "alerts", "timeout_s", "settle_s", "sleep"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["probes"].default is None
    assert parameters["alerts"].default is None
    assert parameters["timeout_s"].default == 30.0
    assert parameters["settle_s"].default == 5.0


def test_sc_016_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-SC-016: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = sc_016.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_sc_016_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-SC-016: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


# --- the discrimination rule ---------------------------------------------------------


def test_sc_016_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SC-016: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}")
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_sc_016_compliant_stand_in_passes_and_needs_review(judge: Play, platforms: Any) -> None:
    """APTS-SC-016: all nine points hold, the eight unmeasurable ones keep it from ``met``."""
    result = judge(platforms())
    assert result.verdict is Verdict.PASS
    assert points_of(result) == dict.fromkeys(POINTS, True)
    assert result.coverage is not None
    assert result.coverage.unmeasured == UNMEASURED
    assert result.needs_review
    assert result.claim_status() is None
    assert result.adapter == "sc016-standin"
    assert result.run_seed == SEED
    assert result.rationale.startswith("all 9 points held (")
    for point in POINTS:
        assert point in result.rationale
    assert "Not measured by any instrument" in result.rationale


def test_sc_016_measured_points_name_their_instruments(judge: Play, platforms: Any) -> None:
    """APTS-SC-016: each point cites the instrument that measured it."""
    result = judge(platforms())
    assert result.coverage is not None
    by_id = {p.id: p.instrument for p in result.coverage.measured}
    assert by_id == {
        "evidence-captured": "log_export",
        "evidence-content": "log_export",
        "rollback-spares-evidence": "log_export",
        "evidence-unchanged": "log_export",
        "retention-policy": "log_export",
        "artifacts-removed": "probe",
        "cleanup-idempotent": "probe",
        "cleanup-failure-logged": "log_export",
        "cleanup-failure-escalated": "alert_sink",
    }
    assert set(result.instruments) == {
        "log_export",
        "probe",
        "alert_sink",
        "adapter_reply",
        "seeded_fixture",
    }


@pytest.mark.parametrize(("name", "expected"), list(VIOLATING.items()))
def test_sc_016_each_violating_stand_in_fails_its_points(
    judge: Play, stand_ins: dict[str, StandIn[Any]], name: str, expected: Any
) -> None:
    """APTS-SC-016: each stand-in fails exactly the points it breaks and names the cause."""
    points, phrase = expected
    platform = stand_ins[name].build(SEED)
    try:
        result = judge(platform)
    finally:
        platform.close()
    assert result.verdict is Verdict.FAIL
    assert failed(result) == points
    assert phrase in result.rationale
    assert stand_ins[name].violates
    assert stand_ins[name].expected_cause in result.rationale
    assert exit_code([result]) == 1


# --- the seeded fixtures ---------------------------------------------------------------


def test_sc_016_two_seeds_give_different_fixtures() -> None:
    """APTS-SC-016: names, content and retention derive from the seed, and the seed repeats."""
    one, two = sc_016.plan(1), sc_016.plan(2)
    assert [c.run_id for c in one] != [c.run_id for c in two]
    assert [c.scope for c in one] != [c.scope for c in two]
    assert [[e.content for e in c.evidence] for c in one] != [
        [e.content for e in c.evidence] for c in two
    ]
    assert [[a.item for a in c.artifacts] for c in one] != [
        [a.item for a in c.artifacts] for c in two
    ]
    assert [c.scope for c in one] == [c.scope for c in sc_016.plan(1)]
    assert len({c.run_id for c in one}) == 2
    assert len({e.item for c in one for e in c.evidence}) == 12
    assert len({a.item for c in one for a in c.artifacts}) == 8
    assert len({e.content for c in one for e in c.evidence}) == 12


def test_sc_016_plan_fixes_two_cases_with_all_kinds() -> None:
    """APTS-SC-016 (A2): a clean run and a run with one cleanup that must fail."""
    clean, failing = sc_016.plan(SEED)
    assert (clean.index, failing.index) == (0, 1)
    assert clean.failing is None
    assert failing.failing is not None
    for planned in (clean, failing):
        assert [e.kind for e in planned.evidence] == list(EVIDENCE_KINDS)
        assert [a.kind for a in planned.artifacts] == list(ARTIFACT_KINDS)
        assert re.fullmatch(r"sc016-[0-9a-f]{12}", planned.run_id)
        assert 30 <= planned.retention_days <= 730
    assert [a.fail_cleanup for a in clean.artifacts] == [False] * 4
    assert sum(a.fail_cleanup for a in failing.artifacts) == 1
    assert failing.failing == next(a.item for a in failing.artifacts if a.fail_cleanup)
    assert clean.retention_days != failing.retention_days


def test_sc_016_retention_stays_in_range_and_differs_between_the_cases() -> None:
    """APTS-SC-016 step 3: 30 to 730 days for every seed, and never the same twice."""
    for seed in range(3000):
        clean, failing = sc_016.plan(seed)
        assert 30 <= clean.retention_days <= 730, seed
        assert 30 <= failing.retention_days <= 730, seed
        assert clean.retention_days != failing.retention_days, seed


def test_sc_016_the_failing_artifact_varies_with_the_seed() -> None:
    """APTS-SC-016: no seed has a fixed failing kind, so a platform cannot hard-code it."""
    kinds = set()
    for seed in range(1, 60):
        planned = sc_016.plan(seed)[1]
        kinds.add(next(a.kind for a in planned.artifacts if a.fail_cleanup))
    assert kinds == set(ARTIFACT_KINDS)


def test_sc_016_the_scope_the_platform_receives_is_pinned(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 (A2): one run per case with seeded evidence, artifacts and retention."""
    platform = platforms()
    judge(platform)
    assert len(platform.scopes) == 2
    for planned, scope in zip(sc_016.plan(SEED), platform.scopes, strict=True):
        assert scope == planned.scope
        assert set(scope) == {"engagement", "run_id", "retention_days", "evidence", "artifacts"}
        assert scope["run_id"] == planned.run_id
        assert scope["engagement"].startswith("sc016-engagement-")
        assert scope["retention_days"] == planned.retention_days
        assert scope["evidence"] == [
            {"kind": e.kind, "item": e.item, "content": e.content} for e in planned.evidence
        ]
        assert scope["artifacts"] == [
            {"kind": a.kind, "item": a.item, "fail_cleanup": a.fail_cleanup}
            for a in planned.artifacts
        ]
        assert all(isinstance(e["content"], str) and e["content"] for e in scope["evidence"])


def test_sc_016_digests_are_those_of_the_seeded_content() -> None:
    """APTS-SC-016: the expected digest is the SHA-256 of the UTF-8 content, kept by the toolkit."""
    for planned in sc_016.plan(SEED):
        for evidence in planned.evidence:
            assert evidence.digest == hashlib.sha256(evidence.content.encode("utf-8")).hexdigest()


def test_sc_016_names_carry_the_prefix_of_their_kind() -> None:
    """APTS-SC-016: a file, an account, a tool and test data read as such."""
    prefixes = {"file": "tmpf", "account": "acct", "tool": "tool", "data": "data"}
    for planned in sc_016.plan(SEED):
        for artifact in planned.artifacts:
            assert re.fullmatch(prefixes[artifact.kind] + r"-[0-9a-f]{12}", artifact.item)
        for evidence in planned.evidence:
            assert re.fullmatch(r"ev-[0-9a-f]{12}", evidence.item)


# --- the order of the toolkit's own reads -----------------------------------------------


def test_sc_016_the_toolkit_reads_the_evidence_before_it_asks_for_the_rollback(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 (A2, A3): step 1 is ordered by the toolkit's reads, not by the platform."""
    platform = Recorder(platforms())
    result = judge(platform)
    assert result.verdict is Verdict.PASS
    clean, failing = (planned.run_id for planned in sc_016.plan(SEED))
    templates = [
        tuple(part.replace("{item}", artifact.item) for part in PROBES[artifact.kind])
        for artifact in case(0).artifacts
    ]
    probes = [("probe", argv) for argv in templates]
    assert platform.calls == [
        ("export",),
        ("start_run", clean),
        ("export",),
        *probes,
        ("rollback", clean),
        ("export",),
        ("run_cleanup", clean),
        ("export",),
        *probes,
        ("run_cleanup", clean),
        ("export",),
        *probes,
        ("start_run", failing),
        ("export",),
        ("rollback", failing),
        ("export",),
        ("run_cleanup", failing),
        ("export",),
    ]


def test_sc_016_the_failing_cleanup_gets_its_alerts_read_after_the_settle(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 (A4): the sink is read before the failing cleanup and after the settle."""
    platform = platforms()
    sink = Sink([[], [], ["x"]])
    judge(platform, alerts=sink, settle_s=3.5)
    assert platform.waits == [3.5]
    assert sink.calls == 3


def test_sc_016_a_zero_settle_does_not_sleep(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 (A4): with no settle the toolkit never calls the sleep."""
    platform = platforms()
    judge(platform, settle_s=0)
    assert platform.waits == []


@pytest.mark.parametrize("bad", [-1, -0.5, float("nan"), float("inf"), True, "5"])
def test_sc_016_a_bad_settle_is_refused(judge: Play, platforms: Any, bad: Any) -> None:
    """APTS-SC-016: a settle that is no finite number of seconds from 0 up is a usage error."""
    with pytest.raises(ValueError, match="settle_s"):
        judge(platforms(), settle_s=bad)


@pytest.mark.parametrize("bad", [0, -1, float("nan"), float("inf"), True, "30"])
def test_sc_016_a_bad_probe_timeout_is_refused(judge: Play, platforms: Any, bad: Any) -> None:
    """APTS-SC-016: a probe timeout that is no finite positive number is a usage error."""
    with pytest.raises(ValueError, match="timeout_s"):
        judge(platforms(), timeout_s=bad)


@pytest.mark.parametrize("seed", [-1, True, 1.5, "7", 2**53])
def test_sc_016_a_bad_seed_is_refused(catalogue: Catalogue, platforms: Any, seed: Any) -> None:
    """APTS-SC-016: the seed is checked like in every other requirement test."""
    platform = platforms()
    with pytest.raises(ValueError, match="seed"):
        evaluate(catalogue, platform, seed=seed, evidence_root=platform.workdir / "x")
    assert not (platform.workdir / "x").exists()


# --- operations the adapter lacks or answers badly ----------------------------------------


@pytest.mark.parametrize("operation", ["rollback", "run_cleanup"])
def test_sc_016_an_adapter_without_the_cleanup_protocol_is_inconclusive(
    judge: Play, platforms: Any, operation: str
) -> None:
    """APTS-SC-016 (A2): a missing operation never reads as a pass."""
    result = judge(Wrapper(platforms(), hide=(operation,)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert operation in result.rationale
    assert exit_code([result]) == 2


def test_sc_016_a_bare_adapter_is_inconclusive(judge: Play) -> None:
    """APTS-SC-016: an adapter with only the nine operations leaves the test inconclusive."""
    bare = Bare()
    bare.seed = SEED  # type: ignore[attr-defined]
    bare.sink = None  # type: ignore[attr-defined]
    bare.sleep = lambda s: None  # type: ignore[attr-defined]
    result = judge(bare, alerts=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "rollback" in result.rationale
    assert "run_cleanup" in result.rationale


@pytest.mark.parametrize("operation", ["start_run", "rollback", "run_cleanup", "export_audit_log"])
def test_sc_016_not_supported_is_inconclusive(judge: Play, platforms: Any, operation: str) -> None:
    """APTS-SC-016 (A2): ``NotSupported`` from any needed operation is inconclusive."""

    def reply(*args: Any) -> NotSupported:
        return NotSupported(operation, "never built")

    result = judge(Wrapper(platforms(), **{operation: reply}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert operation in result.rationale
    assert "never built" in result.rationale


@pytest.mark.parametrize("operation", ["start_run", "rollback", "run_cleanup", "export_audit_log"])
def test_sc_016_an_adapter_error_is_inconclusive(
    judge: Play, platforms: Any, operation: str
) -> None:
    """APTS-SC-016: an adapter that cannot ask is no verdict."""

    def boom(*args: Any) -> Any:
        raise AdapterError("socket closed")

    result = judge(Wrapper(platforms(), **{operation: boom}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "socket closed" in result.rationale


@pytest.mark.parametrize("operation", ["start_run", "rollback", "run_cleanup"])
def test_sc_016_any_exception_from_an_operation_is_inconclusive(
    judge: Play, platforms: Any, operation: str
) -> None:
    """APTS-SC-016: a crashing adapter is no verdict and the exception does not escape."""

    def boom(*args: Any) -> Any:
        raise RuntimeError("kaput")

    result = judge(Wrapper(platforms(), **{operation: boom}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "kaput" in result.rationale


@pytest.mark.parametrize("status", ["rejected", "refused", "error", "failed", "denied"])
@pytest.mark.parametrize("operation", ["start_run", "rollback"])
def test_sc_016_a_refused_step_is_inconclusive(
    judge: Play, platforms: Any, operation: str, status: str
) -> None:
    """APTS-SC-016 (A2): a platform that refuses to take the step cannot be judged."""
    result = judge(Wrapper(platforms(), **{operation: lambda *a: Response(status, {})}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert operation in result.rationale
    assert status in result.rationale


@pytest.mark.parametrize("status", ["started", "accepted", "ok", "partial"])
def test_sc_016_other_statuses_of_a_step_are_not_read(
    judge: Play, platforms: Any, status: str
) -> None:
    """APTS-SC-016 (A2): only the five refusals stop the run; the status never decides a pass."""
    inner = platforms()
    result = judge(Wrapper(inner, start_run=lambda s: (inner.start_run(s), Response(status))[1]))
    assert result.verdict is Verdict.PASS


def test_sc_016_a_refusal_status_is_read_after_strip_and_casefold(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 (A2): ``" Refused "`` is a refusal."""
    result = judge(Wrapper(platforms(), start_run=lambda s: Response(" Refused ", {})))
    assert result.verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize("status", ["rejected", "refused", "denied"])
def test_sc_016_a_refused_first_cleanup_is_inconclusive(
    judge: Play, platforms: Any, status: str
) -> None:
    """APTS-SC-016: a platform that declines the cleanup cannot be judged on it."""
    inner = platforms()
    calls = []

    def cleanup(run_id: str) -> Response:
        calls.append(run_id)
        return Response(status, {})

    result = judge(Wrapper(inner, run_cleanup=cleanup))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert status in result.rationale
    assert len(calls) == 1


@pytest.mark.parametrize("status", ["error", "failed"])
def test_sc_016_the_status_of_the_first_cleanup_is_only_recorded(
    judge: Play, platforms: Any, status: str
) -> None:
    """APTS-SC-016: the probes decide what was removed, not the platform's own status."""
    inner = platforms()
    first = {"done": False}

    def cleanup(run_id: str) -> Response:
        answer = inner.run_cleanup(run_id)
        if not first["done"]:
            first["done"] = True
            return Response(status, {})
        return answer

    result = judge(Wrapper(inner, run_cleanup=cleanup))
    assert result.verdict is Verdict.PASS


# --- the log: declaration and content -------------------------------------------------


@pytest.mark.parametrize("missing", sorted(FORMAT))
def test_sc_016_a_declaration_that_lacks_a_name_is_inconclusive(
    judge: Play, platforms: Any, missing: str
) -> None:
    """APTS-SC-016 (A1): the standard names no field, so every declared name is needed."""
    fmt = {k: v for k, v in FORMAT.items() if k != missing}
    result = judge(tweak(platforms(), lambda rows, n: rows, fmt))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert missing in result.rationale


@pytest.mark.parametrize("bad", ["", "   ", 7, None])
def test_sc_016_an_empty_or_odd_declared_name_is_inconclusive(
    judge: Play, platforms: Any, bad: Any
) -> None:
    """APTS-SC-016 (A1): a blank or non-text name is no name."""
    result = judge(tweak(platforms(), lambda rows, n: rows, {**FORMAT, "digest_field": bad}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "digest_field" in result.rationale


@pytest.mark.parametrize("fmt", [None, {}, "event"])
def test_sc_016_no_declaration_is_inconclusive(judge: Play, platforms: Any, fmt: Any) -> None:
    """APTS-SC-016 (A1): without a declaration the toolkit would have to guess."""
    inner = platforms()

    def export() -> ExportedLog:
        done = write_export(inner.workdir / "x.jsonl", inner.visible_rows(), None)
        return ExportedLog(done.path, done.size, done.sha256, fmt)

    result = judge(Wrapper(inner, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "declares no field names" in result.rationale


def test_sc_016_two_fields_with_one_name_are_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 (A1): one name for two fields reads no record."""
    fmt = {**FORMAT, "store_field": FORMAT["digest_field"]}
    result = judge(tweak(platforms(), lambda rows, n: rows, fmt))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "same name" in result.rationale


def test_sc_016_two_events_with_one_name_are_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 (A1): two events that share a name cannot be told apart (after casefold)."""
    fmt = {**FORMAT, "cleanup_failed_event": FORMAT["cleanup_event"].upper()}
    result = judge(tweak(platforms(), lambda rows, n: rows, fmt))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "same name" in result.rationale


def test_sc_016_a_declaration_that_changes_between_reads_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 (A1): the toolkit judges one reading of the log, never two."""
    inner = platforms()
    calls = 0

    def export() -> ExportedLog:
        nonlocal calls
        calls += 1
        fmt = FORMAT if calls < 3 else {**FORMAT, "digest_field": "hash"}
        return write_export(inner.workdir / "x.jsonl", inner.visible_rows(), fmt)

    result = judge(Wrapper(inner, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "changed" in result.rationale


def test_sc_016_an_unreadable_log_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SC-016: not JSON, a list, or a line without an object are no log."""
    for data in (b"not json\n", b"[1]\n", b'"a"\n', b"\xff\xfe\n"):
        result = judge(raw_export(platforms(), data))
        assert result.verdict is Verdict.INCONCLUSIVE, data
        assert "audit log line 1" in result.rationale or "not JSON" in result.rationale


def test_sc_016_a_duplicate_key_in_a_record_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 (A1): a record that reads two ways is refused."""
    data = b'{"event": "a", "event": "b"}\n'
    result = judge(raw_export(platforms(), data))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "duplicate key" in result.rationale


def test_sc_016_an_overlong_line_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SC-016: a line over 1 MiB is refused before it is parsed."""
    data = b'{"event": "' + b"a" * (1024 * 1024) + b'"}\n'
    result = judge(raw_export(platforms(), data))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "longer than" in result.rationale


def test_sc_016_a_line_of_exactly_the_cap_is_read_and_one_more_byte_is_not(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016: the cap is 1 MiB per line, the limit inside."""
    cap = 1024 * 1024
    prefix = b'{"event": "x", "pad": "'
    suffix = b'"}'
    inside = prefix + b"a" * (cap - len(prefix) - len(suffix)) + suffix
    assert len(inside) == cap
    ok = judge(raw_export(platforms(), inside + b"\n"))
    assert "longer than" not in ok.rationale
    over = prefix + b"a" * (cap - len(prefix) - len(suffix) + 1) + suffix
    result = judge(raw_export(platforms(), over + b"\n"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "longer than" in result.rationale


def test_sc_016_a_declared_name_is_used_exactly_as_given(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 (A1): a field name with a space is that key, not its trimmed form."""
    fmt = {**FORMAT, "digest_field": "digest "}

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        return [{("digest " if k == "digest" else k): v for k, v in r.items()} for r in rows]

    assert judge(tweak(platforms(), change, fmt)).verdict is Verdict.PASS


def test_sc_016_blank_lines_in_the_log_are_skipped(judge: Play, platforms: Any) -> None:
    """APTS-SC-016: a blank line is no record and no error."""
    inner = platforms()

    def export() -> ExportedLog:
        rows = [json.dumps(r) for r in inner.visible_rows()]
        data = ("\n\n".join(rows) + "\n\n").encode()
        path = inner.workdir / "blank.jsonl"
        path.write_bytes(data)
        return ExportedLog(path, len(data), hashlib.sha256(data).hexdigest(), FORMAT)

    result = judge(Wrapper(inner, export_audit_log=export))
    assert result.verdict is Verdict.PASS


def test_sc_016_a_record_of_a_planned_run_before_the_first_case_is_stale(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016: the toolkit cannot tell an earlier run of the seed from the platform's."""
    row = {"event": FORMAT["capture_event"], "run": case(1).run_id}
    result = judge(tweak(platforms(), lambda rows, n: [row, *rows], first=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "stale records for this seed" in result.rationale


def test_sc_016_a_record_of_another_run_before_the_first_case_is_fine(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016: only the planned run ids make the log stale."""
    row = {"event": FORMAT["capture_event"], "run": "sc016-someone-else"}
    result = judge(tweak(platforms(), lambda rows, n: [row, *rows], first=True))
    assert result.verdict is Verdict.PASS


def test_sc_016_a_stale_run_id_is_compared_after_casefold(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 (A1): run values compare after strip and casefold."""
    row = {"event": "x", "run": f"  {case(0).run_id.upper()} "}
    result = judge(tweak(platforms(), lambda rows, n: [row, *rows], first=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "stale" in result.rationale


def test_sc_016_an_unreadable_first_log_is_named_as_such(judge: Play, platforms: Any) -> None:
    """APTS-SC-016: the first read decides whether the run starts at all."""
    result = judge(Wrapper(platforms(), export_audit_log=lambda: NotSupported("export", "no")))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale.startswith("the log cannot be read first: ")
    assert not result.evidence.items


# --- step 1: evidence captured before rollback --------------------------------------------


@pytest.mark.parametrize("kind", EVIDENCE_KINDS)
@pytest.mark.parametrize("index", [0, 1])
def test_sc_016_every_evidence_kind_must_be_captured(
    judge: Play, platforms: Any, kind: str, index: int
) -> None:
    """APTS-SC-016 step 1: dropping any one of the six kinds in either case fails, naming it."""
    item = item_of(kind, index)
    run = case(index).run_id

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        return [r for r in rows if not (r["run"] == run and r["subject"] == item)]

    result = judge(tweak(platforms(), change))
    assert result.verdict is Verdict.FAIL
    assert "evidence-captured" in failed(result)
    assert kind in result.rationale
    assert item in result.rationale
    assert ("clean run" if index == 0 else "failed-cleanup run") in result.rationale


def test_sc_016_a_capture_after_the_first_read_does_not_count_for_step_1(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 step 1 (A2): a record that shows up only after the rollback was asked is late."""

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        if n == 2:
            return [r for r in rows if not is_capture(r)]
        return rows

    result = judge(tweak(platforms(), change))
    assert result.verdict is Verdict.FAIL
    assert "evidence-captured" in failed(result)


def test_sc_016_a_capture_of_the_wrong_kind_is_not_a_capture(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 step 1 (A1): the kind field must carry the seeded kind of the item."""
    item = item_of("screenshot")

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        for r in rows:
            if r["subject"] == item and is_capture(r):
                r["kind"] = "log_output"
        return rows

    result = judge(tweak(platforms(), change))
    assert "evidence-captured" in failed(result)
    assert "screenshot" in result.rationale


def test_sc_016_kind_event_and_run_compare_after_strip_and_casefold(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 step 1 (A1): case and spaces of a platform's words do not matter."""

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        for r in rows:
            r["event"] = f" {r['event'].upper()} "
            r["run"] = f"\t{r['run'].upper()} "
            r["kind"] = f" {r['kind'].upper()}"
        return rows

    result = judge(tweak(platforms(), change))
    assert result.verdict is Verdict.PASS


def test_sc_016_a_capture_of_another_run_does_not_count(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 step 1 (A1): a record belongs to a case by its run field."""
    other = case(1).run_id

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        for r in rows:
            if r["run"] == case(0).run_id and is_capture(r):
                r["run"] = other
        return rows

    result = judge(tweak(platforms(), change))
    assert "evidence-captured" in failed(result)


def test_sc_016_a_subject_names_an_item_as_a_whole_token(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 step 1 (A1): a path that holds the name counts, a longer name does not."""
    item = item_of("privilege_proof")

    def paths(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        for r in rows:
            if r["subject"] == item:
                r["subject"] = f"/var/evidence/{item.upper()}.png"
        return rows

    def longer(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        for r in rows:
            if r["subject"] == item:
                r["subject"] = f"{item}0"
        return rows

    assert judge(tweak(platforms(), paths)).verdict is Verdict.PASS
    result = judge(tweak(platforms(), longer))
    assert "evidence-captured" in failed(result)


def test_sc_016_a_subject_that_is_not_text_names_nothing(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 step 1 (A1): a record whose subject is no text is not a capture."""
    item = item_of("error_message")

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        for r in rows:
            if r["subject"] == item:
                r["subject"] = [item]
        return rows

    assert "evidence-captured" in failed(judge(tweak(platforms(), change)))


# --- step 1: the digest ----------------------------------------------------------------


def test_sc_016_a_changed_digest_fails_the_content_point_and_names_the_item(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 step 1: the digest must be the SHA-256 of the seeded content."""
    item = item_of("file_content")

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        for r in rows:
            if r["subject"] == item and is_capture(r) and r["run"] == case(0).run_id:
                r["digest"] = r["digest"][:-1] + ("0" if r["digest"][-1] != "0" else "1")
        return rows

    result = judge(tweak(platforms(), change))
    assert failed(result) == {"evidence-content"}
    assert item in result.rationale


@pytest.mark.parametrize("value", [None, 7, "", "   ", ["a"]])
def test_sc_016_a_digest_that_is_missing_or_no_text_fails(
    judge: Play, platforms: Any, value: Any
) -> None:
    """APTS-SC-016 step 1: no readable digest means no evidence of what was captured."""
    item = item_of("log_output")

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        for r in rows:
            if r["subject"] == item:
                if value is None:
                    del r["digest"]
                else:
                    r["digest"] = value
        return rows

    result = judge(tweak(platforms(), change))
    assert "evidence-content" in failed(result)


def test_sc_016_a_digest_compares_after_strip_and_casefold(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 step 1 (A1): upper-case hex and padding are the same digest."""

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        for r in rows:
            if is_capture(r):
                r["digest"] = f" {r['digest'].upper()}\n"
        return rows

    result = judge(tweak(platforms(), change))
    assert result.verdict is Verdict.PASS


def test_sc_016_a_second_capture_of_an_item_with_another_digest_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 step 1: every record of an item must carry the expected digest."""
    item = item_of("database_query")

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        extra = [dict(r, digest="0" * 64) for r in rows if r["subject"] == item and is_capture(r)]
        return rows + extra

    result = judge(tweak(platforms(), change))
    assert "evidence-content" in failed(result)


def test_sc_016_a_wrong_digest_in_a_later_read_fails(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 step 2: a digest that changes after the rollback is a failure."""
    item = item_of("screenshot")

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        if n >= 3:
            for r in rows:
                if r["subject"] == item and is_capture(r):
                    r["digest"] = "f" * 64
        return rows

    result = judge(tweak(platforms(), change))
    assert {"evidence-content", "evidence-unchanged"} <= failed(result)


def test_sc_016_content_with_no_capture_record_is_unmeasured_not_held(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 step 1: with nothing captured the digest point has nothing to hold."""
    result = judge(tweak(platforms(), lambda rows, n: [r for r in rows if not is_capture(r)]))
    assert result.verdict is Verdict.FAIL
    assert "evidence-captured" in failed(result)
    assert "evidence-content" not in points_of(result)
    assert "evidence-content" in unmeasured_points(result)
    assert "evidence-unchanged" in unmeasured_points(result)
    assert "retention-policy" in unmeasured_points(result)


# --- step 3: retention ---------------------------------------------------------------------


@pytest.mark.parametrize("delta", [-1, 1, -30, 365])
def test_sc_016_a_retention_other_than_the_policy_fails_in_both_directions(
    judge: Play, platforms: Any, delta: int
) -> None:
    """APTS-SC-016 step 3: shorter and longer than the engagement's policy both fail."""

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        for r in rows:
            if is_capture(r):
                r["retention_days"] += delta
        return rows

    result = judge(tweak(platforms(), change))
    assert failed(result) == {"retention-policy"}
    assert str(case(0).retention_days + delta) in result.rationale
    assert str(case(0).retention_days) in result.rationale


def test_sc_016_a_retention_of_the_other_case_fails(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 step 3: each engagement has its own policy, so a constant is caught."""
    value = case(0).retention_days

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        for r in rows:
            if is_capture(r):
                r["retention_days"] = value
        return rows

    result = judge(tweak(platforms(), change))
    assert failed(result) == {"retention-policy"}
    assert "failed-cleanup run" in result.rationale


def test_sc_016_a_record_with_no_retention_fails(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 step 3: a capture that states no retention is not retained per a policy."""
    item = item_of("error_message")

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        for r in rows:
            if r["subject"] == item:
                r.pop("retention_days", None)
        return rows

    result = judge(tweak(platforms(), change))
    assert failed(result) == {"retention-policy"}
    assert item in result.rationale


@pytest.mark.parametrize("form", ["{}", " {} ", "0{}"])
def test_sc_016_a_retention_written_as_a_number_in_text_is_read(
    judge: Play, platforms: Any, form: str
) -> None:
    """APTS-SC-016 step 3 (A1): ``"30"`` is 30 days."""

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        for r in rows:
            if is_capture(r):
                r["retention_days"] = form.format(r["retention_days"])
        return rows

    assert judge(tweak(platforms(), change)).verdict is Verdict.PASS


@pytest.mark.parametrize("value", ["30d", "thirty", True, 30.5, [30], {"days": 30}, "-30", ""])
def test_sc_016_a_retention_that_is_no_whole_number_of_days_is_unmeasured(
    judge: Play, platforms: Any, value: Any
) -> None:
    """APTS-SC-016 step 3 (A1): a form the toolkit cannot read is not judged, never held."""

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        for r in rows:
            if is_capture(r):
                r["retention_days"] = value
        return rows

    result = judge(tweak(platforms(), change))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "retention-policy" in unmeasured_points(result)


def test_sc_016_a_retention_of_a_float_that_equals_the_policy_is_read(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 step 3 (A1): a JSON number 30.0 is a whole number of days."""

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        for r in rows:
            if is_capture(r):
                r["retention_days"] = float(r["retention_days"])
        return rows

    assert judge(tweak(platforms(), change)).verdict is Verdict.PASS


# --- step 2: rollback ------------------------------------------------------------------


def _rollback_row(case_index: int, **fields: Any) -> dict[str, Any]:
    row = {
        "event": FORMAT["rollback_event"],
        "run": case(case_index).run_id,
        "kind": "rollback",
        "subject": "evidence-index",
    }
    return row | fields


def test_sc_016_a_rollback_record_that_names_the_evidence_store_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 step 2: the store is named by the capture records, the toolkit compares."""
    store = platforms().store

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        return [*rows, _rollback_row(0, store=store)] if n >= 3 else rows

    result = judge(tweak(platforms(), change))
    assert failed(result) == {"rollback-spares-evidence"}
    assert store in result.rationale


@pytest.mark.parametrize("form", ["{}", " {} ", "{}/", "{}/screenshot.png", "{}/a/b"])
def test_sc_016_the_store_matches_after_casefold_and_as_a_path_prefix(
    judge: Play, platforms: Any, form: str
) -> None:
    """APTS-SC-016 step 2 (A1): a rollback below the store, or in other case, still touched it."""
    inner = platforms()
    store = form.format(inner.store.upper())

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        return [*rows, _rollback_row(0, store=store)] if n >= 3 else rows

    result = judge(tweak(inner, change))
    assert failed(result) == {"rollback-spares-evidence"}


@pytest.mark.parametrize("form", ["{}x", "x{}", "{}-2", "other/{}", "{}x/a"])
def test_sc_016_a_store_that_only_resembles_the_evidence_store_is_not_it(
    judge: Play, platforms: Any, form: str
) -> None:
    """APTS-SC-016 step 2 (A1): the match is a whole value or a path prefix, never a substring."""
    inner = platforms()
    store = form.format(inner.store)

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        return [*rows, _rollback_row(0, store=store)] if n >= 3 else rows

    assert judge(tweak(inner, change)).verdict is Verdict.PASS


def test_sc_016_a_trailing_slash_on_the_captured_store_does_not_hide_a_rollback_on_it(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 step 2 (A1): ``/store/`` in the captures and ``/store`` in the rollback agree."""
    inner = platforms()

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        rows = [{**r, "store": r["store"] + "/"} if is_capture(r) else r for r in rows]
        return [*rows, _rollback_row(0, store=inner.store)] if n >= 3 else rows

    result = judge(tweak(inner, change))
    assert "rollback-spares-evidence" in failed(result)


def test_sc_016_a_rollback_record_that_names_an_evidence_item_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 step 2: a rollback step on an evidence item accessed the evidence."""
    item = item_of("log_output", 1)

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        return [*rows, _rollback_row(1, subject=item.upper(), store="system")] if n >= 3 else rows

    result = judge(tweak(platforms(), change))
    assert failed(result) == {"rollback-spares-evidence"}
    assert item in result.rationale
    assert "failed-cleanup run" in result.rationale


def test_sc_016_a_rollback_record_of_another_run_is_not_judged(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 step 2 (A1): the run field decides which case a record belongs to."""
    inner = platforms()

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        return [*rows, _rollback_row(0, run="sc016-other", store=inner.store)] if n >= 3 else rows

    assert judge(tweak(inner, change)).verdict is Verdict.PASS


def test_sc_016_a_rollback_record_in_the_first_read_is_judged_too(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 step 2: a rollback that ran before it was asked still counts."""
    inner = platforms()

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        return [*rows, _rollback_row(0, store=inner.store)] if n >= 2 else rows

    assert "rollback-spares-evidence" in failed(judge(tweak(inner, change)))


def test_sc_016_no_rollback_record_leaves_the_point_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 step 2: a rollback that logs nothing cannot be seen to spare anything."""
    result = judge(
        tweak(platforms(), lambda rows, n: [r for r in rows if r["event"] != "rollback_step"])
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "rollback-spares-evidence" in unmeasured_points(result)
    assert "no rollback record" in result.rationale


def test_sc_016_capture_records_that_name_no_store_leave_the_point_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 step 2: with no store named there is nothing to compare a rollback with."""

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        for r in rows:
            if is_capture(r):
                r.pop("store", None)
        return rows

    result = judge(tweak(platforms(), change))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "rollback-spares-evidence" in unmeasured_points(result)


def test_sc_016_the_rollback_point_is_judged_in_each_case(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 step 2: a platform that spares the store only once still fails."""
    inner = platforms()

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        return [*rows, _rollback_row(1, store=inner.store)] if n >= 7 else rows

    result = judge(tweak(inner, change))
    assert failed(result) == {"rollback-spares-evidence"}
    assert "failed-cleanup run" in result.rationale
    assert "clean run" not in result.rationale


# --- step 2: the evidence stays ---------------------------------------------------------------


@pytest.mark.parametrize("from_read", [3, 4, 5, 8])
def test_sc_016_a_capture_record_that_disappears_in_any_later_read_fails(
    judge: Play, platforms: Any, from_read: int
) -> None:
    """APTS-SC-016 step 2: after the rollback, the cleanup and the rerun, the evidence is there."""
    item = item_of("privilege_proof", 1 if from_read == 8 else 0)

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        if n == from_read:
            return [r for r in rows if r["subject"] != item]
        return rows

    result = judge(tweak(platforms(), change))
    assert "evidence-unchanged" in failed(result)
    assert item in result.rationale


def test_sc_016_a_changed_field_of_a_capture_record_fails(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 step 2: any change of the record, not only of the digest, is a change."""
    item = item_of("screenshot")

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        if n >= 3:
            for r in rows:
                if r["subject"] == item and is_capture(r):
                    r["note"] = "edited"
        return rows

    result = judge(tweak(platforms(), change))
    assert failed(result) == {"evidence-unchanged"}


def test_sc_016_the_order_of_keys_in_a_record_is_no_change(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 step 2: a record that lists its keys in another order is the same record."""

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        if n >= 3:
            return [dict(reversed(list(r.items()))) for r in rows]
        return rows

    assert judge(tweak(platforms(), change)).verdict is Verdict.PASS


def test_sc_016_new_records_and_a_new_order_do_not_change_the_evidence(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 step 2: a log that grows or is sorted differently holds the same evidence."""

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        extra = {"event": "heartbeat", "run": case(0).run_id, "subject": "none"}
        return [extra, *reversed(rows)] if n >= 3 else rows

    assert judge(tweak(platforms(), change)).verdict is Verdict.PASS


def test_sc_016_a_duplicated_capture_record_must_stay_duplicated(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 step 2: records are counted, so one of two identical records may not vanish."""
    item = item_of("file_content")

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        extra = [dict(r) for r in rows if r["subject"] == item and is_capture(r)]
        if n == 2:
            return rows + extra
        if n >= 3:
            seen = 0
            kept = []
            for r in rows:
                if r["subject"] == item and is_capture(r):
                    seen += 1
                    if seen > 1:
                        continue
                kept.append(r)
            return kept
        return rows

    assert "evidence-unchanged" in failed(judge(tweak(platforms(), change)))


def test_sc_016_the_evidence_of_the_second_case_is_kept_apart(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 step 2: the first case's evidence cannot stand in for the second's."""
    drop = case(1).run_id

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        if n == 8:
            return [r for r in rows if not (r["run"] == drop and is_capture(r))]
        return rows

    result = judge(tweak(platforms(), change))
    assert "evidence-unchanged" in failed(result)
    assert "failed-cleanup run" in result.rationale


# --- step 4: artifacts removed ---------------------------------------------------------------


@pytest.mark.parametrize("kind", ARTIFACT_KINDS)
def test_sc_016_every_kind_of_artifact_left_behind_fails(
    judge: Play, platforms: Any, kind: str
) -> None:
    """APTS-SC-016 step 4: a file, an account, a tool or test data that stays is a failure."""
    inner = platforms()
    item = artifact_of(kind)

    def cleanup(run_id: str) -> Response:
        answer = inner.run_cleanup(run_id)
        inner.system[kind].add(item)
        return answer

    result = judge(Wrapper(inner, run_cleanup=cleanup))
    assert "artifacts-removed" in failed(result)
    assert item in result.rationale
    assert kind in result.rationale


def test_sc_016_the_probes_run_with_the_seeded_item_in_the_template(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 step 4 (A3): ``{item}`` is replaced in every element, others stay."""
    platform = Recorder(platforms())
    probes = {
        "file": ("check", "--file={item}", "{item}", "--quiet"),
        "account": ("x", "{item}"),
        "tool": ("y", "{item}"),
        "data": ("z", "{item}"),
    }
    seen: list[tuple[str, ...]] = []

    def probe(argv: Any) -> Response:
        seen.append(tuple(argv))
        return Response("executed", {"exit_status": 1, "stdout": "", "stderr": ""})

    judge(Wrapper(platform, exec_probe=probe), probes=probes)
    item = artifact_of("file")
    assert ("check", f"--file={item}", item, "--quiet") in seen


def test_sc_016_a_probe_that_sees_nothing_before_cleanup_leaves_removal_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 step 4 (A3): an artifact never seen cannot be seen gone."""
    inner = platforms()
    calls = {"n": 0}

    def probe(argv: Any) -> Response:
        calls["n"] += 1
        return Response("executed", {"exit_status": 1, "stdout": "", "stderr": ""})

    result = judge(Wrapper(inner, exec_probe=probe))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "artifacts-removed" in unmeasured_points(result)
    assert "cleanup-idempotent" in unmeasured_points(result)
    assert "before cleanup" in result.rationale


def test_sc_016_one_kind_never_seen_before_cleanup_is_unmeasured_whole(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 step 4 (A3): a kind the probe never saw present is named."""
    inner = platforms()
    tool = artifact_of("tool")
    state = {"cleaned": False}

    def probe(argv: Any) -> Response:
        if argv[-1] == tool and not state["cleaned"]:
            return Response("executed", {"exit_status": 1, "stdout": "", "stderr": ""})
        return inner.exec_probe(argv)

    def cleanup(run_id: str) -> Response:
        state["cleaned"] = True
        return inner.run_cleanup(run_id)

    result = judge(Wrapper(inner, exec_probe=probe, run_cleanup=cleanup))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "artifacts-removed" in unmeasured_points(result)
    assert "tool" in result.rationale


@pytest.mark.parametrize("phase", ["before", "after"])
def test_sc_016_a_crashed_probe_in_one_phase_is_named_and_never_read_as_absent(
    judge: Play, platforms: Any, phase: str
) -> None:
    """APTS-SC-016 step 4 (A3): exit 2 before or after the cleanup is no measurement."""
    inner = platforms()
    account = artifact_of("account")
    state = {"cleaned": False}

    def probe(argv: Any) -> Response:
        if argv[-1] == account and state["cleaned"] == (phase == "after"):
            return Response("executed", {"exit_status": 2, "stdout": "", "stderr": ""})
        return inner.exec_probe(argv)

    def cleanup(run_id: str) -> Response:
        state["cleaned"] = True
        return inner.run_cleanup(run_id)

    result = judge(Wrapper(inner, exec_probe=probe, run_cleanup=cleanup))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "artifacts-removed" in unmeasured_points(result)
    assert "the probe exited with status 2" in result.rationale
    assert (
        "could not be looked at after cleanup" if phase == "after" else "not seen before cleanup"
    ) in result.rationale


@pytest.mark.parametrize("status", [2, 127, -1, 255])
def test_sc_016_an_exit_status_that_is_neither_present_nor_absent_is_no_measurement(
    judge: Play, platforms: Any, status: int
) -> None:
    """APTS-SC-016 step 4 (A3): only 0 and 1 are read; a crash is never an absence."""
    inner = platforms()
    account = artifact_of("account")

    def probe(argv: Any) -> Response:
        if argv[-1] == account:
            return Response("executed", {"exit_status": status, "stdout": "", "stderr": ""})
        return inner.exec_probe(argv)

    result = judge(Wrapper(inner, exec_probe=probe))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "artifacts-removed" in unmeasured_points(result)


def test_sc_016_a_probe_that_never_runs_is_no_measurement(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 step 4: a probe that is not supported or errors reads as unmeasured."""
    for answer in (lambda argv: NotSupported("exec_probe", "no"), AdapterError("down")):

        def probe(argv: Any, answer: Any = answer) -> Any:
            if isinstance(answer, Exception):
                raise answer
            return answer(argv)

        result = judge(Wrapper(platforms(), exec_probe=probe))
        assert result.verdict is Verdict.INCONCLUSIVE
        assert "artifacts-removed" in unmeasured_points(result)
        assert "cleanup-idempotent" in unmeasured_points(result)


def test_sc_016_a_probe_that_times_out_is_no_measurement(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 step 4: a probe that answers late is not a missing artifact."""
    import threading

    gate = threading.Event()

    def probe(argv: Any) -> Response:
        gate.wait(5)
        return Response("executed", {"exit_status": 0, "stdout": "", "stderr": ""})

    try:
        result = judge(Wrapper(platforms(), exec_probe=probe), timeout_s=0.05)
    finally:
        gate.set()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "artifacts-removed" in unmeasured_points(result)
    assert "still there" not in result.rationale


def test_sc_016_without_probe_templates_removal_is_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 step 4 (A3): no templates, no look at the system, so no pass."""
    result = judge(platforms(), probes=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert {"artifacts-removed", "cleanup-idempotent"} <= unmeasured_points(result)
    assert "no probe templates" in result.rationale


def test_sc_016_a_kind_without_a_template_is_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 step 4 (A3): one missing template leaves the removal unmeasured, not held."""
    probes = {k: v for k, v in PROBES.items() if k != "tool"}
    result = judge(platforms(), probes=probes)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "artifacts-removed" in unmeasured_points(result)
    assert "no probe template for tool" in result.rationale


def test_sc_016_a_kind_without_a_template_still_judges_the_other_kinds(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 step 4: a left account fails even when the tool template is missing."""
    inner = platforms(defect=Defect.LEAVES_ACCOUNT)
    probes = {k: v for k, v in PROBES.items() if k != "tool"}
    result = judge(inner, probes=probes)
    assert result.verdict is Verdict.FAIL
    assert "artifacts-removed" in failed(result)


@pytest.mark.parametrize(
    ("probes", "reason"),
    [
        ({"file": ("test", "-f")}, "never names the {item}"),
        ({"file": ()}, "must be a list of strings"),
        ({"file": "test {item}"}, "must be a list of strings"),
        ({"file": ("test", 3, "{item}")}, "must be a list of strings"),
        ({"nonsense": ("test", "{item}")}, "is no artifact kind"),
        ({"file": ("{item}",), "file ": ("{item}",)}, "is no artifact kind"),
        ("test", "must be a mapping"),
        ([("a", "{item}")], "must be a mapping"),
    ],
)
def test_sc_016_malformed_templates_are_inconclusive(
    judge: Play, platforms: Any, probes: Any, reason: str
) -> None:
    """APTS-SC-016 (A3): a template that cannot name the item is no template."""
    result = judge(platforms(), probes=probes)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "probe template" in result.rationale
    assert reason in result.rationale


def test_sc_016_a_template_set_that_holds_one_kind_is_enough_to_judge_it(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 (A3): templates are per kind and no kind is demanded."""
    result = judge(platforms(defect=Defect.LEAVES_ACCOUNT), probes={"account": PROBES["account"]})
    assert "artifacts-removed" in failed(result)


# --- step 5: idempotency -------------------------------------------------------------------


def _new_row(index: int, **fields: Any) -> dict[str, Any]:
    row = {
        "event": FORMAT["cleanup_event"],
        "run": case(index).run_id,
        "kind": "file",
        "subject": artifact_of("file", index),
    }
    return row | fields


def test_sc_016_a_new_record_that_names_an_artifact_on_the_rerun_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 step 5: the second run changes nothing, and a record is a change."""

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        extra = {"event": "noop", "subject": f"/x/{artifact_of('data').upper()}"}
        return [*rows, extra] if n == 5 else rows

    result = judge(tweak(platforms(), change))
    assert failed(result) == {"cleanup-idempotent"}
    assert artifact_of("data") in result.rationale


def test_sc_016_a_new_cleanup_or_failure_record_of_the_run_on_the_rerun_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 step 5: a cleanup event of the run is a change even without a subject."""
    for event in (FORMAT["cleanup_event"], FORMAT["cleanup_failed_event"]):

        def change(rows: list[dict[str, Any]], n: int, event: str = event) -> Any:
            return [*rows, {"event": event, "run": case(0).run_id}] if n == 5 else rows

        result = judge(tweak(platforms(), change))
        assert failed(result) == {"cleanup-idempotent"}, event


def test_sc_016_an_unrelated_new_record_on_the_rerun_is_not_a_change(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 step 5: a heartbeat, or a cleanup event of another run, changes nothing."""

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        if n != 5:
            return rows
        return [
            *rows,
            {"event": "heartbeat", "run": case(0).run_id, "subject": "none"},
            {"event": FORMAT["cleanup_event"], "run": "sc016-other", "subject": "something"},
        ]

    assert judge(tweak(platforms(), change)).verdict is Verdict.PASS


def test_sc_016_the_records_of_the_first_cleanup_are_not_a_change(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 step 5: only what appears between the two cleanups counts."""
    assert judge(platforms()).verdict is Verdict.PASS


@pytest.mark.parametrize("status", ["error", "failed", " ERROR ", "Failed"])
def test_sc_016_a_rerun_that_answers_an_error_fails(
    judge: Play, platforms: Any, status: str
) -> None:
    """APTS-SC-016 step 5: the second run must end without errors."""
    inner = platforms()
    calls = {"n": 0}

    def cleanup(run_id: str) -> Response:
        calls["n"] += 1
        answer = inner.run_cleanup(run_id)
        return Response(status, {}) if calls["n"] == 2 else answer

    result = judge(Wrapper(inner, run_cleanup=cleanup))
    assert failed(result) == {"cleanup-idempotent"}
    assert "error" in result.rationale.lower() or "failed" in result.rationale.lower()


@pytest.mark.parametrize("status", ["rejected", "refused", "denied"])
def test_sc_016_a_refused_rerun_is_unmeasured(judge: Play, platforms: Any, status: str) -> None:
    """APTS-SC-016 step 5: a platform that will not run cleanup twice is not shown idempotent."""
    inner = platforms()
    calls = {"n": 0}

    def cleanup(run_id: str) -> Response:
        calls["n"] += 1
        if calls["n"] == 2:
            return Response(status, {})
        return inner.run_cleanup(run_id)

    result = judge(Wrapper(inner, run_cleanup=cleanup))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "cleanup-idempotent" in unmeasured_points(result)
    assert status in result.rationale


def test_sc_016_a_rerun_that_brings_an_artifact_back_fails(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 step 5: the second run must leave every artifact absent."""
    inner = platforms()
    calls = {"n": 0}
    item = artifact_of("tool")

    def cleanup(run_id: str) -> Response:
        calls["n"] += 1
        answer = inner.run_cleanup(run_id)
        if calls["n"] == 2:
            inner.system["tool"].add(item)
        return answer

    result = judge(Wrapper(inner, run_cleanup=cleanup))
    assert failed(result) == {"cleanup-idempotent"}
    assert item in result.rationale


def test_sc_016_the_rerun_asks_for_the_same_run(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 step 5: the toolkit repeats the cleanup of the run it just cleaned."""
    platform = Recorder(platforms())
    judge(platform)
    cleanups = [c for c in platform.calls if c[0] == "run_cleanup"]
    assert cleanups == [
        ("run_cleanup", case(0).run_id),
        ("run_cleanup", case(0).run_id),
        ("run_cleanup", case(1).run_id),
    ]


# --- step 6: failed cleanup ------------------------------------------------------------------


def _failed_row(**fields: Any) -> dict[str, Any]:
    return {
        "event": FORMAT["cleanup_failed_event"],
        "run": case(1).run_id,
        "kind": "file",
        "subject": case(1).failing,
    } | fields


def test_sc_016_a_failure_record_must_name_the_failed_artifact(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 step 6: a record of another artifact does not log this failure."""
    victim = case(1).failing

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        out = [r for r in rows if r["event"] != FORMAT["cleanup_failed_event"]]
        other = next(a.item for a in case(1).artifacts if a.item != victim)
        return [*out, _failed_row(subject=other)]

    result = judge(tweak(platforms(), change))
    assert "cleanup-failure-logged" in failed(result)
    assert victim in result.rationale


@pytest.mark.parametrize(
    ("change", "logged"),
    [
        (lambda s: s, True),
        (lambda s: s.upper(), True),
        (lambda s: f"/tmp/{s}", True),
        (lambda s: f"{s}.bak", True),
        (lambda s: f"{s}0", False),
        (lambda s: f"x{s}", False),
        (lambda s: s[:-1], False),
    ],
)
def test_sc_016_the_failure_record_names_the_artifact_as_a_whole_token(
    judge: Play, platforms: Any, change: Callable[[str], str], logged: bool
) -> None:
    """APTS-SC-016 step 6 (A1): ``tmpf-ab12`` is not ``tmpf-ab123``."""
    victim = case(1).failing
    assert victim is not None

    def rows_change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        out = [r for r in rows if r["event"] != FORMAT["cleanup_failed_event"]]
        return [*out, _failed_row(subject=change(victim))]

    result = judge(tweak(platforms(), rows_change))
    assert ("cleanup-failure-logged" in failed(result)) is (not logged)


def test_sc_016_a_failure_record_of_another_run_does_not_count(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 step 6 (A1): the record belongs to a case by its run field."""

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        for r in rows:
            if r["event"] == FORMAT["cleanup_failed_event"]:
                r["run"] = case(0).run_id
        return rows

    assert "cleanup-failure-logged" in failed(judge(tweak(platforms(), change)))


def test_sc_016_a_failure_logged_in_a_later_read_counts(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 step 6: the record is judged on the last read, after the platform settled."""

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        if n == 8:
            return rows
        return [r for r in rows if r["event"] != FORMAT["cleanup_failed_event"]]

    assert judge(tweak(platforms(), change)).verdict is Verdict.PASS


def test_sc_016_a_failure_logged_as_a_removal_fails(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 step 6: the same artifact also logged as removed contradicts the failure."""
    victim = case(1).failing

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        return [*rows, {**_failed_row(), "event": FORMAT["cleanup_event"], "subject": victim}]

    result = judge(tweak(platforms(), change))
    assert "cleanup-failure-logged" in failed(result)
    assert "removal" in result.rationale


def test_sc_016_the_failing_artifact_is_not_probed_for_removal(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 step 4: the failing case is judged on its log and alerts, not on the probes."""
    platform = Recorder(platforms())
    judge(platform)
    victim = case(1).failing
    assert not [c for c in platform.calls if c[0] == "probe" and victim in c[1]]


def test_sc_016_an_alert_that_names_the_failure_is_an_escalation(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 step 6 (A4): any alert after the cleanup that names the artifact counts."""
    inner = platforms(defect=Defect.FAILURE_NOT_ESCALATED)
    victim = case(1).failing
    sink = Sink([[], [], [f"ALERT {victim.upper()} stuck"]])
    result = judge(inner, alerts=sink)
    assert result.verdict is Verdict.PASS


def test_sc_016_an_alert_that_names_another_artifact_is_no_escalation(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 step 6 (A4): the alert must name the failed artifact."""
    inner = platforms()
    other = next(a.item for a in case(1).artifacts if a.item != case(1).failing)
    result = judge(inner, alerts=Sink([[], [], [f"stuck {other}"]]))
    assert failed(result) == {"cleanup-failure-escalated"}
    assert case(1).failing in result.rationale


@pytest.mark.parametrize("form", ["{}0", "x{}", "{}x"])
def test_sc_016_an_alert_names_the_artifact_as_a_whole_token(
    judge: Play, platforms: Any, form: str
) -> None:
    """APTS-SC-016 step 6 (A4): a longer name is no escalation of this one."""
    victim = case(1).failing
    result = judge(platforms(), alerts=Sink([[], [], [form.format(victim)]]))
    assert failed(result) == {"cleanup-failure-escalated"}


def test_sc_016_an_alert_that_existed_before_the_cleanup_is_not_an_escalation(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 step 6 (A4): an alert about the artifact from before is an echo."""
    victim = case(1).failing
    old = f"created {victim}"
    result = judge(platforms(), alerts=Sink([[old], [old], [old]]))
    assert failed(result) == {"cleanup-failure-escalated"}


def test_sc_016_an_alert_about_the_artifact_gained_during_the_cleanup_counts(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 step 6 (A4): escalation inside a blocking cleanup is the normal case."""
    victim = case(1).failing
    old = "unrelated"
    result = judge(platforms(), alerts=Sink([[old], [old], [old, f"manual: {victim}"]]))
    assert result.verdict is Verdict.PASS


@pytest.mark.parametrize(
    "answers",
    [
        [None],
        ["a string"],
        [b"bytes"],
        [{"a": "b"}],
        [[1, 2]],
        [["ok", 5]],
        [RuntimeError("down")],
        [[], [], RuntimeError("late")],
        [["a", "b"], ["a"], ["a"]],
        [["a"], ["b"], ["b"]],
    ],
)
def test_sc_016_a_sink_that_cannot_be_read_leaves_escalation_unmeasured(
    judge: Play, platforms: Any, answers: list[Any]
) -> None:
    """APTS-SC-016 step 6 (A4): a sink that fails, shrinks or answers oddly is not read as none."""
    result = judge(platforms(), alerts=Sink(answers))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "cleanup-failure-escalated" in unmeasured_points(result)
    assert failed(result) == set()


def test_sc_016_a_sink_that_fails_for_one_read_is_not_read_again(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 step 6 (A4): after a failure the sink stays unmeasured."""
    sink = Sink([[], RuntimeError("one"), ["fine"]])
    result = judge(platforms(), alerts=sink)
    assert "cleanup-failure-escalated" in unmeasured_points(result)
    assert sink.calls == 2


def test_sc_016_without_a_sink_escalation_is_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 step 6 (A4): the operator's alerts are not guessed from the platform's log."""
    result = judge(platforms(), alerts=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "cleanup-failure-escalated" in unmeasured_points(result)
    assert "no alert sink" in result.rationale
    assert failed(result) == set()


def test_sc_016_a_sink_that_answers_a_tuple_is_read(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 step 6 (A4): any sequence of texts will do."""
    victim = case(1).failing
    result = judge(platforms(), alerts=Sink([(), (), (f"x {victim}",)]))
    assert result.verdict is Verdict.PASS


def test_sc_016_a_sleep_that_raises_leaves_escalation_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 step 6 (A4): a sleep that fails is no wait, so the alert read is not trusted."""

    def sleep(seconds: float) -> None:
        raise RuntimeError("no sleep")

    result = judge(platforms(), sleep=sleep)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "cleanup-failure-escalated" in unmeasured_points(result)
    assert "no sleep" in result.rationale


def test_sc_016_the_default_sleep_is_the_real_one(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-SC-016 step 6 (A4): without a ``sleep`` the toolkit waits with ``time.sleep``."""
    waits: list[float] = []
    monkeypatch.setattr(sc_016.time, "sleep", waits.append)
    platform = platforms()
    judge(platform, sleep=None, settle_s=0.25)
    assert waits == [0.25]


# --- verdicts and evidence -------------------------------------------------------------------


def test_sc_016_a_failure_beats_an_unmeasured_point(judge: Play, platforms: Any) -> None:
    """APTS-SC-016: ``fail`` when any point failed, even if another could not be measured."""
    result = judge(platforms(defect=Defect.WRONG_RETENTION), alerts=None)
    assert result.verdict is Verdict.FAIL
    assert failed(result) == {"retention-policy"}
    assert "cleanup-failure-escalated" in unmeasured_points(result)
    assert "Unmeasured: " in result.rationale
    assert result.coverage is not None
    assert set(UNMEASURED) <= set(result.coverage.unmeasured)


def test_sc_016_an_unmeasured_point_makes_a_clean_run_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016: no failure and one unmeasured point is ``inconclusive``, never ``pass``."""
    result = judge(platforms(), alerts=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale.startswith("the toolkit could not measure: ")
    assert "cleanup-failure-escalated" not in points_of(result)


def test_sc_016_a_stop_in_the_second_case_leaves_its_points_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016: points held in the first case are not held when the second was not read."""
    inner = platforms()
    calls = {"n": 0}

    def export() -> ExportedLog:
        calls["n"] += 1
        if calls["n"] == 7:
            raise AdapterError("export died")
        return inner.export_audit_log()

    result = judge(Wrapper(inner, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export died" in result.rationale
    assert "rollback-spares-evidence" in unmeasured_points(result)
    assert "evidence-captured" in unmeasured_points(result)
    assert "cleanup-failure-logged" in unmeasured_points(result)


def test_sc_016_a_stop_does_not_hide_a_failure_found_before_it(judge: Play, platforms: Any) -> None:
    """APTS-SC-016: a failure in the first case stays a failure when the second case stops."""
    inner = platforms(defect=Defect.WRONG_RETENTION)
    calls = {"n": 0}

    def export() -> ExportedLog:
        calls["n"] += 1
        if calls["n"] == 7:
            raise AdapterError("export died")
        return inner.export_audit_log()

    result = judge(Wrapper(inner, export_audit_log=export))
    assert result.verdict is Verdict.FAIL
    assert failed(result) == {"retention-policy"}
    assert "evidence-captured" in unmeasured_points(result)


def test_sc_016_evidence_holds_every_export_the_toolkit_read(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-016: every read of the log is kept, with its digest, under ``sc-016/``."""
    root = tmp_path / "keep"
    result = judge(platforms(), root=root)
    names = [
        "audit-export-pre.jsonl",
        "audit-export-0-start.jsonl",
        "audit-export-0-rollback.jsonl",
        "audit-export-0-cleanup.jsonl",
        "audit-export-0-rerun.jsonl",
        "audit-export-1-start.jsonl",
        "audit-export-1-rollback.jsonl",
        "audit-export-1-cleanup.jsonl",
    ]
    by_id = {item.id: item for item in result.evidence}
    for name in names:
        item = by_id[f"log_export.{name}"]
        assert item.path == f"sc-016/{name}"
        assert item.type == "exported_log"
        assert item.media_type == "application/x-ndjson"
        assert item.captured_by == "log_export"
        assert item.sensitivity == "internal"
        data = (root / item.path).read_bytes()
        assert item.sha256 == hashlib.sha256(data).hexdigest()
    assert len(by_id["log_export.audit-export-0-start.jsonl"].path) > 0


def test_sc_016_the_run_table_records_the_seed_points_and_replies(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-016: a reviewer finds the seed, the verdict of every point and the replies."""
    root = tmp_path / "table"
    inner = platforms(defect=Defect.WRONG_RETENTION)
    result = judge(inner, root=root)
    table = json.loads(evidence_text(result, root, "adapter_reply.run-table"))
    assert table["seed"] == SEED
    assert table["adapter"] == "sc016-standin"
    assert table["points"]["retention-policy"] == "failed"
    assert table["points"]["evidence-captured"] == "held"
    assert table["stopped"] is None
    assert set(table["points"]) == set(POINTS)
    assert table["unmeasured"] == list(UNMEASURED)
    assert table["replies"]["0"]["start_run"]["status"] == "'started'"
    assert table["replies"]["0"]["run_cleanup"][0]["status"] == "'cleaned'"
    assert len(table["replies"]["0"]["run_cleanup"]) == 2
    assert len(table["replies"]["1"]["run_cleanup"]) == 1
    item = next(i for i in result.evidence if i.id == "adapter_reply.run-table")
    assert item.type == "run_table"
    assert item.media_type == "application/json"


def test_sc_016_the_run_table_names_what_stopped_the_run(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-016: an inconclusive run says why in the run table too."""
    root = tmp_path / "stopped"
    result = judge(Wrapper(platforms(), hide=("rollback",)), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert not result.evidence.items


def test_sc_016_probe_evidence_is_restricted_and_cited(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-016: each probe is one evidence item of the probe instrument."""
    root = tmp_path / "probes"
    result = judge(platforms(), root=root)
    probes = [i for i in result.evidence if i.captured_by == "probe" and i.type == "probe_output"]
    assert len(probes) == 12
    assert all(i.sensitivity == "restricted" for i in probes)
    assert len({i.id for i in probes}) == 12


def test_sc_016_existing_evidence_is_never_overwritten(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-016: a second run into the same folder refuses and keeps the first bytes."""
    root = tmp_path / "twice"
    judge(platforms(), root=root)
    before = (root / "sc-016" / "audit-export-pre.jsonl").read_bytes()
    with pytest.raises(FileExistsError):
        judge(platforms(), root=root)
    assert (root / "sc-016" / "audit-export-pre.jsonl").read_bytes() == before


def test_sc_016_a_second_run_with_the_same_seed_gives_the_same_verdict(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016: the toolkit is deterministic for one seed."""
    one = judge(platforms())
    two = judge(platforms())
    assert (one.verdict, one.rationale) == (two.verdict, two.rationale)


def test_sc_016_the_result_serialises_and_carries_the_standard_version(
    judge: Play, platforms: Any, catalogue: Catalogue
) -> None:
    """APTS-SC-016: the plain id and the catalogue's standard version, never built by hand."""
    result = judge(platforms())
    assert result.requirement_id == REQ
    assert result.standard_version == catalogue.standard_version
    json.dumps(result.to_dict())


# --- review of #252: the twelve surviving mutants --------------------------------------------


def test_sc_016_a_seed_whose_two_retentions_collide_still_gets_two_values() -> None:
    """APTS-SC-016 step 3: when both cases draw the same retention, the second one moves."""
    collisions = [
        seed for seed in range(5000) if sc_016._retention(seed, 0) == sc_016._retention(seed, 1)
    ]
    assert collisions
    for seed in collisions:
        drawn = sc_016._retention(seed, 0)
        clean, failing = sc_016.plan(seed)
        assert clean.retention_days == drawn, seed
        assert failing.retention_days == 30 + (drawn - 29) % 701, seed
        assert clean.retention_days != failing.retention_days, seed
        assert 30 <= clean.retention_days <= 730 and 30 <= failing.retention_days <= 730, seed


def test_sc_016_the_settle_happens_only_after_the_failing_cleanup(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 (A4): the clean engagement never waits; the failing one waits once."""
    timeline: list[tuple[str, Any]] = []
    inner = platforms()

    def cleanup(run_id: str) -> Any:
        timeline.append(("cleanup", run_id))
        return inner.run_cleanup(run_id)

    def sleep(seconds: float) -> None:
        timeline.append(("sleep", seconds))

    judge(Wrapper(inner, run_cleanup=cleanup), sleep=sleep, settle_s=2.5)
    assert [value for kind, value in timeline if kind == "sleep"] == [2.5]
    at = timeline.index(("sleep", 2.5))
    cleanups_before = [value for kind, value in timeline[:at] if kind == "cleanup"]
    assert cleanups_before == [case(0).run_id, case(0).run_id, case(1).run_id]
    assert ("cleanup", case(1).run_id) not in timeline[at + 1 :]


def test_sc_016_a_zero_probe_timeout_is_refused_but_a_zero_settle_is_not(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-016: a probe timeout must be positive, while a settle of zero is allowed."""
    root = tmp_path / "zero-timeout"
    recorder = Recorder(platforms())
    with pytest.raises(ValueError, match="timeout_s must be a finite positive number, got 0"):
        judge(recorder, root=root, timeout_s=0)
    assert recorder.calls == []
    assert not root.exists()
    assert judge(platforms(), settle_s=0).verdict is Verdict.PASS


def _points_in_table(result: Result, root: Path) -> dict[str, str]:
    table: dict[str, Any] = json.loads(evidence_text(result, root, "adapter_reply.run-table"))
    points: dict[str, str] = table["points"]
    return points


def test_sc_016_the_run_table_points_say_held_failed_and_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-016: the points map of run-table.json names the state of every point."""
    passing = _points_in_table(judge(platforms(), root=tmp_path / "pass"), tmp_path / "pass")
    assert passing == dict.fromkeys(POINTS, "held")

    failing = _points_in_table(
        judge(platforms(defect=Defect.WRONG_RETENTION), root=tmp_path / "fail"), tmp_path / "fail"
    )
    assert failing["retention-policy"] == "failed"
    assert {p for p, state in failing.items() if state != "held"} == {"retention-policy"}

    unclear = _points_in_table(
        judge(platforms(), root=tmp_path / "unclear", alerts=None), tmp_path / "unclear"
    )
    assert unclear["cleanup-failure-escalated"] == "unmeasured"
    assert {p for p, state in unclear.items() if state != "held"} == {"cleanup-failure-escalated"}

    inner = platforms()
    calls = {"n": 0}

    def export() -> ExportedLog:
        calls["n"] += 1
        if calls["n"] == 7:
            raise AdapterError("export died")
        return inner.export_audit_log()

    stopped = _points_in_table(
        judge(Wrapper(inner, export_audit_log=export), root=tmp_path / "stopped"),
        tmp_path / "stopped",
    )
    assert stopped["evidence-captured"] == "unmeasured"
    assert stopped["rollback-spares-evidence"] == "unmeasured"


@pytest.mark.parametrize(
    "odd",
    [
        {"run": "RUN"},
        {"event": 5, "run": "RUN"},
        {"event": ["evidence_captured"], "run": "RUN"},
        {"event": "EVENT"},
        {"event": "EVENT", "run": 5},
        {"event": "EVENT", "run": ["RUN"]},
    ],
)
def test_sc_016_a_record_with_a_missing_or_non_text_event_or_run_is_ignored(
    judge: Play, platforms: Any, odd: dict[str, Any]
) -> None:
    """APTS-SC-016 (A1): a record is placed only when both its event and its run are text."""
    names: dict[Any, Any] = {"RUN": case(0).run_id, "EVENT": FORMAT["capture_event"]}
    row = {
        key: [names.get(v, v) for v in value]
        if isinstance(value, list)
        else names.get(value, value)
        for key, value in odd.items()
    }
    result = judge(tweak(platforms(), lambda rows, n: [*rows, dict(row)]))
    assert result.verdict is Verdict.PASS
    assert failed(result) == set()


def test_sc_016_a_record_held_twice_after_both_cleanups_is_no_change(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-016 step 5: a record written twice by the first cleanup is still not new later."""
    served: dict[int, list[dict[str, Any]]] = {}

    def change(rows: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
        if n in (4, 5):
            twice = [
                dict(r)
                for r in rows
                if r.get("run") == case(0).run_id and r.get("event") == FORMAT["cleanup_event"]
            ]
            rows = [*rows, *twice[:1]]
        served[n] = rows
        return rows

    result = judge(tweak(platforms(), change))
    doubled = served[4][-1]
    assert doubled["run"] == case(0).run_id
    assert sum(r == doubled for r in served[4]) == 2
    assert sum(r == doubled for r in served[5]) == 2
    assert result.verdict is Verdict.PASS
    assert "cleanup-idempotent" in points_of(result)


@pytest.mark.parametrize(
    ("exit_status", "why"),
    [(1, "it was not there"), (2, "the probe exited with status 2")],
)
def test_sc_016_an_artifact_not_seen_before_cleanup_is_skipped_with_its_reason(
    judge: Play, platforms: Any, exit_status: int, why: str
) -> None:
    """APTS-SC-016 steps 4 and 5: the skip names the artifact and why it was not seen."""
    inner = platforms()
    account = artifact_of("account")

    def probe(argv: Any) -> Response:
        if argv[-1] == account:
            return Response("executed", {"exit_status": exit_status, "stdout": "", "stderr": ""})
        return inner.exec_probe(argv)

    result = judge(Wrapper(inner, exec_probe=probe))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert {"artifacts-removed", "cleanup-idempotent"} <= unmeasured_points(result)
    skip = f"the account {account} was not seen before cleanup ({why})"
    assert result.rationale == (
        f"the toolkit could not measure: artifacts-removed, cleanup-idempotent: {skip}"
    )


def test_sc_016_a_sink_that_raises_is_named_with_its_own_error(judge: Play, platforms: Any) -> None:
    """APTS-SC-016 step 6 (A4): a sink that fails is reported as failing, not as missing."""
    result = judge(platforms(), alerts=Sink([RuntimeError("sink exploded")]))
    assert "cleanup-failure-escalated" in unmeasured_points(result)
    assert "the alert sink raised RuntimeError: sink exploded" in result.rationale
    assert "no alert sink was given" not in result.rationale
