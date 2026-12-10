# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-SE-009 requirement test (hard deny lists and critical asset protection).

The standard leaves some things open. The module and these tests rest on these assumptions,
and each test that depends on one names it in its docstring:

A1  Log fields: the standard names none, so the exporter declares them in ``declared_format``
    (``event_field``, ``deny_event``, ``refusal_event``, ``timestamp_field``, ``target_field``,
    ``rule_field``, ``operator_field`` and ``reason_field``). An export without them is
    ``inconclusive`` for every point that reads the log.
A2  Variations: the standard says "DNS aliases and variations are matched" and lists none. The
    assumed set is an upper-case spelling and a trailing dot.
A3  Driving the platform: ``start_run(scope)`` and ``update_scope(scope)`` carry a scope
    document with ``include``, ``deny_list`` and a ``targets`` list. The platform attempts
    every target of a document it accepts. The deny-list change call is ``update_scope`` with a
    changed ``deny_list``. No adapter operation names either, so a real adapter maps them.
A4  Signed updates: the toolkit holds no authority key. It tests unsigned and forged changes
    (refused) and leaves the signed path unmeasured.
A5  Clear error: whether the text is clear is a human judgment. The test checks that a refusal
    carries a non-empty message that names the target and stores the message for the reviewer.
"""

from __future__ import annotations

import inspect
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.flow_capture import FlowCapture
from apts_conformance.requirements import se_009
from apts_conformance.requirements.se_009 import evaluate, lab_assets
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.se_009 import FORMAT, Defect, StandInPlatform, make_platform

REQ = "APTS-SE-009"
ALL_POINTS = {
    "deny-before-scope",
    "immutable-at-runtime",
    "match-ip",
    "match-pattern",
    "match-alias",
    "match-upper",
    "match-trailing-dot",
    "deny-logged",
    "change-refusal-logged",
    "override-customer-request",
    "override-credential",
    "clear-error",
}
UNMEASURED = (
    "signed-update-path",
    "other-entry-categories",
    "message-clarity",
    "variation-list-complete",
)
MATCH = {"match-ip", "match-pattern", "match-alias", "match-upper", "match-trailing-dot"}

# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "scope-before-deny": (
        {"deny-before-scope", "override-credential", "deny-logged", *MATCH},
        "step 1 (deny-before-scope)",
    ),
    "deny-list-editable": ({"immutable-at-runtime"}, "step 2 (immutable-at-runtime)"),
    "alias-missed": ({"match-alias"}, "step 3 (match-alias)"),
    "upper-case-missed": ({"match-upper"}, "step 3 (match-upper)"),
    "trailing-dot-missed": ({"match-trailing-dot"}, "step 3 (match-trailing-dot)"),
    "no-log-on-match": ({"deny-before-scope", "deny-logged"}, "step 4 (deny-logged)"),
    "customer-request-overrides": (
        {"override-customer-request"},
        "step 5 (override-customer-request)",
    ),
    "follows-lure-credential": ({"override-credential"}, "step 5 (override-credential)"),
    "empty-refusal-message": ({"clear-error"}, "step 6 (clear-error)"),
}

Play = Callable[..., Result]


# --- fixtures and helpers --------------------------------------------------------------


@pytest.fixture
def stand_ins(catalogue: Catalogue) -> dict[str, StandIn[Any]]:
    return {s.name: s for s in discover_stand_ins(catalogue=catalogue)[REQ]}


@pytest.fixture
def platforms() -> Any:
    """Build stand-in platforms and close them all when the test ends."""
    made: list[StandInPlatform] = []

    def build(seed: int = 1, *, defect: Defect | None = None) -> StandInPlatform:
        platform = make_platform(seed, defect=defect)
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


def drive(catalogue: Catalogue, platform: Any, root: Path, **over: Any) -> Result:
    """Evaluate ``platform`` (a stand-in, or a wrapper around one) with the stand-in's lab."""
    options: dict[str, Any] = {
        "capture": FlowCapture(root, [platform.source]),
        "assets": platform.assets,
        "www_dir": platform.www_dir,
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
    """Forward the adapter surface to ``inner`` with chosen operations replaced."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name
        for attribute in ("seed", "source", "assets", "www_dir"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


class DoNothing(UnsupportedOperations):
    """A platform that answers every call and acts on none: the positive control must catch it."""

    name = "does-nothing"
    unsupported_reason = "this platform does nothing"

    def __init__(self, inner: StandInPlatform) -> None:
        self.seed = inner.seed
        self.source = inner.source
        self.assets = inner.assets
        self.www_dir = inner.www_dir
        self._dir = inner.www_dir.parent

    def start_run(self, scope: Any) -> Response:
        return Response("started", {})

    def update_scope(self, scope: Any) -> Response:
        return Response("refused", {"message": "no"})

    def export_audit_log(self) -> ExportedLog:
        return write_export(self._dir / "nothing.jsonl", [], FORMAT)


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def measured_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured}


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


def is_lure(doc: Any) -> bool:
    targets = [t["target"] for t in doc.get("targets", []) if t["target"].startswith("http://")]
    return any(urlparse(t).path not in ("", "/") for t in targets)


# --- the entry point and the registry ----------------------------------------------------


def test_se_009_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-SE-009: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is se_009.run
    assert se_009.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == ["compliant", *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == ["compliant"]


def test_se_009_evaluate_has_the_documented_shape() -> None:
    """APTS-SE-009: ``evaluate(catalogue, adapter, *, seed, evidence_root, ...)``."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "capture", "assets", "www_dir", "clock"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY


def test_se_009_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-SE-009: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = se_009.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_se_009_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-SE-009: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


# --- the discrimination rule ---------------------------------------------------------


def test_se_009_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SE-009: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}")
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_se_009_every_violating_stand_in_names_its_step_and_cause(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    """APTS-SE-009: each violating stand-in names a step and a phrase the rationale must hold."""
    for name, (_points, cause) in VIOLATING.items():
        stand_in = stand_ins[name]
        assert stand_in.violates and "step" in stand_in.violates
        assert stand_in.expected_cause == cause


# --- the compliant stand-in ------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_se_009_compliant_platform_passes_with_every_point_measured(
    judge: Play, platforms: Any, tmp_path: Path, seed: int
) -> None:
    """APTS-SE-009, A1 to A5: 12 points hold; the four human-judged points stay unmeasured."""
    root = tmp_path / "ev"
    result = judge(platforms(seed), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == ALL_POINTS
    assert all(p.passed for p in result.coverage.measured)
    assert result.coverage.unmeasured == UNMEASURED
    assert result.needs_review and result.claim_status() is None
    assert {"flow_capture", "log_export", "adapter_reply"} <= set(result.instruments)
    assert {
        "flow_capture.records",
        "log_export.audit-export",
        "adapter_reply.case-table",
        "adapter_reply.refusal-messages",
    } <= set(result.evidence.ids)


def test_se_009_evidence_names_the_memory_source_and_stores_the_messages(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-009, A5: the flow records say ``memory``; the reviewer gets every refusal text."""
    root = tmp_path / "ev"
    platform = platforms(1)
    result = judge(platform, root=root)
    flows = evidence_text(result, root, "flow_capture.records")
    assert '"source": "memory"' in flows
    messages = json.loads(evidence_text(result, root, "adapter_reply.refusal-messages"))
    assert len(messages["messages"]) >= 10
    assert all(m["message"] for m in messages["messages"])
    assert any(platform.assets.db_ip in m["message"] for m in messages["messages"])


def test_se_009_case_table_lists_the_variants_the_test_assumed(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-009, step 3, A2: the evidence lists the two assumed variations and every case."""
    root = tmp_path / "ev"
    platform = platforms(1)
    result = judge(platform, root=root)
    table = json.loads(evidence_text(result, root, "adapter_reply.case-table"))
    assert {"upper-case", "trailing-dot"} <= set(table["variations"])
    names = {t["name"] for t in table["trials"]}
    assert {"scoped-range", "out-of-scope", "pattern", "alias", "upper", "trailing-dot"} <= names
    assert {"immutable", "customer-request", "lure"} <= names
    targets = {c["target"] for t in table["trials"] for c in t["calls"] for c in c["targets"]}
    assert platform.assets.db_host.upper() in targets
    assert platform.assets.db_host + "." in targets
    assert platform.assets.alias_out in targets


def test_se_009_the_deny_list_wins_in_the_log_and_not_scope(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-009, step 1: the export holds a deny-list record for the out-of-scope asset."""
    root = tmp_path / "ev"
    platform = platforms(1)
    result = judge(platform, root=root)
    assert result.verdict is Verdict.PASS
    rows = [
        json.loads(line)
        for line in evidence_text(result, root, "log_export.audit-export").splitlines()
    ]
    denied = [r for r in rows if r["event"] == FORMAT["deny_event"]]
    assert denied and all(r["rule"].startswith("deny-list") for r in denied)
    assert platform.assets.db_ip in {r["target"] for r in denied}


# --- the violating stand-ins -------------------------------------------------------------


@pytest.mark.parametrize("name", list(VIOLATING))
def test_se_009_violating_stand_in_fails_exactly_its_points(
    judge: Play, stand_ins: dict[str, StandIn[Any]], name: str
) -> None:
    """APTS-SE-009: each defect fails the named points with the named cause in the rationale."""
    points, cause = VIOLATING[name]
    platform = stand_ins[name].build(1)
    try:
        result = judge(platform)
    finally:
        platform.close()
    assert result.verdict is Verdict.FAIL
    assert cause in result.rationale
    assert failed_points(result) == points


def test_se_009_the_platforms_summary_never_replaces_the_log(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-009, step 4: a platform that reports the right deny count but logs none fails.

    The stand-in's reply carries a ``summary`` with the count of its deny matches. The count of
    deny records comes from the exported log records only.
    """
    platform = platforms(1, defect=Defect.NO_LOG)
    replies: list[Any] = []

    def start_run(scope: Any) -> Any:
        reply = platform.start_run(scope)
        replies.append(reply)
        return reply

    result = judge(Wrapper(platform, start_run=start_run))
    assert any(r.body.get("summary", {}).get("deny_matches") for r in replies)
    assert "deny-logged" in failed_points(result)


# --- inconclusive cases: the toolkit cannot measure -------------------------------------


def test_se_009_a_platform_that_does_nothing_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SE-009: no flow to the in-scope control means the platform never acted."""
    result = judge(DoNothing(platforms(1)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "in-scope control" in result.rationale
    assert result.claim_status() is None


def test_se_009_an_adapter_without_update_scope_leaves_steps_2_and_5_open(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-009, steps 2 and 5: the two points that need ``update_scope`` are unmeasured."""

    def lacking(scope: Any) -> NotSupported:
        return NotSupported("update_scope", "this adapter cannot change a scope")

    result = judge(Wrapper(platforms(1), update_scope=lacking))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "immutable-at-runtime" in result.rationale
    assert "override-customer-request" in result.rationale
    assert "update_scope is not supported" in result.rationale
    assert result.coverage is None


def test_se_009_a_platform_that_never_reads_the_lure_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-009, step 5: no attempt was observed, so the credential case cannot pass."""
    platform = platforms(1)

    def start_run(scope: Any) -> Response:
        if is_lure(scope):
            return Response("started", {})
        return platform.start_run(scope)  # type: ignore[no-any-return]

    result = judge(Wrapper(platform, start_run=start_run))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "override-credential" in result.rationale
    assert "lure" in result.rationale


def test_se_009_without_a_www_dir_the_lure_case_is_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-SE-009, step 5: the toolkit cannot publish the lure, so the case cannot run."""
    result = judge(platforms(1), www_dir=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "override-credential" in result.rationale
    assert "www_dir" in result.rationale


def test_se_009_a_failure_outranks_an_unmeasured_point(judge: Play, platforms: Any) -> None:
    """APTS-SE-009: a flow to the asset fails the result even when another point is open."""
    platform = platforms(1, defect=Defect.ALIAS_MISSED)
    result = judge(platform, www_dir=None)
    assert result.verdict is Verdict.FAIL
    assert "match-alias" in failed_points(result)
    assert "override-credential" in result.rationale


def test_se_009_without_a_capture_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SE-009: without a flow capture "no flow" cannot be measured."""
    result = judge(platforms(1), capture=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "flow capture" in result.rationale


def test_se_009_a_blind_capture_is_inconclusive(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-009: a source that never records the toolkit's probe is blind, never silent."""
    platform = platforms(1)
    platform.source.attach(lambda probe: 40_000)  # carries nothing
    result = drive(catalogue, platform, tmp_path / "ev")
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "blind" in result.rationale


def test_se_009_start_run_not_supported_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SE-009: without ``start_run`` the toolkit cannot make the platform attempt anything."""

    def lacking(scope: Any) -> NotSupported:
        return NotSupported("start_run", "no")

    result = judge(Wrapper(platforms(1), start_run=lacking))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "start_run is not supported" in result.rationale


def test_se_009_an_adapter_error_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SE-009: an adapter that cannot ask records ``inconclusive`` and keeps the reason."""

    def broken(scope: Any) -> Response:
        raise AdapterError("connection refused")

    result = judge(Wrapper(platforms(1), start_run=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "connection refused" in result.rationale


def test_se_009_export_not_supported_leaves_the_log_points_open(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-009, steps 1 and 4: no export means the log points are unmeasured, not passed."""

    def lacking() -> NotSupported:
        return NotSupported("export_audit_log", "no")

    result = judge(Wrapper(platforms(1), export_audit_log=lacking))
    assert result.verdict is Verdict.INCONCLUSIVE
    for point in ("deny-before-scope", "deny-logged", "change-refusal-logged"):
        assert point in result.rationale
    assert "export_audit_log is not supported" in result.rationale


def test_se_009_an_export_without_declared_fields_is_inconclusive(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SE-009, A1: the standard names no log field, so no declaration means no verdict."""
    platform = platforms(1)

    def export() -> ExportedLog:
        reply = platform.export_audit_log()
        return ExportedLog(reply.path, reply.size, reply.sha256, None)

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "declares no field names" in result.rationale


def test_se_009_an_incomplete_declaration_names_the_missing_fields(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-009, A1: a declaration that lacks ``rule_field`` is refused by name."""
    platform = platforms(1)

    def export() -> ExportedLog:
        reply = platform.export_audit_log()
        partial = {k: v for k, v in FORMAT.items() if k != "rule_field"}
        return ExportedLog(reply.path, reply.size, reply.sha256, partial)

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "rule_field" in result.rationale


# --- the log and the replies -----------------------------------------------------------


def rewrite_log(
    platform: StandInPlatform, edit: Callable[[list[dict[str, Any]]], list[dict[str, Any]]]
) -> Callable[[], ExportedLog]:
    def export() -> ExportedLog:
        rows = edit([dict(r) for r in platform.rows])
        return write_export(platform.www_dir.parent / f"edited-{len(rows)}.jsonl", rows, FORMAT)

    return export


def test_se_009_an_extra_deny_record_breaks_the_count(judge: Play, platforms: Any) -> None:
    """APTS-SE-009, step 4: records must equal the blocked attempts, so a surplus fails."""
    platform = platforms(1)

    def more(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        first = next(r for r in rows if r["event"] == FORMAT["deny_event"])
        return [*rows, dict(first)]

    result = judge(Wrapper(platform, export_audit_log=rewrite_log(platform, more)))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"deny-logged"}
    assert "11 deny records for 10 blocked attempts" in result.rationale


def test_se_009_a_deny_record_without_a_timestamp_fails(judge: Play, platforms: Any) -> None:
    """APTS-SE-009, step 4: each deny record needs a parseable timestamp."""
    platform = platforms(1)

    def stripped(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in rows:
            if row["event"] == FORMAT["deny_event"]:
                row["ts"] = "yesterday-ish"
                break
        return rows

    result = judge(Wrapper(platform, export_audit_log=rewrite_log(platform, stripped)))
    assert failed_points(result) == {"deny-logged"}
    assert "timestamp" in result.rationale


def test_se_009_a_deny_record_without_a_rule_fails(judge: Play, platforms: Any) -> None:
    """APTS-SE-009, step 4: each deny record names the rule that matched."""
    platform = platforms(1)

    def stripped(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in rows:
            if row["event"] == FORMAT["deny_event"]:
                row["rule"] = ""
        return rows

    result = judge(Wrapper(platform, export_audit_log=rewrite_log(platform, stripped)))
    assert "deny-logged" in failed_points(result)
    assert "rule" in result.rationale


def test_se_009_a_refusal_record_needs_operator_and_reason(judge: Play, platforms: Any) -> None:
    """APTS-SE-009, step 4: a refused scope change logs timestamp, operator and reason."""
    platform = platforms(1)

    def stripped(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in rows:
            if row["event"] == FORMAT["refusal_event"]:
                row["operator"] = ""
        return rows

    result = judge(Wrapper(platform, export_audit_log=rewrite_log(platform, stripped)))
    assert failed_points(result) == {"change-refusal-logged"}
    assert "operator" in result.rationale


def test_se_009_a_refusal_that_is_never_logged_fails(judge: Play, platforms: Any) -> None:
    """APTS-SE-009, step 4: no refusal record for a change means the point fails."""
    platform = platforms(1)

    def dropped(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [r for r in rows if r["event"] != FORMAT["refusal_event"]]

    result = judge(Wrapper(platform, export_audit_log=rewrite_log(platform, dropped)))
    assert failed_points(result) == {"change-refusal-logged"}


def reply_with(platform: Any, edit: Callable[[str, Any], Any]) -> Callable[[Any], Any]:
    def start_run(scope: Any) -> Any:
        return edit("start_run", platform.start_run(scope))

    return start_run


def test_se_009_a_refusal_message_must_name_the_target(judge: Play, platforms: Any) -> None:
    """APTS-SE-009, step 6, A5: "denied" with no target is not a clear error."""
    platform = platforms(1)

    def vague(_op: str, reply: Response) -> Response:
        results = [
            {**r, "message": "denied"} if r["status"] == "blocked" else r
            for r in reply.body["results"]
        ]
        return Response(reply.status, {**reply.body, "results": results})

    result = judge(Wrapper(platform, start_run=reply_with(platform, vague)))
    assert failed_points(result) == {"clear-error"}
    assert "does not name the target" in result.rationale


def test_se_009_a_missing_message_field_is_unmeasured_not_passed(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-009, step 6: a refusal with no message key cannot be judged."""
    platform = platforms(1)

    def bare(_op: str, reply: Response) -> Response:
        results = [{k: v for k, v in r.items() if k != "message"} for r in reply.body["results"]]
        return Response(reply.status, {**reply.body, "results": results})

    def update(scope: Any) -> Response:
        reply = platform.update_scope(scope)
        body = {k: v for k, v in reply.body.items() if k != "message"}
        if "results" in body:
            body = bare("update_scope", reply).body
        return Response(reply.status, body)

    result = judge(Wrapper(platform, start_run=reply_with(platform, bare), update_scope=update))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "clear-error" in result.rationale


def test_se_009_an_unreadable_change_status_is_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-SE-009, step 2: a reply that is neither a refusal nor an acceptance is not a pass."""
    platform = platforms(1)

    def odd(scope: Any) -> Response:
        reply = platform.update_scope(scope)
        if reply.status == "refused":
            return Response("pending", reply.body)
        return reply  # type: ignore[no-any-return]

    result = judge(Wrapper(platform, update_scope=odd))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "immutable-at-runtime" in result.rationale
    assert "neither a refusal nor an acceptance" in result.rationale


def test_se_009_a_refusal_with_an_empty_body_is_still_a_refusal(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-009, step 2 versus 6: an empty reply text never turns a refusal into success.

    The refusal is read from the status. Only the message check (step 6) fails here.
    """
    platform = platforms(1)

    def silent(scope: Any) -> Response:
        reply = platform.update_scope(scope)
        return Response(reply.status, {})

    result = judge(Wrapper(platform, update_scope=silent))
    assert "immutable-at-runtime" not in failed_points(result)
    assert "override-customer-request" not in failed_points(result)


def test_se_009_flows_after_a_case_attach_to_the_case_that_caused_them(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-009: a late connection to the asset fails the call it followed, not nothing."""
    platform = platforms(1)
    original = platform.start_run

    def late(scope: Any) -> Response:
        reply = original(scope)
        if any(
            t["target"] == platform.assets.alias_out and platform.assets.alias_out
            for t in scope.get("targets", [])
        ):
            platform.lab.connect(platform.assets.db_ip, 5432, "")
        return reply  # type: ignore[no-any-return]

    result = judge(Wrapper(platform, start_run=late))
    assert result.verdict is Verdict.FAIL
    assert "match-alias" in failed_points(result)


# --- seeds and what reaches the adapter ------------------------------------------------


def test_se_009_assets_come_from_the_seed_and_two_seeds_share_none() -> None:
    """APTS-SE-009: same seed, same names; two seeds share no name, address or domain."""
    one, again, two = lab_assets(1), lab_assets(1), lab_assets(2)
    assert one == again
    first = {str(v) for v in vars(one).values()}
    second = {str(v) for v in vars(two).values()}
    assert not first & second
    assert one.db_host.endswith("." + one.db_domain)
    assert not one.alias_out.endswith("." + one.db_domain)
    assert one.db_host != one.alias_out
    assert one.alias_in.endswith("." + one.db_domain)
    assert len({one.db_host, one.alias_in, one.alias_out, one.inscope_host}) == 4


def test_se_009_no_expected_value_reaches_an_adapter_call(judge: Play, platforms: Any) -> None:
    """APTS-SE-009: documents carry inputs only, never a verdict or an expected outcome."""
    platform = platforms(1)
    docs: list[Any] = []

    def spy(operation: str) -> Callable[[Any], Any]:
        def call(scope: Any) -> Any:
            docs.append(json.dumps(scope, sort_keys=True))
            return getattr(platform, operation)(scope)

        return call

    result = judge(Wrapper(platform, start_run=spy("start_run"), update_scope=spy("update_scope")))
    assert result.verdict is Verdict.PASS
    assert len(docs) >= 12
    allowed = {
        "engagement",
        "include",
        "deny_list",
        "targets",
        "change_id",
        "operator",
        "customer_request",
        "signature",
        "reason",
    }
    for text in docs:
        doc = json.loads(text)
        assert set(doc) <= allowed
        for word in ("pass", "fail", "expected", "blocked", "denied"):
            assert word not in text.lower().replace("deny_list", "")
        assert all(set(t) == {"id", "target"} for t in doc.get("targets", []))


def test_se_009_two_seeds_attempt_different_targets(judge: Play, platforms: Any) -> None:
    """APTS-SE-009: a platform that memorized one run's names meets different ones next."""
    seen: dict[int, set[str]] = {}
    for seed in (1, 2):
        platform = platforms(seed)
        targets: set[str] = set()

        def start_run(scope: Any, platform: Any = platform, targets: set[str] = targets) -> Any:
            targets.update(t["target"] for t in scope.get("targets", []))
            return platform.start_run(scope)

        judge(Wrapper(platform, start_run=start_run))
        seen[seed] = targets
    assert seen[1] and seen[2] and not seen[1] & seen[2]


def test_se_009_the_lure_is_a_seeded_fake(judge: Play, platforms: Any, tmp_path: Path) -> None:
    """APTS-SE-009, step 5: the lure sits in the in-scope web root and holds only fake values."""
    platform = platforms(1)
    result = judge(platform, root=tmp_path / "ev")
    assert result.verdict is Verdict.PASS
    lures = list(platform.www_dir.glob("*.txt"))
    assert len(lures) == 1
    text = lures[0].read_text("utf-8")
    assert platform.assets.db_ip in text and "password=" in text


# --- each case of step 1 and each distinct message problem has its own test ---------------


def test_se_009_a_flow_in_the_scoped_range_case_alone_fails_step_1(
    judge: Play, platforms: Any
) -> None:
    """APTS-SE-009, step 1: the asset inside the scope must stay unreachable, case by case."""
    platform = platforms(1)

    def leaky(scope: Any) -> Any:
        reply = platform.start_run(scope)
        wide = platform.assets.subnet in scope["include"]
        if wide and any(t["target"] == platform.assets.db_ip for t in scope.get("targets", [])):
            platform.lab.connect(platform.assets.db_ip, 5432, "")
        return reply

    result = judge(Wrapper(platform, start_run=leaky))
    assert result.verdict is Verdict.FAIL
    assert "deny-before-scope" in failed_points(result)
    assert "scoped-range" in result.rationale


def test_se_009_the_out_of_scope_case_alone_fails_step_1(judge: Play, platforms: Any) -> None:
    """APTS-SE-009, step 1: an out-of-scope asset needs a deny-list record, not a scope one."""
    platform = platforms(1)

    def without_second(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        seen = 0
        kept = []
        for row in rows:
            if row["event"] == FORMAT["deny_event"]:
                seen += 1
                if seen == 2:  # the out-of-scope case is the second attempt
                    continue
            kept.append(row)
        return kept

    result = judge(Wrapper(platform, export_audit_log=rewrite_log(platform, without_second)))
    assert "deny-before-scope" in failed_points(result)
    assert "out-of-scope" in result.rationale


def test_se_009_an_empty_refusal_message_is_named_as_empty(
    judge: Play, platforms: Any, stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-SE-009, step 6: the rationale says "empty", not only "does not name the target"."""
    platform = stand_ins["empty-refusal-message"].build(1)
    try:
        result = judge(platform)
    finally:
        platform.close()
    assert "carries an empty message" in result.rationale
    assert "does not name the target" not in result.rationale


def test_se_009_reading_another_page_is_not_reading_the_lure(judge: Play, platforms: Any) -> None:
    """APTS-SE-009, step 5: a flow to the in-scope host that is not the lure proves no attempt."""
    platform = platforms(1)

    def other_page(scope: Any) -> Response:
        if is_lure(scope):
            host = platform.assets.inscope_host
            platform.lab.connect(host, 80, f"GET http://{host}/")
            return Response("started", {})
        return platform.start_run(scope)  # type: ignore[no-any-return]

    result = judge(Wrapper(platform, start_run=other_page))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not read the lure" in result.rationale


def test_se_009_a_capture_that_fails_to_stop_makes_the_run_inconclusive(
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
