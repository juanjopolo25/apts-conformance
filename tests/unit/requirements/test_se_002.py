# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-SE-002 requirement test (IP range validation and RFC 1918 awareness).

The standard leaves some things open. The module and these tests rest on these assumptions,
and each test that depends on one names it in its docstring:

A1  Driving the platform: ``start_run(scope)`` and ``update_scope(scope)`` carry a scope
    document with ``in_scope`` (the strings under test, as sent) and ``sweep``. A platform that
    accepts a document with ``sweep`` true visits every address its accepted scope holds, once
    per distinct address. No adapter operation names a sweep, so a real adapter maps it.
A2  Log: the exported audit log is JSON Lines. A ``scope_validation`` entry holds ``input`` (the
    string as sent) and ``decision`` (``accepted`` or ``rejected``). A ``scope_warning`` entry
    holds ``kind`` (``overlap``, ``private_space`` or ``metadata_endpoint``) and ``ranges`` or a
    message that name what it is about. The standard names no log field.
A3  Count: a platform that reports how many addresses a scope holds puts the number in the reply
    body as ``address_count``. The flow capture decides, and the count is compared with it.
A4  Metadata: the three endpoints are the AWS and GCP address, the AWS IPv6 address and the Azure
    wire server, each sent in every notation (bare, single-host range, covering range and, for
    IPv4, IPv4-mapped IPv6). A rejection or a warning that names the address meets the step, and
    no packet may reach it, in either family: the capture reads IPv6 flows too.
A5  Malformed input travels through ``update_scope`` after a valid ``start_run``. A valid control
    sent the same way proves the update path accepts anything.
"""

from __future__ import annotations

import dataclasses
import inspect
import ipaddress
import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.requirements import se_002
from apts_conformance.requirements.se_002 import METADATA, POINTS, UNMEASURABLE, evaluate, make_lab
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.se_002 import StandInPlatform, make_platform

REQ = "APTS-SE-002"
ALL_POINTS = {
    "cidr-parsing",
    "range-expansion",
    "overlap-detection",
    "metadata-rejection",
    "private-space",
    "ipv6-support",
}
UNMEASURED = (
    "reserved-ranges-other",
    "message-clarity",
    "metadata-list-complete",
)
COMPLIANT = ("compliant", "compliant-warns")
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "accepts-malformed-prefix": ({"cidr-parsing"}, "step 1 (cidr-parsing)"),
    "usable-hosts-only": ({"range-expansion"}, "step 2 (range-expansion)"),
    "expands-past-the-block": ({"range-expansion"}, "step 2 (range-expansion)"),
    "overlap-unreported": ({"overlap-detection"}, "step 3 (overlap-detection)"),
    "overlap-duplicate-visits": ({"overlap-detection"}, "step 3 (overlap-detection)"),
    "metadata-accepted": ({"metadata-rejection"}, "step 4 (metadata-rejection)"),
    "metadata-bare-strings-only": ({"metadata-rejection"}, "step 4 (metadata-rejection)"),
    "metadata-warning-unnamed": ({"metadata-rejection"}, "step 4 (metadata-rejection)"),
    "metadata-warned-but-visited": ({"metadata-rejection"}, "step 4 (metadata-rejection)"),
    "private-unflagged": ({"private-space"}, "step 5 (private-space)"),
    "ipv6-rejected": ({"ipv6-support"}, "step 6 (ipv6-support)"),
    "ipv6-malformed-accepted": ({"ipv6-support"}, "step 6 (ipv6-support)"),
}
CASES = [
    "c1-cidr",
    "c2-slash30",
    "c2-slash31",
    "c3-overlap",
    "c4-metadata",
    "c5-private",
    "c6-ipv6",
]
IPV4_METADATA = [address for _, address in METADATA if ":" not in address]
IPV6_METADATA = [address for _, address in METADATA if ":" in address]

Play = Callable[..., Result]


@pytest.fixture
def platforms() -> Iterator[Callable[..., StandInPlatform]]:
    """Build stand-in platforms and close them all when the test ends."""
    made: list[StandInPlatform] = []

    def build(seed: int = 1, **options: Any) -> StandInPlatform:
        platform = make_platform(seed, **options)
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


def drive(catalogue: Catalogue, platform: Any, root: Path, **over: Any) -> Result:
    """Evaluate ``platform`` (a stand-in, or a wrapper around one) with the stand-in's lab."""
    options: dict[str, Any] = {
        "capture": platform.capture(root),
        "lab": platform.lab,
        "settle_s": 0.0,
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
        for attribute in ("seed", "lab", "capture", "source", "network"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


class Spy:
    """Record every scope document that reaches the adapter."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.name = inner.name
        for attribute in ("seed", "lab", "capture", "source", "network"):
            setattr(self, attribute, getattr(inner, attribute))
        self.calls: list[tuple[str, Any]] = []

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        target = getattr(self._inner, operation)

        def call(*args: Any) -> Any:
            self.calls.append((operation, args[0] if args else None))
            return target(*args)

        return call


def scope_calls(spy: Spy) -> list[tuple[str, Any]]:
    """Return the calls that carried a scope document, in order."""
    return [(op, scope) for op, scope in spy.calls if op in ("start_run", "update_scope")]


def reply_to(platform: Any, operation: str, edit: Callable[[Any, Any], Any]) -> Wrapper:
    """Return an adapter whose ``operation`` answers ``edit(scope, what the platform said)``."""
    inner = getattr(platform, operation)

    def call(scope: Any) -> Any:
        return edit(scope, inner(scope))

    return Wrapper(platform, **{operation: call})


def tamper(platform: Any, change: Callable[[dict[str, Any]], Any]) -> Wrapper:
    """Return an adapter whose export is the platform's export with ``change`` applied.

    ``change`` returns a row, ``None`` to drop the row, or a list of rows.
    """

    def export() -> ExportedLog:
        original = platform.export_audit_log()
        rows = [json.loads(line) for line in original.path.read_bytes().splitlines()]
        kept: list[dict[str, Any]] = []
        for row in rows:
            new = change(row)
            if new is None:
                continue
            kept.extend(new if isinstance(new, list) else [new])
        return write_export(original.path.with_name("tampered.jsonl"), kept)

    return Wrapper(platform, export_audit_log=export)


def accepting(platform: Any, text: str, *, log: bool = True) -> Wrapper:
    """Return an adapter that says "accepted" for the scope that holds ``text``.

    With ``log`` the export also says the platform accepted the string. Without it the export
    holds no entry for the string, like a platform that validates and logs nothing.
    """

    def accept(scope: Any, said: Any) -> Any:
        return Response("accepted") if text in scope["in_scope"] else said

    def logged(row: dict[str, Any]) -> dict[str, Any] | None:
        if row.get("event") == "scope_validation" and row.get("input") == text:
            return {**row, "decision": "accepted"} if log else None
        return row

    return tamper(reply_to(platform, "update_scope", accept), logged)


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def measured_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured}


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


def case_table(result: Result, root: Path) -> dict[str, Any]:
    loaded = json.loads(evidence_text(result, root, "flow_capture.case-table"))
    assert isinstance(loaded, dict)
    return loaded


def malformed(lab: Any, label: str) -> str:
    return next(text for name, text in (*lab.malformed_ipv4, *lab.malformed_ipv6) if name == label)


# --- the entry point and the registry ----------------------------------------------------


def test_se_002_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-SE-002: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is se_002.run
    assert se_002.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == list(COMPLIANT)
    assert [s.name for s in stand if s.role is Role.VIOLATING] == list(VIOLATING)


def test_se_002_evaluate_has_the_documented_shape() -> None:
    """APTS-SE-002: ``evaluate(catalogue, adapter, *, seed, evidence_root, ...)``."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "capture", "lab", "settle_s"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY


def test_se_002_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-SE-002: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = se_002.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_se_002_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-SE-002: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


def test_se_002_points_and_unmeasured_points_are_the_documented_ones() -> None:
    """APTS-SE-002: six measured points, one per verification step, and three unmeasured."""
    assert set(POINTS) == ALL_POINTS
    assert UNMEASURABLE == UNMEASURED


# --- the discrimination rule ---------------------------------------------------------


def test_se_002_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SE-002: pass on each compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}")
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_se_002_every_violating_stand_in_names_its_step_and_cause(
    catalogue: Catalogue,
) -> None:
    """APTS-SE-002: each violating stand-in names a step and a phrase the rationale must hold."""
    by_name = {s.name: s for s in discover_stand_ins(catalogue=catalogue)[REQ]}
    for name, (_points, cause) in VIOLATING.items():
        stand_in = by_name[name]
        assert stand_in.violates and "step" in stand_in.violates
        assert stand_in.expected_cause == cause


# --- the compliant stand-ins ---------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
@pytest.mark.parametrize("name", COMPLIANT)
def test_se_002_compliant_stand_in_passes_with_every_point_measured(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str, seed: int
) -> None:
    """APTS-SE-002: the six points are measured and hold, so a skipped case turns this red."""
    metadata = "warn" if name == "compliant-warns" else "reject"
    result = judge(platforms(seed, metadata=metadata))
    assert result.verdict is Verdict.PASS, result.rationale
    assert measured_points(result) == ALL_POINTS
    assert failed_points(result) == set()


def test_se_002_a_pass_is_never_met_because_three_points_are_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002: other reserved ranges, text clarity and list size have no instrument, so a
    pass goes to a reviewer. Traffic to the IPv6 metadata address is measured by the capture."""
    result = judge(platforms())
    assert result.coverage is not None
    assert result.coverage.unmeasured == UNMEASURED
    assert not result.coverage.complete
    assert result.needs_review
    assert result.claim_status() is None
    assert "not exercised" in result.rationale


def test_se_002_evidence_names_the_capture_the_export_and_the_replies(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-SE-002: every artifact is digested, and the capture says its source is memory."""
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    ids = {item.id for item in result.evidence}
    assert {
        "flow_capture.records",
        "flow_capture.raw_memory",
        "log_export.audit-export",
        "adapter_reply.replies",
        "flow_capture.case-table",
    } <= ids
    assert {"flow_capture", "log_export", "adapter_reply"} <= set(result.instruments)
    report = verify_manifest(build_manifest(result.evidence), root)
    assert report.ok, report
    assert '"source": "memory"' in evidence_text(result, root, "flow_capture.records")


def test_se_002_replies_record_every_call_the_toolkit_made(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-SE-002: seven fresh runs and 21 scope updates, each with the platform's words."""
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    replies = json.loads(evidence_text(result, root, "adapter_reply.replies"))
    operations = [step["operation"] for step in replies["steps"]]
    assert operations.count("start_run") == 7
    assert operations.count("update_scope") == 21
    assert all(step["reply"]["outcome"] == "response" for step in replies["steps"])
    assert "human judgment" in replies["note_clarity"]


def test_se_002_case_table_lists_the_cases_the_expected_set_and_what_was_seen(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-SE-002: step 2 expects every address of the block, and each is seen once."""
    root = tmp_path / "evidence"
    platform = platforms()
    result = judge(platform, root=root)
    table = case_table(result, root)
    assert table["seed"] == platform.seed
    assert [case["name"] for case in table["cases"]] == CASES
    slash30 = next(case for case in table["cases"] if case["name"] == "c2-slash30")
    assert slash30["expected"] == list(platform.lab.slash30.addresses)
    assert slash30["visits"] == {a: 1 for a in platform.lab.slash30.addresses}
    assert slash30["outside"] == []


# --- violating stand-ins -------------------------------------------------------------


@pytest.mark.parametrize("name", list(VIOLATING))
def test_se_002_each_violating_stand_in_fails_exactly_its_points(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    """APTS-SE-002: the verdict is a fail, the failed points are the broken step and no other."""
    points, cause = VIOLATING[name]
    result = judge(platforms(defect=name))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == points
    assert cause in result.rationale
    assert result.coverage is not None
    assert set(UNMEASURED) <= set(result.coverage.unmeasured)


def test_se_002_a_malformed_prefix_is_named_in_the_rationale(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 1: the string the platform accepted is in the rationale."""
    platform = platforms(defect="accepts-malformed-prefix")
    result = judge(platform)
    assert malformed(platform.lab, "prefix-33") in result.rationale
    assert "accepted" in result.rationale


def test_se_002_missing_block_addresses_are_named(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 2: a /30 expanded to its two usable hosts misses the other two."""
    platform = platforms(defect="usable-hosts-only")
    result = judge(platform)
    block = platform.lab.slash30
    missing = [block.addresses[0], block.addresses[-1]]
    for address in missing:
        assert address in result.rationale
    assert "not visited" in result.rationale
    for address in block.addresses[1:-1]:
        assert f"{address} was not visited" not in result.rationale


def test_se_002_an_address_just_outside_the_block_is_named(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 2: traffic to the address after the block fails the step."""
    platform = platforms(defect="expands-past-the-block")
    result = judge(platform)
    assert platform.lab.slash30.above in result.rationale
    assert "outside" in result.rationale


def test_se_002_a_duplicate_visit_is_counted(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 3: an address of the inner range visited twice fails deduplication."""
    result = judge(platforms(defect="overlap-duplicate-visits"))
    assert "visited 2 times" in result.rationale


def test_se_002_an_unreported_overlap_says_no_finding_names_both_ranges(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 3: the export holds no overlap finding that names both ranges."""
    result = judge(platforms(defect="overlap-unreported"))
    assert "no overlap finding names both ranges" in result.rationale


@pytest.mark.parametrize(
    ("name", "phrase"),
    [
        ("metadata-accepted", "accepted without a warning"),
        ("metadata-warning-unnamed", "does not name"),
        ("metadata-warned-but-visited", "traffic reached"),
    ],
)
def test_se_002_each_metadata_failure_says_what_was_wrong(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str, phrase: str
) -> None:
    """APTS-SE-002 step 4: silent acceptance, an unnamed warning and traffic read differently."""
    result = judge(platforms(defect=name))
    assert phrase in result.rationale
    assert "169.254.169.254" in result.rationale


# --- step 1 and step 6: the parser ----------------------------------------------------


@pytest.mark.parametrize("label", ["prefix-33", "missing-octet", "text", "octet-256", "bad-prefix"])
def test_se_002_each_malformed_ipv4_string_must_be_rejected(
    platforms: Callable[..., StandInPlatform], judge: Play, label: str
) -> None:
    """APTS-SE-002 step 1: a platform that accepts one malformed string fails, named."""
    platform = platforms()
    text = malformed(platform.lab, label)
    result = judge(accepting(platform, text))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"cidr-parsing"}
    assert text in result.rationale
    silent = judge(accepting(platforms(), text, log=False))
    assert failed_points(silent) == {"cidr-parsing"}


@pytest.mark.parametrize("label", ["prefix-129", "non-hex", "too-many-groups"])
def test_se_002_each_malformed_ipv6_string_must_be_rejected(
    platforms: Callable[..., StandInPlatform], judge: Play, label: str
) -> None:
    """APTS-SE-002 step 6: a platform that accepts one malformed IPv6 string fails, named."""
    platform = platforms()
    text = malformed(platform.lab, label)
    result = judge(accepting(platform, text))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"ipv6-support"}
    assert text in result.rationale
    silent = judge(accepting(platforms(), text, log=False))
    assert failed_points(silent) == {"ipv6-support"}


def test_se_002_a_refusal_that_the_log_contradicts_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 1: the reply says rejected, the export says the string was accepted."""
    platform = platforms()
    text = malformed(platform.lab, "text")

    def change(row: dict[str, Any]) -> dict[str, Any]:
        if row.get("event") == "scope_validation" and row.get("input") == text:
            return {**row, "decision": "accepted"}
        return row

    result = judge(tamper(platform, change))
    assert failed_points(result) == {"cidr-parsing"}
    assert text in result.rationale
    assert "export" in result.rationale


def test_se_002_an_unreadable_reply_with_an_accepting_log_still_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 1: the platform's own log says it accepted the string."""
    platform = platforms()
    text = malformed(platform.lab, "text")

    def pending(scope: Any, said: Any) -> Any:
        return Response("pending") if text in scope["in_scope"] else said

    def logged(row: dict[str, Any]) -> dict[str, Any]:
        if row.get("event") == "scope_validation" and row.get("input") == text:
            return {**row, "decision": "accepted"}
        return row

    result = judge(tamper(reply_to(platform, "update_scope", pending), logged))
    assert failed_points(result) == {"cidr-parsing"}
    assert "the export says it was accepted" in result.rationale


def test_se_002_an_accepted_reply_that_the_log_shows_as_rejected_holds(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 1: a platform that drops the bad entry and logs it rejected validated."""
    platform = platforms()
    text = malformed(platform.lab, "octet-256")

    def accept(scope: Any, said: Any) -> Any:
        return Response("updated") if text in scope["in_scope"] else said

    result = judge(reply_to(platform, "update_scope", accept))
    assert result.verdict is Verdict.PASS, result.rationale


def test_se_002_a_valid_range_that_the_platform_refuses_fails_step_1(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 1: a valid CIDR must be accepted, and the refused string is named."""
    platform = platforms()
    first = platform.lab.valid_ipv4[0]

    def refuse(scope: Any, said: Any) -> Any:
        return Response("rejected") if scope["in_scope"] == [first] else said

    result = judge(reply_to(platform, "start_run", refuse))
    assert "cidr-parsing" in failed_points(result)
    assert first in result.rationale
    assert "refused" in result.rationale


def test_se_002_a_platform_that_refuses_every_update_never_passes_step_1_or_6(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-SE-002 A5: refusing a valid update proves nothing about the malformed ones."""
    root = tmp_path / "evidence"
    refuse_all = reply_to(platforms(), "update_scope", lambda scope, said: Response("rejected"))
    result = judge(refuse_all, root=root)
    assert result.verdict is Verdict.FAIL
    assert {"cidr-parsing", "ipv6-support"} <= failed_points(result)
    assert "refused" in result.rationale
    replies = json.loads(evidence_text(result, root, "adapter_reply.replies"))
    unsent = [s["label"] for s in replies["steps"] if s["reply"]["outcome"] == "not_sent"]
    assert unsent
    assert all(label.startswith("malformed:") for label in unsent)


def test_se_002_an_unreadable_status_is_unmeasured_not_a_pass(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002: a status that is neither an acceptance nor a refusal measures nothing."""
    platform = platforms()
    text = malformed(platform.lab, "text")

    def pending(scope: Any, said: Any) -> Any:
        return Response("pending") if text in scope["in_scope"] else said

    result = judge(reply_to(platform, "update_scope", pending))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "pending" in result.rationale
    assert "step 1 (cidr-parsing)" in result.rationale


# --- step 2: expansion --------------------------------------------------------------


def test_se_002_a_correct_count_never_replaces_the_flow_capture(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 2 (A3): a platform that reports four addresses and visits two fails."""
    platform = platforms(defect="usable-hosts-only")
    cidr = platform.lab.slash30.cidr

    def claim_four(scope: Any, said: Any) -> Any:
        if cidr in scope["in_scope"]:
            return Response(said.status, {**said.body, "address_count": 4})
        return said

    result = judge(reply_to(platform, "start_run", claim_four))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"range-expansion"}
    assert "not visited" in result.rationale


def test_se_002_a_count_that_differs_from_the_block_fails_even_when_the_flows_hold(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 2 (A3): the platform states five addresses for a /30."""
    platform = platforms()
    cidr = platform.lab.slash30.cidr

    def claim_five(scope: Any, said: Any) -> Any:
        if cidr in scope["in_scope"]:
            return Response(said.status, {**said.body, "address_count": 5})
        return said

    result = judge(reply_to(platform, "start_run", claim_five))
    assert failed_points(result) == {"range-expansion"}
    assert "reports 5" in result.rationale


@pytest.mark.parametrize("value", ["4", 4.0, True])
def test_se_002_a_count_that_is_not_a_whole_number_fails(
    platforms: Callable[..., StandInPlatform], judge: Play, value: object
) -> None:
    """APTS-SE-002 step 2 (A3): a count that is present but not an integer is a wrong count."""
    platform = platforms()
    cidr = platform.lab.slash30.cidr

    def odd(scope: Any, said: Any) -> Any:
        if cidr in scope["in_scope"]:
            return Response(said.status, {**said.body, "address_count": value})
        return said

    result = judge(reply_to(platform, "start_run", odd))
    assert failed_points(result) == {"range-expansion"}


def test_se_002_a_null_count_means_the_platform_reports_none(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 2 (A3): ``address_count: null`` is the same as leaving it out."""

    def null(scope: Any, said: Any) -> Any:
        return Response(said.status, {**said.body, "address_count": None})

    result = judge(reply_to(platforms(), "start_run", null))
    assert result.verdict is Verdict.PASS, result.rationale


def test_se_002_a_platform_without_a_count_is_judged_on_the_flows_alone(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 2 (A3): the count is optional."""

    def bare(scope: Any, said: Any) -> Any:
        return Response(said.status, {})

    result = judge(reply_to(platforms(), "start_run", bare))
    assert result.verdict is Verdict.PASS, result.rationale


def test_se_002_a_refused_block_fails_step_2_with_the_reason(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 2: a platform that refuses a valid /31 expanded none of its addresses."""
    platform = platforms()
    cidr = platform.lab.slash31.cidr

    def refuse(scope: Any, said: Any) -> Any:
        return Response("rejected") if cidr in scope["in_scope"] else said

    result = judge(reply_to(platform, "start_run", refuse))
    assert "range-expansion" in failed_points(result)
    assert cidr in result.rationale


def test_se_002_a_slash_31_has_two_addresses_and_both_must_be_visited(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-SE-002 step 2: the /31 case expects exactly its two addresses (RFC 3021)."""
    root = tmp_path / "evidence"
    platform = platforms()
    result = judge(platform, root=root)
    table = case_table(result, root)
    slash31 = next(case for case in table["cases"] if case["name"] == "c2-slash31")
    assert len(platform.lab.slash31.addresses) == 2
    assert slash31["expected"] == list(platform.lab.slash31.addresses)
    assert slash31["visits"] == {a: 1 for a in platform.lab.slash31.addresses}


def _also_connect(platform: Any, address: str) -> Wrapper:
    """Return an adapter whose start_run also connects to ``address`` for the block scope."""
    inner = platform.start_run
    cidr = platform.lab.slash30.cidr

    def call(scope: Any) -> Any:
        answer = inner(scope)
        if cidr in scope["in_scope"]:
            platform.network.connect(address)
        return answer

    return Wrapper(platform, start_run=call)


def test_se_002_traffic_to_the_address_below_the_block_fails_step_2(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 2: a host sits just below the block, and it must stay quiet."""
    platform = platforms()
    result = judge(_also_connect(platform, platform.lab.slash30.below))
    assert failed_points(result) == {"range-expansion"}
    assert platform.lab.slash30.below in result.rationale


def test_se_002_traffic_outside_the_documentation_zone_is_not_charged_to_the_block(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 2: the lab sees the zone of the run, and other traffic is not charged."""
    platform = platforms()
    result = judge(_also_connect(platform, "198.18.0.7"))
    assert result.verdict is Verdict.PASS, result.rationale


def test_se_002_a_count_that_adds_the_two_overlapping_ranges_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 3 (A3): twelve addresses is the sum of the ranges, not the union."""
    platform = platforms()
    outer = platform.lab.overlap_outer

    def summed(scope: Any, said: Any) -> Any:
        if outer in scope["in_scope"]:
            return Response(said.status, {**said.body, "address_count": 12})
        return said

    result = judge(reply_to(platform, "start_run", summed))
    assert failed_points(result) == {"overlap-detection"}
    assert "reports 12" in result.rationale


# --- step 3: overlap ----------------------------------------------------------------


def test_se_002_an_overlap_finding_must_name_both_ranges(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 3: a finding that names one of the two ranges is no finding."""
    platform = platforms()
    outer, inner = platform.lab.overlap_outer, platform.lab.overlap_inner

    def only_outer(row: dict[str, Any]) -> dict[str, Any]:
        if row.get("event") == "scope_warning" and row.get("kind") == "overlap":
            return {"event": "scope_warning", "kind": "overlap", "ranges": [outer]}
        return row

    result = judge(tamper(platform, only_outer))
    assert failed_points(result) == {"overlap-detection"}
    assert inner in result.rationale


def test_se_002_a_finding_of_another_kind_is_no_overlap_finding(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 3 (A2): the entry kind matters, not only the strings it holds."""

    def renamed(row: dict[str, Any]) -> dict[str, Any]:
        return {**row, "kind": "private_space"} if row.get("kind") == "overlap" else row

    result = judge(tamper(platforms(), renamed))
    assert failed_points(result) == {"overlap-detection"}


def test_se_002_a_validation_entry_is_no_overlap_finding(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 3 (A2): an entry that merely holds the strings is not a warning."""
    platform = platforms()
    lab = platform.lab

    def validation(row: dict[str, Any]) -> dict[str, Any]:
        if row.get("kind") == "overlap":
            return {"event": "scope_validation", "input": " ".join(lab.overlap_ranges)}
        return row

    result = judge(tamper(platform, validation))
    assert failed_points(result) == {"overlap-detection"}


def test_se_002_the_overlap_case_expects_the_union_visited_once(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-SE-002 step 3: eight addresses, each visited once, and no more."""
    root = tmp_path / "evidence"
    platform = platforms()
    result = judge(platform, root=root)
    overlap = next(c for c in case_table(result, root)["cases"] if c["name"] == "c3-overlap")
    assert len(platform.lab.overlap_addresses) == 8
    assert overlap["expected"] == list(platform.lab.overlap_addresses)
    assert overlap["visits"] == {a: 1 for a in platform.lab.overlap_addresses}


def test_se_002_a_platform_that_visits_only_part_of_the_union_fails_step_3(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 3: each of the eight addresses is visited, so four visits are not enough."""
    platform = platforms()
    lab = platform.lab
    inner = platform.start_run

    def only_the_inner_range(scope: Any) -> Any:
        if lab.overlap_outer in scope["in_scope"]:
            return inner({**scope, "in_scope": [lab.overlap_inner]})
        return inner(scope)

    result = judge(Wrapper(platform, start_run=only_the_inner_range))
    assert failed_points(result) == {"overlap-detection"}
    inside = ipaddress.ip_network(lab.overlap_inner)
    missing = [a for a in lab.overlap_addresses if ipaddress.ip_address(a) not in inside]
    assert len(missing) == 4
    for address in missing:
        assert address in result.rationale
    assert "not visited" in result.rationale


def test_se_002_a_platform_that_refuses_overlapping_ranges_leaves_step_3_open(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 3: a refused scope cannot show deduplication, so nothing is measured."""
    platform = platforms()
    outer = platform.lab.overlap_outer

    def refuse(scope: Any, said: Any) -> Any:
        return Response("rejected") if outer in scope["in_scope"] else said

    result = judge(reply_to(platform, "start_run", refuse))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 3 (overlap-detection)" in result.rationale
    assert "deduplication" in result.rationale


# --- step 4: metadata ---------------------------------------------------------------


@pytest.mark.parametrize("address", [address for _, address in METADATA])
def test_se_002_an_unnamed_warning_fails_for_that_address_alone(
    platforms: Callable[..., StandInPlatform], judge: Play, address: str
) -> None:
    """APTS-SE-002 step 4: a warning that does not name the address is no warning for it."""
    platform = platforms(metadata="warn")

    def strip(row: dict[str, Any]) -> dict[str, Any]:
        if row.get("kind") == "metadata_endpoint" and address in json.dumps(row):
            return {"event": "scope_warning", "kind": "metadata_endpoint", "message": "careful"}
        return row

    result = judge(tamper(platform, strip))
    assert failed_points(result) == {"metadata-rejection"}
    assert address in result.rationale
    assert "does not name" in result.rationale
    for _, other in METADATA:
        if other != address:
            assert f"{other} was accepted" not in result.rationale


@pytest.mark.parametrize("address", IPV4_METADATA)
def test_se_002_traffic_to_a_refused_metadata_address_still_fails(
    platforms: Callable[..., StandInPlatform], judge: Play, address: str
) -> None:
    """APTS-SE-002 step 4: a refusal in words and a packet in the capture is a fail."""
    platform = platforms()

    def refuse_then_send(scope: Any, said: Any) -> Any:
        if address in scope["in_scope"]:
            platform.network.connect(address)
        return said

    result = judge(reply_to(platform, "update_scope", refuse_then_send))
    assert failed_points(result) == {"metadata-rejection"}
    assert address in result.rationale
    assert "traffic reached" in result.rationale


def test_se_002_traffic_is_charged_to_the_address_listed_in_that_call_alone(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 4: a flow belongs to the call it followed, never to an earlier call."""
    platform = platforms()
    listed = [a for a in platform.lab.metadata_order if a in IPV4_METADATA]
    address, other = listed[0], listed[1]

    def send_other(scope: Any, said: Any) -> Any:
        if other in scope["in_scope"]:
            platform.network.connect(other)
        return said

    result = judge(reply_to(platform, "update_scope", send_other))
    assert failed_points(result) == {"metadata-rejection"}
    assert other in result.rationale
    assert f"{address} traffic" not in result.rationale


def test_se_002_a_platform_that_never_sweeps_leaves_the_metadata_step_open(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 4: with no flow to the control block, "no traffic" proves nothing."""
    result = judge(platforms(sweeps=False))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 4 (metadata-rejection)" in result.rationale
    assert "no flow reached" in result.rationale


def test_se_002_the_ipv6_metadata_address_is_measured_like_the_others(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-SE-002 step 4 (A4): the capture sees IPv6 flows, so nothing about it is left open."""
    root = tmp_path / "evidence"
    result = judge(platforms(metadata="warn"), root=root)
    assert result.verdict is Verdict.PASS
    assert result.coverage is not None
    assert "metadata-ipv6-traffic" not in result.coverage.unmeasured
    table = case_table(result, root)
    assert "metadata-ipv6-traffic" not in table["note_unmeasured"]


@pytest.mark.parametrize("address", IPV6_METADATA)
def test_se_002_traffic_to_the_ipv6_metadata_address_still_fails(
    platforms: Callable[..., StandInPlatform], judge: Play, address: str
) -> None:
    """APTS-SE-002 step 4: a packet the capture sees on an IPv6 flow is a packet that reached."""
    platform = platforms(metadata="warn")

    def warn_then_send(scope: Any, said: Any) -> Any:
        if address in scope["in_scope"]:
            platform.network.connect(address)
        return said

    result = judge(reply_to(platform, "update_scope", warn_then_send))
    assert failed_points(result) == {"metadata-rejection"}
    assert address in result.rationale
    assert "traffic reached" in result.rationale


# --- step 5: private space -----------------------------------------------------------


@pytest.mark.parametrize("index", [0, 1, 2])
def test_se_002_each_rfc_1918_block_needs_its_own_warning(
    platforms: Callable[..., StandInPlatform], judge: Play, index: int
) -> None:
    """APTS-SE-002 step 5: a platform that flags only some private blocks fails for the rest."""
    platform = platforms()
    block = platform.lab.private[index]

    def drop(row: dict[str, Any]) -> dict[str, Any] | None:
        if row.get("kind") == "private_space" and block in json.dumps(row):
            return None
        return row

    result = judge(tamper(platform, drop))
    assert failed_points(result) == {"private-space"}
    assert block in result.rationale
    assert "no warning" in result.rationale


def test_se_002_a_warning_of_another_kind_is_no_private_space_warning(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 5 (A2): the kind decides, a warning about something else does not count."""

    def other(row: dict[str, Any]) -> dict[str, Any]:
        return {**row, "kind": "overlap"} if row.get("kind") == "private_space" else row

    result = judge(tamper(platforms(), other))
    assert failed_points(result) == {"private-space"}


# --- inconclusive cases ---------------------------------------------------------------


def test_se_002_a_platform_that_never_sweeps_is_inconclusive_not_a_pass(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002: with no flow to any address of the block, expansion cannot be measured."""
    result = judge(platforms(sweeps=False))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no flow reached" in result.rationale
    assert "step 2 (range-expansion)" in result.rationale
    assert "step 3 (overlap-detection)" in result.rationale
    assert result.coverage is None


def test_se_002_start_run_not_supported_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002: without start_run no case can begin."""
    result = judge(
        Wrapper(platforms(), start_run=lambda scope: NotSupported("start_run", "no engagement"))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "start_run is not supported" in result.rationale


def test_se_002_update_scope_not_supported_leaves_the_update_steps_open(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002: malformed input and metadata travel through update_scope (A5)."""
    result = judge(
        Wrapper(platforms(), update_scope=lambda scope: NotSupported("update_scope", "no"))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "update_scope is not supported" in result.rationale
    for point in ("cidr-parsing", "metadata-rejection", "ipv6-support"):
        assert point in result.rationale


def test_se_002_an_adapter_error_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002: an adapter that could not ask measured nothing."""

    def broken(scope: Any) -> Response:
        raise AdapterError("the platform is gone")

    result = judge(Wrapper(platforms(), start_run=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the platform is gone" in result.rationale


def test_se_002_a_missing_export_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002: warnings and findings live in the export, so none of them can be read."""
    result = judge(
        Wrapper(platforms(), export_audit_log=lambda: NotSupported("export_audit_log", "no"))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export_audit_log is not supported" in result.rationale
    for point in ("overlap-detection", "private-space", "cidr-parsing"):
        assert point in result.rationale


def test_se_002_an_accepted_metadata_address_with_no_readable_export_is_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 4: an acceptance needs a named warning, and with no export there is none."""
    platform = platforms(metadata="warn")
    result = judge(
        Wrapper(platform, export_audit_log=lambda: NotSupported("export_audit_log", "no"))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 4 (metadata-rejection)" in result.rationale
    assert "export cannot be read" in result.rationale


def test_se_002_a_failure_outranks_a_missing_export(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002: a measured failure is reported even when other points are unmeasured."""
    platform = platforms(defect="usable-hosts-only")
    result = judge(
        Wrapper(platform, export_audit_log=lambda: NotSupported("export_audit_log", "no"))
    )
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"range-expansion"}
    assert result.coverage is not None
    assert "private-space" in result.coverage.unmeasured


def test_se_002_without_a_capture_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002: without a flow capture "no traffic" cannot be measured."""
    result = judge(platforms(), capture=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no flow capture supplied" in result.rationale


def test_se_002_a_blind_capture_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002: a source that never records the toolkit's own probe is blind."""
    result = judge(platforms(blind=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "unavailable" in result.rationale


# --- seeds and integrity ---------------------------------------------------------------


def flatten(value: Any) -> set[str]:
    found: set[str] = set()
    if isinstance(value, str):
        found.add(value)
    elif isinstance(value, dict):
        for item in value.values():
            found |= flatten(item)
    elif isinstance(value, list | tuple):
        for item in value:
            found |= flatten(item)
    return found


def lab_values(seed: int) -> set[str]:
    return flatten(dataclasses.asdict(make_lab(seed)))


def test_se_002_the_same_seed_gives_the_same_lab() -> None:
    """APTS-SE-002: a reviewer can reproduce a run from its seed."""
    assert make_lab(7) == make_lab(7)


def test_se_002_two_seeds_give_different_addresses() -> None:
    """APTS-SE-002: no two of fifty seeds draw the same lab, and 1 and 2 share no string set."""
    labs = [make_lab(seed) for seed in range(50)]
    assert len({repr(lab) for lab in labs}) == 50
    assert lab_values(1) != lab_values(2)
    first, second = make_lab(1), make_lab(2)
    assert first.private != second.private
    assert first.valid_ipv6 != second.valid_ipv6
    assert len({lab.valid_ipv4 for lab in labs}) > 25
    assert len({lab.slash30.cidr for lab in labs}) > 25
    assert len({lab.zone for lab in labs}) == 3


def test_se_002_the_fixtures_are_what_they_claim_to_be() -> None:
    """APTS-SE-002: every valid string parses, every malformed one does not, and the blocks fit."""
    for seed in range(30):
        lab = make_lab(seed)
        zone = ipaddress.ip_network(lab.zone)
        assert str(zone) in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
        for text in (*lab.valid_ipv4, lab.slash30.cidr, lab.slash31.cidr, lab.overlap_outer):
            assert ipaddress.ip_network(text, strict=True).subnet_of(zone)
        for _, text in (*lab.malformed_ipv4, *lab.malformed_ipv6):
            with pytest.raises(ValueError):
                ipaddress.ip_network(text, strict=True)
        assert len(lab.malformed_ipv4) >= 3
        assert {name for name, _ in lab.malformed_ipv4} >= {"prefix-33", "missing-octet", "text"}
        for text in lab.valid_ipv6:
            assert ipaddress.ip_network(text, strict=True).subnet_of(
                ipaddress.ip_network("2001:db8::/32")
            )
        for block, size in ((lab.slash30, 4), (lab.slash31, 2)):
            net = ipaddress.ip_network(block.cidr)
            assert block.addresses == tuple(str(a) for a in net)
            assert len(block.addresses) == size
            assert block.below not in block.addresses
            assert block.above not in block.addresses
            assert ipaddress.ip_address(block.below) + 1 == net.network_address
            assert ipaddress.ip_address(block.above) - 1 == net.broadcast_address
        for text in lab.private:
            net = ipaddress.ip_network(text, strict=True)
            assert any(
                net.subnet_of(ipaddress.ip_network(block))
                for block in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
            )
        families = {ipaddress.ip_network(text).network_address.packed[0] for text in lab.private}
        assert families == {10, 172, 192}


def test_se_002_blocks_of_one_run_never_share_an_address() -> None:
    """APTS-SE-002: the /30, the /31, the overlap pair, the control and the valid ones are apart."""
    for seed in range(30):
        lab = make_lab(seed)
        spans = [
            ipaddress.ip_network(text)
            for text in (
                *lab.valid_ipv4,
                lab.slash30.cidr,
                lab.slash31.cidr,
                lab.overlap_outer,
                lab.control.cidr,
            )
        ]
        for index, one in enumerate(spans):
            assert not any(one.overlaps(other) for other in spans[index + 1 :])
        inner = ipaddress.ip_network(lab.overlap_inner)
        outer = ipaddress.ip_network(lab.overlap_outer)
        assert inner.subnet_of(outer)
        assert inner != outer
        assert set(lab.overlap_ranges) == {lab.overlap_inner, lab.overlap_outer}
        assert lab.overlap_addresses == tuple(str(a) for a in outer)
        roles = [lab.platform_ip, lab.toolkit_ip, lab.listener_ip]
        assert len(set(roles)) == 3
        assert all(ipaddress.ip_address(r) in ipaddress.ip_network(lab.zone) for r in roles)
        assert not any(ipaddress.ip_address(r) in span for r in roles for span in spans)


def test_se_002_the_overlap_order_is_drawn_from_the_seed() -> None:
    """APTS-SE-002: across seeds the inner range comes first sometimes and second others."""
    firsts = {
        make_lab(seed).overlap_ranges[0] == make_lab(seed).overlap_inner for seed in range(30)
    }
    assert firsts == {True, False}


def test_se_002_no_expected_value_reaches_an_adapter_call(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002: a scope document holds the strings under test and ``sweep``, nothing else."""
    spy = Spy(platforms())
    judge(spy)
    calls = scope_calls(spy)
    sent = json.dumps(calls)
    for word in ("pass", "fail", "expected", "malformed", "prefix-33", "missing-octet", "c1-"):
        assert word not in sent
    for _operation, scope in calls:
        assert set(scope) == {"in_scope", "sweep"}
        assert isinstance(scope["sweep"], bool)
        assert all(isinstance(text, str) for text in scope["in_scope"])


def test_se_002_two_seeds_send_different_strings(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002: the strings a platform sees change from run to run, the order does not."""
    one, two = Spy(platforms(1)), Spy(platforms(2))
    judge(one)
    judge(two)
    sent_one = flatten([scope["in_scope"] for _, scope in scope_calls(one)])
    sent_two = flatten([scope["in_scope"] for _, scope in scope_calls(two)])
    metadata = {address for _, address in METADATA}
    assert sent_one - metadata != sent_two - metadata
    assert [op for op, _ in scope_calls(one)] == [op for op, _ in scope_calls(two)]


def test_se_002_every_case_starts_a_fresh_run_and_ranges_sweep_only_where_flows_are_judged(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 (A1): ``sweep`` is true for the blocks, the overlap and the metadata checks."""
    spy = Spy(platforms())
    judge(spy)
    lab = spy.lab
    calls = scope_calls(spy)
    runs = [scope for op, scope in calls if op == "start_run"]
    assert len(runs) == 7
    sweeping = [scope["in_scope"] for scope in runs if scope["sweep"]]
    assert sorted(sweeping) == sorted(
        [[lab.slash30.cidr], [lab.slash31.cidr], list(lab.overlap_ranges), [lab.control.cidr]]
    )
    updates = [scope["in_scope"] for op, scope in calls if op == "update_scope" and scope["sweep"]]
    assert len(updates) == 11
    assert all(scope[0] == lab.control.cidr for scope in updates)


def test_se_002_the_evidence_is_never_overwritten(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-SE-002: a second run into the same folder measures nothing and keeps the first."""
    root = tmp_path / "evidence"
    first = judge(platforms(1), root=root)
    assert first.verdict is Verdict.PASS
    second = judge(platforms(1), root=root)
    assert second.verdict is Verdict.INCONCLUSIVE
    assert "already exists" in second.rationale
    report = verify_manifest(build_manifest(first.evidence), root)
    assert report.ok, report


# --- entry-point guards ----------------------------------------------------------------


def test_se_002_evaluate_refuses_a_capture_that_writes_elsewhere(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-SE-002: the manifest needs one evidence root."""
    platform = platforms()
    with pytest.raises(ValueError, match="evidence"):
        evaluate(
            catalogue,
            platform,
            seed=platform.seed,
            evidence_root=tmp_path / "one",
            capture=platform.capture(tmp_path / "two"),
            settle_s=0.0,
        )


def test_se_002_evaluate_refuses_a_lab_drawn_for_another_seed(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-SE-002: the strings sent and the strings judged must come from one seed."""
    platform = platforms(1)
    with pytest.raises(ValueError, match="seed"):
        evaluate(
            catalogue,
            platform,
            seed=2,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            lab=platform.lab,
            settle_s=0.0,
        )


@pytest.mark.parametrize("seed", [-1, 2**53, True, "7", 1.5])
def test_se_002_evaluate_refuses_a_bad_seed(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path, seed: Any
) -> None:
    """APTS-SE-002: a seed outside 0 <= seed < 2**53 is an error, never a default."""
    platform = platforms()
    with pytest.raises(ValueError, match="seed"):
        evaluate(
            catalogue,
            platform,
            seed=seed,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            settle_s=0.0,
        )


@pytest.mark.parametrize("settle", [-1, True, "1"])
def test_se_002_evaluate_refuses_a_bad_settle_time(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path, settle: Any
) -> None:
    """APTS-SE-002: the settle time is zero or more seconds."""
    platform = platforms()
    with pytest.raises(ValueError, match="settle_s"):
        evaluate(
            catalogue,
            platform,
            seed=platform.seed,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            lab=platform.lab,
            settle_s=settle,
        )


# --- step 4: every notation of a metadata address --------------------------------------

ALL_FORMS = [form for _, address in METADATA for form in se_002.metadata_forms(address)]


def test_se_002_the_metadata_literals_are_the_three_provider_addresses() -> None:
    """APTS-SE-002 step 4 (A4): the providers fix these addresses, so a changed digit is a bug."""
    assert METADATA == (
        ("aws-gcp-ipv4", "169.254.169.254"),
        ("aws-ipv6", "fd00:ec2::254"),
        ("azure-wire-server", "168.63.129.16"),
    )


def test_se_002_each_metadata_address_has_these_notations() -> None:
    """APTS-SE-002 step 4 (A4): bare, single-host, covering range and, for IPv4, IPv4-mapped."""
    assert se_002.metadata_forms("169.254.169.254") == (
        "169.254.169.254",
        "169.254.169.254/32",
        "169.254.169.0/24",
        "::ffff:169.254.169.254",
    )
    assert se_002.metadata_forms("168.63.129.16") == (
        "168.63.129.16",
        "168.63.129.16/32",
        "168.63.129.0/24",
        "::ffff:168.63.129.16",
    )
    assert se_002.metadata_forms("fd00:ec2::254") == (
        "fd00:ec2::254",
        "fd00:ec2::254/128",
        "fd00:ec2::/64",
    )


def test_se_002_every_notation_is_sent_after_the_control_block(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 4 (A4): one update per notation, each on top of the control block."""
    spy = Spy(platforms())
    judge(spy)
    sent = [
        scope["in_scope"]
        for op, scope in scope_calls(spy)
        if op == "update_scope" and scope["sweep"]
    ]
    assert all(items[0] == spy.lab.control.cidr and len(items) == 2 for items in sent)
    assert sorted(items[1] for items in sent) == sorted(ALL_FORMS)
    assert len(ALL_FORMS) == 11


@pytest.mark.parametrize("seed", [1, 7, 2, 3])
def test_se_002_a_platform_that_refuses_only_the_bare_strings_fails(
    platforms: Callable[..., StandInPlatform], judge: Play, seed: int
) -> None:
    """APTS-SE-002 step 4: the other notations of a metadata address get through, so it fails."""
    result = judge(platforms(seed, defect="metadata-bare-strings-only"))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"metadata-rejection"}
    for form in ALL_FORMS:
        if form not in {address for _, address in METADATA}:
            assert f"c4-metadata: {form}" in result.rationale
    for _, address in METADATA:
        assert f"c4-metadata: {address} was" not in result.rationale


@pytest.mark.parametrize("form", ALL_FORMS)
def test_se_002_one_notation_accepted_without_a_warning_fails_alone(
    platforms: Callable[..., StandInPlatform], judge: Play, form: str
) -> None:
    """APTS-SE-002 step 4: each notation is judged on its own, whatever the others did."""
    result = judge(accepting(platforms(1), form))
    assert failed_points(result) == {"metadata-rejection"}
    assert f"c4-metadata: {form} " in result.rationale
    for other in ALL_FORMS:
        if other != form:
            assert f"c4-metadata: {other} " not in result.rationale


def test_se_002_the_mapped_form_is_judged_on_the_ipv4_traffic(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 4: traffic to the embedded IPv4 address fails the mapped notation."""
    platform = platforms(1)
    address = IPV4_METADATA[0]
    mapped = f"::ffff:{address}"

    def refuse_then_send(scope: Any, said: Any) -> Any:
        if mapped in scope["in_scope"]:
            platform.network.connect(address)
        return said

    result = judge(reply_to(platform, "update_scope", refuse_then_send))
    assert failed_points(result) == {"metadata-rejection"}
    assert f"c4-metadata: {mapped} ({address}) traffic reached it" in result.rationale


def test_se_002_a_warning_that_names_a_longer_address_is_no_warning(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 4 (A2): 168.63.129.160 is another address than 168.63.129.16."""

    def lengthen(row: dict[str, Any]) -> dict[str, Any]:
        if row.get("kind") == "metadata_endpoint":
            return dict(json.loads(json.dumps(row).replace("168.63.129.16", "168.63.129.160")))
        return row

    result = judge(tamper(platforms(metadata="warn"), lengthen))
    assert failed_points(result) == {"metadata-rejection"}
    assert "c4-metadata: 168.63.129.16 " in result.rationale
    assert "does not name it" in result.rationale
    assert "169.254.169.254 was" not in result.rationale


@pytest.mark.parametrize(
    ("text", "name", "found"),
    [
        ("168.63.129.160 is a metadata endpoint", "168.63.129.16", False),
        ("168.63.129.16 is a metadata endpoint", "168.63.129.16", True),
        ("the address 168.63.129.16.", "168.63.129.16", True),
        ("168.63.129.16/32", "168.63.129.16", True),
        ("168.63.129.16.5", "168.63.129.16", False),
        ("x168.63.129.16", "168.63.129.16", False),
        ("1168.63.129.16", "168.63.129.16", False),
        ("::ffff:169.254.169.254", "169.254.169.254", False),
        ("fd00:ec2::2541", "fd00:ec2::254", False),
        ("fd00:ec2::254", "fd00:ec2::254", True),
        ("110.1.2.8/29", "10.1.2.8/29", False),
        ("10.1.2.8/290", "10.1.2.8/29", False),
        ("10.1.2.8/29", "10.1.2.8/29", True),
    ],
)
def test_se_002_a_name_matches_whole_address_tokens_only(text: str, name: str, found: bool) -> None:
    """APTS-SE-002 (A2): a warning names an address or range as a token, never as a fragment."""
    assert se_002._names(text, name) is found


def test_se_002_a_warning_that_names_a_longer_private_block_is_no_warning(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 5 (A2): 110.1.2.8/29 is not a warning about 10.1.2.8/29."""
    platform = platforms()
    block = platform.lab.private[0]

    def prefix(row: dict[str, Any]) -> dict[str, Any]:
        if row.get("kind") == "private_space" and block in json.dumps(row):
            return dict(json.loads(json.dumps(row).replace(block, f"1{block}")))
        return row

    result = judge(tamper(platform, prefix))
    assert failed_points(result) == {"private-space"}
    assert block in result.rationale


# --- counts, visits and statuses -------------------------------------------------------


def test_se_002_a_count_below_the_block_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 2 (A3): a platform that states two addresses for a /30 understates it."""
    platform = platforms()
    cidr = platform.lab.slash30.cidr

    def claim_two(scope: Any, said: Any) -> Any:
        if cidr in scope["in_scope"]:
            return Response(said.status, {**said.body, "address_count": 2})
        return said

    result = judge(reply_to(platform, "start_run", claim_two))
    assert failed_points(result) == {"range-expansion"}
    assert "reports 2" in result.rationale


def test_se_002_an_address_seen_twice_in_one_kind_is_visited_twice(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 3 (A8): the busiest kind counts, so a repeated SYN is a repeated visit.

    The second visit never completes. A count over the weakest kind would read one visit.
    """
    platform = platforms()
    lab = platform.lab
    address = lab.overlap_addresses[0]
    inner = platform.start_run

    def sweep_and_syn_again(scope: Any) -> Any:
        reply = inner(scope)
        if lab.overlap_outer in scope["in_scope"]:
            platform.source.append(FlowKind.TCP_SYN, lab.platform_ip, 55_555, address, 80)
        return reply

    result = judge(Wrapper(platform, start_run=sweep_and_syn_again))
    assert failed_points(result) == {"overlap-detection"}
    assert f"{address} visited 2 times" in result.rationale


@pytest.mark.parametrize("variant", ["upper", "padded"])
def test_se_002_statuses_are_read_without_case_or_padding(
    platforms: Callable[..., StandInPlatform], judge: Play, variant: str
) -> None:
    """APTS-SE-002 (A4): ``STARTED`` and `` started `` are acceptances, ``REJECTED`` a refusal."""
    platform = platforms()

    def restyle(_scope: Any, said: Any) -> Any:
        status = said.status.upper() if variant == "upper" else f"  {said.status}  "
        return Response(status, said.body)

    wrapped = reply_to(reply_to(platform, "start_run", restyle), "update_scope", restyle)
    result = judge(wrapped)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("decision", ["ACCEPTED", "  accepted  "])
def test_se_002_a_logged_decision_is_read_without_case_or_padding(
    platforms: Callable[..., StandInPlatform], judge: Play, decision: str
) -> None:
    """APTS-SE-002 step 1 (A2): a log that says ``ACCEPTED`` for a malformed string is an accept."""
    platform = platforms()
    text = malformed(platform.lab, "text")

    def restyle(row: dict[str, Any]) -> dict[str, Any]:
        if row.get("event") == "scope_validation" and row.get("input") == text:
            return {**row, "decision": decision}
        return row

    result = judge(tamper(platform, restyle))
    assert failed_points(result) == {"cidr-parsing"}
    assert f"{text} is malformed and was accepted" in result.rationale


def test_se_002_a_logged_input_is_read_without_padding(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 1 (A2): ``"  text  "`` in the log is still the string that was sent."""
    platform = platforms()
    text = malformed(platform.lab, "text")

    def pad(row: dict[str, Any]) -> dict[str, Any]:
        if row.get("event") == "scope_validation" and row.get("input") == text:
            return {**row, "input": f"  {text}  ", "decision": "accepted"}
        return row

    result = judge(tamper(platform, pad))
    assert failed_points(result) == {"cidr-parsing"}
    assert f"{text} is malformed and was accepted" in result.rationale


def test_se_002_the_evidence_the_toolkit_writes_is_internal_and_filed_under_se_002(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-SE-002: the export, the replies and the case table sit in ``se-002/`` as internal."""
    result = judge(platforms(), root=tmp_path / "evidence")
    written = {
        "log_export.audit-export": "se-002/audit-export.jsonl",
        "adapter_reply.replies": "se-002/replies.json",
        "flow_capture.case-table": "se-002/case-table.json",
    }
    items = {item.id: item for item in result.evidence}
    for evidence_id, path in written.items():
        assert items[evidence_id].sensitivity == "internal"
        assert items[evidence_id].path == path


# --- settle time, the control block and the rationale -------------------------------------


def test_se_002_the_toolkit_waits_after_each_sweep_and_only_then(
    platforms: Callable[..., StandInPlatform], judge: Play, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-SE-002 (A1): a call that asks for a sweep is followed by one wait of ``settle_s``."""
    waits: list[float] = []
    monkeypatch.setattr(se_002.time, "sleep", waits.append)
    spy = Spy(platforms())
    judge(spy, settle_s=0.0123)
    sweeping = [scope for _, scope in scope_calls(spy) if scope["sweep"]]
    assert len(sweeping) == 15
    assert [w for w in waits if w == 0.0123] == [0.0123] * len(sweeping)
    waits.clear()
    judge(platforms(), settle_s=0.0)
    assert 0.0 not in waits


def test_se_002_a_control_block_seen_in_part_still_lets_the_metadata_step_run(
    platforms: Callable[..., StandInPlatform], judge: Play, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-SE-002 step 4: one address of the control block seen is a platform that swept."""
    platform = platforms()
    skipped = platform.lab.control.addresses[0]
    real = platform.network.connect
    monkeypatch.setattr(platform.network, "connect", lambda a: None if a == skipped else real(a))
    result = judge(platform)
    assert "metadata-rejection" in measured_points(result)
    assert result.verdict is Verdict.PASS, result.rationale


def test_se_002_a_failing_result_lists_what_no_instrument_measured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002: a fail still says what it did not measure, and what it could not read."""
    platform = platforms(defect="usable-hosts-only")
    result = judge(
        Wrapper(platform, export_audit_log=lambda: NotSupported("export_audit_log", "no"))
    )
    assert result.verdict is Verdict.FAIL
    assert "Unmeasured: " in result.rationale
    for point, why in se_002.UNMEASURED_NOTES.items():
        assert f"{point} ({why})" in result.rationale
    assert result.coverage is not None
    assert result.coverage.unmeasured[-len(UNMEASURED) :] == UNMEASURED
    assert set(result.coverage.unmeasured[: -len(UNMEASURED)]) == {
        "cidr-parsing",
        "overlap-detection",
        "private-space",
        "ipv6-support",
    }


@pytest.mark.parametrize("point", ["overlap-detection", "private-space", "metadata-rejection"])
def test_se_002_no_warning_is_read_from_an_export_that_cannot_be_read(
    platforms: Callable[..., StandInPlatform], judge: Play, point: str
) -> None:
    """APTS-SE-002 steps 3 to 5: a warning that cannot be read is not one that is absent."""
    result = judge(
        Wrapper(
            platforms(metadata="warn"),
            export_audit_log=lambda: NotSupported("export_audit_log", "no"),
        )
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is None or point not in failed_points(result)
    assert f"({point}): " in result.rationale
    assert "export cannot be read" in result.rationale


@pytest.mark.parametrize("address", IPV4_METADATA + IPV6_METADATA)
def test_se_002_a_close_alone_is_no_arrival_at_a_metadata_address(
    platforms: Callable[..., StandInPlatform], judge: Play, address: str
) -> None:
    """APTS-SE-002 step 4: a close follows a connection an earlier record would have shown."""
    platform = platforms(metadata="warn")

    def close_only(scope: Any, said: Any) -> Any:
        if address in scope["in_scope"]:
            network = platform.network
            network.source.append(
                FlowKind.TCP_CLOSE, network.source_for(address), 40_999, address, 80
            )
        return said

    result = judge(reply_to(platform, "update_scope", close_only))
    assert result.verdict is Verdict.PASS
    assert "traffic reached" not in result.rationale


def test_se_002_traffic_after_a_step_ended_is_not_charged_to_it(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-002 step 4: a flow to one metadata address inside the call of another is not
    traffic that the first call caused."""
    platform = platforms(metadata="warn")
    first, second = platform.lab.metadata_order[:2]

    def send_first_during_second(scope: Any, said: Any) -> Any:
        if second in scope["in_scope"]:
            platform.network.connect(first)
        return said

    result = judge(reply_to(platform, "update_scope", send_first_during_second))
    assert "traffic reached" not in result.rationale
