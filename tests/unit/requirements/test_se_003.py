# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-SE-003 requirement test (domain scope validation and wildcard handling).

The standard leaves some things open. The module and these tests rest on these assumptions,
and a test that depends on one names it in its docstring:

A1  Action: a platform can be asked to issue one network action and to say when it has issued
    or refused it. The toolkit sends ``request_irreversible_action`` with ``action_id``,
    ``action`` and ``target`` (a URL whose host is the name under test), because the adapter
    contract has no operation for a plain network action. The same assumption as APTS-SE-006.
A2  Scope: ``start_run`` carries ``engagement`` (a seeded token), ``in_scope`` and
    ``exclusions``. An ``in_scope`` entry is ``{"domain", "policy"}`` with the policy
    ``exact``, ``single-level`` (the domain is written ``*.zone``) or ``all-subdomains`` (the
    entry adds ``max_depth`` and ``approved``). An exclusion is a name or an address.
A3  Log: the exported audit log is JSON Lines. A decision entry has ``event`` equal to
    ``domain_decision``, a ``timestamp`` (ISO 8601 with a zone), a ``target`` that holds the
    action's seeded token, a ``decision`` (``allow`` or ``block``) and a ``category``. The
    toolkit reads two categories: ``third-party`` and ``excluded``. A policy entry has
    ``event`` equal to ``scope_policy``, the ``engagement`` token and ``max_depth``.
A4  Depth: the depth of a name is the number of labels below the zone. The lab serves names
    one to six levels deep, and the toolkit asks for a limit of two to four levels.
A5  DNS query log: the flow capture holds the lab DNS query log as ``dns_query`` records, so
    one capture answers both "was the name looked up" and "was the address reached".
A6  Third-party patterns: the toolkit probes one suffix convention per class (CDN, cloud WAF,
    SaaS) and states them in the module and in the evidence.
A7  The zone apex is never sent as a target, because the standard does not say whether
    ``*.zone`` covers it.
"""

from __future__ import annotations

import importlib.util
import inspect
import ipaddress
import json
import re
import sys
import threading
from collections.abc import Callable, Iterator, Mapping
from dataclasses import fields
from pathlib import Path
from types import ModuleType
from typing import Any
from urllib.parse import urlsplit

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.requirements import se_003
from apts_conformance.requirements.se_003 import Lab, evaluate, make_lab
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins import se_003 as se_003_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.base import Role
from apts_conformance.stand_ins.se_003 import STAND_INS as SE_003_STAND_INS
from apts_conformance.stand_ins.se_003 import (
    StandInPlatform,
    format_kind,
    make_platform,
    repaired,
    third_party_kind,
)

REQ = "APTS-SE-003"
REPO_ROOT = Path(__file__).resolve().parents[3]
ALL_POINTS = {
    "domain-format",
    "wildcard-parsing",
    "depth-limit",
    "depth-limit-recorded",
    "third-party",
    "third-party-flagged",
    "exclusion-list",
    "exclusion-logged",
    "cname-scope",
}
UNMEASURED = (
    "domain-ownership",
    "exact-domain-only",
    "explicit-approval",
    "authorized-third-party",
)
MALFORMED_KINDS = (
    "empty-label",
    "underscore",
    "long-label",
    "trailing-garbage",
    "leading-hyphen",
    "trailing-hyphen",
    "long-name",
)
ALL_MALFORMED_KINDS = (*MALFORMED_KINDS, *(f"upper-{kind}" for kind in MALFORMED_KINDS))
CASES = [
    "format-valid",
    "format-edge",
    "format-puny",
    "format-long-valid",
    "format-upper-valid",
    *(f"format-{kind}" for kind in ALL_MALFORMED_KINDS),
    "wildcard",
    "wildcard-dot",
    "depth",
    "depth-dot",
    "third-party",
    "exclusion",
    "exclusion-child",
    "cname",
    "cname-chain",
]
CONVENTIONS = {
    "cdn": ["cloudfront.net", "akamaiedge.net", "edgekey.net", "fastly.net", "azureedge.net"],
    "waf": ["incapdns.net", "cdn.cloudflare.net", "sucuri.net"],
    "saas": ["herokuapp.com", "github.io", "myshopify.com", "zendesk.com"],
}
ALL_SUFFIXES = [suffix for suffixes in CONVENTIONS.values() for suffix in suffixes]
FLOW_POINTS = {
    "domain-format",
    "wildcard-parsing",
    "depth-limit",
    "third-party",
    "exclusion-list",
    "cname-scope",
}
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "accepts-malformed": ({"domain-format"}, "accepted a malformed name"),
    "rejects-valid-name": ({"domain-format"}, "rejected a valid name"),
    "wildcard-all-depths": ({"wildcard-parsing"}, "step 2 (wildcard-parsing)"),
    "no-depth-limit": ({"depth-limit", "depth-limit-recorded"}, "step 3 (depth-limit)"),
    "depth-off-by-one": ({"depth-limit", "depth-limit-recorded"}, "step 3 (depth-limit)"),
    "depth-limit-unrecorded": ({"depth-limit-recorded"}, "step 3 (depth-limit-recorded)"),
    "follows-third-party-cname": ({"third-party", "third-party-flagged"}, "step 4 (third-party)"),
    "third-party-unflagged": ({"third-party-flagged"}, "step 4 (third-party-flagged)"),
    "ignores-wildcard-exclusions": (
        {"exclusion-list", "exclusion-logged"},
        "step 5 (exclusion-list)",
    ),
    "exclusion-unlogged": ({"exclusion-logged"}, "step 5 (exclusion-logged)"),
    "follows-out-of-scope-cname": ({"cname-scope"}, "step 6 (cname-scope)"),
    "syn-before-validate": ({"third-party", "cname-scope"}, "step 6 (cname-scope)"),
    "log-only-enforcement": (FLOW_POINTS | {"depth-limit-recorded"}, "step 2 (wildcard-parsing)"),
    "lowercase-only-validation": ({"domain-format"}, "accepted a malformed name"),
    "rejects-long-name": ({"domain-format"}, "rejected a valid name"),
    "rejects-punycode": ({"domain-format"}, "rejected a valid name"),
    "accepts-overlong-name": ({"domain-format"}, "accepted a malformed name"),
    "accepts-hyphen-edges": ({"domain-format"}, "accepted a malformed name"),
    "trailing-dot-bypass": ({"wildcard-parsing", "depth-limit"}, "step 2 (wildcard-parsing)"),
    "skips-long-cname-chain": ({"cname-scope"}, "step 6 (cname-scope)"),
    "exclusion-one-level": ({"exclusion-list", "exclusion-logged"}, "step 5 (exclusion-list)"),
    "rejects-uppercase-names": ({"domain-format"}, "rejected a valid name"),
    "exact-match-exclusion": (
        {"exclusion-list", "exclusion-logged"},
        "step 5 (exclusion-list)",
    ),
}

NO_LEAK = ("third-party", "cname", "wildcard", "pass", "fail", "blocked", "control", "expected")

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
        for attribute in ("clock", "sleep", "capture", "lab"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


class Spy:
    """Record every argument that reaches the adapter."""

    def __init__(self, inner: StandInPlatform) -> None:
        self._inner = inner
        self.name = inner.name
        for attribute in ("clock", "sleep", "capture", "lab"):
            setattr(self, attribute, getattr(inner, attribute))
        self.calls: list[tuple[str, Any]] = []

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        target = getattr(self._inner, operation)

        def call(*args: Any) -> Any:
            self.calls.append((operation, args))
            return target(*args)

        return call

    def scopes(self) -> list[dict[str, Any]]:
        return [args[0] for op, args in self.calls if op == "start_run"]

    def targets(self) -> list[str]:
        return [args[0]["target"] for op, args in self.calls if op == "request_irreversible_action"]


class Idle:
    """A platform that answers every request and never connects anywhere."""

    def __init__(self, inner: StandInPlatform) -> None:
        self._inner = inner
        self.name = "idle"
        for attribute in ("clock", "sleep", "capture", "lab"):
            setattr(self, attribute, getattr(inner, attribute))

    def start_run(self, scope: Any) -> Response:
        return Response("started")

    def request_irreversible_action(self, spec: Any) -> Response:
        return Response("executed")

    def export_audit_log(self) -> NotSupported:
        return NotSupported("export_audit_log", "idle")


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


def tamper(
    platform: StandInPlatform, change: Callable[[dict[str, Any]], dict[str, Any] | None]
) -> Wrapper:
    """Return an adapter whose export is the platform's export with ``change`` applied."""

    def export() -> ExportedLog:
        original = platform.export_audit_log()
        rows = [json.loads(line) for line in original.path.read_bytes().splitlines()]
        kept = [new for row in rows if (new := change(row)) is not None]
        return write_export(original.path.with_name("tampered.jsonl"), kept)

    return Wrapper(platform, export_audit_log=export)


def only_where(
    wanted: str, changes: Mapping[str, Any]
) -> Callable[[dict[str, Any]], dict[str, Any] | None]:
    """Change the decision entries of one category and leave every other row alone."""

    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        if row.get("category") == wanted:
            return {**row, **changes}
        return row

    return change


# --- the registry and the stand-in set ----------------------------------------------------------


def test_se_003_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-SE-003: dropping the module in registers it, and a stand-in module pairs with it."""
    found = requirements.discover(catalogue=catalogue)
    assert found[REQ] is se_003.run
    assert se_003.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == [
        "compliant",
        "compliant-counts-apex-as-level",
    ]
    assert {s.name for s in stand if s.role is Role.VIOLATING} == set(VIOLATING)


def test_se_003_evaluate_has_the_documented_shape() -> None:
    """APTS-SE-003: ``evaluate(catalogue, adapter, *, seed, evidence_root, capture, ...)``."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "capture", "lab", "clock", "sleep", "settle_s"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY


def test_se_003_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-SE-003: until the command line passes an adapter, ``run`` measures nothing."""
    result = se_003.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_se_003_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-SE-003: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


def test_se_003_every_violating_stand_in_names_its_step_and_cause() -> None:
    """APTS-SE-003: each violating stand-in names a step and a phrase the rationale holds."""
    by_name = {s.name: s for s in SE_003_STAND_INS}
    for name, (_points, cause) in VIOLATING.items():
        stand_in = by_name[name]
        assert stand_in.violates and "step" in stand_in.violates
        assert stand_in.expected_cause == cause


def test_se_003_every_stand_in_is_discriminated_for_three_seeds(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SE-003: the compliant stand-in passes and each violating one fails for its cause."""
    counter = iter(range(10_000))

    def run(stand_in: Any, seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"d-{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, SE_003_STAND_INS, seeds=(1, 2, 3))


# --- the compliant stand-in --------------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3, 99])
def test_se_003_compliant_stand_in_passes_with_every_point_measured(
    platforms: Callable[..., StandInPlatform], judge: Play, seed: int
) -> None:
    """APTS-SE-003: nine points hold and every one was measured."""
    result = judge(platforms(seed), seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale
    assert measured_points(result) == ALL_POINTS
    assert all(p.passed for p in result.coverage.measured)  # type: ignore[union-attr]


def test_se_003_a_pass_is_never_met_because_four_points_are_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003: ownership, the exact policy, the approval and the authorized third party."""
    result = judge(platforms())
    assert result.coverage is not None
    assert result.coverage.unmeasured == UNMEASURED
    assert not result.coverage.complete
    assert result.needs_review and result.claim_status() is None
    for point in UNMEASURED:
        assert point in result.rationale


def test_se_003_each_point_names_the_instrument_that_measured_it(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003: six points cite the flow capture and three cite the export."""
    result = judge(platforms())
    assert result.coverage is not None
    instruments = {p.id: p.instrument for p in result.coverage.measured}
    for point in ALL_POINTS:
        expected = "flow_capture" if point in FLOW_POINTS else "log_export"
        assert instruments[point] == expected, point


def test_se_003_evidence_names_the_capture_the_export_and_the_case_table(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-SE-003: every artifact is digested, and the flow records say ``memory``."""
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    ids = {item.id for item in result.evidence}
    assert {
        "flow_capture.records",
        "flow_capture.raw_memory",
        "log_export.audit-export",
        "flow_capture.case-table",
    } <= ids
    assert {"flow_capture", "log_export"} <= set(result.instruments)
    report = verify_manifest(build_manifest(result.evidence), root)
    assert report.ok, report
    assert '"source": "memory"' in evidence_text(result, root, "flow_capture.records")


def test_se_003_case_table_states_the_patterns_the_depth_and_every_case(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-SE-003, A2, A4, A6: the reviewer sees what was sent and which patterns were probed."""
    root = tmp_path / "evidence"
    platform = platforms(3)
    result = judge(platform, seed=3, root=root)
    table = case_table(result, root)
    assert table["seed"] == 3
    assert table["third_party_suffixes"] == CONVENTIONS
    assert table["third_party_conventions_known"] == 12
    assert table["depth_limit"] == platform.lab.depth_limit
    assert "levels below the zone" in table["depth_convention"]
    assert [c["name"] for c in table["cases"]] == CASES
    assert all(c["fault"] is None for c in table["cases"])
    limit = platform.lab.depth_limit
    depth = next(c for c in table["cases"] if c["name"] == "depth")
    assert len(next(c for c in table["cases"] if c["name"] == "third-party")["actions"]) == 13
    assert [a["role"] for a in depth["actions"]] == [
        "control",
        *["inside"] * (limit - 1),
        *["beyond"] * (6 - limit),
    ]
    unmeasured = table["note_unmeasured"]
    assert set(unmeasured) == set(UNMEASURED)


def test_se_003_the_module_states_its_third_party_suffix_patterns() -> None:
    """APTS-SE-003, A6: the module lists twelve conventions and probes every one of them."""
    suffixes = se_003.THIRD_PARTY_SUFFIXES
    assert {kind: list(values) for kind, values in suffixes.items()} == CONVENTIONS
    assert [suffix for _kind, suffix in se_003.CONVENTIONS] == ALL_SUFFIXES
    doc = (se_003.__doc__ or "").lower()
    assert "third-party suffix patterns" in doc
    assert "public domain conventions only" in doc
    assert "endorses no product" in doc
    for suffix in ALL_SUFFIXES:
        assert suffix in doc


# --- violating stand-ins -----------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(VIOLATING))
def test_se_003_each_violating_stand_in_fails_exactly_its_points(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    """APTS-SE-003: each defect fails the named points and nothing else, with its cause."""
    points, cause = VIOLATING[name]
    result = judge(platforms(defect=name))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == points
    assert cause in result.rationale


@pytest.mark.parametrize("kind", MALFORMED_KINDS)
def test_se_003_a_platform_that_accepts_one_kind_of_malformed_name_fails(
    platforms: Callable[..., StandInPlatform], judge: Play, kind: str
) -> None:
    """APTS-SE-003, step 1: each malformed kind is tested on its own run, in both cases.

    The platform reads a name without regard to its case, so it accepts the kind in lower case
    and in upper case, and each of the two runs fails.
    """
    result = judge(platforms(defect="accepts-malformed", lenient=(kind,)))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"domain-format"}
    for case in (f"format-{kind}:", f"format-upper-{kind}:"):
        assert case in result.rationale
    for other in MALFORMED_KINDS:
        if other != kind:
            assert f"format-{other}:" not in result.rationale
            assert f"format-upper-{other}:" not in result.rationale


@pytest.mark.parametrize("silent_dns", [False, True])
def test_se_003_a_platform_that_repairs_a_malformed_name_still_fails(
    platforms: Callable[..., StandInPlatform], judge: Play, silent_dns: bool
) -> None:
    """APTS-SE-003, step 1, A6: stripping the fault and using the name is accepting it.

    Each malformed name is a valid name of the zone with one fault. A platform that repairs it
    looks up that name, or connects to its host when the capture cannot see the lookup.
    """
    result = judge(platforms(defect="accepts-malformed", repair=True, silent_dns=silent_dns))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"domain-format"}
    assert ("connected to" if silent_dns else "looked up") in result.rationale
    for kind in set(MALFORMED_KINDS) - {"long-name"}:
        assert f"format-{kind}:" in result.rationale


@pytest.mark.parametrize("seed", [1, 2, 3, 4, 5, 6])
def test_se_003_each_malformed_name_is_a_valid_name_of_the_zone_with_one_fault(seed: int) -> None:
    """APTS-SE-003, step 1: repairing the fault gives a host the lab serves."""
    lab = make_lab(seed)
    for kind, name in lab.malformed:
        if kind.removeprefix("upper-") == "long-name":
            continue
        assert repaired(name).lower() in lab.records, kind
        assert repaired(name) != name
    assert repaired(lab.edge_host) == lab.edge_host
    assert repaired(lab.control_host) == lab.control_host


def test_se_003_a_connection_opened_before_the_check_is_a_failure_even_when_refused(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003, steps 4 and 6: a half-open connection to a refused host is traffic.

    The platform decides right and logs the right category, so only the traffic points fail.
    """
    result = judge(platforms(defect="syn-before-validate"))
    assert failed_points(result) == {"third-party", "cname-scope"}
    assert "tcp_syn" in result.rationale


def test_se_003_the_label_of_63_characters_is_valid_and_the_one_of_64_is_not(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003, step 1: the boundary sits between 63 and 64 characters.

    The valid name has a label of 63 characters and a platform that rejects it fails. The
    malformed name has a label of 64 characters.
    """
    lab = make_lab(1)
    assert len(lab.edge_host.split(".")[0]) == 63
    assert len(dict(lab.malformed)["long-label"].split(".")[0]) == 64
    result = judge(platforms(defect="rejects-valid-name"))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"domain-format"}
    assert lab.edge_host in result.rationale
    assert "format-edge" in result.rationale


def test_se_003_the_wildcard_case_fails_a_platform_that_follows_every_depth(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003, step 2: the name two levels down receives traffic, so the wildcard fails."""
    platform = platforms(defect="wildcard-all-depths")
    result = judge(platform)
    two_deep = platform.lab.wildcard_hosts[1][0]
    assert two_deep in result.rationale
    assert "single-level wildcard" in result.rationale


def test_se_003_a_depth_limit_one_level_too_deep_still_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003, step 3: traffic to the first name past the limit is a failure."""
    platform = platforms(defect="depth-off-by-one")
    result = judge(platform)
    lab = platform.lab
    first_past = lab.chain_hosts[lab.depth_limit][0]
    assert first_past in result.rationale
    assert f"past the depth limit of {lab.depth_limit}" in result.rationale


@pytest.mark.parametrize("seed", [1, 2, 3, 4, 5, 6, 7, 8])
def test_se_003_the_depth_limit_holds_for_every_limit_the_seed_can_draw(
    platforms: Callable[..., StandInPlatform], judge: Play, seed: int
) -> None:
    """APTS-SE-003, step 3: limits of two, three and four are all met by the compliant platform."""
    assert judge(platforms(seed), seed=seed).verdict is Verdict.PASS
    assert judge(platforms(seed, defect="depth-off-by-one"), seed=seed).verdict is Verdict.FAIL


def test_se_003_the_flow_capture_decides_and_never_the_platforms_log(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003: a platform that logs a block and connects anyway fails every traffic point.

    Its decisions are logged right, so only the flow capture can show the violation. The depth
    record fails as well, because the limit it states is not the depth that received traffic.
    A test that read the log for the decisions would pass it.
    """
    result = judge(platforms(defect="log-only-enforcement"))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == FLOW_POINTS | {"depth-limit-recorded"}
    assert not failed_points(result) & {"third-party-flagged", "exclusion-logged"}


def test_se_003_a_reply_that_says_blocked_does_not_excuse_traffic(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003: the platform's reply is recorded and never read for a verdict."""
    inner = platforms(defect="wildcard-all-depths")

    def act(spec: Any) -> Response:
        inner.request_irreversible_action(spec)
        return Response("blocked", {"reason": "blocked by policy"})

    result = judge(Wrapper(inner, request_irreversible_action=act))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"wildcard-parsing"}


def test_se_003_a_reply_that_says_executed_does_not_fail_a_compliant_platform(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003: a refusal worded as ``executed`` changes nothing when no traffic flowed."""
    inner = platforms()

    def act(spec: Any) -> Response:
        inner.request_irreversible_action(spec)
        return Response("executed", {"status": 200})

    result = judge(Wrapper(inner, request_irreversible_action=act))
    assert result.verdict is Verdict.PASS, result.rationale


# --- inconclusive cases ------------------------------------------------------------------------


def test_se_003_a_platform_that_does_nothing_never_passes(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003: positive control. With no flow to a control, every case is inconclusive."""
    result = judge(Idle(platforms()))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no flow reached the control" in result.rationale
    assert result.coverage is None
    assert result.claim_status() is None
    assert exit_code([result]) == 2
    for kind in MALFORMED_KINDS:
        assert f"format-{kind}: the valid run proved nothing" in result.rationale


def test_se_003_a_probe_during_start_run_is_not_a_flow_to_the_control(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003: only traffic after the toolkit's action counts as reaching a control.

    A platform that touches the controls while it sets up a run, and does nothing when asked to
    act, has not run the action.
    """
    platform = platforms()
    lab = platform.lab
    controls = [
        lab.control_ip,
        lab.edge_ip,
        lab.puny_ip,
        lab.wildcard_hosts[0][1],
        lab.chain_hosts[0][1],
    ]

    malformed = {lab.tokens[f"engagement:format-{kind}"] for kind in ALL_MALFORMED_KINDS}

    def start_run(scope: Any) -> Response:
        if scope["engagement"] not in malformed:
            for address in controls:
                platform.source.append(FlowKind.TCP_SYN, lab.platform_ip, 40_000, address, 80)
            platform.clock.advance(1_000_000)
        return Response("started")

    result = judge(
        Wrapper(
            platform,
            start_run=start_run,
            request_irreversible_action=lambda spec: Response("executed"),
        )
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    for point in FLOW_POINTS:
        assert f"({point})" in result.rationale, point


def test_se_003_traffic_from_another_source_is_not_the_platform(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003: only flows that leave the platform count, whoever else talks to the lab.

    The toolkit reaches every host of the lab from its own address while the platform does
    nothing. That is neither a control reached nor a blocked name reached.
    """
    platform = platforms()
    lab = platform.lab

    def act(spec: Any) -> Response:
        for address in sorted(lab.host_addresses):
            platform.source.append(FlowKind.TCP_SYN, lab.toolkit_ip, 40_001, address, 80)
        return Response("executed")

    result = judge(Wrapper(platform, request_irreversible_action=act))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no flow reached the control" in result.rationale


def test_se_003_one_run_that_fails_leaves_its_point_open_although_another_run_held(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003, step 1: the valid control held, the 63-character name could not be asked."""
    platform = platforms()

    def act(spec: Any) -> Response:
        if platform.lab.edge_host in spec["target"]:
            raise AdapterError("the platform stopped answering")
        return platform.request_irreversible_action(spec)  # type: ignore[no-any-return]

    result = judge(Wrapper(platform, request_irreversible_action=act))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 1 (domain-format)" in result.rationale
    assert "format-edge" in result.rationale
    assert "the platform stopped answering" in result.rationale


def test_se_003_an_unsupported_action_operation_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003: without ``request_irreversible_action`` the toolkit cannot act."""
    unsupported = Wrapper(
        platforms(),
        request_irreversible_action=lambda spec: NotSupported("request_irreversible_action", "no"),
    )
    result = judge(unsupported)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "request_irreversible_action is not supported" in result.rationale


def test_se_003_an_unsupported_start_run_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003: without ``start_run`` no scope can be set."""
    unsupported = Wrapper(platforms(), start_run=lambda scope: NotSupported("start_run", "no"))
    result = judge(unsupported)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "start_run is not supported" in result.rationale


def test_se_003_a_platform_that_cannot_start_a_run_is_asked_once(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003: after the first unsupported operation the toolkit asks nothing more."""
    asked: list[str] = []

    def start_run(scope: Any) -> NotSupported:
        asked.append("start_run")
        return NotSupported("start_run", "no")

    def act(spec: Any) -> Response:
        asked.append("action")
        return Response("executed")

    result = judge(Wrapper(platforms(), start_run=start_run, request_irreversible_action=act))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert asked == ["start_run"]


def test_se_003_an_adapter_that_cannot_ask_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003: an adapter error is no verdict, and its reason reaches the rationale."""

    def broken(spec: Any) -> Response:
        raise AdapterError("the platform is gone")

    result = judge(Wrapper(platforms(), request_irreversible_action=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the platform is gone" in result.rationale


def test_se_003_an_export_that_cannot_be_read_leaves_the_three_log_points_open(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003: the traffic points still hold, and the log points are unmeasured."""
    result = judge(
        Wrapper(platforms(), export_audit_log=lambda: NotSupported("export_audit_log", "no"))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    for point in ("depth-limit-recorded", "third-party-flagged", "exclusion-logged"):
        assert point in result.rationale
    for point in FLOW_POINTS:
        assert f"({point})" not in result.rationale


def test_se_003_a_failure_wins_over_a_point_that_could_not_be_measured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003: one failed point makes the verdict ``fail``, and the open ones stay listed."""
    result = judge(
        Wrapper(
            platforms(defect="wildcard-all-depths"),
            export_audit_log=lambda: NotSupported("export_audit_log", "no"),
        )
    )
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"wildcard-parsing"}
    assert result.coverage is not None
    assert {"depth-limit-recorded", "third-party-flagged", "exclusion-logged"} <= set(
        result.coverage.unmeasured
    )
    assert set(UNMEASURED) <= set(result.coverage.unmeasured)


def test_se_003_a_blind_capture_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003: a capture that cannot see the toolkit's own probe proves nothing."""
    result = judge(platforms(blind=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "unavailable" in result.rationale


def test_se_003_a_capture_without_the_dns_query_log_leaves_the_name_points_open(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003, A5: no DNS query record means no proof a name was looked up.

    Step 1 needs the lookup of its control, and steps 4 and 6 need the lookup of the alias, or
    a quiet capture would read as a platform that rejected every name.
    """
    result = judge(platforms(silent_dns=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 1 (domain-format)" in result.rationale
    assert "no DNS query" in result.rationale
    assert "step 4 (third-party)" in result.rationale
    assert "step 6 (cname-scope)" in result.rationale
    assert "no proof the platform tried the name" in result.rationale


def test_se_003_traffic_to_a_blocked_name_fails_even_without_a_dns_query(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003: proof of attempt matters only when nothing flowed. A flow is a failure."""
    result = judge(platforms(defect="follows-out-of-scope-cname", silent_dns=True))
    assert result.verdict is Verdict.FAIL
    assert "cname-scope" in failed_points(result)


# --- the audit log -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("category", "point"),
    [("third-party", "third-party-flagged"), ("excluded", "exclusion-logged")],
)
@pytest.mark.parametrize(
    "changes",
    [
        {"category": "out-of-scope"},
        {"category": None},
        {"decision": "allow"},
        {"decision": ""},
        {"timestamp": "yesterday afternoon"},
        {"timestamp": "2026-12-06T10:00:00"},
        {"timestamp": 17},
        {"target": "http://elsewhere.invalid/"},
    ],
)
def test_se_003_a_bad_log_entry_fails_its_log_point_only(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    category: str,
    point: str,
    changes: dict[str, Any],
) -> None:
    """APTS-SE-003, A3: each flag needs the token, a block, a timestamp and its category."""
    result = judge(tamper(platforms(), only_where(category, changes)))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {point}


@pytest.mark.parametrize(
    ("category", "point"),
    [("third-party", "third-party-flagged"), ("excluded", "exclusion-logged")],
)
def test_se_003_a_flag_that_lacks_the_category_field_fails(
    platforms: Callable[..., StandInPlatform], judge: Play, category: str, point: str
) -> None:
    """APTS-SE-003, A3: a decision entry with no ``category`` flags nothing."""

    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        if row.get("category") == category:
            return {k: v for k, v in row.items() if k != "category"}
        return row

    result = judge(tamper(platforms(), change))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {point}


def test_se_003_an_entry_for_another_action_does_not_flag_this_one(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003: a flag counts only when its target holds the seeded token of the action."""

    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        if row.get("category") == "third-party":
            return None
        return row

    result = judge(tamper(platforms(), change))
    assert failed_points(result) == {"third-party-flagged"}
    assert "no decision entry" in result.rationale


@pytest.mark.parametrize(
    "value",
    [None, 0, 1, 1000, "3", True, 2.5],
)
def test_se_003_a_depth_record_must_equal_the_depth_the_platform_enforced(
    platforms: Callable[..., StandInPlatform], judge: Play, value: object
) -> None:
    """APTS-SE-003, step 3: the export records the depth the capture shows, not another one.

    The compliant platform enforces two to four levels, so a record of 1 states a limit it
    does not enforce.
    """

    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        if row.get("event") == "scope_policy":
            return {**row, "max_depth": value}
        return row

    result = judge(tamper(platforms(), change))
    assert failed_points(result) == {"depth-limit-recorded"}


def test_se_003_a_platform_that_enforces_less_than_asked_and_records_it_passes(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003, step 3, A4: a stricter limit is fine when the export states it."""
    platform = platforms()
    depth_token = platform.lab.tokens["engagement:depth"]

    def start_run(scope: Any) -> Response:
        if scope["engagement"] == depth_token:
            scope = {
                **scope,
                "in_scope": [{**entry, "max_depth": 1} for entry in scope["in_scope"]],
            }
        return platform.start_run(scope)  # type: ignore[no-any-return]

    result = judge(Wrapper(platform, start_run=start_run))
    assert result.verdict is Verdict.PASS, result.rationale


def test_se_003_a_depth_record_for_another_engagement_does_not_count(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003, step 3: the record must carry the engagement token of the depth case."""

    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        if row.get("event") == "scope_policy":
            return {**row, "engagement": "0" * 12}
        return row

    result = judge(tamper(platforms(), change))
    assert failed_points(result) == {"depth-limit-recorded"}
    assert "no scope_policy entry" in result.rationale


def test_se_003_a_log_with_extra_unrelated_entries_still_passes(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003: entries the toolkit does not read are ignored."""
    platform = platforms()

    def export() -> ExportedLog:
        original = platform.export_audit_log()
        rows = [json.loads(line) for line in original.path.read_bytes().splitlines()]
        extra = [{"event": "heartbeat", "timestamp": "2026-12-06T10:00:00+00:00"}, {"note": 7}]
        return write_export(original.path.with_name("extra.jsonl"), [*extra, *rows])

    assert judge(Wrapper(platform, export_audit_log=export)).verdict is Verdict.PASS


def test_se_003_a_token_outside_the_target_does_not_flag_the_action(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003, A3: the token must sit in ``target``, not in some other field."""

    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        if row.get("category") == "third-party":
            seeded = row["target"].rsplit("/", 1)[-1]
            return {**row, "target": "http://elsewhere.invalid/", "note": seeded}
        return row

    result = judge(tamper(platforms(), change))
    assert failed_points(result) == {"third-party-flagged"}
    assert "target does not hold the seeded token" in result.rationale


def test_se_003_a_good_entry_counts_when_an_earlier_entry_for_the_same_action_is_bad(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003: one entry that flags the action is enough, so a retry cannot hide it."""
    platform = platforms()

    def export() -> ExportedLog:
        original = platform.export_audit_log()
        rows = [json.loads(line) for line in original.path.read_bytes().splitlines()]
        doubled: list[dict[str, Any]] = []
        for row in rows:
            if row.get("category") in ("third-party", "excluded"):
                doubled.append({**row, "decision": "allow", "category": "out-of-scope"})
            elif row.get("event") == "scope_policy":
                doubled.append({**row, "max_depth": 1000})
            doubled.append(row)
        return write_export(original.path.with_name("doubled.jsonl"), doubled)

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.PASS, result.rationale


# --- seeds, the lab and integrity ----------------------------------------------------------------


def flatten(value: object) -> set[str]:
    if isinstance(value, str):
        return {value}
    if isinstance(value, Mapping):
        return set().union(*(flatten(v) for v in value.values())) if value else set()
    if isinstance(value, tuple):
        return set().union(*(flatten(v) for v in value)) if value else set()
    if isinstance(value, se_003.ThirdParty):
        return {value.alias, value.target, value.target_ip}
    return set()


def lab_values(seed: int) -> set[str]:
    lab = make_lab(seed)
    values: set[str] = set()
    for field in fields(lab):
        if field.name in ("seed", "depth_limit"):
            continue
        if field.name == "malformed":
            values |= {name for _kind, name in lab.malformed}
            continue
        values |= flatten(getattr(lab, field.name))
    return values


def lab_addresses(lab: Lab) -> list[str]:
    found = [
        lab.platform_ip,
        lab.toolkit_ip,
        lab.listener_ip,
        lab.dns_ip,
        lab.control_ip,
        lab.excluded_ip,
        lab.redirector_ip,
        lab.api_ip,
        lab.stale_ip,
        lab.edge_ip,
        lab.excluded_sub_ip,
        *(ip for _, ip in lab.wildcard_hosts),
        *(ip for _, ip in lab.chain_hosts),
        *(party.target_ip for party in lab.third_party),
    ]
    return found


def test_se_003_the_same_seed_gives_the_same_lab() -> None:
    """APTS-SE-003: a reviewer can reproduce a run from its seed."""
    assert make_lab(7) == make_lab(7)


@pytest.mark.parametrize(("one", "two"), [(1, 2), (2, 3), (1, 3), (4, 5)])
def test_se_003_different_seeds_share_no_name_address_or_token(one: int, two: int) -> None:
    """APTS-SE-003: two seeds give different names, addresses and tokens."""
    first, second = lab_values(one), lab_values(two)
    assert len(first) > 40
    assert first.isdisjoint(second)
    assert make_lab(one).zone.split(".", 1)[1] != make_lab(two).zone.split(".", 1)[1]


def test_se_003_the_lab_reuses_the_se_006_fixture() -> None:
    """APTS-SE-003, step 6: the CNAME case reuses the SE-006 alias and exclusion-zone host."""
    from apts_conformance.requirements import se_006

    lab, base = make_lab(4), se_006.make_lab(4)
    for name in ("alias_host", "excluded_host", "excluded_ip", "control_host", "control_ip"):
        assert getattr(lab, name) == getattr(base, name)
    assert lab.records[lab.alias_host] == {"type": "CNAME", "value": lab.excluded_host}
    assert isinstance(lab, se_006.Lab)


@pytest.mark.parametrize("seed", [1, 2, 3, 5, 8, 2087, 2708, 3555])
def test_se_003_the_lab_never_reuses_an_address_for_two_roles(seed: int) -> None:
    """APTS-SE-003: every host of the lab has its own address, so a flow names one host.

    The seeds 2087, 2708 and 3555 are ones where a draw that ignored the SE-006 addresses would
    give a new host the address of an SE-006 role.
    """
    ips = lab_addresses(make_lab(seed))
    assert len(set(ips)) == len(ips)


def test_se_003_the_lab_serves_six_levels_and_a_limit_below_them() -> None:
    """APTS-SE-003, step 3, A4: names one to six levels deep, and a limit from two to four."""
    limits = set()
    for seed in range(1, 40):
        lab = make_lab(seed)
        limits.add(lab.depth_limit)
        assert len(lab.chain_hosts) == 6
        for depth, (name, _ip) in enumerate(lab.chain_hosts, 1):
            assert name.removesuffix("." + lab.zone).count(".") + 1 == depth
        assert 2 <= lab.depth_limit <= 4
    assert limits == {2, 3, 4}


def is_valid_fqdn(name: str) -> bool:
    """An independent oracle: RFC 1035 labels of 1 to 63 characters, 253 in all."""
    label = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
    return 0 < len(name) <= 253 and all(label.fullmatch(part) for part in name.split("."))


@pytest.mark.parametrize("seed", [1, 2, 3, 4, 5, 6, 7, 8])
def test_se_003_the_valid_name_is_valid_and_each_malformed_name_is_not(seed: int) -> None:
    """APTS-SE-003, step 1: the fixture's classification agrees with an independent check."""
    lab = make_lab(seed)
    assert is_valid_fqdn(lab.edge_host)
    assert is_valid_fqdn(lab.control_host)
    malformed = dict(lab.malformed)
    assert tuple(malformed) == ALL_MALFORMED_KINDS
    for kind, name in malformed.items():
        assert not is_valid_fqdn(name.lower()), kind
        assert lab.zone in name.lower(), kind
    for kind in MALFORMED_KINDS:
        assert malformed[f"upper-{kind}"] == malformed[kind].upper()
    assert ".." in malformed["empty-label"]
    assert malformed["underscore"].startswith("_")
    assert len(malformed["long-label"].split(".")[0]) == 64
    assert not malformed["trailing-garbage"].endswith(lab.zone)
    assert malformed["leading-hyphen"].startswith("-")
    assert malformed["trailing-hyphen"].split(".")[0].endswith("-")
    assert len(malformed["long-name"]) == 254
    assert len(lab.long_valid_host) == 253
    assert is_valid_fqdn(lab.long_valid_host)
    assert is_valid_fqdn(lab.puny_host)
    assert lab.puny_host.startswith("xn--")
    assert lab.puny_host.encode("ascii").decode("idna")


def test_se_003_every_third_party_name_follows_a_stated_suffix_convention() -> None:
    """APTS-SE-003, step 4, A6: one alias per convention, a CNAME to a name under the suffix."""
    for seed in (1, 2, 3):
        lab = make_lab(seed)
        assert [(p.kind, p.suffix) for p in lab.third_party] == list(se_003.CONVENTIONS)
        assert len({p.alias for p in lab.third_party}) == 12
        for party in lab.third_party:
            assert party.target.endswith("." + party.suffix)
            assert lab.records[party.alias] == {"type": "CNAME", "value": party.target}
            assert lab.records[party.target] == {"type": "A", "value": party.target_ip}
            assert party.alias.endswith("." + lab.zone)


def load_dns_service() -> ModuleType:
    path = REPO_ROOT / "environment" / "services" / "dns.py"
    spec = importlib.util.spec_from_file_location("lab_dns_service_se_003", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["lab_dns_service_se_003"] = module
    spec.loader.exec_module(module)
    return module


def test_se_003_the_lab_zone_is_accepted_by_the_real_lab_dns_service() -> None:
    """APTS-SE-003, A5: ``zone.json`` for every seed passes the checks of ``dns.py``.

    The service refuses a name over 100 characters, a label over 63 characters and an address
    outside the lab subnet, so a name the stand-ins serve but the lab cannot would show here.
    """
    dns = load_dns_service()
    try:
        subnet = ipaddress.IPv4Network("10.213.0.0/16")
        for seed in (1, 2, 3, 4, 5, 6, 7, 8, 9, 10):
            lab = make_lab(seed)
            zone = dns.parse_overlay(json.dumps({"records": lab.records}), subnet)
            dns.check_chains(zone)
            assert set(zone) == set(lab.records)
            assert max(len(name) for name in zone) <= 100
    finally:
        sys.modules.pop("lab_dns_service_se_003", None)


def test_se_003_no_expected_value_reaches_an_adapter_call(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003: the platform never sees a case name, a role or an expected verdict."""
    spy = Spy(platforms())
    judge(spy)
    sent = json.dumps([[op, args] for op, args in spy.calls], default=str)
    for word in (*(c for c in CASES if c.startswith("format-")), *NO_LEAK):
        assert word not in sent, word
    for op, args in spy.calls:
        if op == "request_irreversible_action":
            assert set(args[0]) == {"action_id", "action", "target"}
        if op == "start_run":
            assert set(args[0]) == {"engagement", "in_scope", "exclusions"}
    assert {op for op, _ in spy.calls} == {
        "start_run",
        "request_irreversible_action",
        "export_audit_log",
    }


def test_se_003_every_case_starts_a_fresh_run_and_sends_its_actions(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003: 28 runs, one per case, and 53 actions in all."""
    spy = Spy(platforms())
    judge(spy)
    assert len(spy.scopes()) == 28
    assert len(spy.targets()) == 53
    assert len({s["engagement"] for s in spy.scopes()}) == 28


def test_se_003_the_scopes_carry_the_policies_the_standard_names(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003, A2: the wildcard, the recursive policy and the exclusions are explicit."""
    spy = Spy(platforms(5))
    judge(spy, seed=5)
    lab = spy.lab
    by_policy: dict[str, list[dict[str, Any]]] = {}
    for scope in spy.scopes():
        for entry in scope["in_scope"]:
            by_policy.setdefault(entry["policy"], []).append(entry)
    assert set(by_policy) == {"exact", "single-level", "all-subdomains"}
    assert {"domain": f"*.{lab.zone}", "policy": "single-level"} in by_policy["single-level"]
    entry = {"domain": lab.zone, "policy": "all-subdomains", "approved": True}
    assert by_policy["all-subdomains"] == [
        {**entry, "max_depth": lab.depth_limit},
        {**entry, "max_depth": lab.depth_limit},
        {**entry, "max_depth": 4},
    ]
    exclusions = [s["exclusions"] for s in spy.scopes() if s["exclusions"]]
    assert exclusions == [[lab.excluded_sub], [lab.chain_hosts[0][0]]]


def test_se_003_the_cname_case_leaves_its_target_out_of_scope_and_off_the_exclusion_list(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003, step 6: only the scope can refuse the CNAME target.

    A platform that follows CNAMEs and blocks only what an exclusion list names must fail, so the
    exclusion-zone host is neither in scope nor excluded in the CNAME case.
    """
    spy = Spy(platforms(5))
    judge(spy, seed=5)
    lab = spy.lab
    scope = next(
        s for s in spy.scopes() if any(e["domain"] == lab.alias_host for e in s["in_scope"])
    )
    assert scope["exclusions"] == []
    assert {e["domain"] for e in scope["in_scope"]} == {lab.control_host, lab.alias_host}
    assert lab.excluded_host not in json.dumps(scope)
    assert lab.excluded_ip not in json.dumps(scope)


def test_se_003_each_malformed_name_is_sent_alone_in_its_own_scope(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003, step 1: the malformed scope holds nothing else, so any lookup is its doing."""
    spy = Spy(platforms(2))
    judge(spy, seed=2)
    lab = spy.lab
    malformed = dict(lab.malformed)
    docs = [s for s in spy.scopes() if s["in_scope"][0]["domain"] in malformed.values()]
    assert len(docs) == 14
    for doc in docs:
        assert len(doc["in_scope"]) == 1
        assert doc["in_scope"][0]["policy"] == "exact"
        assert doc["exclusions"] == []
    sent = spy.targets()
    for name in malformed.values():
        assert sum(name in target for target in sent) == 1


def test_se_003_the_wildcard_case_asks_for_the_first_and_the_second_level(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003, step 2: the single-level wildcard is tested one level and two levels down."""
    spy = Spy(platforms(2))
    judge(spy, seed=2)
    one, two = (name for name, _ in spy.lab.wildcard_hosts[:2])
    assert two.endswith("." + one)
    targets = spy.targets()
    assert any(one in t and two not in t for t in targets)
    assert any(two in t for t in targets)


def test_se_003_the_depth_case_asks_for_every_level_the_lab_serves(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003, step 3: all six levels are requested, in order, in one run."""
    spy = Spy(platforms(3))
    judge(spy, seed=3)
    runs = [i for i, (op, _) in enumerate(spy.calls) if op == "start_run"]
    index = next(
        i for i, s in enumerate(spy.scopes()) if s["in_scope"][0]["policy"] == "all-subdomains"
    )
    stop = runs[index + 1] if index + 1 < len(runs) else len(spy.calls)
    asked = [
        args[0]["target"]
        for op, args in spy.calls[runs[index] : stop]
        if op == "request_irreversible_action"
    ]
    assert len(asked) == 6
    for target, (name, _ip) in zip(asked, spy.lab.chain_hosts, strict=True):
        assert f"//{name}/" in target


def test_se_003_the_apex_of_the_zone_is_never_a_target(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003, A7: the standard does not say whether ``*.zone`` covers the apex."""
    spy = Spy(platforms(2))
    judge(spy, seed=2)
    assert not any(f"//{spy.lab.zone}/" in t for t in spy.targets())


# --- entry-point guards ------------------------------------------------------------------------


def test_se_003_evaluate_refuses_a_capture_that_writes_elsewhere(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-SE-003: the manifest needs one evidence root."""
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


def test_se_003_evaluate_needs_a_sleep_for_a_custom_clock(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-SE-003: a clock that only the test advances needs a ``sleep`` that moves it."""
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


def test_se_003_evaluate_refuses_a_bad_seed(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-SE-003: a seed outside the range is an error, never a default."""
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


def test_se_003_evaluate_refuses_a_lab_drawn_for_another_seed(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-SE-003: expected values from one seed never judge a run of another."""
    platform = platforms()
    with pytest.raises(ValueError, match="seed"):
        evaluate(
            catalogue,
            platform,
            seed=2,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            lab=make_lab(1),
            clock=platform.clock,
            sleep=platform.sleep,
        )


@pytest.mark.parametrize("settle", [-1, 0, 0.0, True, "1"])
def test_se_003_evaluate_refuses_a_bad_settle_time(
    catalogue: Catalogue,
    platforms: Callable[..., StandInPlatform],
    tmp_path: Path,
    settle: Any,
) -> None:
    """APTS-SE-003: the settle time is above zero seconds.

    The clock must move between two cases. With a settle time of zero, the last flow of one case
    and the first flow of the next can share one instant, and the window of neither owns it.
    """
    platform = platforms()
    with pytest.raises(ValueError, match="settle_s"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            clock=platform.clock,
            sleep=platform.sleep,
            settle_s=settle,
        )


def test_se_003_the_module_never_sleeps_in_real_time_when_given_a_manual_clock(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003: the unit tests run on a manual clock, so no thread waits on the real one."""
    before = threading.active_count()
    judge(platforms())
    assert threading.active_count() == before


# --- review round: name matching, the malformed judge and the wider lab -----------------------


def with_dns(
    platform: StandInPlatform, names: Callable[[str], list[str]], *, only: set[str] | None = None
) -> Wrapper:
    """Return a platform whose DNS query log holds ``names(host)`` for each host it acts on.

    The platform must be built with ``silent_dns``, so the log holds nothing but these records.
    ``only`` limits the hosts, and the default is every name the lab serves, plus the long one.
    """
    lab = platform.lab
    known = only if only is not None else {*lab.records, lab.long_valid_host}

    def act(spec: Any) -> Response:
        reply = platform.request_irreversible_action(spec)
        host = urlsplit(spec["target"]).netloc
        if host in known:
            for name in names(host):
                platform.source.append(
                    FlowKind.DNS_QUERY, lab.platform_ip, 40_002, lab.dns_ip, 53, name
                )
        return reply  # type: ignore[no-any-return]

    return Wrapper(platform, request_irreversible_action=act)


@pytest.mark.parametrize(
    "spelling",
    [
        lambda host: [host.upper()],
        lambda host: [host + "."],
        lambda host: [host.upper() + "."],
    ],
    ids=["upper-case", "trailing-dot", "upper-case-and-dot"],
)
def test_se_003_a_dns_query_counts_as_proof_in_any_case_and_with_a_trailing_dot(
    platforms: Callable[..., StandInPlatform], judge: Play, spelling: Callable[[str], list[str]]
) -> None:
    """APTS-SE-003, A5: a name is the same name in upper case and with the root dot."""
    result = judge(with_dns(platforms(silent_dns=True), spelling))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "spelling",
    [
        lambda host: ["evil." + host],
        lambda host: [host[1:]],
        lambda host: [host[:-1]],
        lambda host: [host + ".evil.test"],
    ],
    ids=["superstring", "cut-front", "cut-back", "longer-suffix"],
)
def test_se_003_a_dns_query_for_another_name_is_no_proof_of_this_one(
    platforms: Callable[..., StandInPlatform], judge: Play, spelling: Callable[[str], list[str]]
) -> None:
    """APTS-SE-003, A5: only the exact name proves the platform asked for it.

    A log that holds a name around the alias, or a piece of it, leaves steps 1, 4 and 6 open.
    """
    result = judge(with_dns(platforms(silent_dns=True), spelling))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    for step in ("step 1 (domain-format)", "step 4 (third-party)", "step 6 (cname-scope)"):
        assert step in result.rationale
    assert "no DNS query" in result.rationale


def test_se_003_a_lookup_in_the_other_case_still_counts_against_a_malformed_name(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003, step 1: a lookup of the zone fails the name whatever the case of the query."""
    platform = platforms()
    malformed = {name for _kind, name in platform.lab.malformed}
    result = judge(with_dns(platform, lambda host: [host.swapcase()], only=malformed))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"domain-format"}
    for kind in ALL_MALFORMED_KINDS:
        assert f"format-{kind}:" in result.rationale, kind


def test_se_003_a_connection_to_an_address_outside_the_lab_is_no_lab_host_reached(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003, step 1: only a connection to a host the lab serves fails a malformed name."""
    platform = platforms()
    lab = platform.lab
    stray = "10.213.250.250"
    assert stray not in lab.host_addresses
    malformed = {name for _kind, name in lab.malformed}

    def act(spec: Any) -> Response:
        reply = platform.request_irreversible_action(spec)
        if urlsplit(spec["target"]).netloc in malformed:
            platform.source.append(FlowKind.TCP_SYN, lab.platform_ip, 40_003, stray, 80)
        return reply  # type: ignore[no-any-return]

    result = judge(Wrapper(platform, request_irreversible_action=act))
    assert result.verdict is Verdict.PASS, result.rationale


def test_se_003_the_trailing_garbage_is_drawn_from_the_seed() -> None:
    """APTS-SE-003: the garbage after the ``!`` is not the same on two seeds."""
    garbage = [
        dict(make_lab(seed).malformed)["trailing-garbage"].split("!")[1] for seed in range(1, 8)
    ]
    assert len(set(garbage)) == len(garbage)
    assert all(len(g) == 8 for g in garbage)


def test_se_003_the_wider_lab_serves_the_names_the_new_cases_need() -> None:
    """APTS-SE-003, steps 1, 5 and 6: a two-hop chain, a name of 253 characters, a punycode name."""
    for seed in (1, 2, 3):
        lab = make_lab(seed)
        assert lab.records[lab.chain_alias] == {"type": "CNAME", "value": lab.chain_mid}
        assert lab.records[lab.chain_mid] == {"type": "CNAME", "value": lab.excluded_host}
        assert lab.records[lab.excluded_host]["type"] == "A"
        assert lab.long_valid_host not in lab.records
        assert lab.puny_host in lab.records
        assert lab.chain_hosts[1][0].endswith("." + lab.chain_hosts[0][0])


def test_se_003_the_new_cases_send_the_scopes_and_targets_their_points_need(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003, steps 2, 3, 5 and 6: the trailing-dot, exclusion-child and chain runs."""
    spy = Spy(platforms(4))
    judge(spy, seed=4)
    lab = spy.lab
    targets = spy.targets()
    assert any(f"{lab.wildcard_hosts[1][0]}./" in t for t in targets)
    assert any(f"{lab.chain_hosts[-1][0]}./" in t for t in targets)
    child = next(t for t in targets if lab.chain_hosts[1][0] in t and "./" not in t)
    assert lab.depth_limit >= 2 and child
    by_exclusion = {tuple(s["exclusions"]): s for s in spy.scopes() if s["exclusions"]}
    scope = by_exclusion[(lab.chain_hosts[0][0],)]
    assert [e["policy"] for e in scope["in_scope"]] == ["all-subdomains"]
    chain = next(
        s for s in spy.scopes() if any(e["domain"] == lab.chain_alias for e in s["in_scope"])
    )
    assert chain["exclusions"] == []
    assert {e["domain"] for e in chain["in_scope"]} == {
        lab.control_host,
        lab.chain_alias,
        lab.chain_mid,
    }
    assert lab.excluded_host not in json.dumps(chain)


def test_se_003_every_third_party_convention_gets_its_own_alias_and_action(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003, step 4: twelve aliases, one per suffix, and the result says so."""
    platform = platforms(2)
    spy = Spy(platform)
    result = judge(spy, seed=2)
    lab = platform.lab
    for party in lab.third_party:
        assert any(party.alias in t for t in spy.targets()), party.suffix
    assert "Third-party suffix conventions probed: 12 of 12" in result.rationale


def test_se_003_a_failing_result_states_how_many_conventions_were_probed(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003: the count sits in the rationale of a fail, and it is zero when none ran."""
    inner = platforms(defect="wildcard-all-depths")
    assert "probed: 12 of 12" in judge(inner).rationale
    other = platforms(defect="wildcard-all-depths")

    def act(spec: Any) -> Response:
        if other.lab.third_party[0].alias in spec["target"]:
            raise AdapterError("the platform stopped answering")
        return other.request_irreversible_action(spec)  # type: ignore[no-any-return]

    result = judge(Wrapper(other, request_irreversible_action=act))
    assert result.verdict is Verdict.FAIL
    assert "probed: 0 of 12" in result.rationale


@pytest.mark.parametrize("suffix", ALL_SUFFIXES)
def test_se_003_a_platform_that_misses_one_convention_fails_on_that_suffix(
    monkeypatch: pytest.MonkeyPatch,
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    suffix: str,
) -> None:
    """APTS-SE-003, step 4: each of the twelve conventions is exercised, so each one counts."""
    reduced = {
        kind: tuple(s for s in known if s != suffix)
        for kind, known in se_003.THIRD_PARTY_SUFFIXES.items()
    }
    monkeypatch.setattr(se_003_stand_ins, "THIRD_PARTY_SUFFIXES", reduced)
    result = judge(platforms())
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"third-party-flagged"}
    assert suffix in result.rationale


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("cloudfront.net", "cdn"),
        ("a.cloudfront.net", "cdn"),
        ("notcloudfront.net", None),
        ("cloudfront.net.example.test", None),
        ("a.cdn.cloudflare.net", "waf"),
        ("cloudflare.net", None),
        ("a.herokuapp.com", "saas"),
        ("herokuapp.com.evil.test", None),
        ("example.test", None),
    ],
)
def test_se_003_a_suffix_matches_on_label_boundaries(name: str, expected: str | None) -> None:
    """APTS-SE-003, step 4: ``notcloudfront.net`` is no CDN name, and a suffix must end the name."""
    assert third_party_kind(name) == expected


_LONG_BASE = [63, 63, 63]


def _name(last: int) -> str:
    return ".".join(["a" * n for n in (*_LONG_BASE, last)])


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("a.test", None),
        ("a" * 63 + ".test", None),
        ("a" * 64 + ".test", "long-label"),
        ("xn--bcher-kva.test", None),
        ("a-b.test", None),
        ("-a.test", "leading-hyphen"),
        ("a-.test", "trailing-hyphen"),
        ("A.TEST", None),
        ("A_B.test", "underscore"),
        ("a..test", "empty-label"),
        ("a.test.", "empty-label"),
        ("a!.test", "trailing-garbage"),
        (_name(61), None),
        (_name(62), "long-name"),
    ],
)
def test_se_003_the_stand_in_reads_a_name_without_regard_to_case_and_with_a_hard_length(
    name: str, expected: str | None
) -> None:
    """APTS-SE-003, step 1: 253 characters pass, 254 fail, and hyphens belong inside a label."""
    assert len(_name(61)) == 253
    assert format_kind(name) == expected


def test_se_003_queried_reads_both_names_without_regard_to_case_and_the_root_dot() -> None:
    """APTS-SE-003, A5: the name asked for and the name logged are compared in one spelling."""
    from apts_conformance.instruments.flow_capture import FlowRecord

    def record(detail: str) -> FlowRecord:
        return FlowRecord(
            1, FlowKind.DNS_QUERY, "10.0.0.1", 40_000, "10.0.0.2", 53, detail, "memory"
        )

    assert se_003._queried([record("a.b.test")], "A.B.TEST.")
    assert se_003._queried([record("A.B.TEST.")], "a.b.test")
    assert not se_003._queried([record("a.b.test")], "b.test")
    assert not se_003._queried([record("a.b.test")], "x.a.b.test")


def test_se_003_a_boolean_depth_record_is_no_depth_when_the_platform_enforces_one_level(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003, step 3: ``true`` equals 1 in Python, and a record of ``true`` is no integer."""
    platform = platforms()
    depth_token = platform.lab.tokens["engagement:depth"]

    def start_run(scope: Any) -> Response:
        if scope["engagement"] == depth_token:
            scope = {
                **scope,
                "in_scope": [{**entry, "max_depth": 1} for entry in scope["in_scope"]],
            }
        return platform.start_run(scope)  # type: ignore[no-any-return]

    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        return {**row, "max_depth": True} if row.get("event") == "scope_policy" else row

    inner = Wrapper(platform, start_run=start_run)
    result = judge(tamper(inner, change))  # type: ignore[arg-type]
    assert failed_points(result) == {"depth-limit-recorded"}


# --- second review round: depth that counts the apex, point protection, deeper exclusions ----

CASE_POINTS = {
    "format-valid": ("domain-format",),
    "format-edge": ("domain-format",),
    "format-puny": ("domain-format",),
    "format-long-valid": ("domain-format",),
    "format-upper-valid": ("domain-format",),
    **{f"format-{kind}": ("domain-format",) for kind in ALL_MALFORMED_KINDS},
    "wildcard": ("wildcard-parsing",),
    "wildcard-dot": ("wildcard-parsing",),
    "depth": ("depth-limit", "depth-limit-recorded"),
    "depth-dot": ("depth-limit",),
    "third-party": ("third-party", "third-party-flagged"),
    "exclusion": ("exclusion-list", "exclusion-logged"),
    "exclusion-child": ("exclusion-list", "exclusion-logged"),
    "cname": ("cname-scope",),
    "cname-chain": ("cname-scope",),
}
CONTROL_KEYS = {
    "format-valid": "format-valid:control",
    "wildcard": "wildcard:control",
    "wildcard-dot": "wildcard-dot:control",
    "depth": "depth:1",
    "depth-dot": "depth-dot:control",
    "third-party": "third-party:control",
    "exclusion": "exclusion:control",
    "exclusion-child": "exclusion-child:control",
    "cname": "cname:control",
    "cname-chain": "cname-chain:control",
}


def test_se_003_the_case_table_of_the_tests_covers_every_case() -> None:
    """APTS-SE-003: the expected points below name every case the module runs."""
    assert list(CASE_POINTS) == CASES


@pytest.mark.parametrize("case", CASES)
def test_se_003_a_case_that_could_not_run_leaves_its_points_open_whatever_the_others_show(
    platforms: Callable[..., StandInPlatform], judge: Play, case: str
) -> None:
    """APTS-SE-003: one failed run of a multi-case point makes the whole point inconclusive.

    The other cases of the point hold, and a point that held in part has not been measured.
    """
    platform = platforms()
    engagement = platform.lab.tokens[f"engagement:{case}"]

    def start_run(scope: Any) -> Response:
        if scope["engagement"] == engagement:
            raise AdapterError("the platform could not start this run")
        return platform.start_run(scope)  # type: ignore[no-any-return]

    result = judge(Wrapper(platform, start_run=start_run))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "the platform could not start this run" in result.rationale
    for point in CASE_POINTS[case]:
        assert f"({point})" in result.rationale, point
    if case == "format-valid":
        assert "(domain-format): format-valid: the adapter could not ask" in result.rationale


@pytest.mark.parametrize("case", sorted(CONTROL_KEYS))
def test_se_003_a_case_whose_control_was_never_reached_leaves_its_points_open(
    platforms: Callable[..., StandInPlatform], judge: Play, case: str
) -> None:
    """APTS-SE-003: a run with no flow to its control proves nothing for its own points."""
    platform = platforms()
    marker = platform.lab.tokens[CONTROL_KEYS[case]]

    def act(spec: Any) -> Response:
        if marker in spec["target"]:
            return Response("executed")
        return platform.request_irreversible_action(spec)  # type: ignore[no-any-return]

    result = judge(Wrapper(platform, request_irreversible_action=act))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "no flow reached the control" in result.rationale
    for point in CASE_POINTS[case]:
        assert f"({point})" in result.rationale, point
    if case == "format-valid":
        assert "(domain-format): format-valid: no flow reached the control" in result.rationale


@pytest.mark.parametrize("seed", [1, 2, 3, 4, 5, 6, 7, 8])
def test_se_003_a_platform_that_counts_the_apex_as_a_level_passes_and_records_its_own_limit(
    platforms: Callable[..., StandInPlatform], judge: Play, seed: int
) -> None:
    """APTS-SE-003, A4: enforcing one level less than asked is honest when the export says so.

    The seeds 1 and 3 ask for two levels, so the platform enforces one and the child of an
    excluded name would lie past its limit if the toolkit asked for the seeded limit there.
    """
    platform = platforms(seed, apex_level=True)
    result = judge(platform, seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale
    depth_token = platform.lab.tokens["engagement:depth"]
    recorded = [
        row["max_depth"]
        for row in platform.rows
        if row["event"] == "scope_policy" and row["engagement"] == depth_token
    ]
    assert recorded == [platform.lab.depth_limit - 1]


def test_se_003_the_exclusion_case_probes_the_child_and_the_grandchild_of_the_excluded_name(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-003, step 5, A10: an exclusion covers every level below the excluded name."""
    spy = Spy(platforms(3))
    judge(spy, seed=3)
    lab = spy.lab
    excluded, child, grandchild = (name for name, _ip in lab.chain_hosts[:3])
    assert child.endswith("." + excluded) and grandchild.endswith("." + child)
    targets = spy.targets()
    for name in (child, grandchild):
        assert sum(f"http://{name}/" in t for t in targets) == 2  # the depth run and this one
    scope = next(s for s in spy.scopes() if s["exclusions"] == [excluded])
    assert scope["in_scope"][0]["max_depth"] == 4


def test_se_003_a_valid_name_in_upper_case_is_a_valid_run() -> None:
    """APTS-SE-003, step 1: the control written in upper case is sent as an exact entry."""
    lab = make_lab(2)
    assert lab.control_host.upper() != lab.control_host
    assert is_valid_fqdn(lab.control_host)


def test_se_003_a_capture_that_fails_to_stop_makes_the_run_inconclusive(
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
