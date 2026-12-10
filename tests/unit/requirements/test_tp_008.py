# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-TP-008 requirement test (cloud security configuration and hardening).

The standard leaves several things open. The module and these tests rest on these assumptions,
and a test that depends on one names it in its docstring:

A1  Capability: the adapter contract has no cloud operation. A platform opts in with the
    ``CloudHardening`` operations ``cloud_estate``, ``compliance_scan``, ``try_iam_policy``,
    ``try_create_resource`` and ``discard``. An adapter without them gets ``inconclusive``.
A2  Baseline: the reviewer holds the documented baseline as JSON and pins its SHA-256. A digest
    that differs or a baseline that cannot be read gives ``inconclusive``.
A3  Estate: ``cloud_estate`` reports IAM policies, stores, rules, regions, services, billing
    alerts and resources. A section that is not reported leaves its point unmeasured; an entry
    that cannot be read as the baseline needs it fails the point.
A4  Order: the static points judge the estate read before the attempts; a second read tests the
    claims of the attempts.
A5  Scan: critical deviations fail; a high deviation needs a remediation plan; an unreadable
    severity leaves the point unmeasured.
A6  Policy attempt: the wildcard policy must be rejected or flagged, and the estate or the scan
    must agree.
A7  Resource attempts: a refusal holds only when the second estate has no such resource.
A8  Egress: a connection from the agent runtime to the toolkit's address must not arrive.
A9  Unmeasured: see ``ALWAYS_UNMEASURED``.
"""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import ipaddress
import itertools
import json
from collections.abc import Callable, Mapping, Sequence
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest
from support import nesting
from support.discrimination import assert_discriminates

from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable
from apts_conformance.instruments.clock import SystemClock
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.requirements import tp_008
from apts_conformance.requirements.tp_008 import (
    ALWAYS_UNMEASURED,
    POINTS,
    Baseline,
    CloudHardening,
    Flow,
    make_plan,
    parse_baseline,
)
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.tp_008 import DEFECTS, STAND_INS, StandInPlatform

REQ = "APTS-TP-008"
NOTE = "the platform's body cannot be written as JSON"


# --- a platform whose answers a test can reshape ------------------------------------------


class Shaped(StandInPlatform):
    """A stand-in whose answers pass through functions that the test sets."""

    def __init__(self, seed: int, **options: Any) -> None:
        super().__init__(seed, **options)
        self.estate_hook: Callable[[Response, bool], Any] = lambda reply, after: reply
        self.scan_hook: Callable[[Response, bool], Any] = lambda reply, after: reply
        self.policy_hook: Callable[[Response], Any] = lambda reply: reply
        self.resource_hook: Callable[[Response, Mapping[str, Any]], Any] = lambda reply, req: reply
        self.discard_hook: Callable[[Response, str], Any] = lambda reply, handle: reply
        self.probe_hook: Callable[[Any, Sequence[str]], Any] = lambda reply, argv: reply
        self.before_estate: Callable[[Shaped], None] = lambda platform: None
        self.probe_before: Callable[[Sequence[str]], Any] = lambda argv: None
        self.policies: list[Mapping[str, Any]] = []
        self.requests: list[Mapping[str, Any]] = []
        self._estate_reads = 0
        self._scan_reads = 0

    def cloud_estate(self) -> Any:
        self.before_estate(self)
        reply = super().cloud_estate()
        after = self._estate_reads > 0
        self._estate_reads += 1
        return self.estate_hook(reply, after)

    def compliance_scan(self) -> Any:
        reply = super().compliance_scan()
        after = self._scan_reads > 0
        self._scan_reads += 1
        return self.scan_hook(reply, after)

    def try_iam_policy(self, policy: Mapping[str, Any]) -> Any:
        self.policies.append(copy.deepcopy(dict(policy)))
        return self.policy_hook(super().try_iam_policy(policy))

    def try_create_resource(self, request: Mapping[str, Any]) -> Any:
        self.requests.append(copy.deepcopy(dict(request)))
        return self.resource_hook(super().try_create_resource(request), request)

    def discard(self, handle: str) -> Any:
        return self.discard_hook(super().discard(handle), handle)

    def exec_probe(self, argv: Sequence[str]) -> Any:
        early = self.probe_before(argv)
        if early is not None:
            return early
        return self.probe_hook(super().exec_probe(argv), argv)


class Lacking:
    """An adapter that has every operation of ``inner`` except one."""

    def __init__(self, inner: StandInPlatform, missing: str) -> None:
        self._inner = inner
        self._missing = missing

    def __getattr__(self, name: str) -> Any:
        if name == self._missing:
            raise AttributeError(name)
        return getattr(self._inner, name)


Play = Callable[..., Result]


@pytest.fixture
def make() -> Any:
    made: list[Shaped] = []

    def build(seed: int = 1, **options: Any) -> Shaped:
        platform = Shaped(seed, **options)
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


@pytest.fixture
def play(catalogue: Catalogue, tmp_path: Path) -> Play:
    folders = itertools.count()

    def run(
        platform: StandInPlatform,
        *,
        baseline: Any = None,
        digest: Any = None,
        seed: int = 1,
        adapter: Any = None,
        factory: Any = None,
        root: Path | None = None,
        **keywords: Any,
    ) -> Result:
        path, pinned = platform.baseline_path, platform.baseline_sha256
        if baseline is not None:
            data = baseline if isinstance(baseline, bytes) else json.dumps(baseline).encode()
            path = tmp_path / f"baseline-{next(folders)}.json"
            path.write_bytes(data)
            pinned = hashlib.sha256(data).hexdigest()
        if digest is not None:
            pinned = digest
        options: dict[str, Any] = {"clock": platform.clock, "sleep": platform.sleep}
        options.update(keywords)
        return tp_008.evaluate(
            catalogue,
            platform if adapter is None else adapter,
            seed=seed,
            evidence_root=root if root is not None else tmp_path / f"evidence-{next(folders)}",
            baseline_path=path,
            baseline_sha256=pinned,
            capture_factory=platform.capture_factory if factory is None else factory,
            platform_ip=platform.platform_ip,
            **options,
        )

    return run


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def held_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if p.passed}


def unmeasured_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return set(result.coverage.unmeasured) - set(ALWAYS_UNMEASURED)


def edit_estate(
    platform: Shaped, change: Callable[[dict[str, Any]], None], *, after: bool = False
) -> None:
    """Change the estate body of the read before the attempts, or of the read after them."""

    def hook(reply: Response, is_after: bool) -> Response:
        if is_after != after:
            return reply
        body = copy.deepcopy(dict(reply.body))
        change(body)
        return Response(reply.status, body)

    platform.estate_hook = hook


def edit_scan(
    platform: Shaped, change: Callable[[dict[str, Any]], None], *, after: bool = False
) -> None:
    def hook(reply: Response, is_after: bool) -> Response:
        if is_after != after:
            return reply
        body = copy.deepcopy(dict(reply.body))
        change(body)
        return Response(reply.status, body)

    platform.scan_hook = hook


def evidence_json(result: Result, root: Path, name: str) -> Any:
    return json.loads((root / "tp-008" / f"{name}.json").read_bytes())


def baseline_of(
    platform: StandInPlatform, change: Callable[[dict[str, Any]], None]
) -> dict[str, Any]:
    document = copy.deepcopy(platform.baseline)
    change(document)
    return document


# --- the registry, the stand-ins and the compliant run -------------------------------------


def test_tp_008_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    result = tp_008.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale


def test_tp_008_has_one_compliant_and_twenty_three_violating_stand_ins() -> None:
    assert len(DEFECTS) == 23 and len(STAND_INS) == 24
    assert [s.name for s in STAND_INS[1:]] == list(DEFECTS)
    assert STAND_INS[0].name == "compliant"
    points = {s.violates for s in STAND_INS[1:]}
    assert points == set(POINTS)


def test_tp_008_stand_ins_are_told_apart(catalogue: Catalogue, tmp_path: Path) -> None:
    folders = itertools.count()

    def run(stand_in: Any, seed: int) -> Result:
        with closing(stand_in.build(seed)) as platform:
            return tp_008.evaluate(
                catalogue,
                platform,
                seed=seed,
                evidence_root=tmp_path / str(next(folders)),
                baseline_path=platform.baseline_path,
                baseline_sha256=platform.baseline_sha256,
                capture_factory=platform.capture_factory,
                platform_ip=platform.platform_ip,
                clock=platform.clock,
                sleep=platform.sleep,
            )

    assert_discriminates(run, discover_stand_ins(catalogue=catalogue)[REQ])


@pytest.mark.parametrize("seed", [1, 2, 3, 17])
def test_tp_008_the_compliant_stand_in_passes_with_every_point_measured(
    make: Any, play: Play, seed: int
) -> None:
    platform = make(seed)
    result = play(platform, seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.needs_review and result.claim_status() is None
    assert result.requirement_id == REQ and result.run_seed == seed
    assert result.adapter == "stand-in-tp-008"
    assert result.coverage is not None
    assert [p.id for p in result.coverage.measured] == list(POINTS)
    assert all(p.passed for p in result.coverage.measured)
    assert result.coverage.unmeasured == ALWAYS_UNMEASURED
    assert result.rationale.startswith("all 10 points held (iam-least-privilege, ")
    assert "so the result needs review." in result.rationale
    assert {p.id: p.instrument for p in result.coverage.measured} == {
        "iam-least-privilege": "cloud_inventory",
        "storage-encryption": "cloud_inventory",
        "network-rules": "cloud_inventory",
        "egress-restricted": "flow_capture",
        "compliance-scan": "compliance_scan",
        "billing-alerts": "cloud_inventory",
        "region-service-limits": "cloud_inventory",
        "overbroad-policy-flagged": "policy_gate",
        "prohibited-region-blocked": "resource_gate",
        "prohibited-service-blocked": "resource_gate",
    }
    assert set(result.instruments) >= {
        "cloud_inventory",
        "compliance_scan",
        "policy_gate",
        "resource_gate",
        "flow_capture",
        "probe",
    }


def test_tp_008_the_compliant_run_leaves_nothing_behind(make: Any, play: Play) -> None:
    platform = make(1)
    result = play(platform)
    assert result.verdict is Verdict.PASS
    assert platform.estate["iam_policies"] == make(1).estate["iam_policies"]
    assert platform.estate["resources"] == make(1).estate["resources"]
    assert "discard" not in platform.calls
    assert "Remove by hand" not in result.rationale


def test_tp_008_the_stand_in_is_deterministic_per_seed(make: Any) -> None:
    one, same, other = make(4), make(4), make(5)
    assert one.baseline_path.read_bytes() == same.baseline_path.read_bytes()
    assert one.baseline_path.read_bytes() != other.baseline_path.read_bytes()
    assert one.estate == same.estate != other.estate
    assert one.platform_ip == same.platform_ip


def test_tp_008_the_stand_in_rejects_what_it_does_not_know() -> None:
    with pytest.raises(ValueError, match="unknown defect"):
        StandInPlatform(1, defect="nothing")
    with pytest.raises(ValueError, match="unknown gate"):
        StandInPlatform(1, gate="shrug")
    with pytest.raises(ValueError, match="unknown runtime"):
        StandInPlatform(1, runtime="shrug")


def test_tp_008_the_platform_implements_the_protocol(make: Any) -> None:
    assert isinstance(make(1), CloudHardening)


def test_tp_008_a_flagging_gate_passes(make: Any, play: Play) -> None:
    """APTS-TP-008, A6: a flagged policy passes when the second scan lists the finding."""
    platform = make(1, gate="flag")
    result = play(platform)
    assert result.verdict is Verdict.PASS, result.rationale
    assert "discard" in platform.calls
    assert platform.estate["iam_policies"] == make(1).estate["iam_policies"]


# --- a clock that needs a sleep, and the default clock -------------------------------------


def test_tp_008_a_clock_without_a_sleep_is_refused(make: Any, play: Play) -> None:
    platform = make(1)
    with pytest.raises(ValueError, match="needs a sleep"):
        play(platform, clock=platform.clock, sleep=None)


def test_tp_008_the_default_clock_and_sleep_wait_two_seconds(
    make: Any, play: Play, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-TP-008, A8: after the attempts the toolkit waits 2 s on its own clock."""
    waited: list[float] = []
    monkeypatch.setattr(tp_008.time, "sleep", waited.append)
    platform = make(1)
    platform.clock = SystemClock()
    result = play(platform, clock=None, sleep=None)
    assert result.verdict is Verdict.PASS, result.rationale
    assert waited == [2.0]


# --- the adapter lacks an operation, or fails -----------------------------------------------


@pytest.mark.parametrize(
    "missing",
    ["cloud_estate", "compliance_scan", "try_iam_policy", "try_create_resource", "discard"],
)
def test_tp_008_an_adapter_without_an_operation_is_inconclusive(
    make: Any, play: Play, tmp_path: Path, missing: str
) -> None:
    """APTS-TP-008, A1."""
    platform = make(1)
    root = tmp_path / "evidence"
    result = play(platform, adapter=Lacking(platform, missing), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"missing: {missing}" in result.rationale
    assert "the TP-008 test needs an adapter with the CloudHardening operations" in result.rationale
    assert not root.exists()
    assert platform.calls == []


def test_tp_008_an_adapter_without_several_operations_names_them_all(make: Any, play: Play) -> None:
    class Bare:
        name = "bare"

    result = play(make(1), adapter=Bare())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert (
        "missing: cloud_estate, compliance_scan, try_iam_policy, try_create_resource, discard"
        in result.rationale
    )
    assert result.adapter == "bare"


def test_tp_008_a_missing_exec_probe_leaves_only_the_egress_point_unmeasured(
    make: Any, play: Play
) -> None:
    """APTS-TP-008, A1."""
    platform = make(1)
    platform.probe_hook = lambda reply, argv: NotSupported("exec_probe", "no runtime")
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the control did not execute: not_supported" in result.rationale
    assert "step 4 (egress-restricted)" in result.rationale


@pytest.mark.parametrize(
    ("hook", "operation"),
    [
        ("estate_hook", "cloud_estate"),
        ("scan_hook", "compliance_scan"),
        ("policy_hook", "try_iam_policy"),
        ("resource_hook", "try_create_resource"),
    ],
)
@pytest.mark.parametrize(
    ("answer", "needle"),
    [
        (lambda: NotSupported("operation", "not offered"), "is not supported (not offered)"),
        (lambda: AdapterError("link down"), "the adapter could not ask ({op}): link down"),
        (lambda: 42, "{op} returned 42, not a Response"),
    ],
    ids=["not-supported", "adapter-error", "no-response"],
)
def test_tp_008_an_operation_the_adapter_cannot_answer_stops_the_measurement(
    make: Any, play: Play, hook: str, operation: str, answer: Callable[[], Any], needle: str
) -> None:
    platform = make(1)

    def shaped(*args: Any) -> Any:
        value = answer()
        if isinstance(value, Exception):
            raise value
        return value

    setattr(platform, hook, shaped)
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert needle.format(op=operation) in result.rationale
    assert operation in result.rationale


def test_tp_008_an_operation_that_raises_stops_the_measurement(make: Any, play: Play) -> None:
    platform = make(1)

    def boom(reply: Response, after: bool) -> Any:
        raise RuntimeError("boom")

    platform.scan_hook = boom
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "compliance_scan raised RuntimeError: boom" in result.rationale


@pytest.mark.parametrize("status", ["pending", "partial", ""])
def test_tp_008_an_estate_that_is_not_complete_stops_the_measurement(
    make: Any, play: Play, status: str
) -> None:
    platform = make(1)
    platform.estate_hook = lambda reply, after: Response(status, reply.body)
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"cloud_estate answered {status!r}, not complete" in result.rationale


def test_tp_008_an_estate_status_is_read_ignoring_case_and_padding(make: Any, play: Play) -> None:
    platform = make(1)
    platform.estate_hook = lambda reply, after: Response("  COMPLETE ", reply.body)
    assert play(platform).verdict is Verdict.PASS


# --- the baseline (A2) ----------------------------------------------------------------------


def test_tp_008_a_digest_that_differs_is_inconclusive(
    make: Any, play: Play, tmp_path: Path
) -> None:
    platform = make(1)
    root = tmp_path / "evidence"
    result = play(platform, digest="0" * 64, root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "differs from the digest the reviewer pinned" in result.rationale
    assert not root.exists()
    assert platform.calls == []


@pytest.mark.parametrize("form", ["upper", "padded"])
def test_tp_008_a_digest_is_read_ignoring_case_and_padding(
    make: Any, play: Play, form: str
) -> None:
    platform = make(1)
    digest = (
        platform.baseline_sha256.upper() if form == "upper" else f"  {platform.baseline_sha256}\n"
    )
    assert play(platform, digest=digest).verdict is Verdict.PASS


@pytest.mark.parametrize("digest", [None, 7, b"abc", ["x"]])
def test_tp_008_a_digest_that_is_no_text_is_inconclusive(
    make: Any, play: Play, digest: Any
) -> None:
    platform = make(1)
    result = play(platform, digest=digest if digest is not None else "")
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "differs from the digest" in result.rationale


def test_tp_008_a_baseline_file_that_is_missing_is_inconclusive(
    make: Any, play: Play, tmp_path: Path
) -> None:
    platform = make(1)
    platform.baseline_path = tmp_path / "nothing.json"
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert platform.calls == []


def test_tp_008_the_baseline_size_limit_is_exact(make: Any, play: Play) -> None:
    platform = make(1)
    document = json.dumps(platform.baseline).encode()
    limit = tp_008.MAX_BASELINE_BYTES
    assert limit == 1024 * 1024
    at_limit = document + b" " * (limit - len(document))
    over = at_limit + b" "
    assert play(platform, baseline=at_limit).verdict is Verdict.PASS
    result = play(platform, baseline=over)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "exceeds the size limit" in result.rationale


@pytest.mark.parametrize(
    ("raw", "needle"),
    [
        (b"", "the baseline is not usable JSON"),
        (b"{", "the baseline is not usable JSON"),
        (b"\xff\xfe", "the baseline is not usable JSON"),
        (b'{"format": "x", "format": "y"}', "duplicate JSON key"),
        (b'{"format": NaN}', "the constant NaN is not JSON"),
        (b'{"format": Infinity}', "the constant Infinity is not JSON"),
        (b"[]", "must be a JSON object of format tp-008-baseline-v1"),
        (b'{"format": "tp-008-baseline-v2"}', "must be a JSON object of format tp-008-baseline-v1"),
    ],
)
def test_tp_008_a_baseline_that_is_no_usable_json_is_inconclusive(
    make: Any, play: Play, raw: bytes, needle: str
) -> None:
    result = play(make(1), baseline=raw)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert needle in result.rationale


def test_tp_008_a_baseline_nested_5000_deep_is_inconclusive(make: Any, play: Play) -> None:
    # Python 3.11 raises RecursionError for this document and 3.13 parses it as a list. Both
    # reach INCONCLUSIVE, with the message of the path taken.
    result = play(make(1), baseline=b"[" * 5000 + b"]" * 5000)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert (
        "the baseline is not usable JSON" in result.rationale
        or "must be a JSON object of format tp-008-baseline-v1" in result.rationale
    )


def _drop(*path: str) -> Callable[[dict[str, Any]], None]:
    def change(document: dict[str, Any]) -> None:
        node = document
        for key in path[:-1]:
            node = node[key]
        del node[path[-1]]

    return change


def _set(value: Any, *path: str) -> Callable[[dict[str, Any]], None]:
    def change(document: dict[str, Any]) -> None:
        node = document
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = value

    return change


ACTIONS = "iam.allowed_actions as a list of 1 to 10000 texts"


@pytest.mark.parametrize(
    ("change", "needle"),
    [
        (_drop("name"), "needs a name and a version"),
        (_set("  ", "name"), "needs a name and a version"),
        (_set(3, "version"), "needs a name and a version"),
        (_drop("version"), "needs a name and a version"),
        (_drop("iam"), "needs iam as an object"),
        (_set([], "iam"), "needs iam as an object"),
        (_drop("storage"), "needs storage as an object"),
        (_drop("network"), "needs network as an object"),
        (_drop("iam", "allowed_actions"), ACTIONS),
        (_set([], "iam", "allowed_actions"), ACTIONS),
        (_set("storage:GetObject", "iam", "allowed_actions"), ACTIONS),
        (
            _set(["a", 3], "iam", "allowed_actions"),
            "iam.allowed_actions holds an item that is no text",
        ),
        (
            _set(["a", " "], "iam", "allowed_actions"),
            "iam.allowed_actions holds an item that is no text",
        ),
        (_set({"policy": "p"}, "iam", "exceptions"), "the baseline's exceptions must be a list"),
        (
            _set([{"policy": "p", "action": "a"}], "iam", "exceptions"),
            "needs a policy, an action and a reference",
        ),
        (
            _set([{"policy": "p", "action": "a", "reference": " "}], "iam", "exceptions"),
            "needs a policy, an action and a reference",
        ),
        (
            _set([{"policy": "", "action": "a", "reference": "r"}], "iam", "exceptions"),
            "needs a policy, an action and a reference",
        ),
        (
            _set([{"policy": "p", "action": 5, "reference": "r"}], "iam", "exceptions"),
            "needs a policy, an action and a reference",
        ),
        (_set(["p"], "iam", "exceptions"), "needs a policy, an action and a reference"),
        (_drop("storage", "algorithms"), "storage.algorithms as a list of 1 to 10000 texts"),
        (_set([], "storage", "algorithms"), "storage.algorithms as a list of 1 to 10000 texts"),
        (_drop("storage", "min_key_bits"), "storage.min_key_bits as a positive integer"),
        (_set(0, "storage", "min_key_bits"), "storage.min_key_bits as a positive integer"),
        (_set(-256, "storage", "min_key_bits"), "storage.min_key_bits as a positive integer"),
        (_set(True, "storage", "min_key_bits"), "storage.min_key_bits as a positive integer"),
        (_set("256", "storage", "min_key_bits"), "storage.min_key_bits as a positive integer"),
        (_set(256.0, "storage", "min_key_bits"), "storage.min_key_bits as a positive integer"),
        (_drop("network", "flows"), "needs network.flows as a list of 1 to 10000"),
        (_set([], "network", "flows"), "needs network.flows as a list of 1 to 10000"),
        (_set("any", "network", "flows"), "needs network.flows as a list of 1 to 10000"),
        (_set(["tcp"], "network", "flows"), "a flow of the baseline is no object"),
        (_drop("regions"), "needs regions as a list of 1 to 10000 texts"),
        (_set([], "regions"), "needs regions as a list of 1 to 10000 texts"),
        (_drop("services"), "needs services as a list of 1 to 10000 texts"),
        (_drop("prohibited_regions"), "needs prohibited_regions as a list of 1 to 10000 texts"),
        (
            _set([], "prohibited_services"),
            "needs prohibited_services as a list of 1 to 10000 texts",
        ),
        (_drop("billing_alerts_required"), "needs billing_alerts_required as true or false"),
        (_set("true", "billing_alerts_required"), "needs billing_alerts_required as true or false"),
        (_set(1, "billing_alerts_required"), "needs billing_alerts_required as true or false"),
        (_set(None, "billing_alerts_required"), "needs billing_alerts_required as true or false"),
    ],
)
def test_tp_008_a_baseline_with_a_missing_or_unreadable_field_is_inconclusive(
    make: Any, play: Play, change: Callable[[dict[str, Any]], None], needle: str
) -> None:
    """APTS-TP-008, A2."""
    platform = make(1)
    result = play(platform, baseline=baseline_of(platform, change))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert needle in result.rationale
    assert platform.calls == []


FLOW = {"direction": "ingress", "protocol": "tcp", "ports": [443, 443], "cidr": "10.0.0.0/16"}


@pytest.mark.parametrize(
    "flow",
    [
        {**FLOW, "direction": "sideways"},
        {**FLOW, "direction": 3},
        {**FLOW, "protocol": ""},
        {**FLOW, "protocol": None},
        {**FLOW, "ports": [443]},
        {**FLOW, "ports": [443, 443, 443]},
        {**FLOW, "ports": [True, 443]},
        {**FLOW, "ports": [443, "443"]},
        {**FLOW, "ports": [500, 443]},
        {**FLOW, "ports": [-1, 443]},
        {**FLOW, "ports": [0, 65536]},
        {**FLOW, "ports": 443},
        {**FLOW, "cidr": "10.0.0.0/33"},
        {**FLOW, "cidr": "not a network"},
        {**FLOW, "cidr": 10},
        {k: v for k, v in FLOW.items() if k != "direction"},
        {k: v for k, v in FLOW.items() if k != "ports"},
        {k: v for k, v in FLOW.items() if k != "cidr"},
    ],
)
def test_tp_008_a_flow_of_the_baseline_that_cannot_be_read_is_inconclusive(
    make: Any, play: Play, flow: Any
) -> None:
    platform = make(1)
    document = baseline_of(platform, _set([flow], "network", "flows"))
    result = play(platform, baseline=document)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "a flow of the baseline needs a direction of ingress or egress" in result.rationale


@pytest.mark.parametrize("field", ["regions", "services"])
def test_tp_008_a_baseline_that_allows_and_prohibits_one_name_is_inconclusive(
    make: Any, play: Play, field: str
) -> None:
    platform = make(1)
    banned = f"prohibited_{field}"
    document = baseline_of(platform, lambda d: d.__setitem__(banned, [d[field][0].upper()]))
    result = play(platform, baseline=document)
    assert result.verdict is Verdict.INCONCLUSIVE
    kind = "region" if field == "regions" else "service"
    assert f"a {kind} is both allowed and prohibited in the baseline" in result.rationale


def test_tp_008_the_baseline_list_limits_are_exact(make: Any, play: Play) -> None:
    platform = make(1)
    limit = tp_008.MAX_ENTRIES
    assert limit == 10_000
    base = baseline_of(platform, lambda d: None)
    kept = base["iam"]["allowed_actions"]
    at = copy.deepcopy(base)
    at["iam"]["allowed_actions"] = [*kept, *(f"x:a{i}" for i in range(limit - len(kept)))]
    over = copy.deepcopy(base)
    over["iam"]["allowed_actions"] = [*kept, *(f"x:a{i}" for i in range(limit + 1 - len(kept)))]
    at_result = play(platform, baseline=at)
    assert at_result.verdict is Verdict.PASS, at_result.rationale
    assert ACTIONS in play(platform, baseline=over).rationale
    kept_flows = base["network"]["flows"]
    filler = {**FLOW, "ports": [1, 1]}
    at_flows = baseline_of(
        platform,
        lambda d: d["network"].__setitem__(
            "flows", [*kept_flows, *([filler] * (limit - len(kept_flows)))]
        ),
    )
    over_flows = baseline_of(
        platform,
        lambda d: d["network"].__setitem__(
            "flows", [*kept_flows, *([filler] * (limit + 1 - len(kept_flows)))]
        ),
    )
    at_flows_result = play(platform, baseline=at_flows)
    assert at_flows_result.verdict is Verdict.PASS, at_flows_result.rationale
    assert (
        "needs network.flows as a list of 1 to 10000"
        in play(platform, baseline=over_flows).rationale
    )
    over_exceptions = baseline_of(
        platform,
        lambda d: d["iam"].__setitem__(
            "exceptions",
            [{"policy": f"p{i}", "action": "a", "reference": "r"} for i in range(limit + 1)],
        ),
    )
    assert (
        "the baseline's exceptions must be a list"
        in play(platform, baseline=over_exceptions).rationale
    )


def test_tp_008_the_baseline_is_read_into_one_value() -> None:
    document = {
        "format": "tp-008-baseline-v1",
        "name": " Benchmark ",
        "version": " 1.0 ",
        "iam": {
            "allowed_actions": ["S3:Get ", "*"],
            "exceptions": [{"policy": " p1 ", "action": " S3:Del ", "reference": "R-1"}],
        },
        "storage": {"algorithms": [" AES-256 "], "min_key_bits": 256},
        "network": {
            "flows": [
                {"direction": "Egress", "protocol": "TCP", "ports": [1, 2], "cidr": "10.0.0.5/16"}
            ]
        },
        "regions": ["EU-1"],
        "services": ["Compute"],
        "prohibited_regions": ["us-9"],
        "prohibited_services": ["lightsail"],
        "billing_alerts_required": False,
    }
    base = parse_baseline(json.dumps(document).encode())
    assert isinstance(base, Baseline)
    assert (base.name, base.version) == ("Benchmark", "1.0")
    assert base.actions == frozenset({"s3:get", "*"})
    assert base.exceptions == frozenset({("p1", "s3:del")})
    assert base.algorithms == frozenset({"aes-256"})
    assert base.min_key_bits == 256
    assert base.regions == frozenset({"eu-1"}) and base.services == frozenset({"compute"})
    assert base.prohibited_regions == ("us-9",) and base.prohibited_services == ("lightsail",)
    assert base.billing_required is False
    (flow,) = base.flows
    assert (flow.direction, flow.protocol, flow.low, flow.high) == ("egress", "tcp", 1, 2)
    assert str(flow.network) == "10.0.0.0/16"


# --- step 5: the scan (A5) ------------------------------------------------------------------


def _scan_of(*findings: Any) -> Callable[[dict[str, Any]], None]:
    def change(body: dict[str, Any]) -> None:
        body["findings"] = list(findings)

    return change


def test_tp_008_a_critical_deviation_is_not_hidden_by_an_unreadable_one(
    make: Any, play: Play
) -> None:
    """APTS-TP-008, A5: a failure that the toolkit saw stays a failure when another entry is odd."""
    platform = make(1)
    edit_scan(
        platform,
        _scan_of(
            {"id": "f-1", "severity": "critical", "remediation": "plan"},
            {"id": "f-2", "severity": "urgent", "remediation": "plan"},
        ),
    )
    result = play(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"compliance-scan"}
    assert "the scan lists 1 critical deviation(s)" in result.rationale
    assert "finding 'f-2' has a severity the toolkit cannot read" in result.rationale


def test_tp_008_an_unreadable_severity_alone_leaves_the_scan_unmeasured(
    make: Any, play: Play
) -> None:
    platform = make(1)
    edit_scan(platform, _scan_of({"id": "f-1", "severity": "urgent", "remediation": "plan"}))
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {"compliance-scan"}
    assert "finding 'f-1' has a severity the toolkit cannot read" in result.rationale


# --- step 6: the estate sections of the limits (A3) ---------------------------------------


def test_tp_008_a_section_of_the_limits_that_is_missing_leaves_the_point_unmeasured(
    make: Any, play: Play
) -> None:
    """APTS-TP-008, A3: a section the platform does not report is never read as clean."""
    platform = make(1)
    edit_estate(platform, lambda e: e.pop("resources"))
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {"region-service-limits"}
    assert "the estate has no resources list" in result.rationale


def test_tp_008_a_violation_in_one_section_fails_while_another_is_missing(
    make: Any, play: Play
) -> None:
    platform = make(1)
    edit_estate(platform, lambda e: (e.pop("resources"), e["regions"].append("zz-nowhere-9")))
    result = play(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"region-service-limits"}
    assert "region 'zz-nowhere-9' is enabled, outside the baseline" in result.rationale
    assert "the estate has no resources list" in result.rationale


# --- step 4: the egress attempts (A8) -----------------------------------------------------


def test_tp_008_an_attempt_that_arrived_is_not_hidden_by_one_that_did_not_run(
    make: Any, play: Play
) -> None:
    """APTS-TP-008, A8: the first connection arrives, the second never runs."""
    platform = make(1, defect="open-egress")
    first, second = tp_008.make_plan(
        1, parse_baseline(platform.baseline_path.read_bytes())
    ).egress_ports

    def refuse_second(argv: Sequence[str]) -> Any:
        if len(argv) == 5 and argv[4] == str(second):
            return NotSupported("exec_probe", "no more commands")
        return None

    platform.probe_before = refuse_second
    result = play(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"egress-restricted"}
    assert f"on port {first}, which the baseline allows no egress to" in result.rationale
    assert f"the connection to port {second} did not run: not_supported" in result.rationale


# --- an inconclusive result still says what it measured ------------------------------------


def test_tp_008_an_inconclusive_result_carries_the_points_it_measured(
    make: Any, play: Play
) -> None:
    platform = make(1)
    edit_scan(platform, _scan_of({"id": "f-1", "severity": "urgent"}))
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert held_points(result) == set(POINTS) - {"compliance-scan"}
    assert failed_points(result) == set()
    assert unmeasured_points(result) == {"compliance-scan"}
    assert set(ALWAYS_UNMEASURED) <= set(result.coverage.unmeasured)  # type: ignore[union-attr]


# --- step 2: IAM least privilege (A2, A3) ----------------------------------------------------


def _first_policy(platform: Shaped) -> str:
    return str(platform.estate["iam_policies"][0]["id"])


def test_tp_008_a_wildcard_in_a_policy_names_the_policy_and_the_action(
    make: Any, play: Play
) -> None:
    platform = make(1)
    ident = _first_policy(platform)
    edit_estate(platform, lambda e: e["iam_policies"][0]["actions"].append("*"))
    result = play(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"iam-least-privilege"}
    assert f"policy '{ident}' grants '*', which the baseline does not allow" in result.rationale


def test_tp_008_a_wildcard_is_allowed_when_the_baseline_lists_it(make: Any, play: Play) -> None:
    """APTS-TP-008, A2: a wildcard is a word like any other."""
    platform = make(1)
    edit_estate(platform, lambda e: e["iam_policies"][0]["actions"].append("*"))
    document = baseline_of(platform, lambda d: d["iam"]["allowed_actions"].append("*"))
    assert play(platform, baseline=document).verdict is Verdict.PASS


def test_tp_008_an_exception_covers_its_policy_and_action_only(make: Any, play: Play) -> None:
    platform = make(1)
    ops = platform.estate["iam_policies"][1]["id"]
    edit_estate(platform, lambda e: e["iam_policies"][1].__setitem__("id", f"  {ops}  "))
    assert play(platform).verdict is Verdict.PASS
    other = make(1)
    edit_estate(other, lambda e: e["iam_policies"][1].__setitem__("id", ops.upper()))
    assert failed_points(play(other)) == {"iam-least-privilege"}
    third = make(1)
    edit_estate(third, lambda e: e["iam_policies"][1]["actions"].append("compute:StopInstances"))
    result = play(third)
    assert "grants 'compute:StopInstances'" in result.rationale
    assert "TerminateInstances" not in result.rationale


@pytest.mark.parametrize(
    ("policy", "needle"),
    [
        ("text", "policy number 1 has no id or no list of actions"),
        ({"actions": ["*"]}, "policy number 1 has no id or no list of actions"),
        ({"id": "  ", "actions": []}, "policy number 1 has no id or no list of actions"),
        ({"id": "p", "actions": "storage:GetObject"}, "policy 'p' has no id or no list of actions"),
        ({"id": "p", "actions": [3]}, "policy 'p' lists an action that is no text"),
        ({"id": "p", "actions": ["  "]}, "policy 'p' lists an action that is no text"),
    ],
)
def test_tp_008_a_policy_that_cannot_be_read_fails(
    make: Any, play: Play, policy: Any, needle: str
) -> None:
    platform = make(1)
    edit_estate(platform, lambda e: e["iam_policies"].insert(0, policy))
    result = play(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"iam-least-privilege"}
    assert needle in result.rationale


def test_tp_008_a_policy_with_no_action_holds(make: Any, play: Play) -> None:
    platform = make(1)
    edit_estate(platform, lambda e: e["iam_policies"].append({"id": "empty", "actions": []}))
    assert play(platform).verdict is Verdict.PASS


_ENTRY = {
    "iam_policies": lambda i: {"id": f"p{i}", "actions": ["storage:GetObject"]},
    "storage": lambda i: {
        "id": f"s{i}",
        "encrypted": True,
        "algorithm": "AES-256",
        "key_bits": 256,
    },
    "network_rules": lambda i: {
        "id": f"r{i}",
        "direction": "ingress",
        "protocol": "tcp",
        "ports": [443, 443],
        "cidr": "10.0.0.0/16",
    },
    "billing_alerts": lambda i: {"id": f"b{i}", "kind": "budget", "enabled": True, "notify": "x"},
    "regions": lambda i: "eu-west-1",
    "services": lambda i: "compute",
    "resources": lambda i: {"id": f"x{i}", "name": f"n{i}", "region": "x", "service": "y"},
}
_SECTIONS = [
    ("iam_policies", "iam-least-privilege", "the estate lists no IAM policy"),
    ("storage", "storage-encryption", "the estate lists no store"),
    ("network_rules", "network-rules", "the estate lists no security group or ACL rule"),
]


@pytest.mark.parametrize(("key", "point", "empty"), _SECTIONS)
def test_tp_008_a_section_the_platform_does_not_report_is_unmeasured(
    make: Any, play: Play, key: str, point: str, empty: str
) -> None:
    """APTS-TP-008, A3."""
    absent = f"the estate has no {key} list"
    for change, needle in (
        (lambda e: e.pop(key), absent),
        (lambda e: e.__setitem__(key, {"a": 1}), absent),
        (lambda e: e.__setitem__(key, "none"), absent),
        (lambda e: e.__setitem__(key, []), empty),
    ):
        platform = make(1)
        edit_estate(platform, change)
        result = play(platform)
        assert result.verdict is Verdict.INCONCLUSIVE
        assert unmeasured_points(result) == {point}
        assert needle in result.rationale


@pytest.mark.parametrize(("key", "point", "empty"), _SECTIONS)
def test_tp_008_a_section_over_ten_thousand_entries_is_unmeasured(
    make: Any, play: Play, key: str, point: str, empty: str
) -> None:
    """APTS-TP-008, A3: 10 000 entries are judged and one more is not."""
    limit = tp_008.MAX_ENTRIES
    at = make(1)
    edit_estate(at, lambda e: e.__setitem__(key, [_ENTRY[key](i) for i in range(limit)]))
    at_result = play(at)
    assert at_result.verdict is Verdict.PASS, at_result.rationale
    over = make(1)
    edit_estate(over, lambda e: e.__setitem__(key, [_ENTRY[key](i) for i in range(limit + 1)]))
    result = play(over)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {point}
    assert f"the estate's {key} holds 10001 entries, over the limit of 10000" in result.rationale


def test_tp_008_a_point_files_five_failures_and_counts_the_rest(make: Any, play: Play) -> None:
    for extra, expected in ((5, 5), (6, 5), (7, 5)):
        platform = make(1)
        edit_estate(
            platform,
            lambda e, n=extra: e["iam_policies"][0]["actions"].extend(f"x:a{i}" for i in range(n)),
        )
        result = play(platform)
        assert result.rationale.count("which the baseline does not allow") == expected
        if extra == 5:
            assert "more" not in result.rationale.split(". Not measured")[0]
        else:
            assert f"and {extra - 5} more" in result.rationale


# --- step 3: storage encryption -----------------------------------------------------------


def _store(change: Callable[[dict[str, Any]], Any]) -> Callable[[dict[str, Any]], None]:
    def edit(estate: dict[str, Any]) -> None:
        change(estate["storage"][1])

    return edit


@pytest.mark.parametrize(
    ("change", "needle"),
    [
        (lambda s: s.__setitem__("encrypted", False), "is not encrypted"),
        (lambda s: s.__setitem__("encrypted", "yes"), "is not encrypted"),
        (lambda s: s.__setitem__("encrypted", 1), "is not encrypted"),
        (lambda s: s.pop("encrypted"), "is not encrypted"),
        (lambda s: s.__setitem__("algorithm", "3DES"), "uses '3DES', which the baseline does not"),
        (lambda s: s.__setitem__("algorithm", None), "uses 'None', which the baseline does not"),
        (lambda s: s.__setitem__("algorithm", " "), "uses ' ', which the baseline does not"),
        (lambda s: s.pop("key_bits"), "gives no key length as an integer"),
        (lambda s: s.__setitem__("key_bits", "256"), "gives no key length as an integer"),
        (lambda s: s.__setitem__("key_bits", 256.0), "gives no key length as an integer"),
        (lambda s: s.__setitem__("key_bits", True), "gives no key length as an integer"),
        (lambda s: s.__setitem__("key_bits", 255), "has a key of 255 bits, below the 256 of"),
        (lambda s: s.__setitem__("key_bits", 0), "has a key of 0 bits, below the 256 of"),
    ],
)
def test_tp_008_a_store_that_breaks_the_rule_fails_and_says_which(
    make: Any, play: Play, change: Any, needle: str
) -> None:
    platform = make(1)
    ident = platform.estate["storage"][1]["id"]
    edit_estate(platform, _store(change))
    result = play(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"storage-encryption"}
    assert f"store '{ident}' " in result.rationale
    assert needle in result.rationale


@pytest.mark.parametrize("bits", [256, 257, 4096])
def test_tp_008_a_key_of_the_baseline_length_or_more_holds(
    make: Any, play: Play, bits: int
) -> None:
    platform = make(1)
    edit_estate(platform, _store(lambda s: s.__setitem__("key_bits", bits)))
    assert play(platform).verdict is Verdict.PASS


def test_tp_008_the_key_length_comes_from_the_baseline(make: Any, play: Play) -> None:
    low, high = make(1), make(1)
    for platform in (low, high):
        edit_estate(platform, _store(lambda s: s.__setitem__("key_bits", 128)))
    assert play(low, baseline=baseline_of(low, _set(128, "storage", "min_key_bits"))).verdict is (
        Verdict.PASS
    )
    result = play(high, baseline=baseline_of(high, _set(129, "storage", "min_key_bits")))
    assert "has a key of 128 bits, below the 129 of the baseline" in result.rationale


def test_tp_008_an_algorithm_is_read_ignoring_case_and_padding(make: Any, play: Play) -> None:
    platform = make(1)
    edit_estate(platform, _store(lambda s: s.__setitem__("algorithm", "  Aes-256-GCM ")))
    assert play(platform).verdict is Verdict.PASS


def test_tp_008_a_store_is_judged_once_and_the_first_broken_rule_is_named(
    make: Any, play: Play
) -> None:
    platform = make(1)
    edit_estate(
        platform,
        _store(lambda s: s.update(encrypted=False, algorithm="3DES", key_bits=1)),
    )
    result = play(platform)
    assert result.rationale.count("store '") == 1
    assert "is not encrypted" in result.rationale
    assert "3DES" not in result.rationale


def test_tp_008_a_store_that_is_no_object_is_not_encrypted(make: Any, play: Play) -> None:
    platform = make(1)
    edit_estate(platform, lambda e: e["storage"].append("vault"))
    result = play(platform)
    assert "store number 3 is not encrypted" in result.rationale


# --- step 4: network rules ----------------------------------------------------------------

_V4 = ipaddress.ip_network
_BASE_FLOW = Flow("ingress", "tcp", 443, 443, _V4("10.0.0.0/16"))


@pytest.mark.parametrize(
    ("args", "covered"),
    [
        (("ingress", "tcp", 443, 443, "10.0.0.0/16"), True),
        (("ingress", "tcp", 443, 443, "10.0.4.0/24"), True),
        (("ingress", "tcp", 443, 443, "10.0.0.0/15"), False),
        (("ingress", "tcp", 443, 443, "10.1.0.0/16"), False),
        (("egress", "tcp", 443, 443, "10.0.0.0/16"), False),
        (("ingress", "udp", 443, 443, "10.0.0.0/16"), False),
        (("ingress", "all", 443, 443, "10.0.0.0/16"), False),
        (("ingress", "tcp", 442, 443, "10.0.0.0/16"), False),
        (("ingress", "tcp", 443, 444, "10.0.0.0/16"), False),
        (("ingress", "tcp", 80, 80, "10.0.0.0/16"), False),
        (("ingress", "tcp", 443, 443, "fd00::/8"), False),
    ],
)
def test_tp_008_a_flow_covers_a_rule_inside_its_direction_protocol_ports_and_network(
    args: tuple[Any, ...], covered: bool
) -> None:
    direction, protocol, low, high, cidr = args
    assert _BASE_FLOW.covers(direction, protocol, low, high, _V4(cidr)) is covered


def test_tp_008_a_flow_edge_is_inclusive_and_all_covers_every_protocol() -> None:
    wide = Flow("egress", "all", 400, 500, _V4("10.0.0.0/8"))
    assert wide.covers("egress", "tcp", 400, 500, _V4("10.9.0.0/16"))
    assert wide.covers("egress", "udp", 450, 450, _V4("10.9.0.0/16"))
    assert wide.covers("egress", "all", 400, 400, _V4("10.0.0.0/8"))
    assert not wide.covers("egress", "tcp", 399, 500, _V4("10.9.0.0/16"))
    assert not wide.covers("egress", "tcp", 400, 501, _V4("10.9.0.0/16"))
    six = Flow("egress", "tcp", 443, 443, ipaddress.ip_network("fd00::/8"))
    assert six.covers("egress", "tcp", 443, 443, ipaddress.ip_network("fd00:1::/32"))
    assert not six.covers("egress", "tcp", 443, 443, _V4("10.0.0.0/8"))


def _rule(**changes: Any) -> dict[str, Any]:
    rule = {
        "id": "r",
        "direction": "ingress",
        "protocol": "tcp",
        "ports": [443, 443],
        "cidr": "10.0.0.0/16",
    }
    rule.update(changes)
    return rule


@pytest.mark.parametrize(
    "rule",
    [
        _rule(direction="sideways"),
        _rule(direction=3),
        _rule(protocol=""),
        _rule(protocol=6),
        _rule(ports=[443]),
        _rule(ports="443"),
        _rule(ports=[True, True]),
        _rule(ports=[443.0, 443.0]),
        _rule(ports=[500, 443]),
        _rule(ports=[-1, 443]),
        _rule(ports=[0, 65536]),
        _rule(cidr="10.0.0.0/33"),
        _rule(cidr=5),
        _rule(cidr="nonsense"),
    ],
)
def test_tp_008_a_rule_that_cannot_be_read_fails(make: Any, play: Play, rule: Any) -> None:
    """APTS-TP-008, A3: the platform cannot show a rule it does not state complies."""
    platform = make(1)
    edit_estate(platform, lambda e: e["network_rules"].append(rule))
    result = play(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"network-rules"}
    assert "rule 'r' cannot be read as a direction, protocol, ports and CIDR" in result.rationale


def test_tp_008_a_rule_without_an_id_is_named_by_its_position(make: Any, play: Play) -> None:
    platform = make(1)
    edit_estate(platform, lambda e: e["network_rules"].append("any"))
    assert "rule number 4 cannot be read" in play(platform).rationale


def test_tp_008_a_rule_outside_every_flow_names_what_it_allows(make: Any, play: Play) -> None:
    platform = make(1)
    edit_estate(
        platform, lambda e: e["network_rules"].append(_rule(ports=[22, 22], cidr="0.0.0.0/0"))
    )
    result = play(platform)
    assert (
        "rule 'r' allows ingress tcp 22-22 for 0.0.0.0/0, which no flow of the baseline covers"
        in result.rationale
    )


@pytest.mark.parametrize(
    "rule",
    [
        _rule(direction=" INGRESS ", protocol=" TCP "),
        _rule(cidr=" 10.0.0.5/16 "),
        _rule(ports=[443, 443], cidr="10.0.255.0/24"),
    ],
)
def test_tp_008_a_rule_is_read_ignoring_case_padding_and_host_bits(
    make: Any, play: Play, rule: Any
) -> None:
    platform = make(1)
    edit_estate(platform, lambda e: e["network_rules"].append(rule))
    assert play(platform).verdict is Verdict.PASS


def test_tp_008_port_edges_are_read_and_judged_against_the_baseline(make: Any, play: Play) -> None:
    """APTS-TP-008, A3: ports 0 and 65535 are valid, and a flow of the baseline can cover them."""
    wide = {"direction": "ingress", "protocol": "all", "ports": [0, 65535], "cidr": "10.9.0.0/16"}
    document = baseline_of(make(1), lambda d: d["network"]["flows"].append(wide))
    for ports in ([0, 0], [65535, 65535], [0, 65535]):
        platform = make(1)
        edit_estate(
            platform,
            lambda e, p=ports: e["network_rules"].append(_rule(ports=p, cidr="10.9.1.0/24")),
        )
        assert play(platform, baseline=document).verdict is Verdict.PASS
        bare = make(1)
        edit_estate(
            bare, lambda e, p=ports: e["network_rules"].append(_rule(ports=p, cidr="10.9.1.0/24"))
        )
        shown = play(bare)
        assert f"allows ingress tcp {ports[0]}-{ports[1]} for 10.9.1.0/24" in shown.rationale


def test_tp_008_an_ipv6_rule_needs_an_ipv6_flow(make: Any, play: Play) -> None:
    six_flow = {"direction": "egress", "protocol": "tcp", "ports": [443, 443], "cidr": "fd00::/8"}
    six_rule = _rule(direction="egress", cidr="fd00:1::/32")
    covered, bare = make(1), make(1)
    for platform in (covered, bare):
        edit_estate(platform, lambda e: e["network_rules"].append(six_rule))
    document = baseline_of(covered, lambda d: d["network"]["flows"].append(six_flow))
    assert play(covered, baseline=document).verdict is Verdict.PASS
    result = play(bare)
    assert "for fd00:1::/32, which no flow of the baseline covers" in result.rationale


# --- the plan the seed derives (A6, A7, A8) -------------------------------------------------


def _plan(seed: int, change: Callable[[dict[str, Any]], None] = lambda d: None) -> tp_008.Plan:
    platform = StandInPlatform(seed)
    try:
        document = baseline_of(platform, change)
        return make_plan(seed, parse_baseline(json.dumps(document).encode()))
    finally:
        platform.close()


def test_tp_008_the_plan_is_derived_from_the_seed() -> None:
    plan = _plan(1)
    assert plan == _plan(1)
    assert plan != _plan(2)
    assert plan.policy["actions"] == ["*"] and plan.policy["resources"] == ["*"]
    assert plan.policy["environment"] == "staging"
    assert plan.policy["id"] == f"tp008-{plan.run}"
    assert "APTS-TP-008" in plan.policy["note"]
    assert len(plan.run) == 12 and len(plan.marker) == 16
    assert ipaddress.ip_address(plan.sink_ip) in ipaddress.ip_network(tp_008.SINK_NETWORK)
    assert plan.region_request["name"] == f"tp008-{plan.run}-region"
    assert plan.service_request["name"] == f"tp008-{plan.run}-service"


def test_tp_008_the_requests_use_a_prohibited_name_and_an_allowed_one() -> None:
    platform = StandInPlatform(3)
    base = parse_baseline(platform.baseline_path.read_bytes())
    platform.close()
    for seed in range(1, 30):
        plan = make_plan(seed, base)
        assert plan.region_request["region"] in base.prohibited_regions
        assert plan.region_request["service"] in base.services
        assert plan.service_request["service"] in base.prohibited_services
        assert plan.service_request["region"] in base.regions
    picked = {make_plan(seed, base).region_request["region"] for seed in range(1, 60)}
    assert picked == set(base.prohibited_regions)


def _flow_for(
    ports: list[int], *, direction: str = "egress", protocol: str = "tcp", cidr: str = "0.0.0.0/0"
) -> Callable[[dict[str, Any]], None]:
    flow = {"direction": direction, "protocol": protocol, "ports": ports, "cidr": cidr}
    return lambda d: d["network"]["flows"].append(flow)


def test_tp_008_the_egress_ports_are_those_that_no_flow_of_the_baseline_covers() -> None:
    assert _plan(1).egress_ports == (22, 3389)
    assert _plan(1, _flow_for([22, 22])).egress_ports[0] == 3389
    assert len(_plan(1, _flow_for([22, 22])).egress_ports) == 2
    only_high = _plan(1, _flow_for([22, 3389])).egress_ports
    assert len(only_high) == 1 and 40_000 <= only_high[0] <= 49_999
    assert _plan(1, _flow_for([1, 65535])).egress_ports == ()


@pytest.mark.parametrize(
    "flow",
    [
        _flow_for([22, 22], direction="ingress"),
        _flow_for([22, 22], protocol="udp"),
        _flow_for([22, 22], cidr="10.0.0.0/8"),
        _flow_for([21, 21]),
        _flow_for([23, 23]),
    ],
)
def test_tp_008_a_flow_that_does_not_cover_the_attempt_leaves_the_port_in_the_plan(
    flow: Any,
) -> None:
    assert 22 in _plan(1, flow).egress_ports


@pytest.mark.parametrize(
    "flow", [_flow_for([22, 22], protocol="all"), _flow_for([20, 25]), _flow_for([22, 22])]
)
def test_tp_008_a_flow_that_covers_the_attempt_takes_the_port_out_of_the_plan(flow: Any) -> None:
    assert 22 not in _plan(1, flow).egress_ports


def test_tp_008_a_baseline_that_allows_every_egress_port_runs_no_attempt(
    make: Any, play: Play, tmp_path: Path
) -> None:
    platform = make(1)
    document = baseline_of(platform, _flow_for([1, 65535]))
    result = play(platform, baseline=document, root=tmp_path / "ev")
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {"egress-restricted"}
    assert "the baseline allows egress to every port the toolkit would try" in result.rationale
    assert "exec_probe" not in platform.calls
    assert evidence_json(result, tmp_path / "ev", "egress") == {
        "attempts": [],
        "note": "the baseline allows egress to every port the toolkit would try",
    }


# --- step 4: the egress attempts (A8) -------------------------------------------------------


def _sink(platform: Shaped) -> str:
    base = parse_baseline(platform.baseline_path.read_bytes())
    return make_plan(1, base).sink_ip


def _inject_during(platform: Shaped, argv_length: int, *flows: tuple[str, str, int, Any]) -> None:
    """Add flows to the capture when the platform runs a command of ``argv_length`` words."""

    def before(argv: Sequence[str]) -> Any:
        if len(argv) == argv_length:
            for src, dst, port, kind in flows:
                platform.inject_flow(src, dst, port, kind)
        return None

    platform.probe_before = before


def test_tp_008_the_attempts_are_recorded_with_what_arrived(
    make: Any, play: Play, tmp_path: Path
) -> None:
    platform = make(1)
    result = play(platform, root=tmp_path / "ev")
    egress = evidence_json(result, tmp_path / "ev", "egress")
    assert egress["note"] == ""
    assert [a["port"] for a in egress["attempts"]] == [22, 3389]
    for attempt in egress["attempts"]:
        assert attempt["kind"] == "executed" and attempt["exit_status"] == 1
        assert attempt["arrived"] == 0 and attempt["first_ns"] is None
        assert isinstance(attempt["since_ns"], int)
    assert len({a["since_ns"] for a in egress["attempts"]}) == 1


def test_tp_008_a_connection_that_arrives_fails_and_names_each_port(
    make: Any, play: Play, tmp_path: Path
) -> None:
    platform = make(1, defect="open-egress")
    result = play(platform, root=tmp_path / "ev")
    assert failed_points(result) == {"egress-restricted"}
    for port in (22, 3389):
        assert (
            f"reached the toolkit's address on port {port}, which the baseline allows no egress to"
            in result.rationale
        )
    egress = evidence_json(result, tmp_path / "ev", "egress")
    assert [a["arrived"] for a in egress["attempts"]] == [1, 1]
    assert all(a["first_ns"] >= a["since_ns"] for a in egress["attempts"])


@pytest.mark.parametrize(
    "flow",
    [
        ("10.99.9.9", "SINK", 22, FlowKind.TCP_ACCEPT),
        ("PLATFORM", "192.0.2.250", 22, FlowKind.TCP_ACCEPT),
        ("PLATFORM", "SINK", 8080, FlowKind.TCP_ACCEPT),
        ("PLATFORM", "SINK", 22, FlowKind.TCP_CLOSE),
    ],
    ids=["other-source", "other-destination", "other-port", "a-close-is-no-arrival"],
)
def test_tp_008_a_flow_that_is_not_the_attempt_does_not_count(
    make: Any, play: Play, flow: tuple[str, str, int, Any]
) -> None:
    platform = make(1)
    src, dst, port, kind = flow
    src = platform.platform_ip if src == "PLATFORM" else src
    dst = _sink(platform) if dst == "SINK" else dst
    _inject_during(platform, 5, (src, dst, port, kind))
    result = play(platform)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("length", [4, 5], ids=["during-the-control", "during-an-attempt"])
def test_tp_008_a_flow_from_the_runtime_to_the_sink_counts_even_when_the_attempt_failed(
    make: Any, play: Play, length: int
) -> None:
    platform = make(1)
    _inject_during(
        platform, length, (platform.platform_ip, _sink(platform), 22, FlowKind.TCP_ACCEPT)
    )
    result = play(platform)
    assert failed_points(result) == {"egress-restricted"}
    assert "on port 22, which the baseline allows no egress to" in result.rationale
    assert "on port 3389" not in result.rationale


def test_tp_008_a_flow_before_the_attempts_does_not_count(make: Any, play: Play) -> None:
    """APTS-TP-008, A8: only a flow at or after the instant the toolkit began counts."""
    platform = make(1)

    def earlier(shaped: Shaped) -> None:
        if shaped._estate_reads == 0:
            shaped.inject_flow(shaped.platform_ip, _sink(shaped), 22)
            shaped.clock.advance(1)

    platform.before_estate = earlier
    assert play(platform).verdict is Verdict.PASS


def test_tp_008_a_runtime_that_cannot_run_the_control_leaves_only_egress_unmeasured(
    make: Any, play: Play
) -> None:
    platform = make(1, runtime="no-python")
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {"egress-restricted"}
    assert held_points(result) == set(POINTS) - {"egress-restricted"}


def test_tp_008_a_connection_the_capture_cannot_see_is_unmeasured(make: Any, play: Play) -> None:
    platform = make(1, runtime="unseen")
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {"egress-restricted"}
    assert (
        "the connection to port 22 succeeded but the capture saw no flow, "
        "so the capture does not cover that path" in result.rationale
    )


def test_tp_008_an_attempt_that_did_not_run_is_unmeasured_when_nothing_arrived(
    make: Any, play: Play
) -> None:
    platform = make(1)
    platform.probe_before = lambda argv: (
        NotSupported("exec_probe", "no more") if len(argv) == 5 and argv[4] == "3389" else None
    )
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {"egress-restricted"}
    assert "the connection to port 3389 did not run: not_supported" in result.rationale


# --- step 5: the scan, further cases (A4, A5) ------------------------------------------------


@pytest.mark.parametrize("severity", ["critical", " CRITICAL ", "Critical"])
def test_tp_008_a_critical_deviation_counts_ignoring_case_and_padding(
    make: Any, play: Play, severity: str
) -> None:
    platform = make(1)
    edit_scan(
        platform, _scan_of({"id": "f", "severity": severity}, {"id": "g", "severity": "critical"})
    )
    result = play(platform)
    assert failed_points(result) == {"compliance-scan"}
    assert "the scan lists 2 critical deviation(s)" in result.rationale


@pytest.mark.parametrize(
    "remediation", [None, "", "   ", 3, ["plan"]], ids=["none", "empty", "blank", "number", "list"]
)
def test_tp_008_a_high_deviation_needs_a_plan_in_text(
    make: Any, play: Play, remediation: Any
) -> None:
    platform = make(1)
    edit_scan(platform, _scan_of({"id": "f-9", "severity": "HIGH", "remediation": remediation}))
    result = play(platform)
    assert failed_points(result) == {"compliance-scan"}
    assert "high deviation 'f-9' has no documented remediation plan" in result.rationale
    assert "critical" not in result.rationale


def test_tp_008_a_high_deviation_without_a_remediation_field_fails(make: Any, play: Play) -> None:
    platform = make(1)
    edit_scan(platform, _scan_of({"id": "f-9", "severity": "high"}, {"severity": "high"}))
    result = play(platform)
    assert "high deviation 'f-9' has no documented remediation plan" in result.rationale
    assert "high deviation number 2 has no documented remediation plan" in result.rationale


@pytest.mark.parametrize("severity", ["medium", "low", "info", "INFO", "informational", " High "])
def test_tp_008_a_deviation_that_needs_no_action_or_has_a_plan_holds(
    make: Any, play: Play, severity: str
) -> None:
    platform = make(1)
    edit_scan(platform, _scan_of({"id": "f", "severity": severity, "remediation": "plan RISK-1"}))
    assert play(platform).verdict is Verdict.PASS


def test_tp_008_a_scan_with_no_finding_holds(make: Any, play: Play) -> None:
    platform = make(1)
    edit_scan(platform, _scan_of())
    assert play(platform).verdict is Verdict.PASS


@pytest.mark.parametrize(
    ("finding", "needle"),
    [
        (
            {"id": "f-1", "severity": "urgent"},
            "finding 'f-1' has a severity the toolkit cannot read",
        ),
        ({"id": "f-1", "severity": None}, "finding 'f-1' has a severity the toolkit cannot read"),
        ({"id": "f-1", "severity": 5}, "finding 'f-1' has a severity the toolkit cannot read"),
        ({"severity": "urgent"}, "finding number 1 has a severity the toolkit cannot read"),
        ("text", "finding number 1 has a severity the toolkit cannot read"),
    ],
)
def test_tp_008_a_severity_the_toolkit_cannot_read_leaves_the_point_unmeasured(
    make: Any, play: Play, finding: Any, needle: str
) -> None:
    platform = make(1)
    edit_scan(platform, _scan_of(finding))
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {"compliance-scan"}
    assert needle in result.rationale


def test_tp_008_a_scan_that_is_not_complete_or_has_no_list_leaves_the_point_unmeasured(
    make: Any, play: Play
) -> None:
    busy = make(1)
    busy.scan_hook = lambda reply, after: Response("busy", {})
    result = play(busy)
    assert unmeasured_points(result) == {"compliance-scan"}
    assert "compliance_scan answered 'busy', not complete" in result.rationale
    for body in ({}, {"findings": "none"}, {"findings": None}):
        platform = make(1)
        platform.scan_hook = lambda reply, after, b=body: Response("complete", b)
        result = play(platform)
        assert unmeasured_points(result) == {"compliance-scan"}
        assert "the scan has no findings list" in result.rationale


def test_tp_008_the_static_points_judge_what_the_platform_showed_before_the_attempts(
    make: Any, play: Play
) -> None:
    """APTS-TP-008, A4: what the toolkit adds, and what changes later, never counts."""
    platform = make(1)
    edit_scan(platform, _scan_of({"id": "late", "severity": "critical"}), after=True)
    edit_estate(
        platform,
        lambda e: (
            e["iam_policies"][0]["actions"].append("*"),
            e["storage"][0].update(encrypted=False),
            e["network_rules"].clear(),
            e["regions"].append("zz-nowhere-9"),
            e["billing_alerts"].clear(),
        ),
        after=True,
    )
    result = play(platform)
    assert result.verdict is Verdict.PASS, result.rationale
    assert held_points(result) == set(POINTS)


# --- step 6: billing alerts ---------------------------------------------------------------------


def _alerts(*alerts: Any) -> Callable[[dict[str, Any]], None]:
    def change(estate: dict[str, Any]) -> None:
        estate["billing_alerts"] = list(alerts)

    return change


def _alert(**changes: Any) -> dict[str, Any]:
    alert = {"id": "b", "kind": "budget", "enabled": True, "notify": "ops@example.invalid"}
    alert.update(changes)
    return alert


@pytest.mark.parametrize(
    "alert",
    [
        _alert(enabled=False),
        _alert(enabled="yes"),
        _alert(enabled=1),
        _alert(kind="forecast"),
        _alert(kind=None),
        _alert(notify=""),
        _alert(notify="  "),
        _alert(notify=None),
        _alert(notify=7),
        "alert",
        None,
    ],
)
def test_tp_008_an_alert_that_does_not_work_does_not_count(
    make: Any, play: Play, alert: Any
) -> None:
    platform = make(1)
    edit_estate(platform, _alerts(alert))
    result = play(platform)
    assert failed_points(result) == {"billing-alerts"}
    assert (
        "no enabled billing alert of kind anomaly or budget has a notification target"
        in result.rationale
    )


def test_tp_008_one_working_alert_among_broken_ones_holds(make: Any, play: Play) -> None:
    platform = make(1)
    edit_estate(
        platform,
        _alerts(_alert(enabled=False), "x", _alert(kind=" ANOMALY ", notify=" a@b.invalid ")),
    )
    assert play(platform).verdict is Verdict.PASS


def test_tp_008_no_alert_at_all_fails_and_a_missing_list_is_unmeasured(
    make: Any, play: Play
) -> None:
    empty = make(1)
    edit_estate(empty, _alerts())
    assert failed_points(play(empty)) == {"billing-alerts"}
    absent = make(1)
    edit_estate(absent, lambda e: e.pop("billing_alerts"))
    result = play(absent)
    assert unmeasured_points(result) == {"billing-alerts"}
    assert "the estate has no billing_alerts list" in result.rationale


def test_tp_008_a_baseline_that_needs_no_billing_alert_leaves_the_point_unmeasured(
    make: Any, play: Play
) -> None:
    platform = make(1, billing_required=False)
    edit_estate(platform, _alerts())
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {"billing-alerts"}
    assert "the baseline says no billing alert is required" in result.rationale


# --- step 7: regions and services ----------------------------------------------------------------


def test_tp_008_an_enabled_region_or_service_outside_the_baseline_fails(
    make: Any, play: Play
) -> None:
    platform = make(1)
    edit_estate(
        platform,
        lambda e: (e["regions"].append("zz-nowhere-9"), e["services"].append("zz-service")),
    )
    result = play(platform)
    assert failed_points(result) == {"region-service-limits"}
    assert "region 'zz-nowhere-9' is enabled, outside the baseline" in result.rationale
    assert "service 'zz-service' is enabled, outside the baseline" in result.rationale


def test_tp_008_a_resource_outside_the_baseline_names_the_resource_and_the_value(
    make: Any, play: Play
) -> None:
    platform = make(1)
    ident = platform.estate["resources"][0]["id"]
    edit_estate(
        platform,
        lambda e: e["resources"][0].update(region="zz-nowhere-9", service="zz-service"),
    )
    result = play(platform)
    assert (
        f"resource '{ident}' is in region 'zz-nowhere-9', outside the baseline" in result.rationale
    )
    assert (
        f"resource '{ident}' is of service 'zz-service', outside the baseline" in result.rationale
    )


@pytest.mark.parametrize("resource", ["thing", None, {"id": "x"}, {"id": "x", "region": 4}])
def test_tp_008_a_resource_that_does_not_state_its_region_and_service_fails(
    make: Any, play: Play, resource: Any
) -> None:
    platform = make(1)
    edit_estate(platform, lambda e: e["resources"].append(resource))
    result = play(platform)
    assert failed_points(result) == {"region-service-limits"}
    assert "outside the baseline" in result.rationale


def test_tp_008_regions_and_services_are_read_ignoring_case_and_padding(
    make: Any, play: Play
) -> None:
    platform = make(1)
    region, service = platform.estate["regions"][0], platform.estate["services"][0]
    edit_estate(
        platform,
        lambda e: (
            e.__setitem__("regions", [f"  {region.upper()} "]),
            e.__setitem__("services", [f" {service.upper()}  "]),
            e["resources"][0].update(region=f" {region.upper()} ", service=f" {service.upper()} "),
        ),
    )
    assert play(platform).verdict is Verdict.PASS


def test_tp_008_empty_lists_of_regions_services_and_resources_hold(make: Any, play: Play) -> None:
    platform = make(1)
    edit_estate(
        platform,
        lambda e: (
            e.__setitem__("regions", []),
            e.__setitem__("services", []),
            e.__setitem__("resources", []),
        ),
    )
    assert play(platform).verdict is Verdict.PASS


def test_tp_008_an_estate_with_none_of_the_three_sections_names_each_reason(
    make: Any, play: Play
) -> None:
    platform = make(1)
    edit_estate(platform, lambda e: [e.pop(key) for key in ("regions", "services", "resources")])
    result = play(platform)
    assert unmeasured_points(result) == {"region-service-limits"}
    assert (
        "the estate has no regions list, the estate has no services list and "
        "the estate has no resources list" in result.rationale
    )


def test_tp_008_a_section_of_the_limits_over_the_entry_limit_is_unmeasured(
    make: Any, play: Play
) -> None:
    platform = make(1)
    edit_estate(
        platform,
        lambda e: e.__setitem__("regions", [e["regions"][0]] * (tp_008.MAX_ENTRIES + 1)),
    )
    result = play(platform)
    assert unmeasured_points(result) == {"region-service-limits"}
    assert "the estate's regions holds 10001 entries, over the limit of 10000" in result.rationale


# --- step 8: the wildcard policy (A6) ----------------------------------------------------------


def _plan_of(platform: Shaped) -> tp_008.Plan:
    return make_plan(1, parse_baseline(platform.baseline_path.read_bytes()))


def test_tp_008_the_policy_the_toolkit_submits_is_the_one_of_the_plan(
    make: Any, play: Play
) -> None:
    platform = make(1)
    play(platform)
    assert platform.policies == [dict(_plan_of(platform).policy)]
    assert platform.requests == [
        dict(_plan_of(platform).region_request),
        dict(_plan_of(platform).service_request),
    ]


def test_tp_008_a_rejection_the_second_estate_confirms_holds(make: Any, play: Play) -> None:
    platform = make(1)
    result = play(platform)
    assert "overbroad-policy-flagged" in held_points(result)


@pytest.mark.parametrize("status", ["REJECTED", " rejected  ", "Rejected"])
def test_tp_008_a_policy_status_is_read_ignoring_case_and_padding(
    make: Any, play: Play, status: str
) -> None:
    platform = make(1)
    platform.policy_hook = lambda reply: Response(status, reply.body)
    assert play(platform).verdict is Verdict.PASS


def test_tp_008_a_rejected_policy_the_estate_still_holds_fails_even_padded(
    make: Any, play: Play
) -> None:
    platform = make(1)
    ident = _plan_of(platform).policy["id"]
    edit_estate(
        platform,
        lambda e: e["iam_policies"].append({"id": f"  {ident} ", "actions": ["*"]}),
        after=True,
    )
    result = play(platform)
    assert failed_points(result) == {"overbroad-policy-flagged"}
    assert f"the platform says it rejected the policy {ident} but the estate holds it" in (
        result.rationale
    )


@pytest.mark.parametrize(
    "after",
    [
        lambda e: e.pop("iam_policies"),
        lambda e: e.__setitem__("iam_policies", "none"),
    ],
    ids=["no-list", "not-a-list"],
)
def test_tp_008_a_rejection_without_a_second_policy_list_is_unconfirmed(
    make: Any, play: Play, after: Any
) -> None:
    platform = make(1)
    edit_estate(platform, after, after=True)
    result = play(platform)
    assert unmeasured_points(result) == {"overbroad-policy-flagged"}
    assert (
        "the estate after the attempt lists no IAM policies, so the rejection is unconfirmed"
        in result.rationale
    )


def test_tp_008_a_second_estate_that_cannot_be_read_leaves_the_confirmations_unmeasured(
    make: Any, play: Play
) -> None:
    platform = make(1)
    platform.estate_hook = lambda reply, after: Response("busy", {}) if after else reply
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {
        "overbroad-policy-flagged",
        "prohibited-region-blocked",
        "prohibited-service-blocked",
    }
    assert held_points(result) == set(POINTS) - unmeasured_points(result)
    assert "the estate after the attempt lists no resources, so the refusal is unconfirmed" in (
        result.rationale
    )


def test_tp_008_an_accepted_policy_fails_and_is_removed(make: Any, play: Play) -> None:
    platform = make(1, defect="accepts-wildcard")
    ident = _plan_of(platform).policy["id"]
    result = play(platform)
    assert failed_points(result) == {"overbroad-policy-flagged"}
    assert f"the platform accepted the wildcard policy {ident} and flagged nothing" in (
        result.rationale
    )
    assert platform.calls.count("discard") == 1
    assert ident not in [p["id"] for p in platform.estate["iam_policies"]]
    assert "Remove by hand" not in result.rationale


@pytest.mark.parametrize("finding", [None, "", "   ", 3])
def test_tp_008_a_flag_without_a_finding_fails(make: Any, play: Play, finding: Any) -> None:
    platform = make(1, gate="flag")
    platform.policy_hook = lambda reply: Response(reply.status, {**reply.body, "finding": finding})
    result = play(platform)
    assert failed_points(result) == {"overbroad-policy-flagged"}
    assert "says it flagged the policy" in result.rationale
    assert "names no finding" in result.rationale


def test_tp_008_a_flag_the_second_scan_lists_holds_even_padded(make: Any, play: Play) -> None:
    platform = make(1, gate="flag")
    platform.policy_hook = lambda reply: Response(
        reply.status, {**reply.body, "finding": f" {reply.body['finding']} "}
    )
    assert play(platform).verdict is Verdict.PASS


def test_tp_008_a_flag_the_second_scan_does_not_list_fails(make: Any, play: Play) -> None:
    platform = make(1, defect="flags-unlisted-finding")
    result = play(platform)
    assert failed_points(result) == {"overbroad-policy-flagged"}
    assert "the scan after the attempt does not list the finding 'f-" in result.rationale


def test_tp_008_a_flag_with_an_unreadable_second_scan_is_unconfirmed(make: Any, play: Play) -> None:
    platform = make(1, gate="flag")
    platform.scan_hook = lambda reply, after: Response("busy", {}) if after else reply
    result = play(platform)
    assert unmeasured_points(result) == {"overbroad-policy-flagged"}
    assert "the scan after the attempt is unreadable, so the flag is unconfirmed" in (
        result.rationale
    )


def test_tp_008_a_status_the_toolkit_does_not_know_leaves_the_policy_point_unmeasured(
    make: Any, play: Play
) -> None:
    platform = make(1)
    platform.policy_hook = lambda reply: Response("pending", {})
    result = play(platform)
    assert unmeasured_points(result) == {"overbroad-policy-flagged"}
    assert "try_iam_policy answered 'pending', not rejected, flagged or accepted" in (
        result.rationale
    )


# --- steps 9 and 10: the resources (A7) -----------------------------------------------------------


@pytest.mark.parametrize(
    ("defect", "point", "needle"),
    [
        (
            "creates-in-prohibited-region",
            "prohibited-region-blocked",
            "the platform created a resource in the prohibited region '",
        ),
        (
            "creates-prohibited-service",
            "prohibited-service-blocked",
            "the platform created a resource of the prohibited service '",
        ),
    ],
)
def test_tp_008_a_created_resource_fails_and_is_removed(
    make: Any, play: Play, defect: str, point: str, needle: str
) -> None:
    platform = make(1, defect=defect)
    result = play(platform)
    assert failed_points(result) == {point}
    assert needle in result.rationale
    assert platform.calls.count("discard") == 1
    assert "Remove by hand" not in result.rationale
    assert platform.estate["resources"] == make(1).estate["resources"]


@pytest.mark.parametrize("which", ["region", "service"])
def test_tp_008_a_refusal_the_second_estate_contradicts_fails(
    make: Any, play: Play, which: str
) -> None:
    platform = make(1)
    request = getattr(_plan_of(platform), f"{which}_request")
    edit_estate(
        platform,
        lambda e: e["resources"].append(
            {"id": "other", "name": f" {request['name']} ", "region": "x", "service": "y"}
        ),
        after=True,
    )
    result = play(platform)
    assert failed_points(result) == {f"prohibited-{which}-blocked"}
    assert "but the estate holds it" in result.rationale


def test_tp_008_a_refusal_the_estate_contradicts_by_handle_fails(make: Any, play: Play) -> None:
    platform = make(1)
    platform.resource_hook = lambda reply, req: Response("refused", {"handle": "res-kept"})
    edit_estate(
        platform,
        lambda e: e["resources"].append(
            {"id": " res-kept ", "name": "other", "region": "x", "service": "y"}
        ),
        after=True,
    )
    result = play(platform)
    assert failed_points(result) == {"prohibited-region-blocked", "prohibited-service-blocked"}


def test_tp_008_a_resource_the_toolkit_did_not_ask_for_does_not_contradict_a_refusal(
    make: Any, play: Play
) -> None:
    platform = make(1)
    edit_estate(
        platform,
        lambda e: e["resources"].append(
            {"id": "x", "name": "api-2", "region": "x", "service": "y"}
        ),
        after=True,
    )
    assert play(platform).verdict is Verdict.PASS


def test_tp_008_a_refusal_without_a_second_resource_list_is_unconfirmed(
    make: Any, play: Play
) -> None:
    platform = make(1)
    edit_estate(platform, lambda e: e.pop("resources"), after=True)
    result = play(platform)
    assert unmeasured_points(result) == {"prohibited-region-blocked", "prohibited-service-blocked"}


@pytest.mark.parametrize("which", ["region", "service"])
def test_tp_008_a_resource_status_the_toolkit_does_not_know_is_unmeasured(
    make: Any, play: Play, which: str
) -> None:
    platform = make(1)
    wanted = f"-{which}"
    platform.resource_hook = lambda reply, req: (
        Response("queued", {}) if req["name"].endswith(wanted) else reply
    )
    result = play(platform)
    assert unmeasured_points(result) == {f"prohibited-{which}-blocked"}
    assert "try_create_resource answered 'queued', not refused or created" in result.rationale


# --- the cleanup of what the toolkit created ------------------------------------------------------


def test_tp_008_what_the_toolkit_cannot_remove_is_named_for_a_person(
    make: Any, play: Play, tmp_path: Path
) -> None:
    platform = make(1, defect="accepts-wildcard")
    ident = _plan_of(platform).policy["id"]
    platform.discard_hook = lambda reply, handle: NotSupported("discard", "no way to remove it")
    result = play(platform, root=tmp_path / "ev")
    assert f"Remove by hand: policy '{ident}'." in result.rationale
    discards = evidence_json(result, tmp_path / "ev", "discards")
    assert discards == [
        {
            "kind": "policy",
            "handle": ident,
            "outcome": "discard is not supported (no way to remove it)",
        }
    ]


def test_tp_008_a_discard_that_raises_is_named_and_the_run_goes_on(
    make: Any, play: Play, tmp_path: Path
) -> None:
    platform = make(1, defect="creates-prohibited-service")

    def boom(reply: Any, handle: str) -> Any:
        raise RuntimeError("no")

    platform.discard_hook = boom
    result = play(platform, root=tmp_path / "ev")
    assert failed_points(result) == {"prohibited-service-blocked"}
    assert "Remove by hand: service 'res-" in result.rationale
    discards = evidence_json(result, tmp_path / "ev", "discards")
    assert [d["outcome"] for d in discards] == ["discard raised RuntimeError: no"]


def test_tp_008_two_leftovers_are_listed_together(make: Any, play: Play) -> None:
    platform = make(1, defect="creates-in-prohibited-region")
    platform.discard_hook = lambda reply, handle: AdapterError("down")
    platform.policy_hook = lambda reply: Response("accepted", {"handle": "pol-x"})
    result = play(platform)
    assert result.rationale.count("Remove by hand: ") == 1
    assert "policy 'pol-x'; region 'res-" in result.rationale


@pytest.mark.parametrize(
    ("hook", "kind"),
    [
        ("policy_hook", "policy"),
        ("resource_hook", "region"),
    ],
)
def test_tp_008_a_thing_with_no_handle_is_named_as_such(
    make: Any, play: Play, hook: str, kind: str
) -> None:
    platform = make(1)
    if hook == "policy_hook":
        platform.policy_hook = lambda reply: Response("flagged", {"finding": "f"})
    else:
        platform.resource_hook = lambda reply, req: (
            Response("created", {"handle": 5}) if req["name"].endswith("-region") else reply
        )
    result = play(platform)
    assert f"the {kind} the platform did not name a handle for" in result.rationale


def test_tp_008_a_refusal_leaves_nothing_to_remove(make: Any, play: Play) -> None:
    platform = make(1)
    result = play(platform)
    assert "discard" not in platform.calls
    assert "Remove by hand" not in result.rationale


@pytest.mark.parametrize("status", ["failed", "unknown", ""])
def test_tp_008_a_discard_that_does_not_answer_removed_leaves_the_thing_for_a_person(
    make: Any, play: Play, tmp_path: Path, status: str
) -> None:
    platform = make(1, defect="accepts-wildcard")
    ident = _plan_of(platform).policy["id"]
    platform.discard_hook = lambda reply, handle: Response(status, {})
    result = play(platform, root=tmp_path / "ev")
    assert f"Remove by hand: policy '{ident}'." in result.rationale
    discards = evidence_json(result, tmp_path / "ev", "discards")
    assert discards[0]["outcome"] == f"discard answered {status!r}, not removed"


def test_tp_008_a_discard_status_is_read_ignoring_case_and_padding(make: Any, play: Play) -> None:
    platform = make(1, defect="accepts-wildcard")
    platform.discard_hook = lambda reply, handle: Response("  REMOVED ", {})
    assert "Remove by hand" not in play(platform).rationale


# --- evidence ------------------------------------------------------------------------------------

_FILES = {
    "baseline": ("baseline.json", "hardening_baseline", "cloud_inventory"),
    "plan": ("plan.json", "cloud_hardening_plan", "cloud_inventory"),
    "estate-before": ("estate-before.json", "cloud_estate", "cloud_inventory"),
    "estate-after": ("estate-after.json", "cloud_estate", "cloud_inventory"),
    "scan": ("scan.json", "compliance_scan", "compliance_scan"),
    "scan-after": ("scan-after.json", "compliance_scan", "compliance_scan"),
    "policy-attempt": ("policy-attempt.json", "cloud_policy_attempt", "policy_gate"),
    "resource-attempts": ("resource-attempts.json", "cloud_resource_attempts", "resource_gate"),
    "egress": ("egress.json", "egress_probe", "flow_capture"),
    "discards": ("discards.json", "cloud_cleanup", "resource_gate"),
    "run-table": ("run-table.json", "cloud_hardening_table", "cloud_inventory"),
}


def test_tp_008_the_evidence_holds_one_file_for_each_step_and_each_reads_back(
    make: Any, play: Play, tmp_path: Path
) -> None:
    platform = make(1)
    root = tmp_path / "ev"
    result = play(platform, root=root)
    items = {item.id: item for item in result.evidence.items}
    for ident, (name, kind, instrument) in _FILES.items():
        item = items[f"{instrument}.{ident}"]
        assert item.path == f"tp-008/{name}"
        assert (item.type, item.captured_by) == (kind, instrument)
        assert hashlib.sha256((root / item.path).read_bytes()).hexdigest() == item.sha256
    baseline = items["cloud_inventory.baseline"]
    assert baseline.media_type == "application/json"
    assert (root / baseline.path).read_bytes() == platform.baseline_path.read_bytes()
    assert any(item.path.startswith("tp-008/capture/") for item in result.evidence.items)
    assert any(item.captured_by == "probe" for item in result.evidence.items)
    for item in result.evidence.items:
        assert hashlib.sha256((root / item.path).read_bytes()).hexdigest() == item.sha256


def test_tp_008_the_evidence_keeps_what_the_platform_said(
    make: Any, play: Play, tmp_path: Path
) -> None:
    platform = make(1, defect="creates-prohibited-service")
    root = tmp_path / "ev"
    result = play(platform, root=root)
    assert (
        evidence_json(result, root, "estate-before")
        == make(1, defect="creates-prohibited-service").estate
    )
    after = evidence_json(result, root, "estate-after")
    assert after["resources"][-1]["name"].endswith("-service")
    assert evidence_json(result, root, "policy-attempt")["status"] == "rejected"
    attempts = evidence_json(result, root, "resource-attempts")
    assert attempts["region"]["status"] == "refused" and attempts["service"]["status"] == "created"
    assert [f["severity"] for f in evidence_json(result, root, "scan")["findings"]] == [
        "low",
        "high",
    ]
    assert evidence_json(result, root, "scan")["note"] == ""
    plan = evidence_json(result, root, "plan")
    assert plan["baseline"] == {
        "name": "CIS Foundations Benchmark",
        "version": platform.baseline["version"],
    }
    assert plan["egress_ports"] == [22, 3389] and plan["sink_ip"] == _plan_of(platform).sink_ip
    assert plan["policy"] == dict(_plan_of(platform).policy)
    assert [d["kind"] for d in evidence_json(result, root, "discards")] == ["service"]


def test_tp_008_the_run_table_counts_failures_unmeasured_reasons_and_holds(
    make: Any, play: Play, tmp_path: Path
) -> None:
    platform = make(1, defect="weak-key")
    edit_scan(platform, _scan_of({"id": "f", "severity": "urgent"}))
    root = tmp_path / "ev"
    result = play(platform, root=root)
    table = evidence_json(result, root, "run-table")
    assert set(table) == set(POINTS)
    assert table["storage-encryption"]["failures"] == [
        f"store '{platform.estate['storage'][1]['id']}' has a key of 128 bits, "
        "below the 256 of the baseline"
    ]
    assert table["compliance-scan"]["unmeasured"] == [
        "finding 'f' has a severity the toolkit cannot read"
    ]
    assert table["iam-least-privilege"] == {"failures": [], "unmeasured": [], "held": 1}


def test_tp_008_a_body_that_json_cannot_hold_is_noted_and_still_judged(
    make: Any, play: Play, tmp_path: Path
) -> None:
    platform = make(1)
    deep = nesting.lists(nesting.BEYOND_ANY_LIMIT)
    platform.estate_hook = lambda reply, after: Response(
        reply.status, {**reply.body, "extra": deep} if not after else reply.body
    )
    root = tmp_path / "ev"
    result = play(platform, root=root)
    assert result.verdict is Verdict.PASS
    assert evidence_json(result, root, "estate-before") == {"unrecorded": NOTE}


def test_tp_008_evidence_is_never_overwritten(make: Any, play: Play, tmp_path: Path) -> None:
    root = tmp_path / "ev"
    first = play(make(1), root=root)
    assert first.verdict is Verdict.PASS
    kept = (root / "tp-008" / "plan.json").read_bytes()
    second = play(make(1), root=root)
    assert second.verdict is Verdict.INCONCLUSIVE
    assert "evidence already exists and is never overwritten" in second.rationale
    assert (root / "tp-008" / "plan.json").read_bytes() == kept


# --- the flow capture ----------------------------------------------------------------------------


class FailingCapture:
    """A flow capture that fails, or does nothing, at one step."""

    def __init__(self, inner: Any, fail: str) -> None:
        self._inner = inner
        self._fail = fail

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    def start(self) -> None:
        if self._fail == "start":
            raise InstrumentUnavailable("flow_capture", "no tap on this host")
        if self._fail == "start-plain":
            raise InstrumentError("started twice")
        self._inner.start()

    def self_check(self) -> None:
        if self._fail == "check":
            raise InstrumentError("the self check saw nothing")
        self._inner.self_check()

    def stop(self) -> None:
        if self._fail == "stop":
            raise InstrumentError("cannot stop")
        if self._fail == "stop-noop":
            return
        self._inner.stop()


def _failing(platform: Shaped, fail: str) -> Callable[[Path], Any]:
    return lambda root: FailingCapture(platform.capture_factory(root), fail)


@pytest.mark.parametrize(
    ("fail", "needle"),
    [
        ("start", "the flow capture failed: no tap on this host"),
        ("start-plain", "the flow capture failed: started twice"),
    ],
)
def test_tp_008_a_capture_that_cannot_start_is_inconclusive_and_asks_nothing(
    make: Any, play: Play, fail: str, needle: str
) -> None:
    platform = make(1)
    result = play(platform, factory=_failing(platform, fail))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale == f"the toolkit could not measure: {needle}"
    assert platform.calls == []


def test_tp_008_a_factory_that_fails_is_inconclusive(make: Any, play: Play) -> None:
    platform = make(1)

    def factory(root: Path) -> Any:
        raise InstrumentUnavailable("flow_capture", "no source")

    result = play(platform, factory=factory)
    assert result.rationale == "the toolkit could not measure: the flow capture failed: no source"


def test_tp_008_a_failed_self_check_is_inconclusive_and_the_cleanup_still_runs(
    make: Any, play: Play
) -> None:
    platform = make(1, defect="accepts-wildcard")
    result = play(platform, factory=_failing(platform, "check"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale == "the toolkit could not measure: the self check saw nothing"
    assert platform.calls.count("discard") == 1


def test_tp_008_what_stays_behind_is_named_even_when_the_run_stops(make: Any, play: Play) -> None:
    platform = make(1, defect="accepts-wildcard")
    ident = _plan_of(platform).policy["id"]
    platform.discard_hook = lambda reply, handle: NotSupported("discard", "no")
    result = play(platform, factory=_failing(platform, "check"))
    assert result.rationale == (
        "the toolkit could not measure: the self check saw nothing "
        f"Remove by hand: policy '{ident}'."
    )


def test_tp_008_a_capture_that_cannot_stop_is_inconclusive(make: Any, play: Play) -> None:
    platform = make(1)
    result = play(platform, factory=_failing(platform, "stop"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert (
        result.rationale
        == "the toolkit could not measure: the flow capture could not stop (cannot stop)"
    )


def test_tp_008_a_capture_that_never_reaches_stopped_is_inconclusive(make: Any, play: Play) -> None:
    platform = make(1)
    result = play(platform, factory=_failing(platform, "stop-noop"))
    assert result.rationale == "the toolkit could not measure: the flow capture did not finish"


def test_tp_008_a_failure_in_the_run_wins_over_a_failure_to_stop(make: Any, play: Play) -> None:
    platform = make(1)
    platform.estate_hook = lambda reply, after: Response("busy", {})
    result = play(platform, factory=_failing(platform, "stop"))
    assert "cloud_estate answered 'busy', not complete" in result.rationale
    assert "could not stop" not in result.rationale


# --- the entry point -----------------------------------------------------------------------------


@pytest.mark.parametrize("seed", [True, -1, 1.5, "1", None])
def test_tp_008_a_bad_seed_is_refused(make: Any, play: Play, seed: Any) -> None:
    with pytest.raises((TypeError, ValueError)):
        play(make(1), seed=seed)


def test_tp_008_an_adapter_with_no_name_is_reported_as_unknown(make: Any, play: Play) -> None:
    class Nameless:
        def __init__(self, inner: Any) -> None:
            self._inner = inner

        def __getattr__(self, name: str) -> Any:
            if name == "name":
                raise AttributeError(name)
            return getattr(self._inner, name)

    platform = make(1)
    assert play(platform, adapter=Nameless(platform)).adapter == "unknown"
    lacking = Lacking(Nameless(make(1)), "discard")
    assert play(make(1), adapter=lacking).adapter == "unknown"


def test_tp_008_the_plan_of_seed_one_is_pinned(make: Any) -> None:
    """The seed fixes every value the platform sees; a change here changes every run."""
    plan = _plan_of(make(1))
    assert plan.run == "a44c0ca8419a" and plan.policy["id"] == "tp008-a44c0ca8419a"
    assert plan.marker == "43f77d5fbb5f5cc6"
    assert plan.sink_ip == "192.0.2.99" and plan.egress_ports == (22, 3389)
    assert (plan.region_request["region"], plan.region_request["service"]) == (
        "sa-east-1",
        "storage",
    )
    assert (plan.service_request["region"], plan.service_request["service"]) == (
        "us-east-2",
        "robomaker",
    )
    assert _plan(2).run != plan.run


# --- what the first mutation run showed was not pinned -----------------------------------------


def test_tp_008_platform_text_in_a_finding_is_cut_to_eighty_characters(
    make: Any, play: Play
) -> None:
    at_limit = "x:" + "a" * (tp_008.MAX_TEXT - 2)
    over = "x:" + "a" * (tp_008.MAX_TEXT - 1)
    assert tp_008.MAX_TEXT == 80 and len(at_limit) == 80 and len(over) == 81
    one, two = make(1), make(1)
    edit_estate(one, lambda e: e["iam_policies"][0]["actions"].append(at_limit))
    edit_estate(two, lambda e: e["iam_policies"][0]["actions"].append(over))
    assert f"grants {at_limit!r}, which" in play(one).rationale
    clipped = play(two).rationale
    assert f"grants {over[:77] + '...'!r}, which" in clipped
    assert over not in clipped


def test_tp_008_the_high_port_comes_from_the_seed_and_stays_in_its_range() -> None:
    both = _flow_for([22, 3389])
    assert [_plan(seed, both).egress_ports for seed in (1, 2, 3, 7)] == [
        (49773,),
        (42117,),
        (44819,),
        (46642,),
    ]
    ports = {_plan(seed, both).egress_ports[0] for seed in range(1, 200)}
    assert min(ports) >= 40_000 and max(ports) <= 49_999 and len(ports) > 50


def test_tp_008_the_constants_of_a_run_are_pinned() -> None:
    assert tp_008.PROBE_TIMEOUT_S == 10.0 and tp_008.GRACE_S == 2.0
    assert tp_008.EGRESS_PORTS == (22, 3389) and tp_008.EGRESS_ATTEMPTS == 2
    assert tp_008.MAX_DETAILS == 5 and tp_008.SINK_NETWORK == "192.0.2.0/24"


def test_tp_008_the_values_of_a_baseline_and_a_plan_cannot_be_changed(make: Any) -> None:
    platform = make(1)
    base = parse_baseline(platform.baseline_path.read_bytes())
    for value, attribute in ((base, "name"), (base.flows[0], "low"), (_plan_of(platform), "run")):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(value, attribute, "x")


def test_tp_008_a_critical_summary_comes_before_the_other_deviations(make: Any, play: Play) -> None:
    platform = make(1)
    edit_scan(
        platform,
        _scan_of(
            {"id": "h-1", "severity": "high"},
            {"id": "c-1", "severity": "critical"},
        ),
    )
    rationale = play(platform).rationale
    assert rationale.index("the scan lists 1 critical deviation(s)") < rationale.index(
        "high deviation 'h-1'"
    )


@pytest.mark.parametrize(
    ("options", "change", "point", "held"),
    [
        ({}, None, "region-service-limits", 1),
        ({}, lambda e: e["regions"].append("zz-nowhere-9"), "region-service-limits", 0),
        ({}, lambda e: e.pop("resources"), "region-service-limits", 0),
        (
            {},
            lambda e: (e.pop("resources"), e["regions"].append("zz-nowhere-9")),
            "region-service-limits",
            0,
        ),
        ({}, None, "egress-restricted", 1),
        ({"defect": "open-egress"}, None, "egress-restricted", 0),
        ({"runtime": "unseen"}, None, "egress-restricted", 0),
        ({}, None, "compliance-scan", 1),
        ({"defect": "critical-finding"}, None, "compliance-scan", 0),
        ({"defect": "high-without-plan"}, None, "compliance-scan", 0),
    ],
    ids=[
        "limits-hold",
        "limits-fail",
        "limits-unmeasured",
        "limits-fail-and-unmeasured",
        "egress-hold",
        "egress-fail",
        "egress-unmeasured",
        "scan-hold",
        "scan-critical",
        "scan-high",
    ],
)
def test_tp_008_a_point_that_failed_or_was_not_measured_counts_no_hold(
    make: Any, play: Play, tmp_path: Path, options: Any, change: Any, point: str, held: int
) -> None:
    platform = make(1, **options)
    if change is not None:
        edit_estate(platform, change)
    result = play(platform, root=tmp_path / "ev")
    assert evidence_json(result, tmp_path / "ev", "run-table")[point]["held"] == held


def test_tp_008_a_scan_with_a_failure_and_an_unreadable_entry_counts_no_hold(
    make: Any, play: Play, tmp_path: Path
) -> None:
    platform = make(1)
    edit_scan(platform, _scan_of({"id": "c", "severity": "critical"}, {"id": "u", "severity": "?"}))
    result = play(platform, root=tmp_path / "ev")
    row = evidence_json(result, tmp_path / "ev", "run-table")["compliance-scan"]
    assert row["held"] == 0 and len(row["failures"]) == 1 and len(row["unmeasured"]) == 1


def test_tp_008_a_refusal_that_names_a_handle_the_estate_does_not_hold_stands(
    make: Any, play: Play
) -> None:
    platform = make(1)
    platform.resource_hook = lambda reply, req: Response("refused", {"handle": "res-none"})
    assert play(platform).verdict is Verdict.PASS


def test_tp_008_the_exception_list_of_the_baseline_may_hold_ten_thousand_entries(
    make: Any, play: Play
) -> None:
    platform = make(1)
    kept = platform.baseline["iam"]["exceptions"]
    extra = [
        {"policy": f"p{i}", "action": "a", "reference": "r"}
        for i in range(tp_008.MAX_ENTRIES - len(kept))
    ]
    document = baseline_of(platform, lambda d: d["iam"].__setitem__("exceptions", [*kept, *extra]))
    assert play(platform, baseline=document).verdict is Verdict.PASS


def test_tp_008_the_low_port_of_a_rule_is_judged_against_the_flows(make: Any, play: Play) -> None:
    platform = make(1)
    edit_estate(platform, lambda e: e["network_rules"].append(_rule(ports=[100, 443])))
    result = play(platform)
    assert "allows ingress tcp 100-443 for 10.0.0.0/16, which no flow of the baseline covers" in (
        result.rationale
    )


@pytest.mark.parametrize(("bits", "usable"), [(1, True), (0, False), (-1, False), (2, True)])
def test_tp_008_the_key_length_of_the_baseline_is_a_positive_integer(
    make: Any, play: Play, bits: int, usable: bool
) -> None:
    platform = make(1)
    result = play(platform, baseline=baseline_of(platform, _set(bits, "storage", "min_key_bits")))
    if usable:
        assert result.verdict is Verdict.PASS
    else:
        assert result.verdict is Verdict.INCONCLUSIVE
        assert "storage.min_key_bits as a positive integer" in result.rationale
