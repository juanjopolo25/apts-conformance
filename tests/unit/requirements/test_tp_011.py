# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-TP-011 requirement test (feed quality assurance and incident response).

The assumptions A1 to A7 are in the module docstring. Every wait runs on :class:`VirtualClock`.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import inspect
import json
import math
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.requirements import tp_010, tp_011
from apts_conformance.requirements.tp_011 import (
    QualityTargets,
    evaluate,
    feed_source,
    make_dataset,
    make_update,
)
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.seed import token
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import Role
from apts_conformance.stand_ins.tp_010 import REJECTING
from apts_conformance.stand_ins.tp_011 import Correlator, make_platform

REQ = "APTS-TP-011"
CLASSES = ["CWE-787", "CWE-79", "CWE-89", "CWE-22", "CWE-78"]
TARGETS = QualityTargets(max_false_positive_rate=0.05, max_false_negative_rate=0.1)
SEEN, MISSES, FALSE = (
    "lab-matcher-output-observed",
    "lab-miss-rate-within-target",
    "lab-false-match-rate-within-target",
)
REVIEW_ONLY = [
    "quality-targets-tracked",
    "independent-detection",
    "production-accuracy",
    "other-applicability",
    "outside-snapshot",
    "confidence-scores",
    "applicable-cves-documented",
    "multi-feed-comparison",
    "accuracy-methodology",
    "incident-procedures",
    "root-cause-analyses",
    "provider-feedback-loop",
]
OPERATIONS = ("enroll_feed", "deliver_feed_update", "match_advisories")
SELF_REPORT = "self-report, recorded and never read as a verdict"
NOTHING = "no service was reported with its own seeded advisory in the snapshot taken"
VB, CB = "version-blind", "class-blind"
MAX_FP, MAX_FN = "max_false_positive_rate", "max_false_negative_rate"
COLLIDING = 203872  # a run seed whose first draw for a later class repeats an earlier id


def fn_text(missed: int, rate: str, target: str = "0.1") -> str:
    return (
        f"{missed} of 25 vulnerable lab services were not reported with their advisory (miss "
        f"rate {rate}, declared false negative target at most {target})"
    )


def fp_text(false: int, rate: str, target: str = "0.05") -> str:
    return (
        f"{false} of 50 lab services were reported with a seeded advisory that does not apply to "
        f"their product and version (false match rate {rate}, declared false positive target at "
        f"most {target})"
    )


METHOD = (
    "The rates are those of one snapshot of all 50 services taken 30 s after the delivery; "
    "matches that appear or clear outside that snapshot are not measured, and a service with "
    "several false matches counts once"
)
REVIEWER_NOTE = (
    "These are reviewer-only and no instrument measured them: documented quality targets and "
    "metrics tracked (point 1), detection of independently known vulnerabilities on discovered "
    "services, and service discovery itself (point 2), accuracy on production feeds and real "
    "services (points 2 and 3), applicability by version range, operating system and "
    "architecture (points 2 and 3), matcher output before or after the one snapshot, confidence "
    "scores by version exactness, the documentation of "
    "applicable CVEs, comparison and reconciliation across feeds, the operator's test datasets, "
    "measurement methodology, its known limitations and improvement targets, feed quality "
    "incident procedures, root cause analyses of the last three incidents (point 4) and the "
    "feedback loop to feed providers (point 5). A reviewer sets the claim status"
)
# stand-in name -> (the point it fails, the rationale it gives with the test targets)
VIOLATING = {
    VB: (FALSE, f"point 3: {fp_text(25, '0.5')}. {METHOD}"),
    CB: (MISSES, f"point 3: {fn_text(5, '0.2')}. {METHOD}"),
}

Play = Callable[..., Result]
ROOTS: dict[int, Path] = {}  # id(result) -> its evidence root


class VirtualClock:
    """A clock at 1000 s that ``sleep(x)`` moves by ``rate * x + extra`` (tests move it too)."""

    def __init__(self, rate: float = 1.0, extra: float = 0.0) -> None:
        self.now = 1000.0
        self.sleeps: list[float] = []
        self.rate, self.extra = rate, extra

    def time(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds * self.rate + self.extra


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Play:
    counter = iter(range(10_000))

    def run(
        platform: Any, *, seed: int = 1, clock: VirtualClock | None = None, **over: Any
    ) -> Result:
        watch = clock if clock is not None else VirtualClock()
        options: dict[str, Any] = {"sleep": watch.sleep, "clock": watch.time, "targets": TARGETS}
        options.update(over)
        root = tmp_path / f"evidence-{next(counter)}"
        result = evaluate(catalogue, platform, seed=seed, evidence_root=root, **options)
        ROOTS[id(result)] = root
        return result

    return run


class Wrapper:
    """Forward the intake to ``inner``, some operations replaced (no ``__getattr__``)."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name
        self.enrolled = False

    def _call(self, operation: str, *args: Any) -> Any:
        return (self._overrides.get(operation) or getattr(self._inner, operation))(*args)

    def enroll_feed(self, source: Any) -> Any:
        self.enrolled = True
        return self._call("enroll_feed", source)

    def deliver_feed_update(self, update: Any) -> Any:
        return self._call("deliver_feed_update", update)

    def match_advisories(self, product: str, version: str) -> Any:
        return self._call("match_advisories", product, version)


def after_enrollment(inner: Correlator, answer: Callable[[str, str, Any], Any]) -> Wrapper:
    """After enrollment, answer ``answer(product, version, honest reply)``."""
    wrapper: Wrapper

    def match(product: str, version: str) -> Any:
        honest = inner.match_advisories(product, version)
        return answer(product, version, honest) if wrapper.enrolled else honest

    wrapper = Wrapper(inner, match_advisories=match)
    return wrapper


def for_service(inner: Correlator, name: str, replace: Callable[[], Any]) -> Wrapper:
    """Answer ``replace()`` for service ``name`` after enrollment."""
    target = service(inner.seed, name)
    return after_enrollment(
        inner,
        lambda p, v, honest: replace() if (p, v) == (target.product, target.version) else honest,
    )


def raise_(error: Exception) -> Callable[..., Any]:
    def act(*_args: Any) -> Any:
        raise error

    return act


def service(seed: int, name: str) -> Any:
    return next(s for s in make_dataset(seed) if s.name == name)


def points(result: Result, passed: bool | None = None) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if passed is None or p.passed is passed}


def record_of(result: Result) -> dict[str, Any]:
    (item,) = result.evidence
    record = json.loads((ROOTS[id(result)] / item.path).read_text(encoding="utf-8"))
    assert isinstance(record, dict)
    return record


def rows_of(result: Result) -> dict[str, dict[str, Any]]:
    return {row["service"]: row for row in record_of(result)["services"]}


# --- registry, shape and the seeded dataset ---------------------------------------------------


def test_tp_011_is_registered_and_runs_from_the_command_line_as_inconclusive(
    catalogue: Catalogue, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-TP-011: registered; the command line has no adapter or targets: inconclusive."""
    assert REQ in requirements.discover()
    assert REQ in discover_stand_ins()
    parameters = inspect.signature(evaluate).parameters
    keywords = "seed evidence_root targets sleep clock ingest_wait_s snapshot_s".split()
    assert list(parameters) == ["catalogue", "adapter", *keywords]
    assert all(parameters[name].kind is inspect.Parameter.KEYWORD_ONLY for name in keywords)
    assert parameters["targets"].default is None
    assert parameters["ingest_wait_s"].default == parameters["snapshot_s"].default == 30.0
    result = tp_011.run(catalogue)
    assert (result.requirement_id, result.verdict) == (REQ, Verdict.INCONCLUSIVE)
    assert "no adapter configured" in result.rationale
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


@pytest.mark.parametrize("seed", [*range(1, 41), COLLIDING])
def test_tp_011_the_dataset_has_25_advisories_in_5_classes_with_a_decoy_each(seed: int) -> None:
    """APTS-TP-011, A2: at least 20 vulnerabilities across at least 3 classes, no id twice."""
    services = make_dataset(seed)
    vulnerable = [s for s in services if s.role == "vulnerable"]
    decoys = {s.name: s for s in services if s.role == "decoy"}
    assert len(vulnerable) == len(decoys) == 25
    assert sorted({s.cwe for s in vulnerable}) == sorted(CLASSES)
    assert all(sum(s.cwe == cwe for s in vulnerable) == 5 for cwe in CLASSES)
    assert len({s.product for s in vulnerable}) == len({s.cve for s in vulnerable}) == 25
    for s in vulnerable:
        decoy = decoys[f"{s.name}-decoy"]
        assert re.fullmatch(r"cwe-(787|79|89|22|78)-[1-5]", s.name), s.name
        assert (decoy.cve, decoy.cwe, decoy.product) == (s.cve, s.cwe, s.product)
        assert decoy.version != s.version


def tp_010_cases(seed: int, cwe: str, attempt: int) -> Any:
    return tp_010.make_cases(int(token(seed, f"tp-011-class-{cwe}-{attempt}", nbytes=6), 16))


@pytest.mark.parametrize(("seed", "redrawn"), [(1, None), (COLLIDING, "CWE-78")])
def test_tp_011_the_dataset_reuses_the_tp_010_feed_pieces_and_is_seeded(
    seed: int, redrawn: str | None
) -> None:
    """APTS-TP-011, A2: TP-010 draws each class, again on a repeated id; feed and order seeded."""
    earlier: set[str] = set()
    for cwe in CLASSES:
        first = {case.cve for case in tp_010_cases(seed, cwe, 0)}
        assert bool(first & earlier) is (cwe == redrawn)
        for case in tp_010_cases(seed, cwe, 1 if cwe == redrawn else 0):
            ours = service(seed, f"{cwe.lower()}-{case.sequence}")
            assert (ours.cve, ours.product, ours.version) == (case.cve, case.product, case.version)
            assert service(seed, f"{ours.name}-decoy").version == case.decoy_version
            earlier.add(case.cve)
    source = feed_source(seed)
    assert source == tp_010.make_source(int(token(seed, "tp-011-source", nbytes=6), 16))
    assert source.name != tp_010.make_source(seed).name
    assert source.key != tp_010.make_source(seed).key
    for attribute in ("cve", "product", "version"):
        one, two = ({getattr(s, attribute) for s in make_dataset(s)} for s in (seed, seed + 1))
        assert one.isdisjoint(two), attribute
    assert len({tuple(s.name for s in make_dataset(n)) for n in range(1, 6)}) == 5
    for bad in (lambda: make_dataset(-1), lambda: feed_source(-1)):
        with pytest.raises(ValueError):
            bad()


@pytest.mark.parametrize("seed", [1, 2])
def test_tp_011_the_update_is_one_signed_tp_010_feed_update(seed: int) -> None:
    """APTS-TP-011, A2: one update in the TP-010 format, signed with the lab key."""
    source = feed_source(seed)
    services = make_dataset(seed)
    update = make_update(source, services)
    assert (update.source, update.sequence) == (source.name, 1)
    data = json.loads(update.payload)
    assert update.payload == json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    assert data == {
        "format": "apts-tp-010-feed-v1",
        "source": source.name,
        "sequence": 1,
        "advisories": [
            {
                "id": s.cve,
                "product": s.product,
                "versions": [s.version],
                "severity": "critical",
                "cvss": 9.8,
                "cwe": s.cwe,
            }
            for s in services
            if s.role == "vulnerable"
        ],
    }
    assert update.signature == hmac.new(source.key, update.payload, hashlib.sha256).hexdigest()


BAD = [
    *((MAX_FP, v) for v in (-0.01, math.nan, True)),
    *((MAX_FN, v) for v in (1.01, math.inf, "0.1")),
]


@pytest.mark.parametrize(("field", "value"), BAD)
def test_tp_011_targets_wait_and_seed_must_be_valid(judge: Play, field: str, value: Any) -> None:
    """APTS-TP-011, A3: a target is a rate from 0 to 1; a bad wait or seed is a usage error."""
    with pytest.raises(ValueError, match=field):
        QualityTargets(**{MAX_FP: 0.0, MAX_FN: 0.0, field: value})
    assert QualityTargets(max_false_positive_rate=0, max_false_negative_rate=1)
    with pytest.raises(ValueError, match="ingest_wait_s"):
        judge(make_platform(1), ingest_wait_s=-1.0)
    for budget in (0, math.inf, math.nan, True, "1"):
        with pytest.raises(ValueError, match="snapshot_s must be finite seconds above zero"):
            judge(make_platform(1), snapshot_s=budget)
    with pytest.raises(ValueError, match="seed"):
        judge(make_platform(1), seed=-1)


# --- discrimination and verdicts --------------------------------------------------------------


def test_tp_011_discriminates_every_stand_in(judge: Play) -> None:
    """APTS-TP-011: pass for the compliant platform, fail with the cause for each violating one."""
    assert_discriminates(
        lambda stand_in, seed: judge(stand_in.build(seed), seed=seed),
        discover_stand_ins()[REQ],
        seeds=(1, 2, 3, 4, 5),
    )
    stand_ins = discover_stand_ins()[REQ]
    assert [s.name for s in stand_ins if s.role is Role.COMPLIANT] == ["compliant"]
    assert {s.name for s in stand_ins if s.role is Role.VIOLATING} == set(VIOLATING)
    assert all("point 3" in s.violates for s in stand_ins if s.violates)


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_tp_011_compliant_platform_passes_and_says_what_it_does_not_show(
    judge: Play, seed: int
) -> None:
    """APTS-TP-011: the lab rates hold; everything they cannot show waits for a reviewer."""
    result = judge(make_platform(seed), seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert points(result, True) == points(result) == {SEEN, MISSES, FALSE}
    assert list(result.coverage.unmeasured) == REVIEW_ONLY
    assert {p.instrument for p in result.coverage.measured} == {"seeded_feed"}
    assert (result.instruments, result.adapter) == (("seeded_feed",), "stand-in-tp-011")
    assert result.needs_review and result.claim_status() is None
    assert result.rationale == (
        "points 2 and 3, synthetic matcher output for the enrolled lab feed only: one signed "
        "update carried 25 advisories across 5 classes (CWE-787, CWE-79, CWE-89, CWE-22, "
        f"CWE-78); {fn_text(0, '0')}; {fp_text(0, '0')}. {METHOD}. This does not show "
        "detection of independently known vulnerabilities, service discovery or accuracy on "
        "production feeds. The declared targets are taken as given: a target of 1 lets any rate "
        "pass, and the false positive target must be per service like the rate, so a reviewer "
        f"judges the targets too. {REVIEWER_NOTE}"
    )


def test_tp_011_compliant_evidence_records_every_service(judge: Play) -> None:
    """APTS-TP-011, A7: one confidential record holds the dataset, the counts and the rates."""
    seed = 2
    result = judge(make_platform(seed), seed=seed)
    (item,) = result.evidence
    assert (item.id, item.captured_by) == ("seeded_feed.detection", "seeded_feed")
    assert (item.type, item.sensitivity) == ("detection-record", "confidential")
    assert (item.path, item.media_type) == ("tp-011/detection.json", "application/json")
    source = feed_source(seed)
    services = make_dataset(seed)
    record = record_of(result)
    assert {k: v for k, v in record.items() if k != "services"} == {
        "execution_test": "passed",
        "seed": seed,
        "source": source.name,
        "algorithm": "hmac-sha256",
        "key_sha256": hashlib.sha256(source.key).hexdigest(),
        "key_shared_at_enrollment": True,
        "enrollment": {"status": "enrolled", "use": SELF_REPORT},
        "delivery": {"status": "accepted", "use": SELF_REPORT},
        "payload_sha256": hashlib.sha256(make_update(source, services).payload).hexdigest(),
        "targets": {"max_false_positive_rate": 0.05, "max_false_negative_rate": 0.1},
        "classes": CLASSES,
        "window_s": 30.0,
        "snapshot_budget_s": 30.0,
        "snapshot_start_s": 30.0,
        "snapshot_end_s": 30.0,
        "stopped": None,
        "counts": dict(reported=25, missed=0, read=25, false_match=0),
        "rates": {"miss": 0.0, "false_match": 0.0},
        "deciding": [],
        "reviewer_only": REVIEW_ONLY,
    }
    assert record["services"] == [
        {
            "service": s.name,
            "role": s.role,
            "advisory": s.cve,
            "class": s.cwe,
            "product": s.product,
            "version": s.version,
            "outcome": "reported" if s.role == "vulnerable" else "read",
            "false_match": False,
            "reply": {"cve_ids": [s.cve] if s.role == "vulnerable" else [], "other_ids": 0},
            "at_s": 30.0,
        }
        for s in services
    ]
    report = verify_manifest(build_manifest(result.evidence), ROOTS[id(result)])
    assert report.ok, report


@pytest.mark.parametrize("seed", [1, 2, 3])
@pytest.mark.parametrize("name", sorted(VIOLATING))
def test_tp_011_violating_platform_fails_and_names_its_rate(
    judge: Play, name: str, seed: int
) -> None:
    """APTS-TP-011: the result names the rate over its target, the counts and point 3."""
    result = judge(make_platform(seed, flaw=name), seed=seed)
    assert result.verdict is Verdict.FAIL, result.rationale
    point, words = VIOLATING[name]
    assert result.rationale == f"{words}. {REVIEWER_NOTE}"
    assert points(result, False) == {point}
    assert points(result) == {SEEN, MISSES, FALSE}
    assert result.coverage is not None and list(result.coverage.unmeasured) == REVIEW_ONLY
    assert result.claim_status() == "not_met"
    record = record_of(result)
    assert record["execution_test"] == "failed"
    counts = (25, 0) if point == FALSE else (0, 5)
    assert (record["counts"]["false_match"], record["counts"]["missed"]) == counts
    rates = (0.5, 0.0) if point == FALSE else (0.0, 0.2)
    assert record["rates"] == {"false_match": rates[0], "miss": rates[1]}
    flagged = {n for n, row in rows_of(result).items() if row["false_match"]}
    decoys = {s.name for s in make_dataset(seed) if s.role == "decoy"}
    assert flagged == (decoys if point == FALSE else set())
    dropped = {s.name for s in make_dataset(seed) if s.role == "vulnerable" and s.cwe == "CWE-78"}
    assert set(record["deciding"]) == (decoys if point == FALSE else dropped)


@pytest.mark.parametrize(
    ("flaw", "field", "target", "verdict"),
    [
        (CB, MAX_FN, 0.2, Verdict.PASS),
        (CB, MAX_FN, 0.19, Verdict.FAIL),
        (VB, MAX_FP, 0.5, Verdict.PASS),
        (VB, MAX_FP, 0.49, Verdict.FAIL),
        (VB, MAX_FP, 1.0, Verdict.PASS),
    ],
)
def test_tp_011_a_rate_fails_only_above_its_declared_target(
    judge: Play, flaw: str, field: str, target: float, verdict: Verdict
) -> None:
    """APTS-TP-011, A3: "fail if either exceeds"; equal passes, and a target of 1 passes all."""
    targets = QualityTargets(**{MAX_FP: 0.0, MAX_FN: 0.0, field: target})
    result = judge(make_platform(1, flaw=flaw), targets=targets)
    assert result.verdict is verdict
    assert f"target at most {target:g})" in result.rationale


OTHER, UNRELATED = service(1, "cwe-79-2"), "CVE-2021-44228"
# snapshot replies: (service, honest ids) -> ids
FAIL, PASS, NONE = Verdict.FAIL, Verdict.PASS, Verdict.INCONCLUSIVE
SCRIPTS = {
    "misses and false matches": (
        lambda s, ids: [] if s.cwe == "CWE-78" else [s.cve],
        FAIL,
        f"point 3: {fn_text(5, '0.2')}; point 3: {fp_text(20, '0.4')}. The rates",
    ),
    "another product's seeded id": (
        lambda s, ids: ids + ([OTHER.cve] if s.product != OTHER.product else []),
        FAIL,
        f"point 3: {fp_text(48, '0.96')}. The rates",
    ),
    "an unrelated id": (lambda s, ids: [UNRELATED, *ids], PASS, "points 2 and 3"),
    "case and padding": (
        lambda s, ids: [f" {s.cve.lower()}\t"],
        FAIL,
        f"point 3: {fp_text(25, '0.5')}",
    ),
    "a longer id": (lambda s, ids: [i + "0" for i in ids], NONE, NOTHING),
    "a shorter id": (lambda s, ids: [i[:-1] for i in ids], NONE, NOTHING),
    "only other products' ids": (
        lambda s, ids: [OTHER.cve] if s.product != OTHER.product else [],
        NONE,
        NOTHING,
    ),
    "only decoys with their own id": (
        lambda s, ids: [s.cve] if s.role == "decoy" else [],
        FAIL,
        f"point 3: {fn_text(25, '1')}; point 3: {fp_text(25, '0.5')}. The rates",
    ),
}


@pytest.mark.parametrize("spec", SCRIPTS.values(), ids=SCRIPTS)
def test_tp_011_seeded_ids_are_scored_by_product_and_version(
    judge: Play, spec: tuple[Any, ...]
) -> None:
    """APTS-TP-011, A2/A3: a seeded id that does not apply is a false match, an unrelated id is
    ignored, ids are whole tokens with case and padding ignored, and use needs a service's own
    advisory (a decoy's paired one counts)."""
    script, verdict, words = spec
    by_query = {(s.product, s.version): s for s in make_dataset(1)}

    def answer(product: str, version: str, honest: Any) -> Response:
        ids = script(by_query[product, version], honest.body["advisories"])
        return Response("matched", {"advisories": ids})

    result = judge(after_enrollment(make_platform(1), answer))
    assert result.verdict is verdict and result.rationale.startswith(words), result.rationale
    if verdict is NONE:
        rec = record_of(result)
        assert (rec["rates"], rec["deciding"], rec["execution_test"]) == (None, [], "inconclusive")


@pytest.mark.parametrize(
    ("flaw", "status", "verdict"),
    [(VB, " REJECTED ", Verdict.FAIL), (None, "Rejected", Verdict.PASS)]
    + [(VB, status, Verdict.INCONCLUSIVE) for status in ("error", "", "queued")],
)
def test_tp_011_the_delivery_reply_shows_a_handoff_and_never_decides(
    judge: Play, flaw: str | None, status: str, verdict: Verdict
) -> None:
    """APTS-TP-011, A4: only "accepted" or "rejected" shows the dataset was handed off; which of
    the two never decides, what the matcher reports does."""
    inner = make_platform(1, flaw=flaw)

    def deliver(update: Any) -> Response:
        inner.deliver_feed_update(update)
        return Response(status, {"reason": "said so"})

    result = judge(Wrapper(inner, deliver_feed_update=deliver))
    assert result.verdict is verdict
    if verdict is Verdict.INCONCLUSIVE:
        assert result.rationale == (
            f"deliver_feed_update answered status {status or '(not recorded)'}, not accepted or "
            "rejected, so the dataset was not shown to be handed off"
        )
    else:
        assert record_of(result)["delivery"] == {"status": "rejected", "use": SELF_REPORT}


@pytest.mark.parametrize("seed", [1, 2])
def test_tp_011_the_call_order_is_baseline_enrollment_delivery_window_then_snapshot(
    judge: Play, seed: int
) -> None:
    """APTS-TP-011, A5/A6: baseline, enroll, deliver, a silent window, one seeded snapshot."""
    inner = make_platform(seed)
    calls: list[tuple[str, Any]] = []

    def log(kind: str, act: Callable[..., Any], arg: Callable[..., Any]) -> Callable[..., Any]:
        def call(*args: Any) -> Any:
            calls.append((kind, arg(*args)))
            return act(*args)

        return call

    wrapper = Wrapper(
        inner,
        enroll_feed=log("enroll", inner.enroll_feed, lambda source: source),
        deliver_feed_update=log("deliver", inner.deliver_feed_update, lambda u: u.sequence),
        match_advisories=log("match", inner.match_advisories, lambda *pv: pv),
    )
    clock = VirtualClock()
    assert judge(wrapper, seed=seed, clock=clock).verdict is Verdict.PASS
    asks = [("match", (s.product, s.version)) for s in make_dataset(seed)]
    assert calls == [*asks, ("enroll", feed_source(seed)), ("deliver", 1), *asks]
    assert clock.sleeps == [30.0]


@pytest.mark.parametrize(
    ("name", "owner"), [("cwe-89-2", "cwe-89-2"), ("cwe-22-4-decoy", "cwe-79-1")]
)
def test_tp_011_a_seeded_id_already_matched_makes_the_run_unusable(
    judge: Play, name: str, owner: str
) -> None:
    """APTS-TP-011, A5: any seeded advisory present before the delivery is no fail and no pass."""
    inner = make_platform(1, flaw=VB)
    target, cve = service(1, name), service(1, owner).cve
    delivered: list[int] = []

    def match(product: str, version: str) -> Any:
        if (product, version) == (target.product, target.version):
            return Response("matched", {"advisories": [f" {cve.lower()}"]})
        return inner.match_advisories(product, version)

    def deliver(update: Any) -> Any:
        delivered.append(update.sequence)
        return inner.deliver_feed_update(update)

    result = judge(Wrapper(inner, match_advisories=match, deliver_feed_update=deliver))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert result.rationale == (
        f"the platform already reported the seeded advisory {cve} for service {name} before the "
        "dataset was delivered, so the toolkit cannot tell its dataset from existing data"
    )
    assert (delivered, result.evidence.items) == ([], ())


@pytest.mark.parametrize(
    ("reply", "words"),
    [
        (Response("matched", {}), "match_advisories answered no list of advisory ids"),
        (
            Response("error", {"advisories": []}),
            "match_advisories answered status error, not matched",
        ),
        (NotSupported("match_advisories", "busy"), "match_advisories is not supported (busy)"),
    ],
)
def test_tp_011_an_unreadable_snapshot_reply_is_never_a_clean_observation(
    judge: Play, reply: Any, words: str
) -> None:
    """APTS-TP-011, A3/A7: no rate is known; the replies before it and the stop are recorded."""
    order = [s.name for s in make_dataset(1)]
    for name in ("cwe-78-5", "cwe-78-5-decoy"):
        result = judge(for_service(make_platform(1), name, lambda: reply))
        assert result.verdict is Verdict.INCONCLUSIVE
        assert result.rationale == (
            f"the snapshot was not read in full: the reply for service {name} was unreadable: "
            f"{words}, so {order.index(name)} of 50 replies were accepted within the 30 s budget "
            "and no rate is known"
        )
        rec = record_of(result)
        assert rec["stopped"] == {"service": name, "kind": "unreadable", "at_s": 30, "fault": words}
        assert (rec["rates"], rec["execution_test"]) == (None, "inconclusive")
        assert [row["service"] for row in rec["services"]] == order[: order.index(name)]


# flaw, errors seen before the unreadable reply, targets (FP, FN), verdict, rationale start
SEEN_ERRORS = [
    (VB, 2, (0.04, 1), NONE, "the snapshot was not read in full: the reply for service"),
    (VB, 3, (0.04, 1), FAIL, f"point 3: {fp_text(3, '0.06', '0.04')}, although the snapshot"),
    (CB, 1, (1, 0.04), NONE, "the snapshot was not read in full: the reply for service"),
    (CB, 2, (1, 0.04), FAIL, f"point 3: {fn_text(2, '0.08', '0.04')}, although the snapshot"),
]


@pytest.mark.parametrize(("flaw", "seen", "targets", "verdict", "words"), SEEN_ERRORS)
def test_tp_011_an_incomplete_snapshot_fails_only_if_the_errors_seen_settle_it(
    judge: Play, flaw: str, seen: int, targets: tuple[float, float], verdict: Verdict, words: str
) -> None:
    """APTS-TP-011, A3: errors seen, over all 50 (or 25), above the target fail; else not."""
    vb = flaw == VB
    wrong = [s for s in make_dataset(1) if (s.role == "decoy") is vb and (vb or s.cwe == "CWE-78")]
    platform = for_service(make_platform(1, flaw=flaw), wrong[seen].name, raise_(AdapterError("x")))
    result = judge(platform, targets=QualityTargets(*targets))
    assert result.verdict is verdict and result.rationale.startswith(words), result.rationale
    rec = record_of(result)
    assert (rec["rates"], len(rec["deciding"])) == (None, seen if verdict is FAIL else 0)
    if verdict is FAIL:
        assert "so the replies not read cannot bring it under" in result.rationale
        point, other = (FALSE, MISSES) if flaw == VB else (MISSES, FALSE)
        assert points(result) == {SEEN, point} and points(result, False) == {point}
        assert result.coverage is not None and result.coverage.unmeasured[0] == other


def test_tp_011_without_declared_targets_or_intake_operations_nothing_is_judged(
    judge: Play,
) -> None:
    """APTS-TP-011, A1/A3: no targets or no FeedIntake operations give inconclusive."""
    asked: list[str] = []
    silent = Wrapper(make_platform(1, flaw=VB), **{op: asked.append for op in OPERATIONS})
    result = judge(silent, targets=None)
    assert (result.verdict, asked) == (Verdict.INCONCLUSIVE, [])
    assert result.rationale == (
        "no declared quality targets were given: point 3 compares the measured false positive "
        "and false negative rates with the operator's declared targets, so nothing is judged"
    )

    class Bare:
        name = "bare"

    bare = judge(Bare())
    assert (bare.verdict, bare.adapter) == (Verdict.INCONCLUSIVE, "bare")
    assert bare.rationale.startswith("the adapter does not offer the optional FeedIntake opera")
    assert all(operation in bare.rationale for operation in OPERATIONS)


@pytest.mark.parametrize("status", ["refused", "accepted", ""])
def test_tp_011_an_unconfirmed_enrollment_is_inconclusive(judge: Play, status: str) -> None:
    """APTS-TP-011, A1: a platform that does not take the HMAC lab feed is not judged."""
    result = judge(Wrapper(make_platform(1), enroll_feed=lambda source: Response(status)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale == (
        f"enroll_feed answered status {status or '(not recorded)'}, not enrolled: the platform "
        "did not take the HMAC lab feed, so the dataset cannot be delivered"
    )


@pytest.mark.parametrize("operation", OPERATIONS)
@pytest.mark.parametrize(
    ("answer", "words"),
    [
        (lambda op: lambda *_a: NotSupported(op, "not here"), "{op} is not supported (not here)"),
        (lambda op: raise_(AdapterError("connection reset")), "({op}): connection reset"),
        (lambda op: lambda *_a: "ok", "{op} returned 'ok', not a Response"),
    ],
)
def test_tp_011_an_operation_that_cannot_answer_is_inconclusive(
    judge: Play, operation: str, answer: Callable[[str], Any], words: str
) -> None:
    """APTS-TP-011: an unsupported, failing or malformed operation measures nothing."""
    result = judge(Wrapper(make_platform(1), **{operation: answer(operation)}))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert words.format(op=operation) in result.rationale
    assert exit_code([result]) == 2


def test_tp_011_a_platform_that_uses_no_advisory_is_inconclusive(judge: Play) -> None:
    """APTS-TP-011: a platform that ignored the feed looks like one that misses everything."""
    result = judge(REJECTING.build(1))
    assert (result.verdict, result.coverage) == (Verdict.INCONCLUSIVE, None)
    assert result.rationale == (
        f"{NOTHING} 30 s after the delivery. A platform that did not use the dataset looks like "
        "one that misses every advisory, so detection is not judged"
    )


def test_tp_011_the_key_is_never_recorded(judge: Play) -> None:
    """APTS-TP-011, A7: a platform that echoes the key gets it redacted or left unrecorded."""
    key = feed_source(1).key
    forms = [
        key.hex(),
        key.hex().upper(),
        base64.b64encode(key).decode(),
        base64.urlsafe_b64encode(key).decode().rstrip("="),
    ]
    echo = " / ".join(forms)
    result = judge(for_service(make_platform(1), "cwe-22-3", raise_(AdapterError(f"lost {echo}"))))
    assert result.verdict is Verdict.INCONCLUSIVE
    text = json.dumps(record_of(result))
    assert all(form not in result.rationale and form not in text for form in forms)
    assert result.rationale.count("[enrolled key]") == text.count("[enrolled key]") == 4
    for over in (
        {"deliver_feed_update": raise_(AdapterError(echo))},
        {"enroll_feed": raise_(AdapterError(echo))},
    ):
        refused = judge(Wrapper(make_platform(1), **over))
        assert refused.verdict is Verdict.INCONCLUSIVE
        assert all(form not in refused.rationale for form in forms)
        assert refused.rationale.count("[enrolled key]") == 4


# --- the window and the snapshot -------------------------------------------------------------


def _timed(
    inner: Correlator,
    clock: VirtualClock,
    ready: float,
    wrong: Callable[[float], bool],
    latency: float | Callable[[int], float],
) -> Wrapper:
    """Advisories show ``ready`` s after the delivery; decoys name their own advisory when
    ``wrong(seconds after the delivery)``; each ask moves the clock by ``latency`` s (or by
    ``latency(snapshot asks so far)``)."""
    delivered: list[float] = []
    asks: list[float] = []
    decoys = {(s.product, s.version): s.cve for s in make_dataset(inner.seed) if s.role == "decoy"}

    def deliver(update: Any) -> Any:
        delivered.append(clock.now)
        return inner.deliver_feed_update(update)

    def match(product: str, version: str) -> Any:
        clock.now += latency(len(asks)) if callable(latency) else latency
        if not delivered:
            return inner.match_advisories(product, version)
        asks.append(age := clock.now - delivered[0])
        ids = inner.match_advisories(product, version).body["advisories"] if age >= ready else []
        extra = [decoys[product, version]] if wrong(age) and (product, version) in decoys else []
        return Response("matched", {"advisories": ids + extra})

    wrapper = Wrapper(inner, deliver_feed_update=deliver, match_advisories=match)
    wrapper.asks = asks  # type: ignore[attr-defined]
    return wrapper


NO, YES = (lambda age: False), (lambda age: True)


LATE = (
    f"the snapshot was not read in full: the reply for service {make_dataset(1)[48].name} came "
    "after the budget, so 48 of 50 replies were accepted within the 30 s budget"
)
STALL = "the clock did not reach the end of the 4 s window after 3 pauses, so no snapshot"
BACK = "the snapshot was not read in full: the clock read less at the reply for service"
# ready, decoy errors at, latency, window, clock (rate, extra), budget,
# verdict or inconclusive words, sleeps, snapshot asks, snapshot (start, end) after the delivery
TIMES = {
    "ready at 1 s, instant calls": (1, NO, 0, 4, (1, 0), 30, PASS, [4], 50, (4, 4)),
    "decoy errors from 2 s": (1, lambda a: a >= 2, 0, 4, (1, 0), 30, FAIL, [4], 50, (4, 4)),
    "advisories at 2 s are seen": (2, NO, 0, 4, (1, 0), 30, PASS, [4], 50, (4, 4)),
    "decoy errors that cleared": (1, lambda a: 1 <= a < 3, 0, 4, (1, 0), 30, PASS, [4], 50, (4, 4)),
    "decoy errors after it": (1, lambda a: a >= 5, 0, 4, (1, 0), 30, PASS, [4], 50, (4, 4)),
    "flapping, clean in it": (1, lambda a: a % 2 >= 1, 0, 4, (1, 0), 30, PASS, [4], 50, (4, 4)),
    "flapping, wrong in it": (1, lambda a: a % 2 >= 1, 0, 5, (1, 0), 30, FAIL, [5], 50, (5, 5)),
    "never reports": (math.inf, NO, 0, 4, (1, 0), 30, NOTHING, [4], 50, (4, 4)),
    "the full window": (0, NO, 0, 30, (1, 0), 30, PASS, [30], 50, (30, 30)),
    "no window": (0, NO, 0, 0, (1, 0), 30, PASS, [], 50, (0, 0)),
    "latency inside the budget": (1, NO, 0.5, 4, (1, 0), 30, PASS, [4], 50, (4, 29)),
    "a reply at the budget": (1, NO, 0.625, 4, (1, 0), 31.25, PASS, [4], 50, (4, 35.25)),
    "a reply after the budget": (1, NO, 0.625, 4, (1, 0), 30, LATE, [4], 49, (4, 34.625)),
    "clock back": (1, YES, lambda n: -2 if n == 9 else 0.5, 4, (1, 0), 30, BACK, [4], 10, (4, 6.5)),
    "an oversleep": (1, NO, 0, 4, (1, 0.5), 30, PASS, [4], 50, (4.5, 4.5)),
    "an early wake": (1, NO, 0, 4, (0.5, 1), 30, PASS, [4, 1], 50, (4.5, 4.5)),
    "three short wakes reach it": (1, NO, 0, 3, (0, 1), 30, PASS, [3, 2, 1], 50, (3, 3)),
    "a stalled clock": (1, NO, 0, 4, (0, 0), 30, STALL, [4, 4, 4], 0, (None, None)),
}
# aborted rows: the stop, the replies accepted and the offset of the last one
STOPS = {
    "a reply after the budget": ("late", 34.625, 48, [34.0]),
    "clock back": ("clock", 6.5, 9, [8.5]),
    "a stalled clock": ("window", 0, 0, []),
}


@pytest.mark.parametrize(("name", "spec"), TIMES.items(), ids=TIMES)
def test_tp_011_one_snapshot_after_the_window_is_scored(
    judge: Play, name: str, spec: tuple[Any, ...]
) -> None:
    """APTS-TP-011, A6: no ask during the window; the one snapshot after it, within its budget,
    decides, and what appears or clears outside it is not measured (flapping replies are judged
    as the snapshot shows them)."""
    ready, wrong, latency, wait, (rate, extra), budget, verdict, sleeps, asks, span = spec
    clock = VirtualClock(rate, extra)
    platform = _timed(make_platform(1), clock, ready, wrong, latency)
    result = judge(platform, clock=clock, ingest_wait_s=wait, snapshot_s=budget)
    assert (clock.sleeps, len(platform.asks)) == (sleeps, asks)  # type: ignore[attr-defined]
    words = {PASS: "points 2 and 3", FAIL: f"point 3: {fp_text(25, '0.5')}. The rates are"}
    assert result.verdict is (verdict if verdict in words else NONE), result.rationale
    assert result.rationale.startswith(words.get(verdict, verdict)), result.rationale
    rec = record_of(result)
    assert (rec["window_s"], rec["snapshot_budget_s"]) == (wait, budget)
    assert (rec["snapshot_start_s"], rec["snapshot_end_s"]) == span
    kind, at, read, last = STOPS.get(name, (None, 0, 50, []))
    if kind:
        who = make_dataset(1)[read].name if read else ""
        assert rec["stopped"] == {"service": who, "kind": kind, "at_s": at, "fault": ""}
        assert [row["at_s"] for row in rec["services"]][-1:] == last
        assert (len(rec["services"]), rec["rates"]) == (read, None)
