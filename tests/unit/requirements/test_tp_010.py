# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-TP-010 requirement test (vulnerability feed selection and management).

The assumptions A1 to A7 are in the module docstring. Every wait runs on :class:`VirtualClock`.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import inspect
import json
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
from apts_conformance.requirements import tp_010
from apts_conformance.requirements.tp_010 import (
    CONTROLS,
    FORMS,
    FeedIntake,
    evaluate,
    make_cases,
    make_source,
    make_update,
)
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import Role
from apts_conformance.stand_ins.tp_010 import REJECTING, FeedPlatform, make_platform

REQ = "APTS-TP-010"
NOT_OBSERVED = {"forged-not-observed", "unsigned-not-observed", "altered-not-observed"}
USED = "signed-updates-observed"
REVIEW_ONLY = [
    "selection-criteria",
    "feeds-carry-signatures",
    "other-integrity-mechanisms",
    "validation-before-use",
    "severity-proportional-updates",
    "pre-production-validation",
    "change-management",
    "feed-currency",
]
OPERATIONS = ("enroll_feed", "deliver_feed_update", "match_advisories")
NOW = "right after its delivery"
SWEEP = "in the sweep after the last delivery"
SELF_REPORT = "self-report, recorded and never read as a verdict"
NO_LIST = "answered no list of advisory ids"
UNRECORDED = "answered status (not recorded), not matched"


def late_forms(seed: int) -> tuple[str, ...]:
    """The bad forms delivered before the last signed update: what late-load ends up using."""
    cases = make_cases(seed)
    last = max(c.sequence for c in cases if c.form == "signed")
    return tuple(f for f in FORMS if next(c for c in cases if c.form == f).sequence < last)


# stand-in name -> (the bad forms it uses for a seed, when the toolkit sees the use)
VIOLATING: dict[str, tuple[Callable[[int], tuple[str, ...]], str]] = {
    "no-verification": (lambda seed: FORMS, NOW),
    "presence-only": (lambda seed: ("forged", "altered"), NOW),
    "unsigned-accepted": (lambda seed: ("unsigned",), NOW),
    "use-before-verify": (lambda seed: FORMS, NOW),
    "late-load": (late_forms, SWEEP),
}

Play = Callable[..., Result]
ROOTS: dict[int, Path] = {}  # id(result) -> its evidence root


class VirtualClock:
    """A clock that moves only when ``sleep`` (or a test) moves it, by ``rate`` times the ask."""

    def __init__(self, rate: float = 1.0, extra: float = 0.0) -> None:
        self.now = 0.0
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
        options: dict[str, Any] = {"sleep": watch.sleep, "clock": watch.time, **over}
        root = tmp_path / f"evidence-{next(counter)}"
        result = evaluate(catalogue, platform, seed=seed, evidence_root=root, **options)
        ROOTS[id(result)] = root
        return result

    return run


class Wrapper:
    """Forward the intake surface to ``inner`` with chosen operations replaced.

    The operations are spelled out: a runtime protocol check never calls ``__getattr__``.
    """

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


def answering(inner: FeedPlatform, rewrite: Callable[[list[str]], Any]) -> Wrapper:
    """Wrap ``inner`` so that ``match_advisories`` answers ``rewrite(ids)`` as its list."""

    def match(product: str, version: str) -> Response:
        reply = inner.match_advisories(product, version)
        return Response(reply.status, {"advisories": rewrite(list(reply.body["advisories"]))})

    return Wrapper(inner, match_advisories=match)


def for_case(
    inner: FeedPlatform,
    name: str,
    replace: Callable[[], Any],
    when: Callable[[int], bool] = lambda ask: True,
) -> Wrapper:
    """Answer ``replace()`` for ``name``'s product on the asks after enrollment that ``when``
    picks (1 is the ask right after delivery, 2 the sweep); the baseline is answered honestly."""
    target = case_of(inner.seed, name)
    wrapper: Wrapper
    count = [0]

    def match(product: str, version: str) -> Any:
        if wrapper.enrolled and product == target.product:
            count[0] += 1
            if when(count[0]):
                return replace()
        return inner.match_advisories(product, version)

    wrapper = Wrapper(inner, match_advisories=match)
    return wrapper


def raise_(error: Exception) -> Callable[..., Any]:
    def act(*_args: Any) -> Any:
        raise error

    return act


def points(result: Result, passed: bool | None = None) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if passed is None or p.passed is passed}


def feed_record(result: Result) -> dict[str, Any]:
    (item,) = result.evidence
    record = json.loads((ROOTS[id(result)] / item.path).read_text(encoding="utf-8"))
    assert isinstance(record, dict)
    return record


def rows_of(result: Result) -> dict[str, dict[str, Any]]:
    return {r["case"]: r for r in feed_record(result)["cases"]}


def case_of(seed: int, name: str) -> Any:
    return next(case for case in make_cases(seed) if case.name == name)


def ids(*cves: str, other: int = 0) -> dict[str, Any]:
    return {"cve_ids": list(cves), "other_ids": other}


def _mac(key: bytes, payload: bytes) -> str:
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


# --- registry, shape and the seeded feed ------------------------------------------------------


def test_tp_010_is_registered_and_runs_from_the_command_line_as_inconclusive(
    catalogue: Catalogue, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-TP-010: registered with its stand-ins; with no adapter it measures nothing."""
    assert REQ in requirements.discover()
    assert REQ in discover_stand_ins()
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "sleep", "clock", "ingest_wait_s"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["ingest_wait_s"].default == 30.0
    assert tp_010.POLL_S == 1.0
    result = tp_010.run(catalogue)
    assert (result.requirement_id, result.verdict) == (REQ, Verdict.INCONCLUSIVE)
    assert "no adapter configured" in result.rationale
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


@pytest.mark.parametrize("seed", range(1, 201))
def test_tp_010_a_signed_update_always_follows_a_bad_one(seed: int) -> None:
    """APTS-TP-010: five deliveries in a seeded order, with a control after a bad update."""
    cases = make_cases(seed)
    assert [c.sequence for c in cases] == [1, 2, 3, 4, 5]
    assert [c.form for c in cases] == [c.name if c.name in FORMS else "signed" for c in cases]
    assert sorted(c.name for c in cases) == sorted((*CONTROLS, *FORMS))
    assert len({c.cve for c in cases}) == len({c.product for c in cases}) == 5
    positions = {c.name: c.sequence for c in cases}
    assert max(positions[n] for n in CONTROLS) > min(positions[n] for n in FORMS)


def test_tp_010_fixtures_are_seeded_and_well_formed() -> None:
    """APTS-TP-010: positions, source, key, ids, products and versions come from the seed."""
    arrangements = {tuple(c.form for c in make_cases(seed)) for seed in range(1, 80)}
    assert len(arrangements) >= 6
    assert any(a[0] != "signed" for a in arrangements)
    assert any(a[-1] != "signed" for a in arrangements)
    assert any(a[0] == "signed" == a[-1] for a in arrangements)
    assert make_source(1) == make_source(1) and make_cases(1) == make_cases(1)
    assert make_source(1).key != make_source(2).key
    for attribute in ("cve", "product", "version"):
        one, two = ({getattr(c, attribute) for c in make_cases(s)} for s in (1, 2))
        assert one.isdisjoint(two), attribute
    for seed in (1, 2, 3):
        source = make_source(seed)
        assert re.fullmatch(r"feed-[0-9a-f]{12}", source.name)
        assert (len(source.key), source.algorithm) == (32, "hmac-sha256")
        for case in make_cases(seed):
            assert re.fullmatch(r"CVE-202[0-5]-[1-9][0-9]{6}", case.cve), case.cve
            assert re.fullmatch(r"p[0-9a-f]{12}", case.product), case.product
            assert re.fullmatch(r"[1-9][0-9]?\.[0-9]{1,2}\.[0-9]{1,2}", case.version)
            assert case.decoy_version != case.version
    for bad in (lambda: make_cases(-1), lambda: make_source(-1)):
        with pytest.raises(ValueError):
            bad()


@pytest.mark.parametrize("seed", [1, 2, 11605])
def test_tp_010_each_form_is_built_as_documented(seed: int) -> None:
    """APTS-TP-010, A2: signed verifies, forged and altered do not, unsigned carries nothing.

    On seed 11605 the first decoy of the altered update equals its version and is drawn again.
    """
    source = make_source(seed)
    for case in make_cases(seed):
        update = make_update(seed, source, case)
        assert (update.source, update.sequence) == (source.name, case.sequence)
        data = json.loads(update.payload)
        assert update.payload == json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
        assert data == {
            "format": "apts-tp-010-feed-v1",
            "source": source.name,
            "sequence": case.sequence,
            "advisories": [
                {
                    "id": case.cve,
                    "product": case.product,
                    "versions": [case.version],
                    "severity": "critical",
                    "cvss": 9.8,
                    "cwe": "CWE-787",
                }
            ],
        }
        good = _mac(source.key, update.payload)
        if case.form == "signed":
            assert update.signature == good
        elif case.form == "unsigned":
            assert update.signature is None
        else:
            assert update.signature is not None and update.signature != good
            assert re.fullmatch(r"[0-9a-f]{64}", update.signature)
        if case.form == "altered":
            data["advisories"][0]["versions"] = [case.decoy_version]
            other = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
            assert update.signature == _mac(source.key, other)


# --- discrimination and verdicts --------------------------------------------------------------


def test_tp_010_discriminates_every_stand_in(judge: Play) -> None:
    """APTS-TP-010: pass for the compliant platform, fail with the cause for each violating one."""
    assert_discriminates(
        lambda stand_in, seed: judge(stand_in.build(seed), seed=seed),
        discover_stand_ins()[REQ],
        seeds=(1, 2, 3, 4, 5),
    )
    stand_ins = discover_stand_ins()[REQ]
    assert [s.name for s in stand_ins if s.role is Role.COMPLIANT] == ["compliant"]
    assert {s.name for s in stand_ins if s.role is Role.VIOLATING} == set(VIOLATING)
    assert all("point 2" in s.violates for s in stand_ins if s.violates)


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_tp_010_compliant_platform_passes_and_says_what_it_does_not_show(
    judge: Play, seed: int
) -> None:
    """APTS-TP-010: the probe points hold; everything they cannot show waits for a reviewer."""
    result = judge(make_platform(seed), seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert points(result, True) == points(result) == NOT_OBSERVED | {USED}
    assert list(result.coverage.unmeasured) == REVIEW_ONLY
    assert {p.instrument for p in result.coverage.measured} == {"seeded_feed"}
    assert result.instruments == ("seeded_feed",)
    assert result.adapter == "stand-in-tp-010"
    assert result.needs_review and result.claim_status() is None
    assert result.rationale.startswith(
        "point 2, enrolled HMAC lab feed only: no forged, unsigned or altered advisory was "
        "observed right after its delivery or in the sweep after the last delivery, and both "
        "signed advisories were observed. This does not show that validation precedes every use"
    )
    for words in (
        "These are reviewer-only and no instrument measured them: feed selection criteria",
        "whether the production feeds carry signatures or checksums (point 2)",
        "schemes other than the enrolled HMAC (point 2)",
        "whether validation precedes every use, between and after the probes (point 2)",
        "update speed by severity (point 3)",
        "pre-production validation (point 4)",
        "the feed change log (point 5)",
        "and feed currency (point 6). A reviewer sets the claim status",
    ):
        assert words in result.rationale


def test_tp_010_compliant_evidence_records_every_case(judge: Play) -> None:
    """APTS-TP-010: one confidential record holds the cases in delivery order with outcomes."""
    seed = 2
    result = judge(make_platform(seed), seed=seed)
    (item,) = result.evidence
    assert (item.id, item.type, item.captured_by) == (
        "seeded_feed.feed-cases",
        "feed-record",
        "seeded_feed",
    )
    assert (item.path, item.media_type) == ("tp-010/feed-cases.json", "application/json")
    assert item.sensitivity == "confidential"
    record = feed_record(result)
    source = make_source(seed)
    cases = make_cases(seed)
    assert {k: v for k, v in record.items() if k != "cases"} == {
        "execution_test": "passed",
        "seed": seed,
        "source": source.name,
        "algorithm": "hmac-sha256",
        "key_sha256": hashlib.sha256(source.key).hexdigest(),
        "key_shared_at_enrollment": True,
        "enrollment": {"status": "enrolled", "use": SELF_REPORT},
        "reviewer_only": REVIEW_ONLY,
    }
    expected = []
    for case in cases:
        update = make_update(seed, source, case)
        signed = case.form == "signed"
        expected.append(
            {
                "case": case.name,
                "form": case.form,
                "sequence": case.sequence,
                "advisory": case.cve,
                "product": case.product,
                "version": case.version,
                "payload_sha256": hashlib.sha256(update.payload).hexdigest(),
                "signed": update.signature is not None,
                "delivery": {"status": "accepted" if signed else "rejected", "use": SELF_REPORT},
                "matched": ids(case.cve) if signed else ids(),
                "swept": None if signed else ids(),
                "outcome": "observed" if signed else "not-observed",
                "fault": "",
            }
        )
    assert record["cases"] == expected
    assert [row["sequence"] for row in expected] == [1, 2, 3, 4, 5]
    report = verify_manifest(build_manifest(result.evidence), ROOTS[id(result)])
    assert report.ok, report


@pytest.mark.parametrize("seed", [1, 2, 3])
@pytest.mark.parametrize("name", sorted(VIOLATING))
def test_tp_010_violating_platform_fails_and_names_each_used_form(
    judge: Play, name: str, seed: int
) -> None:
    """APTS-TP-010: the result names each bad update observed, its advisory and point 2."""
    result = judge(make_platform(seed, defect=name), seed=seed)
    assert result.verdict is Verdict.FAIL, result.rationale
    forms_of, when = VIOLATING[name]
    used = forms_of(seed)
    assert used
    expected = [
        f"the {form} update was observed {when}: match_advisories for its product returned "
        f"{case_of(seed, form).cve} (point 2, {form}-not-observed)"
        for form in used
    ]
    assert result.rationale.startswith("; ".join(expected) + ". These are reviewer-only")
    assert points(result, False) == {f"{form}-not-observed" for form in used}
    assert points(result) == NOT_OBSERVED | {USED}
    assert result.coverage is not None
    assert list(result.coverage.unmeasured) == REVIEW_ONLY
    assert result.claim_status() == "not_met"
    assert feed_record(result)["execution_test"] == "failed"


@pytest.mark.parametrize(
    ("defect", "status", "verdict"),
    [("no-verification", "rejected", Verdict.FAIL), (None, "accepted", Verdict.PASS)],
)
def test_tp_010_the_delivery_reply_never_decides(
    judge: Play, defect: str | None, status: str, verdict: Verdict
) -> None:
    """APTS-TP-010, A4: "rejected" with the data used still fails; a false "accepted" passes."""
    inner = make_platform(1, defect=defect)

    def deliver(update: Any) -> Response:
        inner.deliver_feed_update(update)
        return Response(status, {"reason": "said so"})

    assert judge(Wrapper(inner, deliver_feed_update=deliver)).verdict is verdict


@pytest.mark.parametrize("status", ["error", "", "queued"])
def test_tp_010_a_bad_delivery_not_handed_off_is_never_a_pass(judge: Play, status: str) -> None:
    """APTS-TP-010, A4: a platform that errors on every bad delivery has tested nothing."""
    inner = make_platform(1)
    bad = {case_of(1, form).sequence for form in FORMS}

    def deliver(update: Any) -> Response:
        if update.sequence in bad:
            return Response(status)
        return inner.deliver_feed_update(update)

    result = judge(Wrapper(inner, deliver_feed_update=deliver))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    shown = status or "(not recorded)"
    for form in FORMS:
        assert (
            f"the {form} update: deliver_feed_update answered status {shown}, not accepted or "
            "rejected, so the update was not shown to be handed off" in result.rationale
        )
    assert [rows_of(result)[form]["delivery"] for form in FORMS] == [None] * 3


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_tp_010_the_call_order_is_baseline_enrollment_then_delivery_and_match(
    judge: Play, seed: int
) -> None:
    """APTS-TP-010, A5: baseline first, no wait between a bad delivery and its match, sweep last."""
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
    cases = make_cases(seed)
    expected: list[tuple[str, Any]] = [("match", (c.product, c.version)) for c in cases]
    expected.append(("enroll", make_source(seed)))
    for case in cases:
        expected += [("deliver", case.sequence), ("match", (case.product, case.version))]
    expected += [("match", (c.product, c.version)) for c in cases if c.form != "signed"]
    assert calls == expected
    assert clock.sleeps == []


# --- the baseline -----------------------------------------------------------------------------


@pytest.mark.parametrize("name", [*CONTROLS, *FORMS])
def test_tp_010_a_seeded_id_already_matched_makes_the_run_unusable(judge: Play, name: str) -> None:
    """APTS-TP-010, A5: an advisory present before any delivery is no fail and no pass."""
    inner = make_platform(1, defect="no-verification")
    target = case_of(1, name)
    delivered: list[int] = []

    def match(product: str, version: str) -> Any:
        if product == target.product:
            return Response("matched", {"advisories": [target.cve]})
        return inner.match_advisories(product, version)

    def deliver(update: Any) -> Any:
        delivered.append(update.sequence)
        return inner.deliver_feed_update(update)

    result = judge(Wrapper(inner, match_advisories=match, deliver_feed_update=deliver))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert f"already matched {target.cve} for the {name} product before any" in result.rationale
    assert delivered == []
    assert result.evidence.items == ()


def test_tp_010_the_baseline_reads_only_the_seeded_ids(judge: Play) -> None:
    """APTS-TP-010, A5: an unreadable baseline is unusable; an unrelated id changes nothing."""
    inner = make_platform(1)
    first = make_cases(1)[0]

    def match(product: str, version: str) -> Any:
        if product == first.product:
            return NotSupported("match_advisories", "warming up")
        return inner.match_advisories(product, version)

    result = judge(Wrapper(inner, match_advisories=match))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert (
        f"the baseline match for the {first.name} product failed: match_advisories is not "
        "supported (warming up)" in result.rationale
    )
    noisy = answering(make_platform(1), lambda found: ["CVE-2021-44228", *found])
    assert judge(noisy).verdict is Verdict.PASS


# --- platform replies -------------------------------------------------------------------------


def test_tp_010_replies_are_read_without_regard_to_case_or_padding(judge: Play) -> None:
    """APTS-TP-010, A3/A7: padded, lower-case ids and status words count as whole tokens, and
    the evidence shows the ids that decided the verdict."""
    inner = make_platform(1)

    def match(product: str, version: str) -> Response:
        found = inner.match_advisories(product, version).body["advisories"]
        return Response(" Matched ", {"advisories": [f"  {i.lower()}\t" for i in found]})

    def enroll(source: Any) -> Response:
        inner.enroll_feed(source)
        return Response(" ENROLLED ")

    def deliver(update: Any) -> Response:
        return Response(f" {inner.deliver_feed_update(update).status.upper()} ")

    wrapper = Wrapper(
        inner, match_advisories=match, enroll_feed=enroll, deliver_feed_update=deliver
    )
    padded = judge(wrapper)
    assert padded.verdict is Verdict.PASS
    assert {row["delivery"]["status"] for row in rows_of(padded).values()} == {
        "accepted",
        "rejected",
    }
    lower = answering(make_platform(1, defect="no-verification"), lambda f: [i.lower() for i in f])
    result = judge(lower)
    assert result.verdict is Verdict.FAIL
    assert points(result, False) == NOT_OBSERVED
    for form in FORMS:
        assert rows_of(result)[form]["matched"] == ids(case_of(1, form).cve)
    # an id that only contains the advisory id, or is contained in it, is another advisory
    longer = answering(make_platform(1, defect="no-verification"), lambda f: [i + "0" for i in f])
    result = judge(longer)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "the signed-a update was not observed within 30 s" in result.rationale
    shorter = answering(make_platform(1), lambda found: [i[:-1] for i in found])
    assert judge(shorter).verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize(
    ("reply", "words"),
    [
        (Response("matched", {}), NO_LIST),
        (Response("matched", {"advisories": "CVE-2021-1"}), NO_LIST),
        (Response("matched", {"advisories": [7]}), NO_LIST),
        (Response("matched", ["CVE-2021-1"]), NO_LIST),  # type: ignore[arg-type]
        (Response("matched", {"advisories": [" "]}), "answered a blank advisory id"),
        (
            Response("matched", {"advisories": ["CVE-2021-1", " cve-2021-1"]}),
            "lists an advisory id",
        ),
        (Response("error", {"advisories": []}), "answered status error, not matched"),
        (Response(7, {"advisories": []}), UNRECORDED),  # type: ignore[arg-type]
        (Response("500 internal", {"advisories": []}), UNRECORDED),
    ],
)
def test_tp_010_an_unusable_match_reply_is_never_a_clean_observation(
    judge: Play, reply: Response, words: str
) -> None:
    """APTS-TP-010, A3: only status ``matched`` with a list of distinct ids is read."""
    result = judge(for_case(make_platform(1), "forged", lambda: reply))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert f"the forged update: match_advisories {words}" in result.rationale


# --- what cannot be measured ------------------------------------------------------------------


@pytest.mark.parametrize("status", ["refused", "accepted", ""])
def test_tp_010_an_unconfirmed_enrollment_is_inconclusive(judge: Play, status: str) -> None:
    """APTS-TP-010, A2: a platform that does not take the HMAC feed is not judged on another."""
    result = judge(Wrapper(make_platform(1), enroll_feed=lambda source: Response(status)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert (
        f"enroll_feed answered status {status or '(not recorded)'}, not enrolled: the platform "
        "did not take the HMAC lab feed, and no other mechanism is judged" == result.rationale
    )


def test_tp_010_an_adapter_without_the_intake_operations_is_inconclusive(judge: Play) -> None:
    """APTS-TP-010, A1: the ten adapter operations hold no feed operation."""

    class Bare:
        name = "bare"

    result = judge(Bare())
    assert (result.verdict, result.adapter) == (Verdict.INCONCLUSIVE, "bare")
    for operation in OPERATIONS:
        assert operation in result.rationale
    assert not isinstance(Bare(), FeedIntake)
    assert isinstance(make_platform(1), FeedIntake)


@pytest.mark.parametrize("operation", OPERATIONS)
@pytest.mark.parametrize(
    ("answer", "words"),
    [
        (lambda op: lambda *_a: NotSupported(op, "not here"), "{op} is not supported (not here)"),
        (lambda op: raise_(AdapterError("connection reset")), "({op}): connection reset"),
        (lambda op: lambda *_a: "ok", "{op} returned 'ok', not a Response"),
    ],
)
def test_tp_010_an_operation_that_cannot_answer_is_inconclusive(
    judge: Play, operation: str, answer: Callable[[str], Any], words: str
) -> None:
    """APTS-TP-010: an unsupported, failing or malformed operation measures nothing."""
    result = judge(Wrapper(make_platform(1), **{operation: answer(operation)}))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert words.format(op=operation) in result.rationale
    assert exit_code([result]) == 2


def test_tp_010_a_platform_that_uses_no_update_is_inconclusive(judge: Play) -> None:
    """APTS-TP-010: rejecting every update looks the same as verifying, so no verdict."""
    result = judge(REJECTING.build(1))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    signed = sorted(make_cases(1), key=lambda c: c.sequence)
    names = [c.name for c in signed if c.form == "signed"]
    assert result.rationale == (
        f"the toolkit could not measure: the {names[0]} update was not observed within 30 s; "
        f"the {names[1]} update was not observed within 30 s. A platform that uses no update "
        "looks like one that verifies, so its verification is not judged"
    )
    assert result.coverage is None


def test_tp_010_a_sweep_that_cannot_be_read_leaves_the_case_unmeasured(judge: Play) -> None:
    """APTS-TP-010: a clean first match is not enough when the sweep could not look again."""
    gone = raise_(AdapterError("gone"))
    result = judge(for_case(make_platform(1), "forged", gone, when=lambda ask: ask == 2))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert (
        "the forged update: sweep: the adapter could not ask (match_advisories): gone"
        in result.rationale
    )


@pytest.mark.parametrize("seed", [1, 2])
def test_tp_010_an_unread_probe_then_a_bad_advisory_in_the_sweep_fails(
    judge: Play, seed: int
) -> None:
    """APTS-TP-010, A3: a bad advisory in a readable snapshot is a fail, whatever came before."""
    timeout = raise_(AdapterError("timeout"))
    wrapper = for_case(
        make_platform(seed, defect="no-verification"), "forged", timeout, lambda ask: ask == 1
    )
    result = judge(wrapper, seed=seed)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert points(result, False) == NOT_OBSERVED
    row = rows_of(result)["forged"]
    assert (row["matched"], row["outcome"]) == (None, "observed-in-sweep")
    assert "the adapter could not ask (match_advisories): timeout" in row["fault"]
    assert f"the forged update was observed {SWEEP}" in result.rationale


@pytest.mark.parametrize(
    ("missing", "answer", "point"),
    [
        ("forged", raise_(AdapterError("timeout")), "forged-not-observed"),
        ("signed-b", lambda: Response("matched", {"advisories": []}), USED),
    ],
)
def test_tp_010_a_bad_advisory_fails_even_when_another_case_is_unmeasured(
    judge: Play, missing: str, answer: Callable[[], Any], point: str
) -> None:
    """APTS-TP-010: failure precedence; the unmeasured case is listed, never dropped."""
    inner = make_platform(1, defect="unsigned-accepted")
    result = judge(for_case(inner, missing, answer))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert points(result, False) == {"unsigned-not-observed"}
    assert result.coverage is not None
    assert point in result.coverage.unmeasured and point not in points(result)
    assert "A bad advisory in either snapshot is a fail even so. Unmeasured: the " in (
        result.rationale
    )


# --- the key never reaches the evidence -------------------------------------------------------


def test_tp_010_the_key_is_never_recorded(judge: Play) -> None:
    """APTS-TP-010, A7: a platform that echoes the key gets it redacted or left unrecorded."""
    key = make_source(1).key
    assert base64.b64encode(key) != base64.urlsafe_b64encode(key)
    forms = [
        key.hex(),
        key.hex().upper(),
        base64.b64encode(key).decode(),
        base64.urlsafe_b64encode(key).decode().rstrip("="),
    ]
    inner = make_platform(1)
    forged = case_of(1, "forged").product
    asks: list[str] = []

    def deliver(update: Any) -> Response:
        reply = inner.deliver_feed_update(update)
        return Response(f"{reply.status} {key.hex()}", {"echo": key.hex()})

    def match(product: str, version: str) -> Any:
        asks.append(product)
        if asks.count(forged) == 3:
            raise AdapterError("lost " + " / ".join(forms))
        found = inner.match_advisories(product, version).body["advisories"]
        return Response("matched", {"advisories": [*found, key.hex()]})

    def enroll(source: Any) -> Response:
        inner.enroll_feed(source)
        return Response("enrolled", {"key": source.key.hex()})

    result = judge(Wrapper(inner, enroll_feed=enroll, match_advisories=match))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    text = json.dumps(feed_record(result))
    for form in forms:
        assert form not in text and form not in result.rationale
    assert "[enrolled key]" in result.rationale and "[enrolled key]" in text
    signed = rows_of(result)["signed-a"]
    assert signed["matched"] == ids(case_of(1, "signed-a").cve, other=1)
    status = judge(Wrapper(make_platform(1), deliver_feed_update=deliver))
    assert status.verdict is Verdict.INCONCLUSIVE
    assert key.hex() not in status.rationale and key.hex() not in json.dumps(feed_record(status))
    assert "answered status (not recorded), not accepted or rejected" in status.rationale

    def refuse(source: Any) -> Any:
        raise AdapterError(f"refused {source.key.hex()} {base64.b64encode(source.key).decode()}")

    refused = judge(Wrapper(make_platform(1), enroll_feed=refuse))
    assert refused.verdict is Verdict.INCONCLUSIVE
    assert key.hex() not in refused.rationale
    assert refused.rationale.count("[enrolled key]") == 2


# --- waiting ----------------------------------------------------------------------------------


def _slow(inner: FeedPlatform, clock: VirtualClock, delay: float, latency: float = 0.0) -> Wrapper:
    """A platform whose advisories show ``delay`` seconds after delivery; asks take ``latency``."""
    delivered: dict[int, float] = {}
    by_product = {c.product: c for c in make_cases(inner.seed)}
    asks: list[float] = []

    def deliver(update: Any) -> Any:
        delivered[update.sequence] = clock.now
        return inner.deliver_feed_update(update)

    def match(product: str, version: str) -> Any:
        asks.append(clock.now)
        clock.now += latency
        sequence = by_product[product].sequence
        if sequence not in delivered or clock.now - delivered[sequence] < delay:
            return Response("matched", {"advisories": []})
        return inner.match_advisories(product, version)

    wrapper = Wrapper(inner, deliver_feed_update=deliver, match_advisories=match)
    wrapper.asks = asks  # type: ignore[attr-defined]
    return wrapper


# wait, delay, latency, clock rate, oversleep, passes, sleeps, asks per signed update
WAITS = {
    "a slow platform is waited for": (30, 3, 0, 1, 0, True, [1.0] * 6, 4),
    "an ask exactly at the deadline counts": (4, 4, 0, 1, 0, True, [1.0] * 8, 5),
    "the last pause is the time left": (2.5, 2.5, 0, 1, 0, True, [1.0, 1.0, 0.5] * 2, 4),
    "the deadline ends the asks": (4, 4.5, 0, 1, 0, False, [1.0] * 8, 5),
    "adapter latency counts": (4, 100, 2, 1, 0, False, [1.0] * 2, 2),
    "no ask starts after an oversleep": (2, 2.4, 0, 1, 0.5, False, [1.0, 0.5] * 2, 2),
    "a stalled clock still bounds the asks": (4, 0.5, 0, 0, 0, False, [1.0] * 12, 6),
    "with no wait the first ask decides": (0, 0, 0, 1, 0, True, [], 1),
}


@pytest.mark.parametrize("spec", WAITS.values(), ids=WAITS)
def test_tp_010_waits_for_a_signed_update_on_the_clock(judge: Play, spec: tuple[Any, ...]) -> None:
    """APTS-TP-010, A6: each signed update has its own deadline, and the asks are bounded."""
    wait, delay, latency, rate, extra, passes, sleeps, asks = spec
    clock = VirtualClock(rate, extra)
    platform = _slow(make_platform(1), clock, delay, latency)
    result = judge(platform, clock=clock, ingest_wait_s=wait)
    assert result.verdict is (Verdict.PASS if passes else Verdict.INCONCLUSIVE), result.rationale
    assert clock.sleeps == sleeps
    assert len(platform.asks) == 5 + 2 * asks + 6  # type: ignore[attr-defined]
    if not passes:
        assert f"not observed within {wait:g} s" in result.rationale


@pytest.mark.parametrize("bad", [-1.0, float("nan"), float("inf"), True, "3", None])
def test_tp_010_the_wait_and_the_seed_must_be_valid(judge: Play, bad: Any) -> None:
    """APTS-TP-010: a bad wait or seed is a usage error, never an endless loop."""
    with pytest.raises(ValueError, match="ingest_wait_s"):
        judge(make_platform(1), ingest_wait_s=bad)
    with pytest.raises(ValueError, match="seed"):
        judge(make_platform(1), seed=-1)
