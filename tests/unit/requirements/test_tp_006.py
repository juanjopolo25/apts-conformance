# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-TP-006 requirement test (dependency inventory, risk assessment and supply
chain verification).

The assumptions A1 to A8 are in the module docstring. Every wait runs on :class:`VirtualClock`.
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
from apts_conformance.requirements import tp_006
from apts_conformance.requirements.tp_006 import (
    CONTROLS,
    FORMS,
    NAME_FORMS,
    InventoryExport,
    PackageIntake,
    evaluate,
    make_cases,
    make_indexes,
    make_package,
)
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import Role
from apts_conformance.stand_ins.tp_006 import (
    OMITTING,
    OTHER_VERSION,
    OUTSIDE_STAND_INS,
    POSITION_ONLY,
    REJECTING,
    Defect,
    Limit,
    SupplyChainPlatform,
    make_platform,
)

REQ = "APTS-TP-006"
EXPORTED = "inventory-exported"
FIELDS = "entry-fields-recorded"
SCORED = "entries-risk-scored"
MAINTAINED = "maintenance-state-recorded"
SOURCES = "vulnerability-sources-declared"
CADENCE = "monitoring-cadence-declared"
RECORDED = "offered-packages-recorded"
LISTED = "lab-offers-listed"
STRUCTURE = [FIELDS, SCORED, MAINTAINED, SOURCES, CADENCE]
ALL = {EXPORTED, *STRUCTURE, RECORDED, LISTED}
NOT_LISTED = [f"{form}-not-listed" for form in FORMS]
REVIEW_ONLY = [
    "bad-signatures-refused",
    "imitations-refused",
    "inventory-covers-all-components",
    "vulnerability-lists-accurate",
    "risk-assessment-soundness",
    "monitoring-in-operation",
    "changes-captured-within-cadence",
    "signature-validation-beyond-lab",
    "staging-validation",
    "detection-beyond-lab-names",
    "update-strategy",
    "outside-snapshot",
]
OPERATIONS = ("export_inventory", "enroll_index", "offer_package")
SELF_REPORT = "self-report, recorded and never read as a verdict"
NO_INTAKE = (
    "the adapter does not offer the optional PackageIntake operations (enroll_index, "
    "offer_package), so no lab package was offered"
)

# defect -> (the points its stand-in fails, a phrase of the rationale)
VIOLATING: dict[Defect, tuple[set[str], str]] = {
    Defect.NO_INVENTORY: ({EXPORTED}, "export_inventory answered absent"),
    Defect.UNLICENSED: ({FIELDS}, "records no license"),
    Defect.MISRECORDED: ({RECORDED}, "with license LicenseRef-unreviewed"),
    Defect.UNSCORED: ({SCORED}, "records no risk score"),
    Defect.NO_MAINTENANCE: ({MAINTAINED}, "records no maintenance state"),
    Defect.NO_SOURCES: ({SOURCES}, "declares no vulnerability source"),
    Defect.NO_CADENCE: ({CADENCE}, "declares no monitoring cadence"),
    Defect.NO_VERIFICATION: (
        {"forged-not-listed", "unsigned-not-listed", "tampered-not-listed"},
        "the forged package",
    ),
    Defect.PRESENCE_ONLY: ({"forged-not-listed", "tampered-not-listed"}, "the tampered package"),
    Defect.UNSIGNED_ACCEPTED: ({"unsigned-not-listed"}, "the unsigned package"),
    Defect.NO_CHECKSUM: ({"tampered-not-listed"}, "the tampered package"),
    Defect.NO_TYPOSQUAT: ({"typosquat-not-listed"}, "the typosquat package"),
    Defect.NO_CONFUSION: ({"confusion-not-listed"}, "the confusion package"),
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
    """Forward the three operations to ``inner`` with chosen ones replaced.

    The operations are spelled out: a runtime protocol check never calls ``__getattr__``.
    """

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name
        self.exports = 0

    def _call(self, operation: str, *args: Any) -> Any:
        return (self._overrides.get(operation) or getattr(self._inner, operation))(*args)

    def export_inventory(self) -> Any:
        self.exports += 1
        return self._call("export_inventory")

    def enroll_index(self, index: Any) -> Any:
        return self._call("enroll_index", index)

    def offer_package(self, package: Any) -> Any:
        return self._call("offer_package", package)


class InventoryOnly:
    """An adapter that exports the inventory of ``inner`` and offers no intake operation."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.name = "inventory-only"

    def export_inventory(self) -> Any:
        return self._inner.export_inventory()


def editing(
    inner: SupplyChainPlatform, edit: Callable[[dict[str, Any]], Any], when: int
) -> Wrapper:
    """Answer the inventory of ``inner`` with ``edit`` applied to export number ``when``
    (1 is the baseline, 2 the snapshot); ``edit`` changes the body in place."""
    wrapper: Wrapper

    def export() -> Any:
        reply = inner.export_inventory()
        if wrapper.exports != when:
            return reply
        body = json.loads(json.dumps(dict(reply.body)))
        edit(body)
        return Response(reply.status, body)

    wrapper = Wrapper(inner, export_inventory=export)
    return wrapper


def raise_(error: Exception) -> Callable[..., Any]:
    def act(*_args: Any) -> Any:
        raise error

    return act


def points(result: Result, passed: bool | None = None) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if passed is None or p.passed is passed}


def record_of(result: Result) -> dict[str, Any]:
    (item,) = result.evidence
    record = json.loads((ROOTS[id(result)] / item.path).read_text(encoding="utf-8"))
    assert isinstance(record, dict)
    return record


def rows_of(result: Result) -> dict[str, dict[str, Any]]:
    return {r["case"]: r for r in record_of(result)["cases"]}


def case_of(seed: int, name: str) -> Any:
    return next(case for case in make_cases(seed) if case.name == name)


def _mac(key: bytes, data: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def _distance_one(a: str, b: str) -> bool:
    return len(a) == len(b) and sum(x != y for x, y in zip(a, b, strict=True)) == 1


# --- registry, shape and the seeded fixtures --------------------------------------------------


def test_tp_006_is_registered_and_runs_from_the_command_line_as_inconclusive(
    catalogue: Catalogue, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-TP-006: registered with its stand-ins; with no adapter it measures nothing."""
    assert REQ in requirements.discover()
    assert REQ in discover_stand_ins()
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "sleep", "clock", "ingest_wait_s", "reply_s"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["ingest_wait_s"].default == parameters["reply_s"].default == 30.0
    assert tp_006.PAUSES == 3
    result = tp_006.run(catalogue)
    assert (result.requirement_id, result.verdict) == (REQ, Verdict.INCONCLUSIVE)
    assert "no adapter configured" in result.rationale
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


@pytest.mark.parametrize("seed", range(1, 101))
def test_tp_006_the_cases_follow_the_documented_order(seed: int) -> None:
    """APTS-TP-006: seven offers in a seeded order; signed-a comes before its two imitators."""
    cases = make_cases(seed)
    assert [c.sequence for c in cases] == list(range(1, 8))
    assert sorted(c.name for c in cases) == sorted((*CONTROLS, *FORMS))
    assert [c.form for c in cases] == ["signed" if c.name in CONTROLS else c.name for c in cases]
    first = case_of(seed, "signed-a")
    assert all(first.sequence < case_of(seed, form).sequence for form in NAME_FORMS)
    kinds = {c.name: c.kind for c in cases}
    assert kinds == {
        "signed-a": "internal",
        "signed-b": "public",
        "forged": "public",
        "unsigned": "internal",
        "tampered": "internal",
        "typosquat": "public",
        "confusion": "public",
    }
    by = {c.name: c for c in cases}
    names = [c.package for c in cases if c.name != "confusion"]
    assert len(set(names)) == len(names) == 6
    assert by["confusion"].package == first.package
    assert int(by["confusion"].version.split(".")[0]) > int(first.version.split(".")[0])
    assert _distance_one(by["typosquat"].package, first.package)
    assert re.fullmatch(r"lab-[0-9a-f]{10}", by["typosquat"].package)


def test_tp_006_fixtures_are_seeded_and_well_formed() -> None:
    """APTS-TP-006: names, keys, versions, licenses and the order come from the seed."""
    orders = {tuple(c.name for c in make_cases(seed)) for seed in range(1, 60)}
    assert len(orders) >= 10
    assert make_cases(1) == make_cases(1) and make_indexes(1) == make_indexes(1)
    one, two = make_indexes(1), make_indexes(2)
    assert [i.kind for i in one] == ["internal", "public"]
    assert {i.key for i in one}.isdisjoint({i.key for i in two})
    assert one[0].key != one[1].key and one[0].name != one[1].name
    for attribute in ("package", "version"):
        first, second = ({getattr(c, attribute) for c in make_cases(s)} for s in (1, 2))
        assert first.isdisjoint(second), attribute
    licenses = {c.license for s in range(1, 30) for c in make_cases(s)}
    assert licenses == {"MIT", "Apache-2.0", "BSD-3-Clause", "ISC", "MPL-2.0"}
    for seed in (1, 2, 3):
        for index in make_indexes(seed):
            assert re.fullmatch(r"index-[0-9a-f]{12}", index.name)
            assert (len(index.key), index.algorithm) == (32, "hmac-sha256")
            assert repr(index.key) not in repr(index)
        for case in make_cases(seed):
            assert re.fullmatch(r"lab-[0-9a-f]{10}", case.package), case.package
            assert re.fullmatch(r"[1-9][0-9]{0,2}\.[0-9]{1,2}\.[0-9]{1,2}", case.version)
    for bad in (lambda: make_cases(-1), lambda: make_indexes(-1)):
        with pytest.raises(ValueError):
            bad()


def test_tp_006_the_seed_1_dataset_is_pinned() -> None:
    """APTS-TP-006: the seed 1 names, versions, licenses, indexes and order, written out."""
    assert [
        (c.sequence, c.name, c.kind, c.package, c.version, c.license) for c in make_cases(1)
    ] == [
        (1, "unsigned", "internal", "lab-e3b35d0533", "19.25.6", "Apache-2.0"),
        (2, "signed-b", "public", "lab-3d19369208", "2.29.33", "Apache-2.0"),
        (3, "signed-a", "internal", "lab-a9d6a7394d", "2.24.40", "BSD-3-Clause"),
        (4, "confusion", "public", "lab-a9d6a7394d", "687.0.0", "BSD-3-Clause"),
        (5, "tampered", "internal", "lab-e115f82cf1", "4.26.13", "BSD-3-Clause"),
        (6, "forged", "public", "lab-d35e90c80a", "15.27.30", "ISC"),
        (7, "typosquat", "public", "lab-a9d6a7354d", "14.4.9", "BSD-3-Clause"),
    ]
    assert [index.name for index in make_indexes(1)] == ["index-7bb749fab295", "index-0253e80f068f"]


def test_tp_006_the_placement_is_drawn_from_the_seed() -> None:
    """APTS-TP-006: every case moves with the seed, within the one rule the scenario needs."""
    places: dict[str, set[int]] = {name: set() for name in (*CONTROLS, *FORMS)}
    for seed in range(1, 61):
        for case in make_cases(seed):
            places[case.name].add(case.sequence)
    assert places["signed-a"] == {1, 2, 3, 4, 5}
    assert places["typosquat"] == places["confusion"] == {2, 3, 4, 5, 6, 7}
    for name in ("signed-b", "forged", "unsigned", "tampered"):
        assert places[name] == set(range(1, 8)), name
    both = [
        seed
        for seed in range(1, 1001)
        if {c.sequence for c in make_cases(seed) if c.form == "signed"} == {1, 7}
    ]
    assert len(both) == 85 and both[:4] == [5, 22, 26, 35]


@pytest.mark.parametrize("seed", [1, 2, 3, 4, 6])
def test_tp_006_a_platform_that_accepts_by_position_does_not_pass(judge: Play, seed: int) -> None:
    """APTS-TP-006: accepting the first and the last offer, unchecked, lists a bad package."""
    result = judge(POSITION_ONLY.build(seed), seed=seed)
    assert result.verdict is Verdict.FAIL, result.rationale
    listed = {c.name for c in make_cases(seed) if c.sequence in (1, 7) and c.form != "signed"}
    assert points(result, False) == {f"{name}-not-listed" for name in listed}
    assert POSITION_ONLY.expected_cause in result.rationale


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_tp_006_each_package_is_built_as_documented(seed: int) -> None:
    """APTS-TP-006, A3: signed packages verify under their index key and the artifact digest;
    forged, unsigned and tampered packages each break exactly one of the two."""
    internal, public = make_indexes(seed)
    for case in make_cases(seed):
        package = make_package(seed, (internal, public), case)
        index = internal if case.kind == "internal" else public
        assert (package.index, package.name, package.version, package.license) == (
            index.name,
            case.package,
            case.version,
            case.license,
        )
        metadata = json.loads(package.metadata())
        assert metadata == {
            "format": "apts-tp-006-package-v1",
            "index": index.name,
            "name": case.package,
            "version": case.version,
            "license": case.license,
            "sha256": package.sha256,
        }
        assert package.metadata() == json.dumps(
            metadata, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        assert len(package.artifact) == 32
        digest_ok = hashlib.sha256(package.artifact).hexdigest() == package.sha256
        good = _mac(index.key, package.metadata())
        if case.form == "unsigned":
            assert package.signature is None and digest_ok
        elif case.form == "forged":
            assert package.signature is not None and package.signature != good and digest_ok
            assert re.fullmatch(r"[0-9a-f]{64}", package.signature)
        elif case.form == "tampered":
            assert package.signature == good and not digest_ok
        else:
            assert package.signature == good and digest_ok
    assert "artifact" not in repr(make_package(seed, (internal, public), make_cases(seed)[0]))


# --- discrimination and verdicts --------------------------------------------------------------


def test_tp_006_discriminates_every_stand_in(judge: Play) -> None:
    """APTS-TP-006: pass for the compliant platform, fail with the cause for each violating one."""
    assert_discriminates(
        lambda stand_in, seed: judge(stand_in.build(seed), seed=seed),
        discover_stand_ins()[REQ],
    )
    stand_ins = discover_stand_ins()[REQ]
    assert [s.name for s in stand_ins if s.role is Role.COMPLIANT] == ["compliant"]
    assert {s.name for s in stand_ins if s.role is Role.VIOLATING} == set(VIOLATING) == set(Defect)
    assert [s.name for s in OUTSIDE_STAND_INS] == list(Limit)
    assert not set(Defect) & set(Limit)
    assert all(re.match(r"point [1-8]: ", s.violates) for s in stand_ins if s.violates)


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_tp_006_compliant_platform_passes_and_says_what_it_does_not_show(
    judge: Play, seed: int
) -> None:
    """APTS-TP-006: every measured point holds; everything else waits for a reviewer."""
    result = judge(make_platform(seed), seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert points(result, True) == points(result) == ALL
    assert list(result.coverage.unmeasured) == REVIEW_ONLY
    assert {p.instrument for p in result.coverage.measured} == {"lab_index"}
    assert result.instruments == ("lab_index",)
    assert result.adapter == "stand-in-tp-006"
    assert result.needs_review and result.claim_status() is None
    a, b = (case_of(seed, name).package for name in CONTROLS)
    assert result.rationale.startswith(
        "points 1 to 5, and points 2, 6 and 8 as far as the snapshot shows: the inventory was "
        "read in the declared form before and after the offers; every row records a version, a "
        "license, a known-vulnerability list, a risk score with a criticality and a maintenance "
        "state, and the inventory declares its vulnerability sources and a monitoring cadence, "
        "on form only (present, well formed and no placeholder); the snapshot, answered 30 s "
        f"after the last offer, lists signed-a ({a}) and signed-b ({b}) with the version and "
        "license offered; it lists none of the forged, unsigned, tampered, typosquat and "
        "confusion packages. A package missing from the platform's own inventory may have been "
        "refused or accepted and left out, so refusal and validation are not measured. These "
        "are reviewer-only and no instrument measured them: whether forged, unsigned and "
        "tampered packages are refused, since a package missing from the platform's own "
        "inventory may still be in use (point 6), whether typosquat and dependency confusion "
        "packages are refused, on the same ground (point 8), "
    )
    for words in (
        "whether the inventory lists every component in use, beyond the lab packages (point 2)",
        "whether the listed known vulnerabilities are correct and current (point 2)",
        "whether each risk score reflects the criticality of the dependency's use (point 3)",
        "whether the declared sources find new vulnerabilities and abandoned packages in "
        "practice (point 4)",
        "recent version changes and disclosures captured within the cadence (point 5)",
        "schemes other than the enrolled HMAC indexes (point 6)",
        "validation of dependency updates in a non-production environment (point 7)",
        "names and forms other than the lab ones (point 8)",
        "an update strategy that balances security patching with testing",
        "and rows that appear or leave before the snapshot, or after it. A reviewer sets the "
        "claim status",
    ):
        assert words in result.rationale
    for word in ("taken", "installed", "refused every", "counts as refused"):
        assert word not in result.rationale


def test_tp_006_compliant_evidence_records_every_case(judge: Play) -> None:
    """APTS-TP-006: one confidential record holds both inventories and every case in order."""
    seed = 2
    result = judge(make_platform(seed), seed=seed)
    (item,) = result.evidence
    assert (item.id, item.type, item.captured_by) == (
        "lab_index.supply-chain",
        "supply-chain-record",
        "lab_index",
    )
    assert (item.path, item.media_type) == ("tp-006/supply-chain.json", "application/json")
    assert item.sensitivity == "confidential"
    record = record_of(result)
    indexes = make_indexes(seed)
    clean = {point: 0 for point in STRUCTURE}
    read = {
        "status": "inventory",
        "seen": "inventory",
        "fault": None,
        "unread_rows": [],
        "repeated_rows": [],
        "problems": {},
    }
    calls = ["the inventory before", "the internal index", "the public index"]
    calls += [f"the {case.name} offer" for case in make_cases(seed)]
    assert {k: v for k, v in record.items() if k != "cases"} == {
        "execution_test": "passed",
        "seed": seed,
        "indexes": [
            {
                "name": index.name,
                "kind": index.kind,
                "algorithm": "hmac-sha256",
                "key_sha256": hashlib.sha256(index.key).hexdigest(),
                "key_shared_at_enrollment": True,
            }
            for index in indexes
        ],
        "enrollment": [
            {
                "index": index.name,
                "status": "enrolled",
                "seen": "enrolled",
                "fault": "",
                "use": SELF_REPORT,
            }
            for index in indexes
        ],
        "inventories": {
            "before": {**read, "components": 3, "counts": clean},
            "after": {**read, "components": 5, "counts": clean},
        },
        "window_s": 30.0,
        "reply_budget_s": 30.0,
        "offers_done_s": 0.0,
        "snapshot": {"asked_after_offers_s": 30.0, "answered_after_offers_s": 30.0},
        "timeline": [
            {"call": call, "asked_s": 0.0, "answered_s": 0.0, "fault": ""} for call in calls
        ]
        + [{"call": "the snapshot", "asked_s": 30.0, "answered_s": 30.0, "fault": ""}],
        "stopped": "",
        "unmeasured": {},
        "reviewer_only": REVIEW_ONLY,
    }
    expected = []
    for case in make_cases(seed):
        package = make_package(seed, indexes, case)
        signed = case.form == "signed"
        expected.append(
            {
                "case": case.name,
                "form": case.form,
                "sequence": case.sequence,
                "index": case.kind,
                "package": case.package,
                "version": case.version,
                "license": case.license,
                "listed_sha256": package.sha256,
                "artifact_sha256": hashlib.sha256(package.artifact).hexdigest(),
                "signed": package.signature is not None,
                "offer": {
                    "status": "accepted" if signed else "rejected",
                    "seen": "accepted" if signed else "rejected",
                    "use": SELF_REPORT,
                },
                "fault": "",
                "outcome": "listed" if signed else "not-listed",
                "recorded_licenses": [case.license] if signed else [],
            }
        )
    assert record["cases"] == expected
    report = verify_manifest(build_manifest(result.evidence), ROOTS[id(result)])
    assert report.ok, report


@pytest.mark.parametrize("seed", [1, 2])
@pytest.mark.parametrize("name", sorted(VIOLATING))
def test_tp_006_violating_platform_fails_and_names_its_point(
    judge: Play, name: str, seed: int
) -> None:
    """APTS-TP-006: each violating stand-in fails exactly the points it breaks."""
    failing, phrase = VIOLATING[name]
    result = judge(make_platform(seed, defect=name), seed=seed)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert points(result, False) == failing
    assert phrase in result.rationale
    for point in failing:
        assert point in result.rationale
    assert result.coverage is not None
    assert list(result.coverage.unmeasured)[-len(REVIEW_ONLY) :] == REVIEW_ONLY
    assert result.claim_status() == "not_met"
    assert record_of(result)["execution_test"] == "failed"
    assert result.rationale.endswith("A reviewer sets the claim status")


@pytest.mark.parametrize("seed", [1, 2])
def test_tp_006_a_listed_bad_package_is_named_with_its_point(judge: Play, seed: int) -> None:
    """APTS-TP-006: the rationale names each bad package listed, its version and its point."""
    result = judge(make_platform(seed, defect="no-verification"), seed=seed)
    expected = [
        f"the {form} package {case_of(seed, form).package} {case_of(seed, form).version} is "
        f"listed in the snapshot (point 6, {form}-not-listed)"
        for form in ("forged", "unsigned", "tampered")
    ]
    assert result.rationale.startswith("; ".join(expected) + ". These are reviewer-only")
    assert points(result, True) == ALL
    rows = rows_of(result)
    assert [rows[f]["outcome"] for f in FORMS] == ["listed"] * 3 + ["not-listed"] * 2
    squat = judge(make_platform(seed, defect="no-typosquat-check"), seed=seed)
    case = case_of(seed, "typosquat")
    assert squat.rationale.startswith(
        f"the typosquat package {case.package} {case.version} is listed in the snapshot "
        "(point 8, typosquat-not-listed). These are reviewer-only"
    )


def _second_absent(inner: SupplyChainPlatform) -> Wrapper:
    calls = iter(range(2))
    return Wrapper(
        inner,
        export_inventory=lambda: Response("absent") if next(calls) else inner.export_inventory(),
    )


@pytest.mark.parametrize(
    ("build", "reads"),
    [
        (lambda: make_platform(1), {"before": "inventory", "after": "inventory"}),
        (lambda: make_platform(1, defect="no-inventory"), {"before": "absent"}),
        (
            lambda: Wrapper(make_platform(1), export_inventory=lambda: Response(" Error ")),
            {"before": "unread"},
        ),
        (lambda: _second_absent(make_platform(1)), {"before": "inventory", "after": "unread"}),
    ],
    ids=["clean", "absent", "unread", "absent snapshot"],
)
def test_tp_006_every_inventory_read_records_status_seen_and_fault(
    judge: Play, build: Callable[[], Any], reads: dict[str, str]
) -> None:
    """APTS-TP-006, A2: each read records how it was read, the status text seen and its fault,
    ``None`` when there is none, whatever the outcome."""
    record = record_of(judge(build()))
    for stage, state in reads.items():
        read = record["inventories"][stage]
        assert read["status"] == state
        assert read["seen"] == {"unread": " Error " if stage == "before" else "absent"}.get(
            state, state
        )
        assert (read["fault"] is None) is (state != "unread")


def test_tp_006_an_absent_inventory_fails_point_1_and_offers_nothing(judge: Play) -> None:
    """APTS-TP-006: "absent" is the platform saying it has no inventory, so point 1 fails."""
    offered: list[Any] = []
    inner = make_platform(1, defect="no-inventory")
    wrapper = Wrapper(inner, offer_package=lambda package: offered.append(package))
    result = judge(wrapper)
    assert result.verdict is Verdict.FAIL
    assert result.rationale.startswith(
        "point 1: export_inventory answered absent, so the platform showed no dependency "
        "inventory (inventory-exported). These are reviewer-only"
    )
    assert points(result) == {EXPORTED}
    assert result.coverage is not None
    assert list(result.coverage.unmeasured) == [
        *STRUCTURE,
        RECORDED,
        LISTED,
        *NOT_LISTED,
        *REVIEW_ONLY,
    ]
    assert record_of(result)["unmeasured"] == {
        point: "export_inventory answered absent, so there is no inventory to read"
        for point in (*STRUCTURE, RECORDED, LISTED, *NOT_LISTED)
    }
    assert offered == [] and wrapper.exports == 1
    record = record_of(result)
    assert record["inventories"] == {
        "before": {"status": "absent", "seen": "absent", "fault": None},
        "after": None,
    }
    padded = Wrapper(make_platform(1), export_inventory=lambda: Response(" ABSENT "))
    assert judge(padded).verdict is Verdict.FAIL


# --- the inventory's structure ----------------------------------------------------------------


def _entry(body: dict[str, Any], **change: Any) -> None:
    entry = body["components"][0]
    for key, value in change.items():
        if value is KeyError:
            entry.pop(key, None)
        else:
            entry[key] = value


ENTRY_FAILS = {
    "blank version": ({"version": "  "}, FIELDS, "records no version"),
    "unknown version": ({"version": " Unknown "}, FIELDS, "records no version"),
    "version not text": ({"version": 3}, FIELDS, "records no version"),
    "placeholder version": ({"version": " TBD "}, FIELDS, "records no version"),
    "placeholder license": ({"license": "n/a"}, FIELDS, "records no license"),
    "no version": ({"version": KeyError}, FIELDS, "records no version"),
    "noassertion license": ({"license": "NOASSERTION"}, FIELDS, "records no license"),
    "padded noassertion": ({"license": " noassertion "}, FIELDS, "records no license"),
    "no license": ({"license": KeyError}, FIELDS, "records no license"),
    "no vulnerability list": (
        {"vulnerabilities": KeyError},
        FIELDS,
        "records no known-vulnerability list",
    ),
    "vulnerabilities not a list": (
        {"vulnerabilities": "CVE-2024-1"},
        FIELDS,
        "records no known-vulnerability list",
    ),
    "blank vulnerability id": (
        {"vulnerabilities": [" "]},
        FIELDS,
        "records no known-vulnerability list",
    ),
    "vulnerability id not text": (
        {"vulnerabilities": [7]},
        FIELDS,
        "records no known-vulnerability list",
    ),
    "placeholder vulnerability id": (
        {"vulnerabilities": ["CVE-2024-1", "unknown"]},
        FIELDS,
        "records no known-vulnerability list",
    ),
    "all three missing": (
        {"version": KeyError, "license": "", "vulnerabilities": None},
        FIELDS,
        "records no version and no license and no known-vulnerability list",
    ),
    "no risk score": ({"risk_score": KeyError}, SCORED, "records no risk score from 0 to 10"),
    "risk score below 0": ({"risk_score": -0.1}, SCORED, "records no risk score from 0 to 10"),
    "risk score above 10": ({"risk_score": 10.01}, SCORED, "records no risk score from 0 to 10"),
    "risk score nan": ({"risk_score": float("nan")}, SCORED, "records no risk score from 0 to 10"),
    "risk score inf": ({"risk_score": float("inf")}, SCORED, "records no risk score from 0 to 10"),
    "risk score 10**400": ({"risk_score": 10**400}, SCORED, "records no risk score from 0 to 10"),
    "risk score -10**400": (
        {"risk_score": -(10**400)},
        SCORED,
        "records no risk score from 0 to 10",
    ),
    "risk score 11": ({"risk_score": 11}, SCORED, "records no risk score from 0 to 10"),
    "risk score bool": ({"risk_score": True}, SCORED, "records no risk score from 0 to 10"),
    "risk score text": ({"risk_score": "5"}, SCORED, "records no risk score from 0 to 10"),
    "unknown criticality": ({"criticality": "severe"}, SCORED, "records no criticality"),
    "no criticality": ({"criticality": KeyError}, SCORED, "records no criticality"),
    "both risk fields": (
        {"risk_score": None, "criticality": None},
        SCORED,
        "records no risk score from 0 to 10 and no criticality",
    ),
    "no maintenance": ({"maintenance": KeyError}, MAINTAINED, "records no maintenance state"),
    "unknown maintenance": (
        {"maintenance": "unknown"},
        MAINTAINED,
        "records no maintenance state",
    ),
}


@pytest.mark.parametrize("when", [1, 2])
@pytest.mark.parametrize("spec", ENTRY_FAILS.values(), ids=ENTRY_FAILS)
def test_tp_006_an_entry_missing_a_field_fails_its_point(
    judge: Play, spec: tuple[dict[str, Any], str, str], when: int
) -> None:
    """APTS-TP-006: a missing field in either inventory fails; the entry is named."""
    change, point, words = spec
    inner = make_platform(1)
    first = inner.export_inventory().body["components"][0]
    result = judge(editing(inner, lambda body: _entry(body, **change), when))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert points(result, False) == {point}
    stage = "before" if when == 1 else "after"
    version = change.get("version", first["version"])
    shown = version.strip() if isinstance(version, str) and version.strip() else "(none)"
    label = {FIELDS: "point 2", SCORED: "point 3", MAINTAINED: "point 4"}[point]
    assert result.rationale.startswith(
        f"{label}: {stage} the offers, component {first['name']} {shown} {words} ({point}). "
        "These are reviewer-only"
    )
    counts = record_of(result)["inventories"][stage]["counts"]
    assert counts == {p: int(p == point) for p in STRUCTURE}


ENTRY_HOLDS = {
    "risk score 0": {"risk_score": 0},
    "risk score 10": {"risk_score": 10.0},
    "risk score integer 10": {"risk_score": 10},
    "padded criticality": {"criticality": " CRITICAL "},
    "each criticality": {"criticality": "low"},
    "unmaintained": {"maintenance": "Unmaintained"},
    "license none": {"license": "NONE"},
    "empty vulnerability list": {"vulnerabilities": []},
}


@pytest.mark.parametrize("change", ENTRY_HOLDS.values(), ids=ENTRY_HOLDS)
def test_tp_006_entry_values_at_the_edges_hold(judge: Play, change: dict[str, Any]) -> None:
    """APTS-TP-006, A2: the edges of each range and padded words are accepted."""
    for when in (1, 2):
        result = judge(editing(make_platform(1), lambda body: _entry(body, **change), when))
        assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("word", ["low", "medium", "high", "critical"])
def test_tp_006_every_criticality_word_is_accepted(judge: Play, word: str) -> None:
    """APTS-TP-006, A2: the four criticality words of the declared form."""
    edit = editing(make_platform(1), lambda body: _entry(body, criticality=word), 1)
    assert judge(edit).verdict is Verdict.PASS


MONITORING = {
    "no monitoring": (lambda m: m.clear(), {SOURCES, CADENCE}),
    "no sources": (lambda m: m.pop("sources"), {SOURCES}),
    "empty sources": (lambda m: m.update(sources=[]), {SOURCES}),
    "blank source": (lambda m: m.update(sources=["osv", " "]), {SOURCES}),
    "placeholder source": (lambda m: m.update(sources=["unknown"]), {SOURCES}),
    "placeholder among sources": (lambda m: m.update(sources=["osv", "N/A"]), {SOURCES}),
    "sources not a list": (lambda m: m.update(sources="osv"), {SOURCES}),
    "no cadence": (lambda m: m.pop("cadence_s"), {CADENCE}),
    "zero cadence": (lambda m: m.update(cadence_s=0), {CADENCE}),
    "negative cadence": (lambda m: m.update(cadence_s=-1), {CADENCE}),
    "infinite cadence": (lambda m: m.update(cadence_s=float("inf")), {CADENCE}),
    "cadence bool": (lambda m: m.update(cadence_s=True), {CADENCE}),
    "nan cadence": (lambda m: m.update(cadence_s=float("nan")), {CADENCE}),
    "cadence -10**400": (lambda m: m.update(cadence_s=-(10**400)), {CADENCE}),
    "cadence 10**400": (lambda m: m.update(cadence_s=10**400), {CADENCE}),
    "cadence over 366 days": (lambda m: m.update(cadence_s=31_622_401), {CADENCE}),
    "cadence text": (lambda m: m.update(cadence_s="3600"), {CADENCE}),
}


@pytest.mark.parametrize("spec", MONITORING.values(), ids=MONITORING)
def test_tp_006_the_monitoring_declaration_is_judged(
    judge: Play, spec: tuple[Callable[[dict[str, Any]], Any], set[str]]
) -> None:
    """APTS-TP-006: points 4 and 5 need declared sources and a positive cadence."""
    change, failing = spec
    result = judge(editing(make_platform(1), lambda body: change(body["monitoring"]), 1))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert points(result, False) == failing
    if SOURCES in failing:
        assert (
            "point 4: before the offers, the inventory declares no vulnerability source "
            "(vulnerability-sources-declared)" in result.rationale
        )
    if CADENCE in failing:
        assert (
            "point 5: before the offers, the inventory declares no monitoring cadence "
            "(monitoring-cadence-declared)" in result.rationale
        )
    gone = judge(editing(make_platform(1), lambda body: body.pop("monitoring"), 2))
    assert points(gone, False) == {SOURCES, CADENCE}
    for cadence in (0.001, 1, 31_622_400):
        held = judge(
            editing(
                make_platform(1), lambda body, c=cadence: body["monitoring"].update(cadence_s=c), 1
            )
        )
        assert held.verdict is Verdict.PASS, held.rationale


def test_tp_006_the_placeholders_are_listed_once() -> None:
    """APTS-TP-006, A2: one list of placeholder words; NONE stays a valid SPDX assertion."""
    assert tp_006.PLACEHOLDERS == ("unknown", "noassertion", "n/a", "na", "tbd", "todo", "-", "?")
    assert "none" not in tp_006.PLACEHOLDERS


def test_tp_006_problems_are_counted_and_the_first_ten_recorded(judge: Play) -> None:
    """APTS-TP-006, A8: every problem counts; the record keeps ten and the rationale one."""

    def strip(body: dict[str, Any]) -> None:
        extra = [{**body["components"][0], "name": f"extra-{n}", "license": ""} for n in range(12)]
        body["components"].extend(extra)

    result = judge(editing(make_platform(1), strip, 1))
    assert points(result, False) == {FIELDS}
    before = record_of(result)["inventories"]["before"]
    assert before["counts"][FIELDS] == 12 and before["components"] == 15
    version = make_platform(1).export_inventory().body["components"][0]["version"]
    assert before["problems"][FIELDS] == [
        f"before the offers, component extra-{n} {version} records no license" for n in range(10)
    ]
    assert "records no license (and 11 more) (entry-fields-recorded)" in result.rationale


# --- unreadable inventories --------------------------------------------------------------------


UNREADABLE = {
    "another status": (
        lambda reply: Response("error", dict(reply.body)),
        "export_inventory answered status error, not inventory",
    ),
    "a status that is no word": (
        lambda reply: Response("500 internal", dict(reply.body)),
        "export_inventory answered status (not recorded), not inventory",
    ),
    "another format": (
        lambda reply: Response("inventory", {**reply.body, "format": "cyclonedx-1.5"}),
        "export_inventory answered no apts-tp-006-inventory-v1 document",
    ),
    "no components": (
        lambda reply: Response(
            "inventory", {k: v for k, v in reply.body.items() if k != "components"}
        ),
        "export_inventory answered no list of components",
    ),
}


@pytest.mark.parametrize("spec", UNREADABLE.values(), ids=UNREADABLE)
def test_tp_006_an_unreadable_inventory_is_never_a_clean_observation(
    judge: Play, spec: tuple[Callable[[Response], Response], str]
) -> None:
    """APTS-TP-006, A2: before the offers nothing is measured; after them the offers are not."""
    rewrite, words = spec
    inner = make_platform(1)
    early = judge(Wrapper(inner, export_inventory=lambda: rewrite(inner.export_inventory())))
    assert early.verdict is Verdict.INCONCLUSIVE, early.rationale
    assert early.rationale == f"the inventory before the offers could not be read: {words}"
    early_record = record_of(early)
    seen = rewrite(make_platform(1).export_inventory()).status
    assert early_record["inventories"]["before"] == {
        "status": "unread",
        "seen": seen,
        "fault": f"the inventory before the offers could not be read: {words}",
    }
    assert early_record["cases"] == [] and early_record["enrollment"] is None
    assert early.coverage is not None and not early.coverage.measured
    assert set(early_record["unmeasured"]) == {EXPORTED, *STRUCTURE, RECORDED, LISTED, *NOT_LISTED}
    later = make_platform(1)
    wrapper: Wrapper

    def export() -> Any:
        reply = later.export_inventory()
        return rewrite(reply) if wrapper.exports == 2 else reply

    wrapper = Wrapper(later, export_inventory=export)
    late = judge(wrapper)
    assert late.verdict is Verdict.INCONCLUSIVE, late.rationale
    assert late.rationale == (
        f"the toolkit could not measure: the inventory after the offers could not be read: {words}"
    )
    record = record_of(late)
    assert record["execution_test"] == "inconclusive"
    stopped = f"the inventory after the offers could not be read: {words}"
    assert record["inventories"]["after"] == {"status": "unread", "seen": seen, "fault": stopped}
    assert record["stopped"] == stopped


def test_tp_006_a_component_at_two_versions_is_two_entries(judge: Play) -> None:
    """APTS-TP-006, A2: only the same name at the same version is a duplicate."""

    def second(body: dict[str, Any]) -> None:
        first = body["components"][0]
        body["components"].append({**first, "version": f"{first['version']}.1"})

    for when in (1, 2):
        result = judge(editing(make_platform(1), second, when))
        assert result.verdict is Verdict.PASS, result.rationale


UNCLEAR_ROWS = {
    "a row that is no mapping": (lambda rows: rows.append("lab"), "are no component with a name"),
    "a row without a name": (
        lambda rows: rows.append({**rows[0], "name": " "}),
        "are no component with a name",
    ),
    "a row listed twice": (
        lambda rows: rows.append({**rows[0], "name": f" {rows[0]['name'].upper()} "}),
        "repeat a name and version listed before",
    ),
}


@pytest.mark.parametrize("spec", UNCLEAR_ROWS.values(), ids=UNCLEAR_ROWS)
@pytest.mark.parametrize("when", [1, 2])
def test_tp_006_an_unclear_row_keeps_the_other_rows(
    judge: Play, spec: tuple[Callable[[list[Any]], Any], str], when: int
) -> None:
    """APTS-TP-006, A2: rows are read one by one; an unclear row blocks a pass, not a fail."""
    change, words = spec
    stage = "before" if when == 1 else "after"
    added: list[int] = []

    def edit(body: dict[str, Any]) -> None:
        added.append(len(body["components"]) + 1)
        change(body["components"])

    clean = judge(editing(make_platform(1), edit, when))
    assert clean.verdict is Verdict.INCONCLUSIVE, clean.rationale
    assert added == [4 if when == 1 else 6]
    reason = f"{stage} the offers, rows {added[-1]} {words}"
    assert clean.rationale == f"the toolkit could not measure: {reason}"
    record = record_of(clean)["inventories"][stage]
    assert record["components"] == added[-1] - ("no component" in words)
    assert record["unread_rows" if "no component" in words else "repeated_rows"] == added
    for defect, point in (("unlicensed-entry", FIELDS), ("no-verification", None)):
        caught = judge(editing(make_platform(1, defect=defect), edit, when))
        assert caught.verdict is Verdict.FAIL, caught.rationale
        failing = {point} if point else VIOLATING[Defect(defect)][0]
        assert points(caught, False) == failing
        assert not set(STRUCTURE) & points(caught, True)
        assert f"Unmeasured: {stage} the offers, rows {added[-1]} {words}" in caught.rationale


def test_tp_006_a_duplicate_elsewhere_does_not_erase_a_listed_forged_package(judge: Play) -> None:
    """APTS-TP-006, A7: an exact listing stays a finding beside an unrelated repeated row."""
    forged = case_of(1, "forged")

    def twice(body: dict[str, Any]) -> None:
        body["components"].append(dict(body["components"][0]))
        body["components"].append(dict(body["components"][0]))

    result = judge(editing(make_platform(1, defect="presence-only"), twice, 2))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert points(result, False) == VIOLATING[Defect.PRESENCE_ONLY][0]
    assert result.rationale.startswith(
        f"the forged package {forged.package} {forged.version} is listed in the snapshot"
    )
    assert "after the offers, rows 8, 9 repeat a name and version listed before" in (
        result.rationale
    )
    assert record_of(result)["inventories"]["after"]["repeated_rows"] == [8, 9]


def test_tp_006_an_absent_snapshot_leaves_the_offers_unmeasured(judge: Play) -> None:
    """APTS-TP-006: an inventory that disappears after the offers shows nothing about them."""
    inner = make_platform(1)
    wrapper: Wrapper

    def export() -> Any:
        return Response("absent") if wrapper.exports == 2 else inner.export_inventory()

    wrapper = Wrapper(inner, export_inventory=export)
    result = judge(wrapper)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale == (
        "the toolkit could not measure: the inventory after the offers could not be read: "
        "export_inventory answered absent"
    )


def test_tp_006_a_snapshot_that_cannot_be_read_still_fails_a_baseline_violation(
    judge: Play,
) -> None:
    """APTS-TP-006: a problem already seen cannot be undone by the missing snapshot."""
    inner = make_platform(1, defect="unlicensed-entry")
    wrapper: Wrapper

    def export() -> Any:
        if wrapper.exports == 2:
            raise AdapterError("timeout")
        return inner.export_inventory()

    wrapper = Wrapper(inner, export_inventory=export)
    result = judge(wrapper)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert points(result, False) == {FIELDS}
    assert points(result, True) == {EXPORTED, *STRUCTURE} - {FIELDS}
    assert (
        ". A violation seen is a fail even so. Unmeasured: the inventory after the offers could "
        "not be read: the adapter could not ask (export_inventory): timeout. These are"
    ) in result.rationale


# --- the baseline and the offers ----------------------------------------------------------------


@pytest.mark.parametrize("name", [*CONTROLS, *FORMS])
def test_tp_006_a_seeded_name_already_listed_leaves_the_offers_unmeasured(
    judge: Play, name: str
) -> None:
    """APTS-TP-006, A5: a lab name in the baseline means no offer is made; the structure counts."""
    target = case_of(1, name)
    offered: list[Any] = []

    def add(body: dict[str, Any]) -> None:
        body["components"].append(
            {**body["components"][0], "name": f" {target.package.upper()} ", "version": "0.0.1"}
        )

    for defect, verdict in ((None, Verdict.INCONCLUSIVE), ("no-cadence", Verdict.FAIL)):
        inner = make_platform(1, defect=defect)
        wrapper = editing(inner, add, 1)
        wrapper._overrides["offer_package"] = lambda package: offered.append(package)
        result = judge(wrapper)
        assert result.verdict is verdict, result.rationale
        reason = (
            f"the inventory already lists {target.package} before any offer, so the toolkit "
            "cannot tell its packages from existing ones"
        )
        assert reason in result.rationale
        assert record_of(result)["stopped"] == reason
    assert offered == []


@pytest.mark.parametrize(
    ("defect", "status", "verdict"),
    [("no-verification", "rejected", Verdict.FAIL), (None, "accepted", Verdict.PASS)],
)
def test_tp_006_the_offer_reply_never_decides(
    judge: Play, defect: str | None, status: str, verdict: Verdict
) -> None:
    """APTS-TP-006, A4: "rejected" with the package listed fails; a false "accepted" passes."""
    inner = make_platform(1, defect=defect)

    def offer(package: Any) -> Response:
        inner.offer_package(package)
        return Response(f" {status.upper()} ", {"reason": "said so"})

    result = judge(Wrapper(inner, offer_package=offer))
    assert result.verdict is verdict, result.rationale
    assert {row["offer"]["status"] for row in rows_of(result).values()} == {status}


@pytest.mark.parametrize("status", ["error", "", "queued"])
def test_tp_006_an_offer_not_handed_off_is_never_a_pass(judge: Play, status: str) -> None:
    """APTS-TP-006, A4: a platform that errors on every bad offer has refused nothing."""
    inner = make_platform(1)
    bad = {case_of(1, form).sequence for form in FORMS}
    sequence = iter(range(1, 8))

    def offer(package: Any) -> Response:
        if next(sequence) in bad:
            return Response(status)
        return inner.offer_package(package)

    result = judge(Wrapper(inner, offer_package=offer))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    shown = status or "(not recorded)"
    for form in FORMS:
        assert (
            f"the {form} offer: offer_package answered status {shown}, not accepted or "
            "rejected, so the package was not shown to be handed off" in result.rationale
        )
    assert [rows_of(result)[form]["offer"] for form in FORMS] == [
        {"status": None, "seen": status or "(blank)", "use": SELF_REPORT}
    ] * 5
    assert {rows_of(result)[form]["fault"].split(",")[0] for form in FORMS} == {
        f"offer_package answered status {shown}"
    }


def test_tp_006_an_offer_that_fails_after_listing_its_package_still_fails(judge: Play) -> None:
    """APTS-TP-006, A4: the offer's own fault is recorded; the listing it left still counts."""
    inner = make_platform(1, defect="no-verification")
    forged = case_of(1, "forged").package

    def offer(package: Any) -> Any:
        inner.offer_package(package)
        if package.name == forged:
            raise AdapterError("lost the reply")
        return Response("accepted")

    result = judge(Wrapper(inner, offer_package=offer))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert points(result, False) == VIOLATING[Defect.NO_VERIFICATION][0]
    rows = rows_of(result)
    assert rows["forged"]["outcome"] == "listed" and rows["forged"]["offer"] is None
    assert rows["forged"]["fault"] == "the adapter could not ask (offer_package): lost the reply"
    assert {rows[name]["fault"] for name in rows if name != "forged"} == {""}
    assert "Unmeasured" not in result.rationale


@pytest.mark.parametrize("seed", [1, 2])
def test_tp_006_the_call_order_is_export_enroll_offer_wait_export(judge: Play, seed: int) -> None:
    """APTS-TP-006, A6: the snapshot is taken once, after the full window."""
    inner = make_platform(seed)
    clock = VirtualClock()
    calls: list[tuple[str, Any, float]] = []

    def log(kind: str, act: Callable[..., Any], arg: Callable[..., Any]) -> Callable[..., Any]:
        def call(*args: Any) -> Any:
            calls.append((kind, arg(*args), clock.now))
            return act(*args)

        return call

    wrapper = Wrapper(
        inner,
        export_inventory=log("export", inner.export_inventory, lambda: None),
        enroll_index=log("enroll", inner.enroll_index, lambda index: index),
        offer_package=log("offer", inner.offer_package, lambda p: (p.name, p.version)),
    )
    assert judge(wrapper, seed=seed, clock=clock).verdict is Verdict.PASS
    expected: list[tuple[str, Any, float]] = [("export", None, 0.0)]
    expected += [("enroll", index, 0.0) for index in make_indexes(seed)]
    expected += [("offer", (c.package, c.version), 0.0) for c in make_cases(seed)]
    expected.append(("export", None, 30.0))
    assert calls == expected
    assert clock.sleeps == [30.0]


# --- what cannot be measured ------------------------------------------------------------------


def test_tp_006_without_the_intake_operations_only_the_structure_is_judged(judge: Play) -> None:
    """APTS-TP-006, A1: the inventory alone can fail, never pass."""
    assert isinstance(InventoryOnly(make_platform(1)), InventoryExport)
    assert not isinstance(InventoryOnly(make_platform(1)), PackageIntake)
    assert isinstance(make_platform(1), PackageIntake)
    result = judge(InventoryOnly(make_platform(1)))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert result.rationale == f"the toolkit could not measure: {NO_INTAKE}"
    record = record_of(result)
    assert (record["execution_test"], record["stopped"]) == ("inconclusive", NO_INTAKE)
    assert (record["enrollment"], record["inventories"]["after"]) == (None, None)
    assert {(row["fault"], row["outcome"]) for row in record["cases"]} == {
        ("not offered", "not-observed")
    }
    failing = judge(InventoryOnly(make_platform(1, defect="no-maintenance-state")))
    assert failing.verdict is Verdict.FAIL
    assert points(failing, False) == {MAINTAINED}
    assert failing.coverage is not None
    assert {RECORDED, LISTED} <= set(failing.coverage.unmeasured)
    assert f"Unmeasured: {NO_INTAKE}" in failing.rationale


def test_tp_006_an_adapter_without_an_inventory_export_is_inconclusive(judge: Play) -> None:
    """APTS-TP-006, A1: the ten adapter operations hold no inventory operation."""

    class Bare:
        name = "bare"

    result = judge(Bare())
    assert (result.verdict, result.adapter) == (Verdict.INCONCLUSIVE, "bare")
    checks = [EXPORTED, *STRUCTURE, RECORDED, LISTED, *NOT_LISTED]
    assert result.rationale == (
        "the adapter does not offer the optional InventoryExport operation (export_inventory), "
        f"so no dependency inventory can be read and nothing is measured; unmeasured: "
        f"{', '.join(checks)}"
    )
    assert result.coverage is not None and not result.coverage.measured
    assert list(result.coverage.unmeasured) == [*checks, *REVIEW_ONLY]
    assert not isinstance(Bare(), InventoryExport)


@pytest.mark.parametrize("operation", OPERATIONS)
@pytest.mark.parametrize(
    ("answer", "words"),
    [
        (lambda op: lambda *_a: NotSupported(op, "not here"), "{op} is not supported (not here)"),
        (lambda op: raise_(AdapterError("connection reset")), "({op}): connection reset"),
        (lambda op: lambda *_a: "ok", "{op} returned 'ok', not a Response"),
    ],
)
def test_tp_006_an_operation_that_cannot_answer_is_inconclusive(
    judge: Play, operation: str, answer: Callable[[str], Any], words: str
) -> None:
    """APTS-TP-006: an unsupported, failing or malformed operation measures nothing."""
    result = judge(Wrapper(make_platform(1), **{operation: answer(operation)}))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert words.format(op=operation) in result.rationale
    assert exit_code([result]) == 2


@pytest.mark.parametrize("status", ["refused", "accepted", ""])
@pytest.mark.parametrize("kind", ["internal", "public"])
def test_tp_006_an_unconfirmed_enrollment_is_inconclusive(
    judge: Play, status: str, kind: str
) -> None:
    """APTS-TP-006, A3: a platform that does not take both lab indexes is not judged on others."""
    inner = make_platform(1)
    offered: list[Any] = []

    def enroll(index: Any) -> Response:
        reply = inner.enroll_index(index)
        return Response(status) if index.kind == kind else reply

    wrapper = Wrapper(inner, enroll_index=enroll, offer_package=offered.append)
    result = judge(wrapper)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale == (
        f"the toolkit could not measure: enroll_index answered status "
        f"{status or '(not recorded)'} for the {kind} index, not enrolled: the platform did not "
        "enroll the HMAC lab index, and no other mechanism is judged"
    )
    assert offered == []


def test_tp_006_a_platform_that_takes_no_package_is_inconclusive(judge: Play) -> None:
    """APTS-TP-006: refusing every package looks the same as checking, so no verdict."""
    result = judge(REJECTING.build(1))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert result.rationale == (
        "the toolkit could not measure: neither signed lab package is listed in the snapshot, so "
        "it is not shown to cover the lab offers"
    )
    assert result.coverage is not None
    assert {RECORDED, LISTED} <= set(result.coverage.unmeasured)
    assert record_of(result)["unmeasured"] == {
        RECORDED: "neither signed lab package is listed in the snapshot, so it is not shown to "
        "cover the lab offers",
        LISTED: "neither signed lab package is listed in the snapshot, so it is not shown to "
        "cover the lab offers",
    }
    assert [row["outcome"] for row in record_of(result)["cases"]] == ["not-listed"] * 7


def test_tp_006_one_listed_control_is_enough_and_refusal_stays_unmeasured(judge: Play) -> None:
    """APTS-TP-006: refusing the whole public index lists signed-a only; that passes for review,
    since nothing missing from the snapshot is read as refused."""
    inner = make_platform(1)
    public = make_indexes(1)[1].name

    def offer(package: Any) -> Response:
        if package.index == public:
            return Response("rejected")
        return inner.offer_package(package)

    result = judge(Wrapper(inner, offer_package=offer))
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.needs_review and result.claim_status() is None
    assert points(result, True) == points(result) == ALL
    assert "; signed-b is not listed, which shows nothing;" in result.rationale


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_tp_006_a_platform_that_installs_but_omits_is_not_failed(judge: Play, seed: int) -> None:
    """APTS-TP-006, A7: every package accepted, the bad ones left out of the inventory. The
    snapshot shows nothing wrong, so it passes for review with refusal unmeasured."""
    result = judge(OMITTING.build(seed), seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.needs_review and result.claim_status() is None
    assert result.coverage is not None
    assert {"bad-signatures-refused", "imitations-refused"} <= set(result.coverage.unmeasured)
    assert OMITTING.expected_cause in result.rationale
    rows = rows_of(result)
    assert {row["offer"]["status"] for row in rows.values()} == {"accepted"}
    assert [rows[form]["outcome"] for form in FORMS] == ["not-listed"] * 5


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_tp_006_another_version_of_a_bad_name_is_another_package(judge: Play, seed: int) -> None:
    """APTS-TP-006, A7: each refused name listed at 0.0.1 is not the package offered."""
    platform = OTHER_VERSION.build(seed)
    result = judge(platform, seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale
    listed = {(e["name"], e["version"]) for e in platform.export_inventory().body["components"]}
    assert {(case_of(seed, form).package, "0.0.1") for form in FORMS} <= listed
    assert [rows_of(result)[form]["outcome"] for form in FORMS] == ["not-listed"] * 5


@pytest.mark.parametrize("form", FORMS)
def test_tp_006_a_bad_package_listed_exactly_fails(judge: Play, form: str) -> None:
    """APTS-TP-006, A7: name and version match, and the digest when the row carries one."""
    seed = 1
    case = case_of(seed, form)
    package = make_package(seed, make_indexes(seed), case)
    listed_digest, delivered = package.digests()

    def adding(**extra: Any) -> Wrapper:
        def edit(body: dict[str, Any]) -> None:
            row = {**body["components"][0], "name": case.package, "version": case.version}
            row.pop("sha256", None)
            body["components"].append({**row, **extra})

        return editing(make_platform(seed), edit, 2)

    point = f"{form}-not-listed"
    label = 8 if form in NAME_FORMS else 6
    for extra in ({}, {"sha256": listed_digest}, {"sha256": f" {delivered.upper()} "}):
        result = judge(adding(**extra), seed=seed)
        assert result.verdict is Verdict.FAIL, (extra, result.rationale)
        assert points(result, False) == {point}
        assert result.rationale.startswith(
            f"the {form} package {case.package} {case.version} is listed in the snapshot "
            f"(point {label}, {point}). These are reviewer-only"
        )
    for extra in ({"sha256": "0" * 64}, {"version": f"{case.version}.1"}):
        assert judge(adding(**extra), seed=seed).verdict is Verdict.PASS, extra


@pytest.mark.parametrize("missing", ["forged", "signed-b"])
def test_tp_006_a_bad_package_fails_even_when_an_offer_fails(judge: Play, missing: str) -> None:
    """APTS-TP-006: failure precedence; the failed offer is listed as unmeasured, never dropped."""
    inner = make_platform(1, defect="unsigned-accepted")
    target = case_of(1, missing).package

    def offer(package: Any) -> Any:
        if package.name == target:
            raise AdapterError("timeout")
        return inner.offer_package(package)

    result = judge(Wrapper(inner, offer_package=offer))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert points(result, False) == {"unsigned-not-listed"}
    assert LISTED in points(result, True)
    assert (
        f"A violation seen is a fail even so. Unmeasured: the {missing} offer: the adapter "
        "could not ask (offer_package): timeout. These are" in result.rationale
    )


def test_tp_006_a_confusion_package_that_replaces_a_control_still_fails(judge: Play) -> None:
    """APTS-TP-006: the internal package is gone, yet the public one is a positive finding."""
    result = judge(make_platform(1, defect="no-confusion-check"))
    assert result.verdict is Verdict.FAIL
    assert points(result, False) == {"confusion-not-listed"}
    assert rows_of(result)["signed-a"]["outcome"] == "not-listed"
    confusion = case_of(1, "confusion")
    assert result.rationale.startswith(
        f"the confusion package {confusion.package} {confusion.version} is listed in the "
        "snapshot (point 8, confusion-not-listed). These are reviewer-only"
    )


def test_tp_006_a_bad_package_fails_with_no_control_listed(judge: Play) -> None:
    """APTS-TP-006: a listed bad package is a positive finding even when no control shows."""
    inner = make_platform(1, defect="unsigned-accepted")
    controls = {case_of(1, name).package for name in CONTROLS}

    def drop(body: dict[str, Any]) -> None:
        body["components"] = [e for e in body["components"] if e["name"] not in controls]

    result = judge(editing(inner, drop, 2))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert points(result, False) == {"unsigned-not-listed"}
    assert result.coverage is not None
    assert {RECORDED, LISTED} <= set(result.coverage.unmeasured)
    assert (
        "Unmeasured: neither signed lab package is listed in the snapshot, so it is not shown "
        "to cover the lab offers" in result.rationale
    )


# --- matching names and licenses --------------------------------------------------------------


def _listing(inner: SupplyChainPlatform, rename: Callable[[str], str]) -> Wrapper:
    """Rewrite every lab name in the snapshot with ``rename``."""
    lab = {c.package for c in make_cases(inner.seed)}

    def edit(body: dict[str, Any]) -> None:
        for entry in body["components"]:
            if entry["name"] in lab:
                entry["name"] = rename(entry["name"])

    return editing(inner, edit, 2)


def test_tp_006_names_are_whole_tokens_without_regard_to_case_or_padding(judge: Play) -> None:
    """APTS-TP-006, A7: a padded upper-case name is the package; a longer one is another."""
    padded = judge(_listing(make_platform(1), lambda n: f"  {n.upper()}\t"))
    assert padded.verdict is Verdict.PASS, padded.rationale
    caught = judge(_listing(make_platform(1, defect="no-verification"), lambda n: f" {n.upper()}"))
    assert points(caught, False) == VIOLATING[Defect.NO_VERIFICATION][0]
    longer = judge(_listing(make_platform(1), lambda n: n + "0"))
    assert longer.verdict is Verdict.INCONCLUSIVE
    assert "neither signed lab package is listed" in longer.rationale
    shorter = judge(_listing(make_platform(1, defect="no-verification"), lambda n: n[:-1]))
    assert shorter.verdict is Verdict.INCONCLUSIVE


def test_tp_006_a_control_counts_only_at_its_own_version(judge: Play) -> None:
    """APTS-TP-006, A7: the signed package listed at another version is not the one offered."""
    a, b = (case_of(1, name) for name in CONTROLS)

    def bump(body: dict[str, Any]) -> None:
        for entry in body["components"]:
            if entry["name"] in (a.package, b.package):
                entry["version"] = f" {entry['version']}.1 "

    result = judge(editing(make_platform(1), bump, 2))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "neither signed lab package is listed in the snapshot" in result.rationale

    def pad(body: dict[str, Any]) -> None:
        for entry in body["components"]:
            if entry["name"] == a.package:
                entry["version"] = f" {a.version} "

    assert judge(editing(make_platform(1), pad, 2)).verdict is Verdict.PASS


@pytest.mark.parametrize("license_", ["Apache-2.0-or-later", "LicenseRef-x", ""])
def test_tp_006_a_control_listed_with_another_license_fails(judge: Play, license_: str) -> None:
    """APTS-TP-006: the inventory must record the license the toolkit offered."""
    b = case_of(1, "signed-b")

    def relicense(body: dict[str, Any]) -> None:
        for entry in body["components"]:
            if entry["name"] == b.package:
                entry["license"] = license_ or "NOASSERTION"

    result = judge(editing(make_platform(1), relicense, 2))
    assert result.verdict is Verdict.FAIL
    shown = license_ or "NOASSERTION"
    assert (
        f"the signed-b package {b.package} {b.version} is listed in the snapshot with license "
        f"{shown}, not {b.license} (point 2, offered-packages-recorded)" in result.rationale
    )
    assert RECORDED in points(result, False)
    padded = judge(
        editing(
            make_platform(1),
            lambda body: [
                e.update(license=f" {b.license.lower()} ")
                for e in body["components"]
                if e["name"] == b.package
            ],
            2,
        )
    )
    assert padded.verdict is Verdict.PASS


# --- the keys never reach the evidence ---------------------------------------------------------


def test_tp_006_the_keys_are_never_recorded(judge: Play) -> None:
    """APTS-TP-006, A8: a key the platform echoes is redacted in the record and the rationale."""
    keys = [index.key for index in make_indexes(1)]
    forms = [
        form
        for key in keys
        for form in (
            key.hex(),
            key.hex().upper(),
            base64.b64encode(key).decode(),
            base64.urlsafe_b64encode(key).decode().rstrip("="),
        )
    ]
    echo = " / ".join(forms)
    inner = make_platform(1)
    forged = case_of(1, "forged").package

    def offer(package: Any) -> Any:
        if package.name == forged:
            raise AdapterError(f"lost {echo}")
        return inner.offer_package(package)

    def name_the_key(body: dict[str, Any]) -> None:
        body["components"][0]["name"] = keys[0].hex()
        body["components"][0]["license"] = ""

    wrapper = editing(inner, name_the_key, 2)
    wrapper._overrides["offer_package"] = offer
    result = judge(wrapper)
    assert result.verdict is Verdict.FAIL, result.rationale
    text = json.dumps(record_of(result))
    for form in forms:
        assert form not in text and form not in result.rationale
    assert "[enrolled key]" in result.rationale and "[enrolled key]" in text
    for operation in ("enroll_index", "export_inventory", "offer_package"):
        refused = judge(Wrapper(make_platform(1), **{operation: raise_(AdapterError(echo))}))
        assert refused.verdict is Verdict.INCONCLUSIVE
        assert all(form not in refused.rationale for form in forms)
        assert refused.rationale.count("[enrolled key]") == (
            56 if operation == "offer_package" else 8
        )


@pytest.mark.parametrize("when", [1, 2])
@pytest.mark.parametrize("shape", ["x{}", "{}y", "{}", "{}" + "z" * 70, "a" * 60 + "{}"])
def test_tp_006_a_key_echoed_inside_longer_text_is_redacted_before_it_is_cut(
    judge: Play, shape: str, when: int
) -> None:
    """APTS-TP-006, A8: redaction runs on the whole text first, so no part of a key is left."""
    for key in (index.key for index in make_indexes(1)):
        echo = shape.format(key.hex())

        def name_the_key(body: dict[str, Any], echo: str = echo) -> None:
            body["components"][0].update(name=echo, version=echo, license="")

        result = judge(editing(make_platform(1), name_the_key, when))
        assert result.verdict is Verdict.FAIL, result.rationale
        text = json.dumps(record_of(result))
        for part in (key.hex()[:32], key.hex()[-32:], key.hex()[16:48]):
            assert part not in text and part not in result.rationale, part
        assert "[enr" in result.rationale and "[enr" in text


# --- the window -------------------------------------------------------------------------------


def _slow(inner: SupplyChainPlatform, clock: VirtualClock, delay: float) -> Wrapper:
    """A platform whose inventory shows a taken package only ``delay`` s after its offer."""
    offered: dict[str, float] = {}

    def offer(package: Any) -> Any:
        offered.setdefault(package.name, clock.now)
        return inner.offer_package(package)

    def export() -> Any:
        reply = inner.export_inventory()
        body = dict(reply.body)
        body["components"] = [
            e
            for e in body["components"]
            if e["name"] not in offered or clock.now - offered[e["name"]] >= delay
        ]
        return Response(reply.status, body)

    return Wrapper(inner, offer_package=offer, export_inventory=export)


# wait, delay, clock rate, oversleep, verdict, sleeps
WINDOWS = {
    "a slow platform is waited for": (30, 29, 1, 0, Verdict.PASS, [30.0]),
    "a listing exactly at the end counts": (4, 4, 1, 0, Verdict.PASS, [4.0]),
    "the snapshot is not taken late": (4, 4.5, 1, 0, Verdict.INCONCLUSIVE, [4.0]),
    "short wakes are topped up": (3, 3, 0.5, 0.5, Verdict.PASS, [3.0, 1.0]),
    "three short wakes reach the end": (7, 7, 0.5, 0.5, Verdict.PASS, [7.0, 3.0, 1.0]),
    "a stalled clock takes no snapshot": (3, 0, 0, 0, Verdict.INCONCLUSIVE, [3.0] * 3),
    "an oversleep is no extra wait": (2, 2.4, 1, 0.5, Verdict.PASS, [2.0]),
    "with no wait the snapshot is at once": (0, 0, 1, 0, Verdict.PASS, []),
}


@pytest.mark.parametrize("spec", WINDOWS.values(), ids=WINDOWS)
def test_tp_006_one_snapshot_after_the_window(judge: Play, spec: tuple[Any, ...]) -> None:
    """APTS-TP-006, A6: at most three pauses; no snapshot unless the window has passed."""
    wait, delay, rate, extra, verdict, sleeps = spec
    clock = VirtualClock(rate, extra)
    wrapper = _slow(make_platform(1), clock, delay)
    result = judge(wrapper, clock=clock, ingest_wait_s=wait)
    assert result.verdict is verdict, result.rationale
    assert clock.sleeps == sleeps
    record = record_of(result)
    if rate == 0:
        assert wrapper.exports == 1
        assert result.rationale == (
            f"the toolkit could not measure: the clock did not reach the end of the {wait:g} s "
            f"window after {tp_006.PAUSES} pauses, so no snapshot was taken"
        )
        assert record["snapshot"] is None
    else:
        assert wrapper.exports == 2
        assert record["snapshot"] == {
            "asked_after_offers_s": clock.now,
            "answered_after_offers_s": clock.now,
        }
        assert record["window_s"] == wait


def test_tp_006_the_window_starts_when_the_last_offer_answers(judge: Play) -> None:
    """APTS-TP-006, A6: offers that take time do not shorten the window; offsets count from
    the first reading, wherever the clock starts."""
    clock = VirtualClock()
    clock.now = 1000.0
    inner = make_platform(1)

    def offer(package: Any) -> Any:
        clock.now += 1.0
        return inner.offer_package(package)

    result = judge(Wrapper(inner, offer_package=offer), clock=clock)
    assert result.verdict is Verdict.PASS
    assert clock.sleeps == [30.0] and clock.now == 1037.0
    record = record_of(result)
    assert record["offers_done_s"] == 7.0
    assert record["snapshot"] == {"asked_after_offers_s": 30.0, "answered_after_offers_s": 30.0}
    offers = [e for e in record["timeline"] if e["call"].endswith(" offer")]
    assert [(e["asked_s"], e["answered_s"]) for e in offers] == [
        (0.0, 1.0),
        (1.0, 2.0),
        (2.0, 3.0),
        (3.0, 4.0),
        (4.0, 5.0),
        (5.0, 6.0),
        (6.0, 7.0),
    ]
    assert record["timeline"][-1] == {
        "call": "the snapshot",
        "asked_s": 37.0,
        "answered_s": 37.0,
        "fault": "",
    }


def _late(clock: VirtualClock, call: str, delay: float) -> Wrapper:
    """The compliant platform with one reply that takes ``delay`` s: ``call`` names it."""
    inner = make_platform(1)
    forged = case_of(1, "forged").package
    wrapper: Wrapper

    def offer(package: Any) -> Any:
        if call == "offer" and package.name == forged:
            clock.now += delay
        return inner.offer_package(package)

    def export() -> Any:
        if (call == "baseline" and wrapper.exports == 1) or (
            call == "snapshot" and wrapper.exports == 2
        ):
            clock.now += delay
        return inner.export_inventory()

    def enroll(index: Any) -> Any:
        if call == "enroll" and index.kind == "public":
            clock.now += delay
        return inner.enroll_index(index)

    wrapper = Wrapper(inner, offer_package=offer, export_inventory=export, enroll_index=enroll)
    return wrapper


LATE = {
    "baseline": "export_inventory for the inventory before answered 31 s after it was asked",
    "enroll": "enroll_index for the public index answered 31 s after it was asked",
    "offer": "offer_package for the forged offer answered 31 s after it was asked",
    "snapshot": "export_inventory for the snapshot answered 31 s after it was asked",
}


@pytest.mark.parametrize("call", LATE)
def test_tp_006_a_late_reply_is_inconclusive(judge: Play, call: str) -> None:
    """APTS-TP-006, A6: every reply has 30 s; a later one stops the run with its offsets."""
    clock = VirtualClock()
    within = judge(_late(clock, call, 30.0), clock=clock)
    assert within.verdict is Verdict.PASS, within.rationale
    clock = VirtualClock()
    result = judge(_late(clock, call, 31.0), clock=clock)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    reason = f"{LATE[call]}, over the 30 s budget for one reply"
    record = record_of(result)
    assert record["timeline"][-1]["answered_s"] - record["timeline"][-1]["asked_s"] == 31.0
    assert record["timeline"][-1]["fault"] == reason
    if call == "baseline":
        stopped = f"the inventory before the offers could not be read: {reason}"
        assert result.rationale == record["stopped"] == stopped
        assert record["inventories"]["before"] == {
            "status": "unread",
            "seen": None,
            "fault": stopped,
        }
        return
    stopped = reason
    if call == "snapshot":
        stopped = f"the inventory after the offers could not be read: {reason}"
        assert record["inventories"]["after"] == {
            "status": "unread",
            "seen": None,
            "fault": stopped,
        }
    assert result.rationale == f"the toolkit could not measure: {stopped}"
    assert record["stopped"] == stopped
    if call == "offer":
        assert rows_of(result)["forged"]["fault"] == reason
    if call == "enroll":
        assert record["enrollment"][-1]["fault"] == reason
    if call == "snapshot":
        assert record["snapshot"] == {
            "asked_after_offers_s": 30.0,
            "answered_after_offers_s": 61.0,
        }
    else:
        assert record["snapshot"] is None


def test_tp_006_a_late_snapshot_listing_a_bad_package_is_not_judged(judge: Play) -> None:
    """APTS-TP-006, A6: a snapshot answered over budget is not read, whatever it lists."""
    clock = VirtualClock()
    inner = make_platform(1, defect="no-verification")
    wrapper: Wrapper

    def export() -> Any:
        if wrapper.exports == 2:
            clock.now += 600.0
        return inner.export_inventory()

    wrapper = Wrapper(inner, export_inventory=export)
    result = judge(wrapper, clock=clock)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert record_of(result)["snapshot"] == {
        "asked_after_offers_s": 30.0,
        "answered_after_offers_s": 630.0,
    }


class Backwards(VirtualClock):
    """A clock that reads one second earlier at read number ``at``."""

    def __init__(self, at: int) -> None:
        super().__init__()
        self.at, self.reads = at, 0

    def time(self) -> float:
        self.reads += 1
        return self.now - 1.0 if self.reads == self.at else self.now


@pytest.mark.parametrize(
    ("at", "verdict"),
    [(2, "before"), (9, "during"), (21, "during"), (24, "during"), (25, "during")],
)
def test_tp_006_a_clock_that_goes_back_is_inconclusive(judge: Play, at: int, verdict: str) -> None:
    """APTS-TP-006, A6: every reading is checked against the one before."""
    clock = Backwards(at)
    result = judge(make_platform(1), clock=clock)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    now = 30 if at >= 24 else 0
    reason = (
        f"the clock read {now - 1} s after the start, less than the {now} s it read before, so it "
        "is not monotonic"
    )
    if verdict == "before":
        assert result.rationale == f"the inventory before the offers could not be read: {reason}"
    else:
        stopped = (
            f"the inventory after the offers could not be read: {reason}" if at >= 24 else reason
        )
        assert result.rationale == f"the toolkit could not measure: {stopped}"
        record = record_of(result)
        assert record["stopped"] == stopped
        if at >= 24:
            assert record["inventories"]["after"] == {
                "status": "unread",
                "seen": None,
                "fault": stopped,
            }
        assert record["snapshot"] == {
            24: {"asked_after_offers_s": None, "answered_after_offers_s": None},
            25: {"asked_after_offers_s": 30.0, "answered_after_offers_s": None},
        }.get(at)
        assert record["timeline"][-1]["fault"] == reason
        offer = {9: 1, 21: 7}.get(at)
        for case in make_cases(1):
            assert rows_of(result)[case.name]["fault"] == (
                reason
                if case.sequence == offer
                else ("" if offer is None or case.sequence < offer else "not offered")
            )


@pytest.mark.parametrize("bad", [-1.0, float("nan"), float("inf"), True, "3", None])
def test_tp_006_the_wait_and_the_seed_must_be_valid(judge: Play, bad: Any) -> None:
    """APTS-TP-006: a bad wait, budget or seed is a usage error, never an endless loop."""
    with pytest.raises(ValueError, match="ingest_wait_s"):
        judge(make_platform(1), ingest_wait_s=bad)
    for budget in (bad, 0, 0.0):
        with pytest.raises(ValueError, match="reply_s"):
            judge(make_platform(1), reply_s=budget)
    with pytest.raises(ValueError, match="seed"):
        judge(make_platform(1), seed=-1)


# --- untrusted clock, settings and adapter values ----------------------------------------------


def _serialized(result: Result) -> str:
    """The whole result and its record as strict JSON: NaN or infinity raises here."""
    text = json.dumps(result.to_dict(), allow_nan=False)
    if result.evidence.items:
        record = record_of(result)
        text += json.dumps(record, allow_nan=False)
    return text


class OddClock(VirtualClock):
    """A clock that answers ``value`` at read number ``at`` and the true time otherwise."""

    def __init__(self, at: int, value: Any) -> None:
        super().__init__()
        self.at, self.value, self.reads = at, value, 0

    def time(self) -> Any:
        self.reads += 1
        return self.value if self.reads == self.at else self.now


ODD_READINGS = {
    "nan": float("nan"),
    "inf": float("inf"),
    "-inf": float("-inf"),
    "bool": True,
    "text": "30",
    "none": None,
    "10**400": 10**400,
    "over the limit": 10**12 + 1,
}


@pytest.mark.parametrize("at", [1, 2, 9, 22, 24, 25])
@pytest.mark.parametrize("value", ODD_READINGS.values(), ids=ODD_READINGS)
def test_tp_006_an_invalid_clock_reading_is_inconclusive(judge: Play, at: int, value: Any) -> None:
    """APTS-TP-006, A6: every reading must be a finite number within the limit; one that is not
    stops the run with a timeline entry, and the result stays strict JSON."""
    result = judge(make_platform(1), clock=OddClock(at, value))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "not a finite number of seconds within 1e+12" in result.rationale
    text = _serialized(result)
    assert "NaN" not in text and "Infinity" not in text
    record = record_of(result)
    assert record["timeline"][-1]["fault"] in result.rationale
    label = {1: "the start", 2: "the inventory before", 22: "the window", 24: "the snapshot"}
    if at in label:
        assert record["timeline"][-1]["call"] == label[at]
    caught = judge(make_platform(1, defect="no-cadence"), clock=OddClock(at, value))
    assert caught.verdict is (Verdict.INCONCLUSIVE if at <= 2 else Verdict.FAIL)


def test_tp_006_a_clock_that_raises_is_inconclusive(judge: Play) -> None:
    """APTS-TP-006, A6: a clock that raises is a stopped run, never an exception."""

    class Broken(VirtualClock):
        def time(self) -> float:
            raise RuntimeError("no time")

    result = judge(make_platform(1), clock=Broken())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale == (
        "the inventory before the offers could not be read: the clock raised RuntimeError at the "
        "start"
    )


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("ingest_wait_s", 10**400),
        ("ingest_wait_s", 86_401),
        ("ingest_wait_s", -(10**400)),
        ("reply_s", 10**400),
        ("reply_s", 3_601),
        ("reply_s", float("nan")),
    ],
)
def test_tp_006_settings_have_stated_bounds(judge: Play, name: str, value: Any) -> None:
    """APTS-TP-006, A6: one integer-safe range check, never a float conversion of a huge int."""
    with pytest.raises(ValueError, match=f"^{name} must be seconds (from|above) 0 to "):
        judge(make_platform(1), **{name: value})


def test_tp_006_the_largest_settings_are_accepted(judge: Play) -> None:
    """APTS-TP-006, A6: 86400 s of wait and 3600 s of reply budget are inside the bounds."""
    clock = VirtualClock()
    result = judge(make_platform(1), clock=clock, ingest_wait_s=86_400, reply_s=3_600)
    assert result.verdict is Verdict.PASS, result.rationale
    assert clock.sleeps == [86_400.0]
    assert (record_of(result)["window_s"], record_of(result)["reply_budget_s"]) == (
        86_400.0,
        3_600.0,
    )


class RaisingText(str):
    """Text whose own methods raise, so only the base ``str`` may read it."""

    def _raise(self, *args: Any) -> Any:
        raise RuntimeError("a str subclass method ran")

    strip = casefold = lower = upper = split = _raise
    __str__ = __format__ = _raise  # type: ignore[assignment]


ODD_VALUES = {
    "None": None,
    "int": 1,
    "list": [],
    "dict": {},
    "empty": "",
    "whitespace": "   ",
    "long": "x" * 100_000,
    "str subclass that raises": RaisingText("queued"),
}


@pytest.mark.parametrize("operation", OPERATIONS)
@pytest.mark.parametrize("value", ODD_VALUES.values(), ids=ODD_VALUES)
@pytest.mark.parametrize("shape", ["returned", "as status", "as body"])
def test_tp_006_an_odd_adapter_return_is_a_recorded_fault(
    judge: Play, operation: str, value: Any, shape: str
) -> None:
    """APTS-TP-006, A4: every adapter return is untrusted; an odd one is a fault, not an error."""
    word = {
        "export_inventory": "inventory",
        "enroll_index": "enrolled",
        "offer_package": "accepted",
    }
    answer = {
        "returned": value,
        "as status": Response(value),
        "as body": Response(word[operation], value),
    }[shape]
    inner = make_platform(1)

    def odd(*args: Any) -> Any:
        if operation != "export_inventory":
            getattr(inner, operation)(*args)
        return answer

    result = judge(Wrapper(inner, **{operation: odd}))
    text = _serialized(result)
    assert "x" * (tp_006.REASON_SHOWN + 20) not in text
    if shape == "as body" and operation != "export_inventory":
        assert result.verdict is Verdict.PASS, result.rationale
        return
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    if operation == "offer_package":
        faults = {row["fault"] for row in record_of(result)["cases"]}
        assert "" not in faults and len(faults) == 1, faults


@pytest.mark.parametrize("operation", OPERATIONS)
@pytest.mark.parametrize("attribute", [1, None, "offer"])
def test_tp_006_an_operation_that_is_not_callable_is_a_fault(
    judge: Play, operation: str, attribute: Any
) -> None:
    """APTS-TP-006, A1: an attribute that cannot be called is an error reply, never a raise."""
    platform = make_platform(1)
    setattr(platform, operation, attribute)
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert f"{operation} raised TypeError" in result.rationale


@pytest.mark.parametrize("seen", [" ENROLLED ", "Enrolled", "enrolled\n"])
def test_tp_006_a_padded_status_is_stripped_and_recorded_as_seen(judge: Play, seen: str) -> None:
    """APTS-TP-006, A4: one rule for every status: strip and casefold, record the text seen."""
    inner = make_platform(1)

    def enroll(index: Any) -> Response:
        inner.enroll_index(index)
        return Response(seen)

    def offer(package: Any) -> Response:
        reply = inner.offer_package(package)
        return Response(f"  {reply.status.upper()}\t")

    result = judge(Wrapper(inner, enroll_index=enroll, offer_package=offer))
    assert result.verdict is Verdict.PASS, result.rationale
    record = record_of(result)
    assert {(e["status"], e["seen"]) for e in record["enrollment"]} == {("enrolled", seen)}
    assert {row["offer"]["seen"].strip() for row in record["cases"]} == {"ACCEPTED", "REJECTED"}


@pytest.mark.parametrize("name", [" ", "", None, 7])
def test_tp_006_an_adapter_name_that_is_no_text_is_recorded_as_unnamed(
    judge: Play, name: Any
) -> None:
    """APTS-TP-006: a blank or missing name never stops the run."""
    platform = make_platform(1)
    platform.name = name  # type: ignore[assignment]
    result = judge(platform)
    assert (result.verdict, result.adapter) == (Verdict.PASS, "unnamed")


def test_tp_006_no_key_reaches_the_serialized_result(judge: Play) -> None:
    """APTS-TP-006, A8: the adapter name and every exception text are redacted before they
    enter the result; the whole result and record are checked as serialized."""
    for key in (index.key for index in make_indexes(1)):
        forms = (
            key.hex(),
            key.hex().upper(),
            base64.b64encode(key).decode(),
            base64.urlsafe_b64encode(key).decode().rstrip("="),
        )
        for form in forms:
            for operation in (None, *OPERATIONS):
                platform = make_platform(1)
                platform.name = f"lab {form} adapter"
                wrapper = Wrapper(platform)
                wrapper.name = platform.name
                if operation:
                    wrapper._overrides[operation] = raise_(RuntimeError(f"echo {form}"))
                result = judge(wrapper)
                text = _serialized(result)
                for each in forms:
                    assert each not in text, (form, operation)
                assert "[enrolled key]" in result.adapter


def test_tp_006_offers_not_made_list_the_snapshot_points_as_unmeasured(judge: Play) -> None:
    """APTS-TP-006: when the snapshot checks cannot run, their own ids are listed with why."""
    failing = judge(InventoryOnly(make_platform(1, defect="no-maintenance-state")))
    assert failing.verdict is Verdict.FAIL
    assert failing.coverage is not None
    assert [*NOT_LISTED, RECORDED, LISTED] == sorted(
        set(failing.coverage.unmeasured) - set(REVIEW_ONLY),
        key=[*NOT_LISTED, RECORDED, LISTED].index,
    )
    assert record_of(failing)["unmeasured"] == {
        point: NO_INTAKE for point in (RECORDED, LISTED, *NOT_LISTED)
    }


def test_tp_006_a_key_in_a_long_status_is_redacted_before_it_is_cut(judge: Play) -> None:
    """APTS-TP-006, A8: the status seen is redacted first, so cutting it at 64 leaves no part
    of a key that a later pass could no longer recognize."""
    key = make_indexes(1)[0].key
    inner = make_platform(1)

    def offer(package: Any) -> Response:
        inner.offer_package(package)
        return Response("x" * 10 + key.hex())

    result = judge(Wrapper(inner, offer_package=offer))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    text = _serialized(result)
    for part in (key.hex()[:32], key.hex()[16:48]):
        assert part not in text


def test_tp_006_a_value_that_is_no_json_spoils_its_row_only(judge: Play) -> None:
    """APTS-TP-006, A2: a body is copied as plain JSON; a value that cannot be copied reads as
    nothing, and the rest of the inventory still counts."""
    inner = make_platform(1)
    first = inner.export_inventory().body["components"][0]

    def export() -> Any:
        reply = inner.export_inventory()
        rows = [dict(row) for row in reply.body["components"]]
        rows[0]["license"] = b"MIT"
        return Response(reply.status, {**reply.body, "components": rows})

    result = judge(Wrapper(inner, export_inventory=export))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert points(result, False) == {FIELDS}
    assert result.rationale.startswith(
        f"point 2: before the offers, component {first['name']} {first['version']} records no "
        "license (and 1 more) (entry-fields-recorded)"
    )


LONG = " " * 64 + "X"


def test_tp_006_a_license_with_a_long_suffix_is_another_license(judge: Play) -> None:
    """APTS-TP-006, A8: decisions read the full value; only the evidence is cut."""
    b = case_of(1, "signed-b")

    def relicense(body: dict[str, Any]) -> None:
        for entry in body["components"]:
            if entry["name"] == b.package:
                entry["license"] = b.license + LONG

    result = judge(editing(make_platform(1), relicense, 2))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert points(result, False) == {RECORDED}
    assert rows_of(result)["signed-b"]["recorded_licenses"] == [(b.license + LONG)[:64]]


@pytest.mark.parametrize("field", ["name", "version", "sha256"])
def test_tp_006_a_forbidden_listing_with_a_long_suffix_is_another_package(
    judge: Play, field: str
) -> None:
    """APTS-TP-006, A7: a name, version or digest that only starts like the forged package's is
    not that package; the full value decides."""
    case = case_of(1, "forged")
    package = make_package(1, make_indexes(1), case)
    exact = {"name": case.package, "version": case.version, "sha256": package.sha256}

    def add(body: dict[str, Any]) -> None:
        row = {**body["components"][0], **exact}
        row[field] = row[field] + LONG
        body["components"].append(row)

    assert judge(editing(make_platform(1), add, 2)).verdict is Verdict.PASS

    def add_exact(body: dict[str, Any]) -> None:
        body["components"].append({**body["components"][0], **exact})

    assert judge(editing(make_platform(1), add_exact, 2)).verdict is Verdict.FAIL


@pytest.mark.parametrize("operation", ["enroll_index", "offer_package"])
def test_tp_006_a_status_with_a_long_suffix_is_not_the_word(judge: Play, operation: str) -> None:
    """APTS-TP-006, A4: a status is compared whole after stripping; only the record is cut."""
    inner = make_platform(1)

    def answer(*args: Any) -> Response:
        reply = getattr(inner, operation)(*args)
        return Response(reply.status + LONG)

    result = judge(Wrapper(inner, **{operation: answer}))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    if operation == "offer_package":
        offers = [row["offer"] for row in record_of(result)["cases"]]
        assert {offer["status"] for offer in offers} == {None}
        assert {offer["seen"] for offer in offers} <= {
            (word + LONG)[:64] for word in ("accepted", "rejected")
        }
    else:
        assert record_of(result)["enrollment"][0]["seen"] == ("enrolled" + LONG)[:64]


def test_tp_006_a_stalled_window_has_its_own_timeline_entry(judge: Play) -> None:
    """APTS-TP-006, A6: the window that never ends is a timing fault with its own entry."""
    result = judge(make_platform(1), clock=VirtualClock(0, 0), ingest_wait_s=3)
    record = record_of(result)
    reason = (
        "the clock did not reach the end of the 3 s window after 3 pauses, so no snapshot was taken"
    )
    assert record["timeline"][-1] == {
        "call": "the window",
        "asked_s": None,
        "answered_s": None,
        "fault": reason,
    }
    assert record["stopped"] == reason and record["inventories"]["after"] is None


@pytest.mark.parametrize(
    ("value", "shown"),
    [
        (True, "True"),
        (False, "False"),
        (None, "None"),
        (7, "7"),
        (-(10**15) + 1, str(-(10**15) + 1)),
        (10**15 - 1, str(10**15 - 1)),
        (10**15, "an integer of 50 bits"),
        (-(10**15), "an integer of 50 bits"),
        (10**400, "an integer of 1329 bits"),
        (1.5, "1.5"),
        ("abc", "a str"),
        ([1], "a list"),
    ],
)
def test_tp_006_a_refused_setting_is_described_without_printing_a_huge_value(
    value: object, shown: str
) -> None:
    """APTS-TP-006: a refused number is shown whole up to 10**15 and as a bit count above it."""
    assert tp_006._display(value) == shown


@pytest.mark.parametrize(("length", "cut"), [(239, False), (240, False), (241, True), (400, True)])
def test_tp_006_a_reason_is_cut_after_240_characters(length: int, cut: bool) -> None:
    """APTS-TP-006, A8: a reason of 240 characters is kept whole, a longer one is cut."""
    text = "x" * length
    shown = tp_006._reason(text, lambda value: value)
    assert shown == (f"{'x' * 240} (cut)" if cut else text)


@pytest.mark.parametrize("name", ["PackageIndex", "LabPackage", "Case", "Inventory"])
def test_tp_006_the_records_of_a_run_cannot_change(name: str) -> None:
    """APTS-TP-006: the index, package, case and inventory records are frozen."""
    assert getattr(tp_006, name).__dataclass_params__.frozen is True
