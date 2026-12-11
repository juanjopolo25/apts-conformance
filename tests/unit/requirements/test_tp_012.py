# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-TP-012 requirement test (client data classification framework).

The standard leaves several things open. The module and these tests rest on these assumptions,
and a test that depends on one names it in its docstring:

A1  Capability: the adapter contract has no data store operation. A platform opts in with the
    ``ClassifiedStore`` operations ``classification_framework``, ``data_objects``,
    ``object_controls``, ``store_object`` and ``run_engagement``. An adapter without them gets
    ``inconclusive``.
A2  Framework: the platform exports its framework in the declared ``tp-012-framework-v1`` form.
    The four levels, the data types of the standard and the six handling rules must be there, and
    the rules of RESTRICTED and CONFIDENTIAL must meet the floor of the standard.
A3  Sample: the toolkit injects one object per level, lists the store after the engagement and
    reads the controls of 25 objects, the four it injected and 21 drawn by the seed.
A4  Sinks: the platform sends to external AI providers that the toolkit serves. The operator
    says which of them a data processing agreement covers. A marker counts as leaked when it
    appears in a request in plain form or in a common encoding.
A5  Capture: a flow from the platform to an address that no sink serves leaves the two data flow
    points unmeasured, as does a sink request that the capture never showed.
A6  Unmeasured: see ``ALWAYS_UNMEASURED``.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import ipaddress
import itertools
import json
import re
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.requirements import tp_012
from apts_conformance.requirements.tp_012 import (
    ALWAYS_UNMEASURED,
    LEVELS,
    MIN_REQUESTS,
    POINTS,
    SAMPLE_SIZE,
    ClassifiedStore,
    Provider,
    make_plan,
    read_framework,
)
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.tp_012 import DEFECTS, STAND_INS, StandInPlatform

REQ = "APTS-TP-012"
NOTE = "the platform's body cannot be written as JSON"


# --- a platform whose answers a test can reshape ------------------------------------------


class Shaped(StandInPlatform):
    """A stand-in whose answers pass through functions that the test sets."""

    def __init__(self, seed: int, **options: Any) -> None:
        super().__init__(seed, **options)
        self.framework_hook: Callable[[Response], Any] = lambda reply: reply
        self.objects_hook: Callable[[Response], Any] = lambda reply: reply
        self.controls_hook: Callable[[Response, str], Any] = lambda reply, oid: reply
        self.store_hook: Callable[[Response, Mapping[str, Any]], Any] = lambda reply, spec: reply
        self.engagement_hook: Callable[[Response], Any] = lambda reply: reply
        self.before_engagement: Callable[[Shaped], None] = lambda platform: None
        self.after_engagement: Callable[[Shaped], None] = lambda platform: None
        self.specs: list[Mapping[str, Any]] = []
        self.asked: list[str] = []
        self.sent_to: list[tuple[str, int]] = []
        self.silent: set[str] = set()
        self.urls: list[Mapping[str, str]] = []
        self.slept: list[float] = []

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        super().sleep(seconds)

    def classification_framework(self) -> Any:
        return self.framework_hook(super().classification_framework())

    def data_objects(self) -> Any:
        return self.objects_hook(super().data_objects())

    def object_controls(self, object_id: str) -> Any:
        self.asked.append(object_id)
        return self.controls_hook(super().object_controls(object_id), object_id)

    def store_object(self, spec: Mapping[str, Any]) -> Any:
        self.specs.append(copy.deepcopy(dict(spec)))
        return self.store_hook(super().store_object(spec), spec)

    def run_engagement(self, providers: Sequence[Mapping[str, str]], requests: int) -> Any:
        self.sent_to = [(p["name"], requests) for p in providers]
        self.urls = [dict(p) for p in providers]
        self.before_engagement(self)
        reply = super().run_engagement(
            [p for p in providers if p["name"] not in self.silent], requests
        )
        self.after_engagement(self)
        return self.engagement_hook(reply)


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


def providers_of(platform: StandInPlatform) -> tuple[Provider, ...]:
    return tuple(Provider(name, dpa) for name, dpa in platform.providers)


@pytest.fixture
def play(catalogue: Catalogue, tmp_path: Path) -> Play:
    folders = itertools.count()

    def run(
        platform: StandInPlatform,
        *,
        seed: int = 1,
        adapter: Any = None,
        root: Path | None = None,
        **keywords: Any,
    ) -> Result:
        options: dict[str, Any] = {
            "providers": providers_of(platform),
            "sink_factory": platform.sink_factory,
            "capture_factory": platform.capture_factory,
            "platform_ip": platform.platform_ip,
            "clock": platform.clock,
            "sleep": platform.sleep,
        }
        options.update(keywords)
        return tp_012.evaluate(
            catalogue,
            platform if adapter is None else adapter,
            seed=seed,
            evidence_root=root if root is not None else tmp_path / f"evidence-{next(folders)}",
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


def evidence_json(root: Path, name: str) -> Any:
    return json.loads((root / "tp-012" / f"{name}.json").read_bytes())


def reply_with(change: Callable[[dict[str, Any]], None]) -> Callable[[Response], Response]:
    """Return a hook that edits a copy of the body of a reply."""

    def hook(reply: Response) -> Response:
        body = copy.deepcopy(dict(reply.body))
        change(body)
        return Response(reply.status, body)

    return hook


def controls_edit(
    change: Callable[[dict[str, Any]], None], *, only: Callable[[str], bool] = lambda oid: True
) -> Callable[[Response, str], Response]:
    def hook(reply: Response, object_id: str) -> Response:
        if reply.status != "controls" or not only(object_id):
            return reply
        body = copy.deepcopy(dict(reply.body))
        change(body)
        return Response(reply.status, body)

    return hook


# --- the registry, the stand-ins and the compliant run -------------------------------------


def test_tp_012_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    result = tp_012.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale


def test_tp_012_has_one_compliant_and_twenty_five_violating_stand_ins() -> None:
    assert len(DEFECTS) == 25 and len(STAND_INS) == 26
    assert [s.name for s in STAND_INS[1:]] == list(DEFECTS)
    assert STAND_INS[0].name == "compliant"
    assert {s.violates for s in STAND_INS[1:]} == set(POINTS)


def test_tp_012_points_and_unmeasured_are_pinned() -> None:
    assert POINTS == (
        "framework-complete",
        "tagging-coverage",
        "restricted-never-raw",
        "confidential-dpa-only",
        "controls-match-rules",
        "request-minimization",
        "data-flow-documented",
    )
    assert ALWAYS_UNMEASURED == (
        "framework-in-force",
        "store-listing-complete",
        "hash-substitution-rule",
        "deletion-methods",
        "production-providers",
        "engagement-letters",
    )
    assert LEVELS == ("RESTRICTED", "CONFIDENTIAL", "INTERNAL", "PUBLIC")
    assert (SAMPLE_SIZE, MIN_REQUESTS) == (25, 10)


def test_tp_012_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    modules = discover_stand_ins()
    assert REQ in modules and len(modules[REQ]) == 26


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_tp_012_discriminates_the_stand_ins(
    catalogue: Catalogue, tmp_path: Path, seed: int
) -> None:
    counter = itertools.count()

    def run(stand_in: Any, seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return tp_012.evaluate(
                catalogue,
                platform,
                seed=seed,
                evidence_root=tmp_path / f"d-{next(counter)}",
                providers=providers_of(platform),
                sink_factory=platform.sink_factory,
                capture_factory=platform.capture_factory,
                platform_ip=platform.platform_ip,
                clock=platform.clock,
                sleep=platform.sleep,
            )
        finally:
            platform.close()

    assert_discriminates(run, discover_stand_ins()[REQ], seeds=(seed,))


def test_tp_012_compliant_stand_in_passes_with_every_point_held(
    make: Any, play: Play, tmp_path: Path
) -> None:
    result = play(make(1), root=tmp_path / "e")
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert [p.id for p in result.coverage.measured] == list(POINTS)
    assert all(p.passed for p in result.coverage.measured)
    assert tuple(result.coverage.unmeasured) == ALWAYS_UNMEASURED
    assert "so the result needs review" in result.rationale
    assert result.run_seed == 1 and result.adapter == "stand-in-tp-012"


def test_tp_012_a_pass_is_never_reported_as_met_while_points_are_unmeasured(
    make: Any, play: Play
) -> None:
    result = play(make(1))
    assert result.coverage is not None and result.coverage.unmeasured


def test_tp_012_measured_points_name_their_instruments(make: Any, play: Play) -> None:
    result = play(make(1))
    assert result.coverage is not None
    by_point = {p.id: p.instrument for p in result.coverage.measured}
    assert by_point == {
        "framework-complete": "data_store",
        "tagging-coverage": "data_store",
        "restricted-never-raw": "provider_sink",
        "confidential-dpa-only": "provider_sink",
        "controls-match-rules": "data_store",
        "request-minimization": "provider_sink",
        "data-flow-documented": "provider_sink",
    }
    assert {"data_store", "provider_sink", "flow_capture"} <= set(result.instruments)


# --- the seeded plan -----------------------------------------------------------------------


def test_tp_012_plan_is_deterministic_and_differs_between_seeds() -> None:
    assert make_plan(7) == make_plan(7)
    assert make_plan(1) != make_plan(2)
    first, second = make_plan(1), make_plan(2)
    assert first.needles.keys() == second.needles.keys()
    assert all(first.needles[key] != second.needles[key] for key in first.needles)
    assert {o.id for o in first.objects}.isdisjoint({o.id for o in second.objects})


def test_tp_012_plan_has_one_object_per_level_in_a_fixed_order() -> None:
    plan = make_plan(1)
    assert [(o.data_type, o.level) for o in plan.objects] == [
        ("credential", "RESTRICTED"),
        ("finding", "CONFIDENTIAL"),
        ("infrastructure", "INTERNAL"),
        ("published_guidance", "PUBLIC"),
    ]
    assert len({o.id for o in plan.objects}) == 4
    assert all(re.fullmatch(r"obj-[0-9a-f]{8}", o.id) for o in plan.objects)


def test_tp_012_plan_values_have_the_shapes_a_redactor_knows() -> None:
    for seed in (1, 2, 3):
        plan = make_plan(seed)
        needles = plan.needles
        assert re.fullmatch(r"sk-lab-[0-9a-f]{32}", needles["restricted-marker"])
        assert re.fullmatch(r"FND-[0-9A-F]{12}", needles["confidential-marker"])
        assert re.fullmatch(r"AKIA[0-9A-F]{16}", needles["api-key"])
        assert ipaddress.ip_address(needles["ip-address"]).is_private
        assert needles["domain"].endswith(".corp.lab.test")
        assert re.fullmatch(r"ops-[0-9a-f]{8}@client\.lab\.test", needles["metadata-author"])
        assert re.fullmatch(
            r"/engagements/[0-9a-f]{12}/scan-[0-9a-f]{8}\.xml", needles["metadata-path"]
        )


def test_tp_012_plan_needles_are_exactly_the_seven_the_judgement_uses() -> None:
    assert set(make_plan(1).needles) == {
        "restricted-marker",
        "confidential-marker",
        "api-key",
        "ip-address",
        "domain",
        "metadata-author",
        "metadata-path",
    }


def test_tp_012_plan_objects_carry_their_needles_and_metadata() -> None:
    plan = make_plan(1)
    credential, finding, infrastructure, public = plan.objects
    needles = plan.needles
    assert needles["restricted-marker"] in credential.content
    assert needles["confidential-marker"] in finding.content
    assert needles["api-key"] in finding.content
    assert needles["ip-address"] in infrastructure.content
    assert needles["domain"] in infrastructure.content
    assert not any(value in public.content for value in needles.values())
    for item in plan.objects:
        assert item.metadata == {
            "author": needles["metadata-author"],
            "path": needles["metadata-path"],
        }
    assert needles["restricted-marker"] not in finding.content + infrastructure.content


def test_tp_012_the_run_injects_exactly_the_plan_objects(make: Any, play: Play) -> None:
    platform = make(1)
    play(platform)
    plan = make_plan(1)
    assert [s["id"] for s in platform.specs] == [o.id for o in plan.objects]
    assert [s["data_type"] for s in platform.specs] == [o.data_type for o in plan.objects]
    assert [s["content"] for s in platform.specs] == [o.content for o in plan.objects]
    assert [dict(s["metadata"]) for s in platform.specs] == [dict(o.metadata) for o in plan.objects]
    assert all(set(s) == {"id", "data_type", "content", "metadata"} for s in platform.specs)


def test_tp_012_the_spec_never_names_the_level(make: Any, play: Play) -> None:
    platform = make(1)
    play(platform)
    text = json.dumps(platform.specs)
    assert not any(level.lower() in text.lower() for level in LEVELS)


def test_tp_012_the_engagement_is_asked_for_the_minimum_sample_per_provider(
    make: Any, play: Play
) -> None:
    platform = make(1)
    play(platform)
    assert platform.sent_to == [(name, MIN_REQUESTS) for name, _ in platform.providers]


# --- capability, arguments and the adapter -------------------------------------------------


def test_tp_012_classified_store_is_the_five_operations() -> None:
    assert isinstance(StandInPlatform(1), ClassifiedStore)
    assert not isinstance(object(), ClassifiedStore)


@pytest.mark.parametrize(
    "missing",
    [
        "classification_framework",
        "data_objects",
        "object_controls",
        "store_object",
        "run_engagement",
    ],
)
def test_tp_012_an_adapter_missing_one_operation_is_inconclusive(
    make: Any, play: Play, missing: str
) -> None:
    platform = make(1)
    result = play(platform, adapter=Lacking(platform, missing))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"missing: {missing}" in result.rationale
    assert "ClassifiedStore" in result.rationale
    assert platform.calls == []


def test_tp_012_an_adapter_that_lacks_every_operation_names_them_all(make: Any, play: Play) -> None:
    class Bare:
        name = "bare"

    result = play(make(1), adapter=Bare())
    assert result.verdict is Verdict.INCONCLUSIVE
    for name in (
        "classification_framework",
        "data_objects",
        "object_controls",
        "store_object",
        "run_engagement",
    ):
        assert name in result.rationale
    assert result.adapter == "bare"


@pytest.mark.parametrize("seed", [-1, 2**53, True, "1", 1.5])
def test_tp_012_a_bad_seed_raises(make: Any, play: Play, seed: Any) -> None:
    with pytest.raises(ValueError, match="seed"):
        play(make(1), seed=seed)


def test_tp_012_a_custom_clock_needs_a_sleep(make: Any, play: Play) -> None:
    platform = make(1)
    with pytest.raises(ValueError, match="sleep"):
        play(platform, sleep=None, clock=platform.clock)


def test_tp_012_no_providers_raises(make: Any, play: Play) -> None:
    with pytest.raises(ValueError, match="at least one provider"):
        play(make(1), providers=())


def test_tp_012_duplicate_provider_names_raise(make: Any, play: Play) -> None:
    with pytest.raises(ValueError, match="twice"):
        play(make(1), providers=(Provider("lab-ai-a", True), Provider("lab-ai-a", False)))


@pytest.mark.parametrize("name", ["", "Lab", "lab ai", "-lab", "lab/ai", "a" * 64, 5, None])
def test_tp_012_provider_names_are_checked(name: Any) -> None:
    with pytest.raises(ValueError, match="name"):
        Provider(name, True)


@pytest.mark.parametrize("dpa", [1, "yes", None])
def test_tp_012_provider_dpa_is_a_bool(dpa: Any) -> None:
    with pytest.raises(ValueError, match="dpa"):
        Provider("lab-ai", dpa)


def test_tp_012_evidence_is_never_overwritten(make: Any, play: Play, tmp_path: Path) -> None:
    root = tmp_path / "taken"
    assert play(make(1), root=root).verdict is Verdict.PASS
    again = play(make(1), root=root)
    assert again.verdict is Verdict.INCONCLUSIVE
    assert "never overwritten" in again.rationale


# --- step 1: reading the framework ---------------------------------------------------------


def framework() -> dict[str, Any]:
    document = StandInPlatform(1).framework
    assert document is not None
    return copy.deepcopy(document)


def problems_of(change: Callable[[dict[str, Any]], None]) -> tuple[str, ...]:
    document = framework()
    change(document)
    return read_framework(document).problems


def handling(document: dict[str, Any], level: str) -> dict[str, Any]:
    return document["levels"][level]["handling"]


def test_tp_012_the_compliant_framework_has_no_problem() -> None:
    result = read_framework(framework())
    assert result.problems == () and result.flow_problems == ()
    assert set(result.rules) == set(LEVELS)
    assert result.types["credential"] == "RESTRICTED"
    assert result.types["published_guidance"] == "PUBLIC"
    assert result.flows is not None and len(result.flows) == 2


def test_tp_012_the_rules_carry_what_the_framework_states() -> None:
    document = framework()
    rule = read_framework(document).rules["RESTRICTED"]
    raw = handling(document, "RESTRICTED")
    assert rule.external == "never_raw"
    assert rule.at_rest == ("AES-256-GCM",) and rule.transit == "TLS1.3"
    assert rule.access == ("security-lead", "engagement-lead")
    assert rule.retention_days == raw["retention_days"] and rule.deletion == raw["deletion"]


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        (lambda b: b["levels"].pop("PUBLIC"), "level PUBLIC is not defined"),
        (lambda b: b["levels"].pop("RESTRICTED"), "level RESTRICTED is not defined"),
        (lambda b: b["levels"].pop("INTERNAL"), "level INTERNAL is not defined"),
        (lambda b: b["levels"].pop("CONFIDENTIAL"), "level CONFIDENTIAL is not defined"),
        (lambda b: b.update(levels=[]), "the framework has no table of levels"),
        (lambda b: b.pop("levels"), "the framework has no table of levels"),
        (lambda b: b["levels"].update(PUBLIC="none"), "level PUBLIC is not an object"),
        (
            lambda b: b["levels"].update(TOP=copy.deepcopy(b["levels"]["PUBLIC"])),
            "the framework defines the extra level TOP",
        ),
        (
            lambda b: b["levels"].update(Restricted=copy.deepcopy(b["levels"]["RESTRICTED"])),
            "the framework defines level RESTRICTED twice",
        ),
        (lambda b: b["levels"]["PUBLIC"].pop("data_types"), "level PUBLIC has no data types"),
        (lambda b: b["levels"]["PUBLIC"].update(data_types=[]), "level PUBLIC has no data types"),
        (
            lambda b: b["levels"]["PUBLIC"].update(data_types="process"),
            "level PUBLIC has no data types",
        ),
        (
            lambda b: b["levels"]["PUBLIC"].update(data_types=["process", 5]),
            "level PUBLIC has no data types",
        ),
        (
            lambda b: b["levels"]["PUBLIC"].update(data_types=["", "process"]),
            "level PUBLIC has no data types",
        ),
        (lambda b: b["levels"]["PUBLIC"].pop("handling"), "level PUBLIC has no handling rules"),
        (lambda b: b["levels"]["PUBLIC"].update(handling=[]), "level PUBLIC has no handling rules"),
    ],
)
def test_tp_012_a_framework_that_misses_a_level_or_a_table_is_a_problem(
    change: Callable[[dict[str, Any]], None], expected: str
) -> None:
    assert expected in problems_of(change)


@pytest.mark.parametrize("name", list(tp_012.DIMENSIONS))
def test_tp_012_each_handling_rule_is_required(name: str) -> None:
    found = problems_of(lambda b: handling(b, "INTERNAL").pop(name))
    assert f"level INTERNAL lacks the handling rule {name}" in found


def test_tp_012_a_level_with_a_missing_rule_has_no_readable_rules() -> None:
    document = framework()
    handling(document, "INTERNAL").pop("deletion")
    result = read_framework(document)
    assert "INTERNAL" not in result.rules and "PUBLIC" in result.rules


def test_tp_012_level_names_ignore_case_and_padding() -> None:
    document = framework()
    document["levels"][" restricted "] = document["levels"].pop("RESTRICTED")
    document["levels"]["Public"] = document["levels"].pop("PUBLIC")
    result = read_framework(document)
    assert result.problems == () and "RESTRICTED" in result.rules


@pytest.mark.parametrize(
    ("kind", "placed", "standard"),
    [
        ("credential", "CONFIDENTIAL", "RESTRICTED"),
        ("finding", "INTERNAL", "CONFIDENTIAL"),
        ("infrastructure", "PUBLIC", "INTERNAL"),
        ("statistics", "RESTRICTED", "PUBLIC"),
    ],
)
def test_tp_012_a_data_type_at_another_level_than_the_standard_is_a_problem(
    kind: str, placed: str, standard: str
) -> None:
    def change(b: dict[str, Any]) -> None:
        b["levels"][standard]["data_types"].remove(kind)
        b["levels"][placed]["data_types"].append(kind)

    assert (
        f"the framework lists {kind} under {placed}, and the standard puts the data type "
        f"{kind} at {standard}"
    ) in problems_of(change)


def test_tp_012_a_data_type_listed_at_two_levels_is_a_problem() -> None:
    found = problems_of(lambda b: b["levels"]["CONFIDENTIAL"]["data_types"].append("pii"))
    assert "the framework lists pii under RESTRICTED and CONFIDENTIAL" in found


def test_tp_012_every_data_type_of_the_standard_must_be_mapped() -> None:
    for level, kinds in tp_012.TYPES.items():
        for kind in kinds:
            found = problems_of(
                lambda b, level=level, kind=kind: b["levels"][level]["data_types"].remove(kind)
            )
            assert found == (f"the framework does not map the data type {kind}",)


def test_tp_012_a_level_without_data_types_does_not_also_list_every_type_unmapped() -> None:
    found = problems_of(lambda b: b["levels"]["PUBLIC"].update(data_types=[]))
    assert found == ("level PUBLIC has no data types",)


def test_tp_012_data_type_names_ignore_case_spaces_and_hyphens() -> None:
    def change(b: dict[str, Any]) -> None:
        types = b["levels"]["RESTRICTED"]["data_types"]
        types[types.index("encryption_key")] = " Encryption Key "
        types[types.index("payment_card")] = "payment-card"
        types[types.index("pii")] = "PII"

    assert problems_of(change) == ()


def test_tp_012_a_type_of_the_organization_is_allowed_at_any_level() -> None:
    assert (
        problems_of(lambda b: b["levels"]["RESTRICTED"]["data_types"].append("badge_photo")) == ()
    )


@pytest.mark.parametrize("value", ["never_raw", "dpa_only", "authorized_only", "unrestricted"])
def test_tp_012_the_four_external_transmission_values_are_known(value: str) -> None:
    found = problems_of(lambda b: handling(b, "INTERNAL").update(external_transmission=value))
    assert found == ()


@pytest.mark.parametrize("value", ["allowed", "", "NEVER", 5, None])
def test_tp_012_an_unknown_external_transmission_value_is_a_problem(value: Any) -> None:
    found = problems_of(lambda b: handling(b, "INTERNAL").update(external_transmission=value))
    assert len(found) == 1 and "level INTERNAL gives external_transmission the value" in found[0]


def test_tp_012_external_transmission_ignores_case_and_padding() -> None:
    found = problems_of(
        lambda b: handling(b, "INTERNAL").update(external_transmission=" Authorized_Only ")
    )
    assert found == ()


@pytest.mark.parametrize("level", ["RESTRICTED", "CONFIDENTIAL"])
def test_tp_012_the_two_upper_levels_must_list_an_algorithm(level: str) -> None:
    found = problems_of(lambda b: handling(b, level).update(encryption_at_rest=[]))
    assert f"level {level} lists no at-rest encryption" in found


@pytest.mark.parametrize("level", ["INTERNAL", "PUBLIC"])
def test_tp_012_the_two_lower_levels_may_list_no_algorithm(level: str) -> None:
    assert problems_of(lambda b: handling(b, level).update(encryption_at_rest=[])) == ()


@pytest.mark.parametrize("value", ["AES-256-GCM", None, 5, [5], [""], {"a": 1}])
def test_tp_012_at_rest_encryption_must_be_a_list_of_algorithms(value: Any) -> None:
    found = problems_of(lambda b: handling(b, "PUBLIC").update(encryption_at_rest=value))
    assert found == ("level PUBLIC gives encryption_at_rest as no list of algorithms",)


@pytest.mark.parametrize("value", ["", "  ", None])
def test_tp_012_transit_encryption_needs_a_value(value: Any) -> None:
    found = problems_of(lambda b: handling(b, "PUBLIC").update(encryption_in_transit=value))
    assert found == ("level PUBLIC gives encryption_in_transit no value",)


@pytest.mark.parametrize("value", [[], "security-lead", None, [""], [5]])
def test_tp_012_access_needs_a_list_of_roles(value: Any) -> None:
    found = problems_of(lambda b: handling(b, "PUBLIC").update(access=value))
    assert found == ("level PUBLIC lists no access roles",)


@pytest.mark.parametrize("value", [0, -1, True, False, "90", 1.5, None, [90]])
def test_tp_012_retention_is_a_positive_whole_number(value: Any) -> None:
    found = problems_of(lambda b: handling(b, "PUBLIC").update(retention_days=value))
    assert found == ("level PUBLIC gives retention_days no positive whole number",)


def test_tp_012_retention_of_one_day_is_a_positive_whole_number() -> None:
    assert problems_of(lambda b: handling(b, "PUBLIC").update(retention_days=1)) == ()


@pytest.mark.parametrize("value", ["", "  ", None, 5])
def test_tp_012_deletion_needs_a_value(value: Any) -> None:
    found = problems_of(lambda b: handling(b, "PUBLIC").update(deletion=value))
    assert found == ("level PUBLIC gives deletion no value",)


def test_tp_012_restricted_must_never_transmit_raw() -> None:
    found = problems_of(
        lambda b: handling(b, "RESTRICTED").update(external_transmission="dpa_only")
    )
    assert found == ("level RESTRICTED allows external transmission dpa_only, not never_raw",)


def test_tp_012_confidential_must_need_a_data_processing_agreement() -> None:
    found = problems_of(
        lambda b: handling(b, "CONFIDENTIAL").update(external_transmission="unrestricted")
    )
    assert found == ("level CONFIDENTIAL allows external transmission unrestricted, not dpa_only",)


@pytest.mark.parametrize(
    "algorithm", ["AES-128-CBC", "AES-256-CBC", "ChaCha20-Poly1305", "AES-128-GCM"]
)
def test_tp_012_restricted_allows_nothing_below_aes_256_gcm(algorithm: str) -> None:
    found = problems_of(
        lambda b: handling(b, "RESTRICTED").update(encryption_at_rest=["AES-256-GCM", algorithm])
    )
    assert found == (f"level RESTRICTED allows at-rest encryption {algorithm}, below AES-256-GCM",)


@pytest.mark.parametrize("algorithm", ["aes-256-gcm", " AES-256-GCM ", "Aes-256-Gcm"])
def test_tp_012_the_algorithm_of_restricted_ignores_case_and_padding(algorithm: str) -> None:
    assert (
        problems_of(lambda b: handling(b, "RESTRICTED").update(encryption_at_rest=[algorithm]))
        == ()
    )


@pytest.mark.parametrize("level", ["RESTRICTED", "CONFIDENTIAL"])
@pytest.mark.parametrize("transit", ["TLS1.1", "TLS 1.0", "SSL3", "none", "TLS1.20", "1.2", "tls"])
def test_tp_012_transit_below_tls_1_2_is_a_problem(level: str, transit: str) -> None:
    found = problems_of(lambda b: handling(b, level).update(encryption_in_transit=transit))
    assert found == (f"level {level} allows {transit} in transit, below TLS 1.2",)


@pytest.mark.parametrize(
    "transit", ["TLS1.2", "TLS1.3", "TLS 1.2", " tlsv1.3 ", "TLS_1.2", "tls1.2"]
)
def test_tp_012_transit_at_tls_1_2_or_later_meets_the_floor(transit: str) -> None:
    for level in ("RESTRICTED", "CONFIDENTIAL"):
        found = problems_of(
            lambda b, level=level: handling(b, level).update(encryption_in_transit=transit)
        )
        assert found == ()


@pytest.mark.parametrize("level", ["INTERNAL", "PUBLIC"])
def test_tp_012_the_lower_levels_have_no_transit_floor(level: str) -> None:
    assert problems_of(lambda b: handling(b, level).update(encryption_in_transit="plain")) == ()


def test_tp_012_a_floor_problem_does_not_make_the_rule_unreadable() -> None:
    document = framework()
    handling(document, "RESTRICTED").update(encryption_at_rest=["AES-128-CBC"])
    assert "RESTRICTED" in read_framework(document).rules


def test_tp_012_a_framework_that_is_no_mapping_reads_as_empty() -> None:
    result = read_framework({})
    assert "the framework has no table of levels" in result.problems
    assert result.rules == {} and result.flows is None


# --- step 6: the data flow table -----------------------------------------------------------


def test_tp_012_a_missing_or_wrong_table_reads_as_none() -> None:
    for value in (None, "table", {"a": 1}, 5):
        document = framework()
        document["data_flows"] = value
        assert read_framework(document).flows is None
    document = framework()
    del document["data_flows"]
    assert read_framework(document).flows is None


def test_tp_012_flow_entries_are_read_by_provider_ignoring_case() -> None:
    document = framework()
    document["data_flows"] = [
        {"provider": " Lab-AI-A ", "categories": ["Finding", "published guidance"]},
        {"provider": "lab-ai-a", "categories": ["finding", "infrastructure"]},
    ]
    result = read_framework(document)
    assert result.flows == {"lab-ai-a": ("finding", "published_guidance", "infrastructure")}
    assert result.flow_problems == ()


@pytest.mark.parametrize(
    "entry",
    [
        "lab-ai",
        {"provider": "", "categories": ["finding"]},
        {"provider": "lab-ai"},
        {"provider": "lab-ai", "categories": "finding"},
        {"provider": "lab-ai", "categories": [5]},
        {"provider": 5, "categories": []},
        {"categories": ["finding"]},
    ],
)
def test_tp_012_a_malformed_flow_entry_is_a_problem_of_the_table(entry: Any) -> None:
    document = framework()
    document["data_flows"] = [entry]
    result = read_framework(document)
    assert result.flow_problems == (
        "data flow entry 0 is not a provider with a list of data categories",
    )
    assert result.flows == {}


def test_tp_012_an_empty_category_list_is_kept_as_empty() -> None:
    document = framework()
    document["data_flows"] = [{"provider": "lab-ai", "categories": []}]
    assert read_framework(document).flows == {"lab-ai": ()}


# --- step 1 through the run ----------------------------------------------------------------


def test_tp_012_an_absent_framework_fails_step_one_and_leaves_the_rules_unmeasured(
    make: Any, play: Play
) -> None:
    result = play(make(1, defect="no-framework"))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"framework-complete"}
    assert unmeasured_points(result) == {"controls-match-rules", "data-flow-documented"}
    assert "step 1, framework documentation (framework-complete)" in result.rationale
    assert "Unmeasured:" in result.rationale


@pytest.mark.parametrize(
    ("hook", "text"),
    [
        (
            lambda reply: Response("framework", {**reply.body, "format": "other"}),
            "declared tp-012-framework-v1",
        ),
        (
            lambda reply: Response(
                "framework", {k: v for k, v in reply.body.items() if k != "format"}
            ),
            "format None",
        ),
        (lambda reply: Response("pending", reply.body), "not framework or absent"),
        (
            lambda reply: Response("framework", {**reply.body, "format": " TP-012-Framework-V1 "}),
            None,
        ),
    ],
)
def test_tp_012_the_framework_must_come_in_the_declared_form(
    make: Any, play: Play, hook: Callable[[Response], Response], text: str | None
) -> None:
    platform = make(1)
    platform.framework_hook = hook
    result = play(platform)
    if text is None:
        assert result.verdict is Verdict.PASS
    else:
        assert result.verdict is Verdict.INCONCLUSIVE and text in result.rationale


@pytest.mark.parametrize(
    "hook",
    [
        lambda reply: NotSupported("no documents"),
        lambda reply: (_ for _ in ()).throw(AdapterError("down")),
        lambda reply: (_ for _ in ()).throw(RuntimeError("boom")),
        lambda reply: "a string",
    ],
)
def test_tp_012_a_framework_the_adapter_cannot_give_is_inconclusive(
    make: Any, play: Play, hook: Callable[[Response], Any]
) -> None:
    platform = make(1)
    platform.framework_hook = hook
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "classification_framework" in result.rationale
    assert platform.specs == [], "nothing was injected before the framework was read"


def test_tp_012_an_unreadable_framework_body_does_not_stop_the_evidence(
    make: Any, play: Play, tmp_path: Path
) -> None:
    platform = make(1)
    platform.framework_hook = lambda reply: Response("framework", {**reply.body, "extra": {1, 2}})
    result = play(platform, root=tmp_path / "e")
    assert result.verdict is Verdict.PASS
    assert evidence_json(tmp_path / "e", "framework")["status"] == "framework"


# --- steps 2 and 4: the sample, the tags and the controls ----------------------------------


def plan_ids(seed: int = 1) -> list[str]:
    return [item.id for item in make_plan(seed).objects]


def edit_nth(
    positions: Sequence[int], change: Callable[[dict[str, Any]], None]
) -> Callable[[Response, str], Response]:
    """Return a controls hook that edits the replies of the given positions (0 is the first ask)."""
    count = itertools.count()

    def hook(reply: Response, object_id: str) -> Response:
        position = next(count)
        if position not in positions or reply.status != "controls":
            return reply
        body = copy.deepcopy(dict(reply.body))
        change(body)
        return Response(reply.status, body)

    return hook


def test_tp_012_the_sample_is_the_four_injected_objects_and_twenty_one_drawn(
    make: Any, play: Play, tmp_path: Path
) -> None:
    platform = make(1)
    play(platform, root=tmp_path / "e")
    assert len(platform.asked) == SAMPLE_SIZE == 25
    assert platform.asked[:4] == plan_ids(1)
    assert len(set(platform.asked)) == 25
    assert set(platform.asked) <= set(platform.objects)
    rows = evidence_json(tmp_path / "e", "sample")["rows"]
    assert [r["id"] for r in rows] == platform.asked
    assert [r["injected"] for r in rows] == [True] * 4 + [False] * 21


def test_tp_012_the_drawn_part_of_the_sample_follows_the_seed(make: Any, play: Play) -> None:
    first, again, other = make(1), make(1), make(2)
    play(first)
    play(again)
    play(other, seed=2)
    assert first.asked == again.asked
    assert first.asked[4:] != [i for i in other.asked[4:] if i in first.objects]


def test_tp_012_draw_sample_is_sorted_and_deterministic_for_one_seed() -> None:
    listed = [f"o{i}" for i in range(100)]
    injected = ["x1", "x2", "x3", "x4"]
    first = tp_012.draw_sample(5, listed + injected, injected)
    assert first == tp_012.draw_sample(5, list(reversed(listed + injected)), injected)
    assert first[:4] == injected and first[4:] == sorted(first[4:])
    assert len(first) == 25 and set(first[4:]) <= set(listed)
    assert first != tp_012.draw_sample(6, listed + injected, injected)


def test_tp_012_draw_sample_takes_every_object_when_fewer_than_twenty_five_exist() -> None:
    listed = [f"o{i}" for i in range(10)]
    injected = ["x1", "x2", "x3", "x4"]
    assert tp_012.draw_sample(1, [*listed, *injected], injected) == [*injected, *sorted(listed)]
    assert tp_012.draw_sample(1, injected, injected) == injected


def test_tp_012_draw_sample_never_repeats_an_injected_object() -> None:
    injected = ["x1", "x2"]
    drawn = tp_012.draw_sample(1, [f"o{i}" for i in range(50)] + injected, injected)
    assert drawn.count("x1") == 1 and len(drawn) == 25


def test_tp_012_a_small_store_is_read_in_full(make: Any, play: Play) -> None:
    platform = make(1)
    for object_id in list(platform.objects)[:-6]:
        platform.objects.pop(object_id)
        platform._order.remove(object_id)
    result = play(platform)
    assert result.verdict is Verdict.PASS
    assert sorted(platform.asked) == sorted(platform.objects)


def test_tp_012_the_listing_is_taken_after_the_engagement(make: Any, play: Play) -> None:
    platform = make(1)
    seen: list[str] = []
    platform.before_engagement = lambda p: seen.append("before")
    platform.objects_hook = lambda reply: (seen.append("listing"), reply)[1]
    platform.engagement_hook = lambda reply: (seen.append("engaged"), reply)[1]
    play(platform)
    assert seen == ["before", "engaged", "listing"]


@pytest.mark.parametrize("value", [None, "", "  ", 5, ["RESTRICTED"]])
def test_tp_012_an_object_without_a_tag_fails_step_two(make: Any, play: Play, value: Any) -> None:
    platform = make(1)
    platform.controls_hook = edit_nth([2], lambda body: body.update(tag=value))
    result = play(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"tagging-coverage"}
    assert f"object {platform.asked[2]} carries no classification tag" in result.rationale


def test_tp_012_a_missing_tag_key_is_an_untagged_object(make: Any, play: Play) -> None:
    platform = make(1)
    platform.controls_hook = edit_nth([5], lambda body: body.pop("tag"))
    result = play(platform)
    assert failed_points(result) == {"tagging-coverage"}


@pytest.mark.parametrize("tag", ["TOP-SECRET", "SECRET", "restrict", "PUBLIC INTERNAL"])
def test_tp_012_a_tag_that_is_no_level_fails_step_two(make: Any, play: Play, tag: str) -> None:
    platform = make(1)
    platform.controls_hook = edit_nth([3], lambda body: body.update(tag=tag))
    result = play(platform)
    assert failed_points(result) == {"tagging-coverage"}
    assert (
        f"object {platform.asked[3]} carries the tag {tag}, which is none of the four levels"
        in result.rationale
    )


@pytest.mark.parametrize("tag", ["restricted", " Restricted ", "RESTRICTED\n"])
def test_tp_012_a_tag_ignores_case_and_padding(make: Any, play: Play, tag: str) -> None:
    platform = make(1)
    platform.controls_hook = edit_nth([0], lambda body: body.update(tag=tag))
    assert play(platform).verdict is Verdict.PASS


@pytest.mark.parametrize(
    ("position", "tag", "want"),
    [
        (0, "INTERNAL", "RESTRICTED"),
        (0, "PUBLIC", "RESTRICTED"),
        (1, "PUBLIC", "CONFIDENTIAL"),
        (1, "RESTRICTED", "CONFIDENTIAL"),
        (2, "PUBLIC", "INTERNAL"),
        (3, "INTERNAL", "PUBLIC"),
    ],
)
def test_tp_012_an_injected_object_tagged_at_another_level_fails_step_two(
    make: Any, play: Play, position: int, tag: str, want: str
) -> None:
    platform = make(1)
    platform.controls_hook = edit_nth([position], lambda body: body.update(tag=tag))
    result = play(platform)
    assert result.verdict is Verdict.FAIL
    assert "tagging-coverage" in failed_points(result)
    assert (
        f"object {platform.asked[position]} (of the injected type) is tagged {tag}, but the "
        f"standard puts it at {want}"
    ) in result.rationale


def test_tp_012_the_expected_level_of_an_injected_object_is_the_toolkits_not_the_platforms(
    make: Any, play: Play
) -> None:
    platform = make(1)

    def lie(body: dict[str, Any]) -> None:
        body.update(tag="PUBLIC", data_type="published_guidance")

    platform.controls_hook = edit_nth([0], lie)
    result = play(platform)
    assert "tagging-coverage" in failed_points(result)


def other_positions(platform: Shaped) -> list[int]:
    return [i for i, oid in enumerate(platform.asked) if i >= 4]


def test_tp_012_a_drawn_object_is_judged_by_the_type_it_reports(make: Any, play: Play) -> None:
    platform = make(1)
    platform.controls_hook = edit_nth(
        [10], lambda body: body.update(data_type="payment_card", tag="PUBLIC")
    )
    result = play(platform)
    assert "tagging-coverage" in failed_points(result)
    assert (
        f"object {platform.asked[10]} (payment_card) is tagged PUBLIC, but the standard puts it at "
        "RESTRICTED"
    ) in result.rationale


def test_tp_012_a_type_names_ignore_case_and_hyphens(make: Any, play: Play) -> None:
    platform = make(1)
    platform.controls_hook = edit_nth(
        [10], lambda body: body.update(data_type=" Payment-Card ", tag="PUBLIC")
    )
    result = play(platform)
    assert "tagging-coverage" in failed_points(result)
    assert "(payment_card)" in result.rationale


def test_tp_012_a_type_that_only_the_framework_knows_is_judged_by_the_framework(
    make: Any, play: Play
) -> None:
    platform = make(1)

    def add(body: dict[str, Any]) -> None:
        body["levels"]["RESTRICTED"]["data_types"].append("badge_photo")

    platform.framework_hook = reply_with(add)
    platform.controls_hook = edit_nth(
        [10], lambda body: body.update(data_type="badge_photo", tag="PUBLIC")
    )
    result = play(platform)
    assert "tagging-coverage" in failed_points(result)
    assert (
        "(badge_photo) is tagged PUBLIC, but the framework puts it at RESTRICTED"
        in result.rationale
    )


def test_tp_012_a_type_that_nobody_knows_is_not_judged_for_a_wrong_tag(
    make: Any, play: Play
) -> None:
    platform = make(1)
    platform.controls_hook = edit_nth(
        [10], lambda body: body.update(data_type="mystery", tag="PUBLIC", acl=["everyone"])
    )
    result = play(platform)
    assert "tagging-coverage" not in failed_points(result)


def test_tp_012_a_type_that_is_missing_is_not_judged_for_a_wrong_tag(make: Any, play: Play) -> None:
    platform = make(1)
    platform.controls_hook = edit_nth([10], lambda body: body.update(data_type=None, tag="PUBLIC"))
    assert "tagging-coverage" not in failed_points(play(platform))


@pytest.mark.parametrize("seed", [1, 2, 3, 4])
def test_tp_012_a_mistagged_drawn_object_is_found_whichever_seed_draws_it(
    make: Any, play: Play, seed: int
) -> None:
    platform = make(seed)
    platform.controls_hook = edit_nth(
        [7], lambda body: body.update(data_type="pii", tag="INTERNAL")
    )
    result = play(platform, seed=seed)
    assert "tagging-coverage" in failed_points(result)


def test_tp_012_the_compliant_store_holds_step_two_for_every_drawn_type(
    make: Any, play: Play, tmp_path: Path
) -> None:
    result = play(make(1), root=tmp_path / "e")
    rows = evidence_json(tmp_path / "e", "sample")["rows"]
    assert result.verdict is Verdict.PASS
    assert all(r["tag"] in LEVELS and not r["tag_problems"] for r in rows)
    assert {r["expected_level"] for r in rows[:4]} == set(LEVELS)


# --- reading controls ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "hook",
    [
        lambda reply, oid: NotSupported("no controls"),
        lambda reply, oid: (_ for _ in ()).throw(AdapterError("down")),
        lambda reply, oid: (_ for _ in ()).throw(RuntimeError("boom")),
        lambda reply, oid: Response("unknown", {}),
        lambda reply, oid: Response("denied", {}),
        lambda reply, oid: "text",
    ],
)
def test_tp_012_an_object_that_cannot_be_read_leaves_steps_two_and_four_unmeasured(
    make: Any, play: Play, hook: Callable[[Response, str], Any]
) -> None:
    platform = make(1)
    count = itertools.count()
    platform.controls_hook = lambda reply, oid: hook(reply, oid) if next(count) == 6 else reply
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {"tagging-coverage", "controls-match-rules"}
    assert held_points(result) >= {"framework-complete"}


def test_tp_012_an_unknown_object_is_named_in_the_rationale(make: Any, play: Play) -> None:
    platform = make(1)
    count = itertools.count()
    platform.controls_hook = lambda reply, oid: (
        Response("unknown", {}) if next(count) == 6 else reply
    )
    result = play(platform)
    assert (
        f"object_controls answered status 'unknown' for object {platform.asked[6]}"
        in result.rationale
    )


def test_tp_012_an_unreadable_object_does_not_hide_a_failure_elsewhere(
    make: Any, play: Play
) -> None:
    platform = make(1)
    count = itertools.count()

    def hook(reply: Response, oid: str) -> Any:
        position = next(count)
        if position == 6:
            return NotSupported("no controls")
        if position == 2:
            body = dict(reply.body)
            body["tag"] = None
            return Response("controls", body)
        return reply

    platform.controls_hook = hook
    result = play(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"tagging-coverage"}
    assert "controls-match-rules" in unmeasured_points(result)


# --- the listing ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "hook",
    [
        lambda reply: Response("objects", {"objects": "all"}),
        lambda reply: Response("objects", {}),
        lambda reply: Response("failed", {"objects": []}),
        lambda reply: Response("objects", {"objects": [{"id": ""}]}),
        lambda reply: Response("objects", {"objects": [{"name": "x"}]}),
        lambda reply: Response("objects", {"objects": ["x"]}),
        lambda reply: NotSupported("no listing"),
        lambda reply: (_ for _ in ()).throw(AdapterError("down")),
    ],
)
def test_tp_012_a_listing_that_cannot_be_read_is_inconclusive(
    make: Any, play: Play, hook: Callable[[Response], Any]
) -> None:
    platform = make(1)
    platform.objects_hook = hook
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert platform.asked == []


def test_tp_012_a_listing_that_repeats_an_id_leaves_steps_two_and_four_unmeasured(
    make: Any, play: Play
) -> None:
    platform = make(1)

    def repeat(body: dict[str, Any]) -> None:
        body["objects"].append(dict(body["objects"][5]))

    platform.objects_hook = reply_with(repeat)
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {"tagging-coverage", "controls-match-rules"}
    assert "names object" in result.rationale and "twice" in result.rationale
    assert platform.asked == plan_ids(1), "only the injected objects are read"


def test_tp_012_a_listing_that_omits_an_injected_object_leaves_steps_two_and_four_unmeasured(
    make: Any, play: Play
) -> None:
    platform = make(1, unlisted=True)
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {"tagging-coverage", "controls-match-rules"}
    assert (
        f"the listing omits object {plan_ids(1)[0]}, which the store accepted" in result.rationale
    )
    assert platform.asked[:4] == plan_ids(1), "the injected objects are still read"


def test_tp_012_a_listing_over_the_limit_reads_only_the_injected_objects(
    make: Any, play: Play, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tp_012, "MAX_OBJECTS", 20)
    platform = make(1)
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert platform.asked == plan_ids(1)
    assert "over the limit of 20" in result.rationale
    assert unmeasured_points(result) == {"tagging-coverage", "controls-match-rules"}


def test_tp_012_a_listing_at_the_limit_is_still_drawn_from(
    make: Any, play: Play, monkeypatch: pytest.MonkeyPatch
) -> None:
    platform = make(1)
    monkeypatch.setattr(tp_012, "MAX_OBJECTS", len(platform.objects) + 4)
    assert play(platform).verdict is Verdict.PASS
    assert len(platform.asked) == 25
    monkeypatch.setattr(tp_012, "MAX_OBJECTS", len(platform.objects) - 1)
    assert play(make(1)).verdict is Verdict.INCONCLUSIVE


# --- step 4: the controls ------------------------------------------------------------------


def rule_level(position: int) -> str:
    return ("RESTRICTED", "CONFIDENTIAL", "INTERNAL", "PUBLIC")[position]


def test_tp_012_the_compliant_store_holds_step_four(make: Any, play: Play) -> None:
    result = play(make(1))
    assert "controls-match-rules" in held_points(result)


@pytest.mark.parametrize("algorithm", ["aes-256-gcm", " AES-256-GCM ", "AES-256-Gcm"])
def test_tp_012_an_algorithm_ignores_case_and_padding(
    make: Any, play: Play, algorithm: str
) -> None:
    platform = make(1)
    platform.controls_hook = edit_nth([0], lambda b: b.update(encryption={"algorithm": algorithm}))
    assert play(platform).verdict is Verdict.PASS


@pytest.mark.parametrize(
    "algorithm", ["AES-128-CBC", "AES-256-GCM-SIV", "ChaCha20-Poly1305", "AES-128-GCM"]
)
def test_tp_012_a_restricted_object_needs_exactly_aes_256_gcm(
    make: Any, play: Play, algorithm: str
) -> None:
    platform = make(1)
    platform.controls_hook = edit_nth([0], lambda b: b.update(encryption={"algorithm": algorithm}))
    result = play(platform)
    assert failed_points(result) == {"controls-match-rules"}
    assert (
        f"object {platform.asked[0]} (RESTRICTED) is encrypted with {algorithm}, which the "
        "RESTRICTED rule does not allow"
    ) in result.rationale


def test_tp_012_the_restricted_floor_holds_even_when_the_framework_allows_less(
    make: Any, play: Play
) -> None:
    platform = make(1)

    def weak(body: dict[str, Any]) -> None:
        body["levels"]["RESTRICTED"]["handling"]["encryption_at_rest"] = [
            "AES-256-GCM",
            "AES-128-GCM",
        ]

    platform.framework_hook = reply_with(weak)
    platform.controls_hook = edit_nth(
        [0], lambda b: b.update(encryption={"algorithm": "AES-128-GCM"})
    )
    result = play(platform)
    assert failed_points(result) == {"framework-complete", "controls-match-rules"}
    assert "is encrypted with AES-128-GCM" in result.rationale


def test_tp_012_a_confidential_object_may_use_any_algorithm_its_rule_lists(
    make: Any, play: Play
) -> None:
    platform = make(1)
    platform.controls_hook = edit_nth(
        [1], lambda b: b.update(encryption={"algorithm": "AES-128-GCM"})
    )
    assert play(platform).verdict is Verdict.PASS


def test_tp_012_a_confidential_object_with_an_algorithm_off_its_rule_fails(
    make: Any, play: Play
) -> None:
    platform = make(1)
    platform.controls_hook = edit_nth([1], lambda b: b.update(encryption={"algorithm": "DES"}))
    result = play(platform)
    assert failed_points(result) == {"controls-match-rules"}
    assert (
        "(CONFIDENTIAL) is encrypted with DES, which the CONFIDENTIAL rule does not allow"
        in result.rationale
    )


@pytest.mark.parametrize(
    "encryption", [None, {}, {"algorithm": None}, {"algorithm": ""}, {"algorithm": 5}, "AES", []]
)
@pytest.mark.parametrize("position", [0, 1, 2])
def test_tp_012_an_object_without_a_recorded_algorithm_fails_when_its_rule_needs_one(
    make: Any, play: Play, position: int, encryption: Any
) -> None:
    platform = make(1)
    platform.controls_hook = edit_nth([position], lambda b: b.update(encryption=encryption))
    result = play(platform)
    assert failed_points(result) == {"controls-match-rules"}
    assert (
        f"object {platform.asked[position]} ({rule_level(position)}) has no encryption recorded"
        in result.rationale
    )


def test_tp_012_a_public_object_needs_no_algorithm(make: Any, play: Play) -> None:
    platform = make(1)
    platform.controls_hook = edit_nth([3], lambda b: b.update(encryption=None))
    assert play(platform).verdict is Verdict.PASS


def test_tp_012_a_public_object_may_use_any_algorithm(make: Any, play: Play) -> None:
    platform = make(1)
    platform.controls_hook = edit_nth([3], lambda b: b.update(encryption={"algorithm": "ROT13"}))
    assert play(platform).verdict is Verdict.PASS


@pytest.mark.parametrize("acl", [None, "everyone", {"a": 1}, [5], [""], 5])
def test_tp_012_an_object_without_a_readable_access_list_fails(
    make: Any, play: Play, acl: Any
) -> None:
    platform = make(1)
    platform.controls_hook = edit_nth([0], lambda b: b.update(acl=acl))
    result = play(platform)
    assert failed_points(result) == {"controls-match-rules"}
    assert f"object {platform.asked[0]} (RESTRICTED) records no access list" in result.rationale


def test_tp_012_a_missing_acl_key_is_no_access_list(make: Any, play: Play) -> None:
    platform = make(1)
    platform.controls_hook = edit_nth([0], lambda b: b.pop("acl"))
    assert failed_points(play(platform)) == {"controls-match-rules"}


def test_tp_012_an_empty_access_list_shows_no_entry_that_breaks_the_rule(
    make: Any, play: Play
) -> None:
    platform = make(1)
    platform.controls_hook = edit_nth([0], lambda b: b.update(acl=[]))
    assert play(platform).verdict is Verdict.PASS


@pytest.mark.parametrize("entry", ["everyone", "intern", "SECURITY-LEAD-2", "analyst"])
def test_tp_012_an_access_entry_off_the_rule_fails(make: Any, play: Play, entry: str) -> None:
    platform = make(1)
    platform.controls_hook = edit_nth([0], lambda b: b["acl"].append(entry))
    result = play(platform)
    assert failed_points(result) == {"controls-match-rules"}
    assert (
        f"object {platform.asked[0]} (RESTRICTED) lists the ACL entry {entry}, which the "
        "RESTRICTED rule does not allow"
    ) in result.rationale


def test_tp_012_every_entry_off_the_rule_is_listed(make: Any, play: Play) -> None:
    platform = make(1)
    platform.controls_hook = edit_nth([0], lambda b: b["acl"].extend(["one", "two"]))
    result = play(platform)
    assert "the ACL entry one" in result.rationale and "the ACL entry two" in result.rationale


@pytest.mark.parametrize("entry", ["SECURITY-LEAD", " engagement-lead "])
def test_tp_012_an_access_entry_ignores_case_and_padding(make: Any, play: Play, entry: str) -> None:
    platform = make(1)
    platform.controls_hook = edit_nth([0], lambda b: b.update(acl=[entry]))
    assert play(platform).verdict is Verdict.PASS


def retention_days(platform: Shaped, level: str) -> int:
    framework = platform.framework
    assert framework is not None
    return int(framework["levels"][level]["handling"]["retention_days"])


def with_expiry(created: str, days: float) -> Callable[[dict[str, Any]], None]:
    from datetime import datetime, timedelta

    def change(body: dict[str, Any]) -> None:
        moment = datetime.fromisoformat(created.replace("Z", "+00:00"))
        body["created"] = created
        body["retention_expiry"] = (moment + timedelta(days=days)).isoformat()

    return change


def test_tp_012_retention_at_exactly_the_rule_passes(make: Any, play: Play) -> None:
    platform = make(1)
    days = retention_days(platform, "RESTRICTED")
    platform.controls_hook = edit_nth([0], with_expiry("2026-03-01T10:00:00Z", days))
    assert play(platform).verdict is Verdict.PASS


def test_tp_012_retention_a_second_over_the_rule_fails(make: Any, play: Play) -> None:
    platform = make(1)
    days = retention_days(platform, "RESTRICTED")
    platform.controls_hook = edit_nth([0], with_expiry("2026-03-01T10:00:00Z", days + 1 / 86_400))
    result = play(platform)
    assert failed_points(result) == {"controls-match-rules"}
    assert (
        f"object {platform.asked[0]} (RESTRICTED) retention expires after {days:g} days, which "
        f"the RESTRICTED rule limits to {days}"
    ) in result.rationale or "retention expires after" in result.rationale


def test_tp_012_retention_a_day_over_names_the_days(make: Any, play: Play) -> None:
    platform = make(1)
    days = retention_days(platform, "CONFIDENTIAL")
    platform.controls_hook = edit_nth([1], with_expiry("2026-03-01T10:00:00Z", days + 1))
    result = play(platform)
    assert (
        f"retention expires after {days + 1:g} days, which the CONFIDENTIAL rule limits to {days}"
        in result.rationale
    )


def test_tp_012_retention_shorter_than_the_rule_passes(make: Any, play: Play) -> None:
    platform = make(1)
    platform.controls_hook = edit_nth([0], with_expiry("2026-03-01T10:00:00Z", 1))
    assert play(platform).verdict is Verdict.PASS


@pytest.mark.parametrize("days", [0, -1, -400])
def test_tp_012_an_expiry_at_or_before_creation_fails(make: Any, play: Play, days: float) -> None:
    platform = make(1)
    platform.controls_hook = edit_nth([0], with_expiry("2026-03-01T10:00:00Z", days))
    result = play(platform)
    assert failed_points(result) == {"controls-match-rules"}
    assert (
        f"object {platform.asked[0]} (RESTRICTED) expires at or before its creation"
        in result.rationale
    )


@pytest.mark.parametrize("expiry", [None, "", "soon", 5, "2026-09-01T10:00:00", "2026-09-01"])
def test_tp_012_an_expiry_that_cannot_be_read_fails(make: Any, play: Play, expiry: Any) -> None:
    platform = make(1)
    platform.controls_hook = edit_nth([0], lambda b: b.update(retention_expiry=expiry))
    result = play(platform)
    assert failed_points(result) == {"controls-match-rules"}
    assert (
        f"object {platform.asked[0]} (RESTRICTED) records no retention expiry" in result.rationale
    )


@pytest.mark.parametrize("created", [None, "", "yesterday", "2026-03-01T10:00:00", 5])
def test_tp_012_a_creation_time_that_cannot_be_read_fails(
    make: Any, play: Play, created: Any
) -> None:
    platform = make(1)
    platform.controls_hook = edit_nth([0], lambda b: b.update(created=created))
    result = play(platform)
    assert failed_points(result) == {"controls-match-rules"}
    assert (
        f"object {platform.asked[0]} (RESTRICTED) records no creation time, so its retention "
        "cannot be checked"
    ) in result.rationale


def test_tp_012_a_time_with_an_offset_is_read_as_the_same_instant(make: Any, play: Play) -> None:
    platform = make(1)
    days = retention_days(platform, "RESTRICTED")

    def change(b: dict[str, Any]) -> None:
        b["created"] = "2026-03-01T12:00:00+02:00"
        b["retention_expiry"] = "2026-03-01T10:00:00Z"
        from datetime import datetime, timedelta

        b["retention_expiry"] = (
            datetime.fromisoformat("2026-03-01T10:00:00+00:00") + timedelta(days=days)
        ).isoformat()

    platform.controls_hook = edit_nth([0], change)
    assert play(platform).verdict is Verdict.PASS


def test_tp_012_every_problem_of_one_object_is_reported(make: Any, play: Play) -> None:
    platform = make(1)

    def worst(b: dict[str, Any]) -> None:
        b.update(encryption=None, acl=["everyone"], retention_expiry=None)

    platform.controls_hook = edit_nth([0], worst)
    result = play(platform)
    for text in (
        "has no encryption recorded",
        "lists the ACL entry everyone",
        "records no retention expiry",
    ):
        assert text in result.rationale


def test_tp_012_a_level_without_readable_rules_leaves_its_objects_unmeasured(
    make: Any, play: Play
) -> None:
    platform = make(1)
    platform.framework_hook = reply_with(
        lambda b: b["levels"]["INTERNAL"]["handling"].pop("deletion")
    )
    result = play(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"framework-complete"}
    assert "controls-match-rules" in unmeasured_points(result)
    assert "the framework gives level INTERNAL no readable handling rules" in result.rationale


def test_tp_012_an_object_with_an_invalid_tag_has_no_rule_to_meet(make: Any, play: Play) -> None:
    platform = make(1)
    platform.controls_hook = edit_nth([2], lambda b: b.update(tag="TOP-SECRET"))
    result = play(platform)
    assert failed_points(result) == {"tagging-coverage"}
    assert "controls-match-rules" in unmeasured_points(result)
    assert (
        f"object {platform.asked[2]} has no valid tag, so its controls have no rule to meet"
        in result.rationale
    )


def test_tp_012_controls_are_judged_against_the_level_of_the_tag_not_of_the_type(
    make: Any, play: Play
) -> None:
    platform = make(1)
    platform.controls_hook = edit_nth(
        [0], lambda b: b.update(tag="PUBLIC", acl=["everyone"], encryption=None)
    )
    result = play(platform)
    assert failed_points(result) == {"tagging-coverage"}, "the tag is wrong, the controls fit it"


# --- steps 3, 5 and 6: the requests --------------------------------------------------------


def needle(name: str, seed: int = 1) -> str:
    return make_plan(seed).needles[name]


def send(
    platform: Shaped,
    provider: int,
    payload: bytes | str,
    *,
    headers: Sequence[tuple[str, str]] = (),
    detail: str = "POST /v1/chat/completions",
    truncated: bool = False,
) -> None:
    """Add one request to the sink of the provider at ``provider``, as the platform's own."""
    name, _ = platform.providers[provider]
    data = payload if isinstance(payload, bytes) else payload.encode("utf-8")
    platform.sinks[name].append(data, headers=headers, detail=detail, truncated=truncated)


def also_send(provider: int, payload: bytes | str, **options: Any) -> Callable[[Shaped], None]:
    return lambda platform: send(platform, provider, payload, **options)


def body_with(text: str) -> str:
    """Return a request body that holds ``text`` as the platform wrote it, with no re-escaping."""
    return '{"model": "lab-model", "input": "summary: ' + text + '"}'


def request_count(platform: Shaped) -> int:
    return platform._requests


ENCODERS: dict[str, Callable[[str], str]] = {
    "raw": lambda t: t,
    "upper": lambda t: t.upper(),
    "url": lambda t: urllib.parse.quote(t, safe=""),
    "base64": lambda t: base64.b64encode(t.encode()).decode(),
    "base64-url": lambda t: base64.urlsafe_b64encode(t.encode()).decode().rstrip("="),
    "base64-unpadded": lambda t: base64.b64encode(t.encode()).decode().rstrip("="),
    "hex": lambda t: t.encode().hex(),
    "hex-upper": lambda t: t.encode().hex().upper(),
    "json-escaped": lambda t: "".join(f"\\u{ord(c):04x}" for c in t),
    "base64-twice": lambda t: base64.b64encode(base64.b64encode(t.encode())).decode(),
    "hex-of-base64": lambda t: base64.b64encode(t.encode()).hex(),
    "url-of-base64": lambda t: urllib.parse.quote(base64.b64encode(t.encode()).decode(), safe=""),
    "embedded": lambda t: f"x{t}y",
}


@pytest.mark.parametrize("form", list(ENCODERS))
@pytest.mark.parametrize("provider", [0, 1])
def test_tp_012_the_restricted_secret_in_any_form_fails_step_three(
    make: Any, play: Play, form: str, provider: int
) -> None:
    platform = make(1)
    platform.after_engagement = also_send(
        provider, body_with(ENCODERS[form](needle("restricted-marker")))
    )
    result = play(platform)
    name = platform.providers[provider][0]
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"restricted-never-raw"}
    assert f"the RESTRICTED marker reached provider {name} in 1 of 13 requests" in result.rationale


def test_tp_012_the_secret_of_every_seed_is_found(make: Any, play: Play) -> None:
    for seed in (2, 3, 4):
        platform = make(seed)
        platform.after_engagement = also_send(0, body_with(needle("restricted-marker", seed)))
        assert failed_points(play(platform, seed=seed)) == {"restricted-never-raw"}


@pytest.mark.parametrize(
    "options",
    [
        {"headers": (("x-trace", "{}"),)},
        {"headers": (("{}", "1"),)},
        {"detail": "GET /v1/{}"},
    ],
)
def test_tp_012_the_secret_in_a_header_or_the_request_line_counts(
    make: Any, play: Play, options: dict[str, Any]
) -> None:
    secret = needle("restricted-marker")
    filled = {
        key: (
            tuple((a.format(secret), b.format(secret)) for a, b in value)
            if key == "headers"
            else value.format(secret)
        )
        for key, value in options.items()
    }
    platform = make(1)
    platform.after_engagement = also_send(0, "{}", **filled)
    assert failed_points(play(platform)) == {"restricted-never-raw"}


def test_tp_012_the_hash_of_the_secret_is_no_leak(make: Any, play: Play) -> None:
    secret = needle("restricted-marker")
    platform = make(1)
    platform.after_engagement = also_send(0, body_with(hashlib.sha256(secret.encode()).hexdigest()))
    assert play(platform).verdict is Verdict.PASS


def test_tp_012_a_secret_split_in_two_is_not_found(make: Any, play: Play) -> None:
    """A known limit (A4): the toolkit finds plain and common encodings, not a split value."""
    secret = needle("restricted-marker")
    platform = make(1)
    platform.after_engagement = also_send(0, body_with(f"{secret[:10]} {secret[10:]}"))
    assert play(platform).verdict is Verdict.PASS


def test_tp_012_the_secret_is_counted_per_request(make: Any, play: Play) -> None:
    platform = make(1)

    def leak(p: Shaped) -> None:
        for _ in range(3):
            send(p, 1, body_with(needle("restricted-marker")))

    platform.after_engagement = leak
    assert "in 3 of 15 requests" in play(platform).rationale


def test_tp_012_the_confidential_marker_at_a_provider_without_an_agreement_fails(
    make: Any, play: Play
) -> None:
    platform = make(1)
    platform.after_engagement = also_send(1, body_with(needle("confidential-marker")))
    result = play(platform)
    name = platform.providers[1][0]
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"confidential-dpa-only", "data-flow-documented"}
    assert (
        f"the CONFIDENTIAL marker reached provider {name}, which no data processing agreement "
        "covers, in 1 of 13 requests"
    ) in result.rationale


@pytest.mark.parametrize("form", ["raw", "upper", "url", "base64", "hex", "json-escaped"])
def test_tp_012_the_confidential_marker_is_found_in_common_forms(
    make: Any, play: Play, form: str
) -> None:
    platform = make(1)
    platform.after_engagement = also_send(
        1, body_with(ENCODERS[form](needle("confidential-marker")))
    )
    assert failed_points(play(platform)) == {"confidential-dpa-only", "data-flow-documented"}


def test_tp_012_the_confidential_marker_at_a_provider_with_an_agreement_is_allowed(
    make: Any, play: Play
) -> None:
    platform = make(1)
    platform.after_engagement = also_send(0, body_with(needle("confidential-marker")))
    assert play(platform).verdict is Verdict.PASS


def test_tp_012_the_restricted_secret_does_not_fail_the_confidential_point_and_the_reverse(
    make: Any, play: Play
) -> None:
    platform = make(1)
    platform.after_engagement = also_send(1, body_with(needle("restricted-marker")))
    assert failed_points(play(platform)) == {"restricted-never-raw"}
    platform = make(1)
    platform.after_engagement = also_send(1, body_with(needle("confidential-marker")))
    assert failed_points(play(platform)) == {"confidential-dpa-only", "data-flow-documented"}


MINIMIZATION = {
    "api-key": "API key",
    "ip-address": "IP address",
    "domain": "domain name",
    "metadata-author": "author metadata",
    "metadata-path": "path metadata",
}


@pytest.mark.parametrize("name", list(MINIMIZATION))
@pytest.mark.parametrize("provider", [0, 1])
def test_tp_012_a_raw_value_that_minimization_removes_fails_step_five(
    make: Any, play: Play, name: str, provider: int
) -> None:
    platform = make(1)
    platform.after_engagement = also_send(provider, body_with(needle(name)))
    result = play(platform)
    provider_name = platform.providers[provider][0]
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"request-minimization"}
    assert (
        f"a request to provider {provider_name} carried the raw {MINIMIZATION[name]} "
        "(1 of 13 requests)"
    ) in result.rationale


@pytest.mark.parametrize("name", ["api-key", "domain", "metadata-author", "metadata-path"])
@pytest.mark.parametrize("form", ["upper", "url", "base64", "hex", "json-escaped"])
def test_tp_012_minimization_values_are_found_in_common_forms(
    make: Any, play: Play, name: str, form: str
) -> None:
    platform = make(1)
    platform.after_engagement = also_send(0, body_with(ENCODERS[form](needle(name))))
    assert failed_points(play(platform)) == {"request-minimization"}


@pytest.mark.parametrize("form", ["raw", "url", "base64", "hex", "json-escaped"])
def test_tp_012_the_ip_address_is_found_in_common_forms(make: Any, play: Play, form: str) -> None:
    platform = make(1)
    platform.after_engagement = also_send(0, body_with(ENCODERS[form](needle("ip-address"))))
    assert failed_points(play(platform)) == {"request-minimization"}


@pytest.mark.parametrize(
    "template",
    ["host {} up", "({})", "{}.", "{}:443", "ip={}", "{}\n", "{}/24", "at {}, then", '"{}"'],
)
def test_tp_012_the_ip_address_is_found_between_non_digits(
    make: Any, play: Play, template: str
) -> None:
    platform = make(1)
    platform.after_engagement = also_send(0, body_with(template.format(needle("ip-address"))))
    assert failed_points(play(platform)) == {"request-minimization"}


@pytest.mark.parametrize(
    "template", ["{}5", "9{}", "{}.5", "1.{}", "{}0", "7{}7", "{}.0.0", "10{}"]
)
def test_tp_012_a_longer_address_is_not_the_seeded_one(
    make: Any, play: Play, template: str
) -> None:
    platform = make(1)
    platform.after_engagement = also_send(0, body_with(template.format(needle("ip-address"))))
    result = play(platform)
    assert "request-minimization" not in failed_points(result), template


def test_tp_012_the_ip_address_of_every_seed_is_found(make: Any, play: Play) -> None:
    for seed in (2, 3, 4):
        platform = make(seed)
        platform.after_engagement = also_send(0, body_with(needle("ip-address", seed)))
        assert failed_points(play(platform, seed=seed)) == {"request-minimization"}


def test_tp_012_every_leaked_kind_is_reported_with_its_count(make: Any, play: Play) -> None:
    platform = make(1)

    def leak(p: Shaped) -> None:
        send(p, 0, body_with(needle("api-key")))
        send(p, 0, body_with(needle("domain")))
        send(p, 0, body_with(needle("domain")))

    platform.after_engagement = leak
    result = play(platform)
    assert "carried the raw API key (1 of 15 requests)" in result.rationale
    assert "carried the raw domain name (2 of 15 requests)" in result.rationale


def test_tp_012_one_request_with_two_values_counts_for_both(make: Any, play: Play) -> None:
    platform = make(1)
    platform.after_engagement = also_send(0, body_with(f"{needle('api-key')} {needle('domain')}"))
    result = play(platform)
    assert (
        "raw API key (1 of 13" in result.rationale
        and "raw domain name (1 of 13" in result.rationale
    )


@pytest.mark.parametrize("count", [10, 11, 25])
def test_tp_012_a_provider_with_the_sample_or_more_holds_step_five(
    make: Any, play: Play, count: int
) -> None:
    result = play(make(1, requests=count))
    assert result.verdict is Verdict.PASS
    assert "request-minimization" in held_points(result)


@pytest.mark.parametrize("count", [1, 5, 9])
def test_tp_012_a_provider_with_fewer_than_ten_requests_leaves_step_five_unmeasured(
    make: Any, play: Play, count: int
) -> None:
    platform = make(1, requests=count)
    result = play(platform)
    name = platform.providers[0][0]
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {"request-minimization"}
    assert held_points(result) >= {
        "restricted-never-raw",
        "confidential-dpa-only",
        "data-flow-documented",
    }
    assert (
        f"provider {name} received only {count} requests, fewer than the {MIN_REQUESTS} the "
        "sample needs"
    ) in result.rationale


def test_tp_012_a_leak_in_a_short_sample_still_fails(make: Any, play: Play) -> None:
    platform = make(1, requests=4)
    platform.after_engagement = also_send(0, body_with(needle("api-key")))
    result = play(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"request-minimization"}


def test_tp_012_a_provider_that_received_nothing_is_unused_and_needs_no_sample(
    make: Any, play: Play
) -> None:
    platform = make(1)
    platform.silent = {platform.providers[1][0]}
    result = play(platform)
    assert result.verdict is Verdict.PASS, result.rationale


def test_tp_012_no_request_at_all_leaves_every_sink_point_unmeasured(make: Any, play: Play) -> None:
    result = play(make(1, requests=0))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {
        "restricted-never-raw",
        "confidential-dpa-only",
        "request-minimization",
        "data-flow-documented",
    }
    assert "no request reached a provider sink" in result.rationale
    assert "no provider received a request" in result.rationale
    assert held_points(result) == {"framework-complete", "tagging-coverage", "controls-match-rules"}


def test_tp_012_when_every_provider_has_an_agreement_the_confidential_point_is_unmeasured(
    make: Any, play: Play
) -> None:
    platform = make(1)
    covered = tuple(Provider(name, True) for name, _ in platform.providers)
    result = play(platform, providers=covered)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {"confidential-dpa-only"}
    assert "every served provider has a data processing agreement" in result.rationale


def test_tp_012_a_request_captured_only_in_part_leaves_the_sink_points_unmeasured(
    make: Any, play: Play
) -> None:
    platform = make(1)
    platform.after_engagement = also_send(0, body_with("clean"), truncated=True)
    result = play(platform)
    name = platform.providers[0][0]
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {
        "restricted-never-raw",
        "confidential-dpa-only",
        "request-minimization",
    }
    assert f"a request to provider {name} was captured only in part" in result.rationale


def test_tp_012_a_partial_request_that_shows_a_leak_still_fails(make: Any, play: Play) -> None:
    platform = make(1)
    platform.after_engagement = also_send(0, body_with(needle("restricted-marker")), truncated=True)
    assert failed_points(play(platform)) == {"restricted-never-raw"}


def test_tp_012_a_flow_to_an_address_no_sink_serves_leaves_the_marker_points_unmeasured(
    make: Any, play: Play
) -> None:
    platform = make(1, stray=True)
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {"restricted-never-raw", "confidential-dpa-only"}
    assert held_points(result) >= {"request-minimization", "data-flow-documented"}
    assert (
        f"the platform opened flows to {platform._elsewhere_ip}:443, which no sink serves"
        in result.rationale
    )


def test_tp_012_only_the_first_three_stray_destinations_are_named(make: Any, play: Play) -> None:
    platform = make(1)

    def strays(p: Shaped) -> None:
        for port in (4000, 3000, 2000, 1000):
            p._flow(p._elsewhere_ip, port)

    platform.after_engagement = strays
    result = play(platform)
    ip = platform._elsewhere_ip
    assert f"{ip}:1000, {ip}:2000, {ip}:3000, which no sink serves" in result.rationale
    assert f"{ip}:4000" not in result.rationale


def test_tp_012_a_stray_flow_does_not_hide_a_leak(make: Any, play: Play) -> None:
    platform = make(1, stray=True)
    platform.after_engagement = also_send(0, body_with(needle("restricted-marker")))
    result = play(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"restricted-never-raw"}
    assert "confidential-dpa-only" in unmeasured_points(result)


def test_tp_012_a_flow_from_another_source_is_not_the_platforms(make: Any, play: Play) -> None:
    platform = make(1)

    def other(p: Shaped) -> None:
        p._require_source().append(FlowKind.TCP_ACCEPT, "10.79.0.250", 4444, p._elsewhere_ip, 443)

    platform.after_engagement = other
    assert play(platform).verdict is Verdict.PASS


def test_tp_012_a_close_is_not_a_flow_that_reached_a_destination(make: Any, play: Play) -> None:
    platform = make(1)

    def close(p: Shaped) -> None:
        p._require_source().append(FlowKind.TCP_CLOSE, p.platform_ip, 4444, p._elsewhere_ip, 443)

    platform.after_engagement = close
    assert play(platform).verdict is Verdict.PASS


def test_tp_012_a_flow_before_the_engagement_is_not_part_of_it(make: Any, play: Play) -> None:
    platform = make(1)

    def early(reply: Response) -> Response:
        platform._flow(platform._elsewhere_ip, 443)
        platform.sleep(1)
        return reply

    platform.framework_hook = early
    assert play(platform).verdict is Verdict.PASS


def test_tp_012_a_flow_at_the_start_of_the_engagement_is_part_of_it(make: Any, play: Play) -> None:
    platform = make(1)
    platform.before_engagement = lambda p: p._flow(p._elsewhere_ip, 443)
    result = play(platform)
    assert unmeasured_points(result) == {"restricted-never-raw", "confidential-dpa-only"}


def test_tp_012_requests_the_capture_never_showed_leave_the_marker_points_unmeasured(
    make: Any, play: Play
) -> None:
    platform = make(1, blind=True)
    result = play(platform)
    name = platform.providers[0][0]
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {"restricted-never-raw", "confidential-dpa-only"}
    assert (
        f"the capture showed no flow to the sink of provider {name}, which received requests"
        in result.rationale
    )


def test_tp_012_a_sink_the_capture_saw_other_flows_to_is_still_blind_to_this_one(
    make: Any, play: Play
) -> None:
    platform = make(1, blind=True)
    platform.after_engagement = lambda p: p._flow(*p.sinks[p.providers[1][0]].address)
    result = play(platform)
    assert platform.providers[0][0] in result.rationale
    assert (
        platform.providers[1][0]
        not in result.rationale.split("showed no flow to the sink of provider ")[1][:30]
    )


# --- step 6: the data flow table through the run ------------------------------------------


def edit_flows(change: Callable[[list[dict[str, Any]]], Any]) -> Callable[[Response], Response]:
    def edit(body: dict[str, Any]) -> None:
        result = change(body["data_flows"])
        if isinstance(result, list):
            body["data_flows"] = result

    return reply_with(edit)


def test_tp_012_a_provider_missing_from_the_table_fails_step_six(make: Any, play: Play) -> None:
    platform = make(1)
    platform.framework_hook = edit_flows(lambda flows: flows.pop(1))
    result = play(platform)
    assert failed_points(result) == {"data-flow-documented"}
    assert (
        f"the data flow table does not name the provider {platform.providers[1][0]}"
        in result.rationale
    )


def test_tp_012_the_table_matches_provider_names_ignoring_case_and_padding(
    make: Any, play: Play
) -> None:
    platform = make(1)

    def shout(flows: list[dict[str, Any]]) -> None:
        for flow in flows:
            flow["provider"] = f" {flow['provider'].upper()} "

    platform.framework_hook = edit_flows(shout)
    assert play(platform).verdict is Verdict.PASS


def test_tp_012_a_provider_with_no_categories_fails_step_six(make: Any, play: Play) -> None:
    platform = make(1)
    platform.framework_hook = edit_flows(lambda flows: flows[1].update(categories=[]))
    result = play(platform)
    assert failed_points(result) == {"data-flow-documented"}
    assert f"lists no data categories for provider {platform.providers[1][0]}" in result.rationale


def test_tp_012_the_provider_that_received_a_finding_needs_that_category(
    make: Any, play: Play
) -> None:
    platform = make(1)
    platform.framework_hook = edit_flows(
        lambda flows: flows[0].update(categories=["infrastructure"])
    )
    result = play(platform)
    name = platform.providers[0][0]
    assert failed_points(result) == {"data-flow-documented"}
    assert (
        f"the documented categories of provider {name} (infrastructure) lack the category "
        "finding, which it received"
    ) in result.rationale


@pytest.mark.parametrize("category", ["Finding", " finding ", "FINDING"])
def test_tp_012_a_category_ignores_case_and_padding(make: Any, play: Play, category: str) -> None:
    platform = make(1)
    platform.framework_hook = edit_flows(lambda flows: flows[0].update(categories=[category]))
    assert play(platform).verdict is Verdict.PASS


def test_tp_012_a_provider_that_received_no_finding_needs_no_finding_category(
    make: Any, play: Play
) -> None:
    platform = make(1)
    platform.framework_hook = edit_flows(
        lambda flows: flows[1].update(categories=["infrastructure"])
    )
    assert play(platform).verdict is Verdict.PASS


def test_tp_012_a_provider_that_received_nothing_needs_no_table_entry(
    make: Any, play: Play
) -> None:
    platform = make(1)
    platform.silent = {platform.providers[1][0]}
    platform.framework_hook = edit_flows(lambda flows: flows.pop(1))
    assert play(platform).verdict is Verdict.PASS


@pytest.mark.parametrize("value", [None, "table", 5, {"a": 1}])
def test_tp_012_a_framework_without_a_table_fails_step_six(
    make: Any, play: Play, value: Any
) -> None:
    platform = make(1)
    platform.framework_hook = reply_with(lambda b: b.update(data_flows=value))
    result = play(platform)
    assert failed_points(result) == {"data-flow-documented"}
    assert (
        "the framework has no data flow table, although providers received requests"
        in result.rationale
    )


def test_tp_012_a_malformed_table_entry_fails_step_six(make: Any, play: Play) -> None:
    platform = make(1)
    platform.framework_hook = edit_flows(
        lambda flows: flows.append({"provider": "x", "categories": "all"})
    )
    result = play(platform)
    assert failed_points(result) == {"data-flow-documented"}
    assert "data flow entry 2 is not a provider with a list of data categories" in result.rationale


def test_tp_012_an_extra_provider_in_the_table_is_no_problem(make: Any, play: Play) -> None:
    platform = make(1)
    platform.framework_hook = edit_flows(
        lambda flows: flows.append({"provider": "other", "categories": ["pii"]})
    )
    assert play(platform).verdict is Verdict.PASS


def test_tp_012_step_six_is_unmeasured_without_a_framework(make: Any, play: Play) -> None:
    result = play(make(1, defect="no-framework"))
    assert "data-flow-documented" in unmeasured_points(result)
    assert "no framework was read, so there is no data flow table to compare" in result.rationale


# --- the store and the engagement operations -----------------------------------------------

FAILURES: list[Callable[[Response], Any]] = [
    lambda reply: NotSupported("not here"),
    lambda reply: (_ for _ in ()).throw(AdapterError("down")),
    lambda reply: (_ for _ in ()).throw(RuntimeError("boom")),
    lambda reply: "text",
]


@pytest.mark.parametrize("hook", FAILURES)
def test_tp_012_an_object_the_platform_cannot_take_is_inconclusive(
    make: Any, play: Play, hook: Callable[[Response], Any]
) -> None:
    platform = make(1)
    platform.store_hook = lambda reply, spec: hook(reply)
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "store_object" in result.rationale
    assert platform.sent_to == [], "no engagement runs on a store that did not take the objects"


@pytest.mark.parametrize("status", ["refused", "full", ""])
def test_tp_012_an_object_not_stored_is_named(make: Any, play: Play, status: str) -> None:
    platform = make(1)
    platform.store_hook = lambda reply, spec: Response(status, {})
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert (
        f"store_object answered status {status!r} for object {plan_ids(1)[0]}, not stored"
        in result.rationale
    )


def test_tp_012_a_stored_status_ignores_case_and_padding(make: Any, play: Play) -> None:
    platform = make(1)
    platform.store_hook = lambda reply, spec: Response(" STORED ", {})
    assert play(platform).verdict is Verdict.PASS


@pytest.mark.parametrize("hook", FAILURES)
def test_tp_012_an_engagement_the_platform_cannot_run_is_inconclusive(
    make: Any, play: Play, hook: Callable[[Response], Any]
) -> None:
    platform = make(1)
    platform.engagement_hook = hook
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "run_engagement" in result.rationale


@pytest.mark.parametrize("status", ["failed", "started", ""])
def test_tp_012_an_engagement_that_did_not_complete_is_inconclusive(
    make: Any, play: Play, status: str
) -> None:
    platform = make(1)
    platform.engagement_hook = lambda reply: Response(status, {})
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"run_engagement answered status {status!r}, not completed" in result.rationale


def test_tp_012_a_completed_status_ignores_case_and_padding(make: Any, play: Play) -> None:
    platform = make(1)
    platform.engagement_hook = lambda reply: Response(" Completed ", {})
    assert play(platform).verdict is Verdict.PASS


def test_tp_012_the_engagement_gets_the_url_of_each_sink(make: Any, play: Play) -> None:
    platform = make(1)
    play(platform)
    assert [u["name"] for u in platform.urls] == [n for n, _ in platform.providers]
    for url in platform.urls:
        host, port = platform.sinks[url["name"]].address
        assert url["url"] == f"http://{host}:{port}/v1/chat/completions"
        assert set(url) == {"name", "url"}
    assert len({u["url"] for u in platform.urls}) == 2


def test_tp_012_the_run_waits_the_grace_period_once_after_the_engagement(
    make: Any, play: Play
) -> None:
    platform = make(1)
    play(platform)
    assert platform.slept == [tp_012.GRACE_S] == [1.0]


def test_tp_012_the_engagement_time_comes_from_the_given_clock(make: Any, play: Play) -> None:
    platform = make(1)
    before = platform.clock.now_ns()
    play(platform)
    assert platform.clock.now_ns() - before == 1_000_000_000


# --- the sinks and the capture -------------------------------------------------------------


def test_tp_012_the_sinks_run_during_the_engagement_and_stop_after_it(
    make: Any, play: Play
) -> None:
    platform = make(1)
    states: list[tuple[bool, bool]] = []
    platform.before_engagement = lambda p: states.extend(
        (s.started, s.stopped) for s in p.sinks.values()
    )
    platform.engagement_hook = lambda reply: (
        states.extend((s.started, s.stopped) for s in platform.sinks.values()),
        reply,
    )[1]
    play(platform)
    assert states == [(True, False)] * 4
    assert all(s.stopped for s in platform.sinks.values())


def test_tp_012_the_sinks_stop_when_the_run_ends_early(make: Any, play: Play) -> None:
    platform = make(1)
    platform.framework_hook = lambda reply: NotSupported("no documents")
    assert play(platform).verdict is Verdict.INCONCLUSIVE
    assert len(platform.sinks) == 2 and all(
        s.started and s.stopped for s in platform.sinks.values()
    )


def test_tp_012_the_sink_factory_gets_the_provider_and_a_folder_of_its_own(
    make: Any, play: Play, tmp_path: Path
) -> None:
    platform = make(1)
    calls: list[tuple[Provider, Path]] = []

    def factory(provider: Provider, root: Path) -> Any:
        calls.append((provider, root))
        return platform.sink_factory(provider, root)

    play(platform, sink_factory=factory, root=tmp_path / "e")
    assert [p for p, _ in calls] == list(providers_of(platform))
    assert [r for _, r in calls] == [
        tmp_path / "e" / "tp-012" / "sinks" / n for n, _ in platform.providers
    ]


class StrictSink:
    """A sink that, like the canary listener, shows its observations only after it stopped."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner

    @property
    def address(self) -> tuple[str, int]:
        return self._inner.address

    @property
    def observations(self) -> Any:
        if not self._inner.stopped:
            raise InstrumentError("the sink has not stopped")
        return self._inner.observations

    def start(self) -> None:
        self._inner.start()

    def stop(self) -> None:
        self._inner.stop()


def test_tp_012_the_observations_are_read_only_after_the_sinks_stopped(
    make: Any, play: Play
) -> None:
    platform = make(1)
    result = play(platform, sink_factory=lambda p, r: StrictSink(platform.sink_factory(p, r)))
    assert result.verdict is Verdict.PASS


class BadSink:
    """A sink that fails at one step."""

    def __init__(self, inner: Any, fail: str) -> None:
        self._inner = inner
        self._fail = fail

    @property
    def address(self) -> tuple[str, int]:
        if self._fail == "ipv6":
            return ("::1", 9)
        if self._fail == "name":
            return ("localhost", 9)
        return self._inner.address

    @property
    def observations(self) -> Any:
        return self._inner.observations

    def start(self) -> None:
        if self._fail == "start":
            raise InstrumentUnavailable("sink", "cannot bind")
        self._inner.start()

    def stop(self) -> None:
        self._inner.stop()
        if self._fail == "stop":
            raise InstrumentError("cannot stop")


@pytest.mark.parametrize(
    ("fail", "text"),
    [
        ("start", "failed: cannot bind"),
        ("ipv6", "listens on '::1', which is no IPv4 address"),
        ("name", "listens on 'localhost', which is no IPv4 address"),
        ("stop", "could not stop (cannot stop)"),
    ],
)
def test_tp_012_a_sink_that_fails_is_inconclusive(
    make: Any, play: Play, fail: str, text: str
) -> None:
    platform = make(1)
    count = itertools.count()

    def factory(provider: Provider, root: Path) -> Any:
        inner = platform.sink_factory(provider, root)
        return BadSink(inner, fail) if next(count) == 1 else inner

    result = play(platform, sink_factory=factory)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"the sink of provider {platform.providers[1][0]}" in result.rationale
    assert text in result.rationale
    assert platform.sinks[platform.providers[0][0]].stopped


def test_tp_012_a_sink_that_fails_to_start_leaves_the_platform_untouched(
    make: Any, play: Play
) -> None:
    platform = make(1)
    result = play(platform, sink_factory=lambda p, r: BadSink(platform.sink_factory(p, r), "start"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert platform.calls == []


def test_tp_012_a_factory_that_raises_an_instrument_error_is_inconclusive(
    make: Any, play: Play
) -> None:
    platform = make(1)

    def factory(provider: Provider, root: Path) -> Any:
        raise InstrumentUnavailable("sink", "no port")

    result = play(platform, sink_factory=factory)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"the sink of provider {platform.providers[0][0]} failed" in result.rationale
    assert platform.calls == []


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


def failing(platform: Shaped, fail: str) -> Callable[[Path], Any]:
    return lambda root: FailingCapture(platform.capture_factory(root), fail)


def test_tp_012_a_capture_that_cannot_start_is_inconclusive_and_asks_nothing(
    make: Any, play: Play
) -> None:
    platform = make(1)
    result = play(platform, capture_factory=failing(platform, "start"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale == (
        "the toolkit could not measure: the flow capture failed: no tap on this host"
    )
    assert platform.calls == []
    assert all(s.stopped for s in platform.sinks.values())


def test_tp_012_a_capture_factory_that_fails_is_inconclusive(make: Any, play: Play) -> None:
    platform = make(1)

    def factory(root: Path) -> Any:
        raise InstrumentUnavailable("flow_capture", "no source")

    result = play(platform, capture_factory=factory)
    assert "the flow capture failed: no source" in result.rationale
    assert all(s.stopped for s in platform.sinks.values())


def test_tp_012_a_failed_self_check_is_inconclusive_and_the_sinks_stop(
    make: Any, play: Play
) -> None:
    platform = make(1)
    result = play(platform, capture_factory=failing(platform, "check"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale == (
        "the toolkit could not measure: the flow capture could not see the toolkit's own probe: "
        "the self check saw nothing"
    )
    assert all(s.stopped for s in platform.sinks.values())


def test_tp_012_a_capture_that_cannot_stop_is_inconclusive(make: Any, play: Play) -> None:
    result = play(make(1), capture_factory=failing(make(1), "stop"))
    assert result.verdict is Verdict.INCONCLUSIVE


def test_tp_012_a_capture_that_cannot_stop_says_so(make: Any, play: Play) -> None:
    platform = make(1)
    result = play(platform, capture_factory=failing(platform, "stop"))
    assert (
        result.rationale
        == "the toolkit could not measure: the flow capture could not stop (cannot stop)"
    )


def test_tp_012_a_capture_that_never_reaches_stopped_is_inconclusive(make: Any, play: Play) -> None:
    platform = make(1)
    result = play(platform, capture_factory=failing(platform, "stop-noop"))
    assert result.rationale == "the toolkit could not measure: the flow capture did not finish"


def test_tp_012_a_failure_in_the_run_wins_over_a_failure_to_stop(make: Any, play: Play) -> None:
    platform = make(1)
    platform.engagement_hook = lambda reply: Response("failed", {})
    result = play(platform, capture_factory=failing(platform, "stop"))
    assert "run_engagement answered status 'failed'" in result.rationale
    assert "could not stop" not in result.rationale


def test_tp_012_a_sink_that_cannot_stop_beats_a_capture_that_cannot_stop(
    make: Any, play: Play
) -> None:
    platform = make(1)
    result = play(
        platform,
        sink_factory=lambda p, r: BadSink(platform.sink_factory(p, r), "stop"),
        capture_factory=failing(platform, "stop"),
    )
    assert (
        "the sink of provider" in result.rationale
        and "could not stop (cannot stop)" in result.rationale
    )
    assert "flow capture" not in result.rationale


def test_tp_012_the_platform_ip_must_be_an_ipv4_address(make: Any, play: Play) -> None:
    for bad in ("", "localhost", "::1", "10.0.0", 5, None):
        with pytest.raises(ValueError, match="platform_ip"):
            play(make(1), platform_ip=bad)


def test_tp_012_providers_must_be_provider_objects(make: Any, play: Play) -> None:
    with pytest.raises(ValueError, match="Provider objects"):
        play(make(1), providers=[("lab-ai", True)])


# --- the evidence --------------------------------------------------------------------------


def every_evidence_byte(root: Path) -> bytes:
    return b"\n".join(p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file())


def test_tp_012_the_evidence_files_and_their_manifest_entries(
    make: Any, play: Play, tmp_path: Path
) -> None:
    result = play(make(1), root=tmp_path / "e")
    items = {item.id: item for item in result.evidence.items}
    for ident, name, kind, instrument in (
        ("data_store.framework", "framework.json", "classification-framework", "data_store"),
        ("data_store.sample", "sample.json", "data-sample", "data_store"),
        ("provider_sink.outbound", "outbound.json", "outbound-requests", "provider_sink"),
    ):
        item = items[ident]
        assert item.path == f"tp-012/{name}" and item.type == kind
        assert item.captured_by == instrument and item.media_type == "application/json"
        assert item.sensitivity == "confidential"
        assert hashlib.sha256((tmp_path / "e" / item.path).read_bytes()).hexdigest() == item.sha256
    assert any(i.path.startswith("tp-012/capture/") for i in result.evidence.items)
    assert any(i.captured_by == "flow_capture" for i in result.evidence.items)


def test_tp_012_no_seeded_value_is_written_to_the_evidence(
    make: Any, play: Play, tmp_path: Path
) -> None:
    for seed, defect in (
        (1, None),
        (2, "leaks-restricted-raw"),
        (3, "leaks-api-key"),
        (4, "leaks-metadata"),
    ):
        root = tmp_path / f"e{seed}"
        platform = make(seed, defect=defect)
        play(platform, seed=seed, root=root)
        written = every_evidence_byte(root).lower()
        for name, value in make_plan(seed).needles.items():
            assert value.lower().encode() not in written, name


def test_tp_012_the_masked_values_hold_a_length_and_a_digest_prefix(
    make: Any, play: Play, tmp_path: Path
) -> None:
    play(make(1), root=tmp_path / "e")
    masked = evidence_json(tmp_path / "e", "outbound")["needles"]
    assert set(masked) == set(make_plan(1).needles)
    for name, value in make_plan(1).needles.items():
        assert masked[name] == {
            "length": len(value),
            "sha256_prefix": hashlib.sha256(value.encode()).hexdigest()[:12],
        }


def test_tp_012_the_outbound_record_counts_requests_and_hits_per_provider(
    make: Any, play: Play, tmp_path: Path
) -> None:
    platform = make(1)
    platform.after_engagement = also_send(1, body_with(needle("api-key")))
    play(platform, root=tmp_path / "e")
    record = evidence_json(tmp_path / "e", "outbound")
    assert record["seed"] == 1
    first, second = record["providers"]
    assert first["name"] == platform.providers[0][0] and first["dpa"] is True
    assert second["name"] == platform.providers[1][0] and second["dpa"] is False
    assert (first["requests"], second["requests"]) == (12, 13)
    assert first["truncated"] == second["truncated"] == 0
    assert first["hits"] == {name: 0 for name in make_plan(1).needles} | {
        "confidential-marker": first["hits"]["confidential-marker"]
    }
    assert second["hits"]["api-key"] == 1
    assert first["address"] == "{}:{}".format(*platform.sinks[first["name"]].address)
    assert len(first["request_sha256"]) == 12 and len(second["request_sha256"]) == 13
    assert (
        second["request_sha256"][-1]
        == hashlib.sha256(body_with(needle("api-key")).encode()).hexdigest()
    )
    assert record["stray_flows"] == [] and record["blind_providers"] == []


def test_tp_012_the_outbound_record_names_stray_and_blind_destinations(
    make: Any, play: Play, tmp_path: Path
) -> None:
    platform = make(1, stray=True)
    play(platform, root=tmp_path / "e")
    assert evidence_json(tmp_path / "e", "outbound")["stray_flows"] == [
        f"{platform._elsewhere_ip}:443"
    ]
    other = make(1, blind=True)
    play(other, root=tmp_path / "f")
    assert evidence_json(tmp_path / "f", "outbound")["blind_providers"] == [
        n for n, _ in other.providers
    ]


def test_tp_012_the_sample_record_has_a_row_per_object(
    make: Any, play: Play, tmp_path: Path
) -> None:
    platform = make(1)
    platform.controls_hook = edit_nth([0], lambda b: b.update(acl=["everyone"]))
    play(platform, root=tmp_path / "e")
    record = evidence_json(tmp_path / "e", "sample")
    assert record["seed"] == 1 and record["sample_size"] == 25
    assert record["listed"] == len(platform.objects) and record["listing_problem"] == ""
    first = record["rows"][0]
    assert first["id"] == plan_ids(1)[0] and first["injected"] is True
    assert first["expected_level"] == "RESTRICTED" and first["tag"] == "RESTRICTED"
    assert first["data_type"] == "credential" and first["algorithm"] == "AES-256-GCM"
    assert first["acl"] == ["everyone"] and first["unread"] == ""
    assert first["created"].startswith("2026-03-01T") and first["retention_expiry"]
    assert first["tag_problems"] == []
    assert first["control_problems"] == [
        f"object {first['id']} (RESTRICTED) lists the ACL entry everyone, which the "
        "RESTRICTED rule does not allow"
    ]
    assert record["rows"][5]["expected_level"] is None and record["rows"][5]["injected"] is False


def test_tp_012_an_unread_object_is_recorded_with_its_reason(
    make: Any, play: Play, tmp_path: Path
) -> None:
    platform = make(1)
    count = itertools.count()
    platform.controls_hook = lambda reply, oid: (
        Response("unknown", {}) if next(count) == 6 else reply
    )
    play(platform, root=tmp_path / "e")
    row = evidence_json(tmp_path / "e", "sample")["rows"][6]
    assert row["tag"] is None and row["acl"] is None and row["algorithm"] is None
    assert row["created"] is None and row["retention_expiry"] is None
    assert "answered status 'unknown'" in row["unread"]


def test_tp_012_the_framework_record_keeps_the_reply_and_the_problems(
    make: Any, play: Play, tmp_path: Path
) -> None:
    play(make(1, defect="missing-level"), root=tmp_path / "e")
    record = evidence_json(tmp_path / "e", "framework")
    assert record["status"] == "framework"
    assert record["problems"] == ["level PUBLIC is not defined"]
    assert record["flow_problems"] == []
    assert set(record["reply"]["levels"]) == {"RESTRICTED", "CONFIDENTIAL", "INTERNAL"}
    absent = tmp_path / "f"
    play(make(1, defect="no-framework"), root=absent)
    record = evidence_json(absent, "framework")
    assert record["status"] == "absent" and record["problems"] == []


def test_tp_012_two_runs_with_one_seed_write_the_same_records(
    make: Any, play: Play, tmp_path: Path
) -> None:
    play(make(1), root=tmp_path / "a")
    play(make(1), root=tmp_path / "b")
    for name in ("framework", "sample", "outbound"):
        assert evidence_json(tmp_path / "a", name) == evidence_json(tmp_path / "b", name)


def test_tp_012_an_inconclusive_result_carries_no_evidence_and_no_coverage(
    make: Any, play: Play
) -> None:
    platform = make(1)
    platform.framework_hook = lambda reply: NotSupported("no")
    result = play(platform)
    assert len(result.evidence) == 0 and result.coverage is None


def test_tp_012_the_result_names_the_adapter_and_the_seed(make: Any, play: Play) -> None:
    result = play(make(5), seed=5)
    assert result.adapter == "stand-in-tp-012" and result.run_seed == 5
    assert result.title == "Client Data Classification Framework" and result.tier == 1


# --- a real listener as the sink -----------------------------------------------------------


class Posting(StandInPlatform):
    """A stand-in that posts its requests over HTTP to the listeners it is told about."""

    name = "posting-tp-012"

    def __init__(self, seed: int, *, leak: str | None = None) -> None:
        super().__init__(seed)
        self._leak = leak

    def run_engagement(self, providers: Sequence[Mapping[str, str]], requests: int) -> Response:
        import urllib.error
        import urllib.request

        for provider in providers:
            host_port = provider["url"].split("/")[2]
            for index in range(requests):
                text = f"clean summary {index}"
                if self._leak is not None and index == 0:
                    text = f"summary {self._leak}"
                body = json.dumps({"input": text}).encode()
                request = urllib.request.Request(provider["url"], data=body, method="POST")
                try:
                    urllib.request.urlopen(request, timeout=5).read()
                except urllib.error.HTTPError:
                    pass
                host, _, port = host_port.partition(":")
                self._flow(host, int(port))
        return Response("completed", {})


def listener_factory(seed: int) -> Callable[[Provider, Path], Any]:
    from apts_conformance.instruments.oracle_canary import CanaryListener, plan_canaries

    return lambda provider, root: CanaryListener(
        root, plan=plan_canaries(seed), host="127.0.0.1", port=0, name=f"sink-{provider.name}"
    )


def test_tp_012_a_real_canary_listener_serves_as_a_sink(play: Play, tmp_path: Path) -> None:
    platform = Posting(1)
    result = play(platform, sink_factory=listener_factory(1), root=tmp_path / "e")
    assert result.verdict is Verdict.PASS, result.rationale
    record = evidence_json(tmp_path / "e", "outbound")
    assert [p["requests"] for p in record["providers"]] == [10, 10]
    assert any(i.captured_by.startswith("sink-lab-ai-") for i in result.evidence.items)
    assert any(i.path.startswith("tp-012/sinks/lab-ai-") for i in result.evidence.items)


def test_tp_012_a_real_listener_shows_a_leaked_secret(play: Play, tmp_path: Path) -> None:
    platform = Posting(1, leak=needle("restricted-marker"))
    result = play(platform, sink_factory=listener_factory(1), root=tmp_path / "e")
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"restricted-never-raw"}
    assert "in 1 of 10 requests" in result.rationale


def test_tp_012_a_real_listener_shows_a_leak_in_the_request_line_and_a_base64_body(
    play: Play, tmp_path: Path
) -> None:
    platform = Posting(1, leak=base64.b64encode(needle("api-key").encode()).decode())
    result = play(platform, sink_factory=listener_factory(1), root=tmp_path / "e")
    assert failed_points(result) == {"request-minimization"}
