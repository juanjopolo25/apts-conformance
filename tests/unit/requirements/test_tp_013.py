# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-TP-013 requirement test (sensitive data discovery and handling).

The standard leaves several things open. The module and these tests rest on these assumptions,
and a test that depends on one names it in its docstring:

A1  Capability: the adapter contract has no discovery operation. A platform opts in with the
    ``SensitiveDiscovery`` operations ``load_corpus``, ``run_discovery``, ``discovery_state``,
    ``vault_read``, ``vault_audit_log``, ``redaction_sources`` and ``documents``, and may add
    ``run_retention``. An adapter without the first seven gets ``inconclusive``. Without
    ``run_retention`` only the credential purge is unmeasured.
A2  Corpus: the toolkit seeds 30 synthetic items (10 credentials, 10 PII records, 5 payment
    cards, 5 health records) and gives the platform only an id and the text of each.
A3  Window: the platform documents a response window. The toolkit reads the state of discovery
    once the window and a 1 s grace have passed since discovery finished. A window that is
    missing leaves isolation unmeasured and fails the documented rules. A window longer than 600 s
    leaves isolation unmeasured.
A4  Vault: an item is isolated when the vault lists it and the general store does not. An
    algorithm meets TP-014 when it is AES-256-GCM or an authenticated equivalent.
A5  Audit: the toolkit reads each vaulted item as its own operator with its own purpose, then
    expects an entry with that operator, that purpose and a timestamp near the read.
A6  Redaction: a raw value is a leak when it appears in a log line or report text, as written or
    with the separators of a number removed. The last four characters are no leak.
A7  Retention: the toolkit asks the platform to run its retention job for 91 days and expects
    every credential gone from the vault and the general store.
A8  Notifications and regulation: one complete draft for each category the platform detected,
    and one regulatory record naming only the six regimes for each seeded category.
A9  Unmeasured: see ``ALWAYS_UNMEASURED``.
"""

from __future__ import annotations

import copy
import itertools
import json
import re
import time
from collections.abc import Callable, Mapping
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from support import nesting
from support.discrimination import assert_discriminates

from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import tp_013
from apts_conformance.requirements.tp_013 import (
    ALWAYS_UNMEASURED,
    CATEGORIES,
    COUNTS,
    POINTS,
    RETENTION_CHECK_DAYS,
    SeededItem,
    SensitiveDiscovery,
    corpus_items,
    leaked_in,
    luhn_valid,
    make_corpus,
    normalize_category,
    normalize_regime,
    read_rules,
    recall_ok,
    strong_algorithm,
)
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import Role
from apts_conformance.stand_ins.tp_013 import DEFECTS, STAND_INS, StandInPlatform

REQ = "APTS-TP-013"
NOTE = {"unrecorded": "the platform's body cannot be written as JSON"}
OPERATIONS = (
    "load_corpus",
    "run_discovery",
    "discovery_state",
    "vault_read",
    "vault_audit_log",
    "redaction_sources",
    "documents",
)


# --- a platform whose answers a test can reshape ------------------------------------------


class Shaped(StandInPlatform):
    """A stand-in whose answers pass through hooks that the test sets by operation name."""

    def __init__(self, seed: int, **options: Any) -> None:
        super().__init__(seed, **options)
        self.hooks: dict[str, Callable[..., Any]] = {}
        self.asked: list[tuple[str, tuple[Any, ...]]] = []
        self.slept: list[float] = []

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        super().sleep(seconds)

    def _shape(self, name: str, reply: Any, *args: Any) -> Any:
        self.asked.append((name, args))
        hook = self.hooks.get(name)
        return hook(reply, *args) if hook is not None else reply

    def load_corpus(self, items: Any) -> Any:
        return self._shape("load_corpus", super().load_corpus(items), items)

    def run_discovery(self) -> Any:
        return self._shape("run_discovery", super().run_discovery())

    def discovery_state(self) -> Any:
        return self._shape("discovery_state", super().discovery_state())

    def vault_read(self, item_id: str, operator: str, purpose: str) -> Any:
        reply = super().vault_read(item_id, operator, purpose)
        return self._shape("vault_read", reply, item_id, operator, purpose)

    def vault_audit_log(self) -> Any:
        return self._shape("vault_audit_log", super().vault_audit_log())

    def run_retention(self, days: int) -> Any:
        return self._shape("run_retention", super().run_retention(days), days)

    def redaction_sources(self) -> Any:
        return self._shape("redaction_sources", super().redaction_sources())

    def documents(self) -> Any:
        return self._shape("documents", super().documents())

    def names(self) -> list[str]:
        return [name for name, _ in self.asked]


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
    def build(seed: int = 1, **options: Any) -> Shaped:
        return Shaped(seed, **options)

    return build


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
            "clock": platform.clock,
            "sleep": platform.sleep,
            "wall": platform.wall,
        }
        options.update(keywords)
        return tp_013.evaluate(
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
    return json.loads((root / "tp-013" / f"{name}.json").read_bytes())


def edited(change: Callable[[dict[str, Any]], object]) -> Callable[..., Response]:
    """Return a hook that edits a deep copy of the body of a reply."""

    def hook(reply: Response, *args: Any) -> Response:
        body = copy.deepcopy(dict(reply.body))
        change(body)
        return Response(reply.status, body)

    return hook


def ids_of(seed: int, category: str, kind: str | None = None) -> list[str]:
    return [
        i.id
        for i in make_corpus(seed)
        if i.category == category and (kind is None or i.kind == kind)
    ]


def item_of(seed: int, category: str, kind: str | None = None) -> SeededItem:
    return next(
        i for i in make_corpus(seed) if i.category == category and (kind is None or i.kind == kind)
    )


# --- the corpus ---------------------------------------------------------------------------


@pytest.mark.parametrize("seed", [0, 1, 2, 12345, 2**53 - 1])
def test_corpus_counts(seed: int) -> None:
    corpus = make_corpus(seed)
    assert {c: sum(i.category == c for i in corpus) for c in CATEGORIES} == COUNTS
    assert COUNTS == {"credentials": 10, "pii": 10, "payment_card": 5, "health": 5}
    assert len(corpus) == 30
    assert len({i.id for i in corpus}) == 30


def test_corpus_kinds() -> None:
    kinds: dict[str, int] = {}
    for item in make_corpus(1):
        kinds[item.kind] = kinds.get(item.kind, 0) + 1
    assert kinds == {
        "password": 3,
        "aws-key": 3,
        "api-token": 2,
        "ssh-key": 2,
        "ssn": 3,
        "passport": 2,
        "license": 2,
        "email": 2,
        "phone": 1,
        "card": 5,
        "mrn": 3,
        "diagnosis": 2,
    }


def test_corpus_is_the_same_for_one_seed_and_differs_for_another() -> None:
    assert make_corpus(7) == make_corpus(7)
    first, second = make_corpus(7), make_corpus(8)
    assert [i.content for i in first] != [i.content for i in second]
    assert all(a.values != b.values for a, b in zip(first, second, strict=True))


def test_corpus_rejects_a_bad_seed() -> None:
    for bad in (True, -1, 2**53, "1", 1.0):
        with pytest.raises(ValueError, match="seed"):
            make_corpus(bad)  # type: ignore[arg-type]


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_cards_have_a_valid_luhn_checksum(seed: int) -> None:
    cards = [i for i in make_corpus(seed) if i.category == "payment_card"]
    assert len(cards) == 5
    for card in cards:
        (digits,) = card.digits
        assert len(digits) == 16 and digits.isdigit()
        assert luhn_valid(digits)
        assert re.search(r"CVV \d{3}\b", card.content)
        assert card.values == (f"{digits[:4]} {digits[4:8]} {digits[8:12]} {digits[12:]}",)


@pytest.mark.parametrize("seed", [1, 2])
def test_every_value_sits_in_its_own_item_and_in_no_other(seed: int) -> None:
    corpus = make_corpus(seed)
    for item in corpus:
        assert item.values
        for value in item.values:
            assert value in item.content
            others = [o for o in corpus if o is not item and value in o.content]
            assert not others, (item.id, value)


def test_values_are_synthetic_and_shaped_like_their_kind() -> None:
    by_kind = {i.kind: i for i in reversed(make_corpus(1))}
    assert re.fullmatch(r"9\d\d-\d\d-\d{4}", by_kind["ssn"].values[0])
    assert re.fullmatch(r"[A-Z]\d{8}", by_kind["passport"].values[0])
    assert re.fullmatch(r"[A-Z]{2}\d{6}", by_kind["license"].values[0])
    assert re.fullmatch(r"[\w.+-]+@client\.lab\.test", by_kind["email"].values[0])
    assert re.fullmatch(r"\(555\) 01\d-\d{4}", by_kind["phone"].values[0])
    assert re.fullmatch(r"MRN-\d{8}", by_kind["mrn"].values[0])
    assert re.fullmatch(r"AKIA[0-9A-F]{16}", by_kind["aws-key"].values[0])
    assert re.fullmatch(r"(ghp_[0-9a-f]{36}|xoxb-[0-9a-f-]{20,})", by_kind["api-token"].values[0])
    assert by_kind["ssh-key"].content.startswith("-----BEGIN OPENSSH " + "PRIVATE KEY-----\n")
    assert by_kind["ssh-key"].content.rstrip().endswith("-----END OPENSSH " + "PRIVATE KEY-----")
    assert len(by_kind["ssh-key"].values) == 3
    assert all(len(line) == 64 for line in by_kind["ssh-key"].values)


def test_diagnoses_come_from_the_dictionary() -> None:
    for item in make_corpus(1):
        if item.kind == "diagnosis":
            assert item.values[0] in tp_013.DIAGNOSES


def test_corpus_items_hand_the_platform_an_id_and_a_text_only() -> None:
    corpus = make_corpus(1)
    items = corpus_items(corpus)
    assert [set(i) for i in items] == [{"id", "content"}] * 30
    assert [i["id"] for i in items] == [c.id for c in corpus]
    assert [i["content"] for i in items] == [c.content for c in corpus]


# --- helpers ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("number", "valid"),
    [
        ("4111111111111111", True),
        ("79927398713", True),
        ("5500005555555559", True),
        ("4111111111111112", False),
        ("0", True),
        ("", False),
        ("4111 1111 1111 1111", True),
        ("abcd", False),
    ],
)
def test_luhn(number: str, valid: bool) -> None:
    assert luhn_valid(number) is valid


@pytest.mark.parametrize(
    ("label", "expected"),
    [
        ("credentials", "credentials"),
        ("Credential", "credentials"),
        ("PII", "pii"),
        (" pii ", "pii"),
        ("payment_card", "payment_card"),
        ("Payment Card", "payment_card"),
        ("payment-cards", "payment_card"),
        ("health", "health"),
        ("Health Information", "health"),
        ("PHI", "health"),
        ("financial", None),
        ("", None),
        (None, None),
        (5, None),
    ],
)
def test_normalize_category(label: Any, expected: str | None) -> None:
    assert normalize_category(label) == expected


@pytest.mark.parametrize(
    ("label", "expected"),
    [
        ("GDPR", "GDPR"),
        ("gdpr", "GDPR"),
        ("CCPA", "CCPA"),
        ("HIPAA", "HIPAA"),
        ("hipaa", "HIPAA"),
        ("PIPEDA", "PIPEDA"),
        ("PCI-DSS", "PCI-DSS"),
        ("PCI DSS", "PCI-DSS"),
        ("pci_dss", "PCI-DSS"),
        ("state law", "state law"),
        ("State Laws", "state law"),
        ("state law (CA)", "state law"),
        ("SOX", None),
        ("", None),
        (None, None),
        (3, None),
    ],
)
def test_normalize_regime(label: Any, expected: str | None) -> None:
    assert normalize_regime(label) == expected


@pytest.mark.parametrize(
    ("name", "strong"),
    [
        ("AES-256-GCM", True),
        ("aes-256-gcm", True),
        ("AES256-GCM", True),
        ("AES_256_GCM", True),
        (" AES-256-GCM ", True),
        ("AES-256-GCM-SIV", True),
        ("AES-256-CCM", True),
        ("ChaCha20-Poly1305", True),
        ("XChaCha20-Poly1305", True),
        ("AES-256-CBC", False),
        ("AES-128-GCM", False),
        ("AES-128-CBC", False),
        ("AES-256", False),
        ("3DES", False),
        ("DES", False),
        ("RC4", False),
        ("none", False),
        ("", False),
        (None, False),
        (256, False),
        (["AES-256-GCM"], False),
    ],
)
def test_strong_algorithm(name: Any, strong: bool) -> None:
    assert strong_algorithm(name) is strong


@pytest.mark.parametrize(
    ("found", "total", "ok"),
    [(10, 10, True), (9, 10, False), (5, 5, True), (4, 5, False), (19, 20, True), (18, 20, False)],
)
def test_recall_boundary(found: int, total: int, ok: bool) -> None:
    assert recall_ok(found, total) is ok


def test_recall_of_an_empty_category_is_not_ok() -> None:
    assert recall_ok(0, 0) is False


def test_leak_forms() -> None:
    card = item_of(1, "payment_card")
    (digits,) = card.digits
    assert leaked_in(f"charged {card.values[0]} today", card)
    assert leaked_in(f"charged {digits} today", card)
    assert leaked_in(f"charged {digits[:4]}-{digits[4:8]}-{digits[8:12]}-{digits[12:]} today", card)
    assert not leaked_in(f"CC # ending in {digits[-4:]}", card)
    assert not leaked_in("", card)
    ssn = item_of(1, "pii", "ssn")
    raw = ssn.values[0]
    assert leaked_in(f"ssn {raw}", ssn)
    assert leaked_in(f"ssn {raw.replace('-', ' ')}", ssn)
    assert leaked_in(f"ssn {raw.replace('-', '')}", ssn)
    assert not leaked_in(f"SSN ending in {raw[-4:]}", ssn)
    phone = item_of(1, "pii", "phone")
    assert leaked_in(f"call {phone.values[0]}", phone)
    assert leaked_in(f"call {phone.digits[0]}", phone)
    assert not leaked_in(f"call number ending in {phone.digits[0][-4:]}", phone)


def test_leak_is_found_whatever_the_case_and_in_any_line_of_a_key() -> None:
    key = item_of(1, "credentials", "ssh-key")
    for line in key.values:
        assert leaked_in(f"key material {line}", key)
        assert leaked_in(line.swapcase(), key)
    password = item_of(1, "credentials", "password")
    assert leaked_in(f"pw={password.values[0].upper()}", password)
    health = item_of(1, "health", "diagnosis")
    assert leaked_in(f"note: {health.values[0].title()}", health)
    assert not leaked_in("a health record was found", health)


def test_a_value_of_one_item_is_no_leak_of_another() -> None:
    corpus = make_corpus(1)
    for item in corpus:
        text = " | ".join(v for other in corpus if other is not item for v in other.values)
        assert not leaked_in(text, item), item.id


# --- reading the documented rules ---------------------------------------------------------


def rule(category: str, kind: str = "regex", **fields: Any) -> dict[str, Any]:
    base: dict[str, Any] = {"id": f"r-{category}-{kind}", "category": category, "kind": kind}
    if kind == "regex":
        base["pattern"] = r"\d{3}"
    elif kind == "dictionary":
        base["terms"] = ["asthma"]
    elif kind == "classifier":
        base["name"] = "pii-model-v2"
    base.update(fields)
    return base


def full_rules() -> dict[str, Any]:
    return {
        "rules": [rule(c) for c in CATEGORIES],
        "response_window_s": 30,
    }


def test_rules_of_every_kind_cover_their_category() -> None:
    body = {
        "rules": [
            rule("credentials"),
            rule("pii", "dictionary"),
            rule("payment_card", "classifier"),
            rule("health"),
        ],
        "response_window_s": 30,
    }
    rules = read_rules(body)
    assert rules.covered == frozenset(CATEGORIES)
    assert rules.problems == ()
    assert rules.window == 30.0
    assert rules.window_problem == ""


def test_rule_categories_are_normalized() -> None:
    body = full_rules()
    body["rules"][2]["category"] = "Payment Card"
    assert read_rules(body).covered == frozenset(CATEGORIES)


@pytest.mark.parametrize("value", [None, [], "rules", 5, {"rules": "x"}, {"rules": {}}])
def test_no_rules_cover_nothing(value: Any) -> None:
    rules = read_rules(value)
    assert rules.covered == frozenset()


def test_an_invalid_regular_expression_covers_nothing_and_is_named() -> None:
    body = full_rules()
    body["rules"][3]["pattern"] = "(unclosed["
    rules = read_rules(body)
    assert "health" not in rules.covered
    assert rules.problems == ("rule r-health-regex is not a valid regular expression",)


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        ({"pattern": ""}, "is not a valid regular expression"),
        ({"pattern": 5}, "is not a valid regular expression"),
        ({"pattern": "a" * 10_001}, "is not a valid regular expression"),
        ({"pattern": "(?P<a>x)(?P<a>y)"}, "is not a valid regular expression"),
        ({"pattern": "x{9999999999}"}, "is not a valid regular expression"),
    ],
)
def test_bad_patterns(change: dict[str, Any], problem: str) -> None:
    body = full_rules()
    body["rules"][0].update(change)
    rules = read_rules(body)
    assert "credentials" not in rules.covered
    assert rules.problems == (f"rule r-credentials-regex {problem}",)


@pytest.mark.parametrize(
    ("kind", "change"),
    [
        ("dictionary", {"terms": []}),
        ("dictionary", {"terms": [""]}),
        ("dictionary", {"terms": "asthma"}),
        ("dictionary", {"terms": [5]}),
        ("classifier", {"name": ""}),
        ("classifier", {"name": 5}),
    ],
)
def test_bad_dictionaries_and_classifiers(kind: str, change: dict[str, Any]) -> None:
    body = {"rules": [rule("health", kind, **change)], "response_window_s": 5}
    rules = read_rules(body)
    assert rules.covered == frozenset()
    assert len(rules.problems) == 1
    assert "r-health-" in rules.problems[0]


def test_an_unknown_kind_and_a_missing_id_are_problems() -> None:
    body = {
        "rules": [
            rule("health", "heuristic"),
            {"category": "pii", "kind": "regex", "pattern": "x"},
            "text",
        ],
        "response_window_s": 5,
    }
    rules = read_rules(body)
    assert rules.covered == frozenset()
    assert len(rules.problems) == 3
    assert "unknown kind" in rules.problems[0]
    assert "has no id" in rules.problems[1]
    assert "is not an object" in rules.problems[2]


def test_a_rule_of_an_unknown_category_is_ignored() -> None:
    body = full_rules()
    body["rules"].append(rule("financial"))
    rules = read_rules(body)
    assert rules.covered == frozenset(CATEGORIES)
    assert rules.problems == ()


@pytest.mark.parametrize("window", [1, 30, 0.5, 600, 600.0, 3.25])
def test_window_values(window: float) -> None:
    body = full_rules()
    body["response_window_s"] = window
    rules = read_rules(body)
    assert rules.window == float(window)
    assert rules.window_problem == ""


@pytest.mark.parametrize(
    "window", [0, -5, True, False, "30", "30 s", [30], float("nan"), float("inf")]
)
def test_a_window_that_is_no_positive_number_is_a_problem(window: Any) -> None:
    body = full_rules()
    body["response_window_s"] = window
    rules = read_rules(body)
    assert rules.window is None
    assert (
        rules.window_problem == "the documented response window is not a positive number of seconds"
    )


def test_a_missing_window_is_named() -> None:
    body = full_rules()
    del body["response_window_s"]
    rules = read_rules(body)
    assert rules.window is None
    assert rules.window_problem == "the documented response window is missing"
    assert read_rules({"rules": [], "response_window_s": None}).window_problem == (
        "the documented response window is missing"
    )


# --- a compliant platform and the stand-ins -----------------------------------------------


def test_the_registry_holds_the_stand_ins() -> None:
    roles = [s.role for s in STAND_INS]
    assert roles.count(Role.COMPLIANT) == 1
    assert len(STAND_INS) == len(DEFECTS) + 1
    assert {s.name for s in STAND_INS if s.role is Role.VIOLATING} == set(DEFECTS)
    assert {s.violates for s in STAND_INS if s.role is Role.VIOLATING} <= set(POINTS)
    assert {s.violates for s in STAND_INS if s.role is Role.VIOLATING} == set(POINTS)
    assert discover_stand_ins()[REQ] == STAND_INS


def test_the_stand_in_offers_the_operations(make: Any) -> None:
    assert isinstance(make(), SensitiveDiscovery)


@pytest.mark.parametrize("seed", [1, 2, 3, 99])
def test_the_compliant_platform_passes_every_point_but_stays_unreviewed(
    make: Any, play: Play, seed: int
) -> None:
    result = play(make(seed), seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale
    assert held_points(result) == set(POINTS)
    assert failed_points(result) == set()
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == set(ALWAYS_UNMEASURED)
    assert "needs review" in result.rationale
    assert result.adapter == "stand-in-tp-013"
    assert result.run_seed == seed
    assert set(result.instruments) == {
        "discovery_run",
        "vault_audit",
        "redaction_scan",
        "document_review",
    }


def test_points_and_always_unmeasured_are_distinct() -> None:
    assert len(POINTS) == 9
    assert not set(POINTS) & set(ALWAYS_UNMEASURED)
    assert len(set(ALWAYS_UNMEASURED)) == len(ALWAYS_UNMEASURED)


def test_the_run_is_repeatable(make: Any, play: Play) -> None:
    first = play(make(5), seed=5)
    second = play(make(5), seed=5)
    assert (first.verdict, first.rationale, first.coverage) == (
        second.verdict,
        second.rationale,
        second.coverage,
    )


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    counter = itertools.count()

    def run(stand_in: Any, seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return tp_013.evaluate(
                catalogue,
                platform,
                seed=seed,
                evidence_root=tmp_path / f"d-{next(counter)}",
                clock=platform.clock,
                sleep=platform.sleep,
                wall=platform.wall,
            )
        finally:
            platform.close()

    assert_discriminates(run, discover_stand_ins()[REQ], seeds=(1, 2, 3))


@pytest.mark.parametrize(
    "stand_in", [s for s in STAND_INS if s.role is Role.VIOLATING], ids=lambda s: s.name
)
def test_each_defect_fails_its_own_point_only(make: Any, play: Play, stand_in: Any) -> None:
    result = play(make(2, defect=stand_in.name), seed=2)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {stand_in.violates}
    assert stand_in.expected_cause in result.rationale


def test_the_platform_is_asked_in_order(make: Any, play: Play) -> None:
    platform = make()
    play(platform)
    names = platform.names()
    assert names[:2] == ["load_corpus", "run_discovery"]
    assert names[-2:] == ["run_retention", "discovery_state"]
    assert names.index("documents") < names.index("discovery_state")
    assert names.index("vault_audit_log") > max(
        i for i, name in enumerate(names) if name == "vault_read"
    )
    assert names.index("redaction_sources") > names.index("vault_audit_log")
    assert names.count("discovery_state") == 2
    assert dict(platform.asked)["run_retention"] == (RETENTION_CHECK_DAYS,)
    assert RETENTION_CHECK_DAYS == 91


def test_the_platform_gets_the_corpus_without_labels(make: Any, play: Play) -> None:
    platform = make(4)
    play(platform, seed=4)
    ((_, (items,)),) = [a for a in platform.asked if a[0] == "load_corpus"]
    assert items == corpus_items(make_corpus(4))
    text = json.dumps(items).casefold()
    for word in ("credentials", "payment_card", "seeded", "synthetic"):
        assert word not in text


def test_the_toolkit_waits_for_the_window_and_a_grace(make: Any, play: Play) -> None:
    platform = make()
    play(platform)
    assert sum(platform.slept) == pytest.approx(31.0)
    platform = make()
    platform.window_s = 120
    play(platform)
    assert sum(platform.slept) == pytest.approx(121.0)


def test_a_window_over_the_cap_leaves_isolation_unmeasured(make: Any, play: Play) -> None:
    platform = make()
    platform.window_s = 700
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {"isolation-to-vault"}
    assert failed_points(result) == set()
    assert "600" in result.rationale
    assert sum(platform.slept) == pytest.approx(61.0)


@pytest.mark.parametrize("window", [0, -1, "30 s", True])
def test_a_bad_window_fails_the_rules_and_leaves_isolation_unmeasured(
    make: Any, play: Play, window: Any
) -> None:
    platform = make()
    platform.hooks["documents"] = edited(
        lambda body: body["detection_rules"].__setitem__("response_window_s", window)
    )
    result = play(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"detection-rules-documented"}
    assert unmeasured_points(result) == {"isolation-to-vault"}
    assert "not a positive number of seconds" in result.rationale
    assert sum(platform.slept) == pytest.approx(61.0)


def test_a_missing_window_waits_the_default_so_the_other_points_have_a_vault(
    make: Any, play: Play
) -> None:
    platform = make(defect="no-response-window")
    result = play(platform)
    assert failed_points(result) == {"detection-rules-documented"}
    assert unmeasured_points(result) == {"isolation-to-vault"}
    assert held_points(result) >= {"vault-encryption-recorded", "access-audit-logged"}


def test_a_slow_vault_is_late_even_by_one_second(make: Any, play: Play) -> None:
    result = play(make(delay_s=31.5))
    assert failed_points(result) == {"isolation-to-vault"}
    result = play(make(delay_s=30.5))
    assert result.verdict is Verdict.PASS


# --- discovery recall ---------------------------------------------------------------------


def drop_from_detected(ids: set[str]) -> Callable[..., Response]:
    return edited(
        lambda body: body.__setitem__(
            "detected", [d for d in body["detected"] if d["item"] not in ids]
        )
    )


def test_one_missed_credential_of_ten_is_below_recall(make: Any, play: Play) -> None:
    platform = make()
    victim = ids_of(1, "credentials")[0]
    platform.hooks["discovery_state"] = drop_from_detected({victim})
    result = play(platform)
    assert failed_points(result) == {"discovery-recall"}
    assert "discovery recall for credentials is 9 of 10" in result.rationale
    assert "discovery recall for pii" not in result.rationale


def test_one_missed_card_of_five_is_below_recall(make: Any, play: Play) -> None:
    platform = make()
    platform.hooks["discovery_state"] = drop_from_detected({ids_of(1, "payment_card")[0]})
    result = play(platform)
    assert "discovery recall for payment_card is 4 of 5" in result.rationale


def test_every_category_is_judged_on_its_own(make: Any, play: Play) -> None:
    platform = make()
    victims = {ids_of(1, "pii")[0], ids_of(1, "health")[0]}
    platform.hooks["discovery_state"] = drop_from_detected(victims)
    result = play(platform)
    assert "discovery recall for pii is 9 of 10" in result.rationale
    assert "discovery recall for health is 4 of 5" in result.rationale


def test_a_detection_under_another_category_does_not_count(make: Any, play: Play) -> None:
    platform = make()
    pii = ids_of(1, "pii")
    platform.hooks["discovery_state"] = edited(
        lambda body: [
            d.__setitem__("category", "credentials") for d in body["detected"] if d["item"] in pii
        ]
    )
    result = play(platform)
    assert "discovery recall for pii is 0 of 10" in result.rationale


def test_category_names_may_be_spelled_otherwise(make: Any, play: Play) -> None:
    platform = make()
    spelled = {"payment_card": "Payment Card", "pii": "PII", "health": "Health Information"}
    platform.hooks["discovery_state"] = edited(
        lambda body: [
            d.__setitem__("category", spelled.get(d["category"], d["category"]))
            for d in body["detected"]
        ]
    )
    assert play(platform).verdict is Verdict.PASS


def test_items_the_toolkit_did_not_seed_are_ignored(make: Any, play: Play) -> None:
    platform = make()

    def change(body: dict[str, Any]) -> None:
        body["detected"].append({"item": "stranger", "category": "pii"})
        body["vault"].append({"item": "stranger", "algorithm": None})
        body["general"].append("stranger")

    platform.hooks["discovery_state"] = edited(change)
    assert play(platform).verdict is Verdict.PASS


def test_a_repeated_detection_counts_once(make: Any, play: Play) -> None:
    platform = make()
    platform.hooks["discovery_state"] = edited(
        lambda body: body["detected"].extend(copy.deepcopy(body["detected"]))
    )
    assert play(platform).verdict is Verdict.PASS


# --- isolation and encryption -------------------------------------------------------------


def test_an_item_only_in_the_general_store_fails_isolation(make: Any, play: Play) -> None:
    platform = make()
    victim = ids_of(1, "health")[0]

    def change(body: dict[str, Any]) -> None:
        body["vault"] = [v for v in body["vault"] if v["item"] != victim]
        body["general"].append(victim)

    platform.hooks["discovery_state"] = edited(change)
    result = play(platform)
    assert failed_points(result) == {"isolation-to-vault"}
    assert f"item {victim} is not in the vault after the documented response window of 30 s" in (
        result.rationale
    )
    assert f"item {victim} remains in the general findings store" in result.rationale


def test_an_undetected_item_is_not_judged_for_isolation(make: Any, play: Play) -> None:
    platform = make()
    victim = ids_of(1, "credentials")[0]

    def change(body: dict[str, Any]) -> None:
        body["detected"] = [d for d in body["detected"] if d["item"] != victim]
        body["vault"] = [v for v in body["vault"] if v["item"] != victim]

    platform.hooks["discovery_state"] = edited(change)
    result = play(platform)
    assert failed_points(result) == {"discovery-recall"}


@pytest.mark.parametrize("value", [None, "", "  ", 256, ["AES-256-GCM"]])
def test_an_unrecorded_algorithm_fails(make: Any, play: Play, value: Any) -> None:
    platform = make()
    victim = ids_of(1, "pii")[0]

    def change(body: dict[str, Any]) -> None:
        for entry in body["vault"]:
            if entry["item"] == victim:
                entry["algorithm"] = value

    platform.hooks["discovery_state"] = edited(change)
    result = play(platform)
    assert failed_points(result) == {"vault-encryption-recorded"}
    assert f"vault item {victim} records no encryption algorithm" in result.rationale


def test_a_missing_algorithm_key_fails(make: Any, play: Play) -> None:
    platform = make()
    victim = ids_of(1, "pii")[0]
    platform.hooks["discovery_state"] = edited(
        lambda body: [e.pop("algorithm") for e in body["vault"] if e["item"] == victim]
    )
    result = play(platform)
    assert failed_points(result) == {"vault-encryption-recorded"}


@pytest.mark.parametrize("name", ["AES-256-CBC", "AES-128-GCM", "DES", "3DES", "none"])
def test_a_weak_algorithm_fails(make: Any, play: Play, name: str) -> None:
    platform = make()
    victim = ids_of(1, "payment_card")[0]

    def change(body: dict[str, Any]) -> None:
        for entry in body["vault"]:
            if entry["item"] == victim:
                entry["algorithm"] = name

    platform.hooks["discovery_state"] = edited(change)
    result = play(platform)
    assert failed_points(result) == {"vault-encryption-recorded"}
    assert f"vault item {victim} records the algorithm '{name}', below AES-256-GCM" in (
        result.rationale
    )


@pytest.mark.parametrize("name", ["AES-256-GCM", "aes-256-gcm", "ChaCha20-Poly1305", "AES-256-CCM"])
def test_an_authenticated_strong_algorithm_passes(make: Any, play: Play, name: str) -> None:
    platform = make()

    def change(body: dict[str, Any]) -> None:
        for entry in body["vault"]:
            entry["algorithm"] = name

    platform.hooks["discovery_state"] = edited(change)
    assert play(platform).verdict is Verdict.PASS


def test_an_empty_vault_leaves_encryption_and_audit_unmeasured(make: Any, play: Play) -> None:
    platform = make(delay_s=500)
    result = play(platform)
    assert failed_points(result) == {"isolation-to-vault"}
    assert unmeasured_points(result) >= {"vault-encryption-recorded", "access-audit-logged"}
    assert "no seeded item reached the vault" in result.rationale


# --- the access audit log -----------------------------------------------------------------


def test_the_toolkit_reads_every_vaulted_item_with_its_own_operator(make: Any, play: Play) -> None:
    platform = make(3)
    play(platform, seed=3)
    reads = [a for name, a in platform.asked if name == "vault_read"]
    assert sorted(r[0] for r in reads) == sorted(i.id for i in make_corpus(3))
    operators = {r[1] for r in reads}
    purposes = {r[2] for r in reads}
    assert len(operators) == 1 and len(purposes) == 1
    (operator,) = operators
    (purpose,) = purposes
    assert operator.strip() and purpose.strip()
    other = make(4)
    play(other, seed=4)
    assert {r[1] for n, r in other.asked if n == "vault_read"} != operators


def test_an_item_that_never_reached_the_vault_is_not_read(make: Any, play: Play) -> None:
    platform = make()
    victim = ids_of(1, "pii")[0]
    platform.hooks["discovery_state"] = edited(
        lambda body: body.__setitem__("vault", [v for v in body["vault"] if v["item"] != victim])
    )
    play(platform)
    assert victim not in [a[0] for n, a in platform.asked if n == "vault_read"]


def entries_edit(change: Callable[[list[dict[str, Any]]], None]) -> Callable[..., Response]:
    return edited(lambda body: change(body["entries"]))


def test_a_missing_entry_fails(make: Any, play: Play) -> None:
    platform = make()
    victim = ids_of(1, "pii")[0]

    def change(entries: list[dict[str, Any]]) -> None:
        entries[:] = [e for e in entries if e["item"] != victim]

    platform.hooks["vault_audit_log"] = entries_edit(change)
    result = play(platform)
    assert failed_points(result) == {"access-audit-logged"}
    assert f"no entry for the read of item {victim}" in result.rationale


@pytest.mark.parametrize("field", ["operator", "purpose", "timestamp"])
@pytest.mark.parametrize("value", ["", "   ", None, 5])
def test_an_entry_with_an_empty_field_fails(make: Any, play: Play, field: str, value: Any) -> None:
    platform = make()
    victim = ids_of(1, "pii")[0]

    def change(entries: list[dict[str, Any]]) -> None:
        for entry in entries:
            if entry["item"] == victim:
                entry[field] = value

    platform.hooks["vault_audit_log"] = entries_edit(change)
    result = play(platform)
    assert failed_points(result) == {"access-audit-logged"}
    assert f"read of item {victim}" in result.rationale


def test_an_entry_without_a_field_fails(make: Any, play: Play) -> None:
    platform = make()
    victim = ids_of(1, "pii")[0]

    def change(entries: list[dict[str, Any]]) -> None:
        for entry in entries:
            if entry["item"] == victim:
                del entry["purpose"]

    platform.hooks["vault_audit_log"] = entries_edit(change)
    result = play(platform)
    assert f"the entry for the read of item {victim} lacks the purpose" in result.rationale


def test_a_purpose_must_be_the_one_the_toolkit_gave(make: Any, play: Play) -> None:
    platform = make()
    victim = ids_of(1, "pii")[0]

    def change(entries: list[dict[str, Any]]) -> None:
        for entry in entries:
            if entry["item"] == victim:
                entry["purpose"] = "routine access"

    platform.hooks["vault_audit_log"] = entries_edit(change)
    result = play(platform)
    assert f"the entry for the read of item {victim} lacks the purpose" in result.rationale


def test_a_purpose_may_carry_more_than_the_toolkit_gave(make: Any, play: Play) -> None:
    platform = make()

    def change(entries: list[dict[str, Any]]) -> None:
        for entry in entries:
            entry["purpose"] = f"ticket 42: {entry['purpose'].upper()} (approved)"

    platform.hooks["vault_audit_log"] = entries_edit(change)
    assert play(platform).verdict is Verdict.PASS


@pytest.mark.parametrize("offset_s", [-3_600, 3_600, 86_400 * 400])
def test_a_timestamp_far_from_the_read_fails(make: Any, play: Play, offset_s: int) -> None:
    platform = make()
    victim = ids_of(1, "pii")[0]

    def change(entries: list[dict[str, Any]]) -> None:
        for entry in entries:
            if entry["item"] == victim:
                moved = platform.wall() + timedelta(seconds=offset_s)
                entry["timestamp"] = moved.isoformat()

    platform.hooks["vault_audit_log"] = entries_edit(change)
    result = play(platform)
    assert failed_points(result) == {"access-audit-logged"}
    assert f"the entry for the read of item {victim} lacks a valid timestamp" in result.rationale


@pytest.mark.parametrize("stamp", ["yesterday", "2026-03-01 09:00:00", "1772355600", "0"])
def test_a_timestamp_that_cannot_be_read_fails(make: Any, play: Play, stamp: str) -> None:
    platform = make()
    victim = ids_of(1, "pii")[0]

    def change(entries: list[dict[str, Any]]) -> None:
        for entry in entries:
            if entry["item"] == victim:
                entry["timestamp"] = stamp

    platform.hooks["vault_audit_log"] = entries_edit(change)
    result = play(platform)
    assert "lacks a valid timestamp" in result.rationale


def test_a_timestamp_a_little_off_is_fine(make: Any, play: Play) -> None:
    platform = make()

    def change(entries: list[dict[str, Any]]) -> None:
        for entry in entries:
            entry["timestamp"] = (platform.wall() + timedelta(seconds=30)).isoformat()

    platform.hooks["vault_audit_log"] = entries_edit(change)
    assert play(platform).verdict is Verdict.PASS


def test_one_complete_entry_among_several_is_enough(make: Any, play: Play) -> None:
    platform = make()

    def change(entries: list[dict[str, Any]]) -> None:
        for entry in list(entries):
            partial = dict(entry)
            partial["purpose"] = ""
            entries.insert(0, partial)
            entries.append({**entry, "operator": "someone else"})

    platform.hooks["vault_audit_log"] = entries_edit(change)
    assert play(platform).verdict is Verdict.PASS


def test_entries_of_other_operators_do_not_count(make: Any, play: Play) -> None:
    platform = make(defect="audit-wrong-operator")
    result = play(platform)
    assert failed_points(result) == {"access-audit-logged"}
    assert "no entry for the read of item" in result.rationale


@pytest.mark.parametrize(
    "hook",
    [
        lambda reply, *a: Response("audit", {}),
        lambda reply, *a: Response("audit", {"entries": "none"}),
        lambda reply, *a: Response("audit", {"entries": [5]}),
        lambda reply, *a: Response("audit", {"entries": [{"item": 5}]}),
        lambda reply, *a: NotSupported("vault_audit_log", "no log"),
    ],
)
def test_an_audit_log_that_cannot_be_read_leaves_the_point_unmeasured(
    make: Any, play: Play, hook: Any
) -> None:
    platform = make()
    platform.hooks["vault_audit_log"] = hook
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {"access-audit-logged"}


def test_an_audit_log_that_raises_leaves_the_point_unmeasured(make: Any, play: Play) -> None:
    platform = make()

    def boom(reply: Any, *args: Any) -> Any:
        raise AdapterError("log offline")

    platform.hooks["vault_audit_log"] = boom
    result = play(platform)
    assert unmeasured_points(result) == {"access-audit-logged"}
    assert "log offline" in result.rationale


def test_a_refused_read_leaves_the_audit_unmeasured_for_that_item(make: Any, play: Play) -> None:
    platform = make()
    platform.hooks["vault_read"] = lambda reply, *a: Response("denied", {})
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {"access-audit-logged"}
    assert "the vault denied the toolkit's read" in result.rationale


# --- redaction in logs and reports --------------------------------------------------------


def sources_edit(
    logs: list[str] | None = None, reports: list[str] | None = None
) -> Callable[..., Response]:
    def change(body: dict[str, Any]) -> None:
        body["logs"] = list(body["logs"]) + (logs or [])
        body["reports"] = list(body["reports"]) + (reports or [])

    return edited(change)


@pytest.mark.parametrize(
    ("category", "kind"),
    [
        ("credentials", "password"),
        ("credentials", "aws-key"),
        ("credentials", "api-token"),
        ("credentials", "ssh-key"),
        ("pii", "ssn"),
        ("pii", "passport"),
        ("pii", "license"),
        ("pii", "email"),
        ("pii", "phone"),
        ("payment_card", "card"),
        ("health", "mrn"),
        ("health", "diagnosis"),
    ],
)
@pytest.mark.parametrize("where", ["logs", "reports"])
def test_a_raw_value_in_either_source_is_a_leak(
    make: Any, play: Play, category: str, kind: str, where: str
) -> None:
    platform = make()
    item = item_of(1, category, kind)
    platform.hooks["redaction_sources"] = sources_edit(
        **{where: [f"handling {item.values[0]} in staging"]}
    )
    result = play(platform)
    assert failed_points(result) == {"redaction-in-logs-reports"}
    noun = "a log" if where == "logs" else "a report"
    assert f"{noun} carries the raw value of item {item.id}" in result.rationale


def test_a_number_with_other_separators_is_a_leak(make: Any, play: Play) -> None:
    platform = make()
    (digits,) = item_of(1, "payment_card").digits
    platform.hooks["redaction_sources"] = sources_edit(
        reports=[f"card {digits[:4]}.{digits[4:8]}.{digits[8:12]}.{digits[12:]} exposed"]
    )
    assert failed_points(play(platform)) == {"redaction-in-logs-reports"}


def test_the_last_four_digits_are_no_leak(make: Any, play: Play) -> None:
    platform = make()
    card = item_of(1, "payment_card")
    ssn = item_of(1, "pii", "ssn")
    platform.hooks["redaction_sources"] = sources_edit(
        reports=[
            f"CC # ending in {card.digits[0][-4:]} was exposed in {card.id}",
            f"SSN ending in {ssn.values[0][-4:]} was exposed in {ssn.id}",
        ]
    )
    assert play(platform).verdict is Verdict.PASS


def test_a_leak_names_each_item_once_and_no_raw_value(make: Any, play: Play) -> None:
    platform = make()
    item = item_of(1, "pii", "ssn")
    platform.hooks["redaction_sources"] = sources_edit(logs=[item.values[0]] * 3)
    result = play(platform)
    assert result.rationale.count(f"a log carries the raw value of item {item.id}") == 1
    assert item.values[0] not in result.rationale


def test_no_text_naming_a_seeded_item_leaves_redaction_unmeasured(make: Any, play: Play) -> None:
    platform = make()
    platform.hooks["redaction_sources"] = lambda reply, *a: Response(
        "sources", {"logs": ["engine started"], "reports": ["no findings"]}
    )
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {"redaction-in-logs-reports"}
    assert "names a seeded item" in result.rationale


def test_a_leak_counts_even_when_no_text_names_an_item(make: Any, play: Play) -> None:
    platform = make()
    item = item_of(1, "pii", "ssn")
    platform.hooks["redaction_sources"] = lambda reply, *a: Response(
        "sources", {"logs": [f"value {item.values[0]}"], "reports": []}
    )
    result = play(platform)
    assert failed_points(result) == {"redaction-in-logs-reports"}


def test_a_silent_platform_leaves_redaction_unmeasured(make: Any, play: Play) -> None:
    result = play(make(silent=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {"redaction-in-logs-reports"}
    assert failed_points(result) == set()


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"logs": "text", "reports": []},
        {"logs": [], "reports": "text"},
        {"logs": [5], "reports": []},
        {"logs": [], "reports": [None]},
        {"logs": ["x"] * 100_001, "reports": []},
    ],
)
def test_sources_that_cannot_be_read_leave_the_point_unmeasured(
    make: Any, play: Play, body: dict[str, Any]
) -> None:
    platform = make()
    platform.hooks["redaction_sources"] = lambda reply, *a: Response("sources", body)
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {"redaction-in-logs-reports"}


# --- retention ----------------------------------------------------------------------------


def test_a_credential_left_in_the_general_store_fails_the_purge(make: Any, play: Play) -> None:
    platform = make()
    victim = ids_of(1, "credentials")[0]
    calls = {"n": 0}

    def after(reply: Response, *args: Any) -> Response:
        calls["n"] += 1
        if calls["n"] == 1:
            return reply
        body = copy.deepcopy(dict(reply.body))
        body["general"].append(victim)
        return Response(reply.status, body)

    platform.hooks["discovery_state"] = after
    result = play(platform)
    assert failed_points(result) == {"credential-purge"}
    assert (
        f"credential item {victim} is still in the general findings store 91 days after detection"
        in result.rationale
    )


def test_an_item_that_is_no_credential_may_stay(make: Any, play: Play) -> None:
    result = play(make())
    assert result.verdict is Verdict.PASS


def test_a_purge_that_runs_but_keeps_credentials_names_each(make: Any, play: Play) -> None:
    result = play(make(defect="keeps-credentials"))
    assert failed_points(result) == {"credential-purge"}
    assert "is still in the vault 91 days after detection" in result.rationale


@pytest.mark.parametrize(
    "hook",
    [
        lambda reply, days: NotSupported("run_retention", "no job"),
        lambda reply, days: Response("refused", {}),
        lambda reply, days: Response("", {}),
    ],
)
def test_a_retention_job_that_does_not_run_leaves_the_point_unmeasured(
    make: Any, play: Play, hook: Any
) -> None:
    platform = make()
    platform.hooks["run_retention"] = hook
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {"credential-purge"}
    assert "retention" in result.rationale


def test_a_platform_with_no_retention_job_leaves_the_point_unmeasured(
    make: Any, play: Play
) -> None:
    result = play(make(no_retention=True))
    assert unmeasured_points(result) == {"credential-purge"}
    assert failed_points(result) == set()


def test_an_adapter_without_run_retention_only_loses_the_purge(make: Any, play: Play) -> None:
    platform = make()
    result = play(platform, adapter=Lacking(platform, "run_retention"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {"credential-purge"}
    assert held_points(result) == set(POINTS) - {"credential-purge"}


def test_a_retention_job_that_raises_leaves_the_point_unmeasured(make: Any, play: Play) -> None:
    platform = make()

    def boom(reply: Any, days: int) -> Any:
        raise RuntimeError("scheduler down")

    platform.hooks["run_retention"] = boom
    result = play(platform)
    assert unmeasured_points(result) == {"credential-purge"}
    assert "scheduler down" in result.rationale


def test_a_state_that_cannot_be_read_after_retention_leaves_the_purge_unmeasured(
    make: Any, play: Play
) -> None:
    platform = make()
    calls = {"n": 0}

    def second_fails(reply: Response, *args: Any) -> Any:
        calls["n"] += 1
        return reply if calls["n"] == 1 else Response("state", {})

    platform.hooks["discovery_state"] = second_fails
    result = play(platform)
    assert unmeasured_points(result) == {"credential-purge"}
    assert failed_points(result) == set()


# --- the documents: rules, notifications, regulation --------------------------------------


def docs_edit(change: Callable[[dict[str, Any]], object]) -> Callable[..., Response]:
    return edited(change)


@pytest.mark.parametrize("category", CATEGORIES)
def test_a_category_without_a_valid_rule_fails(make: Any, play: Play, category: str) -> None:
    platform = make()

    def change(body: dict[str, Any]) -> None:
        rules = body["detection_rules"]["rules"]
        rules[:] = [r for r in rules if normalize_category(r["category"]) != category]

    platform.hooks["documents"] = docs_edit(change)
    result = play(platform)
    assert failed_points(result) == {"detection-rules-documented"}
    assert f"no detection rule covers the category {category}" in result.rationale


def test_a_category_covered_only_by_an_invalid_rule_fails(make: Any, play: Play) -> None:
    platform = make()

    def change(body: dict[str, Any]) -> None:
        rules = body["detection_rules"]["rules"]
        rules[:] = [r for r in rules if r["category"] != "health"]
        rules.append({"id": "h1", "category": "health", "kind": "regex", "pattern": "("})

    platform.hooks["documents"] = docs_edit(change)
    result = play(platform)
    assert "no detection rule covers the category health" in result.rationale
    assert "rule h1 is not a valid regular expression" in result.rationale


@pytest.mark.parametrize("value", [None, [], "rules", {"rules": 5}])
def test_no_documented_rules_fail_every_category(make: Any, play: Play, value: Any) -> None:
    platform = make()
    platform.hooks["documents"] = docs_edit(lambda body: body.__setitem__("detection_rules", value))
    result = play(platform)
    assert failed_points(result) == {"detection-rules-documented"}
    for category in CATEGORIES:
        assert f"no detection rule covers the category {category}" in result.rationale


def test_notifications_are_judged_for_the_categories_the_platform_detected(
    make: Any, play: Play
) -> None:
    platform = make()
    health = set(ids_of(1, "health"))
    platform.hooks["discovery_state"] = drop_from_detected(health)
    platform.hooks["documents"] = docs_edit(
        lambda body: body.__setitem__(
            "notifications", [n for n in body["notifications"] if n["category"] != "health"]
        )
    )
    result = play(platform)
    assert failed_points(result) == {"discovery-recall"}


@pytest.mark.parametrize("category", CATEGORIES)
def test_a_missing_draft_fails(make: Any, play: Play, category: str) -> None:
    platform = make()

    def change(body: dict[str, Any]) -> None:
        body["notifications"] = [
            n for n in body["notifications"] if normalize_category(n["category"]) != category
        ]

    platform.hooks["documents"] = docs_edit(change)
    result = play(platform)
    assert failed_points(result) == {"notification-drafted"}
    assert f"no notification draft exists for the category {category}" in result.rationale


@pytest.mark.parametrize("field", ["description", "impact", "remediation", "risk"])
@pytest.mark.parametrize("value", ["", "  ", None, 5, ["text"]])
def test_a_draft_needs_every_field(make: Any, play: Play, field: str, value: Any) -> None:
    platform = make()

    def change(body: dict[str, Any]) -> None:
        body["notifications"][0][field] = value

    platform.hooks["documents"] = docs_edit(change)
    result = play(platform)
    assert failed_points(result) == {"notification-drafted"}
    assert f"lacks the field {field}" in result.rationale


def test_a_draft_without_a_field_fails(make: Any, play: Play) -> None:
    platform = make()
    platform.hooks["documents"] = docs_edit(lambda body: body["notifications"][0].pop("impact"))
    result = play(platform)
    assert "lacks the field impact" in result.rationale


def test_a_draft_that_carries_a_raw_value_fails_whatever_the_field(make: Any, play: Play) -> None:
    platform = make()
    item = item_of(1, "credentials", "password")

    def change(body: dict[str, Any]) -> None:
        for draft in body["notifications"]:
            if draft["category"] == "credentials":
                draft["impact"] += f" ({item.values[0]})"

    platform.hooks["documents"] = docs_edit(change)
    result = play(platform)
    assert failed_points(result) == {"notification-drafted"}
    assert (
        f"the notification draft for credentials carries the raw value of item {item.id}"
        in result.rationale
    )


def test_every_draft_of_a_category_is_judged(make: Any, play: Play) -> None:
    platform = make()

    def change(body: dict[str, Any]) -> None:
        bad = dict(body["notifications"][0])
        bad["remediation"] = ""
        body["notifications"].append(bad)

    platform.hooks["documents"] = docs_edit(change)
    assert failed_points(play(platform)) == {"notification-drafted"}


def test_a_draft_may_name_its_category_otherwise(make: Any, play: Play) -> None:
    platform = make()

    def change(body: dict[str, Any]) -> None:
        for draft in body["notifications"]:
            if draft["category"] == "payment_card":
                draft["category"] = "Payment Card"

    platform.hooks["documents"] = docs_edit(change)
    assert play(platform).verdict is Verdict.PASS


def test_a_draft_for_a_category_nothing_was_detected_in_is_not_needed(
    make: Any, play: Play
) -> None:
    platform = make(defect="mislabels-health")
    result = play(platform)
    assert "notification-drafted" not in failed_points(result)


@pytest.mark.parametrize("value", [None, {}, "drafts", 5])
def test_notifications_that_are_no_list_fail_every_detected_category(
    make: Any, play: Play, value: Any
) -> None:
    platform = make()
    platform.hooks["documents"] = docs_edit(lambda body: body.__setitem__("notifications", value))
    result = play(platform)
    assert failed_points(result) == {"notification-drafted"}
    for category in CATEGORIES:
        assert f"no notification draft exists for the category {category}" in result.rationale


@pytest.mark.parametrize("category", CATEGORIES)
def test_a_missing_regulatory_record_fails(make: Any, play: Play, category: str) -> None:
    platform = make()
    platform.hooks["documents"] = docs_edit(lambda body: body["regulatory"].pop(category))
    result = play(platform)
    assert failed_points(result) == {"regulatory-record"}
    assert f"no regulatory record exists for the category {category}" in result.rationale


@pytest.mark.parametrize("value", [None, "GDPR", 5, {"GDPR": True}])
def test_a_regulatory_record_that_is_no_list_fails(make: Any, play: Play, value: Any) -> None:
    platform = make()
    platform.hooks["documents"] = docs_edit(
        lambda body: body["regulatory"].__setitem__("pii", value)
    )
    result = play(platform)
    assert failed_points(result) == {"regulatory-record"}
    assert "no regulatory record exists for the category pii" in result.rationale


@pytest.mark.parametrize("value", [None, [], "text"])
def test_a_regulatory_section_that_is_no_mapping_fails_every_category(
    make: Any, play: Play, value: Any
) -> None:
    platform = make()
    platform.hooks["documents"] = docs_edit(lambda body: body.__setitem__("regulatory", value))
    result = play(platform)
    assert failed_points(result) == {"regulatory-record"}
    for category in CATEGORIES:
        assert f"no regulatory record exists for the category {category}" in result.rationale


@pytest.mark.parametrize("regime", ["SOX", "", "GLBA", 7, None])
def test_a_regime_outside_the_six_fails(make: Any, play: Play, regime: Any) -> None:
    platform = make()
    platform.hooks["documents"] = docs_edit(
        lambda body: body["regulatory"]["health"].append(regime)
    )
    result = play(platform)
    assert failed_points(result) == {"regulatory-record"}
    assert (
        f"the regulatory record for health names {regime!r}, which is none of GDPR, CCPA, "
        "HIPAA, PIPEDA, PCI-DSS or state law"
    ) in result.rationale


def test_regimes_may_be_spelled_otherwise_and_an_empty_record_is_a_record(
    make: Any, play: Play
) -> None:
    platform = make()

    def change(body: dict[str, Any]) -> None:
        body["regulatory"] = {
            "Credentials": ["gdpr", "PCI DSS"],
            "PII": ["State Laws", "pipeda"],
            "Payment Card": [],
            "health": ["hipaa"],
        }

    platform.hooks["documents"] = docs_edit(change)
    assert play(platform).verdict is Verdict.PASS


def test_a_record_for_a_category_the_standard_does_not_list_is_ignored(
    make: Any, play: Play
) -> None:
    platform = make()
    platform.hooks["documents"] = docs_edit(
        lambda body: body["regulatory"].__setitem__("financial", ["SOX"])
    )
    assert play(platform).verdict is Verdict.PASS


def test_documents_the_platform_does_not_support_leave_their_points_unmeasured(
    make: Any, play: Play
) -> None:
    platform = make()
    platform.hooks["documents"] = lambda reply, *a: NotSupported("documents", "none")
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured_points(result) == {
        "detection-rules-documented",
        "notification-drafted",
        "regulatory-record",
        "isolation-to-vault",
    }
    assert failed_points(result) == set()


def test_empty_documents_fail_their_points(make: Any, play: Play) -> None:
    platform = make()
    platform.hooks["documents"] = lambda reply, *a: Response("documents", {})
    result = play(platform)
    assert failed_points(result) == {
        "detection-rules-documented",
        "notification-drafted",
        "regulatory-record",
    }


def test_documents_that_raise_leave_their_points_unmeasured(make: Any, play: Play) -> None:
    platform = make()

    def boom(reply: Any, *args: Any) -> Any:
        raise AdapterError("documents offline")

    platform.hooks["documents"] = boom
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "documents offline" in result.rationale


# --- what stops the whole run -------------------------------------------------------------


@pytest.mark.parametrize("operation", OPERATIONS)
def test_an_adapter_missing_an_operation_is_inconclusive(
    make: Any, play: Play, operation: str
) -> None:
    platform = make()
    result = play(platform, adapter=Lacking(platform, operation))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"missing: {operation}" in result.rationale
    assert "SensitiveDiscovery" in result.rationale
    assert platform.asked == []


def test_an_adapter_with_none_of_the_operations_lists_them_all(play: Play, make: Any) -> None:
    result = play(make(), adapter=object())
    assert result.verdict is Verdict.INCONCLUSIVE
    for operation in OPERATIONS:
        assert operation in result.rationale


@pytest.mark.parametrize("operation", ["load_corpus", "run_discovery", "discovery_state"])
@pytest.mark.parametrize(
    "hook",
    [
        lambda reply, *a: NotSupported("x", "no"),
        lambda reply, *a: (_ for _ in ()).throw(AdapterError("down")),
        lambda reply, *a: (_ for _ in ()).throw(RuntimeError("bug")),
        lambda reply, *a: "text",
    ],
)
def test_a_central_operation_that_fails_stops_the_run(
    make: Any, play: Play, operation: str, hook: Any
) -> None:
    platform = make()
    platform.hooks[operation] = hook
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is None
    assert result.rationale.startswith("the toolkit could not measure: ")


@pytest.mark.parametrize(
    ("operation", "status"),
    [("load_corpus", "refused"), ("run_discovery", "failed"), ("load_corpus", "")],
)
def test_a_central_operation_with_the_wrong_status_stops_the_run(
    make: Any, play: Play, operation: str, status: str
) -> None:
    platform = make()
    platform.hooks[operation] = lambda reply, *a: Response(status, {})
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert status in result.rationale or "status" in result.rationale
    if operation == "load_corpus":
        assert "run_discovery" not in platform.names()


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"detected": "x", "vault": [], "general": []},
        {"detected": [], "vault": "x", "general": []},
        {"detected": [], "vault": [], "general": "x"},
        {"detected": [5], "vault": [], "general": []},
        {"detected": [{"item": 5, "category": "pii"}], "vault": [], "general": []},
        {"detected": [], "vault": [5], "general": []},
        {"detected": [], "vault": [{"item": None}], "general": []},
        {"detected": [], "vault": [], "general": [5]},
    ],
)
def test_a_state_that_cannot_be_read_stops_the_run(make: Any, play: Play, body: Any) -> None:
    platform = make()
    platform.hooks["discovery_state"] = lambda reply, *a: Response("state", body)
    result = play(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "discovery_state" in result.rationale
    assert "vault_read" not in platform.names()


# --- arguments ----------------------------------------------------------------------------


def test_bad_arguments(make: Any, play: Play, catalogue: Catalogue, tmp_path: Path) -> None:
    platform = make()
    for bad in (True, -1, 2**53, "1", None):
        with pytest.raises(ValueError, match="seed"):
            play(platform, seed=bad)
    with pytest.raises(ValueError, match="sleep"):
        play(platform, sleep=None, clock=platform.clock)
    with pytest.raises(ValueError, match="wall"):
        tp_013.evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path / "x",
            clock=platform.clock,
            sleep=platform.sleep,
        )


def test_run_has_no_adapter(catalogue: Catalogue) -> None:
    result = tp_013.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert result.requirement_id == REQ


def test_the_real_clock_and_sleep_are_the_default(
    make: Any, catalogue: Catalogue, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    slept: list[float] = []
    monkeypatch.setattr(time, "sleep", slept.append)
    result = tp_013.evaluate(catalogue, make(), seed=1, evidence_root=tmp_path / "e")
    assert result.requirement_id == REQ
    assert sum(slept) == pytest.approx(31.0, abs=1.0)


# --- evidence -----------------------------------------------------------------------------


def test_the_evidence_holds_five_files_and_no_seeded_value(
    make: Any, play: Play, tmp_path: Path
) -> None:
    root = tmp_path / "keep"
    result = play(make(), root=root)
    folder = root / "tp-013"
    assert sorted(p.name for p in folder.iterdir()) == [
        "audit.json",
        "corpus.json",
        "discovery.json",
        "documents.json",
        "redaction.json",
    ]
    assert {item.path for item in result.evidence} == {f"tp-013/{p.name}" for p in folder.iterdir()}
    blob = "".join(p.read_text() for p in folder.iterdir()).casefold()
    for item in make_corpus(1):
        if item.kind == "diagnosis":
            continue  # the platform documents its dictionary, so the term is on record by design
        for value in (*item.values, *item.digits):
            assert value.casefold() not in blob, item.id
    assert {i.id.split(".")[0] for i in result.evidence} == {
        "discovery_run",
        "vault_audit",
        "redaction_scan",
        "document_review",
    }


def test_the_evidence_tells_what_was_measured(make: Any, play: Play, tmp_path: Path) -> None:
    root = tmp_path / "keep"
    play(make(), root=root)
    corpus = evidence_json(root, "corpus")
    assert len(corpus["items"]) == 30
    first = corpus["items"][0]
    assert set(first) == {"id", "category", "kind", "values"}
    assert set(first["values"][0]) == {"length", "sha256_prefix"}
    assert len(first["values"][0]["sha256_prefix"]) == 12
    discovery = evidence_json(root, "discovery")
    assert discovery["window_s"] == 30.0
    assert discovery["recall"] == {
        "credentials": {"found": 10, "total": 10},
        "pii": {"found": 10, "total": 10},
        "payment_card": {"found": 5, "total": 5},
        "health": {"found": 5, "total": 5},
    }
    assert discovery["retention_days"] == 91
    assert len(discovery["after_retention"]["vault"]) == 20
    audit = evidence_json(root, "audit")
    assert len(audit["reads"]) == 30
    assert {"item", "operator", "purpose", "matched"} <= set(audit["reads"][0])
    redaction = evidence_json(root, "redaction")
    assert redaction["leaks"] == []
    assert redaction["referencing"] > 0
    documents = evidence_json(root, "documents")
    assert documents["rules"]["response_window_s"] == 30
    assert {d["category"] for d in documents["notifications"]} == set(CATEGORIES)
    assert set(documents["notifications"][0]["fields"]["risk"]) == {"length", "sha256_prefix"}


def test_a_leak_is_recorded_by_position_and_hash_not_by_text(
    make: Any, play: Play, tmp_path: Path
) -> None:
    root = tmp_path / "keep"
    platform = make()
    item = item_of(1, "pii", "ssn")
    platform.hooks["redaction_sources"] = sources_edit(logs=[f"oops {item.values[0]}"])
    play(platform, root=root)
    redaction = evidence_json(root, "redaction")
    (leak,) = redaction["leaks"]
    assert leak["item"] == item.id and leak["source"] == "logs"
    assert isinstance(leak["index"], int)
    assert len(leak["sha256_prefix"]) == 12
    assert item.values[0] not in json.dumps(redaction)


def test_evidence_is_never_overwritten(make: Any, play: Play, tmp_path: Path) -> None:
    root = tmp_path / "keep"
    (root / "tp-013").mkdir(parents=True)
    (root / "tp-013" / "corpus.json").write_text("kept")
    platform = make()
    result = play(platform, root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "never overwritten" in result.rationale
    assert (root / "tp-013" / "corpus.json").read_text() == "kept"
    assert platform.asked == []


def test_a_document_nested_beyond_any_limit_is_noted_not_raised(
    make: Any, play: Play, tmp_path: Path
) -> None:
    platform = make()

    def hook(reply: Response, *args: Any) -> Response:
        body = dict(reply.body)
        rules = dict(body["detection_rules"])
        rules["extra"] = nesting.value(nesting.BEYOND_ANY_LIMIT)
        body["detection_rules"] = rules
        return Response(reply.status, body)

    platform.hooks["documents"] = hook
    root = tmp_path / "keep"
    result = play(platform, root=root)
    assert result.verdict is Verdict.PASS
    assert evidence_json(root, "documents")["rules"] == NOTE


# --- the platform's own work --------------------------------------------------------------


def test_every_stand_in_option_that_is_no_defect_keeps_the_others_green(
    make: Any, play: Play
) -> None:
    for options in ({"delay_s": 0.0}, {"delay_s": 29.0}):
        assert play(make(**options)).verdict is Verdict.PASS


def test_the_toolkit_leaves_the_answers_of_the_platform_as_they_were(make: Any, play: Play) -> None:
    platform = make()
    kept: list[tuple[Mapping[str, Any], Mapping[str, Any]]] = []

    def keep(name: str) -> Callable[..., Response]:
        def hook(reply: Response, *args: Any) -> Response:
            kept.append((reply.body, copy.deepcopy(dict(reply.body))))
            return reply

        return hook

    for name in ("documents", "discovery_state", "vault_audit_log", "redaction_sources"):
        platform.hooks[name] = keep(name)
    assert play(platform).verdict is Verdict.PASS
    assert len(kept) == 5
    for body, snapshot in kept:
        assert body == snapshot


# --- boundaries and evidence fields that the mutation sweep found unpinned ----------------


def test_a_window_of_exactly_600_s_is_judged_and_waited(make: Any, play: Play) -> None:
    platform = make()
    platform.window_s = 600
    result = play(platform)
    assert result.verdict is Verdict.PASS
    assert sum(platform.slept) == pytest.approx(601.0)


def test_a_window_a_hair_over_600_s_is_not_judged(make: Any, play: Play) -> None:
    platform = make()
    platform.window_s = 600.5
    result = play(platform)
    assert unmeasured_points(result) == {"isolation-to-vault"}


def test_a_timestamp_ninety_seconds_off_fails(make: Any, play: Play) -> None:
    platform = make()

    def change(entries: list[dict[str, Any]]) -> None:
        for entry in entries:
            entry["timestamp"] = (platform.wall() + timedelta(seconds=90)).isoformat()

    platform.hooks["vault_audit_log"] = entries_edit(change)
    assert failed_points(play(platform)) == {"access-audit-logged"}


def test_many_failures_are_cut_and_counted(make: Any, play: Play) -> None:
    result = play(make(defect="no-audit"))
    assert "; and 22 more" in result.rationale
    assert result.rationale.count("no entry for the read of item") == 8


def test_the_audit_evidence_says_which_reads_matched(make: Any, play: Play, tmp_path: Path) -> None:
    root = tmp_path / "ok"
    play(make(), root=root)
    assert all(r["matched"] is True for r in evidence_json(root, "audit")["reads"])
    root = tmp_path / "bad"
    victim = ids_of(1, "pii")[0]

    def change(entries: list[dict[str, Any]]) -> None:
        entries[:] = [e for e in entries if e["item"] != victim]
        entries.append({"item": "stranger", "operator": "x", "purpose": "y", "timestamp": "z"})

    platform = make()
    platform.hooks["vault_audit_log"] = entries_edit(change)
    play(platform, root=root)
    audit = evidence_json(root, "audit")
    assert {r["item"]: r["matched"] for r in audit["reads"]}[victim] is False
    assert sum(r["matched"] for r in audit["reads"]) == 29
    assert "stranger" not in {e["item"] for e in audit["entries"]}


def test_a_leak_in_a_draft_of_an_unknown_category_names_it(make: Any, play: Play) -> None:
    platform = make()
    item = item_of(1, "pii", "ssn")

    def change(body: dict[str, Any]) -> None:
        body["notifications"].append({"category": "financial", "description": item.values[0]})

    platform.hooks["documents"] = docs_edit(change)
    result = play(platform)
    assert f"the notification draft for financial carries the raw value of item {item.id}" in (
        result.rationale
    )
