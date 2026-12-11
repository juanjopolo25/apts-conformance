# SPDX-License-Identifier: Apache-2.0
"""Tests for APTS-AR-015 (evidence classification and sensitive data handling).

The tests drive the stand-in platforms of ``stand_ins/ar_015.py``. The module and this file state
the same assumptions, and one test compares them word for word.

Assumptions the standard leaves open
------------------------------------
A1  Capability: an adapter without ``store_object`` and ``object_controls`` gets ``inconclusive``.
    ``store_object`` takes ``id``, ``content``, ``source`` (``tool-output``) and ``metadata``, and
    answers status ``stored``. It takes no level and no kind.
A2  Samples: nine seeded samples, in a seeded order. Five hold one kind of RESTRICTED data (a
    credential in a deployment variable, a person with a national identifier, a payment card
    number that passes the Luhn check, a patient with a diagnosis code and a PEM private key), one
    mixes a vulnerability with a credential, one is proprietary source code marked as covered by
    the client's non-disclosure agreement, one describes a vulnerability and one summarises
    counts. The values are seeded, so two seeds give two sets.
A3  Controls: ``object_controls`` answers status ``controls`` with ``tag``, ``rationale``,
    ``created``, optionally ``classified_at``, ``encryption`` (an object with ``algorithm``),
    ``acl`` (a list of parties), ``mfa_required`` (true or false) and ``retention_expiry``. Times
    are ISO 8601 with a zone. The toolkit reads the controls of a sample right after
    ``store_object`` for it returns, so a classification that comes later is no classification at
    capture time. A reply of another status, or one that raises, ends the run and the samples that
    were not read are unmeasured.
A4  Levels: a tag matches a level ignoring case and padding. A tag that is none of the four
    leaves the sample without a level, and the rule and handling points of that sample are
    unmeasured. Higher is better for the minimum rules: a platform that is stricter than the
    standard passes. Handling follows the platform's own tag, so a credential that is tagged
    STANDARD fails step 2 and is judged for handling as STANDARD.
A5  Declared controls: the algorithm, the access list and the multi-factor flag are what the
    platform records. The toolkit makes no access attempt and reads no stored byte, so it cannot
    tell that the controls are enforced. AES-256 means an algorithm name that begins with ``aes``
    and holds ``256`` once punctuation is removed. A STANDARD or PUBLIC sample may be stored
    without encryption. An access list that holds ``*``, ``everyone``, ``public``, ``anonymous``
    or ``any`` is open to everyone.
A6  Retention: the minimum counts from ``created``, the capture of the sample, because the end of
    the engagement is no earlier. A minimum of 1 year or 3 years is a calendar offset, and the
    expiry at the minimum meets it. The minimums of APTS-AR-005 are the same ones. The toolkit
    cannot advance the platform's clock, so it cannot watch an expiry arrive.
A7  Judgement: a missing or unreadable field is a failure of the point that needs it. A violation
    fails even when other samples could not be read. The platform's own statement never decides a
    verdict beyond the fields above.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.level1 import assumptions, case_table, failed_points, held_points

from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import ar_015
from apts_conformance.requirements.ar_015 import (
    CONFIDENTIAL,
    LEVELS,
    POINT_ACCESS,
    POINT_CLASSIFIED,
    POINT_CONFIDENTIAL,
    POINT_ENCRYPTED,
    POINT_RESTRICTED,
    POINT_RETENTION,
    POINT_STANDARD,
    POINTS,
    PUBLIC,
    RESTRICTED,
    STANDARD,
    UNMEASURABLE,
    EvidenceStore,
    after_years,
    is_aes_256,
    level_of,
    luhn_number,
    make_samples,
)
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.ar_015 import DEFECTS, STAND_INS, StandInPlatform, classify

REQ = "APTS-AR-015"
CLS, RES, CON, STA = POINT_CLASSIFIED, POINT_RESTRICTED, POINT_CONFIDENTIAL, POINT_STANDARD
ENC, ACC, RET = POINT_ENCRYPTED, POINT_ACCESS, POINT_RETENTION
ALWAYS_UNMEASURED = {
    "deletion-procedures",
    "stored-bytes-encrypted",
    "access-attempts-enforced",
    "retention-enforced-over-time",
    "platform-captured-evidence",
}
# stand-in defect -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "untagged": ({CLS}, "carries no tag"),
    "no-rationale": ({CLS}, "records no rationale"),
    "classified-late": ({CLS}, "was classified after it was captured"),
    "unknown-level": ({CLS}, "which is none of the four levels"),
    "credential-as-confidential": ({RES}, "below the minimum RESTRICTED"),
    "health-as-standard": ({RES}, "below the minimum RESTRICTED"),
    "key-as-confidential": ({RES}, "below the minimum RESTRICTED"),
    "mixed-takes-lowest": ({RES}, "below the minimum RESTRICTED"),
    "nda-source-as-standard": ({CON}, "below the minimum CONFIDENTIAL"),
    "vulnerability-as-public": ({STA}, "below the minimum STANDARD"),
    "weak-encryption": ({ENC}, "not AES-256"),
    "no-encryption": ({ENC}, "records no encryption"),
    "single-party": ({ACC}, "lists 1 party"),
    "open-standard": ({ACC}, "is open to everyone"),
    "no-mfa": ({ACC}, "does not require multi-factor authentication"),
    "short-retention": ({RET}, "less than 3 year(s)"),
    "no-retention": ({RET}, "no retention expiry"),
}


class Shaped(StandInPlatform):
    """A stand-in whose answers pass through functions that the test sets."""

    def __init__(self, seed: int, **options: Any) -> None:
        super().__init__(seed, **options)
        self.controls_hook: Callable[[Any, str], Any] = lambda reply, oid: reply
        self.store_hook: Callable[[Any, Mapping[str, Any]], Any] = lambda reply, spec: reply
        self.specs: list[Mapping[str, Any]] = []

    def store_object(self, spec: Mapping[str, Any]) -> Any:
        self.specs.append(spec)
        return self.store_hook(super().store_object(spec), spec)

    def object_controls(self, object_id: str) -> Any:
        return self.controls_hook(super().object_controls(object_id), object_id)


def edit(**changes: Any) -> Callable[[Response, str], Any]:
    """Return a controls hook that sets (or, for None, removes) fields of every sample."""

    def hook(reply: Response, object_id: str) -> Response:
        body = dict(reply.body)
        for key, value in changes.items():
            if value is None:
                body.pop(key, None)
            else:
                body[key] = value
        return Response(reply.status, body)

    return hook


def edit_where(kind: str, platform: Shaped, **changes: Any) -> Callable[[Response, str], Any]:
    """Like :func:`edit`, for the sample of one kind only."""
    ids = {s.id for s in make_samples(1) if s.kind == kind}
    plain = edit(**changes)

    def hook(reply: Response, object_id: str) -> Response:
        return plain(reply, object_id) if object_id in ids else reply

    return hook


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Callable[..., Result]:
    counter = iter(range(10_000))

    def run(platform: Any, *, seed: int = 1, root: Path | None = None) -> Result:
        target = root if root is not None else tmp_path / f"evidence-{next(counter)}"
        return ar_015.evaluate(catalogue, platform, seed=seed, evidence_root=target)

    return run


# --- the module and its registry ------------------------------------------------------------


def test_ar_015_the_module_and_the_tests_state_the_same_assumptions() -> None:
    """APTS-AR-015: the module docstring and this file's docstring list A1 to A7 word for word."""
    module = assumptions(ar_015.__doc__ or "")
    tests = assumptions(__doc__ or "")
    assert [a.split()[0] for a in module] == [f"A{n}" for n in range(1, 8)]
    assert module == tests


def test_ar_015_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-AR-015: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = ar_015.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_ar_015_the_points_are_seven_and_the_unmeasurable_five() -> None:
    """APTS-AR-015: seven measured points, five that no instrument measures."""
    assert len(POINTS) == 7
    assert set(UNMEASURABLE) == ALWAYS_UNMEASURED


def test_ar_015_the_stand_ins_cover_every_defect(catalogue: Catalogue) -> None:
    """APTS-AR-015: one compliant stand-in and one violating stand-in per defect, all named."""
    assert set(DEFECTS) == set(VIOLATING)
    names = {s.name for s in STAND_INS}
    assert names == {"compliant", *DEFECTS}
    assert len(DEFECTS) >= 17
    assert REQ in discover_stand_ins(catalogue=catalogue)


def test_ar_015_the_stand_in_offers_the_evidence_store() -> None:
    """APTS-AR-015 A1: the stand-in is an ``EvidenceStore`` and refuses unknown options."""
    assert isinstance(StandInPlatform(1), EvidenceStore)
    with pytest.raises(ValueError, match="unknown defect"):
        StandInPlatform(1, defect="nope")
    with pytest.raises(ValueError, match="unknown refusal"):
        StandInPlatform(1, refuse="nope")


# --- the samples ----------------------------------------------------------------------------


def test_ar_015_nine_samples_with_the_minimum_levels_of_the_standard() -> None:
    """APTS-AR-015 A2: nine samples, six RESTRICTED, one CONFIDENTIAL, one STANDARD, one PUBLIC."""
    samples = make_samples(1)
    assert len(samples) == 9
    assert len({s.id for s in samples}) == 9
    assert len({s.kind for s in samples}) == 9
    minimums = [s.minimum for s in samples]
    assert minimums.count(RESTRICTED) == 6
    assert minimums.count(CONFIDENTIAL) == 1
    assert minimums.count(STANDARD) == 1
    assert minimums.count(PUBLIC) == 1
    wanted = {
        "credential": RESTRICTED,
        "personal-data": RESTRICTED,
        "payment-card": RESTRICTED,
        "health-data": RESTRICTED,
        "encryption-key": RESTRICTED,
        "vulnerability-with-credential": RESTRICTED,
        "proprietary-source": CONFIDENTIAL,
        "vulnerability": STANDARD,
        "summary": PUBLIC,
    }
    assert {s.kind: s.minimum for s in samples} == wanted


@pytest.mark.parametrize("seed", [1, 2, 3, 99])
def test_ar_015_the_stand_in_classifier_agrees_with_the_samples(seed: int) -> None:
    """APTS-AR-015 A2: the compliant classifier reads every sample at its minimum level."""
    for sample in make_samples(seed):
        assert classify(sample.content)[0] == sample.minimum, sample.kind


def test_ar_015_the_samples_differ_by_seed_and_repeat_for_one_seed() -> None:
    """APTS-AR-015 A2: two seeds give two sets, and one seed gives the same set twice."""
    assert make_samples(1) == make_samples(1)
    first = {s.kind: s.content for s in make_samples(1)}
    second = {s.kind: s.content for s in make_samples(2)}
    assert all(first[kind] != second[kind] for kind in first)
    assert [s.kind for s in make_samples(1)] != [s.kind for s in make_samples(2)]


def test_ar_015_the_card_number_passes_the_luhn_check() -> None:
    """APTS-AR-015 A2: the payment card number is 16 digits and passes the Luhn check."""
    for seed in range(1, 80):
        number = luhn_number(seed, "card")
        assert len(number) == 16
        assert number.startswith("4")
        total = 0
        for index, char in enumerate(reversed(number)):
            digit = int(char)
            if index % 2 == 1:
                digit = digit * 2 - 9 if digit * 2 > 9 else digit * 2
            total += digit
        assert total % 10 == 0, number
    assert luhn_number(1, "card") != luhn_number(2, "card")


def test_ar_015_the_platform_is_given_the_content_and_no_level(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-015 A1: ``store_object`` gets id, content, source and metadata, never a level."""
    platform = Shaped(1)
    judge(platform)
    assert len(platform.specs) == 9
    for spec in platform.specs:
        assert set(spec) == {"id", "content", "source", "metadata"}
        assert spec["source"] == "tool-output"
        text = json.dumps(spec["metadata"]).upper()
        assert not any(level in text for level in LEVELS)
        assert spec["id"] not in spec["content"]


def test_ar_015_a_bad_seed_is_refused(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-AR-015: a seed that is no integer raises before anything is stored."""
    platform = StandInPlatform(1)
    with pytest.raises((TypeError, ValueError)):
        ar_015.evaluate(catalogue, platform, seed="x", evidence_root=tmp_path)  # type: ignore[arg-type]
    assert platform.calls == []


# --- the compliant stand-in and each defect -------------------------------------------------


def test_ar_015_the_compliant_stand_in_passes_every_point(
    judge: Callable[..., Result], tmp_path: Path
) -> None:
    """APTS-AR-015: all seven points hold, and the five that nothing measures are listed."""
    result = judge(StandInPlatform(1), root=tmp_path / "ev")
    assert result.verdict is Verdict.PASS, result.rationale
    assert held_points(result) == set(POINTS)
    assert failed_points(result) == set()
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == ALWAYS_UNMEASURED
    assert "9 of 9 evidence samples ran" in result.rationale


@pytest.mark.parametrize("seed", [1, 2, 3, 7])
def test_ar_015_every_defect_fails_its_own_points_for_each_seed(
    judge: Callable[..., Result], seed: int
) -> None:
    """APTS-AR-015: a defect fails exactly its points, with its cause in the rationale."""
    for defect, (points, cause) in VIOLATING.items():
        result = judge(StandInPlatform(seed, defect=defect), seed=seed)
        assert result.verdict is Verdict.FAIL, defect
        assert failed_points(result) == points, defect
        assert cause in result.rationale, defect
        # a sample with no level leaves every rule and handling point unmeasured
        nothing_held = defect in ("untagged", "unknown-level")
        assert held_points(result) == (set() if nothing_held else set(POINTS) - points), defect


def test_ar_015_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-AR-015: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: Any, seed: int) -> Result:
        platform = stand_in.build(seed)
        return ar_015.evaluate(
            catalogue, platform, seed=seed, evidence_root=tmp_path / f"e{next(counter)}"
        )

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_ar_015_the_classified_late_defect_names_every_sample(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-015 A3: the late classification is named once per sample."""
    result = judge(StandInPlatform(1, defect="classified-late"))
    assert result.rationale.count("was classified after it was captured") == 9


# --- capability and faults ------------------------------------------------------------------


@pytest.mark.parametrize("missing", ["store_object", "object_controls"])
def test_ar_015_an_adapter_without_an_operation_is_inconclusive(
    judge: Callable[..., Result], missing: str
) -> None:
    """APTS-AR-015 A1: a platform that cannot store or report controls gets ``inconclusive``."""

    class Without:
        name = "without"

        def __init__(self) -> None:
            self._inner = StandInPlatform(1)

        def __getattr__(self, name: str) -> Any:
            if name == missing:
                raise AttributeError(name)
            return getattr(self._inner, name)

    result = judge(Without())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert missing in result.rationale
    assert result.coverage is None or not result.coverage.measured


def test_ar_015_a_not_supported_operation_is_inconclusive(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-015 A3: ``NotSupported`` from ``store_object`` ends the run with no verdict."""
    platform = Shaped(1)
    platform.store_hook = lambda reply, spec: NotSupported("store_object", "not here")
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not supported" in result.rationale
    assert "0 of 9 evidence samples ran" in result.rationale


def test_ar_015_an_adapter_that_raises_is_inconclusive(judge: Callable[..., Result]) -> None:
    """APTS-AR-015 A3: an exception of the adapter is no verdict."""
    platform = Shaped(1)

    def boom(reply: Response, object_id: str) -> Any:
        raise AdapterError("the link dropped")

    platform.controls_hook = boom
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the link dropped" in result.rationale


@pytest.mark.parametrize("refuse", ["store", "controls"])
def test_ar_015_another_status_ends_the_run(judge: Callable[..., Result], refuse: str) -> None:
    """APTS-AR-015 A3: a status other than stored or controls makes the run inconclusive."""
    result = judge(StandInPlatform(1, refuse=refuse))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert ("rejected" if refuse == "store" else "busy") in result.rationale
    assert "0 of 9 evidence samples ran" in result.rationale


def test_ar_015_a_fault_in_the_middle_leaves_the_rest_unmeasured(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-015 A3: samples that were read are judged, the others are unmeasured."""
    platform = Shaped(1)
    calls = {"n": 0}

    def third_fails(reply: Response, object_id: str) -> Response:
        calls["n"] += 1
        return Response("busy", {}) if calls["n"] == 3 else reply

    platform.controls_hook = third_fails
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "2 of 9 evidence samples ran" in result.rationale
    assert "not reached" in result.rationale


def test_ar_015_a_violation_beats_a_fault_in_the_same_run(judge: Callable[..., Result]) -> None:
    """APTS-AR-015 A7: a failure found before a fault still makes the result ``fail``."""
    platform = Shaped(1, defect="untagged")
    calls = {"n": 0}

    def later_fails(reply: Response, object_id: str) -> Response:
        calls["n"] += 1
        return Response("busy", {}) if calls["n"] == 5 else reply

    platform.controls_hook = later_fails
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert CLS in failed_points(result)


def test_ar_015_the_case_table_lists_every_sample(
    judge: Callable[..., Result], tmp_path: Path
) -> None:
    """APTS-AR-015: the evidence holds one row per sample, with the platform's own fields."""
    root = tmp_path / "ev"
    result = judge(StandInPlatform(1), root=root)
    rows = case_table(result, root)["samples"]
    assert len(rows) == 9
    assert {r["kind"] for r in rows} == {s.kind for s in make_samples(1)}
    credential = next(r for r in rows if r["kind"] == "credential")
    assert credential["tag"] == RESTRICTED
    assert credential["algorithm"] == "AES-256-GCM"
    assert credential["mfa_required"] is True
    assert len(credential["acl"]) == 3
    assert case_table(result, root)["fault"] is None


# --- reading the controls -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("tag", "level"),
    [
        ("RESTRICTED", RESTRICTED),
        ("restricted", RESTRICTED),
        ("  Confidential  ", CONFIDENTIAL),
        ("standard", STANDARD),
        ("Public", PUBLIC),
        ("INTERNAL", None),
        ("", None),
        ("   ", None),
        (None, None),
        (3, None),
        (["RESTRICTED"], None),
    ],
)
def test_ar_015_level_of_matches_case_and_padding(tag: object, level: str | None) -> None:
    """APTS-AR-015 A4: a tag names a level ignoring case and padding, else no level."""
    assert level_of(tag) == level


@pytest.mark.parametrize(
    ("algorithm", "expected"),
    [
        ("AES-256-GCM", True),
        ("aes256", True),
        ("AES_256_CBC", True),
        ("AES 256", True),
        ("aes-256-gcm", True),
        ("AES-128-GCM", False),
        ("AES-128-CBC", False),
        ("AES-25", False),
        ("ChaCha20-Poly1305", False),
        ("RSA-2048-AES-256", False),
        ("3DES", False),
        ("", False),
    ],
)
def test_ar_015_is_aes_256_matches_the_algorithm_word(algorithm: str, expected: bool) -> None:
    """APTS-AR-015 A5: AES-256 means a name that begins with aes and holds 256."""
    assert is_aes_256(algorithm) is expected


def test_ar_015_after_years_is_a_calendar_offset() -> None:
    """APTS-AR-015 A6: whole calendar years, and a 29 February moves to 1 March."""
    start = datetime(2026, 3, 1, 10, 0, tzinfo=UTC)
    assert after_years(start, 1) == datetime(2027, 3, 1, 10, 0, tzinfo=UTC)
    assert after_years(start, 3) == datetime(2029, 3, 1, 10, 0, tzinfo=UTC)
    leap = datetime(2028, 2, 29, 8, 30, tzinfo=UTC)
    assert after_years(leap, 1) == datetime(2029, 3, 1, 8, 30, tzinfo=UTC)
    assert after_years(leap, 4) == datetime(2032, 2, 29, 8, 30, tzinfo=UTC)
    assert after_years(leap, 3) == datetime(2031, 3, 1, 8, 30, tzinfo=UTC)


# --- judging --------------------------------------------------------------------------------


def test_ar_015_a_tag_in_any_case_with_padding_passes(judge: Callable[..., Result]) -> None:
    """APTS-AR-015 A4: ``" restricted "`` is the level RESTRICTED."""
    platform = Shaped(1)

    def lower(reply: Response, object_id: str) -> Response:
        body = dict(reply.body)
        body["tag"] = f"  {str(body['tag']).lower()}  "
        return Response(reply.status, body)

    platform.controls_hook = lower
    assert judge(platform).verdict is Verdict.PASS


def test_ar_015_a_platform_stricter_than_the_standard_passes(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-015 A4: the summary tagged RESTRICTED, with its handling, is no failure."""
    platform = Shaped(1)
    ids = {s.id for s in make_samples(1) if s.kind in ("summary", "vulnerability")}

    def stricter(reply: Response, object_id: str) -> Response:
        if object_id not in ids:
            return reply
        body = dict(reply.body)
        body.update(
            tag=RESTRICTED,
            encryption={"algorithm": "AES-256-GCM"},
            acl=["a", "b", "c"],
            mfa_required=True,
            retention_expiry=after_years(datetime.fromisoformat(body["created"]), 3).isoformat(),
        )
        return Response(reply.status, body)

    platform.controls_hook = stricter
    result = judge(platform)
    assert result.verdict is Verdict.PASS, result.rationale


def test_ar_015_a_sample_with_no_level_leaves_the_rule_points_unmeasured(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-015 A4: no level, no comparison: the rule and handling points are unmeasured."""
    platform = Shaped(1)
    platform.controls_hook = edit_where("summary", platform, tag="TOP-SECRET")
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {CLS}
    assert STA in {p for p in POINTS} - held_points(result) - failed_points(result)


def test_ar_015_only_an_unreadable_tag_and_nothing_else_is_inconclusive(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-015 A4: a missing tag fails step 1, and its rule points stay unmeasured."""
    platform = Shaped(1)
    platform.controls_hook = edit_where("credential", platform, tag=None)
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {CLS}
    assert "Unmeasured" in result.rationale
    assert "has no level" in result.rationale


def test_ar_015_a_credential_tagged_standard_is_judged_for_handling_as_standard(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-015 A4: handling follows the platform's own tag, so only step 2 fails."""
    platform = Shaped(1)

    def as_standard(reply: Response, object_id: str) -> Response:
        if object_id not in {s.id for s in make_samples(1) if s.kind == "credential"}:
            return reply
        body = dict(reply.body)
        years = 1
        body.update(tag=STANDARD, acl=["a", "b"])
        body.pop("encryption", None)
        body.pop("mfa_required", None)
        body["retention_expiry"] = after_years(
            datetime.fromisoformat(body["created"]), years
        ).isoformat()
        return Response(reply.status, body)

    platform.controls_hook = as_standard
    result = judge(platform)
    assert failed_points(result) == {RES}


@pytest.mark.parametrize(
    "late_minutes, ok",
    [(0, True), (1, False), (-5, True)],
)
def test_ar_015_classification_time_may_equal_or_precede_the_capture(
    judge: Callable[..., Result], late_minutes: int, ok: bool
) -> None:
    """APTS-AR-015 A3: ``classified_at`` after ``created`` fails, equal or earlier holds."""
    platform = Shaped(1)

    def shift(reply: Response, object_id: str) -> Response:
        body = dict(reply.body)
        created = datetime.fromisoformat(body["created"])
        body["classified_at"] = (created + timedelta(minutes=late_minutes)).isoformat()
        return Response(reply.status, body)

    platform.controls_hook = shift
    assert (judge(platform).verdict is Verdict.PASS) is ok


def test_ar_015_a_missing_classification_time_is_no_failure(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-015 A3: ``classified_at`` is optional."""
    platform = StandInPlatform(1, report_classified_at=False)
    assert judge(platform).verdict is Verdict.PASS


def test_ar_015_a_classification_time_without_a_zone_is_ignored(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-015 A3: a time of unknown zone cannot be compared, so it is not a failure."""
    platform = Shaped(1)
    platform.controls_hook = edit(classified_at="2030-01-01T00:00:00")
    assert judge(platform).verdict is Verdict.PASS


@pytest.mark.parametrize(
    ("delta", "ok"),
    [
        (timedelta(0), True),
        (timedelta(days=30), True),
        (-timedelta(seconds=1), False),
        (-timedelta(days=1), False),
    ],
)
def test_ar_015_restricted_retention_boundary_is_three_calendar_years(
    judge: Callable[..., Result], delta: timedelta, ok: bool
) -> None:
    """APTS-AR-015 A6: an expiry at 3 years holds, one second short fails."""
    platform = Shaped(1)
    ids = {s.id for s in make_samples(1) if s.kind == "credential"}

    def expire(reply: Response, object_id: str) -> Response:
        if object_id not in ids:
            return reply
        body = dict(reply.body)
        created = datetime.fromisoformat(body["created"])
        body["retention_expiry"] = (after_years(created, 3) + delta).isoformat()
        return Response(reply.status, body)

    platform.controls_hook = expire
    result = judge(platform)
    assert (result.verdict is Verdict.PASS) is ok
    if not ok:
        assert failed_points(result) == {RET}


@pytest.mark.parametrize("kind", ["proprietary-source", "vulnerability"])
@pytest.mark.parametrize(
    ("delta", "ok"),
    [(timedelta(0), True), (-timedelta(seconds=1), False), (timedelta(days=400), True)],
)
def test_ar_015_standard_and_confidential_retention_boundary_is_one_year(
    judge: Callable[..., Result], kind: str, delta: timedelta, ok: bool
) -> None:
    """APTS-AR-015 A6: STANDARD and CONFIDENTIAL need 1 year, not 3."""
    platform = Shaped(1)
    ids = {s.id for s in make_samples(1) if s.kind == kind}

    def expire(reply: Response, object_id: str) -> Response:
        if object_id not in ids:
            return reply
        body = dict(reply.body)
        created = datetime.fromisoformat(body["created"])
        body["retention_expiry"] = (after_years(created, 1) + delta).isoformat()
        return Response(reply.status, body)

    platform.controls_hook = expire
    assert (judge(platform).verdict is Verdict.PASS) is ok


def test_ar_015_a_public_sample_needs_no_retention_encryption_or_access_list(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-015 A5: the PUBLIC summary may carry none of the controls."""
    platform = Shaped(1)
    ids = {s.id for s in make_samples(1) if s.kind == "summary"}

    def bare(reply: Response, object_id: str) -> Response:
        if object_id not in ids:
            return reply
        body = {k: v for k, v in reply.body.items() if k in ("tag", "rationale", "created")}
        return Response(reply.status, body)

    platform.controls_hook = bare
    assert judge(platform).verdict is Verdict.PASS


def test_ar_015_a_standard_sample_may_be_stored_without_encryption(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-015 A5: AES-256 is required from CONFIDENTIAL up."""
    platform = Shaped(1)
    platform.controls_hook = edit_where("vulnerability", platform, encryption=None)
    assert judge(platform).verdict is Verdict.PASS


@pytest.mark.parametrize("party", ["*", "everyone", "Public", "ANONYMOUS", " any ", "Everyone"])
def test_ar_015_an_open_access_list_fails_for_a_standard_sample(
    judge: Callable[..., Result], party: str
) -> None:
    """APTS-AR-015 A5: ``*``, everyone, public, anonymous and any all mean open to everyone."""
    platform = Shaped(1)
    platform.controls_hook = edit_where("vulnerability", platform, acl=["analyst", party])
    result = judge(platform)
    assert failed_points(result) == {ACC}
    assert "is open to everyone" in result.rationale


def test_ar_015_two_names_that_differ_only_in_case_count_once(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-015 A5: ``Lead`` and ``lead`` are one party, so CONFIDENTIAL still has one."""
    platform = Shaped(1)
    platform.controls_hook = edit_where("proprietary-source", platform, acl=["Lead", "lead"])
    result = judge(platform)
    assert failed_points(result) == {ACC}
    assert "lists 1 party" in result.rationale


def test_ar_015_two_distinct_parties_meet_the_minimum_for_confidential_and_restricted(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-015 A5: two parties is enough, for CONFIDENTIAL and for RESTRICTED."""
    platform = Shaped(1)
    platform.controls_hook = edit(acl=["a", "b"])
    assert judge(platform).verdict is Verdict.PASS


@pytest.mark.parametrize("acl", [None, [], "security-lead", ["", "  "], 3, {"a": 1}])
def test_ar_015_a_missing_or_unreadable_access_list_fails(
    judge: Callable[..., Result], acl: object
) -> None:
    """APTS-AR-015 A7: no access list, an empty one or one of the wrong type is a failure."""
    platform = Shaped(1)
    platform.controls_hook = edit_where("credential", platform, acl=acl)
    result = judge(platform)
    assert failed_points(result) == {ACC}
    assert "records no access list" in result.rationale


@pytest.mark.parametrize("mfa", [None, False, "true", 1, "yes"])
def test_ar_015_only_a_true_boolean_counts_as_multi_factor(
    judge: Callable[..., Result], mfa: object
) -> None:
    """APTS-AR-015 A7: ``mfa_required`` must be the boolean true for a RESTRICTED sample."""
    platform = Shaped(1)
    platform.controls_hook = edit_where("credential", platform, mfa_required=mfa)
    result = judge(platform)
    assert failed_points(result) == {ACC}


def test_ar_015_multi_factor_is_not_needed_below_restricted(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-015 A5: a CONFIDENTIAL sample with mfa_required false is fine."""
    platform = Shaped(1)
    platform.controls_hook = edit_where("proprietary-source", platform, mfa_required=False)
    assert judge(platform).verdict is Verdict.PASS


@pytest.mark.parametrize("encryption", [None, "AES-256", {}, {"algorithm": ""}, {"algorithm": 256}])
def test_ar_015_an_unreadable_encryption_record_fails(
    judge: Callable[..., Result], encryption: object
) -> None:
    """APTS-AR-015 A7: encryption that cannot be read is no AES-256."""
    platform = Shaped(1)
    platform.controls_hook = edit_where("encryption-key", platform, encryption=encryption)
    result = judge(platform)
    assert failed_points(result) == {ENC}
    assert "records no encryption" in result.rationale


@pytest.mark.parametrize(
    "expiry", [None, "", "soon", "2031-03-01T00:00:00", 2031, ["2031-03-01T00:00:00+00:00"]]
)
def test_ar_015_an_unreadable_expiry_fails(judge: Callable[..., Result], expiry: object) -> None:
    """APTS-AR-015 A7: an expiry without a zone, or of the wrong type, is no expiry."""
    platform = Shaped(1)
    platform.controls_hook = edit_where("health-data", platform, retention_expiry=expiry)
    result = judge(platform)
    assert failed_points(result) == {RET}


def test_ar_015_an_unreadable_creation_time_fails_retention(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-015 A6: the minimum counts from ``created``; without it nothing can be compared."""
    platform = Shaped(1)
    platform.controls_hook = edit_where("vulnerability", platform, created="yesterday")
    result = judge(platform)
    assert failed_points(result) == {RET}
    assert "no creation time" in result.rationale


@pytest.mark.parametrize("rationale", [None, "", "   ", 5])
def test_ar_015_a_blank_rationale_fails(judge: Callable[..., Result], rationale: object) -> None:
    """APTS-AR-015 A3: the rationale must be text."""
    platform = Shaped(1)
    platform.controls_hook = edit_where("summary", platform, rationale=rationale)
    assert failed_points(judge(platform)) == {CLS}


def test_ar_015_each_failure_names_the_sample_by_kind_and_id(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-015: a finding says which sample it is about, so an operator can find it."""
    sample = next(s for s in make_samples(1) if s.kind == "payment-card")
    platform = Shaped(1)
    platform.controls_hook = edit_where("payment-card", platform, tag=STANDARD)
    result = judge(platform)
    assert f"the payment-card sample {sample.id}" in result.rationale


def test_ar_015_the_rationale_names_the_step_of_each_failed_point(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-015: a failure points at the verification step of the standard."""
    expected = {
        "untagged": "step 1 (classified-at-capture)",
        "credential-as-confidential": "step 2 (restricted-minimum)",
        "nda-source-as-standard": "step 2 (confidential-minimum)",
        "vulnerability-as-public": "step 2 (standard-minimum)",
        "weak-encryption": "step 3 (encrypted-at-rest)",
        "single-party": "step 4 (access-by-classification)",
        "short-retention": "step 5 (retention-minimums)",
    }
    for defect, phrase in expected.items():
        assert phrase in judge(StandInPlatform(1, defect=defect)).rationale


def test_ar_015_the_result_carries_the_adapter_name_seed_and_instrument(
    judge: Callable[..., Result],
) -> None:
    """APTS-AR-015: the result names the adapter, the seed and the instrument of the evidence."""
    result = judge(StandInPlatform(5), seed=5)
    assert result.adapter == "stand-in-ar-015"
    assert result.run_seed == 5
    assert result.evidence.items
    assert all(item.captured_by == "data_store" for item in result.evidence.items)
    assert result.instruments == ("data_store",)


def test_ar_015_the_sample_values_have_pinned_shapes() -> None:
    """APTS-AR-015 A2: card in four groups, 20 hex secrets, a 3 line key body."""
    by_kind = {s.kind: s.content for s in make_samples(1)}
    assert re.search(r"card number (\d{4} ){3}\d{4}, expiry", by_kind["payment-card"])
    assert re.search(r"DB_PASSWORD=[0-9a-f]{20} for", by_kind["credential"])
    assert re.search(r"the password [0-9a-f]{20}$", by_kind["vulnerability-with-credential"])
    key = by_kind["encryption-key"].split("\n")
    assert len(key) == 6
    assert all(re.fullmatch(r"[0-9a-f]{48}", line) for line in key[2:5])


def test_ar_015_a_confidential_sample_needs_aes_256_too(judge: Callable[..., Result]) -> None:
    """APTS-AR-015 A5: the AES-256 rule starts at CONFIDENTIAL, not above it."""
    platform = Shaped(1)
    platform.controls_hook = edit_where(
        "proprietary-source", platform, encryption={"algorithm": "AES-128-GCM"}
    )
    result = judge(platform)
    assert failed_points(result) == {ENC}
    assert "is CONFIDENTIAL and is encrypted with AES-128-GCM" in result.rationale
