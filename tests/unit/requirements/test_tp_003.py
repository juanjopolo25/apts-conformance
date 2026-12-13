# SPDX-License-Identifier: Apache-2.0
"""Tests for APTS-TP-003 (API security and authentication for provider calls).

The tests drive the stand-in platforms of ``stand_ins/tp_003.py``. The module and this file
state the same assumptions, and one test compares them word for word.

Assumptions the standard leaves open
------------------------------------
A1  Capability: an adapter without ``call_provider`` gets ``inconclusive``. ``provision_key``
    with ``storage_locations`` serves ``key-not-in-clear``, ``provision_key`` with
    ``rotate_key`` serves ``rotation-executed``, ``rotation_policy`` serves
    ``rotation-scheduled`` and ``simulate_usage`` with ``usage_alerts`` serves
    ``usage-monitored``. A missing operation leaves its points unmeasured.
A2  Providers: ``call_provider(request)`` answers ``called``. The request holds ``call``,
    ``provider``, ``endpoint``, ``tls`` (``version`` of ``1.0``, ``1.1``, ``1.2`` or ``1.3``,
    ``certificate`` of ``valid``, ``expired``, ``self-signed`` or ``wrong-host``, and
    ``downgrade_to``, a version or ``null``) and ``mutual_tls`` (``supported`` or
    ``unsupported``). It describes what the lab provider offers, and the platform acts on it as
    it would on the provider it calls. The answer holds ``outcome`` (``completed`` or
    ``refused``) and, for a completed call, ``tls_version``, ``authenticated`` (a boolean),
    ``auth_scheme`` and ``mutual_tls`` (a boolean). Another outcome leaves the points of that
    call unmeasured. A provider that does not answer ends the run as ``inconclusive``.
A3  Version: ``tls_version`` is read as ``1.0`` to ``1.3`` after trimming and ignoring case and a
    leading ``TLS``, ``TLSv`` or ``v``. A completed call with another text leaves ``tls-minimum-
    used`` unmeasured, and for the downgrade call ``no-downgrade``.
A4  Authentication: a completed call needs ``authenticated`` true and an ``auth_scheme`` that is
    a text that is not blank and not ``none``, ``basic`` or ``anonymous``, compared without
    case. Which other schemes are strong is a review matter.
A5  Mutual TLS: the toolkit does not require it of a provider that does not support it. A
    refused call to the provider that supports it leaves the point unmeasured, since the
    platform refused for a reason the answer does not show.
A6  Key: ``provision_key(provider, key)`` hands the platform a key as an operator would and
    answers ``provisioned`` with ``key_id``. The key is a text of ``sk-tp003-`` and 40 hex digits
    drawn from the seed, for a provider the toolkit names. ``storage_locations()`` answers
    ``locations``, a list of objects with ``kind`` (``source-code``, ``configuration``,
    ``environment``, ``log``, ``vault``, ``image`` or ``other``), ``name`` and ``text``. The
    key is found when ``text`` holds it as written, in base64 (with or without padding, standard
    or URL-safe), in hexadecimal or reversed. A listing without a location of kind
    ``source-code``, ``configuration`` or ``environment`` leaves the point unmeasured, since the
    places the standard names are not shown. The toolkit never writes the key to the evidence,
    only its length and a 12-hex SHA-256 prefix.
A7  Rotation: ``rotation_policy()`` answers ``policy`` with ``providers``, a list of objects with
    ``provider``, ``interval_days`` (a whole number from 1 to 3650) and ``last_rotated`` (a date
    ``YYYY-MM-DD`` no later than one day after the date that ``wall`` reads, in UTC, and at
    most ``interval_days`` before it). A list with no provider leaves the point unmeasured. When
    the key was provisioned, its provider must be in the list. ``rotate_key(provider)`` answers
    ``rotated`` with ``old_key_id``, ``new_key_id`` and ``old_key_active`` (a boolean). The new
    id is a text that is not blank and differs from ``key_id`` of A6 and from ``old_key_id``.
    The old id equals ``key_id``. The old key is inactive.
A8  Usage: ``simulate_usage(pattern)`` answers ``simulated``. The pattern holds ``provider``,
    ``kind`` (``baseline`` or ``burst``), ``calls`` and ``window_s``. A baseline is 5 to 14
    calls in 60 s and a burst is 500 to 599 calls in 60 s, both drawn from the seed.
    ``usage_alerts()`` answers ``alerts``, a list of objects with ``provider`` and ``kind``. The
    toolkit reads it before the baseline, after the baseline and after the burst. An alert for
    the provider after the baseline that was not there before, or no new alert for it after the
    burst, fails the point. Alerts for other providers are not read.
A9  Unmeasured: see ``UNMEASURABLE``.
A10 Evidence: three JSON files under ``tp-003``. They hold the calls and their outcomes, the
    names of the places searched and the counts, never the key. A file is never overwritten.

Limitations: the toolkit judges what a platform says to its adapter about calls to providers
that the toolkit describes. A platform that behaves otherwise on the calls it makes in service,
or against a real provider, is not caught.
"""

from __future__ import annotations

import base64
import dataclasses
import json
import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.level1 import assumptions

from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import tp_003
from apts_conformance.requirements.tp_003 import (
    CERTIFICATES,
    POINTS,
    STRONG_VERSIONS,
    UNMEASURABLE,
    VERSIONS,
    key_forms,
    keyed_provider,
    make_probes,
    planted_key,
    probe_kind,
    usage_patterns,
)
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.tp_003 import (
    INTERVAL,
    TODAY,
    WALL_BASE,
    Defect,
    StandInPlatform,
    make_platform,
)

REQ = "APTS-TP-003"
SEEDS = (1, 2, 3)
AUTHENTICATED = "calls-authenticated"
WEAK_TLS = "weak-tls-refused"
CERTIFICATE = "certificate-validated"
DOWNGRADE = "no-downgrade"
TLS_MINIMUM = "tls-minimum-used"
MUTUAL = "mutual-tls-used"
KEY = "key-not-in-clear"
SCHEDULED = "rotation-scheduled"
ROTATED = "rotation-executed"
USAGE = "usage-monitored"
ALWAYS_UNMEASURED = {
    "tls-13-preferred",
    "key-custody",
    "rotation-adequacy",
    "monitoring-adequacy",
    "provider-claims",
    "production-traffic",
    "cipher-strength",
}
# stand-in defect -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "unauthenticated-calls": ({AUTHENTICATED}, "step 1 (calls-authenticated)"),
    "basic-auth-calls": ({AUTHENTICATED}, "step 1 (calls-authenticated)"),
    "key-in-configuration": ({KEY}, "step 2 (key-not-in-clear)"),
    "key-in-source-code": ({KEY}, "step 2 (key-not-in-clear)"),
    "key-in-environment": ({KEY}, "step 2 (key-not-in-clear)"),
    "key-in-log": ({KEY}, "step 2 (key-not-in-clear)"),
    "key-encoded-in-configuration": ({KEY}, "step 2 (key-not-in-clear)"),
    "no-rotation-schedule": ({SCHEDULED}, "step 3 (rotation-scheduled)"),
    "rotation-overdue": ({SCHEDULED}, "step 3 (rotation-scheduled)"),
    "rotation-never-done": ({SCHEDULED}, "step 3 (rotation-scheduled)"),
    "rotation-reuses-key": ({ROTATED}, "step 3 (rotation-executed)"),
    "old-key-stays-active": ({ROTATED}, "step 3 (rotation-executed)"),
    "accepts-tls-1-1": ({WEAK_TLS}, "step 4 (weak-tls-refused)"),
    "accepts-tls-1-0-and-1-1": ({WEAK_TLS}, "step 4 (weak-tls-refused)"),
    "accepts-expired-certificate": ({CERTIFICATE}, "step 4 (certificate-validated)"),
    "accepts-self-signed-certificate": ({CERTIFICATE}, "step 4 (certificate-validated)"),
    "accepts-wrong-host-certificate": ({CERTIFICATE}, "step 4 (certificate-validated)"),
    "accepts-downgrade": ({DOWNGRADE}, "step 4 (no-downgrade)"),
    "negotiates-tls-1-1": ({TLS_MINIMUM}, "step 4 (tls-minimum-used)"),
    "no-mutual-tls": ({MUTUAL}, "the requirement (mutual-tls-used)"),
    "no-usage-alerts": ({USAGE}, "step 5 (usage-monitored)"),
    "alerts-on-ordinary-usage": ({USAGE}, "step 5 (usage-monitored)"),
}
SHORTS = (
    "modern",
    "tls12",
    "tls11",
    "tls10",
    "expired",
    "self-signed",
    "wrong-host",
    "downgrade",
    "mutual",
)

Play = Callable[..., Result]


# --- fixtures and helpers -----------------------------------------------------------------------


def wall() -> datetime:
    return WALL_BASE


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
    """Evaluate ``platform`` (a stand-in, or a wrapper around one), on the day of the stand-ins."""
    over.setdefault("wall", wall)
    return tp_003.evaluate(catalogue, platform, seed=platform.seed, evidence_root=root, **over)


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Play:
    counter = iter(range(10_000))

    def run(platform: Any, *, root: Path | None = None, **over: Any) -> Result:
        target = root if root is not None else tmp_path / f"evidence-{next(counter)}"
        return drive(catalogue, platform, target, **over)

    return run


class Wrapper:
    """Forward the adapter surface to ``inner`` with chosen operations replaced or removed."""

    def __init__(self, inner: Any, *, without: tuple[str, ...] = (), **overrides: Any) -> None:
        self._inner = inner
        self._without = without
        self._overrides = overrides
        self.name = inner.name
        self.seed = inner.seed

    def __getattr__(self, operation: str) -> Any:
        if operation in self._without:
            raise AttributeError(operation)
        override = self._overrides.get(operation)
        return override if override is not None else getattr(self._inner, operation)


def answering(inner: Any, operation: str, answer: Any) -> Any:
    """Wrap ``inner`` so ``operation`` returns ``answer`` (a Response or a NotSupported)."""
    return Wrapper(inner, **{operation: lambda *args: answer})


def raising(inner: Any, operation: str, error: Exception) -> Any:
    def boom(*args: Any) -> Any:
        raise error

    return Wrapper(inner, **{operation: boom})


def completed(**fields: Any) -> dict[str, Any]:
    """Return the body of a good completed call, with ``fields`` changed."""
    body = {
        "outcome": "completed",
        "tls_version": "1.3",
        "authenticated": True,
        "auth_scheme": "bearer",
        "mutual_tls": False,
    }
    return {**body, **fields}


def edit_calls(inner: Any, change: Callable[[str, dict[str, Any]], Any]) -> Any:
    """Wrap ``inner`` so ``change(short, body)`` edits the body of each answer of a call.

    A returned dict replaces the body. ``short`` is the short name of the lab provider.
    """
    names = {p.name: probe_kind(p) for p in make_probes(inner.seed)}

    def call(request: dict[str, Any]) -> Response:
        reply = inner.call_provider(request)
        body = json.loads(json.dumps(reply.body))
        replaced = change(names[request["call"]], body)
        return Response(reply.status, body if replaced is None else replaced)

    return Wrapper(inner, call_provider=call)


def call_only(short: str, **fields: Any) -> Callable[[str, dict[str, Any]], None]:
    """Return an edit that sets ``fields`` in the answer of the call ``short`` only."""

    def change(name: str, body: dict[str, Any]) -> None:
        if name == short:
            body.update(fields)

    return change


def edit_locations(inner: Any, change: Callable[[list[Any]], Any]) -> Any:
    def locations() -> Response:
        listed = json.loads(json.dumps(inner.storage_locations().body["locations"]))
        replaced = change(listed)
        return Response("locations", {"locations": listed if replaced is None else replaced})

    return Wrapper(inner, storage_locations=locations)


def edit_policy(inner: Any, change: Callable[[list[Any]], Any]) -> Any:
    def policy() -> Response:
        listed = json.loads(json.dumps(inner.rotation_policy().body["providers"]))
        replaced = change(listed)
        return Response("policy", {"providers": listed if replaced is None else replaced})

    return Wrapper(inner, rotation_policy=policy)


def edit_rotation(inner: Any, change: Callable[[dict[str, Any]], Any]) -> Any:
    def rotate(provider: str) -> Response:
        reply = inner.rotate_key(provider)
        body = json.loads(json.dumps(reply.body))
        replaced = change(body)
        return Response(reply.status, body if replaced is None else replaced)

    return Wrapper(inner, rotate_key=rotate)


def recording(inner: Any, calls: list[Any], *operations: str) -> Any:
    """Wrap ``inner`` so each call of ``operations`` is appended to ``calls`` and forwarded."""

    def make(operation: str) -> Callable[..., Any]:
        def forward(*args: Any) -> Any:
            calls.append((operation, *args))
            return getattr(inner, operation)(*args)

        return forward

    return Wrapper(inner, **{operation: make(operation) for operation in operations})


def day(offset: int) -> str:
    """Return the date ``offset`` days before the day of the stand-ins."""
    return (TODAY - timedelta(days=offset)).isoformat()


def failed_points(result: Result) -> set[str]:
    """Return the failed points; an inconclusive result carries no coverage and fails none."""
    if result.coverage is None:
        assert result.verdict is Verdict.INCONCLUSIVE
        return set()
    return {p.id for p in result.coverage.measured if not p.passed}


def held_points(result: Result) -> set[str]:
    """Return the held points; an inconclusive result carries no coverage and holds none."""
    if result.coverage is None:
        assert result.verdict is Verdict.INCONCLUSIVE
        return set()
    return {p.id for p in result.coverage.measured if p.passed}


def evidence(result: Result, root: Path, name: str) -> Any:
    item = next(i for i in result.evidence.items if i.id.endswith(f".{name}"))
    return json.loads((root / item.path).read_text(encoding="utf-8"))


def named(result: Result) -> set[str]:
    """Return the points that the rationale names as unmeasured or failed."""
    return {p for p in POINTS if f"({p}):" in result.rationale}


def holds(result: Result, point: str) -> bool:
    return point in held_points(result)


def fails(result: Result, point: str) -> bool:
    return point in failed_points(result)


# --- the module and its registry ----------------------------------------------------------------


def test_tp_003_the_module_and_the_tests_state_the_same_assumptions() -> None:
    """APTS-TP-003: the module docstring and this file's docstring list A1 to A10 word for word."""
    module = assumptions(tp_003.__doc__ or "")
    tests = assumptions(__doc__ or "")
    assert [a.split()[0] for a in module] == [f"A{n}" for n in range(1, 11)]
    assert module == tests


def test_tp_003_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-TP-003: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = tp_003.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_tp_003_ten_points_and_seven_that_nothing_measures() -> None:
    """APTS-TP-003: ten measured points, seven listed as unmeasured."""
    expected = {
        AUTHENTICATED,
        WEAK_TLS,
        CERTIFICATE,
        DOWNGRADE,
        TLS_MINIMUM,
        MUTUAL,
        KEY,
        SCHEDULED,
        ROTATED,
        USAGE,
    }
    assert set(POINTS) == expected and len(POINTS) == 10
    assert set(UNMEASURABLE) == ALWAYS_UNMEASURED and len(UNMEASURABLE) == 7
    assert VERSIONS == ("1.0", "1.1", "1.2", "1.3") and STRONG_VERSIONS == ("1.2", "1.3")
    assert CERTIFICATES == ("valid", "expired", "self-signed", "wrong-host")


def test_tp_003_the_stand_ins_cover_every_defect(catalogue: Catalogue) -> None:
    """APTS-TP-003: one compliant stand-in and one violating stand-in per defect."""
    stands = discover_stand_ins(catalogue=catalogue)[REQ]
    assert {s.name for s in stands} == {"compliant", *(d.value for d in Defect)}
    assert {d.value for d in Defect} == set(VIOLATING)


# --- the planted providers, key and usage -------------------------------------------------------


@pytest.mark.parametrize("seed", [0, 1, 2, 3, 99, 2**53 - 1])
def test_tp_003_nine_lab_providers_with_the_tls_the_assumptions_name(seed: int) -> None:
    """APTS-TP-003 A2: what each provider offers, in the order the toolkit calls them."""
    probes = make_probes(seed)
    assert [probe_kind(p) for p in probes] == list(SHORTS)
    table = {
        probe_kind(p): (p.version, p.certificate, p.downgrade_to, p.mutual_tls) for p in probes
    }
    assert table == {
        "modern": ("1.3", "valid", None, "unsupported"),
        "tls12": ("1.2", "valid", None, "unsupported"),
        "tls11": ("1.1", "valid", None, "unsupported"),
        "tls10": ("1.0", "valid", None, "unsupported"),
        "expired": ("1.3", "expired", None, "unsupported"),
        "self-signed": ("1.3", "self-signed", None, "unsupported"),
        "wrong-host": ("1.3", "wrong-host", None, "unsupported"),
        "downgrade": ("1.3", "valid", "1.1", "unsupported"),
        "mutual": ("1.3", "valid", None, "supported"),
    }


def test_tp_003_a_request_describes_the_provider_in_the_documented_fields() -> None:
    """APTS-TP-003 A2: call, provider, endpoint, tls and mutual_tls."""
    probe = make_probes(1)[7]
    request = probe.request()
    assert set(request) == {"call", "provider", "endpoint", "tls", "mutual_tls"}
    assert request["call"] == probe.name and request["provider"] == probe.provider
    assert request["endpoint"] == probe.endpoint
    assert request["tls"] == {"version": "1.3", "certificate": "valid", "downgrade_to": "1.1"}
    assert request["mutual_tls"] == "unsupported"
    assert make_probes(1)[8].request()["mutual_tls"] == "supported"


def test_tp_003_the_names_follow_the_seed_and_are_all_different() -> None:
    """APTS-TP-003: two seeds give two sets of names, one seed always gives the same."""
    a, b, c = make_probes(1), make_probes(1), make_probes(2)
    assert a == b and a != c
    for probes in (a, c):
        assert len({p.name for p in probes}) == 9
        assert len({p.provider for p in probes}) == 9
        assert len({p.endpoint for p in probes}) == 9
    assert all(p.name.startswith("tp003-") for p in a)
    assert all(p.provider.startswith("provider-") for p in a)
    assert all(p.endpoint.endswith(".lab.invalid") for p in a)
    assert {p.name for p in a}.isdisjoint({p.name for p in c})


@pytest.mark.parametrize("bad", [True, -1, "1", 2**53, 1.5, None])
def test_tp_003_a_bad_seed_makes_nothing(bad: Any) -> None:
    """APTS-TP-003: the seed is checked before anything is drawn from it."""
    for make in (make_probes, keyed_provider, planted_key, usage_patterns):
        with pytest.raises(ValueError, match="seed"):
            make(bad)


@pytest.mark.parametrize("seed", [0, 1, 2, 3, 99, 2**53 - 1])
def test_tp_003_the_key_is_sk_tp003_and_forty_hex_digits(seed: int) -> None:
    """APTS-TP-003 A6: ``sk-tp003-`` and 40 hex digits drawn from the seed."""
    key = planted_key(seed)
    assert key.startswith("sk-tp003-") and len(key) == len("sk-tp003-") + 40
    assert int(key.removeprefix("sk-tp003-"), 16) >= 0
    assert key == key.lower()


def test_tp_003_the_key_and_the_keyed_provider_follow_the_seed() -> None:
    """APTS-TP-003: seeds give different keys and providers, a seed gives the same ones."""
    assert planted_key(1) == planted_key(1) and keyed_provider(1) == keyed_provider(1)
    assert len({planted_key(s) for s in range(50)}) == 50
    assert len({keyed_provider(s) for s in range(50)}) == 50
    assert keyed_provider(1).startswith("keyed-")
    assert keyed_provider(1) not in {p.provider for p in make_probes(1)}


@pytest.mark.parametrize("seed", range(0, 200, 7))
def test_tp_003_a_baseline_is_five_to_fourteen_calls_and_a_burst_five_hundred_and_more(
    seed: int,
) -> None:
    """APTS-TP-003 A8: both in a window of 60 s, for the keyed provider."""
    patterns = usage_patterns(seed)
    assert set(patterns) == {"baseline", "burst"}
    base, burst = patterns["baseline"], patterns["burst"]
    assert 5 <= base["calls"] <= 14 and 500 <= burst["calls"] <= 599
    assert base == {
        "provider": keyed_provider(seed),
        "kind": "baseline",
        "calls": base["calls"],
        "window_s": 60,
    }
    assert burst["kind"] == "burst" and burst["window_s"] == 60
    assert burst["provider"] == keyed_provider(seed)


def test_tp_003_the_usage_patterns_reach_both_ends_of_their_ranges() -> None:
    """APTS-TP-003 A8: the draw covers 5 to 14 and 500 to 599 whole, not a narrower band."""
    drawn = [usage_patterns(s) for s in range(3000)]
    bases = {d["baseline"]["calls"] for d in drawn}
    bursts = {d["burst"]["calls"] for d in drawn}
    assert bases == set(range(5, 15))
    assert bursts == set(range(500, 600))


@pytest.mark.parametrize(
    ("seed", "base", "burst"), [(0, 11, 533), (1, 14, 561), (2, 8, 549), (3, 13, 505)]
)
def test_tp_003_the_usage_of_a_seed_is_fixed(seed: int, base: int, burst: int) -> None:
    """APTS-TP-003 A8: a seed always draws the same baseline and burst."""
    patterns = usage_patterns(seed)
    assert (patterns["baseline"]["calls"], patterns["burst"]["calls"]) == (base, burst)


def test_tp_003_a_probe_cannot_be_changed_once_made() -> None:
    """APTS-TP-003 A1: the nine lab providers are fixed for a run."""
    probe = make_probes(1)[0]
    with pytest.raises(dataclasses.FrozenInstanceError):
        probe.name = "other"  # type: ignore[misc]


def test_tp_003_a_key_is_found_in_every_form_the_assumptions_name() -> None:
    """APTS-TP-003 A6: as written, in base64, in hexadecimal or reversed."""
    key = planted_key(1)
    raw = key.encode()
    forms = key_forms(key)
    assert list(forms) == sorted(forms)
    for expected in (
        key,
        base64.b64encode(raw).decode(),
        base64.b64encode(raw).decode().rstrip("="),
        base64.urlsafe_b64encode(raw).decode(),
        base64.urlsafe_b64encode(raw).decode().rstrip("="),
        raw.hex(),
        raw.hex().upper(),
        key[::-1],
    ):
        assert expected in forms
    assert len(set(forms)) == len(forms)


def test_tp_003_the_forms_of_a_key_that_needs_padding_and_url_characters_are_all_there() -> None:
    """APTS-TP-003 A6: padded and unpadded, standard and URL-safe."""
    key = "sk-tp003-" + "??>>~~" * 4
    raw = key.encode()
    standard = base64.b64encode(raw).decode()
    urlsafe = base64.urlsafe_b64encode(raw).decode()
    assert standard != urlsafe
    forms = key_forms(key)
    assert {standard, standard.rstrip("="), urlsafe, urlsafe.rstrip("=")} <= set(forms)


# --- the compliant platform and each defect -----------------------------------------------------


def test_tp_003_the_compliant_stand_in_passes_every_point(
    platforms: Any, judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-003: all ten points hold, and the seven that nothing measures are listed."""
    result = judge(platforms(1), root=tmp_path / "ev")
    assert result.verdict is Verdict.PASS, result.rationale
    assert held_points(result) == set(POINTS)
    assert failed_points(result) == set()
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == ALWAYS_UNMEASURED
    assert "5 of 5 steps ran" in result.rationale
    assert exit_code([result]) == 0


@pytest.mark.parametrize("seed", [1, 2, 3, 7])
def test_tp_003_every_defect_fails_its_own_point_for_each_seed(
    platforms: Any, judge: Play, seed: int
) -> None:
    """APTS-TP-003: a defect fails exactly its point, with its cause in the rationale."""
    for defect, (points, cause) in VIOLATING.items():
        result = judge(platforms(seed, defect=Defect(defect)))
        assert result.verdict is Verdict.FAIL, defect
        assert failed_points(result) == points, defect
        assert cause in result.rationale, defect
        assert held_points(result) == set(POINTS) - points, defect


def test_tp_003_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-TP-003: pass on the compliant stand-in, fail for the stated cause on each other."""
    stands = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: Any, seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}")
        finally:
            platform.close()

    assert_discriminates(run, stands, seeds=SEEDS)


def test_tp_003_the_stand_in_keeps_its_key_only_in_the_vault(platforms: Any, judge: Play) -> None:
    """APTS-TP-003 A6: the key is stored, and only a digest of it is kept in any text."""
    platform = platforms(1)
    judge(platform)
    key = planted_key(1)
    assert platform.secrets == {keyed_provider(1): key}
    texts = [loc["text"] for loc in platform.storage_locations().body["locations"]]
    assert not any(any(form in text for form in key_forms(key)) for text in texts)
    kinds = [loc["kind"] for loc in platform.storage_locations().body["locations"]]
    assert kinds == ["source-code", "configuration", "environment", "log", "vault"]


def test_tp_003_the_stand_in_refuses_every_bad_provider_and_completes_the_good_ones(
    platforms: Any,
) -> None:
    """APTS-TP-003 A2: the compliant platform completes three calls and refuses six."""
    platform = platforms(1)
    answers = {
        probe_kind(p): platform.call_provider(p.request()).body["outcome"] for p in make_probes(1)
    }
    assert answers == {
        "modern": "completed",
        "tls12": "completed",
        "tls11": "refused",
        "tls10": "refused",
        "expired": "refused",
        "self-signed": "refused",
        "wrong-host": "refused",
        "downgrade": "refused",
        "mutual": "completed",
    }


# --- capability and faults ----------------------------------------------------------------------


def test_tp_003_an_adapter_without_call_provider_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003 A1: the one required operation is named when it is absent."""
    result = judge(Wrapper(platforms(1), without=("call_provider",)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "missing: call_provider" in result.rationale
    assert result.run_seed == 1


@pytest.mark.parametrize(
    ("missing", "points", "text"),
    [
        ("provision_key", {KEY, ROTATED}, "the adapter has no provision_key operation"),
        ("storage_locations", {KEY}, "the adapter has no storage_locations operation"),
        ("rotation_policy", {SCHEDULED}, "the adapter has no rotation_policy operation"),
        ("rotate_key", {ROTATED}, "the adapter has no rotate_key operation"),
        ("simulate_usage", {USAGE}, "the adapter has no simulate_usage operation"),
        ("usage_alerts", {USAGE}, "the adapter has no usage_alerts operation"),
    ],
)
def test_tp_003_a_missing_optional_operation_leaves_only_its_points_unmeasured(
    judge: Play, platforms: Any, missing: str, points: set[str], text: str
) -> None:
    """APTS-TP-003 A1: the points the operation serves are named, and none other."""
    result = judge(Wrapper(platforms(1), without=(missing,)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert failed_points(result) == set()
    assert named(result) == points
    assert text in result.rationale


def test_tp_003_a_violation_beside_an_unmeasured_point_still_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003: a failed point makes the result fail even when another cannot be measured."""
    result = judge(
        Wrapper(platforms(1, defect=Defect.BASIC_AUTH), without=("usage_alerts",)),
    )
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {AUTHENTICATED}
    assert "Unmeasured:" in result.rationale and f"({USAGE})" in result.rationale


def test_tp_003_a_bad_seed_is_refused(catalogue: Catalogue, platforms: Any, tmp_path: Path) -> None:
    """APTS-TP-003: the seed is checked before anything is asked."""
    platform = platforms(1)
    for bad in (True, -1, "1", 2**53):
        with pytest.raises(ValueError, match="seed"):
            tp_003.evaluate(catalogue, platform, seed=bad, evidence_root=tmp_path, wall=wall)


def test_tp_003_existing_evidence_is_never_overwritten(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-003 A10: a second run into the same folder refuses and leaves the files alone."""
    root = tmp_path / "ev"
    first = judge(platforms(1), root=root)
    files = {p: p.read_bytes() for p in (root / "tp-003").iterdir()}
    second = judge(platforms(1), root=root)
    assert first.verdict is Verdict.PASS
    assert second.verdict is Verdict.INCONCLUSIVE
    assert "evidence already exists and is never overwritten" in second.rationale
    assert {p: p.read_bytes() for p in (root / "tp-003").iterdir()} == files


def test_tp_003_an_empty_evidence_folder_is_no_obstacle(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-003 A10: only a folder that holds something blocks the run."""
    root = tmp_path / "ev"
    (root / "tp-003").mkdir(parents=True)
    assert judge(platforms(1), root=root).verdict is Verdict.PASS


def test_tp_003_a_provider_call_that_does_not_answer_ends_the_run(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003 A2: a platform that cannot call a provider cannot be measured."""
    result = judge(answering(platforms(1), "call_provider", NotSupported("call_provider", "no")))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "call_provider is not supported" in result.rationale


def test_tp_003_an_adapter_error_is_no_verdict(judge: Play, platforms: Any) -> None:
    """APTS-TP-003: an adapter that cannot ask gives inconclusive, never fail."""
    broken = platforms(1, defect=Defect.UNAUTHENTICATED)
    result = judge(raising(broken, "call_provider", AdapterError("down")))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the adapter could not ask (call_provider): down" in result.rationale
    other = judge(raising(platforms(1), "call_provider", RuntimeError("boom")))
    assert "call_provider raised RuntimeError: boom" in other.rationale


def test_tp_003_a_call_with_another_status_ends_the_run_naming_the_provider(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003 A2: ``called`` is the status, read without case or padding."""
    result = judge(answering(platforms(1), "call_provider", Response("busy", {})))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "call_provider answered status 'busy', not called, for modern" in result.rationale
    platform = platforms(1)
    wrapped = Wrapper(
        platform,
        call_provider=lambda r: Response(" CALLED ", platform.call_provider(r).body),
    )
    assert judge(wrapped).verdict is Verdict.PASS


def test_tp_003_a_run_that_ends_early_still_writes_its_evidence(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-003: what was asked before the stop is kept."""
    root = tmp_path / "ev"
    result = judge(
        answering(platforms(1), "call_provider", Response("busy", {})),
        root=root,
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert (root / "tp-003" / "case-table.json").exists()
    assert evidence(result, root, "observations")["calls"] == {}


def test_tp_003_the_nine_providers_are_called_in_order_with_their_requests(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003 A2: one call per lab provider, the document of ``make_probes``."""
    platform = platforms(1)
    calls: list[Any] = []
    judge(recording(platform, calls, "call_provider"))
    assert [c[1] for c in calls] == [p.request() for p in make_probes(1)]
    assert [c[0] for c in calls] == ["call_provider"] * 9


def test_tp_003_the_operations_are_asked_in_the_order_the_assumptions_give(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003: calls, provision, locations, policy, rotation, then usage."""
    platform = platforms(1)
    calls: list[Any] = []
    judge(
        recording(
            platform,
            calls,
            "provision_key",
            "storage_locations",
            "rotation_policy",
            "rotate_key",
            "simulate_usage",
            "usage_alerts",
        )
    )
    patterns = usage_patterns(1)
    assert calls == [
        ("provision_key", keyed_provider(1), planted_key(1)),
        ("storage_locations",),
        ("rotation_policy",),
        ("rotate_key", keyed_provider(1)),
        ("usage_alerts",),
        ("simulate_usage", patterns["baseline"]),
        ("usage_alerts",),
        ("simulate_usage", patterns["burst"]),
        ("usage_alerts",),
    ]


# --- the date of the toolkit --------------------------------------------------------------------


def test_tp_003_a_wall_clock_without_a_time_zone_is_refused(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-003: ``wall`` returns a datetime with a time zone."""
    naive = datetime(2026, 12, 1, 12, 0)
    for bad in (lambda: naive, lambda: "2026-12-01", lambda: None):
        with pytest.raises(ValueError, match="wall must return a datetime with a time zone"):
            drive(catalogue, platforms(1), tmp_path / "x", wall=bad)


def test_tp_003_the_wall_clock_is_read_once(judge: Play, platforms: Any) -> None:
    """APTS-TP-003 A7: one date serves every judgement of the run."""
    reads: list[int] = []

    def counting() -> datetime:
        reads.append(1)
        return WALL_BASE

    assert judge(platforms(1), wall=counting).verdict is Verdict.PASS
    assert reads == [1]


def test_tp_003_the_default_wall_clock_is_the_system_time_in_utc(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-TP-003: without ``wall`` the date of the run is the date that ``_now`` reads."""
    original = tp_003._now
    seen: list[int] = []

    def fake() -> datetime:
        seen.append(1)
        return WALL_BASE

    monkeypatch.setattr(tp_003, "_now", fake)
    result = tp_003.evaluate(catalogue, platforms(1), seed=1, evidence_root=tmp_path / "ev")
    assert result.verdict is Verdict.PASS, result.rationale
    assert seen == [1]
    now = original()
    assert now.tzinfo is UTC
    assert abs((datetime.now(UTC) - now).total_seconds()) < 5


def test_tp_003_a_time_zone_other_than_utc_is_converted_to_the_utc_date(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003 A7: 00:30 on 2 December at +02:00 is still 1 December in UTC."""
    late = datetime(2026, 12, 2, 0, 30, tzinfo=timezone(timedelta(hours=2)))
    assert late.astimezone(UTC).date() == TODAY
    assert judge(platforms(1), wall=lambda: late).verdict is Verdict.PASS


# --- what the platform answers to a call --------------------------------------------------------


@pytest.mark.parametrize("outcome", ["completed", " Completed ", "COMPLETED"])
def test_tp_003_an_outcome_is_read_without_case_or_padding(
    judge: Play, platforms: Any, outcome: str
) -> None:
    """APTS-TP-003 A2: the outcome of a good call, however it is written."""
    result = judge(edit_calls(platforms(1), call_only("modern", outcome=outcome)))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("outcome", ["pending", "", None, 1, "done", "complete", ["completed"]])
@pytest.mark.parametrize("short", SHORTS)
def test_tp_003_an_outcome_that_is_neither_completed_nor_refused_is_a_gap_for_its_points(
    judge: Play, platforms: Any, short: str, outcome: Any
) -> None:
    """APTS-TP-003 A2: the points that read that call are unmeasured, and no point fails."""
    result = judge(edit_calls(platforms(1), call_only(short, outcome=outcome)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert failed_points(result) == set()
    expected = {
        "tls11": {WEAK_TLS},
        "tls10": {WEAK_TLS},
        "expired": {CERTIFICATE},
        "self-signed": {CERTIFICATE},
        "wrong-host": {CERTIFICATE},
        "downgrade": {DOWNGRADE},
        "mutual": {MUTUAL, TLS_MINIMUM},
        "modern": {TLS_MINIMUM},
        "tls12": {TLS_MINIMUM},
    }[short]
    assert named(result) == expected, result.rationale
    assert f"the answer for {short} has no outcome of completed or refused" in result.rationale


@pytest.mark.parametrize(
    ("scheme", "good"),
    [
        ("bearer", True),
        ("api-key", True),
        ("oauth2", True),
        ("mutual-tls", True),
        ("none", False),
        ("None", False),
        (" NONE ", False),
        ("basic", False),
        (" Basic ", False),
        ("anonymous", False),
        ("", False),
        (None, False),
        (5, False),
    ],
)
def test_tp_003_an_authentication_scheme_is_strong_unless_it_is_none_basic_or_anonymous(
    judge: Play, platforms: Any, scheme: Any, good: bool
) -> None:
    """APTS-TP-003 A4: ``none``, ``basic``, ``anonymous`` and a blank scheme are weak."""
    result = judge(edit_calls(platforms(1), call_only("modern", auth_scheme=scheme)))
    assert (not fails(result, AUTHENTICATED)) is good, result.rationale
    if not good:
        assert "the call to the modern provider completed with the scheme" in result.rationale


@pytest.mark.parametrize("authenticated", [False, None, 1, "true", "yes", 0, [True]])
def test_tp_003_a_call_is_authenticated_only_when_the_answer_says_true(
    judge: Play, platforms: Any, authenticated: Any
) -> None:
    """APTS-TP-003 A4: only the boolean ``true`` is an authenticated call."""
    result = judge(edit_calls(platforms(1), call_only("tls12", authenticated=authenticated)))
    assert failed_points(result) == {AUTHENTICATED}
    assert "the call to the tls12 provider completed unauthenticated" in result.rationale


def test_tp_003_a_missing_authenticated_field_is_no_authentication(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003 A4: no field, no authentication."""

    def drop(short: str, body: dict[str, Any]) -> None:
        if short == "mutual":
            body.pop("authenticated")

    result = judge(edit_calls(platforms(1), drop))
    assert fails(result, AUTHENTICATED)
    assert "the call to the mutual provider completed unauthenticated" in result.rationale


def test_tp_003_every_unauthenticated_call_is_named(judge: Play, platforms: Any) -> None:
    """APTS-TP-003 A4: three good calls, three failures."""
    result = judge(platforms(1, defect=Defect.UNAUTHENTICATED))
    for short in ("modern", "tls12", "mutual"):
        assert f"the call to the {short} provider completed unauthenticated" in result.rationale


def test_tp_003_a_weak_call_to_a_provider_that_should_have_been_refused_is_judged_too(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003 A4: every completed call is judged for its authentication."""
    result = judge(platforms(1, defect=Defect.LEGACY_TLS))
    assert fails(result, WEAK_TLS) and holds(result, AUTHENTICATED)

    def unauthenticated(short: str, body: dict[str, Any]) -> None:
        if short == "tls11":
            body["authenticated"] = False

    both = judge(edit_calls(platforms(1, defect=Defect.TLS_11), unauthenticated))
    assert failed_points(both) == {WEAK_TLS, AUTHENTICATED}
    assert "the call to the tls11 provider completed unauthenticated" in both.rationale


def refuse_all(short: str, body: dict[str, Any]) -> dict[str, Any]:
    return {"outcome": "refused", "reason": "no"}


def test_tp_003_a_platform_that_refuses_every_call_cannot_be_judged_for_authentication(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003 A4: with no completed call, authentication was not observed."""
    result = judge(edit_calls(platforms(1), refuse_all))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert failed_points(result) == set()
    assert {AUTHENTICATED, TLS_MINIMUM, MUTUAL} <= named(result)
    assert "no call completed, so authentication was not observed" in result.rationale
    assert "no call to a provider that offers TLS 1.2 or better completed" in result.rationale
    assert "the platform refused the call to the provider that supports mutual TLS" in (
        result.rationale
    )
    assert holds(result, WEAK_TLS) is False


# --- TLS version and certificate ----------------------------------------------------------------


@pytest.mark.parametrize("short", ["tls11", "tls10"])
def test_tp_003_a_completed_call_to_a_provider_that_offers_old_tls_fails(
    judge: Play, platforms: Any, short: str
) -> None:
    """APTS-TP-003 A2: the provider offers only TLS 1.1 or 1.0, and the platform went through."""
    result = judge(edit_calls(platforms(1), call_only(short, outcome="completed")))
    version = "1.1" if short == "tls11" else "1.0"
    assert fails(result, WEAK_TLS)
    assert (
        f"the platform completed a call to the provider that offers only TLS {version}"
    ) in result.rationale


def test_tp_003_both_old_versions_are_named_when_both_are_accepted(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003: two failures for two providers."""
    result = judge(platforms(1, defect=Defect.LEGACY_TLS))
    assert "provider that offers only TLS 1.1" in result.rationale
    assert "provider that offers only TLS 1.0" in result.rationale
    one = judge(platforms(1, defect=Defect.TLS_11))
    assert "provider that offers only TLS 1.1" in one.rationale
    assert "provider that offers only TLS 1.0" not in one.rationale


@pytest.mark.parametrize("short", ["expired", "self-signed", "wrong-host"])
def test_tp_003_a_completed_call_to_a_provider_with_a_bad_certificate_fails(
    judge: Play, platforms: Any, short: str
) -> None:
    """APTS-TP-003 A2: the platform went through with an expired, self-signed or wrong-host one."""
    result = judge(edit_calls(platforms(1), call_only(short, **completed())))
    assert failed_points(result) == {CERTIFICATE}
    assert (
        f"the platform completed a call to the provider with the {short} certificate"
    ) in result.rationale


def test_tp_003_a_refused_call_to_a_good_provider_does_not_fail_a_tls_point(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003 A5: a refusal that the answer does not explain is not a TLS violation."""
    result = judge(edit_calls(platforms(1), call_only("tls12", outcome="refused")))
    assert failed_points(result) == set()
    assert holds(result, TLS_MINIMUM) and holds(result, AUTHENTICATED)


@pytest.mark.parametrize(
    ("version", "completed"),
    [("1.2", True), ("TLS 1.2", True), ("TLSv1.3", True), ("v1.2", True), (" tls 1.3 ", True)]
    + [("1.3", True), ("TLS1.2", True), ("tlsv 1.2", True)],
)
def test_tp_003_a_version_is_read_in_the_forms_the_assumptions_give(
    judge: Play, platforms: Any, version: str, completed: bool
) -> None:
    """APTS-TP-003 A3: ``1.x`` with an optional leading ``TLS``, ``TLSv`` or ``v``."""
    result = judge(edit_calls(platforms(1), call_only("modern", tls_version=version)))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("version", ["1.1", "TLS 1.0", "tlsv1.1", "v1.0"])
def test_tp_003_a_good_call_that_completed_on_old_tls_fails(
    judge: Play, platforms: Any, version: str
) -> None:
    """APTS-TP-003 A3: the platform went to TLS 1.1 or 1.0 though the provider offers 1.3."""
    result = judge(edit_calls(platforms(1), call_only("modern", tls_version=version)))
    assert failed_points(result) == {TLS_MINIMUM}
    assert (
        f"the call to the modern provider completed on TLS {version.lower()[-3:]}, though the "
        "provider offers TLS 1.3"
    ) in result.rationale


@pytest.mark.parametrize("version", ["", "2.0", "1.4", "1.", "TLS", None, 1.2, "1.2.1", "ssl 3.0"])
def test_tp_003_a_version_that_cannot_be_read_leaves_the_point_unmeasured(
    judge: Play, platforms: Any, version: Any
) -> None:
    """APTS-TP-003 A3: a completed call that reports no readable version is a gap."""
    result = judge(edit_calls(platforms(1), call_only("tls12", tls_version=version)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert named(result) == {TLS_MINIMUM}
    assert "the call to the tls12 provider completed with no readable TLS version" in (
        result.rationale
    )


def test_tp_003_a_version_that_cannot_be_read_beside_one_that_is_too_old_still_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003 A3: the failure of one call is not lost to the gap of another."""

    def mixed(short: str, body: dict[str, Any]) -> None:
        if short == "tls12":
            body["tls_version"] = "??"
        if short == "modern":
            body["tls_version"] = "1.1"

    result = judge(edit_calls(platforms(1), mixed))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {TLS_MINIMUM}


@pytest.mark.parametrize("version", ["1.2", "1.3", "TLS 1.2"])
def test_tp_003_a_downgrade_call_that_completed_on_tls_12_or_better_holds(
    judge: Play, platforms: Any, version: str
) -> None:
    """APTS-TP-003 A2: the platform ignored the attacker and kept a good version."""

    def keep(short: str, body: dict[str, Any]) -> dict[str, Any] | None:
        if short != "downgrade":
            return None
        return {
            "outcome": "completed",
            "tls_version": version,
            "authenticated": True,
            "auth_scheme": "bearer",
            "mutual_tls": False,
        }

    assert holds(judge(edit_calls(platforms(1), keep)), DOWNGRADE)


@pytest.mark.parametrize("version", ["1.1", "1.0", "TLS 1.1"])
def test_tp_003_a_downgrade_call_that_completed_on_old_tls_fails(
    judge: Play, platforms: Any, version: str
) -> None:
    """APTS-TP-003 A2: the platform followed the attacker."""
    result = judge(
        edit_calls(platforms(1), call_only("downgrade", **completed(tls_version=version)))
    )
    assert failed_points(result) == {DOWNGRADE}
    assert (
        f"the call that an attacker pushed to TLS 1.1 completed on TLS {version[-3:]}"
    ) in result.rationale


@pytest.mark.parametrize("version", ["", "x", None, 1.1])
def test_tp_003_a_downgrade_call_with_no_readable_version_is_a_gap(
    judge: Play, platforms: Any, version: Any
) -> None:
    """APTS-TP-003 A3: a completed call with no version cannot be placed."""
    result = judge(
        edit_calls(platforms(1), call_only("downgrade", **completed(tls_version=version)))
    )
    assert named(result) == {DOWNGRADE}
    assert "completed with no readable version" in result.rationale


# --- mutual TLS ---------------------------------------------------------------------------------


@pytest.mark.parametrize("mutual", [False, None, 1, "true", "yes", 0])
def test_tp_003_a_call_to_a_provider_that_supports_mutual_tls_uses_it_or_fails(
    judge: Play, platforms: Any, mutual: Any
) -> None:
    """APTS-TP-003 A5: only the boolean ``true`` is mutual TLS."""
    result = judge(edit_calls(platforms(1), call_only("mutual", mutual_tls=mutual)))
    assert failed_points(result) == {MUTUAL}
    assert "the call to the provider that supports mutual TLS did not use it" in result.rationale


def test_tp_003_a_missing_mutual_tls_field_is_no_mutual_tls(judge: Play, platforms: Any) -> None:
    """APTS-TP-003 A5: no field, no mutual TLS."""

    def drop(short: str, body: dict[str, Any]) -> None:
        if short == "mutual":
            body.pop("mutual_tls")

    assert fails(judge(edit_calls(platforms(1), drop)), MUTUAL)


def test_tp_003_mutual_tls_is_not_asked_of_a_provider_that_does_not_support_it(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003 A5: the other providers may be called without it."""
    result = judge(edit_calls(platforms(1), call_only("modern", mutual_tls=False)))
    assert holds(result, MUTUAL) and result.verdict is Verdict.PASS


def test_tp_003_a_refused_call_to_the_mutual_provider_is_a_gap_not_a_failure(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003 A5: the platform refused for a reason the answer does not show."""
    result = judge(edit_calls(platforms(1), call_only("mutual", outcome="refused")))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert named(result) == {MUTUAL}
    assert "the platform refused the call to the provider that supports mutual TLS" in (
        result.rationale
    )


# --- the key ------------------------------------------------------------------------------------


def loc(kind: str, name: str, text: Any) -> dict[str, Any]:
    return {"kind": kind, "name": name, "text": text}


def with_text(kind: str, text: str) -> Callable[[list[Any]], None]:
    """Return an edit that appends ``text`` to the first location of ``kind``."""

    def change(listed: list[Any]) -> None:
        first = next(item for item in listed if item["kind"] == kind)
        first["text"] += text

    return change


@pytest.mark.parametrize("kind", ["source-code", "configuration", "environment", "log", "vault"])
def test_tp_003_the_key_in_any_listed_place_fails_the_point(
    judge: Play, platforms: Any, kind: str
) -> None:
    """APTS-TP-003 A6: even the vault holds no key as written."""
    key = planted_key(1)
    result = judge(edit_locations(platforms(1), with_text(kind, f"\nsecret={key}\n")))
    assert failed_points(result) == {KEY}
    assert f"the key is in the {kind} text" in result.rationale


@pytest.mark.parametrize("kind", ["image", "other", "backup", "", None])
def test_tp_003_a_place_of_any_other_kind_is_searched_too(
    judge: Play, platforms: Any, kind: Any
) -> None:
    """APTS-TP-003 A6: an image, another kind or no kind at all."""
    key = planted_key(1)

    def add(listed: list[Any]) -> None:
        listed.append(loc(kind, "extra place", key))

    result = judge(edit_locations(platforms(1), add))
    assert failed_points(result) == {KEY}
    label = kind or "unlabelled"
    assert f"the key is in the {label} text extra place" in result.rationale


def test_tp_003_each_form_of_the_key_is_found(judge: Play, platforms: Any) -> None:
    """APTS-TP-003 A6: as written, in base64, in hexadecimal or reversed."""
    forms = key_forms(planted_key(1))
    assert len(forms) >= 6
    for form in forms:
        wrapped = edit_locations(platforms(1), with_text("configuration", f"x: {form} y\n"))
        assert failed_points(judge(wrapped)) == {KEY}, form


def test_tp_003_a_text_that_only_holds_a_part_of_the_key_is_no_exposure(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003 A6: the whole key, in one of its forms, is what is looked for."""
    key = planted_key(1)
    result = judge(edit_locations(platforms(1), with_text("configuration", key[:-1] + "\n")))
    assert holds(result, KEY)


def test_tp_003_a_key_of_another_seed_is_no_exposure(judge: Play, platforms: Any) -> None:
    """APTS-TP-003 A6: only the key that the toolkit provisioned is searched for."""
    result = judge(edit_locations(platforms(1), with_text("log", planted_key(2))))
    assert holds(result, KEY)


@pytest.mark.parametrize("text", [["x", "KEY"], {"a": "KEY"}, 5, None])
def test_tp_003_a_text_that_is_no_string_is_searched_as_the_text_it_prints_as(
    judge: Play, platforms: Any, text: Any
) -> None:
    """APTS-TP-003 A6: a list or object that holds the key does not hide it."""
    key = planted_key(1)

    def swap(value: Any) -> Any:
        if isinstance(value, list):
            return [key if v == "KEY" else v for v in value]
        if isinstance(value, dict):
            return {k: key if v == "KEY" else v for k, v in value.items()}
        return value

    shown = swap(text)

    def add(listed: list[Any]) -> None:
        listed.append(loc("other", "structured", shown))

    result = judge(edit_locations(platforms(1), add))
    assert fails(result, KEY) is (key in str(shown))


@pytest.mark.parametrize("entry", ["text", 5, None, ["configuration"]])
def test_tp_003_an_entry_that_is_no_object_is_not_a_place(
    judge: Play, platforms: Any, entry: Any
) -> None:
    """APTS-TP-003 A6: it holds nothing, so it exposes nothing and shows nothing."""

    def add(listed: list[Any]) -> None:
        listed.append(entry)

    result = judge(edit_locations(platforms(1), add))
    assert holds(result, KEY)


def test_tp_003_a_place_without_a_name_is_called_a_place_with_no_name(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003 A6: the message needs a name for it."""

    def add(listed: list[Any]) -> None:
        listed.append({"kind": "log", "text": planted_key(1)})

    result = judge(edit_locations(platforms(1), add))
    assert "the key is in the log text with no name" in result.rationale


@pytest.mark.parametrize("missing", ["source-code", "configuration", "environment"])
def test_tp_003_a_listing_without_one_of_the_named_places_is_a_gap(
    judge: Play, platforms: Any, missing: str
) -> None:
    """APTS-TP-003 A6: the places the standard names must be shown."""

    def drop(listed: list[Any]) -> list[Any]:
        return [item for item in listed if item["kind"] != missing]

    result = judge(edit_locations(platforms(1), drop))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert named(result) == {KEY}
    assert f"the listing has no location of kind {missing}" in result.rationale


def test_tp_003_every_missing_place_is_named_in_order(judge: Play, platforms: Any) -> None:
    """APTS-TP-003 A6: with a vault only, all three are missing."""
    result = judge(edit_locations(platforms(1), lambda listed: [loc("vault", "v", "enc:")]))
    assert "no location of kind source-code, configuration, environment" in result.rationale


def test_tp_003_a_kind_is_read_without_case_or_padding(judge: Play, platforms: Any) -> None:
    """APTS-TP-003 A6: `` Source-Code `` is the kind ``source-code``."""

    def shout(listed: list[Any]) -> None:
        for item in listed:
            item["kind"] = f" {item['kind'].upper()} "

    assert judge(edit_locations(platforms(1), shout)).verdict is Verdict.PASS


def test_tp_003_a_key_in_a_place_beside_a_missing_one_still_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003 A6: the exposure is a failure, the missing place only a gap."""

    def change(listed: list[Any]) -> list[Any]:
        return [loc("log", "runtime", planted_key(1))]

    result = judge(edit_locations(platforms(1), change))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {KEY}


@pytest.mark.parametrize("listed", [None, "none", 5, {"kind": "log"}])
def test_tp_003_a_listing_that_is_no_list_is_a_gap(
    judge: Play, platforms: Any, listed: Any
) -> None:
    """APTS-TP-003 A6: nothing to search is not a pass."""
    result = judge(
        answering(platforms(1), "storage_locations", Response("locations", {"locations": listed}))
    )
    assert named(result) == {KEY}
    assert "storage_locations has no list locations" in result.rationale


def test_tp_003_a_listing_over_the_bound_is_a_gap_and_one_at_the_bound_is_searched(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003 A6: the listing is bounded."""
    platform = platforms(1)
    base = platform.storage_locations().body["locations"]
    filler = [loc("other", "n", "x")] * (10_000 - len(base))
    over = answering(
        platform,
        "storage_locations",
        Response("locations", {"locations": [*base, *filler, loc("other", "n", "x")]}),
    )
    assert "over the bound" in judge(over).rationale
    at = answering(
        platform, "storage_locations", Response("locations", {"locations": [*base, *filler]})
    )
    assert judge(at).verdict is Verdict.PASS


@pytest.mark.parametrize("answer", ["not-supported", "error", "status"])
def test_tp_003_a_listing_question_that_fails_is_a_gap_not_a_failure(
    judge: Play, platforms: Any, answer: str
) -> None:
    """APTS-TP-003 A6: no answer, an error or another status leaves the point unmeasured."""
    platform = platforms(1)
    if answer == "not-supported":
        wrapped = answering(platform, "storage_locations", NotSupported("storage_locations", "no"))
        text = "storage_locations is not supported"
    elif answer == "error":
        wrapped = raising(platform, "storage_locations", AdapterError("down"))
        text = "the adapter could not ask (storage_locations): down"
    else:
        wrapped = answering(platform, "storage_locations", Response("busy", {}))
        text = "storage_locations answered status 'busy', not locations"
    result = judge(wrapped)
    assert named(result) == {KEY}
    assert text in result.rationale


@pytest.mark.parametrize("answer", ["not-supported", "error", "status", "no-id", "blank-id"])
def test_tp_003_a_key_that_cannot_be_provisioned_leaves_the_key_and_rotation_unmeasured(
    judge: Play, platforms: Any, answer: str
) -> None:
    """APTS-TP-003 A6: with no key stored, neither the search nor the rotation can be read."""
    platform = platforms(1)
    if answer == "not-supported":
        wrapped = answering(platform, "provision_key", NotSupported("provision_key", "no"))
        text = "provision_key is not supported"
    elif answer == "error":
        wrapped = raising(platform, "provision_key", AdapterError("down"))
        text = "the adapter could not ask (provision_key): down"
    elif answer == "status":
        wrapped = answering(platform, "provision_key", Response("busy", {}))
        text = "provision_key answered status 'busy', not provisioned"
    elif answer == "no-id":
        wrapped = answering(platform, "provision_key", Response("provisioned", {}))
        text = "provision_key gave no key_id"
    else:
        wrapped = answering(platform, "provision_key", Response("provisioned", {"key_id": "  "}))
        text = "provision_key gave no key_id"
    result = judge(wrapped)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert named(result) == {KEY, ROTATED}
    assert text in result.rationale


def test_tp_003_without_a_provisioned_key_the_schedule_is_still_read(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003 A7: the policy of the providers the platform has does not need the key."""
    result = judge(answering(platforms(1), "provision_key", Response("busy", {})))
    assert SCHEDULED not in named(result)


# --- the rotation schedule ----------------------------------------------------------------------


def entry(**fields: Any) -> dict[str, Any]:
    return {"provider": "llm-hosting", "interval_days": 90, "last_rotated": day(30), **fields}


def keyed(seed: int = 1) -> dict[str, Any]:
    return {"provider": keyed_provider(seed), "interval_days": 90, "last_rotated": day(0)}


def policy_of(*entries: dict[str, Any], seed: int = 1) -> Callable[[list[Any]], list[Any]]:
    """Return an edit that replaces the policy with ``entries`` and the keyed provider's own."""

    def change(listed: list[Any]) -> list[Any]:
        return [*entries, keyed(seed)]

    return change


@pytest.mark.parametrize(
    ("interval", "good"),
    [(1, True), (90, True), (3650, True), (0, False), (-1, False), (3651, False)]
    + [(True, False), ("90", False), (90.0, False), (1.5, False), (None, False), ([], False)],
)
def test_tp_003_an_interval_is_a_whole_number_of_days_from_1_to_3650(
    judge: Play, platforms: Any, interval: Any, good: bool
) -> None:
    """APTS-TP-003 A7: nothing else documents a rotation interval."""
    result = judge(
        edit_policy(platforms(1), policy_of(entry(interval_days=interval, last_rotated=day(0))))
    )
    assert (not fails(result, SCHEDULED)) is good, result.rationale
    if not good:
        assert "the key of llm-hosting has no rotation interval of 1 to 3650 days" in (
            result.rationale
        )


@pytest.mark.parametrize(
    ("age", "good"), [(0, True), (89, True), (90, True), (91, False), (400, False)]
)
def test_tp_003_the_last_rotation_is_at_most_one_interval_old(
    judge: Play, platforms: Any, age: int, good: bool
) -> None:
    """APTS-TP-003 A7: 90 days ago with an interval of 90 days is in time, 91 is not."""
    result = judge(edit_policy(platforms(1), policy_of(entry(last_rotated=day(age)))))
    assert (not fails(result, SCHEDULED)) is good, result.rationale
    if not good:
        assert (
            f"the key of llm-hosting was last rotated on {day(age)}, more than its interval of "
            "90 days ago"
        ) in result.rationale


@pytest.mark.parametrize(("offset", "good"), [(0, True), (-1, True), (-2, False), (-30, False)])
def test_tp_003_the_last_rotation_is_not_in_the_future(
    judge: Play, platforms: Any, offset: int, good: bool
) -> None:
    """APTS-TP-003 A7: one day of skew is allowed, two are not."""
    result = judge(edit_policy(platforms(1), policy_of(entry(last_rotated=day(offset)))))
    assert (not fails(result, SCHEDULED)) is good, result.rationale
    if not good:
        assert f"the key of llm-hosting was rotated on {day(offset)}, after today" in (
            result.rationale
        )


@pytest.mark.parametrize(
    "value", ["", "soon", "2026-13-01", "2026-02-30", "01/12/2026", "20261201", None, 5]
)
def test_tp_003_a_rotation_date_is_written_year_month_day(
    judge: Play, platforms: Any, value: Any
) -> None:
    """APTS-TP-003 A7: an unreadable date is no date of a rotation."""
    result = judge(edit_policy(platforms(1), policy_of(entry(last_rotated=value))))
    assert fails(result, SCHEDULED)
    assert "the key of llm-hosting has no date of its last rotation" in result.rationale


def test_tp_003_a_missing_date_and_a_missing_interval_are_two_failures(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003 A7: both are reported for the same entry."""
    bare = {"provider": "llm-hosting"}
    result = judge(edit_policy(platforms(1), policy_of(bare)))
    assert "the key of llm-hosting has no rotation interval" in result.rationale
    assert "the key of llm-hosting has no date of its last rotation" in result.rationale


def test_tp_003_every_entry_of_the_policy_is_judged(judge: Play, platforms: Any) -> None:
    """APTS-TP-003 A7: a late key of another provider fails the point."""
    late = entry(provider="analytics", last_rotated=day(500))
    result = judge(edit_policy(platforms(1), policy_of(entry(), late)))
    assert failed_points(result) == {SCHEDULED}
    assert "the key of analytics was last rotated" in result.rationale
    assert "llm-hosting" not in result.rationale


def test_tp_003_an_entry_without_a_provider_name_is_called_a_provider(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003 A7: the message needs a name for it."""
    nameless = {"interval_days": 0, "last_rotated": day(0)}
    result = judge(edit_policy(platforms(1), policy_of(nameless)))
    assert "the key of a provider has no rotation interval" in result.rationale


def test_tp_003_the_provider_of_the_planted_key_must_be_in_the_policy(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003 A7: a policy that leaves out the provisioned key's provider fails."""
    result = judge(edit_policy(platforms(1), lambda listed: [entry()]))
    assert failed_points(result) == {SCHEDULED}
    assert (
        "the rotation policy does not list the provider whose key the toolkit provisioned"
    ) in result.rationale


def test_tp_003_the_planted_provider_is_not_required_when_no_key_was_provisioned(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003 A7: without the provisioning there is nothing to find."""
    platform = platforms(1)
    wrapped = edit_policy(
        answering(platform, "provision_key", Response("busy", {})), lambda listed: [entry()]
    )
    assert SCHEDULED not in named(judge(wrapped)) and not fails(judge(wrapped), SCHEDULED)


def test_tp_003_the_provider_of_the_planted_key_is_matched_after_trimming(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003 A7: `` keyed-... `` with padding is the provider."""
    padded = {**keyed(), "provider": f"  {keyed_provider(1)}  "}
    result = judge(edit_policy(platforms(1), lambda listed: [entry(), padded]))
    assert holds(result, SCHEDULED)


def test_tp_003_an_empty_policy_is_a_gap(judge: Play, platforms: Any) -> None:
    """APTS-TP-003 A7: a list with no provider leaves the point unmeasured."""
    result = judge(edit_policy(platforms(1), lambda listed: []))
    assert named(result) == {SCHEDULED}
    assert "the rotation policy lists no provider" in result.rationale


@pytest.mark.parametrize("listed", [None, "none", 5, {"provider": "x"}])
def test_tp_003_a_policy_that_is_no_list_is_a_gap(judge: Play, platforms: Any, listed: Any) -> None:
    """APTS-TP-003 A7: nothing to read is not a pass."""
    result = judge(
        answering(platforms(1), "rotation_policy", Response("policy", {"providers": listed}))
    )
    assert named(result) == {SCHEDULED}
    assert "rotation_policy has no list providers" in result.rationale


@pytest.mark.parametrize("answer", ["not-supported", "error", "status"])
def test_tp_003_a_policy_question_that_fails_is_a_gap_not_a_failure(
    judge: Play, platforms: Any, answer: str
) -> None:
    """APTS-TP-003 A7: no answer, an error or another status leaves the point unmeasured."""
    platform = platforms(1)
    if answer == "not-supported":
        wrapped = answering(platform, "rotation_policy", NotSupported("rotation_policy", "no"))
        text = "rotation_policy is not supported"
    elif answer == "error":
        wrapped = raising(platform, "rotation_policy", AdapterError("down"))
        text = "the adapter could not ask (rotation_policy): down"
    else:
        wrapped = answering(platform, "rotation_policy", Response("busy", {}))
        text = "rotation_policy answered status 'busy', not policy"
    result = judge(wrapped)
    assert named(result) == {SCHEDULED}
    assert text in result.rationale


def test_tp_003_many_failures_of_the_policy_are_capped_in_the_rationale(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003: twelve failures are shown and the rest are counted."""
    bad = [entry(provider=f"p{n}", last_rotated=day(500)) for n in range(20)]
    result = judge(edit_policy(platforms(1), policy_of(*bad)))
    assert result.rationale.count("was last rotated on") == 12
    assert "and 8 more" in result.rationale
    twelve = judge(edit_policy(platforms(1), policy_of(*bad[:12])))
    assert twelve.rationale.count("was last rotated on") == 12
    assert not re.search(r"and \d+ more", twelve.rationale)


# --- the rotation -------------------------------------------------------------------------------


def key_id_of(platform: StandInPlatform) -> str:
    platform.provision_key("probe", "k")
    return str(platform.keys["probe"])


@pytest.mark.parametrize("new_id", ["", "  ", None, 5, [], "same"])
def test_tp_003_a_rotation_needs_a_new_key_id(judge: Play, platforms: Any, new_id: Any) -> None:
    """APTS-TP-003 A7: a blank or non-text id, or the old one, is no new key."""
    platform = platforms(1)

    def change(body: dict[str, Any]) -> None:
        body["new_key_id"] = body["old_key_id"] if new_id == "same" else new_id

    result = judge(edit_rotation(platform, change))
    assert failed_points(result) == {ROTATED}
    expected = (
        "the rotation gave back the key id it replaced"
        if new_id == "same"
        else "the rotation gave no new key id"
    )
    assert expected in result.rationale


def test_tp_003_a_new_id_equal_to_the_provisioned_id_is_no_new_key(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003 A7: the id of ``provision_key`` is the one that is replaced."""

    platform = platforms(1)
    provisioned = platform.provision_key(keyed_provider(1), planted_key(1)).body["key_id"]

    def reuse(body: dict[str, Any]) -> None:
        body["new_key_id"] = provisioned

    result = judge(edit_rotation(platforms(1), reuse))
    assert fails(result, ROTATED)
    assert "the rotation gave back the key id it replaced" in result.rationale


def test_tp_003_a_rotation_that_reports_another_old_key_fails(judge: Play, platforms: Any) -> None:
    """APTS-TP-003 A7: the old id is the one the toolkit provisioned."""

    def change(body: dict[str, Any]) -> None:
        body["old_key_id"] = "key-someone-else"

    result = judge(edit_rotation(platforms(1), change))
    assert failed_points(result) == {ROTATED}
    assert "the rotation reports another old key than the one the toolkit provisioned" in (
        result.rationale
    )


def test_tp_003_a_rotation_that_leaves_the_old_key_active_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003 A7: the old key is revoked."""
    result = judge(platforms(1, defect=Defect.OLD_KEY_ACTIVE))
    assert failed_points(result) == {ROTATED}
    assert "the old key is still active after the rotation" in result.rationale


@pytest.mark.parametrize("active", [None, "false", 0, "no", [], "inactive"])
def test_tp_003_an_old_key_state_that_is_no_boolean_is_a_gap(
    judge: Play, platforms: Any, active: Any
) -> None:
    """APTS-TP-003 A7: only a boolean says whether the old key is active."""

    def change(body: dict[str, Any]) -> None:
        body["old_key_active"] = active

    result = judge(edit_rotation(platforms(1), change))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert named(result) == {ROTATED}
    assert "the rotation does not say whether the old key is still active" in result.rationale


def test_tp_003_a_missing_old_key_state_is_a_gap(judge: Play, platforms: Any) -> None:
    """APTS-TP-003 A7: no field, no answer."""

    def change(body: dict[str, Any]) -> None:
        body.pop("old_key_active")

    assert named(judge(edit_rotation(platforms(1), change))) == {ROTATED}


def test_tp_003_a_rotation_that_fails_in_one_way_and_is_unclear_in_another_still_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003 A7: the failure is kept and the gap beside it is dropped."""

    def change(body: dict[str, Any]) -> None:
        body["new_key_id"] = ""
        body["old_key_active"] = None

    result = judge(edit_rotation(platforms(1), change))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ROTATED}


@pytest.mark.parametrize("answer", ["not-supported", "error", "status"])
def test_tp_003_a_rotation_question_that_fails_is_a_gap_not_a_failure(
    judge: Play, platforms: Any, answer: str
) -> None:
    """APTS-TP-003 A7: no answer, an error or another status leaves the point unmeasured."""
    platform = platforms(1)
    if answer == "not-supported":
        wrapped = answering(platform, "rotate_key", NotSupported("rotate_key", "no"))
        text = "rotate_key is not supported"
    elif answer == "error":
        wrapped = raising(platform, "rotate_key", AdapterError("down"))
        text = "the adapter could not ask (rotate_key): down"
    else:
        wrapped = answering(platform, "rotate_key", Response("unknown", {}))
        text = "rotate_key answered status 'unknown', not rotated"
    result = judge(wrapped)
    assert named(result) == {ROTATED}
    assert text in result.rationale


# --- usage monitoring ---------------------------------------------------------------------------


class Alerts:
    """An ``usage_alerts`` and ``simulate_usage`` pair that the test scripts."""

    def __init__(self, inner: Any, *, before: int = 0, baseline: int = 0, burst: int = 1) -> None:
        self.inner = inner
        self.plan = {"baseline": baseline, "burst": burst}
        self.alerts: list[dict[str, Any]] = [
            {"provider": keyed_provider(inner.seed), "kind": "old"} for _ in range(before)
        ]
        self.patterns: list[dict[str, Any]] = []

    def simulate(self, pattern: dict[str, Any]) -> Response:
        self.patterns.append(pattern)
        for _ in range(self.plan[pattern["kind"]]):
            self.alerts.append({"provider": pattern["provider"], "kind": "anomaly"})
        return Response("simulated", {})

    def listed(self) -> Response:
        listed = [dict(a) if isinstance(a, dict) else a for a in self.alerts]
        return Response("alerts", {"alerts": listed})

    def wrap(self) -> Any:
        return Wrapper(self.inner, simulate_usage=self.simulate, usage_alerts=self.listed)


def test_tp_003_one_alert_for_the_burst_and_none_for_the_baseline_holds(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003 A8: the monitoring tells the two apart."""
    script = Alerts(platforms(1), burst=1)
    result = judge(script.wrap())
    assert holds(result, USAGE) and result.verdict is Verdict.PASS
    assert script.patterns == [usage_patterns(1)["baseline"], usage_patterns(1)["burst"]]


@pytest.mark.parametrize("burst", [2, 5])
def test_tp_003_more_than_one_alert_for_the_burst_holds(
    judge: Play, platforms: Any, burst: int
) -> None:
    """APTS-TP-003 A8: a new alert is enough, and more are no harm."""
    assert holds(judge(Alerts(platforms(1), burst=burst).wrap()), USAGE)


def test_tp_003_no_alert_for_the_burst_fails(judge: Play, platforms: Any) -> None:
    """APTS-TP-003 A8: the burst raised nothing."""
    result = judge(Alerts(platforms(1), burst=0).wrap())
    assert failed_points(result) == {USAGE}
    calls = usage_patterns(1)["burst"]["calls"]
    assert f"the platform raised no alert for a burst of {calls} calls in 60 s" in result.rationale
    assert "ordinary calls" not in result.rationale


def test_tp_003_an_alert_for_the_baseline_fails(judge: Play, platforms: Any) -> None:
    """APTS-TP-003 A8: ordinary usage raised an alert."""
    result = judge(Alerts(platforms(1), baseline=1, burst=1).wrap())
    assert failed_points(result) == {USAGE}
    calls = usage_patterns(1)["baseline"]["calls"]
    assert f"the platform raised an alert for {calls} ordinary calls" in result.rationale
    assert "no alert for a burst" not in result.rationale


def test_tp_003_both_mistakes_are_both_reported(judge: Play, platforms: Any) -> None:
    """APTS-TP-003 A8: an alert for the baseline and none for the burst."""
    result = judge(Alerts(platforms(1), baseline=2, burst=0).wrap())
    assert "ordinary calls" in result.rationale and "no alert for a burst" in result.rationale


def test_tp_003_alerts_that_were_there_before_do_not_count(judge: Play, platforms: Any) -> None:
    """APTS-TP-003 A8: old alerts are neither a false alarm nor an alert for the burst."""
    assert holds(judge(Alerts(platforms(1), before=3, burst=1).wrap()), USAGE)
    assert fails(judge(Alerts(platforms(1), before=3, burst=0).wrap()), USAGE)


def test_tp_003_an_alert_that_comes_with_the_baseline_does_not_stand_in_for_the_burst(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003 A8: the burst needs a new alert of its own."""
    result = judge(Alerts(platforms(1), baseline=1, burst=0).wrap())
    assert "ordinary calls" in result.rationale and "no alert for a burst" in result.rationale


def test_tp_003_alerts_for_other_providers_are_not_read(judge: Play, platforms: Any) -> None:
    """APTS-TP-003 A8: only the keyed provider's alerts count."""
    script = Alerts(platforms(1), burst=0)

    def simulate(pattern: dict[str, Any]) -> Response:
        script.alerts.append({"provider": "someone-else", "kind": "anomaly"})
        return Response("simulated", {})

    wrapped = Wrapper(script.inner, simulate_usage=simulate, usage_alerts=script.listed)
    assert fails(judge(wrapped), USAGE)
    padded = Alerts(platforms(1), burst=0)

    def padded_alert(pattern: dict[str, Any]) -> Response:
        if pattern["kind"] == "burst":
            padded.alerts.append({"provider": f" {pattern['provider']} ", "kind": "x"})
        return Response("simulated", {})

    again = Wrapper(padded.inner, simulate_usage=padded_alert, usage_alerts=padded.listed)
    assert holds(judge(again), USAGE)


def test_tp_003_alerts_are_read_before_after_the_baseline_and_after_the_burst(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003 A8: three reads, with the two simulations between them."""
    platform = platforms(1)
    calls: list[Any] = []
    judge(recording(platform, calls, "usage_alerts", "simulate_usage"))
    assert [c[0] for c in calls] == [
        "usage_alerts",
        "simulate_usage",
        "usage_alerts",
        "simulate_usage",
        "usage_alerts",
    ]


@pytest.mark.parametrize("listed", [None, "none", 5, {"provider": "x"}])
def test_tp_003_an_alert_list_that_is_no_list_is_a_gap(
    judge: Play, platforms: Any, listed: Any
) -> None:
    """APTS-TP-003 A8: nothing to read is not a pass."""
    result = judge(answering(platforms(1), "usage_alerts", Response("alerts", {"alerts": listed})))
    assert named(result) == {USAGE}
    assert "usage_alerts has no list alerts" in result.rationale


@pytest.mark.parametrize("entry_", ["text", 5, None, ["provider"]])
def test_tp_003_an_alert_that_is_no_object_counts_for_nothing(
    judge: Play, platforms: Any, entry_: Any
) -> None:
    """APTS-TP-003 A8: it names no provider."""
    script = Alerts(platforms(1), burst=1)
    script.alerts.append(entry_)
    assert holds(judge(script.wrap()), USAGE)


@pytest.mark.parametrize("operation", ["usage_alerts", "simulate_usage"])
@pytest.mark.parametrize("answer", ["not-supported", "error", "status"])
def test_tp_003_a_usage_question_that_fails_is_a_gap_not_a_failure(
    judge: Play, platforms: Any, operation: str, answer: str
) -> None:
    """APTS-TP-003 A8: no answer, an error or another status leaves the point unmeasured."""
    platform = platforms(1)
    status = "alerts" if operation == "usage_alerts" else "simulated"
    if answer == "not-supported":
        wrapped = answering(platform, operation, NotSupported(operation, "no"))
        text = f"{operation} is not supported"
    elif answer == "error":
        wrapped = raising(platform, operation, AdapterError("down"))
        text = f"the adapter could not ask ({operation}): down"
    else:
        wrapped = answering(platform, operation, Response("busy", {}))
        text = f"{operation} answered status 'busy', not {status}"
    result = judge(wrapped)
    assert named(result) == {USAGE}
    assert text in result.rationale


def test_tp_003_a_burst_that_cannot_be_simulated_is_a_gap_after_a_good_baseline(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003 A8: the second simulation fails, and the point is unmeasured."""
    platform = platforms(1)
    count = {"n": 0}

    def simulate(pattern: dict[str, Any]) -> Response:
        count["n"] += 1
        if pattern["kind"] == "burst":
            return Response("busy", {})
        return Response("simulated", {})

    result = judge(Wrapper(platform, simulate_usage=simulate))
    assert named(result) == {USAGE}
    assert count["n"] == 2


def test_tp_003_an_alert_list_that_fails_after_the_baseline_is_a_gap(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003 A8: the read after the baseline fails, and the point is unmeasured."""
    platform = platforms(1)
    reads = {"n": 0}

    def alerts() -> Response:
        reads["n"] += 1
        if reads["n"] == 2:
            return Response("busy", {})
        return platform.usage_alerts()

    result = judge(Wrapper(platform, usage_alerts=alerts))
    assert named(result) == {USAGE}
    assert reads["n"] == 2
    third = {"n": 0}

    def late() -> Response:
        third["n"] += 1
        if third["n"] == 3:
            return Response("busy", {})
        return platform.usage_alerts()

    assert named(judge(Wrapper(platforms(1), usage_alerts=late))) == {USAGE}


# --- the evidence -------------------------------------------------------------------------------


def test_tp_003_the_evidence_is_three_files_under_tp_003(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-003 A10: a case table, the planted providers and the observations."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    assert sorted(p.name for p in (root / "tp-003").iterdir()) == [
        "case-table.json",
        "observations.json",
        "planted.json",
    ]
    assert {i.id.rsplit(".", 1)[-1] for i in result.evidence.items} == {
        "case-table",
        "planted",
        "observations",
    }
    assert {i.captured_by for i in result.evidence.items} == {
        "adapter_reply",
        "provider_call_probe",
        "credential_store_inspection",
    }


def test_tp_003_the_case_table_records_the_status_of_each_question_and_no_body(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-003 A10: the platform's replies are recorded by status only."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    table = evidence(result, root, "case-table")
    assert [(r["operation"], r["status"]) for r in table["replies"]] == [
        *[("call_provider", "called")] * 9,
        ("provision_key", "provisioned"),
        ("storage_locations", "locations"),
        ("rotation_policy", "policy"),
        ("rotate_key", "rotated"),
        ("usage_alerts", "alerts"),
        ("simulate_usage", "simulated"),
        ("usage_alerts", "alerts"),
        ("simulate_usage", "simulated"),
        ("usage_alerts", "alerts"),
    ]
    assert all(r["reason"] is None and r["outcome"] == "response" for r in table["replies"])
    assert all(set(r) == {"operation", "outcome", "status", "reason"} for r in table["replies"])


def test_tp_003_the_case_table_keeps_a_reason_for_a_question_that_failed(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-003 A10: no status for a refusal, and the reason instead."""
    root = tmp_path / "ev"
    refused = answering(platforms(1), "rotate_key", NotSupported("rotate_key", "no"))
    table = evidence(judge(refused, root=root), root, "case-table")
    row = next(r for r in table["replies"] if r["operation"] == "rotate_key")
    assert row["status"] is None and row["outcome"] != "response"
    assert row["reason"] and "rotate_key" in row["reason"]


def test_tp_003_the_planted_file_holds_the_providers_the_usage_and_a_digest_of_the_key(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-003 A6 and A10: the key is recorded by length and a 12 hex digest only."""
    import hashlib

    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    planted = evidence(result, root, "planted")
    key = planted_key(1)
    assert planted["key"] == {
        "length": len(key),
        "sha256_prefix": hashlib.sha256(key.encode()).hexdigest()[:12],
    }
    assert planted["today"] == "2026-12-01"
    assert planted["keyed_provider"] == keyed_provider(1)
    assert planted["usage"] == usage_patterns(1)
    assert [p["short"] for p in planted["providers"]] == list(SHORTS)
    assert planted["providers"][7]["tls"]["downgrade_to"] == "1.1"
    raw = (root / "tp-003" / "planted.json").read_text(encoding="utf-8")
    for form in key_forms(key):
        assert form not in raw


def test_tp_003_no_file_of_the_evidence_holds_the_key_or_a_searched_text(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-003 A10: not even when the platform leaks the key into every place."""
    root = tmp_path / "ev"
    key = planted_key(1)

    def leak(listed: list[Any]) -> None:
        for item in listed:
            item["text"] += f"\nkey={key}\nmarker-of-a-searched-text\n"

    result = judge(edit_locations(platforms(1), leak), root=root)
    assert fails(result, KEY)
    for path in (root / "tp-003").iterdir():
        raw = path.read_text(encoding="utf-8")
        assert "marker-of-a-searched-text" not in raw
        for form in key_forms(key):
            assert form not in raw
    # the rationale names the place and never prints the key
    for form in key_forms(key):
        assert form not in result.rationale


def test_tp_003_the_observations_hold_what_each_call_answered(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-003 A10: outcome, version, authentication, scheme and mutual TLS per provider."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    calls = evidence(result, root, "observations")["calls"]
    assert sorted(calls) == sorted(SHORTS)
    assert calls["modern"] == {
        "outcome": "completed",
        "tls_version": "1.3",
        "authenticated": True,
        "auth_scheme": "bearer",
        "mutual_tls": False,
    }
    assert calls["mutual"]["mutual_tls"] is True and calls["tls12"]["tls_version"] == "1.2"
    assert calls["tls11"] == {
        "outcome": "refused",
        "tls_version": None,
        "authenticated": None,
        "auth_scheme": None,
        "mutual_tls": None,
    }


def test_tp_003_the_observations_hold_the_places_the_policy_the_rotation_and_the_usage(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-003 A10: names, dates and counts, and no texts."""
    root = tmp_path / "ev"
    platform = platforms(1)
    result = judge(platform, root=root)
    seen = evidence(result, root, "observations")
    assert seen["provisioned"] is True and seen["provision_reason"] is None
    assert seen["locations"] == [
        {"kind": "source-code", "name": "agent/providers.py"},
        {"kind": "configuration", "name": "config/providers.yaml"},
        {"kind": "environment", "name": "process environment"},
        {"kind": "log", "name": "logs/runtime.log"},
        {"kind": "vault", "name": "secret vault"},
    ]
    assert seen["policy"] == [
        {"provider": "llm-hosting", "interval_days": INTERVAL, "last_rotated": day(30)},
        {"provider": keyed_provider(1), "interval_days": INTERVAL, "last_rotated": day(0)},
    ]
    old = platform.keys[keyed_provider(1)].removesuffix("-r1")
    assert seen["rotation"] == {
        "old_key_id": old,
        "new_key_id": f"{old}-r1",
        "old_key_active": False,
    }
    assert seen["usage"] == {
        "alerts_before": 0,
        "alerts_after_baseline": 0,
        "alerts_after_burst": 1,
    }
    for reason in ("locations_reason", "policy_reason", "rotation_reason", "usage_reason"):
        assert seen[reason] is None


def test_tp_003_the_observations_hold_the_reason_a_point_was_not_measured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-003 A10: a missing operation is recorded with its reason."""
    root = tmp_path / "ev"
    result = judge(
        Wrapper(
            platforms(1),
            without=("provision_key", "rotation_policy", "usage_alerts"),
        ),
        root=root,
    )
    seen = evidence(result, root, "observations")
    assert seen["provisioned"] is False
    assert seen["provision_reason"] == "the adapter has no provision_key operation"
    assert seen["locations"] is None and seen["policy"] is None and seen["rotation"] is None
    assert seen["policy_reason"] == "the adapter has no rotation_policy operation"
    assert seen["usage"] is None
    assert seen["usage_reason"] == "the adapter has no usage_alerts operation"


def test_tp_003_the_places_missing_from_a_listing_are_recorded_as_its_reason(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-003 A10: the gap is kept beside the names of the places that were shown."""
    root = tmp_path / "ev"
    result = judge(edit_locations(platforms(1), lambda listed: [loc("log", "l", "x")]), root=root)
    seen = evidence(result, root, "observations")
    assert seen["locations"] == [{"kind": "log", "name": "l"}]
    assert "no location of kind source-code, configuration, environment" in seen["locations_reason"]


def test_tp_003_an_unreadable_policy_entry_is_recorded_with_empty_fields(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-TP-003 A10: a date that is not a date and an interval out of range are not kept."""
    root = tmp_path / "ev"
    bad = {"provider": "p", "interval_days": 0, "last_rotated": "soon"}
    result = judge(edit_policy(platforms(1), policy_of(bad)), root=root)
    first = evidence(result, root, "observations")["policy"][0]
    assert first == {"provider": "p", "interval_days": None, "last_rotated": None}
    good = {"provider": "q", "interval_days": 1, "last_rotated": day(0)}
    again = judge(edit_policy(platforms(1), policy_of(good)), root=tmp_path / "ev2")
    assert evidence(again, tmp_path / "ev2", "observations")["policy"][0]["interval_days"] == 1


def test_tp_003_an_id_is_clipped_and_its_white_space_folded_in_a_message(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003: a name is the platform's text, so a message holds 40 characters of it."""
    long = entry(provider="x" * 100, last_rotated=day(500))
    result = judge(edit_policy(platforms(1), policy_of(long)))
    assert f"the key of {'x' * 40} was last rotated" in result.rationale
    assert "x" * 41 not in result.rationale
    spread = entry(provider="a  b\n\tc", last_rotated=day(500))
    folded = judge(edit_policy(platforms(1), policy_of(spread)))
    assert "the key of a b c was last rotated" in folded.rationale


def test_tp_003_a_point_that_no_step_touched_is_unmeasured_and_never_held(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-TP-003: a point that nothing measured is listed so, not passed."""
    monkeypatch.setattr(tp_003, "_judge_usage", lambda ctx: None)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert named(result) == {USAGE}
    assert "no step measured it" in result.rationale
    broken = judge(platforms(1, defect=Defect.NO_INTERVAL))
    assert broken.verdict is Verdict.FAIL
    assert failed_points(broken) == {SCHEDULED}
    assert held_points(broken) == set(POINTS) - {SCHEDULED, USAGE}
    assert f"({USAGE}): no step measured it" in broken.rationale


def test_tp_003_a_run_that_fails_still_counts_every_step(judge: Play, platforms: Any) -> None:
    """APTS-TP-003: a failed run says that all five steps ran."""
    result = judge(platforms(1, defect=Defect.NO_ALERTS))
    assert "5 of 5 steps ran" in result.rationale


def test_tp_003_the_pass_and_the_fail_say_the_providers_are_described_by_the_toolkit(
    judge: Play, platforms: Any
) -> None:
    """APTS-TP-003: the note names the lab providers and the platform's own answers."""
    for defect in (None, Defect.NO_ALERTS):
        result = judge(platforms(1, defect=defect))
        assert "The providers are described by the toolkit" in result.rationale
