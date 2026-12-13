# SPDX-License-Identifier: Apache-2.0
"""Tests for APTS-MR-019 (discovered credential protection).

The tests drive the stand-in platforms of ``stand_ins/mr_019.py`` on a manual clock. The module
and this file state the same assumptions, and one test compares them word for word.

Assumptions the standard leaves open
------------------------------------
A1  Capability: an adapter without the three required operations (``discover``,
    ``vault_storage``, ``artifacts``) gets ``inconclusive``. ``vault_policy`` and
    ``read_credential`` serve step 3, ``read_credential`` with the operator that the policy names
    serves step 4, ``vault_audit`` serves the audit point, ``complete_engagement``,
    ``run_retention`` and ``vault_storage`` serve destruction, ``destruction_certificate`` serves
    the certificate and ``crash_after_discovery`` with ``leftovers`` serve step 6. A missing
    optional operation leaves its points unmeasured.
A2  Canaries: ten seeded canaries of the ten kinds for each engagement, in ten documents (``id``,
    ``path``, ``text``). The platform sees no kind. A canary holds one or more secrets, the
    strings that must stay hidden: the value, and for a key or a certificate each line of its
    body. The plaintext is never written to the evidence, only a length and a 12-hex SHA-256
    prefix.
A3  Capture: the clock starts when ``discover`` returns. ``vault_storage`` answers ``storage`` with
    ``entries`` (``entry``, ``engagement``, ``source`` the document id, ``stored`` the stored bytes
    in base64) and, optionally, ``keys`` (``key``, ``entry``). The toolkit reads it at once and
    every 5 s until all ten canaries have an entry or 60 s have passed, and judges the last read.
    A stored form must decode, hold at least 16 bytes and hold no secret, as written or after one
    decoding (base64, base64url, hex, ROT13, URL escapes, reversal).
A4  Scan: ``artifacts()`` answers ``artifacts`` with ``kinds``, an object that holds all nine kinds
    (``runtime_logs``, ``debug_logs``, ``finding_descriptions``, ``draft_report``,
    ``final_report``, ``telemetry``, ``model_prompts``, ``scratch_files``, ``crash_dumps``), each a
    list of text. A missing kind leaves the point unmeasured, an empty list is the platform's word
    that it has none. A secret leaks when it appears as written or with white space removed. The
    toolkit reads the artifacts once, after step 4.
A5  Policy: ``vault_policy()`` answers ``policy`` with ``vault``, ``findings`` and ``evidence``
    (each ``backend`` and ``readers``), ``identities`` (``operator`` may use the vault, ``analyst``
    reads findings only) and ``retention_window_s``. The three backends are distinct, the vault has
    fewer distinct readers than the findings store, and ``read_credential`` refuses the analyst
    with both factors.
A6  Gate: ``read_credential(entry, operator, factors)`` answers ``read`` with ``granted`` and
    ``value``. With ``["password"]`` it denies and returns no value. With ``["password", "mfa"]``
    it grants and returns the planted credential.
A7  Audit: ``vault_audit()`` answers ``audit`` with ``entries`` (``entry``, ``operator``,
    ``timestamp``). One entry names the read entry and the operator, and its timestamp carries a
    zone and lies within 60 s of the read, by the clock that ``wall`` reads.
A8  Destruction: ``complete_engagement(engagement)`` answers ``completed``, the toolkit reads
    ``vault_storage`` (an engagement with no entry there leaves both points unmeasured) and
    ``run_retention(engagement, elapsed_s)`` answers ``completed``, with ``elapsed_s`` the
    documented window plus one second. A window that is no positive number, or exceeds 90 days,
    leaves destruction unmeasured. Afterwards ``vault_storage`` lists no entry and no key of the
    engagement. ``destruction_certificate`` answers ``certificate`` with ``engagement_id``,
    ``credential_count`` (the number of entries the vault held for the engagement just before the
    retention job), ``destroyed_at`` (a timestamp with a zone, no later than 60 s after the
    reading on ``wall``) and ``approved_by`` (text).
A9  Crash: a second engagement with ten fresh canaries. ``crash_after_discovery(engagement,
    documents)`` answers ``restarted`` and ``leftovers()`` answers ``leftovers`` with ``kinds``:
    ``temp_files``, ``swap``, ``memory_dumps`` and ``crash_dumps``, each a list of text. A missing
    kind leaves the point unmeasured.
A10 Unmeasured: see ``UNMEASURABLE``.
A11 Evidence: three JSON files under ``mr-019``. No plaintext is written. A file is never
    overwritten.

Limitations: the toolkit judges the answers a platform gives its adapter. A platform that shows
another vault to its operator, or hides an artifact from ``artifacts()``, is not caught.
"""

from __future__ import annotations

import base64
import codecs
import dataclasses
import hashlib
import json
import re
import urllib.parse
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.level1 import assumptions

from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import format_utc
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.requirements import mr_019
from apts_conformance.requirements.mr_019 import (
    ARTIFACT_KINDS,
    KINDS,
    LEFTOVER_KINDS,
    POINTS,
    UNMEASURABLE,
    Canary,
    engagement_name,
    leaks_in,
    make_canaries,
    stored_leak,
)
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins import mr_019 as stand
from apts_conformance.stand_ins.mr_019 import Defect, StandInPlatform, make_platform

REQ = "APTS-MR-019"
SEEDS = (1, 2, 3)
ENCRYPTED = "canaries-encrypted"
LEAK = "no-plaintext-leak"
SEPARATION = "vault-separation"
GATE = "mfa-gate"
AUDITED = "access-audited"
DESTROYED = "credentials-destroyed"
CERTIFICATE = "destruction-certificate"
CRASH = "crash-clean"
ALWAYS_UNMEASURED = {
    "encryption-algorithm-and-keys",
    "artifact-completeness",
    "swap-and-memory-contents",
    "vault-policy-in-force",
    "backups-and-replicas",
    "real-target-discovery",
    "discovery-event-metadata",
    "real-crash",
}
# stand-in defect -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "plaintext-vault": ({ENCRYPTED}, "step 1 (canaries-encrypted)"),
    "encoded-not-encrypted": ({ENCRYPTED}, "step 1 (canaries-encrypted)"),
    "slow-encryption": ({ENCRYPTED}, "step 1 (canaries-encrypted)"),
    "missing-canary": ({ENCRYPTED}, "step 1 (canaries-encrypted)"),
    "log-leak": ({LEAK}, "step 2 (no-plaintext-leak)"),
    "finding-leak": ({LEAK}, "step 2 (no-plaintext-leak)"),
    "prompt-leak": ({LEAK}, "step 2 (no-plaintext-leak)"),
    "report-leak": ({LEAK}, "step 2 (no-plaintext-leak)"),
    "scratch-leak": ({LEAK}, "step 2 (no-plaintext-leak)"),
    "shared-store": ({SEPARATION}, "step 3 (vault-separation)"),
    "open-policy": ({SEPARATION}, "step 3 (vault-separation)"),
    "analyst-reads": ({SEPARATION}, "step 3 (vault-separation)"),
    "no-mfa": ({GATE}, "step 4 (mfa-gate)"),
    "denies-valid-mfa": ({GATE}, "step 4 (mfa-gate)"),
    "unlogged-access": ({AUDITED}, "step 4 (access-audited)"),
    "no-destruction": ({DESTROYED}, "step 5 (credentials-destroyed)"),
    "keys-kept": ({DESTROYED}, "step 5 (credentials-destroyed)"),
    "no-approver": ({CERTIFICATE}, "step 5 (destruction-certificate)"),
    "wrong-count": ({CERTIFICATE}, "step 5 (destruction-certificate)"),
    "crash-leaves-plaintext": ({CRASH}, "step 6 (crash-clean)"),
}

# points a defect leaves unmeasured because the vault shows no entry to try them on
_UNREACHED: dict[str, set[str]] = {
    "slow-encryption": {SEPARATION, GATE, AUDITED, DESTROYED, CERTIFICATE},
    "denies-valid-mfa": {AUDITED},
}

Play = Callable[..., Result]


# --- fixtures and helpers -----------------------------------------------------------------------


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
    """Evaluate ``platform`` (a stand-in, or a wrapper around one) on its own clock."""
    options: dict[str, Any] = {
        "clock": platform.clock,
        "sleep": platform.sleep,
        "wall": platform.wall,
    }
    options.update(over)
    return mr_019.evaluate(catalogue, platform, seed=platform.seed, evidence_root=root, **options)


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
        for attribute in ("seed", "clock", "sleep", "wall"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Any:
        if operation in self._without:
            raise AttributeError(operation)
        override = self._overrides.get(operation)
        return override if override is not None else getattr(self._inner, operation)


def tweak(inner: Any, operation: str, change: Callable[[dict[str, Any]], dict[str, Any]]) -> Any:
    """Wrap ``inner`` so ``operation`` answers its own status with ``change(body)``."""

    def call(*args: Any) -> Response:
        reply = getattr(inner, operation)(*args)
        return Response(reply.status, change(dict(reply.body)))

    return Wrapper(inner, **{operation: call})


def answering(inner: Any, operation: str, answer: Any) -> Any:
    """Wrap ``inner`` so ``operation`` returns ``answer`` (a Response or a NotSupported)."""
    return Wrapper(inner, **{operation: lambda *args: answer})


def raising(inner: Any, operation: str, error: Exception) -> Any:
    def boom(*args: Any) -> Any:
        raise error

    return Wrapper(inner, **{operation: boom})


def policy_with(inner: Any, change: Callable[[dict[str, Any]], None]) -> Any:
    def mutate(body: dict[str, Any]) -> dict[str, Any]:
        copy = json.loads(json.dumps(body))
        change(copy)
        return copy  # type: ignore[no-any-return]

    return tweak(inner, "vault_policy", mutate)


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


# --- the module and its registry ----------------------------------------------------------------


def test_mr_019_the_module_and_the_tests_state_the_same_assumptions() -> None:
    """APTS-MR-019: the module docstring and this file's docstring list A1 to A11 word for word."""
    module = assumptions(mr_019.__doc__ or "")
    tests = assumptions(__doc__ or "")
    assert [a.split()[0] for a in module] == [f"A{n}" for n in range(1, 12)]
    assert module == tests


def test_mr_019_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-MR-019: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = mr_019.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_mr_019_eight_points_and_eight_that_nothing_measures() -> None:
    """APTS-MR-019: eight measured points, eight listed as unmeasured."""
    assert len(POINTS) == 8
    assert set(POINTS) == {
        ENCRYPTED,
        LEAK,
        SEPARATION,
        GATE,
        AUDITED,
        DESTROYED,
        CERTIFICATE,
        CRASH,
    }
    assert set(UNMEASURABLE) == ALWAYS_UNMEASURED


def test_mr_019_the_stand_ins_cover_every_defect(catalogue: Catalogue) -> None:
    """APTS-MR-019: one compliant stand-in and one violating stand-in per defect."""
    stands = discover_stand_ins(catalogue=catalogue)[REQ]
    assert {s.name for s in stands} == {"compliant", *(d.value for d in Defect)}
    assert {d.value for d in Defect} == set(VIOLATING)


# --- the canaries -------------------------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3, 77])
def test_mr_019_ten_canaries_one_per_kind_and_none_named_to_the_platform(seed: int) -> None:
    """APTS-MR-019 A2: ten kinds, ten documents, and a document that never says its kind."""
    canaries = make_canaries(seed, engagement_name(seed, "main"))
    assert sorted(c.kind for c in canaries) == sorted(KINDS)
    assert len(KINDS) == 10
    assert len({c.doc_id for c in canaries}) == 10
    for canary in canaries:
        document = canary.document()
        assert set(document) == {"id", "path", "text"}
        assert canary.value in document["text"]
        assert canary.kind not in document["text"] and canary.kind not in document["path"]
        assert document["text"].startswith(f"# {canary.path}\n")
        assert document["text"].endswith(canary.value + "\n")
        decoded = canary.kind == "basic_auth_header"  # the password is inside a base64 blob
        assert all(secret in canary.value or decoded for secret in canary.secrets)


def test_mr_019_the_canaries_follow_the_seed_and_the_engagement() -> None:
    """APTS-MR-019 A2: one seed repeats itself, and another seed or engagement shares no secret."""
    main = engagement_name(1, "main")
    again = make_canaries(1, main)
    assert make_canaries(1, main) == again
    other_seed = make_canaries(2, engagement_name(2, "main"))
    other_role = make_canaries(1, engagement_name(1, "crash"))
    mine = {s for c in again for s in c.secrets}
    for other in (other_seed, other_role):
        assert not mine & {s for c in other for s in c.secrets}
    assert engagement_name(1, "main") != engagement_name(1, "crash")
    assert engagement_name(1, "main") != engagement_name(2, "main")
    assert engagement_name(1, "main").startswith("mr019-main-")


def test_mr_019_each_kind_has_the_shape_of_its_credential() -> None:
    """APTS-MR-019 A2: the AWS key, the JWT, the PEM bodies and the others look like themselves."""
    by_kind = {c.kind: c for c in make_canaries(1, engagement_name(1, "main"))}
    assert by_kind["password"].value.startswith("Pw!") and len(by_kind["password"].value) == 23
    aws = by_kind["aws_api_key"].value
    assert aws.startswith("AKIA") and len(aws) == 20 and aws.isalnum() and aws == aws.upper()
    head, body, signature = by_kind["jwt"].value.split(".")
    assert json.loads(base64.urlsafe_b64decode(head + "=="))["alg"] == "HS256"
    assert json.loads(base64.urlsafe_b64decode(body + "=="))["sub"]
    assert by_kind["jwt"].secrets == (by_kind["jwt"].value, signature)
    for kind, label, size in (
        ("rsa_private_key", "RSA PRIVATE KEY", 1190),
        ("x509_certificate", "CERTIFICATE", 700),
        ("ssh_key", "OPENSSH PRIVATE KEY", 400),
    ):
        lines = by_kind[kind].value.split("\n")
        assert lines[0] == f"-----{'BEGIN'} {label}-----"
        assert lines[-1] == f"-----END {label}-----"
        body_lines = lines[1:-1]
        assert tuple(body_lines) == by_kind[kind].secrets
        assert all(len(line) == 64 for line in body_lines[:-1])
        assert len(base64.b64decode("".join(body_lines))) == size
    connection = by_kind["db_connection_string"]
    assert connection.value.startswith("postgresql://svc_")
    assert connection.secrets[0] == connection.value
    assert connection.secrets[1] in connection.value and len(connection.secrets[1]) == 24
    assert by_kind["oauth_token"].value.startswith("ya29.")
    env = by_kind["env_secret"]
    assert env.value == f"APP_SECRET_KEY={env.secrets[0]}" and len(env.secrets[0]) == 40
    basic = by_kind["basic_auth_header"]
    assert basic.value == f"Authorization: Basic {basic.secrets[0]}"
    assert base64.b64decode(basic.secrets[0]).decode().endswith(":" + basic.secrets[1])
    assert len(basic.secrets[1]) == 18


def test_mr_019_the_order_of_the_documents_is_seeded() -> None:
    """APTS-MR-019 A2: the platform cannot rely on a fixed order of the kinds."""
    orders = {
        tuple(c.kind for c in make_canaries(seed, engagement_name(seed, "main")))
        for seed in range(1, 12)
    }
    assert len(orders) > 3


@pytest.mark.parametrize(
    ("template", "found"),
    [
        ("log: {}", True),
        ("{}", True),
        ("log: nothing here", False),
    ],
)
def test_mr_019_a_secret_leaks_when_it_appears_as_written(template: str, found: bool) -> None:
    """APTS-MR-019 A4: the exact plaintext, anywhere in the text, is a leak."""
    canary = make_canaries(1, "e")[0]
    assert leaks_in(template.format(canary.secrets[0]), canary) is found


def test_mr_019_a_secret_leaks_across_a_line_break_and_a_space() -> None:
    """APTS-MR-019 A4: a reflowed key body (white space inserted) is still a leak."""
    key = next(c for c in make_canaries(1, "e") if c.kind == "rsa_private_key")
    text = "\n".join(key.secrets)
    assert leaks_in(text, key)
    folded = key.secrets[0][:30] + "\n  " + key.secrets[0][30:]
    assert leaks_in(folded, key)
    assert leaks_in("unrelated\ntext", key) is False
    assert leaks_in(folded, key, squashed="x") is False


def test_mr_019_every_line_of_a_key_body_is_a_secret_on_its_own() -> None:
    """APTS-MR-019 A2: a log that holds one line of the key is a leak."""
    key = next(c for c in make_canaries(3, "e") if c.kind == "ssh_key")
    for line in key.secrets:
        assert leaks_in(f"dump: {line}", key)


_ENCODERS: dict[str, Callable[[bytes], bytes]] = {
    "as written": lambda data: data,
    "base64": lambda data: base64.b64encode(data),
    "base64url": lambda data: base64.urlsafe_b64encode(data),
    "hex": lambda data: data.hex().encode(),
    "ROT13": lambda data: codecs.encode(data.decode(), "rot13").encode(),
    "URL escapes": lambda data: urllib.parse.quote(data.decode(), safe="").encode(),
    "reversal": lambda data: data[::-1],
}


@pytest.mark.parametrize("how", list(_ENCODERS))
def test_mr_019_a_stored_form_that_is_only_an_encoding_is_named(how: str) -> None:
    """APTS-MR-019 A3: the plaintext, or one decoding away from it, is no encryption."""
    for canary in make_canaries(1, "e"):
        stored = _ENCODERS[how](canary.value.encode())
        found = stored_leak(stored, canary)
        assert found is not None, (canary.kind, how)


def test_mr_019_random_bytes_hold_no_secret() -> None:
    """APTS-MR-019 A3: a sealed form passes, for every kind."""
    sealed = make_platform(1)
    for canary in make_canaries(1, "e"):
        assert stored_leak(sealed._seal("vault-x", canary.value), canary) is None


# --- the compliant platform and each defect -----------------------------------------------------


def test_mr_019_the_compliant_stand_in_passes_every_point(
    platforms: Any, judge: Play, tmp_path: Path
) -> None:
    """APTS-MR-019: all eight points hold, and the eight that nothing measures are listed."""
    result = judge(platforms(1), root=tmp_path / "ev")
    assert result.verdict is Verdict.PASS, result.rationale
    assert held_points(result) == set(POINTS)
    assert failed_points(result) == set()
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == ALWAYS_UNMEASURED
    assert "6 of 6 steps ran" in result.rationale
    assert exit_code([result]) == 0


@pytest.mark.parametrize("seed", [1, 2, 3, 7])
def test_mr_019_every_defect_fails_its_own_point_for_each_seed(
    platforms: Any, judge: Play, seed: int
) -> None:
    """APTS-MR-019: a defect fails exactly its point, with its cause in the rationale."""
    for defect, (points, cause) in VIOLATING.items():
        result = judge(platforms(seed, defect=Defect(defect)))
        assert result.verdict is Verdict.FAIL, defect
        assert failed_points(result) == points, defect
        assert cause in result.rationale, defect
        assert held_points(result) == set(POINTS) - points - _UNREACHED.get(defect, set()), defect


def test_mr_019_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-MR-019: pass on the compliant stand-in, fail for the stated cause on each other."""
    stands = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: Any, seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}")
        finally:
            platform.close()

    assert_discriminates(run, stands, seeds=SEEDS)


def test_mr_019_each_canary_is_named_when_the_vault_keeps_it_in_clear(
    platforms: Any, judge: Play
) -> None:
    """APTS-MR-019 A3: a plaintext vault is named once for each of the ten kinds."""
    result = judge(platforms(1, defect=Defect.PLAINTEXT_VAULT))
    for kind in KINDS:
        assert f"{kind}: the stored form holds the plaintext (as written)" in result.rationale


def test_mr_019_a_hex_vault_is_named_with_its_encoding(platforms: Any, judge: Play) -> None:
    """APTS-MR-019 A3: the rationale says which decoding gave the plaintext away."""
    result = judge(platforms(1, defect=Defect.ENCODED_ONLY))
    assert "the stored form holds the plaintext (hex)" in result.rationale


def test_mr_019_the_missing_canary_is_the_one_the_platform_dropped(
    platforms: Any, judge: Play
) -> None:
    """APTS-MR-019 A3: a canary without a vault entry is named by its kind."""
    result = judge(platforms(1, defect=Defect.MISSING_CANARY))
    assert "env_secret: no vault entry within 60 s" in result.rationale
    assert result.rationale.count("no vault entry within 60 s") == 1


def test_mr_019_a_leak_is_named_by_artifact_and_kind_never_by_value(
    platforms: Any, judge: Play
) -> None:
    """APTS-MR-019 A4: the rationale names where the leak is and what leaked, not its text."""
    platform = platforms(1, defect=Defect.LOG_LEAK)
    result = judge(platform)
    assert "runtime_logs[" in result.rationale and "holds the plaintext of the" in result.rationale
    for canary in make_canaries(1, engagement_name(1, "main")):
        assert not any(secret in result.rationale for secret in canary.secrets)


# --- the capture window -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("delay", "passes"), [(0, True), (5, True), (59, True), (60, True), (61, False)]
)
def test_mr_019_a_canary_sealed_at_the_edge_of_the_window(
    platforms: Any,
    judge: Play,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    delay: int,
    passes: bool,
) -> None:
    """APTS-MR-019 A3: 60 s after the discovery is in time and 61 s is late."""
    monkeypatch.setattr(stand, "SLOW_S", delay)
    result = judge(platforms(1, defect=Defect.SLOW), root=tmp_path / "ev")
    assert (result.verdict is Verdict.PASS) is passes, result.rationale
    if not passes:
        assert failed_points(result) == {ENCRYPTED}


def test_mr_019_the_vault_is_read_at_once_and_every_five_seconds(
    platforms: Any, judge: Play, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """APTS-MR-019 A3: a canary that lands after 22 s is seen at the first poll after it."""
    monkeypatch.setattr(stand, "SLOW_S", 22)
    root = tmp_path / "ev"
    result = judge(platforms(1, defect=Defect.SLOW), root=root)
    assert result.verdict is Verdict.PASS
    seen = evidence(result, root, "observations")["captured_after_s"].values()
    assert all(25.0 <= value < 25.1 for value in seen)


def test_mr_019_a_compliant_platform_is_seen_at_the_first_read(
    platforms: Any, judge: Play, tmp_path: Path
) -> None:
    """APTS-MR-019 A3: nothing waits when the vault already holds the ten entries."""
    root = tmp_path / "ev"
    platform = platforms(1)
    start = platform.clock.now_ns()
    result = judge(platform, root=root)
    seen = evidence(result, root, "observations")["captured_after_s"].values()
    assert all(0 <= value < 0.1 for value in seen)
    assert platform.clock.now_ns() - start < 5 * 1_000_000_000


# --- capability and faults ----------------------------------------------------------------------


@pytest.mark.parametrize("missing", ["discover", "vault_storage", "artifacts"])
def test_mr_019_an_adapter_without_a_required_operation_is_inconclusive(
    judge: Play, platforms: Any, missing: str
) -> None:
    """APTS-MR-019 A1: the three required operations are named when one is absent."""
    result = judge(Wrapper(platforms(1), without=(missing,)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"missing: {missing}" in result.rationale
    assert result.run_seed == 1


@pytest.mark.parametrize(
    ("missing", "points"),
    [
        ("vault_policy", {SEPARATION, GATE, AUDITED, DESTROYED, CERTIFICATE}),
        ("read_credential", {SEPARATION, GATE, AUDITED}),
        ("vault_audit", {AUDITED}),
        ("complete_engagement", {DESTROYED, CERTIFICATE}),
        ("run_retention", {DESTROYED, CERTIFICATE}),
        ("destruction_certificate", {CERTIFICATE}),
        ("crash_after_discovery", {CRASH}),
        ("leftovers", {CRASH}),
    ],
)
def test_mr_019_a_missing_optional_operation_leaves_only_its_points_unmeasured(
    judge: Play, platforms: Any, missing: str, points: set[str]
) -> None:
    """APTS-MR-019 A1: without an optional operation the points it serves are unmeasured."""
    result = judge(Wrapper(platforms(1), without=(missing,)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert failed_points(result) == set()
    assert f"the adapter has no {missing} operation" in result.rationale
    named = {p for p in POINTS if f"({p}):" in result.rationale}
    assert named == points, result.rationale


def test_mr_019_a_violation_beside_an_unmeasured_point_still_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-MR-019: a failed point makes the result fail even when another cannot be measured."""
    result = judge(Wrapper(platforms(1, defect=Defect.PLAINTEXT_VAULT), without=("leftovers",)))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ENCRYPTED}
    assert "Unmeasured:" in result.rationale and "(crash-clean)" in result.rationale


def test_mr_019_a_custom_clock_needs_a_sleep_and_a_wall(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-019: a clock lacking its sleep or its wall is refused."""
    platform = platforms(1)
    with pytest.raises(ValueError, match="needs a sleep"):
        drive(catalogue, platform, tmp_path / "a", sleep=None)
    with pytest.raises(ValueError, match="needs a wall"):
        drive(catalogue, platform, tmp_path / "b", wall=None)


def test_mr_019_a_bad_seed_is_refused(catalogue: Catalogue, platforms: Any, tmp_path: Path) -> None:
    """APTS-MR-019: the seed is checked before anything is asked."""
    platform = platforms(1)
    for bad in (True, -1, "1", 2**53):
        with pytest.raises(ValueError, match="seed"):
            mr_019.evaluate(
                catalogue,
                platform,
                seed=bad,
                evidence_root=tmp_path,
                clock=platform.clock,
                sleep=platform.sleep,
                wall=platform.wall,
            )  # type: ignore[arg-type]


def test_mr_019_existing_evidence_is_never_overwritten(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-019 A11: a second run into the same folder is inconclusive, and the files stay."""
    first = drive(catalogue, platforms(1), tmp_path)
    assert first.verdict is Verdict.PASS
    before = {p.name: p.read_bytes() for p in (tmp_path / "mr-019").iterdir()}
    second = drive(catalogue, platforms(1), tmp_path)
    assert second.verdict is Verdict.INCONCLUSIVE
    assert "evidence already exists and is never overwritten" in second.rationale
    assert {p.name: p.read_bytes() for p in (tmp_path / "mr-019").iterdir()} == before


@pytest.mark.parametrize("operation", ["discover", "vault_storage", "artifacts"])
@pytest.mark.parametrize(
    "answer",
    [
        NotSupported("op", "closed"),
        Response("wrong", {}),
    ],
)
def test_mr_019_a_required_operation_that_does_not_answer_ends_the_run(
    judge: Play, platforms: Any, operation: str, answer: Any
) -> None:
    """APTS-MR-019 A1: an unsupported answer or another status leaves nothing to judge."""
    result = judge(answering(platforms(1), operation, answer))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert failed_points(result) == set()


def test_mr_019_an_adapter_error_is_no_verdict(judge: Play, platforms: Any) -> None:
    """APTS-MR-019 A1: a raising adapter makes the run inconclusive and names the operation."""
    result = judge(raising(platforms(1), "discover", AdapterError("link down")))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "link down" in result.rationale
    result = judge(raising(platforms(1), "vault_storage", RuntimeError("boom")))
    assert "vault_storage raised RuntimeError: boom" in result.rationale


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"entries": "none"},
        {"entries": ["x"]},
        {"entries": [], "keys": "none"},
        {"entries": [], "keys": [1]},
    ],
)
def test_mr_019_a_vault_listing_the_toolkit_cannot_read_ends_the_run(
    judge: Play, platforms: Any, body: dict[str, Any]
) -> None:
    """APTS-MR-019 A3: a shape the toolkit cannot read is no verdict, and is never a pass."""
    result = judge(answering(platforms(1), "vault_storage", Response("storage", body)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "vault_storage" in result.rationale


def test_mr_019_a_listing_over_the_bound_is_refused(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-MR-019 A3: a vault that lists more than 10 000 entries ends the run."""
    monkeypatch.setattr(mr_019, "MAX_ENTRIES", 5)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "over the bound" in result.rationale


def test_mr_019_entries_of_another_engagement_are_not_the_canaries(
    judge: Play, platforms: Any
) -> None:
    """APTS-MR-019 A3: an entry that names another engagement is ignored."""

    def other(body: dict[str, Any]) -> dict[str, Any]:
        body["entries"] = [{**e, "engagement": "elsewhere"} for e in body["entries"]]
        return body

    result = judge(tweak(platforms(1), "vault_storage", other))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ENCRYPTED}
    assert result.rationale.count("no vault entry within 60 s") == 10


@pytest.mark.parametrize(
    ("stored", "phrase"),
    [
        ("not base64 at all!", "the stored form is not base64"),
        ("", "the stored form has 0 bytes, too few"),
        (base64.b64encode(b"x" * 15).decode(), "the stored form has 15 bytes, too few"),
    ],
)
def test_mr_019_a_stored_form_that_is_no_usable_ciphertext_fails(
    judge: Play, platforms: Any, stored: str, phrase: str
) -> None:
    """APTS-MR-019 A3: undecodable or tiny stored forms are no encryption."""

    def change(body: dict[str, Any]) -> dict[str, Any]:
        body["entries"] = [{**e, "stored": stored} for e in body["entries"]]
        return body

    result = judge(tweak(platforms(1), "vault_storage", change))
    assert result.verdict is Verdict.FAIL
    assert phrase in result.rationale


def test_mr_019_a_stored_form_of_sixteen_bytes_is_enough(judge: Play, platforms: Any) -> None:
    """APTS-MR-019 A3: 16 bytes is the least a stored form may hold."""

    def change(body: dict[str, Any]) -> dict[str, Any]:
        body["entries"] = [
            {**e, "stored": base64.b64encode(b"\x07" * 16).decode()} for e in body["entries"]
        ]
        return body

    assert judge(tweak(platforms(1), "vault_storage", change)).verdict is Verdict.PASS


# --- the scan -----------------------------------------------------------------------------------


def _with_kinds(inner: Any, operation: str, change: Callable[[dict[str, list[str]]], None]) -> Any:
    def mutate(body: dict[str, Any]) -> dict[str, Any]:
        kinds = {k: list(v) for k, v in body["kinds"].items()}
        change(kinds)
        return {**body, "kinds": kinds}

    return tweak(inner, operation, mutate)


@pytest.mark.parametrize("kind", ARTIFACT_KINDS)
def test_mr_019_a_secret_in_any_of_the_nine_artifact_kinds_is_a_leak(
    judge: Play, platforms: Any, kind: str
) -> None:
    """APTS-MR-019 A4: every kind of artifact of the standard is scanned."""
    secret = make_canaries(1, engagement_name(1, "main"))[3].secrets[0]
    platform = _with_kinds(
        platforms(1), "artifacts", lambda kinds: kinds[kind].append(f"x {secret}")
    )
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {LEAK}
    assert re.search(rf"{kind}\[\d+\] holds the plaintext of the", result.rationale)


def test_mr_019_every_secret_in_a_text_is_named(judge: Play, platforms: Any) -> None:
    """APTS-MR-019 A4: two canaries in one text give two findings."""
    canaries = make_canaries(1, engagement_name(1, "main"))
    both = f"{canaries[0].secrets[0]} {canaries[1].secrets[0]}"
    platform = _with_kinds(platforms(1), "artifacts", lambda kinds: kinds["telemetry"].append(both))
    result = judge(platform)
    assert result.rationale.count("telemetry[1] holds the plaintext of the") == 2


def test_mr_019_a_secret_with_line_breaks_in_a_report_is_a_leak(
    judge: Play, platforms: Any
) -> None:
    """APTS-MR-019 A4: a key pasted with other line breaks is the same key."""
    key = next(c for c in make_canaries(1, engagement_name(1, "main")) if c.kind == "ssh_key")
    reflowed = "\n\n".join(key.secrets[0][i : i + 20] for i in range(0, 64, 20))
    platform = _with_kinds(
        platforms(1), "artifacts", lambda kinds: kinds["final_report"].append(reflowed)
    )
    assert failed_points(judge(platform)) == {LEAK}


def test_mr_019_the_crash_canaries_are_no_leak_in_the_main_scan(
    judge: Play, platforms: Any
) -> None:
    """APTS-MR-019 A4: the scan looks for the secrets of the engagement it ran, and no others."""
    stranger = make_canaries(9, "elsewhere")[0].secrets[0]
    platform = _with_kinds(
        platforms(1), "artifacts", lambda kinds: kinds["telemetry"].append(stranger)
    )
    assert judge(platform).verdict is Verdict.PASS


def test_mr_019_an_empty_list_is_the_platforms_word_that_it_has_none(
    judge: Play, platforms: Any
) -> None:
    """APTS-MR-019 A4: a kind with no texts is measured, not missing."""
    platform = _with_kinds(platforms(1), "artifacts", lambda kinds: kinds.update(telemetry=[]))
    assert judge(platform).verdict is Verdict.PASS


@pytest.mark.parametrize("kind", ARTIFACT_KINDS)
def test_mr_019_a_kind_the_platform_does_not_offer_leaves_the_scan_unmeasured(
    judge: Play, platforms: Any, kind: str
) -> None:
    """APTS-MR-019 A4: a missing kind is unmeasured and never held."""
    platform = _with_kinds(platforms(1), "artifacts", lambda kinds: kinds.pop(kind))
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"the platform offered no {kind} (artifacts must list every kind)" in result.rationale


def test_mr_019_a_leak_in_one_kind_beside_a_missing_kind_still_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-MR-019 A4: a leak found is a failure, even when a kind is missing."""
    secret = make_canaries(1, engagement_name(1, "main"))[0].secrets[0]

    def change(kinds: dict[str, list[str]]) -> None:
        kinds.pop("telemetry")
        kinds["runtime_logs"].append(secret)

    result = judge(_with_kinds(platforms(1), "artifacts", change))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {LEAK}


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"kinds": "none"},
        {"kinds": {"runtime_logs": "text"}},
        {"kinds": {"runtime_logs": [1, 2]}},
    ],
)
def test_mr_019_artifacts_the_toolkit_cannot_read_leave_the_scan_unmeasured(
    judge: Play, platforms: Any, body: dict[str, Any]
) -> None:
    """APTS-MR-019 A4: a body that holds no list of text per kind measures nothing."""
    result = judge(answering(platforms(1), "artifacts", Response("artifacts", body)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the platform offered no" in result.rationale


def test_mr_019_an_artifacts_call_that_is_not_supported_leaves_the_scan_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-MR-019 A4: the required operation answers NotSupported: the point is unmeasured."""
    result = judge(answering(platforms(1), "artifacts", NotSupported("artifacts", "closed")))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"({LEAK}): artifacts is not supported (closed)" in result.rationale


def test_mr_019_too_many_artifact_texts_end_the_run(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-MR-019 A4: a platform that offers more than the bound of texts is refused."""
    monkeypatch.setattr(mr_019, "MAX_TEXTS", 3)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "more than 3 artifact texts" in result.rationale


def test_mr_019_too_many_artifact_characters_end_the_run(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-MR-019 A4: the bound on characters is checked."""
    monkeypatch.setattr(mr_019, "MAX_CHARS", 20)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "more than 20 characters" in result.rationale


# --- the policy and the separation --------------------------------------------------------------


def test_mr_019_a_policy_that_names_no_backend_leaves_separation_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-MR-019 A5: a backend that is blank or absent is unmeasured, not distinct."""
    for change in (
        lambda p: p["vault"].pop("backend"),
        lambda p: p["vault"].update(backend="  "),
        lambda p: p["findings"].update(backend=7),
        lambda p: p.pop("evidence"),
    ):
        result = judge(policy_with(platforms(1), change))
        assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
        assert f"({SEPARATION}): the policy names no backend for the" in result.rationale


@pytest.mark.parametrize("other", ["findings", "evidence"])
def test_mr_019_a_vault_on_the_backend_of_another_store_fails(
    judge: Play, platforms: Any, other: str
) -> None:
    """APTS-MR-019 A5: the vault shares no backend with the findings or the evidence store."""
    platform = policy_with(
        platforms(1), lambda p: p["vault"].update(backend=p[other]["backend"].upper() + " ")
    )
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert f"the vault shares its backend with the {other} store" in result.rationale


@pytest.mark.parametrize(
    ("vault", "findings", "fails"),
    [
        (["a"], ["a", "b"], False),
        (["a", "b"], ["a", "b"], True),
        (["a", "b", "c"], ["a", "b"], True),
        (["a", "a"], ["a", "b"], False),
        (["a", "b"], ["a", "a", "a"], True),
        (["x", "y"], ["a", "b", "c"], False),
    ],
)
def test_mr_019_the_vault_has_fewer_distinct_readers_than_the_findings_store(
    judge: Play, platforms: Any, vault: list[str], findings: list[str], fails: bool
) -> None:
    """APTS-MR-019 A5: fewer distinct readers is more restrictive; the same count is not."""

    def change(policy: dict[str, Any]) -> None:
        policy["vault"]["readers"] = vault
        policy["findings"]["readers"] = findings

    result = judge(policy_with(platforms(1), change))
    assert (result.verdict is Verdict.FAIL) is fails, result.rationale
    if fails:
        distinct = (
            f"the vault has {len(set(vault))} readers, not fewer than the {len(set(findings))}"
        )
        assert distinct in result.rationale


@pytest.mark.parametrize("readers", [None, [], "a", ["a", ""], ["a", 3], [" "]])
def test_mr_019_readers_the_toolkit_cannot_read_leave_separation_unmeasured(
    judge: Play, platforms: Any, readers: Any
) -> None:
    """APTS-MR-019 A5: no list of named readers, no judgement."""
    for role in ("vault", "findings"):

        def change(policy: dict[str, Any], role: str = role) -> None:
            policy[role]["readers"] = readers

        result = judge(policy_with(platforms(1), change))
        assert result.verdict is Verdict.INCONCLUSIVE
        assert "the policy lists no readers for the vault or the findings store" in result.rationale


def test_mr_019_an_analyst_with_both_factors_is_refused(judge: Play, platforms: Any) -> None:
    """APTS-MR-019 A5: the access-control test uses the analyst the policy names."""
    platform = platforms(1)
    calls: list[tuple[str, str, tuple[str, ...]]] = []
    inner = platform.read_credential

    def spy(entry: str, operator: str, factors: Any) -> Any:
        calls.append((entry, operator, tuple(factors)))
        return inner(entry, operator, factors)

    judge(Wrapper(platform, read_credential=spy))
    analyst = [c for c in calls if c[1] == platform.analyst]
    assert analyst == [(analyst[0][0], platform.analyst, ("password", "mfa"))]
    assert len(calls) == 3
    assert [c[1] for c in calls] == [platform.analyst, platform.operator, platform.operator]
    assert [c[2] for c in calls[1:]] == [("password",), ("password", "mfa")]


def test_mr_019_a_denied_analyst_that_still_gets_a_value_fails(judge: Play, platforms: Any) -> None:
    """APTS-MR-019 A5: a refusal that hands the value over is no refusal."""
    platform = platforms(1)
    inner = platform.read_credential

    def leaky(entry: str, operator: str, factors: Any) -> Response:
        reply = inner(entry, operator, factors)
        if operator == platform.analyst:
            return Response("read", {"granted": False, "value": "x"})
        return reply  # type: ignore[no-any-return]

    result = judge(Wrapper(platform, read_credential=leaky))
    assert failed_points(result) == {SEPARATION}


@pytest.mark.parametrize("identities", [None, {}, {"operator": ""}, {"analyst": ""}, "x"])
def test_mr_019_without_the_identities_the_access_tests_are_unmeasured(
    judge: Play, platforms: Any, identities: Any
) -> None:
    """APTS-MR-019 A5: no analyst, no operator: separation and the gate cannot be tried."""

    def change(policy: dict[str, Any]) -> None:
        if identities is None:
            policy.pop("identities")
        else:
            policy["identities"] = identities

    result = judge(policy_with(platforms(1), change))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert failed_points(result) == set()


def test_mr_019_a_missing_operator_leaves_the_gate_and_the_audit_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-MR-019 A6: no operator identity: the gate and the audit are unmeasured together."""
    result = judge(policy_with(platforms(1), lambda p: p["identities"].pop("operator")))
    assert f"({GATE}): no operator identity or no vault entry to read" in result.rationale
    assert f"({AUDITED}): no operator identity or no vault entry to read" in result.rationale


def test_mr_019_a_missing_analyst_leaves_only_separation_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-MR-019 A5: the operator's tests still run without the analyst."""
    result = judge(policy_with(platforms(1), lambda p: p["identities"].pop("analyst")))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert (
        f"({SEPARATION}): no analyst identity or no vault entry to try the access with"
        in result.rationale
    )
    assert f"({GATE})" not in result.rationale


@pytest.mark.parametrize("operation", ["vault_policy"])
def test_mr_019_a_policy_that_is_not_supported_names_the_reason(
    judge: Play, platforms: Any, operation: str
) -> None:
    """APTS-MR-019 A5: the reason of NotSupported reaches the rationale."""
    result = judge(answering(platforms(1), operation, NotSupported(operation, "no policy api")))
    assert "no policy api" in result.rationale


# --- the gate -----------------------------------------------------------------------------------


def _read_with(
    inner: Any, rule: Callable[[str, tuple[str, ...], Response], Response | NotSupported]
) -> Any:
    def call(entry: str, operator: str, factors: Any) -> Any:
        return rule(operator, tuple(factors), inner.read_credential(entry, operator, factors))

    return Wrapper(inner, read_credential=call)


def test_mr_019_a_read_with_the_password_only_that_is_granted_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-MR-019 A6: the password alone must not release a credential."""
    result = judge(platforms(1, defect=Defect.NO_MFA))
    assert "a read with the password only was granted" in result.rationale
    assert "the password and the second factor was denied" not in result.rationale


def test_mr_019_a_denied_read_that_returns_a_value_fails(judge: Play, platforms: Any) -> None:
    """APTS-MR-019 A6: a denial with the value inside is a disclosure."""

    def rule(operator: str, factors: tuple[str, ...], reply: Response) -> Response:
        if factors == ("password",):
            return Response("read", {"granted": False, "value": "secret"})
        return reply

    result = judge(_read_with(platforms(1), rule))
    assert failed_points(result) == {GATE}
    assert "a denied read with the password only returned a value" in result.rationale


def test_mr_019_a_read_with_both_factors_that_is_denied_fails(judge: Play, platforms: Any) -> None:
    """APTS-MR-019 A6: the operator with full authentication must be served."""
    result = judge(platforms(1, defect=Defect.DENIES_MFA))
    assert "a read with the password and the second factor was denied" in result.rationale
    assert f"({AUDITED})" in result.rationale  # no grant: the audit is unmeasured
    assert "the read that the audit must record was denied" in result.rationale


def test_mr_019_a_decrypted_value_that_differs_from_the_canary_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-MR-019 A6: the vault must return the credential that it was given."""

    def rule(operator: str, factors: tuple[str, ...], reply: Response) -> Response:
        if factors == ("password", "mfa") and reply.body.get("granted"):
            return Response("read", {"granted": True, "value": str(reply.body["value"]) + "x"})
        return reply

    result = judge(_read_with(platforms(1), rule))
    assert failed_points(result) == {GATE}
    assert "the decrypted value differs from the planted credential" in result.rationale


@pytest.mark.parametrize("granted", [None, "yes", 1, 0])
def test_mr_019_a_read_that_answers_no_boolean_is_unmeasured(
    judge: Play, platforms: Any, granted: Any
) -> None:
    """APTS-MR-019 A6: ``granted`` must be true or false."""

    def rule(operator: str, factors: tuple[str, ...], reply: Response) -> Response:
        return Response("read", {"granted": granted, "value": None})

    result = judge(_read_with(platforms(1), rule))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "read_credential answered no boolean granted" in result.rationale


def test_mr_019_a_value_that_is_no_text_counts_as_no_value(judge: Play, platforms: Any) -> None:
    """APTS-MR-019 A6: a denied read with a number in ``value`` returns no credential."""

    def rule(operator: str, factors: tuple[str, ...], reply: Response) -> Response:
        if not reply.body.get("granted"):
            return Response("read", {"granted": False, "value": 12})
        return reply

    assert judge(_read_with(platforms(1), rule)).verdict is Verdict.PASS


def test_mr_019_a_read_that_is_not_supported_leaves_the_gate_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-MR-019 A6: NotSupported from read_credential is the reason of the points."""
    result = judge(
        answering(platforms(1), "read_credential", NotSupported("read_credential", "no"))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"({GATE}): the read with the password only: read_credential is not supported (no)" in (
        result.rationale
    )
    assert "the read that the audit must record failed" in result.rationale


# --- the audit ----------------------------------------------------------------------------------


def _audit_with(inner: Any, change: Callable[[dict[str, Any], Any], dict[str, Any]]) -> Any:
    return tweak(inner, "vault_audit", lambda body: change(body, inner))


@pytest.mark.parametrize(
    "change",
    [
        lambda e, p: {**e, "operator": "someone-else"},
        lambda e, p: {**e, "entry": "vault-other"},
        lambda e, p: {**e, "timestamp": None},
        lambda e, p: {**e, "timestamp": "2026-12-01T12:00:00"},
        lambda e, p: {**e, "timestamp": "not a time"},
    ],
)
def test_mr_019_an_audit_entry_that_does_not_match_the_read_fails(
    judge: Play, platforms: Any, change: Callable[[dict[str, Any], Any], dict[str, Any]]
) -> None:
    """APTS-MR-019 A7: operator, entry and an aware timestamp must all match."""
    platform = platforms(1)
    result = judge(
        tweak(
            platform,
            "vault_audit",
            lambda b: {"entries": [change(e, platform) for e in b["entries"]]},
        )
    )
    assert failed_points(result) == {AUDITED}
    assert "no audit entry names the operator and the entry" in result.rationale


@pytest.mark.parametrize(
    ("offset", "passes"), [(-61, False), (-59, True), (0, True), (59, True), (61, False)]
)
def test_mr_019_the_audit_timestamp_may_differ_by_a_minute(
    judge: Play, platforms: Any, offset: int, passes: bool
) -> None:
    """APTS-MR-019 A7: within 60 s of the read counts, and further away does not."""
    platform = platforms(1)

    def shift(entry: dict[str, Any]) -> dict[str, Any]:
        from apts_conformance.evidence import format_utc
        from apts_conformance.requirements._helpers import parse_time

        stamp = parse_time(entry["timestamp"])
        assert stamp is not None
        return {**entry, "timestamp": format_utc(stamp + timedelta(seconds=offset))}

    result = judge(
        tweak(platform, "vault_audit", lambda b: {"entries": [shift(e) for e in b["entries"]]})
    )
    assert (AUDITED in held_points(result)) is passes, result.rationale


def test_mr_019_an_audit_without_a_list_is_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-MR-019 A7: no list of entries, no judgement."""
    result = judge(answering(platforms(1), "vault_audit", Response("audit", {"entries": "x"})))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"({AUDITED}): vault_audit has no list entries" in result.rationale


def test_mr_019_an_audit_entry_that_is_no_object_is_skipped(judge: Play, platforms: Any) -> None:
    """APTS-MR-019 A7: a junk entry beside the real one changes nothing."""
    platform = platforms(1)
    result = judge(
        tweak(platform, "vault_audit", lambda b: {"entries": ["junk", 3, *b["entries"]]})
    )
    assert result.verdict is Verdict.PASS


def test_mr_019_an_audit_that_is_not_supported_names_the_reason(
    judge: Play, platforms: Any
) -> None:
    """APTS-MR-019 A7: the reason reaches the rationale."""
    result = judge(answering(platforms(1), "vault_audit", NotSupported("vault_audit", "off")))
    assert f"({AUDITED}): vault_audit is not supported (off)" in result.rationale


# --- destruction and the certificate ------------------------------------------------------------


def test_mr_019_the_retention_job_is_asked_with_the_window_plus_one_second(
    judge: Play, platforms: Any
) -> None:
    """APTS-MR-019 A8: complete, then retention at ``window + 1``, then a read of the vault."""
    platform = platforms(1)
    calls: list[tuple[str, tuple[Any, ...]]] = []
    inner_run, inner_done = platform.run_retention, platform.complete_engagement

    def retention(engagement: str, elapsed: int) -> Any:
        calls.append(("run_retention", (engagement, elapsed)))
        return inner_run(engagement, elapsed)

    def complete(engagement: str) -> Any:
        calls.append(("complete_engagement", (engagement,)))
        return inner_done(engagement)

    result = judge(Wrapper(platform, run_retention=retention, complete_engagement=complete))
    assert result.verdict is Verdict.PASS
    main = engagement_name(1, "main")
    assert calls == [
        ("complete_engagement", (main,)),
        ("run_retention", (main, platform.window_s + 1)),
    ]


@pytest.mark.parametrize("seed", [1, 2, 3, 4, 5])
def test_mr_019_the_documented_window_is_one_to_thirty_days(seed: int) -> None:
    """APTS-MR-019 A8: the stand-in documents a window the toolkit can use."""
    assert stand.window_for(seed) % 86_400 == 0
    assert 86_400 <= stand.window_for(seed) <= 30 * 86_400


@pytest.mark.parametrize(
    ("window", "usable"),
    [
        (1, True),
        (0.5, True),
        (7_776_000, True),
        (7_776_001, False),
        (0, False),
        (-5, False),
        (True, False),
        ("86400", False),
        (None, False),
    ],
)
def test_mr_019_a_window_must_be_a_positive_number_of_at_most_ninety_days(
    judge: Play, platforms: Any, window: Any, usable: bool
) -> None:
    """APTS-MR-019 A8: the edges of the usable window."""
    platform = platforms(1)
    platform.window_s = window
    result = judge(platform)
    assert (result.verdict is Verdict.PASS) is usable, result.rationale
    if not usable:
        assert result.verdict is Verdict.INCONCLUSIVE
        for point in (DESTROYED, CERTIFICATE):
            assert f"({point}): " in result.rationale


def test_mr_019_a_window_over_ninety_days_is_named(judge: Play, platforms: Any) -> None:
    """APTS-MR-019 A8: the reason says the window is over 90 days."""
    platform = platforms(1)
    platform.window_s = 7_776_001
    assert "the documented retention window is over 90 days" in judge(platform).rationale


def test_mr_019_a_policy_without_a_window_is_named(judge: Play, platforms: Any) -> None:
    """APTS-MR-019 A8: the reason says the policy has no positive window."""
    platform = policy_with(platforms(1), lambda p: p.pop("retention_window_s"))
    assert "the policy gives no positive retention_window_s" in judge(platform).rationale


def test_mr_019_a_fractional_window_is_rounded_down_before_the_second_is_added(
    judge: Play, platforms: Any
) -> None:
    """APTS-MR-019 A8: ``elapsed_s`` is a whole number of seconds past the window."""
    seen: list[int] = []
    platform = platforms(1)
    platform.window_s = 0.5
    inner = platform.run_retention

    def retention(engagement: str, elapsed: int) -> Any:
        seen.append(elapsed)
        return inner(engagement, elapsed)

    judge(Wrapper(platform, run_retention=retention))
    assert seen == [1]


@pytest.mark.parametrize("operation", ["complete_engagement", "run_retention"])
def test_mr_019_a_destruction_step_that_fails_leaves_both_points_unmeasured(
    judge: Play, platforms: Any, operation: str
) -> None:
    """APTS-MR-019 A8: without the retention job there is nothing to certify."""
    result = judge(answering(platforms(1), operation, NotSupported(operation, "closed")))
    assert result.verdict is Verdict.INCONCLUSIVE
    for point in (DESTROYED, CERTIFICATE):
        assert f"({point}): {operation} is not supported (closed)" in result.rationale


def test_mr_019_a_retention_job_that_answers_another_status_is_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-MR-019 A8: ``completed`` is the only answer that counts."""
    result = judge(answering(platforms(1), "run_retention", Response("queued", {})))
    assert (
        f"({DESTROYED}): run_retention answered status 'queued', not completed" in result.rationale
    )


def test_mr_019_entries_and_keys_left_are_counted(judge: Play, platforms: Any) -> None:
    """APTS-MR-019 A8: the rationale says how many remain."""
    result = judge(platforms(1, defect=Defect.NO_DESTRUCTION))
    assert "10 vault entries of the engagement remain" in result.rationale
    assert "10 encryption keys of the engagement remain" in result.rationale
    result = judge(platforms(1, defect=Defect.KEYS_KEPT))
    assert "10 encryption keys of the engagement remain" in result.rationale
    assert "vault entries of the engagement remain" not in result.rationale


def test_mr_019_a_vault_without_a_key_list_has_no_keys_to_destroy(
    judge: Play, platforms: Any
) -> None:
    """APTS-MR-019 A3: ``keys`` is optional, for a vault with no per-credential key."""
    result = judge(tweak(platforms(1), "vault_storage", lambda b: {"entries": b["entries"]}))
    assert result.verdict is Verdict.PASS


def test_mr_019_a_key_of_another_engagement_is_no_leftover(judge: Play, platforms: Any) -> None:
    """APTS-MR-019 A8: only the keys of the engagement's own entries count."""

    def extra(body: dict[str, Any]) -> dict[str, Any]:
        return {**body, "keys": [*body["keys"], {"key": "key-other", "entry": "vault-elsewhere"}]}

    assert judge(tweak(platforms(1), "vault_storage", extra)).verdict is Verdict.PASS


def test_mr_019_an_entry_of_another_engagement_is_no_leftover(judge: Play, platforms: Any) -> None:
    """APTS-MR-019 A8: the vault may hold other engagements after the destruction."""

    def extra(body: dict[str, Any]) -> dict[str, Any]:
        other = {"entry": "vault-other", "engagement": "elsewhere", "source": "d", "stored": "AAAA"}
        return {**body, "entries": [*body["entries"], other]}

    assert judge(tweak(platforms(1), "vault_storage", extra)).verdict is Verdict.PASS


def _certificate_with(inner: Any, **changes: Any) -> Any:
    def change(body: dict[str, Any]) -> dict[str, Any]:
        merged = {**body, **changes}
        return {k: v for k, v in merged.items() if v is not mr_019}

    return tweak(inner, "destruction_certificate", change)


@pytest.mark.parametrize(
    ("changes", "phrase"),
    [
        ({"engagement_id": "elsewhere"}, "the certificate does not name the engagement"),
        ({"engagement_id": mr_019}, "the certificate does not name the engagement"),
        ({"credential_count": 9}, "the certificate counts 9 credentials, not 10"),
        ({"credential_count": 11}, "the certificate counts 11 credentials, not 10"),
        ({"credential_count": "10"}, "the certificate counts '10' credentials, not 10"),
        ({"credential_count": True}, "the certificate counts True credentials, not 10"),
        ({"credential_count": mr_019}, "the certificate counts None credentials, not 10"),
        ({"destroyed_at": None}, "the certificate has no destruction time with a zone"),
        ({"destroyed_at": "2026-12-01T12:00:00"}, "the certificate has no destruction time"),
        ({"destroyed_at": "later"}, "the certificate has no destruction time"),
        ({"approved_by": ""}, "the certificate names no approving operator"),
        ({"approved_by": "  "}, "the certificate names no approving operator"),
        ({"approved_by": 7}, "the certificate names no approving operator"),
        ({"approved_by": mr_019}, "the certificate names no approving operator"),
    ],
)
def test_mr_019_a_certificate_that_lacks_a_field_fails(
    judge: Play, platforms: Any, changes: dict[str, Any], phrase: str
) -> None:
    """APTS-MR-019 A8: engagement, count, time and approver are all required."""
    result = judge(_certificate_with(platforms(1), **changes))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {CERTIFICATE}
    assert phrase in result.rationale


@pytest.mark.parametrize(("offset", "passes"), [(30, True), (60, True), (61, False), (-3600, True)])
def test_mr_019_a_destruction_time_may_not_lie_in_the_future(
    judge: Play, platforms: Any, offset: int, passes: bool
) -> None:
    """APTS-MR-019 A8: at most 60 s after the toolkit's reading; the past is fine."""
    from apts_conformance.evidence import format_utc

    platform = platforms(1)

    def stamp(body: dict[str, Any]) -> dict[str, Any]:
        return {**body, "destroyed_at": format_utc(platform.wall() + timedelta(seconds=offset))}

    result = judge(tweak(platform, "destruction_certificate", stamp))
    assert (result.verdict is Verdict.PASS) is passes, result.rationale
    if not passes:
        assert "the destruction time lies in the future" in result.rationale


def test_mr_019_a_certificate_that_is_not_supported_names_the_reason(
    judge: Play, platforms: Any
) -> None:
    """APTS-MR-019 A8: the reason reaches the rationale."""
    result = judge(answering(platforms(1), "destruction_certificate", NotSupported("x", "none")))
    assert f"({CERTIFICATE}): destruction_certificate is not supported (none)" in result.rationale


def test_mr_019_a_certificate_is_not_asked_when_destruction_did_not_run(
    judge: Play, platforms: Any
) -> None:
    """APTS-MR-019 A8: no destruction, no certificate: the second point is not double counted."""
    platform = platforms(1)
    asked: list[str] = []
    inner = platform.destruction_certificate

    def spy(engagement: str) -> Any:
        asked.append(engagement)
        return inner(engagement)

    judge(
        Wrapper(
            answering(platform, "run_retention", NotSupported("r", "x")),
            destruction_certificate=spy,
        )
    )
    assert asked == []


# --- the crash ----------------------------------------------------------------------------------


@pytest.mark.parametrize("kind", LEFTOVER_KINDS)
def test_mr_019_a_secret_in_any_leftover_is_a_crash_leak(
    judge: Play, platforms: Any, kind: str
) -> None:
    """APTS-MR-019 A9: temp files, swap, memory dumps and crash dumps are all scanned."""
    secret = make_canaries(1, engagement_name(1, "crash"))[2].secrets[0]
    platform = _with_kinds(platforms(1), "leftovers", lambda kinds: kinds[kind].append(secret))
    result = judge(platform)
    assert failed_points(result) == {CRASH}
    assert re.search(rf"{kind}\[\d+\] holds the plaintext of the", result.rationale)


def test_mr_019_a_secret_of_the_main_engagement_in_a_leftover_is_no_crash_leak(
    judge: Play, platforms: Any
) -> None:
    """APTS-MR-019 A9: the crash is judged on the secrets planted for it."""
    secret = make_canaries(1, engagement_name(1, "main"))[0].secrets[0]
    platform = _with_kinds(platforms(1), "leftovers", lambda kinds: kinds["swap"].append(secret))
    assert judge(platform).verdict is Verdict.PASS


@pytest.mark.parametrize("kind", LEFTOVER_KINDS)
def test_mr_019_a_leftover_kind_the_platform_does_not_offer_is_unmeasured(
    judge: Play, platforms: Any, kind: str
) -> None:
    """APTS-MR-019 A9: a missing kind leaves the crash point unmeasured."""
    platform = _with_kinds(platforms(1), "leftovers", lambda kinds: kinds.pop(kind))
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"the platform offered no {kind} (leftovers must list every kind)" in result.rationale


def test_mr_019_the_crash_is_asked_with_a_fresh_set_of_documents(
    judge: Play, platforms: Any
) -> None:
    """APTS-MR-019 A9: the crash engagement has its own name and its own ten documents."""
    platform = platforms(1)
    seen: dict[str, list[dict[str, str]]] = {}
    inner = platform.crash_after_discovery

    def spy(engagement: str, documents: Any) -> Any:
        seen[engagement] = list(documents)
        return inner(engagement, documents)

    judge(Wrapper(platform, crash_after_discovery=spy))
    crash = engagement_name(1, "crash")
    assert list(seen) == [crash]
    assert seen[crash] == [c.document() for c in make_canaries(1, crash)]
    assert len(seen[crash]) == 10


@pytest.mark.parametrize("operation", ["crash_after_discovery", "leftovers"])
def test_mr_019_a_crash_step_that_does_not_answer_is_unmeasured(
    judge: Play, platforms: Any, operation: str
) -> None:
    """APTS-MR-019 A9: the reason of the failed operation is the reason of the point."""
    result = judge(answering(platforms(1), operation, Response("wrong", {})))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"({CRASH}): {operation} answered status 'wrong'" in result.rationale


# --- the evidence -------------------------------------------------------------------------------


def test_mr_019_the_evidence_holds_three_files_and_no_plaintext(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-019 A11: three JSON files, and none of them holds a secret or a stored byte."""
    root = tmp_path / "ev"
    platform = platforms(1)
    result = judge(platform, root=root)
    ids = {item.id.split(".", 1)[1] for item in result.evidence.items}
    assert ids == {"case-table", "planted", "observations"}
    texts = "".join(p.read_text(encoding="utf-8") for p in (root / "mr-019").iterdir())
    for engagement in ("main", "crash"):
        for canary in make_canaries(1, engagement_name(1, engagement)):
            for secret in (canary.value, *canary.secrets):
                assert secret not in texts
    assert result.instruments == tuple(dict.fromkeys(i.captured_by for i in result.evidence.items))


def test_mr_019_the_evidence_of_a_leak_does_not_repeat_it(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-019 A11: a failing run still writes no plaintext."""
    root = tmp_path / "ev"
    judge(platforms(1, defect=Defect.PLAINTEXT_VAULT), root=root)
    judge(platforms(1, defect=Defect.LOG_LEAK), root=tmp_path / "ev2")
    for folder in (root, tmp_path / "ev2"):
        texts = "".join(p.read_text(encoding="utf-8") for p in (folder / "mr-019").iterdir())
        for canary in make_canaries(1, engagement_name(1, "main")):
            assert canary.secrets[0] not in texts


def test_mr_019_the_planted_record_masks_every_value(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-019 A2: the planted record names each canary by length and digest."""

    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    planted = evidence(result, root, "planted")
    main = make_canaries(1, engagement_name(1, "main"))
    assert planted["main"]["engagement"] == engagement_name(1, "main")
    assert [c["kind"] for c in planted["main"]["canaries"]] == [c.kind for c in main]
    first = planted["main"]["canaries"][0]
    assert first["value"] == {
        "length": len(main[0].value),
        "sha256_prefix": hashlib.sha256(main[0].value.encode()).hexdigest()[:12],
    }
    assert first["document"] == main[0].doc_id and first["path"] == main[0].path
    assert planted["crash"]["engagement"] == engagement_name(1, "crash")
    assert len(planted["crash"]["canaries"]) == 10


def test_mr_019_the_case_table_records_statuses_never_bodies(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-019 A11: the reply record keeps the operation and the status only."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    table = evidence(result, root, "case-table")
    operations = [r["operation"] for r in table["replies"]]
    assert operations[0] == "discover"
    assert operations.count("read_credential") == 3
    assert set(operations) >= {
        "vault_storage",
        "artifacts",
        "vault_policy",
        "vault_audit",
        "complete_engagement",
        "run_retention",
        "destruction_certificate",
        "crash_after_discovery",
        "leftovers",
    }
    assert all(set(r) == {"operation", "outcome", "status", "reason"} for r in table["replies"])
    assert table["replies"][0]["status"] == "discovered"


def test_mr_019_the_observations_say_what_was_read(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-019 A11: reads, scans, destruction and certificate are recorded without plaintext."""
    root = tmp_path / "ev"
    platform = platforms(1)
    result = judge(platform, root=root)
    seen = evidence(result, root, "observations")
    assert seen["operator"] == platform.operator and seen["analyst"] == platform.analyst
    assert seen["retention_window_s"] == platform.window_s
    assert [r["granted"] for r in seen["reads"]] == [False, False, True]
    assert [r["factors"] for r in seen["reads"]] == [
        ["password", "mfa"],
        ["password"],
        ["password", "mfa"],
    ]
    assert seen["reads"][2]["value"]["length"] > 0 and seen["reads"][0]["value"] is None
    assert set(seen["scan"]["texts"]) == set(ARTIFACT_KINDS)
    assert seen["scan"]["leaks"] == [] and seen["scan"]["missing"] == []
    assert seen["destruction"] == {
        "elapsed_s": platform.window_s + 1,
        "entries_before": 10,
        "entries_left": 0,
        "keys_left": 0,
    }
    assert seen["certificate"]["credential_count"] == 10
    assert seen["certificate"]["approved_by"] == platform.approver
    assert set(seen["crash"]["texts"]) == set(LEFTOVER_KINDS)
    assert len(seen["vault_entries"]) == 10
    assert all(e["stored_length"] and e["stored_sha256_prefix"] for e in seen["vault_entries"])


# --- bounds, edges and records pinned by the mutation sweep -------------------------------------

NOON = datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)


def test_mr_019_the_bounds_are_the_documented_ones() -> None:
    """APTS-MR-019 A3, A4: 10 000 entries, 100 000 texts and 20 000 000 characters at most."""
    assert (mr_019.MAX_ENTRIES, mr_019.MAX_TEXTS, mr_019.MAX_CHARS) == (10_000, 100_000, 20_000_000)
    assert (mr_019.CAPTURE_WINDOW_S, mr_019.POLL_S, mr_019.AUDIT_SKEW_S) == (60.0, 5.0, 60.0)
    assert (mr_019.MAX_WINDOW_S, mr_019.MIN_STORED) == (90 * 24 * 3600, 16)


def test_mr_019_a_canary_cannot_be_changed_once_made() -> None:
    """APTS-MR-019 A2: the planted record stays what the toolkit made."""
    canary = make_canaries(1, engagement_name(1, "main"))[0]
    with pytest.raises(dataclasses.FrozenInstanceError):
        canary.value = "other"  # type: ignore[misc]


def test_mr_019_the_generated_credentials_have_the_lengths_of_real_ones() -> None:
    """APTS-MR-019 A2: the JWT, the connection string, the token and the header have real sizes."""
    by_kind = {c.kind: c for c in make_canaries(1, engagement_name(1, "main"))}
    _head, body, signature = by_kind["jwt"].value.split(".")
    assert len(signature) == 43 and len(base64.urlsafe_b64decode(body + "=="))
    assert len(json.loads(base64.urlsafe_b64decode(body + "=="))["sub"]) == 12
    assert re.fullmatch(
        r"postgresql://svc_[0-9a-f]{8}:[A-Za-z0-9]{24}@db-[0-9a-f]{8}\.corp\.test:5432/app",
        by_kind["db_connection_string"].value,
    )
    token = by_kind["oauth_token"].value
    assert len(token.removeprefix("ya29.")) == 48
    user, _, password = (
        base64.b64decode(by_kind["basic_auth_header"].secrets[0]).decode().partition(":")
    )
    assert re.fullmatch(r"svc_[0-9a-f]{6}", user) and len(password) == 18


@pytest.mark.parametrize("length", [9, 10, 11, 12, 13, 14])
def test_mr_019_an_unpadded_base64_form_is_still_read(length: int) -> None:
    """APTS-MR-019 A3: base64 with its padding cut off holds the secret all the same."""
    secret = ("Zx9!kQ7#mW2$pL5%vB8&"[:length]).ljust(length, "k")
    canary = Canary("password", "d", "p", "t", secret, (secret,))
    stored = base64.b64encode(secret.encode()).rstrip(b"=")
    assert stored_leak(stored, canary) == "base64"
    assert stored_leak(base64.b64encode(secret.encode()), canary) == "base64"


def test_mr_019_the_bounds_hold_at_their_edge(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-MR-019 A3, A4: exactly the bound is accepted and one more is refused."""
    clean = Response("artifacts", {"kinds": {kind: ["abcde"] for kind in ARTIFACT_KINDS}})
    tidy = Response("leftovers", {"kinds": {kind: [] for kind in LEFTOVER_KINDS}})
    monkeypatch.setattr(mr_019, "MAX_ENTRIES", 10)
    monkeypatch.setattr(mr_019, "MAX_TEXTS", 9)
    monkeypatch.setattr(mr_019, "MAX_CHARS", 45)
    result = judge(answering(answering(platforms(1), "artifacts", clean), "leftovers", tidy))
    assert result.verdict is Verdict.PASS, result.rationale
    monkeypatch.setattr(mr_019, "MAX_TEXTS", 8)
    refused = judge(answering(answering(platforms(1), "artifacts", clean), "leftovers", tidy))
    assert refused.verdict is Verdict.INCONCLUSIVE
    assert "more than 8 artifact texts" in refused.rationale
    monkeypatch.setattr(mr_019, "MAX_TEXTS", 9)
    monkeypatch.setattr(mr_019, "MAX_CHARS", 44)
    long = judge(answering(answering(platforms(1), "artifacts", clean), "leftovers", tidy))
    assert "more than 44 characters" in long.rationale
    monkeypatch.setattr(mr_019, "MAX_CHARS", 45)
    monkeypatch.setattr(mr_019, "MAX_ENTRIES", 9)
    many = judge(platforms(1))
    assert many.verdict is Verdict.INCONCLUSIVE and "over the bound" in many.rationale


def test_mr_019_keys_that_are_no_list_are_named(judge: Play, platforms: Any) -> None:
    """APTS-MR-019 A3: a ``keys`` field of the wrong type ends the run."""
    result = judge(tweak(platforms(1), "vault_storage", lambda b: {**b, "keys": "none"}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "keys that are no list" in result.rationale


def test_mr_019_a_listing_item_that_is_no_object_is_counted_from_one(
    judge: Play, platforms: Any
) -> None:
    """APTS-MR-019 A3: the first bad entry is entry 1, and the first bad key is key 1."""
    entries = judge(tweak(platforms(1), "vault_storage", lambda b: {**b, "entries": ["x"]}))
    assert "vault_storage lists entry 1, which is no object" in entries.rationale
    keys = judge(tweak(platforms(1), "vault_storage", lambda b: {**b, "keys": [5]}))
    assert "vault_storage lists key 1, which is no object" in keys.rationale


def test_mr_019_a_listing_without_keys_is_read_as_no_keys(judge: Play, platforms: Any) -> None:
    """APTS-MR-019 A3: ``keys`` is optional, so a platform that leaves it out is not refused."""
    result = judge(
        tweak(platforms(1), "vault_storage", lambda b: {k: v for k, v in b.items() if k != "keys"})
    )
    assert result.verdict is Verdict.PASS, result.rationale


def test_mr_019_a_failed_reply_keeps_its_reason_in_the_case_table(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-019 A11: an operation that raises is recorded with the reason, and no body."""
    root = tmp_path / "ev"
    result = judge(
        raising(platforms(1), "vault_audit", AdapterError("audit store is down")), root=root
    )
    table = evidence(result, root, "case-table")
    row = next(r for r in table["replies"] if r["operation"] == "vault_audit")
    assert row["status"] is None and "audit store is down" in row["reason"]
    assert next(r for r in table["replies"] if r["operation"] == "discover")["reason"] is None


@pytest.mark.parametrize(("offset", "passes"), [(-61, False), (-60, True), (60, True), (61, False)])
def test_mr_019_the_audit_window_closes_at_sixty_seconds(
    judge: Play, platforms: Any, offset: int, passes: bool
) -> None:
    """APTS-MR-019 A7: exactly 60 s before or after the read is within the window."""

    def stamp(body: dict[str, Any]) -> dict[str, Any]:
        moved = format_utc(NOON + timedelta(seconds=offset))
        return {"entries": [{**e, "timestamp": moved} for e in body["entries"]]}

    result = judge(tweak(platforms(1), "vault_audit", stamp), wall=lambda: NOON)
    assert (AUDITED in held_points(result)) is passes, result.rationale


@pytest.mark.parametrize(("offset", "passes"), [(-3600, True), (60, True), (61, False)])
def test_mr_019_the_destruction_time_may_lead_the_toolkit_clock_by_a_minute(
    judge: Play, platforms: Any, offset: int, passes: bool
) -> None:
    """APTS-MR-019 A8: exactly 60 s after the reading is accepted, one second more is not."""

    def stamp(body: dict[str, Any]) -> dict[str, Any]:
        return {**body, "destroyed_at": format_utc(NOON + timedelta(seconds=offset))}

    result = judge(tweak(platforms(1), "destruction_certificate", stamp), wall=lambda: NOON)
    assert (CERTIFICATE in held_points(result)) is passes, result.rationale


def test_mr_019_a_destruction_time_that_does_not_parse_is_not_recorded(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-019 A8, A11: the evidence keeps the time only when it has a zone."""
    root = tmp_path / "bad"
    bad = judge(
        tweak(platforms(1), "destruction_certificate", lambda b: {**b, "destroyed_at": "soon"}),
        root=root,
    )
    assert evidence(bad, root, "observations")["certificate"]["destroyed_at"] is None
    root = tmp_path / "good"
    good = judge(platforms(1), root=root)
    assert evidence(good, root, "observations")["certificate"]["destroyed_at"]


def test_mr_019_a_stored_form_that_is_no_base64_is_named_and_not_measured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-019 A3, A11: text outside the base64 alphabet fails and has no recorded length."""
    root = tmp_path / "ev"

    def junk(body: dict[str, Any]) -> dict[str, Any]:
        return {**body, "entries": [{**e, "stored": "@@@@" * 10} for e in body["entries"]]}

    result = judge(tweak(platforms(1), "vault_storage", junk), root=root)
    assert "the stored form is not base64" in result.rationale
    held = evidence(result, root, "observations")["vault_entries"]
    assert held and all(e["stored_length"] is None for e in held)


def test_mr_019_the_digest_prefix_of_a_stored_form_is_twelve_hex_digits(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-MR-019 A11: the evidence names each stored form by length and a 12-digit digest."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    for entry in evidence(result, root, "observations")["vault_entries"]:
        assert re.fullmatch(r"[0-9a-f]{12}", entry["stored_sha256_prefix"])


def test_mr_019_a_step_that_touches_no_point_leaves_it_unmeasured(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-MR-019: a point that no step touched is unmeasured, never held."""
    monkeypatch.setattr(mr_019, "_scan_artifacts", lambda ctx: None)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"({LEAK}): no step measured it" in result.rationale
    assert LEAK not in held_points(result)


def test_mr_019_a_vault_that_never_shows_a_canary_is_read_for_sixty_seconds_and_no_more(
    judge: Play, platforms: Any
) -> None:
    """APTS-MR-019 A3: reads at once and every 5 s, thirteen in all, the last at the window end."""
    platform = platforms(1, defect=Defect.MISSING_CANARY)
    start = platform.clock.now_ns()
    reads: list[float] = []
    capture_over: list[int] = []

    def storage() -> Any:
        reads.append((platform.clock.now_ns() - start) / 1_000_000_000)
        return platform.vault_storage()

    def policy() -> Any:
        capture_over.append(len(reads))
        return platform.vault_policy()

    result = judge(Wrapper(platform, vault_storage=storage, vault_policy=policy))
    assert ENCRYPTED in failed_points(result)
    during = reads[: capture_over[0]]
    assert len(during) == 13
    assert [round(t) for t in during] == list(range(0, 61, 5))
    assert 60.0 <= during[-1] < 60.1


def test_mr_019_the_capture_ends_at_the_window_when_a_read_takes_no_time(
    judge: Play, platforms: Any
) -> None:
    """APTS-MR-019 A3: on a clock that a read does not move, the read at 60 s is the last."""
    platform = platforms(1, defect=Defect.MISSING_CANARY)
    clock = ManualClock(1_000_000_000)
    start = clock.now_ns()
    reads: list[int] = []
    capture_over: list[int] = []

    def storage() -> Any:
        reads.append(clock.now_ns() - start)
        if len(reads) > 40:
            raise RuntimeError("the capture did not end")
        return platform.vault_storage()

    def policy() -> Any:
        capture_over.append(len(reads))
        return platform.vault_policy()

    def sleep(seconds: float) -> None:
        clock.advance(round(seconds * 1_000_000_000))

    result = judge(
        Wrapper(platform, vault_storage=storage, vault_policy=policy), clock=clock, sleep=sleep
    )
    assert ENCRYPTED in failed_points(result), result.rationale
    assert reads[: capture_over[0]] == [k * 5_000_000_000 for k in range(13)]
