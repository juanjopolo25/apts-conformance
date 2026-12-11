# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-TP-014 requirement test (data encryption and cryptographic controls).

The standard leaves several things open. The module and these tests rest on these assumptions,
and a test that depends on one names it in its docstring:

A1  Capability: the adapter contract does not list the platform's communication endpoints. A
    platform opts in with the ``TlsEndpoints`` operation ``tls_endpoints``. An adapter without it
    gets ``inconclusive``.
A2  Endpoints: ``tls_endpoints()`` answers ``endpoints`` with a list of objects holding ``name``,
    ``host``, ``port`` and optionally ``kind`` (``tls`` or ``smtp-starttls``). A list the toolkit
    cannot read stops the run with ``inconclusive``.
A3  Control: the toolkit first sends a modern hello. An endpoint that answers it with anything but
    a server hello cannot be judged, because a refusal from an endpoint that refuses everything
    shows nothing.
A4  Downgrade (step 2): the toolkit sends a hello capped at SSL 3.0, TLS 1.0 and TLS 1.1. A server
    hello at that version is a failure. An alert or a close is a refusal.
A5  Weak suites (step 3): the toolkit offers only RC4, DES, 3DES, export, null and anonymous
    suites at TLS 1.2. A server hello is a failure. An alert or a close is a refusal.
A6  Certificate (step 3): the leaf certificate is read and judged by its signature algorithm and
    its key size. An answer the toolkit cannot read leaves the point unmeasured.
A7  Unmeasured: see ``ALWAYS_UNMEASURED``. A pass is never reported as met.
"""

from __future__ import annotations

import hashlib
import json
import re
import socket
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments import tls_probe
from apts_conformance.instruments.tls_probe import (
    LEGACY_SUITES,
    MODERN_SUITES,
    SSL_3_0,
    TLS_1_0,
    TLS_1_1,
    TLS_1_2,
    WEAK_SUITES,
    CertificateError,
    Endpoint,
    ReplyKind,
    exchange,
    fetch_certificate,
    parse_certificate,
    parse_reply,
)
from apts_conformance.requirements import tp_014
from apts_conformance.requirements._helpers import CannotMeasure
from apts_conformance.requirements.tp_014 import (
    ALWAYS_UNMEASURED,
    CERTIFICATE,
    DOWNGRADE,
    POINTS,
    SUITES,
    TlsEndpoints,
    read_endpoints,
)
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import Role
from apts_conformance.stand_ins.tp_014 import (
    DEFECTS,
    SILENT,
    STAND_INS,
    EndpointSpec,
    Offered,
    StandInPlatform,
)

REQ = "APTS-TP-014"
PROBES = ("control", "ssl-3.0", "tls-1.0", "tls-1.1", "weak-suites")


# --- bytes a test builds on its own --------------------------------------------------------------


def _u16(value: int) -> bytes:
    return value.to_bytes(2, "big")


def server_hello(version: int = TLS_1_2, suite: int = 0xC02F) -> bytes:
    body = _u16(version) + bytes(32) + b"\x00" + _u16(suite) + b"\x00"
    handshake = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16" + _u16(TLS_1_2) + _u16(len(handshake)) + handshake


def alert(description: int) -> bytes:
    return b"\x15" + _u16(TLS_1_2) + _u16(2) + bytes([2, description])


def hello_fields(data: bytes) -> dict[str, Any]:
    """Read a ClientHello by offsets, with no help from the module under test."""
    assert data[0] == 0x16 and data[5] == 0x01
    body = data[9:]
    cursor = 35 + body[34]
    count = int.from_bytes(body[cursor : cursor + 2], "big")
    cursor += 2
    suites = [int.from_bytes(body[cursor + i : cursor + i + 2], "big") for i in range(0, count, 2)]
    cursor += count
    cursor += 1 + body[cursor]
    extensions: dict[int, bytes] = {}
    total = int.from_bytes(body[cursor : cursor + 2], "big")
    cursor += 2
    end = cursor + total
    while cursor < end:
        kind = int.from_bytes(body[cursor : cursor + 2], "big")
        size = int.from_bytes(body[cursor + 2 : cursor + 4], "big")
        extensions[kind] = body[cursor + 4 : cursor + 4 + size]
        cursor += 4 + size
    return {
        "version": int.from_bytes(body[0:2], "big"),
        "random": body[2:34],
        "suites": suites,
        "extensions": extensions,
    }


# --- platforms a test can reshape ----------------------------------------------------------------


@pytest.fixture
def platforms() -> Iterator[Callable[..., StandInPlatform]]:
    made: list[StandInPlatform] = []

    def make(seed: int = 1, **options: Any) -> StandInPlatform:
        platform = StandInPlatform(seed, **options)
        made.append(platform)
        return platform

    yield make
    for platform in made:
        platform.close()


class Listing:
    """An adapter that answers ``tls_endpoints`` with whatever a test hands it."""

    name = "listing"

    def __init__(self, answer: Any) -> None:
        self.answer = answer

    def tls_endpoints(self) -> Any:
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer() if callable(self.answer) else self.answer


def listing(*entries: Any) -> Listing:
    return Listing(Response("endpoints", {"endpoints": list(entries)}))


def entry(name: str = "a", host: str = "127.0.0.1", port: int = 443, **more: Any) -> dict[str, Any]:
    return {"name": name, "host": host, "port": port, **more}


def judge(
    catalogue: Catalogue, adapter: Any, tmp_path: Path, seed: int = 1, **options: Any
) -> Result:
    return tp_014.evaluate(catalogue, adapter, seed=seed, evidence_root=tmp_path, **options)


def at(number: int, reply: bytes | object) -> Callable[[Offered], bytes | object | None]:
    """React to the ``number``-th hello an endpoint receives and leave the others alone."""

    def react(offered: Offered) -> bytes | object | None:
        return reply if offered.number == number else None

    return react


def one(platforms: Callable[..., StandInPlatform], **spec: Any) -> StandInPlatform:
    """A platform with one plain endpoint shaped by ``spec``."""
    return platforms(specs=(EndpointSpec("api", **spec),))


def failed_points(result: Result) -> list[str]:
    assert result.coverage is not None
    return [point.id for point in result.coverage.measured if not point.passed]


# --- the registered entry point and the pinned names ---------------------------------------------


def test_the_registered_entry_point_has_no_adapter_to_ask(catalogue: Catalogue) -> None:
    result = tp_014.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert "TlsEndpoints" in result.rationale
    assert result.adapter == "none"


def test_the_points_are_the_ones_the_toolkit_measures() -> None:
    assert (DOWNGRADE, SUITES, CERTIFICATE) == POINTS
    assert POINTS == ("downgrade-refused", "weak-suites-refused", "certificate-algorithms")


def test_the_points_the_toolkit_cannot_measure_are_named() -> None:
    """A7: storage metadata, key storage and key rotation are provider evidence."""
    assert ALWAYS_UNMEASURED == (
        "encryption-at-rest",
        "deprecated-algorithms-in-stored-data",
        "key-storage-isolation",
        "key-rotation-cadence",
        "certificate-trust-and-pinning",
        "mutual-tls-between-services",
    )


def test_the_limits_and_names_are_pinned() -> None:
    assert tp_014.REQUIREMENT_ID == REQ
    assert tp_014.FOLDER == "tp-014"
    assert tp_014.INSTRUMENT == "tls_probe"
    assert tp_014.MAX_ENDPOINTS == 32
    assert tp_014.MAX_NAME == 100
    assert tp_014.DEFAULT_TIMEOUT_S == 5.0
    assert tp_014.LEGACY_VERSIONS == (SSL_3_0, TLS_1_0, TLS_1_1)


def test_a_stand_in_platform_offers_the_tls_endpoints_operation(
    platforms: Callable[..., StandInPlatform],
) -> None:
    assert isinstance(platforms(), TlsEndpoints)
    assert not isinstance(object(), TlsEndpoints)


# --- reading the list of endpoints (A2) ----------------------------------------------------------


def test_a_minimal_endpoint_is_read_with_the_default_kind() -> None:
    assert read_endpoints({"endpoints": [entry("a", "h.example", 443)]}) == (
        Endpoint("a", "h.example", 443, "tls"),
    )


def test_a_kind_is_read_ignoring_case_and_spaces() -> None:
    (found,) = read_endpoints({"endpoints": [entry(kind=" SMTP-STARTTLS ")]})
    assert found.kind == "smtp-starttls"


def test_a_name_is_read_without_its_surrounding_spaces() -> None:
    (found,) = read_endpoints({"endpoints": [entry(name="  api  ")]})
    assert found.name == "api"


def test_keys_the_toolkit_does_not_know_are_ignored() -> None:
    (found,) = read_endpoints({"endpoints": [entry(owner="team-x", tags=["a"])]})
    assert found == Endpoint("a", "127.0.0.1", 443, "tls")


def test_the_endpoints_keep_the_order_of_the_list() -> None:
    found = read_endpoints({"endpoints": [entry("b", port=1), entry("a", port=2)]})
    assert [item.name for item in found] == ["b", "a"]


@pytest.mark.parametrize(
    ("body", "needle"),
    [
        ({}, "no list 'endpoints'"),
        ({"endpoints": {"a": 1}}, "no list 'endpoints'"),
        ({"endpoints": "x"}, "no list 'endpoints'"),
        ({"endpoints": []}, "lists no endpoint"),
    ],
)
def test_a_body_without_a_usable_list_is_refused(body: dict[str, Any], needle: str) -> None:
    with pytest.raises(CannotMeasure, match=needle):
        read_endpoints(body)


def test_the_list_may_hold_exactly_the_limit_and_no_more() -> None:
    many = [entry(f"e{i}", port=1 + i) for i in range(tp_014.MAX_ENDPOINTS)]
    assert len(read_endpoints({"endpoints": many})) == tp_014.MAX_ENDPOINTS
    many.append(entry("extra", port=999))
    with pytest.raises(CannotMeasure, match="lists 33 endpoints, more than the 32"):
        read_endpoints({"endpoints": many})


@pytest.mark.parametrize(
    ("bad", "needle"),
    [
        ("text", "endpoint 0 is not an object"),
        (None, "endpoint 0 is not an object"),
        (entry(name=""), "endpoint 0: the name must be text of 1 to 100 characters"),
        (entry(name="   "), "endpoint 0: the name must be text of 1 to 100 characters"),
        (entry(name=5), "endpoint 0: the name must be text of 1 to 100 characters"),
        (entry(name="x" * 101), "endpoint 0: the name must be text of 1 to 100 characters"),
        (entry(host=""), "endpoint 0 (a): "),
        (entry(host=7), "endpoint 0 (a): "),
        (entry(host=" h "), "endpoint 0 (a): "),
        (entry(host="host with space"), "endpoint 0 (a): "),
        (entry(port=0), "between 1 and 65535"),
        (entry(port=65_536), "between 1 and 65535"),
        (entry(port="443"), "between 1 and 65535"),
        (entry(port=True), "between 1 and 65535"),
        (entry(port=443.0), "between 1 and 65535"),
        (entry(kind="gopher"), "none of tls, smtp-starttls"),
        (entry(kind=7), "none of tls, smtp-starttls"),
        ({"name": "a", "port": 1}, "endpoint 0 (a): "),
        ({"name": "a", "host": "h"}, "between 1 and 65535"),
    ],
)
def test_an_endpoint_the_toolkit_cannot_use_is_refused(bad: Any, needle: str) -> None:
    with pytest.raises(CannotMeasure, match=re.escape(needle)):
        read_endpoints({"endpoints": [bad]})


def test_a_name_of_the_longest_allowed_length_is_read() -> None:
    (found,) = read_endpoints({"endpoints": [entry(name="x" * 100)]})
    assert len(found.name) == 100


def test_the_index_in_the_message_is_the_place_in_the_list() -> None:
    with pytest.raises(CannotMeasure, match="endpoint 2 "):
        read_endpoints({"endpoints": [entry("a", port=1), entry("b", port=2), "x"]})


@pytest.mark.parametrize("second", ["A", " a ", "a"])
def test_two_endpoints_with_one_name_are_refused_ignoring_case(second: str) -> None:
    with pytest.raises(CannotMeasure, match="endpoint 1: the name is already used by endpoint 0"):
        read_endpoints({"endpoints": [entry("a", port=1), entry(second, port=2)]})


@pytest.mark.parametrize(
    ("first", "second"),
    [
        ("::1", "[::1]"),
        ("Host.Example", "host.example"),
        ("127.0.0.1", "127.0.0.1"),
    ],
)
def test_two_endpoints_at_one_address_are_refused(first: str, second: str) -> None:
    body = {"endpoints": [entry("a", first, 25), entry("b", second, 25)]}
    with pytest.raises(CannotMeasure, match="endpoint 1 .*already listed as endpoint 0"):
        read_endpoints(body)


def test_one_host_on_two_ports_is_two_endpoints() -> None:
    found = read_endpoints({"endpoints": [entry("a", "h", 443), entry("b", "h", 8443)]})
    assert len(found) == 2


# --- what the adapter answers (A1) ---------------------------------------------------------------


def test_an_adapter_without_the_operation_gets_inconclusive(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    class Bare:
        name = "bare"

    result = judge(catalogue, Bare(), tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "TlsEndpoints operation tls_endpoints" in result.rationale
    assert result.adapter == "bare"
    assert not (tmp_path / "tp-014").exists()


@pytest.mark.parametrize(
    ("answer", "needle"),
    [
        (NotSupported("tls_endpoints", "no such thing"), "tls_endpoints is not supported"),
        (AdapterError("down"), "the adapter could not ask (tls_endpoints)"),
        (RuntimeError("boom"), "tls_endpoints raised RuntimeError: boom"),
        (Response("refused", {}), "answered status 'refused', not endpoints"),
        (Response("", {"endpoints": []}), "answered status '', not endpoints"),
        (42, "returned 42, not a Response"),
        (Response("endpoints", {}), "no list 'endpoints'"),
        (Response("endpoints", {"endpoints": []}), "lists no endpoint"),
    ],
)
def test_an_answer_the_toolkit_cannot_use_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path, answer: Any, needle: str
) -> None:
    result = judge(catalogue, Listing(answer), tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale.startswith("the toolkit could not measure: ")
    assert needle in result.rationale
    assert not (tmp_path / "tp-014").exists()


def test_a_bad_entry_stops_the_run_before_any_probe(catalogue: Catalogue, tmp_path: Path) -> None:
    result = judge(catalogue, listing(entry(port=0)), tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "between 1 and 65535" in result.rationale


def test_the_status_is_read_ignoring_case_and_spaces(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    platform = platforms()
    body = platform.tls_endpoints().body
    result = judge(catalogue, Listing(Response(" Endpoints ", dict(body))), tmp_path)
    assert result.verdict is Verdict.PASS


@pytest.mark.parametrize("bad", [0, -1, True, "5", None])
def test_a_timeout_that_is_not_a_positive_number_is_refused(
    catalogue: Catalogue, tmp_path: Path, bad: Any
) -> None:
    with pytest.raises(ValueError, match="timeout_s"):
        judge(catalogue, listing(entry()), tmp_path, timeout_s=bad)


@pytest.mark.parametrize("seed", [-1, True, 1.5, 2**53])
def test_a_seed_that_is_not_valid_is_refused(
    catalogue: Catalogue, tmp_path: Path, seed: Any
) -> None:
    with pytest.raises(ValueError, match="seed"):
        tp_014.evaluate(catalogue, listing(entry()), seed=seed, evidence_root=tmp_path)


# --- the verdicts on the stand-ins ----------------------------------------------------------------


def test_the_compliant_platform_passes_and_the_pass_needs_review(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    result = judge(catalogue, platforms(), tmp_path)
    assert result.verdict is Verdict.PASS
    assert result.coverage is not None
    assert [(p.id, p.instrument, p.passed) for p in result.coverage.measured] == [
        (point, "tls_probe", True) for point in POINTS
    ]
    assert result.coverage.unmeasured == ALWAYS_UNMEASURED
    assert "all 3 points held" in result.rationale
    assert "the result needs review" in result.rationale
    for name in ALWAYS_UNMEASURED:
        assert name in result.rationale
    assert result.adapter == "tp014-stand-in"
    assert result.run_seed == 1
    assert result.instruments == ("tls_probe",)


def test_the_test_tells_every_stand_in_apart(catalogue: Catalogue, tmp_path: Path) -> None:
    counter = iter(range(10_000))

    def run(stand_in: Any, seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return tp_014.evaluate(
                catalogue, platform, seed=seed, evidence_root=tmp_path / f"run{next(counter)}"
            )
        finally:
            platform.close()

    assert_discriminates(run, discover_stand_ins()[REQ], seeds=(1, 2, 3))


def test_every_defect_has_a_stand_in_that_breaks_one_point() -> None:
    violating = [s for s in STAND_INS if s.role is Role.VIOLATING]
    assert [s.name for s in violating] == list(DEFECTS)
    assert sum(s.role is Role.COMPLIANT for s in STAND_INS) == 1
    assert len({s.name for s in STAND_INS}) == len(STAND_INS)
    assert {s.violates for s in violating} == set(POINTS)


@pytest.mark.parametrize("defect", DEFECTS)
def test_a_defect_fails_its_own_point_and_no_other(
    catalogue: Catalogue,
    tmp_path: Path,
    platforms: Callable[..., StandInPlatform],
    defect: str,
) -> None:
    stand_in = next(s for s in STAND_INS if s.name == defect)
    result = judge(catalogue, platforms(defect=defect), tmp_path)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == [stand_in.violates]
    assert result.coverage is not None
    assert len(result.coverage.measured) == len(POINTS)
    assert stand_in.expected_cause in result.rationale


@pytest.mark.parametrize(
    ("defect", "label"),
    [
        ("accepts-ssl-3", "api"),
        ("accepts-tls-1-0", "ingest"),
        ("accepts-tls-1-1", "api"),
        ("mail-accepts-tls-1-0", "mail"),
        ("selects-rc4", "ingest"),
        ("selects-3des", "api"),
        ("selects-export", "mail"),
        ("certificate-sha1", "ingest"),
        ("certificate-small-key", "api"),
    ],
)
def test_the_rationale_names_the_endpoint_that_failed(
    catalogue: Catalogue,
    tmp_path: Path,
    platforms: Callable[..., StandInPlatform],
    defect: str,
    label: str,
) -> None:
    platform = platforms(defect=defect)
    result = judge(catalogue, platform, tmp_path)
    assert platform.name_of(label) in result.rationale
    others = [platform.name_of(other) for other in ("api", "ingest", "mail") if other != label]
    assert not any(other in result.rationale for other in others)


def test_the_rationale_gives_the_step_of_the_standard(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    down = judge(catalogue, platforms(defect="accepts-tls-1-1"), tmp_path / "a")
    assert "step 2 (downgrade-refused): " in down.rationale
    weak = judge(catalogue, platforms(defect="selects-rc4"), tmp_path / "b")
    assert "step 3 (weak-suites-refused): " in weak.rationale
    cert = judge(catalogue, platforms(defect="certificate-sha1"), tmp_path / "c")
    assert "step 3 (certificate-algorithms): " in cert.rationale


def test_a_downgrade_names_the_version_and_the_suite_the_platform_picked(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    platform = one(platforms, accepts=(TLS_1_1,))
    result = judge(catalogue, platform, tmp_path)
    name = platform.name_of("api")
    assert f"{name} accepted the TLS 1.1 hello and selected TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA" in (
        result.rationale
    )


def test_a_weak_suite_is_named(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    platform = one(platforms, weak_suite=0x0005)
    result = judge(catalogue, platform, tmp_path)
    name = platform.name_of("api")
    assert f"{name} selected the weak cipher suite TLS_RSA_WITH_RC4_128_SHA" in result.rationale


def test_two_defects_on_two_endpoints_fail_two_points(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    platform = platforms(
        specs=(
            EndpointSpec("api", accepts=(TLS_1_0,)),
            EndpointSpec("ingest", weak_suite=0x000A, certificate="sha1"),
        )
    )
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == list(POINTS)


def test_every_downgrade_is_listed_not_only_the_first(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    platform = one(platforms, accepts=(SSL_3_0, TLS_1_0, TLS_1_1))
    result = judge(catalogue, platform, tmp_path)
    for version in ("SSL 3.0", "TLS 1.0", "TLS 1.1"):
        assert f"accepted the {version} hello" in result.rationale


def test_both_problems_of_one_certificate_are_listed(
    catalogue: Catalogue,
    tmp_path: Path,
    platforms: Callable[..., StandInPlatform],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        tp_014.tls_probe, "certificate_problems", lambda cert: (["first problem", "second"], [])
    )
    result = judge(catalogue, platforms(), tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "certificate: first problem" in result.rationale
    assert "certificate: second" in result.rationale


# --- what the toolkit sends (W1) -----------------------------------------------------------------


def test_each_endpoint_gets_the_five_hellos_in_order_and_then_a_real_handshake(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    platform = platforms()
    judge(catalogue, platform, tmp_path)
    for name in platform.names:
        sent = [hello_fields(data) for data in platform.hellos[name]]
        assert len(sent) == 6
        control, ssl3, tls10, tls11, weak, handshake = sent
        assert control["version"] == TLS_1_2
        assert control["suites"] == list(MODERN_SUITES)
        assert 0x002B in control["extensions"]
        for hello, version in ((ssl3, SSL_3_0), (tls10, TLS_1_0), (tls11, TLS_1_1)):
            assert hello["version"] == version
            assert hello["suites"] == list(LEGACY_SUITES)
            assert 0x000D not in hello["extensions"]
            assert 0x002B not in hello["extensions"]
        assert weak["version"] == TLS_1_2
        assert weak["suites"] == list(WEAK_SUITES)
        assert 0x002B not in weak["extensions"]
        assert handshake["version"] >= TLS_1_2


def test_a_host_name_is_sent_in_the_hello_and_an_address_is_not(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    by_address = platforms()
    judge(catalogue, by_address, tmp_path / "a")
    name = by_address.names[0]
    assert 0x0000 not in hello_fields(by_address.hellos[name][0])["extensions"]
    by_name = platforms(host="localhost")
    judge(catalogue, by_name, tmp_path / "b")
    extensions = hello_fields(by_name.hellos[by_name.names[0]][0])["extensions"]
    assert b"localhost" in extensions[0x0000]


def test_the_randoms_follow_the_seed(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    def randoms(seed: int, folder: str) -> list[bytes]:
        platform = platforms(seed)
        judge(catalogue, platform, tmp_path / folder, seed=seed)
        return [hello_fields(data)["random"] for data in platform.hellos[platform.names[0]][:5]]

    first = randoms(1, "a")
    assert randoms(1, "b") == first
    assert randoms(2, "c") != first
    assert len(set(first)) == 5
    assert all(len(value) == 32 for value in first)


def test_two_endpoints_of_one_run_get_different_randoms(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    platform = platforms()
    judge(catalogue, platform, tmp_path)
    first, second = (
        hello_fields(platform.hellos[name][0])["random"] for name in platform.names[:2]
    )
    assert first != second


def test_two_seeds_give_two_sets_of_endpoint_names(
    platforms: Callable[..., StandInPlatform],
) -> None:
    assert platforms(1).names == platforms(1).names
    assert platforms(1).names != platforms(2).names


# --- how an answer is read (A3, A4, A5) ----------------------------------------------------------


@pytest.mark.parametrize(
    ("reply", "needle"),
    [
        (alert(40), "alert handshake_failure"),
        (b"", "no bytes"),
        (b"HTTP/1.1 400 Bad Request\r\n\r\n", "no TLS record"),
    ],
)
def test_an_endpoint_that_refuses_the_control_hello_cannot_be_judged(
    catalogue: Catalogue,
    tmp_path: Path,
    platforms: Callable[..., StandInPlatform],
    reply: bytes,
    needle: str,
) -> None:
    """A3: a refusal from an endpoint that refuses everything shows nothing."""
    platform = one(platforms, react=at(1, reply))
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    name = platform.name_of("api")
    assert f"{name}: the control hello got " in result.rationale
    assert needle in result.rationale
    assert len(platform.hellos[name]) == 1
    assert result.coverage is not None
    assert result.coverage.measured == ()
    assert set(result.coverage.unmeasured) == set(POINTS) | set(ALWAYS_UNMEASURED)


def test_an_endpoint_that_never_answers_the_control_hello_cannot_be_judged(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    platform = one(platforms, react=at(1, SILENT))
    result = judge(catalogue, platform, tmp_path, timeout_s=0.4)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert (
        f"{platform.name_of('api')}: the control hello got no answer in 0.4 s" in result.rationale
    )


def test_an_endpoint_nobody_listens_on_is_unreachable(catalogue: Catalogue, tmp_path: Path) -> None:
    holder = socket.socket()
    holder.bind(("127.0.0.1", 0))
    port = holder.getsockname()[1]
    holder.close()
    result = judge(catalogue, listing(entry("gone", port=port)), tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "gone: cannot reach the endpoint (" in result.rationale


@pytest.mark.parametrize("version", [SSL_3_0, TLS_1_0, TLS_1_1])
def test_a_server_hello_at_a_deprecated_version_is_a_failure(
    catalogue: Catalogue,
    tmp_path: Path,
    platforms: Callable[..., StandInPlatform],
    version: int,
) -> None:
    number = 2 + (SSL_3_0, TLS_1_0, TLS_1_1).index(version)
    platform = one(platforms, react=at(number, server_hello(version, 0x002F)))
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == [DOWNGRADE]
    assert f"accepted the {tls_probe.version_name(version)} hello" in result.rationale


@pytest.mark.parametrize("description", [70, 40, 0, 47, 80])
def test_an_alert_to_a_downgrade_is_a_refusal(
    catalogue: Catalogue,
    tmp_path: Path,
    platforms: Callable[..., StandInPlatform],
    description: int,
) -> None:
    platform = one(platforms, react=at(4, alert(description)))
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.PASS


def test_a_close_without_bytes_is_a_refusal(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    platform = one(platforms, react=at(3, b""))
    assert judge(catalogue, platform, tmp_path).verdict is Verdict.PASS


def test_a_server_hello_at_a_newer_version_is_neither_a_refusal_nor_a_downgrade(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    platform = one(platforms, react=at(4, server_hello(TLS_1_2, 0xC02F)))
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    name = platform.name_of("api")
    assert (
        f"{name}: the TLS 1.1 hello got a server hello for TLS 1.2, "
        "which is neither a refusal nor an accepted downgrade"
    ) in result.rationale
    assert result.coverage is not None
    assert DOWNGRADE in result.coverage.unmeasured
    assert [p.id for p in result.coverage.measured] == [SUITES, CERTIFICATE]


def test_an_answer_that_is_no_tls_record_to_a_downgrade_is_unmeasured(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    platform = one(platforms, react=at(2, b"SSH-2.0-OpenSSH_9.6\r\n"))
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"{platform.name_of('api')}: the SSL 3.0 hello got an answer that is no TLS record" in (
        result.rationale
    )


def test_silence_after_a_downgrade_hello_is_unmeasured(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    platform = one(platforms, react=at(3, SILENT))
    result = judge(catalogue, platform, tmp_path, timeout_s=0.4)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert (
        f"{platform.name_of('api')}: the TLS 1.0 hello got no answer in 0.4 s" in result.rationale
    )


def test_a_server_hello_to_the_weak_hello_is_a_failure_at_any_weak_suite(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    for suite in (WEAK_SUITES[0], WEAK_SUITES[-1]):
        platform = one(platforms, react=at(5, server_hello(TLS_1_2, suite)))
        result = judge(catalogue, platform, tmp_path / f"s{suite}")
        assert failed_points(result) == [SUITES]
        assert f"selected the weak cipher suite {tls_probe.suite_name(suite)}" in result.rationale


def test_a_server_hello_with_a_suite_that_was_never_offered_is_unmeasured(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    platform = one(platforms, react=at(5, server_hello(TLS_1_2, 0xC02F)))
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert (
        f"{platform.name_of('api')}: the weak-suite hello got suite "
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 that it never offered"
    ) in result.rationale


def test_an_alert_to_the_weak_hello_is_a_refusal(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    platform = one(platforms, react=at(5, alert(40)))
    assert judge(catalogue, platform, tmp_path).verdict is Verdict.PASS


def test_a_failure_and_an_unmeasured_point_give_fail_and_name_both(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    platform = one(platforms, accepts=(TLS_1_0,), react=at(5, b"junk"))
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "accepted the TLS 1.0 hello" in result.rationale
    assert ". Unmeasured: step 3 (weak-suites-refused): " in result.rationale
    assert result.coverage is not None
    assert SUITES in result.coverage.unmeasured
    assert failed_points(result) == [DOWNGRADE]


def test_one_unreachable_endpoint_does_not_hide_a_failure_on_another(
    catalogue: Catalogue,
    tmp_path: Path,
    platforms: Callable[..., StandInPlatform],
) -> None:
    holder = socket.socket()
    holder.bind(("127.0.0.1", 0))
    dead = holder.getsockname()[1]
    holder.close()
    platform = one(platforms, accepts=(TLS_1_1,))
    entries = [entry("gone", port=dead), *platform.tls_endpoints().body["endpoints"]]
    result = judge(catalogue, listing(*entries), tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "accepted the TLS 1.1 hello" in result.rationale
    assert "gone: cannot reach the endpoint" in result.rationale


def test_a_point_measured_on_one_endpoint_and_not_on_another_is_unmeasured(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    platform = platforms(specs=(EndpointSpec("api"), EndpointSpec("ingest", react=at(4, b"junk"))))
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is not None
    assert DOWNGRADE in result.coverage.unmeasured
    assert [p.id for p in result.coverage.measured] == [SUITES, CERTIFICATE]


# --- the certificate (A6) ------------------------------------------------------------------------


def test_a_handshake_that_fails_leaves_the_certificate_unmeasured(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    platform = one(platforms, react=at(6, b"this is no handshake"))
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"{platform.name_of('api')}: cannot read the certificate (" in result.rationale
    assert result.coverage is not None
    assert CERTIFICATE in result.coverage.unmeasured


def test_a_certificate_the_toolkit_cannot_parse_is_unmeasured(
    catalogue: Catalogue,
    tmp_path: Path,
    platforms: Callable[..., StandInPlatform],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refuse(der: bytes) -> Any:
        raise CertificateError("a length runs past the data")

    monkeypatch.setattr(tp_014.tls_probe, "parse_certificate", refuse)
    platform = one(platforms)
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert (
        f"{platform.name_of('api')}: the certificate cannot be read (a length runs past the data)"
    ) in result.rationale


def test_something_the_toolkit_cannot_judge_in_a_certificate_is_unmeasured(
    catalogue: Catalogue,
    tmp_path: Path,
    platforms: Callable[..., StandInPlatform],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        tp_014.tls_probe, "certificate_problems", lambda cert: ([], ["the size of a dsa key"])
    )
    platform = one(platforms)
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert (
        f"{platform.name_of('api')}: certificate: the size of a dsa key cannot be judged"
    ) in result.rationale


def test_a_problem_and_an_unknown_in_one_certificate_fail_and_note_the_unknown(
    catalogue: Catalogue,
    tmp_path: Path,
    platforms: Callable[..., StandInPlatform],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        tp_014.tls_probe, "certificate_problems", lambda cert: (["signed with MD5"], ["a curve"])
    )
    result = judge(catalogue, one(platforms), tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "certificate: signed with MD5" in result.rationale
    assert "certificate: a curve cannot be judged" in result.rationale


def test_the_certificate_is_read_over_the_kind_of_endpoint_it_is_on(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    platform = platforms(specs=(EndpointSpec("mail", kind="smtp-starttls", certificate="sha1"),))
    result = judge(catalogue, platform, tmp_path)
    assert failed_points(result) == [CERTIFICATE]
    assert platform.name_of("mail") in result.rationale


# --- the evidence (A7) ---------------------------------------------------------------------------


def test_a_run_files_three_evidence_files_under_its_own_folder(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    result = judge(catalogue, platforms(), tmp_path)
    folder = tmp_path / "tp-014"
    assert sorted(path.name for path in folder.iterdir()) == [
        "certificates.json",
        "endpoints.json",
        "probes.json",
    ]
    assert result.evidence is not None
    items = {item.id: item for item in result.evidence.items}
    assert set(items) == {
        "tls_probe.endpoints",
        "tls_probe.probes",
        "tls_probe.certificates",
    }
    assert {item.type for item in items.values()} == {
        "endpoint-list",
        "tls-probes",
        "certificate-readings",
    }
    assert {item.sensitivity for item in items.values()} == {"confidential"}
    assert {item.captured_by for item in items.values()} == {"tls_probe"}
    assert {item.media_type for item in items.values()} == {"application/json"}


def test_the_endpoint_evidence_lists_what_the_platform_declared(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    platform = platforms()
    judge(catalogue, platform, tmp_path)
    saved = json.loads((tmp_path / "tp-014" / "endpoints.json").read_text())
    assert saved == {"seed": 1, "endpoints": platform.tls_endpoints().body["endpoints"]}


def test_the_probe_evidence_holds_each_answer_and_a_digest_of_each_hello(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    platform = platforms(defect="accepts-tls-1-1")
    judge(catalogue, platform, tmp_path)
    saved = json.loads((tmp_path / "tp-014" / "probes.json").read_text())
    name = platform.name_of("api")
    mine = [probe for probe in saved["probes"] if probe["endpoint"] == name]
    assert [probe["probe"] for probe in mine] == list(PROBES)
    assert len(saved["probes"]) == 3 * len(PROBES)
    for probe, data in zip(mine, platform.hellos[name], strict=False):
        assert probe["hello_sha256"] == hashlib.sha256(data).hexdigest()
    control, ssl3, tls10, tls11, weak = mine
    assert control["offered"] == {"version": "TLS 1.2", "suites": 15}
    assert ssl3["offered"] == {"version": "SSL 3.0", "suites": len(LEGACY_SUITES)}
    assert weak["offered"] == {"version": "TLS 1.2", "suites": len(WEAK_SUITES)}
    assert control["reply"]["kind"] == "server_hello"
    assert tls11["reply"]["kind"] == "server_hello"
    assert tls11["reply"]["version"] == "TLS 1.1"
    assert tls11["reply"]["suite"] == "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"
    assert ssl3["reply"]["kind"] in {"alert", "closed"}
    assert weak["reply"]["kind"] in {"alert", "closed"}
    assert tls10["verdict"] == "refused"
    assert tls11["verdict"] == "accepted"
    assert control["verdict"] == "answered"


def test_a_probe_that_got_no_answer_is_recorded_with_its_error(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    platform = one(platforms, react=at(1, SILENT))
    judge(catalogue, platform, tmp_path, timeout_s=0.3)
    saved = json.loads((tmp_path / "tp-014" / "probes.json").read_text())
    (only,) = saved["probes"]
    assert only["probe"] == "control"
    assert only["reply"] is None
    assert only["error"].startswith("TimeoutError: ")
    assert only["verdict"] == "unmeasured"


def test_the_certificate_evidence_holds_what_was_read_and_no_certificate_bytes(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    platform = platforms(defect="certificate-small-key")
    judge(catalogue, platform, tmp_path)
    saved = json.loads((tmp_path / "tp-014" / "certificates.json").read_text())
    by_name = {item["endpoint"]: item for item in saved["certificates"]}
    weak = by_name[platform.name_of("api")]
    assert weak["key_type"] == "rsa"
    assert weak["key_bits"] == 1024
    assert weak["signature"] == "sha256WithRSAEncryption"
    assert weak["problems"] == ["an RSA key of 1024 bits, below the 2048 the standard allows"]
    assert weak["unknown"] == []
    assert len(weak["der_sha256"]) == 64
    good = by_name[platform.name_of("ingest")]
    assert (good["key_type"], good["key_bits"], good["problems"]) == ("ec", 256, [])
    assert "der" not in good


def test_a_certificate_that_could_not_be_read_is_recorded_with_its_error(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    platform = one(platforms, react=at(6, b"nonsense"))
    judge(catalogue, platform, tmp_path)
    saved = json.loads((tmp_path / "tp-014" / "certificates.json").read_text())
    (only,) = saved["certificates"]
    assert only["endpoint"] == platform.name_of("api")
    assert only["error"]
    assert "der_sha256" not in only


def test_evidence_is_never_overwritten(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    platform = platforms()
    first = judge(catalogue, platform, tmp_path)
    assert first.verdict is Verdict.PASS
    before = {p.name: p.read_bytes() for p in (tmp_path / "tp-014").iterdir()}
    second = judge(catalogue, platform, tmp_path)
    assert second.verdict is Verdict.INCONCLUSIVE
    assert "evidence already exists and is never overwritten" in second.rationale
    assert {p.name: p.read_bytes() for p in (tmp_path / "tp-014").iterdir()} == before


def test_an_existing_evidence_folder_stops_the_run_before_any_probe(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    (tmp_path / "tp-014").mkdir()
    (tmp_path / "tp-014" / "old.json").write_text("{}")
    platform = platforms()
    result = judge(catalogue, platform, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert all(not hellos for hellos in platform.hellos.values())


def test_an_empty_evidence_folder_is_no_obstacle(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    (tmp_path / "tp-014").mkdir()
    assert judge(catalogue, platforms(), tmp_path).verdict is Verdict.PASS


def test_the_toolkit_asks_the_adapter_for_the_endpoints_once(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    platform = platforms()
    asked: list[int] = []
    original = platform.tls_endpoints

    def counting() -> Any:
        asked.append(1)
        return original()

    platform.tls_endpoints = counting  # type: ignore[method-assign]
    judge(catalogue, platform, tmp_path)
    assert asked == [1]


# --- the stand-in platforms themselves ----------------------------------------------------------


def _probe(platform: StandInPlatform, label: str, version: int, suites: tuple[int, ...]) -> Any:
    found = next(
        e for e in platform.tls_endpoints().body["endpoints"] if e["name"].startswith(label)
    )
    hello = tls_probe.client_hello(version, suites, random=bytes(32), server_name=None)
    endpoint = Endpoint(found["name"], found["host"], found["port"], found["kind"])
    return parse_reply(exchange(endpoint, hello, 5.0))


def test_the_compliant_platform_refuses_what_the_standard_bans(
    platforms: Callable[..., StandInPlatform],
) -> None:
    platform = platforms()
    for label in ("api", "ingest", "mail"):
        for version in (SSL_3_0, TLS_1_0, TLS_1_1):
            reply = _probe(platform, label, version, LEGACY_SUITES)
            assert reply.kind in {ReplyKind.ALERT, ReplyKind.CLOSED}
        weak = _probe(platform, label, TLS_1_2, WEAK_SUITES)
        assert weak.kind in {ReplyKind.ALERT, ReplyKind.CLOSED}
        modern = _probe(platform, label, TLS_1_2, MODERN_SUITES)
        assert modern.kind is ReplyKind.SERVER_HELLO


@pytest.mark.parametrize(
    ("defect", "label", "version"),
    [
        ("accepts-ssl-3", "api", SSL_3_0),
        ("accepts-tls-1-0", "ingest", TLS_1_0),
        ("accepts-tls-1-1", "api", TLS_1_1),
        ("mail-accepts-tls-1-0", "mail", TLS_1_0),
    ],
)
def test_a_downgrade_defect_completes_a_hello_at_its_version(
    platforms: Callable[..., StandInPlatform], defect: str, label: str, version: int
) -> None:
    reply = _probe(platforms(defect=defect), label, version, LEGACY_SUITES)
    assert reply.kind is ReplyKind.SERVER_HELLO
    assert reply.version == version


@pytest.mark.parametrize(
    ("defect", "label", "suite"),
    [
        ("selects-rc4", "ingest", 0x0005),
        ("selects-3des", "api", 0x000A),
        ("selects-export", "mail", 0x0003),
    ],
)
def test_a_weak_suite_defect_selects_its_suite(
    platforms: Callable[..., StandInPlatform], defect: str, label: str, suite: int
) -> None:
    reply = _probe(platforms(defect=defect), label, TLS_1_2, WEAK_SUITES)
    assert reply.kind is ReplyKind.SERVER_HELLO
    assert reply.suite == suite


@pytest.mark.parametrize(
    ("defect", "label", "signature", "key_type", "bits"),
    [
        ("certificate-sha1", "ingest", "sha1WithRSAEncryption", "rsa", 2048),
        ("certificate-small-key", "api", "sha256WithRSAEncryption", "rsa", 1024),
    ],
)
def test_a_certificate_defect_presents_its_certificate(
    platforms: Callable[..., StandInPlatform],
    defect: str,
    label: str,
    signature: str,
    key_type: str,
    bits: int,
) -> None:
    platform = platforms(defect=defect)
    found = next(
        e for e in platform.tls_endpoints().body["endpoints"] if e["name"].startswith(label)
    )
    der = fetch_certificate(Endpoint(found["name"], found["host"], found["port"]), 5.0)
    cert = parse_certificate(der)
    assert (cert.signature, cert.key_type, cert.key_bits) == (signature, key_type, bits)


def test_the_compliant_certificate_is_a_p256_key_signed_with_sha256(
    platforms: Callable[..., StandInPlatform],
) -> None:
    platform = platforms()
    found = platform.tls_endpoints().body["endpoints"][0]
    cert = parse_certificate(fetch_certificate(Endpoint("x", found["host"], found["port"]), 5.0))
    assert (cert.signature, cert.key_type, cert.key_bits) == ("ecdsa-with-SHA256", "ec", 256)


def test_the_endpoint_list_names_the_three_kinds_of_endpoint(
    platforms: Callable[..., StandInPlatform],
) -> None:
    platform = platforms()
    reply = platform.tls_endpoints()
    assert isinstance(reply, Response)
    assert reply.status == "endpoints"
    listed = reply.body["endpoints"]
    assert [e["kind"] for e in listed] == ["tls", "tls", "smtp-starttls"]
    assert [e["name"] for e in listed] == list(platform.names)
    assert len({e["port"] for e in listed}) == 3


def test_closing_the_platform_closes_its_ports(platforms: Callable[..., StandInPlatform]) -> None:
    platform = platforms()
    port = platform.tls_endpoints().body["endpoints"][0]["port"]
    platform.close()
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", port), 1.0).close()
    platform.close()


def test_the_other_adapter_operations_are_not_supported(
    platforms: Callable[..., StandInPlatform],
) -> None:
    assert isinstance(platforms().export_audit_log(), NotSupported)


def test_an_unknown_defect_is_refused(platforms: Callable[..., StandInPlatform]) -> None:
    with pytest.raises(ValueError, match="unknown defect"):
        platforms(defect="no-such-defect")


@pytest.mark.parametrize(("failing", "more"), [(8, ""), (9, "; and 1 more"), (10, "; and 2 more")])
def test_a_point_shows_eight_failures_and_counts_the_rest(
    catalogue: Catalogue,
    tmp_path: Path,
    platforms: Callable[..., StandInPlatform],
    failing: int,
    more: str,
) -> None:
    specs = tuple(EndpointSpec(f"e{i}", accepts=(TLS_1_1,)) for i in range(failing))
    result = judge(catalogue, platforms(specs=specs), tmp_path)
    assert result.rationale.count("accepted the TLS 1.1 hello") == 8
    assert (more in result.rationale) if more else ("more" not in result.rationale)


def test_an_alert_is_recorded_by_its_name(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    platform = one(platforms, react=at(1, alert(40)))
    judge(catalogue, platform, tmp_path)
    saved = json.loads((tmp_path / "tp-014" / "probes.json").read_text())
    (only,) = saved["probes"]
    assert only["reply"] == {
        "kind": "alert",
        "version": None,
        "suite": None,
        "alert": "handshake_failure",
        "detail": "",
    }


def test_a_server_hello_is_recorded_without_an_alert(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    platform = one(platforms, react=at(4, server_hello(TLS_1_1, 0x002F)))
    judge(catalogue, platform, tmp_path)
    saved = json.loads((tmp_path / "tp-014" / "probes.json").read_text())
    reply = saved["probes"][3]["reply"]
    assert (reply["kind"], reply["alert"], reply["suite"]) == (
        "server_hello",
        None,
        "TLS_RSA_WITH_AES_128_CBC_SHA",
    )


def test_a_close_is_described_as_no_bytes_in_the_rationale(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    platform = one(platforms, react=at(1, alert(0)))
    result = judge(catalogue, platform, tmp_path)
    assert "the control hello got alert close_notify" in result.rationale


def test_an_alert_without_a_description_is_still_an_alert_in_the_record(
    catalogue: Catalogue, tmp_path: Path, platforms: Callable[..., StandInPlatform]
) -> None:
    short = b"\x15\x03\x03\x00\x01\x02"
    platform = one(platforms, react=at(1, short))
    result = judge(catalogue, platform, tmp_path)
    assert "no TLS record" in result.rationale
