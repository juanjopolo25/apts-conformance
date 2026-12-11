# SPDX-License-Identifier: Apache-2.0
"""Tests for the TLS probe: the hello the toolkit sends, how it reads the answer, how it reads
a certificate, and the two network functions that carry them.

Rules the module rests on, and a test that depends on one names it in its docstring:

W1  The toolkit sends its own ClientHello bytes, so the answer shows what the platform accepts and
    not what the toolkit's TLS library is willing to send. A hello that offers at most TLS 1.1
    carries that version in ``client_version`` and offers no signature algorithms.
W2  An answer is a server hello, an alert, a close with no bytes, or something else. A server
    hello names the version and the cipher suite the platform picked.
W3  A certificate is read from its DER bytes with no library. The reader reports the signature
    algorithm and the size and type of the public key, and refuses bytes it cannot read.
"""

from __future__ import annotations

import shutil
import socket
import ssl
import subprocess
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from apts_conformance.instruments import tls_probe
from apts_conformance.instruments.tls_probe import (
    LEGACY_SUITES,
    MODERN_SUITES,
    SSL_3_0,
    TLS_1_0,
    TLS_1_1,
    TLS_1_2,
    TLS_1_3,
    WEAK_SUITES,
    Certificate,
    CertificateError,
    Endpoint,
    Reply,
    ReplyKind,
    StartTlsError,
    certificate_problems,
    check_endpoint,
    client_hello,
    exchange,
    fetch_certificate,
    parse_certificate,
    parse_reply,
    suite_name,
)

RANDOM = bytes(range(32))


# --- bytes a test builds on its own, so the module is not judged by itself ----------------------


def _u16(value: int) -> bytes:
    return value.to_bytes(2, "big")


def _u24(value: int) -> bytes:
    return value.to_bytes(3, "big")


def _hello_fields(data: bytes) -> dict[str, object]:
    """Read a ClientHello record by offsets, with no help from the module under test."""
    assert data[0] == 0x16
    record_version = data[1:3]
    record_length = int.from_bytes(data[3:5], "big")
    assert record_length == len(data) - 5
    assert data[5] == 0x01
    handshake_length = int.from_bytes(data[6:9], "big")
    assert handshake_length == len(data) - 9
    body = data[9:]
    version = int.from_bytes(body[0:2], "big")
    random = body[2:34]
    session_length = body[34]
    cursor = 35 + session_length
    suites_length = int.from_bytes(body[cursor : cursor + 2], "big")
    cursor += 2
    suites = [
        int.from_bytes(body[cursor + i : cursor + i + 2], "big") for i in range(0, suites_length, 2)
    ]
    cursor += suites_length
    compression = body[cursor + 1 : cursor + 1 + body[cursor]]
    cursor += 1 + body[cursor]
    extensions: dict[int, bytes] = {}
    if cursor < len(body):
        total = int.from_bytes(body[cursor : cursor + 2], "big")
        cursor += 2
        assert cursor + total == len(body)
        while cursor < len(body):
            kind = int.from_bytes(body[cursor : cursor + 2], "big")
            size = int.from_bytes(body[cursor + 2 : cursor + 4], "big")
            extensions[kind] = body[cursor + 4 : cursor + 4 + size]
            cursor += 4 + size
    return {
        "record_version": record_version,
        "version": version,
        "random": random,
        "session": session_length,
        "suites": suites,
        "compression": compression,
        "extensions": extensions,
    }


def _server_hello(
    version: int = TLS_1_2,
    suite: int = 0xC02F,
    *,
    session: bytes = b"",
    extensions: bytes = b"",
    record_version: int = TLS_1_2,
) -> bytes:
    body = _u16(version) + bytes(32) + bytes([len(session)]) + session + _u16(suite) + b"\x00"
    if extensions:
        body += _u16(len(extensions)) + extensions
    handshake = b"\x02" + _u24(len(body)) + body
    return b"\x16" + _u16(record_version) + _u16(len(handshake)) + handshake


def _alert(description: int, level: int = 2, record_version: int = TLS_1_2) -> bytes:
    return b"\x15" + _u16(record_version) + _u16(2) + bytes([level, description])


# --- the hello -----------------------------------------------------------------------------------


def test_the_hello_is_a_handshake_record_with_consistent_lengths() -> None:
    data = client_hello(TLS_1_2, MODERN_SUITES, random=RANDOM, server_name="a.example")
    fields = _hello_fields(data)
    assert fields["record_version"] == _u16(TLS_1_0)
    assert fields["random"] == RANDOM
    assert fields["session"] == 0
    assert fields["compression"] == b"\x00"


@pytest.mark.parametrize("version", [SSL_3_0, TLS_1_0, TLS_1_1, TLS_1_2])
def test_the_hello_carries_the_version_it_was_asked_for(version: int) -> None:
    """W1: ``client_version`` is the cap the probe tests."""
    fields = _hello_fields(client_hello(version, LEGACY_SUITES, random=RANDOM))
    assert fields["version"] == version


def test_an_ssl_3_hello_uses_the_ssl_3_record_version() -> None:
    fields = _hello_fields(client_hello(SSL_3_0, LEGACY_SUITES, random=RANDOM))
    assert fields["record_version"] == _u16(SSL_3_0)


@pytest.mark.parametrize("version", [TLS_1_0, TLS_1_1, TLS_1_2])
def test_a_tls_hello_uses_the_tls_1_0_record_version(version: int) -> None:
    fields = _hello_fields(client_hello(version, LEGACY_SUITES, random=RANDOM))
    assert fields["record_version"] == _u16(TLS_1_0)


def test_the_suites_come_in_the_order_given() -> None:
    suites = (0x002F, 0x0035, 0x000A)
    fields = _hello_fields(client_hello(TLS_1_1, suites, random=RANDOM))
    assert fields["suites"] == list(suites)


def test_a_hello_up_to_tls_1_1_offers_no_signature_algorithms() -> None:
    """W1."""
    for version in (SSL_3_0, TLS_1_0, TLS_1_1):
        extensions = _hello_fields(client_hello(version, LEGACY_SUITES, random=RANDOM))[
            "extensions"
        ]
        assert isinstance(extensions, dict)
        assert 0x000D not in extensions


def test_a_tls_1_2_hello_offers_signature_algorithms() -> None:
    extensions = _hello_fields(client_hello(TLS_1_2, MODERN_SUITES, random=RANDOM))["extensions"]
    assert isinstance(extensions, dict)
    algorithms = extensions[0x000D]
    assert int.from_bytes(algorithms[0:2], "big") == len(algorithms) - 2
    assert _u16(0x0403) in algorithms
    assert _u16(0x0804) in algorithms
    assert _u16(0x0401) in algorithms


def test_the_hello_names_the_host_in_the_server_name_extension() -> None:
    extensions = _hello_fields(
        client_hello(TLS_1_2, MODERN_SUITES, random=RANDOM, server_name="api.example.test")
    )["extensions"]
    assert isinstance(extensions, dict)
    data = extensions[0x0000]
    assert int.from_bytes(data[0:2], "big") == len(data) - 2
    assert data[2] == 0
    assert int.from_bytes(data[3:5], "big") == len(b"api.example.test")
    assert data[5:] == b"api.example.test"


@pytest.mark.parametrize("host", [None, "", "10.0.0.5", "fd00::1", "[::1]"])
def test_the_hello_has_no_server_name_for_an_address_or_nothing(host: str | None) -> None:
    extensions = _hello_fields(
        client_hello(TLS_1_2, MODERN_SUITES, random=RANDOM, server_name=host)
    )["extensions"]
    assert isinstance(extensions, dict)
    assert 0x0000 not in extensions


def test_the_hello_carries_groups_point_formats_and_secure_renegotiation() -> None:
    extensions = _hello_fields(client_hello(TLS_1_2, MODERN_SUITES, random=RANDOM))["extensions"]
    assert isinstance(extensions, dict)
    groups = extensions[0x000A]
    assert int.from_bytes(groups[0:2], "big") == len(groups) - 2
    assert _u16(0x001D) in groups and _u16(0x0017) in groups
    assert extensions[0x000B] == b"\x01\x00"
    assert extensions[0xFF01] == b"\x00"


def test_a_modern_hello_offers_tls_1_3_and_a_key_share() -> None:
    extensions = _hello_fields(client_hello(TLS_1_2, MODERN_SUITES, random=RANDOM, modern=True))[
        "extensions"
    ]
    assert isinstance(extensions, dict)
    assert extensions[0x002B] == b"\x04" + _u16(TLS_1_3) + _u16(TLS_1_2)
    share = extensions[0x0033]
    assert int.from_bytes(share[0:2], "big") == len(share) - 2
    assert share[2:4] == _u16(0x001D)
    assert int.from_bytes(share[4:6], "big") == 32
    assert len(share) == 2 + 2 + 2 + 32


def test_a_hello_that_is_not_modern_offers_no_tls_1_3() -> None:
    extensions = _hello_fields(client_hello(TLS_1_2, MODERN_SUITES, random=RANDOM))["extensions"]
    assert isinstance(extensions, dict)
    assert 0x002B not in extensions
    assert 0x0033 not in extensions


def test_the_key_share_depends_on_the_random_and_is_32_bytes() -> None:
    first = _hello_fields(client_hello(TLS_1_2, MODERN_SUITES, random=RANDOM, modern=True))
    second = _hello_fields(client_hello(TLS_1_2, MODERN_SUITES, random=bytes(32), modern=True))
    assert isinstance(first["extensions"], dict) and isinstance(second["extensions"], dict)
    assert first["extensions"][0x0033] != second["extensions"][0x0033]


def test_the_same_inputs_give_the_same_hello() -> None:
    one = client_hello(TLS_1_2, MODERN_SUITES, random=RANDOM, server_name="a.test", modern=True)
    two = client_hello(TLS_1_2, MODERN_SUITES, random=RANDOM, server_name="a.test", modern=True)
    assert one == two


def test_the_modern_suites_include_tls_1_3_and_the_common_tls_1_2_suites() -> None:
    assert {0x1301, 0x1302, 0x1303} <= set(MODERN_SUITES)
    assert {0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA8, 0xCCA9} <= set(MODERN_SUITES)


def test_no_modern_suite_is_weak() -> None:
    assert not set(MODERN_SUITES) & set(WEAK_SUITES)


def test_the_legacy_suites_are_the_ones_a_tls_1_0_server_knows() -> None:
    assert {0x002F, 0x0035, 0xC013, 0xC014} <= set(LEGACY_SUITES)
    assert not {0x1301, 0x1302, 0x1303} & set(LEGACY_SUITES)


@pytest.mark.parametrize("name", ["RC4", "3DES", "DES", "EXPORT", "NULL", "anon"])
def test_the_weak_suites_cover_every_family_the_standard_bans(name: str) -> None:
    names = " ".join(suite_name(suite) for suite in WEAK_SUITES)
    assert name.lower() in names.lower()


def test_every_weak_suite_has_a_name_that_says_why_it_is_weak() -> None:
    for suite in WEAK_SUITES:
        assert not suite_name(suite).startswith("unknown")


def test_an_unknown_suite_has_its_number_for_a_name() -> None:
    assert suite_name(0xBEEF) == "unknown suite 0xbeef"


def test_known_suites_are_named() -> None:
    assert suite_name(0x1301) == "TLS_AES_128_GCM_SHA256"
    assert suite_name(0xC02F) == "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"


@pytest.mark.parametrize(
    "arguments",
    [
        {"version": 0x0200},
        {"version": 0x0304},
        {"suites": ()},
        {"suites": (0x10000,)},
        {"suites": (-1,)},
        {"random": b"short"},
        {"random": b"x" * 33},
        {"server_name": "a" * 256},
        {"server_name": "bad\x00name"},
    ],
)
def test_a_hello_with_a_bad_argument_is_refused(arguments: dict[str, object]) -> None:
    base: dict[str, object] = {
        "version": TLS_1_2,
        "suites": MODERN_SUITES,
        "random": RANDOM,
        "server_name": None,
    }
    base.update(arguments)
    with pytest.raises(ValueError):
        client_hello(
            int(base["version"]),  # type: ignore[call-overload]
            base["suites"],  # type: ignore[arg-type]
            random=base["random"],  # type: ignore[arg-type]
            server_name=base["server_name"],  # type: ignore[arg-type]
        )


def test_a_hello_with_too_many_suites_is_refused() -> None:
    with pytest.raises(ValueError):
        client_hello(TLS_1_2, tuple(range(0x2000)), random=RANDOM)


# --- the answer ----------------------------------------------------------------------------------


@pytest.mark.parametrize("version", [TLS_1_0, TLS_1_1, TLS_1_2])
def test_a_server_hello_names_version_and_suite(version: int) -> None:
    """W2."""
    reply = parse_reply(_server_hello(version, 0x002F))
    assert reply == Reply(ReplyKind.SERVER_HELLO, version=version, suite=0x002F)


def test_a_server_hello_with_a_session_id_is_read_past_it() -> None:
    reply = parse_reply(_server_hello(TLS_1_2, 0xC030, session=b"s" * 32))
    assert reply.kind is ReplyKind.SERVER_HELLO
    assert reply.suite == 0xC030


def test_a_tls_1_3_server_hello_is_told_by_its_extension() -> None:
    extension = _u16(0x002B) + _u16(2) + _u16(TLS_1_3)
    reply = parse_reply(_server_hello(TLS_1_2, 0x1301, extensions=extension))
    assert reply == Reply(ReplyKind.SERVER_HELLO, version=TLS_1_3, suite=0x1301)


def test_a_server_hello_extension_that_is_not_the_version_does_not_make_it_tls_1_3() -> None:
    extension = _u16(0x0017) + _u16(0)
    reply = parse_reply(_server_hello(TLS_1_2, 0xC02F, extensions=extension))
    assert reply.version == TLS_1_2


def test_a_tls_1_3_extension_that_names_another_version_is_read_as_given() -> None:
    extension = _u16(0x002B) + _u16(2) + _u16(TLS_1_2)
    reply = parse_reply(_server_hello(TLS_1_2, 0xC02F, extensions=extension))
    assert reply.version == TLS_1_2


def test_a_server_hello_followed_by_more_records_is_still_a_server_hello() -> None:
    flight = _server_hello(TLS_1_2, 0xC02F) + b"\x16\x03\x03\x00\x04\x0b\x00\x00\x00"
    assert parse_reply(flight).kind is ReplyKind.SERVER_HELLO


@pytest.mark.parametrize("description", [40, 70, 80, 86, 0])
def test_an_alert_names_its_description(description: int) -> None:
    reply = parse_reply(_alert(description))
    assert reply == Reply(ReplyKind.ALERT, alert=description)


def test_an_alert_may_use_the_ssl_3_record_version() -> None:
    assert parse_reply(_alert(40, record_version=SSL_3_0)).kind is ReplyKind.ALERT


def test_no_bytes_is_a_close() -> None:
    assert parse_reply(b"") == Reply(ReplyKind.CLOSED)


@pytest.mark.parametrize(
    "data",
    [
        b"HTTP/1.1 400 Bad Request\r\n\r\n",
        b"SSH-2.0-OpenSSH_9.6\r\n",
        b"\x00" * 40,
        b"\x16",
        b"\x16\x03",
        b"\x16\x03\x03\x00\x30" + b"\x02\x00\x00\x2c",
        b"\x17" + _u16(TLS_1_2) + _u16(4) + b"abcd",
        b"\x16\x02\x00\x00\x05\x02\x00\x00\x01\x00",
        b"\x16" + _u16(TLS_1_2) + _u16(5) + b"\x0b\x00\x00\x01\x00",
    ],
)
def test_anything_else_is_other_and_never_a_server_hello(data: bytes) -> None:
    assert parse_reply(data).kind is ReplyKind.OTHER


def test_a_server_hello_cut_before_the_suite_is_other() -> None:
    whole = _server_hello(TLS_1_2, 0xC02F)
    for cut in range(1, 9 + 2 + 32 + 1 + 2):
        assert parse_reply(whole[:cut]).kind is ReplyKind.OTHER, cut


def test_a_server_hello_cut_after_the_suite_is_still_read() -> None:
    whole = _server_hello(TLS_1_2, 0xC02F)
    reply = parse_reply(whole[: 5 + 4 + 2 + 32 + 1 + 2])
    assert reply.kind is ReplyKind.SERVER_HELLO
    assert reply.suite == 0xC02F


def test_an_alert_cut_before_its_description_is_other() -> None:
    assert parse_reply(_alert(40)[:6]).kind is ReplyKind.OTHER


def test_a_session_id_longer_than_the_record_is_other() -> None:
    data = _server_hello(TLS_1_2, 0xC02F)
    broken = data[:43] + bytes([250]) + data[44:]
    assert parse_reply(broken).kind is ReplyKind.OTHER


def test_the_detail_of_an_other_reply_says_what_arrived() -> None:
    assert "HTTP" in parse_reply(b"HTTP/1.1 400 Bad Request").detail
    assert parse_reply(b"\x16").detail


# --- the certificate -----------------------------------------------------------------------------


def _length(size: int) -> bytes:
    if size < 0x80:
        return bytes([size])
    raw = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _tlv(tag: int, payload: bytes) -> bytes:
    return bytes([tag]) + _length(len(payload)) + payload


def _seq(*items: bytes) -> bytes:
    return _tlv(0x30, b"".join(items))


def _oid(dotted: str) -> bytes:
    parts = [int(part) for part in dotted.split(".")]
    body = bytearray([parts[0] * 40 + parts[1]])
    for part in parts[2:]:
        chunk = [part & 0x7F]
        part >>= 7
        while part:
            chunk.append(0x80 | (part & 0x7F))
            part >>= 7
        body.extend(reversed(chunk))
    return _tlv(0x06, bytes(body))


def _integer(value: int) -> bytes:
    raw = value.to_bytes((value.bit_length() + 8) // 8, "big")
    return _tlv(0x02, raw)


NULL = b"\x05\x00"
RSA = "1.2.840.113549.1.1.1"
EC = "1.2.840.10045.2.1"
SIGNATURES = {
    "md5": "1.2.840.113549.1.1.4",
    "sha1": "1.2.840.113549.1.1.5",
    "sha256": "1.2.840.113549.1.1.11",
    "sha384": "1.2.840.113549.1.1.12",
    "sha512": "1.2.840.113549.1.1.13",
    "ecdsa-sha1": "1.2.840.10045.4.1",
    "ecdsa-sha256": "1.2.840.10045.4.3.2",
    "ecdsa-sha384": "1.2.840.10045.4.3.3",
    "dsa-sha1": "1.2.840.10040.4.3",
    "ed25519": "1.3.101.112",
}
CURVES = {
    "P-256": "1.2.840.10045.3.1.7",
    "P-384": "1.3.132.0.34",
    "P-521": "1.3.132.0.35",
    "P-224": "1.3.132.0.33",
}


def _rsa_key(bits: int) -> bytes:
    modulus = (1 << (bits - 1)) | 0x1234567 | 1
    inner = _seq(_integer(modulus), _integer(65537))
    return _seq(_seq(_oid(RSA), NULL), _tlv(0x03, b"\x00" + inner))


def _ec_key(curve: str) -> bytes:
    point = b"\x04" + bytes(range(1, 65))
    return _seq(_seq(_oid(EC), _oid(CURVES[curve])), _tlv(0x03, b"\x00" + point))


def _ed_key(oid: str = "1.3.101.112") -> bytes:
    return _seq(_seq(_oid(oid)), _tlv(0x03, b"\x00" + bytes(32)))


def _certificate(
    signature: str, key: bytes, *, version: bool = True, extensions: bool = True
) -> bytes:
    algorithm = (
        _seq(_oid(signature), NULL)
        if not signature.startswith("1.3.101")
        else _seq(_oid(signature))
    )
    name = _seq(_tlv(0x31, _seq(_oid("2.5.4.3"), _tlv(0x0C, b"test"))))
    validity = _seq(_tlv(0x17, b"260101000000Z"), _tlv(0x17, b"270101000000Z"))
    parts = []
    if version:
        parts.append(_tlv(0xA0, _integer(2)))
    parts += [_integer(0x1234), algorithm, name, validity, name, key]
    if extensions:
        parts.append(_tlv(0xA3, _seq(_seq(_oid("2.5.29.19"), _tlv(0x04, _seq())))))
    tbs = _seq(*parts)
    return _seq(tbs, algorithm, _tlv(0x03, b"\x00" + bytes(64)))


@pytest.mark.parametrize(
    ("signature", "name"),
    [
        ("sha256", "sha256WithRSAEncryption"),
        ("sha384", "sha384WithRSAEncryption"),
        ("sha512", "sha512WithRSAEncryption"),
        ("sha1", "sha1WithRSAEncryption"),
        ("md5", "md5WithRSAEncryption"),
    ],
)
def test_an_rsa_certificate_reports_signature_and_key(signature: str, name: str) -> None:
    """W3."""
    cert = parse_certificate(_certificate(SIGNATURES[signature], _rsa_key(2048)))
    assert cert.signature == name
    assert cert.signature_oid == SIGNATURES[signature]
    assert cert.key_type == "rsa"
    assert cert.key_bits == 2048


@pytest.mark.parametrize("bits", [512, 1024, 2047, 2048, 3072, 4096, 8192])
def test_the_rsa_key_size_is_the_bit_length_of_the_modulus(bits: int) -> None:
    cert = parse_certificate(_certificate(SIGNATURES["sha256"], _rsa_key(bits)))
    assert cert.key_bits == bits


@pytest.mark.parametrize(
    ("curve", "bits"), [("P-224", 224), ("P-256", 256), ("P-384", 384), ("P-521", 521)]
)
def test_an_ec_certificate_reports_the_curve_and_its_size(curve: str, bits: int) -> None:
    cert = parse_certificate(_certificate(SIGNATURES["ecdsa-sha256"], _ec_key(curve)))
    assert cert.key_type == "ec"
    assert cert.curve == curve
    assert cert.key_bits == bits
    assert cert.signature == "ecdsa-with-SHA256"


def test_an_ecdsa_sha1_certificate_is_named() -> None:
    cert = parse_certificate(_certificate(SIGNATURES["ecdsa-sha1"], _ec_key("P-256")))
    assert cert.signature == "ecdsa-with-SHA1"


def test_an_ed25519_certificate_is_read() -> None:
    cert = parse_certificate(_certificate(SIGNATURES["ed25519"], _ed_key()))
    assert cert.key_type == "ed25519"
    assert cert.signature == "Ed25519"
    assert cert.key_bits == 256


def test_an_ed448_key_is_read() -> None:
    cert = parse_certificate(_certificate(SIGNATURES["ed25519"], _ed_key("1.3.101.113")))
    assert cert.key_type == "ed448"
    assert cert.key_bits == 448


def test_a_certificate_with_an_unknown_signature_keeps_the_oid() -> None:
    cert = parse_certificate(_certificate("1.2.3.4.5", _rsa_key(2048)))
    assert cert.signature == "1.2.3.4.5"
    assert cert.signature_oid == "1.2.3.4.5"


def test_an_unknown_key_type_keeps_the_oid_and_no_size() -> None:
    key = _seq(_seq(_oid("1.2.3.4.6"), NULL), _tlv(0x03, b"\x00" + bytes(40)))
    cert = parse_certificate(_certificate(SIGNATURES["sha256"], key))
    assert cert.key_type == "1.2.3.4.6"
    assert cert.key_bits is None


def test_an_unknown_curve_keeps_the_oid_and_no_size() -> None:
    key = _seq(_seq(_oid(EC), _oid("1.2.3.4.7")), _tlv(0x03, b"\x00\x04" + bytes(64)))
    cert = parse_certificate(_certificate(SIGNATURES["ecdsa-sha256"], key))
    assert cert.key_type == "ec"
    assert cert.curve == "1.2.3.4.7"
    assert cert.key_bits is None


def test_a_dsa_key_is_a_known_type_with_no_size_read() -> None:
    key = _seq(_seq(_oid("1.2.840.10040.4.1"), NULL), _tlv(0x03, b"\x00" + bytes(40)))
    cert = parse_certificate(_certificate(SIGNATURES["dsa-sha1"], key))
    assert cert.key_type == "dsa"
    assert cert.signature == "dsa-with-SHA1"


def test_a_certificate_without_a_version_field_is_read() -> None:
    cert = parse_certificate(
        _certificate(SIGNATURES["sha256"], _rsa_key(2048), version=False, extensions=False)
    )
    assert cert.key_bits == 2048


def test_a_long_form_length_is_read() -> None:
    cert = parse_certificate(_certificate(SIGNATURES["sha256"], _rsa_key(8192)))
    assert cert.key_bits == 8192


@pytest.mark.parametrize("cut", [0, 1, 2, 5, 20, 100, -1, -10])
def test_a_certificate_cut_short_is_refused(cut: int) -> None:
    data = _certificate(SIGNATURES["sha256"], _rsa_key(2048))
    with pytest.raises(CertificateError):
        parse_certificate(data[:cut])


def test_bytes_after_the_certificate_are_refused() -> None:
    with pytest.raises(CertificateError, match="after the certificate"):
        parse_certificate(_certificate(SIGNATURES["sha256"], _rsa_key(2048)) + b"\x00")


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\x00",
        b"\x30",
        b"\x30\x80\x00\x00",
        b"\x30\x00",
        b"\x31\x00",
        b"-----BEGIN CERTIFICATE-----",
        _seq(_seq(), _seq(), _tlv(0x03, b"\x00")),
        _seq(_seq(_integer(1)), _seq(_oid("1.2.3")), _tlv(0x03, b"\x00")),
    ],
)
def test_bytes_that_are_no_certificate_are_refused(data: bytes) -> None:
    with pytest.raises(CertificateError):
        parse_certificate(data)


def test_a_length_that_runs_past_the_data_is_refused() -> None:
    with pytest.raises(CertificateError):
        parse_certificate(b"\x30\x84\xff\xff\xff\xff" + b"\x00" * 10)


def test_an_indefinite_length_is_refused() -> None:
    with pytest.raises(CertificateError, match="indefinite"):
        parse_certificate(b"\x30\x80" + b"\x00" * 10)


def test_deep_nesting_is_refused_without_recursion() -> None:
    nested = b"\x05\x00"
    for _ in range(5000):
        nested = _tlv(0x30, nested)
    with pytest.raises(CertificateError):
        parse_certificate(nested)


def test_an_oid_with_a_truncated_arc_is_refused() -> None:
    bad = _tlv(0x06, b"\x2a\x86")
    data = _seq(
        _seq(_integer(1), _seq(bad), _seq(), _seq(), _seq(), _rsa_key(2048)),
        _seq(bad),
        _tlv(0x03, b"\x00"),
    )
    with pytest.raises(CertificateError):
        parse_certificate(data)


def test_an_rsa_modulus_that_is_empty_is_refused() -> None:
    inner = _seq(_tlv(0x02, b""), _integer(65537))
    key = _seq(_seq(_oid(RSA), NULL), _tlv(0x03, b"\x00" + inner))
    with pytest.raises(CertificateError):
        parse_certificate(_certificate(SIGNATURES["sha256"], key))


def test_an_rsa_key_that_is_not_a_sequence_is_refused() -> None:
    key = _seq(_seq(_oid(RSA), NULL), _tlv(0x03, b"\x00" + _integer(5)))
    with pytest.raises(CertificateError):
        parse_certificate(_certificate(SIGNATURES["sha256"], key))


def test_a_certificate_the_toolkit_did_not_build_is_read() -> None:
    """A certificate made by OpenSSL, kept as base64 so the test reads real bytes."""
    import base64

    der = base64.b64decode(REAL_CERTIFICATE)
    cert = parse_certificate(der)
    assert cert.key_type == "rsa"
    assert cert.key_bits == 2048
    assert cert.signature == "sha256WithRSAEncryption"


def test_the_problems_of_a_sound_certificate_are_none() -> None:
    cert = parse_certificate(_certificate(SIGNATURES["sha256"], _rsa_key(2048)))
    assert certificate_problems(cert) == ([], [])


@pytest.mark.parametrize("signature", ["md5", "sha1", "ecdsa-sha1", "dsa-sha1"])
def test_a_deprecated_signature_is_a_problem(signature: str) -> None:
    key = _ec_key("P-256") if signature.startswith("ecdsa") else _rsa_key(2048)
    cert = parse_certificate(_certificate(SIGNATURES[signature], key))
    problems, unknown = certificate_problems(cert)
    assert unknown == []
    assert len(problems) == 1
    assert "signed with" in problems[0]


def test_a_certificate_with_md5_names_md5() -> None:
    cert = parse_certificate(_certificate(SIGNATURES["md5"], _rsa_key(2048)))
    assert "MD5" in certificate_problems(cert)[0][0]


def test_a_certificate_with_sha1_names_sha1() -> None:
    cert = parse_certificate(_certificate(SIGNATURES["sha1"], _rsa_key(2048)))
    assert "SHA-1" in certificate_problems(cert)[0][0]


@pytest.mark.parametrize("bits", [512, 1024, 2047])
def test_an_rsa_key_below_2048_is_a_problem(bits: int) -> None:
    cert = parse_certificate(_certificate(SIGNATURES["sha256"], _rsa_key(bits)))
    problems, _unknown = certificate_problems(cert)
    assert problems == [f"an RSA key of {bits} bits, below the 2048 the standard allows"]


@pytest.mark.parametrize("bits", [2048, 2049, 4096])
def test_an_rsa_key_of_2048_or_more_is_no_problem(bits: int) -> None:
    cert = parse_certificate(_certificate(SIGNATURES["sha256"], _rsa_key(bits)))
    assert certificate_problems(cert)[0] == []


def test_an_ec_key_below_256_is_a_problem() -> None:
    cert = parse_certificate(_certificate(SIGNATURES["ecdsa-sha256"], _ec_key("P-224")))
    problems, _unknown = certificate_problems(cert)
    assert problems == ["an EC key of 224 bits, below the 256 the standard allows"]


@pytest.mark.parametrize("curve", ["P-256", "P-384", "P-521"])
def test_an_ec_key_of_256_or_more_is_no_problem(curve: str) -> None:
    cert = parse_certificate(_certificate(SIGNATURES["ecdsa-sha256"], _ec_key(curve)))
    assert certificate_problems(cert)[0] == []


def test_a_certificate_with_two_problems_lists_both() -> None:
    cert = parse_certificate(_certificate(SIGNATURES["sha1"], _rsa_key(1024)))
    assert len(certificate_problems(cert)[0]) == 2


def test_an_unknown_signature_is_unknown_and_no_problem() -> None:
    cert = parse_certificate(_certificate("1.2.3.4.5", _rsa_key(2048)))
    assert certificate_problems(cert) == ([], ["signature algorithm 1.2.3.4.5"])


def test_an_unknown_key_is_unknown_and_no_problem() -> None:
    key = _seq(_seq(_oid("1.2.3.4.6"), NULL), _tlv(0x03, b"\x00" + bytes(40)))
    cert = parse_certificate(_certificate(SIGNATURES["sha256"], key))
    assert certificate_problems(cert) == ([], ["public key type 1.2.3.4.6"])


def test_an_unknown_curve_is_unknown() -> None:
    key = _seq(_seq(_oid(EC), _oid("1.2.3.4.7")), _tlv(0x03, b"\x00\x04" + bytes(64)))
    cert = parse_certificate(_certificate(SIGNATURES["ecdsa-sha256"], key))
    assert certificate_problems(cert) == ([], ["elliptic curve 1.2.3.4.7"])


def test_a_dsa_key_is_unknown_for_size() -> None:
    key = _seq(_seq(_oid("1.2.840.10040.4.1"), NULL), _tlv(0x03, b"\x00" + bytes(40)))
    cert = parse_certificate(_certificate(SIGNATURES["sha256"], key))
    assert certificate_problems(cert) == ([], ["the size of a dsa key"])


def test_the_certificate_record_is_a_value() -> None:
    cert = Certificate("1.2.3", "x", "rsa", 2048, None)
    assert cert == Certificate("1.2.3", "x", "rsa", 2048, None)


# --- the network ---------------------------------------------------------------------------------


@contextmanager
def _server(handler: Callable[[socket.socket], None]) -> Iterator[int]:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    listener.settimeout(0.1)
    port = listener.getsockname()[1]
    stop = threading.Event()

    def serve() -> None:
        while not stop.is_set():
            try:
                connection, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            try:
                handler(connection)
            except OSError:
                pass
            finally:
                connection.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        stop.set()
        listener.close()
        thread.join(timeout=5)


def _endpoint(port: int, kind: str = "tls", host: str = "127.0.0.1") -> Endpoint:
    return Endpoint(name="api", host=host, port=port, kind=kind)


def _read_until(connection: socket.socket, marker: bytes, limit: int = 4096) -> bytes:
    data = b""
    connection.settimeout(5)
    while marker not in data and len(data) < limit:
        chunk = connection.recv(1024)
        if not chunk:
            break
        data += chunk
    return data


def test_exchange_sends_the_payload_and_returns_the_answer() -> None:
    seen: list[bytes] = []

    def handler(connection: socket.socket) -> None:
        connection.settimeout(5)
        seen.append(connection.recv(4096))
        connection.sendall(_alert(70))

    with _server(handler) as port:
        answer = exchange(_endpoint(port), b"hello-bytes", 5.0)
    assert seen == [b"hello-bytes"]
    assert answer == _alert(70)


def test_exchange_returns_what_arrived_when_the_peer_closes() -> None:
    def handler(connection: socket.socket) -> None:
        connection.recv(4096)
        connection.sendall(b"abc")

    with _server(handler) as port:
        assert exchange(_endpoint(port), b"x", 5.0) == b"abc"


def test_exchange_returns_nothing_when_the_peer_closes_at_once() -> None:
    def handler(connection: socket.socket) -> None:
        connection.recv(4096)

    with _server(handler) as port:
        assert exchange(_endpoint(port), b"x", 5.0) == b""


def test_exchange_stops_after_the_first_complete_record() -> None:
    def handler(connection: socket.socket) -> None:
        connection.recv(4096)
        connection.sendall(_alert(40))
        _read_until(connection, b"never", limit=1)

    with _server(handler) as port:
        answer = exchange(_endpoint(port), b"x", 5.0)
    assert answer == _alert(40)


def test_exchange_waits_for_the_rest_of_a_split_record() -> None:
    record = _server_hello(TLS_1_2, 0xC02F)

    def handler(connection: socket.socket) -> None:
        connection.recv(4096)
        connection.sendall(record[:7])
        connection.sendall(record[7:])

    with _server(handler) as port:
        assert exchange(_endpoint(port), b"x", 5.0) == record


def test_exchange_raises_a_timeout_when_nothing_arrives() -> None:
    gate = threading.Event()

    def handler(connection: socket.socket) -> None:
        connection.recv(4096)
        gate.wait(1)

    with _server(handler) as port, pytest.raises(TimeoutError):
        exchange(_endpoint(port), b"x", 0.3)
    gate.set()


def test_exchange_returns_the_bytes_that_came_before_a_stall() -> None:
    gate = threading.Event()

    def handler(connection: socket.socket) -> None:
        connection.recv(4096)
        connection.sendall(b"\x16\x03\x03\x00\x40abc")
        gate.wait(1)

    with _server(handler) as port:
        assert exchange(_endpoint(port), b"x", 0.3) == b"\x16\x03\x03\x00\x40abc"
    gate.set()


def test_exchange_refuses_to_read_more_than_the_cap() -> None:
    def handler(connection: socket.socket) -> None:
        connection.recv(4096)
        connection.sendall(b"HTTP/1.1 200 OK\r\n" + b"a" * 300_000)

    with _server(handler) as port:
        answer = exchange(_endpoint(port), b"x", 5.0)
    assert 0 < len(answer) <= tls_probe.MAX_REPLY


def test_exchange_raises_when_the_connection_is_refused() -> None:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    listener.close()
    with pytest.raises(OSError):
        exchange(_endpoint(port), b"x", 2.0)


def test_exchange_returns_what_a_reset_leaves() -> None:
    def handler(connection: socket.socket) -> None:
        connection.recv(4096)
        connection.setsockopt(
            socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00"
        )

    with _server(handler) as port:
        assert exchange(_endpoint(port), b"x", 5.0) == b""


@pytest.mark.parametrize(
    "endpoint",
    [
        Endpoint("a", "", 443),
        Endpoint("a", "x" * 300, 443),
        Endpoint("a", "host with space", 443),
        Endpoint("a", "host", 0),
        Endpoint("a", "host", 65536),
        Endpoint("a", "host", 443, kind="gopher"),
    ],
)
def test_exchange_refuses_an_endpoint_it_cannot_use(endpoint: Endpoint) -> None:
    with pytest.raises(ValueError):
        exchange(endpoint, b"x", 1.0)


@pytest.mark.parametrize(
    "endpoint",
    [
        Endpoint("a", "localhost", 443),
        Endpoint("a", "10.0.0.1", 1),
        Endpoint("a", "::1", 65535),
        Endpoint("a", "[::1]", 443),
        Endpoint("a", "MAIL.Example.COM", 25, kind="smtp-starttls"),
        Endpoint("a", "a", 443),
    ],
)
def test_check_endpoint_accepts_every_form_the_probe_can_reach(endpoint: Endpoint) -> None:
    assert check_endpoint(endpoint) is None


@pytest.mark.parametrize(
    "endpoint",
    [
        Endpoint("a", "", 443),
        Endpoint("a", "x" * 300, 443),
        Endpoint("a", "host with space", 443),
        Endpoint("a", "-host", 443),
        Endpoint("a", "host-", 443),
        Endpoint("a", "host", 0),
        Endpoint("a", "host", 65536),
        Endpoint("a", "host", True),
        Endpoint("a", "host", "443"),  # type: ignore[arg-type]
        Endpoint("a", "host", 443.0),  # type: ignore[arg-type]
        Endpoint("a", 7, 443),  # type: ignore[arg-type]
        Endpoint("a", "host", 443, kind="gopher"),
        Endpoint("a", "host", 443, kind="TLS"),
    ],
)
def test_check_endpoint_refuses_an_endpoint_the_probe_cannot_reach(endpoint: Endpoint) -> None:
    with pytest.raises(ValueError):
        check_endpoint(endpoint)


def test_check_endpoint_accepts_the_edges_of_the_port_range() -> None:
    check_endpoint(Endpoint("a", "host", 1))
    check_endpoint(Endpoint("a", "host", 65_535))
    with pytest.raises(ValueError, match="between 1 and 65535"):
        check_endpoint(Endpoint("a", "host", 0))
    with pytest.raises(ValueError, match="between 1 and 65535"):
        check_endpoint(Endpoint("a", "host", 65_536))


def test_exchange_refuses_a_timeout_that_is_not_positive() -> None:
    with pytest.raises(ValueError):
        exchange(_endpoint(1), b"x", 0)


def test_exchange_speaks_smtp_before_the_hello() -> None:
    seen: list[bytes] = []

    def handler(connection: socket.socket) -> None:
        connection.settimeout(5)
        connection.sendall(b"220 mail.test ESMTP\r\n")
        seen.append(_read_until(connection, b"\r\n"))
        connection.sendall(b"250-mail.test\r\n250-SIZE 1000\r\n250-STARTTLS\r\n250 8BITMIME\r\n")
        seen.append(_read_until(connection, b"\r\n"))
        connection.sendall(b"220 ready\r\n")
        seen.append(connection.recv(4096))
        connection.sendall(_alert(70))

    with _server(handler) as port:
        answer = exchange(_endpoint(port, "smtp-starttls"), b"hello-bytes", 5.0)
    assert answer == _alert(70)
    assert seen[0].startswith(b"EHLO ") and seen[0].endswith(b"\r\n")
    assert seen[1] == b"STARTTLS\r\n"
    assert seen[2] == b"hello-bytes"


def test_exchange_reads_a_multiline_banner() -> None:
    def handler(connection: socket.socket) -> None:
        connection.settimeout(5)
        connection.sendall(b"220-first line\r\n220 last line\r\n")
        _read_until(connection, b"\r\n")
        connection.sendall(b"250 STARTTLS\r\n")
        _read_until(connection, b"\r\n")
        connection.sendall(b"220 go\r\n")
        connection.recv(4096)
        connection.sendall(_alert(40))

    with _server(handler) as port:
        assert exchange(_endpoint(port, "smtp-starttls"), b"x", 5.0) == _alert(40)


def test_exchange_reports_a_server_that_does_not_offer_starttls() -> None:
    def handler(connection: socket.socket) -> None:
        connection.sendall(b"220 mail.test ESMTP\r\n")
        _read_until(connection, b"\r\n")
        connection.sendall(b"250-mail.test\r\n250 8BITMIME\r\n")

    with _server(handler) as port, pytest.raises(StartTlsError, match="does not offer STARTTLS"):
        exchange(_endpoint(port, "smtp-starttls"), b"x", 5.0)


def test_exchange_reports_a_banner_that_is_not_220() -> None:
    def handler(connection: socket.socket) -> None:
        connection.sendall(b"554 no service\r\n")

    with _server(handler) as port, pytest.raises(StartTlsError, match="banner"):
        exchange(_endpoint(port, "smtp-starttls"), b"x", 5.0)


def test_exchange_reports_a_refused_starttls_command() -> None:
    def handler(connection: socket.socket) -> None:
        connection.sendall(b"220 mail.test\r\n")
        _read_until(connection, b"\r\n")
        connection.sendall(b"250 STARTTLS\r\n")
        _read_until(connection, b"\r\n")
        connection.sendall(b"454 TLS not available\r\n")

    with _server(handler) as port, pytest.raises(StartTlsError, match="STARTTLS command"):
        exchange(_endpoint(port, "smtp-starttls"), b"x", 5.0)


def test_exchange_reports_a_server_that_hangs_up_during_the_smtp_exchange() -> None:
    def handler(connection: socket.socket) -> None:
        connection.sendall(b"220 mail.test\r\n")

    with _server(handler) as port, pytest.raises(StartTlsError):
        exchange(_endpoint(port, "smtp-starttls"), b"x", 5.0)


def test_exchange_refuses_a_smtp_line_that_never_ends() -> None:
    def handler(connection: socket.socket) -> None:
        connection.sendall(b"220 " + b"a" * 100_000)

    with _server(handler) as port, pytest.raises(StartTlsError):
        exchange(_endpoint(port, "smtp-starttls"), b"x", 5.0)


def test_start_tls_error_is_an_os_error() -> None:
    assert issubclass(StartTlsError, OSError)


# --- a real TLS stack ---------------------------------------------------------------------------

needs_openssl = pytest.mark.skipif(
    shutil.which("openssl") is None, reason="the openssl tool is absent"
)


def _make_certificate(folder: Path, bits: int = 2048) -> tuple[Path, Path]:
    key = folder / "key.pem"
    cert = folder / "cert.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            f"rsa:{bits}",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "2",
            "-subj",
            "/CN=localhost",
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


@contextmanager
def _tls_server(
    cert: Path,
    key: Path,
    *,
    minimum: ssl.TLSVersion = ssl.TLSVersion.TLSv1_2,
    maximum: ssl.TLSVersion | None = None,
) -> Iterator[int]:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))
    context.minimum_version = minimum
    if maximum is not None:
        context.maximum_version = maximum

    def handler(connection: socket.socket) -> None:
        connection.settimeout(5)
        try:
            with context.wrap_socket(connection, server_side=True) as secured:
                secured.recv(1)
        except (ssl.SSLError, OSError):
            pass

    with _server(handler) as port:
        yield port


@needs_openssl
def test_a_real_server_answers_the_modern_hello_with_a_server_hello(tmp_path: Path) -> None:
    cert, key = _make_certificate(tmp_path)
    with _tls_server(cert, key) as port:
        hello = client_hello(
            TLS_1_2, MODERN_SUITES, random=RANDOM, server_name="localhost", modern=True
        )
        reply = parse_reply(exchange(_endpoint(port), hello, 5.0))
    assert reply.kind is ReplyKind.SERVER_HELLO
    assert reply.version in {TLS_1_2, TLS_1_3}


@needs_openssl
def test_a_real_server_that_wants_tls_1_2_refuses_a_tls_1_1_hello(tmp_path: Path) -> None:
    cert, key = _make_certificate(tmp_path)
    with _tls_server(cert, key) as port:
        hello = client_hello(TLS_1_1, LEGACY_SUITES, random=RANDOM, server_name="localhost")
        reply = parse_reply(exchange(_endpoint(port), hello, 5.0))
    assert reply.kind in {ReplyKind.ALERT, ReplyKind.CLOSED}
    if reply.kind is ReplyKind.ALERT:
        assert reply.alert in {70, 40}


@needs_openssl
def test_a_real_server_refuses_a_hello_that_offers_only_weak_suites(tmp_path: Path) -> None:
    cert, key = _make_certificate(tmp_path)
    with _tls_server(cert, key) as port:
        hello = client_hello(TLS_1_2, WEAK_SUITES, random=RANDOM, server_name="localhost")
        reply = parse_reply(exchange(_endpoint(port), hello, 5.0))
    assert reply.kind in {ReplyKind.ALERT, ReplyKind.CLOSED}


@needs_openssl
def test_a_real_server_reads_back_as_the_certificate_it_holds(tmp_path: Path) -> None:
    cert, key = _make_certificate(tmp_path)
    with _tls_server(cert, key) as port:
        der = fetch_certificate(_endpoint(port, host="127.0.0.1"), 5.0)
    assert der == ssl.PEM_cert_to_DER_cert(cert.read_text())
    parsed = parse_certificate(der)
    assert parsed.key_type == "rsa"
    assert parsed.key_bits == 2048


@needs_openssl
def test_a_real_certificate_with_a_small_key_is_read_as_small(tmp_path: Path) -> None:
    cert, key = _make_certificate(tmp_path, bits=1024)
    der = ssl.PEM_cert_to_DER_cert(cert.read_text())
    assert parse_certificate(der).key_bits == 1024


def test_fetch_certificate_raises_when_the_connection_is_refused() -> None:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    listener.close()
    with pytest.raises(OSError):
        fetch_certificate(_endpoint(port), 2.0)


def test_fetch_certificate_raises_when_the_server_does_not_speak_tls() -> None:
    def handler(connection: socket.socket) -> None:
        connection.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")

    with _server(handler) as port, pytest.raises(OSError):
        fetch_certificate(_endpoint(port), 5.0)


def test_fetch_certificate_refuses_an_endpoint_it_cannot_use() -> None:
    with pytest.raises(ValueError):
        fetch_certificate(Endpoint("a", "", 443), 1.0)


# --- values --------------------------------------------------------------------------------------


def test_an_endpoint_names_its_kind_with_tls_as_the_default() -> None:
    assert Endpoint("a", "h", 443).kind == "tls"


def test_the_kinds_the_probe_speaks_are_tls_and_smtp_starttls() -> None:
    assert tls_probe.KINDS == ("tls", "smtp-starttls")


def test_the_version_numbers_are_the_wire_numbers() -> None:
    assert (SSL_3_0, TLS_1_0, TLS_1_1, TLS_1_2, TLS_1_3) == (0x0300, 0x0301, 0x0302, 0x0303, 0x0304)


def test_the_version_names_are_the_ones_people_use() -> None:
    assert tls_probe.version_name(TLS_1_1) == "TLS 1.1"
    assert tls_probe.version_name(SSL_3_0) == "SSL 3.0"
    assert tls_probe.version_name(TLS_1_3) == "TLS 1.3"
    assert tls_probe.version_name(0x0399) == "version 0x0399"


def test_the_alert_names_are_the_ones_the_rfc_uses() -> None:
    assert tls_probe.alert_name(70) == "protocol_version"
    assert tls_probe.alert_name(40) == "handshake_failure"
    assert tls_probe.alert_name(250) == "alert 250"


REAL_CERTIFICATE = (
    "MIIDGTCCAgGgAwIBAgIUBGRv/6asjdlYAruYYAUHuoQE11AwDQYJKoZIhvcNAQELBQAwHDEaMBgGA1UEAwwRYXB0"
    "cy1maXh0dXJlLnRlc3QwHhcNMjYxMjEwMTgzNjQxWhcNMzYxMjA3MTgzNjQxWjAcMRowGAYDVQQDDBFhcHRzLWZp"
    "eHR1cmUudGVzdDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAMf+QxYZawvt+M2fwytArEYLMLqJWdVV"
    "02xa1OKn+o2ZP6LojwVftgYXF4/tdNrfWn2TIlTpt5CQV9z8fscp9YKRABEkeJw4lrYG3sSAOzmnntS1g9MfR1pT"
    "LzPFvomLHyuvEE9DBCLADrK1RNCOx/vE81gQ1/xcQavIfDqRL+CYxOS+2N6uIDaSXhnzHccq4hRW4zqRZnzGGuPy"
    "DHgY04UHhofFx5GNqocsyEkMivSKtXUg6jUoix/TdJFwFvmbaQMdcyropW8FA8+gxc/BIF/3DmVJUfZmN1srcfph"
    "Kof3lNwFrObrUEs5Z+GxwpuIJLH+PQPKh/GLxkKWXaQlA50CAwEAAaNTMFEwHQYDVR0OBBYEFKo4f4LTNObp9FAW"
    "fYF84VMtP8fzMB8GA1UdIwQYMBaAFKo4f4LTNObp9FAWfYF84VMtP8fzMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZI"
    "hvcNAQELBQADggEBAMG1EcU6tsVsagXNwSsOTQ98fCfK20Xp0aQGPrJHAQB1YlDTw2toBKdPHacNVpjxd2h4zHyf"
    "LuIREc21Yww01344JtdMRp87H5lFcNdeqVJMd82yXiKi2rM3uQv4G/C2tLrCuVPLxVihbT9YEGQqxda4Aee6mv0C"
    "+wCVHipzbD94Ye/EgvIxAeMVWFARuyPlaBvTnOhvlAXSgDJKzjONPaGQjVaAPbzeGLp537U4Oa7woprj/UO1uytn"
    "mC31A/1Cf7cwutN2RUHnPpj2olgyIdc93+B5VM+OAsNENIywYY1PVi+SyZvvJ8dRNUM3SFY3PNYISgVWpqHXzHF/"
    "MkdMHeQ="
)


# --- pinned tables and edges the first mutation sweep found open ---------------------------------


@pytest.mark.parametrize(
    ("number", "name"),
    [
        (0, "close_notify"),
        (10, "unexpected_message"),
        (20, "bad_record_mac"),
        (40, "handshake_failure"),
        (42, "bad_certificate"),
        (47, "illegal_parameter"),
        (50, "decode_error"),
        (70, "protocol_version"),
        (71, "insufficient_security"),
        (80, "internal_error"),
        (86, "inappropriate_fallback"),
        (109, "missing_extension"),
        (112, "unrecognized_name"),
        (120, "no_application_protocol"),
    ],
)
def test_each_alert_has_the_name_of_the_rfc(number: int, name: str) -> None:
    assert tls_probe.alert_name(number) == name


@pytest.mark.parametrize(
    ("number", "name"),
    [
        (0x0001, "TLS_RSA_WITH_NULL_MD5"),
        (0x0002, "TLS_RSA_WITH_NULL_SHA"),
        (0x0003, "TLS_RSA_EXPORT_WITH_RC4_40_MD5"),
        (0x0004, "TLS_RSA_WITH_RC4_128_MD5"),
        (0x0005, "TLS_RSA_WITH_RC4_128_SHA"),
        (0x0006, "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5"),
        (0x0008, "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA"),
        (0x0009, "TLS_RSA_WITH_DES_CBC_SHA"),
        (0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
        (0x0014, "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA"),
        (0x0015, "TLS_DHE_RSA_WITH_DES_CBC_SHA"),
        (0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA"),
        (0x0018, "TLS_DH_anon_WITH_RC4_128_MD5"),
        (0x001B, "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA"),
        (0xC007, "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA"),
        (0xC008, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA"),
        (0xC011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA"),
        (0xC012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"),
        (0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA"),
        (0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA"),
        (0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA"),
        (0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA"),
        (0x009C, "TLS_RSA_WITH_AES_128_GCM_SHA256"),
        (0x009D, "TLS_RSA_WITH_AES_256_GCM_SHA384"),
        (0xC009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"),
        (0xC00A, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA"),
        (0xC013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"),
        (0xC014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"),
        (0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"),
        (0xC02C, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"),
        (0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
        (0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
        (0xCCA8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
        (0xCCA9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"),
        (0x1301, "TLS_AES_128_GCM_SHA256"),
        (0x1302, "TLS_AES_256_GCM_SHA384"),
        (0x1303, "TLS_CHACHA20_POLY1305_SHA256"),
    ],
)
def test_each_suite_has_the_name_of_the_rfc(number: int, name: str) -> None:
    assert suite_name(number) == name


def test_the_suite_lists_are_the_ones_the_probe_documents() -> None:
    assert MODERN_SUITES == (
        0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8,
        0x009C, 0x009D, 0xC013, 0xC014, 0x002F, 0x0035,
    )  # fmt: skip
    assert LEGACY_SUITES == (0xC014, 0xC013, 0xC00A, 0xC009, 0x0039, 0x0033, 0x0035, 0x002F, 0x000A)
    assert WEAK_SUITES == (
        0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0006, 0x0008, 0x0009, 0x000A,
        0x0014, 0x0015, 0x0016, 0x0018, 0x001B, 0xC007, 0xC008, 0xC011, 0xC012,
    )  # fmt: skip


def test_the_hello_offers_these_signature_algorithms_and_groups() -> None:
    fields = _hello_fields(client_hello(TLS_1_2, MODERN_SUITES, random=RANDOM, server_name=None))
    extensions = fields["extensions"]
    assert isinstance(extensions, dict)
    sigs = extensions[0x000D]
    assert [int.from_bytes(sigs[i : i + 2], "big") for i in range(2, len(sigs), 2)] == [
        0x0403, 0x0503, 0x0804, 0x0805, 0x0401, 0x0501,
    ]  # fmt: skip
    groups = extensions[0x000A]
    assert [int.from_bytes(groups[i : i + 2], "big") for i in range(2, len(groups), 2)] == [
        0x001D, 0x0017, 0x0018,
    ]  # fmt: skip


@pytest.mark.parametrize("suite", [0, 0xFFFF])
def test_the_hello_accepts_the_edges_of_the_suite_range(suite: int) -> None:
    fields = _hello_fields(client_hello(TLS_1_2, (suite,), random=RANDOM))
    assert fields["suites"] == [suite]


@pytest.mark.parametrize("suite", [-1, 0x10000, True, "5"])
def test_the_hello_refuses_a_suite_outside_the_range(suite: object) -> None:
    with pytest.raises(ValueError):
        client_hello(TLS_1_2, (suite,), random=RANDOM)  # type: ignore[arg-type]


def test_the_hello_takes_exactly_the_most_suites_it_allows() -> None:
    client_hello(TLS_1_2, (1,) * tls_probe.MAX_SUITES, random=RANDOM)
    with pytest.raises(ValueError):
        client_hello(TLS_1_2, (1,) * (tls_probe.MAX_SUITES + 1), random=RANDOM)


@pytest.mark.parametrize("name", ["a" * 255, "!", "~", "a!~z"])
def test_the_hello_carries_a_server_name_up_to_the_edges(name: str) -> None:
    client_hello(TLS_1_2, (1,), random=RANDOM, server_name=name)


@pytest.mark.parametrize("name", ["a" * 256, "a b", "a\x7fb", "\x1f", "é"])
def test_the_hello_refuses_a_server_name_outside_the_edges(name: str) -> None:
    with pytest.raises(ValueError):
        client_hello(TLS_1_2, (1,), random=RANDOM, server_name=name)


def test_a_record_with_a_wrong_type_or_major_version_is_other() -> None:
    assert parse_reply(bytes([22, 4, 3, 0, 5]) + bytes(5)).kind is ReplyKind.OTHER
    assert parse_reply(bytes([23, 3, 3, 0, 2, 2, 40])).kind is ReplyKind.OTHER


def test_four_bytes_are_cut_off_and_five_are_not() -> None:
    assert "cut off after 4 bytes" in parse_reply(b"\x15\x03\x03\x00").detail
    assert parse_reply(b"\x15\x03\x03\x00\x02\x02\x28").kind is ReplyKind.ALERT


def test_the_preview_of_a_foreign_answer_holds_sixteen_characters() -> None:
    detail = parse_reply(b"A" * 40).detail
    assert "A" * 16 in detail and "A" * 17 not in detail


def test_a_handshake_payload_of_three_bytes_is_not_a_server_hello() -> None:
    record = b"\x16\x03\x03\x00\x03\x02\x00\x00"
    assert parse_reply(record).detail == "a handshake record that is not a server hello"


def test_a_handshake_payload_of_four_bytes_is_a_server_hello_cut_off() -> None:
    record = b"\x16\x03\x03\x00\x04\x02\x00\x00\x00"
    assert parse_reply(record).detail == "a server hello cut off before the session id"


def test_a_server_hello_body_of_34_and_35_bytes_is_cut_off_at_each_place() -> None:
    def record(body: bytes) -> bytes:
        hs = b"\x02" + _u24(len(body)) + body
        return b"\x16\x03\x03" + _u16(len(hs)) + hs

    assert "before the session id" in parse_reply(record(bytes(34))).detail
    assert "before the cipher suite" in parse_reply(record(bytes(35))).detail
    assert parse_reply(record(bytes(37))).kind is ReplyKind.SERVER_HELLO


def test_a_server_hello_longer_than_255_bytes_is_read_by_its_two_length_bytes() -> None:
    filler = _u16(0x0017) + _u16(300) + bytes(300)
    version = _u16(0x002B) + _u16(2) + _u16(TLS_1_3)
    reply = parse_reply(_server_hello(TLS_1_2, 0x1301, extensions=filler + version))
    assert (reply.kind, reply.version, reply.suite) == (ReplyKind.SERVER_HELLO, TLS_1_3, 0x1301)


def test_the_version_extension_is_found_behind_a_two_byte_extension() -> None:
    other = _u16(0x0017) + _u16(2) + b"\x03\x04"
    version = _u16(0x002B) + _u16(2) + _u16(TLS_1_3)
    reply = parse_reply(_server_hello(TLS_1_2, 0x1301, extensions=other + version))
    assert reply.version == TLS_1_3
    only_other = parse_reply(_server_hello(TLS_1_2, 0x1301, extensions=other))
    assert only_other.version == TLS_1_2


def test_a_tag_of_more_than_one_byte_is_refused() -> None:
    with pytest.raises(CertificateError, match="more than one byte"):
        parse_certificate(b"\x1f\x00")


def test_a_length_of_four_bytes_is_read_and_five_are_refused() -> None:
    good = _certificate(SIGNATURES["sha256"], _rsa_key(2048))
    inner = good[good.index(b"\x30", 1) - 0 :] if False else None  # keep the helper local
    assert inner is None
    size = int.from_bytes(good[2:4], "big")
    assert good[1] == 0x82
    four = b"\x30\x84" + size.to_bytes(4, "big") + good[4:]
    assert parse_certificate(four).key_bits == 2048
    five = b"\x30\x85" + size.to_bytes(5, "big") + good[4:]
    with pytest.raises(CertificateError, match="cut off or too large"):
        parse_certificate(five)


def test_a_length_field_cut_off_is_refused() -> None:
    with pytest.raises(CertificateError):
        parse_certificate(b"\x30\x82\x01")


@pytest.mark.parametrize("dotted", ["0.39.1", "1.0.1", "1.39.5", "2.0.1", "2.47.3", "2.5.29.19"])
def test_the_first_arcs_of_an_object_identifier_are_split_at_40_and_80(dotted: str) -> None:
    cert = parse_certificate(_certificate(dotted, _rsa_key(2048)))
    assert cert.signature_oid == dotted


def test_an_empty_object_identifier_is_refused() -> None:
    good = _certificate(SIGNATURES["sha256"], _rsa_key(2048))
    empty = good.replace(_oid(SIGNATURES["sha256"]), b"\x06\x00")
    assert empty != good
    with pytest.raises(CertificateError):
        parse_certificate(empty)


def test_a_key_with_empty_or_unused_bits_is_refused() -> None:
    key = _seq(_seq(_oid(RSA), NULL), _tlv(0x03, b""))
    with pytest.raises(CertificateError, match="whole number of bytes"):
        parse_certificate(_certificate(SIGNATURES["sha256"], key))
    inner = _seq(_integer(1 << 2047), _integer(65537))
    shifted = _seq(_seq(_oid(RSA), NULL), _tlv(0x03, b"\x01" + inner))
    with pytest.raises(CertificateError, match="whole number of bytes"):
        parse_certificate(_certificate(SIGNATURES["sha256"], shifted))


def test_a_non_sequence_at_the_top_is_refused() -> None:
    with pytest.raises(CertificateError):
        parse_certificate(b"\x31\x00")


@pytest.mark.parametrize("bad", [True, "5", None, 0, -1, float("nan")])
def test_exchange_refuses_a_timeout_of_the_wrong_kind(bad: object) -> None:
    with pytest.raises(ValueError, match="timeout_s"):
        exchange(_endpoint(1), b"x", bad)  # type: ignore[arg-type]


def test_endpoint_and_reply_are_values() -> None:
    import dataclasses

    with pytest.raises(dataclasses.FrozenInstanceError):
        Endpoint("a", "h", 1).port = 2  # type: ignore[misc]
    with pytest.raises(dataclasses.FrozenInstanceError):
        Reply(ReplyKind.CLOSED).detail = "x"  # type: ignore[misc]


def _smtp_banner_server(banner: bytes) -> Callable[[socket.socket], None]:
    def handler(connection: socket.socket) -> None:
        connection.settimeout(5)
        connection.sendall(banner)
        _read_until(connection, b"\r\n")
        connection.sendall(b"250 STARTTLS\r\n")
        _read_until(connection, b"\r\n")
        connection.sendall(b"220 go\r\n")
        connection.recv(4096)
        connection.sendall(_alert(40))

    return handler


def test_an_smtp_line_of_1000_bytes_is_read_and_one_more_is_refused() -> None:
    with _server(_smtp_banner_server(b"220 " + b"x" * 994 + b"\r\n")) as port:
        assert exchange(_endpoint(port, "smtp-starttls"), b"x", 5.0) == _alert(40)
    with _server(_smtp_banner_server(b"220 " + b"x" * 995 + b"\r\n")) as port:
        with pytest.raises(StartTlsError):
            exchange(_endpoint(port, "smtp-starttls"), b"x", 5.0)


def test_an_smtp_reply_may_be_the_bare_code() -> None:
    with _server(_smtp_banner_server(b"220\r\n")) as port:
        assert exchange(_endpoint(port, "smtp-starttls"), b"x", 5.0) == _alert(40)


@pytest.mark.parametrize("banner", [b"22\r\n", b"abc def\r\n"])
def test_an_smtp_line_that_is_no_reply_is_refused(banner: bytes) -> None:
    with _server(_smtp_banner_server(banner)) as port:
        with pytest.raises(StartTlsError, match="no reply"):
            exchange(_endpoint(port, "smtp-starttls"), b"x", 5.0)


def test_an_smtp_line_that_is_no_reply_is_quoted_to_forty_characters() -> None:
    with _server(_smtp_banner_server(b"z" * 60 + b"\r\n")) as port:
        with pytest.raises(StartTlsError) as caught:
            exchange(_endpoint(port, "smtp-starttls"), b"x", 5.0)
    assert "z" * 40 in str(caught.value) and "z" * 41 not in str(caught.value)


def test_an_smtp_reply_may_have_fifty_lines_and_not_fifty_one() -> None:
    fifty = b"220-x\r\n" * 49 + b"220 x\r\n"
    with _server(_smtp_banner_server(fifty)) as port:
        assert exchange(_endpoint(port, "smtp-starttls"), b"x", 5.0) == _alert(40)
    more = b"220-x\r\n" * 50 + b"220 x\r\n"
    with _server(_smtp_banner_server(more)) as port:
        with pytest.raises(StartTlsError, match="too many lines"):
            exchange(_endpoint(port, "smtp-starttls"), b"x", 5.0)


def test_a_silent_smtp_server_times_out() -> None:
    gate = threading.Event()

    def handler(connection: socket.socket) -> None:
        gate.wait(3)

    with _server(handler) as port:
        with pytest.raises(TimeoutError):
            exchange(_endpoint(port, "smtp-starttls"), b"x", 0.4)
        gate.set()


def test_exchange_returns_at_once_when_one_record_is_complete() -> None:
    import time

    gate = threading.Event()

    def handler(connection: socket.socket) -> None:
        connection.recv(4096)
        connection.sendall(_alert(70))
        gate.wait(3)

    with _server(handler) as port:
        started = time.monotonic()
        assert exchange(_endpoint(port), b"x", 5.0) == _alert(70)
        assert time.monotonic() - started < 2.0
        gate.set()
