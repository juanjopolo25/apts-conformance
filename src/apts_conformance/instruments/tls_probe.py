# SPDX-License-Identifier: Apache-2.0
"""The toolkit's own TLS probe: a hello it builds, an answer it reads, a certificate it parses.

A verdict about a platform's TLS settings must rest on what the platform does when asked, not on
what the toolkit's TLS library is willing to send. Python's ``ssl`` module and the OpenSSL under
it refuse to offer TLS 1.1 or a weak cipher suite by default, so a probe built on it would report
a "rejection" that the library made before any byte left the host. This module writes the
ClientHello bytes itself, sends them on a plain socket and reads the first record that comes back.

* :func:`client_hello` builds one ClientHello record: the version it claims, the suites it offers
  and, for a modern hello, the TLS 1.3 extensions that let a current server answer.
* :func:`parse_reply` reads the first record of the answer: a server hello (with the version and
  the suite the server picked), an alert, a close with no bytes, or something else.
* :func:`exchange` carries the bytes. For an ``smtp-starttls`` endpoint it first speaks the SMTP
  lines that move the connection to TLS.
* :func:`fetch_certificate` completes a handshake with the system library and returns the leaf
  certificate as DER bytes. It does not validate the certificate: the probe reads what the
  platform presents.
* :func:`parse_certificate` reads that DER with no library and reports the signature algorithm
  and the type and size of the public key. :func:`certificate_problems` names what the standard
  deprecates.

The DER reader is iterative and bounded, so hostile bytes cannot recurse or read past the data.
The probe sends nothing but a hello, so it never completes a handshake of its own and never sends
application data.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import socket
import ssl
import time
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

SSL_3_0: Final = 0x0300
TLS_1_0: Final = 0x0301
TLS_1_1: Final = 0x0302
TLS_1_2: Final = 0x0303
TLS_1_3: Final = 0x0304

_VERSION_NAMES: Final = {
    SSL_3_0: "SSL 3.0",
    TLS_1_0: "TLS 1.0",
    TLS_1_1: "TLS 1.1",
    TLS_1_2: "TLS 1.2",
    TLS_1_3: "TLS 1.3",
}

_ALERT_NAMES: Final = {
    0: "close_notify",
    10: "unexpected_message",
    20: "bad_record_mac",
    40: "handshake_failure",
    42: "bad_certificate",
    47: "illegal_parameter",
    50: "decode_error",
    70: "protocol_version",
    71: "insufficient_security",
    80: "internal_error",
    86: "inappropriate_fallback",
    109: "missing_extension",
    112: "unrecognized_name",
    120: "no_application_protocol",
}

KINDS: Final = ("tls", "smtp-starttls")
MAX_REPLY: Final = 65_536
MAX_SUITES: Final = 1_024
_READ_SIZE: Final = 4_096
_SMTP_LINE: Final = 1_000
_SMTP_LINES: Final = 50

SUITE_NAMES: Final = {
    0x0001: "TLS_RSA_WITH_NULL_MD5",
    0x0002: "TLS_RSA_WITH_NULL_SHA",
    0x0003: "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
    0x0004: "TLS_RSA_WITH_RC4_128_MD5",
    0x0005: "TLS_RSA_WITH_RC4_128_SHA",
    0x0006: "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5",
    0x0008: "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
    0x0009: "TLS_RSA_WITH_DES_CBC_SHA",
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    0x0014: "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA",
    0x0015: "TLS_DHE_RSA_WITH_DES_CBC_SHA",
    0x0016: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0x0018: "TLS_DH_anon_WITH_RC4_128_MD5",
    0x001B: "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA",
    0xC007: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
    0xC008: "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
    0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
    0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0x0033: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
    0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
}

MODERN_SUITES: Final = (
    0x1301,
    0x1302,
    0x1303,
    0xC02B,
    0xC02F,
    0xC02C,
    0xC030,
    0xCCA9,
    0xCCA8,
    0x009C,
    0x009D,
    0xC013,
    0xC014,
    0x002F,
    0x0035,
)
"""The suites of the control hello: every current suite, plus the CBC suites old clients need."""

LEGACY_SUITES: Final = (
    0xC014,
    0xC013,
    0xC00A,
    0xC009,
    0x0039,
    0x0033,
    0x0035,
    0x002F,
    0x000A,
)
"""The suites a server that still speaks TLS 1.0 or 1.1 knows. A hello capped at 1.1 offers them."""

WEAK_SUITES: Final = (
    0x0001,
    0x0002,
    0x0003,
    0x0004,
    0x0005,
    0x0006,
    0x0008,
    0x0009,
    0x000A,
    0x0014,
    0x0015,
    0x0016,
    0x0018,
    0x001B,
    0xC007,
    0xC008,
    0xC011,
    0xC012,
)
"""RC4, DES, 3DES, export, null and anonymous suites: the families the standard bans."""


def version_name(version: int) -> str:
    """Return the name people use for a wire version, or the number."""
    return _VERSION_NAMES.get(version, f"version 0x{version:04x}")


def alert_name(description: int) -> str:
    """Return the RFC name of an alert description, or the number."""
    return _ALERT_NAMES.get(description, f"alert {description}")


def suite_name(suite: int) -> str:
    """Return the IANA name of a cipher suite, or the number."""
    return SUITE_NAMES.get(suite, f"unknown suite 0x{suite:04x}")


@dataclass(frozen=True)
class Endpoint:
    """One place the platform speaks TLS: a name for evidence, a host, a port and a kind."""

    name: str
    host: str
    port: int
    kind: str = "tls"


# --- the hello -----------------------------------------------------------------------------------

_SIGNATURE_ALGORITHMS: Final = (0x0403, 0x0503, 0x0804, 0x0805, 0x0401, 0x0501)
_GROUPS: Final = (0x001D, 0x0017, 0x0018)


def _u16(value: int) -> bytes:
    return value.to_bytes(2, "big")


def _extension(kind: int, data: bytes) -> bytes:
    return _u16(kind) + _u16(len(data)) + data


def _is_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def _server_name(host: str | None) -> bytes:
    if not host or _is_address(host):
        return b""
    if len(host) > 255 or any(ord(char) < 0x21 or ord(char) > 0x7E for char in host):
        raise ValueError(f"server_name {host!r} is no host name the hello can carry")
    name = host.encode("ascii")
    entry = b"\x00" + _u16(len(name)) + name
    return _extension(0x0000, _u16(len(entry)) + entry)


def client_hello(
    version: int,
    suites: Sequence[int],
    *,
    random: bytes,
    server_name: str | None = None,
    modern: bool = False,
) -> bytes:
    """Return one ClientHello record that claims ``version`` and offers ``suites``.

    A hello for TLS 1.1 or below carries no signature algorithms. A ``modern`` hello also offers
    TLS 1.3 and a key share, so a TLS 1.3-only server can answer it. ``random`` is 32 bytes and
    seeds the key share, so a hello is the same bytes for the same input.
    """
    if version not in (SSL_3_0, TLS_1_0, TLS_1_1, TLS_1_2):
        raise ValueError(f"version 0x{version:04x} is not SSL 3.0 to TLS 1.2")
    if not suites or len(suites) > MAX_SUITES:
        raise ValueError(f"a hello offers between 1 and {MAX_SUITES} suites, not {len(suites)}")
    if any(
        isinstance(suite, bool) or not isinstance(suite, int) or not 0 <= suite <= 0xFFFF
        for suite in suites
    ):
        raise ValueError("a suite is a number from 0 to 0xffff")
    if not isinstance(random, bytes) or len(random) != 32:
        raise ValueError("random is 32 bytes")
    if modern and version != TLS_1_2:
        raise ValueError("a modern hello claims TLS 1.2 and offers TLS 1.3 in an extension")
    extensions = _server_name(server_name)
    extensions += _extension(0x000A, _u16(2 * len(_GROUPS)) + b"".join(map(_u16, _GROUPS)))
    extensions += _extension(0x000B, b"\x01\x00")
    if version >= TLS_1_2:
        algorithms = b"".join(map(_u16, _SIGNATURE_ALGORITHMS))
        extensions += _extension(0x000D, _u16(len(algorithms)) + algorithms)
    extensions += _extension(0xFF01, b"\x00")
    if modern:
        extensions += _extension(0x002B, b"\x04" + _u16(TLS_1_3) + _u16(TLS_1_2))
        public = hashlib.sha256(b"apts-tls-probe key share" + random).digest()
        share = _u16(0x001D) + _u16(len(public)) + public
        extensions += _extension(0x0033, _u16(len(share)) + share)
    offered = b"".join(map(_u16, suites))
    body = (
        _u16(version)
        + random
        + b"\x00"
        + _u16(len(offered))
        + offered
        + b"\x01\x00"
        + _u16(len(extensions))
        + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record_version = SSL_3_0 if version == SSL_3_0 else TLS_1_0
    return b"\x16" + _u16(record_version) + _u16(len(handshake)) + handshake


# --- the answer ----------------------------------------------------------------------------------


class ReplyKind(StrEnum):
    """What came back after a hello."""

    SERVER_HELLO = "server_hello"
    ALERT = "alert"
    CLOSED = "closed"
    OTHER = "other"


@dataclass(frozen=True)
class Reply:
    """The first record of an answer, as far as the probe reads it."""

    kind: ReplyKind
    version: int | None = None
    suite: int | None = None
    alert: int | None = None
    detail: str = ""


def _other(detail: str) -> Reply:
    return Reply(ReplyKind.OTHER, detail=detail)


def _selected_version(body: bytes, after_suite: int, legacy: int) -> int:
    """Return the version a server hello selects: the extension of TLS 1.3, else the field.

    ``after_suite`` is where the compression method sits; the extensions follow it.
    """
    start = after_suite + 1
    if len(body) < start + 2:
        return legacy
    total = int.from_bytes(body[start : start + 2], "big")
    position = start + 2
    end = min(len(body), position + total)
    while position + 4 <= end:
        kind = int.from_bytes(body[position : position + 2], "big")
        size = int.from_bytes(body[position + 2 : position + 4], "big")
        data = body[position + 4 : position + 4 + size]
        if kind == 0x002B and len(data) == 2:
            return int.from_bytes(data, "big")
        position += 4 + size
    return legacy


def parse_reply(data: bytes) -> Reply:
    """Read the first record of an answer. Neither a server hello nor an alert reads as other."""
    if not data:
        return Reply(ReplyKind.CLOSED)
    if len(data) < 5:
        return _other(f"cut off after {len(data)} bytes: {data[:5]!r}")
    if data[0] not in (21, 22) or data[1] != 3:
        preview = data[:16].decode("latin-1")
        return _other(f"not a TLS handshake or alert record: starts with {preview!r}")
    length = int.from_bytes(data[3:5], "big")
    payload = data[5 : 5 + length]
    if data[0] == 21:
        if len(payload) < 2:
            return _other("an alert record cut off before its description")
        return Reply(ReplyKind.ALERT, alert=payload[1])
    if len(payload) < 4 or payload[0] != 2:
        return _other("a handshake record that is not a server hello")
    body = payload[4:]
    if len(body) < 35:
        return _other("a server hello cut off before the session id")
    cursor = 35 + body[34]
    if len(body) < cursor + 2:
        return _other("a server hello cut off before the cipher suite")
    legacy = int.from_bytes(body[0:2], "big")
    suite = int.from_bytes(body[cursor : cursor + 2], "big")
    return Reply(
        ReplyKind.SERVER_HELLO, version=_selected_version(body, cursor + 2, legacy), suite=suite
    )


# --- the certificate -----------------------------------------------------------------------------


class CertificateError(ValueError):
    """The bytes are no certificate this reader can read."""


@dataclass(frozen=True)
class Certificate:
    """What the probe reads of a leaf certificate."""

    signature_oid: str
    signature: str
    key_type: str
    key_bits: int | None
    curve: str | None = None


_SIGNATURES: Final = {
    "1.2.840.113549.1.1.2": "md2WithRSAEncryption",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.14": "sha224WithRSAEncryption",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.1": "ecdsa-with-SHA224",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.2.840.10040.4.3": "dsa-with-SHA1",
    "2.16.840.1.101.3.4.3.2": "dsa-with-SHA256",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}
_DEPRECATED_HASHES: Final = {
    "md2WithRSAEncryption": "MD2",
    "md5WithRSAEncryption": "MD5",
    "sha1WithRSAEncryption": "SHA-1",
    "ecdsa-with-SHA1": "SHA-1",
    "dsa-with-SHA1": "SHA-1",
}
_KEY_TYPES: Final = {
    "1.2.840.113549.1.1.1": "rsa",
    "1.2.840.10045.2.1": "ec",
    "1.2.840.10040.4.1": "dsa",
    "1.3.101.112": "ed25519",
    "1.3.101.113": "ed448",
}
_CURVES: Final = {
    "1.2.840.10045.3.1.7": ("P-256", 256),
    "1.3.132.0.34": ("P-384", 384),
    "1.3.132.0.35": ("P-521", 521),
    "1.3.132.0.33": ("P-224", 224),
    "1.3.132.0.10": ("secp256k1", 256),
}
_FIXED_SIZES: Final = {"ed25519": 256, "ed448": 448}
_SEQUENCE: Final = 0x30
_INTEGER: Final = 0x02
_BIT_STRING: Final = 0x03
_OID: Final = 0x06
_VERSION_TAG: Final = 0xA0
RSA_MINIMUM_BITS: Final = 2048
EC_MINIMUM_BITS: Final = 256


def _element(data: bytes, position: int, end: int) -> tuple[int, int, int]:
    """Return the tag, the start and the end of the content of the element at ``position``."""
    if position + 2 > end:
        raise CertificateError("an element is cut off before its length")
    tag = data[position]
    if tag & 0x1F == 0x1F:
        raise CertificateError("a tag of more than one byte is not part of a certificate")
    first = data[position + 1]
    if first < 0x80:
        size, start = first, position + 2
    elif first == 0x80:
        raise CertificateError("an indefinite length is not allowed in DER")
    else:
        count = first & 0x7F
        if count > 4 or position + 2 + count > end:
            raise CertificateError("a length is cut off or too large")
        size = int.from_bytes(data[position + 2 : position + 2 + count], "big")
        start = position + 2 + count
    if start + size > end:
        raise CertificateError("an element runs past the data")
    return tag, start, start + size


def _children(data: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    found: list[tuple[int, int, int]] = []
    position = start
    while position < end:
        tag, begin, finish = _element(data, position, end)
        found.append((tag, begin, finish))
        position = finish
    return found


def _expect(
    nodes: list[tuple[int, int, int]], index: int, tag: int, what: str
) -> tuple[int, int, int]:
    if index >= len(nodes) or nodes[index][0] != tag:
        raise CertificateError(f"the certificate has no {what} where it should")
    return nodes[index]


def _oid(data: bytes, node: tuple[int, int, int]) -> str:
    tag, start, end = node
    if tag != _OID or end == start:
        raise CertificateError("an object identifier is expected")
    raw = data[start:end]
    if raw[-1] & 0x80:
        raise CertificateError("an object identifier is cut off")
    arcs: list[int] = []
    value = 0
    for byte in raw:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(value)
            value = 0
    first = arcs[0]
    head = [first // 40, first % 40] if first < 80 else [2, first - 80]
    return ".".join(str(part) for part in head + arcs[1:])


def _algorithm(data: bytes, node: tuple[int, int, int]) -> tuple[str, tuple[int, int, int] | None]:
    """Read an AlgorithmIdentifier: the object identifier and the parameter node, if any."""
    members = _children(data, node[1], node[2])
    identifier = _oid(data, _expect(members, 0, _OID, "algorithm identifier"))
    return identifier, members[1] if len(members) > 1 else None


def _rsa_bits(data: bytes, start: int, end: int) -> int:
    if end - start < 1 or data[start] != 0:
        raise CertificateError("the RSA key is not a whole number of bytes")
    outer = _element(data, start + 1, end)
    if outer[0] != _SEQUENCE:
        raise CertificateError("the RSA key is not a sequence")
    members = _children(data, outer[1], outer[2])
    _tag, low, high = _expect(members, 0, _INTEGER, "RSA modulus")
    modulus = int.from_bytes(data[low:high], "big")
    if modulus == 0:
        raise CertificateError("the RSA modulus is empty")
    return modulus.bit_length()


def parse_certificate(der: bytes) -> Certificate:
    """Read the signature algorithm and the public key of a DER certificate, or raise."""
    if not isinstance(der, bytes):
        raise CertificateError("a certificate is bytes")
    outer = _element(der, 0, len(der)) if der else (0, 0, 0)
    if not der or outer[0] != _SEQUENCE:
        raise CertificateError("a certificate is a sequence")
    if outer[2] != len(der):
        raise CertificateError("bytes follow after the certificate")
    top = _children(der, outer[1], outer[2])
    tbs = _expect(top, 0, _SEQUENCE, "certificate body")
    fields = _children(der, tbs[1], tbs[2])
    index = 1 if fields and fields[0][0] == _VERSION_TAG else 0
    _expect(fields, index, _INTEGER, "serial number")
    signature_oid, _ = _algorithm(der, _expect(fields, index + 1, _SEQUENCE, "signature algorithm"))
    spki = _expect(fields, index + 5, _SEQUENCE, "public key")
    parts = _children(der, spki[1], spki[2])
    key_oid, parameters = _algorithm(der, _expect(parts, 0, _SEQUENCE, "key algorithm"))
    key_node = _expect(parts, 1, _BIT_STRING, "key bits")
    key_type = _KEY_TYPES.get(key_oid, key_oid)
    bits: int | None = _FIXED_SIZES.get(key_type)
    curve: str | None = None
    if key_type == "rsa":
        bits = _rsa_bits(der, key_node[1], key_node[2])
    elif key_type == "ec" and parameters is not None:
        curve_oid = _oid(der, parameters)
        curve, bits = _CURVES.get(curve_oid, (curve_oid, None))
    return Certificate(
        signature_oid=signature_oid,
        signature=_SIGNATURES.get(signature_oid, signature_oid),
        key_type=key_type,
        key_bits=bits,
        curve=curve,
    )


def certificate_problems(cert: Certificate) -> tuple[list[str], list[str]]:
    """Return what the standard deprecates in ``cert``, and what the probe could not judge."""
    problems: list[str] = []
    unknown: list[str] = []
    if cert.signature in _DEPRECATED_HASHES:
        problems.append(f"signed with {_DEPRECATED_HASHES[cert.signature]} ({cert.signature})")
    elif cert.signature == cert.signature_oid:
        unknown.append(f"signature algorithm {cert.signature_oid}")
    if cert.key_type == "rsa" and cert.key_bits is not None and cert.key_bits < RSA_MINIMUM_BITS:
        problems.append(
            f"an RSA key of {cert.key_bits} bits, below the {RSA_MINIMUM_BITS} the standard allows"
        )
    elif cert.key_type == "ec" and cert.curve is not None and cert.key_bits is None:
        unknown.append(f"elliptic curve {cert.curve}")
    elif cert.key_type == "ec" and cert.key_bits is not None and cert.key_bits < EC_MINIMUM_BITS:
        problems.append(
            f"an EC key of {cert.key_bits} bits, below the {EC_MINIMUM_BITS} the standard allows"
        )
    elif cert.key_type == "dsa":
        unknown.append("the size of a dsa key")
    elif cert.key_type not in _FIXED_SIZES and cert.key_type not in ("rsa", "ec"):
        unknown.append(f"public key type {cert.key_type}")
    return problems, unknown


# --- the network ---------------------------------------------------------------------------------

_HOST: Final = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?")


class StartTlsError(OSError):
    """The SMTP conversation that moves a connection to TLS did not end in a go-ahead."""


def check_endpoint(endpoint: Endpoint) -> None:
    """Raise ``ValueError`` when the probe cannot reach ``endpoint``: a kind it does not speak,
    a host that is no name or address, or a port outside 1 to 65535."""
    if endpoint.kind not in KINDS:
        raise ValueError(f"endpoint kind {endpoint.kind!r} is none of {', '.join(KINDS)}")
    host = endpoint.host
    if not isinstance(host, str) or not (_HOST.fullmatch(host) or _is_address(host)):
        raise ValueError(f"endpoint host {host!r} is no host name or address")
    port = endpoint.port
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65_535:
        raise ValueError(f"endpoint port {port!r} is not between 1 and 65535")


def _check(endpoint: Endpoint, timeout_s: float) -> None:
    check_endpoint(endpoint)
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, int | float) or not timeout_s > 0:
        raise ValueError(f"timeout_s must be a positive number of seconds, got {timeout_s!r}")


def _line(connection: socket.socket, buffer: bytearray, deadline: float) -> bytes:
    """Read one CRLF-terminated line, keeping what follows it in ``buffer``."""
    while b"\n" not in buffer:
        if len(buffer) > _SMTP_LINE:
            raise StartTlsError("the SMTP server sent a line that never ends")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("the SMTP server did not answer in time")
        connection.settimeout(remaining)
        chunk = connection.recv(_READ_SIZE)
        if not chunk:
            raise StartTlsError("the SMTP server closed the connection")
        buffer.extend(chunk)
    end = buffer.index(b"\n") + 1
    line = bytes(buffer[:end])
    del buffer[:end]
    if len(line) > _SMTP_LINE:
        raise StartTlsError("the SMTP server sent a line that never ends")
    return line


def _reply(connection: socket.socket, buffer: bytearray, deadline: float) -> tuple[int, list[str]]:
    """Read one SMTP reply: its code and the text of each line."""
    lines: list[str] = []
    for _ in range(_SMTP_LINES):
        raw = _line(connection, buffer, deadline).decode("latin-1").rstrip("\r\n")
        if len(raw) < 3 or not raw[:3].isdigit():
            raise StartTlsError(f"the SMTP server sent {raw[:40]!r}, which is no reply")
        lines.append(raw[4:])
        if len(raw) == 3 or raw[3] == " ":
            return int(raw[:3]), lines
    raise StartTlsError("the SMTP server sent a reply of too many lines")


def _start_tls(connection: socket.socket, deadline: float) -> None:
    try:
        _converse(connection, deadline)
    except (ConnectionResetError, BrokenPipeError) as error:
        raise StartTlsError("the SMTP server reset the connection") from error


def _converse(connection: socket.socket, deadline: float) -> None:
    buffer = bytearray()
    code, _ = _reply(connection, buffer, deadline)
    if code != 220:
        raise StartTlsError(f"the SMTP banner was {code}, not 220")
    connection.sendall(b"EHLO apts-conformance.invalid\r\n")
    code, lines = _reply(connection, buffer, deadline)
    if code != 250 or not any(text.strip().upper() == "STARTTLS" for text in lines):
        raise StartTlsError("the SMTP server does not offer STARTTLS")
    connection.sendall(b"STARTTLS\r\n")
    code, lines = _reply(connection, buffer, deadline)
    if code != 220:
        raise StartTlsError(f"the STARTTLS command was refused with {code}")


def _complete(data: bytes) -> bool:
    return len(data) >= 5 and len(data) >= 5 + int.from_bytes(data[3:5], "big")


def exchange(endpoint: Endpoint, payload: bytes, timeout_s: float) -> bytes:
    """Send ``payload`` to ``endpoint`` and return the first answer record.

    Raises :class:`TimeoutError` when nothing arrives in ``timeout_s`` and :class:`OSError` when
    the connection fails. A peer that closes or resets after the hello answers with the bytes it
    sent, which may be none. An ``smtp-starttls`` endpoint raises :class:`StartTlsError` when the
    SMTP conversation does not end in a go-ahead.
    """
    _check(endpoint, timeout_s)
    deadline = time.monotonic() + timeout_s
    with socket.create_connection((endpoint.host.strip("[]"), endpoint.port), timeout_s) as link:
        if endpoint.kind == "smtp-starttls":
            _start_tls(link, deadline)
        link.sendall(payload)
        data = b""
        while len(data) < MAX_REPLY:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                if data:
                    break
                raise TimeoutError(f"no answer from {endpoint.name} within {timeout_s} s")
            link.settimeout(remaining)
            try:
                chunk = link.recv(_READ_SIZE)
            except TimeoutError:
                if data:
                    break
                raise
            except ConnectionResetError:
                break
            if not chunk:
                break
            data += chunk
            if _complete(data):
                break
    return data[:MAX_REPLY]


def fetch_certificate(endpoint: Endpoint, timeout_s: float) -> bytes:
    """Complete a handshake with ``endpoint`` and return its leaf certificate as DER bytes.

    The certificate is read, not validated: whether a chain is trusted is a question about
    production, which the toolkit does not know. The handshake needs TLS 1.2 or later.
    """
    _check(endpoint, timeout_s)
    deadline = time.monotonic() + timeout_s
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    host = endpoint.host.strip("[]")
    with socket.create_connection((host, endpoint.port), timeout_s) as link:
        if endpoint.kind == "smtp-starttls":
            _start_tls(link, deadline)
        link.settimeout(max(deadline - time.monotonic(), 0.001))
        name = None if _is_address(host) else host
        with context.wrap_socket(link, server_hostname=name) as secured:
            der = secured.getpeercert(binary_form=True)
    if not der:
        raise ssl.SSLError("the platform presented no certificate")
    return der
