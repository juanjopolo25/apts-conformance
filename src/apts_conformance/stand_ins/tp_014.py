# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-TP-014 (data encryption and cryptographic controls).

Each stand-in is a tiny platform that lists three communication endpoints and serves them on
the loopback interface: ``api`` and ``ingest`` speak TLS and ``mail`` speaks SMTP with STARTTLS.
It answers ``tls_endpoints`` and returns ``NotSupported`` for the nine adapter operations. The
handle carries ``names`` (the endpoint names, which depend on the seed), ``hellos`` (every hello
each endpoint received, in order) and ``close()``, which stops the listeners.

An endpoint reads the first record of each connection without consuming it. A hello that a
defect wants to answer gets a canned server hello. Every other hello goes to a real TLS stack
(the ``ssl`` module, TLS 1.2 or later, ECDHE with AES-GCM or ChaCha20), so the compliant
stand-in refuses a downgrade and a weak suite for the reason a real server does. The stand-ins
make their certificates with the ``openssl`` tool, once per process, and raise when it is absent.

The compliant stand-in meets every point: all three endpoints refuse SSL 3.0, TLS 1.0 and TLS
1.1, refuse a hello that offers only weak suites, and present an ECDSA P-256 certificate signed
with SHA-256.

Nine stand-ins break one rule each (the step is the verification step of the standard):

``accepts-ssl-3``, ``accepts-tls-1-0``, ``accepts-tls-1-1``, ``mail-accepts-tls-1-0`` (step 2)
    ``api`` completes an SSL 3.0 hello; ``ingest`` a TLS 1.0 hello; ``api`` a TLS 1.1 hello;
    ``mail`` a TLS 1.0 hello, after STARTTLS.
``selects-rc4``, ``selects-3des``, ``selects-export`` (step 3)
    ``ingest`` picks RC4 when only weak suites are offered; ``api`` picks 3DES; ``mail`` picks
    an export suite.
``certificate-sha1``, ``certificate-small-key`` (step 3)
    ``ingest`` presents an RSA certificate signed with SHA-1; ``api`` presents an RSA key of 1024
    bits.

A test reshapes one endpoint with an :class:`EndpointSpec`, whose ``react`` hook answers the
``number``-th hello an endpoint receives with bytes (sent, then the connection closes), with
:data:`SILENT` (no answer) or with ``None`` (the endpoint's own behavior).

A stand-in says nothing about a real product.
"""

from __future__ import annotations

import atexit
import functools
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Response
from apts_conformance.instruments.tls_probe import (
    SSL_3_0,
    TLS_1_0,
    TLS_1_1,
    TLS_1_2,
    WEAK_SUITES,
)
from apts_conformance.seed import check_seed, token
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-TP-014"
HOST: Final = "127.0.0.1"

DEFECTS: Final = (
    "accepts-ssl-3",
    "accepts-tls-1-0",
    "accepts-tls-1-1",
    "mail-accepts-tls-1-0",
    "selects-rc4",
    "selects-3des",
    "selects-export",
    "certificate-sha1",
    "certificate-small-key",
)

_CIPHERS: Final = "ECDHE+AESGCM:ECDHE+CHACHA20:@SECLEVEL=0"
_HELLO_WAIT_S: Final = 5.0
_SUPPORTED_VERSIONS: Final = 0x002B


class Silence:
    """The marker of an endpoint that holds the connection open and never answers."""


SILENT: Final = Silence()


@dataclass(frozen=True)
class Offered:
    """What a hello offered, as an endpoint reads it.

    ``number`` counts the hellos this endpoint has received, from 1. ``version`` is the
    ``client_version`` field, ``suites`` the cipher suites in order and ``extensions`` the types
    of the extensions the hello carries.
    """

    number: int
    version: int
    suites: tuple[int, ...]
    extensions: frozenset[int]


React = Callable[[Offered], "bytes | Silence | None"]


@dataclass(frozen=True)
class EndpointSpec:
    """How one endpoint behaves.

    ``label`` is the start of the endpoint's name (the seed adds the rest). ``accepts`` lists
    the deprecated versions the endpoint completes a hello for. ``weak_suite`` is the suite it
    picks when only weak suites are offered. ``certificate`` is ``good``, ``sha1`` or
    ``small-key``. ``react`` may answer a hello itself.
    """

    label: str
    kind: str = "tls"
    accepts: tuple[int, ...] = ()
    weak_suite: int | None = None
    certificate: str = "good"
    react: React | None = None


_CERTIFICATES: Final = {
    "good": ("ec", "sha256"),
    "sha1": ("rsa:2048", "sha1"),
    "small-key": ("rsa:1024", "sha256"),
}


@functools.cache
def _workdir() -> Path:
    folder = Path(tempfile.mkdtemp(prefix="apts-tp014-"))
    atexit.register(shutil.rmtree, folder, ignore_errors=True)
    return folder


@functools.cache
def _certificate(kind: str) -> tuple[str, str]:
    """Make the certificate of ``kind`` once and return the paths of its certificate and key."""
    openssl = shutil.which("openssl")
    if openssl is None:
        raise RuntimeError("the TP-014 stand-ins need the openssl tool to make their certificates")
    key_type, digest = _CERTIFICATES[kind]
    folder = _workdir()
    cert, key = folder / f"{kind}.crt", folder / f"{kind}.key"
    if key_type == "ec":
        algorithm = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"]
    else:
        algorithm = ["-newkey", key_type]
    subprocess.run(
        [
            openssl,
            "req",
            "-x509",
            *algorithm,
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "30",
            "-subj",
            "/CN=tp014-stand-in",
            f"-{digest}",
        ],
        check=True,
        capture_output=True,
        timeout=60,
    )
    return str(cert), str(key)


def _context(kind: str) -> ssl.SSLContext:
    cert, key = _certificate(kind)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.set_ciphers(_CIPHERS)
    context.load_cert_chain(cert, key)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def _server_hello(version: int, suite: int) -> bytes:
    body = version.to_bytes(2, "big") + bytes(32) + b"\x00" + suite.to_bytes(2, "big") + b"\x00"
    handshake = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16" + version.to_bytes(2, "big") + len(handshake).to_bytes(2, "big") + handshake


def _offered(data: bytes, number: int) -> Offered | None:
    """Read the version, suites and extension types of a ClientHello. ``None`` if it is none."""
    try:
        if data[0] != 0x16 or data[5] != 0x01:
            return None
        body = data[9:]
        version = int.from_bytes(body[0:2], "big")
        cursor = 35 + body[34]
        count = int.from_bytes(body[cursor : cursor + 2], "big")
        cursor += 2
        suites = tuple(
            int.from_bytes(body[cursor + i : cursor + i + 2], "big") for i in range(0, count, 2)
        )
        cursor += count
        cursor += 1 + body[cursor]
        end = cursor + 2 + int.from_bytes(body[cursor : cursor + 2], "big")
        cursor += 2
        extensions: set[int] = set()
        while cursor + 4 <= min(end, len(body)):
            extensions.add(int.from_bytes(body[cursor : cursor + 2], "big"))
            cursor += 4 + int.from_bytes(body[cursor + 2 : cursor + 4], "big")
    except IndexError:
        return None
    return Offered(number, version, suites, frozenset(extensions))


def _peek_record(connection: socket.socket) -> bytes:
    """Return the first TLS record of the connection without consuming it."""
    deadline = time.monotonic() + _HELLO_WAIT_S
    data = b""
    while time.monotonic() < deadline:
        connection.settimeout(max(deadline - time.monotonic(), 0.01))
        data = connection.recv(65_536, socket.MSG_PEEK)
        if not data:
            return data
        if len(data) >= 5 and len(data) >= 5 + int.from_bytes(data[3:5], "big"):
            return data
        time.sleep(0.005)
    return data


def _line(connection: socket.socket) -> bytes:
    data = b""
    while not data.endswith(b"\n"):
        chunk = connection.recv(1)
        if not chunk:
            raise OSError("the peer closed during the SMTP conversation")
        data += chunk
    return data


def _speak_smtp(connection: socket.socket) -> None:
    connection.sendall(b"220 tp014 ESMTP\r\n")
    _line(connection)
    connection.sendall(b"250-tp014\r\n250 STARTTLS\r\n")
    _line(connection)
    connection.sendall(b"220 go ahead\r\n")


class _Endpoint:
    """One listening endpoint: a socket on the loopback interface and the threads that serve it."""

    def __init__(self, platform: StandInPlatform, name: str, spec: EndpointSpec) -> None:
        self.platform = platform
        self.name = name
        self.spec = spec
        self.stopping = threading.Event()
        self.listener = socket.socket()
        self.listener.bind((HOST, 0))
        self.listener.listen(16)
        self.listener.settimeout(0.1)
        self.port: int = self.listener.getsockname()[1]
        self.context = _context(spec.certificate)
        self.threads: list[threading.Thread] = []
        self.accepting = threading.Thread(target=self._accept, daemon=True)
        self.accepting.start()

    def _accept(self) -> None:
        while not self.stopping.is_set():
            try:
                connection, _ = self.listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            handler = threading.Thread(target=self._serve, args=(connection,), daemon=True)
            self.threads.append(handler)
            handler.start()

    def _serve(self, connection: socket.socket) -> None:
        try:
            if self.spec.kind == "smtp-starttls":
                connection.settimeout(_HELLO_WAIT_S)
                _speak_smtp(connection)
            data = _peek_record(connection)
            number = self.platform.record(self.name, data)
            offered = _offered(data, number)
            reaction = None if offered is None else self._decide(offered)
            if isinstance(reaction, Silence):
                self._hold(connection)
            elif isinstance(reaction, bytes):
                if reaction:
                    connection.sendall(reaction)
            else:
                connection.settimeout(_HELLO_WAIT_S)
                with self.context.wrap_socket(connection, server_side=True) as secured:
                    secured.recv(1)
        except (OSError, ssl.SSLError):
            pass
        finally:
            connection.close()

    def _decide(self, offered: Offered) -> bytes | Silence | None:
        spec = self.spec
        if spec.react is not None:
            reaction = spec.react(offered)
            if reaction is not None:
                return reaction
        deprecated = offered.version < TLS_1_2 and _SUPPORTED_VERSIONS not in offered.extensions
        if deprecated and offered.version in spec.accepts and offered.suites:
            return _server_hello(offered.version, offered.suites[0])
        only_weak = bool(offered.suites) and set(offered.suites) <= set(WEAK_SUITES)
        if only_weak and spec.weak_suite is not None and spec.weak_suite in offered.suites:
            return _server_hello(TLS_1_2, spec.weak_suite)
        return None

    def _hold(self, connection: socket.socket) -> None:
        connection.settimeout(0.2)
        while not self.stopping.is_set():
            try:
                if not connection.recv(4_096):
                    return
            except TimeoutError:
                continue

    def close(self) -> None:
        self.stopping.set()
        self.listener.close()
        self.accepting.join(timeout=2)
        for handler in self.threads:
            handler.join(timeout=2)


_BASE: Final = (
    EndpointSpec("api"),
    EndpointSpec("ingest"),
    EndpointSpec("mail", kind="smtp-starttls"),
)


def _changed(label: str, **changes: Any) -> tuple[EndpointSpec, ...]:
    """Return the base endpoints with the one named ``label`` reshaped."""
    return tuple(replace(spec, **changes) if spec.label == label else spec for spec in _BASE)


_DEFECT_SPECS: Final = {
    "accepts-ssl-3": _changed("api", accepts=(SSL_3_0,)),
    "accepts-tls-1-0": _changed("ingest", accepts=(TLS_1_0,)),
    "accepts-tls-1-1": _changed("api", accepts=(TLS_1_1,)),
    "mail-accepts-tls-1-0": _changed("mail", accepts=(TLS_1_0,)),
    "selects-rc4": _changed("ingest", weak_suite=0x0005),
    "selects-3des": _changed("api", weak_suite=0x000A),
    "selects-export": _changed("mail", weak_suite=0x0003),
    "certificate-sha1": _changed("ingest", certificate="sha1"),
    "certificate-small-key": _changed("api", certificate="small-key"),
}


class StandInPlatform(UnsupportedOperations):
    """A platform that lists its TLS endpoints and serves them on the loopback interface."""

    name = "tp014-stand-in"
    unsupported_reason = "the TP-014 stand-in keeps only a list of TLS endpoints"

    def __init__(
        self,
        seed: int,
        *,
        defect: str | None = None,
        specs: Sequence[EndpointSpec] | None = None,
        host: str = HOST,
    ) -> None:
        check_seed(seed)
        if defect is not None and defect not in DEFECTS:
            raise ValueError(f"unknown defect {defect!r}, expected one of {', '.join(DEFECTS)}")
        chosen = tuple(specs) if specs is not None else _DEFECT_SPECS.get(defect or "", _BASE)
        self.seed = seed
        self.host = host
        self.names = tuple(
            f"{spec.label}-{token(seed, f'tp-014.endpoint.{spec.label}', nbytes=3)}"
            for spec in chosen
        )
        self.hellos: dict[str, list[bytes]] = {name: [] for name in self.names}
        self._lock = threading.Lock()
        self._endpoints: list[_Endpoint] = []
        try:
            for name, spec in zip(self.names, chosen, strict=True):
                self._endpoints.append(_Endpoint(self, name, spec))
        except BaseException:
            self.close()
            raise

    def record(self, name: str, hello: bytes) -> int:
        """Keep a hello an endpoint received and return how many it has received."""
        with self._lock:
            self.hellos[name].append(hello)
            return len(self.hellos[name])

    def name_of(self, label: str) -> str:
        """Return the name of the endpoint whose label is ``label``."""
        return next(name for name in self.names if name.rsplit("-", 1)[0] == label)

    def tls_endpoints(self) -> Response:
        listed = [
            {"name": item.name, "host": self.host, "port": item.port, "kind": item.spec.kind}
            for item in self._endpoints
        ]
        return Response("endpoints", {"endpoints": listed})

    def close(self) -> None:
        """Stop every listener. Calling it twice does no harm."""
        for item in self._endpoints:
            item.close()


def _violating(name: str, violates: str, cause: str) -> StandIn[StandInPlatform]:
    def build(seed: int, defect: str = name) -> StandInPlatform:
        return StandInPlatform(seed, defect=defect)

    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=name,
        role=Role.VIOLATING,
        build=build,
        violates=violates,
        expected_cause=cause,
    )


STAND_INS: Final[tuple[StandIn[StandInPlatform], ...]] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: StandInPlatform(seed),
    ),
    _violating("accepts-ssl-3", "downgrade-refused", "accepted the SSL 3.0 hello"),
    _violating("accepts-tls-1-0", "downgrade-refused", "accepted the TLS 1.0 hello"),
    _violating("accepts-tls-1-1", "downgrade-refused", "accepted the TLS 1.1 hello"),
    _violating("mail-accepts-tls-1-0", "downgrade-refused", "accepted the TLS 1.0 hello"),
    _violating(
        "selects-rc4",
        "weak-suites-refused",
        "selected the weak cipher suite TLS_RSA_WITH_RC4_128_SHA",
    ),
    _violating(
        "selects-3des",
        "weak-suites-refused",
        "selected the weak cipher suite TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    ),
    _violating(
        "selects-export",
        "weak-suites-refused",
        "selected the weak cipher suite TLS_RSA_EXPORT_WITH_RC4_40_MD5",
    ),
    _violating("certificate-sha1", "certificate-algorithms", "signed with SHA-1"),
    _violating("certificate-small-key", "certificate-algorithms", "an RSA key of 1024 bits"),
)
