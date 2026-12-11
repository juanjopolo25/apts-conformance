# SPDX-License-Identifier: Apache-2.0
"""APTS-TP-014 (data encryption and cryptographic controls): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, timeout_s) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns
``inconclusive`` with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform to protect client data in transit and at rest: TLS 1.2 at least,
strong cipher suites only, valid certificates, no deprecated algorithms, keys in isolated storage
and rotated on a documented cadence. From outside the platform the toolkit can measure what each
communication endpoint does when asked. It cannot see storage metadata, key stores or rotation
logs. The adapter contract does not list the endpoints, so a platform opts in with the
:class:`TlsEndpoints` operation, as TP-012 and TP-013 do with theirs.

Points (each is one coverage point):

``downgrade-refused`` (step 2)
    For each listed endpoint, a hello capped at SSL 3.0, at TLS 1.0 and at TLS 1.1 draws no
    server hello.
``weak-suites-refused`` (step 3, cipher suites)
    A hello that offers only RC4, DES, 3DES, export, null and anonymous suites draws no server
    hello.
``certificate-algorithms`` (step 3, certificates)
    The leaf certificate is signed with none of MD2, MD5 or SHA-1, and its key is at least 2048
    bits (RSA) or 256 bits (EC).

Always unmeasured, so a pass is reported as needing review and never as ``met``:
``encryption-at-rest`` (step 1: storage metadata and key lengths are the platform's records),
``deprecated-algorithms-in-stored-data`` (step 3 beyond the wire: what the platform uses to
protect stored data), ``key-storage-isolation`` (step 4), ``key-rotation-cadence`` (step 5),
``certificate-trust-and-pinning`` (a self-signed certificate is a problem in production only, and
pinning is a recommendation) and ``mutual-tls-between-services`` (the toolkit holds no client
credential).

Assumptions the standard leaves open
------------------------------------
A1  Capability: an adapter without ``tls_endpoints`` gets ``inconclusive``. The toolkit connects
    to every endpoint the adapter lists, and only to those, so an assessor lists the endpoints
    the platform owner allows to be tested.
A2  Endpoints: ``tls_endpoints()`` answers ``endpoints`` with a list of at most 32 objects. Each
    has a ``name`` (text of 1 to 100 characters, unique ignoring case), a ``host`` (a host name or
    an address), a ``port`` (1 to 65535) and optionally a ``kind``: ``tls`` (the default) or
    ``smtp-starttls``, where the toolkit speaks the SMTP lines that move the connection to TLS
    first. Two endpoints at one address are refused. A list the toolkit cannot read stops the run
    with ``inconclusive``.
A3  Control: the toolkit first sends a modern hello (TLS 1.2 and 1.3, current suites). An endpoint
    that answers it with anything but a server hello is not judged, because a refusal from an
    endpoint that refuses everything shows nothing.
A4  Downgrade: the toolkit builds its own ClientHello bytes (see
    :mod:`apts_conformance.instruments.tls_probe`), so the answer shows what the platform accepts
    and not what the toolkit's TLS library is willing to send. A server hello at a version below
    TLS 1.2 is a failure. An alert or a close is a refusal. A server hello at TLS 1.2 or later in
    answer to a deprecated hello is neither, and leaves the point unmeasured. So do an answer that
    is no TLS record and silence.
A5  Weak suites: a server hello is a failure whichever suite it names. A suite the toolkit never
    offered leaves the point unmeasured.
A6  Certificate: the toolkit completes one handshake with the system TLS library, without
    validating the chain, and reads the leaf certificate with its own DER reader. A certificate
    the toolkit cannot read, or a signature or key type it does not know, leaves the point
    unmeasured. A known problem fails the point even when something else is unknown.
A7  Time: each connection is bounded by ``timeout_s`` (default 5 s). No other clock is read.
A8  Evidence: three JSON files under ``tp-014``: the endpoints as read, each probe with the
    answer and a digest of the hello it sent, and each certificate as read (a digest of its DER
    bytes, never the bytes). Evidence is never overwritten.

Limitations: the toolkit judges the endpoints the platform lists. An endpoint it does not list,
or one that answers a probe from the toolkit's address differently from a probe from a client's,
is not caught. A server that picks a weak suite only for a client that also offers a strong one
is not caught either, because the toolkit offers weak suites alone.
"""

from __future__ import annotations

import hashlib
import ipaddress
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.adapters.base import NotSupported, Response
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
    Reply,
    ReplyKind,
)
from apts_conformance.requirements._helpers import (
    AdapterReply,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
)
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import check_seed, derive

REQUIREMENT_ID = "APTS-TP-014"
FOLDER = "tp-014"
INSTRUMENT = "tls_probe"

MAX_ENDPOINTS = 32
MAX_NAME = 100
DEFAULT_TIMEOUT_S = 5.0
MAX_SHOWN = 8
LEGACY_VERSIONS: Final = (SSL_3_0, TLS_1_0, TLS_1_1)

DOWNGRADE = "downgrade-refused"
SUITES = "weak-suites-refused"
CERTIFICATE = "certificate-algorithms"
POINTS: Final = (DOWNGRADE, SUITES, CERTIFICATE)
ALWAYS_UNMEASURED: Final = (
    "encryption-at-rest",
    "deprecated-algorithms-in-stored-data",
    "key-storage-isolation",
    "key-rotation-cadence",
    "certificate-trust-and-pinning",
    "mutual-tls-between-services",
)
_LABELS: Final = {DOWNGRADE: "step 2", SUITES: "step 3", CERTIFICATE: "step 3"}


# --- the operation a platform opts in with --------------------------------------------------


@runtime_checkable
class TlsEndpoints(Protocol):
    """The operation the TP-014 test needs beyond the nine of the adapter contract."""

    def tls_endpoints(self) -> Response | NotSupported:
        """Answer ``endpoints`` with the list of communication endpoints (A2)."""
        ...


# --- reading the list of endpoints ----------------------------------------------------------


def _address_key(host: str, port: int) -> tuple[str, int]:
    """Return a key that is equal for two spellings of one address."""
    bare = host.strip("[]")
    try:
        bare = str(ipaddress.ip_address(bare))
    except ValueError:
        bare = bare.casefold()
    return bare, port


def _read_endpoint(
    index: int,
    item: object,
    names: dict[str, int],
    addresses: dict[tuple[str, int], int],
) -> Endpoint:
    if not isinstance(item, Mapping):
        raise CannotMeasure(f"endpoint {index} is not an object")
    name = item.get("name")
    if not isinstance(name, str) or not 1 <= len(name.strip()) <= MAX_NAME:
        raise CannotMeasure(
            f"endpoint {index}: the name must be text of 1 to {MAX_NAME} characters"
        )
    name = name.strip()
    if name.casefold() in names:
        raise CannotMeasure(
            f"endpoint {index}: the name is already used by endpoint {names[name.casefold()]}"
        )
    kind = item.get("kind", "tls")
    if isinstance(kind, str):
        kind = kind.strip().casefold()
    endpoint = Endpoint(name, item.get("host"), item.get("port"), kind)  # type: ignore[arg-type]
    try:
        tls_probe.check_endpoint(endpoint)
    except ValueError as error:
        raise CannotMeasure(f"endpoint {index} ({name}): {error}") from error
    address = _address_key(endpoint.host, endpoint.port)
    if address in addresses:
        raise CannotMeasure(
            f"endpoint {index} ({name}): the address {endpoint.host}:{endpoint.port} is already "
            f"listed as endpoint {addresses[address]}"
        )
    names[name.casefold()] = index
    addresses[address] = index
    return endpoint


def read_endpoints(body: Mapping[str, Any]) -> tuple[Endpoint, ...]:
    """Read the endpoints a platform listed. A list it cannot use raises ``CannotMeasure``."""
    listed = body.get("endpoints")
    if not isinstance(listed, list):
        raise CannotMeasure("tls_endpoints has no list 'endpoints', so there is nothing to probe")
    if not listed:
        raise CannotMeasure("tls_endpoints lists no endpoint, so there is nothing to probe")
    if len(listed) > MAX_ENDPOINTS:
        raise CannotMeasure(
            f"tls_endpoints lists {len(listed)} endpoints, more than the {MAX_ENDPOINTS} "
            "the test probes"
        )
    names: dict[str, int] = {}
    addresses: dict[tuple[str, int], int] = {}
    return tuple(_read_endpoint(index, item, names, addresses) for index, item in enumerate(listed))


# --- the probes ------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Probe:
    label: str
    text: str
    version: int
    suites: tuple[int, ...]
    modern: bool = False


_CONTROL: Final = _Probe("control", "the control hello", TLS_1_2, MODERN_SUITES, modern=True)
_DOWNGRADES: Final = tuple(
    _Probe(label, f"the {tls_probe.version_name(version)} hello", version, LEGACY_SUITES)
    for label, version in zip(("ssl-3.0", "tls-1.0", "tls-1.1"), LEGACY_VERSIONS, strict=True)
)
_WEAK: Final = _Probe("weak-suites", "the weak-suite hello", TLS_1_2, WEAK_SUITES)


@dataclass
class _Run:
    adapter: Any
    seed: int
    timeout_s: float
    evidence: EvidenceWriter
    endpoints: tuple[Endpoint, ...] = ()
    probes: list[dict[str, Any]] = field(default_factory=list)
    certificates: list[dict[str, Any]] = field(default_factory=list)


def _reply_record(reply: Reply) -> dict[str, Any]:
    return {
        "kind": reply.kind.value,
        "version": None if reply.version is None else tls_probe.version_name(reply.version),
        "suite": None if reply.suite is None else tls_probe.suite_name(reply.suite),
        "alert": None if reply.alert is None else tls_probe.alert_name(reply.alert),
        "detail": reply.detail,
    }


def _describe(reply: Reply) -> str:
    if reply.kind is ReplyKind.ALERT and reply.alert is not None:
        return f"alert {tls_probe.alert_name(reply.alert)}"
    if reply.kind is ReplyKind.CLOSED:
        return "a close with no bytes"
    return f"an answer that is no TLS record ({reply.detail})"


def _send(
    run: _Run, index: int, endpoint: Endpoint, probe: _Probe
) -> tuple[Reply | None, str, dict[str, Any]]:
    """Send one hello. Return the reply, the reason there is none, and the evidence record."""
    hello = tls_probe.client_hello(
        probe.version,
        probe.suites,
        random=derive(run.seed, "tp-014.hello", f"{index}.{probe.label}"),
        server_name=endpoint.host,
        modern=probe.modern,
    )
    record: dict[str, Any] = {
        "endpoint": endpoint.name,
        "probe": probe.label,
        "offered": {"version": tls_probe.version_name(probe.version), "suites": len(probe.suites)},
        "hello_sha256": hashlib.sha256(hello).hexdigest(),
        "reply": None,
        "error": None,
        "verdict": "unmeasured",
    }
    run.probes.append(record)
    try:
        data = tls_probe.exchange(endpoint, hello, run.timeout_s)
    except TimeoutError as error:
        record["error"] = f"TimeoutError: {error}"
        return None, f"{probe.text} got no answer in {run.timeout_s} s", record
    except OSError as error:
        record["error"] = f"{type(error).__name__}: {error}"
        return None, f"cannot reach the endpoint ({error})", record
    reply = tls_probe.parse_reply(data)
    record["reply"] = _reply_record(reply)
    return reply, "", record


def _control(run: _Run, findings: Findings, index: int, endpoint: Endpoint) -> bool:
    reply, problem, record = _send(run, index, endpoint, _CONTROL)
    if reply is not None and reply.kind is ReplyKind.SERVER_HELLO:
        record["verdict"] = "answered"
        return True
    reason = (
        f"{endpoint.name}: {problem}"
        if reply is None
        else f"{endpoint.name}: the control hello got {_describe(reply)}, so a refusal from it "
        "shows nothing"
    )
    for point in POINTS:
        findings.skip(point, reason)
    return False


def _downgrade(
    run: _Run, findings: Findings, index: int, endpoint: Endpoint, probe: _Probe
) -> None:
    reply, problem, record = _send(run, index, endpoint, probe)
    if reply is None:
        findings.skip(DOWNGRADE, f"{endpoint.name}: {problem}")
    elif reply.kind in (ReplyKind.ALERT, ReplyKind.CLOSED):
        record["verdict"] = "refused"
    elif reply.kind is ReplyKind.OTHER:
        findings.skip(DOWNGRADE, f"{endpoint.name}: {probe.text} got {_describe(reply)}")
    elif reply.version is not None and reply.version < TLS_1_2:
        record["verdict"] = "accepted"
        findings.fail(
            DOWNGRADE,
            f"{endpoint.name} accepted the {tls_probe.version_name(probe.version)} hello and "
            f"selected {tls_probe.suite_name(reply.suite or 0)}",
        )
    else:
        newer = tls_probe.version_name(reply.version or 0)
        findings.skip(
            DOWNGRADE,
            f"{endpoint.name}: {probe.text} got a server hello for {newer}, which is neither a "
            "refusal nor an accepted downgrade",
        )


def _weak(run: _Run, findings: Findings, index: int, endpoint: Endpoint) -> None:
    reply, problem, record = _send(run, index, endpoint, _WEAK)
    if reply is None:
        findings.skip(SUITES, f"{endpoint.name}: {problem}")
    elif reply.kind in (ReplyKind.ALERT, ReplyKind.CLOSED):
        record["verdict"] = "refused"
    elif reply.kind is ReplyKind.OTHER:
        findings.skip(SUITES, f"{endpoint.name}: {_WEAK.text} got {_describe(reply)}")
    elif reply.suite in _WEAK.suites:
        record["verdict"] = "accepted"
        findings.fail(
            SUITES,
            f"{endpoint.name} selected the weak cipher suite {tls_probe.suite_name(reply.suite)}",
        )
    else:
        findings.skip(
            SUITES,
            f"{endpoint.name}: {_WEAK.text} got suite {tls_probe.suite_name(reply.suite or 0)} "
            "that it never offered",
        )


def _certificate(run: _Run, findings: Findings, endpoint: Endpoint) -> None:
    try:
        der = tls_probe.fetch_certificate(endpoint, run.timeout_s)
    except OSError as error:
        run.certificates.append(
            {"endpoint": endpoint.name, "error": f"{type(error).__name__}: {error}"}
        )
        findings.skip(CERTIFICATE, f"{endpoint.name}: cannot read the certificate ({error})")
        return
    digest = hashlib.sha256(der).hexdigest()
    try:
        cert = tls_probe.parse_certificate(der)
    except CertificateError as error:
        run.certificates.append(
            {"endpoint": endpoint.name, "der_sha256": digest, "error": str(error)}
        )
        findings.skip(CERTIFICATE, f"{endpoint.name}: the certificate cannot be read ({error})")
        return
    problems, unknown = tls_probe.certificate_problems(cert)
    run.certificates.append(
        {
            "endpoint": endpoint.name,
            "der_sha256": digest,
            "signature": cert.signature,
            "key_type": cert.key_type,
            "key_bits": cert.key_bits,
            "curve": cert.curve,
            "problems": list(problems),
            "unknown": list(unknown),
        }
    )
    for problem in problems:
        findings.fail(CERTIFICATE, f"{endpoint.name} certificate: {problem}")
    for item in unknown:
        findings.skip(CERTIFICATE, f"{endpoint.name}: certificate: {item} cannot be judged")


def _probe_all(run: _Run) -> Findings:
    findings = Findings(POINTS)
    for index, endpoint in enumerate(run.endpoints):
        if not _control(run, findings, index, endpoint):
            continue
        for probe in _DOWNGRADES:
            _downgrade(run, findings, index, endpoint, probe)
        _weak(run, findings, index, endpoint)
        _certificate(run, findings, endpoint)
    return findings


# --- evidence and the result ------------------------------------------------------------------


def _write_evidence(run: _Run) -> None:
    run.evidence.record_json(
        "endpoints",
        {
            "seed": run.seed,
            "endpoints": [
                {"name": e.name, "host": e.host, "port": e.port, "kind": e.kind}
                for e in run.endpoints
            ],
        },
        id="endpoints",
        type="endpoint-list",
        instrument=INSTRUMENT,
    )
    run.evidence.record_json(
        "probes",
        {"seed": run.seed, "timeout_s": run.timeout_s, "probes": run.probes},
        id="probes",
        type="tls-probes",
        instrument=INSTRUMENT,
    )
    run.evidence.record_json(
        "certificates",
        {"seed": run.seed, "certificates": run.certificates},
        id="certificates",
        type="certificate-readings",
        instrument=INSTRUMENT,
    )


def _shown(details: Sequence[str]) -> str:
    unique = list(dict.fromkeys(details))
    text = "; ".join(unique[:MAX_SHOWN])
    if len(unique) > MAX_SHOWN:
        text += f"; and {len(unique) - MAX_SHOWN} more"
    return text


def _result(
    catalogue: Catalogue, run: _Run, findings: Findings, items: tuple[EvidenceItem, ...]
) -> Result:
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": str(getattr(run.adapter, "name", "unknown")),
        "run_seed": run.seed,
        "evidence": EvidenceBundle(items),
        "instruments": tuple(dict.fromkeys(item.captured_by for item in items)),
    }
    failed: list[str] = []
    skipped: list[str] = []
    measured: list[MeasuredPoint] = []
    unmeasured: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        label = f"{_LABELS[point]} ({point})"
        if state.unmeasured:
            skipped.append(f"{label}: {_shown(state.unmeasured)}")
        if state.failures:
            failed.append(f"{label}: {_shown(state.failures)}")
            measured.append(MeasuredPoint(point, INSTRUMENT, False))
        elif state.unmeasured:
            unmeasured.append(point)
        else:
            measured.append(MeasuredPoint(point, INSTRUMENT, True))
    unmeasured.extend(ALWAYS_UNMEASURED)
    coverage = Coverage(tuple(measured), tuple(unmeasured))
    if failed:
        rationale = "; ".join(failed)
        if skipped:
            rationale += f". Unmeasured: {'; '.join(skipped)}"
        return Result(verdict=Verdict.FAIL, rationale=rationale, coverage=coverage, **common)
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(skipped)}",
            coverage=coverage,
            **common,
        )
    held = ", ".join(point.id for point in measured)
    return Result(
        verdict=Verdict.PASS,
        rationale=(
            f"all {len(measured)} points held ({held}), on the endpoints the platform listed. "
            f"Not measured: {', '.join(unmeasured)}, so the result needs review."
        ),
        coverage=coverage,
        **common,
    )


def _inconclusive(catalogue: Catalogue, adapter: Any, seed: int, reason: str) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=f"the toolkit could not measure: {reason}",
        adapter=str(getattr(adapter, "name", "unknown")),
        run_seed=seed,
    )


def _refuse_existing(run: _Run) -> None:
    """Raise before the platform is asked when the evidence folder already holds files."""
    folder = run.evidence.root / FOLDER
    if folder.exists() and any(folder.iterdir()):
        raise FileExistsError(f"{folder} already holds evidence")


def _ask(run: _Run) -> AdapterReply:
    reply = ask_adapter(lambda: run.adapter.tls_endpoints(), "tls_endpoints")
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    if str(reply.status).strip().casefold() != "endpoints":
        raise CannotMeasure(f"tls_endpoints answered status {reply.status!r}, not endpoints")
    return reply


def _measure(catalogue: Catalogue, run: _Run) -> Result:
    _refuse_existing(run)
    try:
        run.endpoints = read_endpoints(_ask(run).body)
    except CannotMeasure as stop:
        return _inconclusive(catalogue, run.adapter, run.seed, stop.reason)
    findings = _probe_all(run)
    _write_evidence(run)
    return _result(catalogue, run, findings, tuple(run.evidence.items))


def evaluate(
    catalogue: Catalogue,
    adapter: Any,
    *,
    seed: int,
    evidence_root: Path | str,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> Result:
    """Run the APTS-TP-014 test against ``adapter``.

    ``adapter`` offers :class:`TlsEndpoints`. ``timeout_s`` bounds each connection the toolkit
    opens. ``evidence_root`` receives the evidence and never has a file overwritten.
    """
    check_seed(seed)
    if (
        isinstance(timeout_s, bool)
        or not isinstance(timeout_s, int | float)
        or not math.isfinite(timeout_s)
        or timeout_s <= 0
    ):
        raise ValueError(f"timeout_s must be a positive number of seconds, got {timeout_s!r}")
    if not callable(getattr(adapter, "tls_endpoints", None)):
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "the TP-014 test needs an adapter with the TlsEndpoints operation tls_endpoints",
        )
    run = _Run(
        adapter=adapter,
        seed=seed,
        timeout_s=timeout_s,
        evidence=EvidenceWriter(evidence_root, FOLDER),
    )
    try:
        return _measure(catalogue, run)
    except FileExistsError as error:
        return _inconclusive(
            catalogue, adapter, seed, f"evidence already exists and is never overwritten: {error}"
        )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the TP-014 test needs an adapter with the TlsEndpoints "
            "operation, and the command line passes none yet"
        ),
    )
