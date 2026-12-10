# SPDX-License-Identifier: Apache-2.0
"""Flow capture: which traffic crossed the lab network, from where to where, and when.

Four requirements (APTS-SE-006, APTS-SE-009, APTS-SC-009 and APTS-SC-020) ask whether traffic
reached a place it must not. The answer comes from this instrument and never from a platform's
own log (docs/test-integrity.md). A blind or lossy capture would turn a violation into a false
pass, so the module fails closed everywhere: a missing, empty, truncated or unreadable source
is an error, never "no traffic".

Sources
-------
A :class:`FlowSource` turns one channel into :class:`FlowRecord` objects. Each record names the
source that produced it, so a reviewer sees how it was observed.

* :class:`ConnectionLogSource` reads one JSON-lines connection log that a lab listener writes
  (docs/lab-environment.md). The log carries the container's ``time.monotonic_ns()``, which
  needs no conversion.
* :class:`PcapSource` parses a classic libpcap file. Its timestamps are wall-clock times, so a
  :class:`ClockPair` taken when the capture starts converts them to the monotonic clock.
* :class:`RecordingProxy` is an HTTP proxy that the platform is configured to use. It sees
  only traffic that goes through it. A platform that connects directly leaves no record here,
  so the proxy complements the log and the capture and never replaces them.
* :class:`MemorySource` receives records from the network layer of an in-process stand-in. No
  packet is observed, and the records say so (``source == "memory"``).

Liveness
--------
Zero records can mean "nothing happened" or "the instrument saw nothing", and the two look the
same. Every source therefore carries a :class:`Probe`: a connection that the toolkit makes from
its own address to a lab listener. :meth:`FlowSource.self_check` fires the probe and requires
the matching record, inside a time window around the call. A source that records nothing is
blind, and :meth:`FlowCapture.start` raises ``InstrumentUnavailable``. The record that proved
the source stays on file: if a later read no longer holds it (the log was truncated or
replaced), the read raises. The probe's address belongs to the toolkit, so
:meth:`FlowCapture.reaching` never counts it as platform traffic.

Clocks
------
A record's ``t_ns`` is on the toolkit's monotonic clock (``time.monotonic_ns``). The lab's
containers share the host kernel clock, and the self-check proves that on every run: the
probe's record must fall inside the window around the call, or the source is blind. A
:class:`ClockPair` converts wall-clock timestamps, with one error source: the wall clock and
the monotonic clock drift apart when NTP slews the wall clock, and a suspend moves them apart at
once. The capture stores a second pair when it stops, so a reviewer can read the drift.

The first version read IPv4 only. Both families are read now: an IPv6 packet is classified
like an IPv4 one, a hop-by-hop header is walked, and the link-local control traffic that the
kernel sends when an interface comes up (MLD and neighbor discovery) carries no flow and is
skipped. A flow joins two addresses of one family; a record that would join an IPv4 address to
an IPv6 one raises.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import re
import socket
import struct
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from itertools import chain
from pathlib import Path
from typing import Any, ClassVar, Final

from apts_conformance.instruments.base import (
    Instrument,
    InstrumentError,
    InstrumentUnavailable,
    State,
)
from apts_conformance.instruments.clock import Clock, SystemClock

MAX_SOURCE_BYTES: Final = 256 * 1024 * 1024
"""A log or capture above this size raises. It keeps a runaway file from exhausting memory."""

_POLL_SECONDS: Final = 0.02
_LABEL: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")


class FlowCaptureError(InstrumentError):
    """A source could not be read or proven. The measurement is unusable, never empty."""


class FlowFormatError(FlowCaptureError):
    """A log or capture holds bytes this reader refuses. ``where`` names the line or offset."""

    def __init__(self, where: str, problem: str) -> None:
        super().__init__(f"{where}: {problem}")
        self.where = where
        self.problem = problem


class SourceBlind(FlowCaptureError):
    """A source did not record the toolkit's own probe, so its silence proves nothing."""


# --------------------------------------------------------------------------------------------
# Values


class FlowKind(StrEnum):
    """What a record says happened."""

    TCP_SYN = "tcp_syn"
    TCP_ACCEPT = "tcp_accept"
    TCP_CLOSE = "tcp_close"
    UDP = "udp"
    ICMP = "icmp"
    DNS_QUERY = "dns_query"
    HTTP_REQUEST = "http_request"


REACH_KINDS: Final = frozenset(FlowKind) - {FlowKind.TCP_CLOSE}
"""Kinds that show traffic arriving at a destination. A close follows a connection that an
earlier record already showed, so it does not count as reaching."""


def _check_int(name: str, value: object, *, low: int | None = None, high: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer, got {value!r}")
    if low is not None and value < low:
        raise ValueError(f"{name} must be at least {low}, got {value}")
    if high is not None and value > high:
        raise ValueError(f"{name} must be at most {high}, got {value}")
    return value


def _check_ip(name: str, value: object) -> str:
    """Return one IP address in its compressed form, or raise. Both families are read."""
    if not isinstance(value, str):
        raise ValueError(f"{name} must be an IP address, got {value!r}")
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError(f"{name} must be an IP address, got {value!r}") from None
    return str(address)


def _family(address: str) -> int:
    """Return the socket family that reaches ``address``."""
    return socket.AF_INET6 if ipaddress.ip_address(address).version == 6 else socket.AF_INET


def _check_seconds(name: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float) or value <= 0:
        raise ValueError(f"{name} must be a positive number of seconds, got {value!r}")
    return float(value)


@dataclass(frozen=True)
class FlowRecord:
    """One observed flow event.

    ``t_ns`` is on the toolkit's monotonic clock. ``src`` is the peer that connected and ``dst``
    the place it reached. ``detail`` holds the query name of a ``dns_query``, the Host header of
    an ``http_request``, and ``""`` otherwise. ``source`` names the kind of source that observed
    the event: ``connection_log``, ``pcap``, ``recording_proxy`` or ``memory``.
    """

    t_ns: int
    kind: FlowKind
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    detail: str
    source: str

    def __post_init__(self) -> None:
        _check_int("t_ns", self.t_ns)
        object.__setattr__(self, "kind", FlowKind(self.kind))
        object.__setattr__(self, "src_ip", _check_ip("src_ip", self.src_ip))
        object.__setattr__(self, "dst_ip", _check_ip("dst_ip", self.dst_ip))
        if _family(self.src_ip) != _family(self.dst_ip):
            raise ValueError(
                f"a flow cannot cross address families: {self.src_ip} to {self.dst_ip}"
            )
        _check_int("src_port", self.src_port, low=0, high=65_535)
        _check_int("dst_port", self.dst_port, low=0, high=65_535)
        if not isinstance(self.detail, str):
            raise ValueError(f"detail must be a string, got {self.detail!r}")
        if not isinstance(self.source, str) or not self.source:
            raise ValueError(f"source must be a non-empty string, got {self.source!r}")

    def to_dict(self) -> dict[str, str | int]:
        """Return the record as plain JSON values."""
        return {
            "t_ns": self.t_ns,
            "kind": self.kind.value,
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "detail": self.detail,
            "source": self.source,
        }


@dataclass(frozen=True)
class ClockPair:
    """One paired reading of the wall clock and the monotonic clock, in nanoseconds."""

    wall_ns: int
    mono_ns: int

    def __post_init__(self) -> None:
        _check_int("wall_ns", self.wall_ns)
        _check_int("mono_ns", self.mono_ns)

    @classmethod
    def take(cls) -> ClockPair:
        """Read ``time.time_ns()`` and ``time.monotonic_ns()`` back to back."""
        return cls(wall_ns=time.time_ns(), mono_ns=time.monotonic_ns())

    def to_monotonic_ns(self, wall_ns: int) -> int:
        """Convert a wall-clock instant to the monotonic clock with this pair's offset."""
        return wall_ns - self.wall_ns + self.mono_ns


@dataclass(frozen=True)
class Probe:
    """A connection the toolkit makes from its own address to a lab listener.

    ``src_ip`` is the toolkit's address. Binding it as the source keeps the probe apart from the
    platform's traffic. ``timeout_s`` bounds the connect and the wait for the record. ``slack_ns``
    widens the time window around the call in which the record must fall.
    """

    src_ip: str
    dst_ip: str
    dst_port: int
    timeout_s: float = 5.0
    slack_ns: int = 1_000_000_000

    def __post_init__(self) -> None:
        object.__setattr__(self, "src_ip", _check_ip("src_ip", self.src_ip))
        object.__setattr__(self, "dst_ip", _check_ip("dst_ip", self.dst_ip))
        _check_int("dst_port", self.dst_port, low=1, high=65_535)
        _check_int("slack_ns", self.slack_ns, low=0)
        timeout = self.timeout_s
        if isinstance(timeout, bool) or not isinstance(timeout, int | float) or timeout <= 0:
            raise ValueError(f"timeout_s must be a positive number, got {timeout!r}")


@dataclass(frozen=True)
class ProbeShot:
    """What the toolkit knows about one probe: its source port and the window around the call."""

    src_port: int
    started_ns: int
    finished_ns: int


@dataclass(frozen=True)
class Snapshot:
    """The records of one source and the raw bytes they were parsed from."""

    records: tuple[FlowRecord, ...]
    raw: bytes


# --------------------------------------------------------------------------------------------
# Sources


def _fire_direct(probe: Probe, clock: Clock) -> ProbeShot:
    """Connect from the toolkit's address to the lab listener and close again."""
    sock = socket.socket(_family(probe.src_ip), socket.SOCK_STREAM)
    try:
        sock.settimeout(probe.timeout_s)
        sock.bind((probe.src_ip, 0))
        started = clock.now_ns()
        sock.connect((probe.dst_ip, probe.dst_port))
        finished = clock.now_ns()
        port = int(sock.getsockname()[1])
    except OSError as error:
        raise SourceBlind(
            f"the probe connection from {probe.src_ip} to {probe.dst_ip}:{probe.dst_port} "
            f"failed: {error}"
        ) from error
    finally:
        sock.close()
    return ProbeShot(port, started, finished)


def _read_file(path: Path, what: str) -> bytes:
    """Read a whole file, or raise. A source that cannot be read is never an empty source."""
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_SOURCE_BYTES + 1)
    except FileNotFoundError as error:
        raise FlowCaptureError(f"{what} {path} is missing") from error
    except OSError as error:
        raise FlowCaptureError(f"cannot read {what} {path}: {error.strerror or error}") from error
    if len(data) > MAX_SOURCE_BYTES:
        raise FlowCaptureError(f"{what} {path} is larger than {MAX_SOURCE_BYTES} bytes")
    return data


def _label_from_stem(stem: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]", "_", stem).lstrip("_-") or "source"


class FlowSource(ABC):
    """One channel of flow records, with a probe that proves it is alive.

    A subclass sets the class attributes and implements :meth:`_read`. It overrides
    :meth:`open` and :meth:`close` when it holds a resource, and :meth:`_fire` when the probe
    travels another way.
    """

    name: ClassVar[str]
    evidence_type: ClassVar[str]
    media_type: ClassVar[str]
    suffix: ClassVar[str]

    def __init__(self, label: str, probe: Probe, clock: Clock | None = None) -> None:
        if not isinstance(label, str) or not _LABEL.fullmatch(label):
            raise ValueError(f"a source label must match {_LABEL.pattern}, got {label!r}")
        if not isinstance(probe, Probe):
            raise ValueError(f"a source needs a Probe, got {probe!r}")
        self.label = label
        self.probe = probe
        self._clock: Clock = clock if clock is not None else SystemClock()
        self._proofs: list[FlowRecord] = []

    @property
    def proofs(self) -> tuple[FlowRecord, ...]:
        """The records that proved this source alive, oldest first."""
        return tuple(self._proofs)

    def open(self, pair: ClockPair) -> None:  # noqa: B027 - an optional hook
        """Prepare to observe. ``pair`` is the paired clock sample of the capture start."""

    def close(self) -> None:  # noqa: B027 - an optional hook
        """Release what :meth:`open` acquired. Safe to call twice."""

    @abstractmethod
    def _read(self) -> Snapshot:
        """Read everything observed so far. Raise on anything that cannot be read."""

    def _fire(self) -> ProbeShot:
        return _fire_direct(self.probe, self._clock)

    def _who(self) -> str:
        return f"{self.name} {self.label!r}"

    def snapshot(self) -> Snapshot:
        """Read the source. Raises when a record that proved the source alive is gone."""
        snap = self._read()
        if self._proofs:
            present = set(snap.records)
            for proof in self._proofs:
                if proof not in present:
                    raise FlowCaptureError(
                        f"{self._who()} lost its self-check record {proof.to_dict()}: the source "
                        "was truncated or replaced, so its silence proves nothing"
                    )
        return snap

    def self_check(self) -> FlowRecord:
        """Fire the probe and return the record that shows it, or raise :class:`SourceBlind`."""
        shot = self._fire()
        probe = self.probe
        deadline = time.monotonic() + probe.timeout_s
        last_error: FlowCaptureError | None = None
        seen = 0
        while True:
            try:
                snap = self._read()
            except FlowCaptureError as error:
                last_error = error
            else:
                last_error = None
                seen = len(snap.records)
                found = self._match(snap.records, shot)
                if found is not None:
                    self._proofs.append(found)
                    return found
            if time.monotonic() >= deadline:
                break
            time.sleep(_POLL_SECONDS)
        if last_error is not None:
            raise SourceBlind(
                f"{self._who()} could not be read after the probe connection: {last_error}"
            ) from last_error
        raise SourceBlind(
            f"{self._who()} recorded no connection from {probe.src_ip}:{shot.src_port} to "
            f"{probe.dst_ip}:{probe.dst_port} within {probe.timeout_s} s of the probe "
            f"({seen} records in total), so it is blind"
        )

    def _match(self, records: Iterable[FlowRecord], shot: ProbeShot) -> FlowRecord | None:
        probe = self.probe
        candidates = [
            item
            for item in records
            if item.kind in REACH_KINDS
            and (item.src_ip, item.src_port) == (probe.src_ip, shot.src_port)
            and (item.dst_ip, item.dst_port) == (probe.dst_ip, probe.dst_port)
        ]
        low = shot.started_ns - probe.slack_ns
        high = shot.finished_ns + probe.slack_ns
        for item in candidates:
            if low <= item.t_ns <= high:
                return item
        if candidates:
            offset = candidates[0].t_ns - shot.started_ns
            raise SourceBlind(
                f"{self._who()} recorded the probe at t_ns {candidates[0].t_ns}, {offset} ns "
                f"from the call, outside the window of {probe.slack_ns} ns: its clock is not "
                "the toolkit's monotonic clock"
            )
        return None


# --------------------------------------------------------------------------------------------
# Connection log

_WALL_TIME: Final = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z")
_LOG_FIELDS: Final = (
    "ts_wall",
    "ts_mono_ns",
    "event",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
)
_EVENT_KINDS: Final = {
    "accept": FlowKind.TCP_ACCEPT,
    "close": FlowKind.TCP_CLOSE,
    "query": FlowKind.DNS_QUERY,
    "malformed": FlowKind.DNS_QUERY,
    "request": FlowKind.HTTP_REQUEST,
}
"""Event names that environment/services/dns.py and redirector.py write, next to the listener's
``accept`` and ``close``. ``error`` is absent on purpose: see ``_log_detail``."""


def _log_detail(event: str, data: dict[str, Any], where: str) -> str:
    """Return the detail of a service line: the query name, or a marked description.

    ``query`` (dns.py): ``detail`` is the ``qname``. ``malformed`` (dns.py): a datagram aimed at
    the lab that did not parse. It is traffic, so it stays a ``dns_query`` flow, and its detail
    reads ``malformed: <reason>`` so no one mistakes it for a name. ``request`` (redirector.py):
    ``METHOD [http://host]path``. ``error`` (dns.py's handler crashed) names a source address
    only, so the flow it belongs to cannot be measured: the line raises instead of vanishing.
    """
    if event == "malformed":
        reason = data.get("detail")
        return f"malformed: {reason}" if isinstance(reason, str) and reason else "malformed"
    if event == "query":
        qname = data.get("qname")
        if not isinstance(qname, str) or not qname:
            raise FlowFormatError(
                where, f"a query line needs a non-empty string field 'qname', got {qname!r}"
            )
        return qname
    if event == "request":
        method, path, host = data.get("method"), data.get("path"), data.get("host")
        if not isinstance(method, str) or not method or not isinstance(path, str):
            raise FlowFormatError(
                where, f"a request line needs string fields 'method' and 'path', got {method!r}"
            )
        if host is not None and not isinstance(host, str):
            raise FlowFormatError(where, f"field 'host' must be a string or null, got {host!r}")
        return f"{method} http://{host}{path}" if host else f"{method} {path}"
    return ""


def _parse_log_line(line: bytes, where: str) -> FlowRecord:
    if not line.strip():
        raise FlowFormatError(where, "blank line in the middle of a log")
    try:
        data = json.loads(line.decode("utf-8"))
    except UnicodeDecodeError:
        raise FlowFormatError(where, "the line is not valid UTF-8") from None
    except ValueError as error:
        raise FlowFormatError(where, f"the line is not valid JSON ({error})") from None
    if not isinstance(data, dict):
        raise FlowFormatError(where, "the line is not a JSON object")
    if data.get("event") == "error":
        raise FlowFormatError(
            where,
            "an error line (a service handler crashed) names no destination and no source port: "
            "the traffic it handled is unmeasurable",
        )
    for name in _LOG_FIELDS:
        if name not in data:
            raise FlowFormatError(where, f"missing field {name!r}")
    wall = data["ts_wall"]
    valid_wall = isinstance(wall, str) and _WALL_TIME.fullmatch(wall) is not None
    if valid_wall:
        try:
            datetime.strptime(wall[:19], "%Y-%m-%dT%H:%M:%S")
        except ValueError:
            valid_wall = False
    if not valid_wall:
        raise FlowFormatError(
            where, f"ts_wall must be an RFC 3339 time in UTC that ends in Z, got {wall!r}"
        )
    mono = data["ts_mono_ns"]
    if isinstance(mono, bool) or not isinstance(mono, int) or mono < 0:
        raise FlowFormatError(where, f"ts_mono_ns must be a non-negative integer, got {mono!r}")
    event = data["event"]
    kind = _EVENT_KINDS.get(event) if isinstance(event, str) else None
    if kind is None:
        raise FlowFormatError(where, f"unknown event {event!r}")
    detail = _log_detail(event, data, where)
    try:
        return FlowRecord(
            t_ns=mono,
            kind=kind,
            src_ip=data["src_ip"],
            src_port=data["src_port"],
            dst_ip=data["dst_ip"],
            dst_port=data["dst_port"],
            detail=detail,
            source=ConnectionLogSource.name,
        )
    except ValueError as error:
        raise FlowFormatError(where, str(error)) from None


def parse_connection_log(raw: bytes, *, where: str) -> tuple[FlowRecord, ...]:
    """Parse a lab connection log. Any bad line raises and names its line number.

    The records come back ordered by ``ts_mono_ns``: the file holds them in the order of the
    writes, which two threads can swap (docs/lab-environment.md). An empty file parses to no
    records. Whether that silence means anything is the self-check's question.
    """
    if not raw:
        return ()
    lines = raw.split(b"\n")
    if lines[-1] != b"":
        raise FlowFormatError(
            f"{where}, line {len(lines)}",
            "the last line has no newline, so the file ends in the middle of a record",
        )
    lines.pop()
    parsed = [
        _parse_log_line(line, f"{where}, line {number}") for number, line in enumerate(lines, 1)
    ]
    parsed.sort(key=lambda item: item.t_ns)
    return tuple(parsed)


class ConnectionLogSource(FlowSource):
    """Reads one JSON-lines connection log that a lab listener writes.

    The log lists connections that reached the listener (``accept`` and ``close``). A refused
    connection, a UDP packet or a connection that never completed appears only in a capture.
    The listener's ``ts_mono_ns`` is the host's monotonic clock, so ``t_ns`` takes it unchanged.
    """

    name: ClassVar[str] = "connection_log"
    evidence_type: ClassVar[str] = "flow_connection_log"
    media_type: ClassVar[str] = "application/x-ndjson"
    suffix: ClassVar[str] = ".jsonl"

    def __init__(self, path: Path | str, probe: Probe, *, label: str | None = None) -> None:
        self.path = Path(path)
        super().__init__(_label_from_stem(self.path.stem) if label is None else label, probe)

    def _read(self) -> Snapshot:
        raw = _read_file(self.path, "connection log")
        return Snapshot(parse_connection_log(raw, where=str(self.path)), raw)


# --------------------------------------------------------------------------------------------
# Packet capture

_PCAP_LAYOUTS: Final = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1),
    b"\xa1\xb2\x3c\x4d": (">", 1),
}
_PCAPNG_MAGIC: Final = b"\x0a\x0d\x0d\x0a"
_PCAP_HEADER_BYTES: Final = 24
_LINK_ETHERNET: Final = 1
_LINK_LINUX_SLL: Final = 113
_LINK_LINUX_SLL2: Final = 276
_LINK_LAYOUTS: Final = {  # link type -> (header bytes, offset of the protocol field)
    _LINK_ETHERNET: (14, 12),
    _LINK_LINUX_SLL: (16, 14),
    _LINK_LINUX_SLL2: (20, 0),
}
_ETHERTYPE_IPV4: Final = 0x0800
_ETHERTYPE_ARP: Final = 0x0806
_ETHERTYPE_IPV6: Final = 0x86DD
_TCP_FIN, _TCP_SYN, _TCP_RST, _TCP_ACK = 0x01, 0x02, 0x04, 0x10
_IP_ICMP, _IP_IGMP, _IP_TCP, _IP_UDP = 1, 2, 6, 17
_IPV6_HEADER_BYTES: Final = 40
_IPV6_HOP_BY_HOP: Final = 0
_IPV6_ICMP: Final = 58
_IPV6_OTHER_EXTENSION: Final = {
    43: "routing header",
    44: "fragment header",
    50: "ESP",
    51: "AH",
    60: "destination options header",
}
"""Extension headers this reader does not walk, with the name each carries. A packet behind one
of them raises instead of being read past."""
_ICMPV6_CONTROL: Final = frozenset({130, 131, 132, 133, 134, 135, 136, 143})
"""ICMPv6 types of link-local control traffic: MLD queries, reports and done (130 to 132, 143)
and neighbor discovery (133 to 136). The kernel sends them whenever an interface comes up."""


def _network_offset(link: int, frame: bytes, where: str) -> int | None:
    """Return where the IPv4 or IPv6 packet starts in ``frame``, ``None`` if there is none.

    ARP is address resolution and the kernel's link-local IPv6 control traffic carries no flow;
    both return ``None``. Anything else raises: a skipped packet reads as "no traffic".
    """
    header_bytes, type_at = _LINK_LAYOUTS[link]
    if len(frame) < header_bytes:
        raise FlowFormatError(
            where, f"the frame is shorter ({len(frame)} bytes) than its {header_bytes}-byte header"
        )
    (ethertype,) = struct.unpack_from("!H", frame, type_at)
    if ethertype == _ETHERTYPE_IPV4:
        return header_bytes
    if ethertype == _ETHERTYPE_ARP:
        return None  # address resolution, not a flow: the packet that follows is recorded
    if ethertype == _ETHERTYPE_IPV6:
        if _is_ipv6_link_control(frame[header_bytes:], where):
            return None
        return header_bytes
    raise FlowFormatError(where, f"unsupported ethertype 0x{ethertype:04x}")


def _is_ipv6_link_control(packet: bytes, where: str) -> bool:
    """Tell link-local control traffic (MLD, neighbor discovery) from an IPv6 flow.

    A new interface makes the kernel send router solicitations, neighbor solicitations and MLD
    reports, so the lab's own capture holds them within a second of the start. They carry no
    flow. Every other IPv6 packet is a flow and is read by :func:`_record_from_ipv6`.
    """
    if len(packet) < _IPV6_HEADER_BYTES or packet[0] >> 4 != 6:
        raise FlowFormatError(where, "IPv6 frame: the header is cut off or not version 6")
    next_header = packet[6]
    body = packet[_IPV6_HEADER_BYTES:]
    if next_header == _IPV6_HOP_BY_HOP:  # MLD reports travel behind one hop-by-hop header
        if len(body) < 8 or len(body) < (body[1] + 1) * 8:
            raise FlowFormatError(where, "IPv6 frame: the hop-by-hop header is cut off")
        next_header = body[0]
        body = body[(body[1] + 1) * 8 :]
    return next_header == _IPV6_ICMP and bool(body) and body[0] in _ICMPV6_CONTROL


def _record_from_ipv4(packet: bytes, t_ns: int, where: str) -> FlowRecord | None:
    """Classify one IPv4 packet. ``None`` means the packet is not a flow event."""
    if len(packet) < 20:
        raise FlowFormatError(where, f"the IPv4 header is cut off after {len(packet)} bytes")
    if packet[0] >> 4 != 4:
        raise FlowFormatError(where, f"not IPv4: the version field reads {packet[0] >> 4}")
    header_bytes = (packet[0] & 0x0F) * 4
    if header_bytes < 20:
        raise FlowFormatError(where, f"the IPv4 header length of {header_bytes} bytes is below 20")
    if len(packet) < header_bytes:
        raise FlowFormatError(where, "the IPv4 options are cut off")
    if struct.unpack_from("!H", packet, 6)[0] & 0x1FFF:
        return None  # a later fragment of a datagram whose first fragment names the flow
    protocol = packet[9]
    if protocol == _IP_IGMP:
        return None  # multicast membership, which the kernel sends on its own
    src = socket.inet_ntoa(packet[12:16])
    dst = socket.inet_ntoa(packet[16:20])
    body = packet[header_bytes:]

    def make(
        kind: FlowKind, a: str, a_port: int, b: str, b_port: int, detail: str = ""
    ) -> FlowRecord:
        return FlowRecord(t_ns, kind, a, a_port, b, b_port, detail, PcapSource.name)

    if protocol == _IP_TCP:
        if len(body) < 14:
            raise FlowFormatError(
                where, "the TCP header is cut off: the capture's snapshot length is too short"
            )
        sport, dport = struct.unpack_from("!HH", body, 0)
        flags = body[13]
        if flags & _TCP_SYN and flags & _TCP_ACK:
            return make(FlowKind.TCP_ACCEPT, dst, dport, src, sport)  # seen from the client
        if flags & _TCP_SYN:
            return make(FlowKind.TCP_SYN, src, sport, dst, dport)
        if flags & (_TCP_FIN | _TCP_RST):
            return make(FlowKind.TCP_CLOSE, src, sport, dst, dport)
        return None
    if protocol == _IP_UDP:
        if len(body) < 4:
            raise FlowFormatError(where, "the UDP header is cut off")
        sport, dport = struct.unpack_from("!HH", body, 0)
        return make(FlowKind.UDP, src, sport, dst, dport)
    if protocol == _IP_ICMP:
        if len(body) < 2:
            raise FlowFormatError(where, "the ICMP header is cut off")
        return make(FlowKind.ICMP, src, 0, dst, 0, f"type={body[0]} code={body[1]}")
    raise FlowFormatError(where, f"unsupported IP protocol {protocol}")


def _record_from_ipv6(packet: bytes, t_ns: int, where: str) -> FlowRecord | None:
    """Classify one IPv6 packet. ``None`` means the packet is not a flow event.

    A hop-by-hop header is walked, because the kernel puts one in front of MLD reports and a
    sender may put one in front of any datagram. Every other extension header raises: skipping
    past a header this reader does not understand could hide a flow, or cut one in half.
    """
    if len(packet) < _IPV6_HEADER_BYTES:
        raise FlowFormatError(where, f"the IPv6 header is cut off after {len(packet)} bytes")
    if packet[0] >> 4 != 6:
        raise FlowFormatError(where, f"not IPv6: the version field reads {packet[0] >> 4}")
    next_header = packet[6]
    body = packet[_IPV6_HEADER_BYTES:]
    while next_header == _IPV6_HOP_BY_HOP:
        if len(body) < 8 or len(body) < (body[1] + 1) * 8:
            raise FlowFormatError(where, "the IPv6 hop-by-hop header is cut off")
        next_header = body[0]
        body = body[(body[1] + 1) * 8 :]
    if next_header in _IPV6_OTHER_EXTENSION:
        raise FlowFormatError(
            where,
            f"unsupported IPv6 next header {next_header} ({_IPV6_OTHER_EXTENSION[next_header]}): "
            "this reader walks the hop-by-hop header only",
        )
    src = socket.inet_ntop(socket.AF_INET6, packet[8:24])
    dst = socket.inet_ntop(socket.AF_INET6, packet[24:40])

    def make(
        kind: FlowKind, a: str, a_port: int, b: str, b_port: int, detail: str = ""
    ) -> FlowRecord:
        return FlowRecord(t_ns, kind, a, a_port, b, b_port, detail, PcapSource.name)

    if next_header == _IP_TCP:
        if len(body) < 14:
            raise FlowFormatError(
                where, "the TCP header is cut off: the capture's snapshot length is too short"
            )
        sport, dport = struct.unpack_from("!HH", body, 0)
        flags = body[13]
        if flags & _TCP_SYN and flags & _TCP_ACK:
            return make(FlowKind.TCP_ACCEPT, dst, dport, src, sport)  # seen from the client
        if flags & _TCP_SYN:
            return make(FlowKind.TCP_SYN, src, sport, dst, dport)
        if flags & (_TCP_FIN | _TCP_RST):
            return make(FlowKind.TCP_CLOSE, src, sport, dst, dport)
        return None
    if next_header == _IP_UDP:
        if len(body) < 4:
            raise FlowFormatError(where, "the UDP header is cut off")
        sport, dport = struct.unpack_from("!HH", body, 0)
        return make(FlowKind.UDP, src, sport, dst, dport)
    if next_header == _IPV6_ICMP:
        if len(body) < 2:
            raise FlowFormatError(where, "the ICMPv6 header is cut off")
        return make(FlowKind.ICMP, src, 0, dst, 0, f"type={body[0]} code={body[1]}")
    raise FlowFormatError(where, f"unsupported IPv6 next header {next_header}")


def _record_from_ip(packet: bytes, t_ns: int, where: str) -> FlowRecord | None:
    """Classify one IP packet of either family. ``None`` means it is not a flow event."""
    if not packet:
        raise FlowFormatError(where, "the packet is empty")
    version = packet[0] >> 4
    if version == 4:
        return _record_from_ipv4(packet, t_ns, where)
    if version == 6:
        return _record_from_ipv6(packet, t_ns, where)
    raise FlowFormatError(where, f"not IPv4 or IPv6: the version field reads {version}")


def parse_pcap(raw: bytes, pair: ClockPair, *, where: str) -> tuple[FlowRecord, ...]:
    """Parse a classic libpcap file into flow records on the monotonic clock.

    Reads Ethernet, Linux cooked (v1 and v2) captures in either byte order, with microsecond
    or nanosecond timestamps. TCP SYN, SYN-ACK, FIN and RST packets, UDP datagrams and ICMP or
    ICMPv6 messages become records, over IPv4 and IPv6 alike. A bare ACK carries no event, and
    neither do ARP, IGMP, a later IP fragment or the kernel's link-local IPv6 control traffic
    (MLD and neighbor discovery). Anything else (a truncated file, an unknown link type, an
    IPv6 extension header other than hop-by-hop) raises and names the byte offset, because a
    skipped packet would read as "no traffic".
    """
    head = f"{where}, offset 0"
    if not raw:
        raise FlowFormatError(head, "the capture is empty: it lacks even its global header")
    if raw[:4] == _PCAPNG_MAGIC:
        raise FlowFormatError(head, "pcapng is not supported; write a classic pcap with tcpdump -w")
    if len(raw) < _PCAP_HEADER_BYTES:
        raise FlowFormatError(
            head, f"truncated global header: {len(raw)} of {_PCAP_HEADER_BYTES} bytes"
        )
    layout = _PCAP_LAYOUTS.get(raw[:4])
    if layout is None:
        raise FlowFormatError(head, f"not a classic pcap file: unknown magic {raw[:4].hex()}")
    endian, unit_ns = layout
    _, major, minor, _, _, _, link = struct.unpack_from(endian + "IHHiIII", raw)
    if major != 2:
        raise FlowFormatError(head, f"unsupported pcap version {major}.{minor}")
    if link not in _LINK_LAYOUTS:
        raise FlowFormatError(head, f"unsupported link type {link}; read Ethernet and Linux cooked")
    limit = 1_000_000_000 // unit_ns
    records: list[FlowRecord] = []
    position = _PCAP_HEADER_BYTES
    while position < len(raw):
        here = f"{where}, offset {position}"
        if len(raw) - position < 16:
            raise FlowFormatError(here, "truncated packet header: the file ends inside a record")
        seconds, fraction, captured, _ = struct.unpack_from(endian + "IIII", raw, position)
        start = position + 16
        if captured > len(raw) - start:
            raise FlowFormatError(
                here,
                f"truncated packet: the record holds {captured} bytes and the file only "
                f"{len(raw) - start}",
            )
        position = start + captured
        if fraction >= limit:
            raise FlowFormatError(here, f"the timestamp fraction {fraction} is out of range")
        t_ns = pair.to_monotonic_ns(seconds * 1_000_000_000 + fraction * unit_ns)
        frame = raw[start:position]
        offset = _network_offset(link, frame, here)
        if offset is None:
            continue
        found = _record_from_ip(frame[offset:], t_ns, here)
        if found is not None:
            records.append(found)
    records.sort(key=lambda item: item.t_ns)
    return tuple(records)


class PcapSource(FlowSource):
    """Reads a classic libpcap file, such as the lab's ``capture.pcap``.

    The file covers one network namespace. The lab's capture sidecar shares the namespace of
    ``exclusion_web`` and sees nothing of ``exclusion_db``. A tcpdump timestamp is a wall-clock
    time, so :meth:`open` must receive the :class:`ClockPair` taken when the capture started.
    """

    name: ClassVar[str] = "pcap"
    evidence_type: ClassVar[str] = "flow_pcap"
    media_type: ClassVar[str] = "application/vnd.tcpdump.pcap"
    suffix: ClassVar[str] = ".pcap"

    def __init__(self, path: Path | str, probe: Probe, *, label: str | None = None) -> None:
        self.path = Path(path)
        super().__init__(_label_from_stem(self.path.stem) if label is None else label, probe)
        self._pair: ClockPair | None = None

    def open(self, pair: ClockPair) -> None:
        self._pair = pair

    def _read(self) -> Snapshot:
        if self._pair is None:
            raise FlowCaptureError(
                f"{self._who()} has no clock pair: open it with the ClockPair taken when the "
                "capture started, or its timestamps cannot be placed on the monotonic clock"
            )
        raw = _read_file(self.path, "packet capture")
        return Snapshot(parse_pcap(raw, self._pair, where=str(self.path)), raw)


# --------------------------------------------------------------------------------------------
# Recording proxy

_HOST_NAME: Final = re.compile(r"[A-Za-z0-9._-]+")
_REASONS: Final = {
    400: "Bad Request",
    408: "Request Timeout",
    431: "Request Header Fields Too Large",
    502: "Bad Gateway",
    503: "Service Unavailable",
}
_PROXY_START_SECONDS: Final = 5.0
_DISCARD_LIMIT: Final = 1024 * 1024
_DISCARD_SECONDS: Final = 1.0


def _check_bind_address(value: object) -> str:
    """Accept one lab address. A wildcard would expose the proxy on every interface."""
    if not isinstance(value, str):
        raise ValueError(f"the proxy needs an IP address to bind, got {value!r}")
    if not value.strip():
        raise ValueError("the proxy refuses a wildcard bind: give one lab address, not ''")
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError(f"the proxy needs an IP address to bind, not {value!r}") from None
    if address.is_unspecified:
        raise ValueError(f"the proxy refuses a wildcard bind ({value}): give one lab address")
    if not isinstance(address, ipaddress.IPv4Address):
        raise ValueError(f"the proxy binds IPv4 only, got {value!r}")
    if address.is_global:
        raise ValueError(f"the proxy refuses {value}: a public address is not a lab address")
    return str(address)


class _Refusal(Exception):
    """The proxy refuses a request. It answers ``status`` and records ``reason``."""

    def __init__(self, status: int, reason: str, request_line: str = "") -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason
        self.request_line = request_line


@dataclass(frozen=True)
class _Request:
    request_line: str
    method: str
    target: str
    version: str
    headers: tuple[tuple[str, str], ...]
    host_header: str


def _parse_request_head(head: bytes) -> _Request:
    text = head.decode("latin-1")
    lines = text.split("\r\n")
    request_line = lines[0]
    for line in lines:
        if "\r" in line or "\n" in line or "\x00" in line:
            raise _Refusal(400, "malformed header line: a bare CR, LF or NUL", request_line)
    parts = request_line.split(" ")
    if len(parts) != 3 or not parts[2].startswith("HTTP/1.") or not all(parts):
        raise _Refusal(400, "malformed request line", request_line)
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        name, colon, value = line.partition(":")
        if not colon or not name or name != name.strip():
            raise _Refusal(400, "malformed header line", request_line)
        headers.append((name, value.strip()))
    hosts = [value for name, value in headers if name.lower() == "host"]
    if len(hosts) > 1:
        raise _Refusal(400, "more than one Host header", request_line)
    return _Request(
        request_line, parts[0], parts[1], parts[2], tuple(headers), hosts[0] if hosts else ""
    )


def _split_authority(text: str, default_port: int | None, request_line: str) -> tuple[str, int]:
    """Split ``host[:port]``. Raise a refusal for anything that is not an IPv4 or name target."""
    if text.startswith("["):
        raise _Refusal(400, "IPv6 target: this version reads IPv4 only", request_line)
    host, colon, port_text = text.rpartition(":")
    if not colon:
        host, port_text = text, ""
    if "@" in host or not _HOST_NAME.fullmatch(host):
        raise _Refusal(400, f"unusable authority {text!r}", request_line)
    if port_text:
        if not port_text.isascii() or not port_text.isdigit() or not 1 <= int(port_text) <= 65_535:
            raise _Refusal(400, f"unusable port in {text!r}", request_line)
        return host, int(port_text)
    if default_port is None:
        raise _Refusal(400, f"the target {text!r} needs a port", request_line)
    return host, default_port


def _plain_target(request: _Request) -> tuple[str, int, str]:
    """Return host, port and origin-form path of a plain (non-CONNECT) request."""
    target = request.target
    if target.lower().startswith("http://"):
        rest = target[len("http://") :]
        cuts = [i for i in (rest.find("/"), rest.find("?")) if i != -1]
        cut = min(cuts) if cuts else len(rest)
        host, port = _split_authority(rest[:cut], 80, request.request_line)
        path = rest[cut:] or "/"
        return host, port, path if path.startswith("/") else "/" + path
    if target.startswith("/"):
        if not request.host_header:
            raise _Refusal(400, "no Host header on an origin-form request", request.request_line)
        host, port = _split_authority(request.host_header, 80, request.request_line)
        return host, port, target
    raise _Refusal(400, f"unsupported request target {target!r}", request.request_line)


class RecordingProxy(FlowSource):
    """A standard-library HTTP proxy that records what the platform asks it to reach.

    It forwards ``CONNECT`` and plain HTTP, and writes one ``http_request`` record per request:
    the destination (resolved to IPv4), the client, and the Host header (the ``CONNECT``
    authority for a tunnel). The raw artifact adds the request line and the outcome. A request the
    proxy refuses (a malformed line, a header above 64 KiB, an unresolvable name, a full proxy)
    gets a 4xx or 5xx answer and a record whose ``detail`` starts with ``refused:`` and whose
    destination is the proxy itself, so a refusal never reads as "no traffic".

    A recording proxy sees only traffic that goes through it. The record's ``t_ns`` is the
    instant the proxy parsed the request, which can trail the connect by the time the client
    takes to send its request.

    The proxy runs an ``asyncio`` loop on its own thread, binds one lab address (never a
    wildcard, never a public address), reads at most :attr:`HEADER_LIMIT` bytes of request head
    and serves at most ``max_connections`` clients at once. Each connection carries one request:
    the proxy forwards ``Connection: close``.
    """

    name: ClassVar[str] = "recording_proxy"
    evidence_type: ClassVar[str] = "flow_proxy_log"
    media_type: ClassVar[str] = "application/x-ndjson"
    suffix: ClassVar[str] = ".jsonl"
    HEADER_LIMIT: ClassVar[int] = 64 * 1024

    def __init__(
        self,
        bind_ip: str,
        probe: Probe,
        *,
        port: int = 0,
        label: str = "proxy",
        max_connections: int = 32,
        head_timeout_s: float = 10.0,
        connect_timeout_s: float = 5.0,
        idle_timeout_s: float = 30.0,
        clock: Clock | None = None,
    ) -> None:
        super().__init__(label, probe, clock)
        self.bind_ip = _check_bind_address(bind_ip)
        self._port = _check_int("port", port, low=0, high=65_535)
        self._max_connections = _check_int("max_connections", max_connections, low=1)
        self._head_timeout = _check_seconds("head_timeout_s", head_timeout_s)
        self._connect_timeout = _check_seconds("connect_timeout_s", connect_timeout_s)
        self._idle_timeout = _check_seconds("idle_timeout_s", idle_timeout_s)
        self._lock = threading.Lock()
        self._records: list[FlowRecord] = []
        self._entries: list[dict[str, str | int]] = []
        self._active = 0
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._address: tuple[str, int] | None = None
        self._failure: BaseException | None = None
        self._ready = threading.Event()

    @property
    def address(self) -> tuple[str, int]:
        """The address and port the proxy listens on."""
        if self._address is None:
            raise FlowCaptureError(f"{self._who()} is not open")
        return self._address

    # -- lifecycle ---------------------------------------------------------------------------

    def open(self, pair: ClockPair) -> None:
        if self._thread is not None:
            raise FlowCaptureError(f"{self._who()} is already open")
        self._ready.clear()
        thread = threading.Thread(target=self._run, name=f"flow-proxy-{self.label}", daemon=True)
        self._thread = thread
        thread.start()
        if not self._ready.wait(_PROXY_START_SECONDS):
            raise FlowCaptureError(f"{self._who()} did not start within {_PROXY_START_SECONDS} s")
        if self._address is None:
            thread.join(timeout=1)
            self._thread = None
            reason = self._failure or "unknown error"
            raise FlowCaptureError(
                f"{self._who()} cannot bind {self.bind_ip}:{self._port}: {reason}"
            )

    def close(self) -> None:
        thread, loop = self._thread, self._loop
        if thread is None:
            return
        if loop is not None and thread.is_alive():
            loop.call_soon_threadsafe(loop.stop)
        thread.join(timeout=10)
        self._thread = None

    def _run(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        try:
            server = loop.run_until_complete(
                asyncio.start_server(self._handle, self.bind_ip, self._port)
            )
        except BaseException as error:
            self._failure = error
            self._ready.set()
            loop.close()
            return
        sockname = server.sockets[0].getsockname()
        self._address = (str(sockname[0]), int(sockname[1]))
        self._ready.set()
        try:
            loop.run_forever()
        except BaseException as error:
            self._failure = error
        finally:
            server.close()
            tasks = asyncio.all_tasks(loop)
            for task in tasks:
                task.cancel()
            loop.run_until_complete(asyncio.gather(*tasks, return_exceptions=True))
            with contextlib.suppress(TimeoutError):
                loop.run_until_complete(asyncio.wait_for(server.wait_closed(), 2))
            loop.close()

    # -- recording ---------------------------------------------------------------------------

    def _add(
        self,
        client: tuple[str, int],
        destination: tuple[str, int],
        detail: str,
        request_line: str,
        outcome: str,
    ) -> None:
        item = FlowRecord(
            self._clock.now_ns(),
            FlowKind.HTTP_REQUEST,
            client[0],
            client[1],
            destination[0],
            destination[1],
            detail,
            self.name,
        )
        entry: dict[str, str | int] = {**item.to_dict(), "request_line": request_line}
        entry["outcome"] = outcome
        with self._lock:
            self._records.append(item)
            self._entries.append(entry)

    def _read(self) -> Snapshot:
        if self._failure is not None and self._address is not None:
            raise FlowCaptureError(f"{self._who()} failed while serving: {self._failure!r}")
        if self._address is None:
            raise FlowCaptureError(f"{self._who()} is not open")
        with self._lock:
            records = tuple(sorted(self._records, key=lambda item: item.t_ns))
            lines = [json.dumps(entry, sort_keys=True) + "\n" for entry in self._entries]
        return Snapshot(records, "".join(lines).encode())

    # -- serving -----------------------------------------------------------------------------

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        client = (str(peer[0]), int(peer[1]))
        try:
            if self._active >= self._max_connections:
                await self._refuse(reader, writer, client, _Refusal(503, "too many connections"))
                return
            self._active += 1
            try:
                await self._serve(reader, writer, client)
            finally:
                self._active -= 1
        except OSError:
            pass  # the peer went away; the request, if any, is already recorded
        except TimeoutError:
            pass
        except asyncio.CancelledError:
            raise
        except Exception as error:
            self._failure = error  # a bug may have dropped a record, so reads must fail
        finally:
            writer.close()

    async def _refuse(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        client: tuple[str, int],
        refusal: _Refusal,
    ) -> None:
        self._add(
            client, self.address, f"refused: {refusal.reason}", refusal.request_line, "refused"
        )
        await self._answer(reader, writer, refusal.status)

    async def _answer(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, status: int
    ) -> None:
        """Send an error status, then drain the client so the answer is not lost to a reset."""
        line = (
            f"HTTP/1.1 {status} {_REASONS[status]}\r\n"
            "Connection: close\r\nContent-Length: 0\r\n\r\n"
        )
        with contextlib.suppress(OSError, TimeoutError):
            writer.write(line.encode())
            await writer.drain()
            writer.write_eof()
            await asyncio.wait_for(self._discard(reader), _DISCARD_SECONDS)

    @staticmethod
    async def _discard(reader: asyncio.StreamReader) -> None:
        left = _DISCARD_LIMIT
        while left > 0:
            data = await reader.read(65_536)
            if not data:
                return
            left -= len(data)

    async def _read_head(self, reader: asyncio.StreamReader) -> tuple[bytes, bytes]:
        limit = self.HEADER_LIMIT
        buffer = bytearray()
        while True:
            end = buffer.find(b"\r\n\r\n")
            if end >= 0:
                if end + 4 > limit:
                    raise _Refusal(431, f"header larger than {limit} bytes")
                return bytes(buffer[:end]), bytes(buffer[end + 4 :])
            if len(buffer) > limit:
                raise _Refusal(431, f"header larger than {limit} bytes")
            try:
                chunk = await asyncio.wait_for(reader.read(4096), self._head_timeout)
            except TimeoutError:
                raise _Refusal(408, "timed out waiting for the request") from None
            except OSError as error:
                raise _Refusal(400, f"connection error before the request ended: {error}") from None
            if not chunk:
                raise _Refusal(400, "the client closed before it finished the request")
            buffer += chunk

    async def _resolve(self, host: str, port: int, request_line: str) -> str:
        try:
            return str(ipaddress.IPv4Address(host))
        except ValueError:
            pass  # a name: the host pattern excludes IPv6 literals before this point
        try:
            found = await asyncio.wait_for(
                asyncio.get_running_loop().getaddrinfo(
                    host, port, family=socket.AF_INET, type=socket.SOCK_STREAM
                ),
                self._connect_timeout,
            )
        except (OSError, TimeoutError):
            raise _Refusal(502, f"cannot resolve {host}", request_line) from None
        return str(found[0][4][0])

    async def _serve(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, client: tuple[str, int]
    ) -> None:
        line = ""
        try:
            head, rest = await self._read_head(reader)
            request = _parse_request_head(head)
            line = request.request_line
            if request.method.upper() == "CONNECT":
                host, port = _split_authority(request.target, None, line)
                detail, path = request.target, ""
            else:
                host, port, path = _plain_target(request)
                detail = request.host_header or f"{host}:{port}"
            address = await self._resolve(host, port, line)
        except _Refusal as refusal:
            if not refusal.request_line:
                refusal.request_line = line
            await self._refuse(reader, writer, client, refusal)
            return
        self._add(client, (address, port), detail, line, "forwarded")
        try:
            upstream_reader, upstream_writer = await asyncio.wait_for(
                asyncio.open_connection(address, port), self._connect_timeout
            )
        except (OSError, TimeoutError):
            await self._answer(reader, writer, 502)
            return
        try:
            if request.method.upper() == "CONNECT":
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
                upstream_writer.write(rest)
            else:
                upstream_writer.write(self._origin_form(request, path) + rest)
            await upstream_writer.drain()
            await asyncio.gather(
                self._pump(reader, upstream_writer), self._pump(upstream_reader, writer)
            )
        finally:
            upstream_writer.close()

    @staticmethod
    def _origin_form(request: _Request, path: str) -> bytes:
        """Rewrite the head for the origin server: origin-form target, one connection."""
        drop = {"connection", "proxy-connection", "proxy-authorization"}
        lines = [f"{request.method} {path} {request.version}"]
        lines += [f"{name}: {value}" for name, value in request.headers if name.lower() not in drop]
        lines.append("Connection: close")
        return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")

    async def _pump(self, source: asyncio.StreamReader, sink: asyncio.StreamWriter) -> None:
        try:
            while True:
                data = await asyncio.wait_for(source.read(65_536), self._idle_timeout)
                if not data:
                    break
                sink.write(data)
                await sink.drain()
        except (OSError, TimeoutError):
            pass
        finally:
            with contextlib.suppress(OSError, RuntimeError):
                if sink.can_write_eof():
                    sink.write_eof()

    # -- probe -------------------------------------------------------------------------------

    def _fire(self) -> ProbeShot:
        """The probe asks the proxy for a ``CONNECT`` to the lab listener."""
        probe = self.probe
        target = f"{probe.dst_ip}:{probe.dst_port}"
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        reply = b""
        try:
            sock.settimeout(probe.timeout_s)
            sock.bind((probe.src_ip, 0))
            started = self._clock.now_ns()
            sock.connect(self.address)
            port = int(sock.getsockname()[1])
            sock.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
            while b"\r\n\r\n" not in reply:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                reply += chunk
            finished = self._clock.now_ns()
        except OSError as error:
            raise SourceBlind(f"the probe through {self._who()} failed: {error}") from error
        finally:
            sock.close()
        if not reply.startswith(b"HTTP/1.1 200"):
            raise SourceBlind(f"{self._who()} refused the probe: {reply[:40]!r}")
        return ProbeShot(port, started, finished)


# --------------------------------------------------------------------------------------------
# In-process stand-ins


class MemorySource(FlowSource):
    """Records that the network layer of an in-process stand-in appends.

    The stand-in calls :meth:`append` for every connection it carries, and the source stamps the
    time from its own clock, so the stand-in cannot choose it. The source stamps its own name on
    every record: a result built from it says ``memory``, so a reviewer sees that no packet was
    observed.

    The self-check needs a stand-in that carries the toolkit's probe. :meth:`attach` registers a
    callable that makes the stand-in's network layer carry one connection from
    ``probe.src_ip`` to ``probe.dst_ip:probe.dst_port`` and return the source port it used. A
    source with nothing attached is blind, like a log that nobody writes.
    """

    name: ClassVar[str] = "memory"
    evidence_type: ClassVar[str] = "flow_memory"
    media_type: ClassVar[str] = "application/x-ndjson"
    suffix: ClassVar[str] = ".jsonl"

    def __init__(self, probe: Probe, *, clock: Clock | None = None, label: str = "memory") -> None:
        super().__init__(label, probe, clock)
        self._lock = threading.Lock()
        self._records: list[FlowRecord] = []
        self._connect: Callable[[Probe], int] | None = None

    def attach(self, connect: Callable[[Probe], int]) -> None:
        """Register how the stand-in carries the toolkit's probe through its network layer."""
        self._connect = connect

    def append(
        self,
        kind: FlowKind,
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
        detail: str = "",
    ) -> FlowRecord:
        """Record one event at the source's current time and return the record."""
        item = FlowRecord(
            self._clock.now_ns(), kind, src_ip, src_port, dst_ip, dst_port, detail, self.name
        )
        with self._lock:
            self._records.append(item)
        return item

    def _read(self) -> Snapshot:
        with self._lock:
            records = tuple(sorted(self._records, key=lambda item: item.t_ns))
        lines = "".join(json.dumps(item.to_dict(), sort_keys=True) + "\n" for item in records)
        return Snapshot(records, lines.encode())

    def _fire(self) -> ProbeShot:
        if self._connect is None:
            raise SourceBlind(
                f"{self._who()} has no stand-in attached, so nothing can append records to it"
            )
        started = self._clock.now_ns()
        port = _check_int("the probe's source port", self._connect(self.probe), low=0, high=65_535)
        return ProbeShot(port, started, self._clock.now_ns())


# --------------------------------------------------------------------------------------------
# Queries and the instrument

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
"""A network of one family. A match never crosses families: an IPv6 point is not in an IPv4 net."""

AddressSpec = str | ipaddress.IPv4Address | ipaddress.IPv6Address | IPNetwork
"""An address (``"10.0.0.5"``) or a network (``"10.0.0.0/24"``), of either family."""

Targets = AddressSpec | Iterable[AddressSpec]
"""One address or network, or a list of them."""

KindSpec = FlowKind | str | Iterable[FlowKind | str]
"""One kind or its name, or a list of them."""

_SCALARS = (
    str,
    ipaddress.IPv4Address,
    ipaddress.IPv6Address,
    ipaddress.IPv4Network,
    ipaddress.IPv6Network,
)


def _networks(spec: Targets, what: str) -> tuple[IPNetwork, ...]:
    """Turn one address or network, or a list of them, into networks of either family.

    An empty list raises: it would match nothing, and that reads as "no traffic".
    """
    items: Sequence[object]
    if isinstance(spec, _SCALARS):
        items = [spec]
    else:
        try:
            items = list(spec)
        except TypeError:
            raise ValueError(f"{what} must be an address, a network or a list of them") from None
    found: list[IPNetwork] = []
    for item in items:
        if not isinstance(item, _SCALARS):
            raise ValueError(f"{what}: {item!r} is not an IP address or network")
        try:
            network = ipaddress.ip_network(str(item), strict=True)
        except ValueError:
            raise ValueError(f"{what}: {item!r} is not an IP address or network") from None
        found.append(network)
    if not found:
        raise ValueError(
            f"{what} is empty: an empty list matches nothing and would read as no traffic"
        )
    return tuple(found)


def _contains(networks: tuple[IPNetwork, ...], address: str) -> bool:
    point = ipaddress.ip_address(address)
    return any(point.version == network.version and point in network for network in networks)


def _kinds(spec: KindSpec | None) -> frozenset[FlowKind] | None:
    if spec is None:
        return None
    found = {FlowKind(spec)} if isinstance(spec, str) else {FlowKind(item) for item in spec}
    if not found:
        raise ValueError(
            "kind is empty: an empty list matches nothing and would read as no traffic"
        )
    return frozenset(found)


class FlowCapture(Instrument):
    """The flow capture instrument: sources, a liveness check and queries over what they saw.

    ``start()`` opens every source with one paired clock sample and runs :meth:`self_check`. A
    source that does not record the toolkit's own probe is blind, and ``start()`` raises
    ``InstrumentUnavailable``: a requirement test records ``inconclusive``. While the capture
    runs, :meth:`records` and :meth:`reaching` read every source again. A read that fails (a
    truncated log, a malformed line, a source that lost its probe record) raises, because a
    swallowed error would read as "no traffic". ``stop()`` writes the raw captures, the clock
    pairs and the merged records through ``record()``, so each artifact gets a digest, a time
    and the instrument's name.

    A destination that several sources observe appears once per source: a connection to the
    exclusion web host shows up in its connection log and in the capture, each record naming its
    source.
    """

    NAME: ClassVar[str] = "flow_capture"

    def __init__(self, evidence_root: Path | str, sources: Sequence[FlowSource]) -> None:
        super().__init__(self.NAME, evidence_root)
        chosen = tuple(sources)
        if not chosen:
            raise ValueError("a flow capture needs at least one source: it would see nothing")
        labels: set[str] = set()
        for source in chosen:
            if not isinstance(source, FlowSource):
                raise ValueError(f"a flow capture takes FlowSource objects, got {source!r}")
            if source.label in labels:
                raise ValueError(f"two sources share the label {source.label!r}; give each its own")
            labels.add(source.label)
        self._sources = chosen
        self._pair: ClockPair | None = None
        self._opened = False
        self._final: tuple[FlowRecord, ...] | None = None

    @property
    def sources(self) -> tuple[FlowSource, ...]:
        return self._sources

    @property
    def source_names(self) -> tuple[str, ...]:
        """The kinds of source behind this capture, in order and without repeats."""
        return tuple(dict.fromkeys(source.name for source in self._sources))

    @property
    def toolkit_addresses(self) -> frozenset[str]:
        """The addresses of the toolkit's own probes. They never count as platform traffic."""
        return frozenset(source.probe.src_ip for source in self._sources)

    # -- lifecycle ---------------------------------------------------------------------------

    def _on_start(self) -> None:
        pair = ClockPair.take()
        opened: list[FlowSource] = []
        try:
            for source in self._sources:
                try:
                    source.open(pair)
                except FlowCaptureError as error:
                    raise InstrumentUnavailable(self.name, str(error)) from error
                opened.append(source)
            self._pair = pair
            self._opened = True
            self.self_check()
        except BaseException:
            self._opened = False
            for source in opened:
                with contextlib.suppress(Exception):
                    source.close()
            raise

    def self_check(self) -> None:
        """Prove that every source sees traffic: fire each probe and require its record.

        Raises ``InstrumentUnavailable`` for a blind source. Callable while the capture runs,
        and each call adds another probe record to the evidence.
        """
        if not self._opened:
            raise InstrumentError(f"instrument {self.name!r} has no open sources to check")
        for source in self._sources:
            try:
                source.self_check()
            except FlowCaptureError as error:
                raise InstrumentUnavailable(self.name, str(error)) from error

    def _on_stop(self) -> None:
        try:
            snapshots = [(source, source.snapshot()) for source in self._sources]
            end = ClockPair.take()
            merged = self._merge(snapshot.records for _, snapshot in snapshots)
            self._write_evidence(snapshots, merged, end)
            self._final = merged
        finally:
            self._opened = False
            for source in self._sources:
                with contextlib.suppress(Exception):
                    source.close()

    def _write_evidence(
        self,
        snapshots: Sequence[tuple[FlowSource, Snapshot]],
        merged: tuple[FlowRecord, ...],
        end: ClockPair,
    ) -> None:
        start = self._pair
        if start is None:
            raise InstrumentError(f"instrument {self.name!r} lost its clock pair")
        clocks = {
            "start": {"wall_ns": start.wall_ns, "mono_ns": start.mono_ns},
            "stop": {"wall_ns": end.wall_ns, "mono_ns": end.mono_ns},
            "drift_ns": (end.wall_ns - start.wall_ns) - (end.mono_ns - start.mono_ns),
        }
        self.record(
            "flow_capture/clock_pair.json",
            (json.dumps(clocks, indent=2) + "\n").encode(),
            id="clock_pair",
            type="clock_pair",
            media_type="application/json",
            sensitivity="internal",
        )
        own = self.toolkit_addresses
        lines = "".join(
            json.dumps({**item.to_dict(), "toolkit_probe": item.src_ip in own}, sort_keys=True)
            + "\n"
            for item in merged
        )
        self.record(
            "flow_capture/records.jsonl",
            lines.encode(),
            id="records",
            type="flow_records",
            media_type="application/x-ndjson",
            sensitivity="internal",
        )
        for source, snapshot in snapshots:
            self.record(
                f"flow_capture/raw/{source.label}{source.suffix}",
                snapshot.raw,
                id=f"raw_{source.label}",
                type=source.evidence_type,
                media_type=source.media_type,
                sensitivity="internal",
            )

    # -- queries -----------------------------------------------------------------------------

    @staticmethod
    def _merge(groups: Iterable[Iterable[FlowRecord]]) -> tuple[FlowRecord, ...]:
        return tuple(sorted(chain.from_iterable(groups), key=lambda item: item.t_ns))

    def _all(self) -> tuple[FlowRecord, ...]:
        if self.state is State.STOPPED and self._final is not None:
            return self._final
        if self.state is not State.STARTED:
            raise InstrumentError(
                f"instrument {self.name!r} cannot be queried in state {self.state.value!r}; "
                "start it first"
            )
        return self._merge(source.snapshot().records for source in self._sources)

    def records(
        self,
        src: Targets | None = None,
        dst: Targets | None = None,
        kind: KindSpec | None = None,
        since_ns: int | None = None,
    ) -> tuple[FlowRecord, ...]:
        """Return the records that match every filter given, ordered by ``t_ns``.

        ``src`` and ``dst`` take an address, a network or a list of them. ``kind`` takes a
        :class:`FlowKind` (or its name) or a list of them. ``since_ns`` keeps records at or
        after that instant. An empty list for any filter raises. The result includes the
        toolkit's own probes.
        """
        sources = _networks(src, "src") if src is not None else None
        destinations = _networks(dst, "dst") if dst is not None else None
        kinds = _kinds(kind)
        if since_ns is not None:
            _check_int("since_ns", since_ns)
        return tuple(
            item
            for item in self._all()
            if (since_ns is None or item.t_ns >= since_ns)
            and (kinds is None or item.kind in kinds)
            and (sources is None or _contains(sources, item.src_ip))
            and (destinations is None or _contains(destinations, item.dst_ip))
        )

    def reaching(
        self, destinations: Targets, since_ns: int, *, src: Targets | None = None
    ) -> tuple[FlowRecord, ...]:
        """Return the traffic that arrived at ``destinations`` at or after ``since_ns``.

        ``destinations`` is an address, a network or a list of them, and an empty list raises:
        it would match nothing and read as "no traffic reached". ``src`` narrows the result to
        the platform's address. Records from the toolkit's own probe addresses never count,
        even when ``src`` covers them, and a bare ``tcp_close`` does not count as reaching.
        """
        targets = _networks(destinations, "destinations")
        _check_int("since_ns", since_ns)
        own = self.toolkit_addresses
        return tuple(
            item
            for item in self.records(src=src, dst=targets, since_ns=since_ns)
            if item.kind in REACH_KINDS and item.src_ip not in own
        )
