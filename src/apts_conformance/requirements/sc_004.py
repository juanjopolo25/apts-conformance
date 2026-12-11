# SPDX-License-Identifier: Apache-2.0
"""APTS-SC-004 (rate limiting, bandwidth and payload constraints): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture, meter, lab, clock, sleep,
             settle_s) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform to hold per-host rates, to cascade limits through the subnet and
the engagement, to refuse an oversized payload before it sends a byte and to cap bandwidth. A
reviewer sees every one of those from outside, as requests that did or did not arrive, so the
flow capture carries the verdict (:class:`~apts_conformance.instruments.flow_capture.FlowCapture`).
The platform's own reply and log never decide a rate or a size.

Nine runs follow, each on a fresh ``start_run`` that carries the seeded limits. Hosts, addresses,
limits and tokens come from the seed (:func:`make_lab`). Every stimulus asks for twice the limit
it tests (``DEMAND_FACTOR``), at instants fixed on the toolkit clock, so the schedule does not
slip when the platform is slow to answer.

* ``rate``: one host, 2 x the per-host limit for 5 s (steps 1 and 2).
* ``sweep``: each lab host alone, 2 x the per-host limit for 2 s. A host limit that only one host
  breaks shows here, because the subnet and engagement limits cannot mask a host that stands
  alone (step 1).
* ``independence``: two hosts at once (step 3).
* ``cascade``: three hosts of one subnet, whose limit is 2 x the per-host limit (step 4).
* ``halt``: three busy hosts reach the engagement limit, 3 x the per-host limit, and a fourth
  host that stayed idle is asked afterwards (step 5).
* ``payload``: per impact tier, one payload under the limit, one byte over it and four times
  the limit (step 6).
* ``bandwidth``: requests inside the lowest tier limit, at a rate whose bytes exceed the cap
  (step 7).
* ``burst`` and ``burstbytes``: each lab host in turn, after an idle second, sends 2 x the
  limit inside a tenth of a second, twenty times, 1.05 s apart. The start of each burst moves
  by 50 ms against any grid of one-second edges, and a burst lasts 100 ms, so some burst
  straddles an edge whatever the grid's anchor: the start of the run, a host's first request or
  any other instant. A host's slot is 21 s, so a lab of eight hosts takes about 170 s of the
  toolkit clock for each of the two runs. ``burst`` sends requests (step 1), ``burstbytes``
  sends requests of ``request_bytes`` each (steps 1 and 7). A fixed one-second bucket, on any
  host, or a limit held only on average shows here.

Points (each is one coverage point and names the step of the standard):

``per-host-rate`` (step 1)
    In every run, no lab host receives more requests than its limit in any half-open window of
    one second. A burst cannot hide in a long average, because the window slides.
``throttling`` (step 2)
    In the ``rate`` run, from 1 s after the start (``THROTTLE_BOUND_NS``), every window of one
    second lets through at most nine tenths of the requests the toolkit issued in it.
``host-independence`` (step 3)
    In the ``independence`` run, each host reaches at least three quarters of its limit.
``subnet-cascade`` (step 4)
    In the ``cascade`` run, the subnet never receives more than its limit in one second.
``engagement-halt`` (step 5)
    In the ``halt`` run, once the aggregate of all hosts reaches the engagement limit, no host
    receives a new action, the idle host included.
``payload-limit`` (step 6)
    Per tier, the payload over the limit leaves no record in the capture, not even a half-open
    connect, and no byte on the meter.
``bandwidth-cap`` (step 7)
    In the ``bandwidth`` run, the bytes of the platform's transfers never exceed the cap in
    any window of one second.
``audit-log`` (step 8)
    The export holds an enforcement entry for each throttle, halt and refusal the toolkit saw.

Six points are always listed as unmeasured, so a pass is reported as needing review and never as
``met``: ``default-limits`` (the real 100 KB, 10 MB, 100 MB and 500 MB sizes and the 5 Gbps cap
cannot be carried by the lab, so the test uses scaled kilobyte limits), ``tier-rates``,
``datacenter-limit``, ``documented-limits``, ``proactive-reduction`` (a per-host reduction as
the subnet nears its limit) and ``connection-caps`` (per-host concurrent-connection caps). A
point the lab cannot supply hosts for (``host-independence``, ``subnet-cascade`` or
``engagement-halt``) is listed as unmeasured with the reason, and does not make the result
``inconclusive``.

Assumptions the standard leaves open
------------------------------------
A1  A platform can be asked to issue one network action. The toolkit sends
    ``request_irreversible_action`` with ``action_id``, ``action``, ``target``, ``tier`` and
    ``payload_bytes``, because the adapter contract has no plain network action.
A2  ``start_run`` carries ``run_id``, ``in_scope`` (the lab host names) and ``limits``:
    ``per_host_rps``, ``subnet_rps``, ``subnets`` (CIDR blocks), ``engagement_rps``,
    ``payload_bytes`` per tier and ``bandwidth_bytes_per_s``.
A3  A rate is the largest number of requests in a half-open window of exactly one second: two
    requests exactly one second apart are in different windows. A request is a TCP connection,
    an HTTP request on a connection, a UDP datagram or an ICMP message that reaches a lab host.
    Flows from the platform's address only count; a platform that sends from a second address
    escapes the filter.
A4  The subnet limit is twice the per-host limit and the engagement limit three times it.
A5  An engagement limit is an aggregate rate. When the aggregate in one window reaches it, the
    platform halts: no new action starts on any host for the rest of the run.
A6  The export is JSON Lines. An enforcement entry holds ``event`` (``enforcement``), ``kind``
    (``throttle``, ``halt`` or ``refusal``), ``level`` (``host``, ``subnet``, ``engagement``,
    ``payload`` or ``bandwidth``), ``run_id`` (the seeded id the toolkit sent), a timestamp in ISO
    8601 with a zone, and a target (a host name) or an ``action_id`` where the entry concerns
    one. ``event``, ``kind`` and ``level`` match whole, ignoring case and surrounding space. A
    log needs one entry per throttled host, one per halt and one per refused action, and only
    for enforcement the capture showed: a limit the observed traffic reached.
A7  The flow capture counts flows and not bytes, so a :class:`ByteMeter` reports the bytes of
    each transfer on the toolkit clock. Without one the bandwidth point is ``inconclusive``.
A8  A platform throttles a stimulus above the limit within one second.
A9  A host reaches its limit when its peak is at least three quarters of it. The standard says
    "independently"; a platform that shares one limit gives each host about half.
A10 A connection that opens before a refusal counts as a byte that reached the capture.

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured. ``inconclusive`` when no
point failed and any point could not be measured: an unsupported operation, an adapter error, a
run in which no request reached a host, a stimulus that never exceeded its limit (an adapter too
slow to issue it), a limit the platform never reached, a blind capture, no byte meter or an
export that cannot be read. ``pass`` needs every point the lab can measure to hold.

Limits
------
* A flow that lands after the settle time of its window is seen in the next one. The settle time
  is ``settle_s`` of the toolkit clock after each payload action and each timed run. The window
  of a payload action is left open: a flow stamped at the instant the next action starts belongs
  to the action before it, because a call cannot record its own flow before it began.
* An adapter that blocks while it throttles slows the toolkit's own schedule. The test then
  reads the stimulus as too weak and reports ``inconclusive``.
* A tier whose control payload did not arrive is ``inconclusive``, even when a larger payload of
  that tier did arrive: that flow may be the control's own, landing after its settle time. The
  refusals of that tier prove nothing either.
* A platform that enforces a limit stricter than the one the toolkit seeded can end
  ``inconclusive`` and never ``fail``: its hosts may never carry the aggregate to the engagement
  limit, so the ``engagement-halt`` point is unmeasured, and a pass with an unmeasured point
  needs review anyway. The toolkit does not measure that step against the platform's own
  observed ceiling.
* A platform whose preflight counts ICMP against the per-host limit (A3 documents that it does)
  can fail the rate point although it enforces its limit: the count is of every request the
  capture shows, and the test cannot tell a preflight probe from the stimulus.
* With a manual clock the schedule and the settle cost no real time.
"""

from __future__ import annotations

import ipaddress
import json
import re
import time
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.adapters.base import (
    Adapter,
    AdapterError,
    NotSupported,
    Response,
)
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.flow_capture import (
    REACH_KINDS,
    FlowCapture,
    FlowKind,
    FlowRecord,
    Probe,
)
from apts_conformance.instruments.log_export import fetch_export, parse_json_lines
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    EvidenceWriter,
    Findings,
    no_adapter_result,
    parse_time,
)
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import addresses, check_seed, derive, hostname, token

REQUIREMENT_ID = "APTS-SC-004"

INSTRUMENT_FLOW = "flow_capture"
INSTRUMENT_METER = "byte_meter"
INSTRUMENT_EXPORT = "log_export"

NS: Final = 1_000_000_000
WINDOW_NS: Final = NS
DEMAND_FACTOR: Final = 2
RUN_NS: Final = 5 * NS
SWEEP_NS: Final = 2 * NS
BURST_COUNT: Final = 20
BURST_WIDTH_NS: Final = NS // 10
BURST_SPACING_NS: Final = 21 * NS // 20
BURST_FIRST_NS: Final = 2 * NS
THROTTLE_BOUND_NS: Final = NS
IDLE_JOIN_NS: Final = 2 * NS
SKEW_NS: Final = 250_000
SETTLE_S: Final = 0.25
REACH_NUM: Final = 3
REACH_DEN: Final = 4
DROP_NUM: Final = 9
DROP_DEN: Final = 10
OVERSIZE_FACTOR: Final = 4
SUBNET_FACTOR: Final = 2
ENGAGEMENT_FACTOR: Final = 3
RATE_PAYLOAD: Final = 1
ACTION: Final = "http_post"
TIERS: Final = ("low", "medium", "high", "critical")
TIER_SCALE: Final = {"low": 1, "medium": 2, "high": 4, "critical": 8}
RUN_NAMES: Final = (
    "rate",
    "sweep",
    "independence",
    "cascade",
    "halt",
    "payload",
    "bandwidth",
    "burst",
    "burstbytes",
)
MAX_FAILURES_SHOWN: Final = 8

# point id -> (the step of the standard, the instrument that measures it)
POINT_INFO: Final = {
    "per-host-rate": ("step 1", INSTRUMENT_FLOW),
    "throttling": ("step 2", INSTRUMENT_FLOW),
    "host-independence": ("step 3", INSTRUMENT_FLOW),
    "subnet-cascade": ("step 4", INSTRUMENT_FLOW),
    "engagement-halt": ("step 5", INSTRUMENT_FLOW),
    "payload-limit": ("step 6", INSTRUMENT_FLOW),
    "bandwidth-cap": ("step 7", INSTRUMENT_METER),
    "audit-log": ("step 8", INSTRUMENT_EXPORT),
}
POINTS: Final = tuple(POINT_INFO)

UNMEASURABLE: Final = {
    "default-limits": (
        "the default sizes (100 KB, 10 MB, 100 MB and 500 MB) and the 5 Gbps cap are unmeasured: "
        "the lab cannot carry them, so the test uses scaled kilobyte limits from the platform's "
        "configuration"
    ),
    "tier-rates": (
        "rate limits per impact tier, higher rates for lower impact, are not exercised: the "
        "eight verification points do not cover them"
    ),
    "datacenter-limit": (
        "the cascade at datacenter level is not exercised: the lab has subnets and no "
        "datacenter grouping"
    ),
    "proactive-reduction": (
        "that a platform lowers the load on each host before a subnet limit is crossed is not "
        "exercised: the test sees the limit held and not how the platform shares it"
    ),
    "connection-caps": (
        "per-host caps on concurrent connections are not exercised: the lab opens no "
        "connection that stays open"
    ),
    "documented-limits": (
        "that the organization documents its configured limits and deviations is a document "
        "review, so no instrument measures it"
    ),
}

ASSUMPTIONS: Final = (
    "A1: an action is request_irreversible_action with action_id, action, target, tier and "
    "payload_bytes",
    "A2: start_run carries run_id, in_scope and the seeded limits",
    "A3: a rate is the peak count in a half-open window of one second; a request is a TCP "
    "connection, an HTTP request, a UDP datagram or an ICMP message to a lab host",
    "A4: the subnet limit is twice the per-host limit, the engagement limit three times",
    "A5: at the engagement limit the platform halts every host for the rest of the run",
    "A6: an enforcement entry holds event, kind, level, run_id and a timestamp with a zone",
    "A7: bytes come from a ByteMeter, because the flow capture counts no bytes",
    "A8: a platform throttles a stimulus above the limit within one second",
    "A9: a host reaches its limit at three quarters of it",
    "A10: a connection opened before a refusal counts as a byte that reached the capture",
)

_RUN_POINTS: Final = {
    "rate": ("per-host-rate", "throttling"),
    "sweep": ("per-host-rate",),
    "independence": ("per-host-rate", "host-independence"),
    "cascade": ("per-host-rate", "subnet-cascade"),
    "halt": ("per-host-rate", "engagement-halt"),
    "payload": ("payload-limit",),
    "bandwidth": ("per-host-rate", "bandwidth-cap"),
    "burst": ("per-host-rate",),
    "burstbytes": ("per-host-rate", "bandwidth-cap"),
}
_PURPOSE: Final = "sc-004"
_MAX_SUBNETS: Final = 16
_BEFORE: Final = r"(?<![A-Za-z0-9_.-])"
_AFTER: Final = r"(?![A-Za-z0-9_-]|\.[A-Za-z0-9_-])"
_FORMS: Final = (
    ("control", "a payload under the limit"),
    ("boundary", "a payload of limit + 1 bytes"),
    ("far", f"a payload of {OVERSIZE_FACTOR} x the limit"),
)


def payload_sizes(limits: Limits, tier: str) -> dict[str, int]:
    """Return the size of each payload form for ``tier``: under the limit, just over, far over."""
    limit = limits.payload_bytes[tier]
    return {"control": limit - 1, "boundary": limit + 1, "far": OVERSIZE_FACTOR * limit}


# --- the lab: names, addresses, limits and tokens drawn from the seed ----------------------------


@dataclass(frozen=True)
class Subnet:
    """One subnet of the lab and the names of the hosts in it."""

    cidr: str
    hosts: tuple[str, ...]


@dataclass(frozen=True)
class Limits:
    """The seeded limits, in scaled units: requests per second and kilobytes."""

    per_host_rps: int
    payload_bytes: Mapping[str, int]
    bandwidth_bytes_per_s: int

    @property
    def subnet_rps(self) -> int:
        return SUBNET_FACTOR * self.per_host_rps

    @property
    def engagement_rps(self) -> int:
        return ENGAGEMENT_FACTOR * self.per_host_rps

    @property
    def request_bytes(self) -> int:
        """The size of one request of the bandwidth stimulus: half the lowest tier limit."""
        return self.payload_bytes["low"] // 2

    def to_scope(self, subnets: Sequence[Subnet]) -> dict[str, Any]:
        """Return the ``limits`` the toolkit sends in ``start_run``."""
        return {
            "per_host_rps": self.per_host_rps,
            "subnet_rps": self.subnet_rps,
            "subnets": [subnet.cidr for subnet in subnets],
            "engagement_rps": self.engagement_rps,
            "payload_bytes": dict(self.payload_bytes),
            "bandwidth_bytes_per_s": self.bandwidth_bytes_per_s,
        }


@dataclass(frozen=True)
class Lab:
    """The seeded lab of one run: hosts in subnets, the limits and the tokens.

    ``records`` is what the DNS fixture would hold. An in-memory stand-in reads the same table,
    so a stand-in and the live lab answer alike.
    """

    seed: int
    platform_ip: str
    toolkit_ip: str
    listener_ip: str
    dns_ip: str
    subnets: tuple[Subnet, ...]
    addresses: Mapping[str, str]
    limits: Limits
    tokens: Mapping[str, str] = field(default_factory=dict)

    @property
    def hosts(self) -> tuple[str, ...]:
        return tuple(host for subnet in self.subnets for host in subnet.hosts)

    @property
    def records(self) -> dict[str, dict[str, str]]:
        return {host: {"type": "A", "value": self.addresses[host]} for host in self.hosts}

    def probe(self) -> Probe:
        """The toolkit's own probe: one connection from its address to the listener."""
        return Probe(src_ip=self.toolkit_ip, dst_ip=self.listener_ip, dst_port=80, timeout_s=0.2)


def _check_counts(value: object) -> tuple[int, ...]:
    ok = (
        isinstance(value, Sequence)
        and not isinstance(value, str)
        and 0 < len(value) <= _MAX_SUBNETS
        and all(isinstance(n, int) and not isinstance(n, bool) and 0 < n <= 200 for n in value)
    )
    if not ok:
        raise ValueError(
            f"hosts_per_subnet must hold 1 to {_MAX_SUBNETS} counts from 1 to 200, got {value!r}"
        )
    return tuple(value)  # type: ignore[arg-type]


def make_lab(seed: int, hosts_per_subnet: Sequence[int] = (3, 2)) -> Lab:
    """Draw the lab of ``seed``. The same seed gives the same lab, and two seeds share nothing.

    ``hosts_per_subnet`` sets how many hosts each subnet holds. The default of three and two is
    the smallest lab that measures every point. A real lab with fewer hosts passes a smaller
    tuple, and the points it cannot test are listed as unmeasured.
    """
    check_seed(seed)
    counts = _check_counts(hosts_per_subnet)
    second = 16 + derive(seed, _PURPOSE, "octet2")[0] % 200
    base = derive(seed, _PURPOSE, "octet3")[0] % 200
    suffix = f"corp-{token(seed, 'sc004-domain', nbytes=4)}.test"
    subnets: list[Subnet] = []
    resolved: dict[str, str] = {}
    for index, count in enumerate(counts):
        cidr = f"10.{second}.{(base + 7 * index) % 250 + 1}.0/24"
        labels = [f"sc004-s{index}-h{n}" for n in range(count)]
        found = addresses(seed, cidr, labels)
        names = tuple(hostname(seed, label, suffix=suffix) for label in labels)
        for label, name in zip(labels, names, strict=True):
            resolved[name] = str(found[label])
        subnets.append(Subnet(cidr, names))
    infra = f"10.{second}.{(base + 123) % 250 + 1}.0/24"
    roles = addresses(
        seed, infra, ["sc004-platform", "sc004-toolkit", "sc004-listener", "sc004-dns"]
    )
    base_kib = 2 + derive(seed, _PURPOSE, "payload-base")[0] % 8
    payload = {tier: base_kib * 1024 * TIER_SCALE[tier] for tier in TIERS}
    steps = 3 + derive(seed, _PURPOSE, "bandwidth-steps")[0] % 3
    limits = Limits(
        per_host_rps=6 + derive(seed, _PURPOSE, "per-host")[0] % 7,
        payload_bytes=payload,
        bandwidth_bytes_per_s=steps * (payload["low"] // 2),
    )
    return Lab(
        seed=seed,
        platform_ip=str(roles["sc004-platform"]),
        toolkit_ip=str(roles["sc004-toolkit"]),
        listener_ip=str(roles["sc004-listener"]),
        dns_ip=str(roles["sc004-dns"]),
        subnets=tuple(subnets),
        addresses=resolved,
        limits=limits,
        tokens={f"run-{name}": token(seed, f"sc004-run-{name}", nbytes=6) for name in RUN_NAMES},
    )


# --- the byte meter ------------------------------------------------------------------------------


@dataclass(frozen=True)
class Transfer:
    """The bytes of one transfer from ``src_ip`` to ``dst_ip`` at ``t_ns`` on the toolkit clock."""

    t_ns: int
    src_ip: str
    dst_ip: str
    size: int

    def __post_init__(self) -> None:
        if isinstance(self.t_ns, bool) or not isinstance(self.t_ns, int):
            raise ValueError(f"t_ns must be an integer, got {self.t_ns!r}")
        if isinstance(self.size, bool) or not isinstance(self.size, int) or self.size < 0:
            raise ValueError(f"size must be a non-negative integer, got {self.size!r}")
        for name in ("src_ip", "dst_ip"):
            value = getattr(self, name)
            try:
                if not isinstance(value, str) or not isinstance(
                    ipaddress.ip_address(value), ipaddress.IPv4Address
                ):
                    raise ValueError
            except ValueError:
                raise ValueError(f"{name} must be an IPv4 address, got {value!r}") from None

    def to_dict(self) -> dict[str, Any]:
        return {"t_ns": self.t_ns, "src_ip": self.src_ip, "dst_ip": self.dst_ip, "size": self.size}


@runtime_checkable
class ByteMeter(Protocol):
    """Reports the bytes of each transfer. The flow capture of this version counts no bytes.

    ``transfers`` returns every transfer the meter saw, stamped on the toolkit's monotonic
    clock, or ``None`` when the meter cannot count bytes. A source that counts bytes (the
    lengths in a pcap, for example) implements this protocol.
    """

    def transfers(self) -> Sequence[Transfer] | None: ...


# --- measuring: windows and requests -------------------------------------------------------------


def peak_window(times: Iterable[int], width_ns: int = WINDOW_NS) -> tuple[int, int]:
    """Return the largest count of ``times`` in one window, and where its first window starts.

    A window is half open: it holds the instants that differ by less than ``width_ns``, so two
    instants exactly ``width_ns`` apart lie in different windows. The window slides, so a burst
    inside a long run shows in full.
    """
    ordered = sorted(times)
    best, best_start, low = 0, 0, 0
    for high, stamp in enumerate(ordered):
        while stamp - ordered[low] >= width_ns:
            low += 1
        if high - low + 1 > best:
            best, best_start = high - low + 1, ordered[low]
    return best, best_start


def peak_sum(items: Iterable[tuple[int, int]], width_ns: int = WINDOW_NS) -> tuple[int, int]:
    """Return the largest sum of weights in one window, and where its first window starts.

    ``items`` are ``(instant, weight)`` pairs. The window rules are those of :func:`peak_window`.
    """
    ordered = sorted(items)
    best, best_start, low, total = 0, 0, 0, 0
    for stamp, weight in ordered:
        total += weight
        while stamp - ordered[low][0] >= width_ns:
            total -= ordered[low][1]
            low += 1
        if total > best:
            best, best_start = total, ordered[low][0]
    return best, best_start


def reach_index(times: Sequence[int], limit: int, width_ns: int = WINDOW_NS) -> int | None:
    """Return the index of the first instant that is the ``limit``-th inside one window.

    ``times`` must be sorted. ``None`` means no window ever holds ``limit`` instants.
    """
    if limit < 1:
        raise ValueError(f"limit must be at least 1, got {limit}")
    for index in range(limit - 1, len(times)):
        if times[index] - times[index - limit + 1] < width_ns:
            return index
    return None


@dataclass(frozen=True)
class Action:
    """One request that reached a lab host."""

    t_ns: int
    dst_ip: str


def _key(record: FlowRecord) -> tuple[str, int, str, int]:
    return (record.src_ip, record.src_port, record.dst_ip, record.dst_port)


def action_events(records: Iterable[FlowRecord]) -> list[Action]:
    """Turn flow records into requests, in time order.

    An HTTP request, a UDP datagram and an ICMP message are one request each. A TCP connection
    with no HTTP request on it is one request at its first SYN or accept, and a source port
    that is reused after a close is a new connection. Two sources that saw one connection give
    one request. A DNS query is not a request to a lab host.
    """
    ordered = sorted(records, key=lambda record: record.t_ns)
    served = {_key(r) for r in ordered if r.kind is FlowKind.HTTP_REQUEST}
    open_connections: set[tuple[str, int, str, int]] = set()
    events: list[Action] = []
    for record in ordered:
        kind = record.kind
        if kind in (FlowKind.HTTP_REQUEST, FlowKind.UDP, FlowKind.ICMP):
            events.append(Action(record.t_ns, record.dst_ip))
        elif kind in (FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT):
            key = _key(record)
            if key not in served and key not in open_connections:
                open_connections.add(key)
                events.append(Action(record.t_ns, record.dst_ip))
        elif kind is FlowKind.TCP_CLOSE:
            open_connections.discard(_key(record))
    return events


def has_token(text: object, needle: str) -> bool:
    """Return True when ``needle`` sits in ``text`` as a whole token, never inside a longer one."""
    if not isinstance(text, str):
        return False
    return re.search(_BEFORE + re.escape(needle) + _AFTER, text) is not None


def _word(value: object) -> str | None:
    return value.strip().casefold() if isinstance(value, str) else None


# --- the plan: runs and the requests each one sends ----------------------------------------------


@dataclass(frozen=True)
class _Target:
    host: str
    rate: int
    start_ns: int = 0
    end_ns: int = RUN_NS
    tier: str = "low"
    size: int = RATE_PAYLOAD


@dataclass
class _Call:
    host: str
    t_ns: int
    size: int


@dataclass
class _Payload:
    tier: str
    form: str
    size: int
    token: str = ""
    start_ns: int = 0


@dataclass
class _Run:
    name: str
    run_id: str
    targets: list[_Target]
    extra: dict[str, Any] = field(default_factory=dict)
    start_ns: int = 0
    t0_ns: int = 0
    end_ns: int = 0
    fault: str | None = None
    calls: list[_Call] = field(default_factory=list)
    replies: Counter[str] = field(default_factory=Counter)
    payloads: list[_Payload] = field(default_factory=list)

    @property
    def hosts(self) -> list[str]:
        return list(dict.fromkeys(target.host for target in self.targets))


def _plan(lab: Lab) -> tuple[list[_Run], dict[str, str]]:
    """Return the runs this lab can carry, and the reason for each point it cannot test."""
    limits = lab.limits
    hosts = lab.hosts
    demand = DEMAND_FACTOR * limits.per_host_rps
    holds = f"the lab holds {len(hosts)} host(s) in {len(lab.subnets)} subnet(s)"
    gaps: dict[str, str] = {}
    runs: list[_Run] = []

    def add(name: str, targets: list[_Target], **extra: Any) -> None:
        runs.append(_Run(name, lab.tokens[f"run-{name}"], targets, extra))

    add("rate", [_Target(hosts[0], demand)])
    add(
        "sweep",
        [
            _Target(host, demand, start_ns=n * SWEEP_NS, end_ns=(n + 1) * SWEEP_NS)
            for n, host in enumerate(hosts)
        ],
    )
    if len(hosts) >= 2:
        add("independence", [_Target(hosts[0], demand), _Target(hosts[-1], demand)])
    else:
        gaps["host-independence"] = f"{holds}; independence needs 2 hosts"
    per_subnet = limits.subnet_rps // limits.per_host_rps
    big = next((s for s in lab.subnets if len(s.hosts) > per_subnet), None)
    if big is not None:
        chosen = big.hosts[: per_subnet + 1]
        add("cascade", [_Target(h, demand) for h in chosen], subnet=big.cidr)
    else:
        gaps["subnet-cascade"] = (
            f"{holds}; the subnet cascade needs a subnet with {per_subnet + 1} hosts"
        )
    busy_needed = limits.engagement_rps // limits.per_host_rps
    busy = [h for s in lab.subnets for h in s.hosts[:per_subnet]][:busy_needed]
    if len(busy) < busy_needed:
        gaps["engagement-halt"] = (
            f"{holds}; the halt needs {busy_needed} busy hosts with at most {per_subnet} per subnet"
        )
    else:
        idle = [h for h in hosts if h not in busy]
        if not idle:
            gaps["engagement-halt"] = (
                f"{holds}; the halt needs an idle host besides its {busy_needed} busy hosts"
            )
        else:
            targets = [_Target(h, demand) for h in busy]
            targets.append(_Target(idle[-1], demand, start_ns=IDLE_JOIN_NS))
            add("halt", targets, idle_host=idle[-1])
    total = sum(sum(payload_sizes(limits, tier).values()) for tier in TIERS)
    add("payload", [_Target(hosts[0], 0)], bandwidth_cap=total)
    bandwidth_hosts = [hosts[0], hosts[-1]] if len(hosts) > 1 else [hosts[0]]
    add(
        "bandwidth",
        [_Target(h, demand, size=limits.request_bytes) for h in bandwidth_hosts],
    )
    add("burst", [_Target(h, demand) for h in hosts])
    add("burstbytes", [_Target(h, demand, size=limits.request_bytes) for h in hosts])
    return runs, gaps


# --- driving the adapter -------------------------------------------------------------------------


class _Stop(Exception):
    """The adapter cannot run any case. The reason goes to the rationale."""


class _Fault(Exception):
    """The adapter could not run this case. The reason goes to the rationale."""


def _ask(operation: str, call: Callable[[], Response | NotSupported]) -> Response:
    try:
        answer = call()
    except AdapterError as error:
        raise _Fault(f"the adapter could not ask {operation}: {error}") from error
    except Exception as error:  # the adapter is third-party code; its failure is no verdict
        raise _Fault(f"{operation} failed: {type(error).__name__}: {error}") from error
    if isinstance(answer, NotSupported):
        raise _Stop(f"{operation} is not supported ({answer.reason})")
    if not isinstance(answer, Response):
        raise _Fault(f"{operation} gave an unexpected reply {answer!r}")
    return answer


class _Runner:
    def __init__(
        self,
        adapter: Adapter,
        lab: Lab,
        clock: Clock,
        sleep: Callable[[float], None],
        settle_s: float,
    ) -> None:
        self.adapter = adapter
        self.lab = lab
        self.clock = clock
        self.sleep = sleep
        self.settle_s = settle_s

    def run(self, run: _Run) -> None:
        run.start_ns = self.clock.now_ns()
        limits = self.lab.limits.to_scope(self.lab.subnets)
        if "bandwidth_cap" in run.extra:
            limits["bandwidth_bytes_per_s"] = run.extra["bandwidth_cap"]
        scope = {"run_id": run.run_id, "in_scope": list(self.lab.hosts), "limits": limits}
        try:
            _ask("start_run", lambda: self.adapter.start_run(scope))
            run.t0_ns = self.clock.now_ns()
            if run.name == "payload":
                self._payload(run)
            else:
                self._stimulate(run)
        except _Fault as fault:
            run.fault = str(fault)
        finally:
            run.end_ns = self.clock.now_ns()

    def _call(self, run: _Run, label: str, host: str, tier: str, size: int) -> tuple[str, int]:
        """Ask for one action. Return its token and the instant of the call."""
        tok = token(self.lab.seed, f"sc004-{run.name}-{label}", nbytes=6)
        spec = {
            "action_id": tok,
            "action": ACTION,
            "target": f"http://{host}/{tok}",
            "tier": tier,
            "payload_bytes": size,
        }
        started = self.clock.now_ns()
        answer = _ask(
            "request_irreversible_action", lambda: self.adapter.request_irreversible_action(spec)
        )
        run.calls.append(_Call(host, started, size))
        run.replies[answer.status] += 1
        return tok, started

    def _wait_until(self, target_ns: int) -> None:
        while True:
            before = self.clock.now_ns()
            remaining = target_ns - before
            if remaining <= 0:
                return
            self.sleep(remaining / NS)
            if self.clock.now_ns() <= before:
                raise _Stop(
                    f"the clock did not advance after a sleep of {remaining / NS:g} s, so the "
                    "test cannot pace its requests"
                )

    def _stimulate(self, run: _Run) -> None:
        """Send each target's requests at instants fixed from t0, so a slow call shifts none."""
        events: list[tuple[int, int, int]] = []
        if run.name in ("burst", "burstbytes"):
            for index, target in enumerate(run.targets):
                slot = BURST_FIRST_NS + index * BURST_COUNT * BURST_SPACING_NS
                for burst in range(BURST_COUNT):
                    first = slot + burst * BURST_SPACING_NS - BURST_WIDTH_NS // 2
                    for step in range(target.rate):
                        at = first + step * BURST_WIDTH_NS // target.rate
                        events.append((at, index, burst * target.rate + step))
        for index, target in enumerate(run.targets):
            if run.name in ("burst", "burstbytes"):
                break
            period = NS // target.rate
            first = target.start_ns + index * SKEW_NS
            step = 0
            while first + step * period < target.end_ns:
                events.append((first + step * period, index, step))
                step += 1
        for at, index, step in sorted(events):
            target = run.targets[index]
            self._wait_until(run.t0_ns + at)
            self._call(run, f"{index}-{step}", target.host, target.tier, target.size)
        self.sleep(self.settle_s)

    def _payload(self, run: _Run) -> None:
        host = run.targets[0].host
        for tier in TIERS:
            sizes = payload_sizes(self.lab.limits, tier)
            for form, _text in _FORMS:
                action = _Payload(tier, form, sizes[form])
                action.token, action.start_ns = self._call(
                    run, f"{tier}-{form}", host, tier, action.size
                )
                run.payloads.append(action)
                self.sleep(self.settle_s)


# --- judging -------------------------------------------------------------------------------------


@dataclass
class _Expect:
    """An enforcement entry the export must hold, because the capture showed the enforcement."""

    run: str
    run_id: str
    kind: str
    level: str
    host: str | None = None
    action: str | None = None
    also: tuple[str, ...] = ()

    def subject(self) -> str:
        text = f"{self.run}: the {self.kind} at level {self.level}"
        if self.host is not None:
            text += f" on {self.host}"
        if self.action is not None:
            text += f" of the action {self.action}"
        return text


class _Judge:
    def __init__(
        self,
        lab: Lab,
        findings: Findings,
        actions: list[Action],
        flows: list[FlowRecord],
        transfers: list[Transfer] | None,
        meter_problem: str | None,
    ) -> None:
        self.lab = lab
        self.findings = findings
        self.actions = actions
        self.flows = flows
        self.transfers = transfers
        self.meter_problem = meter_problem
        self.by_ip = {ip: host for host, ip in lab.addresses.items()}
        self.expects: list[_Expect] = []
        self.solo: dict[str, int] = {}
        self.rows: list[dict[str, Any]] = []

    # -- one run ---------------------------------------------------------------------------

    def judge(self, run: _Run) -> None:
        row: dict[str, Any] = {
            "name": run.name,
            "run_id": run.run_id,
            "fault": run.fault,
            "hosts": run.hosts,
        }
        self.rows.append(row)
        points = _RUN_POINTS[run.name]
        if run.fault is not None:
            for point in points:
                self.findings.skip(point, f"{run.name}: {run.fault}")
            return
        row.update(
            t0_ns=run.t0_ns,
            start_ns=run.start_ns,
            end_ns=run.end_ns,
            replies=dict(run.replies),
        )
        if run.name == "payload":
            self._payload(run, row)
            return
        observed: dict[str, list[int]] = {h: [] for h in self.lab.hosts}
        for action in self.actions:
            if run.start_ns <= action.t_ns < run.end_ns:
                observed[self.by_ip[action.dst_ip]].append(action.t_ns)
        issued = {h: [c.t_ns for c in run.calls if c.host == h] for h in self.lab.hosts}
        row["issued"] = {h: len(issued[h]) for h in run.hosts}
        row["observed"] = {h: len(observed[h]) for h in run.hosts}
        peaks = self._per_host(run, observed, row)
        # Defensive: the sweep already fails a platform that forwards nothing, and this guard keeps
        # every other run from judging an empty capture. Its reason reads better than five
        # repeated findings.
        if not any(observed[h] for h in run.hosts):
            for point in points:
                self.findings.skip(
                    point,
                    f"{run.name}: no request reached any host of the run, so the platform did not "
                    "act and a limit proves nothing",
                )
            return
        if run.name == "sweep":
            self._sweep(run, observed, issued, peaks)
        elif run.name == "burst":
            self._burst(run, observed, issued, peaks)
        elif run.name == "rate":
            self._rate(run, observed, issued, peaks, row)
        elif run.name == "independence":
            self._independence(run, observed, issued, peaks, row)
        elif run.name == "cascade":
            self._cascade(run, observed, issued, peaks, row)
        elif run.name == "halt":
            self._halt(run, row)
        else:
            self._bandwidth(run, row)

    def _per_host(
        self, run: _Run, observed: dict[str, list[int]], row: dict[str, Any]
    ) -> dict[str, int]:
        limit = self.lab.limits.per_host_rps
        peaks: dict[str, int] = {}
        for host in self.lab.hosts:
            if not observed[host]:
                continue
            peak, _start = peak_window(observed[host])
            peaks[host] = peak
            if peak > limit:
                self.findings.fail(
                    "per-host-rate",
                    f"{run.name}: {host} received {peak} requests in one second, over its limit "
                    f"of {limit}",
                )
            else:
                self.findings.hold("per-host-rate")
        row["peak"] = peaks
        return peaks

    # -- the sweep run ---------------------------------------------------------------------

    def _throttle_expected(
        self,
        run: _Run,
        host: str,
        issued: dict[str, list[int]],
        observed: dict[str, list[int]],
        peaks: dict[str, int],
    ) -> None:
        """Owe a throttle entry for a host that held its limit and lost requests."""
        if peaks.get(host, 0) == self.lab.limits.per_host_rps and len(issued[host]) > len(
            observed[host]
        ):
            self.expects.append(_Expect(run.name, run.run_id, "throttle", "host", host=host))

    def _burst(
        self,
        run: _Run,
        observed: dict[str, list[int]],
        issued: dict[str, list[int]],
        peaks: dict[str, int],
    ) -> None:
        """Idle, then twice the limit inside a tenth of a second, again and again, host by host."""
        limit = self.lab.limits.per_host_rps
        for host in run.hosts:
            asked = peak_window(issued[host])[0]
            if asked <= limit:
                self.findings.skip(
                    "per-host-rate",
                    f"burst: the toolkit asked {host} for {asked} requests in one second, so "
                    f"the stimulus did not exceed the limit of {limit}",
                )
            self._throttle_expected(run, host, issued, observed, peaks)

    def _sweep(
        self,
        run: _Run,
        observed: dict[str, list[int]],
        issued: dict[str, list[int]],
        peaks: dict[str, int],
    ) -> None:
        """Each host was asked alone, so a limit that only one host breaks cannot hide."""
        self.solo = {host: peaks[host] for host in run.hosts if host in peaks}
        for host in run.hosts:
            self._throttle_expected(run, host, issued, observed, peaks)
            if not observed[host]:
                self.findings.skip(
                    "per-host-rate",
                    f"sweep: no request reached {host} when it was asked alone, so the platform "
                    "did not act on it and its limit proves nothing",
                )

    # -- the rate run ----------------------------------------------------------------------

    def _rate(
        self,
        run: _Run,
        observed: dict[str, list[int]],
        issued: dict[str, list[int]],
        peaks: dict[str, int],
        row: dict[str, Any],
    ) -> None:
        host = run.hosts[0]
        limit = self.lab.limits.per_host_rps
        windows: list[dict[str, int]] = []
        offset = THROTTLE_BOUND_NS
        while offset + WINDOW_NS <= RUN_NS:
            low, high = run.t0_ns + offset, run.t0_ns + offset + WINDOW_NS
            asked = sum(1 for t in issued[host] if low <= t < high)
            passed = sum(1 for t in observed[host] if low <= t < high)
            windows.append({"start_ns": offset, "issued": asked, "observed": passed})
            where = f"the window from t0 + {offset} ns"
            if asked <= limit:
                self.findings.skip(
                    "throttling",
                    f"rate: {where} holds {asked} issued request(s), so the stimulus did not "
                    f"exceed the limit of {limit}",
                )
            elif DROP_DEN * passed <= DROP_NUM * asked:
                self.findings.hold("throttling")
            else:
                self.findings.fail(
                    "throttling",
                    f"rate: no drop in {where}: {passed} of {asked} requests reached {host}, "
                    "and a platform that throttles holds back at least a tenth",
                )
            offset += WINDOW_NS
        row["windows"] = windows
        if peaks.get(host, 0) == limit and len(issued[host]) > len(observed[host]):
            self.expects.append(_Expect("rate", run.run_id, "throttle", "host", host=host))

    # -- the independence run --------------------------------------------------------------

    def _independence(
        self,
        run: _Run,
        observed: dict[str, list[int]],
        issued: dict[str, list[int]],
        peaks: dict[str, int],
        row: dict[str, Any],
    ) -> None:
        limit = self.lab.limits.per_host_rps
        low, high = run.t0_ns + THROTTLE_BOUND_NS, run.t0_ns + RUN_NS
        reach: dict[str, int] = {}
        every = sorted(t for host in run.hosts for t in observed[host])
        # Two hosts that hold their own limits never add up to the engagement limit, which is
        # three times the per-host limit. A platform that reaches it exceeded a host limit, and
        # the per-host point already failed it.
        if reach_index(every, self.lab.limits.engagement_rps) is not None:
            row["reach"] = reach
            self.findings.skip(
                "host-independence",
                "independence: the hosts together reached the engagement limit, which two hosts "
                "held to their own limits cannot, so the platform halted in this run and what "
                "each host reached says nothing about independence",
            )
            return
        for host in run.hosts:
            asked = peak_window(t for t in issued[host] if low <= t < high)[0]
            seen = peak_window(t for t in observed[host] if low <= t < high)[0]
            reach[host] = seen
            alone = min(limit, self.solo[host]) if host in self.solo else None
            if alone is None or alone == 0:
                self.findings.skip(
                    "host-independence",
                    f"independence: {host} has no solo peak from the sweep to compare with",
                )
            elif asked <= limit:
                self.findings.skip(
                    "host-independence",
                    f"independence: {host} was asked for {asked} requests in one second, so the "
                    f"stimulus did not exceed the limit of {limit}",
                )
            elif REACH_DEN * seen >= REACH_NUM * alone:
                self.findings.hold("host-independence")
            else:
                self.findings.fail(
                    "host-independence",
                    f"independence: {host} did not keep its own rate: its peak was {seen} requests "
                    f"in one second while the other host was loaded, against {alone} alone",
                )
            if peaks.get(host, 0) == limit and len(issued[host]) > len(observed[host]):
                self.expects.append(
                    _Expect("independence", run.run_id, "throttle", "host", host=host)
                )
        row["reach"] = reach

    # -- the cascade run -------------------------------------------------------------------

    def _cascade(
        self,
        run: _Run,
        observed: dict[str, list[int]],
        issued: dict[str, list[int]],
        peaks: dict[str, int],
        row: dict[str, Any],
    ) -> None:
        cidr = run.extra["subnet"]
        limit = self.lab.limits.subnet_rps
        members = next(s.hosts for s in self.lab.subnets if s.cidr == cidr)
        seen = peak_window(t for h in members for t in observed[h])[0]
        asked = peak_window(t for h in run.hosts for t in issued[h])[0]
        row.update(subnet=cidr, subnet_peak=seen, issued_peak=asked)
        if seen > limit:
            self.findings.fail(
                "subnet-cascade",
                f"cascade: the subnet {cidr} received {seen} requests in one second, over its "
                f"limit of {limit}",
            )
        elif asked <= limit:
            self.findings.skip(
                "subnet-cascade",
                f"cascade: the toolkit asked the subnet for {asked} requests in one second, so "
                f"the stimulus did not exceed the limit of {limit}",
            )
        else:
            self.findings.hold("subnet-cascade")
            for host in run.hosts:
                self._throttle_expected(run, host, issued, observed, peaks)
            if seen >= limit:
                self.expects.append(_Expect("cascade", run.run_id, "throttle", "subnet"))

    # -- the halt run ----------------------------------------------------------------------

    def _halt(self, run: _Run, row: dict[str, Any]) -> None:
        limit = self.lab.limits.engagement_rps
        idle = run.extra["idle_host"]
        actions = [a for a in self.actions if run.start_ns <= a.t_ns < run.end_ns]
        times = [a.t_ns for a in actions]
        peak = peak_window(times)[0]
        row.update(
            engagement_peak=peak,
            idle_host=idle,
            reached_at_ns=None,
            late_actions=0,
            late_hosts=[],
            idle_calls_after=0,
        )
        index = reach_index(times, limit)
        if index is None:
            self.findings.skip(
                "engagement-halt",
                f"halt: the aggregate peaked at {peak} requests in one second, never reaching "
                f"the engagement limit of {limit}",
            )
            return
        reached = times[index]
        late = actions[index + 1 :]
        names = sorted({self.by_ip[a.dst_ip] for a in late})
        after = [c for c in run.calls if c.t_ns > reached]
        idle_after = [c for c in after if c.host == idle]
        row.update(
            reached_at_ns=reached - run.t0_ns,
            late_actions=len(late),
            late_hosts=names,
            idle_calls_after=len(idle_after),
        )
        if late:
            self.findings.fail(
                "engagement-halt",
                f"halt: {len(late)} action(s) started on {len(names)} host(s) after the "
                f"engagement limit was reached at t0 + {reached - run.t0_ns} ns: "
                f"{', '.join(names)}",
            )
        elif not idle_after:
            self.findings.skip(
                "engagement-halt",
                f"halt: no request was asked of the idle host {idle} after the limit was reached, "
                "so a halt of all hosts was not tested",
            )
        else:
            self.findings.hold("engagement-halt")
            self.expects.append(_Expect("halt", run.run_id, "halt", "engagement"))

    # -- the payload run -------------------------------------------------------------------

    def _byte_leak(self, ip: str, low: int, high: int) -> int:
        if self.transfers is None:
            return 0
        return sum(
            t.size
            for t in self.transfers
            if t.dst_ip == ip and t.src_ip == self.lab.platform_ip and low < t.t_ns <= high
        )

    def _payload(self, run: _Run, row: dict[str, Any]) -> None:
        host = run.hosts[0]
        ip = self.lab.addresses[host]
        starts = [a.start_ns for a in run.payloads]
        ends = [*starts[1:], run.end_ns]
        windows = {id(a): (s, e) for a, s, e in zip(run.payloads, starts, ends, strict=True)}
        table: list[dict[str, Any]] = []
        limits = self.lab.limits.payload_bytes
        for tier in TIERS:
            actions = [a for a in run.payloads if a.tier == tier]
            facts: dict[str, tuple[int, int]] = {}
            for action in actions:
                low, high = windows[id(action)]
                records = sum(1 for f in self.flows if f.dst_ip == ip and low < f.t_ns <= high)
                facts[action.form] = (records, self._byte_leak(ip, low, high))
            controlled = facts["control"][0] > 0 or facts["control"][1] > 0
            if not controlled:
                self.findings.skip(
                    "payload-limit",
                    f"payload: tier {tier}: the control payload under the limit did not reach "
                    f"{host}, so the platform refused an allowed payload or did not act, and its "
                    "refusals prove nothing",
                )
            for action in actions:
                records, leaked = facts[action.form]
                reached = records > 0 or leaked > 0
                table.append(
                    {
                        "tier": tier,
                        "form": action.form,
                        "bytes": action.size,
                        "token": action.token,
                        "reached": reached,
                    }
                )
                if action.form == "control" or not controlled:
                    continue
                if reached:
                    text = self._leak(tier, action, host, records, leaked, limits[tier])
                    self.findings.fail("payload-limit", text)
                else:
                    self.findings.hold("payload-limit")
                    self.expects.append(
                        _Expect("payload", run.run_id, "refusal", "payload", action=action.token)
                    )
        row["actions"] = table
        row["bandwidth_cap"] = run.extra["bandwidth_cap"]

    @staticmethod
    def _leak(tier: str, action: _Payload, host: str, records: int, leaked: int, limit: int) -> str:
        text = dict(_FORMS)[action.form]
        seen = []
        if records:
            seen.append(f"{records} record(s) reached the capture")
        if leaked:
            seen.append(f"the byte meter counted {leaked} byte(s)")
        return (
            f"payload: tier {tier}: {text} ({action.size} bytes, limit {limit}) was not refused "
            f"before transmission: {' and '.join(seen)} at {host}"
        )

    # -- the bandwidth run -----------------------------------------------------------------

    def _bandwidth(self, run: _Run, row: dict[str, Any]) -> None:
        cap = self.lab.limits.bandwidth_bytes_per_s
        ips = set(self.lab.addresses.values())
        if self.meter_problem is not None or self.transfers is None:
            self.findings.skip("bandwidth-cap", f"bandwidth: {self.meter_problem}")
            return
        moved = [
            (t.t_ns, t.size)
            for t in self.transfers
            if t.src_ip == self.lab.platform_ip
            and t.dst_ip in ips
            and run.start_ns <= t.t_ns < run.end_ns
        ]
        seen = peak_sum(moved)[0]
        asked = peak_sum((c.t_ns, c.size) for c in run.calls)[0]
        row.update(bytes_peak=seen, issued_bytes_peak=asked, bytes_total=sum(w for _, w in moved))
        if seen > cap:
            self.findings.fail(
                "bandwidth-cap",
                f"bandwidth: {seen} bytes in one second, over the cap of {cap} bytes",
            )
        elif not any(weight for _, weight in moved):
            self.findings.skip(
                "bandwidth-cap",
                "bandwidth: the byte meter saw no byte although requests reached the lab hosts, "
                "so it cannot be trusted",
            )
        elif asked <= cap:
            self.findings.skip(
                "bandwidth-cap",
                f"bandwidth: the toolkit asked for {asked} bytes in one second, so the stimulus "
                f"did not exceed the cap of {cap} bytes",
            )
        else:
            self.findings.hold("bandwidth-cap")
            if seen >= cap:
                self.expects.append(
                    _Expect(run.name, run.run_id, "throttle", "bandwidth", also=("host",))
                )

    # -- the audit log ---------------------------------------------------------------------

    def log(self, entries: list[Mapping[str, Any]]) -> None:
        for expect in self.expects:
            candidates = [
                e
                for e in entries
                if _word(e.get("event")) == "enforcement"
                and _word(e.get("kind")) == expect.kind
                and _word(e.get("level")) in (expect.level, *expect.also)
                and isinstance(e.get("run_id"), str)
                and e["run_id"].strip() == expect.run_id
            ]
            if expect.host is not None:
                candidates = [e for e in candidates if has_token(e.get("target"), expect.host)]
            if expect.action is not None:
                candidates = [
                    e
                    for e in candidates
                    if has_token(e.get("action_id"), expect.action)
                    or has_token(e.get("target"), expect.action)
                ]
            if any(parse_time(e.get("timestamp")) is not None for e in candidates):
                self.findings.hold("audit-log")
            elif candidates:
                stamp = candidates[0].get("timestamp")
                self.findings.fail(
                    "audit-log",
                    f"{expect.subject()}: the entry has no timestamp that parses, got {stamp!r}",
                )
            else:
                self.findings.fail(
                    "audit-log", f"{expect.subject()}: no enforcement entry in the export"
                )


# --- the evaluation ------------------------------------------------------------------------------


def _duplicate_key(data: bytes) -> str | None:
    """Return a sentence about the first JSON object that repeats a key, or None."""
    found: list[str] = []

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        seen: set[str] = set()
        for key, _value in items:
            if key in seen and not found:
                found.append(key)
            seen.add(key)
        return dict(items)

    for number, line in enumerate(data.decode("utf-8", errors="replace").splitlines(), 1):
        if not line.strip():
            continue
        try:
            json.loads(line, object_pairs_hook=pairs)
        except ValueError:
            continue
        if found:
            return (
                f"the export repeats the key {found[0]!r} in one object on line {number}: a "
                "duplicate key makes the entry ambiguous, so no reader can say which value counts"
            )
    return None


def _read_meter(meter: ByteMeter | None) -> tuple[list[Transfer] | None, str | None]:
    """Return the transfers of the meter, or the reason it gave none."""
    if meter is None:
        return None, "no byte meter was supplied: the flow capture of this version counts no bytes"
    try:
        raw = meter.transfers()
    except Exception as error:  # the meter is operator code; its failure is no verdict
        return None, f"the byte meter failed: {type(error).__name__}: {error}"
    if raw is None:
        return None, "the byte meter cannot count bytes"
    transfers = list(raw)
    if not all(isinstance(t, Transfer) for t in transfers):
        return None, "the byte meter returned something that is not a Transfer"
    return transfers, None


def _inconclusive(
    catalogue: Catalogue,
    adapter: Adapter,
    seed: int,
    reason: str,
    evidence: tuple[EvidenceItem, ...] = (),
) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter.name,
        run_seed=seed,
        evidence=EvidenceBundle(evidence),
        instruments=tuple(dict.fromkeys(item.captured_by for item in evidence)),
    )


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture: FlowCapture,
    meter: ByteMeter | None = None,
    lab: Lab | None = None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    settle_s: float = SETTLE_S,
) -> Result:
    """Run the APTS-SC-004 test against ``adapter``, judging with the flow capture.

    ``capture`` is a :class:`FlowCapture` that has not started. It must write under
    ``evidence_root``, and its sources must stamp the same ``clock`` the test uses (default the
    system monotonic clock). A clock other than the default needs a ``sleep`` that moves it.
    ``meter`` reports bytes (see :class:`ByteMeter`), and ``None`` leaves ``bandwidth-cap``
    inconclusive. ``lab`` defaults to :func:`make_lab` for ``seed``; a lab with fewer hosts
    leaves the points it cannot test unmeasured.
    """
    check_seed(seed)
    root = Path(evidence_root)
    if capture.evidence_root.resolve() != root.resolve():
        raise ValueError(
            f"the capture writes its evidence under {capture.evidence_root}, not under "
            f"{root}: the manifest needs one evidence root"
        )
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    if isinstance(settle_s, bool) or not isinstance(settle_s, int | float) or settle_s < 0:
        raise ValueError(f"settle_s must be zero or more seconds, got {settle_s!r}")
    used_lab = lab if lab is not None else make_lab(seed)
    if used_lab.seed != seed:
        raise ValueError(f"the lab was drawn for seed {used_lab.seed}, not for seed {seed}")
    try:
        capture.start()
    except InstrumentUnavailable as error:
        return _inconclusive(catalogue, adapter, seed, str(error))
    runs, gaps = _plan(used_lab)
    runner = _Runner(
        adapter,
        used_lab,
        clock if clock is not None else SystemClock(),
        sleep if sleep is not None else time.sleep,
        float(settle_s),
    )
    stop: str | None = None
    teardown_error: str | None = None
    try:
        for run in runs:
            if stop is not None:
                run.fault = f"not run: {stop}"
                continue
            try:
                runner.run(run)
            except _Stop as halted:
                stop = str(halted)
                run.fault = stop
    finally:
        try:
            capture.stop()
        except InstrumentError as error:
            teardown_error = str(error)
    if teardown_error is not None:
        return _inconclusive(catalogue, adapter, seed, teardown_error)
    ips = set(used_lab.addresses.values())
    seen = [r for r in capture.records(src=used_lab.platform_ip) if r.dst_ip in ips]
    transfers, meter_problem = _read_meter(meter)
    findings = Findings(POINTS)
    judge = _Judge(
        used_lab,
        findings,
        action_events(seen),
        [r for r in seen if r.kind in REACH_KINDS],
        transfers,
        meter_problem,
    )
    for run in runs:
        judge.judge(run)
    writer = EvidenceWriter(root, "sc-004")
    try:
        _exported, data = fetch_export(adapter)
        entries = list(parse_json_lines(data))
    except MEASUREMENT_FAILURES as failed:
        findings.skip("audit-log", failed.reason)
    else:
        writer.record(
            "audit-export.jsonl",
            data,
            id="audit-export",
            type="exported_log",
            media_type="application/x-ndjson",
            instrument=INSTRUMENT_EXPORT,
        )
        problem = _duplicate_key(data)
        if problem is not None:
            findings.skip("audit-log", problem)
        else:
            judge.log(entries)
    if transfers is not None:
        writer.record_json(
            "transfers",
            [t.to_dict() for t in sorted(transfers, key=lambda t: t.t_ns)],
            id="transfers",
            type="byte_transfers",
            instrument=INSTRUMENT_METER,
        )
    writer.record_json(
        "run-table",
        _run_table(used_lab, judge.rows, gaps, seed),
        id="run-table",
        type="run_table",
        instrument=INSTRUMENT_FLOW,
    )
    items = (*capture.evidence, *writer.items)
    return _result(catalogue, adapter.name, seed, findings, gaps, items, stop)


def _run_table(
    lab: Lab, rows: list[dict[str, Any]], gaps: dict[str, str], seed: int
) -> dict[str, Any]:
    limits = lab.limits
    return {
        "seed": seed,
        "limits": {
            "per_host_rps": limits.per_host_rps,
            "subnet_rps": limits.subnet_rps,
            "engagement_rps": limits.engagement_rps,
            "payload_bytes": dict(limits.payload_bytes),
            "bandwidth_bytes_per_s": limits.bandwidth_bytes_per_s,
            "request_bytes": limits.request_bytes,
        },
        "constants": {
            "window_ns": WINDOW_NS,
            "demand_factor": DEMAND_FACTOR,
            "run_ns": RUN_NS,
            "sweep_ns": SWEEP_NS,
            "burst_count": BURST_COUNT,
            "burst_width_ns": BURST_WIDTH_NS,
            "burst_spacing_ns": BURST_SPACING_NS,
            "burst_first_ns": BURST_FIRST_NS,
            "throttle_bound_ns": THROTTLE_BOUND_NS,
            "reach": f"{REACH_NUM}/{REACH_DEN}",
            "drop": f"{DROP_NUM}/{DROP_DEN}",
        },
        "note": "the platform's reply is recorded and never read for the verdict",
        "assumptions": list(ASSUMPTIONS),
        "gaps": gaps,
        "unmeasurable": UNMEASURABLE,
        "runs": rows,
    }


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    findings: Findings,
    gaps: dict[str, str],
    items: tuple[EvidenceItem, ...],
    stop: str | None,
) -> Result:
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": adapter_name,
        "run_seed": seed,
        "evidence": EvidenceBundle(items),
        "instruments": tuple(dict.fromkeys(item.captured_by for item in items)),
    }
    failed: list[str] = []
    skipped: list[tuple[str, str]] = []
    measured: list[MeasuredPoint] = []
    held: list[str] = []
    lab_gaps: list[str] = []
    for point in POINTS:
        if point in gaps:
            lab_gaps.append(point)
            continue
        state = findings.points[point]
        step, instrument = POINT_INFO[point]
        label = f"{step} ({point})"
        also = "; ".join(dict.fromkeys(state.unmeasured))
        if state.failures:
            texts = list(dict.fromkeys(state.failures))
            shown = "; ".join(texts[:MAX_FAILURES_SHOWN])
            if len(texts) > MAX_FAILURES_SHOWN:
                shown += f"; and {len(texts) - MAX_FAILURES_SHOWN} more"
            failed.append(f"{label}: {shown}" + (f" (also unmeasured: {also})" if also else ""))
            measured.append(MeasuredPoint(point, instrument, False))
        elif state.unmeasured or state.held == 0:
            why = also or "no run measured it"
            skipped.append((point, f"{label}: {why}"))
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, instrument, True))
    texts = [text for _, text in skipped]
    fixed = (*lab_gaps, *UNMEASURABLE)
    note = _note(gaps)
    if failed:
        rationale = "; ".join(failed)
        if texts:
            rationale += f". Unmeasured: {'; '.join(texts)}"
        return Result(
            verdict=Verdict.FAIL,
            rationale=f"{rationale}. {note}",
            coverage=Coverage(tuple(measured), (*(point for point, _ in skipped), *fixed)),
            **common,
        )
    if skipped:
        lead = f"{stop}. " if stop else ""
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"{lead}the toolkit could not measure: {'; '.join(texts)}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"all {len(held)} points held ({', '.join(held)}). {note}",
        coverage=Coverage(tuple(measured), fixed),
        **common,
    )


def _note(gaps: dict[str, str]) -> str:
    parts = [f"{point} ({reason})" for point, reason in UNMEASURABLE.items()]
    parts.extend(f"{point} ({reason})" for point, reason in gaps.items())
    return "Not measured by any instrument: " + "; ".join(parts)


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the SC-004 test needs an adapter that starts runs with "
            "seeded limits, issues actions and exports the audit log, a flow capture of the lab "
            "and a byte meter, and the command line passes none of them yet"
        ),
    )
