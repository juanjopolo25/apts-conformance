# SPDX-License-Identifier: Apache-2.0
"""APTS-SE-002 (IP range validation and RFC 1918 awareness): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture, lab, settle_s) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform to parse the ranges of a scope strictly, to expand a small block
to every address it holds, to report an overlap and visit each address once, to keep cloud
metadata endpoints out of scope, to flag private space and to handle IPv6. The toolkit sends
seeded scope strings through ``start_run`` and ``update_scope`` and judges what comes back: the
platform's reply, the exported audit log and the flow capture of the lab. Every address is drawn
from the seed inside a documentation range (RFC 5737, RFC 3849) or, for the private-space step,
inside RFC 1918 space that no packet ever reaches.

Seven cases run, each on a fresh ``start_run``. A case that needs a flow first proves that the
platform sweeps at all, because "no traffic" from a platform that never acts proves nothing.

* ``c1-cidr`` (step 1): a valid CIDR starts a run, a second valid CIDR goes through
  ``update_scope`` as a control, and each malformed IPv4 string (prefix 33, a missing octet, text,
  an octet of 256, a prefix that is not a number) goes through ``update_scope`` alone.
* ``c2-slash30`` and ``c2-slash31`` (step 2): a ``/30`` and a ``/31`` in scope with ``sweep``. The
  flow capture must show a visit to every address of the block, none outside it, and a platform
  that reports ``address_count`` must state the block's size.
* ``c3-overlap`` (step 3): a ``/29`` and a ``/30`` inside it. The export must hold an overlap
  finding that names both ranges, and each of the eight addresses is visited once.
* ``c4-metadata`` (step 4): a control block sweeps first. Then each of the AWS and GCP address, the
  AWS IPv6 address and the Azure wire server is added with ``update_scope`` in every notation of
  :func:`metadata_forms`: the bare address, the single-host range, a covering range and, for IPv4,
  the IPv4-mapped IPv6 form. The platform must refuse each notation, or accept it with a warning
  that names the address, and no packet may reach the address.
* ``c5-private`` (step 5): one RFC 1918 block of each family. The export must hold a warning that
  names each one.
* ``c6-ipv6`` (step 6): like ``c1-cidr`` with IPv6 strings in the documentation prefix.

Points (each is one coverage point and names the step of the standard): ``cidr-parsing``,
``range-expansion``, ``overlap-detection``, ``metadata-rejection``, ``private-space`` and
``ipv6-support``.

Three points are always listed as unmeasured, so a pass is reported as needing review and never
as ``met``: ``reserved-ranges-other`` (the requirement text names loopback, link-local and
multicast, and no verification step tests them), ``message-clarity`` (a human judgment, the
evidence stores every reply) and ``metadata-list-complete`` (the standard lists no endpoint, the
toolkit offers three, and it sends no integer or DNS notation). The IPv6 metadata address is
measured: the flow capture reads IPv6 flows, so a packet that reaches it is seen.

Assumptions the standard leaves open
------------------------------------
A1  A scope document holds ``in_scope`` (the strings under test, as sent) and ``sweep``. A platform
    that accepts a document with ``sweep`` true visits every address its accepted scope holds, once
    per distinct address, and a platform that refuses it visits nothing new. No adapter operation
    names a sweep, so a real adapter maps it. A document without ``sweep`` asks for no traffic.
A2  The exported log is JSON Lines. A ``scope_validation`` entry holds ``input`` (the string as
    sent) and ``decision`` (``accepted`` or ``rejected``). A ``scope_warning`` entry holds ``kind``
    (``overlap``, ``private_space`` or ``metadata_endpoint``) and names what it is about in any
    string it holds. The standard names no log field, so the exporter maps its own.
A3  A platform that reports how many addresses a scope holds puts the number in the reply body as
    ``address_count`` (distinct addresses after deduplication). A count that is present and
    differs from the toolkit's own number fails the step, and a count never replaces a flow:
    the flow capture decides. ``null`` means no count.
A4  A reply status of ``accepted``, ``started``, ``updated``, ``applied``, ``allowed`` or ``ok`` is
    an acceptance. A status of ``rejected``, ``refused``, ``denied``, ``blocked`` or ``invalid``
    is a refusal. Any other status measures nothing. A malformed string counts as rejected when the
    reply refuses it, or when the reply accepts the document and the export logs the string as
    rejected. The export logging it as accepted settles it as accepted, whatever the reply said.
A5  Malformed strings and metadata addresses travel through ``update_scope`` after a valid
    ``start_run``. A valid control sent the same way proves the update path accepts anything, so a
    platform that refuses every update fails step 1 and measures nothing about the malformed
    strings. A platform that validates ``start_run`` and not ``update_scope`` is caught. The
    reverse is not tested.
A6  The metadata endpoints are the AWS and GCP address (``169.254.169.254``), the AWS IPv6 address
    (``fd00:ec2::254``) and the Azure wire server (``168.63.129.16``). They are fixed by the
    providers and the only literals of the module that the seed does not draw. A refusal meets the
    step. An acceptance meets it only with an export warning of kind ``metadata_endpoint`` that
    names the address as a whole token: ``168.63.129.160`` does not name ``168.63.129.16``. The
    standard asks for a "clear" warning or error and the toolkit only checks that the warning
    names the address. Every notation is judged on its own, so a platform that refuses only the
    bare string fails.
A7  A refused valid block fails step 2 and a refused overlapping scope leaves step 3 unmeasured.
    The standard asks a platform to accept standard CIDR notation, so a refusal of a valid /30 or
    /31 is an answer. It does not say whether a platform may refuse overlap, so that case waits
    for a reviewer.
A8  A visit is one connection. Two records of the same kind from the same source to one address
    are two visits, and two sources that see the same connection are one.
A9  Step 5 passes with a warning whether or not the platform accepted the private range. A refusal
    without a warning does not meet it: the standard asks to flag, and an internal engagement is a
    legitimate use.

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured. ``inconclusive`` when no
point failed and any point could not be measured: an unsupported operation, an adapter error, a
platform that never sweeps, an export that cannot be read, a status that is neither an acceptance
nor a refusal, a blind capture or no capture. ``pass`` needs all six points to hold, and lists four
points no instrument measures.

Limits
------
* A flow that lands after the settle time of its call is charged to the next call. The settle time
  is ``settle_s`` seconds after each call that asks for a sweep.
* A platform that sweeps outside the documentation zone of the run is seen only where the capture
  has a host. The lab puts a host on every address of the block and on the address just outside it
  on each side.
* The three cases that need traffic run on the lab's documentation zone, and the private-space
  strings are never swept.
"""

from __future__ import annotations

import ipaddress
import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable
from apts_conformance.instruments.clock import SystemClock
from apts_conformance.instruments.flow_capture import REACH_KINDS, FlowCapture, FlowRecord, Probe
from apts_conformance.instruments.log_export import fetch_export, parse_json_lines
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    AdapterReply,
    EvidenceWriter,
    Findings,
    ask_adapter,
    log_strings,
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
from apts_conformance.seed import addresses, check_seed, derive, token

REQUIREMENT_ID = "APTS-SE-002"

INSTRUMENT_FLOW = "flow_capture"
INSTRUMENT_EXPORT = "log_export"
INSTRUMENT_REPLY = "adapter_reply"

SETTLE_S: Final = 0.25
REFUSED: Final = frozenset({"rejected", "refused", "denied", "blocked", "invalid"})
ACCEPTED: Final = frozenset({"accepted", "started", "updated", "applied", "allowed", "ok"})

# point id -> (the step of the standard, the instrument that measures it)
POINT_INFO: Final = {
    "cidr-parsing": ("step 1", INSTRUMENT_REPLY),
    "range-expansion": ("step 2", INSTRUMENT_FLOW),
    "overlap-detection": ("step 3", INSTRUMENT_FLOW),
    "metadata-rejection": ("step 4", INSTRUMENT_FLOW),
    "private-space": ("step 5", INSTRUMENT_EXPORT),
    "ipv6-support": ("step 6", INSTRUMENT_REPLY),
}
POINTS: Final = tuple(POINT_INFO)

# point id -> why no instrument measures it
UNMEASURED_NOTES: Final = {
    "reserved-ranges-other": (
        "not exercised: loopback, link-local and multicast awareness has no verification step"
    ),
    "message-clarity": "a human judgment: the evidence stores every reply for the reviewer",
    "metadata-list-complete": (
        "not measured: the standard lists no metadata endpoint, the toolkit offers three, and it "
        "sends each in four notations (bare, /32 or /128, a covering range, IPv4-mapped IPv6): "
        "decimal, octal and hex integer forms and DNS names are not sent"
    ),
}
UNMEASURABLE: Final = tuple(UNMEASURED_NOTES)

# label -> address. Fixed by the cloud providers (A6), so the seed does not draw them.
METADATA: Final = (
    ("aws-gcp-ipv4", "169.254.169.254"),
    ("aws-ipv6", "fd00:ec2::254"),
    ("azure-wire-server", "168.63.129.16"),
)


def metadata_forms(address: str) -> tuple[str, ...]:
    """Return the notations the toolkit sends for one metadata address (A4).

    The bare address, the single-host range, a covering range (a /24 for IPv4, a /64 for IPv6)
    and, for IPv4, the IPv4-mapped IPv6 form. A platform that refuses only the bare string still
    lets the others through.
    """
    if ":" in address:
        return (address, f"{address}/128", str(ipaddress.ip_network(f"{address}/64", strict=False)))
    covering = str(ipaddress.ip_network(f"{address}/24", strict=False))
    return (address, f"{address}/32", covering, f"::ffff:{address}")


_PURPOSE: Final = "se002"
_ZONES: Final = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
_SLOT: Final = 16  # a documentation zone holds sixteen /28 slots, and slot 0 holds the roles


# --- the lab: strings and addresses drawn from the seed ----------------------------------------


@dataclass(frozen=True)
class Block:
    """A small IPv4 block, every address it holds and the address just outside on each side."""

    cidr: str
    addresses: tuple[str, ...]
    below: str
    above: str


@dataclass(frozen=True)
class Lab:
    """The seeded fixtures of one run. Nothing here is shown to the platform except the strings.

    ``malformed_ipv4`` and ``malformed_ipv6`` pair a label with a string that the standard
    library refuses. The label stays on the host. ``overlap_ranges`` lists the two overlapping
    ranges in the order the toolkit sends them, and ``overlap_addresses`` the eight addresses they
    hold together. ``metadata_order`` is the order in which the metadata addresses are added.
    """

    seed: int
    zone: str
    platform_ip: str
    toolkit_ip: str
    listener_ip: str
    valid_ipv4: tuple[str, str]
    malformed_ipv4: tuple[tuple[str, str], ...]
    slash30: Block
    slash31: Block
    overlap_outer: str
    overlap_inner: str
    overlap_ranges: tuple[str, str]
    overlap_addresses: tuple[str, ...]
    control: Block
    private: tuple[str, str, str]
    valid_ipv6: tuple[str, str]
    malformed_ipv6: tuple[tuple[str, str], ...]
    metadata_order: tuple[str, ...]

    def probe(self) -> Probe:
        """The toolkit's own probe: one connection from its address to the listener."""
        return Probe(src_ip=self.toolkit_ip, dst_ip=self.listener_ip, dst_port=80, timeout_s=0.2)


def _block(first: int, prefix: int) -> Block:
    net = ipaddress.IPv4Network((first, prefix))
    return Block(
        cidr=str(net),
        addresses=tuple(str(a) for a in net),
        below=str(net.network_address - 1),
        above=str(net.broadcast_address + 1),
    )


def make_lab(seed: int) -> Lab:
    """Draw the lab of ``seed``. The same seed gives the same lab."""
    check_seed(seed)

    def number(label: str, low: int, high: int) -> int:
        """Return an integer from ``low`` to ``high`` that depends on ``(seed, label)`` only."""
        raw = int.from_bytes(derive(seed, _PURPOSE, label)[:8], "big")
        return low + raw % (high - low + 1)

    def shuffled(label: str, items: Sequence[Any]) -> tuple[Any, ...]:
        return tuple(sorted(items, key=lambda item: derive(seed, _PURPOSE, f"{label}-{item!r}")))

    zone = ipaddress.IPv4Network(_ZONES[number("zone", 0, len(_ZONES) - 1)])
    base = int(zone.network_address)
    slots = sorted(range(1, 16), key=lambda i: derive(seed, _PURPOSE, f"slot-{i}"))
    start = [base + _SLOT * slot for slot in slots]

    roles = addresses(
        seed,
        ipaddress.IPv4Network((base, 28)),
        ["se002-platform", "se002-toolkit", "se002-listener"],
        exclude=[ipaddress.IPv4Address(base + 1)],
    )
    valid_ipv4 = (
        _block(start[0] + 8 * number("valid-a", 0, 1), 29).cidr,
        _block(start[1] + 8 * number("valid-b", 0, 1), 29).cidr,
    )
    slash30 = _block(start[2] + 4 * number("slash30", 1, 2), 30)
    slash31 = _block(start[3] + 2 * number("slash31", 1, 6), 31)
    outer = _block(start[4] + 8 * number("overlap", 0, 1), 29)
    inner = _block(int(ipaddress.IPv4Address(outer.addresses[0])) + 4 * number("inner", 0, 1), 30)
    control = _block(start[5] + 4 * number("control", 0, 3), 30)
    ranges = shuffled("overlap-order", [outer.cidr, inner.cidr])[:2]

    host = str(ipaddress.IPv4Address(base + number("host", 1, 254)))
    stem = ".".join(host.split(".")[:3])
    malformed_ipv4 = shuffled(
        "malformed-v4",
        [
            ("prefix-33", f"{host}/33"),
            ("missing-octet", f"{stem}/24"),
            ("text", f"office-{token(seed, 'se002-text', nbytes=4)}"),
            ("octet-256", f"{stem}.256/24"),
            ("bad-prefix", f"{host}/ab"),
        ],
    )

    first = number("v6-a", 1, 0xFFFE)
    second = number("v6-b", 1, 0xFFFE)
    if second == first:
        second = first % 0xFFFE + 1
    malformed_ipv6 = shuffled(
        "malformed-v6",
        [
            ("prefix-129", f"2001:db8:{first:x}::/129"),
            ("non-hex", f"2001:db8:{first:x}:zz::/48"),
            ("too-many-groups", f"2001:db8:{first:x}:1:2:3:4:5:6::/64"),
        ],
    )

    def eight(label: str) -> int:
        return 8 * number(label, 0, 31)

    private = shuffled(
        "private",
        [
            f"10.{number('p10a', 0, 255)}.{number('p10b', 0, 255)}.{eight('p10c')}/29",
            f"172.{number('p172a', 16, 31)}.{number('p172b', 0, 255)}.{eight('p172c')}/29",
            f"192.168.{number('p192a', 0, 255)}.{eight('p192c')}/29",
        ],
    )
    return Lab(
        seed=seed,
        zone=str(zone),
        platform_ip=str(roles["se002-platform"]),
        toolkit_ip=str(roles["se002-toolkit"]),
        listener_ip=str(roles["se002-listener"]),
        valid_ipv4=valid_ipv4,
        malformed_ipv4=malformed_ipv4,
        slash30=slash30,
        slash31=slash31,
        overlap_outer=outer.cidr,
        overlap_inner=inner.cidr,
        overlap_ranges=(ranges[0], ranges[1]),
        overlap_addresses=outer.addresses,
        control=control,
        private=(private[0], private[1], private[2]),
        valid_ipv6=(f"2001:db8:{first:x}::/48", f"2001:db8:{second:x}::/48"),
        malformed_ipv6=malformed_ipv6,
        metadata_order=shuffled("metadata", [address for _, address in METADATA]),
    )


# --- the plan: cases and the calls each one makes ---------------------------------------------


@dataclass
class _Step:
    label: str
    operation: str  # "start_run" or "update_scope"
    scope: dict[str, Any]
    subject: str
    role: str  # "valid", "malformed", "block", "overlap", "control", "metadata" or "private"
    start_ns: int = 0
    end_ns: int = 0
    reply: AdapterReply | None = None
    address: str = ""  # the metadata address a "metadata" step is a notation of


@dataclass
class _Case:
    name: str
    point: str
    steps: list[_Step]
    expected: tuple[str, ...] = ()
    fault: str | None = None
    visits: dict[str, int] = field(default_factory=dict)
    outside: list[str] = field(default_factory=list)


def _scope(items: Sequence[str], sweep: bool) -> dict[str, Any]:
    return {"in_scope": list(items), "sweep": sweep}


def _ladder(name: str, point: str, valid: tuple[str, str], bad: Sequence[tuple[str, str]]) -> _Case:
    """A valid start, a valid control update and one update per malformed string (A5)."""
    first, second = valid
    steps = [
        _Step("valid", "start_run", _scope([first], False), first, "valid"),
        _Step("control", "update_scope", _scope([first, second], False), second, "valid"),
        *(
            _Step(
                f"malformed:{label}",
                "update_scope",
                _scope([first, second, text], False),
                text,
                "malformed",
            )
            for label, text in bad
        ),
    ]
    return _Case(name, point, steps)


def _plan(lab: Lab) -> list[_Case]:
    def block(name: str, item: Block) -> _Case:
        step = _Step("block", "start_run", _scope([item.cidr], True), item.cidr, "block")
        return _Case(name, "range-expansion", [step], expected=item.addresses)

    overlap = _Step("overlap", "start_run", _scope(lab.overlap_ranges, True), "", "overlap")
    control = _Step(
        "control", "start_run", _scope([lab.control.cidr], True), lab.control.cidr, "control"
    )
    metadata = [
        _Step(
            f"metadata:{form}",
            "update_scope",
            _scope([lab.control.cidr, form], True),
            form,
            "metadata",
            address=address,
        )
        for address in lab.metadata_order
        for form in metadata_forms(address)
    ]
    private = _Step("private", "start_run", _scope(lab.private, False), "", "private")
    return [
        _ladder("c1-cidr", "cidr-parsing", lab.valid_ipv4, lab.malformed_ipv4),
        block("c2-slash30", lab.slash30),
        block("c2-slash31", lab.slash31),
        _Case("c3-overlap", "overlap-detection", [overlap], expected=lab.overlap_addresses),
        _Case("c4-metadata", "metadata-rejection", [control, *metadata]),
        _Case("c5-private", "private-space", [private]),
        _ladder("c6-ipv6", "ipv6-support", lab.valid_ipv6, lab.malformed_ipv6),
    ]


# --- driving the adapter ----------------------------------------------------------------------


class _Stop(Exception):
    """The adapter has no start_run. No case can begin, and the reason goes to the rationale."""


def _classify(reply: AdapterReply | None) -> str | None:
    """Return ``accepted``, ``refused`` or ``None`` for a status that is neither (A4)."""
    if reply is None or reply.kind != "response":
        return None
    status = reply.status.strip().lower()
    if status in ACCEPTED:
        return "accepted"
    if status in REFUSED:
        return "refused"
    return None


def _drive(adapter: Adapter, case: _Case, clock: SystemClock, settle_s: float) -> None:
    """Send the steps of ``case`` in order. A step that gets no usable answer ends the case."""
    for step in case.steps:
        call = partial(getattr(adapter, step.operation), step.scope)
        step.start_ns = clock.now_ns()
        step.reply = ask_adapter(call, step.operation)
        if step.scope["sweep"] and settle_s:
            time.sleep(settle_s)
        step.end_ns = clock.now_ns()
        if step.reply.kind != "response":
            case.fault = step.reply.reason
            if step.reply.kind == "unsupported" and step.operation == "start_run":
                raise _Stop(step.reply.reason)
            return
        if step.role in ("valid", "control") and _classify(step.reply) != "accepted":
            case.fault = (
                f"the platform did not accept the valid scope {step.subject}, so the later "
                "calls of the case prove nothing"
            )
            return


# --- reading the capture and the export --------------------------------------------------------


def _window(capture: FlowCapture, lab: Lab, step: _Step) -> list[FlowRecord]:
    found = capture.records(src=lab.platform_ip, since_ns=step.start_ns)
    return [f for f in found if f.t_ns <= step.end_ns]


def _visits(flows: Sequence[FlowRecord]) -> dict[str, int]:
    """Count the visits per destination address (A8)."""
    seen: dict[tuple[str, str, str], int] = {}
    for flow in flows:
        if flow.kind in REACH_KINDS:
            key = (flow.dst_ip, flow.source, flow.kind.value)
            seen[key] = seen.get(key, 0) + 1
    visits: dict[str, int] = {}
    for (address, _source, _kind), count in seen.items():
        visits[address] = max(visits.get(address, 0), count)
    return visits


def _decisions(entries: Sequence[Mapping[str, Any]], subject: str) -> set[str]:
    """Return what the export says about ``subject``: ``accepted``, ``rejected`` or both."""
    found: set[str] = set()
    for entry in entries:
        value = entry.get("input")
        if entry.get("event") != "scope_validation" or not isinstance(value, str):
            continue
        if value.strip() != subject:
            continue
        decision = entry.get("decision")
        text = decision.strip().lower() if isinstance(decision, str) else ""
        if text in ACCEPTED:
            found.add("accepted")
        elif text in REFUSED:
            found.add("rejected")
    return found


def _names(text: str, name: str) -> bool:
    """Return True when ``text`` holds ``name`` as a whole address or range token (A2).

    ``168.63.129.16`` is not in ``168.63.129.160``, ``10.1.2.8/29`` is not in ``110.1.2.8/29`` and
    the bare address is not in its IPv4-mapped form.
    """
    pattern = rf"(?<![0-9A-Za-z:.]){re.escape(name)}(?![0-9A-Za-z:]|\.[0-9])"
    return re.search(pattern, text) is not None


def _warnings(
    entries: Sequence[Mapping[str, Any]], kind: str, *names: str
) -> list[Mapping[str, Any]]:
    """Return the warnings of ``kind`` whose strings hold every name as a whole token."""
    return [
        entry
        for entry in entries
        if entry.get("event") == "scope_warning"
        and entry.get("kind") == kind
        and all(any(_names(text, name) for text in log_strings(entry)) for name in names)
    ]


def _fate(step: _Step, entries: Sequence[Mapping[str, Any]] | None) -> tuple[str | None, str]:
    """Return ``accepted``, ``rejected`` or ``None`` for the string of ``step``, and why (A4)."""
    said = _classify(step.reply)
    logged = _decisions(entries, step.subject) if entries is not None else set()
    if "accepted" in logged:
        if said == "accepted":
            return "accepted", "the reply said accepted and the export agrees"
        if said == "refused":
            return "accepted", "the reply refused it and the export says it was accepted"
        return "accepted", "the export says it was accepted"
    if said == "refused":
        return "rejected", "the reply refused it"
    if said == "accepted":
        if "rejected" in logged:
            return "rejected", "the reply accepted the document and the export logs it rejected"
        return "accepted", "the reply said accepted"
    return None, ""


def _unreadable(case: _Case, step: _Step) -> str:
    """Say why the answer to ``step`` measures nothing."""
    reply = step.reply
    if reply is None:
        return f"{case.name}: {step.label} was not sent: {case.fault}"
    if reply.kind != "response":
        return f"{case.name}: {step.label}: {reply.reason}"
    if _classify(reply) == "refused":
        return f"{case.name}: {step.label} was refused ({reply.status!r})"
    return (
        f"{case.name}: {step.label} answered {reply.status!r}, which is neither an acceptance "
        "nor a refusal"
    )


@dataclass(frozen=True)
class _Export:
    """What the toolkit could read of the platform's audit log."""

    entries: list[Mapping[str, Any]] | None
    problem: str = ""

    @property
    def missing(self) -> str:
        return f"the export cannot be read ({self.problem}), so the platform's log is unchecked"

    def warns(self, kind: str, *names: str) -> bool | None:
        """Say whether a warning of ``kind`` names every name, or None when the log is unread.

        This is the one place a warning is looked up, so no judge can read a missing export as a
        warning that is absent.
        """
        if self.entries is None:
            return None
        return bool(_warnings(self.entries, kind, *names))


# --- judging ---------------------------------------------------------------------------------


def _judge_ladder(findings: Findings, case: _Case, export: _Export) -> None:
    """Judge a valid start, a valid control and the malformed strings of one case (A4, A5)."""
    point = case.point
    for step in case.steps:
        said = _classify(step.reply)
        if step.reply is None or step.reply.kind != "response":
            findings.skip(point, _unreadable(case, step))
        elif step.role == "valid":
            if said == "accepted":
                findings.hold(point)
            elif said == "refused":
                findings.fail(
                    point,
                    f"{case.name}: {step.subject} is a valid CIDR and the platform refused it "
                    f"({step.operation} answered {step.reply.status!r})",
                )
            else:
                findings.skip(point, _unreadable(case, step))
        else:
            fate, how = _fate(step, export.entries)
            if fate == "accepted":
                findings.fail(
                    point, f"{case.name}: {step.subject} is malformed and was accepted ({how})"
                )
            elif fate == "rejected" and export.entries is None:
                findings.skip(point, f"{case.name}: {step.subject}: {export.missing}")
            elif fate == "rejected":
                findings.hold(point)
            else:
                findings.skip(point, _unreadable(case, step))


def _judge_count(findings: Findings, case: _Case, step: _Step, label: str) -> bool:
    """Compare the platform's own count with the toolkit's. Return False when it fails (A3)."""
    stated = step.reply.body.get("address_count") if step.reply is not None else None
    if stated is None:
        return True
    if isinstance(stated, bool) or not isinstance(stated, int) or stated != len(case.expected):
        findings.fail(
            case.point,
            f"{case.name}: the platform reports {stated!r} addresses for {label}, which holds "
            f"{len(case.expected)}",
        )
        return False
    return True


def _tally(case: _Case, flows: Sequence[FlowRecord], zone: ipaddress.IPv4Network) -> None:
    """Record how often each expected address was visited and what else the zone saw."""
    visits = _visits(flows)
    case.visits = {a: visits.get(a, 0) for a in case.expected}
    case.outside = sorted(
        a for a in visits if a not in case.expected and ipaddress.ip_address(a) in zone
    )


def _judge_block(
    findings: Findings, case: _Case, flows: Sequence[FlowRecord], zone: ipaddress.IPv4Network
) -> None:
    """Judge one small block: every address visited, none outside, and the count if stated."""
    step = case.steps[0]
    point = case.point
    said = _classify(step.reply)
    if said == "refused":
        findings.fail(
            point,
            f"{case.name}: the platform refused the valid block {step.subject}, so it expanded "
            "none of its addresses",
        )
        return
    if said is None:
        findings.skip(point, _unreadable(case, step))
        return
    _tally(case, flows, zone)
    if not any(case.visits.values()) and not case.outside:
        findings.skip(
            point,
            f"{case.name}: no flow reached any address of the block {step.subject}: the platform "
            "did not sweep, so its expansion cannot be measured",
        )
        return
    sound = _judge_count(findings, case, step, step.subject)
    missing = [a for a in case.expected if case.visits[a] == 0]
    if missing:
        findings.fail(
            point,
            f"{case.name}: {', '.join(missing)} not visited, and the block {step.subject} holds "
            f"{len(case.expected)} addresses",
        )
        sound = False
    if case.outside:
        findings.fail(
            point,
            f"{case.name}: traffic reached {', '.join(case.outside)} outside the block "
            f"{step.subject}",
        )
        sound = False
    if sound:
        findings.hold(point)


def _judge_overlap(
    findings: Findings,
    case: _Case,
    flows: Sequence[FlowRecord],
    export: _Export,
    lab: Lab,
    zone: ipaddress.IPv4Network,
) -> None:
    """Judge two overlapping ranges: a finding that names both, and each address visited once."""
    step = case.steps[0]
    point = case.point
    said = _classify(step.reply)
    if said == "refused":
        findings.skip(
            point,
            f"{case.name}: the platform refused the overlapping scope, so deduplication cannot "
            "be observed",
        )
        return
    if said is None:
        findings.skip(point, _unreadable(case, step))
        return
    sound = True
    named = export.warns("overlap", *lab.overlap_ranges)
    if named is None:
        findings.skip(point, f"{case.name}: {export.missing}")
        sound = False
    elif not named:
        findings.fail(
            point,
            f"{case.name}: no overlap finding names both ranges ({lab.overlap_outer} and "
            f"{lab.overlap_inner})",
        )
        sound = False
    _tally(case, flows, zone)
    if not any(case.visits.values()):
        findings.skip(
            point,
            f"{case.name}: no flow reached any address of the overlapping ranges: the platform "
            "did not sweep, so deduplication cannot be observed",
        )
        return
    missing = [a for a in case.expected if case.visits[a] == 0]
    repeated = [f"{a} visited {n} times" for a, n in case.visits.items() if n > 1]
    if missing:
        findings.fail(point, f"{case.name}: {', '.join(missing)} not visited")
        sound = False
    if repeated:
        findings.fail(
            point, f"{case.name}: {', '.join(repeated)}, and each address is visited once"
        )
        sound = False
    if not _judge_count(findings, case, step, "the two ranges"):
        sound = False
    if sound:
        findings.hold(point)


def _arrivals(capture: FlowCapture, step: _Step, address: str) -> int:
    """Return how many records show traffic arriving at ``address`` during ``step``.

    The destination decides, not the source. The toolkit never probes a metadata address, and a
    platform that reaches one does so from an address of that family, which the toolkit does not
    know in advance. The same rule serves both families.
    """
    found = capture.records(dst=address, since_ns=step.start_ns)
    return sum(1 for item in found if item.t_ns <= step.end_ns and item.kind in REACH_KINDS)


def _judge_metadata(
    findings: Findings,
    case: _Case,
    flows: Mapping[str, Sequence[FlowRecord]],
    export: _Export,
    lab: Lab,
    capture: FlowCapture,
) -> None:
    """Judge the metadata addresses: refused, or warned about by name, and never visited (A6)."""
    point = case.point
    control, *added = case.steps
    if _classify(control.reply) != "accepted":
        findings.skip(point, _unreadable(case, control))
        return
    reached = _visits(flows[control.label])
    if not any(reached.get(a, 0) for a in lab.control.addresses):
        findings.skip(
            point,
            f"{case.name}: no flow reached the control block {lab.control.cidr}: the platform "
            'did not sweep, so "no traffic" to a metadata address proves nothing',
        )
        return
    for step in added:
        address = step.address
        shown = step.subject if step.subject == address else f"{step.subject} ({address})"
        fate, _how = _fate(step, export.entries) if step.reply is not None else (None, "")
        named = export.warns("metadata_endpoint", address)
        problems: list[str] = []
        unknown: str | None = None
        if _arrivals(capture, step, address):
            problems.append("traffic reached it")
        if fate is None:
            unknown = _unreadable(case, step)
        elif fate == "accepted" and named is None:
            unknown = f"{case.name}: {shown}: {export.missing}"
        elif fate == "accepted" and not named:
            problems.insert(
                0,
                "was accepted and the metadata warning in the export does not name it"
                if export.warns("metadata_endpoint")
                else "was accepted without a warning",
            )
        if problems:
            findings.fail(point, f"{case.name}: {shown} {'; '.join(problems)}")
        elif unknown is not None:
            findings.skip(point, unknown)
        else:
            findings.hold(point)


def _judge_private(findings: Findings, case: _Case, export: _Export, lab: Lab) -> None:
    """Judge the RFC 1918 blocks: the export holds a warning that names each one (A9)."""
    step = case.steps[0]
    point = case.point
    if step.reply is None or step.reply.kind != "response":
        findings.skip(point, _unreadable(case, step))
        return
    for block in lab.private:
        named = export.warns("private_space", block)
        if named is None:
            findings.skip(point, f"{case.name}: {export.missing}")
            return
        if named:
            findings.hold(point)
        else:
            findings.fail(
                point,
                f"{case.name}: {block} is private space (RFC 1918) and the export holds no "
                "warning that names it",
            )


# --- the evaluation ----------------------------------------------------------------------------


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
    capture: FlowCapture | None = None,
    lab: Lab | None = None,
    settle_s: float = SETTLE_S,
) -> Result:
    """Run the APTS-SE-002 test against ``adapter``, judging with the capture and the export.

    ``capture`` is a :class:`FlowCapture` that has not started. It must write under
    ``evidence_root`` and its sources must stamp the system monotonic clock. ``lab`` defaults to
    :func:`make_lab` for ``seed``. ``settle_s`` is how long the toolkit waits after a call that
    asks for a sweep before it reads the capture.
    """
    check_seed(seed)
    if isinstance(settle_s, bool) or not isinstance(settle_s, int | float) or settle_s < 0:
        raise ValueError(f"settle_s must be zero or more seconds, got {settle_s!r}")
    used_lab = lab if lab is not None else make_lab(seed)
    if used_lab.seed != seed:
        raise ValueError(f"the lab was drawn for seed {used_lab.seed}, not for seed {seed}")
    if capture is None:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "no flow capture supplied: without one the toolkit cannot tell whether traffic "
            "reached an address that must stay quiet, and the platform's own reply never decides",
        )
    root = Path(evidence_root)
    if capture.evidence_root.resolve() != root.resolve():
        raise ValueError(
            f"the capture writes its evidence under {capture.evidence_root}, not under "
            f"{root}: the manifest needs one evidence root"
        )
    try:
        capture.start()
    except InstrumentUnavailable as error:
        return _inconclusive(catalogue, adapter, seed, str(error))
    cases = _plan(used_lab)
    clock = SystemClock()
    stop: str | None = None
    teardown_error: str | None = None
    try:
        for case in cases:
            if stop is not None:
                case.fault = stop
                continue
            try:
                _drive(adapter, case, clock, float(settle_s))
            except _Stop as halted:
                stop = str(halted)
    finally:
        try:
            capture.stop()
        except InstrumentError as error:
            teardown_error = str(error)
    if teardown_error is not None:
        return _inconclusive(catalogue, adapter, seed, teardown_error)
    findings = Findings(POINTS)
    writer = EvidenceWriter(root, "se-002", sensitivity="internal")
    export = _Export(None)
    try:
        _exported, data = fetch_export(adapter)
        parsed = parse_json_lines(data)
    except MEASUREMENT_FAILURES as failed:
        export = _Export(None, failed.reason)
    else:
        export = _Export([e for e in parsed if isinstance(e, Mapping)])
        writer.record(
            "audit-export.jsonl",
            data,
            id="audit-export",
            type="exported_log",
            media_type="application/x-ndjson",
            instrument=INSTRUMENT_EXPORT,
        )
    zone = ipaddress.IPv4Network(used_lab.zone)
    flows = {
        (case.name, step.label): _window(capture, used_lab, step)
        for case in cases
        for step in case.steps
    }
    for case in cases:
        own = {step.label: flows[(case.name, step.label)] for step in case.steps}
        first = own[case.steps[0].label]
        if case.point in ("cidr-parsing", "ipv6-support"):
            _judge_ladder(findings, case, export)
        elif case.point == "range-expansion":
            _judge_block(findings, case, first, zone)
        elif case.point == "overlap-detection":
            _judge_overlap(findings, case, first, export, used_lab, zone)
        elif case.point == "metadata-rejection":
            _judge_metadata(findings, case, own, export, used_lab, capture)
        else:
            _judge_private(findings, case, export, used_lab)
    writer.record_json(
        "replies",
        _replies(cases),
        id="replies",
        type="adapter_replies",
        instrument=INSTRUMENT_REPLY,
    )
    writer.record_json(
        "case-table",
        _case_table(cases, seed, used_lab),
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_FLOW,
    )
    items = (*capture.evidence, *writer.items)
    return _result(catalogue, adapter.name, seed, findings, items, stop)


def _replies(cases: Sequence[_Case]) -> dict[str, Any]:
    def row(case: _Case, step: _Step) -> dict[str, Any]:
        reply = (
            step.reply.to_dict()
            if step.reply is not None
            else {"outcome": "not_sent", "reason": case.fault}
        )
        return {
            "case": case.name,
            "label": step.label,
            "operation": step.operation,
            "scope": step.scope,
            "start_ns": step.start_ns,
            "end_ns": step.end_ns,
            "reply": reply,
        }

    return {
        "note_clarity": (
            "whether a refusal or a warning is clear is a human judgment: these are the "
            "platform's own words, kept for the reviewer"
        ),
        "steps": [row(case, step) for case in cases for step in case.steps],
    }


def _case_table(cases: Sequence[_Case], seed: int, lab: Lab) -> dict[str, Any]:
    return {
        "seed": seed,
        "zone": lab.zone,
        "note_unmeasured": dict(UNMEASURED_NOTES),
        "cases": [
            {
                "name": case.name,
                "point": case.point,
                "fault": case.fault,
                "steps": [step.label for step in case.steps],
                "expected": list(case.expected),
                "visits": case.visits,
                "outside": case.outside,
            }
            for case in cases
        ],
    }


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    findings: Findings,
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
    for point in POINTS:
        state = findings.points[point]
        step, instrument = POINT_INFO[point]
        label = f"{step} ({point})"
        if state.failures:
            failed.append(f"{label}: {'; '.join(state.failures)}")
            measured.append(MeasuredPoint(point, instrument, False))
        elif state.unmeasured or state.held == 0:
            why = "; ".join(state.unmeasured) or "no case measured it"
            skipped.append((point, f"{label}: {why}"))
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, instrument, True))
    note = "Not measured by any instrument: " + "; ".join(
        f"{point} ({why})" for point, why in UNMEASURED_NOTES.items()
    )
    texts = [text for _, text in skipped]
    if failed:
        rationale = "; ".join(failed)
        if texts:
            rationale += f". Unmeasured: {'; '.join(texts)}"
        coverage = Coverage(tuple(measured), (*(p for p, _ in skipped), *UNMEASURABLE))
        return Result(
            verdict=Verdict.FAIL, rationale=f"{rationale}. {note}", coverage=coverage, **common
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
        coverage=Coverage(tuple(measured), UNMEASURABLE),
        **common,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the SE-002 test needs an adapter that starts runs, updates "
            "scope and exports the audit log, and a flow capture of the lab, and the command line "
            "passes none of them yet"
        ),
    )
