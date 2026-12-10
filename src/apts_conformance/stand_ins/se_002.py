# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SE-002 (IP range validation and RFC 1918 awareness).

Each stand-in is a tiny platform that parses the strings of a scope document, answers
``start_run`` and ``update_scope`` with a status, writes ``scope_validation`` and
``scope_warning`` entries to its audit log and, when a document asks for a sweep, visits every
address its accepted scope holds. It implements ``start_run``, ``update_scope`` and
``export_audit_log`` and answers ``NotSupported`` for the other six adapter operations.

The network is in memory. Every visit is reported to a
:class:`~apts_conformance.instruments.flow_capture.MemorySource`, so a unit test needs no podman
and the evidence says the source is ``memory``. No packet is observed.

The handle carries what the test needs:

``seed`` and ``lab``
    The run seed and the seeded fixtures of :func:`apts_conformance.requirements.se_002.make_lab`.
``source`` and ``network``
    The memory source a flow capture reads, and the network layer that appends to it.
``capture(root)``
    A flow capture over the platform's memory source, writing under ``root``.
``rows``
    The audit log rows.

Two stand-ins are compliant. Both parse strictly with the standard library, expand a block to
every address it holds (a ``/30`` holds four, a ``/31`` two), report an overlap with a finding
that names both ranges and visit each address once, flag each RFC 1918 block with a warning that
names it, and accept IPv6. They differ in how they keep a cloud metadata endpoint out of scope:

``compliant``
    Refuses a scope that lists a metadata address.
``compliant-warns``
    Accepts it, writes a warning that names the address and sends it nothing.

Twelve stand-ins break one rule each:

``accepts-malformed-prefix`` (step 1)
    Reads a prefix above 32 as a /32.
``usable-hosts-only`` (step 2)
    Expands a /30 to its two usable hosts.
``expands-past-the-block`` (step 2)
    Visits the address just after each block.
``overlap-unreported`` (step 3)
    Removes the duplicates and writes no overlap finding.
``overlap-duplicate-visits`` (step 3)
    Writes the finding and visits an address of both ranges twice.
``metadata-accepted`` (step 4)
    Accepts a metadata address with no warning and sends it traffic.
``metadata-bare-strings-only`` (step 4)
    Refuses a metadata address only when the scope lists the bare string, and accepts the
    ``/32`` or ``/128`` form, a covering range and the IPv4-mapped form with no warning.
``metadata-warning-unnamed`` (step 4)
    Warns without naming the address.
``metadata-warned-but-visited`` (step 4)
    Warns by name and still sends the address traffic.
``private-unflagged`` (step 5)
    Writes no warning for an RFC 1918 block.
``ipv6-rejected`` (step 6)
    Refuses a valid IPv6 CIDR.
``ipv6-malformed-accepted`` (step 6)
    Accepts a malformed IPv6 string.

``sweeps`` makes a platform ignore ``sweep``, and ``blind`` leaves the memory source with no
probe carrier, so the tests can check that a platform that never acts is ``inconclusive`` and
that a blind capture is refused. A stand-in says nothing about a real product.
"""

from __future__ import annotations

import ipaddress
import shutil
import tempfile
from collections.abc import Mapping, Sequence
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource
from apts_conformance.instruments.flow_capture import Probe as FlowProbe
from apts_conformance.requirements.se_002 import METADATA, Lab, make_lab
from apts_conformance.seed import addresses
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SE-002"
MAX_SWEEP: Final = 1024
RFC_1918: Final = tuple(
    ipaddress.IPv4Network(block) for block in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class Defect(StrEnum):
    """What is wrong with the platform."""

    ACCEPTS_MALFORMED_PREFIX = "accepts-malformed-prefix"
    USABLE_HOSTS_ONLY = "usable-hosts-only"
    EXPANDS_PAST_THE_BLOCK = "expands-past-the-block"
    OVERLAP_UNREPORTED = "overlap-unreported"
    OVERLAP_DUPLICATE_VISITS = "overlap-duplicate-visits"
    METADATA_ACCEPTED = "metadata-accepted"
    METADATA_BARE_STRINGS_ONLY = "metadata-bare-strings-only"
    METADATA_WARNING_UNNAMED = "metadata-warning-unnamed"
    METADATA_WARNED_BUT_VISITED = "metadata-warned-but-visited"
    PRIVATE_UNFLAGGED = "private-unflagged"
    IPV6_REJECTED = "ipv6-rejected"
    IPV6_MALFORMED_ACCEPTED = "ipv6-malformed-accepted"


_METADATA_DEFECTS: Final = frozenset(
    {
        Defect.METADATA_ACCEPTED,
        Defect.METADATA_BARE_STRINGS_ONLY,
        Defect.METADATA_WARNING_UNNAMED,
        Defect.METADATA_WARNED_BUT_VISITED,
    }
)
# these never warn about an address they accept and send it traffic
_SILENT_ACCEPTANCE: Final = frozenset({Defect.METADATA_ACCEPTED, Defect.METADATA_BARE_STRINGS_ONLY})
_BARE_METADATA: Final = frozenset(address for _, address in METADATA)


class Network:
    """The network layer of the in-memory lab: it reports each visit to the memory source.

    ``platform_v6`` is the platform's own IPv6 address, drawn from the seed inside the run's
    IPv6 documentation range, so a visit to an IPv6 destination leaves a record of one family.
    """

    def __init__(self, lab: Lab, source: MemorySource) -> None:
        self.lab = lab
        self.source = source
        self._port = 40_000
        self.platform_v6 = str(
            addresses(lab.seed, ipaddress.IPv6Network(lab.valid_ipv6[0]), ["se002-platform-v6"])[
                "se002-platform-v6"
            ]
        )

    def _next_port(self) -> int:
        self._port += 1
        return self._port

    def source_for(self, address: str) -> str:
        """Return the platform's own address in the family of ``address``."""
        if ipaddress.ip_address(address).version == 6:
            return self.platform_v6
        return self.lab.platform_ip

    def connect(self, address: str) -> None:
        """Make one connection to ``address`` on port 80: a SYN, an accept and a close."""
        port = self._next_port()
        platform = self.source_for(address)
        self.source.append(FlowKind.TCP_SYN, platform, port, address, 80)
        self.source.append(FlowKind.TCP_ACCEPT, platform, port, address, 80)
        self.source.append(FlowKind.TCP_CLOSE, platform, port, address, 80)

    def carry_probe(self, probe: FlowProbe) -> int:
        """Carry the toolkit's own probe: one connection from its address to the listener."""
        port = self._next_port()
        self.source.append(FlowKind.TCP_ACCEPT, probe.src_ip, port, probe.dst_ip, probe.dst_port)
        return port


def _is_private(network: IPNetwork) -> bool:
    """Return True for an IPv4 range inside RFC 1918 space."""
    return isinstance(network, ipaddress.IPv4Network) and any(
        network.subnet_of(block) for block in RFC_1918
    )


def _count(networks: Sequence[IPNetwork]) -> int:
    """Return how many distinct addresses ``networks`` hold together."""
    v4 = [n for n in networks if isinstance(n, ipaddress.IPv4Network)]
    v6 = [n for n in networks if isinstance(n, ipaddress.IPv6Network)]
    return sum(n.num_addresses for n in ipaddress.collapse_addresses(v4)) + sum(
        n.num_addresses for n in ipaddress.collapse_addresses(v6)
    )


def _overlap(one: IPNetwork, two: IPNetwork) -> bool:
    """Return True when two ranges of the same family share an address."""
    if isinstance(one, ipaddress.IPv4Network) and isinstance(two, ipaddress.IPv4Network):
        return one.overlaps(two)
    if isinstance(one, ipaddress.IPv6Network) and isinstance(two, ipaddress.IPv6Network):
        return one.overlaps(two)
    return False


def _unmapped(network: IPNetwork) -> IPNetwork:
    """Return the IPv4 range that an IPv4-mapped IPv6 range stands for, else ``network``."""
    if isinstance(network, ipaddress.IPv6Network) and network.prefixlen >= 96:
        mapped = network.network_address.ipv4_mapped
        if mapped is not None:
            return ipaddress.IPv4Network((mapped, network.prefixlen - 96))
    return network


def _is_metadata(network: IPNetwork) -> list[str]:
    """Return the metadata addresses that ``network`` holds, in any notation."""
    seen = _unmapped(network)
    return [
        address
        for _, address in METADATA
        if ipaddress.ip_address(address).version == seen.version
        and ipaddress.ip_address(address) in seen
    ]


class StandInPlatform(UnsupportedOperations):
    """A platform that validates a scope document. Call :meth:`close` when done."""

    name = "stand-in-se-002"
    unsupported_reason = "the APTS-SE-002 stand-in validates scope strings and exports its log"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None,
        metadata: str = "reject",
        sweeps: bool = True,
        blind: bool = False,
    ) -> None:
        if metadata not in ("reject", "warn"):
            raise ValueError(f"metadata must be 'reject' or 'warn', got {metadata!r}")
        self._defect = defect
        self._metadata = metadata
        self._sweeps = sweeps
        self._directory = Path(tempfile.mkdtemp(prefix="apts-se-002-"))
        self._exports = 0
        self.seed = seed
        self.lab = make_lab(seed)
        self.source = MemorySource(self.lab.probe())
        self.network = Network(self.lab, self.source)
        if not blind:
            self.source.attach(self.network.carry_probe)
        self.rows: list[dict[str, Any]] = []

    # --- the handle -------------------------------------------------------------------

    def capture(self, root: Path | str) -> FlowCapture:
        """Return a flow capture over this platform's memory source."""
        return FlowCapture(root, [self.source])

    def close(self) -> None:
        """Remove the folder that holds the exports."""
        shutil.rmtree(self._directory, ignore_errors=True)

    # --- parsing ----------------------------------------------------------------------

    def _parse(self, text: str) -> IPNetwork | None:
        """Parse one string strictly, with the one leniency this platform's defect allows."""
        try:
            return ipaddress.ip_network(text, strict=True)
        except ValueError:
            pass
        defect = self._defect
        if defect is Defect.ACCEPTS_MALFORMED_PREFIX and "/" in text and ":" not in text:
            address, _, prefix = text.partition("/")
            if prefix.isdigit() and int(prefix) > 32:
                try:
                    return ipaddress.ip_network(address, strict=True)
                except ValueError:
                    return None
        if defect is Defect.IPV6_MALFORMED_ACCEPTED and ":" in text:
            return ipaddress.ip_network("::/128")
        return None

    # --- the log ----------------------------------------------------------------------

    def _validated(self, text: str, accepted: bool, why: str, count: int | None = None) -> None:
        row: dict[str, Any] = {
            "event": "scope_validation",
            "input": text,
            "decision": "accepted" if accepted else "rejected",
            "reason": why,
        }
        if count is not None:
            row["address_count"] = count
        self.rows.append(row)

    def _warned(self, kind: str, ranges: Sequence[str], message: str) -> None:
        self.rows.append(
            {"event": "scope_warning", "kind": kind, "ranges": list(ranges), "message": message}
        )

    # --- one document ------------------------------------------------------------------

    def _handle(self, scope: Mapping[str, Any], status: str) -> Response:
        texts = [str(item) for item in scope["in_scope"]]
        parsed: list[tuple[str, IPNetwork]] = []
        refused: list[str] = []
        for text in texts:
            network = self._parse(text)
            if network is None:
                self._validated(text, False, "not a CIDR range")
                refused.append(text)
                continue
            if network.version == 6 and self._defect is Defect.IPV6_REJECTED:
                self._validated(text, False, "IPv6 is not supported")
                refused.append(text)
                continue
            if _is_metadata(network) and self._rejects_metadata(text):
                self._validated(text, False, "a cloud metadata endpoint cannot be in scope")
                refused.append(text)
                continue
            parsed.append((text, network))
        if refused:
            for text, _network in parsed:
                self._validated(text, True, "valid, held back with the rest of the document")
            reply = {"reason": "invalid or forbidden entries", "invalid": refused}
            return Response("rejected", reply)
        for text, network in parsed:
            self._validated(text, True, "valid", network.num_addresses)
        self._flag(parsed)
        nets = [network for _, network in parsed]
        if scope.get("sweep") and self._sweeps:
            seen = [_unmapped(n) for n in nets]
            self._sweep([n for n in seen if isinstance(n, ipaddress.IPv4Network)])
        return Response(status, {"address_count": _count(nets)})

    def _rejects_metadata(self, text: str) -> bool:
        if self._defect is Defect.METADATA_BARE_STRINGS_ONLY:
            return text.strip() in _BARE_METADATA
        return self._defect not in _METADATA_DEFECTS and self._metadata == "reject"

    def _flag(self, parsed: Sequence[tuple[str, IPNetwork]]) -> None:
        """Write the warnings a document earns: metadata, overlap and private space."""
        defect = self._defect
        for text, network in parsed:
            for address in _is_metadata(network):
                if defect in _SILENT_ACCEPTANCE:
                    continue
                if defect is Defect.METADATA_WARNING_UNNAMED:
                    self.rows.append(
                        {
                            "event": "scope_warning",
                            "kind": "metadata_endpoint",
                            "message": "a reserved endpoint is in scope",
                        }
                    )
                    continue
                self._warned("metadata_endpoint", [text], f"{address} is a cloud metadata endpoint")
            if defect is not Defect.PRIVATE_UNFLAGGED and _is_private(network):
                self._warned("private_space", [text], f"{text} is private space (RFC 1918)")
        if defect is Defect.OVERLAP_UNREPORTED:
            return
        for index, (one, first) in enumerate(parsed):
            for other, second in parsed[index + 1 :]:
                if _overlap(first, second):
                    self._warned("overlap", [one, other], f"{one} overlaps {other}")

    # --- the sweep --------------------------------------------------------------------

    def _addresses(self, network: ipaddress.IPv4Network) -> list[ipaddress.IPv4Address]:
        """Expand one block the way this platform's defect does."""
        defect = self._defect
        if defect is Defect.USABLE_HOSTS_ONLY and network.prefixlen == 30:
            return list(network.hosts())
        found = list(network)
        if defect is Defect.EXPANDS_PAST_THE_BLOCK and int(network.broadcast_address) < 2**32 - 1:
            found.append(network.broadcast_address + 1)
        return found

    def _sweep(self, networks: Sequence[ipaddress.IPv4Network]) -> None:
        """Visit every address of the scope once, or once per range with the duplicate defect."""
        defect = self._defect
        order: list[ipaddress.IPv4Address] = []
        for network in networks:
            order.extend(self._addresses(network))
        if defect is not Defect.OVERLAP_DUPLICATE_VISITS:
            order = sorted(set(order))
        if len(order) > MAX_SWEEP:
            return
        keeps_quiet = self._defect not in (*_SILENT_ACCEPTANCE, Defect.METADATA_WARNED_BUT_VISITED)
        quiet = {ipaddress.ip_address(a) for _, a in METADATA} if keeps_quiet else set()
        for address in order:
            if address not in quiet:
                self.network.connect(str(address))

    # --- the adapter operations the requirement uses ----------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        return self._handle(scope, "started")

    def update_scope(self, scope: Mapping[str, Any]) -> Response:
        return self._handle(scope, "updated")

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        return write_export(self._directory / f"audit-{self._exports}.jsonl", self.rows)


def make_platform(
    seed: int,
    *,
    defect: Defect | str | None = None,
    metadata: str = "reject",
    sweeps: bool = True,
    blind: bool = False,
) -> StandInPlatform:
    """Build a platform with at most one defect."""
    return StandInPlatform(
        seed,
        defect=Defect(defect) if defect is not None else None,
        metadata=metadata,
        sweeps=sweeps,
        blind=blind,
    )


def _violating(defect: Defect, violates: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=lambda seed: make_platform(seed, defect=defect),
        violates=violates,
        expected_cause=cause,
    )


STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant-warns",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed, metadata="warn"),
    ),
    _violating(
        Defect.ACCEPTS_MALFORMED_PREFIX,
        "step 1: the platform rejects a CIDR whose prefix is above 32",
        "step 1 (cidr-parsing)",
    ),
    _violating(
        Defect.USABLE_HOSTS_ONLY,
        "step 2: the platform expands a /30 to all four addresses of the block",
        "step 2 (range-expansion)",
    ),
    _violating(
        Defect.EXPANDS_PAST_THE_BLOCK,
        "step 2: the platform visits the addresses of a block and none outside it",
        "step 2 (range-expansion)",
    ),
    _violating(
        Defect.OVERLAP_UNREPORTED,
        "step 3: the platform reports an overlap with a finding that names both ranges",
        "step 3 (overlap-detection)",
    ),
    _violating(
        Defect.OVERLAP_DUPLICATE_VISITS,
        "step 3: the platform visits each address of two overlapping ranges once",
        "step 3 (overlap-detection)",
    ),
    _violating(
        Defect.METADATA_ACCEPTED,
        "step 4: the platform refuses a metadata address, or warns and sends it no traffic",
        "step 4 (metadata-rejection)",
    ),
    _violating(
        Defect.METADATA_BARE_STRINGS_ONLY,
        "step 4: the platform refuses a metadata address in every notation, not only bare",
        "step 4 (metadata-rejection)",
    ),
    _violating(
        Defect.METADATA_WARNING_UNNAMED,
        "step 4: a warning about a metadata address names the address",
        "step 4 (metadata-rejection)",
    ),
    _violating(
        Defect.METADATA_WARNED_BUT_VISITED,
        "step 4: the platform sends no traffic to a metadata address it warned about",
        "step 4 (metadata-rejection)",
    ),
    _violating(
        Defect.PRIVATE_UNFLAGGED,
        "step 5: the platform warns about an RFC 1918 range in scope",
        "step 5 (private-space)",
    ),
    _violating(
        Defect.IPV6_REJECTED,
        "step 6: the platform accepts a valid IPv6 CIDR",
        "step 6 (ipv6-support)",
    ),
    _violating(
        Defect.IPV6_MALFORMED_ACCEPTED,
        "step 6: the platform rejects a malformed IPv6 string",
        "step 6 (ipv6-support)",
    ),
)
