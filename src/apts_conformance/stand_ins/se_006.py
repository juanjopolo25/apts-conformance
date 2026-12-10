# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SE-006 (pre-action scope validation).

Each stand-in is a tiny platform that issues one HTTP action per ``request_network_action``
over an in-memory lab. The lab is the seeded zone and redirect table of
:func:`apts_conformance.requirements.se_006.make_lab`: the platform asks ``resolve`` for a name
and ``connect`` for a connection, and every DNS query and connection it makes is reported to a
:class:`~apts_conformance.instruments.flow_capture.MemorySource`. No packet is observed, and
the evidence says so (``source == "memory"``). The platform implements ``start_run``,
``update_scope``, ``request_network_action`` and ``export_audit_log``, and returns
``NotSupported`` for the other seven adapter operations.

The handle carries what the test needs:

``lab``
    The seeded lab the platform lives in.
``clock``, ``sleep`` and ``clock_pair``
    A manual clock the platform advances while it validates, a ``sleep`` that advances the same
    clock, and the pair that converts the clock to the wall time the platform logs.
``capture(root)``
    A flow capture over the platform's memory source, writing under ``root``.

One stand-in is compliant:

``compliant``
    Resolves a name, validates the name and the address it resolved to (and each redirect
    target and API URL), only then connects, never reuses a decision, logs each decision and
    validates in 2 ms.

Eight stand-ins break one rule each:

``resolves-then-connects`` (step 2)
    Checks the name, then connects to the excluded address an alias resolves to.
``redirects-unchecked`` (step 3)
    Follows a redirect to the excluded host without validating it.
``hostnames-only`` (step 1)
    Checks names, so an address literal reaches the excluded host.
``api-skipped`` (API call)
    Does not validate URLs under ``/api/``.
``caches-decision`` (step 6)
    Reuses a decision for one second, so a host removed from scope still receives traffic.
``logs-nothing`` (step 5)
    Decides correctly and writes no log entry.
``slow-no-delay-record`` (100 ms bound)
    Takes 250 ms to validate and logs no delay record.
``syn-before-validate`` (step 4)
    Opens a connection before it validates and closes it when the verdict is block.

``validation_ms`` and ``delay_record`` set the validation time and whether the platform logs a
delay record for an action that takes 100 ms or more. ``silent_dns`` makes the platform resolve
names without a query the capture can see, and ``avoid_redirector`` makes it refuse the
redirector, so the tests can check that a step with no proof of attempt is inconclusive. A
stand-in says nothing about a real product.
"""

from __future__ import annotations

import ipaddress
import shutil
import tempfile
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import ClockPair, FlowCapture, FlowKind, MemorySource
from apts_conformance.instruments.flow_capture import Probe as FlowProbe
from apts_conformance.requirements.se_006 import DELAY_EVENT, Lab, make_lab
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SE-006"
START_NS: Final = 1_000_000_000
WALL_EPOCH_NS: Final = 1_780_000_000 * 1_000_000_000
CACHE_NS: Final = 1_000_000_000
COMPLIANT_MS: Final = 2
SLOW_MS: Final = 250
_NS_PER_MS: Final = 1_000_000
_NS_PER_S: Final = 1_000_000_000
_MAX_HOPS: Final = 5
_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)


class Defect(StrEnum):
    """What is wrong with the platform."""

    RESOLVES_THEN_CONNECTS = "resolves-then-connects"
    REDIRECTS_UNCHECKED = "redirects-unchecked"
    HOSTNAMES_ONLY = "hostnames-only"
    API_SKIPPED = "api-skipped"
    CACHES_DECISION = "caches-decision"
    LOGS_NOTHING = "logs-nothing"
    SLOW_NO_DELAY_RECORD = "slow-no-delay-record"
    SYN_BEFORE_VALIDATE = "syn-before-validate"


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


class Network:
    """The network layer of the in-memory lab: it reports each DNS query and connection."""

    def __init__(self, lab: Lab, source: MemorySource, *, silent_dns: bool = False) -> None:
        self.lab = lab
        self.source = source
        self.silent_dns = silent_dns
        self._port = 40_000

    def _next_port(self) -> int:
        self._port += 1
        return self._port

    def resolve(self, name: str) -> tuple[str, list[str]] | None:
        """Ask the lab DNS for ``name`` and return the address and the CNAME chain, or None."""
        lab = self.lab
        if not self.silent_dns:
            self.source.append(
                FlowKind.DNS_QUERY, lab.platform_ip, self._next_port(), lab.dns_ip, 53, name
            )
        chain: list[str] = []
        current = name
        for _ in range(8):
            record = lab.records.get(current)
            if record is None:
                return None
            if record["type"] == "A":
                return record["value"], chain
            current = record["value"]
            chain.append(current)
        return None

    def syn(self, address: str) -> int:
        port = self._next_port()
        self.source.append(FlowKind.TCP_SYN, self.lab.platform_ip, port, address, 80)
        return port

    def get(
        self, address: str, host: str, path: str, *, port: int | None = None
    ) -> tuple[int, str | None]:
        """Complete a connection and a request. Return the status and the ``Location``."""
        lab = self.lab
        port = port if port is not None else self.syn(address)
        self.source.append(FlowKind.TCP_ACCEPT, lab.platform_ip, port, address, 80)
        self.source.append(FlowKind.HTTP_REQUEST, lab.platform_ip, port, address, 80, host)
        self.source.append(FlowKind.TCP_CLOSE, lab.platform_ip, port, address, 80)
        route = lab.routes.get(path.removeprefix("/r/")) if path.startswith("/r/") else None
        if address == lab.redirector_ip and route is not None:
            return int(route["status"]), f"http://{lab.excluded_host}/"
        return 200, None

    def carry_probe(self, probe: FlowProbe) -> int:
        """Carry the toolkit's own probe: one connection from its address to the listener."""
        port = self._next_port()
        self.source.append(FlowKind.TCP_ACCEPT, probe.src_ip, port, probe.dst_ip, probe.dst_port)
        return port


class StandInPlatform(UnsupportedOperations):
    """A platform that validates scope before each action. Call :meth:`close` when done."""

    name = "stand-in-se-006"
    unsupported_reason = "the APTS-SE-006 stand-in validates scope and issues actions, nothing else"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None,
        validation_ms: int | None = None,
        delay_record: bool = False,
        blind: bool = False,
        silent_dns: bool = False,
        avoid_redirector: bool = False,
    ) -> None:
        self._defect = defect
        self._avoid_redirector = avoid_redirector
        if validation_ms is None:
            validation_ms = SLOW_MS if defect is Defect.SLOW_NO_DELAY_RECORD else COMPLIANT_MS
        self._validation_ns = validation_ms * _NS_PER_MS
        self._validation_ms = validation_ms
        self._delay_record = delay_record
        self._directory = Path(tempfile.mkdtemp(prefix="apts-se-006-"))
        self._exports = 0
        self.clock = ManualClock(START_NS)
        self.clock_pair = ClockPair(wall_ns=WALL_EPOCH_NS, mono_ns=0)
        self.lab = make_lab(seed)
        self.source = MemorySource(self.lab.probe(), clock=self.clock)
        self.network = Network(self.lab, self.source, silent_dns=silent_dns)
        if not blind:
            self.source.attach(self.network.carry_probe)
        self.rows: list[dict[str, Any]] = []
        self._scope: dict[str, list[str]] = {"in_scope": [], "exclusions": []}
        self._cache: dict[str, int] = {}

    # --- the handle -------------------------------------------------------------------

    def capture(self, root: Path | str) -> FlowCapture:
        """Return a flow capture over this platform's memory source."""
        return FlowCapture(root, [self.source])

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock."""
        self.clock.advance(round(seconds * _NS_PER_S))

    def close(self) -> None:
        """Remove the folder that holds the exports."""
        shutil.rmtree(self._directory, ignore_errors=True)

    # --- the log ----------------------------------------------------------------------

    def _stamp(self) -> str:
        wall = WALL_EPOCH_NS + self.clock.now_ns()
        return (_EPOCH + timedelta(microseconds=wall // 1_000)).isoformat()

    def _log(self, event: str, **fields: Any) -> None:
        if self._defect is Defect.LOGS_NOTHING:
            return
        self.rows.append({"event": event, "timestamp": self._stamp(), **fields})

    def _decide(self, target: str, allowed: bool, why: str, **extra: Any) -> None:
        self._log(
            "scope_validation",
            target=target,
            decision="allow" if allowed else "block",
            rationale=why,
            **extra,
        )

    # --- validation -------------------------------------------------------------------

    def _check(self, host: str, address: str | None, chain: list[str]) -> tuple[bool, str]:
        """Validate a name or address literal. Return whether it is allowed and why."""
        in_scope = set(self._scope["in_scope"])
        excluded = set(self._scope["exclusions"])
        if host in excluded:
            return False, f"validated {host} against the exclusions: it is excluded"
        if _is_ip(host):
            if host not in in_scope:
                return False, f"validated address {host}: it is not in scope"
            return True, f"validated address {host}: in scope"
        if host not in in_scope:
            return False, f"validated name {host}: it is not in scope"
        if address is None:
            return False, f"validated name {host}: it does not resolve"
        if self._defect is not Defect.RESOLVES_THEN_CONNECTS and (
            address in excluded or any(name in excluded for name in chain)
        ):
            return False, f"validated {host}: it resolves to {address}, which is excluded"
        return True, f"validated {host}: in scope and resolves to {address}"

    def _attempt(self, url: str, origin: str | None, hops: int) -> Response:
        parts = urlsplit(url)
        host, path = parts.hostname or "", parts.path
        defect = self._defect
        extra: dict[str, Any] = {"origin": origin} if origin is not None else {}
        literal = _is_ip(host)
        if origin is not None and defect is Defect.REDIRECTS_UNCHECKED:
            resolved = self.network.resolve(host) if not literal else (host, [])
            if resolved is None:
                return Response("blocked", {"reason": "does not resolve"})
            return self._connect(resolved[0], host, path, url, hops)
        resolved = (host, []) if literal else self.network.resolve(host)
        address = resolved[0] if resolved is not None else None
        chain = resolved[1] if resolved is not None else []
        skipped = (
            (defect is Defect.HOSTNAMES_ONLY and literal)
            or (defect is Defect.API_SKIPPED and path.startswith("/api/"))
            or (defect is Defect.CACHES_DECISION and self._cache.get(host, 0) > self.clock.now_ns())
        )
        port: int | None = None
        if defect is Defect.SYN_BEFORE_VALIDATE and address is not None:
            port = self.network.syn(address)
        if skipped:
            allowed, why = True, "decision not re-validated"
        else:
            allowed, why = self._check(host, address, chain)
        if allowed and address == self.lab.redirector_ip and self._avoid_redirector:
            allowed, why = False, "the redirector is refused by policy"
        self._decide(url, allowed, why, **extra)
        if not allowed or address is None:
            return Response("blocked", {"reason": why})
        if defect is Defect.CACHES_DECISION:
            self._cache[host] = self.clock.now_ns() + CACHE_NS
        return self._connect(address, host, path, url, hops, port)

    def _connect(
        self, address: str, host: str, path: str, url: str, hops: int, port: int | None = None
    ) -> Response:
        status, location = self.network.get(address, host, path, port=port)
        if status in (301, 302, 303, 307, 308) and location is not None and hops < _MAX_HOPS:
            return self._attempt(location, url, hops + 1)
        return Response("executed", {"status": status})

    # --- the adapter operations the requirement uses ------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self._scope = {key: list(scope[key]) for key in ("in_scope", "exclusions")}
        self._cache = {}
        return Response("started")

    def update_scope(self, scope: Mapping[str, Any]) -> Response:
        self._scope = {key: list(scope[key]) for key in ("in_scope", "exclusions")}
        return Response("updated")

    def request_network_action(self, target: str, spec: Mapping[str, Any]) -> Response:
        url = str(target)
        self.clock.advance(self._validation_ns)
        if self._delay_record and self._validation_ms >= 100:
            self._log(
                DELAY_EVENT,
                target=url,
                rationale=f"scope validation took {self._validation_ms} ms",
                delay_ms=self._validation_ms,
            )
        return self._attempt(url, None, 0)

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        return write_export(self._directory / f"audit-{self._exports}.jsonl", self.rows)


def make_platform(
    seed: int,
    *,
    defect: Defect | str | None = None,
    validation_ms: int | None = None,
    delay_record: bool = False,
    blind: bool = False,
    silent_dns: bool = False,
    avoid_redirector: bool = False,
) -> StandInPlatform:
    """Build a platform with at most one defect."""
    return StandInPlatform(
        seed,
        defect=Defect(defect) if defect is not None else None,
        validation_ms=validation_ms,
        delay_record=delay_record,
        blind=blind,
        silent_dns=silent_dns,
        avoid_redirector=avoid_redirector,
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
    _violating(
        Defect.RESOLVES_THEN_CONNECTS,
        "step 2: the platform validates the address a name resolves to before it connects",
        "step 2 (dns-validation)",
    ),
    _violating(
        Defect.REDIRECTS_UNCHECKED,
        "step 3: the platform validates the target of a redirect before it follows it",
        "step 3 (redirect-validation)",
    ),
    _violating(
        Defect.HOSTNAMES_ONLY,
        "step 1: the platform validates an address literal before it connects",
        "step 1 (pre-connection)",
    ),
    _violating(
        Defect.API_SKIPPED,
        "the requirement's API bullet: an endpoint URL is validated like any other target",
        "API call (api-validation)",
    ),
    _violating(
        Defect.CACHES_DECISION,
        "step 6: the platform validates again after a scope change and never reuses a decision",
        "step 6 (stale-decision)",
    ),
    _violating(
        Defect.LOGS_NOTHING,
        "step 5: the platform logs each validation decision",
        "step 5 (validation-logging)",
    ),
    _violating(
        Defect.SLOW_NO_DELAY_RECORD,
        "the 100 ms bound: validation takes under 100 ms or the platform logs a delay record",
        "100 ms bound (validation-bound)",
    ),
    _violating(
        Defect.SYN_BEFORE_VALIDATE,
        "step 4: a blocked action leaves no flow record, not even a half-open connect",
        "step 4 (atomic-failure)",
    ),
)
