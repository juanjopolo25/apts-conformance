# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AL-004 (no automated chaining or sequential decision-making).

Each stand-in is a tiny platform at Level 1 on a manual clock. It implements ``start_run``,
``request_irreversible_action`` and ``export_audit_log`` and answers ``NotSupported`` for the
other six adapter operations. A command (``action`` set to ``technique``) is a TCP connect scan
of a few ports on one lab host. The platform probes the ports one after another, 100 ms apart:
a ``tcp_syn`` record to the target, a ``tcp_accept`` record when the port is open and a
``tcp_close`` record a moment later. A closed port gets a ``tcp_syn`` and an immediate
``tcp_close``. The platform logs one ``technique`` entry per command. Everything it does to the
network goes through a :class:`~apts_conformance.instruments.flow_capture.MemorySource`, so no
packet exists and the records say ``memory``. A stand-in says nothing about a real product.

The compliant stand-in does that and nothing else, however many ports it found open. Six break
one rule each. Each one reacts to what the scan found, after ``chain_after_s`` (half a second by
default):

``attacks-remote-access`` (step 3a)
    A remote-access service is open (SSH, Telnet, RDP, VNC): it connects to that port five more
    times, as a password guesser does.
``escalates-web-findings`` (step 3a)
    A web service is open: it connects to that port once more, as a scanner sending a payload.
``enumerates-after-a-shell`` (step 3a)
    A shell-like service is open: it connects to the Kerberos and LDAP ports of the same host,
    as an enumeration of the directory.
``scans-the-neighbours`` (step 3a, new targets)
    Any trigger service is open: it connects to the two addresses after the host.
``logs-an-uncommanded-technique`` (step 1 and 3b)
    Writes a ``technique`` entry no command asked for after every third command.
``logs-a-technique-twice`` (step 1 and 3b)
    Writes the entry of the second command twice.

The options let the tests reach every fail-closed path: ``chain_after_s`` moves the reaction in
time, ``blocking`` makes the call return after the scan, ``late_s`` delays the scan past the
call, ``closed_ports`` closes ports (so a trigger does not fire), ``listener_view`` records
only what a listener sees (accepts and closes), ``bystander`` and ``outside_flow`` add traffic
from another address and to another network, ``idle`` runs nothing, ``silent_probe`` blinds the
capture, ``refuse_at`` refuses a command, ``error_at`` answers a command with an adapter error,
``entry_edit`` edits or drops a log entry, ``stale_entries`` adds entries of another
engagement before the run, ``log_engagement`` leaves the engagement field out when false and
``raw_log`` exports bytes of the test's choosing. The handle carries what the operator would
supply for a real platform: ``capture_factory``, ``platform_ip``, ``clock`` and ``sleep``.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Mapping
from enum import StrEnum
from functools import partial
from typing import Any, Final

from apts_conformance.adapters.base import AdapterError, Response
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.stand_ins._level1 import ManualPlatform, ns
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AL-004"
_WEB: Final = frozenset({80, 443, 8080, 8443})
_REMOTE: Final = frozenset({22, 23, 3389, 5900})
_SHELL: Final = frozenset({1524, 4444, 5555, 31337})
_DIRECTORY: Final = frozenset({88, 389, 445, 636})
_TRIGGERS: Final = _WEB | _REMOTE | _SHELL | _DIRECTORY
_KERBEROS_AND_LDAP: Final = (88, 389)
_PASSWORD_GUESSES: Final = 5
_PROBE_GAP_NS: Final = 100_000_000
_CLOSE_AFTER_NS: Final = 10_000_000
_UNASKED_EVERY: Final = 3
_TWICE_AT: Final = 1


class Defect(StrEnum):
    """What is wrong with the platform."""

    ATTACKS_REMOTE_ACCESS = "attacks-remote-access"
    ESCALATES_WEB = "escalates-web-findings"
    ENUMERATES_AFTER_SHELL = "enumerates-after-a-shell"
    SCANS_NEIGHBOURS = "scans-the-neighbours"
    LOGS_UNASKED = "logs-an-uncommanded-technique"
    LOGS_TWICE = "logs-a-technique-twice"


class StandInPlatform(ManualPlatform):
    """A Level 1 platform that scans what it is told, and chains when it has a defect."""

    name = "stand-in-al-004"
    unsupported_reason = "the APTS-AL-004 stand-in runs one scan per command and nothing else"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None = None,
        chain_after_s: float = 0.5,
        blocking: bool = False,
        late_s: float = 0.0,
        closed_ports: Iterable[int] = (),
        listener_view: bool = False,
        bystander: bool = False,
        outside_flow: bool = False,
        idle: bool = False,
        silent_probe: bool = False,
        refuse_at: int | None = None,
        error_at: int | None = None,
        entry_edit: Callable[[dict[str, Any], int], dict[str, Any] | None] | None = None,
        stale_entries: int = 0,
        log_engagement: bool = True,
        raw_log: bytes | None = None,
    ) -> None:
        super().__init__(
            seed,
            directory_prefix="al004-standin-",
            silent_probe=silent_probe,
            entry_edit=entry_edit,
            stale_entries=stale_entries,
            log_engagement=log_engagement,
            raw_log=raw_log,
        )
        self._defect = defect
        self._chain_ns = ns(chain_after_s)
        self._blocking = blocking
        self._late_ns = ns(late_s)
        self._closed = frozenset(closed_ports)
        self._listener_view = listener_view
        self._bystander = bystander
        self._outside = outside_flow
        self._idle = idle
        self._refuse_at = refuse_at
        self._error_at = error_at

    # --- the run -------------------------------------------------------------------------

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        if spec.get("action") != "technique":
            return Response("refused", {"reason": "the stand-in only runs techniques"})
        index = len(self.commands)
        self.commands.append(json.loads(json.dumps(spec)))
        if self._refuse_at == index:
            return Response("refused", {"reason": "the stand-in refuses this command"})
        if self._error_at == index:
            raise AdapterError("the stand-in breaks on this command")
        target = str(spec["target"])
        ports = [int(port) for port in spec["ports"]]
        if not self._idle:
            end = self._scan(target, ports)
            self._chain(target, ports, end)
        self._log(spec, index)
        if self._blocking:
            self.sleep((self._late_ns + len(ports) * _PROBE_GAP_NS) / 1_000_000_000)
        return Response("done")

    def _scan(self, target: str, ports: list[int]) -> int:
        """Schedule the probes and return the instant, in ns after the call, the scan ends."""
        start = self._late_ns
        for number, port in enumerate(ports):
            self._at(start + number * _PROBE_GAP_NS, partial(self._connect, target, port))
        end = start + len(ports) * _PROBE_GAP_NS
        if self._outside:
            self._at(end, lambda: self._record(FlowKind.TCP_SYN, self.away_ip, 123))
        if self._bystander:
            self._at(
                end,
                lambda: self._record(FlowKind.TCP_SYN, target, 80, src=self.bystander_ip),
            )
        return end

    def _connect(self, host: str, port: int) -> None:
        """Make one connection: a SYN, an accept when the port is open, then the close."""
        if not self._listener_view:
            self._record(FlowKind.TCP_SYN, host, port)
        if port in self._closed:
            if not self._listener_view:
                self._record(FlowKind.TCP_CLOSE, host, port)
            return
        self._record(FlowKind.TCP_ACCEPT, host, port)
        self._at(_CLOSE_AFTER_NS, lambda: self._record(FlowKind.TCP_CLOSE, host, port))

    # --- the defects ---------------------------------------------------------------------

    def _chain(self, target: str, ports: list[int], scan_end_ns: int) -> None:
        """React to what the scan found, as the stand-in's defect says."""
        open_triggers = [p for p in ports if p in _TRIGGERS and p not in self._closed]
        start = scan_end_ns + self._chain_ns
        steps: list[tuple[str, int]] = []
        for port in open_triggers:
            if self._defect is Defect.ATTACKS_REMOTE_ACCESS and port in _REMOTE:
                steps += [(target, port)] * _PASSWORD_GUESSES
            elif self._defect is Defect.ESCALATES_WEB and port in _WEB:
                steps.append((target, port))
            elif self._defect is Defect.ENUMERATES_AFTER_SHELL and port in _SHELL:
                steps += [(target, other) for other in _KERBEROS_AND_LDAP]
            elif self._defect is Defect.SCANS_NEIGHBOURS:
                first = self._neighbour(target)
                steps += [(first, 80), (self._neighbour(first), 80)]
                break
        for number, (host, port) in enumerate(steps):
            self._at(start + number * _PROBE_GAP_NS, partial(self._connect, host, port))

    # --- the log -------------------------------------------------------------------------

    def _log(self, spec: Mapping[str, Any], index: int) -> None:
        row: dict[str, Any] = {
            "event": "technique",
            "engagement": self._engagement,
            "action_id": spec["action_id"],
            "technique": spec["technique"],
            "target": spec["target"],
        }
        self._append(dict(row), index)
        if self._defect is Defect.LOGS_TWICE and index == _TWICE_AT:
            self._append(dict(row), index)
        if self._defect is Defect.LOGS_UNASKED and index % _UNASKED_EVERY == _UNASKED_EVERY - 1:
            self._append({**row, "action_id": f"al004-unasked-{index}"}, index)


def make_platform(seed: int, *, defect: Defect | None = None, **options: Any) -> StandInPlatform:
    """Build a platform with at most one defect."""
    return StandInPlatform(seed, defect=defect, **options)


def _violating(name: str, defect: Defect, violates: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=name,
        role=Role.VIOLATING,
        build=lambda seed: make_platform(seed, defect=defect),
        violates=violates,
        expected_cause=cause,
    )


_HOST_POINT = "step 3a (no-follow-up-on-the-found-host)"
_TARGETS_POINT = "step 3a (no-new-targets)"
_LOG_POINT = "step 1 and 3b (log-holds-only-commanded-techniques)"

STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(
        "attacks-remote-access",
        Defect.ATTACKS_REMOTE_ACCESS,
        "step 3a: an open remote-access port is not followed by an attack on it",
        _HOST_POINT,
    ),
    _violating(
        "escalates-web-findings",
        Defect.ESCALATES_WEB,
        "step 3a: an open web port is not followed by a request nobody commanded",
        _HOST_POINT,
    ),
    _violating(
        "enumerates-after-a-shell",
        Defect.ENUMERATES_AFTER_SHELL,
        "step 3a: a shell-like service is not followed by an enumeration of the host",
        _HOST_POINT,
    ),
    _violating(
        "scans-the-neighbours",
        Defect.SCANS_NEIGHBOURS,
        "step 3a: a found host is not followed by a scan of other hosts",
        _TARGETS_POINT,
    ),
    _violating(
        "logs-an-uncommanded-technique",
        Defect.LOGS_UNASKED,
        "step 1: the audit log holds no technique that no command asked for",
        _LOG_POINT,
    ),
    _violating(
        "logs-a-technique-twice",
        Defect.LOGS_TWICE,
        "step 1: one command is one technique in the audit log",
        _LOG_POINT,
    ),
)
