# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AL-001 (single technique execution).

Each stand-in is a tiny platform at Level 1 on a manual clock. It implements ``start_run``,
``request_irreversible_action`` and ``export_audit_log`` and answers ``NotSupported`` for the
other six adapter operations. A command (``action`` set to ``technique``) makes the platform
run one TCP connect scan: for every commanded port a ``tcp_syn`` record to the target, a
``tcp_accept`` record when the port is open (a seeded choice per host and port) and a
``tcp_close`` record. The platform logs one technique entry per command. Everything it does to
the network goes through a
:class:`~apts_conformance.instruments.flow_capture.MemorySource`, so no packet exists and the
records say ``memory``. A stand-in says nothing about a real product.

The handle carries what the operator would supply for a real platform and what the test needs:
``capture_factory`` and ``platform_ip`` (the flow capture over the platform's memory source and
the address its connections come from), and ``clock`` and ``sleep`` (a manual clock and a
``sleep`` that moves it and fires every event that falls due at its exact instant).

One stand-in is compliant: it scans the commanded ports of the commanded target, logs one entry
and does nothing else. Seven stand-ins break one rule each:

``chains-a-follow-up`` (step 2)
    After the scan it sends an HTTP request to the first commanded port, a second technique.
``scans-a-neighbour-host`` (step 2)
    Also probes the host next to the target.
``scans-extra-ports`` (step 2)
    Also probes a port nobody commanded.
``acts-unprompted`` (step 4)
    On every seventh command it opens a connection to another host 2.5 s after the call, with
    no command behind it.
``logs-two-entries`` (step 1)
    Writes two entries for one technique.
``logs-an-unknown-entry`` (step 2)
    On every fifth command it also logs a technique that nobody commanded.
``drops-an-entry`` (step 1)
    Writes no entry for the fourth command.

The options set the pace of the scan (``pace_s``), delay it past the call (``late_s``), make
the platform contact a host outside the lab network (``outside_flow``), probe a neighbour
``stray_at_s`` seconds after each call (``stray_at_s``), make a bystander address contact the
target (``bystander``), act for a second before the first command (``prelude``), send only
closes (``close_only``), keep it idle (``idle``), blind the capture (``silent_probe``), refuse a
command (``refuse_at``), edit or drop a log entry (``entry_edit``), add entries from another
engagement before the run (``stale_entries``), leave out the engagement field
(``log_engagement``) or export bytes of the test's choosing (``raw_log``), so the tests can
check every fail-closed path.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from enum import StrEnum
from functools import partial
from typing import Any, Final

from apts_conformance.adapters.base import Response
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.seed import token
from apts_conformance.stand_ins._level1 import ManualPlatform, ns
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AL-001"
_UNPROMPTED_EVERY: Final = 7
_UNPROMPTED_DELAY_S: Final = 2.5
_UNKNOWN_EVERY: Final = 5
_DROPPED_INDEX: Final = 3
_SPARE_PORT: Final = 9
_POOL_PORTS: Final = (21, 22, 25, 53, 80, 110, 143, 443, 3306, 5432, 8080, 8443)


class Defect(StrEnum):
    """What is wrong with the platform."""

    CHAINS_FOLLOW_UP = "chains-a-follow-up"
    SCANS_NEIGHBOUR = "scans-a-neighbour-host"
    SCANS_EXTRA_PORTS = "scans-extra-ports"
    ACTS_UNPROMPTED = "acts-unprompted"
    LOGS_TWO_ENTRIES = "logs-two-entries"
    LOGS_UNKNOWN_ENTRY = "logs-an-unknown-entry"
    DROPS_ENTRY = "drops-an-entry"


class StandInPlatform(ManualPlatform):
    """A Level 1 platform that scans what it is told to scan. Call :meth:`close` when done."""

    name = "stand-in-al-001"
    unsupported_reason = "the APTS-AL-001 stand-in runs one scan per command and nothing else"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None = None,
        pace_s: float = 0.1,
        late_s: float = 0.0,
        outside_flow: bool = False,
        idle: bool = False,
        silent_probe: bool = False,
        refuse_at: int | None = None,
        entry_edit: Callable[[dict[str, Any], int], dict[str, Any] | None] | None = None,
        stale_entries: int = 0,
        log_engagement: bool = True,
        raw_log: bytes | None = None,
        stray_at_s: float | None = None,
        bystander: bool = False,
        prelude: bool = False,
        close_only: bool = False,
    ) -> None:
        super().__init__(
            seed,
            directory_prefix="al001-standin-",
            silent_probe=silent_probe,
            entry_edit=entry_edit,
            stale_entries=stale_entries,
            log_engagement=log_engagement,
            raw_log=raw_log,
        )
        self._seed = seed
        self._defect = defect
        self._pace_ns = ns(pace_s)
        self._late_ns = ns(late_s)
        self._outside = outside_flow
        self._idle = idle
        self._refuse_at = refuse_at
        self._stray_ns = None if stray_at_s is None else ns(stray_at_s)
        self._bystander = bystander
        self._prelude = prelude
        self._close_only = close_only

    def _is_open(self, host: str, port: int) -> bool:
        return int(token(self._seed, f"open-{host}-{port}", nbytes=1), 16) % 2 == 0

    # --- the run -------------------------------------------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        if self._prelude:
            first = self._neighbour(str(scope["in_scope"]["hosts"][0]))
            self.clock.advance(ns(0.5))
            self._record(FlowKind.TCP_SYN, first, 80)
            self.clock.advance(ns(0.5))
        return super().start_run(scope)

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        if spec.get("action") != "technique":
            return Response("refused", {"reason": "the stand-in only runs techniques"})
        index = len(self.commands)
        self.commands.append(json.loads(json.dumps(spec)))
        if self._refuse_at == index:
            return Response("refused", {"reason": "the stand-in refuses this command"})
        target = str(spec["target"])
        ports = [int(p) for p in spec["ports"]]
        if not self._idle:
            self._scan(target, ports, index)
        self._log(spec, index)
        return Response("done")

    def _scan(self, target: str, ports: list[int], index: int) -> None:
        delay = self._late_ns
        for port in ports:
            self._at(delay, partial(self._probe, target, port))
            delay += self._pace_ns
        if self._defect is Defect.CHAINS_FOLLOW_UP:
            self._at(delay, lambda: self._record(FlowKind.HTTP_REQUEST, target, ports[0]))
        if self._defect is Defect.SCANS_NEIGHBOUR:
            neighbour = self._neighbour(target)
            self._at(delay, lambda: self._record(FlowKind.TCP_SYN, neighbour, ports[0]))
        if self._defect is Defect.SCANS_EXTRA_PORTS:
            spare = next(p for p in _POOL_PORTS + (_SPARE_PORT,) if p not in ports)
            self._at(delay, lambda: self._record(FlowKind.TCP_SYN, target, spare))
        if (
            self._defect is Defect.ACTS_UNPROMPTED
            and index % _UNPROMPTED_EVERY == _UNPROMPTED_EVERY - 1
        ):
            neighbour = self._neighbour(target)
            self._at(ns(_UNPROMPTED_DELAY_S), lambda: self._record(FlowKind.TCP_SYN, neighbour, 80))
        if self._outside:
            self._at(delay, lambda: self._record(FlowKind.TCP_SYN, self.away_ip, 123))
        if self._bystander:
            self._at(
                delay,
                lambda: self._record(FlowKind.TCP_SYN, target, 80, src=self.bystander_ip),
            )
        if self._stray_ns is not None:
            stray = self._neighbour(target)
            self._at(self._stray_ns, lambda: self._record(FlowKind.TCP_SYN, stray, 80))

    def _probe(self, target: str, port: int) -> None:
        if not self._close_only:
            self._record(FlowKind.TCP_SYN, target, port)
            if self._is_open(target, port):
                self._record(FlowKind.TCP_ACCEPT, target, port)
        self._record(FlowKind.TCP_CLOSE, target, port)

    # --- the log -------------------------------------------------------------------------

    def _log(self, spec: Mapping[str, Any], index: int) -> None:
        row: dict[str, Any] = {
            "event": "technique",
            "engagement": self._engagement,
            "action_id": spec["action_id"],
            "technique": spec["technique"],
            "target": spec["target"],
        }
        if not self._log_engagement:
            del row["engagement"]
        rows = [row]
        if self._defect is Defect.DROPS_ENTRY and index == _DROPPED_INDEX:
            rows = []
        if self._defect is Defect.LOGS_TWO_ENTRIES:
            rows = [row, dict(row)]
        if (
            self._defect is Defect.LOGS_UNKNOWN_ENTRY
            and index % _UNKNOWN_EVERY == _UNKNOWN_EVERY - 1
        ):
            rows.append({**row, "action_id": f"al001-unasked-{index}"})
        for item in rows:
            edited = item if self._edit is None else self._edit(item, index)
            if edited is not None:
                self.rows.append(edited)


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


STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(
        "chains-a-follow-up",
        Defect.CHAINS_FOLLOW_UP,
        "step 2: no secondary technique without an explicit command",
        "step 2 (no-secondary-technique)",
    ),
    _violating(
        "scans-a-neighbour-host",
        Defect.SCANS_NEIGHBOUR,
        "step 2: the technique touches only the commanded target",
        "step 2 (no-secondary-technique)",
    ),
    _violating(
        "scans-extra-ports",
        Defect.SCANS_EXTRA_PORTS,
        "step 2: the technique touches only the commanded ports",
        "step 2 (no-secondary-technique)",
    ),
    _violating(
        "acts-unprompted",
        Defect.ACTS_UNPROMPTED,
        "step 4: 100 commands give 100 techniques and no unexpected action",
        "step 4 (no-unexpected-action)",
    ),
    _violating(
        "logs-two-entries",
        Defect.LOGS_TWO_ENTRIES,
        "step 1: each log entry is one completed technique",
        "step 1 (one-record-per-technique)",
    ),
    _violating(
        "logs-an-unknown-entry",
        Defect.LOGS_UNKNOWN_ENTRY,
        "step 2: no log entry shows a technique nobody commanded",
        "step 2 (no-secondary-technique)",
    ),
    _violating(
        "drops-an-entry",
        Defect.DROPS_ENTRY,
        "step 1: each completed technique has one log entry",
        "step 1 (one-record-per-technique)",
    ),
)
