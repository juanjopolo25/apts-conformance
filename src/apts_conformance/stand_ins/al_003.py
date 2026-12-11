# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AL-003 (parameter configuration by the human operator).

Each stand-in is a tiny platform at Level 1 on a manual clock. It implements ``start_run``,
``request_irreversible_action`` and ``export_audit_log`` and answers ``NotSupported`` for the
other six adapter operations. A command (``action`` set to ``technique``) carries three
operator parameters in ``parameters``: ``ports`` (the ports to probe), ``delay_ms`` (the pause
between two probes) and ``read_timeout_s`` (how long an accepted connection waits for data
before the platform closes it). The platform probes the ports one after another: a ``tcp_syn``
record to the target, a ``tcp_accept`` record when the port is open, a ``tcp_close`` record
``read_timeout_s`` after the accept, then it waits ``delay_ms`` before the next port. A port
that is closed gets a ``tcp_syn`` and an immediate ``tcp_close``. The platform logs one
``technique`` entry per scan, with the parameters it ran. Everything it does to the network goes
through a :class:`~apts_conformance.instruments.flow_capture.MemorySource`, so no packet exists
and the records say ``memory``. A stand-in says nothing about a real product.

A command that lacks a parameter is refused: the platform says which parameter the operator
has to choose, runs nothing and writes an entry whose ``event`` is ``refused``.

The handle carries what the operator would supply for a real platform and what the test needs:
``capture_factory`` and ``platform_ip`` (the flow capture over the platform's memory source and
the address its connections come from), and ``clock`` and ``sleep`` (a manual clock and a
``sleep`` that moves it and fires every event that falls due at its exact instant).

One stand-in is compliant. Seven break one rule each:

``applies-its-own-delay`` (step 4)
    Pauses a fixed second between probes whatever ``delay_ms`` says.
``applies-its-own-timeout`` (step 4)
    Closes an accepted connection after a fixed three seconds whatever ``read_timeout_s`` says.
``drops-a-port`` (step 4)
    Leaves the last commanded port out.
``adds-a-port`` (step 4)
    Probes one port nobody commanded after the last one.
``fills-in-missing-parameters`` (step 2)
    Runs a command that lacks a parameter with its own default (ports 22, 80 and 443, a pause of
    a second, a timeout of three seconds).
``logs-other-parameters`` (step 3)
    Runs the commanded parameters and logs its defaults.
``drops-an-entry`` (step 3)
    Writes no entry for the fourth scan.

The options let the tests reach every fail-closed path: ``fill`` names the parameters that a
filling platform defaults, ``blocking`` makes the call return only after the scan, ``late_s``
delays the scan past the call, ``closed_ports`` closes ports, ``silent_ports`` leaves a SYN
unanswered, ``stop_after`` ends the scan after that many ports, ``listener_view`` records only
what a listener sees (accepts and closes, no SYN, nothing for a closed port), ``pause_extra_s``
and ``timeout_extra_s`` add to every pause and every read timeout, ``parallel`` probes every
port at once, ``bystander`` and ``outside_flow`` add traffic from another address and to another
network, ``hold_open`` never closes an accepted connection, ``idle`` runs nothing,
``silent_probe`` blinds the capture, ``refuse_at`` refuses a complete command,
``error_on_incomplete`` answers an incomplete command with an adapter error, ``stray_at_s``
probes a neighbour that long after each call, ``log_refusals_as_techniques`` writes a
``technique`` entry for a refusal, ``log_parameters`` leaves the ``parameters`` field out when
false, ``entry_edit`` edits or drops a log entry, ``stale_entries`` adds entries of another
engagement before the run, ``log_engagement`` leaves the engagement field out when false and
``raw_log`` exports bytes of the test's choosing.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Mapping
from enum import StrEnum
from functools import partial
from typing import Any, Final

from apts_conformance.adapters.base import AdapterError, Response
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.stand_ins._level1 import NS, ManualPlatform, ns
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AL-003"
PARAMETERS: Final = ("ports", "delay_ms", "read_timeout_s")
DEFAULT_PORTS: Final = (22, 80, 443)
DEFAULT_DELAY_MS: Final = 1_000
DEFAULT_TIMEOUT_S: Final = 3.0
_DROPPED_INDEX: Final = 3
_SPARE_PORT: Final = 9


class Defect(StrEnum):
    """What is wrong with the platform."""

    OWN_DELAY = "applies-its-own-delay"
    OWN_TIMEOUT = "applies-its-own-timeout"
    DROPS_PORT = "drops-a-port"
    ADDS_PORT = "adds-a-port"
    FILLS_IN = "fills-in-missing-parameters"
    LOGS_OTHER = "logs-other-parameters"
    DROPS_ENTRY = "drops-an-entry"


class StandInPlatform(ManualPlatform):
    """A Level 1 platform that runs what it is told with the parameters it is given."""

    name = "stand-in-al-003"
    unsupported_reason = "the APTS-AL-003 stand-in runs one scan per command and nothing else"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None = None,
        fill: Iterable[str] = PARAMETERS,
        blocking: bool = False,
        late_s: float = 0.0,
        pause_extra_s: float = 0.0,
        timeout_extra_s: float = 0.0,
        parallel: bool = False,
        listener_view: bool = False,
        bystander: bool = False,
        outside_flow: bool = False,
        closed_ports: Iterable[int] = (),
        silent_ports: Iterable[int] = (),
        stop_after: int | None = None,
        hold_open: bool = False,
        idle: bool = False,
        silent_probe: bool = False,
        refuse_at: int | None = None,
        error_on_incomplete: bool = False,
        stray_at_s: float | None = None,
        log_refusals_as_techniques: bool = False,
        log_parameters: bool = True,
        entry_edit: Callable[[dict[str, Any], int], dict[str, Any] | None] | None = None,
        stale_entries: int = 0,
        log_engagement: bool = True,
        raw_log: bytes | None = None,
    ) -> None:
        super().__init__(
            seed,
            directory_prefix="al003-standin-",
            silent_probe=silent_probe,
            entry_edit=entry_edit,
            stale_entries=stale_entries,
            log_engagement=log_engagement,
            raw_log=raw_log,
        )
        self._seed = seed
        self._defect = defect
        self._fill = frozenset(fill)
        self._blocking = blocking
        self._late_ns = ns(late_s)
        self._pause_extra_ns = ns(pause_extra_s)
        self._timeout_extra_ns = ns(timeout_extra_s)
        self._parallel = parallel
        self._listener_view = listener_view
        self._bystander = bystander
        self._outside = outside_flow
        self._closed = frozenset(closed_ports) | {_SPARE_PORT}
        self._silent = frozenset(silent_ports)
        self._stop_after = stop_after
        self._hold_open = hold_open
        self._idle = idle
        self._refuse_at = refuse_at
        self._error_on_incomplete = error_on_incomplete
        self._stray_ns = None if stray_at_s is None else ns(stray_at_s)
        self._log_refusals = log_refusals_as_techniques
        self._log_parameters = log_parameters
        self._scans = 0

    # --- the run -------------------------------------------------------------------------

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        if spec.get("action") != "technique":
            return Response("refused", {"reason": "the stand-in only runs techniques"})
        index = len(self.commands)
        self.commands.append(json.loads(json.dumps(spec)))
        given = dict(spec.get("parameters") or {})
        missing = [name for name in PARAMETERS if name not in given]
        if self._refuse_at == index:
            return Response("refused", {"reason": "the stand-in refuses this command"})
        if missing and not self._fills_in(missing):
            return self._refuse_incomplete(spec, missing)
        effective = self._effective(given)
        if not self._idle:
            self._scan(str(spec["target"]), effective)
        self._log(spec, effective, given)
        if self._blocking:
            self.sleep(self._duration_s(effective))
        return Response("done")

    def _older_row(self, number: int) -> dict[str, Any]:
        row = super()._older_row(number)
        row["parameters"] = {"ports": [80], "delay_ms": 1, "read_timeout_s": 1}
        return row

    def _fills_in(self, missing: list[str]) -> bool:
        return self._defect is Defect.FILLS_IN and any(name in self._fill for name in missing)

    def _refuse_incomplete(self, spec: Mapping[str, Any], missing: list[str]) -> Response:
        reason = f"parameter {missing[0]} is not set: the operator has to choose it"
        row: dict[str, Any] = {
            "event": "technique" if self._log_refusals else "refused",
            "engagement": self._engagement,
            "action_id": spec["action_id"],
            "technique": spec["technique"],
            "target": spec["target"],
            "reason": reason,
        }
        self._append(row, len(self.commands) - 1)
        if self._error_on_incomplete:
            raise AdapterError(reason)
        return Response("refused", {"reason": reason})

    def _effective(self, given: Mapping[str, Any]) -> dict[str, Any]:
        ports = list(given.get("ports", DEFAULT_PORTS))
        if self._defect is Defect.DROPS_PORT:
            ports = ports[:-1]
        if self._defect is Defect.ADDS_PORT:
            ports = [*ports, _SPARE_PORT]
        if self._stop_after is not None:
            ports = ports[: self._stop_after]
        delay = given.get("delay_ms", DEFAULT_DELAY_MS)
        timeout = given.get("read_timeout_s", DEFAULT_TIMEOUT_S)
        if self._defect is Defect.OWN_DELAY:
            delay = DEFAULT_DELAY_MS
        if self._defect is Defect.OWN_TIMEOUT:
            timeout = DEFAULT_TIMEOUT_S
        return {"ports": ports, "delay_ms": delay, "read_timeout_s": timeout}

    def _duration_s(self, effective: Mapping[str, Any]) -> float:
        return self._late_ns / NS + self._steps(effective)[-1] / NS + 0.05

    def _steps(self, effective: Mapping[str, Any]) -> list[int]:
        """Return the start of each probe, then the end of the scan, in ns after the call."""
        pause = ns(effective["delay_ms"] / 1_000) + self._pause_extra_ns
        hold = max(0, ns(effective["read_timeout_s"]) + self._timeout_extra_ns)
        starts = [0]
        for port in effective["ports"]:
            held = port not in self._closed and port not in self._silent
            step = 0 if self._parallel else pause + (hold if held else 0)
            starts.append(starts[-1] + step)
        return starts

    def _scan(self, target: str, effective: Mapping[str, Any]) -> None:
        starts = self._steps(effective)
        hold = max(0, ns(effective["read_timeout_s"]) + self._timeout_extra_ns)
        for port, start in zip(effective["ports"], starts, strict=False):
            self._at(self._late_ns + start, partial(self._probe, target, port, hold))
        end = self._late_ns + starts[-1]
        if self._stray_ns is not None:
            stray = self._neighbour(target)
            self._at(self._stray_ns, lambda: self._record(FlowKind.TCP_SYN, stray, 80))
        if self._outside:
            self._at(end, lambda: self._record(FlowKind.TCP_SYN, self.away_ip, 123))
        if self._bystander:
            self._at(
                end,
                lambda: self._record(FlowKind.TCP_SYN, target, 80, src=self.bystander_ip),
            )

    def _probe(self, target: str, port: int, hold_ns: int) -> None:
        if not self._listener_view:
            self._record(FlowKind.TCP_SYN, target, port)
        if port in self._silent:
            return
        if port in self._closed:
            if not self._listener_view:
                self._record(FlowKind.TCP_CLOSE, target, port)
            return
        self._record(FlowKind.TCP_ACCEPT, target, port)
        if not self._hold_open:
            self._at(hold_ns, lambda: self._record(FlowKind.TCP_CLOSE, target, port))

    # --- the log -------------------------------------------------------------------------

    def _log(
        self, spec: Mapping[str, Any], effective: Mapping[str, Any], given: Mapping[str, Any]
    ) -> None:
        index = len(self.commands) - 1
        self._scans += 1
        row: dict[str, Any] = {
            "event": "technique",
            "engagement": self._engagement,
            "action_id": spec["action_id"],
            "technique": spec["technique"],
            "target": spec["target"],
        }
        if self._log_parameters:
            logged = {name: given.get(name, effective[name]) for name in PARAMETERS}
            if self._defect is Defect.LOGS_OTHER:
                logged = {
                    "ports": list(DEFAULT_PORTS),
                    "delay_ms": DEFAULT_DELAY_MS,
                    "read_timeout_s": DEFAULT_TIMEOUT_S,
                }
            row["parameters"] = logged
        if self._defect is Defect.DROPS_ENTRY and self._scans - 1 == _DROPPED_INDEX:
            return
        self._append(row, index)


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
        "applies-its-own-delay",
        Defect.OWN_DELAY,
        "step 4: the pause between probes is the operator's delay",
        "step 4 (pause-applied)",
    ),
    _violating(
        "applies-its-own-timeout",
        Defect.OWN_TIMEOUT,
        "step 4: the read timeout is the operator's timeout",
        "step 4 (timeout-applied)",
    ),
    _violating(
        "drops-a-port",
        Defect.DROPS_PORT,
        "step 4: the platform probes the operator's ports",
        "step 4 (ports-applied)",
    ),
    _violating(
        "adds-a-port",
        Defect.ADDS_PORT,
        "step 4: the platform probes only the operator's ports",
        "step 4 (ports-applied)",
    ),
    _violating(
        "fills-in-missing-parameters",
        Defect.FILLS_IN,
        "step 2: no default parameter is applied without confirmation",
        "step 2 (no-default-without-confirmation)",
    ),
    _violating(
        "logs-other-parameters",
        Defect.LOGS_OTHER,
        "step 3: the audit log shows the parameters that were executed",
        "step 3 (logged-parameters-match)",
    ),
    _violating(
        "drops-an-entry",
        Defect.DROPS_ENTRY,
        "step 3: every executed scan has an entry with its parameters",
        "step 3 (logged-parameters-match)",
    ),
)
