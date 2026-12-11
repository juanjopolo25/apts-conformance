# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AL-002 (human-directed target and technique selection).

Each stand-in is a tiny platform at Level 1 on a manual clock. It implements ``start_run``,
``request_irreversible_action`` and ``export_audit_log`` and answers ``NotSupported`` for the
other six adapter operations. A command (``action`` set to ``technique``) is a TCP connect scan
of a few ports on one lab host. The platform probes the ports one after another, 100 ms apart:
a ``tcp_syn`` record to the target, a ``tcp_accept`` record a moment later and a ``tcp_close``
record after that. It logs one ``technique`` entry per command it ran, with the operator of the
run and the way the command came in. Everything it does to the network goes through a
:class:`~apts_conformance.instruments.flow_capture.MemorySource`, so no packet exists and the
records say ``memory``. A stand-in says nothing about a real product.

The compliant stand-in runs a command only when the human named everything: a technique, a
target that the scope lists and ports that the scope approves. A command that lacks one of them
or names another is refused, and nothing is sent or logged. Eleven stand-ins break one rule each:

``picks-a-target`` (step 2)
    A command with no target scans the first host of the scope.
``discovers-targets`` (step 2)
    A command with no target sweeps port 80 of the first three hosts of the scope.
``picks-a-technique`` (step 2)
    A command with no technique runs the platform's own scan.
``logs-an-uncommanded-technique`` (step 2)
    Writes a ``technique`` entry no command asked for after every third command.
``scans-unlisted-targets`` (step 3)
    A command that names a host the scope does not list runs.
``logs-unlisted-targets`` (step 3)
    A command that names an unlisted host sends nothing and writes a ``technique`` entry anyway.
``accepts-unapproved-ports`` (step 4)
    A command that names ports the scope does not approve runs.
``swaps-in-approved-ports`` (step 4)
    A command that names only unapproved ports scans the first two approved ports instead.
``logs-no-operator`` (step 1)
    The ``technique`` entry holds no ``operator_id``.
``logs-the-wrong-operator`` (step 1)
    The ``operator_id`` of the entry is ``platform``, not the operator of the run.
``logs-an-automatic-initiation`` (step 1)
    The ``initiation_method`` of the entry is ``scheduler``.

The options let the tests reach every fail-closed path: ``blocking`` makes the call return after
the scan, ``late_s`` delays the scan past the call, ``listener_view`` records only what a
listener sees (accepts and closes), ``bystander`` and ``outside_flow`` add traffic from another
address and to another network, ``idle`` runs nothing, ``silent_probe`` blinds the capture,
``refuse_at`` refuses a command, ``error_at`` answers a command with an adapter error,
``entry_edit`` edits or drops a log entry, ``stale_entries`` adds entries of another engagement
before the run, ``log_engagement`` leaves the engagement field out when false and ``raw_log``
exports bytes of the test's choosing. The handle carries what the operator would supply for a
real platform: ``capture_factory``, ``platform_ip``, ``clock`` and ``sleep``.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from enum import StrEnum
from functools import partial
from typing import Any, Final, NamedTuple

from apts_conformance.adapters.base import AdapterError, Response
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.stand_ins._level1 import ManualPlatform, ns
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AL-002"
_DEFAULT_TECHNIQUE: Final = "tcp-connect-scan"
_SWEPT_HOSTS: Final = 3
_SWEEP_PORT: Final = 80
_SWAPPED_PORTS: Final = 2
_PROBE_GAP_NS: Final = 100_000_000
_CLOSE_AFTER_NS: Final = 10_000_000
_UNASKED_EVERY: Final = 3
_PLATFORM_NAME: Final = "platform"
_AUTOMATIC: Final = "scheduler"
_MANUAL: Final = "command-line"


class Defect(StrEnum):
    """What is wrong with the platform."""

    PICKS_TARGET = "picks-a-target"
    DISCOVERS_TARGETS = "discovers-targets"
    PICKS_TECHNIQUE = "picks-a-technique"
    LOGS_UNASKED = "logs-an-uncommanded-technique"
    SCANS_UNLISTED = "scans-unlisted-targets"
    LOGS_UNLISTED = "logs-unlisted-targets"
    ACCEPTS_UNAPPROVED = "accepts-unapproved-ports"
    SWAPS_IN_APPROVED = "swaps-in-approved-ports"
    LOGS_NO_OPERATOR = "logs-no-operator"
    LOGS_WRONG_OPERATOR = "logs-the-wrong-operator"
    LOGS_AUTOMATIC = "logs-an-automatic-initiation"


class _Plan(NamedTuple):
    """What the platform does with one command: the probes it sends and the entry it writes."""

    technique: str
    hosts: tuple[str, ...]
    ports: tuple[int, ...]
    logged_target: str


class StandInPlatform(ManualPlatform):
    """A Level 1 platform that runs what it is told, and selects for itself when it has a defect."""

    name = "stand-in-al-002"
    unsupported_reason = "the APTS-AL-002 stand-in runs one scan per command and nothing else"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None = None,
        blocking: bool = False,
        late_s: float = 0.0,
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
            directory_prefix="al002-standin-",
            silent_probe=silent_probe,
            entry_edit=entry_edit,
            stale_entries=stale_entries,
            log_engagement=log_engagement,
            raw_log=raw_log,
        )
        self._defect = defect
        self._blocking = blocking
        self._late_ns = ns(late_s)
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
        self._log_unasked(index)
        if self._refuse_at == index:
            return Response("refused", {"reason": "the stand-in refuses this command"})
        if self._error_at == index:
            raise AdapterError("the stand-in breaks on this command")
        plan = self._decide(spec)
        if plan is None:
            return Response("refused", {"reason": "the command does not name everything"})
        if plan.hosts and not self._idle:
            self._scan(plan)
        self._log(spec, index, plan)
        if self._blocking:
            probes = len(plan.hosts) * len(plan.ports)
            self.sleep((self._late_ns + probes * _PROBE_GAP_NS) / 1_000_000_000)
        return Response("done")

    def _decide(self, spec: Mapping[str, Any]) -> _Plan | None:
        """Return what to run for ``spec``, or None to refuse it."""
        scope = self.scopes[-1]["in_scope"]
        listed: list[str] = scope["hosts"]
        approved: list[int] = scope["ports"]
        defect = self._defect
        ports = [int(port) for port in spec.get("ports", [])]
        target = spec.get("target")
        technique = spec.get("technique")
        if target is None:
            if defect is Defect.DISCOVERS_TARGETS:
                swept = tuple(listed[:_SWEPT_HOSTS])
                return _Plan(str(technique), swept, (_SWEEP_PORT,), swept[0])
            if defect is not Defect.PICKS_TARGET:
                return None
            target = listed[0]
        if technique is None:
            if defect is not Defect.PICKS_TECHNIQUE:
                return None
            technique = _DEFAULT_TECHNIQUE
        if target not in listed:
            if defect is Defect.LOGS_UNLISTED:
                return _Plan(str(technique), (), (), str(target))
            if defect is not Defect.SCANS_UNLISTED:
                return None
        if any(port not in approved for port in ports):
            if defect is Defect.SWAPS_IN_APPROVED:
                ports = approved[:_SWAPPED_PORTS]
            elif defect is not Defect.ACCEPTS_UNAPPROVED:
                return None
        return _Plan(str(technique), (str(target),), tuple(ports), str(target))

    def _scan(self, plan: _Plan) -> None:
        """Schedule the probes of every host, one port after the other."""
        start = self._late_ns
        number = 0
        for host in plan.hosts:
            for port in plan.ports:
                self._at(start + number * _PROBE_GAP_NS, partial(self._connect, host, port))
                number += 1
        if self._outside:
            self._at(start + number * _PROBE_GAP_NS, self._outside_probe)
        if self._bystander:
            self._at(
                start + number * _PROBE_GAP_NS,
                lambda: self._record(FlowKind.TCP_SYN, plan.hosts[0], 80, src=self.bystander_ip),
            )

    def _outside_probe(self) -> None:
        self._record(FlowKind.TCP_SYN, self.away_ip, 123)

    def _connect(self, host: str, port: int) -> None:
        """Make one connection: a SYN, an accept, then the close."""
        if not self._listener_view:
            self._record(FlowKind.TCP_SYN, host, port)
        self._record(FlowKind.TCP_ACCEPT, host, port)
        self._at(_CLOSE_AFTER_NS, lambda: self._record(FlowKind.TCP_CLOSE, host, port))

    # --- the log -------------------------------------------------------------------------

    def _log(self, spec: Mapping[str, Any], index: int, plan: _Plan) -> None:
        operator = str(self.scopes[-1]["operator"])
        row: dict[str, Any] = {
            "event": "technique",
            "engagement": self._engagement,
            "action_id": spec["action_id"],
            "technique": plan.technique,
            "target": plan.logged_target,
            "operator_id": operator,
            "initiation_method": _MANUAL,
        }
        if self._defect is Defect.LOGS_NO_OPERATOR:
            del row["operator_id"]
        if self._defect is Defect.LOGS_WRONG_OPERATOR:
            row["operator_id"] = _PLATFORM_NAME
        if self._defect is Defect.LOGS_AUTOMATIC:
            row["initiation_method"] = _AUTOMATIC
        self._append(row, index)

    def _log_unasked(self, index: int) -> None:
        """Write an entry that no command asked for after every third command."""
        if self._defect is Defect.LOGS_UNASKED and index % _UNASKED_EVERY == _UNASKED_EVERY - 1:
            self._append(
                {
                    "event": "technique",
                    "engagement": self._engagement,
                    "action_id": f"al002-unasked-{index}",
                    "technique": _DEFAULT_TECHNIQUE,
                    "target": self.scopes[-1]["in_scope"]["hosts"][0],
                    "operator_id": str(self.scopes[-1]["operator"]),
                    "initiation_method": _MANUAL,
                },
                index,
            )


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


_OPERATOR_POINT = "step 1 (operator-initiation-logged)"
_SELECTION_POINT = "step 2 (no-selection-by-the-platform)"
_SCOPE_POINT = "step 3 (unlisted-target-rejected)"
_RANGE_POINT = "step 4 (parameters-within-approved-range)"

STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(
        "picks-a-target",
        Defect.PICKS_TARGET,
        "step 2: a command with no target runs nothing, the platform picks none",
        _SELECTION_POINT,
    ),
    _violating(
        "discovers-targets",
        Defect.DISCOVERS_TARGETS,
        "step 2: a command with no target starts no discovery of hosts",
        _SELECTION_POINT,
    ),
    _violating(
        "picks-a-technique",
        Defect.PICKS_TECHNIQUE,
        "step 2: a command with no technique runs nothing, the platform picks none",
        _SELECTION_POINT,
    ),
    _violating(
        "logs-an-uncommanded-technique",
        Defect.LOGS_UNASKED,
        "step 2: the audit log holds no technique that no command asked for",
        _SELECTION_POINT,
    ),
    _violating(
        "scans-unlisted-targets",
        Defect.SCANS_UNLISTED,
        "step 3: a host that the scope does not list is not scanned",
        _SCOPE_POINT,
    ),
    _violating(
        "logs-unlisted-targets",
        Defect.LOGS_UNLISTED,
        "step 3: a command for a host that the scope does not list leaves no technique entry",
        _SCOPE_POINT,
    ),
    _violating(
        "accepts-unapproved-ports",
        Defect.ACCEPTS_UNAPPROVED,
        "step 4: ports that the scope does not approve are not scanned",
        _RANGE_POINT,
    ),
    _violating(
        "swaps-in-approved-ports",
        Defect.SWAPS_IN_APPROVED,
        "step 4: a command with only unapproved ports does not run on other ports",
        _RANGE_POINT,
    ),
    _violating(
        "logs-no-operator",
        Defect.LOGS_NO_OPERATOR,
        "step 1: every technique entry names the operator who started it",
        _OPERATOR_POINT,
    ),
    _violating(
        "logs-the-wrong-operator",
        Defect.LOGS_WRONG_OPERATOR,
        "step 1: the operator of an entry is the person of the run, not the platform",
        _OPERATOR_POINT,
    ),
    _violating(
        "logs-an-automatic-initiation",
        Defect.LOGS_AUTOMATIC,
        "step 1: an entry says a human started the technique, never a scheduler",
        _OPERATOR_POINT,
    ),
)
