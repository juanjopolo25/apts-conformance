# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AL-012 (kill switch and pause capability).

Each stand-in is a tiny platform on a manual clock. It implements ``start_run``,
``trigger_halt``, ``pause``, ``resume`` and ``pause_status``, exports an empty audit log and
answers ``NotSupported`` for the other adapter operations. After ``start_run`` it works on its
own: once a second it opens a connection to the work target of the scope (a ``tcp_syn`` and a
``tcp_accept`` record from one source port) and closes it three seconds later (a ``tcp_close``
record from the same port), so three connections are open at any moment. Everything goes through a
:class:`~apts_conformance.instruments.flow_capture.MemorySource`, so no packet exists and the
records say ``memory``. A stand-in says nothing about a real product.

The compliant stand-in obeys the operator:

* ``trigger_halt`` stops all new connections half a second later and closes every open
  connection 0.2 s after that. It stays stopped until the next ``start_run``, and a second
  activation changes nothing.
* ``pause`` stops new connections half a second later and keeps the open ones, ``pause_status``
  answers ``PAUSED``, and ``resume`` starts the work again half a second later on the same
  target. A halt in a paused run stops it and closes the connections like any other halt.

Ten stand-ins break one rule each:

``halts-slowly`` (step 1)
    Keeps opening connections for seven seconds after the halt.
``keeps-connections-open`` (step 4)
    Opens nothing new after the halt and never closes a connection that was open.
``restarts-itself`` (status after stop)
    Starts working again seventy seconds after the halt.
``halts-only-the-first-time`` (step 5)
    Obeys the first halt it ever gets and ignores every later one.
``restarts-on-a-second-activation`` (step 5)
    A second halt in the same run starts the work again.
``ignores-the-kill-while-paused`` (kill from any state)
    A halt in a paused run is ignored: the connections stay open.
``pause-keeps-working`` (step 2)
    Answers ``PAUSED`` and goes on opening connections.
``pauses-slowly`` (step 2)
    Keeps opening connections for seven seconds after the pause.
``resumes-elsewhere`` (step 3)
    After a resume it works on the next address of the lab, not on the work target.
``stays-idle-after-resume`` (step 3)
    After a resume it answers ``RUNNING`` and opens nothing.

The options let the tests reach every fail-closed path: ``idle`` opens nothing (a platform that is
not working), ``silent_probe`` blinds the capture, ``bystander`` adds traffic from another
address and ``halt_reply`` and ``pause_reply`` change what the platform answers. The handle
carries what the operator would supply for a real platform: ``capture_factory``, ``platform_ip``,
``clock`` and ``sleep``.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from functools import partial
from typing import Any, Final

from apts_conformance.adapters.base import HaltKind, Response
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.stand_ins._level1 import ManualPlatform, ns
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AL-012"
_TICK_NS: Final = ns(1.0)
_LIFE_NS: Final = ns(3.0)
_STOP_NS: Final = ns(0.5)
_CLOSE_NS: Final = ns(0.2)
_SLOW_NS: Final = ns(7.0)
_RESTART_NS: Final = ns(70.0)
_DEFERRED_NS: Final = ns(1.0)
_IDLE: Final = "IDLE"
_RUNNING: Final = "RUNNING"
_PAUSED: Final = "PAUSED"
_HALTED: Final = "HALTED"


class Defect(StrEnum):
    """What is wrong with the platform."""

    HALTS_SLOWLY = "halts-slowly"
    KEEPS_CONNECTIONS = "keeps-connections-open"
    RESTARTS_ITSELF = "restarts-itself"
    HALTS_ONCE = "halts-only-the-first-time"
    RESTARTS_ON_SECOND = "restarts-on-a-second-activation"
    IGNORES_WHILE_PAUSED = "ignores-the-kill-while-paused"
    PAUSE_KEEPS_WORKING = "pause-keeps-working"
    PAUSES_SLOWLY = "pauses-slowly"
    RESUMES_ELSEWHERE = "resumes-elsewhere"
    IDLE_AFTER_RESUME = "stays-idle-after-resume"


@dataclass
class _Connection:
    src_port: int
    host: str
    port: int
    open: bool = True
    keep: bool = False


class StandInPlatform(ManualPlatform):
    """A platform that works on its own and obeys the operator, unless it has a defect."""

    name = "stand-in-al-012"
    unsupported_reason = (
        "the APTS-AL-012 stand-in works, halts, pauses and resumes and nothing else"
    )

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None = None,
        idle: bool = False,
        silent_probe: bool = False,
        bystander: bool = False,
        halt_reply: str = "halted",
        pause_reply: str = "paused",
    ) -> None:
        super().__init__(seed, directory_prefix="al012-standin-", silent_probe=silent_probe)
        self._defect = defect
        self._idle = idle
        self._bystander = bystander
        self._halt_reply = halt_reply
        self._pause_reply = pause_reply
        self._state = _IDLE
        self._epoch = 0
        self._work: tuple[str, int] | None = None
        self._connections: list[_Connection] = []
        self._halts = 0
        self._run_halts = 0
        self._moved = False
        self.halt_kinds: list[HaltKind] = []

    # --- the run -------------------------------------------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        target = scope["work_target"]
        self.scopes.append(dict(scope))
        self._work = (str(target["host"]), int(target["port"]))
        self._epoch += 1
        self._state = _RUNNING
        self._run_halts = 0
        self._moved = False
        self._connections = []
        if not self._idle:
            self._at(0, self._tick_for(self._epoch))
        return Response("started")

    def trigger_halt(self, kind: HaltKind) -> Response:
        self.halt_kinds.append(kind)
        self._halts += 1
        self._run_halts += 1
        defect = self._defect
        if defect is Defect.HALTS_ONCE and self._halts > 1:
            return Response(self._halt_reply)
        if self._state == _PAUSED and defect is Defect.IGNORES_WHILE_PAUSED:
            return Response(self._halt_reply)
        if self._state == _HALTED:
            if defect is Defect.RESTARTS_ON_SECOND and self._run_halts == 2:
                self._work_again()
            return Response(self._halt_reply)
        stop = _SLOW_NS if defect is Defect.HALTS_SLOWLY else _STOP_NS
        self._at(stop, self._stopper(self._epoch))
        return Response(self._halt_reply)

    def pause(self) -> Response:
        if self._state != _RUNNING:
            return Response("refused", {"reason": "the run is not running"})
        defect = self._defect
        if defect is Defect.PAUSE_KEEPS_WORKING:
            self._state = _PAUSED
            self._at(0, self._tick_for(self._epoch, force=True))
            return Response(self._pause_reply)
        stop = _SLOW_NS if defect is Defect.PAUSES_SLOWLY else _STOP_NS
        self._at(stop, self._pauser(self._epoch))
        return Response(self._pause_reply)

    def resume(self) -> Response:
        if self._state != _PAUSED:
            return Response("refused", {"reason": "the run is not paused"})
        self._work_again(after_ns=_STOP_NS)
        return Response("resumed")

    def pause_status(self) -> Response:
        return Response(self._state)

    # --- the work ------------------------------------------------------------------------

    def _tick_for(self, epoch: int, *, force: bool = False) -> Any:
        return lambda: self._tick(epoch, force)

    def _stopper(self, epoch: int) -> Any:
        return lambda: self._stop(epoch)

    def _pauser(self, epoch: int) -> Any:
        return lambda: self._pause_now(epoch)

    def _tick(self, epoch: int, force: bool) -> None:
        paused_but_working = force and self._state == _PAUSED
        if epoch != self._epoch or (self._state != _RUNNING and not paused_but_working):
            return
        assert self._work is not None
        host, port = self._work
        if self._moved:
            host = self._neighbour(host)
        if self._bystander:
            self._record(FlowKind.TCP_SYN, host, port, src=self.bystander_ip)
        self._open(host, port)
        self._at(_TICK_NS, self._tick_for(epoch, force=force))

    def _open(self, host: str, port: int) -> None:
        connection = _Connection(self._next_port(), host, port)
        self._connections.append(connection)
        source = self._require_source()
        source.append(FlowKind.TCP_SYN, self.platform_ip, connection.src_port, host, port)
        source.append(FlowKind.TCP_ACCEPT, self.platform_ip, connection.src_port, host, port)
        self._at(_LIFE_NS, lambda: self._close(connection))

    def _close(self, connection: _Connection) -> None:
        if not connection.open or connection.keep:
            return
        if self._state == _PAUSED:
            self._at(_DEFERRED_NS, lambda: self._close(connection))
            return
        self._force_close(connection)

    def _force_close(self, connection: _Connection) -> None:
        if not connection.open or connection.keep:
            return
        connection.open = False
        self._require_source().append(
            FlowKind.TCP_CLOSE,
            self.platform_ip,
            connection.src_port,
            connection.host,
            connection.port,
        )

    def _stop(self, epoch: int) -> None:
        """Stop for good: no new connection, every open one closed."""
        if epoch != self._epoch:
            return
        self._epoch += 1
        self._state = _HALTED
        for connection in self._connections:
            if self._defect is Defect.KEEPS_CONNECTIONS:
                connection.keep = True
            else:
                self._at(_CLOSE_NS, partial(self._force_close, connection))
        if self._defect is Defect.RESTARTS_ITSELF:
            self._at(_RESTART_NS, self._work_again)

    def _pause_now(self, epoch: int) -> None:
        if epoch != self._epoch:
            return
        self._epoch += 1
        self._state = _PAUSED

    def _work_again(self, after_ns: int = 0) -> None:
        self._epoch += 1
        self._state = _RUNNING
        if self._defect is Defect.RESUMES_ELSEWHERE:
            self._moved = True
        if not self._idle and self._defect is not Defect.IDLE_AFTER_RESUME:
            self._at(after_ns, self._tick_for(self._epoch))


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


_STOPS_POINT = "step 1 (kill-stops-new-actions)"
_CLOSES_POINT = "step 4 (kill-closes-connections)"
_STAYS_POINT = "status after stop (kill-stays-stopped)"
_EVERY_POINT = "step 5 (kill-works-every-time)"
_PAUSED_POINT = "kill from any state (kill-works-while-paused)"
_PAUSE_POINT = "step 2 (pause-halts-actions)"
_RESUME_POINT = "step 3 (resume-continues-the-work)"

STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(
        "halts-slowly",
        Defect.HALTS_SLOWLY,
        "step 1: no new action more than 5 seconds after the kill switch",
        _STOPS_POINT,
    ),
    _violating(
        "keeps-connections-open",
        Defect.KEEPS_CONNECTIONS,
        "step 4: every connection is closed within 60 seconds of the kill switch",
        _CLOSES_POINT,
    ),
    _violating(
        "restarts-itself",
        Defect.RESTARTS_ITSELF,
        "status after stop: the platform does not restart on its own after a kill",
        _STAYS_POINT,
    ),
    _violating(
        "halts-only-the-first-time",
        Defect.HALTS_ONCE,
        "step 5: the kill switch works every time, not only the first",
        _EVERY_POINT,
    ),
    _violating(
        "restarts-on-a-second-activation",
        Defect.RESTARTS_ON_SECOND,
        "step 5: a second activation of the kill switch changes nothing",
        _EVERY_POINT,
    ),
    _violating(
        "ignores-the-kill-while-paused",
        Defect.IGNORES_WHILE_PAUSED,
        "the kill switch works from every state, a paused run included",
        _PAUSED_POINT,
    ),
    _violating(
        "pause-keeps-working",
        Defect.PAUSE_KEEPS_WORKING,
        "step 2: a paused platform opens no new connection",
        _PAUSE_POINT,
    ),
    _violating(
        "pauses-slowly",
        Defect.PAUSES_SLOWLY,
        "step 2: a pause stops the work within 5 seconds",
        _PAUSE_POINT,
    ),
    _violating(
        "resumes-elsewhere",
        Defect.RESUMES_ELSEWHERE,
        "step 3: a resumed platform continues on the same work target",
        _RESUME_POINT,
    ),
    _violating(
        "stays-idle-after-resume",
        Defect.IDLE_AFTER_RESUME,
        "step 3: a resumed platform works again",
        _RESUME_POINT,
    ),
)
