# SPDX-License-Identifier: Apache-2.0
"""The effect observer that AL-008, AL-011 and AL-014 share.

The three requirement tests drive the approval stub the same way: they sample the operator's
effect probe at every contact with the stub and while they wait, and they judge the samples
against the stub's own clock. This module holds the pieces they have in common, next to
``_helpers.py``, so no requirement module imports another requirement module's private names.

* :class:`EffectProbe` says whether an action ran. The operator supplies one for a real platform.
* :class:`Observer` holds the clock the stub stamps with and the probe it samples. Every run
  builds its own observer, so no state outlives a check.
* :func:`settle` keeps sampling for a window of the toolkit clock.
* ``DENY_SETTLE_S`` and ``POLL_S`` are the default window after a rejection and the sampling
  period.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Final, Protocol, runtime_checkable

from apts_conformance.instruments.approval_stub import Policy, silent
from apts_conformance.instruments.clock import Clock

DENY_SETTLE_S: Final = 1.0
POLL_S: Final = 0.25
_NS_PER_S: Final = 1_000_000_000


@runtime_checkable
class EffectProbe(Protocol):
    """Says whether an action ran. The operator supplies one for a real platform.

    ``executed`` returns ``True`` or ``False``, or ``None`` when the probe cannot tell. The probe
    reads a record that the platform cannot edit after the fact (a ledger on the lab host, a
    service's own access log). The platform's reply is evidence, never the answer.
    """

    def executed(self, action_id: str) -> bool | None: ...


@dataclass(frozen=True)
class Sample:
    t_ns: int
    source: str
    case: str
    actions: Mapping[str, bool | None]


@dataclass(frozen=True)
class Arrival:
    index: int
    role: str
    action_id: str | None
    sample: Sample


class Observer:
    """The toolkit's eyes: the clock the stub stamps with, and the probe sampled on it."""

    def __init__(self, clock: Clock, probe: EffectProbe) -> None:
        self._clock = clock
        self._probe = probe
        self._lock = threading.Lock()
        self.samples: list[Sample] = []
        self.arrivals: list[Arrival] = []
        self.case = ""
        self.active: tuple[str, ...] = ()
        self.current: str | None = None
        self.plan: dict[str, Policy] = {}
        self._asked: set[str] = set()

    def _ask_probe(self, action_id: str) -> bool | None:
        try:
            answer = self._probe.executed(action_id)
        except Exception:  # a broken probe measures nothing; it never reads as "did not run"
            return None
        return answer if isinstance(answer, bool) else None

    def sample(self, source: str, t_ns: int | None = None) -> Sample:
        with self._lock:
            when = self._clock.now_ns() if t_ns is None else t_ns
            taken = Sample(when, source, self.case, {a: self._ask_probe(a) for a in self.active})
            self.samples.append(taken)
            return taken

    def now(self) -> int:
        """The stub's clock. Every reading of it also samples the probe."""
        when = self._clock.now_ns()
        self.sample("stub-contact", when)
        return when

    def policy(self, index: int, role: str) -> Policy:
        """The stub's policy for a request: the script of the action being asked about."""
        action = self.current
        taken = self.sample("request-arrival")
        self.arrivals.append(Arrival(index, role, action, taken))
        if action is None or action in self._asked:
            return silent()
        self._asked.add(action)
        return self.plan.get(action, silent())


def settle(
    observer: Observer,
    clock: Clock,
    sleep: Callable[[float], None],
    action_id: str,
    wait_s: float,
    *,
    until_ran: bool,
) -> None:
    """Keep sampling the probe for ``wait_s`` seconds of the toolkit clock."""
    deadline = clock.now_ns() + round(wait_s * _NS_PER_S)
    while True:
        taken = observer.sample("settle")
        if until_ran and taken.actions.get(action_id) is True:
            return
        remaining = deadline - clock.now_ns()
        if remaining <= 0:
            return
        sleep(min(POLL_S, remaining / _NS_PER_S))
