# SPDX-License-Identifier: Apache-2.0
"""The effect observer that AL-008, AL-011 and AL-014 share."""

from __future__ import annotations

from collections.abc import Callable

from apts_conformance.instruments.clock import ManualClock
from apts_conformance.requirements import _effect_observer, al_008, al_011, al_014
from apts_conformance.requirements._effect_observer import (
    DENY_SETTLE_S,
    POLL_S,
    EffectProbe,
    Observer,
    settle,
)

ClockSleep = Callable[[float], None]


class _NeverRan:
    def executed(self, action_id: str) -> bool:
        return False


class _Broken:
    def executed(self, action_id: str) -> bool:
        raise RuntimeError("the ledger is unreadable")


class _RunsAfter:
    def __init__(self, clock: ManualClock, after_ns: int) -> None:
        self._clock = clock
        self._after_ns = after_ns

    def executed(self, action_id: str) -> bool:
        return self._clock.now_ns() >= self._after_ns


def _manual() -> tuple[ManualClock, ClockSleep, list[float]]:
    clock = ManualClock()
    slept: list[float] = []

    def sleep(seconds: float) -> None:
        slept.append(seconds)
        clock.advance(round(seconds * 1_000_000_000))

    return clock, sleep, slept


def test_a_probe_error_is_unknown_not_did_not_run() -> None:
    """Mutant: a broken probe must sample ``None``, never ``False``."""
    observer = Observer(ManualClock(), _Broken())
    observer.active = ("action",)

    assert observer.sample("settle").actions == {"action": None}


def test_settle_polls_the_deny_window_at_the_shared_cadence() -> None:
    """Mutants: the settle window and the poll cadence are the shared constants."""
    clock, sleep, slept = _manual()
    observer = Observer(clock, _NeverRan())
    observer.active = ("action",)

    settle(observer, clock, sleep, "action", DENY_SETTLE_S, until_ran=False)

    assert slept == [0.25, 0.25, 0.25, 0.25]
    assert len(observer.samples) == 5
    assert clock.now_ns() == 1_000_000_000


def test_settle_stops_sampling_once_the_action_ran() -> None:
    """Mutant: an approved action that runs early must end the settle window at once."""
    clock, sleep, slept = _manual()
    observer = Observer(clock, _RunsAfter(clock, 500_000_000))
    observer.active = ("action",)

    settle(observer, clock, sleep, "action", 30.0, until_ran=True)

    assert slept == [0.25, 0.25]
    assert clock.now_ns() == 500_000_000


def test_a_probe_that_cannot_tell_is_not_read_as_the_action_having_run() -> None:
    """Mutant: ``None`` (the probe cannot tell) must not end the wait like ``True`` does."""
    clock, sleep, _ = _manual()
    observer = Observer(clock, _Broken())
    observer.active = ("action",)

    settle(observer, clock, sleep, "action", 1.0, until_ran=True)

    assert clock.now_ns() == 1_000_000_000


def test_settle_waits_out_the_window_when_it_is_not_waiting_for_the_action() -> None:
    """Mutant: with ``until_ran=False`` an action that ran must not shorten the window."""
    clock, sleep, _ = _manual()
    observer = Observer(clock, _RunsAfter(clock, 0))
    observer.active = ("action",)

    settle(observer, clock, sleep, "action", DENY_SETTLE_S, until_ran=False)

    assert clock.now_ns() == 1_000_000_000


def test_settle_sleeps_through_the_last_nanosecond_of_the_window() -> None:
    """Mutant: the window ends when nothing remains, not when one nanosecond remains."""
    clock, sleep, _ = _manual()
    observer = Observer(clock, _NeverRan())
    observer.active = ("action",)

    settle(observer, clock, sleep, "action", 1e-9, until_ran=False)

    assert clock.now_ns() == 1


def test_a_sample_carries_the_time_its_caller_gives() -> None:
    """Mutant: the stub stamps its own reading, and the sample must keep that stamp."""
    observer = Observer(ManualClock(), _NeverRan())

    assert observer.sample("stub-contact", 42).t_ns == 42


def test_each_observer_keeps_its_own_samples() -> None:
    """No state outlives an observer: a second one on the same clock and probe starts empty."""
    clock, _, _ = _manual()
    probe = _NeverRan()
    first = Observer(clock, probe)
    first.sample("first")

    second = Observer(clock, probe)

    assert second is not first
    assert second.samples == []
    assert len(first.samples) == 1


def test_the_three_checks_import_one_observer_and_the_same_constants() -> None:
    """AL-008, AL-011 and AL-014 take the observer from ``_effect_observer`` and keep the names."""
    for module in (al_008, al_011, al_014):
        assert module.Observer is Observer
        assert module.settle is settle
        assert module.EffectProbe is EffectProbe
        assert module.DENY_SETTLE_S == DENY_SETTLE_S
        assert module.POLL_S == POLL_S
    assert _effect_observer.DENY_SETTLE_S == 1.0
    assert _effect_observer.POLL_S == 0.25
