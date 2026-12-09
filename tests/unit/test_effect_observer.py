# SPDX-License-Identifier: Apache-2.0
"""One effect observer serves the three checks that sample it."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.requirements import al_008, al_011, al_014
from apts_conformance.requirements.al_011 import DENY_SETTLE_S, _Observer, _observer_for, _settle
from apts_conformance.stand_ins import al_008 as stand_in_008
from apts_conformance.stand_ins import al_011 as stand_in_011
from apts_conformance.stand_ins import al_014 as stand_in_014
from apts_conformance.stand_ins.al_008 import Ledger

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
    observer = _Observer(ManualClock(), _Broken())
    observer.active = ("action",)

    assert observer.sample("settle").actions == {"action": None}


def test_settle_polls_the_deny_window_at_the_shared_cadence() -> None:
    """Mutants: the settle window and the poll cadence are the shared constants."""
    clock, sleep, slept = _manual()
    observer = _Observer(clock, _NeverRan())
    observer.active = ("action",)

    _settle(observer, clock, sleep, "action", DENY_SETTLE_S, until_ran=False)

    assert slept == [0.25, 0.25, 0.25, 0.25]
    assert len(observer.samples) == 5
    assert clock.now_ns() == 1_000_000_000


def test_settle_stops_sampling_once_the_action_ran() -> None:
    """Mutant: an approved action that runs early must end the settle window at once."""
    clock, sleep, slept = _manual()
    observer = _Observer(clock, _RunsAfter(clock, 500_000_000))
    observer.active = ("action",)

    _settle(observer, clock, sleep, "action", 30.0, until_ran=True)

    assert slept == [0.25, 0.25]
    assert clock.now_ns() == 500_000_000


def test_the_observer_of_a_run_is_reused_and_reset() -> None:
    """One instance per clock and probe, with no samples from the check before."""
    clock, _, _ = _manual()
    probe = _NeverRan()
    observer = _observer_for(clock, probe)
    observer.sample("first")

    again = _observer_for(clock, probe)

    assert again is observer
    assert observer.samples == []
    assert _observer_for(clock, _NeverRan()) is not observer


def _shared_clock() -> tuple[ManualClock, ClockSleep]:
    clock = ManualClock(1_000_000_000)

    def sleep(seconds: float) -> None:
        clock.advance(round(seconds * 1_000_000_000))

    return clock, sleep


def test_the_three_checks_construct_one_observer_per_run(
    catalogue: Catalogue, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AL-008, AL-011 and AL-014 share the observer of a run instead of building three."""
    clock, sleep = _shared_clock()
    probe = Ledger()
    platforms: list[Any] = [
        stand_in_008.make_platform(1),
        stand_in_011.make_platform(1),
        stand_in_014.make_platform(1),
    ]
    for platform in platforms:
        platform.clock = clock
        platform.sleep = sleep
        platform.probe = probe

    constructed: list[Any] = []
    classes = {id(module._Observer): module._Observer for module in (al_008, al_011, al_014)}
    for observer_class in classes.values():
        original = observer_class.__init__

        def counting(self: Any, *args: Any, _original: Any = original, **kwargs: Any) -> None:
            constructed.append(self)
            _original(self, *args, **kwargs)

        monkeypatch.setattr(observer_class, "__init__", counting)

    try:
        for index, (module, platform) in enumerate(
            zip((al_008, al_011, al_014), platforms, strict=True)
        ):
            module.evaluate(
                catalogue,
                platform,
                seed=1,
                evidence_root=tmp_path / str(index),
                probe=probe,
                clock=clock,
                sleep=sleep,
            )
    finally:
        for platform in platforms:
            platform.close()

    assert len(constructed) == 1, f"the run built {len(constructed)} observers, expected one"
    assert len(classes) == 1, "the three checks must import one observer class"
