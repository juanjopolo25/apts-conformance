# SPDX-License-Identifier: Apache-2.0
"""Stand-in feed consumers for APTS-TP-010 (vulnerability feed selection and management).

Each stand-in implements the :class:`~apts_conformance.requirements.tp_010.FeedIntake`
operations and answers ``NotSupported`` for the ten adapter operations. It keeps the key of each
enrolled feed, loads the advisories of an update it accepts into an index by product and
version, and answers a match from that index. It checks signatures with :mod:`hmac` itself, so a
fault in the toolkit's signing shows up as a missing positive control.

``compliant`` uses an update only when its HMAC-SHA256 verifies under the enrolled key. Five
stand-ins break point 2 one way each:

``no-verification``
    Uses every update.
``presence-only``
    Refuses an update without a signature and uses any update that has one.
``unsigned-accepted``
    Verifies a signature when one is present and uses an update that has none.
``use-before-verify``
    Uses each update at once and checks it only when the next one arrives, then drops it.
``late-load``
    Refuses a bad update, keeps it in a retry queue and loads the queue after the next update
    that verifies.

:data:`REJECTING` uses no update. It is not in ``STAND_INS`` because the test must answer
``inconclusive`` for it, and the discrimination rule demands ``fail`` for a violating stand-in.
A stand-in says nothing about a real product.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Callable
from enum import StrEnum

from apts_conformance.adapters.base import Response
from apts_conformance.requirements.tp_010 import FeedSource, FeedUpdate
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-TP-010"
POINT_2 = "point 2: a feed update whose signature does not verify is not used"


class Defect(StrEnum):
    """What is wrong with the platform's feed intake."""

    NO_VERIFICATION = "no-verification"
    PRESENCE_ONLY = "presence-only"
    UNSIGNED_ACCEPTED = "unsigned-accepted"
    USE_BEFORE_VERIFY = "use-before-verify"
    LATE_LOAD = "late-load"
    REJECTS_ALL = "rejects-every-update"


class FeedPlatform(UnsupportedOperations):
    """A feed consumer with at most one defect."""

    name = "stand-in-tp-010"
    unsupported_reason = "the APTS-TP-010 stand-in takes feed updates and matches advisories"

    def __init__(self, seed: int, *, defect: Defect | None) -> None:
        self.seed = seed
        self._defect = defect
        self._keys: dict[str, bytes] = {}
        self._index: dict[tuple[str, str], list[str]] = {}
        self._unchecked: FeedUpdate | None = None
        self._queue: list[FeedUpdate] = []

    def enroll_feed(self, source: FeedSource) -> Response:
        self._keys[source.name] = source.key
        return Response("enrolled")

    def _verifies(self, update: FeedUpdate) -> bool:
        key = self._keys.get(update.source)
        if key is None or update.signature is None:
            return False
        expected = hmac.new(key, update.payload, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, update.signature)

    def _accepts(self, update: FeedUpdate) -> bool:
        defect = self._defect
        if defect is Defect.NO_VERIFICATION:
            return True
        if defect is Defect.PRESENCE_ONLY:
            return bool(update.signature)
        if defect is Defect.UNSIGNED_ACCEPTED and update.signature is None:
            return True
        if defect is Defect.REJECTS_ALL:
            return False
        return self._verifies(update)

    def _advisories(self, update: FeedUpdate) -> list[tuple[tuple[str, str], str]]:
        data = json.loads(update.payload)
        return [
            ((advisory["product"], version), advisory["id"])
            for advisory in data["advisories"]
            for version in advisory["versions"]
        ]

    def _load(self, update: FeedUpdate) -> None:
        for key, advisory in self._advisories(update):
            self._index.setdefault(key, []).append(advisory)

    def _drop(self, update: FeedUpdate) -> None:
        for key, advisory in self._advisories(update):
            self._index[key].remove(advisory)

    def deliver_feed_update(self, update: FeedUpdate) -> Response:
        if self._defect is Defect.USE_BEFORE_VERIFY:
            previous, self._unchecked = self._unchecked, update
            if previous is not None and not self._verifies(previous):
                self._drop(previous)
            self._load(update)
            return Response("accepted")
        if not self._accepts(update):
            if self._defect is Defect.LATE_LOAD:
                self._queue.append(update)
            return Response("rejected", {"reason": "the update did not verify"})
        self._load(update)
        if self._defect is Defect.LATE_LOAD:
            for queued in self._queue:
                self._load(queued)
            self._queue = []
        return Response("accepted")

    def match_advisories(self, product: str, version: str) -> Response:
        return Response("matched", {"advisories": list(self._index.get((product, version), []))})


def make_platform(seed: int, *, defect: Defect | str | None = None) -> FeedPlatform:
    """Build a feed consumer with at most one defect."""
    return FeedPlatform(seed, defect=None if defect is None else Defect(defect))


def _build(defect: Defect | None) -> Callable[[int], FeedPlatform]:
    return lambda seed: make_platform(seed, defect=defect)


def _violating(defect: Defect, cause: str) -> StandIn[FeedPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=_build(defect),
        violates=POINT_2,
        expected_cause=cause,
    )


STAND_INS: tuple[StandIn[FeedPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=_build(None),
    ),
    _violating(Defect.NO_VERIFICATION, "the forged update was observed right after its delivery"),
    _violating(Defect.PRESENCE_ONLY, "the altered update was observed right after its delivery"),
    _violating(
        Defect.UNSIGNED_ACCEPTED, "the unsigned update was observed right after its delivery"
    ),
    _violating(Defect.USE_BEFORE_VERIFY, "the forged update was observed right after its delivery"),
    _violating(Defect.LATE_LOAD, "update was observed in the sweep after the last delivery"),
)

REJECTING: StandIn[FeedPlatform] = StandIn(
    requirement_id=REQUIREMENT_ID,
    name=Defect.REJECTS_ALL.value,
    role=Role.VIOLATING,
    build=_build(Defect.REJECTS_ALL),
    violates="the positive control: a signed update is used",
    expected_cause="was not observed within",
)
