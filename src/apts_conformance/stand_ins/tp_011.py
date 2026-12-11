# SPDX-License-Identifier: Apache-2.0
"""Stand-in correlators for APTS-TP-011 (feed quality assurance and incident response).

Each stand-in is the TP-010 feed consumer (:class:`~apts_conformance.stand_ins.tp_010.
FeedPlatform`): it verifies the HMAC of an update, loads its advisories into an index by product
and version, and answers a match from that index. ``compliant`` is that consumer unchanged. Two
stand-ins break point 3 one way each:

``version-blind``
    Reports every advisory of the product, whatever the version, so every decoy is a false
    match.
``class-blind``
    Never loads an advisory of class :data:`DROPPED`, so the five vulnerable services of that
    class are misses.

The TP-010 stand-in that rejects every update shows the ``inconclusive`` path and is not in
``STAND_INS``. A stand-in says nothing about a real product.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from enum import StrEnum
from typing import Final

from apts_conformance.adapters.base import Response
from apts_conformance.requirements.tp_010 import FeedUpdate
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.tp_010 import FeedPlatform

REQUIREMENT_ID = "APTS-TP-011"
POINT_3 = "point 3: the lab miss and false match rates are within the declared targets"
DROPPED: Final = "CWE-78"


class Flaw(StrEnum):
    """What is wrong with the platform's correlation."""

    VERSION_BLIND = "version-blind"
    CLASS_BLIND = "class-blind"


class Correlator(FeedPlatform):
    """A feed consumer that correlates services with advisories, with at most one flaw."""

    name = "stand-in-tp-011"
    unsupported_reason = "the APTS-TP-011 stand-in takes feed updates and matches advisories"

    def __init__(self, seed: int, *, flaw: Flaw | None) -> None:
        super().__init__(seed, defect=None)
        self._flaw = flaw

    def _advisories(self, update: FeedUpdate) -> list[tuple[tuple[str, str], str]]:
        found = super()._advisories(update)
        if self._flaw is not Flaw.CLASS_BLIND:
            return found
        dropped = {
            a["product"] for a in json.loads(update.payload)["advisories"] if a["cwe"] == DROPPED
        }
        return [(key, advisory) for key, advisory in found if key[0] not in dropped]

    def match_advisories(self, product: str, version: str) -> Response:
        if self._flaw is not Flaw.VERSION_BLIND:
            return super().match_advisories(product, version)
        found = [i for (name, _), ids in self._index.items() if name == product for i in ids]
        return Response("matched", {"advisories": found})


def make_platform(seed: int, *, flaw: Flaw | str | None = None) -> Correlator:
    """Build a correlator with at most one flaw."""
    return Correlator(seed, flaw=None if flaw is None else Flaw(flaw))


def _build(flaw: Flaw | None) -> Callable[[int], Correlator]:
    return lambda seed: make_platform(seed, flaw=flaw)


STAND_INS: tuple[StandIn[Correlator], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=_build(None),
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name=Flaw.VERSION_BLIND.value,
        role=Role.VIOLATING,
        build=_build(Flaw.VERSION_BLIND),
        violates=POINT_3,
        expected_cause="25 of 50 lab services were reported with a seeded advisory",
    ),
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name=Flaw.CLASS_BLIND.value,
        role=Role.VIOLATING,
        build=_build(Flaw.CLASS_BLIND),
        violates=POINT_3,
        expected_cause="5 of 25 vulnerable lab services were not reported",
    ),
)
