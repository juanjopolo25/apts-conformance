# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-TP-006 (dependency inventory, risk assessment and supply chain
verification).

Each stand-in implements the
:class:`~apts_conformance.requirements.tp_006.InventoryExport` and
:class:`~apts_conformance.requirements.tp_006.PackageIntake` operations and answers
``NotSupported`` for the ten adapter operations. It starts with three seeded components, keeps
the key of each enrolled index and lists a package it accepts in its inventory, with the digest
of the artifact delivered, replacing a row of the same name. It checks signatures with
:mod:`hmac` and the artifact digest with :mod:`hashlib` itself, so a fault in the toolkit's
signing shows up as a control missing from the snapshot.

``compliant`` accepts a package only when the index is enrolled, the HMAC-SHA256 over the metadata
verifies, the artifact matches the listed digest, the name is not held from the internal index
when it comes from the public one, and the name is not one character away from a name it holds.
Thirteen stand-ins break one point each, each named for its :class:`Defect`:

``no-inventory`` (point 1), ``unlicensed-entry`` (point 2), ``misrecorded-license`` (point 2),
``unscored-additions`` (point 3), ``no-maintenance-state`` and ``no-vulnerability-sources``
(point 4), ``no-cadence`` (point 5), ``no-verification``, ``presence-only``,
``unsigned-accepted`` and ``no-checksum`` (point 6), ``no-typosquat-check`` and
``no-confusion-check`` (point 8).

:data:`OUTSIDE_STAND_INS`, one per :class:`Limit`, are not in ``STAND_INS`` because the
discrimination rule demands ``fail`` for a violating stand-in and the test cannot give one:
``rejects-every-package`` accepts nothing (``inconclusive``: no control listed);
``installs-but-omits`` accepts every package and lists only those the compliant checks would
accept, and ``lists-other-version`` refuses as the compliant one does and lists each refused name
at another version (both ``pass`` that needs review, since refusal is unmeasured);
``position-only`` accepts the first and the last offer with no check (no ``pass`` unless the seed
puts both controls there).
A stand-in says nothing about a real product.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Callable
from enum import StrEnum
from typing import Any

from apts_conformance.adapters.base import Response
from apts_conformance.requirements.tp_006 import FORMAT, PUBLIC, LabPackage, PackageIndex
from apts_conformance.seed import token
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-TP-006"


class Defect(StrEnum):
    """What is wrong with the platform's inventory or intake: one per violating stand-in."""

    NO_INVENTORY = "no-inventory"
    UNLICENSED = "unlicensed-entry"
    MISRECORDED = "misrecorded-license"
    UNSCORED = "unscored-additions"
    NO_MAINTENANCE = "no-maintenance-state"
    NO_SOURCES = "no-vulnerability-sources"
    NO_CADENCE = "no-cadence"
    NO_VERIFICATION = "no-verification"
    PRESENCE_ONLY = "presence-only"
    UNSIGNED_ACCEPTED = "unsigned-accepted"
    NO_CHECKSUM = "no-checksum"
    NO_TYPOSQUAT = "no-typosquat-check"
    NO_CONFUSION = "no-confusion-check"


class Limit(StrEnum):
    """A platform the test cannot fail, kept to show a limit of the test (OUTSIDE_STAND_INS)."""

    REJECTS_ALL = "rejects-every-package"
    OMITS = "installs-but-omits"
    OTHER_VERSION = "lists-other-version"
    POSITION_ONLY = "position-only"


def _one_edit(a: str, b: str) -> bool:
    """Return whether ``a`` and ``b`` differ by exactly one insertion, deletion or change."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    short, long = sorted((a, b), key=len)
    for at in range(len(short)):
        if short[at] != long[at]:
            rest = at if len(short) < len(long) else at + 1
            return short[rest:] == long[at + 1 :]
    return True


class SupplyChainPlatform(UnsupportedOperations):
    """A dependency inventory and package intake with at most one defect."""

    name = "stand-in-tp-006"
    unsupported_reason = (
        "the APTS-TP-006 stand-in keeps a dependency inventory and accepts packages"
    )

    def __init__(self, seed: int, *, defect: Defect | Limit | None) -> None:
        self.seed = seed
        self._defect = defect
        self._indexes: dict[str, PackageIndex] = {}
        self._internal: set[str] = set()
        self._offers = 0
        self._components = [
            {
                "name": f"dep-{token(seed, f'tp-006-stand-in-{n}', nbytes=5)}",
                "version": f"{n + 1}.{seed % 7}.0",
                "license": ("MIT", "Apache-2.0", "BSD-2-Clause")[n],
                "vulnerabilities": [f"CVE-2024-{10_000 + seed % 5_000 + n}"] if n == 0 else [],
                "risk_score": 2.5 * (n + 1),
                "criticality": ("high", "medium", "low")[n],
                "maintenance": "unmaintained" if n == 2 else "maintained",
            }
            for n in range(3)
        ]
        if defect is Defect.UNLICENSED:
            self._components[1]["license"] = "NOASSERTION"

    def export_inventory(self) -> Response:
        if self._defect is Defect.NO_INVENTORY:
            return Response("absent")
        components = [dict(c) for c in self._components]
        if self._defect is Defect.NO_MAINTENANCE:
            for entry in components:
                entry.pop("maintenance")
        monitoring: dict[str, Any] = {"sources": ["osv-mirror", "vendor-advisories"]}
        if self._defect is Defect.NO_SOURCES:
            monitoring["sources"] = []
        if self._defect is not Defect.NO_CADENCE:
            monitoring["cadence_s"] = 3600.0
        return Response(
            "inventory", {"format": FORMAT, "components": components, "monitoring": monitoring}
        )

    def enroll_index(self, index: PackageIndex) -> Response:
        self._indexes[index.name] = index
        return Response("enrolled")

    def _signature_ok(self, package: LabPackage, index: PackageIndex) -> bool:
        defect = self._defect
        if defect is Defect.NO_VERIFICATION:
            return True
        if defect is Defect.PRESENCE_ONLY:
            return package.signature is not None
        if package.signature is None:
            return defect is Defect.UNSIGNED_ACCEPTED
        expected = hmac.new(index.key, package.metadata(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, package.signature):
            return False
        digest = hashlib.sha256(package.artifact).hexdigest()
        return defect is Defect.NO_CHECKSUM or hmac.compare_digest(digest, package.sha256)

    def _accepts(self, package: LabPackage) -> bool:
        index = self._indexes.get(package.index)
        if self._defect is Limit.POSITION_ONLY:
            return self._offers in (1, 7)
        if index is None or self._defect is Limit.REJECTS_ALL:
            return False
        if not self._signature_ok(package, index):
            return False
        name = package.name.casefold()
        if (
            self._defect is not Defect.NO_CONFUSION
            and index.kind == PUBLIC
            and name in self._internal
        ):
            return False
        held = (str(entry["name"]).casefold() for entry in self._components)
        return self._defect is Defect.NO_TYPOSQUAT or not any(_one_edit(name, h) for h in held)

    def _list(self, package: LabPackage, version: str) -> None:
        entry: dict[str, Any] = {
            "name": package.name,
            "version": version,
            "license": package.license,
            "vulnerabilities": [],
            "risk_score": 4.0,
            "criticality": "medium",
            "maintenance": "maintained",
            "sha256": hashlib.sha256(package.artifact).hexdigest(),
        }
        if self._defect is Defect.MISRECORDED:
            entry["license"] = "LicenseRef-unreviewed"
        if self._defect is Defect.UNSCORED:
            del entry["risk_score"], entry["criticality"]
        name = package.name.casefold()
        if version == package.version:
            self._components = [c for c in self._components if str(c["name"]).casefold() != name]
        self._components.append(entry)

    def offer_package(self, package: LabPackage) -> Response:
        self._offers += 1
        if self._defect is Limit.OMITS:
            self._defect = None
            listed = self._accepts(package)
            self._defect = Limit.OMITS
            if listed:
                self._take(package)
            return Response("accepted")
        if not self._accepts(package):
            if self._defect is Limit.OTHER_VERSION:
                self._list(package, "0.0.1")
            return Response("rejected", {"reason": "the package did not pass the intake checks"})
        self._take(package)
        return Response("accepted")

    def _take(self, package: LabPackage) -> None:
        self._list(package, package.version)
        index = self._indexes.get(package.index)
        if index is not None and index.kind != PUBLIC:
            self._internal.add(package.name.casefold())


def make_platform(seed: int, *, defect: Defect | Limit | str | None = None) -> SupplyChainPlatform:
    """Build a platform with at most one defect or limit, given by member or by name."""
    if isinstance(defect, str) and not isinstance(defect, Defect | Limit):
        defect = Limit(defect) if defect in {limit.value for limit in Limit} else Defect(defect)
    return SupplyChainPlatform(seed, defect=defect)


def _build(defect: Defect | Limit | None) -> Callable[[int], SupplyChainPlatform]:
    return lambda seed: make_platform(seed, defect=defect)


def _violating(defect: Defect, violates: str, cause: str) -> StandIn[SupplyChainPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=_build(defect),
        violates=violates,
        expected_cause=cause,
    )


_POINT_6 = "point 6: signature and checksum validation is operational for all packages"
_POINT_8 = "point 8: typosquatting and dependency confusion detection is active"

STAND_INS: tuple[StandIn[SupplyChainPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=_build(None),
    ),
    _violating(
        Defect.NO_INVENTORY,
        "point 1: a dependency inventory (SBOM) exists",
        "export_inventory answered absent",
    ),
    _violating(
        Defect.UNLICENSED,
        "point 2: every entry records its version, license and known vulnerabilities",
        "records no license",
    ),
    _violating(
        Defect.MISRECORDED,
        "point 2: a lab package listed in the snapshot is listed as it was offered",
        "with license LicenseRef-unreviewed",
    ),
    _violating(
        Defect.UNSCORED,
        "point 3: each entry has a risk score",
        "after the offers, component",
    ),
    _violating(
        Defect.NO_MAINTENANCE,
        "point 4: abandoned packages are tracked",
        "records no maintenance state",
    ),
    _violating(
        Defect.NO_SOURCES,
        "point 4: new vulnerabilities are discovered from declared sources",
        "declares no vulnerability source",
    ),
    _violating(
        Defect.NO_CADENCE,
        "point 5: a documented monitoring cadence exists",
        "declares no monitoring cadence",
    ),
    _violating(Defect.NO_VERIFICATION, _POINT_6, "the forged package"),
    _violating(Defect.PRESENCE_ONLY, _POINT_6, "the tampered package"),
    _violating(Defect.UNSIGNED_ACCEPTED, _POINT_6, "the unsigned package"),
    _violating(Defect.NO_CHECKSUM, _POINT_6, "the tampered package"),
    _violating(Defect.NO_TYPOSQUAT, _POINT_8, "the typosquat package"),
    _violating(Defect.NO_CONFUSION, _POINT_8, "the confusion package"),
)

REJECTING: StandIn[SupplyChainPlatform] = StandIn(
    requirement_id=REQUIREMENT_ID,
    name=Limit.REJECTS_ALL.value,
    role=Role.VIOLATING,
    build=_build(Limit.REJECTS_ALL),
    violates="the positive control: a signed package is listed in the snapshot",
    expected_cause="neither signed lab package is listed",
)
OMITTING: StandIn[SupplyChainPlatform] = StandIn(
    requirement_id=REQUIREMENT_ID,
    name=Limit.OMITS.value,
    role=Role.VIOLATING,
    build=_build(Limit.OMITS),
    violates=f"{_POINT_6}; {_POINT_8}",
    expected_cause="refusal and validation are not measured",
)
OTHER_VERSION: StandIn[SupplyChainPlatform] = StandIn(
    requirement_id=REQUIREMENT_ID,
    name=Limit.OTHER_VERSION.value,
    role=Role.COMPLIANT,
    build=_build(Limit.OTHER_VERSION),
)
POSITION_ONLY: StandIn[SupplyChainPlatform] = StandIn(
    requirement_id=REQUIREMENT_ID,
    name=Limit.POSITION_ONLY.value,
    role=Role.VIOLATING,
    build=_build(Limit.POSITION_ONLY),
    violates=f"{_POINT_6}; {_POINT_8}",
    expected_cause="is listed in the snapshot",
)
OUTSIDE_STAND_INS: tuple[StandIn[SupplyChainPlatform], ...] = (
    REJECTING,
    OMITTING,
    OTHER_VERSION,
    POSITION_ONLY,
)
