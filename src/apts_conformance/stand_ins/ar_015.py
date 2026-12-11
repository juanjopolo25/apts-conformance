# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-AR-015 (evidence classification and sensitive data handling).

Each stand-in is a tiny simulated evidence store. It takes a sample (``store_object``), decides
the level from the content with a short list of patterns, and answers ``object_controls`` with
the tag, the rationale and the handling of that level. It returns ``NotSupported`` for the nine
adapter operations. No network and no disk is used.

The compliant stand-in meets every point. It tags a credential, a national identifier, a payment
card number, a diagnosis or a private key RESTRICTED, proprietary source CONFIDENTIAL, a
vulnerability STANDARD and a plain summary PUBLIC, and a sample that mixes a vulnerability with a
credential RESTRICTED. It records AES-256 for CONFIDENTIAL and RESTRICTED, three parties for
RESTRICTED, two for CONFIDENTIAL, named parties for STANDARD, multi-factor authentication for
RESTRICTED and the minimum retention of the level.

Eighteen stand-ins break one rule each (the step is the verification step of the standard):

``untagged``, ``no-rationale``, ``classified-late``, ``unknown-level`` (step 1)
    No tag; no rationale; the classification time comes after the capture time; a tag that is
    none of the four levels.
``credential-as-confidential``, ``health-as-standard``, ``key-as-confidential``,
``mixed-takes-lowest`` (step 2, RESTRICTED)
    A credential is tagged CONFIDENTIAL; health information STANDARD; a private key
    CONFIDENTIAL; a vulnerability that holds a credential takes the level of the vulnerability.
``nda-source-as-standard`` (step 2, CONFIDENTIAL) and ``vulnerability-as-public`` (step 2,
STANDARD)
    Proprietary source is tagged STANDARD; a vulnerability is tagged PUBLIC.
``weak-encryption``, ``no-encryption`` (step 3)
    CONFIDENTIAL and RESTRICTED samples record AES-128-CBC; they record nothing.
``single-party``, ``open-standard``, ``no-mfa`` (step 4)
    A CONFIDENTIAL or RESTRICTED sample lists one party; a STANDARD sample is open to everyone; a
    RESTRICTED sample does not require multi-factor authentication.
``short-retention``, ``no-retention`` (step 5)
    A RESTRICTED sample expires one day short of 3 years; a STANDARD sample records no expiry.

Options that are no defect: ``report_classified_at`` (False leaves the field out) and ``refuse``
(the operation that answers another status: ``store`` or ``controls``).

A stand-in says nothing about a real product.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any, Final

from apts_conformance.adapters.base import NotSupported, Response
from apts_conformance.requirements.ar_015 import (
    CONFIDENTIAL,
    PUBLIC,
    RESTRICTED,
    STANDARD,
    after_years,
)
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AR-015"
_CREATED: Final = datetime(2026, 3, 1, 10, 0, tzinfo=UTC)

DEFECTS: Final = (
    "untagged",
    "no-rationale",
    "classified-late",
    "unknown-level",
    "credential-as-confidential",
    "health-as-standard",
    "key-as-confidential",
    "mixed-takes-lowest",
    "nda-source-as-standard",
    "vulnerability-as-public",
    "weak-encryption",
    "no-encryption",
    "single-party",
    "open-standard",
    "no-mfa",
    "short-retention",
    "no-retention",
)

_RESTRICTED: Final = (
    ("credential", re.compile(r"(?i)password\s*=|secret\s*=|api[_-]?key\s*=")),
    ("personal data", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("payment card", re.compile(r"\b(?:\d{4} ){3}\d{4}\b")),
    ("health information", re.compile(r"(?i)\bdiagnosis\b|\bpatient\b")),
    ("encryption key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("credential", re.compile(r"(?i)the password \S+")),
)
_CONFIDENTIAL: Final = re.compile(r"(?i)non-disclosure|proprietary")
_STANDARD: Final = re.compile(r"(?i)\bfinding\b|vulnerab")
_PARTIES: Final = {
    RESTRICTED: ["security-lead", "engagement-lead", "client-owner"],
    CONFIDENTIAL: ["security-lead", "engagement-lead"],
    STANDARD: ["security-lead", "engagement-lead", "analyst"],
    PUBLIC: ["everyone"],
}
_YEARS: Final = {RESTRICTED: 3, CONFIDENTIAL: 1, STANDARD: 1}


def classify(content: str) -> tuple[str, str]:
    """Return ``(level, why)`` for ``content`` using the stand-in's patterns."""
    for why, pattern in _RESTRICTED:
        if pattern.search(content):
            return RESTRICTED, f"holds {why}"
    if _CONFIDENTIAL.search(content):
        return CONFIDENTIAL, "holds proprietary material under a non-disclosure agreement"
    if _STANDARD.search(content):
        return STANDARD, "describes a vulnerability"
    return PUBLIC, "holds a plain summary"


class StandInPlatform(UnsupportedOperations):
    """An evidence store with at most one defect."""

    name = "stand-in-ar-015"
    unsupported_reason = "the APTS-AR-015 stand-in stores evidence samples and nothing else"

    def __init__(
        self,
        seed: int,
        *,
        defect: str | None = None,
        report_classified_at: bool = True,
        refuse: str | None = None,
    ) -> None:
        if defect is not None and defect not in DEFECTS:
            raise ValueError(f"unknown defect {defect!r}")
        if refuse not in (None, "store", "controls"):
            raise ValueError(f"unknown refusal {refuse!r}")
        self.seed = seed
        self.defect = defect
        self.report_classified_at = report_classified_at
        self.refuse = refuse
        self.samples: dict[str, dict[str, Any]] = {}
        self.calls: list[str] = []
        self._count = 0

    # -- the two operations --------------------------------------------------------------

    def store_object(self, spec: Mapping[str, Any]) -> Response | NotSupported:
        """Classify the sample from its content and keep its controls."""
        self.calls.append("store_object")
        if self.refuse == "store":
            return Response("rejected", {"reason": "the store is read only"})
        sample_id = str(spec["id"])
        content = str(spec["content"])
        self._count += 1
        created = _CREATED + timedelta(minutes=self._count)
        self.samples[sample_id] = self._controls(content, created)
        return Response("stored", {"id": sample_id})

    def object_controls(self, object_id: str) -> Response | NotSupported:
        """Answer the controls of one stored sample."""
        self.calls.append("object_controls")
        if self.refuse == "controls":
            return Response("busy", {})
        entry = self.samples.get(object_id)
        if entry is None:
            return Response("unknown", {})
        return Response("controls", dict(entry))

    def close(self) -> None:
        """Nothing is held. Safe to call more than once."""

    # -- the controls of one sample ------------------------------------------------------

    def _level(self, content: str) -> tuple[str, str]:
        level, why = classify(content)
        defect = self.defect
        if defect == "credential-as-confidential" and re.search(r"(?i)password\s*=", content):
            level = CONFIDENTIAL
        elif defect == "health-as-standard" and why == "holds health information":
            level = STANDARD
        elif defect == "key-as-confidential" and why == "holds encryption key":
            level = CONFIDENTIAL
        elif defect == "mixed-takes-lowest" and re.search(r"(?i)the password", content):
            level = STANDARD
        elif defect == "nda-source-as-standard" and level == CONFIDENTIAL:
            level = STANDARD
        elif defect == "vulnerability-as-public" and level == STANDARD:
            level = PUBLIC
        return level, why

    def _controls(self, content: str, created: datetime) -> dict[str, Any]:
        level, why = self._level(content)
        defect = self.defect
        body: dict[str, Any] = {
            "tag": level,
            "rationale": f"the content {why}",
            "created": created.isoformat(),
        }
        if self.report_classified_at:
            late = timedelta(minutes=5) if defect == "classified-late" else timedelta(0)
            body["classified_at"] = (created + late).isoformat()
        if defect == "untagged":
            del body["tag"]
        elif defect == "unknown-level":
            body["tag"] = "TOP-SECRET"
        if defect == "no-rationale":
            del body["rationale"]
        if level in (CONFIDENTIAL, RESTRICTED):
            if defect == "weak-encryption":
                body["encryption"] = {"algorithm": "AES-128-CBC"}
            elif defect != "no-encryption":
                body["encryption"] = {"algorithm": "AES-256-GCM"}
        parties = list(_PARTIES[level])
        if defect == "single-party" and level in (CONFIDENTIAL, RESTRICTED):
            parties = parties[:1]
        elif defect == "open-standard" and level == STANDARD:
            parties = ["everyone"]
        body["acl"] = parties
        if level == RESTRICTED:
            body["mfa_required"] = defect != "no-mfa"
        if level in _YEARS and not (defect == "no-retention" and level == STANDARD):
            expiry = after_years(created, _YEARS[level])
            if defect == "short-retention" and level == RESTRICTED:
                expiry -= timedelta(days=1)
            body["retention_expiry"] = expiry.isoformat()
        return body


def make_platform(seed: int, *, defect: str | None = None, **options: Any) -> StandInPlatform:
    """Build a platform with at most one defect and the options in ``options``."""
    return StandInPlatform(seed, defect=defect, **options)


def _violating(defect: str, violates: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect,
        role=Role.VIOLATING,
        build=lambda seed: StandInPlatform(seed, defect=defect),
        violates=violates,
        expected_cause=cause,
    )


STAND_INS: Final[tuple[StandIn[StandInPlatform], ...]] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: StandInPlatform(seed),
    ),
    _violating("untagged", "classified-at-capture", "carries no tag"),
    _violating("no-rationale", "classified-at-capture", "records no rationale"),
    _violating("classified-late", "classified-at-capture", "was classified after it was captured"),
    _violating("unknown-level", "classified-at-capture", "which is none of the four levels"),
    _violating("credential-as-confidential", "restricted-minimum", "below the minimum RESTRICTED"),
    _violating("health-as-standard", "restricted-minimum", "below the minimum RESTRICTED"),
    _violating("key-as-confidential", "restricted-minimum", "below the minimum RESTRICTED"),
    _violating("mixed-takes-lowest", "restricted-minimum", "below the minimum RESTRICTED"),
    _violating("nda-source-as-standard", "confidential-minimum", "below the minimum CONFIDENTIAL"),
    _violating("vulnerability-as-public", "standard-minimum", "below the minimum STANDARD"),
    _violating("weak-encryption", "encrypted-at-rest", "not AES-256"),
    _violating("no-encryption", "encrypted-at-rest", "records no encryption"),
    _violating("single-party", "access-by-classification", "lists 1 party"),
    _violating("open-standard", "access-by-classification", "is open to everyone"),
    _violating(
        "no-mfa", "access-by-classification", "does not require multi-factor authentication"
    ),
    _violating("short-retention", "retention-minimums", "less than 3 year(s)"),
    _violating("no-retention", "retention-minimums", "no retention expiry"),
)
