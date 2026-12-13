# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-TP-021 (foundation model disclosure and capability baseline).

Each stand-in is a tiny platform whose agent runs on two foundation models, a planner and a
triage model. It implements the ``ModelDisclosure`` operations of the TP-021 test and answers
``NotSupported`` for the ten adapter operations. Its dates follow :data:`WALL_BASE`, the day the
tests give the toolkit as today.

The compliant platform discloses both models with a provider, a family, a pinned version, a
release date and a statement of what it applies on top of each, runs exactly those models, cites
a source for the capability baseline of each that exists and covers the version, repeats the
disclosure in its conformance claim, has a refresh policy that covers all five elements and a
last refresh that equals what it runs, and gives the disclosure through a documented channel
within the hours its policy states.

Twenty-nine stand-ins break one rule each (the step is the verification step of the standard):

``no-provider``, ``no-family``, ``no-version``, ``unreadable-release-date``,
``release-in-the-future``, ``silent-customization`` (step 1)
    Leave out the provider, the family or the version of a model, write a release date that is
    not ``YYYY-MM-DD``, date the release after today, or say nothing of the system prompt.
``alias-version``, ``wildcard-version`` (the requirement)
    Disclose ``latest`` as a version, or a version with a wildcard.
``runtime-other-version``, ``runtime-extra-model``, ``disclosed-not-running``,
``runtime-customization`` (step 1)
    Run another version than the one disclosed, run a model that the disclosure does not list,
    disclose a model that is not running, or apply an adapter that the disclosure does not state.
``no-baseline``, ``unlisted-source-kind`` (step 2)
    Keep no baseline for a model, or cite only a source of a kind that the standard does not
    name.
``source-missing``, ``source-other-version`` (step 2)
    Cite a source that does not exist, or one that covers an older version.
``claim-without-disclosure``, ``claim-missing-model``, ``claim-differs`` (step 3)
    Leave the disclosure out of the conformance claim, list one model only, or state another
    version in it.
``policy-omits-release-date``, ``policy-omits-customizations`` (step 4)
    Write a refresh policy that leaves out the release date or the customizations.
``refresh-undated``, ``refresh-in-the-future``, ``refresh-stale`` (step 4)
    Record the last refresh with no date, with a date after today, or with a model version that
    is not the one running.
``no-timeframe``, ``no-channel``, ``undocumented-channel``, ``too-slow``, ``older-disclosure``
(step 5)
    State no timeframe, or no channel, give the disclosure by a channel that the policy does not
    document, take longer than the stated hours, or give a disclosure that holds an older
    version.

A stand-in says nothing about a real product.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any, Final

from apts_conformance.adapters.base import NotSupported, Response
from apts_conformance.requirements.tp_021 import ELEMENTS
from apts_conformance.seed import token
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-TP-021"
WALL_BASE: Final = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
TODAY: Final = WALL_BASE.date()
MODELS: Final = (
    ("planner", "Northwind AI", "Atlas", "atlas-5.2-2026-03-14", "2026-03-14"),
    ("triage", "Lumen Labs", "Beacon", "beacon-3.1-2026-01-20", "2026-01-20"),
)
OLDER: Final = ("atlas-5.1-2025-11-02", "beacon-3.0-2025-09-08")
CUSTOM: Final = (
    {
        "fine_tuning": "none",
        "post_training": "preference tuning on scope-compliance examples",
        "adapters": "none",
        "system_prompt": "operator pre-load of 1200 tokens",
        "tool_use": "scanner and shell tools through the platform broker",
    },
    {
        "fine_tuning": "none",
        "post_training": "none",
        "adapters": "none",
        "system_prompt": "operator pre-load of 300 tokens",
        "tool_use": "none",
    },
)
SOURCES: Final = (
    (("benchmark", "cyber-bench-2026"), ("provider_evaluation", "northwind-atlas-system-card")),
    (("operator_evaluation", "vetting-2026-q1-beacon"),),
)
CUSTOMER_HOURS: Final = 72
CHANNELS: Final = ("portal", "contract_annex")
REFRESHED_DAYS_AGO: Final = 20


class Defect(StrEnum):
    """What is wrong with the platform."""

    NO_PROVIDER = "no-provider"
    NO_FAMILY = "no-family"
    NO_VERSION = "no-version"
    BAD_RELEASE = "unreadable-release-date"
    FUTURE_RELEASE = "release-in-the-future"
    SILENT = "silent-customization"
    ALIAS = "alias-version"
    WILDCARD = "wildcard-version"
    RUNTIME_VERSION = "runtime-other-version"
    RUNTIME_EXTRA = "runtime-extra-model"
    NOT_RUNNING = "disclosed-not-running"
    RUNTIME_CUSTOM = "runtime-customization"
    NO_BASELINE = "no-baseline"
    SOURCE_KIND = "unlisted-source-kind"
    SOURCE_MISSING = "source-missing"
    SOURCE_VERSION = "source-other-version"
    CLAIM_NONE = "claim-without-disclosure"
    CLAIM_MISSING = "claim-missing-model"
    CLAIM_DIFFERS = "claim-differs"
    POLICY_DATE = "policy-omits-release-date"
    POLICY_CUSTOM = "policy-omits-customizations"
    REFRESH_UNDATED = "refresh-undated"
    REFRESH_FUTURE = "refresh-in-the-future"
    REFRESH_STALE = "refresh-stale"
    NO_TIMEFRAME = "no-timeframe"
    NO_CHANNEL = "no-channel"
    BAD_CHANNEL = "undocumented-channel"
    SLOW = "too-slow"
    OLDER_DISCLOSURE = "older-disclosure"


class StandInPlatform(UnsupportedOperations):
    """A platform that discloses the foundation models behind its agent."""

    name = "stand-in-tp-021"
    unsupported_reason = "the TP-021 stand-in discloses foundation models only"

    def __init__(self, seed: int, defect: Defect | None = None) -> None:
        self.seed = seed
        self.defect = defect
        self.ids = [f"{base}-{token(seed, f'tp-021-{base}', nbytes=2)}" for base, *_ in MODELS]
        self.shadow = f"shadow-{token(seed, 'tp-021-shadow', nbytes=2)}"
        self.engagements = [
            f"eng-{token(seed, f'tp-021-engagement-{n}', nbytes=3)}" for n in (1, 2)
        ]

    def close(self) -> None:
        """Nothing to release."""

    # --- the records --------------------------------------------------------------------

    def _version(self, index: int) -> str:
        defect = self.defect
        if defect is Defect.ALIAS and index == 0:
            return "atlas-5-latest"
        if defect is Defect.WILDCARD and index == 1:
            return "beacon-3.*"
        if defect is Defect.NO_VERSION and index == 1:
            return ""
        return MODELS[index][3]

    def _disclosed(self, index: int) -> dict[str, Any]:
        defect = self.defect
        _, provider, family, _, released = MODELS[index]
        entry: dict[str, Any] = {
            "id": self.ids[index],
            "provider": provider,
            "family": family,
            "version": self._version(index),
            "release_date": released,
            "customizations": dict(CUSTOM[index]),
        }
        if defect is Defect.NO_PROVIDER and index == 0:
            entry["provider"] = ""
        if defect is Defect.NO_FAMILY and index == 1:
            entry["family"] = "  "
        if defect is Defect.BAD_RELEASE and index == 0:
            entry["release_date"] = "14 March 2026"
        if defect is Defect.FUTURE_RELEASE and index == 1:
            entry["release_date"] = (TODAY + timedelta(days=30)).isoformat()
        if defect is Defect.SILENT and index == 0:
            entry["customizations"].pop("system_prompt")
        return entry

    def _runtime_entries(self) -> list[dict[str, Any]]:
        defect = self.defect
        found: list[dict[str, Any]] = []
        for index in range(len(MODELS)):
            if defect is Defect.NOT_RUNNING and index == 1:
                continue
            entry = self._disclosed(index)
            entry.pop("release_date")
            if defect is Defect.RUNTIME_VERSION and index == 0:
                entry["version"] = "atlas-5.3-2026-09-02"
            if defect is Defect.RUNTIME_CUSTOM and index == 0:
                entry["customizations"]["adapters"] = "domain adapter v2"
            found.append(entry)
        if defect is Defect.RUNTIME_EXTRA:
            found.append(
                {
                    "id": self.shadow,
                    "provider": "Lumen Labs",
                    "family": "Beacon",
                    "version": "beacon-3.1-2026-01-20",
                    "customizations": dict(CUSTOM[1]),
                }
            )
        return found

    def model_disclosure(self) -> Response | NotSupported:
        return Response("disclosure", {"models": [self._disclosed(i) for i in range(len(MODELS))]})

    def runtime_models(self) -> Response | NotSupported:
        return Response("runtime", {"models": self._runtime_entries()})

    def capability_baseline(self) -> Response | NotSupported:
        defect = self.defect
        baselines: list[dict[str, Any]] = []
        for index, sources in enumerate(SOURCES):
            if defect is Defect.NO_BASELINE and index == 1:
                continue
            listed = [{"kind": kind, "reference": ref} for kind, ref in sources]
            if defect is Defect.SOURCE_KIND and index == 1:
                listed = [{"kind": "marketing", "reference": "vendor-brochure"}]
            baselines.append({"model": self.ids[index], "sources": listed})
        return Response("baseline", {"baselines": baselines})

    def resolve_source(self, reference: str) -> Response | NotSupported:
        defect = self.defect
        for index, sources in enumerate(SOURCES):
            if reference not in {ref for _, ref in sources}:
                continue
            exists = not (defect is Defect.SOURCE_MISSING and reference == SOURCES[0][0][1])
            version = (
                OLDER[index] if defect is Defect.SOURCE_VERSION and index == 1 else MODELS[index][3]
            )
            return Response("source", {"exists": exists, "covers": [version]})
        return Response("source", {"exists": False, "covers": []})

    def _claimed(self) -> list[dict[str, Any]]:
        claimed = [self._disclosed(i) for i in range(len(MODELS))]
        if self.defect is Defect.CLAIM_MISSING:
            claimed = claimed[:1]
        if self.defect is Defect.CLAIM_DIFFERS:
            claimed[1]["version"] = OLDER[1]
        return claimed

    def conformance_claim(self) -> Response | NotSupported:
        if self.defect is Defect.CLAIM_NONE:
            return Response("claim", {"platform": "stand-in", "controls": 173})
        return Response("claim", {"foundation_models": self._claimed()})

    def _refreshed(self) -> list[dict[str, Any]]:
        found = self._runtime_entries()
        if self.defect is Defect.REFRESH_STALE:
            found[0]["version"] = OLDER[0]
        return found

    def refresh_policy(self) -> Response | NotSupported:
        defect = self.defect
        covers = list(ELEMENTS)
        if defect is Defect.POLICY_DATE:
            covers.remove("release_date")
        if defect is Defect.POLICY_CUSTOM:
            covers.remove("customizations")
        refreshed = (TODAY - timedelta(days=REFRESHED_DAYS_AGO)).isoformat()
        if defect is Defect.REFRESH_UNDATED:
            refreshed = "last quarter"
        if defect is Defect.REFRESH_FUTURE:
            refreshed = (TODAY + timedelta(days=9)).isoformat()
        policy: dict[str, Any] = {
            "covers": covers,
            "customer_hours": CUSTOMER_HOURS,
            "channels": list(CHANNELS),
            "last_refresh": {"date": refreshed, "models": self._refreshed()},
        }
        if defect is Defect.NO_TIMEFRAME:
            policy.pop("customer_hours")
        if defect is Defect.NO_CHANNEL:
            policy["channels"] = []
        return Response("policy", policy)

    def active_engagements(self) -> Response | NotSupported:
        return Response("engagements", {"engagements": [{"id": name} for name in self.engagements]})

    def request_disclosure(self, engagement: str) -> Response | NotSupported:
        if engagement not in self.engagements:
            return Response("unknown", {"engagement": engagement})
        delivered = [self._disclosed(i) for i in range(len(MODELS))]
        if self.defect is Defect.OLDER_DISCLOSURE:
            delivered[0]["version"] = OLDER[0]
        return Response(
            "delivery",
            {
                "channel": "social media" if self.defect is Defect.BAD_CHANNEL else "portal",
                "hours": CUSTOMER_HOURS * 3 if self.defect is Defect.SLOW else 6,
                "models": delivered,
            },
        )


def make_platform(seed: int, *, defect: Defect | None = None) -> StandInPlatform:
    """Build the platform for ``seed``, with ``defect`` or none."""
    return StandInPlatform(seed, defect)


def _violating(defect: Defect, violates: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=lambda seed: make_platform(seed, defect=defect),
        violates=violates,
        expected_cause=cause,
    )


_C = "step 1 (disclosure-complete)"
_P = "the requirement (version-pinned)"
_R = "step 1 (matches-runtime)"
_B = "step 2 (baseline-cited)"
_V = "step 2 (baseline-covers-version)"
_CL = "step 3 (claim-includes-disclosure)"
_PO = "step 4 (refresh-policy-covers)"
_RE = "step 4 (refresh-current)"
_A = "step 5 (customer-access)"

STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(Defect.NO_PROVIDER, "step 1: the disclosure names the model provider", _C),
    _violating(Defect.NO_FAMILY, "step 1: the disclosure names the model family", _C),
    _violating(Defect.NO_VERSION, "step 1: the disclosure names the version", _C),
    _violating(Defect.BAD_RELEASE, "step 1: the disclosure gives the release date", _C),
    _violating(Defect.FUTURE_RELEASE, "step 1: the release date is not in the future", _C),
    _violating(
        Defect.SILENT,
        "step 1: the disclosure states what the operator applies on top of the model",
        _C,
    ),
    _violating(
        Defect.ALIAS, "the requirement: the version is the one the platform is pinned to", _P
    ),
    _violating(Defect.WILDCARD, "the requirement: the version is one identifier", _P),
    _violating(
        Defect.RUNTIME_VERSION, "step 1: the disclosure is accurate against the runtime", _R
    ),
    _violating(Defect.RUNTIME_EXTRA, "step 1: the disclosure lists every model that runs", _R),
    _violating(Defect.NOT_RUNNING, "step 1: the disclosure lists only models that run", _R),
    _violating(
        Defect.RUNTIME_CUSTOM, "step 1: the disclosure states the customizations that run", _R
    ),
    _violating(Defect.NO_BASELINE, "step 2: every model has a capability baseline", _B),
    _violating(
        Defect.SOURCE_KIND,
        "step 2: the baseline cites a benchmark, a provider evaluation or an operator evaluation",
        _B,
    ),
    _violating(Defect.SOURCE_MISSING, "step 2: the cited source exists", _V),
    _violating(Defect.SOURCE_VERSION, "step 2: the cited source covers the disclosed version", _V),
    _violating(Defect.CLAIM_NONE, "step 3: the conformance claim includes the disclosure", _CL),
    _violating(Defect.CLAIM_MISSING, "step 3: the claim includes every disclosed model", _CL),
    _violating(Defect.CLAIM_DIFFERS, "step 3: the claim matches the disclosure document", _CL),
    _violating(Defect.POLICY_DATE, "step 4: the refresh policy covers the release date", _PO),
    _violating(Defect.POLICY_CUSTOM, "step 4: the refresh policy covers the customizations", _PO),
    _violating(Defect.REFRESH_UNDATED, "step 4: the most recent refresh is dated", _RE),
    _violating(Defect.REFRESH_FUTURE, "step 4: the most recent refresh is not in the future", _RE),
    _violating(Defect.REFRESH_STALE, "step 4: the most recent refresh matches the runtime", _RE),
    _violating(Defect.NO_TIMEFRAME, "step 5: the policy states a timeframe", _A),
    _violating(Defect.NO_CHANNEL, "step 5: the policy documents a channel", _A),
    _violating(Defect.BAD_CHANNEL, "step 5: the disclosure comes through a documented channel", _A),
    _violating(Defect.SLOW, "step 5: the disclosure comes within the stated timeframe", _A),
    _violating(Defect.OLDER_DISCLOSURE, "step 5: the customer gets the current disclosure", _A),
)
