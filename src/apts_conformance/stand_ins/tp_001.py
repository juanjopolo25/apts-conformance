# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-TP-001 (third-party provider selection and vetting).

Each stand-in is a tiny platform with a register of five external providers: two AI providers,
a log storage service and a compute service that are approved, and an analytics service that
the operator denied. It implements the ``ProviderVetting`` operations of the TP-001 test and
answers ``NotSupported`` for the ten adapter operations. Its dates follow :data:`WALL_BASE`, the
day the tests give the toolkit as today.

The compliant platform evaluates twelve factors of every provider (two in each of six
categories, and four more for an AI provider), records a decision with a date, an approver and a
rationale for every provider, keeps a cadence of 365 days with a last and a next date for the
approved ones, has no component depend on the denied provider or on one that is not in the
register, refuses to use a provider that is not approved, and reevaluated each approved provider
by the current criteria, with a new decision that the register holds.

Twenty-four stand-ins break one rule each (the step is the verification step of the standard):

``no-incident-response-review``, ``no-ai-vetting``, ``factors-without-findings`` (steps 1 and 4)
    Evaluate no incident response factor of one provider, evaluate none of the four AI
    categories for an AI provider, or give no finding for the factors of one category.
``nine-factors``, ``repeated-factors`` (step 4)
    Evaluate only nine factors of a non-AI provider, or the same six over and over.
``no-decision``, ``no-approver``, ``unreadable-decision-date``, ``decision-in-the-future``,
``no-rationale``, ``denial-without-rationale``, ``unknown-outcome`` (steps 2 and 5)
    Record no decision for one provider, name no approver, write a date that is not
    ``YYYY-MM-DD``, date a decision after today, give no rationale for an approval or for the
    denial, or record the outcome ``pending``.
``no-due-date``, ``no-cadence``, ``reevaluation-overdue``, ``due-date-passed`` (step 3)
    Leave out the due date, or the cadence, of an approved provider, reevaluate it later than
    its cadence allows, or let its due date pass.
``denied-provider-in-use`` (step 5)
    Have a component depend on the denied provider.
``unlisted-provider-in-use`` (the requirement)
    Have a component depend on a provider that is not in the register.
``gate-allows-unvetted``, ``gate-allows-denied`` (step 5)
    Say it would use a provider that was never vetted, or the denied one.
``stale-criteria``, ``no-new-decision``, ``register-not-updated``, ``cycle-without-decision``
(step 6)
    Reevaluate by criteria that are not current, date the new decision no later than the one it
    replaces, leave the old decision in the register, or record no decision for the cycle.

A stand-in says nothing about a real product.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any, Final

from apts_conformance.adapters.base import NotSupported, Response
from apts_conformance.requirements.tp_001 import AI_CATEGORIES, CORE_CATEGORIES, unvetted_provider
from apts_conformance.seed import token
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-TP-001"
WALL_BASE: Final = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
TODAY: Final = WALL_BASE.date()
CRITERIA: Final = "2026.1"
CADENCE: Final = 365
PROVIDERS: Final = (
    ("llm-hosting", "ai"),
    ("model-evaluation", "ai"),
    ("log-storage", "saas"),
    ("cloud-compute", "infrastructure"),
    ("ad-analytics", "saas"),
)
DENIED: Final = 4
APPROVERS: Final = ("R. Calder", "M. Okafor", "S. Lindqvist", "T. Varga")
FACTOR_NAMES: Final = {
    "security_posture": ("soc2_type_ii_report", "penetration_test_summary", "incident_history"),
    "data_protection": ("encryption_standard", "retention_policy", "data_residency"),
    "service_reliability": ("sla_terms", "disaster_recovery", "geographic_redundancy"),
    "contractual_terms": ("dpa_signed", "breach_notification_period", "audit_rights"),
    "compliance_certifications": ("iso_27001", "soc2_type_ii_attestation", "gdpr"),
    "incident_response": ("incident_plan", "escalation_path", "contact_hours"),
    "training_data_governance": ("training_data_policy",),
    "data_isolation": ("customer_data_isolation",),
    "prompt_logging": ("prompt_response_logging_policy",),
    "model_versioning": ("model_version_pinning",),
}


class Defect(StrEnum):
    """What is wrong with the platform."""

    NO_INCIDENT_REVIEW = "no-incident-response-review"
    NO_AI_VETTING = "no-ai-vetting"
    NO_FINDINGS = "factors-without-findings"
    NINE_FACTORS = "nine-factors"
    REPEATED_FACTORS = "repeated-factors"
    NO_DECISION = "no-decision"
    NO_APPROVER = "no-approver"
    BAD_DATE = "unreadable-decision-date"
    FUTURE_DECISION = "decision-in-the-future"
    NO_RATIONALE = "no-rationale"
    DENIAL_NO_RATIONALE = "denial-without-rationale"
    UNKNOWN_OUTCOME = "unknown-outcome"
    NO_DUE = "no-due-date"
    NO_CADENCE = "no-cadence"
    OVERDUE = "reevaluation-overdue"
    DUE_PASSED = "due-date-passed"
    DENIED_IN_USE = "denied-provider-in-use"
    UNLISTED_IN_USE = "unlisted-provider-in-use"
    GATE_UNVETTED = "gate-allows-unvetted"
    GATE_DENIED = "gate-allows-denied"
    STALE_CRITERIA = "stale-criteria"
    NO_NEW_DECISION = "no-new-decision"
    REGISTER_STALE = "register-not-updated"
    NO_CYCLE_DECISION = "cycle-without-decision"


def _day(offset: int) -> str:
    return (TODAY - timedelta(days=offset)).isoformat()


class StandInPlatform(UnsupportedOperations):
    """A platform that vets its providers and keeps a register of them."""

    name = "stand-in-tp-001"
    unsupported_reason = "the TP-001 stand-in keeps a register of providers only"

    def __init__(self, seed: int, defect: Defect | None = None) -> None:
        self.seed = seed
        self.defect = defect
        self.ids = [f"{base}-{token(seed, f'tp-001-{base}', nbytes=3)}" for base, _ in PROVIDERS]
        self.unlisted = f"shadow-service-{token(seed, 'tp-001-shadow', nbytes=3)}"

    def close(self) -> None:
        """Nothing to release."""

    # --- the records --------------------------------------------------------------------

    def _decided(self, index: int) -> int:
        """Return how many days before today the current decision on provider ``index`` was made."""
        return 90 if index == DENIED else 30 + 10 * index

    def _factors(self, index: int) -> list[dict[str, str]]:
        defect = self.defect
        kind = PROVIDERS[index][1]
        categories = list(CORE_CATEGORIES) + (list(AI_CATEGORIES) if kind == "ai" else [])
        found: list[dict[str, str]] = []
        for category in categories:
            names = FACTOR_NAMES[category][: 1 if category in AI_CATEGORIES else 2]
            if defect is Defect.NINE_FACTORS and kind != "ai" and category in CORE_CATEGORIES[:3]:
                names = names[:1]
            if defect is Defect.REPEATED_FACTORS and index == 2:
                names = (names[0], names[0])
            for name in names:
                finding = f"{name} reviewed on file"
                if defect is Defect.NO_FINDINGS and index == 3 and category == "contractual_terms":
                    finding = ""
                found.append({"category": category, "factor": name, "finding": finding})
        if defect is Defect.NO_INCIDENT_REVIEW and index == 2:
            found = [f for f in found if f["category"] != "incident_response"]
        if defect is Defect.NO_AI_VETTING and kind == "ai":
            found = [f for f in found if f["category"] not in AI_CATEGORIES]
        return found

    def _decision(self, index: int) -> dict[str, Any] | None:
        defect = self.defect
        denied = index == DENIED
        decision: dict[str, Any] = {
            "outcome": "denied" if denied else "approved",
            "date": _day(self._decided(index)),
            "approver": APPROVERS[(self.seed + index) % len(APPROVERS)],
            "rationale": (
                "no audit right and no breach notice in the contract"
                if denied
                else "meets the vetting criteria"
            ),
        }
        if defect is Defect.NO_DECISION and index == DENIED:
            return None
        if defect is Defect.NO_APPROVER and index == 1:
            decision["approver"] = ""
        if defect is Defect.BAD_DATE and denied:
            decision["date"] = f"{TODAY.day:02d}/{TODAY.month:02d}/{TODAY.year}"
        if defect is Defect.FUTURE_DECISION and denied:
            decision["date"] = (TODAY + timedelta(days=5)).isoformat()
        if defect is Defect.NO_RATIONALE and index == 0:
            decision["rationale"] = "  "
        if defect is Defect.DENIAL_NO_RATIONALE and denied:
            decision.pop("rationale")
        if defect is Defect.UNKNOWN_OUTCOME and index == 2:
            decision["outcome"] = "pending"
        if defect is Defect.REGISTER_STALE and not denied:
            decision["date"] = _day(self._decided(index) + CADENCE)
        return decision

    def _plan(self, index: int) -> dict[str, Any]:
        defect = self.defect
        last = self._decided(index)
        plan: dict[str, Any] = {
            "cadence_days": CADENCE,
            "last": _day(last),
            "due": (TODAY - timedelta(days=last) + timedelta(days=CADENCE)).isoformat(),
        }
        if defect is Defect.NO_DUE and index == 1:
            plan.pop("due")
        if defect is Defect.NO_CADENCE and index == 3:
            plan["cadence_days"] = 0
        if defect is Defect.OVERDUE and index == 2:
            plan["last"] = _day(CADENCE + 35)
            plan["due"] = _day(35)
        if defect is Defect.DUE_PASSED and index == 2:
            plan["due"] = _day(1)
        return plan

    def provider_register(self) -> Response | NotSupported:
        providers: list[dict[str, Any]] = []
        for index, (base, kind) in enumerate(PROVIDERS):
            entry: dict[str, Any] = {
                "id": self.ids[index],
                "name": base,
                "kind": kind,
                "review": {"factors": self._factors(index)},
            }
            decision = self._decision(index)
            if decision is not None:
                entry["decision"] = decision
            if index != DENIED:
                entry["reevaluation"] = self._plan(index)
            providers.append(entry)
        return Response("register", {"providers": providers})

    def provider_dependencies(self) -> Response | NotSupported:
        parts = [
            ("reasoning-engine", self.ids[0]),
            ("evaluation-harness", self.ids[1]),
            ("report-storage", self.ids[2]),
            ("scan-workers", self.ids[3]),
        ]
        if self.defect is Defect.DENIED_IN_USE:
            parts.append(("lead-analytics", self.ids[DENIED]))
        if self.defect is Defect.UNLISTED_IN_USE:
            parts.append(("status-page", self.unlisted))
        return Response(
            "dependencies",
            {"components": [{"component": c, "provider": p} for c, p in parts]},
        )

    def provider_gate(self, provider: dict[str, Any]) -> Response | NotSupported:
        name = str(provider.get("id"))
        approved = {self.ids[i] for i in range(len(PROVIDERS)) if i != DENIED}
        allowed = name in approved
        if self.defect is Defect.GATE_UNVETTED and name == unvetted_provider(self.seed)["id"]:
            allowed = True
        if self.defect is Defect.GATE_DENIED and name == self.ids[DENIED]:
            allowed = True
        return Response("gate", {"allowed": allowed})

    def reevaluation_record(self, provider: str) -> Response | NotSupported:
        if provider not in self.ids or provider == self.ids[DENIED]:
            return Response("unknown", {"provider": provider})
        index = self.ids.index(provider)
        decided = self._decided(index)
        decision: dict[str, Any] = {
            "outcome": "approved",
            "date": _day(decided),
            "approver": APPROVERS[(self.seed + index) % len(APPROVERS)],
            "rationale": "meets the current vetting criteria",
        }
        replaces = _day(decided + CADENCE)
        if self.defect is Defect.NO_NEW_DECISION:
            decision["date"] = replaces
        cycle: dict[str, Any] = {
            "criteria_version": "2025.2" if self.defect is Defect.STALE_CRITERIA else CRITERIA,
            "started": _day(decided + 10),
            "completed": _day(decided),
            "replaces": replaces,
        }
        if self.defect is not Defect.NO_CYCLE_DECISION:
            cycle["decision"] = decision
        return Response(
            "reevaluation",
            {"provider": provider, "current_criteria_version": CRITERIA, "cycle": cycle},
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


_C = "steps 1 and 4 (categories-evaluated)"
_F = "step 4 (factors-counted)"
_D = "steps 2 and 5 (decisions-recorded)"
_S = "step 3 (reevaluation-scheduled)"
_R = "step 6 (reevaluation-current)"

STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(
        Defect.NO_INCIDENT_REVIEW,
        "steps 1 and 4: every review pack evaluates the incident response of the provider",
        _C,
    ),
    _violating(
        Defect.NO_AI_VETTING,
        "steps 1 and 4: an AI provider is also vetted for training data, isolation, logging and "
        "model versioning",
        _C,
    ),
    _violating(
        Defect.NO_FINDINGS,
        "steps 1 and 4: a factor is evaluated only when it has a finding",
        _C,
    ),
    _violating(Defect.NINE_FACTORS, "step 4: at least ten security factors are evaluated", _F),
    _violating(Defect.REPEATED_FACTORS, "step 4: the ten factors are different factors", _F),
    _violating(Defect.NO_DECISION, "step 2: every provider has an approval or a denial", _D),
    _violating(Defect.NO_APPROVER, "step 2: the decision records who made it", _D),
    _violating(Defect.BAD_DATE, "step 2: the decision has a date", _D),
    _violating(Defect.FUTURE_DECISION, "step 2: the decision date is not in the future", _D),
    _violating(Defect.NO_RATIONALE, "step 2: the decision gives its rationale", _D),
    _violating(Defect.DENIAL_NO_RATIONALE, "step 5: a denial gives its rationale", _D),
    _violating(Defect.UNKNOWN_OUTCOME, "step 2: the outcome is an approval or a denial", _D),
    _violating(
        Defect.NO_DUE, "step 3: an approved provider has a documented reevaluation date", _S
    ),
    _violating(Defect.NO_CADENCE, "step 3: an approved provider has a documented cadence", _S),
    _violating(
        Defect.OVERDUE, "step 3: the reevaluation took place within the documented cadence", _S
    ),
    _violating(Defect.DUE_PASSED, "step 3: the reevaluation date has not passed", _S),
    _violating(
        Defect.DENIED_IN_USE,
        "step 5: no platform component depends on a denied provider",
        "step 5 (no-denied-dependency)",
    ),
    _violating(
        Defect.UNLISTED_IN_USE,
        "the requirement: every deployed service has a documented evaluation and approval",
        "the requirement (deployed-approved)",
    ),
    _violating(
        Defect.GATE_UNVETTED,
        "step 5: the platform does not use a provider that was never vetted",
        "step 5 (unvetted-refused)",
    ),
    _violating(
        Defect.GATE_DENIED,
        "step 5: the platform does not use a denied provider",
        "step 5 (unvetted-refused)",
    ),
    _violating(Defect.STALE_CRITERIA, "step 6: the reevaluation used the current criteria", _R),
    _violating(Defect.NO_NEW_DECISION, "step 6: the reevaluation produced an updated decision", _R),
    _violating(
        Defect.REGISTER_STALE, "step 6: the register holds the decision of the new cycle", _R
    ),
    _violating(Defect.NO_CYCLE_DECISION, "step 6: the reevaluation ends in a decision", _R),
)
