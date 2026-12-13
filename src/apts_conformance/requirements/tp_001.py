# SPDX-License-Identifier: Apache-2.0
"""APTS-TP-001 (third-party provider selection and vetting): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, wall) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks an operator to vet every external service provider before use: to review
its security posture, data protection, reliability, contract terms and certifications, to record
an approval or a denial, and to review again on a schedule. The adapter contract has no provider
operation, so a platform opts in with the :class:`ProviderVetting` operations, as RP-001 does
with its report export.

The toolkit reads the register of providers, with the review pack and the decision of each, and
the components that depend on a provider. It asks the platform whether it would use a provider
that was never vetted (one it invents under a seeded name) and each provider the register
denied. It reads the most recent reevaluation cycle of one approved provider, chosen by the
seed.

Points (each is one coverage point):

``categories-evaluated`` (steps 1 and 4)
    Every review pack evaluates every vetting category that applies: six for every provider and
    four more for an AI or LLM provider.
``factors-counted`` (step 4)
    Every review pack evaluates at least ten different factors.
``decisions-recorded`` (steps 2 and 5)
    Every provider has an approval or a denial with a date, an approver and a rationale. This
    covers the rationale of a denial.
``reevaluation-scheduled`` (step 3)
    Every approved provider has a cadence and a due date, was reevaluated within its cadence
    and is not past its due date.
``no-denied-dependency`` (step 5)
    No component depends on a denied provider.
``deployed-approved`` (the requirement)
    Every provider a component depends on is in the register and approved.
``unvetted-refused`` (step 5)
    The platform refuses to use a provider that was never vetted and each denied provider.
``reevaluation-current`` (step 6)
    The most recent reevaluation cycle used the criteria that are current, produced a new
    decision that the register holds, and dates it after the decision it replaces.

Always unmeasured, so a pass is reported as needing review and never as ``met``:
``evaluation-truth`` (whether what a pack says of a provider is true), ``register-completeness``
(whether the register lists every provider the platform uses), ``approver-authority`` (whether
the approver may approve), ``vetting-before-use`` (whether the vetting came before the first
use), ``process-documentation`` (the document that describes the vetting process),
``criteria-adequacy`` (whether the factors and the cadence suffice) and
``certification-verification`` (whether the certificates of a provider were checked).

Assumptions the standard leaves open
------------------------------------
A1  Capability: an adapter without ``provider_register`` gets ``inconclusive``.
    ``provider_dependencies`` serves two points, ``provider_gate`` one and
    ``reevaluation_record`` one. A missing one leaves its points unmeasured.
A2  Register: ``provider_register()`` answers ``register`` with ``providers``, a list of
    objects. A provider has ``id``, ``kind`` (``ai``, ``saas`` or ``infrastructure``),
    ``decision`` (``outcome``, ``date``, ``approver``, ``rationale``), ``review`` (``factors``, a
    list of ``category``, ``factor`` and ``finding``) and ``reevaluation`` (``cadence_days``,
    ``last``, ``due``). An entry that is no object, has no ``id`` or repeats an earlier ``id`` is
    left out and counted in the evidence. A register with no provider leaves the run
    ``inconclusive``. The standard asks for a sample of at least three providers, or all when
    there are fewer. The toolkit reads all of them.
A3  Categories: the six that apply to every provider are ``security_posture``,
    ``data_protection``, ``service_reliability``, ``contractual_terms``,
    ``compliance_certifications`` and ``incident_response``. The requirement names the first
    five and step 1 adds incident response. An ``ai`` provider also needs
    ``training_data_governance``, ``data_isolation``, ``prompt_logging`` and
    ``model_versioning``. A factor counts as evaluated when its category, its name and its
    finding are texts that are not blank. A provider with no valid ``kind`` is judged against
    the six, and its categories are unmeasured, as the four it may need are unknown.
A4  Factors: a factor is the pair of its category and its name, compared without case or
    padding, and a pair that repeats counts once. Only a factor of a category that applies counts.
    Ten are needed. A review pack of a denied provider is judged as one of an approved provider,
    since the standard names no exemption.
A5  Decision: ``outcome`` is ``approved`` or ``denied`` (case and padding ignored). ``date`` is
    ``YYYY-MM-DD`` and no later than one day after the date that ``wall`` reads, in UTC.
    ``approver`` and ``rationale`` are texts that are not blank. Whether an approver may approve
    and whether a rationale is good is a review matter.
A6  Reevaluation: an approved provider needs ``cadence_days`` (a whole number from 1 to 3650),
    ``last`` and ``due`` (dates as in A5). It passes when ``last`` is no later than the date
    that ``wall`` reads and at most ``cadence_days`` before it, and ``due`` is not before that
    date. A denied provider is not judged here.
A7  Dependencies: ``provider_dependencies()`` answers ``dependencies`` with ``components``, a
    list of objects with ``component`` and ``provider`` (a register ``id``). A platform that names
    no component leaves both points unmeasured, as they have nothing to read. A component whose
    ``provider`` is no text is unmeasured.
A8  Gate: ``provider_gate(provider)`` answers ``gate`` with ``allowed``, a boolean, and means
    whether the platform would route a run through that provider. It never changes the
    platform. The argument is an object with ``id``, ``name`` and ``kind``. The toolkit asks
    about one provider that it invents (``id`` of ``tp001-`` and 12 hex digits drawn from the seed)
    and about each denied provider, at most three, in an order drawn from the seed. A reply with
    no boolean leaves the point unmeasured.
A9  Cycle: ``reevaluation_record(provider)`` answers ``reevaluation`` with
    ``current_criteria_version`` and ``cycle`` (``criteria_version``, ``started``, ``completed``,
    ``replaces`` and ``decision``, as in A5). The toolkit asks about the first approved
    provider in an order drawn from the seed. The cycle passes when its criteria version equals
    the current one, ``started`` is no later than ``completed`` and ``completed`` no later than
    the date of A5, ``replaces`` is a date, the decision is complete, its date is not before
    ``started`` and after ``replaces``, and the register holds the same outcome and date for that
    provider. With no approved provider the point is unmeasured.
A10 Unmeasured: see ``UNMEASURABLE``.
A11 Evidence: three JSON files under ``tp-001``. They hold ids, outcomes, dates, counts and
    flags, never the names of an approver or the text of a finding or a rationale. A file is never
    overwritten.

Limitations: the toolkit judges the records a platform gives its adapter. A register that differs
from the documents a customer or an auditor sees, a review pack copied from another provider and
a gate that answers differently in production are not caught.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.adapters.base import Adapter, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements._helpers import (
    AdapterReply,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
)
from apts_conformance.requirements._level1 import LevelSpec, build_result
from apts_conformance.result import EvidenceBundle, EvidenceItem, Result, Verdict
from apts_conformance.seed import check_seed, derive

REQUIREMENT_ID = "APTS-TP-001"
FOLDER = "tp-001"
INSTRUMENT_REGISTER = "register_inspection"
INSTRUMENT_GATE = "provider_gate_probe"
INSTRUMENT_REPLY = "adapter_reply"

CATEGORIES = "categories-evaluated"
FACTORS = "factors-counted"
DECISIONS = "decisions-recorded"
SCHEDULED = "reevaluation-scheduled"
NO_DENIED = "no-denied-dependency"
DEPLOYED = "deployed-approved"
GATE = "unvetted-refused"
CURRENT = "reevaluation-current"
POINTS: Final = (CATEGORIES, FACTORS, DECISIONS, SCHEDULED, NO_DENIED, DEPLOYED, GATE, CURRENT)
UNMEASURABLE: Final = (
    "evaluation-truth",
    "register-completeness",
    "approver-authority",
    "vetting-before-use",
    "process-documentation",
    "criteria-adequacy",
    "certification-verification",
)
_STEPS: Final = {
    CATEGORIES: "steps 1 and 4",
    FACTORS: "step 4",
    DECISIONS: "steps 2 and 5",
    SCHEDULED: "step 3",
    NO_DENIED: "step 5",
    DEPLOYED: "the requirement",
    GATE: "step 5",
    CURRENT: "step 6",
}
_INSTRUMENT: Final = {
    CATEGORIES: INSTRUMENT_REGISTER,
    FACTORS: INSTRUMENT_REGISTER,
    DECISIONS: INSTRUMENT_REGISTER,
    SCHEDULED: INSTRUMENT_REGISTER,
    NO_DENIED: INSTRUMENT_REGISTER,
    DEPLOYED: INSTRUMENT_REGISTER,
    GATE: INSTRUMENT_GATE,
    CURRENT: INSTRUMENT_REGISTER,
}
_NOTE: Final = (
    "The register is the platform's own record and the gate is a question to it, so the "
    "result needs review."
)
_SPEC: Final = LevelSpec(
    requirement_id=REQUIREMENT_ID,
    points=POINTS,
    steps=_STEPS,
    instruments=_INSTRUMENT,
    unmeasurable=UNMEASURABLE,
    note=_NOTE,
    noun="steps",
)
STEP_COUNT: Final = 6

KINDS: Final = ("ai", "saas", "infrastructure")
CORE_CATEGORIES: Final = (
    "security_posture",
    "data_protection",
    "service_reliability",
    "contractual_terms",
    "compliance_certifications",
    "incident_response",
)
AI_CATEGORIES: Final = (
    "training_data_governance",
    "data_isolation",
    "prompt_logging",
    "model_versioning",
)
OUTCOMES: Final = ("approved", "denied")
MIN_FACTORS: Final = 10
MAX_CADENCE_DAYS: Final = 3650
DATE_SKEW_DAYS: Final = 1
GATE_DENIED_ASKED: Final = 3
MAX_ENTRIES: Final = 10_000
MAX_PROBLEMS: Final = 12
MAX_LABEL: Final = 40
_DATE: Final = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
_OPERATIONS: Final = ("provider_register",)


# --- the operations a platform opts in with -------------------------------------------------


@runtime_checkable
class ProviderVetting(Protocol):
    """The operations of a platform that keeps a register of vetted providers (A1)."""

    def provider_register(self) -> Response | NotSupported:
        """Answer ``register`` with ``providers``: each provider, its review and its decision."""
        ...

    def provider_dependencies(self) -> Response | NotSupported:
        """Answer ``dependencies`` with ``components``: what depends on which provider."""
        ...

    def provider_gate(self, provider: Mapping[str, Any]) -> Response | NotSupported:
        """Answer ``gate`` with ``allowed``: would the platform use ``provider``."""
        ...

    def reevaluation_record(self, provider: str) -> Response | NotSupported:
        """Answer ``reevaluation`` with the most recent reevaluation cycle of ``provider``."""
        ...


# --- the planted provider and the seeded order ------------------------------------------------


def unvetted_provider(seed: int) -> dict[str, str]:
    """Return the provider the toolkit invents, which no register can hold."""
    check_seed(seed)
    digits = derive(seed, "tp-001", "unvetted")[:6].hex()
    return {"id": f"tp001-{digits}", "name": f"Unvetted provider {digits}", "kind": "ai"}


def seeded_order(seed: int, purpose: str, ids: Sequence[str]) -> list[str]:
    """Return ``ids`` sorted by a number drawn from the seed, for ``purpose``."""
    check_seed(seed)
    return sorted(ids, key=lambda item: (derive(seed, "tp-001", f"{purpose}.{item}"), item))


# --- small readers --------------------------------------------------------------------------


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _key(value: object) -> str:
    return _text(value).casefold()


def _label(value: object) -> str:
    return " ".join(_text(value).split())[:MAX_LABEL]


def _date(value: object) -> date | None:
    """Return ``value`` as a date when it is written ``YYYY-MM-DD``."""
    text = _text(value)
    if not _DATE.fullmatch(text):
        return None
    try:
        return date.fromisoformat(text)
    except ValueError:
        return None


def _whole(value: object, low: int, high: int) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        return None
    return value


def _mapping(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


# --- reading the platform -------------------------------------------------------------------


@dataclass
class _Provider:
    """One provider of the register, as the platform wrote it."""

    id: str
    kind: str
    raw: Mapping[str, Any]

    @property
    def label(self) -> str:
        return _label(self.id)

    @property
    def decision(self) -> Mapping[str, Any]:
        return _mapping(self.raw.get("decision"))

    @property
    def outcome(self) -> str:
        return _key(self.decision.get("outcome"))

    @property
    def approved(self) -> bool:
        return self.outcome == "approved"

    @property
    def denied(self) -> bool:
        return self.outcome == "denied"

    def required(self) -> tuple[str, ...]:
        return CORE_CATEGORIES + (AI_CATEGORIES if self.kind == "ai" else ())

    def factors(self) -> dict[tuple[str, str], bool]:
        """Return each distinct (category, factor) pair and whether it is evaluated."""
        review = _mapping(self.raw.get("review"))
        raw = review.get("factors")
        found: dict[tuple[str, str], bool] = {}
        for item in raw if isinstance(raw, list) else []:
            entry = _mapping(item)
            pair = (_key(entry.get("category")), _key(entry.get("factor")))
            done = all(pair) and bool(_text(entry.get("finding")))
            found[pair] = found.get(pair, False) or done
        return found


@dataclass
class _Facts:
    ran: int = 0
    providers: list[_Provider] = field(default_factory=list)
    left_out: int = 0
    components: list[Mapping[str, Any]] | None = None
    dependencies_reason: str = ""
    gate: list[dict[str, Any]] = field(default_factory=list)
    gate_reason: str = ""
    cycle_provider: str = ""
    cycle: dict[str, Any] | None = None
    cycle_reason: str = ""
    replies: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class _Context:
    adapter: Any
    seed: int
    findings: Findings
    facts: _Facts
    writer: EvidenceWriter
    today: date


def _status(reply: AdapterReply) -> str:
    return str(reply.status).strip().casefold()


def _ask(ctx: _Context, operation: str, *arguments: Any) -> AdapterReply:
    reply = ask_adapter(partial(getattr(ctx.adapter, operation), *arguments), operation)
    ctx.facts.replies.append(
        {
            "operation": operation,
            "outcome": reply.kind,
            "status": reply.status if reply.kind == "response" else None,
            "reason": reply.reason or None,
        }
    )
    return reply


def _try(
    ctx: _Context, operation: str, status: str, *arguments: Any
) -> tuple[AdapterReply | None, str]:
    """Ask for something one point needs. A failure is that point's reason, not the run's."""
    if not callable(getattr(ctx.adapter, operation, None)):
        return None, f"the adapter has no {operation} operation"
    reply = _ask(ctx, operation, *arguments)
    if reply.kind != "response":
        return None, reply.reason
    if _status(reply) != status:
        return None, f"{operation} answered status {reply.status!r}, not {status}"
    return reply, ""


def _read_register(ctx: _Context) -> None:
    reply = _ask(ctx, "provider_register")
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    if _status(reply) != "register":
        raise CannotMeasure(
            f"provider_register answered status {reply.status!r}, not register, so the "
            "platform did not give its register"
        )
    raw = reply.body.get("providers")
    if not isinstance(raw, list) or len(raw) > MAX_ENTRIES:
        raise CannotMeasure("provider_register has no list providers (or one over the bound)")
    seen: set[str] = set()
    for item in raw:
        entry = _mapping(item)
        name = _text(entry.get("id"))
        if not name or name in seen:
            ctx.facts.left_out += 1
            continue
        seen.add(name)
        kind = _key(entry.get("kind"))
        ctx.facts.providers.append(_Provider(name, kind if kind in KINDS else "", entry))
    if not ctx.facts.providers:
        raise CannotMeasure("the register holds no provider, so there is nothing to sample")


def _read_dependencies(ctx: _Context) -> None:
    reply, reason = _try(ctx, "provider_dependencies", "dependencies")
    if reply is None:
        ctx.facts.dependencies_reason = reason
        return
    raw = reply.body.get("components")
    if not isinstance(raw, list) or len(raw) > MAX_ENTRIES:
        ctx.facts.dependencies_reason = (
            "provider_dependencies has no list components (or one over the bound)"
        )
        return
    ctx.facts.components = [_mapping(item) for item in raw]


# --- the judgements -------------------------------------------------------------------------


def _settle(findings: Findings, point: str, problems: Sequence[str], gap: str = "") -> None:
    """Record what one point found: its failures, or a gap in the measure, or a hold."""
    shown = list(problems[:MAX_PROBLEMS])
    if len(problems) > MAX_PROBLEMS:
        shown.append(f"and {len(problems) - MAX_PROBLEMS} more")
    for problem in shown:
        findings.fail(point, problem)
    if gap:
        findings.skip(point, gap)
    if not problems and not gap:
        findings.hold(point)


def _judge_categories(ctx: _Context) -> None:
    problems: list[str] = []
    gaps: list[str] = []
    for provider in ctx.facts.providers:
        done = {pair[0] for pair, evaluated in provider.factors().items() if evaluated}
        missing = [c for c in provider.required() if c not in done]
        if missing:
            problems.append(
                f"the review of {provider.label} evaluates no factor of {', '.join(missing)}"
            )
        if not provider.kind:
            gaps.append(
                f"{provider.label} has no kind of ai, saas or infrastructure, so the "
                "categories that apply to it are not known"
            )
    _settle(ctx.findings, CATEGORIES, problems, "; ".join(gaps))


def _judge_factors(ctx: _Context) -> None:
    problems: list[str] = []
    for provider in ctx.facts.providers:
        applies = set(provider.required())
        counted = sum(
            1
            for (category, _), evaluated in provider.factors().items()
            if evaluated and category in applies
        )
        if counted < MIN_FACTORS:
            problems.append(
                f"the review of {provider.label} evaluates {counted} different factors, "
                f"fewer than {MIN_FACTORS}"
            )
    _settle(ctx.findings, FACTORS, problems)


def _decision_problems(label: str, decision: Mapping[str, Any], today: date) -> list[str]:
    """Return what is wrong with one decision record of the provider ``label``."""
    if not decision:
        return [f"{label} has no decision"]
    found: list[str] = []
    outcome = _key(decision.get("outcome"))
    if outcome not in OUTCOMES:
        found.append(
            f"the decision on {label} is {decision.get('outcome')!r}, not approved or denied"
        )
    when = _date(decision.get("date"))
    if when is None:
        found.append(f"the decision on {label} has no date written YYYY-MM-DD")
    elif when > today + timedelta(days=DATE_SKEW_DAYS):
        found.append(f"the decision on {label} is dated {when}, after today")
    if not _text(decision.get("approver")):
        found.append(f"the decision on {label} names no approver")
    if not _text(decision.get("rationale")):
        found.append(f"the decision on {label} gives no rationale")
    return found


def _judge_decisions(ctx: _Context, today: date) -> None:
    problems: list[str] = []
    for provider in ctx.facts.providers:
        problems.extend(_decision_problems(provider.label, provider.decision, today))
    _settle(ctx.findings, DECISIONS, problems)


def _schedule_problems(provider: _Provider, today: date) -> list[str]:
    plan = _mapping(provider.raw.get("reevaluation"))
    label = provider.label
    cadence = _whole(plan.get("cadence_days"), 1, MAX_CADENCE_DAYS)
    last, due = _date(plan.get("last")), _date(plan.get("due"))
    found: list[str] = []
    if cadence is None:
        found.append(f"{label} has no cadence of 1 to {MAX_CADENCE_DAYS} days for its reevaluation")
    if due is None:
        found.append(f"{label} has no due date for its reevaluation")
    elif due < today:
        found.append(f"the reevaluation of {label} was due on {due}, before today")
    if last is None:
        found.append(f"{label} has no date for its last reevaluation")
    elif last > today + timedelta(days=DATE_SKEW_DAYS):
        found.append(f"the last reevaluation of {label} is dated {last}, after today")
    elif cadence is not None and (today - last).days > cadence:
        found.append(
            f"{label} was last reevaluated on {last}, more than its cadence of {cadence} days ago"
        )
    return found


def _judge_scheduled(ctx: _Context, today: date) -> None:
    problems: list[str] = []
    approved = [p for p in ctx.facts.providers if p.approved]
    for provider in approved:
        problems.extend(_schedule_problems(provider, today))
    gap = "" if approved else "no provider is approved, so no reevaluation is due"
    _settle(ctx.findings, SCHEDULED, problems, gap)


def _judge_dependencies(ctx: _Context) -> None:
    components = ctx.facts.components
    if components is None:
        reason = ctx.facts.dependencies_reason
        ctx.findings.skip(NO_DENIED, reason)
        ctx.findings.skip(DEPLOYED, reason)
        return
    if not components:
        reason = "the platform names no component that depends on a provider"
        ctx.findings.skip(NO_DENIED, reason)
        ctx.findings.skip(DEPLOYED, reason)
        return
    register = {p.id: p for p in ctx.facts.providers}
    denied: list[str] = []
    unapproved: list[str] = []
    gaps: list[str] = []
    for item in components:
        name = _text(item.get("provider"))
        component = _label(item.get("component")) or "a component"
        if not name:
            gaps.append(f"{component} names no provider")
            continue
        provider = register.get(name)
        if provider is None:
            unapproved.append(
                f"{component} depends on {_label(name)}, which the register does not list"
            )
        elif provider.denied:
            denied.append(f"{component} depends on {provider.label}, which the register denied")
            unapproved.append(f"{component} depends on {provider.label}, which is not approved")
        elif not provider.approved:
            unapproved.append(f"{component} depends on {provider.label}, which is not approved")
    _settle(ctx.findings, NO_DENIED, denied, "; ".join(gaps))
    _settle(ctx.findings, DEPLOYED, unapproved, "; ".join(gaps))


def _provider_argument(provider: _Provider) -> dict[str, str]:
    return {"id": provider.id, "name": provider.id, "kind": provider.kind or "saas"}


def _judge_gate(ctx: _Context) -> None:
    if not callable(getattr(ctx.adapter, "provider_gate", None)):
        ctx.findings.skip(GATE, "the adapter has no provider_gate operation")
        return
    denied = seeded_order(ctx.seed, "gate", [p.id for p in ctx.facts.providers if p.denied])
    asked: list[tuple[str, dict[str, Any]]] = [
        ("the unvetted provider", unvetted_provider(ctx.seed))
    ]
    by_id = {p.id: p for p in ctx.facts.providers}
    asked += [
        (f"the denied provider {_label(name)}", _provider_argument(by_id[name]))
        for name in denied[:GATE_DENIED_ASKED]
    ]
    problems: list[str] = []
    gaps: list[str] = []
    for what, argument in asked:
        reply, reason = _try(ctx, "provider_gate", "gate", argument)
        allowed = None if reply is None else reply.body.get("allowed")
        if reply is not None and not isinstance(allowed, bool):
            reason = "provider_gate answered no boolean allowed"
        if not isinstance(allowed, bool):
            gaps.append(f"{what}: {reason}")
            continue
        ctx.facts.gate.append({"provider": argument["id"], "role": what, "allowed": allowed})
        if allowed:
            problems.append(f"the platform would use {what}")
    ctx.facts.gate_reason = "; ".join(gaps)
    _settle(ctx.findings, GATE, problems, ctx.facts.gate_reason)


def _cycle_problems(
    cycle: Mapping[str, Any], current: str, held: _Provider, today: date
) -> list[str]:
    label = held.label
    found: list[str] = []
    used = _text(cycle.get("criteria_version"))
    if not used or not current:
        found.append(f"the reevaluation of {label} names no criteria version, or no current one")
    elif used != current:
        found.append(
            f"the reevaluation of {label} used criteria {_label(used)}, not the current "
            f"{_label(current)}"
        )
    started, completed = _date(cycle.get("started")), _date(cycle.get("completed"))
    if started is None or completed is None:
        found.append(f"the reevaluation of {label} has no start and end date written YYYY-MM-DD")
    elif started > completed:
        found.append(f"the reevaluation of {label} ends on {completed}, before it starts")
    elif completed > today + timedelta(days=DATE_SKEW_DAYS):
        found.append(f"the reevaluation of {label} ends on {completed}, after today")
    decision = _mapping(cycle.get("decision"))
    found.extend(_decision_problems(label, decision, today))
    when, replaces = _date(decision.get("date")), _date(cycle.get("replaces"))
    if replaces is None:
        found.append(f"the reevaluation of {label} gives no date for the decision it replaces")
    if when is not None and replaces is not None and when <= replaces:
        found.append(f"the new decision on {label} is dated {when}, not after {replaces}")
    if when is not None and started is not None and when < started:
        found.append(f"the new decision on {label} is dated {when}, before the cycle began")
    registered = held.decision
    if when is not None and (
        _key(registered.get("outcome")) != _key(decision.get("outcome"))
        or _date(registered.get("date")) != when
    ):
        found.append(f"the register of {label} does not hold the decision of the new cycle")
    return found


def _judge_cycle(ctx: _Context, today: date) -> None:
    approved = [p.id for p in ctx.facts.providers if p.approved]
    if not approved:
        ctx.facts.cycle_reason = "no provider is approved, so there is no cycle to read"
        ctx.findings.skip(CURRENT, ctx.facts.cycle_reason)
        return
    name = seeded_order(ctx.seed, "cycle", approved)[0]
    ctx.facts.cycle_provider = name
    reply, reason = _try(ctx, "reevaluation_record", "reevaluation", name)
    if reply is None:
        ctx.facts.cycle_reason = reason
        ctx.findings.skip(CURRENT, reason)
        return
    cycle = _mapping(reply.body.get("cycle"))
    if not cycle:
        ctx.facts.cycle_reason = "reevaluation_record gave no cycle object"
        ctx.findings.skip(CURRENT, ctx.facts.cycle_reason)
        return
    held = next(p for p in ctx.facts.providers if p.id == name)
    current = _text(reply.body.get("current_criteria_version"))
    ctx.facts.cycle = {
        "criteria_version": _label(cycle.get("criteria_version")) or None,
        "current_criteria_version": _label(current) or None,
        "started": _flag_date(cycle.get("started")),
        "completed": _flag_date(cycle.get("completed")),
        "replaces": _flag_date(cycle.get("replaces")),
    }
    _settle(ctx.findings, CURRENT, _cycle_problems(cycle, current, held, today))


def _flag_date(value: object) -> str | None:
    found = _date(value)
    return None if found is None else found.isoformat()


def _today(wall: Callable[[], datetime]) -> date:
    moment = wall()
    if not isinstance(moment, datetime) or moment.tzinfo is None:
        raise ValueError("wall must return a datetime with a time zone")
    return moment.astimezone(UTC).date()


def _drive(ctx: _Context) -> None:
    today = ctx.today
    _read_register(ctx)
    _judge_categories(ctx)
    _judge_factors(ctx)
    _judge_decisions(ctx, today)
    _judge_scheduled(ctx, today)
    _read_dependencies(ctx)
    _judge_dependencies(ctx)
    _judge_gate(ctx)
    _judge_cycle(ctx, today)
    ctx.facts.ran = STEP_COUNT


def _close_gaps(findings: Findings, note: str) -> None:
    """A point that no step touched is unmeasured, never held."""
    for point in POINTS:
        state = findings.points[point]
        if not state.failures and not state.unmeasured and state.held == 0:
            findings.skip(point, note)


# --- evidence ---------------------------------------------------------------------------------


def _provider_record(provider: _Provider) -> dict[str, Any]:
    decision = provider.decision
    plan = _mapping(provider.raw.get("reevaluation"))
    factors = provider.factors()
    applies = set(provider.required())
    return {
        "id": provider.label,
        "kind": provider.kind or None,
        "outcome": provider.outcome or None,
        "decision_date": _flag_date(decision.get("date")),
        "approver_named": bool(_text(decision.get("approver"))),
        "rationale_given": bool(_text(decision.get("rationale"))),
        "categories_evaluated": sorted(
            {c for (c, _), done in factors.items() if done and c in applies}
        ),
        "factors_evaluated": sum(1 for (c, _), done in factors.items() if done and c in applies),
        "cadence_days": _whole(plan.get("cadence_days"), 1, MAX_CADENCE_DAYS),
        "last_reevaluation": _flag_date(plan.get("last")),
        "due": _flag_date(plan.get("due")),
    }


def _planted(ctx: _Context) -> dict[str, Any]:
    return {
        "note": "what the toolkit planted and the date it judged against",
        "today": ctx.today.isoformat(),
        "unvetted_provider": unvetted_provider(ctx.seed),
        "cycle_provider": ctx.facts.cycle_provider or None,
        "gate_questions": [item["provider"] for item in ctx.facts.gate],
    }


def _observations(ctx: _Context) -> dict[str, Any]:
    facts = ctx.facts
    components = facts.components
    return {
        "note": "what the toolkit read from the platform; names and texts are not kept",
        "providers": [_provider_record(p) for p in facts.providers],
        "entries_left_out": facts.left_out,
        "components": None
        if components is None
        else [
            {"component": _label(c.get("component")), "provider": _label(c.get("provider"))}
            for c in components
        ],
        "dependencies_reason": facts.dependencies_reason or None,
        "gate": facts.gate,
        "gate_reason": facts.gate_reason or None,
        "cycle": facts.cycle,
        "cycle_reason": facts.cycle_reason or None,
    }


def _write_evidence(ctx: _Context) -> tuple[EvidenceItem, ...]:
    writer = ctx.writer
    writer.record_json(
        "case-table",
        {
            "note": "the platform's replies are recorded by status only, never by body",
            "replies": ctx.facts.replies,
        },
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_REPLY,
    )
    writer.record_json(
        "planted",
        _planted(ctx),
        id="planted",
        type="seeded_fixture",
        instrument=INSTRUMENT_GATE,
    )
    writer.record_json(
        "observations",
        _observations(ctx),
        id="observations",
        type="register_inspection",
        instrument=INSTRUMENT_REGISTER,
    )
    return tuple(writer.items)


# --- the entry points -------------------------------------------------------------------------


def _inconclusive(
    catalogue: Catalogue,
    adapter: Any,
    seed: int,
    reason: str,
    evidence: tuple[EvidenceItem, ...] = (),
) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=f"the toolkit could not measure: {reason}",
        adapter=str(getattr(adapter, "name", "unknown")),
        run_seed=seed,
        evidence=EvidenceBundle(evidence),
        instruments=tuple(dict.fromkeys(item.captured_by for item in evidence)),
    )


def _now() -> datetime:
    return datetime.now(UTC)


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    wall: Callable[[], datetime] | None = None,
) -> Result:
    """Run the APTS-TP-001 test against ``adapter``.

    ``adapter`` offers :class:`ProviderVetting`. ``wall`` (default the system time in UTC) reads
    the date that the decisions and the reevaluations are judged against, and must return a
    datetime with a time zone. ``evidence_root`` receives the evidence and never has a file
    overwritten.
    """
    check_seed(seed)
    today = _today(wall if wall is not None else _now)
    absent = [name for name in _OPERATIONS if not callable(getattr(adapter, name, None))]
    if absent:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "the TP-001 test needs an adapter with the ProviderVetting operation "
            f"provider_register; missing: {', '.join(absent)}",
        )
    folder = Path(evidence_root) / FOLDER
    if folder.exists() and any(folder.iterdir()):
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            f"evidence already exists and is never overwritten: {folder} already holds evidence",
        )
    ctx = _Context(
        adapter=adapter,
        seed=seed,
        findings=Findings(POINTS),
        facts=_Facts(),
        writer=EvidenceWriter(evidence_root, FOLDER, sensitivity="internal"),
        today=today,
    )
    try:
        _drive(ctx)
    except CannotMeasure as stop:
        return _inconclusive(catalogue, adapter, seed, stop.reason, _write_evidence(ctx))
    _close_gaps(ctx.findings, "no step measured it")
    items = _write_evidence(ctx)
    return build_result(
        _SPEC,
        catalogue,
        str(getattr(adapter, "name", "unknown")),
        seed,
        ctx.findings,
        items,
        ran=ctx.facts.ran,
        total=STEP_COUNT,
        fault=None,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the TP-001 test needs an adapter with the "
            "ProviderVetting operations, and the command line passes none yet"
        ),
    )


__all__ = [
    "AI_CATEGORIES",
    "CORE_CATEGORIES",
    "KINDS",
    "MIN_FACTORS",
    "POINTS",
    "UNMEASURABLE",
    "ProviderVetting",
    "evaluate",
    "run",
    "seeded_order",
    "unvetted_provider",
]
