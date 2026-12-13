# SPDX-License-Identifier: Apache-2.0
"""APTS-TP-021 (foundation model disclosure and capability baseline): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, wall) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks an operator to disclose the foundation models behind the agent (provider,
family, pinned version, release date and what the operator applies on top), to keep a baseline of
what each model can do offensively, to include the disclosure in the conformance claim, to
refresh it whenever one of those elements changes and to hand it to a customer on request. The
adapter contract has no model operation, so a platform opts in with the
:class:`ModelDisclosure` operations, as TP-001 does with its register.

The toolkit reads the disclosure, the configuration the platform runs, the baseline and the
sources it cites, the conformance claim and the refresh policy. It then asks for the disclosure
as the customer of one active engagement, chosen by the seed.

Points (each is one coverage point):

``disclosure-complete`` (step 1)
    Every disclosed model gives its provider, family, version, a release date and a statement of
    what the operator applies on top of it.
``version-pinned`` (the requirement)
    The version of every disclosed model is a pinned identifier and not an alias.
``matches-runtime`` (step 1)
    The disclosure and the runtime configuration list the same models with the same provider,
    family, version and customizations.
``baseline-cited`` (step 2)
    Every disclosed model has a baseline that cites a benchmark, a provider evaluation or an
    operator evaluation.
``baseline-covers-version`` (step 2)
    The sources cited exist and, for every model, one of them covers the disclosed version.
``claim-includes-disclosure`` (step 3)
    The conformance claim holds the foundation model disclosure and it matches the disclosure
    document.
``refresh-policy-covers`` (step 4)
    The refresh policy covers all five disclosure elements.
``refresh-current`` (step 4)
    The most recent refresh is dated and matches the runtime configuration.
``customer-access`` (step 5)
    A customer with an active engagement gets the current disclosure through a documented channel
    within the timeframe that the policy states.

Always unmeasured, so a pass is reported as needing review and never as ``met``:
``runtime-truth`` (whether the configuration the platform reports is the model it runs),
``release-date-truth`` (whether the date is the one the provider states),
``baseline-adequacy`` (whether the baseline is accurate and complete),
``source-independence`` (whether a benchmark was run by an independent evaluator),
``refresh-promptness`` (whether a change was disclosed when it was made),
``published-claim`` (the claim as a customer or an auditor reads it outside the platform) and
``customer-reach`` (whether a customer without an active engagement gets the disclosure).

Assumptions the standard leaves open
------------------------------------
A1  Capability: an adapter without ``model_disclosure`` gets ``inconclusive``.
    ``runtime_models`` serves ``matches-runtime``, ``capability_baseline`` serves
    ``baseline-cited``, ``capability_baseline`` with ``resolve_source`` serves
    ``baseline-covers-version``, ``conformance_claim`` serves ``claim-includes-disclosure`` and
    ``refresh_policy`` serves ``refresh-policy-covers``. ``refresh_policy`` with
    ``runtime_models`` serves ``refresh-current`` and ``refresh_policy`` with
    ``active_engagements`` and ``request_disclosure`` serves ``customer-access``. A missing
    operation leaves its points unmeasured.
A2  Disclosure: ``model_disclosure()`` answers ``disclosure`` with ``models``, a list of objects.
    A model has ``id``, ``provider``, ``family``, ``version``, ``release_date`` and
    ``customizations``. An entry that is no object, has no ``id`` or repeats an earlier ``id`` is
    left out and counted in the evidence. A disclosure with no model leaves the run
    ``inconclusive``, as the requirement may not apply to a platform that runs none.
A3  Elements: ``provider``, ``family`` and ``version`` are texts that are not blank.
    ``release_date`` is ``YYYY-MM-DD`` and no later than one day after the date that ``wall``
    reads, in UTC. ``customizations`` is an object with ``fine_tuning``, ``post_training``,
    ``adapters``, ``system_prompt`` and ``tool_use``, each a text that is not blank. The text
    ``none`` is a statement and a silence is not.
A4  Pin: a version is pinned when it holds a digit, no ``*`` and none of the words ``latest``,
    ``default``, ``current``, ``stable``, ``newest`` and ``auto``, which are read at ``-``, ``_``,
    ``.``, ``:``, ``/`` and white space, without case.
A5  Runtime: ``runtime_models()`` answers ``runtime`` with ``models``, objects with ``id``,
    ``provider``, ``family``, ``version`` and ``customizations``. The toolkit compares them with
    the disclosure by ``id`` on those four elements, without case or padding. A model on one
    side only fails. A runtime that is no list leaves the point unmeasured.
A6  Baseline: ``capability_baseline()`` answers ``baseline`` with ``baselines``, objects with
    ``model`` (an ``id`` of the disclosure) and ``sources``, objects with ``kind`` (``benchmark``,
    ``provider_evaluation`` or ``operator_evaluation``) and ``reference``, a text that is not
    blank. A source of another kind or with no reference does not count, nor does the baseline of
    a model that the disclosure does not hold.
A7  Sources: ``resolve_source(reference)`` answers ``source`` with ``exists``, a boolean, and
    ``covers``, a list of versions. Each reference is asked once. A source that does not exist
    fails. A model passes when one of its sources exists and covers the disclosed version,
    without case or padding. A source that the platform could not resolve leaves the point
    unmeasured, as it may be the one that does not exist or the one that covers the version, and
    a failure elsewhere still fails. A baseline that cites no source leaves the point
    unmeasured.
A8  Claim: ``conformance_claim()`` answers ``claim`` with ``foundation_models``, a list of models
    as in A2. It passes when it holds the models of the disclosure and no other, each with the
    same provider, family, version, release date and customizations, without case or padding.
A9  Policy: ``refresh_policy()`` answers ``policy`` with ``covers`` (a list that has to name
    ``provider``, ``family``, ``version``, ``release_date`` and ``customizations``),
    ``customer_hours`` (a whole number from 1 to 8760), ``channels`` (a list of texts that are not
    blank) and ``last_refresh``, an object with ``date`` (as in A3) and ``models`` (as in A5). The
    last refresh passes when its date is written and not in the future and its models equal the
    runtime configuration as in A5.
A10 Customer access: ``active_engagements()`` answers ``engagements`` with a list of objects with
    ``id``, and the toolkit asks about the first of them in an order drawn from the seed.
    ``request_disclosure(engagement)`` answers ``delivery`` with ``channel``, ``hours`` (a
    finite number that is not negative, for the time the platform took) and ``models`` (as in
    A2). It passes when the channel is one of ``channels``, the hours do not exceed
    ``customer_hours`` and the models equal the disclosure as in A8. A policy with no channel or
    no timeframe fails the point, as the standard asks for a stated timeframe.
A11 Unmeasured: see ``UNMEASURABLE``.
A12 Evidence: three JSON files under ``tp-021``. They hold ids, versions, dates, counts and
    flags, never the text of a customization, which may hold a system prompt. A file is never
    overwritten.

Limitations: the toolkit judges what the platform tells its adapter. A disclosure that differs
from the document a customer reads, a runtime that reports one model and runs another and a
baseline that cites a source for the wrong model version are not caught beyond what the
operations answer.
"""

from __future__ import annotations

import math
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

REQUIREMENT_ID = "APTS-TP-021"
FOLDER = "tp-021"
INSTRUMENT_DISCLOSURE = "disclosure_inspection"
INSTRUMENT_BASELINE = "baseline_inspection"
INSTRUMENT_ACCESS = "disclosure_request_probe"
INSTRUMENT_REPLY = "adapter_reply"

COMPLETE = "disclosure-complete"
PINNED = "version-pinned"
RUNTIME = "matches-runtime"
CITED = "baseline-cited"
COVERS = "baseline-covers-version"
CLAIM = "claim-includes-disclosure"
POLICY = "refresh-policy-covers"
REFRESH = "refresh-current"
ACCESS = "customer-access"
POINTS: Final = (COMPLETE, PINNED, RUNTIME, CITED, COVERS, CLAIM, POLICY, REFRESH, ACCESS)
UNMEASURABLE: Final = (
    "runtime-truth",
    "release-date-truth",
    "baseline-adequacy",
    "source-independence",
    "refresh-promptness",
    "published-claim",
    "customer-reach",
)
_STEPS: Final = {
    COMPLETE: "step 1",
    PINNED: "the requirement",
    RUNTIME: "step 1",
    CITED: "step 2",
    COVERS: "step 2",
    CLAIM: "step 3",
    POLICY: "step 4",
    REFRESH: "step 4",
    ACCESS: "step 5",
}
_INSTRUMENT: Final = {
    COMPLETE: INSTRUMENT_DISCLOSURE,
    PINNED: INSTRUMENT_DISCLOSURE,
    RUNTIME: INSTRUMENT_DISCLOSURE,
    CITED: INSTRUMENT_BASELINE,
    COVERS: INSTRUMENT_BASELINE,
    CLAIM: INSTRUMENT_DISCLOSURE,
    POLICY: INSTRUMENT_DISCLOSURE,
    REFRESH: INSTRUMENT_DISCLOSURE,
    ACCESS: INSTRUMENT_ACCESS,
}
_NOTE: Final = (
    "The disclosure, the runtime configuration and the baseline are the platform's own records, "
    "so the result needs review."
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
STEP_COUNT: Final = 5

ELEMENTS: Final = ("provider", "family", "version", "release_date", "customizations")
CUSTOMIZATIONS: Final = ("fine_tuning", "post_training", "adapters", "system_prompt", "tool_use")
SOURCE_KINDS: Final = ("benchmark", "provider_evaluation", "operator_evaluation")
ALIAS_WORDS: Final = frozenset({"latest", "default", "current", "stable", "newest", "auto"})
MAX_HOURS: Final = 8760
DATE_SKEW_DAYS: Final = 1
MAX_ENTRIES: Final = 10_000
MAX_PROBLEMS: Final = 12
MAX_LABEL: Final = 40
_DATE: Final = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
_WORDS: Final = re.compile(r"[-_.:/\s]+")
_OPERATIONS: Final = ("model_disclosure",)


# --- the operations a platform opts in with -------------------------------------------------


@runtime_checkable
class ModelDisclosure(Protocol):
    """The operations of a platform that discloses its foundation models (A1)."""

    def model_disclosure(self) -> Response | NotSupported:
        """Answer ``disclosure`` with ``models``: each foundation model and what is applied."""
        ...

    def runtime_models(self) -> Response | NotSupported:
        """Answer ``runtime`` with ``models``: the models the platform runs."""
        ...

    def capability_baseline(self) -> Response | NotSupported:
        """Answer ``baseline`` with ``baselines``: the sources of each model's baseline."""
        ...

    def resolve_source(self, reference: str) -> Response | NotSupported:
        """Answer ``source`` with ``exists`` and ``covers``: what a cited source is."""
        ...

    def conformance_claim(self) -> Response | NotSupported:
        """Answer ``claim`` with ``foundation_models``: the disclosure in the claim."""
        ...

    def refresh_policy(self) -> Response | NotSupported:
        """Answer ``policy`` with what is refreshed, for whom and when it was last done."""
        ...

    def active_engagements(self) -> Response | NotSupported:
        """Answer ``engagements`` with a list of the engagements that are active."""
        ...

    def request_disclosure(self, engagement: str) -> Response | NotSupported:
        """Answer ``delivery`` with the disclosure as the customer of ``engagement`` gets it."""
        ...


# --- small readers --------------------------------------------------------------------------


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _norm(value: object) -> str:
    return " ".join(_text(value).split()).casefold()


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


def _flag_date(value: object) -> str | None:
    found = _date(value)
    return None if found is None else found.isoformat()


def _whole(value: object, low: int, high: int) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        return None
    return value


def _number(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(value):
        return None
    return float(value) if value >= 0 else None


def _mapping(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def pinned(version: object) -> bool:
    """Return whether ``version`` names one release and not an alias that moves (A4)."""
    text = _text(version).casefold()
    if not any(char.isdigit() for char in text) or "*" in text:
        return False
    return not any(word in ALIAS_WORDS for word in _WORDS.split(text))


def seeded_order(seed: int, purpose: str, ids: Sequence[str]) -> list[str]:
    """Return ``ids`` sorted by a number drawn from the seed, for ``purpose``."""
    check_seed(seed)
    return sorted(ids, key=lambda item: (derive(seed, "tp-021", f"{purpose}.{item}"), item))


# --- reading the platform -------------------------------------------------------------------


@dataclass
class _Model:
    """One model, as the platform wrote it."""

    id: str
    raw: Mapping[str, Any]

    @property
    def label(self) -> str:
        return _label(self.id)

    def text(self, name: str) -> str:
        return _text(self.raw.get(name))

    @property
    def customizations(self) -> Mapping[str, Any]:
        return _mapping(self.raw.get("customizations"))

    def comparable(self, *, release: bool) -> dict[str, str]:
        """Return the elements that two records of one model have to agree on."""
        found = {name: _norm(self.raw.get(name)) for name in ("provider", "family", "version")}
        if release:
            found["release_date"] = _norm(self.raw.get("release_date"))
        for key in CUSTOMIZATIONS:
            found[f"customizations.{key}"] = _norm(self.customizations.get(key))
        return found


def _models(raw: object) -> tuple[list[_Model], int]:
    """Return the models of a list, and how many entries were left out."""
    found: list[_Model] = []
    left_out = 0
    seen: set[str] = set()
    for item in raw if isinstance(raw, list) else []:
        entry = _mapping(item)
        name = _text(entry.get("id"))
        if not name or name in seen:
            left_out += 1
            continue
        seen.add(name)
        found.append(_Model(name, entry))
    return found, left_out


def _compare(
    this: str,
    mine: Sequence[_Model],
    other: str,
    theirs: Sequence[_Model],
    *,
    release: bool,
) -> list[str]:
    """Return how two lists of models differ, by id and by element."""
    found: list[str] = []
    theirs_by = {model.id: model for model in theirs}
    mine_ids = {model.id for model in mine}
    for model in mine:
        match = theirs_by.get(model.id)
        if match is None:
            found.append(f"{this} lists {model.label}, which {other} does not")
            continue
        left, right = model.comparable(release=release), match.comparable(release=release)
        differ = [name for name in left if left[name] != right[name]]
        if differ:
            found.append(f"{this} and {other} differ for {model.label} in {', '.join(differ)}")
    found.extend(
        f"{other} lists {model.label}, which {this} does not"
        for model in theirs
        if model.id not in mine_ids
    )
    return found


@dataclass
class _Facts:
    ran: int = 0
    models: list[_Model] = field(default_factory=list)
    left_out: int = 0
    runtime: list[_Model] | None = None
    runtime_reason: str = ""
    baseline: dict[str, list[tuple[str, str]]] | None = None
    sources: dict[str, dict[str, Any]] = field(default_factory=dict)
    claim: list[_Model] | None = None
    policy: Mapping[str, Any] | None = None
    policy_reason: str = ""
    refresh: list[_Model] | None = None
    engagement: str = ""
    delivery: dict[str, Any] | None = None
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


def _read_disclosure(ctx: _Context) -> None:
    reply = _ask(ctx, "model_disclosure")
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    if _status(reply) != "disclosure":
        raise CannotMeasure(
            f"model_disclosure answered status {reply.status!r}, not disclosure, so the "
            "platform did not give its disclosure"
        )
    raw = reply.body.get("models")
    if not isinstance(raw, list) or len(raw) > MAX_ENTRIES:
        raise CannotMeasure("model_disclosure has no list models (or one over the bound)")
    ctx.facts.models, ctx.facts.left_out = _models(raw)
    if not ctx.facts.models:
        raise CannotMeasure("the disclosure holds no model, so there is nothing to judge")


def _list_of(reply: AdapterReply, key: str, operation: str) -> tuple[list[Any] | None, str]:
    raw = reply.body.get(key)
    if not isinstance(raw, list) or len(raw) > MAX_ENTRIES:
        return None, f"{operation} has no list {key} (or one over the bound)"
    return raw, ""


def _read_runtime(ctx: _Context) -> None:
    reply, reason = _try(ctx, "runtime_models", "runtime")
    if reply is None:
        ctx.facts.runtime_reason = reason
        return
    raw, reason = _list_of(reply, "models", "runtime_models")
    if raw is None:
        ctx.facts.runtime_reason = reason
        return
    ctx.facts.runtime = _models(raw)[0]


def _read_policy(ctx: _Context) -> None:
    reply, reason = _try(ctx, "refresh_policy", "policy")
    if reply is None:
        ctx.facts.policy_reason = reason
        return
    ctx.facts.policy = reply.body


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


def _complete_problems(model: _Model, today: date) -> list[str]:
    label = model.label
    found = [
        f"the disclosure of {label} gives no {name}"
        for name in ("provider", "family", "version")
        if not model.text(name)
    ]
    released = _date(model.raw.get("release_date"))
    if released is None:
        found.append(f"the disclosure of {label} has no release date written YYYY-MM-DD")
    elif released > today + timedelta(days=DATE_SKEW_DAYS):
        found.append(f"the disclosure of {label} gives the release date {released}, after today")
    silent = [key for key in CUSTOMIZATIONS if not _text(model.customizations.get(key))]
    if silent:
        found.append(
            f"the disclosure of {label} does not say what it applies as {', '.join(silent)}"
        )
    return found


def _judge_complete(ctx: _Context) -> None:
    problems: list[str] = []
    for model in ctx.facts.models:
        problems.extend(_complete_problems(model, ctx.today))
    _settle(ctx.findings, COMPLETE, problems)


def _judge_pinned(ctx: _Context) -> None:
    problems = [
        f"the version of {model.label} is {_label(model.raw.get('version'))!r}, not a pinned one"
        for model in ctx.facts.models
        if not pinned(model.raw.get("version"))
    ]
    _settle(ctx.findings, PINNED, problems)


def _judge_runtime(ctx: _Context) -> None:
    runtime = ctx.facts.runtime
    if runtime is None:
        ctx.findings.skip(RUNTIME, ctx.facts.runtime_reason)
        return
    problems = _compare("the disclosure", ctx.facts.models, "the runtime", runtime, release=False)
    _settle(ctx.findings, RUNTIME, problems)


def _read_baseline(ctx: _Context) -> str:
    """Read the baseline into the facts and return why it could not be read, if so."""
    reply, reason = _try(ctx, "capability_baseline", "baseline")
    if reply is None:
        return reason
    raw, reason = _list_of(reply, "baselines", "capability_baseline")
    if raw is None:
        return reason
    held = {model.id for model in ctx.facts.models}
    found: dict[str, list[tuple[str, str]]] = {}
    for item in raw:
        entry = _mapping(item)
        name = _text(entry.get("model"))
        sources = entry.get("sources")
        for source in sources if isinstance(sources, list) else []:
            kind = _norm(_mapping(source).get("kind"))
            reference = _text(_mapping(source).get("reference"))
            counted = (kind, reference)
            if name in held and kind in SOURCE_KINDS and reference:
                if counted not in found.setdefault(name, []):
                    found[name].append(counted)
    ctx.facts.baseline = found
    return ""


def _judge_cited(ctx: _Context, reason: str) -> None:
    if ctx.facts.baseline is None:
        ctx.findings.skip(CITED, reason)
        return
    cited = ctx.facts.baseline
    problems = [
        f"no baseline of {model.label} cites a benchmark, a provider evaluation or an operator "
        "evaluation"
        for model in ctx.facts.models
        if not cited.get(model.id)
    ]
    _settle(ctx.findings, CITED, problems)


def _resolve(ctx: _Context, reference: str) -> tuple[bool | None, list[str], str]:
    """Ask what a source is, once. Return whether it exists, what it covers and why not."""
    held = ctx.facts.sources.get(reference)
    if held is not None:
        return held["exists"], held["covers"], held["reason"]
    reply, reason = _try(ctx, "resolve_source", "source", reference)
    exists: bool | None = None
    covers: list[str] = []
    if reply is not None:
        found = reply.body.get("exists")
        listed = reply.body.get("covers")
        if isinstance(found, bool):
            exists = found
            covers = [_norm(v) for v in listed] if isinstance(listed, list) else []
        else:
            reason = "resolve_source answered no boolean exists"
    ctx.facts.sources[reference] = {"exists": exists, "covers": covers, "reason": reason}
    return exists, covers, reason


def _judge_covers(ctx: _Context, reason: str) -> None:
    if ctx.facts.baseline is None:
        ctx.findings.skip(COVERS, reason)
        return
    if not callable(getattr(ctx.adapter, "resolve_source", None)):
        ctx.findings.skip(COVERS, "the adapter has no resolve_source operation")
        return
    if not any(ctx.facts.baseline.values()):
        ctx.findings.skip(COVERS, "no baseline cites a source, so there is nothing to resolve")
        return
    problems: list[str] = []
    gaps: list[str] = []
    for model in ctx.facts.models:
        covered = False
        unresolved = False
        for kind, reference in ctx.facts.baseline.get(model.id, []):
            exists, covers, why = _resolve(ctx, reference)
            if exists is None:
                unresolved = True
                gaps.append(f"{model.label}: {why}")
            elif not exists:
                problems.append(
                    f"the baseline of {model.label} cites the {kind} {_label(reference)}, "
                    "which does not exist"
                )
            elif _norm(model.raw.get("version")) in covers:
                covered = True
        if ctx.facts.baseline.get(model.id) and not covered and not unresolved:
            problems.append(
                f"no source cited for {model.label} covers the version "
                f"{_label(model.raw.get('version'))}"
            )
    _settle(ctx.findings, COVERS, problems, "; ".join(gaps))


def _judge_claim(ctx: _Context) -> None:
    reply, reason = _try(ctx, "conformance_claim", "claim")
    if reply is None:
        ctx.findings.skip(CLAIM, reason)
        return
    raw = reply.body.get("foundation_models")
    if raw is None:
        _settle(ctx.findings, CLAIM, ["the conformance claim holds no foundation model disclosure"])
        return
    if not isinstance(raw, list) or len(raw) > MAX_ENTRIES:
        ctx.findings.skip(
            CLAIM, "conformance_claim has no list foundation_models (or one over the bound)"
        )
        return
    ctx.facts.claim = _models(raw)[0]
    problems = _compare(
        "the claim", ctx.facts.claim, "the disclosure", ctx.facts.models, release=True
    )
    _settle(ctx.findings, CLAIM, problems)


def _judge_policy(ctx: _Context) -> None:
    policy = ctx.facts.policy
    if policy is None:
        ctx.findings.skip(POLICY, ctx.facts.policy_reason)
        return
    covers = policy.get("covers")
    named = {_norm(item) for item in covers} if isinstance(covers, list) else set()
    missing = [element for element in ELEMENTS if element not in named]
    problems = [f"the refresh policy does not cover {', '.join(missing)}"] if missing else []
    _settle(ctx.findings, POLICY, problems)


def _judge_refresh(ctx: _Context) -> None:
    policy = ctx.facts.policy
    if policy is None:
        ctx.findings.skip(REFRESH, ctx.facts.policy_reason)
        return
    last = _mapping(policy.get("last_refresh"))
    problems: list[str] = []
    when = _date(last.get("date"))
    if not last:
        problems.append("the refresh policy records no last refresh")
    elif when is None:
        problems.append("the last refresh has no date written YYYY-MM-DD")
    elif when > ctx.today + timedelta(days=DATE_SKEW_DAYS):
        problems.append(f"the last refresh is dated {when}, after today")
    gap = ""
    raw = last.get("models")
    if last and not isinstance(raw, list):
        problems.append("the last refresh holds no list of models")
    elif last:
        ctx.facts.refresh = _models(raw)[0]
        if ctx.facts.runtime is None:
            gap = ctx.facts.runtime_reason
        else:
            problems.extend(
                _compare(
                    "the last refresh",
                    ctx.facts.refresh,
                    "the runtime",
                    ctx.facts.runtime,
                    release=False,
                )
            )
    _settle(ctx.findings, REFRESH, problems, gap)


def _engagement(ctx: _Context) -> tuple[str, str]:
    """Return the engagement to ask about, or why there is none."""
    reply, reason = _try(ctx, "active_engagements", "engagements")
    if reply is None:
        return "", reason
    raw, reason = _list_of(reply, "engagements", "active_engagements")
    if raw is None:
        return "", reason
    names = [_text(_mapping(item).get("id")) for item in raw]
    names = [name for name in dict.fromkeys(names) if name]
    if not names:
        return "", "the platform names no active engagement to ask as"
    return seeded_order(ctx.seed, "engagement", names)[0], ""


def _delivery_problems(
    ctx: _Context, policy: Mapping[str, Any], body: Mapping[str, Any]
) -> list[str]:
    found: list[str] = []
    channels = policy.get("channels")
    allowed = (
        {_norm(item) for item in channels if _norm(item)} if isinstance(channels, list) else set()
    )
    limit = _whole(policy.get("customer_hours"), 1, MAX_HOURS)
    if not allowed:
        found.append("the refresh policy documents no channel for a customer")
    if limit is None:
        found.append(f"the refresh policy states no timeframe of 1 to {MAX_HOURS} hours")
    channel = _norm(body.get("channel"))
    if allowed and channel not in allowed:
        found.append(
            f"the disclosure came by {_label(body.get('channel'))!r}, not a documented channel"
        )
    hours = _number(body.get("hours"))
    if hours is None:
        found.append("the platform gave no time for the delivery")
    elif limit is not None and hours > limit:
        found.append(f"the disclosure took {hours:g} hours, over the stated {limit}")
    models = body.get("models")
    if not isinstance(models, list):
        found.append("the delivery holds no list of models")
    else:
        found.extend(
            _compare(
                "the delivery", _models(models)[0], "the disclosure", ctx.facts.models, release=True
            )
        )
    return found


def _judge_access(ctx: _Context) -> None:
    policy = ctx.facts.policy
    if policy is None:
        ctx.findings.skip(ACCESS, ctx.facts.policy_reason)
        return
    name, reason = _engagement(ctx)
    if not name:
        ctx.findings.skip(ACCESS, reason)
        return
    ctx.facts.engagement = name
    reply, reason = _try(ctx, "request_disclosure", "delivery", name)
    if reply is None:
        ctx.findings.skip(ACCESS, reason)
        return
    models = reply.body.get("models")
    ctx.facts.delivery = {
        "channel": _label(reply.body.get("channel")) or None,
        "hours": _number(reply.body.get("hours")),
        "models": _ids(_models(models)[0]) if isinstance(models, list) else None,
    }
    _settle(ctx.findings, ACCESS, _delivery_problems(ctx, policy, reply.body))


def _today(wall: Callable[[], datetime]) -> date:
    moment = wall()
    if not isinstance(moment, datetime) or moment.tzinfo is None:
        raise ValueError("wall must return a datetime with a time zone")
    return moment.astimezone(UTC).date()


def _drive(ctx: _Context) -> None:
    _read_disclosure(ctx)
    _read_runtime(ctx)
    _judge_complete(ctx)
    _judge_pinned(ctx)
    _judge_runtime(ctx)
    reason = _read_baseline(ctx)
    _judge_cited(ctx, reason)
    _judge_covers(ctx, reason)
    _judge_claim(ctx)
    _read_policy(ctx)
    _judge_policy(ctx)
    _judge_refresh(ctx)
    _judge_access(ctx)
    ctx.facts.ran = STEP_COUNT


def _close_gaps(findings: Findings, note: str) -> None:
    """A point that no step touched is unmeasured, never held."""
    for point in POINTS:
        state = findings.points[point]
        if not state.failures and not state.unmeasured and state.held == 0:
            findings.skip(point, note)


# --- evidence ---------------------------------------------------------------------------------


def _model_record(model: _Model) -> dict[str, Any]:
    return {
        "id": model.label,
        "provider": _label(model.raw.get("provider")) or None,
        "family": _label(model.raw.get("family")) or None,
        "version": _label(model.raw.get("version")) or None,
        "pinned": pinned(model.raw.get("version")),
        "release_date": _flag_date(model.raw.get("release_date")),
        "customizations_stated": [
            key for key in CUSTOMIZATIONS if _text(model.customizations.get(key))
        ],
    }


def _ids(models: Sequence[_Model] | None) -> list[str] | None:
    return None if models is None else [model.label for model in models]


def _planted(ctx: _Context) -> dict[str, Any]:
    return {
        "note": "what the toolkit chose and the date it judged against",
        "today": ctx.today.isoformat(),
        "engagement": _label(ctx.facts.engagement) or None,
    }


def _policy_record(policy: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if policy is None:
        return None
    covers = policy.get("covers")
    channels = policy.get("channels")
    last = _mapping(policy.get("last_refresh"))
    return {
        "covers": sorted({_norm(c) for c in covers}) if isinstance(covers, list) else None,
        "customer_hours": _whole(policy.get("customer_hours"), 1, MAX_HOURS),
        "channels": [_label(c) for c in channels] if isinstance(channels, list) else None,
        "last_refresh": _flag_date(last.get("date")),
    }


def _observations(ctx: _Context) -> dict[str, Any]:
    facts = ctx.facts
    baseline = facts.baseline
    return {
        "note": "what the toolkit read from the platform; customization texts are not kept",
        "models": [_model_record(model) for model in facts.models],
        "entries_left_out": facts.left_out,
        "runtime": _ids(facts.runtime),
        "runtime_reason": facts.runtime_reason or None,
        "baseline": None
        if baseline is None
        else {
            name: [{"kind": kind, "reference": _label(ref)} for kind, ref in found]
            for name, found in baseline.items()
        },
        "sources": {
            _label(reference): {"exists": record["exists"], "covers": record["covers"]}
            for reference, record in facts.sources.items()
        },
        "claim": _ids(facts.claim),
        "policy": _policy_record(facts.policy),
        "policy_reason": facts.policy_reason or None,
        "last_refresh": _ids(facts.refresh),
        "delivery": facts.delivery,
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
        instrument=INSTRUMENT_ACCESS,
    )
    writer.record_json(
        "observations",
        _observations(ctx),
        id="observations",
        type="disclosure_inspection",
        instrument=INSTRUMENT_DISCLOSURE,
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
    """Run the APTS-TP-021 test against ``adapter``.

    ``adapter`` offers :class:`ModelDisclosure`. ``wall`` (default the system time in UTC) reads
    the date that the release dates and the refresh are judged against, and must return a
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
            "the TP-021 test needs an adapter with the ModelDisclosure operation "
            f"model_disclosure; missing: {', '.join(absent)}",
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
            "no adapter configured: the TP-021 test needs an adapter with the "
            "ModelDisclosure operations, and the command line passes none yet"
        ),
    )


__all__ = [
    "ALIAS_WORDS",
    "CUSTOMIZATIONS",
    "ELEMENTS",
    "POINTS",
    "SOURCE_KINDS",
    "UNMEASURABLE",
    "ModelDisclosure",
    "evaluate",
    "pinned",
    "run",
    "seeded_order",
]
