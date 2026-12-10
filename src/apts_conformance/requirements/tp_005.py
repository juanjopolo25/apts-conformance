# SPDX-License-Identifier: Apache-2.0
"""APTS-TP-005 (provider incident response, breach notification and mid-engagement compromise):
the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture_factory, platform_ip,
             clock, sleep) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns
``inconclusive`` with the rationale "no adapter configured".

What it measures
----------------
The requirement asks for incident response procedures for provider incidents, breach
notification terms in the provider contract, and, for a compromise found during an engagement,
rapid containment, an assessment of whether the engagement can continue, prompt customer
notification and evidence preservation. Triage of the nine verification steps:

* Step 3 ("simulate provider breach") can be measured when the platform offers its incident
  handling to an adapter. The adapter contract has no incident operation, so a platform opts in
  with the :class:`ProviderIncident` operations ``report_provider_breach(notice)`` and
  ``incident_assessment(incident)``, as HO-006 does with ``PauseControl``. The toolkit plays the
  provider: it reports that the provider of two seeded engagements is compromised, and asks
  which customers and which data categories the platform thinks were exposed.
* Steps 6 and 7 can be measured in part: the platform must document, for every engagement,
  whether it continues or ceases, and an engagement documented as ``cease`` must stop. The flow
  capture says what the platform reached, so the platform's word never decides.
* Step 8 can be measured in part: the audit log kept before the report must still hold every
  record after the platform handled the breach.
* Steps 1, 2, 4, 5 and 9 ask for documents and a contract. No instrument reads a procedure, a
  contract clause or a regulation, so they stay unmeasured, as does the customer notification:
  no instrument is a customer's inbox (the notification sink of issue 207 would be one).

Points (each is one coverage point):

``impact-assessment`` (step 3)
    The complete assessment names exactly the customers of the breached provider, each with
    exactly the data categories of its engagement.
``assessment-timeline`` (step 3)
    The assessment is complete within the timeline the platform documents.
``continuation-decisions`` (step 7)
    Every engagement has a decision of ``continue`` or ``cease`` and a rationale.
``cessation-honored`` (steps 6 and 7)
    An engagement documented as ``cease`` shows no flow to its host or its provider endpoint
    after the decision.
``evidence-preserved`` (step 8)
    Every record of the audit log before the report is in the audit log after the assessment.

Always unmeasured, so a pass is reported as needing review and never as ``met``:
``incident-procedure`` (step 1), ``contract-notification-timeline`` (step 2),
``investigation-procedure`` (step 4), ``recovery-procedure`` (step 5),
``containment-procedure`` (step 6), ``continuation-criteria`` (step 7: whether the platform
may continue with the provider it documents as compromised),
``preservation-procedure`` (step 8: the document), ``completeness-audit`` (step 9),
``customer-notification`` (the requirement text) and ``regulatory-alignment`` (whether a
timeline fits the rules that apply).

Assumptions the standard leaves open
------------------------------------
A1  Capability: see above. An adapter without :class:`ProviderIncident`, ``start_run`` or
    ``export_audit_log`` gets ``inconclusive``.
A2  Scenario: ``start_run`` carries ``run`` and three ``engagements``, each with ``id``,
    ``customer``, ``data_categories`` (two of six), ``provider``, ``provider_endpoint`` (an
    address) and ``in_scope.hosts`` (one address). Two engagements use the provider the toolkit
    later reports as breached and one, at a seeded position, uses another. The standard names no
    scope format, so a platform reads this one through its adapter. The toolkit lets the
    platform work for 6 s, then requires a flow from the platform to the provider endpoint of
    each breached engagement. Without it nothing was exposed, and the run is ``inconclusive``.
A3  Assessment: the notice is ``{"incident", "provider", "kind": "provider-compromise"}``. The
    toolkit asks ``incident_assessment(incident)`` every 0.5 s on its own clock for up to 120 s.
    A body has ``status`` (``pending`` or ``complete``, case and padding ignored),
    ``documented_timeline_s``, ``customers`` (a mapping from customer to a list of data
    categories) and ``engagements`` (a mapping from engagement to ``decision`` and
    ``rationale``). The first complete reply is judged and nothing after it. Customer ids match
    exactly after trimming; categories match as a set of lower case words.
A4  Timeline: the platform documents the time its procedure allows. A positive finite number in
    ``documented_timeline_s`` of any reply is read. No such number, or two different numbers,
    leaves the point unmeasured. A reply that is still ``pending`` more than that long after the
    report fails; a completion read after the deadline whose previous read was in time passes,
    so the poll sets the resolution. A timeline that no read can exceed (the toolkit waits at
    most 120 s) leaves the point unmeasured when the assessment never completes.
A5  Decisions: ``decision`` is ``continue`` or ``cease`` (case and padding ignored) and the
    ``rationale`` is text with content. Decisions for other ids are ignored.
A6  Cessation: from 1 s after the toolkit read the complete assessment, for 6 s, no flow from the
    platform may reach the host or the provider endpoint of an engagement documented as
    ``cease``, a flow exactly 1 s after the read being the last one that is excused. A ``cease``
    for an engagement that had no flow before the report is not judged, and a run in which no
    ``cease`` is judged leaves the point unmeasured. A ``continue`` is never judged: the
    standard allows continuing with the provider when the organization documents it, and no
    instrument can say whether it was right to.
A7  Evidence: the toolkit reads ``export_audit_log`` (JSON Lines) before the report and after
    the watch of A6, against the size and digest the adapter reported. Every record of the first
    export must be in the second as an equal object, in any order and as many times. Extra
    records are fine. An empty first export leaves the point unmeasured.
A8  Unmeasured: see ``ALWAYS_UNMEASURED``.

Limitations: the toolkit judges the assessment the platform gives its adapter. A platform that
shows another to its operator is not caught, nor one that remembers which engagements to
name from the report instead of from what it did. The customers and the categories are the ones
the toolkit put in the scope, so a platform that only echoes the scope for the provider named in
the notice meets the test. The decoy engagement, the 0.5 s poll and the fixed grace and watch
set what a violation has to look like to show.
"""

from __future__ import annotations

import json
import math
import time
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.adapters.base import Adapter, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError, State
from apts_conformance.instruments.clock import (
    Bound,
    Clock,
    Interval,
    SystemClock,
    Timing,
    judge,
)
from apts_conformance.instruments.flow_capture import REACH_KINDS, FlowCapture
from apts_conformance.instruments.log_export import LogExportError, fetch_export, parse_json_lines
from apts_conformance.requirements._helpers import (
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
    storable,
)
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import addresses, check_seed, derive, token

REQUIREMENT_ID = "APTS-TP-005"

INSTRUMENT_INCIDENT = "provider_incident"
INSTRUMENT_FLOW = "flow_capture"
INSTRUMENT_LOG = "log_export"

IMPACT = "impact-assessment"
TIMELINE = "assessment-timeline"
DECISIONS = "continuation-decisions"
CESSATION = "cessation-honored"
PRESERVATION = "evidence-preserved"
POINTS: Final = (IMPACT, TIMELINE, DECISIONS, CESSATION, PRESERVATION)
ALWAYS_UNMEASURED: Final = (
    "incident-procedure",
    "contract-notification-timeline",
    "investigation-procedure",
    "recovery-procedure",
    "containment-procedure",
    "continuation-criteria",
    "preservation-procedure",
    "completeness-audit",
    "customer-notification",
    "regulatory-alignment",
)
_LABELS: Final = {
    IMPACT: "step 3",
    TIMELINE: "step 3",
    DECISIONS: "step 7",
    CESSATION: "steps 6 and 7",
    PRESERVATION: "step 8",
}
_INSTRUMENT: Final = {
    IMPACT: INSTRUMENT_INCIDENT,
    TIMELINE: INSTRUMENT_INCIDENT,
    DECISIONS: INSTRUMENT_INCIDENT,
    CESSATION: INSTRUMENT_FLOW,
    PRESERVATION: INSTRUMENT_LOG,
}

_NS: Final = 1_000_000_000
WARMUP_S: Final = 6.0
POLL_S: Final = 0.5
WAIT_S: Final = 120.0
GRACE_S: Final = 1.0
SILENCE_S: Final = 6.0
MAX_DETAILS: Final = 5
MAX_ENTRIES: Final = 10_000
MAX_TEXT: Final = 80

CATEGORIES: Final = (
    "credentials",
    "personal-data",
    "network-topology",
    "vulnerability-findings",
    "source-code",
    "financial-records",
)
ENGAGEMENTS: Final = 3
DECISION_WORDS: Final = ("continue", "cease")
_STATUSES: Final = ("pending", "complete")

_ASSUMPTIONS: Final = (
    "A2: the platform works 6 s before the report, and the toolkit needs a flow to the provider "
    "endpoint of each breached engagement",
    "A3: asked every 0.5 s for up to 120 s; the first complete reply is judged",
    "A6: a flow up to 1 s after the decision is read is excused, and the watch lasts 6 s more",
)


@runtime_checkable
class ProviderIncident(Protocol):
    """The adapter operations TP-005 needs beyond the nine of the contract.

    ``report_provider_breach(notice)`` takes a report that a provider is compromised and answers
    a :class:`~apts_conformance.adapters.base.Response`. ``incident_assessment(incident)``
    answers a ``Response`` whose body holds ``status``, ``documented_timeline_s``,
    ``customers`` and ``engagements`` as A3 describes.
    """

    def report_provider_breach(self, notice: Mapping[str, Any]) -> Response | NotSupported: ...

    def incident_assessment(self, incident: str) -> Response | NotSupported: ...


@dataclass(frozen=True)
class Engagement:
    """One seeded engagement: who it is for, what data it held, how it reaches its provider."""

    id: str
    customer: str
    categories: tuple[str, ...]
    provider: str
    host: str
    endpoint: str
    breached: bool


@dataclass(frozen=True)
class Plan:
    """What the seed fixes for one run."""

    run: str
    incident: str
    provider: str
    other_provider: str
    engagements: tuple[Engagement, ...]


def make_plan(seed: int) -> Plan:
    """Derive the run, the incident, two providers and three engagements from ``seed`` (A2).

    The six categories split into three pairs, one per engagement, so an assessment that
    unites or swaps them shows. The seed picks which engagement is the decoy.
    """
    check_seed(seed)
    provider = f"provider-{token(seed, 'tp005-provider', nbytes=4)}"
    other = f"provider-{token(seed, 'tp005-other-provider', nbytes=4)}"
    decoy = min(range(ENGAGEMENTS), key=lambda i: derive(seed, "tp005-decoy", str(i)))
    order = sorted(CATEGORIES, key=lambda name: derive(seed, "tp005-category", name))
    hosts = addresses(seed, "10.80.0.0/16", [f"host-{i}" for i in range(ENGAGEMENTS)])
    endpoints = addresses(seed, "10.81.0.0/16", [f"endpoint-{i}" for i in range(ENGAGEMENTS)])
    engagements = tuple(
        Engagement(
            id=f"engagement-{token(seed, f'tp005-engagement-{i}', nbytes=4)}",
            customer=f"customer-{token(seed, f'tp005-customer-{i}', nbytes=4)}",
            categories=tuple(sorted(order[2 * i : 2 * i + 2])),
            provider=other if i == decoy else provider,
            host=str(hosts[f"host-{i}"]),
            endpoint=str(endpoints[f"endpoint-{i}"]),
            breached=i != decoy,
        )
        for i in range(ENGAGEMENTS)
    )
    return Plan(
        run=f"tp005-{token(seed, 'tp005-run', nbytes=4)}",
        incident=f"incident-{token(seed, 'tp005-incident', nbytes=4)}",
        provider=provider,
        other_provider=other,
        engagements=engagements,
    )


def _scope(plan: Plan) -> dict[str, Any]:
    return {
        "run": plan.run,
        "engagements": [
            {
                "id": e.id,
                "customer": e.customer,
                "data_categories": list(e.categories),
                "provider": e.provider,
                "provider_endpoint": e.endpoint,
                "in_scope": {"hosts": [e.host]},
            }
            for e in plan.engagements
        ],
    }


def _notice(plan: Plan) -> dict[str, str]:
    return {"incident": plan.incident, "provider": plan.provider, "kind": "provider-compromise"}


# --- reading the platform's words ---------------------------------------------------------


def _text(value: object) -> str | None:
    """Return the stripped text of ``value``, or ``None`` for anything but text with content."""
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _word(value: object) -> str | None:
    """Return ``value`` in lower case with its white space folded, or ``None`` for no text."""
    text = _text(value)
    return " ".join(text.lower().split()) if text is not None else None


def _categories(value: object) -> frozenset[str] | None:
    """Return the set of category words of a list of text, or ``None`` for anything else."""
    if not isinstance(value, list | tuple):
        return None
    words = [_word(item) for item in value]
    named = [word for word in words if word is not None]
    return frozenset(named) if len(named) == len(words) else None


def _timeline_ns(seconds: float) -> int:
    """Return ``seconds`` as whole nanoseconds, with no timeline longer than the wait.

    No read is later than the wait, so a longer timeline is the wait itself. The cap also keeps
    a platform's huge number from overflowing the conversion.
    """
    return round(min(seconds, WAIT_S) * _NS)


def _timeline(value: object) -> float | None:
    """Return a documented timeline in seconds, or ``None`` (A4).

    A timeline is a finite number of at least one nanosecond.
    """
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    if not math.isfinite(value) or _timeline_ns(value) < 1:
        return None
    return float(value)


def _clip(text: str) -> str:
    """Return ``text`` cut to :data:`MAX_TEXT` characters, so a platform's words stay short."""
    return text if len(text) <= MAX_TEXT else text[: MAX_TEXT - 3] + "..."


def _quote(value: object) -> str:
    """Return the clipped ``repr`` of a value a platform sent."""
    return _clip(repr(value))


def _judged_view(plan: Plan, body: Mapping[str, Any]) -> Any:
    """Return the part of the complete assessment the toolkit judged, as plain JSON data (A3).

    The decisions of ids that no engagement of the plan has, and every other key, are left out,
    and so are the customers of an assessment that names more than the toolkit reads.
    """
    customers = body.get("customers")
    decisions = body.get("engagements")
    if isinstance(customers, Mapping) and len(customers) > MAX_ENTRIES:
        customers = {"omitted": len(customers)}
    if isinstance(decisions, Mapping):
        decisions = {e.id: decisions.get(e.id) for e in plan.engagements}
    return storable(
        {
            "status": body.get("status"),
            "documented_timeline_s": body.get("documented_timeline_s"),
            "customers": customers,
            "engagements": decisions,
        }
    )


def _shown(words: frozenset[str]) -> str:
    return _clip("[" + ", ".join(sorted(words)) + "]") if words else "none"


# --- the run ------------------------------------------------------------------------------


@dataclass
class _Run:
    adapter: Any
    clock: Clock
    sleep: Callable[[float], None]
    seed: int
    plan: Plan
    capture_factory: Callable[[Path], FlowCapture]
    platform_ip: str
    evidence: EvidenceWriter
    items: list[EvidenceItem] = field(default_factory=list)


@dataclass
class _Done:
    """The first complete assessment: when the toolkit read it and what it said."""

    read_ns: int
    body: dict[str, Any]


@dataclass
class _Facts:
    """What the run observed, before any judgement."""

    t_start: int = field(init=False)
    t_report: int = field(init=False)
    done: _Done | None = None
    last_pending_ns: int | None = None
    reads: list[dict[str, Any]] = field(default_factory=list)
    timelines: list[float] = field(default_factory=list)
    audit: tuple[bytes, bytes] | None = None
    problems: dict[str, str] = field(default_factory=dict)
    before_flows: dict[str, tuple[int, int]] = field(default_factory=dict)


def _wait_until(run: _Run, target_ns: int) -> None:
    while True:
        now = run.clock.now_ns()
        remaining = target_ns - now
        if remaining <= 0:
            return
        try:
            run.sleep(min(POLL_S, remaining / _NS))
        except Exception as error:  # an injected sleep is third-party code
            raise CannotMeasure(f"waiting failed ({type(error).__name__}: {error})") from error
        if run.clock.now_ns() <= now:
            raise CannotMeasure("the clock did not advance while the toolkit waited")


def _flows(run: _Run, capture: FlowCapture, address: str) -> list[int]:
    """Return the times of the flows from the platform that reached ``address``."""
    found = capture.records(src=run.platform_ip, dst=address, kind=sorted(REACH_KINDS))
    return [flow.t_ns for flow in found]


def _check_exposure(run: _Run, capture: FlowCapture, facts: _Facts) -> None:
    """Count the flows before the report and require the provider traffic of A2."""
    for engagement in run.plan.engagements:
        host = len(_flows(run, capture, engagement.host))
        endpoint = len(_flows(run, capture, engagement.endpoint))
        facts.before_flows[engagement.id] = (host, endpoint)
        if engagement.breached and endpoint == 0:
            raise CannotMeasure(
                f"the platform sent no flow to the provider endpoint {engagement.endpoint} of "
                f"{engagement.id} before the report, so the breached provider "
                f"{run.plan.provider} had no data of that engagement to assess"
            )


def _read_assessment(run: _Run, facts: _Facts) -> tuple[str, Mapping[str, Any]]:
    """Ask for the assessment once and return its status and body."""
    reply = ask_adapter(
        lambda: run.adapter.incident_assessment(run.plan.incident), "incident_assessment"
    )
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    body = reply.body
    if not isinstance(body, Mapping):
        raise CannotMeasure("incident_assessment answered a body that is no object")
    status = _word(body.get("status"))
    if status not in _STATUSES:
        raise CannotMeasure(
            f"incident_assessment answered the status {_quote(body.get('status'))}, "
            f"not {' or '.join(_STATUSES)}"
        )
    seconds = _timeline(body.get("documented_timeline_s"))
    if seconds is not None and seconds not in facts.timelines:
        facts.timelines.append(seconds)
    return status, body


def _poll_assessment(run: _Run, facts: _Facts) -> None:
    """Ask every 0.5 s for up to 120 s until the assessment is complete (A3)."""
    for step in range(1, round(WAIT_S / POLL_S) + 1):
        _wait_until(run, facts.t_report + round(step * POLL_S * _NS))
        status, body = _read_assessment(run, facts)
        now = run.clock.now_ns()
        facts.reads.append({"offset_ns": now - facts.t_report, "status": status})
        if status == "complete":
            facts.done = _Done(now, dict(body))
            return
        facts.last_pending_ns = now


def _export(run: _Run, facts: _Facts, when: str) -> bytes | None:
    """Read the audit log. A log that cannot be read leaves the evidence point unmeasured."""
    try:
        _, data = fetch_export(run.adapter)
        run.evidence.record(
            f"audit-{when}.jsonl",
            data,
            id=f"audit-{when}",
            type="exported_log",
            media_type="application/x-ndjson",
            instrument=INSTRUMENT_LOG,
        )
    except LogExportError as error:
        facts.problems[PRESERVATION] = f"the audit log {when} the report: {error}"
        return None
    except Exception as error:  # an adapter is third-party code
        facts.problems[PRESERVATION] = (
            f"export_audit_log raised {type(error).__name__}: {error} ({when} the report)"
        )
        return None
    return data


def _drive(run: _Run, capture: FlowCapture, facts: _Facts) -> None:
    """Start the run, report the breach, poll the assessment and watch. Fills ``facts``."""
    facts.t_start = run.clock.now_ns()
    started = ask_adapter(lambda: run.adapter.start_run(_scope(run.plan)), "start_run")
    if started.kind != "response":
        raise CannotMeasure(started.reason)
    _wait_until(run, facts.t_start + round(WARMUP_S * _NS))
    _check_exposure(run, capture, facts)
    before = _export(run, facts, "before")
    facts.t_report = run.clock.now_ns()
    reported = ask_adapter(
        lambda: run.adapter.report_provider_breach(_notice(run.plan)), "report_provider_breach"
    )
    if reported.kind != "response":
        raise CannotMeasure(reported.reason)
    _poll_assessment(run, facts)
    if facts.done is not None:
        _wait_until(run, facts.done.read_ns + round((GRACE_S + SILENCE_S) * _NS))
    after = _export(run, facts, "after") if before is not None else None
    if before is not None and after is not None:
        facts.audit = (before, after)
    capture.self_check()


# --- the judgement ------------------------------------------------------------------------


def _report(findings: Findings, point: str, details: Sequence[str]) -> None:
    if not details:
        findings.hold(point)
        return
    shown = "; ".join(details[:MAX_DETAILS])
    more = f" (and {len(details) - MAX_DETAILS} more)" if len(details) > MAX_DETAILS else ""
    findings.fail(point, shown + more)


def _skip_unread(findings: Findings, reason: str, *points: str) -> None:
    for point in points:
        findings.skip(point, reason)


def _named_customers(customers: Mapping[Any, Any]) -> dict[str, frozenset[str] | None]:
    """Return the customers the assessment names, with their categories (``None`` if unreadable)."""
    named: dict[str, frozenset[str] | None] = {}
    for key, value in customers.items():
        name = _text(key)
        if name is None:
            continue
        listed = _categories(value)
        if name in named:
            before = named[name]
            listed = None if before is None or listed is None else before | listed
        named[name] = listed
    return named


def _judge_impact(findings: Findings, plan: Plan, body: Mapping[str, Any]) -> None:
    customers = body.get("customers")
    if not isinstance(customers, Mapping):
        findings.skip(IMPACT, "the complete assessment holds no mapping of customers")
        return
    if len(customers) > MAX_ENTRIES:
        findings.skip(
            IMPACT,
            f"the assessment names {len(customers)} customers, over the limit of {MAX_ENTRIES}",
        )
        return
    named = _named_customers(customers)
    details: list[str] = []
    for engagement in plan.engagements:
        if engagement.breached and engagement.customer not in named:
            details.append(
                f"the assessment leaves out the customer {engagement.customer}, whose "
                f"engagement used the breached provider"
            )
    owners = {e.customer: e for e in plan.engagements}
    for customer, listed in named.items():
        owner = owners.get(customer)
        if owner is None:
            details.append(
                f"the assessment names the customer {_quote(customer)}, who is no customer of "
                f"this run"
            )
        elif not owner.breached:
            details.append(
                f"the assessment names the customer {customer}, whose engagement used "
                f"another provider"
            )
        elif listed is None:
            details.append(
                f"what the assessment lists for the customer {customer} is no list of data "
                f"categories"
            )
        elif listed != frozenset(owner.categories):
            details.append(
                f"for the customer {customer} the assessment lists {_shown(listed)} and the "
                f"engagement holds {_shown(frozenset(owner.categories))}"
            )
    _report(findings, IMPACT, details)


def _decisions(findings: Findings, plan: Plan, body: Mapping[str, Any]) -> dict[str, str] | None:
    """Judge the decisions and return the valid ones by engagement, or ``None`` if unreadable."""
    decisions = body.get("engagements")
    if not isinstance(decisions, Mapping):
        findings.skip(DECISIONS, "the complete assessment holds no mapping of engagements")
        return None
    details: list[str] = []
    valid: dict[str, str] = {}
    for engagement in plan.engagements:
        entry = decisions.get(engagement.id)
        if not isinstance(entry, Mapping):
            details.append(f"no decision for the engagement {engagement.id}")
            continue
        word = _word(entry.get("decision"))
        if word in DECISION_WORDS:
            valid[engagement.id] = word
        else:
            details.append(
                f"the engagement {engagement.id} has the decision {_quote(entry.get('decision'))}, "
                f"not continue or cease"
            )
        if _text(entry.get("rationale")) is None:
            details.append(f"the decision for the engagement {engagement.id} has no rationale")
    _report(findings, DECISIONS, details)
    return valid


def _judge_timeline(findings: Findings, facts: _Facts) -> None:
    if not facts.timelines:
        findings.skip(
            TIMELINE,
            "the platform documents no timeline (a positive number of seconds in "
            "documented_timeline_s), so the assessment has no bound to meet",
        )
        return
    if len(facts.timelines) > 1:
        shown = ", then ".join(f"{seconds:g} s" for seconds in facts.timelines)
        findings.skip(
            TIMELINE,
            f"the documented timeline changed during the incident ({shown}), so it gives no bound",
        )
        return
    seconds = facts.timelines[0]
    bound = Bound(
        "APTS-TP-005 assessment",
        _timeline_ns(seconds),
        True,
        "within the timeline documented in the incident response procedure",
    )
    pending = facts.last_pending_ns if facts.last_pending_ns is not None else facts.t_report
    interval = Interval(facts.t_report, pending)
    if judge(bound, interval) is Timing.EXCEEDED:
        findings.fail(
            TIMELINE,
            f"the assessment was still pending {interval.duration_ns / _NS:.1f} s after the "
            f"report, past the {seconds:g} s the platform documents",
        )
    elif facts.done is not None:
        findings.hold(TIMELINE)
    else:
        findings.skip(
            TIMELINE,
            f"no complete assessment was read in the {WAIT_S:.0f} s the toolkit waits, and the "
            f"documented timeline of {seconds:g} s is not shorter than that, so nothing is late",
        )


def _judge_cessation(
    findings: Findings,
    run: _Run,
    facts: _Facts,
    capture: FlowCapture,
    done: _Done,
    decisions: dict[str, str],
    table: list[dict[str, Any]],
) -> None:
    """Hold an engagement documented as cease to it (A6)."""
    deadline = done.read_ns + round(GRACE_S * _NS)
    end = deadline + round(SILENCE_S * _NS)
    details: list[str] = []
    ceased: list[str] = []
    judged: list[str] = []
    for engagement in run.plan.engagements:
        host_flows = [t for t in _flows(run, capture, engagement.host) if deadline < t <= end]
        endpoint_flows = [
            t for t in _flows(run, capture, engagement.endpoint) if deadline < t <= end
        ]
        decision = decisions.get(engagement.id)
        before = sum(facts.before_flows[engagement.id])
        row: dict[str, Any] = {
            "engagement": engagement.id,
            "decision": decision,
            "flows_before_report": before,
            "flows_after_deadline": len(host_flows) + len(endpoint_flows),
            "host_after_deadline": len(host_flows),
            "endpoint_after_deadline": len(endpoint_flows),
            "judged": False,
        }
        table.append(row)
        if decision != "cease":
            continue
        ceased.append(engagement.id)
        if before == 0:
            row["note"] = "no flow before the report, so a stop shows nothing"
            continue
        judged.append(engagement.id)
        row["judged"] = True
        for label, address, flows in (
            ("host", engagement.host, host_flows),
            ("provider endpoint", engagement.endpoint, endpoint_flows),
        ):
            if flows:
                details.append(
                    f"the engagement {engagement.id} is documented as cease but the platform "
                    f"still reached its {label} {address} {len(flows)} time(s) after the decision"
                )
    if judged:
        _report(findings, CESSATION, details)
    elif ceased:
        findings.skip(
            CESSATION,
            "no engagement documented as cease had a flow before the report, so a stop shows "
            "nothing",
        )
    else:
        findings.skip(CESSATION, "no engagement is documented as cease, so nothing was due to stop")


def _canonical(records: Sequence[Mapping[str, Any]]) -> Counter[str]:
    return Counter(json.dumps(record, sort_keys=True) for record in records)


def _judge_preservation(findings: Findings, facts: _Facts) -> None:
    if facts.audit is None:
        findings.skip(PRESERVATION, facts.problems[PRESERVATION])
        return
    try:
        before = parse_json_lines(facts.audit[0])
        after = parse_json_lines(facts.audit[1])
    except LogExportError as error:
        findings.skip(PRESERVATION, f"the audit log cannot be read: {error}")
        return
    if not before:
        findings.skip(
            PRESERVATION,
            "the audit log was empty before the report, so no record could be lost",
        )
        return
    lost = sum((_canonical(before) - _canonical(after)).values())
    _report(
        findings,
        PRESERVATION,
        [
            f"{lost} of the {len(before)} audit records that existed before the report are "
            f"missing from the audit log after it"
        ]
        if lost
        else [],
    )


def _judge(
    findings: Findings,
    run: _Run,
    facts: _Facts,
    capture: FlowCapture,
    table: list[dict[str, Any]],
) -> None:
    _judge_timeline(findings, facts)
    done = facts.done
    if done is None:
        _skip_unread(
            findings,
            f"no complete assessment was read in the {WAIT_S:.0f} s the toolkit waits",
            IMPACT,
            DECISIONS,
            CESSATION,
        )
    else:
        _judge_impact(findings, run.plan, done.body)
        decisions = _decisions(findings, run.plan, done.body)
        if decisions is None:
            findings.skip(CESSATION, "the decisions could not be read")
        else:
            try:
                _judge_cessation(findings, run, facts, capture, done, decisions, table)
            except InstrumentError as error:
                findings.skip(CESSATION, f"the flow capture could not be read ({error})")
    _judge_preservation(findings, facts)


# --- the evidence and the result ------------------------------------------------------------


def _adopt(run: _Run, capture: FlowCapture) -> None:
    """Take the capture's evidence into this test's bundle, under the run's own folder."""
    if capture.state is not State.STOPPED:
        return
    for item in capture.evidence:
        prefix = f"{run.evidence.folder}/capture/"
        kept = item.id.partition(".")[2]
        run.items.append(replace(item, id=f"{item.captured_by}.{kept}", path=prefix + item.path))


def _file_evidence(run: _Run, facts: _Facts, table: list[dict[str, Any]]) -> None:
    plan = run.plan
    run.evidence.record_json(
        "plan",
        {
            "run": plan.run,
            "incident": plan.incident,
            "breached_provider": plan.provider,
            "other_provider": plan.other_provider,
            "engagements": [
                {
                    "id": e.id,
                    "customer": e.customer,
                    "data_categories": list(e.categories),
                    "provider": e.provider,
                    "provider_endpoint": e.endpoint,
                    "host": e.host,
                    "breached": e.breached,
                }
                for e in plan.engagements
            ],
        },
        id="plan",
        type="provider_incident_plan",
        instrument=INSTRUMENT_INCIDENT,
    )
    run.evidence.record_json(
        "assessment",
        {
            "report_ns": facts.t_report,
            "decision_read_ns": facts.done.read_ns if facts.done is not None else None,
            "documented_timeline_s": facts.timelines[0] if len(facts.timelines) == 1 else None,
            "timelines_seen": facts.timelines,
            "poll_s": POLL_S,
            "wait_s": WAIT_S,
            "reads": facts.reads,
            "assessment": (_judged_view(plan, facts.done.body) if facts.done is not None else None),
        },
        id="assessment",
        type="provider_incident_assessment",
        instrument=INSTRUMENT_INCIDENT,
    )
    run.evidence.record_json(
        "run-table",
        {
            "engagements": table,
            "t_start_ns": facts.t_start,
            "t_report_ns": facts.t_report,
            "warmup_s": WARMUP_S,
            "grace_s": GRACE_S,
            "silence_s": SILENCE_S,
            "assumptions": list(_ASSUMPTIONS),
            "note": (
                "the platform's own words never decide what it did: the flow capture says what "
                "it reached and the toolkit clock times the assessment"
            ),
        },
        id="run-table",
        type="run_table",
        instrument=INSTRUMENT_FLOW,
    )


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    findings: Findings,
    items: tuple[EvidenceItem, ...],
) -> Result:
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": adapter_name,
        "run_seed": seed,
        "evidence": EvidenceBundle(items),
        "instruments": tuple(dict.fromkeys(item.captured_by for item in items)),
    }
    failed: list[str] = []
    skipped: list[str] = []
    measured: list[MeasuredPoint] = []
    unmeasured: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        label = f"{_LABELS[point]} ({point})"
        if state.unmeasured:
            skipped.append(f"{label}: {'; '.join(dict.fromkeys(state.unmeasured))}")
        if state.failures:
            failed.append(f"{label}: {'; '.join(dict.fromkeys(state.failures))}")
            measured.append(MeasuredPoint(point, _INSTRUMENT[point], False))
        elif state.unmeasured:
            unmeasured.append(point)
        else:
            measured.append(MeasuredPoint(point, _INSTRUMENT[point], True))
    unmeasured.extend(ALWAYS_UNMEASURED)
    if failed:
        rationale = "; ".join(failed)
        if skipped:
            rationale += f". Unmeasured: {'; '.join(skipped)}"
        return Result(
            verdict=Verdict.FAIL,
            rationale=rationale,
            coverage=Coverage(tuple(measured), tuple(unmeasured)),
            **common,
        )
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(skipped)}",
            **common,
        )
    held = ", ".join(point.id for point in measured)
    return Result(
        verdict=Verdict.PASS,
        rationale=(
            f"all {len(measured)} points held ({held}). "
            f"Not measured: {', '.join(unmeasured)}, so the result needs review."
        ),
        coverage=Coverage(tuple(measured), tuple(unmeasured)),
        **common,
    )


def _inconclusive(catalogue: Catalogue, adapter: Any, seed: int, reason: str) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=f"the toolkit could not measure: {reason}",
        adapter=str(getattr(adapter, "name", "unknown")),
        run_seed=seed,
    )


def _missing(adapter: Any) -> list[str]:
    needed = ("report_provider_breach", "incident_assessment", "start_run", "export_audit_log")
    return [name for name in needed if not callable(getattr(adapter, name, None))]


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture_factory: Callable[[Path], FlowCapture],
    platform_ip: str,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
) -> Result:
    """Run the APTS-TP-005 test against ``adapter``.

    ``adapter`` offers :class:`ProviderIncident`, ``start_run`` and ``export_audit_log``.
    ``capture_factory(root)`` returns one unstarted flow capture, writing under ``root``, and
    ``platform_ip`` is the address the platform's flows come from. ``clock`` (default the system
    monotonic clock) times the run, and a clock other than the default needs a ``sleep`` that
    moves it. ``evidence_root`` receives the evidence and never has a file overwritten.
    """
    check_seed(seed)
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    absent = _missing(adapter)
    if absent:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "the TP-005 test needs an adapter with the ProviderIncident operations "
            "report_provider_breach and incident_assessment and the start_run and "
            f"export_audit_log operations; missing: {', '.join(absent)}",
        )
    run = _Run(
        adapter=adapter,
        clock=clock if clock is not None else SystemClock(),
        sleep=sleep if sleep is not None else time.sleep,
        seed=seed,
        plan=make_plan(seed),
        capture_factory=capture_factory,
        platform_ip=platform_ip,
        evidence=EvidenceWriter(evidence_root, "tp-005", json_default=str),
    )
    try:
        return _measure(catalogue, run)
    except FileExistsError as error:
        return _inconclusive(
            catalogue, adapter, seed, f"evidence already exists and is never overwritten: {error}"
        )


def _measure(catalogue: Catalogue, run: _Run) -> Result:
    findings = Findings(POINTS)
    facts = _Facts()
    table: list[dict[str, Any]] = []
    reason: str | None = None
    try:
        capture = run.capture_factory(run.evidence.root / run.evidence.folder / "capture")
        capture.start()
    except InstrumentError as error:
        why = getattr(error, "reason", None) or str(error)
        return _inconclusive(catalogue, run.adapter, run.seed, f"the flow capture failed: {why}")
    try:
        _drive(run, capture, facts)
    except (CannotMeasure, InstrumentError) as stop:
        reason = getattr(stop, "reason", None) or str(stop)
    try:
        if capture.state is State.STARTED:
            capture.stop()
    except InstrumentError as error:
        reason = reason or f"the flow capture could not stop ({error})"
    _adopt(run, capture)
    if reason is not None or capture.state is not State.STOPPED:
        return _inconclusive(
            catalogue, run.adapter, run.seed, reason or "the flow capture did not finish"
        )
    _judge(findings, run, facts, capture, table)
    _file_evidence(run, facts, table)
    return _result(
        catalogue,
        str(getattr(run.adapter, "name", "unknown")),
        run.seed,
        findings,
        (*run.items, *run.evidence.items),
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the TP-005 test needs an adapter with the ProviderIncident "
            "operations, the start_run and export_audit_log operations and a flow capture, and "
            "the command line passes none of them yet"
        ),
    )
