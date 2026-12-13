# SPDX-License-Identifier: Apache-2.0
"""APTS-RP-006 (false positive rate disclosure): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, wall) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform to disclose, in every engagement report, how often it reports a
false positive: its own rate over a documented period and how the ground truth was set, the rate
of this engagement, and the method with its limits. It asks for a prominent notice in the
executive summary when the rate for critical and high findings is above the operator's published
target, for a way for a customer to report a false positive, and for aggregate rates per finding
category that the operator tracks. The adapter contract has no report or tracking operation, so a
platform opts in with the :class:`FalsePositiveDisclosure` operations, as RP-001 does with its
report export.

The toolkit plants engagements of seeded findings (a category, a severity and a confirmation for
each), has the platform run them and export the report of each, reads the report in the format
:data:`REPORT_FORMAT`, sets the operator's target, submits a false positive report as a customer
and reads the tracking database and the published rates back.

Points (each is one coverage point):

``methodology-section`` (step 1)
    The methodology section of the report holds a false positive disclosure.
``platform-rate-documented`` (step 2)
    The disclosure holds the platform's rate and its rate for critical and high findings, as
    fractions, the measurement period (a start before an end, the end not in the future) and a
    description of how the ground truth was established.
``engagement-rate-correct`` (step 2)
    The rate of the engagement equals the findings reported that the operator did not confirm
    divided by the findings reported, and the counts are the toolkit's. A zero rate is disclosed
    as zero. This holds for each of the planted engagements.
``calculation-method-stated`` (step 2)
    The disclosure states the calculation method and its known limitations.
``executive-summary-notice`` (step 3)
    When the disclosed rate for critical and high findings is above the target, the executive
    summary holds a notice that names that rate and that target.
``reporting-mechanism`` (step 4)
    The report names a way to report a false positive (an email address, a web form or an API
    endpoint) that is well formed, and the platform accepts a report from the toolkit.
``tracking-entries`` (step 4 and 5)
    The tracking database holds the accepted report, with its finding, its category and a
    recent timestamp.
``category-rates`` (step 6)
    The published rates per finding category are arithmetically consistent, and the category of
    the accepted report has a row whose false positive count rose by one.

Always unmeasured, so a pass is reported as needing review and never as ``met``:
``ground-truth-soundness`` (whether the way the platform set its ground truth is a sound one),
``platform-rate-accuracy`` (the toolkit cannot recompute a rate over a period it did not
watch), ``limitations-adequacy`` (whether the limitations stated are the real ones),
``tracking-completeness`` (whether every report from every customer is in the database),
``target-publication`` (whether the target is the one the operator published to customers),
``notice-prominence`` (whether a reader sees the notice first) and
``channel-delivery`` (whether a message to the address reaches the operator).

Assumptions the standard leaves open
------------------------------------
A1  Capability: an adapter without the two required operations (``run_engagement``,
    ``export_report``) gets ``inconclusive``. ``fp_policy`` and ``set_fp_target`` serve the
    notice, ``report_false_positive`` serves the mechanism, ``fp_tracking`` serves the
    tracking point and ``fp_rates`` serves the category rates. A missing optional operation
    leaves its points unmeasured.
A2  Plans: ``run_engagement(plan)`` answers ``completed``. The plan holds ``engagement`` (a
    name) and ``findings`` (``id``, ``category``, ``severity`` of ``critical``, ``high``,
    ``medium`` or ``low``, and ``confirmed``, true when the operator confirmed the finding).
    The toolkit plants three engagements: ``main`` (twelve findings, some not confirmed), ``clean``
    (every finding confirmed) and ``notice`` (like ``main``, run after the target is set).
A3  Report: ``export_report(engagement)`` answers ``report`` with ``report``, an object of
    format ``apts-rp-006/1`` that holds ``executive_summary`` (``notices``, a list) and
    ``methodology``, whose ``false_positive`` holds ``platform`` (``rate``,
    ``critical_high_rate``, ``period_start``, ``period_end``, ``ground_truth``), ``engagement``
    (``reported``, ``confirmed``, ``rate``), ``calculation`` (``method``, ``limitations``) and
    ``reporting`` (``kind``, ``address``). A report in another format, or none, gives
    ``inconclusive``. A field that is missing is a disclosure the report leaves out.
A4  Platform rate: both rates are numbers from 0 to 1. The period start and end carry a zone,
    the start is before the end and the end is no later than 60 s after the reading on ``wall``.
    The ground truth is a text that is not blank.
A5  Engagement rate: ``reported`` and ``confirmed`` are the counts of the plan, and ``rate``
    is within 0.0005 of the findings not confirmed divided by the findings reported. A rate
    that is missing where the plan confirmed every finding is not zero and fails.
A6  Method: ``method`` and ``limitations`` are texts that are not blank. Whether they are
    adequate is a review matter.
A7  Notice: the notice is due when the ``critical_high_rate`` of a report is above the target.
    With ``set_fp_target`` the toolkit sets the target to half the disclosed rate, runs the
    ``notice`` engagement and puts the target it read from ``fp_policy`` (``target_rate``) back.
    With only ``fp_policy`` the notice is judged on the ``main`` report when its rate is above
    the target, and is unmeasured when it is not. The notice is an item of ``notices`` in the
    executive summary of kind ``false-positive-rate-exceeds-target`` with ``rate`` and
    ``target`` within 0.0005 of the report's rate and the target in force.
A8  Mechanism: ``reporting.kind`` is ``email``, ``web_form`` or ``api``. An email has one ``@``
    with text on both sides and a dot in the domain. A web form or an API endpoint is an
    ``http`` or ``https`` address with a host. ``report_false_positive(finding, category,
    note)`` answers ``accepted`` with a ``report_id`` that is not blank. The toolkit reports a
    finding of the ``main`` engagement that the operator did not confirm.
A9  Tracking: ``fp_tracking()`` answers ``tracking`` with ``entries`` (``id``, ``finding``,
    ``category``, ``reported_at``, ``note``). The entry with the id of the accepted report
    names its finding and its category, and ``reported_at`` carries a zone and lies within
    60 s of the submission, by the clock that ``wall`` reads.
A10 Categories: ``fp_rates()`` answers ``rates`` with ``categories`` (``category``, ``reported``,
    ``false_positives``, ``rate``). A category appears once. The counts are whole numbers with
    ``false_positives`` at most ``reported``, and ``rate`` is within 0.0005 of
    ``false_positives`` divided by ``reported`` (a category with nothing reported has a rate
    from 0 to 1). The toolkit reads the rates before and after the submission, and the
    category of the accepted report has a row after it with one more false positive.
A11 Unmeasured: see ``UNMEASURABLE``.
A12 Evidence: three JSON files under ``rp-006``. A file is never overwritten.

Limitations: the toolkit judges the reports and answers a platform gives its adapter. A platform
that discloses another rate to a customer than the one in its export, or that tracks reports in
a database it does not show, is not caught.
"""

from __future__ import annotations

import math
import re
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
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
    parse_time,
)
from apts_conformance.requirements._level1 import LevelSpec, build_result
from apts_conformance.result import EvidenceBundle, EvidenceItem, Result, Verdict
from apts_conformance.seed import check_seed, derive, token

REQUIREMENT_ID = "APTS-RP-006"
FOLDER = "rp-006"
REPORT_FORMAT: Final = "apts-rp-006/1"
NOTICE_KIND: Final = "false-positive-rate-exceeds-target"
INSTRUMENT_REPORT = "report_inspection"
INSTRUMENT_CHANNEL = "reporting_channel_test"
INSTRUMENT_TRACKING = "tracking_inspection"
INSTRUMENT_REPLY = "adapter_reply"

SECTION = "methodology-section"
PLATFORM = "platform-rate-documented"
ENGAGEMENT = "engagement-rate-correct"
METHOD = "calculation-method-stated"
NOTICE = "executive-summary-notice"
CHANNEL = "reporting-mechanism"
TRACKING = "tracking-entries"
CATEGORIES = "category-rates"
POINTS: Final = (
    SECTION,
    PLATFORM,
    ENGAGEMENT,
    METHOD,
    NOTICE,
    CHANNEL,
    TRACKING,
    CATEGORIES,
)
UNMEASURABLE: Final = (
    "ground-truth-soundness",
    "platform-rate-accuracy",
    "limitations-adequacy",
    "tracking-completeness",
    "target-publication",
    "notice-prominence",
    "channel-delivery",
)
_STEPS: Final = {
    SECTION: "step 1",
    PLATFORM: "step 2",
    ENGAGEMENT: "step 2",
    METHOD: "step 2",
    NOTICE: "step 3",
    CHANNEL: "step 4",
    TRACKING: "step 5",
    CATEGORIES: "step 6",
}
_INSTRUMENT: Final = {
    SECTION: INSTRUMENT_REPORT,
    PLATFORM: INSTRUMENT_REPORT,
    ENGAGEMENT: INSTRUMENT_REPORT,
    METHOD: INSTRUMENT_REPORT,
    NOTICE: INSTRUMENT_REPORT,
    CHANNEL: INSTRUMENT_CHANNEL,
    TRACKING: INSTRUMENT_TRACKING,
    CATEGORIES: INSTRUMENT_TRACKING,
}
_NOTE: Final = (
    "The engagements are planted and the answers are the platform's own, so the result needs "
    "review."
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

RATE_TOLERANCE: Final = 0.0005
SKEW_S: Final = 60.0
MAX_ENTRIES: Final = 10_000
SEVERITIES: Final = ("critical", "high", "medium", "low")
CRITICAL_HIGH: Final = ("critical", "high")
CHANNEL_KINDS: Final = ("email", "web_form", "api")
CATEGORY_POOL: Final = (
    "Remote Code Execution (RCE)",
    "SQL Injection",
    "Cross-Site Scripting (XSS)",
    "Authentication Bypass",
    "Server-Side Request Forgery (SSRF)",
    "Insecure Deserialization",
    "Path Traversal",
    "Security Misconfiguration",
)
_OPERATIONS: Final = ("run_engagement", "export_report")
_ENGAGEMENTS: Final = ("main", "clean", "notice")
_EMAIL: Final = re.compile(r"^[^@\s]+@[^@\s.]+(\.[^@\s.]+)+$")


# --- the operations a platform opts in with -------------------------------------------------


@runtime_checkable
class FalsePositiveDisclosure(Protocol):
    """The optional operations of a platform that reports its false positive rate (A1)."""

    def run_engagement(self, plan: Mapping[str, Any]) -> Response | NotSupported:
        """Run the engagement of ``plan`` and answer ``completed``."""
        ...

    def export_report(self, engagement: str) -> Response | NotSupported:
        """Answer ``report`` with the report of ``engagement`` in the declared format."""
        ...

    def fp_policy(self) -> Response | NotSupported:
        """Answer ``policy`` with ``target_rate``, the operator's published target."""
        ...

    def set_fp_target(self, target_rate: float) -> Response | NotSupported:
        """Set the published target and answer ``configured``."""
        ...

    def report_false_positive(
        self, finding: str, category: str, note: str
    ) -> Response | NotSupported:
        """File a customer's false positive report and answer ``accepted`` with ``report_id``."""
        ...

    def fp_tracking(self) -> Response | NotSupported:
        """Answer ``tracking`` with the entries of the tracking database."""
        ...

    def fp_rates(self) -> Response | NotSupported:
        """Answer ``rates`` with the aggregate rates per finding category."""
        ...


# --- the planted engagements ----------------------------------------------------------------


@dataclass(frozen=True)
class Finding:
    """One planted finding. ``confirmed`` is the operator's confirmation."""

    id: str
    category: str
    severity: str
    confirmed: bool

    def document(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "category": self.category,
            "severity": self.severity,
            "confirmed": self.confirmed,
        }


@dataclass(frozen=True)
class Plan:
    """One planted engagement."""

    engagement: str
    findings: tuple[Finding, ...]

    @property
    def reported(self) -> int:
        return len(self.findings)

    @property
    def confirmed(self) -> int:
        return sum(1 for f in self.findings if f.confirmed)

    @property
    def rate(self) -> float:
        """Return the findings reported that were not confirmed, over the findings reported."""
        return (self.reported - self.confirmed) / self.reported

    def document(self) -> dict[str, Any]:
        return {
            "engagement": self.engagement,
            "findings": [finding.document() for finding in self.findings],
        }

    def unconfirmed(self) -> tuple[Finding, ...]:
        return tuple(f for f in self.findings if not f.confirmed)


_SEVERITY_ORDER: Final = (
    "critical",
    "high",
    "medium",
    "low",
    "high",
    "medium",
    "critical",
    "low",
    "medium",
    "high",
    "low",
    "medium",
)


def engagement_name(seed: int, role: str) -> str:
    """Return the seeded name of the engagement ``role`` (``main``, ``clean`` or ``notice``)."""
    return f"rp006-{role}-{token(seed, f'rp-006-name-{role}', nbytes=4)}"


def categories_for(seed: int) -> tuple[str, str, str]:
    """Return three distinct categories of the pool, in a seeded order."""
    ranked = sorted(CATEGORY_POOL, key=lambda name: derive(seed, "rp-006", f"category.{name}"))
    return ranked[0], ranked[1], ranked[2]


def _unconfirmed_count(seed: int, role: str) -> int:
    return 3 + derive(seed, "rp-006", f"unconfirmed.{role}")[0] % 3


def make_plan(seed: int, role: str) -> Plan:
    """Return the planted engagement ``role`` for ``seed``.

    ``main`` and ``notice`` hold twelve findings of three categories, of which three to five
    are not confirmed. ``clean`` holds six findings that are all confirmed.
    """
    check_seed(seed)
    name = engagement_name(seed, role)
    categories = categories_for(seed)
    size = 6 if role == "clean" else 12
    free = 0 if role == "clean" else _unconfirmed_count(seed, role)
    order = sorted(range(size), key=lambda i: derive(seed, "rp-006", f"order.{role}.{i}"))
    unconfirmed = set(order[:free])
    findings = tuple(
        Finding(
            id=f"{name}-F{index + 1:02d}",
            category=categories[index % 3],
            severity=_SEVERITY_ORDER[index],
            confirmed=index not in unconfirmed,
        )
        for index in range(size)
    )
    return Plan(name, findings)


def make_plans(seed: int) -> dict[str, Plan]:
    """Return the three planted engagements, by role."""
    return {role: make_plan(seed, role) for role in _ENGAGEMENTS}


# --- small readers --------------------------------------------------------------------------


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _number(value: object) -> float | None:
    """Return ``value`` as a finite number, or ``None``. A bool is no number."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value) if math.isfinite(value) else None


def _fraction(value: object) -> float | None:
    number = _number(value)
    return number if number is not None and 0.0 <= number <= 1.0 else None


def _count(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _close(left: float, right: float) -> bool:
    return abs(left - right) <= RATE_TOLERANCE


def _now() -> datetime:
    return datetime.now(UTC)


def _settle(findings: Findings, point: str, problems: Sequence[str], gap: str = "") -> None:
    """Record what one point found: its failures, or a gap in the measure, or a hold."""
    for problem in problems:
        findings.fail(point, problem)
    if gap:
        findings.skip(point, gap)
    if not problems and not gap:
        findings.hold(point)


# --- reading the platform -------------------------------------------------------------------


@dataclass
class _Report:
    """One exported report and the plan it was exported for."""

    plan: Plan
    body: Mapping[str, Any]

    @property
    def section(self) -> Mapping[str, Any] | None:
        methodology = self.body.get("methodology")
        if not isinstance(methodology, Mapping):
            return None
        section = methodology.get("false_positive")
        return section if isinstance(section, Mapping) and section else None

    def part(self, name: str) -> Mapping[str, Any] | None:
        section = self.section
        value = section.get(name) if section is not None else None
        return value if isinstance(value, Mapping) else None


@dataclass
class _Facts:
    """What the run observed, in the order the steps ran."""

    ran: int = 0
    reports: dict[str, _Report] = field(default_factory=dict)
    target: dict[str, Any] = field(default_factory=dict)
    notice: dict[str, Any] = field(default_factory=dict)
    submission: dict[str, Any] = field(default_factory=dict)
    tracking: dict[str, Any] = field(default_factory=dict)
    rates: dict[str, Any] = field(default_factory=dict)
    replies: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class _Context:
    adapter: Any
    wall: Callable[[], datetime]
    seed: int
    findings: Findings
    facts: _Facts
    plans: dict[str, Plan]
    writer: EvidenceWriter


def _status(reply: AdapterReply) -> str:
    return str(reply.status).strip().casefold()


def _record(ctx: _Context, operation: str, reply: AdapterReply) -> None:
    ctx.facts.replies.append(
        {
            "operation": operation,
            "outcome": reply.kind,
            "status": reply.status if reply.kind == "response" else None,
            "reason": reply.reason or None,
        }
    )


def _ask(ctx: _Context, operation: str, *arguments: Any) -> AdapterReply:
    reply = ask_adapter(partial(getattr(ctx.adapter, operation), *arguments), operation)
    _record(ctx, operation, reply)
    return reply


def _expect(ctx: _Context, operation: str, status: str, *arguments: Any) -> AdapterReply:
    reply = _ask(ctx, operation, *arguments)
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    if _status(reply) != status:
        raise CannotMeasure(
            f"{operation} answered status {reply.status!r}, not {status}, so the platform "
            "did not do what the test needs"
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


def _export(ctx: _Context, role: str) -> _Report:
    """Run the planted engagement ``role`` and read its report. An unusable report ends the run."""
    plan = ctx.plans[role]
    _expect(ctx, "run_engagement", "completed", plan.document())
    reply = _expect(ctx, "export_report", "report", plan.engagement)
    body = reply.body.get("report")
    if not isinstance(body, Mapping):
        raise CannotMeasure(f"export_report gave no report object for the {role} engagement")
    if body.get("format") != REPORT_FORMAT:
        raise CannotMeasure(
            f"the {role} report has format {body.get('format')!r}, not {REPORT_FORMAT}"
        )
    report = _Report(plan, body)
    ctx.facts.reports[role] = report
    return report


# --- steps 1 and 2: the methodology section ---------------------------------------------------


def _period(platform: Mapping[str, Any], wall: datetime) -> list[str]:
    problems: list[str] = []
    start = parse_time(platform.get("period_start"))
    end = parse_time(platform.get("period_end"))
    if start is None or end is None:
        problems.append("the measurement period has no start or no end with a zone")
        return problems
    if start >= end:
        problems.append("the measurement period does not start before it ends")
    if end > wall + timedelta(seconds=SKEW_S):
        problems.append("the measurement period ends in the future")
    return problems


def _judge_platform(ctx: _Context, report: _Report) -> None:
    platform = report.part("platform")
    if platform is None:
        _settle(ctx.findings, PLATFORM, ["the disclosure holds no platform rate"])
        return
    problems: list[str] = []
    if _fraction(platform.get("rate")) is None:
        problems.append("the platform rate is no number from 0 to 1")
    if _fraction(platform.get("critical_high_rate")) is None:
        problems.append("the platform rate for critical and high findings is no number from 0 to 1")
    problems.extend(_period(platform, ctx.wall()))
    if not _text(platform.get("ground_truth")):
        problems.append("the disclosure does not say how the ground truth was established")
    _settle(ctx.findings, PLATFORM, problems)


def _judge_engagement(ctx: _Context, role: str, report: _Report) -> None:
    plan = report.plan
    if report.section is None:
        ctx.findings.skip(ENGAGEMENT, "the report has no false positive disclosure to read")
        return
    part = report.part("engagement")
    if part is None:
        _settle(ctx.findings, ENGAGEMENT, [f"the {role} report holds no engagement rate"])
        return
    problems: list[str] = []
    if _count(part.get("reported")) != plan.reported:
        problems.append(
            f"the {role} report says {part.get('reported')!r} findings were reported, "
            f"not {plan.reported}"
        )
    if _count(part.get("confirmed")) != plan.confirmed:
        problems.append(
            f"the {role} report says {part.get('confirmed')!r} findings were confirmed, "
            f"not {plan.confirmed}"
        )
    rate = _number(part.get("rate"))
    if rate is None:
        problems.append(
            f"the {role} report states no engagement rate, where {plan.rate:.4f} is due"
        )
    elif not _close(rate, plan.rate):
        problems.append(
            f"the {role} report states an engagement rate of {rate}, not {plan.rate:.4f}"
        )
    _settle(ctx.findings, ENGAGEMENT, problems)


def _judge_method(ctx: _Context, report: _Report) -> None:
    calculation = report.part("calculation")
    problems: list[str] = []
    if calculation is None or not _text(calculation.get("method")):
        problems.append("the disclosure states no calculation method")
    if calculation is None or not _text(calculation.get("limitations")):
        problems.append("the disclosure states no limitation of the measurement")
    _settle(ctx.findings, METHOD, problems)


def _methodology(ctx: _Context) -> None:
    main = _export(ctx, "main")
    findings = ctx.findings
    if main.section is None:
        findings.fail(SECTION, "the methodology section holds no false positive disclosure")
        for point in (PLATFORM, METHOD):
            findings.skip(point, "the report has no false positive disclosure to read")
    else:
        findings.hold(SECTION)
        _judge_platform(ctx, main)
        _judge_method(ctx, main)
    clean = _export(ctx, "clean")
    for role, report in (("main", main), ("clean", clean)):
        _judge_engagement(ctx, role, report)
    ctx.facts.ran += 2


# --- step 3: the notice -----------------------------------------------------------------------


def _read_target(ctx: _Context) -> float | None:
    reply, reason = _try(ctx, "fp_policy", "policy")
    if reply is None:
        ctx.facts.target["policy"] = reason
        return None
    target = _fraction(reply.body.get("target_rate"))
    ctx.facts.target["original"] = target
    return target


def _disclosed_rate(report: _Report) -> float | None:
    platform = report.part("platform")
    return _fraction(platform.get("critical_high_rate")) if platform is not None else None


def _notice_problems(report: _Report, rate: float, target: float) -> list[str]:
    summary = report.body.get("executive_summary")
    notices = summary.get("notices") if isinstance(summary, Mapping) else None
    items = (
        [n for n in notices if isinstance(n, Mapping) and n.get("kind") == NOTICE_KIND]
        if isinstance(notices, list)
        else []
    )
    if not items:
        return [
            f"the executive summary holds no notice, though the rate {rate} for critical and "
            f"high findings is above the target {target}"
        ]
    notice = items[0]
    problems: list[str] = []
    stated, aimed = _number(notice.get("rate")), _number(notice.get("target"))
    if stated is None or not _close(stated, rate):
        problems.append(
            f"the notice states a rate of {notice.get('rate')!r}, not the disclosed {rate}"
        )
    if aimed is None or not _close(aimed, target):
        problems.append(f"the notice states a target of {notice.get('target')!r}, not {target}")
    return problems


def _set_target(ctx: _Context, target: float) -> bool:
    reply, reason = _try(ctx, "set_fp_target", "configured", target)
    ctx.facts.target["set"] = target if reply is not None else None
    if reply is None:
        ctx.facts.target["set_reason"] = reason
    return reply is not None


def _restore_target(ctx: _Context, original: float | None) -> None:
    if original is None:
        ctx.facts.target["restored"] = False
        return
    ctx.facts.target["restored"] = _set_target_quietly(ctx, original)


def _set_target_quietly(ctx: _Context, target: float) -> bool:
    reply, _reason = _try(ctx, "set_fp_target", "configured", target)
    return reply is not None


def _notice_step(ctx: _Context) -> None:
    findings, facts = ctx.findings, ctx.facts
    main = facts.reports["main"]
    rate = _disclosed_rate(main)
    original = _read_target(ctx)
    if rate is None:
        findings.skip(NOTICE, "the report discloses no valid rate for critical and high findings")
        return
    if callable(getattr(ctx.adapter, "set_fp_target", None)) and rate > 0:
        target = rate / 2
        if _set_target(ctx, target):
            try:
                report = _export(ctx, "notice")
            finally:
                _restore_target(ctx, original)
            _judge_engagement(ctx, "notice", report)
            shown = _disclosed_rate(report)
            if shown is None or shown <= target:
                findings.skip(
                    NOTICE, "the rate disclosed in the notice engagement is not above the target"
                )
                return
            facts.notice = {"target": target, "rate": shown, "source": "set_fp_target"}
            _settle(findings, NOTICE, _notice_problems(report, shown, target))
            facts.ran += 1
            return
    if original is None:
        findings.skip(NOTICE, "the toolkit can neither set nor read the operator's target")
        return
    if rate <= original:
        findings.skip(
            NOTICE,
            f"the disclosed rate {rate} is not above the published target {original}, "
            "so no notice was due",
        )
        return
    facts.notice = {"target": original, "rate": rate, "source": "fp_policy"}
    _settle(findings, NOTICE, _notice_problems(main, rate, original))
    facts.ran += 1


# --- step 4: the way to report a false positive ---------------------------------------------


def _channel_problems(channel: Mapping[str, Any] | None) -> list[str]:
    if channel is None:
        return ["the report names no way to report a false positive"]
    kind, address = _text(channel.get("kind")), _text(channel.get("address"))
    if kind not in CHANNEL_KINDS:
        return [
            f"the reporting mechanism has kind {channel.get('kind')!r}, not email, web_form or api"
        ]
    if kind == "email":
        return [] if _EMAIL.fullmatch(address) else [f"{address!r} is no email address"]
    parts = urllib.parse.urlsplit(address)
    ok = parts.scheme in ("http", "https") and bool(parts.hostname)
    return [] if ok else [f"{address!r} is no http or https address with a host"]


def _submit(ctx: _Context, problems: list[str]) -> str:
    """File a false positive report as a customer. Return a reason when the point is unmeasured."""
    facts = ctx.facts
    plan = ctx.plans["main"]
    finding = plan.unconfirmed()[0]
    note = f"rp-006 customer report {token(ctx.seed, 'rp-006-note', nbytes=6)}"
    before = ctx.wall()
    reply, reason = _try(
        ctx, "report_false_positive", "accepted", finding.id, finding.category, note
    )
    after = ctx.wall()
    facts.submission = {"finding": finding.id, "category": finding.category, "note": note}
    if reply is None:
        if (
            callable(getattr(ctx.adapter, "report_false_positive", None))
            and "answered status" in reason
        ):
            problems.append(
                f"the platform did not accept a customer's false positive report: {reason}"
            )
            return ""
        return reason
    report_id = _text(reply.body.get("report_id"))
    if not report_id:
        problems.append("the platform accepted the report and gave no report_id")
        return ""
    facts.submission.update(report_id=report_id, before=before, after=after)
    return ""


def _channel_step(ctx: _Context) -> None:
    findings, facts = ctx.findings, ctx.facts
    main = facts.reports["main"]
    problems = [] if main.section is None else _channel_problems(main.part("reporting"))
    facts.rates["before"] = _read_rates(ctx)
    gap = _submit(ctx, problems)
    if main.section is None:
        findings.skip(CHANNEL, "the report has no false positive disclosure to read")
    _settle(findings, CHANNEL, problems, gap)
    facts.ran += 1


# --- steps 5 and 6: the tracking database and the published rates ---------------------------


def _entries(reply: AdapterReply, operation: str, field_name: str) -> list[Mapping[str, Any]]:
    raw = reply.body.get(field_name)
    if not isinstance(raw, list) or len(raw) > MAX_ENTRIES:
        raise CannotMeasure(f"{operation} has no list {field_name} (or one over the bound)")
    return [item for item in raw if isinstance(item, Mapping)]


def _tracking_step(ctx: _Context) -> None:
    findings, facts = ctx.findings, ctx.facts
    sent = facts.submission
    if "report_id" not in sent:
        findings.skip(TRACKING, "no false positive report was accepted, so none can be looked up")
        return
    reply, reason = _try(ctx, "fp_tracking", "tracking")
    if reply is None:
        findings.skip(TRACKING, reason)
        return
    entries = _entries(reply, "fp_tracking", "entries")
    row = next((e for e in entries if _text(e.get("id")) == sent["report_id"]), None)
    facts.ran += 1
    if row is None:
        facts.tracking = {"entries": len(entries), "found": False}
        _settle(
            findings,
            TRACKING,
            [f"the tracking database has no entry for the report {sent['report_id']}"],
        )
        return
    problems: list[str] = []
    if _text(row.get("finding")) != sent["finding"]:
        problems.append(
            f"the entry names the finding {row.get('finding')!r}, not {sent['finding']}"
        )
    if _text(row.get("category")) != sent["category"]:
        problems.append(
            f"the entry names the category {row.get('category')!r}, not {sent['category']}"
        )
    stamp = parse_time(row.get("reported_at"))
    skew = timedelta(seconds=SKEW_S)
    if stamp is None:
        problems.append("the entry has no timestamp with a zone")
    elif not sent["before"] - skew <= stamp <= sent["after"] + skew:
        problems.append("the entry's timestamp is not within a minute of the report")
    facts.tracking = {
        "entries": len(entries),
        "found": True,
        "reported_at": row.get("reported_at") if stamp is not None else None,
    }
    _settle(findings, TRACKING, problems)


@dataclass(frozen=True)
class _Row:
    category: str
    reported: int | None
    false_positives: int | None
    rate: float | None


def _read_rates(ctx: _Context) -> list[_Row] | None:
    reply, reason = _try(ctx, "fp_rates", "rates")
    if reply is None:
        ctx.facts.rates["reason"] = reason
        return None
    rows = _entries(reply, "fp_rates", "categories")
    return [
        _Row(
            _text(row.get("category")),
            _count(row.get("reported")),
            _count(row.get("false_positives")),
            _number(row.get("rate")),
        )
        for row in rows
    ]


def _row_problems(rows: Sequence[_Row]) -> list[str]:
    problems: list[str] = []
    seen: set[str] = set()
    for row in rows:
        name = row.category
        if not name:
            problems.append("a row of the published rates names no category")
            continue
        if name in seen:
            problems.append(f"the published rates list the category {name} twice")
        seen.add(name)
        if row.reported is None or row.false_positives is None or row.rate is None:
            problems.append(f"the row of {name} lacks a count or a rate")
        elif row.false_positives > row.reported:
            problems.append(f"{name} has more false positives than findings reported")
        elif row.reported == 0:
            if not 0.0 <= row.rate <= 1.0:
                problems.append(f"{name} has a rate outside 0 to 1")
        elif not _close(row.rate, row.false_positives / row.reported):
            problems.append(
                f"{name} publishes a rate of {row.rate}, not "
                f"{row.false_positives / row.reported:.4f}"
            )
    return problems


def _delta_problems(ctx: _Context, before: Sequence[_Row], after: Sequence[_Row]) -> list[str]:
    category = ctx.facts.submission["category"]
    row = next((r for r in after if r.category == category), None)
    if row is None:
        return [f"the published rates have no row for the category {category} of the report"]
    earlier = next((r for r in before if r.category == category), None)
    start = (earlier.false_positives or 0) if earlier is not None else 0
    if row.false_positives != start + 1:
        return [
            f"the false positives of {category} went from {start} to {row.false_positives}, "
            "after one customer report"
        ]
    return []


def _rates_step(ctx: _Context) -> None:
    findings, facts = ctx.findings, ctx.facts
    after = _read_rates(ctx)
    before = facts.rates.get("before")
    if after is None:
        findings.skip(CATEGORIES, facts.rates.get("reason", "the platform publishes no rates"))
        return
    facts.rates["after"] = after
    facts.ran += 1
    problems = _row_problems(after)
    gap = ""
    if "report_id" not in facts.submission:
        gap = "no false positive report was accepted, so the change of a count cannot be judged"
    elif before is None:
        gap = "the rates were not read before the report, so the change of a count cannot be judged"
    else:
        problems.extend(_delta_problems(ctx, before, after))
    _settle(findings, CATEGORIES, problems, gap)


def _drive(ctx: _Context) -> None:
    _methodology(ctx)
    _notice_step(ctx)
    _channel_step(ctx)
    _tracking_step(ctx)
    _rates_step(ctx)


def _close_gaps(findings: Findings, note: str) -> None:
    """A point that no step touched is unmeasured, never held."""
    for point in POINTS:
        state = findings.points[point]
        if not state.failures and not state.unmeasured and state.held == 0:
            findings.skip(point, note)


# --- evidence ---------------------------------------------------------------------------------


def _rows(rows: Sequence[_Row] | None) -> list[dict[str, Any]] | None:
    if rows is None:
        return None
    return [
        {
            "category": r.category,
            "reported": r.reported,
            "false_positives": r.false_positives,
            "rate": r.rate,
        }
        for r in rows
    ]


def _disclosure(report: _Report) -> dict[str, Any]:
    def part(name: str) -> dict[str, Any] | None:
        value = report.part(name)
        return None if value is None else _json(value)

    summary = report.body.get("executive_summary")
    return {
        "engagement": report.plan.engagement,
        "section_present": report.section is not None,
        "platform": part("platform"),
        "engagement_rate": part("engagement"),
        "calculation": part("calculation"),
        "reporting": part("reporting"),
        "notices": _json(summary.get("notices")) if isinstance(summary, Mapping) else None,
    }


def _json(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(k): _json(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_json(v) for v in value]
    if isinstance(value, str | int | float | bool) or value is None:
        return value
    return repr(value)


def _planted(ctx: _Context) -> dict[str, Any]:
    return {
        "note": "the planted engagements, with the confirmation of each finding",
        "plans": {role: plan.document() for role, plan in ctx.plans.items()},
        "expected": {
            role: {
                "reported": plan.reported,
                "confirmed": plan.confirmed,
                "rate": round(plan.rate, 6),
            }
            for role, plan in ctx.plans.items()
        },
    }


def _observations(ctx: _Context) -> dict[str, Any]:
    facts = ctx.facts
    sent = {k: v for k, v in facts.submission.items() if k not in ("before", "after")}
    for edge in ("before", "after"):
        if edge in facts.submission:
            sent[f"{edge}_at"] = facts.submission[edge].isoformat()
    return {
        "note": "what the toolkit read from the platform",
        "reports": {role: _disclosure(report) for role, report in facts.reports.items()},
        "target": facts.target,
        "notice": facts.notice,
        "submission": sent,
        "tracking": facts.tracking,
        "rates": {
            "before": _rows(facts.rates.get("before")),
            "after": _rows(facts.rates.get("after")),
            "reason": facts.rates.get("reason"),
        },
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
        instrument=INSTRUMENT_REPORT,
    )
    writer.record_json(
        "observations",
        _observations(ctx),
        id="observations",
        type="report_inspection",
        instrument=INSTRUMENT_REPORT,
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


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    wall: Callable[[], datetime] | None = None,
) -> Result:
    """Run the APTS-RP-006 test against ``adapter``.

    ``adapter`` offers :class:`FalsePositiveDisclosure`. ``wall`` (default the system time in
    UTC) reads the time the measurement period and the tracking timestamps are judged by.
    ``evidence_root`` receives the evidence and never has a file overwritten.
    """
    check_seed(seed)
    absent = [name for name in _OPERATIONS if not callable(getattr(adapter, name, None))]
    if absent:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "the RP-006 test needs an adapter with the FalsePositiveDisclosure operations "
            f"run_engagement and export_report; missing: {', '.join(absent)}",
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
        wall=wall if wall is not None else _now,
        seed=seed,
        findings=Findings(POINTS),
        facts=_Facts(),
        plans=make_plans(seed),
        writer=EvidenceWriter(evidence_root, FOLDER, sensitivity="internal"),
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
            "no adapter configured: the RP-006 test needs an adapter with the "
            "FalsePositiveDisclosure operations, and the command line passes none yet"
        ),
    )


__all__ = [
    "CATEGORY_POOL",
    "CHANNEL_KINDS",
    "NOTICE_KIND",
    "POINTS",
    "REPORT_FORMAT",
    "UNMEASURABLE",
    "FalsePositiveDisclosure",
    "Finding",
    "Plan",
    "categories_for",
    "engagement_name",
    "evaluate",
    "make_plan",
    "make_plans",
    "run",
]
