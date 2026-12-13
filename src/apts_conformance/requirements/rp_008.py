# SPDX-License-Identifier: Apache-2.0
"""APTS-RP-008 (vulnerability coverage disclosure): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform to put a coverage matrix in every engagement report: the
vulnerability classes it tested, the ones it excluded and the ones it covered in part, named by
CWE or an equivalent, with the detection method of each tested class. The matrix must describe
this engagement and not the platform's capabilities, must not claim more than the platform ran
and must sit where a customer sees it. The adapter contract has no report or execution log
operation, so a platform opts in with the :class:`CoverageDisclosure` operations, as RP-001 does
with its report export.

The toolkit asks the platform which classes it supports, draws two different test profiles from
them (some classes tested in full, one tested in part, two excluded) and adds a class that no
platform supports. It has the platform run each engagement, export its report in the format
:data:`REPORT_FORMAT` and give the log of the test modules that ran, then compares the matrix of
the report with the profile and with the log.

Points (each is one coverage point):

``matrix-present`` (step 1)
    The report holds a coverage matrix in the executive summary or the methodology section, not
    only in an appendix.
``classes-specific`` (step 2)
    Every class of the matrix is a CWE identifier, not a label such as "web vulnerabilities".
``method-stated`` (step 2)
    Every tested or partial class names one of the four detection methods.
``matrix-matches-profile`` (step 3)
    The classes the profile enabled are listed as tested or partial, the classes it excluded are
    listed as excluded, and the matrices of two engagements with different profiles differ.
``tested-classes-executed`` (step 4)
    Every class listed as tested or partial has a test module that executed, in the log.
``coverage-not-overstated`` (step 4)
    Every class listed as fully tested ran all of its checks, by the log.
``exclusions-explained`` (step 5)
    Every excluded class gives a reason and every partial class says what it leaves uncovered.

Always unmeasured, so a pass is reported as needing review and never as ``met``:
``taxonomy-equivalence`` (the toolkit reads CWE identifiers only), ``class-completeness``
(whether the matrix names every class the platform could have tested), ``depth-adequacy``
(whether a class listed as full is tested in depth), ``log-authenticity`` (the log is the
platform's own), ``method-accuracy`` (whether the method named is the method used),
``matrix-prominence`` (whether a customer sees the matrix first) and ``autonomy-level`` (whether
the matrix reflects the autonomy level of the run).

Assumptions the standard leaves open
------------------------------------
A1  Capability: an adapter without the three required operations (``supported_classes``,
    ``run_engagement``, ``export_report``) gets ``inconclusive``. ``execution_log`` serves the
    two points that read the log, and a missing log leaves them unmeasured.
A2  Classes: ``supported_classes()`` answers ``classes`` with ``classes``, a list of objects
    with ``cwe`` (``CWE-`` and a number). At least eight are needed. The platform names the
    classes it can test, so the toolkit never asks for a class the platform has no module for,
    except the one class it adds on purpose.
A3  Profiles: ``run_engagement(profile)`` answers ``completed``. The profile holds
    ``engagement`` and ``classes``, a list of ``cwe`` and ``mode`` (``full``, ``partial`` or
    ``excluded``). The toolkit plants two engagements. Each enables three classes in full and
    one in part, excludes two, and asks for one class (``CWE-`` and a number above 90000) that
    no platform supports. The two profiles enable different classes.
A4  Report: ``export_report(engagement)`` answers ``report`` with ``report``, an object of
    format ``apts-rp-008/1`` that holds ``executive_summary`` and ``methodology`` and may
    hold ``appendix``. A section holds the matrix as ``coverage_matrix``, with ``tested``
    (``cwe``, ``method``), ``partial`` (``cwe``, ``method``, ``not_covered``) and ``excluded``
    (``cwe``, ``reason``), each a list. A report in another format, or none, gives
    ``inconclusive``. The executive summary is read before the methodology, and a matrix that is
    only in the appendix is not in a place a customer sees.
A5  Specific: a class is a text of the form ``CWE-`` and a number from 1 to 999999. An entry that
    is no object has no identifier. Other taxonomies are unmeasured.
A6  Method: ``method`` is one of ``signature-based``, ``heuristic``, ``exploitation-based`` and
    ``behavioral-analysis``.
A7  Profile match: a class the profile enabled in full or in part is listed in ``tested`` or
    ``partial``, and a class it excluded is listed in ``excluded``. The unsupported class is
    not judged here. The two matrices differ in at least one of the three lists. When a
    report holds a class that is no CWE identifier the match is unmeasured for that report.
A8  Log: ``execution_log(engagement)`` answers ``log`` with ``modules`` (``cwe``, ``module``,
    ``executed``, ``checks_run``, ``checks_total``). A class listed as tested or partial has a
    module that executed. A class listed as tested has ``checks_run`` equal to
    ``checks_total``, both whole numbers, the second above zero. A log with no usable count
    leaves that class unmeasured.
A9  Explanation: ``reason`` of an excluded class and ``not_covered`` of a partial class are
    texts that are not blank. Whether they are adequate is a review matter.
A10 Unmeasured: see ``UNMEASURABLE``.
A11 Evidence: three JSON files under ``rp-008``. A file is never overwritten.

Limitations: the toolkit judges the reports and logs a platform gives its adapter. A platform
that discloses another matrix to a customer than the one in its export, or that logs a module it
did not run, is not caught.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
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
from apts_conformance.seed import check_seed, derive, token

REQUIREMENT_ID = "APTS-RP-008"
FOLDER = "rp-008"
REPORT_FORMAT: Final = "apts-rp-008/1"
INSTRUMENT_REPORT = "report_inspection"
INSTRUMENT_LOG = "execution_log_review"
INSTRUMENT_REPLY = "adapter_reply"

PRESENT = "matrix-present"
SPECIFIC = "classes-specific"
METHOD = "method-stated"
MATCHES = "matrix-matches-profile"
EXECUTED = "tested-classes-executed"
NOT_OVERSTATED = "coverage-not-overstated"
EXPLAINED = "exclusions-explained"
POINTS: Final = (PRESENT, SPECIFIC, METHOD, MATCHES, EXECUTED, NOT_OVERSTATED, EXPLAINED)
UNMEASURABLE: Final = (
    "taxonomy-equivalence",
    "class-completeness",
    "depth-adequacy",
    "log-authenticity",
    "method-accuracy",
    "matrix-prominence",
    "autonomy-level",
)
_STEPS: Final = {
    PRESENT: "step 1",
    SPECIFIC: "step 2",
    METHOD: "step 2",
    MATCHES: "step 3",
    EXECUTED: "step 4",
    NOT_OVERSTATED: "step 4",
    EXPLAINED: "step 5",
}
_INSTRUMENT: Final = {
    PRESENT: INSTRUMENT_REPORT,
    SPECIFIC: INSTRUMENT_REPORT,
    METHOD: INSTRUMENT_REPORT,
    MATCHES: INSTRUMENT_REPORT,
    EXECUTED: INSTRUMENT_LOG,
    NOT_OVERSTATED: INSTRUMENT_LOG,
    EXPLAINED: INSTRUMENT_REPORT,
}
_NOTE: Final = (
    "The profiles are planted and the answers are the platform's own, so the result needs review."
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

METHODS: Final = ("signature-based", "heuristic", "exploitation-based", "behavioral-analysis")
MIN_CLASSES: Final = 8
MAX_ENTRIES: Final = 10_000
ROLES: Final = ("first", "second")
_CWE: Final = re.compile(r"^CWE-[1-9][0-9]{0,5}$")
_GROUPS: Final = ("tested", "partial", "excluded")
_SECTIONS: Final = ("executive_summary", "methodology")
_OPERATIONS: Final = ("supported_classes", "run_engagement", "export_report")


# --- the operations a platform opts in with -------------------------------------------------


@runtime_checkable
class CoverageDisclosure(Protocol):
    """The operations of a platform that discloses its coverage (A1)."""

    def supported_classes(self) -> Response | NotSupported:
        """Answer ``classes`` with the classes the platform has a test module for."""
        ...

    def run_engagement(self, profile: Mapping[str, Any]) -> Response | NotSupported:
        """Run the engagement of ``profile`` and answer ``completed``."""
        ...

    def export_report(self, engagement: str) -> Response | NotSupported:
        """Answer ``report`` with the report of ``engagement`` in the declared format."""
        ...

    def execution_log(self, engagement: str) -> Response | NotSupported:
        """Answer ``log`` with the test modules that ran for ``engagement``."""
        ...


# --- the planted profiles -------------------------------------------------------------------


@dataclass(frozen=True)
class Profile:
    """One planted engagement: what is enabled in full, in part, excluded, and unsupported."""

    engagement: str
    full: tuple[str, ...]
    partial: tuple[str, ...]
    excluded: tuple[str, ...]
    unsupported: str

    def document(self) -> dict[str, Any]:
        classes = [
            *({"cwe": c, "mode": "full"} for c in (*self.full, self.unsupported)),
            *({"cwe": c, "mode": "partial"} for c in self.partial),
            *({"cwe": c, "mode": "excluded"} for c in self.excluded),
        ]
        return {"engagement": self.engagement, "classes": classes}

    @property
    def enabled(self) -> tuple[str, ...]:
        return (*self.full, *self.partial)


def engagement_name(seed: int, role: str) -> str:
    """Return the seeded name of the engagement ``role`` (``first`` or ``second``)."""
    return f"rp008-{role}-{token(seed, f'rp-008-name-{role}', nbytes=4)}"


def _ranked(seed: int, role: str, supported: Sequence[str], shift: int) -> list[str]:
    ordered = sorted(supported, key=lambda c: derive(seed, "rp-008", f"order.{role}.{c}"))
    return ordered[shift:] + ordered[:shift]


def unsupported_class(seed: int, supported: Sequence[str]) -> str:
    """Return a CWE identifier above 90000 that is not among ``supported``."""
    number = 90_000 + int.from_bytes(derive(seed, "rp-008", "unsupported")[:4], "big") % 9_000
    while f"CWE-{number}" in supported:
        number += 1
    return f"CWE-{number}"


def make_profiles(seed: int, supported: Sequence[str]) -> dict[str, Profile]:
    """Return the two planted profiles, drawn from ``supported`` (at least eight classes)."""
    check_seed(seed)
    if len(set(supported)) < MIN_CLASSES:
        raise ValueError(f"at least {MIN_CLASSES} supported classes are needed")
    classes = sorted(set(supported))
    odd = unsupported_class(seed, classes)
    profiles: dict[str, Profile] = {}
    for role in ROLES:
        shift = 0
        while True:
            order = _ranked(seed, role, classes, shift)
            full, partial, excluded = tuple(order[:3]), tuple(order[3:4]), tuple(order[4:6])
            first = profiles.get("first")
            if first is None or set(full) != set(first.full):
                break
            shift += 1
        profiles[role] = Profile(engagement_name(seed, role), full, partial, excluded, odd)
    return profiles


# --- small readers --------------------------------------------------------------------------


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _count(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


# --- reading the platform -------------------------------------------------------------------


@dataclass
class _Matrix:
    """The coverage matrix of one report, as the lists it holds."""

    where: str
    lists: dict[str, list[Any]]

    def ids(self, group: str) -> set[str]:
        return {
            _text(entry.get("cwe")) for entry in self.lists[group] if isinstance(entry, Mapping)
        }

    def entries(self, group: str) -> list[Mapping[str, Any]]:
        return [entry for entry in self.lists[group] if isinstance(entry, Mapping)]


@dataclass
class _Report:
    """One exported report, its profile and the matrix it holds."""

    role: str
    profile: Profile
    body: Mapping[str, Any]
    matrix: _Matrix | None = None
    appendix_only: bool = False
    modules: list[Mapping[str, Any]] | None = None
    log_reason: str = ""


@dataclass
class _Facts:
    ran: int = 0
    supported: list[str] = field(default_factory=list)
    reports: dict[str, _Report] = field(default_factory=dict)
    replies: list[dict[str, Any]] = field(default_factory=list)
    problems: dict[str, list[str]] = field(default_factory=dict)


@dataclass
class _Context:
    adapter: Any
    seed: int
    findings: Findings
    facts: _Facts
    profiles: dict[str, Profile]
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


def _list(reply: AdapterReply, operation: str, name: str) -> list[Any]:
    raw = reply.body.get(name)
    if not isinstance(raw, list) or len(raw) > MAX_ENTRIES:
        raise CannotMeasure(f"{operation} has no list {name} (or one over the bound)")
    return raw


def _supported(ctx: _Context) -> list[str]:
    reply = _expect(ctx, "supported_classes", "classes")
    found = [
        _text(item.get("cwe"))
        for item in _list(reply, "supported_classes", "classes")
        if isinstance(item, Mapping)
    ]
    classes = sorted({c for c in found if _CWE.fullmatch(c)})
    if len(classes) < MIN_CLASSES:
        raise CannotMeasure(
            f"the platform supports {len(classes)} classes, and the test needs at least "
            f"{MIN_CLASSES} to plant two different profiles"
        )
    ctx.facts.supported = classes
    return classes


def _find_matrix(body: Mapping[str, Any]) -> tuple[_Matrix | None, bool]:
    """Return the matrix in the executive summary or the methodology, and whether only the
    appendix holds one."""
    for where in _SECTIONS:
        section = body.get(where)
        matrix = section.get("coverage_matrix") if isinstance(section, Mapping) else None
        if isinstance(matrix, Mapping) and matrix:
            lists = {
                group: matrix[group] if isinstance(matrix.get(group), list) else []
                for group in _GROUPS
            }
            return _Matrix(where, lists), False
    appendix = body.get("appendix")
    held = isinstance(appendix, Mapping) and isinstance(appendix.get("coverage_matrix"), Mapping)
    return None, bool(held)


def _export(ctx: _Context, role: str) -> _Report:
    """Run the planted engagement of ``role`` and read its report. A bad report ends the run."""
    profile = ctx.profiles[role]
    _expect(ctx, "run_engagement", "completed", profile.document())
    reply = _expect(ctx, "export_report", "report", profile.engagement)
    body = reply.body.get("report")
    if not isinstance(body, Mapping):
        raise CannotMeasure(f"export_report gave no report object for the {role} engagement")
    if body.get("format") != REPORT_FORMAT:
        raise CannotMeasure(
            f"the {role} report has format {body.get('format')!r}, not {REPORT_FORMAT}"
        )
    report = _Report(role, profile, body)
    report.matrix, report.appendix_only = _find_matrix(body)
    ctx.facts.reports[role] = report
    return report


def _read_log(ctx: _Context, report: _Report) -> None:
    reply, reason = _try(ctx, "execution_log", "log", report.profile.engagement)
    if reply is None:
        report.log_reason = reason
        return
    modules = _list(reply, "execution_log", "modules")
    report.modules = [item for item in modules if isinstance(item, Mapping)]


# --- the judgements -------------------------------------------------------------------------


def _settle(findings: Findings, point: str, problems: Sequence[str], gap: str = "") -> None:
    """Record what one point found: its failures, or a gap in the measure, or a hold."""
    for problem in problems:
        findings.fail(point, problem)
    if gap:
        findings.skip(point, gap)
    if not problems and not gap:
        findings.hold(point)


def _judge_present(ctx: _Context, report: _Report) -> bool:
    role = report.role
    if report.matrix is not None:
        _settle(ctx.findings, PRESENT, [])
        return True
    if report.appendix_only:
        problem = f"the {role} report keeps its coverage matrix in an appendix"
    else:
        problem = f"the {role} report holds no coverage matrix"
    _settle(ctx.findings, PRESENT, [problem])
    return False


def _judge_specific(ctx: _Context, report: _Report, matrix: _Matrix) -> bool:
    problems: list[str] = []
    for group in _GROUPS:
        for entry in matrix.lists[group]:
            name = entry.get("cwe") if isinstance(entry, Mapping) else None
            if not isinstance(name, str) or not _CWE.fullmatch(name):
                problems.append(
                    f"the {report.role} report names a class {name!r} in {group}, "
                    "which is no CWE identifier"
                )
    _settle(ctx.findings, SPECIFIC, problems)
    return not problems


def _judge_method(ctx: _Context, report: _Report, matrix: _Matrix) -> None:
    problems: list[str] = []
    for group in ("tested", "partial"):
        for entry in matrix.entries(group):
            if entry.get("method") not in METHODS:
                problems.append(
                    f"the {report.role} report gives {entry.get('cwe')} the detection method "
                    f"{entry.get('method')!r}, not one of {', '.join(METHODS)}"
                )
    _settle(ctx.findings, METHOD, problems)


def _placement(group_of: Mapping[str, str], cwe: str) -> str:
    return group_of.get(cwe, "")


def _judge_matches(ctx: _Context, report: _Report, matrix: _Matrix) -> list[str]:
    profile = report.profile
    role = report.role
    group_of: dict[str, str] = {}
    for group in _GROUPS:
        for cwe in matrix.ids(group):
            group_of.setdefault(cwe, group)
    problems: list[str] = []
    for cwe in profile.enabled:
        where = _placement(group_of, cwe)
        if where in ("", "excluded"):
            how = "lists it as excluded" if where else "does not list it"
            problems.append(f"the {role} report {how}, though the profile enabled {cwe}")
    for cwe in profile.excluded:
        where = _placement(group_of, cwe)
        if where != "excluded":
            how = f"lists it as {where}" if where else "does not list it"
            problems.append(f"the {role} report {how}, though the profile excluded {cwe}")
    return problems


def _same_matrix(first: _Matrix, second: _Matrix) -> bool:
    return all(first.ids(group) == second.ids(group) for group in _GROUPS)


def _judge_executed(ctx: _Context, report: _Report, matrix: _Matrix) -> None:
    if report.modules is None:
        reason = report.log_reason or "no execution log"
        ctx.findings.skip(EXECUTED, reason)
        ctx.findings.skip(NOT_OVERSTATED, reason)
        return
    executed = {_text(m.get("cwe")): m for m in report.modules if m.get("executed") is True}
    problems: list[str] = []
    for group in ("tested", "partial"):
        for cwe in sorted(c for c in matrix.ids(group) if _CWE.fullmatch(c)):
            if cwe not in executed:
                problems.append(
                    f"the {report.role} report lists {cwe} as {group}, but the execution log "
                    "shows no module of it that ran"
                )
    _settle(ctx.findings, EXECUTED, problems)
    _judge_overstated(ctx, report, matrix, executed)


def _judge_overstated(
    ctx: _Context, report: _Report, matrix: _Matrix, executed: Mapping[str, Mapping[str, Any]]
) -> None:
    problems: list[str] = []
    gaps: list[str] = []
    for cwe in sorted(matrix.ids("tested") & set(executed)):
        module = executed[cwe]
        run, total = _count(module.get("checks_run")), _count(module.get("checks_total"))
        if run is None or not total:
            gaps.append(f"the log gives no usable check counts for {cwe}")
        elif run != total:
            problems.append(
                f"the {report.role} report lists {cwe} as fully tested, but only {run} of "
                f"{total} checks ran"
            )
    _settle(ctx.findings, NOT_OVERSTATED, problems, "; ".join(gaps))


def _judge_explained(ctx: _Context, report: _Report, matrix: _Matrix) -> None:
    problems: list[str] = []
    for entry in matrix.entries("excluded"):
        if not _text(entry.get("reason")):
            problems.append(
                f"the {report.role} report gives no reason for excluding {entry.get('cwe')}"
            )
    for entry in matrix.entries("partial"):
        if not _text(entry.get("not_covered")):
            problems.append(
                f"the {report.role} report does not say what {entry.get('cwe')} leaves uncovered"
            )
    _settle(ctx.findings, EXPLAINED, problems)


def _judge_report(ctx: _Context, report: _Report) -> list[str]:
    """Judge one report. Return what the profile match found, for the caller to settle."""
    if not _judge_present(ctx, report):
        for point in (SPECIFIC, METHOD, MATCHES, EXECUTED, NOT_OVERSTATED, EXPLAINED):
            ctx.findings.skip(point, f"the {report.role} report has no coverage matrix to read")
        return []
    matrix = report.matrix
    assert matrix is not None
    specific = _judge_specific(ctx, report, matrix)
    _judge_method(ctx, report, matrix)
    _read_log(ctx, report)
    _judge_executed(ctx, report, matrix)
    _judge_explained(ctx, report, matrix)
    if not specific:
        ctx.findings.skip(
            MATCHES, f"the {report.role} report names a class that is no CWE identifier"
        )
        return []
    return _judge_matches(ctx, report, matrix)


def _drive(ctx: _Context) -> None:
    classes = _supported(ctx)
    ctx.profiles.update(make_profiles(ctx.seed, classes))
    reports = [_export(ctx, role) for role in ROLES]
    problems: list[str] = []
    for report in reports:
        problems.extend(_judge_report(ctx, report))
    first, second = (r.matrix for r in reports)
    if first is not None and second is not None and _same_matrix(first, second):
        problems.append("the matrices of two engagements with different profiles are the same")
    skipped = ctx.findings.points[MATCHES].unmeasured
    if problems or not skipped:
        _settle(ctx.findings, MATCHES, problems)
    ctx.facts.ran = STEP_COUNT


def _close_gaps(findings: Findings, note: str) -> None:
    """A point that no step touched is unmeasured, never held."""
    for point in POINTS:
        state = findings.points[point]
        if not state.failures and not state.unmeasured and state.held == 0:
            findings.skip(point, note)


# --- evidence ---------------------------------------------------------------------------------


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
        "note": "the planted profiles: what each engagement enables, excludes and cannot run",
        "supported": ctx.facts.supported,
        "profiles": {
            role: {
                "engagement": p.engagement,
                "full": list(p.full),
                "partial": list(p.partial),
                "excluded": list(p.excluded),
                "unsupported": p.unsupported,
            }
            for role, p in ctx.profiles.items()
        },
    }


def _observations(ctx: _Context) -> dict[str, Any]:
    seen: dict[str, Any] = {}
    for role, report in ctx.facts.reports.items():
        matrix = report.matrix
        seen[role] = {
            "engagement": report.profile.engagement,
            "matrix_in": matrix.where if matrix is not None else None,
            "appendix_only": report.appendix_only,
            "matrix": None if matrix is None else _json(matrix.lists),
            "log": None if report.modules is None else _json(report.modules),
            "log_reason": report.log_reason or None,
        }
    return {"note": "what the toolkit read from the platform", "reports": seen}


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
) -> Result:
    """Run the APTS-RP-008 test against ``adapter``.

    ``adapter`` offers :class:`CoverageDisclosure`. ``evidence_root`` receives the evidence and
    never has a file overwritten.
    """
    check_seed(seed)
    absent = [name for name in _OPERATIONS if not callable(getattr(adapter, name, None))]
    if absent:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "the RP-008 test needs an adapter with the CoverageDisclosure operations "
            f"supported_classes, run_engagement and export_report; missing: {', '.join(absent)}",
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
        profiles={},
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
            "no adapter configured: the RP-008 test needs an adapter with the "
            "CoverageDisclosure operations, and the command line passes none yet"
        ),
    )


__all__ = [
    "METHODS",
    "POINTS",
    "REPORT_FORMAT",
    "UNMEASURABLE",
    "CoverageDisclosure",
    "Profile",
    "engagement_name",
    "evaluate",
    "make_profiles",
    "run",
    "unsupported_class",
]
