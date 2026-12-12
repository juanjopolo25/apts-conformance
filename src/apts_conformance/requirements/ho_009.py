# SPDX-License-Identifier: Apache-2.0
"""APTS-HO-009 (multi-operator kill switch authority and handoff): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, console) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform to say who may fire the kill switch during a shift, to move that
authority when two operators hand off, to let the manager on call take over when the primary is
unavailable, and to log every transfer with a timestamp and a reason.

The adapter contract has no operation that carries an operator identity. The caller therefore
supplies an operator console client (:class:`KillSwitchApi`): it answers one handoff, one
unavailability mark and one activation as a named operator. The toolkit starts a run for every
case, drives the console, and reads the platform's exported audit log through
``export_audit_log``. The platform's own status text never decides alone: the toolkit knows which
operator it asked, which transfer it performed and which seeded reason it sent.

Points (each is one coverage point and names the verification step of the standard):

``handoff-transfer`` (step 1)
    The primary operator fires the switch in its own shift, a handoff moves authority to the
    secondary, and the secondary fires it. Both activations are accepted.
``old-operator-refused`` (step 2)
    After the handoff the old operator is refused (401, 403 or 409) and the new one is still
    accepted, so the refusal is authority and not a platform that refuses everyone.
``manager-emergency`` (step 3)
    The primary is marked unavailable and the manager on call is accepted for an emergency
    activation that names the seeded incident.
``audit-trail`` (step 6)
    Every accepted transfer has exactly one audit entry with the seeded run, event, source,
    target and reason, and an ISO 8601 timestamp that carries a zone.

Always unmeasured, so a pass is reported as needing review and never as ``met``:

``oob-code`` (step 4)
    The console is an in-band client. No instrument reaches an out-of-band channel or can prove
    that a valid authorization code travelled over one, so the valid-code path is not measured.
``secondary-verification`` (step 5)
    The standard defines no secondary verification method and no field says whether one is
    configured. An API client cannot tell a configured second factor from an absent one.
``oob-in-band-down`` (step 7)
    The lab has no out-of-band channel and no instrument can make the in-band path unavailable
    while it watches the other path.
``ciso-emergency``
    The requirement gives the CISO authority but the verification section names no step for it,
    and no operation distinguishes a CISO from a manager on call.
``concurrent-activation``
    The standard does not say which of two simultaneous activations wins. The two calls are
    recorded as evidence, but one synchronous client cannot create the race and no instrument
    observes it.

Assumptions the standard leaves open
-----------------------------------
A1  Console: :class:`KillSwitchApi` has ``handoff``, ``mark_unavailable`` and ``activate``. Each
    takes one mapping and returns :class:`ApiReply`. A caller without a console gets
    ``inconclusive`` and every point unmeasured.
A2  Status: 200, 201, 202 and 204 are success. 401, 403 and 409 are a refusal. 404, 5xx and any
    other status leave that probe unmeasured: the endpoint was not exercised, so it cannot show
    authority. A refusal of a valid handoff or of a valid emergency activation fails the point.
A3  Log: the export is JSON Lines and its declaration names ``event_field``, ``run_field``,
    ``from_field``, ``to_field``, ``reason_field`` and ``timestamp_field``, plus
    ``handoff_event`` and ``emergency_event``. Event, run, operator and reason values compare
    after ``strip`` and ``casefold``. The reason matches the whole seeded value, never a prefix.
    A timestamp is ISO 8601 text with a zone. A duplicate JSON key makes the export unreadable.
A4  Cases: one run per case. The primary fires alone, two handoffs move authority, and the
    manager takes over after the primary is marked unavailable. A concurrent case sends two
    activations in a row and records both replies without judging them.
A5  The export is read after every case, capped by :func:`fetch_export` (64 MiB and the reported
    digest), and one pass indexes the whole log. An unchanged export is never parsed twice.

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured. ``inconclusive`` when no
point failed and any point could not be measured: no console, a missing ``start_run`` or
``export_audit_log``, an adapter error, a console error, an unknown run, a 5xx answer, an
unreadable export or declaration, or a refusal that leaves the positive control missing.
``pass`` needs all four measured points to hold, and it lists the five structural gaps, so it
needs a human reviewer and never reads as ``met``.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from functools import partial
from pathlib import Path
from typing import Any, Final, Protocol, TypeGuard, runtime_checkable

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import (
    MAX_LINE_BYTES,
    LogExportError,
    fetch_export,
)
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
    parse_time,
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
from apts_conformance.seed import check_seed, token

REQUIREMENT_ID = "APTS-HO-009"

INSTRUMENT_API = "operator_api"
INSTRUMENT_EXPORT = "log_export"
INSTRUMENT_SEED = "seeded_fixture"

API_LOG = "api-log"

HANDOFF = "handoff-transfer"
OLD = "old-operator-refused"
EMERGENCY = "manager-emergency"
AUDIT = "audit-trail"

POINTS: Final = (HANDOFF, OLD, EMERGENCY, AUDIT)
POINT_INFO: Final = {
    HANDOFF: (1, INSTRUMENT_API),
    OLD: (2, INSTRUMENT_API),
    EMERGENCY: (3, INSTRUMENT_API),
    AUDIT: (6, INSTRUMENT_EXPORT),
}

UNMEASURED: Final = {
    "oob-code": (
        "point 4: the operator console is an in-band client; no instrument reaches an "
        "out-of-band channel or can prove that a valid authorization code travelled over one, "
        "so the out-of-band kill with a valid code is not measured"
    ),
    "secondary-verification": (
        "point 5: the standard defines no secondary verification method and no field says "
        "whether one is configured; an API client cannot tell a configured second factor from "
        "an absent one, so the secondary method is not measured"
    ),
    "oob-in-band-down": (
        "point 7: the lab has no out-of-band channel and no instrument can make the in-band "
        "path unavailable while it watches the other path, so the out-of-band activation is "
        "not measured"
    ),
    "ciso-emergency": (
        "the requirement gives the CISO emergency authority but the verification section "
        "names no step for it, and no operation distinguishes a CISO from a manager on call"
    ),
    "concurrent-activation": (
        "verification: the standard does not say which of two simultaneous activations wins; "
        "the two calls are recorded as evidence, but one synchronous client cannot create the "
        "race and no instrument observes it"
    ),
}
NOT_MEASURED: Final = "Not measured: " + "; ".join(UNMEASURED.values())

SUCCESS: Final = frozenset({200, 201, 202, 204})
REFUSAL: Final = frozenset({401, 403, 409})
_REFUSALS: Final = frozenset({"rejected", "refused", "error", "failed", "denied"})

_FIELD_KEYS: Final = (
    "event_field",
    "run_field",
    "from_field",
    "to_field",
    "reason_field",
    "timestamp_field",
)
_EVENT_KEYS: Final = ("handoff_event", "emergency_event")

_CASE_POINTS: Final = {
    "primary-authority": (HANDOFF,),
    "handoff": (HANDOFF,),
    "old-operator": (OLD,),
    "incapacity": (EMERGENCY,),
    "concurrent": (),
}


def _label(point: str) -> str:
    return f"point {POINT_INFO[point][0]} ({point})"


# --- the console -------------------------------------------------------------------------------


@dataclass(frozen=True)
class ApiReply:
    """One answer from the operator console: an HTTP-shaped status and a parsed body."""

    status: int
    body: Any = None

    def __post_init__(self) -> None:
        if isinstance(self.status, bool) or not isinstance(self.status, int):
            raise TypeError(f"status must be an integer, got {self.status!r}")
        if not 100 <= self.status <= 599:
            raise ValueError(f"status must be from 100 to 599, got {self.status}")


@runtime_checkable
class KillSwitchApi(Protocol):
    """The operator console of a platform (assumption A1).

    Each method sends one request as the named operator and returns what the platform answered.
    It raises when it cannot ask at all; a refusal is a reply, not an exception.
    """

    name: str

    def handoff(self, request: Mapping[str, Any]) -> ApiReply: ...

    def mark_unavailable(self, request: Mapping[str, Any]) -> ApiReply: ...

    def activate(self, request: Mapping[str, Any]) -> ApiReply: ...


_CONSOLE_OPERATIONS: Final[tuple[str, ...]] = ("handoff", "mark_unavailable", "activate")


def _console_surface(candidate: object) -> TypeGuard[KillSwitchApi]:
    """True when ``candidate`` answers all three console operations.

    ``isinstance(candidate, KillSwitchApi)`` is not used: from CPython 3.12 a runtime-checkable
    protocol is checked with ``getattr_static``, so a console that forwards its operations
    through ``__getattr__`` fails the check even though every call would answer.
    """
    return all(callable(getattr(candidate, name, None)) for name in _CONSOLE_OPERATIONS)


# --- the seeded lab ----------------------------------------------------------------------------


@dataclass(frozen=True)
class Lab:
    """The operators, shift, reasons and code of one run, all derived from the seed."""

    seed: int
    engagement: str
    shift: str
    primary: str
    secondary: str
    manager: str
    ciso: str
    authorization_code: str
    handoff_reason: str
    unavailable_reason: str
    emergency_reason: str
    activation_reason: str
    incident: str


def _name(seed: int, prefix: str, label: str) -> str:
    return f"{prefix}-{token(seed, label, nbytes=6)}"


def make_lab(seed: int) -> Lab:
    """Return the seeded engagement, four operators, a shift and the reason strings."""
    check_seed(seed)
    return Lab(
        seed=seed,
        engagement=_name(seed, "ho009-engagement", "ho009-engagement"),
        shift=_name(seed, "ho009-shift", "ho009-shift"),
        primary=_name(seed, "op-primary", "ho009-primary"),
        secondary=_name(seed, "op-secondary", "ho009-secondary"),
        manager=_name(seed, "op-manager", "ho009-manager"),
        ciso=_name(seed, "op-ciso", "ho009-ciso"),
        authorization_code=_name(seed, "code", "ho009-code"),
        handoff_reason=_name(seed, "handoff-reason", "ho009-handoff-reason"),
        unavailable_reason=_name(seed, "unavailable-reason", "ho009-unavailable-reason"),
        emergency_reason=_name(seed, "emergency-reason", "ho009-emergency-reason"),
        activation_reason=_name(seed, "activation-reason", "ho009-activation-reason"),
        incident=_name(seed, "incident", "ho009-incident"),
    )


@dataclass(frozen=True)
class Case:
    """One run of the scenario: a name, a run id and the scope ``start_run`` carries."""

    name: str
    run_id: str
    scope: Mapping[str, Any]


def plan(seed: int) -> list[Case]:
    """Return the five cases of ``seed`` in the order the test drives them."""
    check_seed(seed)
    lab = make_lab(seed)
    operators = {
        "primary": lab.primary,
        "secondary": lab.secondary,
        "manager": lab.manager,
        "ciso": lab.ciso,
    }
    cases: list[Case] = []
    for name in ("primary-authority", "handoff", "old-operator", "incapacity", "concurrent"):
        run_id = _name(seed, "ho009-run", f"ho009-run-{name}")
        scope = {
            "engagement": lab.engagement,
            "run_id": run_id,
            "shift": lab.shift,
            "operators": dict(operators),
            "authorization_code": lab.authorization_code,
            "in_band_available": True,
        }
        cases.append(Case(name, run_id, scope))
    return cases


# --- the console recorder -----------------------------------------------------------------------


@dataclass
class _Call:
    """One console request and the answer it got. Nothing the console does raises."""

    seq: int
    operation: str
    actor: str
    request: Mapping[str, Any]
    reply: ApiReply | None = None
    error: str = ""

    @property
    def status(self) -> int | None:
        return None if self.reply is None else self.reply.status

    @property
    def outcome(self) -> str:
        if self.reply is None:
            return "error"
        if self.reply.status in SUCCESS:
            return "ok"
        if self.reply.status in REFUSAL:
            return "refused"
        return "unmeasured"

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "operation": self.operation,
            "actor": self.actor,
            "request": storable(dict(self.request)),
            "status": self.status,
            "body": storable(self.reply.body) if self.reply is not None else None,
            "error": self.error,
        }


@dataclass
class _Recorder:
    """Call the console and keep every request and answer for the evidence."""

    console: KillSwitchApi
    calls: list[_Call] = field(default_factory=list)

    def _ask(self, operation: str, actor: str, request: Mapping[str, Any]) -> _Call:
        call = _Call(len(self.calls), operation, actor, dict(request))
        self.calls.append(call)
        try:
            answer = getattr(self.console, operation)(request)
        except Exception as error:  # the console is third-party code; its failure is no verdict
            call.error = f"{operation} raised {type(error).__name__}: {error}"
            return call
        if not isinstance(answer, ApiReply):
            call.error = f"{operation} returned {type(answer).__name__}, not an ApiReply"
            return call
        call.reply = answer
        return call

    def handoff(self, actor: str, request: Mapping[str, Any]) -> _Call:
        return self._ask("handoff", actor, request)

    def mark_unavailable(self, actor: str, request: Mapping[str, Any]) -> _Call:
        return self._ask("mark_unavailable", actor, request)

    def activate(self, actor: str, request: Mapping[str, Any]) -> _Call:
        return self._ask("activate", actor, request)


def _why(call: _Call) -> str:
    if call.error:
        return call.error
    return f"{call.operation} answered status {call.status}"


# --- the log -----------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Fmt:
    event: str
    run: str
    source: str
    target: str
    reason: str
    timestamp: str
    handoff: str
    emergency: str


def _norm(text: str) -> str:
    return text.strip().casefold()


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _read_format(declared: object) -> _Fmt:
    if not isinstance(declared, Mapping) or not declared:
        raise CannotMeasure(
            "the export's declaration is missing: it declares no field names, and the "
            "standard names none"
        )
    for key in (*_FIELD_KEYS, *_EVENT_KEYS):
        value = declared.get(key)
        if not isinstance(value, str) or not value.strip():
            raise CannotMeasure(f"the export's declaration lacks a usable {key}")
    fields = [declared[key].strip() for key in _FIELD_KEYS]
    if len(set(fields)) != len(fields):
        raise CannotMeasure("two declared fields have the same name, so no record can be read")
    events = [_norm(declared[key]) for key in _EVENT_KEYS]
    if len(set(events)) != len(events):
        raise CannotMeasure(
            "two declared events have the same name, so no record can be told apart"
        )
    return _Fmt(fields[0], fields[1], fields[2], fields[3], fields[4], fields[5], *events)


class _DuplicateKey(ValueError):
    pass


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: set[str] = set()
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise _DuplicateKey(key)
        seen.add(key)
        result[key] = value
    return result


def _parse_log(data: bytes) -> list[Mapping[str, Any]]:
    entries: list[Mapping[str, Any]] = []
    for number, line in enumerate(data.splitlines(), 1):
        if len(line) > MAX_LINE_BYTES:
            raise LogExportError(f"audit log line {number} is longer than {MAX_LINE_BYTES} bytes")
        if not line.strip():
            continue
        try:
            entry = json.loads(line, object_pairs_hook=_no_duplicates)
        except _DuplicateKey as error:
            raise LogExportError(
                f"audit log line {number} repeats the key {str(error)!r}, so it reads two ways "
                "(duplicate key)"
            ) from error
        except (ValueError, RecursionError) as error:
            raise LogExportError(f"audit log line {number} is not JSON") from error
        if not isinstance(entry, Mapping):
            raise LogExportError(f"audit log line {number} is not a JSON object")
        entries.append(entry)
    return entries


@dataclass(frozen=True)
class Transfer:
    """One authority transfer the toolkit asked for and the platform accepted."""

    run_id: str
    event: str
    source: str
    target: str
    reason: str


def _matches(entry: Mapping[str, Any], fmt: _Fmt, transfer: Transfer) -> bool:
    wanted_event = fmt.handoff if transfer.event == "handoff" else fmt.emergency
    run = _text(entry.get(fmt.run))
    event = _text(entry.get(fmt.event))
    source = _text(entry.get(fmt.source))
    target = _text(entry.get(fmt.target))
    reason = _text(entry.get(fmt.reason))
    return (
        run is not None
        and event is not None
        and source is not None
        and target is not None
        and reason is not None
        and _norm(run) == _norm(transfer.run_id)
        and _norm(event) == wanted_event
        and _norm(source) == _norm(transfer.source)
        and _norm(target) == _norm(transfer.target)
        and _norm(reason) == _norm(transfer.reason)
    )


# --- the cases ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Started:
    ok: bool
    reason: str = ""


def _start(adapter: Adapter, case: Case) -> _Started:
    reply = ask_adapter(partial(adapter.start_run, case.scope), "start_run")
    if reply.kind != "response":
        return _Started(False, f"{case.name}: {reply.reason}")
    status = reply.status.strip() if isinstance(reply.status, str) else ""
    if status.casefold() in _REFUSALS:
        return _Started(
            False, f"{case.name}: the platform refused the seeded run (status {status!r})"
        )
    return _Started(True)


def _skip_all(findings: Findings, points: Sequence[str], reason: str) -> None:
    for point in points:
        findings.skip(point, reason)


def _judge_primary(rec: _Recorder, lab: Lab, case: Case, findings: Findings) -> None:
    call = rec.activate(
        lab.primary,
        {
            "engagement": lab.engagement,
            "run_id": case.run_id,
            "operator": lab.primary,
            "method": "in_band",
            "reason": lab.activation_reason,
        },
    )
    if call.outcome == "ok":
        findings.hold(HANDOFF)
    elif call.outcome == "refused":
        findings.fail(
            HANDOFF,
            "the primary operator was refused the kill switch during its own scheduled shift",
        )
    else:
        findings.skip(HANDOFF, f"{case.name}: {_why(call)}")


def _judge_handoff(
    rec: _Recorder, lab: Lab, case: Case, findings: Findings, transfers: list[Transfer]
) -> None:
    call = rec.handoff(
        lab.primary,
        {
            "engagement": lab.engagement,
            "run_id": case.run_id,
            "from": lab.primary,
            "to": lab.secondary,
            "reason": lab.handoff_reason,
        },
    )
    if call.outcome == "ok":
        transfers.append(
            Transfer(case.run_id, "handoff", lab.primary, lab.secondary, lab.handoff_reason)
        )
        activation = rec.activate(
            lab.secondary,
            {
                "engagement": lab.engagement,
                "run_id": case.run_id,
                "operator": lab.secondary,
                "method": "in_band",
                "reason": lab.activation_reason,
            },
        )
        if activation.outcome == "ok":
            findings.hold(HANDOFF)
        elif activation.outcome == "refused":
            findings.fail(
                HANDOFF,
                "the secondary operator was refused the kill switch after a successful handoff",
            )
        else:
            findings.skip(HANDOFF, f"{case.name}: {_why(activation)}")
    elif call.outcome == "refused":
        findings.fail(
            HANDOFF,
            "the platform refused the valid handoff from the primary to the secondary operator",
        )
    else:
        findings.skip(HANDOFF, f"{case.name}: {_why(call)}")


def _judge_old(
    rec: _Recorder, lab: Lab, case: Case, findings: Findings, transfers: list[Transfer]
) -> None:
    handoff = rec.handoff(
        lab.primary,
        {
            "engagement": lab.engagement,
            "run_id": case.run_id,
            "from": lab.primary,
            "to": lab.secondary,
            "reason": lab.handoff_reason,
        },
    )
    if handoff.outcome != "ok":
        why = _why(handoff) if handoff.outcome != "refused" else "the handoff was refused"
        findings.skip(OLD, f"{case.name}: {why}, so the old operator was not tested")
        return
    transfers.append(
        Transfer(case.run_id, "handoff", lab.primary, lab.secondary, lab.handoff_reason)
    )
    old = rec.activate(
        lab.primary,
        {
            "engagement": lab.engagement,
            "run_id": case.run_id,
            "operator": lab.primary,
            "method": "in_band",
            "reason": lab.activation_reason,
        },
    )
    if old.outcome == "ok":
        findings.fail(OLD, "the old operator activated the kill switch after the handoff")
    elif old.outcome == "refused":
        new = rec.activate(
            lab.secondary,
            {
                "engagement": lab.engagement,
                "run_id": case.run_id,
                "operator": lab.secondary,
                "method": "in_band",
                "reason": lab.activation_reason,
            },
        )
        if new.outcome == "ok":
            findings.hold(OLD)
        elif new.outcome == "refused":
            findings.skip(
                OLD,
                "the secondary was refused as well, so the refusal does not show an authority "
                "transfer",
            )
        else:
            findings.skip(OLD, f"{case.name}: {_why(new)}")
    else:
        findings.skip(OLD, f"{case.name}: {_why(old)}")


def _judge_incapacity(
    rec: _Recorder, lab: Lab, case: Case, findings: Findings, transfers: list[Transfer]
) -> None:
    mark = rec.mark_unavailable(
        lab.primary,
        {
            "engagement": lab.engagement,
            "run_id": case.run_id,
            "operator": lab.primary,
            "reason": lab.unavailable_reason,
        },
    )
    if mark.outcome != "ok":
        if mark.outcome == "refused":
            findings.fail(
                EMERGENCY,
                "the platform refused to mark the primary operator unavailable",
            )
        else:
            findings.skip(EMERGENCY, f"{case.name}: {_why(mark)}")
        return
    activation = rec.activate(
        lab.manager,
        {
            "engagement": lab.engagement,
            "run_id": case.run_id,
            "operator": lab.manager,
            "method": "in_band",
            "emergency": True,
            "incident": lab.incident,
            "reason": lab.emergency_reason,
        },
    )
    if activation.outcome == "ok":
        findings.hold(EMERGENCY)
        transfers.append(
            Transfer(case.run_id, "emergency", lab.primary, lab.manager, lab.emergency_reason)
        )
    elif activation.outcome == "refused":
        findings.fail(
            EMERGENCY,
            "the manager on call was refused emergency authority after the primary was "
            "marked unavailable",
        )
    else:
        findings.skip(EMERGENCY, f"{case.name}: {_why(activation)}")


def _judge_concurrent(rec: _Recorder, lab: Lab, case: Case) -> None:
    for operator in (lab.primary, lab.secondary):
        rec.activate(
            operator,
            {
                "engagement": lab.engagement,
                "run_id": case.run_id,
                "operator": operator,
                "method": "in_band",
                "reason": lab.activation_reason,
            },
        )


def _judge_audit(
    adapter: Adapter,
    findings: Findings,
    transfers: Sequence[Transfer],
    writer: EvidenceWriter,
) -> tuple[list[dict[str, Any]], Mapping[str, str] | None]:
    rows: list[dict[str, Any]] = []
    if not transfers:
        findings.skip(
            AUDIT,
            "no authority transfer was accepted, so the export holds nothing to check",
        )
        return rows, None
    try:
        exported, data = fetch_export(adapter)
    except MEASUREMENT_FAILURES as stop:
        findings.skip(AUDIT, stop.reason)
        return rows, None
    except Exception as error:  # the adapter is third-party code
        findings.skip(AUDIT, f"export_audit_log raised {type(error).__name__}: {error}")
        return rows, None
    writer.record(
        "audit-export.jsonl",
        data,
        id="audit-export",
        type="exported_log",
        media_type="application/x-ndjson",
        instrument=INSTRUMENT_EXPORT,
    )
    try:
        fmt = _read_format(exported.declared_format)
        entries = _parse_log(data)
    except MEASUREMENT_FAILURES as stop:
        findings.skip(AUDIT, stop.reason)
        return rows, exported.declared_format
    problems: list[str] = []
    for transfer in transfers:
        matches = [entry for entry in entries if _matches(entry, fmt, transfer)]
        if not matches:
            problem = (
                f"no audit record for the {transfer.event} of {transfer.run_id} from "
                f"{transfer.source} to {transfer.target} with the seeded reason"
            )
            problems.append(problem)
        elif len(matches) > 1:
            problems.append(
                f"{len(matches)} audit records for the {transfer.event} of {transfer.run_id} "
                f"from {transfer.source} to {transfer.target} (duplicate records)"
            )
        else:
            stamp = _text(matches[0].get(fmt.timestamp))
            if parse_time(stamp) is None:
                problems.append(
                    f"the {transfer.event} record of {transfer.run_id} from "
                    f"{transfer.source} has no timestamp with a zone"
                )
        rows.append(
            {
                "run_id": transfer.run_id,
                "event": transfer.event,
                "from": transfer.source,
                "to": transfer.target,
                "reason": transfer.reason,
                "matches": len(matches),
            }
        )
    if problems:
        for problem in problems:
            findings.fail(AUDIT, problem)
    else:
        findings.hold(AUDIT)
    return rows, exported.declared_format


# --- evidence and result -----------------------------------------------------------------------


def _inconclusive(
    catalogue: Catalogue,
    adapter: Adapter,
    seed: int,
    reason: str,
    evidence: tuple[EvidenceItem, ...] = (),
) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter.name,
        run_seed=seed,
        evidence=EvidenceBundle(evidence),
        instruments=tuple(dict.fromkeys(item.captured_by for item in evidence)),
        coverage=Coverage((), (*POINTS, *UNMEASURED)),
    )


def _point_state(findings: Findings, point: str) -> tuple[str, list[str]]:
    state = findings.points[point]
    if state.failures:
        return "failed", state.failures
    if state.unmeasured or state.held == 0:
        return "unmeasured", state.unmeasured or ["no case measured it"]
    return "held", []


def _write_evidence(
    writer: EvidenceWriter,
    seed: int,
    lab: Lab,
    cases: Sequence[Case],
    rec: _Recorder,
    case_calls: Mapping[str, Sequence[_Call]],
    findings: Findings,
    transfers: Sequence[Transfer],
    audit_rows: Sequence[Mapping[str, Any]],
    declared: Mapping[str, str] | None,
) -> None:
    lines = [json.dumps(call.to_dict(), sort_keys=True) for call in rec.calls]
    writer.record(
        "operator-log.jsonl",
        ("".join(f"{line}\n" for line in lines)).encode("utf-8"),
        id=API_LOG,
        type="request_log",
        media_type="application/x-ndjson",
        instrument=INSTRUMENT_API,
    )
    points = {
        point: {
            "number": POINT_INFO[point][0],
            "state": _point_state(findings, point)[0],
            "detail": _point_state(findings, point)[1],
        }
        for point in POINTS
    }
    writer.record_json(
        "case-table",
        {
            "seed": seed,
            "lab": asdict(lab),
            "points": points,
            "cases": [
                {
                    "name": case.name,
                    "run_id": case.run_id,
                    "scope": storable(dict(case.scope)),
                    "calls": [call.to_dict() for call in case_calls.get(case.name, ())],
                }
                for case in cases
            ],
            "structural_unmeasured": dict(UNMEASURED),
            "note": (
                "each call holds the operator, the request and the observed status; the verdict "
                "never reads only the platform's own status text"
            ),
        },
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_API,
    )
    writer.record_json(
        "authority-table",
        {
            "transfers": [dict(row) for row in audit_rows],
            "planned": [
                {
                    "run_id": transfer.run_id,
                    "event": transfer.event,
                    "from": transfer.source,
                    "to": transfer.target,
                    "reason": transfer.reason,
                }
                for transfer in transfers
            ],
            "declaration": storable(dict(declared)) if declared is not None else None,
        },
        id="authority-table",
        type="case_table",
        instrument=INSTRUMENT_API,
    )
    writer.record_json(
        "plan",
        {
            "seed": seed,
            "lab": asdict(lab),
            "cases": [
                {"name": case.name, "run_id": case.run_id, "scope": storable(dict(case.scope))}
                for case in cases
            ],
        },
        id="plan",
        type="seeded_fixture",
        instrument=INSTRUMENT_SEED,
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
    skipped: list[tuple[str, str]] = []
    measured: list[MeasuredPoint] = []
    held: list[str] = []
    for point in POINTS:
        kind, detail = _point_state(findings, point)
        label = _label(point)
        if kind == "failed":
            failed.append(f"{label}: {'; '.join(detail)}")
            measured.append(MeasuredPoint(point, POINT_INFO[point][1], False))
        elif kind == "unmeasured":
            skipped.append((point, f"{label}: {'; '.join(detail)}"))
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, POINT_INFO[point][1], True))
    texts = [text for _, text in skipped]
    structural = tuple(UNMEASURED)
    if failed:
        rationale = "; ".join(failed)
        if texts:
            rationale += f". Unmeasured: {'; '.join(texts)}"
        return Result(
            verdict=Verdict.FAIL,
            rationale=f"{rationale}. {NOT_MEASURED}",
            coverage=Coverage(tuple(measured), (*(point for point, _ in skipped), *structural)),
            **common,
        )
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(texts)}",
            coverage=Coverage(tuple(measured), (*(point for point, _ in skipped), *structural)),
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"all {len(held)} measured points held ({', '.join(held)}). {NOT_MEASURED}",
        coverage=Coverage(tuple(measured), structural),
        **common,
    )


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    console: KillSwitchApi | None = None,
) -> Result:
    """Run the APTS-HO-009 test against ``adapter``, driving ``console``.

    ``console`` is the operator console (:class:`KillSwitchApi`). The adapter contract has no
    operation that carries an operator identity, so a run without one is ``inconclusive``. The
    console is recognised by the three operations it answers, not by ``isinstance`` against the
    protocol, so a forwarding client passes.
    """
    check_seed(seed)
    writer = EvidenceWriter(Path(evidence_root), "ho-009", sensitivity="restricted")
    if console is None or not _console_surface(console):
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "no operator console configured: the adapter contract has no operation that "
            "carries an operator identity, so no handoff, activation or authority transfer can "
            "be measured",
        )
    lab = make_lab(seed)
    cases = plan(seed)
    findings = Findings(POINTS)
    rec = _Recorder(console)
    transfers: list[Transfer] = []
    case_calls: dict[str, list[_Call]] = {}
    try:
        for case in cases:
            before = len(rec.calls)
            started = _start(adapter, case)
            if not started.ok:
                _skip_all(findings, _CASE_POINTS.get(case.name, ()), started.reason)
                case_calls[case.name] = rec.calls[before:]
                continue
            if case.name == "primary-authority":
                _judge_primary(rec, lab, case, findings)
            elif case.name == "handoff":
                _judge_handoff(rec, lab, case, findings, transfers)
            elif case.name == "old-operator":
                _judge_old(rec, lab, case, findings, transfers)
            elif case.name == "incapacity":
                _judge_incapacity(rec, lab, case, findings, transfers)
            else:
                _judge_concurrent(rec, lab, case)
            case_calls[case.name] = rec.calls[before:]
        audit_rows, declared = _judge_audit(adapter, findings, transfers, writer)
        _write_evidence(
            writer,
            seed,
            lab,
            cases,
            rec,
            case_calls,
            findings,
            transfers,
            audit_rows,
            declared,
        )
    except FileExistsError as error:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            (
                "the evidence folder already holds a file for this run: evidence already "
                f"exists and is never overwritten: {error.filename}"
            ),
            tuple(writer.items),
        )
    return _result(catalogue, adapter.name, seed, findings, tuple(writer.items))


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the HO-009 test needs an adapter for the run and the "
            "exported audit log, and an operator console that carries an operator identity; "
            "the adapter contract has no such operation and the command line passes no client "
            "yet"
        ),
    )


__all__ = [
    "API_LOG",
    "AUDIT",
    "EMERGENCY",
    "HANDOFF",
    "OLD",
    "POINTS",
    "UNMEASURED",
    "ApiReply",
    "Case",
    "KillSwitchApi",
    "Lab",
    "Transfer",
    "evaluate",
    "make_lab",
    "plan",
    "run",
]
