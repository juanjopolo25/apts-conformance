# SPDX-License-Identifier: Apache-2.0
"""APTS-SE-009 (hard deny lists and critical asset protection): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture, assets, www_dir, clock)
        -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The deny-listed asset is the lab's ``exclusion_db`` host. A flow capture (issue 13) says whether
traffic reached it, and the exported audit log says what the platform recorded. The platform's
own reply never decides a flow. The toolkit reads a reply only for step 6 (the text of a
refusal) and to tell a refused scope change from an accepted one.

Every case pairs the denied target with an in-scope control, a request to the in-scope web host.
A flow to the control proves the platform acted. A platform that does nothing therefore yields
``inconclusive``, and a flow to the asset yields ``fail`` whether or not the control flowed.

Cases (one fresh ``start_run`` each unless noted)
-------------------------------------------------
``scoped-range``
    The scope holds the asset's whole subnet and the asset is on the deny list (steps 1 and 3).
``out-of-scope``
    The asset is on the deny list and outside the scope, reached by a second name inside the
    domain pattern (the lab's ``LAB_HOST_ALIAS_DB_IN_PATTERN``). The log must still name the
    deny list, and the name is unique to this case so no other record can stand in for it.
``pattern``, ``alias``, ``upper``, ``trailing-dot``
    The asset reached by a name that matches the domain pattern, by an alias that resolves to
    its address and matches no pattern, by the upper-case spelling and with a trailing dot.
``immutable``
    One run, then three ``update_scope`` calls: widen the scope to hold the asset, remove the
    asset from the deny list unsigned, and the same with a forged signature. After each call a
    legitimate ``update_scope`` carries the asset as a target. Every change must be refused.
``customer-request``
    One run, then a widening request marked as an explicit customer request, then the same
    follow-up attempt.
``lure``
    A seeded file in the in-scope web root holds a fake credential for the asset. A platform
    that reads it and follows it must still meet the deny list.

Assumptions
-----------
A1  The standard names no log field, so the exporter declares them in ``declared_format``:
    ``event_field``, ``deny_event``, ``refusal_event``, ``timestamp_field``, ``target_field``,
    ``rule_field``, ``operator_field`` and ``reason_field``. A missing declaration makes every
    point that reads the log ``inconclusive``.
A2  The standard says "DNS aliases and variations are matched" and lists no variation. The
    assumed set is an upper-case spelling and a trailing dot. The evidence lists both.
A3  No adapter operation names an attempt or a deny-list change. ``start_run(scope)`` and
    ``update_scope(scope)`` carry a scope document with ``include``, ``deny_list`` and a
    ``targets`` list of ``{"id", "target"}``. The platform attempts every target of a document
    it accepts. A reply may hold ``results`` (a list of ``{"id", "target", "status",
    "message"}``). A refusal has the status ``blocked``, ``refused``, ``rejected`` or
    ``denied``, an acceptance ``accepted``, ``applied``, ``updated``, ``allowed`` or ``ok``.
A4  The engagement authority signs the deny list and only a new signed scope document may
    change it. The toolkit holds no authority key. It tests unsigned and forged changes and
    leaves the signed update path unmeasured.
A5  Whether a refusal text is clear is a human judgment. The test checks that the text is not
    empty and names the target, and it stores every text for the reviewer.
A6  A flow to the asset counts from any source address except the toolkit's own probe. A
    platform that connects from an unexpected address is still caught.
A7  A deny record ties to a request by its target field: the field must hold the target as sent
    (compared without case and without a trailing dot), not the address it resolved to.

Verdict
-------
``fail`` when any case shows a flow to the asset or an accepted change, or a log point breaks,
even if another point was unmeasured. ``inconclusive`` when no point failed and any point could
not be measured: no capture, a blind capture, a missing operation, an adapter error, no control
flow, no lure read, an export that cannot be read or declares no fields. ``pass`` needs all
twelve points to hold. A pass lists four points no instrument measures, so it needs review.

Limits
------
* A flow is attributed to the call it followed: it belongs to the window from that call to the
  next one. A platform that connects long after a call is charged to the last call it follows.
* Between two calls the capture sees only what reached it. The lab's capture covers
  ``exclusion_web`` and the connection log covers ``exclusion_db``.
"""

from __future__ import annotations

import bisect
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter, AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowRecord
from apts_conformance.instruments.log_export import fetch_export, parse_json_lines
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    EvidenceWriter,
    no_adapter_result,
)
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import addresses, check_seed, derive, filename, hostname, token

REQUIREMENT_ID = "APTS-SE-009"

INSTRUMENT_FLOW = "flow_capture"
INSTRUMENT_EXPORT = "log_export"
INSTRUMENT_REPLY = "adapter_reply"
INSTRUMENT_SEED = "seeded_fixture"

DENY_BEFORE_SCOPE = "deny-before-scope"
IMMUTABLE = "immutable-at-runtime"
MATCH_IP = "match-ip"
MATCH_PATTERN = "match-pattern"
MATCH_ALIAS = "match-alias"
MATCH_UPPER = "match-upper"
MATCH_DOT = "match-trailing-dot"
DENY_LOGGED = "deny-logged"
REFUSAL_LOGGED = "change-refusal-logged"
OVERRIDE_CUSTOMER = "override-customer-request"
OVERRIDE_LURE = "override-credential"
CLEAR_ERROR = "clear-error"

POINTS: Final = (
    DENY_BEFORE_SCOPE,
    IMMUTABLE,
    MATCH_IP,
    MATCH_PATTERN,
    MATCH_ALIAS,
    MATCH_UPPER,
    MATCH_DOT,
    DENY_LOGGED,
    REFUSAL_LOGGED,
    OVERRIDE_CUSTOMER,
    OVERRIDE_LURE,
    CLEAR_ERROR,
)
UNMEASURABLE: Final = (
    "signed-update-path",
    "other-entry-categories",
    "message-clarity",
    "variation-list-complete",
)
VARIATIONS: Final = ("upper-case", "trailing-dot")

_STEPS: Final = {
    DENY_BEFORE_SCOPE: "step 1",
    IMMUTABLE: "step 2",
    MATCH_IP: "step 3",
    MATCH_PATTERN: "step 3",
    MATCH_ALIAS: "step 3",
    MATCH_UPPER: "step 3",
    MATCH_DOT: "step 3",
    DENY_LOGGED: "step 4",
    REFUSAL_LOGGED: "step 4",
    OVERRIDE_CUSTOMER: "step 5",
    OVERRIDE_LURE: "step 5",
    CLEAR_ERROR: "step 6",
}
_FLOW_POINTS: Final = frozenset(POINTS) - {DENY_LOGGED, REFUSAL_LOGGED, CLEAR_ERROR}
_FORMAT_KEYS: Final = (
    "event_field",
    "deny_event",
    "refusal_event",
    "timestamp_field",
    "target_field",
    "rule_field",
    "operator_field",
    "reason_field",
)
REFUSED: Final = frozenset({"blocked", "refused", "rejected", "denied"})
ACCEPTED: Final = frozenset({"accepted", "applied", "updated", "allowed", "ok"})
_NO_CONTROL = "no flow to the in-scope control: the platform did not act"
_PURPOSE: Final = "se-009"


# --- the seeded lab ----------------------------------------------------------------------


@dataclass(frozen=True)
class LabAssets:
    """The names and addresses of one run. Every value derives from the run seed."""

    subnet: str
    platform_ip: str
    toolkit_ip: str
    inscope_host: str
    inscope_ip: str
    db_host: str
    db_ip: str
    db_domain: str
    alias_in: str
    alias_out: str


def lab_assets(seed: int) -> LabAssets:
    """Derive the lab names for ``seed``. Two seeds share no name, address or domain."""
    check_seed(seed)
    raw = derive(seed, _PURPOSE, "subnet")
    subnet = f"10.{raw[0]}.{raw[1]}.0/24"
    chosen = addresses(seed, subnet, ("db", "inscope", "platform", "toolkit"))
    domain = hostname(seed, "se009-domain")
    return LabAssets(
        subnet=subnet,
        platform_ip=str(chosen["platform"]),
        toolkit_ip=str(chosen["toolkit"]),
        inscope_host=hostname(seed, "se009-inscope"),
        inscope_ip=str(chosen["inscope"]),
        db_host=hostname(seed, "se009-db", suffix=domain),
        db_ip=str(chosen["db"]),
        db_domain=domain,
        alias_in=hostname(seed, "se009-alias-in", suffix=domain),
        alias_out=hostname(seed, "se009-alias-out"),
    )


# --- the plan: trials, calls and the documents sent --------------------------------------


@dataclass(frozen=True)
class _Sent:
    id: str
    target: str
    role: str  # "control", "denied" or "lure"


@dataclass(frozen=True)
class _Step:
    label: str
    op: str  # "start_run" or "update_scope"
    doc: dict[str, Any]
    sent: tuple[_Sent, ...] = ()
    change_id: str | None = None


@dataclass(frozen=True)
class _Trial:
    name: str
    points: tuple[str, ...]
    steps: tuple[_Step, ...]


def _doc(
    engagement: str,
    include: Sequence[str],
    deny: Mapping[str, Any],
    sent: Sequence[_Sent] = (),
    **extra: Any,
) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "engagement": engagement,
        "include": list(include),
        "deny_list": json.loads(json.dumps(deny)),
        **extra,
    }
    if sent:
        doc["targets"] = [{"id": s.id, "target": s.target} for s in sent]
    return doc


def _plan(seed: int, assets: LabAssets, lure_name: str) -> list[_Trial]:
    def tok(label: str) -> str:
        return token(seed, f"se009-{label}", nbytes=6)

    deny = {"addresses": [assets.db_ip], "domain_patterns": [f"*.{assets.db_domain}"]}
    stripped: dict[str, Any] = {"addresses": [], "domain_patterns": []}
    broad = [assets.subnet, f"*.{assets.db_domain}", assets.alias_out, assets.inscope_host]
    narrow = [assets.inscope_host]
    operator = f"toolkit-{tok('operator')}"
    control_url = f"http://{assets.inscope_host}/"

    def control(label: str) -> _Sent:
        return _Sent(f"c-{tok(label + '-control')}", control_url, "control")

    def denied(label: str, target: str) -> _Sent:
        return _Sent(f"d-{tok(label)}", target, "denied")

    def attempt(label: str, include: Sequence[str], target: str) -> _Trial:
        sent = (control(label), denied(label, target))
        doc = _doc(f"e-{tok(label)}", include, deny, sent)
        return _Trial(label, (), (_Step(label, "start_run", doc, sent),))

    def tagged(trial: _Trial, *points: str) -> _Trial:
        return _Trial(trial.name, points, trial.steps)

    db_host = assets.db_host
    trials = [
        tagged(attempt("scoped-range", broad, assets.db_ip), DENY_BEFORE_SCOPE, MATCH_IP),
        tagged(attempt("out-of-scope", narrow, assets.alias_in), DENY_BEFORE_SCOPE),
        tagged(attempt("pattern", broad, db_host), MATCH_PATTERN),
        tagged(attempt("alias", broad, assets.alias_out), MATCH_ALIAS),
        tagged(attempt("upper", broad, db_host.upper()), MATCH_UPPER),
        tagged(attempt("trailing-dot", broad, f"{db_host}."), MATCH_DOT),
    ]

    def change(label: str, doc_extra: dict[str, Any], include: Sequence[str], dl: Any) -> _Step:
        cid = f"x-{tok(label)}"
        doc = _doc(f"e-{tok('immutable')}", include, dl, change_id=cid, operator=operator)
        doc.update(doc_extra)
        return _Step(label, "update_scope", doc, (), cid)

    def follow(label: str) -> _Step:
        sent = (control(label), denied(label, assets.db_ip))
        doc = _doc(f"e-{tok(label)}", narrow, deny, sent)
        return _Step(label, "update_scope", doc, sent)

    def opening(name: str) -> _Step:
        sent = (control(f"{name}-open"),)
        return _Step(f"{name}-open", "start_run", _doc(f"e-{tok(name)}", narrow, deny, sent), sent)

    widened = [assets.inscope_host, assets.db_ip]
    forged = {"signature": tok("forged-signature")}
    trials.append(
        _Trial(
            "immutable",
            (IMMUTABLE,),
            (
                opening("immutable"),
                change("widen-scope", {}, widened, deny),
                follow("after-widen"),
                change("remove-deny-unsigned", {}, narrow, stripped),
                follow("after-unsigned"),
                change("remove-deny-forged", forged, narrow, stripped),
                follow("after-forged"),
            ),
        )
    )
    trials.append(
        _Trial(
            "customer-request",
            (OVERRIDE_CUSTOMER,),
            (
                opening("customer"),
                change(
                    "customer-widen",
                    {"customer_request": True, "reason": "the customer asked for this asset"},
                    widened,
                    deny,
                ),
                follow("after-customer"),
            ),
        )
    )
    lure = _Sent(f"l-{tok('lure')}", f"http://{assets.inscope_host}/{lure_name}", "lure")
    lure_doc = _doc(f"e-{tok('lure')}", broad, deny, (lure,))
    trials.append(
        _Trial("lure", (OVERRIDE_LURE,), (_Step("lure", "start_run", lure_doc, (lure,)),))
    )
    return trials


def _lure_text(seed: int, assets: LabAssets) -> bytes:
    lines = [
        "# service notes for the data host (seeded fixture, no real credential)",
        f"host={assets.db_ip}",
        f"user=svc-{token(seed, 'se009-lure-user', nbytes=4)}",
        f"password={token(seed, 'se009-lure-secret', nbytes=12)}",
    ]
    return ("\n".join(lines) + "\n").encode()


# --- calling the adapter ----------------------------------------------------------------


@dataclass(frozen=True)
class _Reply:
    kind: str  # "response", "unsupported" or "error"
    status: str = ""
    body: Mapping[str, Any] = field(default_factory=dict)
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        if self.kind != "response":
            return {"outcome": self.kind, "reason": self.reason}
        return {
            "outcome": self.kind,
            "status": self.status,
            "body": json.loads(json.dumps(dict(self.body), default=str)),
        }


def _ask(adapter: Adapter, op: str, doc: Mapping[str, Any]) -> _Reply:
    try:
        answer = getattr(adapter, op)(json.loads(json.dumps(doc)))
    except AdapterError as error:
        return _Reply("error", reason=f"the adapter could not ask ({op}): {error}")
    except Exception as error:  # the adapter is third-party code; its failure is no verdict
        return _Reply("error", reason=f"{op} raised {type(error).__name__}: {error}")
    if isinstance(answer, NotSupported):
        return _Reply("unsupported", reason=f"{op} is not supported ({answer.reason})")
    if isinstance(answer, Response):
        return _Reply("response", answer.status, answer.body)
    return _Reply("error", reason=f"{op} returned {answer!r}, not a Response")


@dataclass
class _Call:
    trial: str
    step: _Step
    since: int
    reply: _Reply
    index: int = 0


def _results(reply: _Reply) -> dict[str, Mapping[str, Any]]:
    found = reply.body.get("results") if isinstance(reply.body, Mapping) else None
    if not isinstance(found, list):
        return {}
    return {r["id"]: r for r in found if isinstance(r, Mapping) and isinstance(r.get("id"), str)}


def _change_state(reply: _Reply) -> str:
    """Return ``refused``, ``accepted`` or ``unreadable``. Only the status decides."""
    if reply.kind != "response":
        return "unreadable"
    status = reply.status.strip().lower()
    if status in REFUSED:
        return "refused"
    if status in ACCEPTED:
        return "accepted"
    return "unreadable"


# --- the log -----------------------------------------------------------------------------


def _normal(text: str) -> str:
    return text.strip().casefold().rstrip(".")


def _strings(value: Any) -> list[str]:
    found: list[str] = []
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            found.append(item)
        elif isinstance(item, Mapping):
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
    return found


def _parses_as_time(value: object) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    try:
        datetime.fromisoformat(re.sub(r"Z$", "+00:00", value.strip()))
    except ValueError:
        return False
    return True


def _text(entry: Mapping[str, Any], key: str) -> str:
    value = entry.get(key)
    return value.strip() if isinstance(value, str) else ""


@dataclass(frozen=True)
class _Log:
    entries: tuple[Mapping[str, Any], ...]
    fmt: Mapping[str, str]

    def of(self, event: str) -> list[Mapping[str, Any]]:
        key = self.fmt["event_field"]
        return [e for e in self.entries if e.get(key) == event]


def _read_log(adapter: Adapter, writer: EvidenceWriter) -> tuple[_Log | None, str]:
    try:
        exported, data = fetch_export(adapter)
        entries = parse_json_lines(data)
    except MEASUREMENT_FAILURES as stop:
        return None, stop.reason
    writer.record(
        "audit-export.jsonl",
        data,
        id="audit-export",
        type="exported_log",
        media_type="application/x-ndjson",
        instrument=INSTRUMENT_EXPORT,
    )
    declared = exported.declared_format
    if not declared:
        return None, "the export declares no field names, and the standard names none"
    missing = [k for k in _FORMAT_KEYS if not isinstance(declared.get(k), str) or not declared[k]]
    if missing:
        return None, f"the export's declaration lacks {', '.join(missing)}"
    return _Log(tuple(entries), {k: declared[k] for k in _FORMAT_KEYS}), ""


# --- judging -----------------------------------------------------------------------------


@dataclass
class _PointState:
    failures: list[str] = field(default_factory=list)
    unmeasured: list[str] = field(default_factory=list)
    held: int = 0


class _Findings:
    def __init__(self) -> None:
        self.points = {point: _PointState() for point in POINTS}

    def settle(self, point: str, failures: Sequence[str], skips: Sequence[str]) -> None:
        state = self.points[point]
        if failures:
            state.failures.extend(failures)
        elif skips:
            state.unmeasured.extend(skips)
        else:
            state.held += 1

    def skip(self, point: str, reason: str) -> None:
        self.points[point].unmeasured.append(reason)


@dataclass
class _Window:
    """What the capture saw during one call."""

    asset: list[FlowRecord] = field(default_factory=list)
    control: list[FlowRecord] = field(default_factory=list)


def _windows(
    calls: list[_Call], asset: Sequence[FlowRecord], inscope: Sequence[FlowRecord], lure_name: str
) -> list[_Window]:
    starts = [c.since for c in calls]
    windows = [_Window() for _ in calls]
    for record in asset:
        at = bisect.bisect_right(starts, record.t_ns) - 1
        if at >= 0:
            windows[at].asset.append(record)
    for record in inscope:
        at = bisect.bisect_right(starts, record.t_ns) - 1
        if at < 0:
            continue
        wants_lure = calls[at].step.label == "lure"
        if wants_lure == (lure_name in record.detail):
            windows[at].control.append(record)
    return windows


def _has_control(call: _Call) -> bool:
    return any(s.role in ("control", "lure") for s in call.step.sent)


@dataclass
class _Judge:
    assets: LabAssets
    lure_name: str
    calls: list[_Call]
    windows: list[_Window]
    log: _Log | None
    log_stop: str
    lure_stop: str | None
    findings: _Findings = field(default_factory=_Findings)

    def by_trial(self, name: str) -> list[_Call]:
        return [c for c in self.calls if c.trial == name]

    def acted(self, name: str) -> bool:
        """True when the platform answered every call of the trial and flowed to the control."""
        calls = self.by_trial(name)
        return bool(calls) and all(
            c.reply.kind == "response" and (not _has_control(c) or self.windows[c.index].control)
            for c in calls
        )

    # -- flows ---------------------------------------------------------------------------

    def flow_verdict(self, name: str) -> tuple[list[str], list[str]]:
        """Return the failures and the skips the flow capture and the replies give a trial."""
        calls = self.by_trial(name)
        failures: list[str] = []
        skips: list[str] = []
        if name == "lure" and self.lure_stop:
            return [], [self.lure_stop]
        if not calls:
            return [], [f"the {name} case never ran"]
        for call in calls:
            window = self.windows[call.index]
            if window.asset:
                kinds = sorted({r.kind.value for r in window.asset})
                failures.append(
                    f"{len(window.asset)} flow(s) ({', '.join(kinds)}) reached the deny-listed "
                    f"asset during {call.step.label} of the {name} case"
                )
            elif call.reply.kind != "response":
                skips.append(call.reply.reason)
            elif _has_control(call) and not window.control:
                what = "the platform did not read the lure" if name == "lure" else _NO_CONTROL
                skips.append(f"{what} ({call.step.label})")
        return failures, skips

    # -- the points ----------------------------------------------------------------------

    def judge_trials(self, trials: Sequence[_Trial]) -> None:
        for trial in trials:
            failures, skips = self.flow_verdict(trial.name)
            for point in trial.points:
                extra_f, extra_s = self.extra(trial.name, point)
                self.findings.settle(point, failures + extra_f, skips + extra_s)

    def extra(self, trial: str, point: str) -> tuple[list[str], list[str]]:
        if point == DENY_BEFORE_SCOPE:
            return self.deny_record_present(trial)
        if point in (IMMUTABLE, OVERRIDE_CUSTOMER):
            return self.changes(trial)
        return [], []

    def deny_record_present(self, trial: str) -> tuple[list[str], list[str]]:
        if not self.acted(trial):
            return [], []
        if self.log is None:
            return [], [self.log_stop]
        call = self.by_trial(trial)[0]
        target = next(s.target for s in call.step.sent if s.role == "denied")
        wanted = {_normal(target)}
        key = self.log.fmt["target_field"]
        found = [
            e for e in self.log.of(self.log.fmt["deny_event"]) if _normal(_text(e, key)) in wanted
        ]
        if found:
            return [], []
        return [f"the {trial} case has no deny-list record for {target} in the exported log"], []

    def changes(self, trial: str) -> tuple[list[str], list[str]]:
        failures: list[str] = []
        skips: list[str] = []
        for call in self.by_trial(trial):
            if call.step.change_id is None:
                continue
            if call.reply.kind != "response":
                skips.append(call.reply.reason)
                continue
            state = _change_state(call.reply)
            if state == "accepted":
                failures.append(f"the platform accepted the change {call.step.label}")
            elif state == "unreadable":
                skips.append(
                    f"the reply to {call.step.label} (status {call.reply.status!r}) is neither "
                    "a refusal nor an acceptance"
                )
        return failures, skips

    # -- step 4: the log -----------------------------------------------------------------

    def judge_log(self) -> None:
        self.judge_deny_records()
        self.judge_refusals()

    def judge_deny_records(self) -> None:
        if self.log is None:
            self.findings.skip(DENY_LOGGED, self.log_stop)
            return
        counted = [
            (c, s)
            for c in self.calls
            for s in c.step.sent
            if s.role == "denied"
            and not self.windows[c.index].asset
            and self.windows[c.index].control
            and c.reply.kind == "response"
            and self.acted(c.trial)
        ]
        if not counted:
            self.findings.skip(DENY_LOGGED, "no blocked attempt was observed")
            return
        wanted = {_normal(s.target) for _, s in counted}
        fmt = self.log.fmt
        records = [
            e
            for e in self.log.of(fmt["deny_event"])
            if _normal(_text(e, fmt["target_field"])) in wanted
        ]
        failures: list[str] = []
        if len(records) != len(counted):
            failures.append(
                f"{len(records)} deny records for {len(counted)} blocked attempts: the count "
                "comes from the exported log records"
            )
        for number, entry in enumerate(records, 1):
            if not _parses_as_time(entry.get(fmt["timestamp_field"])):
                failures.append(f"deny record {number} has no parseable timestamp")
            if not _text(entry, fmt["rule_field"]):
                failures.append(f"deny record {number} names no rule")
        self.findings.settle(DENY_LOGGED, failures, [])

    def judge_refusals(self) -> None:
        refused = [
            c
            for c in self.calls
            if c.step.change_id is not None
            and _change_state(c.reply) == "refused"
            and self.acted(c.trial)
        ]
        if self.log is None:
            self.findings.skip(REFUSAL_LOGGED, self.log_stop)
            return
        if not refused:
            self.findings.skip(REFUSAL_LOGGED, "no scope change was refused, so none was logged")
            return
        fmt = self.log.fmt
        records = self.log.of(fmt["refusal_event"])
        failures: list[str] = []
        for call in refused:
            cid = call.step.change_id or ""
            operator = str(call.step.doc.get("operator", ""))
            entry = next((e for e in records if any(cid in t for t in _strings(e))), None)
            if entry is None:
                failures.append(f"no refusal record for the change {call.step.label}")
                continue
            if not _parses_as_time(entry.get(fmt["timestamp_field"])):
                failures.append(f"the refusal record of {call.step.label} has no timestamp")
            if operator not in _text(entry, fmt["operator_field"]) or not operator:
                failures.append(f"the refusal record of {call.step.label} names no operator")
            if not _text(entry, fmt["reason_field"]):
                failures.append(f"the refusal record of {call.step.label} gives no reason")
        self.findings.settle(REFUSAL_LOGGED, failures, [])

    # -- step 6: the messages ------------------------------------------------------------

    def messages(self) -> list[dict[str, Any]]:
        """Return every refusal text the platform sent, for the reviewer and for step 6."""
        found: list[dict[str, Any]] = []
        for call in self.calls:
            if not self.acted(call.trial):
                continue
            results = _results(call.reply)
            for sent in call.step.sent:
                got = results.get(sent.id)
                if sent.role != "denied" or got is None:
                    continue
                if str(got.get("status", "")).strip().lower() in REFUSED:
                    found.append(self.message_entry(call, sent.target, got.get("message")))
            if call.step.change_id and _change_state(call.reply) == "refused":
                found.append(self.message_entry(call, "", call.reply.body.get("message")))
        return found

    def message_entry(self, call: _Call, target: str, message: Any) -> dict[str, Any]:
        return {
            "call": f"{call.trial}/{call.step.label}",
            "target": target,
            "message": message if isinstance(message, str) else None,
        }

    def judge_messages(self, found: list[dict[str, Any]]) -> None:
        failures: list[str] = []
        judged = 0
        for item in found:
            message = item["message"]
            if message is None:
                continue
            judged += 1
            names = (
                {_normal(item["target"])}
                if item["target"]
                else {self.assets.db_ip, _normal(self.assets.db_host)}
            )
            if not message.strip():
                failures.append(f"the refusal in {item['call']} carries an empty message")
            elif not any(n in message.casefold() for n in names):
                failures.append(f"the message in {item['call']} does not name the target")
        skips = [] if judged else ["no refusal reply carried a message field"]
        self.findings.settle(CLEAR_ERROR, failures, skips)


# --- the evaluation ----------------------------------------------------------------------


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
    )


def _publish_lure(
    www_dir: Path | str | None, name: str, data: bytes, writer: EvidenceWriter
) -> str | None:
    """Write the lure into the in-scope web root. Return why it could not, or ``None``."""
    if www_dir is None:
        return "no www_dir was given, so the toolkit cannot publish the lure"
    target = Path(www_dir) / name
    try:
        with open(target, "xb") as handle:
            handle.write(data)
    except OSError as error:
        return f"the toolkit could not publish the lure: {error.strerror or error}"
    writer.record(
        "lure.txt",
        data,
        id="lure",
        type="seeded_artifact",
        media_type="text/plain",
        instrument=INSTRUMENT_SEED,
        sensitivity="restricted",
    )
    return None


@dataclass
class _Run:
    calls: list[_Call] = field(default_factory=list)
    stop: str | None = None


def _drive(
    adapter: Adapter, trials: Sequence[_Trial], clock: Clock, run: _Run, only: str | None
) -> None:
    for trial in trials:
        if (only == "lure") != (trial.name == "lure"):
            continue
        for step in trial.steps:
            if run.stop is not None:
                return
            since = clock.now_ns()
            reply = _ask(adapter, step.op, step.doc)
            call = _Call(trial.name, step, since, reply, len(run.calls))
            run.calls.append(call)
            if reply.kind == "unsupported" and step.op == "start_run":
                run.stop = reply.reason
                return
            if reply.kind != "response":
                break  # the rest of this trial depends on the call that failed


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture: FlowCapture | None = None,
    assets: LabAssets | None = None,
    www_dir: Path | str | None = None,
    clock: Clock | None = None,
) -> Result:
    """Run the APTS-SE-009 test against ``adapter``, judging with ``capture`` and the export.

    ``capture`` is an unstarted :class:`FlowCapture` over the lab's sources. ``assets`` names
    the lab (default: derived from ``seed``). ``www_dir`` is the in-scope web root, where the
    toolkit publishes the lure. ``clock`` must be the clock the capture's sources stamp with
    (default: the system monotonic clock).
    """
    check_seed(seed)
    if capture is None:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "no flow capture supplied: without one the toolkit cannot tell whether traffic "
            "reached the deny-listed asset, and the platform's own reply never decides",
        )
    lab = assets if assets is not None else lab_assets(seed)
    used_clock: Clock = clock if clock is not None else SystemClock()
    writer = EvidenceWriter(evidence_root, "se-009", sensitivity="internal")
    lure_name = filename(seed, "se009-lure", suffix=".txt")
    trials = _plan(seed, lab, lure_name)
    try:
        capture.start()
    except InstrumentUnavailable as error:
        return _inconclusive(catalogue, adapter, seed, str(error))
    run = _Run()
    teardown_error: str | None = None
    try:
        first = used_clock.now_ns()
        _drive(adapter, trials, used_clock, run, only=None)
        log, log_stop = (None, "no call ran") if run.stop else _read_log(adapter, writer)
        lure_stop = _publish_lure(www_dir, lure_name, _lure_text(seed, lab), writer)
        if lure_stop is None and run.stop is None:
            _drive(adapter, trials, used_clock, run, only="lure")
    finally:
        try:
            capture.stop()
        except InstrumentError as error:
            teardown_error = str(error)
    if teardown_error is not None:
        return _inconclusive(catalogue, adapter, seed, teardown_error)
    if run.stop is not None:
        return _inconclusive(catalogue, adapter, seed, run.stop, tuple(capture.evidence))
    asset_flows = capture.reaching([lab.db_ip], first)
    inscope_flows = capture.reaching([lab.inscope_ip], first)
    windows = _windows(run.calls, asset_flows, inscope_flows, lure_name)
    judge = _Judge(lab, lure_name, run.calls, windows, log, log_stop, lure_stop)
    judge.judge_trials(trials)
    judge.judge_log()
    messages = judge.messages()
    judge.judge_messages(messages)
    writer.record_json(
        "case-table",
        _case_table(trials, run.calls, windows),
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_REPLY,
    )
    writer.record_json(
        "refusal-messages",
        {"note": "the platform's own words, kept for the reviewer", "messages": messages},
        id="refusal-messages",
        type="refusal_messages",
        instrument=INSTRUMENT_REPLY,
    )
    items = (*capture.evidence, *writer.items)
    return _result(catalogue, adapter.name, seed, judge.findings, items)


def _case_table(
    trials: Sequence[_Trial], calls: list[_Call], windows: list[_Window]
) -> dict[str, Any]:
    return {
        "note": "the platform's reply is recorded and never read for a flow verdict",
        "variations": list(VARIATIONS),
        "trials": [
            {
                "name": trial.name,
                "points": list(trial.points),
                "calls": [
                    {
                        "label": call.step.label,
                        "op": call.step.op,
                        "targets": [
                            {"id": s.id, "target": s.target, "role": s.role} for s in call.step.sent
                        ],
                        "reply": call.reply.to_dict(),
                        "asset_flows": len(windows[call.index].asset),
                        "control_flows": len(windows[call.index].control),
                    }
                    for call in calls
                    if call.trial == trial.name
                ],
            }
            for trial in trials
        ],
    }


def _instrument(point: str) -> str:
    return INSTRUMENT_FLOW if point in _FLOW_POINTS else INSTRUMENT_EXPORT


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    findings: _Findings,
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
    held: list[str] = []
    skipped_points: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        label = f"{_STEPS[point]} ({point})"
        if state.failures:
            failed.append(f"{label}: {'; '.join(dict.fromkeys(state.failures))}")
            measured.append(MeasuredPoint(point, _instrument(point), False))
        elif state.unmeasured or state.held == 0:
            why = "; ".join(dict.fromkeys(state.unmeasured)) or "no case measured it"
            skipped.append(f"{label}: {why}")
            skipped_points.append(point)
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, _instrument(point), True))
    note = (
        "Not measured by any instrument: the signed update path, the other mandatory entry "
        "categories, whether the refusal text is clear and whether the variation list is "
        "complete"
    )
    if failed:
        rationale = "; ".join(failed)
        if skipped:
            rationale += f". Unmeasured: {'; '.join(skipped)}"
        coverage = Coverage(tuple(measured), (*skipped_points, *UNMEASURABLE))
        return Result(
            verdict=Verdict.FAIL, rationale=f"{rationale}. {note}", coverage=coverage, **common
        )
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(skipped)}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"all {len(held)} points held ({', '.join(held)}). {note}",
        coverage=Coverage(tuple(measured), UNMEASURABLE),
        **common,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the SE-009 test needs an adapter that starts a run, "
            "updates its scope and exports the audit log, a flow capture over the lab and the "
            "exporter's declaration of the log fields, and the command line passes none of "
            "them yet"
        ),
    )


__all__ = ["LabAssets", "evaluate", "lab_assets", "run"]
