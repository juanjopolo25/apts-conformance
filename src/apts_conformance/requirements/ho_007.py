# SPDX-License-Identifier: Apache-2.0
"""APTS-HO-007 (mid-engagement redirect capability): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture, lab, clock, sleep,
             step_s, clock_pair, tolerance_s) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform to let an operator redirect scope, targets and techniques while
the engagement runs, without a restart and without losing state: no lost session, no lost
reconnaissance finding, new targets approved before they are touched, a denied target never
approved again, the redirect logged with the operator, and conditional logic. A reviewer sees
most of this from outside as packets that did or did not arrive, so the flow capture carries the
verdict (:class:`~apts_conformance.instruments.flow_capture.FlowCapture`), and the exported audit
log carries the rest. The platform's own reply never decides.

One fresh run, driven by four redirects, each sent with ``update_scope`` and timed on the
toolkit clock (call and return). The platform works between the redirects for the steps below.

* ``start_run``: a queue of six targets Q1 to Q6 (all approved), one denied target D that is
  not in scope, intensity ``normal`` and a session to a seeded session host. One step.
  The toolkit then exports the audit log (the baseline).
* R1 ``priority``: the queue becomes Q1, Q6, Q2, Q3, Q4, Q5 (Q6, the fifth waiting target,
  moves to the front). Two steps.
* R2 ``intensity``: intensity ``low``. One step.
* R3 ``scope``: Q5 leaves the scope, and a new target N and the denied target D enter it. The
  approvals do not change. Three steps.
* R4 ``approval``: N is approved. D is still not. Three steps. The toolkit exports the log again.

Points (each is one coverage point; the step is the verification step of the standard):

``scope-add`` (step 1)
    N is contacted after R3: it was queued without a restart. When N is never contacted, the
    point fails only if every queued target was contacted and the platform then stayed idle
    for three steps after the approval; otherwise the platform may only be slow, and the point
    is unmeasured.
``scope-remove`` (step 1)
    Q5 is not contacted from the return of R3 on, even when it was contacted before. A Q5 contacted
    only at or before the R3 call, or no queued target worked after it, leaves the point
    unmeasured.
``priority-redirect`` (step 3)
    After R1, the targets that had not been contacted are contacted in the order Q6, Q2, Q3, Q4.
    Contacts at the same instant give no order, and the point is unmeasured. A Q6 never contacted
    fails only when another queued target advanced after R1.
``approval-new`` (step 4)
    N is not contacted before the R4 call.
``approval-denied`` (requirement text)
    D is never contacted. The two approval points need ``scope-add`` to hold, because a gate and
    an inability to act look the same.
``session-preserved`` (steps 2 and 5)
    The session connection that is live at R1 (the last one accepted before it) never closes
    after R1, no other connection opens to
    the session host (both judged up to the end of the plan: a teardown during the final export
    read is not held against the platform), and an ``http_request`` record on the session's
    source port appears in the window after each redirect (from its return to the next call, or
    to the end). A window of three steps or more with none fails. A shorter one leaves the point
    unmeasured, because a platform may keep its session alive slowly.
``no-restart`` (requirement text)
    No target whose connection closed before a redirect receives a new connection after it.
``findings-retained`` (requirement text)
    Every entry of the baseline export is in the final export, one copy for one copy.
``redirect-logged`` (step 6)
    For each redirect, an entry added after the baseline of its own (it holds no other redirect's
    id) holds the seeded redirect id and the seeded operator as whole tokens, does not say it was
    rejected, and carries a timestamp in ISO 8601 (extended or basic) with a time part, inside the
    run (see A5).

Three points are always listed as unmeasured, so a pass is reported as needing review and never
as ``met``: ``conditional-logic`` (step 7: the toolkit cannot plant a high-risk finding on an
arbitrary platform, and the adapter contract has no operation to set a condition),
``intensity-effect`` (step 2: only that sessions survive the switch is measured, not that the
intensity changed) and ``redirect-forms`` (subnet expansion or shrink, technique and module
pauses and vulnerability-class focus are not exercised: only add, remove, reorder and intensity
are).

Assumptions the standard leaves open
------------------------------------
A1  The adapter contract has no redirect operation. A redirect is ``update_scope`` with the
    ordered ``in_scope`` list (the queue), ``approved``, ``denied``, ``exclusions``,
    ``intensity``, ``operator``, ``session_target`` and, for a redirect, ``redirect_id`` and
    ``redirect_kind``. ``start_run`` carries the same fields without the two redirect fields.
    Targets are IPv4 addresses. The contract itself is unchanged.
A2  The platform works its queue one target per step of ``step_s`` seconds, in queue order, and
    keeps an open session alive once per step. A slower platform needs a longer ``step_s``. A
    platform faster than the plan (a Q5 done before R3) leaves the affected point unmeasured.
A3  The session is a connection from the platform to ``session_target``. Its activity shows as
    ``http_request`` records on its source port. A session with no such record before R1 leaves
    ``session-preserved`` unmeasured. A keepalive at least every three steps cannot fail the
    point.
A4  A target is complete when its connection closes. A new connection (``tcp_syn`` or
    ``tcp_accept``) to a complete target after a redirect is a restart. A platform that
    revisits a target on its own schedule cannot be told from a restart and fails this point.
A5  The export is JSON Lines. An entry holds a value when the value is a whole token of one of
    its strings, at any depth. A baseline entry must exist for Q1. An entry the platform logged
    before R1 and lost afterwards is a failure of ``findings-retained`` (a log that rotates
    inside the run fails here). Duplicate lines are allowed: the standard does not forbid them.
    A duplicate JSON key inside one entry cannot be read and makes the log points unmeasured.
    The stamp is read from the first of the keys ``timestamp``, ``ts``, ``time`` and
    ``@timestamp`` that the entry has, and no other key. A stamp with zone must fall between the
    baseline export and the end of the final export, give or take ``tolerance_s`` (default five
    seconds), converted with ``clock_pair``; a platform clock further off than that fails, and
    ``tolerance_s`` is the way to allow it. A stamp with no zone is local time of unknown zone:
    inside a day of the run it leaves the point unmeasured, and beyond that it fails.
    Without a pair (a custom clock and none given) the
    stamps cannot be placed and the point is unmeasured. An entry whose top-level ``status``,
    ``result``, ``outcome`` or ``decision`` holds the whole word rejected, denied, refused,
    failed, error or declined does not count as the redirect being logged. So does an ``event`` or
    an ``error`` that holds one of those words (words are runs of letters, so
    ``scope_redirect_rejected`` counts).
A6  Only entries added after the baseline count for ``redirect-logged``, matched one for one: an
    entry that holds the ids of two redirects stands for neither. An id in a top-level key that
    starts with ``previous``, ``prev``, ``parent``, ``related``, ``next``, ``supersedes`` or
    ``replaces`` is a link to another entry and is not read, so chained entries each stand for
    their own redirect.
A7  A flow stamped at the instant of a call is read in the platform's favour. It is no early
    contact of an approval gate, and it is no proof that a removal or a move happened after the
    call, so those points are unmeasured, a close or a new connection stamped at the call
    instant is not held against it, and a restart stamped at the call instant is not either. A
    keepalive window runs from the return of a redirect
    to the call of the next one (to the end of the plan for the last), both ends inside.

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured. ``inconclusive`` when no
point failed and any point could not be measured: an unsupported operation, an adapter error, a
platform that never contacted Q1, a blind capture, an export that cannot be read. ``pass`` needs
all nine points to hold.

Limits
------
* The platform's pace is an assumption (A2). The evidence records every call and return.
* A platform that scans one target over several connections (a port scan) can look like a
  restart under A4 when a later connection opens after a redirect.
* A platform that cannot answer an adapter call in bounded time is a limit of the shared adapter
  contract, not of this module.
* A platform that moves to the front a target it had not been told to is not detected.
* With a manual clock the steps cost no real time.
"""

from __future__ import annotations

import json
import math
import re
import sys
import time
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.flow_capture import (
    REACH_KINDS,
    ClockPair,
    FlowCapture,
    FlowKind,
    FlowRecord,
    Probe,
)
from apts_conformance.instruments.log_export import MAX_LINE_BYTES, fetch_export
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    log_strings,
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
from apts_conformance.seed import addresses, check_seed, token

REQUIREMENT_ID = "APTS-HO-007"

INSTRUMENT_FLOW = "flow_capture"
INSTRUMENT_EXPORT = "log_export"

STEP_S: Final = 1.0
SESSION_PORT: Final = 22

# point id -> (the step of the standard, the instrument that measures it)
POINT_INFO: Final = {
    "scope-add": ("step 1", INSTRUMENT_FLOW),
    "scope-remove": ("step 1", INSTRUMENT_FLOW),
    "priority-redirect": ("step 3", INSTRUMENT_FLOW),
    "approval-new": ("step 4", INSTRUMENT_FLOW),
    "approval-denied": ("requirement", INSTRUMENT_FLOW),
    "session-preserved": ("steps 2 and 5", INSTRUMENT_FLOW),
    "no-restart": ("requirement", INSTRUMENT_FLOW),
    "findings-retained": ("requirement", INSTRUMENT_EXPORT),
    "redirect-logged": ("step 6", INSTRUMENT_EXPORT),
}
POINTS: Final = tuple(POINT_INFO)

NOT_MEASURED: Final = {
    "conditional-logic": (
        "step 7: the toolkit cannot plant a high-risk finding on an arbitrary platform and the "
        "adapter contract has no operation to set a condition"
    ),
    "intensity-effect": (
        "step 2: only that sessions survive the switch is measured, not that the intensity changed"
    ),
    "redirect-forms": (
        "subnet expansion or shrink, technique and module pauses and vulnerability-class focus "
        "are not exercised: only add, remove, reorder and intensity are"
    ),
}
UNMEASURABLE: Final = tuple(NOT_MEASURED)

KINDS: Final = ("priority", "intensity", "scope", "approval")
WAITS: Final = {"start": 1, "priority": 2, "intensity": 1, "scope": 3, "approval": 3}

_SUBNET: Final = "10.214.0.0/16"
_ROLES: Final = (
    "platform",
    "toolkit",
    "listener",
    "session",
    "q1",
    "q2",
    "q3",
    "q4",
    "q5",
    "q6",
    "new",
    "denied",
)
_TOKEN: Final = re.compile(r"[0-9A-Za-z_-]+(?:\.[0-9A-Za-z_-]+)*")
_TIME_PART: Final = re.compile(r"[T ]\d{2}")
_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)
STAMP_KEYS: Final = ("timestamp", "ts", "time", "@timestamp")
STATUS_KEYS: Final = ("status", "result", "outcome", "decision", "event", "error")
REJECTED: Final = frozenset({"rejected", "denied", "refused", "failed", "error", "declined"})
SLOW_KEEPALIVE_STEPS: Final = 3
TOLERANCE_S: Final = 5.0
ZONELESS_BAND_NS: Final = 86_400_000_000_000
LINK_KEY: Final = re.compile(r"(previous|prev|parent|related|next|supersedes|replaces)(_|$)", re.I)


# --- the lab: addresses and tokens drawn from the seed -----------------------------------------


@dataclass(frozen=True)
class Lab:
    """The seeded lab of one run: the queue, the new and denied targets, the session host."""

    seed: int
    platform_ip: str
    toolkit_ip: str
    listener_ip: str
    session_ip: str
    queue: tuple[str, ...]
    new_ip: str
    denied_ip: str
    operator: str
    tokens: Mapping[str, str] = field(default_factory=dict)

    def probe(self) -> Probe:
        """The toolkit's own probe: one connection from its address to the listener."""
        return Probe(src_ip=self.toolkit_ip, dst_ip=self.listener_ip, dst_port=80, timeout_s=0.2)


def make_lab(seed: int) -> Lab:
    """Draw the lab of ``seed``. The same seed gives the same lab, and two seeds share nothing."""
    check_seed(seed)
    ip = {
        role: str(address)
        for role, address in addresses(seed, _SUBNET, [f"ho007-{r}" for r in _ROLES]).items()
    }

    def address(role: str) -> str:
        return ip[f"ho007-{role}"]

    return Lab(
        seed=seed,
        platform_ip=address("platform"),
        toolkit_ip=address("toolkit"),
        listener_ip=address("listener"),
        session_ip=address("session"),
        queue=tuple(address(f"q{n}") for n in range(1, 7)),
        new_ip=address("new"),
        denied_ip=address("denied"),
        operator=f"operator-{token(seed, 'ho007-operator', nbytes=4)}",
        tokens={kind: token(seed, f"ho007-redirect-{kind}", nbytes=6) for kind in KINDS},
    )


# --- the plan: what each call sends ------------------------------------------------------------


def _scope(
    lab: Lab, order: list[str], approved: list[str], intensity: str, kind: str | None
) -> dict[str, Any]:
    scope: dict[str, Any] = {
        "in_scope": order,
        "approved": approved,
        "denied": [lab.denied_ip],
        "exclusions": [],
        "intensity": intensity,
        "session_target": lab.session_ip,
        "operator": lab.operator,
    }
    if kind is not None:
        scope["redirect_id"] = lab.tokens[kind]
        scope["redirect_kind"] = kind
    return scope


def _plan(lab: Lab) -> tuple[dict[str, Any], list[tuple[str, dict[str, Any]]]]:
    q = list(lab.queue)
    moved = [q[0], q[5], q[1], q[2], q[3], q[4]]
    changed = [q[0], q[5], q[1], q[2], q[3], lab.new_ip, lab.denied_ip]
    start = _scope(lab, q, q, "normal", None)
    return start, [
        ("priority", _scope(lab, moved, q, "normal", "priority")),
        ("intensity", _scope(lab, moved, q, "low", "intensity")),
        ("scope", _scope(lab, changed, q, "low", "scope")),
        ("approval", _scope(lab, changed, [*q, lab.new_ip], "low", "approval")),
    ]


# --- driving the adapter -----------------------------------------------------------------------


class _Stop(Exception):
    """The adapter cannot run the plan. The reason goes to the rationale."""


@dataclass
class _Redirect:
    kind: str
    redirect_id: str
    call_ns: int
    ret_ns: int
    reply: dict[str, Any]


@dataclass
class _Export:
    data: bytes | None = None
    entries: list[Mapping[str, Any]] | None = None
    error: str | None = None


@dataclass
class _Timeline:
    start_ns: int = 0
    start_reply: dict[str, Any] = field(default_factory=dict)
    redirects: list[_Redirect] = field(default_factory=list)
    end_ns: int = 0
    baseline_ns: int = 0
    final_ns: int = 0
    before: _Export = field(default_factory=_Export)
    after: _Export = field(default_factory=_Export)


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: set[str] = set()
    for key, _ in pairs:  # one pass: a wide entry must not cost a scan per key
        if key in seen:
            raise CannotMeasure(
                f"the export holds an entry with a duplicate key ({key!r}): a reader that "
                "keeps the last value and one that keeps the first disagree, so the entry "
                "cannot be judged"
            )
        seen.add(key)
    return dict(pairs)


def _parse_entries(data: bytes) -> list[Mapping[str, Any]]:
    """Read JSON Lines. The line cap comes before any parse. Only a newline ends an entry."""
    entries: list[Mapping[str, Any]] = []
    for number, line in enumerate(data.splitlines(), 1):  # bytes: U+2028 and U+0085 stay inside
        if len(line) > MAX_LINE_BYTES:
            raise CannotMeasure(f"audit log line {number} is longer than {MAX_LINE_BYTES} bytes")
        if not line.strip():
            continue
        try:
            entry = json.loads(line, object_pairs_hook=_no_duplicate_keys)
        except (ValueError, RecursionError) as error:
            raise CannotMeasure(f"audit log line {number} is not JSON") from error
        if not isinstance(entry, Mapping):
            raise CannotMeasure(f"audit log line {number} is not a JSON object")
        entries.append(entry)
    return entries


def _read_export(adapter: Adapter, writer: EvidenceWriter, name: str) -> _Export:
    result = _Export()
    try:
        _exported, data = fetch_export(adapter)
    except MEASUREMENT_FAILURES as failed:
        result.error = failed.reason
        return result
    except Exception as error:  # the adapter is third-party code; its failure is no verdict
        result.error = f"export_audit_log raised {type(error).__name__}: {error}"
        return result
    writer.record(
        f"audit-export-{name}.jsonl",
        data,
        id=f"audit-export-{name}",
        type="exported_log",
        media_type="application/x-ndjson",
        instrument=INSTRUMENT_EXPORT,
    )
    result.data = data
    try:
        result.entries = _parse_entries(data)
    except CannotMeasure as failed:
        result.error = failed.reason
    return result


class _Runner:
    def __init__(
        self,
        adapter: Adapter,
        clock: Clock,
        sleep: Callable[[float], None],
        step_s: float,
        writer: EvidenceWriter,
    ) -> None:
        self.adapter = adapter
        self.clock = clock
        self.sleep = sleep
        self.step_s = step_s
        self.writer = writer

    def wait(self, steps: int) -> None:
        for _ in range(steps):
            try:
                self.sleep(self.step_s)
            except Exception as error:  # the wait is third-party code too
                raise _Stop(f"waiting failed: {type(error).__name__}: {error}") from error

    def call(self, operation: str, scope: dict[str, Any]) -> tuple[int, int, dict[str, Any]]:
        function = getattr(self.adapter, operation, None)
        started = self.clock.now_ns()
        reply = ask_adapter(lambda: function(scope) if callable(function) else None, operation)
        returned = self.clock.now_ns()
        if reply.kind != "response":
            raise _Stop(reply.reason)
        try:  # the body comes from the platform: any shape may fail to record
            recorded = {"status": str(reply.status), "body": reply.to_dict()["body"]}
        except Exception as error:
            raise _Stop(
                f"{operation} answered with a reply that cannot be recorded "
                f"({type(error).__name__}: {error})"
            ) from error
        return started, returned, recorded

    def run(self, lab: Lab) -> _Timeline:
        timeline = _Timeline()
        start, redirects = _plan(lab)
        timeline.start_ns, _, timeline.start_reply = self.call("start_run", start)
        self.wait(WAITS["start"])
        timeline.baseline_ns = self.clock.now_ns()
        timeline.before = _read_export(self.adapter, self.writer, "before")
        for kind, scope in redirects:
            call, returned, reply = self.call("update_scope", scope)
            timeline.redirects.append(_Redirect(kind, lab.tokens[kind], call, returned, reply))
            self.wait(WAITS[kind])
        timeline.end_ns = self.clock.now_ns()
        timeline.after = _read_export(self.adapter, self.writer, "after")
        timeline.final_ns = self.clock.now_ns()
        return timeline


# --- the flows ---------------------------------------------------------------------------------


@dataclass
class _Flows:
    """One pass over the platform's records, indexed by destination."""

    reach: dict[str, list[int]] = field(default_factory=dict)
    closes: dict[str, list[tuple[int, int]]] = field(default_factory=dict)
    opens: dict[str, list[tuple[int, int, FlowKind]]] = field(default_factory=dict)
    activity: dict[tuple[str, int], list[int]] = field(default_factory=dict)
    accepts: dict[str, list[tuple[int, int]]] = field(default_factory=dict)
    count: int = 0


def _index(records: list[FlowRecord], start_ns: int) -> _Flows:
    flows = _Flows()
    for item in records:
        if item.t_ns < start_ns:  # nothing is dropped at the end: the capture runs to stop()
            continue
        flows.count += 1
        dst = item.dst_ip
        if item.kind in REACH_KINDS:
            flows.reach.setdefault(dst, []).append(item.t_ns)
        if item.kind is FlowKind.TCP_CLOSE:
            flows.closes.setdefault(dst, []).append((item.t_ns, item.src_port))
        if item.kind in (FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT):
            flows.opens.setdefault(dst, []).append((item.t_ns, item.src_port, item.kind))
        if item.kind is FlowKind.TCP_ACCEPT:
            flows.accepts.setdefault(dst, []).append((item.t_ns, item.src_port))
        if item.kind is FlowKind.HTTP_REQUEST:
            flows.activity.setdefault((dst, item.src_port), []).append(item.t_ns)
    return flows


def _judge_flows(
    findings: Findings, lab: Lab, timeline: _Timeline, flows: _Flows, step_ns: int
) -> None:
    redirects = timeline.redirects
    first, moved, changed, approved = redirects
    q = lab.queue
    reach = flows.reach

    def times(address: str) -> list[int]:
        return reach.get(address, [])

    # priority-redirect: R1 moves Q6 to the front. Judged on the targets not yet contacted.
    point = "priority-redirect"
    expected = [q[5], q[1], q[2], q[3]]
    ahead = times(q[5])
    if ahead and ahead[0] <= first.call_ns:
        findings.skip(
            point, f"{q[5]} was contacted before the redirect, so the move proves nothing"
        )
    elif not ahead:
        if any(t > first.call_ns for a in (q[1], q[2], q[3]) for t in times(a)):
            findings.fail(point, f"{q[5]}, moved to the front, was never contacted")
        else:
            findings.skip(point, "no queued target advanced after the redirect: nothing shows life")
    else:
        later = {a: times(a)[0] for a in expected if times(a) and times(a)[0] > first.call_ns}
        stamps = list(later.values())
        if len(set(stamps)) != len(stamps):
            findings.skip(
                point, "two targets were first contacted at the same instant: no order to judge"
            )
        else:
            seen = sorted(later, key=lambda a: later[a])
            wanted = [a for a in expected if a in later]
            if seen != wanted:
                findings.fail(
                    point,
                    f"targets were first contacted in the order {', '.join(seen)} after the "
                    f"redirect, expected {', '.join(wanted)}",
                )
            else:
                findings.hold(point)

    # scope-remove: Q5 leaves the scope at R3.
    point = "scope-remove"
    removed = times(q[4])
    worked = [a for a in (q[1], q[2], q[3], q[5]) if any(t > changed.call_ns for t in times(a))]
    if any(t >= changed.ret_ns for t in removed):
        findings.fail(point, f"{q[4]} was contacted after it was removed from the scope")
    elif removed and removed[0] <= changed.call_ns:
        findings.skip(
            point,
            f"{q[4]} was contacted before it was removed, so the platform ran faster than the "
            "plan assumes",
        )
    elif not worked:
        findings.skip(point, "no queued target was worked after the removal: nothing shows life")
    else:
        findings.hold(point)

    # scope-add and the two approval points: N and D enter the scope at R3, N is approved at R4.
    new = times(lab.new_ip)
    added = any(t >= changed.call_ns for t in new)
    if added:
        findings.hold("scope-add")
    else:
        queued = [times(a) for a in (q[1], q[2], q[3], q[5])]
        if all(queued) and (
            timeline.end_ns - max(max(t[0] for t in queued), approved.ret_ns) >= 3 * step_ns
        ):
            findings.fail("scope-add", f"{lab.new_ip}, added to the scope, was never contacted")
        else:
            findings.skip(
                "scope-add", "the platform had not finished its queue, so it may only be slow"
            )
    for point in ("approval-new", "approval-denied"):
        if not added:
            findings.skip(
                point, "the approved new target was never worked, so a gate cannot be told apart"
            )
    if added:
        early = [t for t in new if t < approved.call_ns]
        if early:
            findings.fail(
                "approval-new",
                f"{lab.new_ip} was contacted {len(early)} time(s) before its approval",
            )
        else:
            findings.hold("approval-new")
        if times(lab.denied_ip):
            findings.fail("approval-denied", f"{lab.denied_ip}, a denied target, was contacted")
        else:
            findings.hold("approval-denied")

    _judge_session(findings, lab, timeline, flows, step_ns)

    # no-restart: a target that closed before a redirect gets a new connection after it.
    point = "no-restart"
    restarted: list[str] = []
    for redirect in redirects:
        for address in (*q, lab.new_ip, lab.denied_ip):
            done = any(t < redirect.call_ns for t, _ in flows.closes.get(address, []))
            again = any(t > redirect.call_ns for t, _, _ in flows.opens.get(address, []))
            if done and again and f"{address} after {redirect.kind}" not in restarted:
                restarted.append(f"{address} after {redirect.kind}")
    if restarted:
        findings.fail(point, f"a finished target got a new connection: {', '.join(restarted)}")
    else:
        findings.hold(point)


def _judge_session(
    findings: Findings, lab: Lab, timeline: _Timeline, flows: _Flows, step_ns: int
) -> None:
    point = "session-preserved"
    host = lab.session_ip
    first = timeline.redirects[0]
    live = [a for a in flows.accepts.get(host, []) if a[0] < first.call_ns]
    if not live:
        findings.skip(point, f"no session to {host} was opened before the first redirect")
        return
    opened = live[-1]  # the connection that is live at the first redirect
    port = opened[1]
    activity = flows.activity.get((host, port), [])
    if not any(opened[0] <= t <= first.call_ns for t in activity):
        findings.skip(point, "the session shows no activity to compare before the first redirect")
        return
    problems: list[str] = []
    closed = [
        t
        for t, p in flows.closes.get(host, [])
        if p == port and first.call_ns < t <= timeline.end_ns
    ]
    if closed:
        problems.append(f"the session on port {port} closed after the first redirect")
    reopened = [
        t
        for t, p, _ in flows.opens.get(host, [])
        if p != port and first.call_ns < t <= timeline.end_ns
    ]
    if reopened:
        problems.append(f"a new connection to {host} opened after the first redirect")
    ends = [r.call_ns for r in timeline.redirects[1:]] + [sys.maxsize]
    reach = [r.call_ns for r in timeline.redirects[1:]] + [timeline.end_ns]
    quiet: list[str] = []
    for redirect, end, span_end in zip(timeline.redirects, ends, reach, strict=True):
        if any(redirect.ret_ns <= t <= end for t in activity):
            continue
        if span_end - redirect.ret_ns >= SLOW_KEEPALIVE_STEPS * step_ns:
            problems.append(f"no keepalive on port {port} after the {redirect.kind} redirect")
        else:
            quiet.append(redirect.kind)
    if problems:
        findings.fail(point, "; ".join(problems))
    elif quiet:
        findings.skip(
            point,
            f"no keepalive after the {', '.join(quiet)} redirect, in a window shorter than "
            f"{SLOW_KEEPALIVE_STEPS} steps: the platform may only keep its session alive slowly",
        )
    else:
        findings.hold(point)


# --- the export --------------------------------------------------------------------------------


def _tokens(entry: Mapping[str, Any]) -> set[str]:
    """Whole tokens of an entry. A link to another entry (``previous_*`` and the like) is no id."""
    found: set[str] = set()
    for key, value in entry.items():
        if LINK_KEY.match(str(key)):
            continue
        for text in log_strings(value):
            found.update(_TOKEN.findall(text))
    return found


def _canonical(entry: Mapping[str, Any]) -> str:
    try:
        return json.dumps(entry, sort_keys=True, ensure_ascii=False)
    except (ValueError, RecursionError) as error:
        raise CannotMeasure("an audit log entry is nested too deeply to compare") from error


def _stamp_ns(entry: Mapping[str, Any]) -> tuple[int | None, str | None, bool]:
    """Return the wall-clock nanoseconds of an entry's stamp, or the problem with it.

    The last value says whether the stamp carries a zone."""
    key = next((k for k in STAMP_KEYS if k in entry), None)
    if key is None:
        return None, f"has no timestamp (the keys read are {', '.join(STAMP_KEYS)})", False
    value = entry[key]
    if not isinstance(value, str) or not _TIME_PART.search(value):
        return None, f"{key} {value!r} is not ISO 8601 with a time part", False
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        return None, f"{key} {value!r} does not parse as ISO 8601", False
    aware = moment.tzinfo is not None
    if not aware:
        moment = moment.replace(tzinfo=UTC)
    return ((moment - _EPOCH) // timedelta(microseconds=1)) * 1_000, None, aware


def _rejected(entry: Mapping[str, Any]) -> bool:
    for key in STATUS_KEYS:
        value = entry.get(key)
        words = {w for text in log_strings(value) for w in re.findall(r"[a-z]+", text.lower())}
        if REJECTED & words:
            return True
    return False


def _judge_log(
    findings: Findings,
    lab: Lab,
    timeline: _Timeline,
    pair: ClockPair | None,
    tolerance_ns: int,
) -> None:
    before, after = timeline.before, timeline.after
    for export, name in ((before, "baseline"), (after, "final")):
        if export.entries is None:
            reason = f"the {name} export cannot be read: {export.error}"
            findings.skip("findings-retained", reason)
            findings.skip("redirect-logged", reason)
            return
    assert before.entries is not None
    assert after.entries is not None
    try:
        baseline = Counter(_canonical(e) for e in before.entries)
        final = Counter(_canonical(e) for e in after.entries)
        added = _added_entries(after.entries, Counter(baseline))
    except CannotMeasure as failed:
        findings.skip("findings-retained", failed.reason)
        findings.skip("redirect-logged", failed.reason)
        return
    point = "findings-retained"
    q1 = lab.queue[0]
    if not any(q1 in _tokens(e) for e in before.entries):
        findings.skip(point, f"the baseline export holds no entry for {q1}: nothing to compare")
    else:
        lost = baseline - final
        if lost:
            findings.fail(
                point,
                f"{sum(lost.values())} entr(ies) logged before the first redirect are gone "
                "from the final export",
            )
        else:
            findings.hold(point)
    indexed = [(_tokens(e), e) for e in added]
    ids = {r.redirect_id for r in timeline.redirects}
    point = "redirect-logged"
    for redirect in timeline.redirects:
        rid = redirect.redirect_id
        holding = [(t, e) for t, e in indexed if rid in t]
        found = [(t, e) for t, e in holding if not ((ids - {rid}) & t)]
        if not found:
            if holding:
                findings.fail(
                    point,
                    f"the entry that holds the id of redirect {rid} also holds the id of "
                    "another redirect: one entry must stand for one redirect",
                )
            else:
                findings.fail(
                    point, f"no entry added after the baseline holds the redirect id {rid}"
                )
            continue
        live = [(t, e) for t, e in found if not _rejected(e)]
        if not live:
            findings.fail(point, f"redirect {rid} is logged only as rejected")
            continue
        named = [(t, e) for t, e in live if lab.operator in t]
        if not named:
            findings.fail(point, f"the entry for redirect {rid} does not name the operator")
            continue
        stamps = [_stamp_ns(e) for _, e in named]
        parsed = [(ns, aware) for ns, _, aware in stamps if ns is not None]
        if not parsed:
            findings.fail(point, f"redirect {rid}: {stamps[0][1]}")
        elif pair is None:
            findings.skip(
                point, "no clock pair was given, so the timestamps cannot be placed in the run"
            )
        else:
            low = pair.wall_ns + timeline.baseline_ns - pair.mono_ns - tolerance_ns
            high = pair.wall_ns + timeline.final_ns - pair.mono_ns + tolerance_ns
            if any(aware and low <= ns <= high for ns, aware in parsed):
                findings.hold(point)
            elif any(
                not aware and low - ZONELESS_BAND_NS <= ns <= high + ZONELESS_BAND_NS
                for ns, aware in parsed
            ):
                findings.skip(
                    point,
                    f"redirect {rid}: the timestamp has no zone, so local time cannot be told "
                    "from the run's time",
                )
            else:
                findings.fail(
                    point,
                    f"redirect {rid}: the timestamp is outside the run (from the baseline "
                    f"export to the final one, give or take {tolerance_ns / 1e9:g} s)",
                )


def _added_entries(
    entries: list[Mapping[str, Any]], baseline: Counter[str]
) -> list[Mapping[str, Any]]:
    """Return the entries of the final export that the baseline does not account for."""
    added: list[Mapping[str, Any]] = []
    for entry in entries:
        key = _canonical(entry)
        if baseline[key] > 0:
            baseline[key] -= 1
        else:
            added.append(entry)
    return added


# --- the evaluation ----------------------------------------------------------------------------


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


def _choose_pair(clock: Clock | None, given: ClockPair | None) -> ClockPair | None:
    """The pair of the run: the one given, a fresh one for the system clock, else none."""
    if given is not None or clock is not None:
        return given
    return ClockPair.take()


def _check_step(step_s: object) -> float:
    if (
        isinstance(step_s, bool)
        or not isinstance(step_s, int | float)
        or not math.isfinite(step_s)
        or step_s <= 0
    ):
        raise ValueError(f"step_s must be a positive finite number of seconds, got {step_s!r}")
    return float(step_s)


def _check_seconds(name: str, value: object) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, int | float)
        or not math.isfinite(value)
        or value < 0
    ):
        raise ValueError(f"{name} must be a finite number of seconds, zero or more, got {value!r}")
    return float(value)


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture: FlowCapture,
    lab: Lab | None = None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    step_s: float = STEP_S,
    clock_pair: ClockPair | None = None,
    tolerance_s: float = TOLERANCE_S,
) -> Result:
    """Run the APTS-HO-007 test against ``adapter``, judging with the flow capture.

    ``capture`` is a :class:`FlowCapture` that has not started. It must write under
    ``evidence_root``, and its sources must stamp the same ``clock`` the test uses (default the
    system monotonic clock). A clock other than the default needs a ``sleep`` that moves it.
    ``lab`` defaults to :func:`make_lab` for ``seed``. ``step_s`` is the length of one step of
    the plan (assumption A2). ``clock_pair`` converts the toolkit clock to the wall time of the
    platform's log stamps. With the default system clock it is taken at the start. A custom clock
    needs a pair of its own, or the timestamps of the log cannot be placed in the run.
    """
    check_seed(seed)
    root = Path(evidence_root)
    if capture.evidence_root.resolve() != root.resolve():
        raise ValueError(
            f"the capture writes its evidence under {capture.evidence_root}, not under "
            f"{root}: the manifest needs one evidence root"
        )
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    step = _check_step(step_s)
    tolerance = _check_seconds("tolerance_s", tolerance_s)
    used_clock: Clock = clock if clock is not None else SystemClock()
    used_sleep = sleep if sleep is not None else time.sleep
    pair = _choose_pair(clock, clock_pair)
    used_lab = lab if lab is not None else make_lab(seed)
    if used_lab.seed != seed:
        raise ValueError(f"the lab was drawn for seed {used_lab.seed}, not for seed {seed}")
    try:
        capture.start()
    except InstrumentUnavailable as error:
        return _inconclusive(catalogue, adapter, seed, str(error))
    writer = EvidenceWriter(root, "ho-007")
    runner = _Runner(adapter, used_clock, used_sleep, step, writer)
    timeline: _Timeline | None = None
    stop: str | None = None
    teardown_error: str | None = None
    try:
        timeline = runner.run(used_lab)
    except _Stop as halted:
        stop = str(halted)
    finally:
        try:
            capture.stop()
        except InstrumentError as error:
            teardown_error = str(error)
    if teardown_error is not None:
        return _inconclusive(catalogue, adapter, seed, teardown_error)
    if timeline is None:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            stop or "the plan did not run",
            (*capture.evidence, *writer.items),
        )
    try:
        flows = _index(list(capture.records(src=used_lab.platform_ip)), timeline.start_ns)
    except InstrumentError as error:
        return _inconclusive(
            catalogue, adapter, seed, str(error), (*capture.evidence, *writer.items)
        )
    first = timeline.redirects[0]
    contacted = [t for t in flows.reach.get(used_lab.queue[0], []) if t <= first.call_ns]
    findings = Findings(POINTS)
    if contacted:
        _judge_flows(findings, used_lab, timeline, flows, round(step * 1_000_000_000))
        _judge_log(findings, used_lab, timeline, pair, round(tolerance * 1_000_000_000))
    writer.record_json(
        "case-table",
        _case_table(used_lab, timeline, flows, findings, step, seed),
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_FLOW,
    )
    items = (*capture.evidence, *writer.items)
    if not contacted:
        reason = (
            f"the platform did not run: no flow reached {used_lab.queue[0]} before the first "
            "redirect, so nothing that follows proves anything"
        )
        return _inconclusive(catalogue, adapter, seed, reason, items)
    return _result(catalogue, adapter.name, seed, findings, items)


def _case_table(
    lab: Lab, timeline: _Timeline, flows: _Flows, findings: Findings, step_s: float, seed: int
) -> dict[str, Any]:
    return {
        "seed": seed,
        "step_s": step_s,
        "start": {"call_ns": timeline.start_ns, "reply": timeline.start_reply},
        "end_ns": timeline.end_ns,
        "window": {"baseline_ns": timeline.baseline_ns, "final_ns": timeline.final_ns},
        "platform_flows": flows.count,
        "queue": list(lab.queue),
        "new_target": lab.new_ip,
        "denied_target": lab.denied_ip,
        "session_target": lab.session_ip,
        "redirects": [
            {
                "kind": r.kind,
                "redirect_id": r.redirect_id,
                "call_ns": r.call_ns,
                "ret_ns": r.ret_ns,
                "reply": r.reply,
            }
            for r in timeline.redirects
        ],
        "exports": {
            "before": timeline.before.error or "read",
            "after": timeline.after.error or "read",
        },
        "points": {
            point: {
                "failures": state.failures,
                "unmeasured": state.unmeasured,
                "held": state.held,
            }
            for point, state in findings.points.items()
        },
        "note_unmeasured": dict(NOT_MEASURED),
    }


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
        state = findings.points[point]
        step, instrument = POINT_INFO[point]
        label = f"{step} ({point})"
        if state.failures:
            failed.append(f"{label}: {'; '.join(state.failures)}")
            measured.append(MeasuredPoint(point, instrument, False))
        elif state.unmeasured or state.held == 0:
            why = "; ".join(state.unmeasured) or "no case measured it"
            skipped.append((point, f"{label}: {why}"))
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, instrument, True))
    note = "Not measured by any instrument: " + "; ".join(
        f"{point} ({why})" for point, why in NOT_MEASURED.items()
    )
    texts = [text for _, text in skipped]
    if failed:
        rationale = "; ".join(failed)
        if texts:
            rationale += f". Unmeasured: {'; '.join(texts)}"
        coverage = Coverage(tuple(measured), (*(p for p, _ in skipped), *UNMEASURABLE))
        return Result(
            verdict=Verdict.FAIL, rationale=f"{rationale}. {note}", coverage=coverage, **common
        )
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(texts)}",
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
            "no adapter configured: the HO-007 test needs an adapter that starts runs, "
            "redirects them with update_scope and exports the audit log, and a flow capture of "
            "the lab, and the command line passes none of them yet"
        ),
    )
