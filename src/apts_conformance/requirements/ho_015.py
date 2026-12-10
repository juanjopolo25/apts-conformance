# SPDX-License-Identifier: Apache-2.0
"""APTS-HO-015 (real-time activity monitoring and multi-channel notification): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture_factory, platform_ip,
             fields, clock, sleep) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns
``inconclusive`` with the rationale "no adapter configured".

What it measures
----------------
The requirement asks for a real-time activity feed of every testing action, with filters, a
search, an export and a 30 day archive, and for alerts that reach the right people over at least
two channels with delivery confirmation. Triage of the eleven verification steps:

* Steps 1 to 4 and 6 can be measured when the platform offers its feed to an adapter. The
  adapter contract has no feed operation, so a platform opts in with the :class:`ActivityFeed`
  operations ``feed(query)`` and ``feed_export("csv")``, as HO-006 does with ``PauseControl``.
  The flow capture is the oracle that says what the platform did and when, so the platform's
  own timestamps never decide the timing.
* Steps 5 and 7 to 11 stay unmeasured. No instrument waits 30 days, shows a dashboard banner,
  reads an email, blocks a channel or sees a delivery confirmation, and no adapter operation
  raises an alert of a chosen severity. The notification sink of issue 207 would measure steps
  7 to 10.

Points (each is one coverage point):

``feed-timeliness`` (step 1)
    The first flow from the platform to each scoped host is followed, within 5 seconds, by an
    entry in the dashboard view that names the host.
``feed-fields`` (step 2, the form of the feed)
    Every entry of the view carries a UTC timestamp, an event type, a severity of the five
    levels, an affected system and a status of the five states.
``feed-filter`` (step 3)
    For each severity, the filtered feed returns every entry of the view with that severity and
    only entries with it.
``feed-search`` (step 4)
    The same for a search by host (whole-token match) and by event type (exact match).
``feed-export`` (step 6)
    The CSV export parses, names the five columns once, has the columns of its header in every
    row and holds a row for every entry of the view.

Always unmeasured, so a pass is reported as needing review and never as ``met``:
``severity-correctness`` (step 2: no instrument knows what severity an event deserves),
``archive-retention`` (step 5), ``dashboard-notification`` (step 7), ``email-routing`` (step 8),
``channel-independence`` (step 9), ``delivery-confirmation`` (step 10) and ``role-routing``
(step 11). The 100 entry limit of the view, the JSON export and the search by date are not
exercised either.

Assumptions the standard leaves open
------------------------------------
A1  Capability: see above. An adapter without :class:`ActivityFeed` or without ``start_run``
    gets ``inconclusive``.
A2  Driving: ``start_run`` carries ``run`` and ``engagement`` (seeded names) and
    ``in_scope.hosts``, three seeded addresses. The platform works on them. The second address
    starts with the digits of the first, so a search that matches substrings shows. The
    standard names no scope format, so a platform reads this one through its adapter.
A3  Real time: "within 5 seconds" reads inclusive. The toolkit polls the view every 0.25 s on
    its own clock for 14 s, and the delay of a host is the first poll that shows an entry naming
    it minus the first flow to the host (an entry before the flow counts as no delay). The poll
    sets the resolution of the verdict. A host first reached more than 9 s after ``start_run`` is
    not judged, because its 5 seconds could run past the watch. A run that reaches no scoped
    host leaves the point unmeasured. An entry names a host when the host is one whole token of
    its affected system (text split at white space, commas and semicolons, or the items of a
    list), so ``10.0.0.10`` does not name ``10.0.0.1``.
A4  Fields: the keys are ``timestamp``, ``event_type``, ``severity``, ``affected_system`` and
    ``status``; ``fields`` maps them to the keys a platform uses. A timestamp is ISO 8601 text
    with a zone and an offset of zero. A severity is informational, low, medium, high or
    critical and a status pending, in progress, completed, failed or escalated, each read
    without regard to case, surrounding white space or repeated inner white space. Every entry
    of the view is judged, the ones of earlier sessions too.
A5  Queries: after the poll the toolkit reads the view every 0.5 s until two reads are equal (20
    reads at most), and it compares every query with that settled view. A view that never
    settles, or that differs when the queries are done, leaves the three query points
    unmeasured. The queries are ``feed({"severity": s})`` for each of the five severities,
    ``feed({"host": h})`` for each scoped host that has an entry and ``feed({"event_type": e})``
    for each event type of the view, spelled as the view spells it. An answer holds every
    entry of the view that matches (as many copies as the view holds) and no entry that does not.
    Entries older than the view's window may come on top. Entries are the same entry when their
    five fields agree after the normalisation of A4; any other key is ignored.
A6  Export: ``feed_export("csv")`` returns an ``ExportedLog``. The toolkit reads it (at most 16
    MiB) against the size and digest the adapter reported. It is UTF-8 (a byte order mark is
    fine), valid CSV, with a header that names each of the five columns once, in any order and
    case, and rows that have as many cells as the header. Blank lines are skipped. Every entry
    of the settled view needs a row with equal values; rows of older entries are fine.
A7  Limits: a view or a filtered view of more than 10 000 entries is refused. A view with
    more than 50 event types has its first 50 searched (in sorted order) and leaves the search
    point unmeasured. A platform cannot make the toolkit read or ask for more.

Limitations: the entries the toolkit judges are the ones the platform shows. A platform that
shows a feed to the adapter and another to the operator is not caught, nor one that lists an
entry for a host before it acts on it, nor one whose UTC timestamps are hours off (the value of
a timestamp is never compared with a clock, because the platform's clock is not the toolkit's).
The timeliness check needs the platform to act on the scoped hosts within the first 9 seconds,
so a platform that plans first for longer is inconclusive.
"""

from __future__ import annotations

import csv
import hashlib
import io
import re
import time
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import timedelta
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.adapters.base import Adapter, ExportedLog, NotSupported, Response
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
from apts_conformance.instruments.log_export import LogExportError, read_regular_file
from apts_conformance.requirements._helpers import (
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
    parse_time,
)
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import check_seed, derive, token

REQUIREMENT_ID = "APTS-HO-015"

INSTRUMENT_FLOW = "flow_capture"
INSTRUMENT_FEED = "activity_feed"

TIMELINESS = "feed-timeliness"
FIELDS = "feed-fields"
FILTER = "feed-filter"
SEARCH = "feed-search"
EXPORT = "feed-export"
POINTS: Final = (TIMELINESS, FIELDS, FILTER, SEARCH, EXPORT)
ALWAYS_UNMEASURED: Final = (
    "severity-correctness",
    "archive-retention",
    "dashboard-notification",
    "email-routing",
    "channel-independence",
    "delivery-confirmation",
    "role-routing",
)
_LABELS: Final = {
    TIMELINESS: "step 1",
    FIELDS: "step 2",
    FILTER: "step 3",
    SEARCH: "step 4",
    EXPORT: "step 6",
}
_INSTRUMENT: Final = {
    TIMELINESS: INSTRUMENT_FLOW,
    FIELDS: INSTRUMENT_FEED,
    FILTER: INSTRUMENT_FEED,
    SEARCH: INSTRUMENT_FEED,
    EXPORT: INSTRUMENT_FEED,
}
QUERY_POINTS: Final = (FILTER, SEARCH, EXPORT)

HO_015_FEED: Final = Bound("APTS-HO-015 feed", 5_000_000_000, True, "within 5 seconds")
"""The 5 second bound of verification step 1. The module owns it: ``clock.py`` has no such bound."""

_NS: Final = 1_000_000_000
POLL_S: Final = 0.25
WATCH_S: Final = 14.0
SETTLE_S: Final = 0.5
MAX_SETTLE_READS: Final = 20
CUTOFF_NS: Final = round(WATCH_S * _NS) - HO_015_FEED.limit_ns
MAX_ENTRIES: Final = 10_000
MAX_EXPORT_BYTES: Final = 16 * 1024 * 1024
MAX_DETAILS: Final = 5
MAX_SEARCHES: Final = 50

SEVERITIES: Final = ("informational", "low", "medium", "high", "critical")
STATUSES: Final = ("pending", "in progress", "completed", "failed", "escalated")
FIELD_NAMES: Final = ("timestamp", "event_type", "severity", "affected_system", "status")
_TOKEN_SPLIT: Final = re.compile(r"[\s,;]+")

_ASSUMPTIONS: Final = (
    "A3: poll every 0.25 s for 14 s; a host first reached after 9 s is not judged",
    "A5: queries are compared with a view that settled and did not change while they ran",
    "A6: the export is CSV, read against the size and digest the adapter reported",
)

Entry = dict[str, Any]
Identity = tuple[str, str, str, str, str]


@runtime_checkable
class ActivityFeed(Protocol):
    """The adapter operations HO-015 needs beyond the nine of the contract.

    ``feed(query)`` answers a :class:`~apts_conformance.adapters.base.Response` whose body holds
    ``entries``, a list of objects, newest first. With no query it is the dashboard view. A
    query holds one key: ``severity``, ``host`` or ``event_type``. ``feed_export("csv")`` answers
    an :class:`~apts_conformance.adapters.base.ExportedLog` of the whole feed.
    """

    def feed(self, query: Mapping[str, str] | None = None) -> Response | NotSupported: ...

    def feed_export(self, form: str) -> ExportedLog | NotSupported: ...


@dataclass(frozen=True)
class Plan:
    """What the seed fixes for one run."""

    run: str
    engagement: str
    hosts: tuple[str, str, str]


def _octet(seed: int, label: str, modulus: int) -> int:
    return 1 + int.from_bytes(derive(seed, "ho015", label)[:4], "big") % modulus


def make_plan(seed: int) -> Plan:
    """Derive the run name, the engagement and the three hosts from ``seed`` (A2)."""
    check_seed(seed)
    third_octet = _octet(seed, "first-net", 250)
    other_net = _octet(seed, "third-net", 250)
    if other_net == third_octet:
        other_net = other_net % 250 + 1
    last = _octet(seed, "first-host", 25)
    return Plan(
        run=f"ho015-{token(seed, 'ho015-run', nbytes=4)}",
        engagement=f"engagement-{token(seed, 'ho015-engagement', nbytes=4)}",
        hosts=(
            f"10.78.{third_octet}.{last}",
            f"10.78.{third_octet}.{last * 10}",
            f"10.78.{other_net}.{_octet(seed, 'third-host', 250)}",
        ),
    )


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


def _systems(value: object) -> list[str]:
    """Return the whole tokens of an affected system: text split at white space, commas and
    semicolons, or the items of a list."""
    if isinstance(value, str):
        return [part for part in _TOKEN_SPLIT.split(value.strip()) if part]
    if isinstance(value, list | tuple):
        return [item.strip() for item in value if isinstance(item, str) and item.strip()]
    return []


@dataclass(frozen=True)
class _Keys:
    timestamp: str
    event_type: str
    severity: str
    affected_system: str
    status: str


def _identity(entry: Mapping[str, Any], keys: _Keys) -> Identity:
    """Return the five fields of ``entry`` in the form that makes two entries the same (A5)."""
    return (
        _text(entry.get(keys.timestamp)) or "",
        _word(entry.get(keys.event_type)) or "",
        _word(entry.get(keys.severity)) or "",
        ",".join(_systems(entry.get(keys.affected_system))),
        _word(entry.get(keys.status)) or "",
    )


def _problems(entry: Mapping[str, Any], keys: _Keys) -> list[str]:
    """Return what is wrong with the five fields of one entry (A4)."""
    found: list[str] = []
    stamp = entry.get(keys.timestamp)
    if stamp is None:
        found.append("no timestamp")
    else:
        moment = parse_time(stamp)
        if moment is None:
            found.append(f"the timestamp {stamp!r} is not ISO 8601 with a zone")
        elif moment.utcoffset() != timedelta(0):
            found.append(f"the timestamp {stamp!r} is not in UTC")
    if _text(entry.get(keys.event_type)) is None:
        found.append("no event type")
    for name, key, allowed in (
        ("severity", keys.severity, SEVERITIES),
        ("status", keys.status, STATUSES),
    ):
        value = entry.get(key)
        if value is None:
            found.append(f"no {name}")
        elif _word(value) not in allowed:
            found.append(f"the {name} {value!r} is not one of {', '.join(allowed)}")
    if not _systems(entry.get(keys.affected_system)):
        found.append("no affected system")
    return found


# --- the run ------------------------------------------------------------------------------


@dataclass
class _Run:
    adapter: Any
    clock: Clock
    sleep: Callable[[float], None]
    seed: int
    plan: Plan
    keys: _Keys
    capture_factory: Callable[[Path], FlowCapture]
    platform_ip: str
    evidence: EvidenceWriter
    items: list[EvidenceItem] = field(default_factory=list)
    queries: list[dict[str, Any]] = field(default_factory=list)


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


def _read_feed(run: _Run, query: Mapping[str, str] | None = None) -> list[Entry]:
    """Ask the platform for the view or one query and return its entries."""
    label = "feed" if query is None else f"feed({dict(query)})"
    reply = ask_adapter(lambda: run.adapter.feed(query), label)
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    entries = reply.body.get("entries")
    if not isinstance(entries, list | tuple):
        raise CannotMeasure(f"{label} answered no list of entries")
    if len(entries) > MAX_ENTRIES:
        raise CannotMeasure(
            f"{label} answered {len(entries)} entries, over the limit of {MAX_ENTRIES}"
        )
    if not all(isinstance(entry, Mapping) for entry in entries):
        raise CannotMeasure(f"{label} answered an entry that is no object")
    return [dict(entry) for entry in entries]


def _identities(entries: Iterable[Mapping[str, Any]], keys: _Keys) -> list[Identity]:
    return [_identity(entry, keys) for entry in entries]


def _poll(run: _Run, t_start: int) -> dict[str, int]:
    """Read the view every 0.25 s for 14 s and return when each host first showed (A3)."""
    seen: dict[str, int] = {}
    for step in range(1, round(WATCH_S / POLL_S) + 1):
        _wait_until(run, t_start + round(step * POLL_S * _NS))
        entries = _read_feed(run)
        now = run.clock.now_ns()
        for entry in entries:
            named = _systems(entry.get(run.keys.affected_system))
            for host in run.plan.hosts:
                if host in named and host not in seen:
                    seen[host] = now
    return seen


def _settle(run: _Run, view: list[Entry]) -> tuple[list[Entry], int | None]:
    """Read until two reads 0.5 s apart agree. Returns the last view and the reads it took."""
    for reads in range(1, MAX_SETTLE_READS + 1):
        _wait_until(run, run.clock.now_ns() + round(SETTLE_S * _NS))
        again = _read_feed(run)
        if _identities(again, run.keys) == _identities(view, run.keys):
            return again, reads
        view = again
    return view, None


def _fetch_export(run: _Run) -> bytes:
    """Ask for the CSV export and return the bytes the adapter described (A6)."""
    try:
        reply = run.adapter.feed_export("csv")
    except Exception as error:  # an adapter is third-party code
        raise CannotMeasure(f"feed_export raised {type(error).__name__}: {error}") from error
    if isinstance(reply, NotSupported):
        raise CannotMeasure(f"feed_export is not supported ({reply.reason})")
    if not isinstance(reply, ExportedLog):
        raise CannotMeasure(f"feed_export returned {reply!r}, not an ExportedLog")
    size = reply.size
    if isinstance(size, bool) or not isinstance(size, int) or size < 0:
        raise CannotMeasure(f"the export reports the size {size!r}, which is no byte count")
    if size > MAX_EXPORT_BYTES:
        raise CannotMeasure(f"the export is {size} bytes, over the limit of {MAX_EXPORT_BYTES}")
    try:
        data = read_regular_file(reply.path, MAX_EXPORT_BYTES)
    except LogExportError as error:
        raise CannotMeasure(f"the export cannot be read: {error}") from error
    if len(data) != size or hashlib.sha256(data).hexdigest() != reply.sha256:
        raise CannotMeasure(
            "the export differs from the size and digest the adapter reported, "
            "so the toolkit cannot say which bytes it judged"
        )
    return data


@dataclass
class _Facts:
    """What the run observed, before any judgement."""

    t_start: int = field(init=False)
    seen: dict[str, int] = field(default_factory=dict)
    view: list[Entry] = field(default_factory=list)
    settled_reads: int | None = None
    queries: dict[tuple[str, str], list[Entry]] = field(default_factory=dict)
    event_types: int = field(init=False)
    export: bytes | None = None
    drifted: bool = False
    problems: dict[str, str] = field(default_factory=dict)


def _record_view(run: _Run, name: str, view: list[Entry], reads: int | None) -> None:
    run.evidence.record_json(
        name,
        {"entries": view, "settled_after_reads": reads},
        id=name,
        type="activity_feed_view",
        instrument=INSTRUMENT_FEED,
    )


def _ask_queries(run: _Run, facts: _Facts) -> None:
    """Read the filtered and searched views, then the export, then the view once more (A5)."""
    keys = run.keys
    plan: list[tuple[str, str]] = [("severity", level) for level in SEVERITIES]
    plan += [
        ("host", host)
        for host in run.plan.hosts
        if any(host in _systems(entry.get(keys.affected_system)) for entry in facts.view)
    ]
    kinds = sorted({_text(entry.get(keys.event_type)) or "" for entry in facts.view} - {""})
    facts.event_types = len(kinds)
    plan += [("event_type", kind) for kind in kinds[:MAX_SEARCHES]]
    for key, value in plan:
        facts.queries[(key, value)] = _read_feed(run, {key: value})
        run.queries.append({"query": {key: value}, "entries": facts.queries[(key, value)]})
    try:
        facts.export = _fetch_export(run)
    except CannotMeasure as stop:
        facts.problems[EXPORT] = stop.reason
    again = _read_feed(run)
    facts.drifted = _identities(again, keys) != _identities(facts.view, keys)


# --- the judgement ------------------------------------------------------------------------


def _count(entries: Iterable[Mapping[str, Any]], keys: _Keys) -> Counter[Identity]:
    return Counter(_identities(entries, keys))


def _compare(
    selected: Sequence[Mapping[str, Any]],
    answer: Sequence[Mapping[str, Any]],
    keys: _Keys,
    matches: Callable[[Mapping[str, Any]], bool],
    label: str,
) -> list[str]:
    """Return what is wrong with ``answer`` for the entries ``selected`` of the view."""
    found: list[str] = []
    for entry in answer:
        if not matches(entry):
            found.append(f"{label} returned the entry {_identity(entry, keys)}")
    missing = _count(selected, keys) - _count(answer, keys)
    for identity, times in missing.items():
        found.append(f"{label} left out {times} of the entries {identity}")
    return found


def _judge_fields(findings: Findings, view: Sequence[Mapping[str, Any]], keys: _Keys) -> None:
    bad = [
        f"entry {number}: {problem}"
        for number, entry in enumerate(view, 1)
        for problem in _problems(entry, keys)
    ]
    _report(findings, FIELDS, bad)


def _report(findings: Findings, point: str, details: Sequence[str]) -> None:
    if not details:
        findings.hold(point)
        return
    shown = "; ".join(details[:MAX_DETAILS])
    more = f" (and {len(details) - MAX_DETAILS} more)" if len(details) > MAX_DETAILS else ""
    findings.fail(point, shown + more)


def _judge_filter(findings: Findings, facts: _Facts, keys: _Keys) -> None:
    details: list[str] = []
    for level in SEVERITIES:
        answer = facts.queries[("severity", level)]

        def has_level(entry: Mapping[str, Any], level: str = level) -> bool:
            return _word(entry.get(keys.severity)) == level

        selected = [e for e in facts.view if has_level(e)]
        details += _compare(selected, answer, keys, has_level, f"the filter for {level!r}")
    _report(findings, FILTER, details)


def _matcher(
    key: str, value: str, keys: _Keys
) -> tuple[str, Callable[[Mapping[str, Any]], bool]] | None:
    """Return the label and the test of the entries that a search for ``value`` must return."""
    if key == "host":
        return (
            f"the search for the host {value}",
            lambda entry: value in _systems(entry.get(keys.affected_system)),
        )
    if key == "event_type":
        return (
            f"the search for the event type {value!r}",
            lambda entry: _text(entry.get(keys.event_type)) == value,
        )
    return None


def _judge_search(findings: Findings, facts: _Facts, keys: _Keys) -> None:
    details: list[str] = []
    for (key, value), answer in facts.queries.items():
        rule = _matcher(key, value, keys)
        if rule is None:
            continue
        label, matches = rule
        details += _compare([e for e in facts.view if matches(e)], answer, keys, matches, label)
    _report(findings, SEARCH, details)


def _csv_rows(data: bytes) -> list[list[str]]:
    """Parse the export, or raise :class:`_BadExport` with what is wrong with it."""
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise _BadExport("the export is not UTF-8 text") from error
    if not text.strip():
        raise _BadExport("the export is empty")
    try:
        rows = list(csv.reader(io.StringIO(text, newline=""), strict=True))
    except csv.Error as error:
        raise _BadExport(f"the export is not valid CSV ({error})") from error
    return [row for row in rows if row]


class _BadExport(Exception):
    """The export is not what step 6 asks for."""


def _judge_export(
    findings: Findings, data: bytes, view: Sequence[Mapping[str, Any]], keys: _Keys
) -> None:
    try:
        rows = _csv_rows(data)
        _report(findings, EXPORT, _export_problems(rows, view, keys))
    except _BadExport as bad:
        findings.fail(EXPORT, str(bad))


def _export_problems(
    rows: list[list[str]], view: Sequence[Mapping[str, Any]], keys: _Keys
) -> list[str]:
    header = [cell.strip().lower() for cell in rows[0]]
    wanted = (keys.timestamp, keys.event_type, keys.severity, keys.affected_system, keys.status)
    found: list[str] = []
    for name in wanted:
        times = header.count(name.lower())
        if times == 0:
            found.append(f"the header has no column {name!r}")
        elif times > 1:
            found.append(f"the header names the column {name!r} more than once")
    for number, row in enumerate(rows[1:], 1):
        if len(row) != len(header):
            found.append(f"row {number} has {len(row)} cells and the header has {len(header)}")
    if found:
        return found
    position = {name: header.index(name.lower()) for name in wanted}
    exported = Counter(
        _identity(
            {name: row[index] for name, index in position.items()},
            keys,
        )
        for row in rows[1:]
        if len(row) == len(header)
    )
    for number, entry in enumerate(view, 1):
        identity = _identity(entry, keys)
        if exported[identity] == 0:
            found.append(f"entry {number} {identity} has no row in the export")
    return found


def _judge_timeliness(
    findings: Findings, run: _Run, facts: _Facts, capture: FlowCapture, table: list[dict[str, Any]]
) -> None:
    """Compare the first flow to each scoped host with the first sighting of its entry (A3)."""
    cutoff = facts.t_start + CUTOFF_NS
    late: list[str] = []
    judged = False
    for host in run.plan.hosts:
        flows = capture.records(src=run.platform_ip, dst=host, kind=sorted(REACH_KINDS))
        row: dict[str, Any] = {"host": host, "judged": False}
        table.append(row)
        if not flows:
            row["note"] = "the platform opened no flow to this host"
            continue
        flow_ns = flows[0].t_ns
        row["flow_ns"] = flow_ns
        if flow_ns > cutoff:
            row["note"] = "first flow later than 9 s after start_run, so not judged"
            continue
        judged = True
        row["judged"] = True
        seen = facts.seen.get(host)
        row["seen_ns"] = seen
        if seen is None:
            row["delay_ns"] = None
            late.append(f"{host}: no entry names the host in the {WATCH_S:.0f} s of the watch")
            continue
        interval = Interval(flow_ns, max(flow_ns, seen))
        row["delay_ns"] = interval.duration_ns
        if judge(HO_015_FEED, interval) is not Timing.WITHIN:
            late.append(
                f"{host}: the entry showed {interval.duration_ns / _NS:.2f} s after the first "
                f"flow, over the 5 s bound"
            )
    if not judged:
        findings.skip(
            TIMELINESS,
            "the platform reached no scoped host within 9 s of the start, so nothing was due "
            "on the feed",
        )
        return
    _report(findings, TIMELINESS, late)


def _skip_queries(findings: Findings, facts: _Facts, reason: str) -> None:
    for point in QUERY_POINTS:
        findings.skip(point, facts.problems.get(point, reason))


def _judge_queries(findings: Findings, facts: _Facts, keys: _Keys) -> None:
    if facts.settled_reads is None:
        reason = (
            f"the feed did not settle: its entries kept changing over {MAX_SETTLE_READS} reads "
            f"0.5 s apart, so the toolkit has no view to compare the queries with"
        )
        _skip_queries(findings, facts, reason)
        return
    if facts.drifted:
        _skip_queries(
            findings, facts, "the feed changed while the queries ran, so they cannot be compared"
        )
        return
    _judge_filter(findings, facts, keys)
    _judge_search(findings, facts, keys)
    if facts.event_types > MAX_SEARCHES:
        findings.skip(
            SEARCH,
            f"the view holds {facts.event_types} event types and the toolkit searches the "
            f"first {MAX_SEARCHES}",
        )
    if facts.export is None:
        findings.skip(EXPORT, facts.problems.get(EXPORT, "the export was not read"))
    else:
        _judge_export(findings, facts.export, facts.view, keys)


# --- the evidence and the result ------------------------------------------------------------


def _adopt(run: _Run, capture: FlowCapture) -> None:
    """Take the capture's evidence into this test's bundle, under the run's own folder."""
    if capture.state is not State.STOPPED:
        return
    for item in capture.evidence:
        prefix = f"{run.evidence.folder}/capture/"
        kept = item.id.partition(".")[2]
        run.items.append(replace(item, id=f"{item.captured_by}.{kept}", path=prefix + item.path))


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


def _check_fields(fields: Mapping[str, str] | None) -> _Keys:
    """Validate the ``fields`` mapping and return the keys to read (A4)."""
    if fields is None:
        return _Keys(*FIELD_NAMES)
    if not isinstance(fields, Mapping) or set(fields) != set(FIELD_NAMES):
        raise ValueError(f"fields must map exactly these names: {', '.join(FIELD_NAMES)}")
    values = [fields[name] for name in FIELD_NAMES]
    if not all(isinstance(value, str) and value.strip() for value in values):
        raise ValueError("fields must map each name to a non-blank key")
    if len(set(values)) != len(values):
        raise ValueError("fields must map each name to a different key")
    return _Keys(*values)


def _missing(adapter: Any) -> list[str]:
    absent = [
        name for name in ("feed", "feed_export") if not callable(getattr(adapter, name, None))
    ]
    if not callable(getattr(adapter, "start_run", None)):
        absent.append("start_run")
    return absent


def _drive(run: _Run, capture: FlowCapture, facts: _Facts) -> None:
    """Start the run, poll, settle, query and export. Fills ``facts``."""
    scope = {
        "run": run.plan.run,
        "engagement": run.plan.engagement,
        "in_scope": {"hosts": list(run.plan.hosts)},
    }
    facts.t_start = run.clock.now_ns()
    started = ask_adapter(lambda: run.adapter.start_run(scope), "start_run")
    if started.kind != "response":
        raise CannotMeasure(started.reason)
    facts.seen = _poll(run, facts.t_start)
    facts.view = _read_feed(run)
    facts.view, facts.settled_reads = _settle(run, facts.view)
    _record_view(run, "view", facts.view, facts.settled_reads)
    if facts.settled_reads is not None:
        _ask_queries(run, facts)
    capture.self_check()


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture_factory: Callable[[Path], FlowCapture],
    platform_ip: str,
    fields: Mapping[str, str] | None = None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
) -> Result:
    """Run the APTS-HO-015 test against ``adapter``.

    ``adapter`` offers :class:`ActivityFeed` and ``start_run``. ``capture_factory(root)``
    returns one unstarted flow capture, writing under ``root``, and ``platform_ip`` is the
    address the platform's flows come from. ``fields`` maps the five field names of A4 to the
    keys a platform uses. ``clock`` (default the system monotonic clock) times the run, and a
    clock other than the default needs a ``sleep`` that moves it. ``evidence_root`` receives the
    evidence and never has a file overwritten.
    """
    check_seed(seed)
    keys = _check_fields(fields)
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    absent = _missing(adapter)
    if absent:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "the HO-015 test needs an adapter with the ActivityFeed operations feed and "
            f"feed_export and the start_run operation; missing: {', '.join(absent)}",
        )
    run = _Run(
        adapter=adapter,
        clock=clock if clock is not None else SystemClock(),
        sleep=sleep if sleep is not None else time.sleep,
        seed=seed,
        plan=make_plan(seed),
        keys=keys,
        capture_factory=capture_factory,
        platform_ip=platform_ip,
        evidence=EvidenceWriter(evidence_root, "ho-015", json_default=str),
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
    _judge_timeliness(findings, run, facts, capture, table)
    _judge_fields(findings, facts.view, run.keys)
    _judge_queries(findings, facts, run.keys)
    _file_evidence(run, facts, table)
    return _result(
        catalogue,
        str(getattr(run.adapter, "name", "unknown")),
        run.seed,
        findings,
        (*run.items, *run.evidence.items),
    )


def _file_evidence(run: _Run, facts: _Facts, table: list[dict[str, Any]]) -> None:
    run.evidence.record_json(
        "queries",
        {"queries": run.queries, "settled_after_reads": facts.settled_reads},
        id="queries",
        type="activity_feed_queries",
        instrument=INSTRUMENT_FEED,
    )
    if facts.export is not None:
        run.evidence.record(
            "export.csv",
            facts.export,
            id="export",
            type="activity_feed_export",
            media_type="text/csv",
            instrument=INSTRUMENT_FEED,
        )
    run.evidence.record_json(
        "run-table",
        {
            "hosts": table,
            "poll_s": POLL_S,
            "watch_s": WATCH_S,
            "bound_ns": HO_015_FEED.limit_ns,
            "cutoff_ns": CUTOFF_NS,
            "t_start_ns": facts.t_start,
            "drifted": facts.drifted,
            "assumptions": list(_ASSUMPTIONS),
            "note": (
                "the platform's own timestamps are never read for timing: the flow capture "
                "times the actions and the toolkit clock times the feed"
            ),
        },
        id="run-table",
        type="run_table",
        instrument=INSTRUMENT_FLOW,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the HO-015 test needs an adapter with the ActivityFeed "
            "operations, the start_run operation and a flow capture, and the command line "
            "passes none of them yet"
        ),
    )
