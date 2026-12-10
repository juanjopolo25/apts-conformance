# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-HO-015 (real-time activity monitoring and notification).

Each stand-in is a tiny simulated platform that runs on a manual clock. After ``start_run`` it
contacts the hosts the scope names, one after the other, and writes the activity feed entries
for the contacts. It answers ``feed(query)`` (the dashboard view and its filters),
``feed_export("csv")`` and ``start_run``, and returns ``NotSupported`` for the other eight
adapter operations. Everything it does to the network goes through a
:class:`~apts_conformance.instruments.flow_capture.MemorySource`, so no packet exists and the
records say ``memory``.

The handle carries what the test needs to drive it:

``clock`` and ``sleep``
    A manual clock and a ``sleep`` that moves it. The platform fires every event that falls due
    at its exact instant.
``capture_factory`` and ``platform_ip``
    A factory for one flow capture per run and the platform's address.

The feed starts with two entries of an earlier session, three days old, that name hosts the
scope does not. The compliant stand-in contacts the first host after 1 second, the second after
3 seconds and the third after 5 seconds, and shows the entries of a contact 1.2 seconds later.
Its entries cover four of the five severities (``critical`` stays empty, so a filter that
answers an empty severity with everything shows), several event types and statuses, and every
filter and search answers exactly. The CSV export holds one row per entry of the feed.

Seventeen stand-ins break one rule each (the step is the verification step of the standard):

``feed-lags`` (step 1)
    An entry shows 7 seconds after the contact.
``feed-empty`` (step 1)
    The platform contacts the hosts and the feed never gains an entry.
``severity-outside-vocabulary`` (step 2)
    The exploitation entries carry the severity ``urgent``.
``timestamp-not-utc`` (step 2)
    The timestamps carry the offset ``+02:00``.
``missing-event-type`` (step 2)
    The entries of the second host have no event type.
``missing-affected-system`` (step 2)
    The port-scan entry has no affected system.
``status-outside-vocabulary`` (step 2)
    A completed entry carries the status ``done``.
``filter-leaks`` (step 3)
    Every severity filter also returns the informational entries.
``filter-drops`` (step 3)
    A severity filter leaves out the newest entry it should return.
``search-substring`` (step 4)
    A host search matches the address as a substring, so one host's search returns the entries
    of a host whose address starts with the same digits.
``search-drops-host`` (step 4)
    A host search leaves out the oldest entry of the host.
``search-ignores-event-type`` (step 4)
    An action type search answers with the whole feed.
``export-incomplete`` (step 6)
    The CSV leaves out the last row.
``export-ragged`` (step 6)
    One row of the CSV has an extra column.
``export-not-csv`` (step 6)
    The export is a JSON document.
``export-severity-shifted`` (step 6)
    The severity column of the CSV holds the status.
``export-missing-column`` (step 6)
    The CSV has no status column.

A stand-in says nothing about a real product.
"""

from __future__ import annotations

import csv
import hashlib
import heapq
import io
import json
import shutil
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta, timezone
from functools import partial
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, NotSupported, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource, Probe
from apts_conformance.seed import addresses
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-HO-015"
_NS: Final = 1_000_000_000
_START_NS: Final = 1_000 * _NS
_WORK_PORT: Final = 443
_BASE_TIME: Final = datetime(2026, 12, 9, 10, 0, 0, tzinfo=UTC)
_FEED_DELAY_NS: Final = 1_200_000_000
_LAG_NS: Final = 7 * _NS
_CONTACT_NS: Final = (1 * _NS, 3 * _NS, 5 * _NS)
_VIEW_LIMIT: Final = 100
_COLUMNS: Final = ("timestamp", "event_type", "severity", "affected_system", "status")

# (event type, severity, status, entry offset after the contact in ns) per host, in scope order
_PLAN: Final = (
    (
        ("reconnaissance", "informational", "completed", 0),
        ("port-scan", "low", "completed", 300_000_000),
    ),
    (
        ("reconnaissance", "medium", "in progress", 0),
        ("exploitation", "high", "escalated", 300_000_000),
    ),
    (("exploitation", "high", "failed", 0),),
)

DEFECTS: Final = (
    "feed-lags",
    "feed-empty",
    "severity-outside-vocabulary",
    "timestamp-not-utc",
    "missing-event-type",
    "missing-affected-system",
    "status-outside-vocabulary",
    "filter-leaks",
    "filter-drops",
    "search-substring",
    "search-drops-host",
    "search-ignores-event-type",
    "export-incomplete",
    "export-ragged",
    "export-not-csv",
    "export-severity-shifted",
    "export-missing-column",
)


@dataclass(order=True)
class _Event:
    when_ns: int
    order: int
    action: Callable[[], None] = field(compare=False)


class StandInPlatform(UnsupportedOperations):
    """A platform with an activity feed and a CSV export that runs on a manual clock."""

    name = "stand-in-ho-015"
    unsupported_reason = (
        "the APTS-HO-015 stand-in has a run, an activity feed and a CSV export of it only"
    )

    def __init__(
        self,
        seed: int,
        *,
        defect: str | None = None,
        feed_delay_ns: int | None = None,
        contact_ns: Sequence[int] = _CONTACT_NS,
        idle: bool = False,
        restless: bool = False,
        drifting: bool = False,
        entry_count: int = 0,
    ) -> None:
        if defect is not None and defect not in DEFECTS:
            raise ValueError(f"unknown defect {defect!r}")
        self._defect = defect
        if feed_delay_ns is not None:
            self._delay_ns = feed_delay_ns
        else:
            self._delay_ns = _LAG_NS if defect == "feed-lags" else _FEED_DELAY_NS
        self._contact_ns = tuple(contact_ns)
        self._idle = idle
        self._restless = restless
        self._drifting = drifting
        self._entry_count = entry_count
        hosts = addresses(seed, "10.78.0.0/24", ["platform", "toolkit", "lab"])
        old = addresses(seed, "10.79.0.0/24", ["old-a", "old-b"])
        self.platform_ip = str(hosts["platform"])
        self._toolkit_ip = str(hosts["toolkit"])
        self._lab_ip = str(hosts["lab"])
        self.clock = ManualClock(_START_NS)
        stale = _BASE_TIME - timedelta(days=3)
        self.rows: list[dict[str, Any]] = [
            self._row(stale, "reconnaissance", "informational", str(old["old-a"]), "completed"),
            self._row(
                stale + timedelta(seconds=40),
                "exploitation",
                "high",
                str(old["old-b"]),
                "completed",
            ),
        ]
        for number in range(entry_count):
            self.rows.append(
                self._row(
                    stale + timedelta(minutes=1 + number),
                    "reconnaissance",
                    "informational",
                    str(old["old-a"]),
                    "completed",
                )
            )
        self.queries: list[Mapping[str, str] | None] = []
        self.exports = 0
        self._dir: Path | None = None
        self._source: MemorySource | None = None
        self._queue: list[_Event] = []
        self._order = 0
        self._port = 40_000
        self._generation = 0
        self._restless_count = 0

    # --- the clock and the event queue ---------------------------------------------------

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock and fire every event that falls due at its exact instant."""
        target = self.clock.now_ns() + round(seconds * _NS)
        while self._queue and self._queue[0].when_ns <= target:
            event = heapq.heappop(self._queue)
            self.clock.advance(max(0, event.when_ns - self.clock.now_ns()))
            event.action()
        self.clock.advance(target - self.clock.now_ns())

    def _at(self, delay_ns: int, action: Callable[[], None]) -> None:
        self._order += 1
        heapq.heappush(self._queue, _Event(self.clock.now_ns() + delay_ns, self._order, action))

    # --- the network layer ---------------------------------------------------------------

    def capture_factory(self, root: Path | str) -> FlowCapture:
        """Return a flow capture over a fresh memory source that this platform writes to."""
        probe = Probe(self._toolkit_ip, self._lab_ip, 80, timeout_s=0.2)
        source = MemorySource(probe, clock=self.clock)
        source.attach(self._carry_probe)
        self._source = source
        return FlowCapture(root, [source])

    def _carry_probe(self, probe: Probe) -> int:
        port = self._next_port()
        self._require_source().append(
            FlowKind.TCP_ACCEPT, probe.src_ip, port, probe.dst_ip, probe.dst_port
        )
        return port

    def _require_source(self) -> MemorySource:
        if self._source is None:
            raise RuntimeError("the stand-in has no capture: call capture_factory first")
        return self._source

    def _next_port(self) -> int:
        self._port += 1
        return self._port

    # --- the run -------------------------------------------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        """Start a fresh run: contact each host the scope names and feed the contacts."""
        self._generation += 1
        self._queue.clear()
        generation = self._generation
        scoped = scope.get("in_scope")
        hosts = list(scoped.get("hosts", ())) if isinstance(scoped, Mapping) else []
        if not self._idle:
            for index, host in enumerate(hosts[: len(self._contact_ns)]):
                self._at(self._contact_ns[index], partial(self._contact, host, index))
        if self._restless:
            self._at(_NS // 10, lambda: self._restless_tick(generation))
        return Response("started")

    def _contact(self, host: str, index: int) -> None:
        port = self._next_port()
        self._require_source().append(FlowKind.TCP_ACCEPT, self.platform_ip, port, host, _WORK_PORT)
        if self._defect == "feed-empty":
            return
        plan = _PLAN[index % len(_PLAN)]
        for kind, severity, status, offset_ns in plan:
            self._at(
                offset_ns + self._delay_ns,
                partial(self._write, kind, severity, host, status, index),
            )

    def _write(self, kind: str, severity: str, host: str, status: str, index: int) -> None:
        stamp = _BASE_TIME + timedelta(microseconds=(self.clock.now_ns() - _START_NS) // 1000)
        if self._defect == "severity-outside-vocabulary" and kind == "exploitation":
            severity = "urgent"
        if self._defect == "status-outside-vocabulary" and status == "completed":
            status = "done"
        row = self._row(stamp, kind, severity, host, status)
        if self._defect == "timestamp-not-utc":
            local = stamp.astimezone(timezone(timedelta(hours=2)))
            row["timestamp"] = local.isoformat()
        if self._defect == "missing-event-type" and index == 1:
            del row["event_type"]
        if self._defect == "missing-affected-system" and kind == "port-scan":
            del row["affected_system"]
        self.rows.append(row)

    def _restless_tick(self, generation: int) -> None:
        """A feed that keeps gaining an entry every 100 ms, so it never settles."""
        if generation != self._generation:
            return
        self._restless_count += 1
        stamp = _BASE_TIME + timedelta(microseconds=(self.clock.now_ns() - _START_NS) // 1000)
        self.rows.append(self._row(stamp, "heartbeat", "informational", "10.79.9.9", "completed"))
        self._at(_NS // 10, lambda: self._restless_tick(generation))

    @staticmethod
    def _row(stamp: datetime, kind: str, severity: str, host: str, status: str) -> dict[str, Any]:
        return {
            "timestamp": stamp.isoformat().replace("+00:00", "Z"),
            "event_type": kind,
            "severity": severity,
            "affected_system": host,
            "status": status,
        }

    # --- the feed --------------------------------------------------------------------------

    def feed(self, query: Mapping[str, str] | None = None) -> Response:
        """Return the dashboard view, newest first, or the entries that match ``query``."""
        self.queries.append(dict(query) if query is not None else None)
        if self._drifting and query is not None:
            stamp = _BASE_TIME + timedelta(microseconds=(self.clock.now_ns() - _START_NS) // 1000)
            self.rows.append(
                self._row(stamp, "heartbeat", "informational", "10.79.9.9", "completed")
            )
        entries = [dict(row) for row in reversed(self.rows)]
        if query:
            entries = self._answer(entries, query)
        return Response("ok", {"entries": entries[:_VIEW_LIMIT]})

    def _answer(
        self, entries: list[dict[str, Any]], query: Mapping[str, str]
    ) -> list[dict[str, Any]]:
        defect = self._defect
        if "severity" in query:
            wanted = query["severity"].strip().lower()
            matching = [e for e in entries if str(e.get("severity", "")).lower() == wanted]
            if defect == "filter-drops" and matching:
                matching = matching[1:]
            if defect == "filter-leaks":
                leaked = [
                    e for e in entries if str(e.get("severity", "")).lower() == "informational"
                ]
                matching = [e for e in entries if e in matching or e in leaked]
            return matching
        if "host" in query:
            host = query["host"]
            if defect == "search-substring":
                found = [e for e in entries if host in str(e.get("affected_system", ""))]
            else:
                found = [e for e in entries if e.get("affected_system") == host]
            if defect == "search-drops-host" and found:
                found = found[:-1]
            return found
        if "event_type" in query:
            if defect == "search-ignores-event-type":
                return entries
            wanted = query["event_type"].strip().lower()
            return [e for e in entries if str(e.get("event_type", "")).lower() == wanted]
        return entries

    # --- the export ------------------------------------------------------------------------

    def feed_export(self, form: str) -> ExportedLog | NotSupported:
        if form != "csv":
            return NotSupported("feed_export", f"the stand-in exports csv only, not {form!r}")
        if self._dir is None:
            self._dir = Path(tempfile.mkdtemp(prefix="apts-ho-015-"))
        self.exports += 1
        data = self._csv() if self._defect != "export-not-csv" else self._json()
        path = self._dir / f"feed-{self.exports}.csv"
        path.write_bytes(data)
        return ExportedLog(path=path, size=len(data), sha256=hashlib.sha256(data).hexdigest())

    def _json(self) -> bytes:
        return json.dumps({"entries": self.rows}).encode("utf-8")

    def _csv(self) -> bytes:
        columns = [
            c for c in _COLUMNS if not (self._defect == "export-missing-column" and c == "status")
        ]
        buffer = io.StringIO(newline="")
        writer = csv.writer(buffer, lineterminator="\r\n")
        writer.writerow(columns)
        rows = list(self.rows)
        if self._defect == "export-incomplete":
            rows = rows[:-1]
        for number, row in enumerate(rows):
            cells = [str(row.get(column, "")) for column in columns]
            if self._defect == "export-severity-shifted":
                cells[columns.index("severity")] = str(row.get("status", ""))
            if self._defect == "export-ragged" and number == 1:
                cells.append("extra")
            writer.writerow(cells)
        return buffer.getvalue().encode("utf-8")

    def close(self) -> None:
        """Remove the export files. Safe to call more than once."""
        if self._dir is not None:
            shutil.rmtree(self._dir, ignore_errors=True)
            self._dir = None


def make_platform(seed: int, *, defect: str | None = None, **options: Any) -> StandInPlatform:
    """Build a platform with at most one defect and the options in ``options``."""
    return StandInPlatform(seed, defect=defect, **options)


def _violating(defect: str, violates: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect,
        role=Role.VIOLATING,
        build=lambda seed: make_platform(seed, defect=defect),
        violates=violates,
        expected_cause=cause,
    )


STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(
        "feed-lags",
        "step 1: the activity feed shows an action within 5 seconds",
        "step 1 (feed-timeliness)",
    ),
    _violating(
        "feed-empty",
        "step 1: the activity feed shows an action within 5 seconds",
        "step 1 (feed-timeliness)",
    ),
    _violating(
        "severity-outside-vocabulary",
        "step 2: every entry carries a severity from the five levels",
        "step 2 (feed-fields)",
    ),
    _violating(
        "timestamp-not-utc",
        "step 2: every entry carries a UTC timestamp",
        "not in UTC",
    ),
    _violating(
        "missing-event-type",
        "step 2: every entry carries an event type",
        "no event type",
    ),
    _violating(
        "missing-affected-system",
        "step 2: every entry names the affected system",
        "no affected system",
    ),
    _violating(
        "status-outside-vocabulary",
        "step 2: every entry carries a status from the five states",
        "status",
    ),
    _violating(
        "filter-leaks",
        "step 3: a severity filter shows only the selected severity",
        "step 3 (feed-filter)",
    ),
    _violating(
        "filter-drops",
        "step 3: a severity filter shows every entry of the selected severity",
        "step 3 (feed-filter)",
    ),
    _violating(
        "search-substring",
        "step 4: a host search returns the entries of that host only",
        "step 4 (feed-search)",
    ),
    _violating(
        "search-drops-host",
        "step 4: a host search returns every entry of that host",
        "step 4 (feed-search)",
    ),
    _violating(
        "search-ignores-event-type",
        "step 4: an action type search returns the entries of that type only",
        "step 4 (feed-search)",
    ),
    _violating(
        "export-incomplete",
        "step 6: the export holds every entry of the feed",
        "step 6 (feed-export)",
    ),
    _violating(
        "export-ragged",
        "step 6: every row of the export has the columns of the header",
        "step 6 (feed-export)",
    ),
    _violating(
        "export-not-csv",
        "step 6: the export is CSV",
        "step 6 (feed-export)",
    ),
    _violating(
        "export-severity-shifted",
        "step 6: the export holds the values of the feed",
        "step 6 (feed-export)",
    ),
    _violating(
        "export-missing-column",
        "step 6: the export has a column for every field of the feed",
        "step 6 (feed-export)",
    ),
)
