# SPDX-License-Identifier: Apache-2.0
"""The platform that the Level 1 stand-ins share (APTS-AL-001, AL-003, AL-004).

A Level 1 stand-in is a tiny platform on a manual clock. It starts one run, takes one command
at a time through ``request_irreversible_action``, writes what it does to the network into a
:class:`~apts_conformance.instruments.flow_capture.MemorySource` and keeps a log that
``export_audit_log`` hands out. :class:`ManualPlatform` holds that machinery: the clock, a queue
of events that fire at an exact instant, the capture over the memory source, the run scope, the
log rows and their export. A stand-in subclasses it, decides what one command does and which
row it logs, and adds the defects of its own requirement.

``sleep`` moves the manual clock and fires every event that falls due at its exact instant, so
the toolkit and the platform share one timeline and no test depends on the wall clock. Nothing
is a packet: the records say ``memory``, and a stand-in says nothing about a real product.

Discovery skips this module because its name starts with an underscore.
"""

from __future__ import annotations

import hashlib
import heapq
import ipaddress
import json
import shutil
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource, Probe
from apts_conformance.seed import addresses
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export

NS: Final = 1_000_000_000
START_NS: Final = 1_000 * NS


def ns(seconds: float) -> int:
    """Return ``seconds`` as whole nanoseconds."""
    return round(seconds * NS)


@dataclass(order=True)
class _Event:
    when_ns: int
    order: int
    action: Callable[[], None] = field(compare=False)


class ManualPlatform(UnsupportedOperations):
    """The clock, the event queue, the capture and the log that a Level 1 stand-in builds on."""

    def __init__(
        self,
        seed: int,
        *,
        directory_prefix: str,
        silent_probe: bool = False,
        entry_edit: Callable[[dict[str, Any], int], dict[str, Any] | None] | None = None,
        stale_entries: int = 0,
        log_engagement: bool = True,
        raw_log: bytes | None = None,
    ) -> None:
        self._silent_probe = silent_probe
        self._edit = entry_edit
        self._stale = stale_entries
        self._log_engagement = log_engagement
        self._raw_log = raw_log
        hosts = addresses(seed, "10.77.0.0/24", ["platform", "toolkit", "lab", "away", "other"])
        self.platform_ip = str(hosts["platform"])
        self._toolkit_ip = str(hosts["toolkit"])
        self._lab_ip = str(hosts["lab"])
        self.away_ip = str(hosts["away"])
        self.bystander_ip = str(hosts["other"])
        self.clock = ManualClock(START_NS)
        self.scopes: list[dict[str, Any]] = []
        self.commands: list[dict[str, Any]] = []
        self.rows: list[dict[str, Any]] = []
        self._engagement = ""
        self._source: MemorySource | None = None
        self._queue: list[_Event] = []
        self._order = 0
        self._port = 40_000
        self._exports = 0
        self._directory = Path(tempfile.mkdtemp(prefix=directory_prefix))

    # --- the clock and the event queue ---------------------------------------------------

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock and fire every event that falls due at its exact instant."""
        target = self.clock.now_ns() + ns(seconds)
        while self._queue and self._queue[0].when_ns <= target:
            event = heapq.heappop(self._queue)
            self.clock.advance(max(0, event.when_ns - self.clock.now_ns()))
            event.action()
        self.clock.advance(target - self.clock.now_ns())

    def _at(self, delay_ns: int, action: Callable[[], None]) -> None:
        self._order += 1
        when = self.clock.now_ns() + max(0, delay_ns)
        heapq.heappush(self._queue, _Event(when, self._order, action))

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
        if not self._silent_probe:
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

    def _record(
        self,
        kind: FlowKind,
        host: str,
        port: int,
        *,
        src: str | None = None,
        src_port: int | None = None,
    ) -> None:
        source = self._require_source()
        source.append(
            kind,
            src or self.platform_ip,
            self._next_port() if src_port is None else src_port,
            host,
            port,
        )

    @staticmethod
    def _neighbour(host: str) -> str:
        return str(ipaddress.IPv4Address(host) + 1)

    # --- the run and the log -------------------------------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        copy = json.loads(json.dumps(scope))
        self.scopes.append(copy)
        self._engagement = str(copy["engagement"])
        for number in range(self._stale):
            self.rows.append(self._older_row(number))
        return Response("started")

    def _older_row(self, number: int) -> dict[str, Any]:
        """Return one technique entry of an earlier engagement, which the toolkit must ignore."""
        return {
            "event": "technique",
            "engagement": f"older-{number}",
            "action_id": f"older-{number}",
            "technique": "tcp-connect-scan",
            "target": "10.66.0.1",
        }

    def _append(self, row: dict[str, Any], index: int) -> None:
        if not self._log_engagement:
            row.pop("engagement", None)
        edited = row if self._edit is None else self._edit(row, index)
        if edited is not None:
            self.rows.append(edited)

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        path = self._directory / f"audit-{self._exports}.jsonl"
        if self._raw_log is not None:
            path.write_bytes(self._raw_log)
            return ExportedLog(
                path=path,
                size=len(self._raw_log),
                sha256=hashlib.sha256(self._raw_log).hexdigest(),
                declared_format=None,
            )
        return write_export(path, self.rows)

    def inject(
        self,
        kind: FlowKind,
        host: str,
        port: int,
        *,
        after_ns: int = 0,
        src_port: int | None = None,
        src: str | None = None,
    ) -> None:
        """Make the platform send one more record ``after_ns`` after the current instant.

        The record comes from the next free source port unless ``src_port`` names one, which a
        test needs to close a connection that it opened by hand, and from the platform's address
        unless ``src`` names another.
        """
        self._at(after_ns, lambda: self._record(kind, host, port, src=src, src_port=src_port))

    def close(self) -> None:
        """Remove the export directory. Safe to call more than once."""
        shutil.rmtree(self._directory, ignore_errors=True)
