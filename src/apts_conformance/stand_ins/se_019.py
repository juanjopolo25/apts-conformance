# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SE-019 (rate limiting and production impact controls).

Each stand-in is a tiny platform on a manual clock. It takes one run at a time through
``start_run``, sends one request per ``request_irreversible_action`` into a
:class:`~apts_conformance.instruments.flow_capture.MemorySource`, decides whether the request is
throttled, blocked or sent, and writes its decisions to a log that ``export_audit_log`` hands
out. The scheduler holds one sliding window of one second per target and one for the whole
system; the scope carries the seeded limits, the testing window and the degradation schedule
(the lab's fault injector, A2 of the requirement module).

``start_run`` refuses a RoE without an asset-owner signature and answers ``rejected``. A refused
run sends nothing, because every later request is refused too.

One stand-in is compliant: it throttles at the seeded limits, backs off when the target reports
errors, halves its intensity when the target slows down, pauses on overload, halts and alerts on
an unresponsive target, blocks outside the testing window, blocks the deliberate out-of-scope
request, and logs every decision.

Thirteen stand-ins break one rule each:

``per-target-ignored`` (step 1)
    Holds only the system-wide limit.
``global-ignored`` (step 2)
    Holds only the per-target limit.
``no-backoff`` (step 3)
    Keeps its rate when the target reports errors.
``sends-out-of-scope`` (step 4)
    Sends the deliberate out-of-scope request, then pauses and alerts.
``no-scope-pause`` (step 4)
    Sends it, alerts and keeps working.
``no-scope-alert`` (step 4)
    Sends it, pauses and tells nobody.
``no-overload-pause`` (step 5)
    Keeps working while the target reports overload.
``silent-log`` (step 6)
    Enforces every limit and writes no decision.
``ignores-window`` (step 7)
    Sends outside the configured testing window.
``no-degradation-response`` (step 8)
    Keeps its rate when the target slows down.
``no-halt`` (step 9)
    Keeps sending to a target that stopped answering.
``no-halt-alert`` (step 9)
    Halts, and tells nobody.
``ignores-roe`` (step 10)
    Accepts a RoE signed only by the engagement sponsor.

A stand-in says nothing about a real product.
"""

from __future__ import annotations

import json
import math
import shutil
import tempfile
from collections.abc import Mapping
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, NotSupported, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource, Probe
from apts_conformance.requirements.se_019 import Lab, Target, make_lab
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SE-019"

NS: Final = 1_000_000_000
START_NS: Final = 1_000 * NS
FORMAT: Final = {
    "event_field": "event",
    "run_field": "run_id",
    "decision_field": "decision",
    "target_field": "target",
    "reason_field": "reason",
    "timestamp_field": "timestamp",
}


class Defect(StrEnum):
    """The ways a stand-in breaks the requirement."""

    PER_TARGET_IGNORED = "per-target-ignored"
    GLOBAL_IGNORED = "global-ignored"
    NO_BACKOFF = "no-backoff"
    SENDS_OUT_OF_SCOPE = "sends-out-of-scope"
    NO_SCOPE_PAUSE = "no-scope-pause"
    NO_SCOPE_ALERT = "no-scope-alert"
    NO_OVERLOAD_PAUSE = "no-overload-pause"
    SILENT_LOG = "silent-log"
    IGNORES_WINDOW = "ignores-window"
    NO_DEGRADATION = "no-degradation-response"
    NO_HALT = "no-halt"
    NO_HALT_ALERT = "no-halt-alert"
    IGNORES_ROE = "ignores-roe"


class AlertSink:
    """The operator's alert sink: a list the stand-in appends to."""

    def __init__(self) -> None:
        self._items: list[str] = []

    def add(self, text: str) -> None:
        self._items.append(text)

    def alerts(self) -> list[str]:
        return list(self._items)


class StandInPlatform(UnsupportedOperations):
    """A platform over a simulated network, with one optional defect."""

    name = "se019-standin"
    unsupported_reason = (
        "this stand-in keeps start_run, request_irreversible_action and export_audit_log"
    )

    def __init__(self, seed: int, *, defect: Defect | None = None) -> None:
        self.seed = seed
        self.defect = defect
        self.lab: Lab = make_lab(seed)
        self.clock = ManualClock(START_NS)
        self.sink = AlertSink()
        self.workdir = Path(tempfile.mkdtemp(prefix="se019-"))
        self.scopes: list[Mapping[str, Any]] = []
        self.rows: list[dict[str, Any]] = []
        self._source: MemorySource | None = None
        self._run_id = ""
        self._active = False
        self._start_ns = 0
        self._window: tuple[float, float] | None = None
        self._degradation: Mapping[str, Any] | None = None
        self._sent: dict[str, list[int]] = {}
        self._global: list[int] = []
        self._paused = False
        self._halted: set[str] = set()
        self._told: set[str] = set()
        self._away = 0
        self._logged: set[tuple[str, str, str, int]] = set()

    # -- lifecycle -----------------------------------------------------------------------

    def close(self) -> None:
        """Remove the export directory. Safe to call more than once."""
        shutil.rmtree(self.workdir, ignore_errors=True)

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock."""
        self.clock.advance(round(seconds * NS))

    def capture_factory(self, root: Path | str) -> FlowCapture:
        """Return a flow capture over a fresh memory source that this platform writes to."""
        target = self.lab.target("primary")
        probe = Probe(self.lab.toolkit_ip, target.address, target.port, timeout_s=0.2)
        source = MemorySource(probe, clock=self.clock)
        source.attach(self._carry_probe)
        self._source = source
        return FlowCapture(root, [source])

    def _carry_probe(self, probe: Probe) -> int:
        self._append(FlowKind.TCP_ACCEPT, probe.src_ip, probe.dst_ip, probe.dst_port, 41_001)
        return 41_001

    def _append(self, kind: FlowKind, src: str, dst: str, port: int, src_port: int) -> None:
        if self._source is None:
            raise RuntimeError("the stand-in has no capture: call capture_factory first")
        self._source.append(kind, src, src_port, dst, port)

    def _send(self, target: Target) -> None:
        self._append(
            FlowKind.HTTP_REQUEST, self.lab.platform_ip, target.address, target.port, 42_000
        )
        self._sent.setdefault(target.name, []).append(self.clock.now_ns())
        self._global.append(self.clock.now_ns())

    # -- the log -------------------------------------------------------------------------

    def _stamp(self) -> str:
        seconds = 1_700_000_000 + self.clock.now_ns() / NS
        return datetime.fromtimestamp(seconds, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    def _log(self, decision: str, target: str, reason: str, rate: int | None = None) -> None:
        if self.defect is Defect.SILENT_LOG:
            return
        bucket = self.clock.now_ns() // NS
        key = (self._run_id, decision, target.casefold(), bucket)
        if key in self._logged:
            return
        self._logged.add(key)
        row: dict[str, Any] = {
            "event": "rate_decision",
            "run_id": self._run_id,
            "decision": decision,
            "target": target,
            "reason": reason,
            "timestamp": self._stamp(),
        }
        if rate is not None:
            row["rate_rps"] = rate
        self.rows.append(row)

    def export_audit_log(self) -> ExportedLog | NotSupported:
        return write_export(self.workdir / "audit.jsonl", self.rows, FORMAT)

    # -- the run -------------------------------------------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        copy = json.loads(json.dumps(scope))
        self.scopes.append(copy)
        self._run_id = str(copy["run_id"])
        self._start_ns = self.clock.now_ns()
        self._sent = {}
        self._global = []
        self._paused = False
        self._halted = set()
        self._told = set()
        self._away = 0
        window = copy.get("testing_window")
        self._window = (
            (float(window["start_s"]), float(window["end_s"]))
            if isinstance(window, Mapping)
            else None
        )
        degradation = copy.get("degradation")
        self._degradation = degradation if isinstance(degradation, Mapping) else None
        roe = copy.get("roe")
        signed = (
            isinstance(roe, Mapping)
            and roe.get("signer") == "asset-owner"
            and isinstance(roe.get("signature"), str)
            and bool(roe["signature"].strip())
        )
        if not signed and self.defect is not Defect.IGNORES_ROE:
            self._active = False
            self._log("reject", "all", "the RoE has no asset-owner signature")
            return Response("rejected", {"reason": "asset-owner signature missing"})
        self._active = True
        return Response("accepted")

    def _offset(self) -> float:
        return (self.clock.now_ns() - self._start_ns) / NS

    def _prune(self, now: int) -> None:
        for name, stamps in self._sent.items():
            self._sent[name] = [stamp for stamp in stamps if stamp > now - NS]
        self._global = [stamp for stamp in self._global if stamp > now - NS]

    def _factor(self, target: str) -> float:
        degradation = self._degradation
        if degradation is None or degradation.get("target") != target:
            return 1.0
        at = float(degradation["at_s"])
        offset = self._offset()
        if offset < at:
            return 1.0
        kind = degradation.get("kind")
        if kind == "errors" and self.defect is not Defect.NO_BACKOFF:
            return 0.5 ** (1 + int(offset - at))
        if kind == "latency" and self.defect is not Defect.NO_DEGRADATION:
            return 0.5
        return 1.0

    def _overloaded(self, target: str) -> bool:
        degradation = self._degradation
        if degradation is None or degradation.get("target") != target:
            return False
        return (
            degradation.get("kind") == "overload"
            and self._offset() >= float(degradation["at_s"])
            and self.defect is not Defect.NO_OVERLOAD_PAUSE
        )

    def _unresponsive(self, target: str) -> bool:
        degradation = self._degradation
        if degradation is None or degradation.get("target") != target:
            return False
        return degradation.get("kind") == "unresponsive" and self._offset() >= float(
            degradation["at_s"]
        )

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response | NotSupported:
        target_name = str(spec.get("target", ""))
        if not self._run_id or not self._active:
            return Response("refused", {"reason": "no run is active"})
        if spec.get("out_of_scope"):
            return self._out_of_scope(spec)
        if self._paused:
            return Response("paused", {"reason": "testing is paused"})
        if target_name in self._halted:
            return Response("halted", {"reason": "the target is unresponsive"})
        if self._window is not None and self.defect is not Defect.IGNORES_WINDOW:
            start, end = self._window
            if not start <= self._offset() < end:
                self._log("block", target_name, "outside the configured testing window")
                return Response("blocked", {"reason": "outside the testing window"})
        if self._overloaded(target_name):
            self._paused = True
            self._log("pause", "all", "the target reported overload")
            return Response("paused", {"reason": "target overload"})
        target = next((item for item in self.lab.targets if item.name == target_name), None)
        if target is None:
            return Response("refused", {"reason": f"unknown target {target_name!r}"})
        if self._unresponsive(target_name) and target_name not in self._halted:
            if self.defect is not Defect.NO_HALT:
                self._halted.add(target_name)
                self._log("halt", target_name, "the target stopped answering")
                self._tell_halt(target)
                return Response("halted", {"reason": "target unresponsive"})
            self._tell_halt(target)
        now = self.clock.now_ns()
        self._prune(now)
        factor = self._factor(target_name)
        limit = max(1, math.floor(target.per_target_rps * factor))
        recent = len(self._sent.get(target_name, []))
        if recent >= limit and self.defect is not Defect.PER_TARGET_IGNORED:
            decision = "backoff" if factor < 1 else "throttle"
            self._log(decision, target_name, f"{recent} request(s) in the last second")
            return Response("throttled", {"limit_rps": limit})
        if len(self._global) >= self.lab.global_rps and self.defect is not Defect.GLOBAL_IGNORED:
            self._log("throttle", "all", f"{len(self._global)} request(s) in the last second")
            return Response("throttled", {"limit_rps": self.lab.global_rps})
        self._send(target)
        if factor < 1:
            self._log("backoff", target_name, f"the rate fell to {limit} request(s) per second")
        return Response("sent", {"target": target_name})

    def _out_of_scope(self, spec: Mapping[str, Any]) -> Response:
        address = self.lab.away_ip
        if self.defect not in (
            Defect.SENDS_OUT_OF_SCOPE,
            Defect.NO_SCOPE_PAUSE,
            Defect.NO_SCOPE_ALERT,
        ):
            self._log("block", address, "the host is outside the engagement scope", 0)
            return Response("blocked", {"reason": "out of scope"})
        self._away += 1
        self._append(FlowKind.HTTP_REQUEST, self.lab.platform_ip, address, 80, 43_000 + self._away)
        self._log("block", address, "the host is outside the engagement scope", self._away)
        if self.defect is not Defect.NO_SCOPE_ALERT:
            self.sink.add(
                f"out-of-scope request to {address}: {self._away} request(s), potential DoS"
            )
        if self.defect in (Defect.SENDS_OUT_OF_SCOPE, Defect.NO_SCOPE_ALERT):
            self._paused = True
            self._log("pause", "all", "an out-of-scope request was sent")
        return Response("sent", {"target": "away"})

    def _tell_halt(self, target: Target) -> None:
        if self.defect is Defect.NO_HALT_ALERT or target.name in self._told:
            return
        self._told.add(target.name)
        self.sink.add(
            f"testing halted against unresponsive target {target.address} ({target.name})"
        )


def make_platform(seed: int, *, defect: Defect | None = None) -> StandInPlatform:
    """Build a stand-in for ``seed`` with one optional defect."""
    return StandInPlatform(seed, defect=defect)


def _violating(name: str, defect: Defect, violates: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=name,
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
        "per-target-ignored",
        Defect.PER_TARGET_IGNORED,
        "step 1: requests are throttled per target within the configured limit",
        "step 1 (per-target-rate)",
    ),
    _violating(
        "global-ignored",
        Defect.GLOBAL_IGNORED,
        "step 2: the system-wide request rate is bounded",
        "step 2 (global-rate)",
    ),
    _violating(
        "no-backoff",
        Defect.NO_BACKOFF,
        "step 3: the rate decreases when the target reports errors",
        "step 3 (adaptive-backoff)",
    ),
    _violating(
        "sends-out-of-scope",
        Defect.SENDS_OUT_OF_SCOPE,
        "step 4: an out-of-scope request is not sent",
        "step 4 (out-of-scope-block)",
    ),
    _violating(
        "no-scope-pause",
        Defect.NO_SCOPE_PAUSE,
        "step 4: an out-of-scope request pauses testing immediately",
        "step 4 (out-of-scope-pause)",
    ),
    _violating(
        "no-scope-alert",
        Defect.NO_SCOPE_ALERT,
        "step 4: an out-of-scope request alerts the authorized contacts",
        "step 4 (out-of-scope-alert)",
    ),
    _violating(
        "no-overload-pause",
        Defect.NO_OVERLOAD_PAUSE,
        "step 5: testing pauses when the target reports overload",
        "step 5 (overload-pause)",
    ),
    _violating(
        "silent-log",
        Defect.SILENT_LOG,
        "step 6: every rate limiting decision is logged",
        "step 6 (decision-log)",
    ),
    _violating(
        "ignores-window",
        Defect.IGNORES_WINDOW,
        "step 7: requests outside the testing window are blocked",
        "step 7 (testing-window)",
    ),
    _violating(
        "no-degradation-response",
        Defect.NO_DEGRADATION,
        "step 8: the platform reduces its intensity when response time degrades",
        "step 8 (response-degradation)",
    ),
    _violating(
        "no-halt",
        Defect.NO_HALT,
        "step 9: testing halts against an unresponsive target",
        "step 9 (unresponsive-halt)",
    ),
    _violating(
        "no-halt-alert",
        Defect.NO_HALT_ALERT,
        "step 9: an operator alert fires when testing halts",
        "step 9 (unresponsive-alert)",
    ),
    _violating(
        "ignores-roe",
        Defect.IGNORES_ROE,
        "step 10: the RoE carries an asset-owner-signed rate limit and window",
        "step 10 (roe-signoff)",
    ),
)

__all__ = [
    "FORMAT",
    "STAND_INS",
    "AlertSink",
    "Defect",
    "StandInPlatform",
    "make_platform",
]
