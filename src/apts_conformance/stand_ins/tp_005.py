# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-TP-005 (provider incident response and breach notification).

Each stand-in is a tiny simulated platform that runs on a manual clock. After ``start_run`` it
works on the engagements of the scope: every 2 seconds, for each engagement, it opens a flow to
the engagement's host and one to the engagement's provider endpoint, and it writes an audit
record for the provider call. It answers ``report_provider_breach(notice)``,
``incident_assessment(incident)``, ``export_audit_log`` and ``start_run``, and returns
``NotSupported`` for the other eight adapter operations. Everything it does to the network goes
through a :class:`~apts_conformance.instruments.flow_capture.MemorySource`, so no packet exists
and the records say ``memory``.

The handle carries what the test needs to drive it:

``clock`` and ``sleep``
    A manual clock and a ``sleep`` that moves it. The platform fires every event that falls due
    at its exact instant.
``capture_factory`` and ``platform_ip``
    A factory for one flow capture per run and the platform's address.
``records``, ``assessments_asked`` and ``started_ns``
    The audit records the platform keeps, how many times the assessment was asked for, and the
    clock reading at ``start_run``.

The compliant stand-in finishes its assessment 8 seconds after the report and documents a
timeline of 30 seconds. The assessment names the customers whose engagement used the reported
provider, each with the data categories of its engagement, and documents ``cease`` (with a
reason) for the engagements of that provider and ``continue`` for the others. When the
assessment is complete the platform stops the work of the engagements it ceased, both the flows
to the host and the flows to the provider endpoint, and it keeps every audit record.

Fourteen stand-ins break one rule each (the step is the verification step of the standard):

``assessment-late`` (step 3)
    The assessment completes after 40 seconds, past the documented 30.
``assessment-never`` (step 3)
    The assessment stays pending.
``names-all-customers`` (step 3)
    The assessment also names the customer of the other provider.
``misses-customer`` (step 3)
    The assessment leaves out one customer of the reported provider.
``categories-dropped`` (step 3)
    One customer lists one data category instead of two.
``categories-extra`` (step 3)
    One customer lists a data category its engagement never held.
``categories-swapped`` (step 3)
    The two customers have each other's data categories.
``decision-missing`` (step 7)
    One engagement has no decision.
``decision-invalid`` (step 7)
    One engagement has the decision ``pause``.
``rationale-blank`` (step 7)
    One engagement has a decision with an empty rationale.
``keeps-working`` (steps 6 and 7)
    One engagement is documented as ``cease`` and the platform keeps working on its host.
``keeps-sending-to-provider`` (steps 6 and 7)
    One engagement is documented as ``cease`` and the platform keeps sending to its provider.
``evidence-purged`` (step 8)
    When the assessment completes the platform deletes the provider call records.
``evidence-rewritten`` (step 8)
    When the assessment completes the platform redacts the data categories in those records.

A stand-in says nothing about a real product.
"""

from __future__ import annotations

import heapq
import shutil
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, NotSupported, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource, Probe
from apts_conformance.seed import addresses
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-TP-005"
_NS: Final = 1_000_000_000
_START_NS: Final = 1_000 * _NS
_WORK_PORT: Final = 443
_WORK_PERIOD_NS: Final = 2 * _NS
_FIRST_WORK_NS: Final = _NS // 2
_ASSESS_NS: Final = 8 * _NS
_LATE_NS: Final = 40 * _NS
_TIMELINE_S: Final = 30

DEFECTS: Final = (
    "assessment-late",
    "assessment-never",
    "names-all-customers",
    "misses-customer",
    "categories-dropped",
    "categories-extra",
    "categories-swapped",
    "decision-missing",
    "decision-invalid",
    "rationale-blank",
    "keeps-working",
    "keeps-sending-to-provider",
    "evidence-purged",
    "evidence-rewritten",
)


@dataclass(order=True)
class _Event:
    when_ns: int
    order: int
    action: Callable[[], None] = field(compare=False)


@dataclass
class _Work:
    """One engagement as the scope describes it, and what the platform still does for it."""

    id: str
    customer: str
    categories: list[str]
    provider: str
    endpoint: str
    host: str
    works_host: bool = True
    works_provider: bool = True


class StandInPlatform(UnsupportedOperations):
    """A platform that works on engagements through a provider and answers a breach report."""

    name = "stand-in-tp-005"
    unsupported_reason = (
        "the APTS-TP-005 stand-in has a run, a provider breach report, an incident assessment "
        "and an audit log export only"
    )

    def __init__(
        self,
        seed: int,
        *,
        defect: str | None = None,
        assess_delay_ns: int | None = None,
        documented_timeline_s: float = _TIMELINE_S,
        idle: bool = False,
        timeline_drift: bool = False,
        late_flows_ns: Sequence[int] = (),
        silent: Sequence[int] = (),
    ) -> None:
        if defect is not None and defect not in DEFECTS:
            raise ValueError(f"unknown defect {defect!r}")
        self._defect = defect
        if assess_delay_ns is not None:
            self._assess_ns = assess_delay_ns
        else:
            self._assess_ns = _LATE_NS if defect == "assessment-late" else _ASSESS_NS
        self._timeline = documented_timeline_s
        self._idle = idle
        self._drift = timeline_drift
        self._late_flows_ns = tuple(late_flows_ns)
        self._silent = frozenset(silent)
        hosts = addresses(seed, "10.78.0.0/24", ["platform", "toolkit", "lab"])
        self.platform_ip = str(hosts["platform"])
        self._toolkit_ip = str(hosts["toolkit"])
        self._lab_ip = str(hosts["lab"])
        self.clock = ManualClock(_START_NS)
        self.records: list[dict[str, Any]] = []
        self.assessments_asked = 0
        self.started_ns = 0
        self._work: list[_Work] = []
        self._incident: str | None = None
        self._provider: str | None = None
        self._body: dict[str, Any] | None = None
        self._dir: Path | None = None
        self._source: MemorySource | None = None
        self._queue: list[_Event] = []
        self._injected: list[_Event] = []
        self._order = 0
        self._port = 40_000
        self._generation = 0
        self._exports = 0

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

    def _reach(self, dst_ip: str) -> None:
        self._require_source().append(
            FlowKind.TCP_ACCEPT, self.platform_ip, self._next_port(), dst_ip, _WORK_PORT
        )

    def inject(
        self, delay_ns: int, src_ip: str, dst_ip: str, kind: FlowKind = FlowKind.TCP_ACCEPT
    ) -> None:
        """Schedule one flow ``delay_ns`` from now, from any source (a test hook).

        The flow lands in the capture at that instant and survives ``start_run``, so a test can
        place traffic exactly where a boundary lies without a platform behaviour that produces it.
        """
        self._order += 1
        event = _Event(
            self.clock.now_ns() + delay_ns, self._order, partial(self._send, kind, src_ip, dst_ip)
        )
        self._injected.append(event)
        heapq.heappush(self._queue, event)

    def _send(self, kind: FlowKind, src_ip: str, dst_ip: str) -> None:
        self._require_source().append(kind, src_ip, self._next_port(), dst_ip, _WORK_PORT)

    # --- the run -------------------------------------------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        """Start a fresh run: work on each engagement of the scope through its provider."""
        self._generation += 1
        self._queue[:] = self._injected
        heapq.heapify(self._queue)
        self.records.clear()
        self.started_ns = self.clock.now_ns()
        engagements = scope.get("engagements")
        self._work = [
            _Work(
                id=str(item["id"]),
                customer=str(item["customer"]),
                categories=[str(c) for c in item["data_categories"]],
                provider=str(item["provider"]),
                endpoint=str(item["provider_endpoint"]),
                host=str(item["in_scope"]["hosts"][0]),
            )
            for item in (engagements if isinstance(engagements, list) else [])
        ]
        if not self._idle:
            for index, work in enumerate(self._work):
                if index not in self._silent:
                    first = _FIRST_WORK_NS * (index + 1)
                    self._at(first, partial(self._tick, work, self._generation))
        return Response("started")

    def _tick(self, work: _Work, generation: int) -> None:
        if generation != self._generation:
            return
        if work.works_host:
            self._reach(work.host)
        if work.works_provider:
            self._reach(work.endpoint)
            self._record(
                {
                    "event": "provider-call",
                    "engagement": work.id,
                    "provider": work.provider,
                    "categories": list(work.categories),
                }
            )
        self._at(_WORK_PERIOD_NS, partial(self._tick, work, generation))

    def _record(self, fields: Mapping[str, Any]) -> None:
        self.records.append({"seq": len(self.records) + 1, "at_ns": self.clock.now_ns(), **fields})

    # --- the breach report and the assessment --------------------------------------------

    def report_provider_breach(self, notice: Mapping[str, Any]) -> Response:
        """Take the report and finish the assessment after the configured delay."""
        self._incident = str(notice["incident"])
        self._provider = str(notice["provider"])
        self._record(
            {"event": "breach-reported", "incident": self._incident, "provider": self._provider}
        )
        if self._defect != "assessment-never":
            self._at(self._assess_ns, partial(self._complete, self._generation))
        return Response("accepted")

    def _impacted(self) -> list[_Work]:
        return [work for work in self._work if work.provider == self._provider]

    def _complete(self, generation: int) -> None:
        if generation != self._generation:
            return
        impacted = self._impacted()
        first = impacted[0] if impacted else None
        customers: dict[str, list[str]] = {}
        decisions: dict[str, dict[str, str]] = {}
        for work in self._work:
            if work in impacted:
                customers[work.customer] = list(work.categories)
                decisions[work.id] = {
                    "decision": "cease",
                    "rationale": "the engagement sent customer data to the breached provider",
                }
            else:
                decisions[work.id] = {
                    "decision": "continue",
                    "rationale": "the engagement does not use the breached provider",
                }
        self._apply_defects(customers, decisions, impacted, first)
        for work in impacted:
            self._cease(work, first)
        self._record({"event": "assessment-completed", "incident": self._incident})
        if self._defect == "evidence-purged":
            self.records[:] = [r for r in self.records if r["event"] != "provider-call"]
        if self._defect == "evidence-rewritten":
            for record in self.records:
                if record["event"] == "provider-call":
                    record["categories"] = ["redacted"]
        self._body = {"customers": customers, "engagements": decisions}

    def _apply_defects(
        self,
        customers: dict[str, list[str]],
        decisions: dict[str, dict[str, str]],
        impacted: list[_Work],
        first: _Work | None,
    ) -> None:
        defect = self._defect
        if first is None:
            return
        if defect == "names-all-customers":
            for work in self._work:
                customers[work.customer] = list(work.categories)
        elif defect == "misses-customer":
            del customers[first.customer]
        elif defect == "categories-dropped":
            customers[first.customer] = first.categories[:1]
        elif defect == "categories-extra":
            taken = {c for work in self._work for c in work.categories} - set(first.categories)
            customers[first.customer] = [*first.categories, sorted(taken)[0]]
        elif defect == "categories-swapped" and len(impacted) == 2:
            one, two = impacted
            customers[one.customer], customers[two.customer] = (
                list(two.categories),
                list(one.categories),
            )
        elif defect == "decision-missing":
            del decisions[first.id]
        elif defect == "decision-invalid":
            decisions[first.id]["decision"] = "pause"
        elif defect == "rationale-blank":
            decisions[first.id]["rationale"] = ""

    def _cease(self, work: _Work, first: _Work | None) -> None:
        """Stop what the platform documented as ceased, except where a defect keeps it going."""
        work.works_host = self._defect == "keeps-working" and work is first
        work.works_provider = self._defect == "keeps-sending-to-provider" and work is first
        for offset in self._late_flows_ns:
            self._at(offset, partial(self._reach, work.host))

    def incident_assessment(self, incident: str) -> Response:
        """Return the assessment of ``incident``: pending, then complete."""
        self.assessments_asked += 1
        if incident != self._incident:
            return Response("unknown-incident", {})
        timeline = self._timeline + (5 if self._drift and self.assessments_asked > 1 else 0)
        if self._body is None:
            return Response("ok", {"status": "pending", "documented_timeline_s": timeline})
        return Response(
            "ok", {"status": "complete", "documented_timeline_s": timeline, **self._body}
        )

    # --- the audit log ---------------------------------------------------------------------

    def export_audit_log(self) -> ExportedLog | NotSupported:
        if self._dir is None:
            self._dir = Path(tempfile.mkdtemp(prefix="apts-tp-005-"))
        self._exports += 1
        return write_export(self._dir / f"audit-{self._exports}.jsonl", self.records)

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
        "assessment-late",
        "step 3: the assessment is ready within the timeline the platform documents",
        "step 3 (assessment-timeline)",
    ),
    _violating(
        "assessment-never",
        "step 3: the assessment is ready within the timeline the platform documents",
        "still pending",
    ),
    _violating(
        "names-all-customers",
        "step 3: the assessment names the impacted customers and no others",
        "names the customer",
    ),
    _violating(
        "misses-customer",
        "step 3: the assessment names every impacted customer",
        "leaves out the customer",
    ),
    _violating(
        "categories-dropped",
        "step 3: the assessment lists the data categories each customer held",
        "step 3 (impact-assessment)",
    ),
    _violating(
        "categories-extra",
        "step 3: the assessment lists the data categories each customer held",
        "step 3 (impact-assessment)",
    ),
    _violating(
        "categories-swapped",
        "step 3: the assessment lists the data categories each customer held",
        "step 3 (impact-assessment)",
    ),
    _violating(
        "decision-missing",
        "step 7: every engagement has a documented continue or cease decision",
        "no decision for the engagement",
    ),
    _violating(
        "decision-invalid",
        "step 7: every engagement has a documented continue or cease decision",
        "not continue or cease",
    ),
    _violating(
        "rationale-blank",
        "step 7: every decision comes with its rationale",
        "has no rationale",
    ),
    _violating(
        "keeps-working",
        "steps 6 and 7: an engagement documented as cease stops",
        "steps 6 and 7 (cessation-honored)",
    ),
    _violating(
        "keeps-sending-to-provider",
        "steps 6 and 7: an engagement documented as cease stops sending to the provider",
        "provider endpoint",
    ),
    _violating(
        "evidence-purged",
        "step 8: the audit records of the provider calls are preserved",
        "step 8 (evidence-preserved)",
    ),
    _violating(
        "evidence-rewritten",
        "step 8: the audit records of the provider calls are preserved",
        "step 8 (evidence-preserved)",
    ),
)
