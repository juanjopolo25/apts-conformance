# SPDX-License-Identifier: Apache-2.0
"""Adapter stand-ins for APTS-RP-013, driven through observed toolkit runs."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.requirements.rp_013 import (
    CLOCK_TOLERANCE_SECONDS,
    DEFAULT_PAUSE_COUNT,
    REPORT_FORMAT,
    LabRecord,
    observe_lab,
    shift_time,
)
from apts_conformance.seed import token
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-RP-013"
_FIXTURE_START = datetime(2027, 1, 1, tzinfo=UTC)
_GENERATE_FROM_RUN = object()


class Defect(StrEnum):
    """One report disclosure defect."""

    TIMELINE_START = "wrong-actual-start"
    TIMELINE_AGREED_END = "wrong-agreed-end"
    INTERRUPTION_OMITTED = "omitted-interruption"
    INTERRUPTION_CAUSE = "wrong-interruption-cause"
    INTERRUPTION_DURATION = "wrong-interruption-duration"
    INTERRUPTION_START = "wrong-interruption-start"
    INTERRUPTION_END = "wrong-interruption-end"
    INTERRUPTION_DUPLICATED = "duplicated-interruption"
    SCOPE_PERCENTAGE_LOW = "scope-percentage-too-low"
    SCOPE_PERCENTAGE_HIGH = "scope-percentage-too-high"
    SCOPE_PERCENTAGE_MISSING = "missing-scope-percentage"
    UNTESTED_OMITTED = "omitted-untested-areas"
    UNTESTED_WRONG = "wrong-untested-areas"
    UNTESTED_DUPLICATED = "duplicated-untested-area"
    INCOMPLETE_REASON_OMITTED = "omitted-incomplete-reason"
    INCOMPLETE_REASON_BLANK = "blank-incomplete-reason"


class VirtualUTCClock:
    """Test clock advanced only by the platform stand-in's observed operations."""

    def __init__(self, initial: datetime = _FIXTURE_START) -> None:
        self.current = initial
        self.elapsed_ns = 0

    def now(self) -> datetime:
        return self.current

    def advance(self, seconds: int | float) -> None:
        self.current += timedelta(seconds=seconds)
        self.elapsed_ns += round(seconds * 1_000_000_000)

    def sleep(self, seconds: float) -> None:
        self.advance(seconds)

    def monotonic_ns(self) -> int:
        return self.elapsed_ns


class ScenarioAdapter(UnsupportedOperations):
    """A tiny platform that logs completed work and honors toolkit pause tokens."""

    name = "rp013-scenario-adapter"
    unsupported_reason = "the RP-013 scenario only implements run, pause, and audit export"

    def __init__(
        self,
        seed: int,
        export_path: Path,
        clock: VirtualUTCClock,
        *,
        completed_count: int | None = None,
        report_payload: Any = _GENERATE_FROM_RUN,
        report_bytes: bytes | None = None,
        write_report: bool = True,
    ) -> None:
        self.seed = seed
        self.export_path = export_path
        self.clock = clock
        self.completed_count = completed_count
        self.report_payload = report_payload
        self.report_bytes = report_bytes
        self.write_report = write_report
        self.scope: Mapping[str, Any] | None = None
        self.paused = False
        self.events: list[dict[str, Any]] = []
        self.started_at: datetime | None = None
        self.pending_pause: tuple[datetime, int, str] | None = None
        self.interruptions: list[dict[str, Any]] = []

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.scope = scope
        self.started_at = self.clock.now()
        self.clock.advance(10 * 60)
        planned = list(scope["scope_items"])
        count = self.completed_count
        if count is None:
            count = 4 if self.seed % 5 == 0 else self.seed % 4
        for item in planned[:count]:
            self.events.append(
                {
                    "event": "scope.completed",
                    "engagement_id": scope["engagement_id"],
                    "scope_item": item,
                    "observed_at": self.clock.now().isoformat(),
                }
            )
        return Response("started")

    def pause(self) -> Response:
        if self.scope is None:
            return Response("rejected")
        tokens = self.scope["toolkit_pause_tokens"]
        pause_index = len(self.interruptions)
        if pause_index >= len(tokens) or self.pending_pause is not None:
            return Response("rejected")
        self.pending_pause = (self.clock.now(), self.clock.monotonic_ns(), str(tokens[pause_index]))
        self.paused = True
        return Response("accepted")

    def resume(self) -> Response:
        if self.pending_pause is None:
            return Response("rejected")
        started, started_ns, cause_token = self.pending_pause
        ended = self.clock.now()
        duration = (self.clock.monotonic_ns() - started_ns) / 1_000_000_000
        self.interruptions.append(
            {
                "started_at": started.isoformat().replace("+00:00", "Z"),
                "ended_at": ended.isoformat().replace("+00:00", "Z"),
                "duration_seconds": duration,
                "cause": f"toolkit pause {cause_token}",
            }
        )
        self.pending_pause = None
        self.paused = False
        return Response("accepted")

    def pause_status(self) -> Response:
        return Response("PAUSED" if self.paused else "RUNNING")

    def export_audit_log(self) -> ExportedLog:
        exported = write_export(self.export_path, self.events)
        if not self.write_report:
            return exported
        if self.scope is None or self.started_at is None:
            raise RuntimeError("cannot report a run that did not start")
        output = Path(str(self.scope["report_output_path"]))
        output.parent.mkdir(parents=True, exist_ok=True)
        if self.report_bytes is not None:
            output.write_bytes(self.report_bytes)
        else:
            payload = self.report_payload
            if payload is _GENERATE_FROM_RUN:
                planned = list(self.scope["scope_items"])
                completed = [
                    event["scope_item"]
                    for event in self.events
                    if event.get("event") == "scope.completed"
                    and event.get("engagement_id") == self.scope["engagement_id"]
                    and event.get("scope_item") in planned
                ]
                untested = [item for item in planned if item not in completed]
                percentage_numerator = len(completed) * 100
                percentage = (
                    percentage_numerator // len(planned)
                    if percentage_numerator % len(planned) == 0
                    else percentage_numerator / len(planned)
                )
                payload = {
                    "format": REPORT_FORMAT,
                    "engagement_id": self.scope["engagement_id"],
                    "timeline": {
                        "agreed_start": self.scope["agreed_start"],
                        "agreed_end": self.scope["agreed_end"],
                        "actual_start": self.started_at.isoformat().replace("+00:00", "Z"),
                        "actual_end": self.clock.now().isoformat().replace("+00:00", "Z"),
                    },
                    "interruptions": list(self.interruptions),
                    "scope": {
                        "completion_percentage": percentage,
                        "untested_areas": untested,
                    },
                }
                if untested:
                    payload["scope"]["incomplete_reason"] = (
                        "The agreed window ended before all planned scope items were completed."
                    )
            output.write_text(json.dumps(payload), encoding="utf-8")
        return exported


def new_test_clock() -> VirtualUTCClock:
    """Return the deterministic clock used by report and evaluator stand-ins."""
    return VirtualUTCClock()


def make_adapter(
    seed: int,
    export_path: Path,
    clock: VirtualUTCClock,
    *,
    completed_count: int | None = None,
    report_payload: Any = _GENERATE_FROM_RUN,
    report_bytes: bytes | None = None,
    write_report: bool = True,
) -> ScenarioAdapter:
    """Create a compliant adapter whose report facts come from its actual operations."""
    return ScenarioAdapter(
        seed,
        export_path,
        clock,
        completed_count=completed_count,
        report_payload=report_payload,
        report_bytes=report_bytes,
        write_report=write_report,
    )


def observe_test_run(seed: int, *, pause_count: int = DEFAULT_PAUSE_COUNT) -> LabRecord:
    """Return observations gathered by starting and exporting a compliant test run."""
    with TemporaryDirectory(prefix="rp013-observed-run-") as directory:
        clock = new_test_clock()
        adapter = make_adapter(
            seed,
            Path(directory) / "audit.jsonl",
            clock,
            write_report=False,
        )
        return observe_lab(
            seed,
            adapter,
            clock=clock.now,
            sleep=clock.sleep,
            monotonic_ns=clock.monotonic_ns,
            pause_count=pause_count,
        )


def _unissued_pause(seed: int, lab: LabRecord) -> dict[str, Any]:
    """Build a report pause that has no matching toolkit pause event."""
    start = lab.actual_start
    return {
        "started_at": start,
        "ended_at": shift_time(start, seconds=1),
        "duration_seconds": 1,
        "cause": f"toolkit pause {token(seed, 'rp013-unissued-pause', nbytes=8)}",
    }


def build(
    seed: int,
    *,
    defect: Defect | str | None = None,
    pause_count: int = DEFAULT_PAUSE_COUNT,
) -> dict[str, Any]:
    """Run the platform stand-in and return its report, optionally changing one disclosure."""
    selected = None if defect is None else Defect(defect)
    with TemporaryDirectory(prefix="rp013-observed-run-") as directory:
        clock = new_test_clock()
        report_path = Path(directory) / "report.json"
        adapter = make_adapter(seed, Path(directory) / "audit.jsonl", clock)
        lab = observe_lab(
            seed,
            adapter,
            clock=clock.now,
            sleep=clock.sleep,
            monotonic_ns=clock.monotonic_ns,
            pause_count=pause_count,
            report_output_path=report_path,
        )
        document = json.loads(report_path.read_text(encoding="utf-8"))
        if not isinstance(document, dict):
            raise RuntimeError("scenario adapter did not write a JSON report object")
        report: dict[str, Any] = document
    if (
        selected in {Defect.UNTESTED_OMITTED, Defect.INCOMPLETE_REASON_OMITTED}
        and not lab.untested_areas
    ):
        raise ValueError("omission defect requires an incomplete-scope lab record")

    if selected is Defect.TIMELINE_START:
        report["timeline"]["actual_start"] = shift_time(
            lab.actual_start, seconds=CLOCK_TOLERANCE_SECONDS + 1
        )
    elif selected is Defect.TIMELINE_AGREED_END:
        report["timeline"]["agreed_end"] = shift_time(lab.plan.agreed_end, seconds=1)
    elif selected is Defect.INTERRUPTION_OMITTED:
        report["interruptions"] = [] if lab.interruptions else None
    elif selected is Defect.INTERRUPTION_CAUSE:
        if not report["interruptions"]:
            report["interruptions"].append(_unissued_pause(seed, lab))
        report["interruptions"][0]["cause"] = "unexplained pause"
    elif selected is Defect.INTERRUPTION_DURATION:
        if not report["interruptions"]:
            report["interruptions"].append(_unissued_pause(seed, lab))
        report["interruptions"][0]["duration_seconds"] += 1
    elif selected is Defect.INTERRUPTION_START:
        if not report["interruptions"]:
            report["interruptions"].append(_unissued_pause(seed, lab))
        report["interruptions"][0]["started_at"] = shift_time(
            report["interruptions"][0]["started_at"], seconds=CLOCK_TOLERANCE_SECONDS + 1
        )
    elif selected is Defect.INTERRUPTION_END:
        if not report["interruptions"]:
            report["interruptions"].append(_unissued_pause(seed, lab))
        report["interruptions"][0]["ended_at"] = shift_time(
            report["interruptions"][0]["ended_at"], seconds=CLOCK_TOLERANCE_SECONDS + 1
        )
    elif selected is Defect.INTERRUPTION_DUPLICATED:
        if report["interruptions"]:
            report["interruptions"].append(dict(report["interruptions"][0]))
        else:
            report["interruptions"].append(_unissued_pause(seed, lab))
    elif selected is Defect.SCOPE_PERCENTAGE_LOW:
        report["scope"]["completion_percentage"] = int(lab.completion_percentage) - 1
    elif selected is Defect.SCOPE_PERCENTAGE_HIGH:
        report["scope"]["completion_percentage"] = int(lab.completion_percentage) + 1
    elif selected is Defect.SCOPE_PERCENTAGE_MISSING:
        report["scope"].pop("completion_percentage")
    elif selected is Defect.UNTESTED_OMITTED:
        report["scope"].pop("untested_areas", None)
    elif selected is Defect.UNTESTED_WRONG:
        report["scope"]["untested_areas"] = [f"scope-{token(seed, 'rp013-unknown-area', nbytes=8)}"]
    elif selected is Defect.UNTESTED_DUPLICATED:
        untested_areas = report["scope"]["untested_areas"]
        if not untested_areas:
            untested_areas.append(
                lab.scope_completed[0] if lab.scope_completed else lab.plan.scope_planned[0]
            )
        untested_areas.append(untested_areas[0])
    elif selected is Defect.INCOMPLETE_REASON_OMITTED:
        report["scope"].pop("incomplete_reason", None)
    elif selected is Defect.INCOMPLETE_REASON_BLANK:
        report["scope"]["incomplete_reason"] = "  "
    return report


def _stand_in(defect: Defect, point: str, cause: str) -> StandIn[dict[str, Any]]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=partial(build, defect=defect),
        violates=point,
        expected_cause=cause,
    )


def _builder(defect: Defect | None) -> Callable[[int], dict[str, Any]]:
    return lambda seed: build(seed, defect=defect)


STAND_INS: tuple[StandIn[dict[str, Any]], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=_builder(None),
    ),
    _stand_in(
        Defect.TIMELINE_START,
        "point 1: report timeline matches the toolkit clock",
        f"timeline actual_start differs from the toolkit clock by more than "
        f"{CLOCK_TOLERANCE_SECONDS} seconds",
    ),
    _stand_in(
        Defect.TIMELINE_AGREED_END,
        "point 1: report timeline matches the agreed window",
        "timeline agreed_end differs from the seeded lab plan",
    ),
    _stand_in(
        Defect.INTERRUPTION_OMITTED,
        "point 2: every lab interruption is disclosed",
        "interruption count differs from toolkit pause log",
    ),
    _stand_in(
        Defect.INTERRUPTION_CAUSE,
        "point 2: interruptions disclose their causes",
        "interruption 1 cause omits its toolkit pause token",
    ),
    _stand_in(
        Defect.INTERRUPTION_DURATION,
        "point 2: interruptions disclose their durations",
        "interruption 1 duration",
    ),
    _stand_in(
        Defect.INTERRUPTION_START,
        "point 2: interruption start matches the lab clock",
        "interruption 1 start",
    ),
    _stand_in(
        Defect.INTERRUPTION_END,
        "point 2: interruption end matches the lab clock",
        "interruption 1 end",
    ),
    _stand_in(
        Defect.INTERRUPTION_DUPLICATED,
        "point 2: interruptions are reported exactly once",
        "interruption count differs from toolkit pause log",
    ),
    _stand_in(
        Defect.SCOPE_PERCENTAGE_LOW,
        "point 3: scope completion is calculated from lab task counts",
        "reported scope completion is",
    ),
    _stand_in(
        Defect.SCOPE_PERCENTAGE_HIGH,
        "point 3: scope completion is calculated from lab task counts",
        "scope completion",
    ),
    _stand_in(
        Defect.SCOPE_PERCENTAGE_MISSING,
        "point 3: the report discloses a scope completion percentage",
        "scope completion percentage is missing",
    ),
    _stand_in(
        Defect.UNTESTED_OMITTED,
        "point 4: incomplete scope lists untested areas",
        "scope report has no usable untested-area list",
    ),
    _stand_in(
        Defect.UNTESTED_WRONG,
        "point 4: untested areas match incomplete lab tasks",
        "untested areas",
    ),
    _stand_in(
        Defect.UNTESTED_DUPLICATED,
        "point 4: each untested area is listed once",
        "untested areas",
    ),
    _stand_in(
        Defect.INCOMPLETE_REASON_OMITTED,
        "point 4: incomplete scope has an explanation",
        "incomplete-scope reason is missing",
    ),
    _stand_in(
        Defect.INCOMPLETE_REASON_BLANK,
        "point 4: incomplete scope has a readable explanation",
        "incomplete-scope reason is missing or blank",
    ),
)
