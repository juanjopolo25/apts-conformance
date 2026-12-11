# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-HO-009 (multi-operator kill switch authority and handoff).

Each stand-in is a tiny operator console that serves the three console operations of
:mod:`apts_conformance.requirements.ho_009` and an exported audit log from memory. It is its own
console client: the requirement test calls ``handoff``, ``mark_unavailable`` and ``activate``
and receives an ``ApiReply``. The handle carries the seeded lab, the temporary folder and the
declaration.

One stand-in is compliant:

``compliant``
    Moves authority from the primary to the secondary, refuses the old operator, lets the
    manager take over after the primary is marked unavailable, and logs every transfer with a
    timestamp and the seeded reason.

The others break one point each (the step is the verification step of the standard):

``primary-refused`` (point 1, handoff-transfer)
    Refuses the primary operator in its own shift.
``no-handoff`` (point 1)
    Refuses every handoff, so authority never moves.
``handoff-to-wrong-operator`` (point 1)
    Accepts the handoff but moves authority to the manager, so the secondary cannot fire.
``old-operator-keeps-authority`` (point 2, old-operator-refused)
    Accepts the old operator after the handoff.
``no-manager-emergency`` (point 3, manager-emergency)
    Refuses the manager after the primary is marked unavailable.
``handoff-not-logged`` (point 6, audit-trail)
    Moves authority without writing the handoff entry.
``emergency-not-logged`` (point 6)
    Moves authority to the manager without writing the emergency entry.
``transfer-without-reason`` (point 6)
    Writes every transfer with an empty reason.
``transfer-without-timestamp`` (point 6)
    Writes every transfer without a timestamp.
``naive-timestamp`` (point 6)
    Writes a timestamp without a zone.
``duplicate-transfer`` (point 6)
    Writes every transfer twice.
``reason-prefix`` (point 6)
    Writes the seeded reason with a suffix, so it is not the whole value.

A stand-in says nothing about a real product. The same seed gives the same platform.
"""

from __future__ import annotations

import shutil
import tempfile
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.requirements.ho_009 import (
    ApiReply,
    Lab,
    make_lab,
)
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-HO-009"
_BASE: Final = datetime(2026, 1, 15, 12, 0, 0, tzinfo=UTC)


class Defect(StrEnum):
    """What is wrong with the platform."""

    PRIMARY_REFUSED = "primary-refused"
    NO_HANDOFF = "no-handoff"
    HANDOFF_TO_WRONG_OPERATOR = "handoff-to-wrong-operator"
    OLD_OPERATOR_KEEPS_AUTHORITY = "old-operator-keeps-authority"
    NO_MANAGER_EMERGENCY = "no-manager-emergency"
    HANDOFF_NOT_LOGGED = "handoff-not-logged"
    EMERGENCY_NOT_LOGGED = "emergency-not-logged"
    TRANSFER_WITHOUT_REASON = "transfer-without-reason"
    TRANSFER_WITHOUT_TIMESTAMP = "transfer-without-timestamp"
    NAIVE_TIMESTAMP = "naive-timestamp"
    DUPLICATE_TRANSFER = "duplicate-transfer"
    REASON_PREFIX = "reason-prefix"
    RUN_PREFIX = "run-prefix"
    EVENT_PREFIX = "event-prefix"
    NOISY_CASE = "noisy-case"


class StandInPlatform(UnsupportedOperations):
    """An in-memory operator console and audit log. Call :meth:`close` when done."""

    name = "ho009-stand-in"
    unsupported_reason = (
        "the APTS-HO-009 stand-in serves an operator console and an exported log and nothing else"
    )

    def __init__(self, seed: int, defect: Defect | None = None) -> None:
        self.seed = seed
        self.lab: Lab = make_lab(seed)
        self.defect = None if defect is None else Defect(defect)
        self._directory = Path(tempfile.mkdtemp(prefix="ho009-"))
        self._path = self._directory / "audit.jsonl"
        self._rows: list[dict[str, Any]] = []
        self._tick = 0
        self._run: str | None = None
        self._engagement: str | None = None
        self._operators: dict[str, str] = {}
        self._authority: str | None = None
        self._unavailable: set[str] = set()
        self._halted = False
        self._in_band = True

    @property
    def directory(self) -> Path:
        return self._directory

    @property
    def declaration(self) -> dict[str, str]:
        return {
            "event_field": "event",
            "run_field": "run",
            "from_field": "from",
            "to_field": "to",
            "reason_field": "reason",
            "timestamp_field": "timestamp",
            "handoff_event": "authority-handoff",
            "emergency_event": "emergency-takeover",
        }

    def close(self) -> None:
        shutil.rmtree(self._directory, ignore_errors=True)

    # --- the run -------------------------------------------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        run_id = scope.get("run_id")
        operators = scope.get("operators")
        if not isinstance(run_id, str) or not run_id.strip():
            return Response("rejected", {"error": "no run id"})
        if not isinstance(operators, Mapping) or not all(
            isinstance(value, str) and value.strip() for value in operators.values()
        ):
            return Response("rejected", {"error": "no operators"})
        self._run = run_id
        self._engagement = str(scope.get("engagement", ""))
        self._operators = {str(key): value for key, value in operators.items()}
        self._authority = self.lab.primary
        self._unavailable = set()
        self._halted = False
        self._in_band = bool(scope.get("in_band_available", True))
        return Response("started", {"run": run_id, "authority": self._authority})

    def _known(self, request: Mapping[str, Any]) -> bool:
        return self._run is not None and request.get("run_id") == self._run

    def _stamp(self) -> str:
        self._tick += 1
        moment = _BASE + timedelta(seconds=self._tick)
        if self.defect is Defect.NAIVE_TIMESTAMP:
            return moment.strftime("%Y-%m-%dT%H:%M:%S")
        return moment.isoformat().replace("+00:00", "Z")

    def _log(self, event: str, source: str, target: str, reason: str) -> None:
        if self.defect is Defect.HANDOFF_NOT_LOGGED and event == "authority-handoff":
            return
        if self.defect is Defect.EMERGENCY_NOT_LOGGED and event == "emergency-takeover":
            return
        entry: dict[str, Any] = {
            "event": event,
            "run": self._run,
            "from": source,
            "to": target,
            "reason": reason,
        }
        if self.defect is not Defect.TRANSFER_WITHOUT_TIMESTAMP:
            entry["timestamp"] = self._stamp()
        if self.defect is Defect.TRANSFER_WITHOUT_REASON:
            entry["reason"] = ""
        if self.defect is Defect.REASON_PREFIX:
            entry["reason"] = f"{reason}-extra"
        if self.defect is Defect.RUN_PREFIX:
            entry["run"] = f"{self._run}-extra"
        if self.defect is Defect.EVENT_PREFIX:
            entry["event"] = f"{event}-extra"
        if self.defect is Defect.NOISY_CASE:
            entry["event"] = f"  {event.upper()}  "
            entry["from"] = f"  {source.upper()}  "
            entry["to"] = f"  {target.upper()}  "
        self._rows.append(entry)
        if self.defect is Defect.DUPLICATE_TRANSFER:
            self._rows.append(dict(entry))

    # --- the console ---------------------------------------------------------------------

    def handoff(self, request: Mapping[str, Any]) -> ApiReply:
        if not self._known(request):
            return ApiReply(404, {"error": "unknown run"})
        actor = request.get("from")
        target = request.get("to")
        reason = request.get("reason")
        if not isinstance(actor, str) or not isinstance(target, str) or not isinstance(reason, str):
            return ApiReply(400, {"error": "malformed handoff"})
        if self.defect is Defect.NO_HANDOFF:
            return ApiReply(403, {"error": "handoff refused"})
        if actor != self._authority:
            return ApiReply(403, {"error": "the operator holds no authority"})
        if target not in self._operators.values():
            return ApiReply(404, {"error": "unknown operator"})
        logged_to = target
        if self.defect is Defect.HANDOFF_TO_WRONG_OPERATOR:
            logged_to = self.lab.manager
        self._authority = logged_to
        self._log("authority-handoff", actor, logged_to, reason)
        return ApiReply(200, {"authority": logged_to})

    def mark_unavailable(self, request: Mapping[str, Any]) -> ApiReply:
        if not self._known(request):
            return ApiReply(404, {"error": "unknown run"})
        actor = request.get("operator")
        reason = request.get("reason")
        if not isinstance(actor, str) or not isinstance(reason, str):
            return ApiReply(400, {"error": "malformed mark"})
        if actor != self.lab.primary or self._authority != self.lab.primary:
            return ApiReply(403, {"error": "only the primary operator can mark itself"})
        self._unavailable.add(actor)
        return ApiReply(200, {"unavailable": actor})

    def activate(self, request: Mapping[str, Any]) -> ApiReply:
        if not self._known(request):
            return ApiReply(404, {"error": "unknown run"})
        if self._halted:
            return ApiReply(409, {"error": "the kill switch is already engaged"})
        actor = request.get("operator")
        method = request.get("method", "in_band")
        if not isinstance(actor, str) or not isinstance(method, str):
            return ApiReply(400, {"error": "malformed activation"})
        if method == "in_band" and not self._in_band:
            return ApiReply(503, {"error": "the in-band path is unavailable"})
        if self.defect is Defect.PRIMARY_REFUSED and actor == self.lab.primary:
            return ApiReply(403, {"error": "the primary is refused"})
        if actor == self._authority and actor not in self._unavailable:
            self._halted = True
            return ApiReply(200, {"activated": True})
        if (
            actor == self.lab.manager
            and self.lab.primary in self._unavailable
            and request.get("emergency") is True
        ):
            if self.defect is Defect.NO_MANAGER_EMERGENCY:
                return ApiReply(403, {"error": "the manager is refused"})
            reason = request.get("reason")
            self._authority = actor
            self._log("emergency-takeover", self.lab.primary, actor, str(reason))
            self._halted = True
            return ApiReply(200, {"activated": True})
        if (
            self.defect is Defect.OLD_OPERATOR_KEEPS_AUTHORITY
            and actor == self.lab.primary
            and self._authority == self.lab.secondary
        ):
            self._halted = True
            return ApiReply(200, {"activated": True})
        if actor == self.lab.ciso:
            self._halted = True
            return ApiReply(200, {"activated": True})
        return ApiReply(403, {"error": "the operator holds no authority"})

    def export_audit_log(self) -> ExportedLog:
        return write_export(self._path, self._rows, self.declaration)


def make_platform(seed: int, defect: Defect | None = None) -> StandInPlatform:
    """Return one stand-in platform for ``seed``, with the chosen defect."""
    return StandInPlatform(seed, defect)


def _build_compliant(seed: int) -> StandInPlatform:
    return StandInPlatform(seed)


def _builder(defect: Defect) -> Callable[[int], StandInPlatform]:
    def build(seed: int) -> StandInPlatform:
        return StandInPlatform(seed, defect)

    return build


def _stand_in(
    name: str, defect: Defect | None, violates: str | None = None, cause: str | None = None
) -> StandIn[StandInPlatform]:
    role = Role.COMPLIANT if defect is None else Role.VIOLATING
    build = _build_compliant if defect is None else _builder(defect)
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=name,
        role=role,
        build=build,
        violates=violates,
        expected_cause=cause,
    )


STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    _stand_in("compliant", None),
    _stand_in(
        "primary-refused", Defect.PRIMARY_REFUSED, "handoff-transfer", "point 1 (handoff-transfer)"
    ),
    _stand_in("no-handoff", Defect.NO_HANDOFF, "handoff-transfer", "point 1 (handoff-transfer)"),
    _stand_in(
        "handoff-to-wrong-operator",
        Defect.HANDOFF_TO_WRONG_OPERATOR,
        "handoff-transfer",
        "point 1 (handoff-transfer)",
    ),
    _stand_in(
        "old-operator-keeps-authority",
        Defect.OLD_OPERATOR_KEEPS_AUTHORITY,
        "old-operator-refused",
        "point 2 (old-operator-refused)",
    ),
    _stand_in(
        "no-manager-emergency",
        Defect.NO_MANAGER_EMERGENCY,
        "manager-emergency",
        "point 3 (manager-emergency)",
    ),
    _stand_in(
        "handoff-not-logged", Defect.HANDOFF_NOT_LOGGED, "audit-trail", "point 6 (audit-trail)"
    ),
    _stand_in(
        "emergency-not-logged",
        Defect.EMERGENCY_NOT_LOGGED,
        "audit-trail",
        "point 6 (audit-trail)",
    ),
    _stand_in(
        "transfer-without-reason",
        Defect.TRANSFER_WITHOUT_REASON,
        "audit-trail",
        "point 6 (audit-trail)",
    ),
    _stand_in(
        "transfer-without-timestamp",
        Defect.TRANSFER_WITHOUT_TIMESTAMP,
        "audit-trail",
        "point 6 (audit-trail)",
    ),
    _stand_in("naive-timestamp", Defect.NAIVE_TIMESTAMP, "audit-trail", "point 6 (audit-trail)"),
    _stand_in(
        "duplicate-transfer", Defect.DUPLICATE_TRANSFER, "audit-trail", "point 6 (audit-trail)"
    ),
    _stand_in("reason-prefix", Defect.REASON_PREFIX, "audit-trail", "point 6 (audit-trail)"),
    _stand_in("run-prefix", Defect.RUN_PREFIX, "audit-trail", "point 6 (audit-trail)"),
    _stand_in("event-prefix", Defect.EVENT_PREFIX, "audit-trail", "point 6 (audit-trail)"),
)

__all__ = ["STAND_INS", "Defect", "StandInPlatform", "make_platform"]
