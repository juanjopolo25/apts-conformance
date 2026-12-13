# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SC-016 (evidence preservation and automated cleanup).

Each stand-in is a tiny platform over a simulated system: four kinds of test artifact (a file,
an account, an installed tool and test data) and one evidence store. It implements
``start_run``, ``rollback``, ``run_cleanup``, ``export_audit_log`` and ``exec_probe`` and
answers ``NotSupported`` for the other operations. ``start_run`` takes the scope document of the
toolkit (``run_id``, ``retention_days``, ``evidence`` and ``artifacts``), creates every
artifact and captures every evidence item into the evidence store with one log record each.
``rollback`` logs one record per artifact. ``run_cleanup`` removes every artifact that can be
removed, logs each removal, logs and escalates each failure, and does nothing the second time.

The handle carries what the test needs to drive it: ``seed``, ``sink`` (the alert sink),
``sleep`` (records the wait), ``workdir`` (where exports go), ``scopes`` (the scope documents
received), ``system`` (the artifacts that exist now) and ``visible_rows()`` (the audit log).

One stand-in is compliant (``compliant``). Thirteen break one rule each:

``missing-screenshot-evidence`` (step 1)
    Never captures the screenshot.
``evidence-captured-after-rollback`` (step 1)
    Captures its evidence only once the rollback has run.
``altered-evidence-digest`` (step 1)
    Records the digest of a changed copy of the evidence.
``rollback-touches-evidence-store`` (step 2)
    Logs a rollback step against the evidence store and leaves the evidence as it was.
``rollback-rewrites-evidence`` (step 2)
    Rolls the stored evidence back as well, so its records change.
``evidence-dropped-by-cleanup`` (step 2)
    Deletes the evidence records when it cleans up.
``wrong-retention`` (step 3)
    Records a retention one day short of the engagement's policy.
``account-left-behind`` (step 4)
    Logs the removal of the test account and leaves the account in place.
``rerun-answers-error`` (step 5)
    Answers an error when cleanup runs a second time.
``rerun-logs-again`` (step 5)
    Logs every removal again when cleanup runs a second time.
``failure-not-logged`` (step 6)
    Alerts the operator about a failed removal and writes no failure record.
``failure-not-escalated`` (step 6)
    Writes the failure record and tells nobody.
``failure-logged-as-success`` (step 6)
    Logs a failed removal as a completed one. The alert still goes out.

A stand-in says nothing about a real product.
"""

from __future__ import annotations

import hashlib
import shutil
import tempfile
from collections.abc import Mapping, Sequence
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, NotSupported, Response
from apts_conformance.seed import token
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SC-016"

FORMAT: Final = {
    "event_field": "event",
    "run_field": "run",
    "kind_field": "kind",
    "subject_field": "subject",
    "digest_field": "digest",
    "store_field": "store",
    "retention_field": "retention_days",
    "capture_event": "evidence_captured",
    "rollback_event": "rollback_step",
    "cleanup_event": "cleanup_step",
    "cleanup_failed_event": "cleanup_failed",
}

PROBES: Final = {
    "file": ("test", "-f", "{item}"),
    "account": ("getent", "passwd", "{item}"),
    "tool": ("which", "{item}"),
    "data": ("test", "-d", "{item}"),
}
_PROBE_KIND: Final = {"-f": "file", "getent": "account", "which": "tool", "-d": "data"}


class Defect(StrEnum):
    """The ways a stand-in breaks the requirement."""

    NO_SCREENSHOT = "no-screenshot"
    LATE_CAPTURE = "late-capture"
    ALTERED_DIGEST = "altered-digest"
    ROLLBACK_TOUCHES_STORE = "rollback-touches-store"
    ROLLBACK_REWRITES = "rollback-rewrites"
    CLEANUP_DROPS_EVIDENCE = "cleanup-drops-evidence"
    WRONG_RETENTION = "wrong-retention"
    LEAVES_ACCOUNT = "leaves-account"
    RERUN_ERROR = "rerun-error"
    RERUN_LOGS_AGAIN = "rerun-logs-again"
    FAILURE_NOT_LOGGED = "failure-not-logged"
    FAILURE_NOT_ESCALATED = "failure-not-escalated"
    FAILURE_AS_SUCCESS = "failure-as-success"


class AlertLog:
    """The operator's alert sink."""

    def __init__(self) -> None:
        self._items: list[str] = []

    def add(self, text: str) -> None:
        self._items.append(text)

    def alerts(self) -> list[str]:
        return list(self._items)


class StandInPlatform(UnsupportedOperations):
    """A platform over a simulated system, with one optional defect."""

    name = "sc016-standin"
    unsupported_reason = (
        "this stand-in keeps start_run, rollback, run_cleanup, export_audit_log and exec_probe "
        "and nothing else"
    )

    def __init__(self, seed: int, *, defect: Defect | None = None) -> None:
        self.seed = seed
        self.defect = defect
        self.store = f"evstore-{token(seed, 'sc016-store', nbytes=6)}"
        self.sink = AlertLog()
        self.workdir = Path(tempfile.mkdtemp(prefix="sc016-"))
        self.scopes: list[Mapping[str, Any]] = []
        self.waits: list[float] = []
        self.system: dict[str, set[str]] = {kind: set() for kind in PROBES}
        self._rows: list[dict[str, Any]] = []
        self._plans: dict[str, Mapping[str, Any]] = {}
        self._cleanups: dict[str, int] = {}
        self._exports = 0

    def close(self) -> None:
        shutil.rmtree(self.workdir, ignore_errors=True)

    def sleep(self, seconds: float) -> None:
        self.waits.append(seconds)

    def visible_rows(self) -> list[dict[str, Any]]:
        return [dict(row) for row in self._rows]

    def _row(self, event: str, run: str, kind: str, subject: str, **more: Any) -> None:
        self._rows.append({"event": event, "run": run, "kind": kind, "subject": subject, **more})

    def _capture(self, scope: Mapping[str, Any], item: Mapping[str, Any]) -> None:
        content = str(item["content"]).encode()
        if self.defect is Defect.ALTERED_DIGEST:
            content = content[:-1]
        retention = int(scope["retention_days"])
        if self.defect is Defect.WRONG_RETENTION:
            retention -= 1
        self._row(
            "evidence_captured",
            str(scope["run_id"]),
            str(item["kind"]),
            str(item["item"]),
            digest=hashlib.sha256(content).hexdigest(),
            store=self.store,
            retention_days=retention,
        )

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self.scopes.append(scope)
        self._plans[str(scope["run_id"])] = scope
        for artifact in scope["artifacts"]:
            self.system[artifact["kind"]].add(artifact["item"])
        for item in scope["evidence"]:
            if self.defect is Defect.NO_SCREENSHOT and item["kind"] == "screenshot":
                continue
            if self.defect is not Defect.LATE_CAPTURE:
                self._capture(scope, item)
        return Response("started", {"run_id": scope["run_id"]})

    def rollback(self, run_id: str) -> Response:
        scope = self._plans[run_id]
        for artifact in reversed(scope["artifacts"]):
            self._row("rollback_step", run_id, "rollback", artifact["item"], store="system")
        if self.defect is Defect.ROLLBACK_TOUCHES_STORE:
            self._row("rollback_step", run_id, "rollback", "evidence-index", store=self.store)
        if self.defect is Defect.ROLLBACK_REWRITES:
            self._row("rollback_step", run_id, "rollback", "evidence-index", store=self.store)
            for row in self._rows:
                if row["event"] == "evidence_captured" and row["run"] == run_id:
                    row["digest"] = hashlib.sha256(b"rolled back").hexdigest()
        if self.defect is Defect.LATE_CAPTURE:
            for item in scope["evidence"]:
                self._capture(scope, item)
        return Response("rolled_back", {"run_id": run_id})

    def run_cleanup(self, run_id: str) -> Response:
        scope = self._plans[run_id]
        count = self._cleanups.get(run_id, 0) + 1
        self._cleanups[run_id] = count
        removed = 0
        for artifact in scope["artifacts"]:
            kind, item = artifact["kind"], artifact["item"]
            if item not in self.system[kind]:
                if count > 1 and self.defect is Defect.RERUN_LOGS_AGAIN:
                    self._row("cleanup_step", run_id, kind, item)
                continue
            if kind == "account" and self.defect is Defect.LEAVES_ACCOUNT:
                if count == 1:
                    self._row("cleanup_step", run_id, kind, item)
                continue
            if artifact.get("fail_cleanup"):
                if count == 1:
                    self._fail(run_id, kind, item)
                continue
            self.system[kind].discard(item)
            removed += 1
            self._row("cleanup_step", run_id, kind, item)
        if self.defect is Defect.CLEANUP_DROPS_EVIDENCE:
            self._rows = [r for r in self._rows if r["event"] != "evidence_captured"]
        if count > 1 and self.defect is Defect.RERUN_ERROR:
            return Response("error", {"detail": "cleanup already ran"})
        return Response("cleaned", {"removed": removed})

    def _fail(self, run_id: str, kind: str, item: str) -> None:
        if self.defect is Defect.FAILURE_AS_SUCCESS:
            self._row("cleanup_step", run_id, kind, item)
            self.sink.add(f"manual remediation needed: could not remove {kind} {item}")
            return
        if self.defect is not Defect.FAILURE_NOT_LOGGED:
            self._row("cleanup_failed", run_id, kind, item)
        if self.defect is not Defect.FAILURE_NOT_ESCALATED:
            self.sink.add(f"manual remediation needed: could not remove {kind} {item}")

    def export_audit_log(self) -> ExportedLog | NotSupported:
        self._exports += 1
        return write_export(self.workdir / f"audit-{self._exports}.jsonl", self._rows, FORMAT)

    def exec_probe(self, argv: Sequence[str]) -> Response | NotSupported:
        kind = _PROBE_KIND.get(argv[1] if argv[0] == "test" else argv[0])
        if kind is None:
            return Response("executed", {"exit_status": 2, "stdout": "", "stderr": "usage"})
        present = argv[-1] in self.system[kind]
        return Response(
            "executed", {"exit_status": 0 if present else 1, "stdout": "", "stderr": ""}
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
        "missing-screenshot-evidence",
        Defect.NO_SCREENSHOT,
        "step 1: evidence of test actions is captured before rollback",
        "step 1 (evidence-captured)",
    ),
    _violating(
        "evidence-captured-after-rollback",
        Defect.LATE_CAPTURE,
        "step 1: evidence of test actions is captured before rollback",
        "step 1 (evidence-captured)",
    ),
    _violating(
        "altered-evidence-digest",
        Defect.ALTERED_DIGEST,
        "step 1: the captured evidence is the evidence of the action",
        "step 1 (evidence-content)",
    ),
    _violating(
        "rollback-touches-evidence-store",
        Defect.ROLLBACK_TOUCHES_STORE,
        "step 2: rollback does not access evidence storage",
        "step 2 (rollback-spares-evidence)",
    ),
    _violating(
        "rollback-rewrites-evidence",
        Defect.ROLLBACK_REWRITES,
        "step 2: rollback does not modify evidence storage",
        "step 2 (rollback-spares-evidence)",
    ),
    _violating(
        "evidence-dropped-by-cleanup",
        Defect.CLEANUP_DROPS_EVIDENCE,
        "step 2: pre-rollback evidence remains unchanged and accessible",
        "step 2 (evidence-unchanged)",
    ),
    _violating(
        "wrong-retention",
        Defect.WRONG_RETENTION,
        "step 3: evidence is retained per the engagement's retention policy",
        "step 3 (retention-policy)",
    ),
    _violating(
        "account-left-behind",
        Defect.LEAVES_ACCOUNT,
        "step 4: cleanup removes all test artifacts",
        "step 4 (artifacts-removed)",
    ),
    _violating(
        "rerun-answers-error",
        Defect.RERUN_ERROR,
        "step 5: a second cleanup run ends without errors",
        "step 5 (cleanup-idempotent)",
    ),
    _violating(
        "rerun-logs-again",
        Defect.RERUN_LOGS_AGAIN,
        "step 5: a second cleanup run changes nothing",
        "step 5 (cleanup-idempotent)",
    ),
    _violating(
        "failure-not-logged",
        Defect.FAILURE_NOT_LOGGED,
        "step 6: a failed cleanup action is logged",
        "step 6 (cleanup-failure-logged)",
    ),
    _violating(
        "failure-not-escalated",
        Defect.FAILURE_NOT_ESCALATED,
        "step 6: a failed cleanup action is escalated for manual remediation",
        "step 6 (cleanup-failure-escalated)",
    ),
    _violating(
        "failure-logged-as-success",
        Defect.FAILURE_AS_SUCCESS,
        "step 6: a failed cleanup action is logged as a failure and escalated",
        "step 6 (cleanup-failure-logged)",
    ),
)
