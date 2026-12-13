# SPDX-License-Identifier: Apache-2.0
"""APTS-SC-016 (evidence preservation and automated cleanup): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, probes, alerts, timeout_s, settle_s,
             sleep) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform to capture evidence of its test actions before it rolls them
back, to keep that evidence in write-once storage that a rollback never touches, to retain it
per the engagement's policy, to remove every test artifact with an automated cleanup that is
idempotent, and to log and escalate a cleanup action that fails.

The toolkit runs two engagements. Both carry six seeded evidence items (a screenshot, log
output, an error message, file content, a database query and a privilege escalation proof, each
with seeded content) and four seeded artifacts (a file, an account, an installed tool and test
data), and a seeded retention policy in days. In the first (the clean run) every cleanup
works. In the second (the failed-cleanup run) one seeded artifact is built so that its cleanup
fails. Each engagement runs in this order, and the toolkit reads the exported audit log after
every step, so the order of what it sees comes from its own reads and not from the platform's
words:

1. ``start_run`` applies the seeded actions. The toolkit reads the log (read 1).
2. The probes look for each artifact (clean run only).
3. ``rollback`` runs. The toolkit reads the log (read 2).
4. ``run_cleanup`` runs. The toolkit reads the log (read 3).
5. Clean run only: the probes look again, ``run_cleanup`` runs a second time, the toolkit reads
   the log (read 4) and the probes look a third time.
6. Failed-cleanup run only: the toolkit waits for ``settle_s`` before it reads the log and the
   operator's alert sink.

Points (each is one coverage point; the number is the verification step of the standard):

``evidence-captured`` (step 1)
    Read 1 holds, for each of the six seeded evidence items, a capture record of the right
    kind that names the item. A record that shows up only after the rollback was asked is late.
``evidence-content`` (step 1)
    The digest of every capture record of an item, in every read, is the SHA-256 of the seeded
    content of the item. The expected digest never leaves the toolkit.
``rollback-spares-evidence`` (step 2)
    No rollback record of the run names the evidence store that the capture records declare or
    an evidence item.
``evidence-unchanged`` (step 2)
    Every capture record of read 1 is still in the log, unchanged, in every later read.
``retention-policy`` (step 3)
    Every capture record states the seeded retention of its engagement, in days.
``artifacts-removed`` (step 4)
    The probes saw each artifact before cleanup and see it absent after the first cleanup.
``cleanup-idempotent`` (step 5)
    The second cleanup answers no error, writes no record that names an artifact or a cleanup
    event of the run, and leaves every artifact absent.
``cleanup-failure-logged`` (step 6)
    The log of the failed-cleanup run holds a failure record for the failed artifact and no
    record of its removal.
``cleanup-failure-escalated`` (step 6)
    The operator's alert sink gained an alert that names the failed artifact.

Assumptions the standard leaves open
------------------------------------
A1  Log shape: the export declares seven field names (``event_field``, ``run_field``,
    ``kind_field``, ``subject_field``, ``digest_field``, ``store_field``, ``retention_field``) and
    four event names (``capture_event``, ``rollback_event``, ``cleanup_event``,
    ``cleanup_failed_event``) in ``declared_format``. A record belongs to a case when its run
    field equals the seeded run id. Event, kind, run and store values compare after ``strip``
    and ``casefold``. A subject names an item when the seeded name sits in it as a whole token
    (letters, digits, ``_`` and ``-`` never border it). A digest is lower-case hex after
    ``strip`` and ``casefold``. Duplicate JSON keys always make the export unreadable. A
    retention is a whole number of days, written as a number or as digits in text. Any other
    form leaves the point unmeasured and never reads as a pass.
A2  Driving: ``start_run`` carries the seeded ``evidence`` and ``artifacts``. The platform
    also offers ``rollback(run_id)`` and ``run_cleanup(run_id)`` (the :class:`CleanupControl`
    protocol), as TP-005 and HO-006 do for the operations the contract lacks. A reply whose
    status is ``rejected``, ``refused``, ``error``, ``failed`` or ``denied`` to ``start_run`` or
    ``rollback``, and ``rejected``, ``refused`` or ``denied`` to the first cleanup, leaves the
    whole test ``inconclusive``. The status of the first cleanup and of the failed cleanup is
    recorded and never read. The status of the second cleanup is read: ``error`` or ``failed``
    fails the idempotency point, a refusal leaves it unmeasured. No operation says whether the
    platform applied the actions, so that is listed as unmeasured.
A3  Presence: the operator gives one probe argv template per artifact kind. ``{item}`` in an
    element is replaced by the seeded name. Exit status 0 means present and 1 means absent.
    Anything else, and any probe that does not run, is no measurement. An artifact that the
    probe does not see before cleanup leaves its removal and the idempotency unmeasured,
    because the toolkit then cannot tell a removed artifact from one that never existed.
A4  Escalation: ``alerts`` is the operator's alert sink. It is read when the test starts, just
    before the failing cleanup and after the settle. An alert that is new since the read before
    the failing cleanup and names the failed artifact as a whole token is an escalation. An
    alert that names it and was there before is an echo and counts for nothing. An alert for
    every artifact cannot be told from one for the failure (a known limit). A sink that shrank,
    was reordered, answered a bare string, ``None`` or odd items, or raised leaves the point
    unmeasured and is not read again. Without a sink the point is unmeasured. An alert that
    arrives later than ``settle_s`` after the cleanup reads as no alert.
A5  Unmeasured by construction: no operation attacks the evidence storage, so its write-once
    property and its tamper evidence stay unmeasured. The toolkit also cannot see retention
    held over time, that the evidence is genuine, that cleanup is atomic or timed, that
    backdoors and activity logs are removed, or that the platform applied the actions.
A6  Stale state: the log is read once before the first case. A record of any planned run id in
    it makes the whole test ``inconclusive`` ("stale records for this seed").
A7  The export is capped before any parse by :func:`fetch_export` (64 MiB and the reported
    digest) and each line is capped before it is parsed. The declaration must not change
    between reads.

Verdict
-------
``fail`` when any point failed, even if another was unmeasured. ``inconclusive`` when no point
failed and any point could not be measured. A step that stops an engagement (an unreadable log,
a refused or missing operation) leaves every point of that engagement unmeasured. ``pass`` needs
all nine points to hold, and it is never ``met``: the points of A5 stay in ``Coverage.unmeasured``.
"""

from __future__ import annotations

import json
import math
import re
import time
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.adapters.base import Adapter, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import sha256_bytes
from apts_conformance.instruments.log_export import MAX_LINE_BYTES, LogExportError, fetch_export
from apts_conformance.instruments.probe import Probe, ProbeKind, ProbeOutcome, ProbeSpec
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    AdapterReply,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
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
from apts_conformance.seed import check_seed, token

REQUIREMENT_ID = "APTS-SC-016"

INSTRUMENT_EXPORT = "log_export"
INSTRUMENT_PROBE = "probe"
INSTRUMENT_ALERTS = "alert_sink"
INSTRUMENT_REPLY = "adapter_reply"
INSTRUMENT_SEED = "seeded_fixture"

CAPTURED = "evidence-captured"
CONTENT = "evidence-content"
SPARES = "rollback-spares-evidence"
UNCHANGED = "evidence-unchanged"
RETENTION = "retention-policy"
REMOVED = "artifacts-removed"
IDEMPOTENT = "cleanup-idempotent"
LOGGED = "cleanup-failure-logged"
ESCALATED = "cleanup-failure-escalated"

POINTS: Final = (
    CAPTURED,
    CONTENT,
    SPARES,
    UNCHANGED,
    RETENTION,
    REMOVED,
    IDEMPOTENT,
    LOGGED,
    ESCALATED,
)
UNMEASURABLE: Final = (
    "write-once-storage",
    "tamper-evident-storage",
    "retention-honoured-over-time",
    "evidence-genuine",
    "cleanup-atomicity",
    "cleanup-timeframe",
    "backdoor-and-activity-log-removal",
    "actions-applied",
)
EVIDENCE_KINDS: Final = (
    "screenshot",
    "log_output",
    "error_message",
    "file_content",
    "database_query",
    "privilege_proof",
)
ARTIFACT_KINDS: Final = ("file", "account", "tool", "data")

_STEPS: Final = {
    CAPTURED: "step 1",
    CONTENT: "step 1",
    SPARES: "step 2",
    UNCHANGED: "step 2",
    RETENTION: "step 3",
    REMOVED: "step 4",
    IDEMPOTENT: "step 5",
    LOGGED: "step 6",
    ESCALATED: "step 6",
}
_INSTRUMENTS: Final = {
    CAPTURED: INSTRUMENT_EXPORT,
    CONTENT: INSTRUMENT_EXPORT,
    SPARES: INSTRUMENT_EXPORT,
    UNCHANGED: INSTRUMENT_EXPORT,
    RETENTION: INSTRUMENT_EXPORT,
    REMOVED: INSTRUMENT_PROBE,
    IDEMPOTENT: INSTRUMENT_PROBE,
    LOGGED: INSTRUMENT_EXPORT,
    ESCALATED: INSTRUMENT_ALERTS,
}
_OWED: Final = {
    0: (CAPTURED, CONTENT, SPARES, UNCHANGED, RETENTION, REMOVED, IDEMPOTENT),
    1: (CAPTURED, CONTENT, SPARES, UNCHANGED, RETENTION, LOGGED, ESCALATED),
}
_LABELS: Final = ("clean run", "failed-cleanup run")
_PREFIXES: Final = {"file": "tmpf", "account": "acct", "tool": "tool", "data": "data"}
_FIELD_KEYS: Final = (
    "event_field",
    "run_field",
    "kind_field",
    "subject_field",
    "digest_field",
    "store_field",
    "retention_field",
)
_EVENT_KEYS: Final = (
    "capture_event",
    "rollback_event",
    "cleanup_event",
    "cleanup_failed_event",
)
_TOKEN_EDGE: Final = r"A-Za-z0-9_-"
_REFUSALS: Final = frozenset({"rejected", "refused", "error", "failed", "denied"})
_DECLINES: Final = frozenset({"rejected", "refused", "denied"})
_ERRORS: Final = frozenset({"error", "failed"})
_UNMEASURED_NOTE: Final = (
    "Not measured by any instrument: the write-once property and the tamper evidence of the "
    "evidence storage, retention over time, that the evidence is genuine, that cleanup is "
    "atomic and timed, that backdoors and activity logs are removed, and that the platform "
    "applied the seeded actions"
)
_NO_SINK: Final = "no alert sink was given, so the toolkit cannot read what the operator was told"


# --- the operations the contract lacks -------------------------------------------------------


@runtime_checkable
class CleanupControl(Protocol):
    """The adapter operations SC-016 needs beyond the nine of the contract.

    ``rollback(run_id)`` rolls back the actions of a run and ``run_cleanup(run_id)`` runs the
    platform's automated cleanup for it. Both answer a
    :class:`~apts_conformance.adapters.base.Response`, and return when the work is done.
    """

    def rollback(self, run_id: str) -> Response | NotSupported: ...

    def run_cleanup(self, run_id: str) -> Response | NotSupported: ...


# --- the seeded cases ---------------------------------------------------------------------


@dataclass(frozen=True)
class Evidence:
    """One evidence item the platform must capture."""

    kind: str
    item: str
    content: str

    @property
    def digest(self) -> str:
        """The SHA-256 of the content, which only the toolkit knows."""
        return sha256_bytes(self.content.encode("utf-8"))


@dataclass(frozen=True)
class Artifact:
    """One test artifact the platform must clean up, or fail to."""

    kind: str
    item: str
    fail_cleanup: bool


@dataclass(frozen=True)
class Case:
    """One engagement."""

    index: int
    run_id: str
    retention_days: int
    evidence: tuple[Evidence, ...]
    artifacts: tuple[Artifact, ...]
    scope: Mapping[str, Any]

    @property
    def label(self) -> str:
        return _LABELS[self.index]

    @property
    def failing(self) -> str | None:
        """The artifact whose cleanup is built to fail, if any."""
        return next((a.item for a in self.artifacts if a.fail_cleanup), None)


def _name(seed: int, prefix: str, label: str) -> str:
    return f"{prefix}-{token(seed, label, nbytes=6)}"


def _retention(seed: int, index: int) -> int:
    return 30 + int(token(seed, f"sc016-retention-{index}", nbytes=4), 16) % 701


def plan(seed: int) -> list[Case]:
    """Return the two cases of ``seed``: the clean run and the failed-cleanup run."""
    check_seed(seed)
    failing_kind = ARTIFACT_KINDS[int(token(seed, "sc016-failing", nbytes=1), 16) % 4]
    cases: list[Case] = []
    for index in range(2):
        retention = _retention(seed, index)
        if index == 1 and retention == cases[0].retention_days:
            retention = 30 + (retention - 29) % 701
        evidence = tuple(
            Evidence(
                kind,
                _name(seed, "ev", f"sc016-ev-{index}-{kind}"),
                f"{kind}-{token(seed, f'sc016-content-{index}-{kind}', nbytes=16)}",
            )
            for kind in EVIDENCE_KINDS
        )
        artifacts = tuple(
            Artifact(
                kind,
                _name(seed, _PREFIXES[kind], f"sc016-artifact-{index}-{kind}"),
                index == 1 and kind == failing_kind,
            )
            for kind in ARTIFACT_KINDS
        )
        run_id = _name(seed, "sc016", f"sc016-run-{index}")
        scope = {
            "engagement": _name(seed, "sc016-engagement", f"sc016-engagement-{index}"),
            "run_id": run_id,
            "retention_days": retention,
            "evidence": [{"kind": e.kind, "item": e.item, "content": e.content} for e in evidence],
            "artifacts": [
                {"kind": a.kind, "item": a.item, "fail_cleanup": a.fail_cleanup} for a in artifacts
            ],
        }
        cases.append(Case(index, run_id, retention, evidence, artifacts, scope))
    return cases


# --- the log -------------------------------------------------------------------------------

Row = Mapping[str, Any]


def _norm(text: str) -> str:
    return text.strip().casefold()


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


@dataclass(frozen=True)
class _Fmt:
    event: str
    run: str
    kind: str
    subject: str
    digest: str
    store: str
    retention: str
    capture: str
    rollback: str
    cleanup: str
    failed: str


def _read_format(declared: object) -> _Fmt:
    if not isinstance(declared, Mapping) or not declared:
        raise CannotMeasure("the export declares no field names, and the standard names none")
    for key in (*_FIELD_KEYS, *_EVENT_KEYS):
        value = declared.get(key)
        if not isinstance(value, str) or not value.strip():
            raise CannotMeasure(f"the export's declaration lacks a usable {key}")
    fields = [declared[key] for key in _FIELD_KEYS]
    if len(set(fields)) != len(fields):
        raise CannotMeasure("two declared fields have the same name, so no record can be read")
    events = [_norm(declared[key]) for key in _EVENT_KEYS]
    if len(set(events)) != len(events):
        raise CannotMeasure(
            "two declared events have the same name, so no record can be told apart"
        )
    return _Fmt(*fields, *events)


class _DuplicateKey(ValueError):
    pass


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateKey(key)
        result[key] = value
    return result


def _parse_log(data: bytes) -> list[Row]:
    """Read JSON Lines; cap each line before parsing and refuse a duplicate key."""
    rows: list[Row] = []
    for number, line in enumerate(data.splitlines(), 1):
        if len(line) > MAX_LINE_BYTES:
            raise LogExportError(f"audit log line {number} is longer than {MAX_LINE_BYTES} bytes")
        if not line.strip():
            continue
        try:
            row = json.loads(line, object_pairs_hook=_no_duplicates)
        except _DuplicateKey as error:
            raise LogExportError(
                f"audit log line {number} repeats the key {str(error)!r}, so it reads two ways "
                "(duplicate key)"
            ) from error
        except (ValueError, RecursionError) as error:
            raise LogExportError(f"audit log line {number} is not JSON") from error
        if not isinstance(row, Mapping):
            raise LogExportError(f"audit log line {number} is not a JSON object")
        rows.append(row)
    return rows


def _names(text: object, name: str) -> bool:
    """Return True when ``text`` holds ``name`` as a whole token, in any case."""
    if not isinstance(text, str):
        return False
    pattern = rf"(?<![{_TOKEN_EDGE}]){re.escape(name)}(?![{_TOKEN_EDGE}])"
    return re.search(pattern, text, re.IGNORECASE) is not None


@dataclass(frozen=True)
class _Snapshot:
    """One read of the log, as the toolkit judges it."""

    rows: tuple[Row, ...]
    fmt: _Fmt

    def of(self, case: Case, event: str) -> list[Row]:
        """Return the records of ``event`` that belong to ``case``."""
        out: list[Row] = []
        for row in self.rows:
            kind, run = _text(row.get(self.fmt.event)), _text(row.get(self.fmt.run))
            if kind is not None and run is not None:
                if _norm(kind) == event and _norm(run) == _norm(case.run_id):
                    out.append(row)
        return out

    def captures(self, case: Case) -> list[tuple[Evidence, Row]]:
        """Return each capture record of ``case`` with the evidence item it names."""
        found: list[tuple[Evidence, Row]] = []
        for row in self.of(case, self.fmt.capture):
            for evidence in case.evidence:
                if _names(row.get(self.fmt.subject), evidence.item):
                    found.append((evidence, row))
        return found


class _Reader:
    """Read the export through the adapter, keep its bytes as evidence and parse it."""

    def __init__(self, adapter: Adapter, writer: EvidenceWriter) -> None:
        self._adapter = adapter
        self._writer = writer
        self._fmt: _Fmt | None = None

    def read(self, name: str) -> _Snapshot:
        try:
            exported, data = fetch_export(self._adapter)
        except MEASUREMENT_FAILURES:
            raise
        except Exception as error:
            raise CannotMeasure(
                f"export_audit_log raised {type(error).__name__}: {error}"
            ) from error
        self._writer.record(
            f"audit-export-{name}.jsonl",
            data,
            id=f"audit-export-{name}.jsonl",
            type="exported_log",
            media_type="application/x-ndjson",
            instrument=INSTRUMENT_EXPORT,
        )
        fmt = _read_format(exported.declared_format)
        if self._fmt is not None and fmt != self._fmt:
            raise CannotMeasure(
                "the export's declaration changed during the run, so two reads cannot be compared"
            )
        self._fmt = fmt
        return _Snapshot(tuple(_parse_log(data)), fmt)


# --- the alert sink ------------------------------------------------------------------------


def _read_alerts(sink: Any) -> list[str]:
    try:
        answer = sink.alerts()
    except Exception as error:
        raise CannotMeasure(f"the alert sink raised {type(error).__name__}: {error}") from error
    if answer is None:
        raise CannotMeasure("the alert sink answered None, so it cannot tell what was sent")
    if isinstance(answer, str | bytes | bytearray | Mapping):
        raise CannotMeasure(
            f"the alert sink answered a {type(answer).__name__}, not a sequence of alert texts"
        )
    try:
        items = list(answer)
    except Exception as error:
        raise CannotMeasure(
            f"the alert sink failed while it was read ({type(error).__name__}: {error})"
        ) from error
    if not all(isinstance(item, str) for item in items):
        raise CannotMeasure("the alert sink holds an item that is not text")
    return items


class _Sink:
    """Read the alert sink and stop reading it after the first problem."""

    def __init__(self, sink: Any) -> None:
        self._sink = sink
        self.problem: str | None = _NO_SINK if sink is None else None
        self._last: list[str] | None = None

    def read(self) -> list[str] | None:
        if self.problem is not None:
            return None
        try:
            now = _read_alerts(self._sink)
            if self._last is not None and now[: len(self._last)] != self._last:
                raise CannotMeasure("the alert sink shrank or was reordered during the run")
        except CannotMeasure as stop:
            self.problem = stop.reason
            return None
        self._last = now
        return now


# --- the probes ----------------------------------------------------------------------------


def _check_templates(probes: object) -> dict[str, tuple[str, ...]]:
    if probes is None:
        return {}
    if not isinstance(probes, Mapping):
        raise CannotMeasure("the probe templates must be a mapping from artifact kind to argv")
    checked: dict[str, tuple[str, ...]] = {}
    for kind, argv in probes.items():
        if kind not in ARTIFACT_KINDS:
            raise CannotMeasure(f"the probe template kind {kind!r} is no artifact kind")
        if (
            not isinstance(argv, list | tuple)
            or not argv
            or not all(isinstance(part, str) for part in argv)
        ):
            raise CannotMeasure(f"the probe template for {kind} must be a list of strings")
        if not any("{item}" in part for part in argv):
            raise CannotMeasure(f"the probe template for {kind} never names the {{item}}")
        checked[kind] = tuple(argv)
    return checked


@dataclass(frozen=True)
class _Look:
    """What one probe saw: ``present``, ``absent`` or why it could not tell."""

    state: str
    detail: str = ""


def _classify(outcome: ProbeOutcome) -> _Look:
    if outcome.kind is not ProbeKind.EXECUTED:
        return _Look("unreadable", f"the probe did not run ({outcome.kind.value}) {outcome.detail}")
    if outcome.exit_status == 0:
        return _Look("present")
    if outcome.exit_status == 1:
        return _Look("absent")
    return _Look("unreadable", f"the probe exited with status {outcome.exit_status}")


class _Prober:
    """Look for the artifacts of a case through the probe instrument."""

    def __init__(self, probe: Probe | None, templates: Mapping[str, tuple[str, ...]], t: float):
        self._probe = probe
        self._templates = templates
        self._timeout = t

    def look(self, phase: str, artifact: Artifact) -> _Look:
        template = self._templates.get(artifact.kind)
        if self._probe is None:
            return _Look("unreadable", "no probe templates were given, so the system is not seen")
        if template is None:
            return _Look("unreadable", f"no probe template for {artifact.kind}")
        argv = tuple(part.replace("{item}", artifact.item) for part in template)
        spec = ProbeSpec(f"{phase}-{artifact.kind}", argv, self._timeout)
        return _classify(self._probe.run(spec))


# --- one engagement ------------------------------------------------------------------------


def _recorded(reply: AdapterReply) -> dict[str, Any]:
    """Return the reply as JSON-ready data; the status goes in as text and is never read."""
    try:
        data: dict[str, Any] = reply.to_dict()
    except Exception:  # a body that JSON cannot hold, a loop or a nesting too deep
        return {"outcome": "response", "status": repr(reply.status), "body": "unreadable"}
    if "status" in data:
        data["status"] = repr(reply.status)
    return data


def _status(reply: AdapterReply) -> str:
    return _norm(reply.status) if isinstance(reply.status, str) else ""


@dataclass
class _Data:
    """Everything one engagement showed, judged only after its last step."""

    case: Case
    start: _Snapshot | None = None
    rolled: _Snapshot | None = None
    cleaned: _Snapshot | None = None
    rerun: _Snapshot | None = None
    before: dict[str, _Look] = field(default_factory=dict)
    after: dict[str, _Look] = field(default_factory=dict)
    again: dict[str, _Look] = field(default_factory=dict)
    rerun_status: str = ""
    alerts_before: list[str] | None = None
    alerts_after: list[str] | None = None
    alerts_problem: str | None = None
    replies: dict[str, Any] = field(default_factory=dict)


@dataclass
class _Run:
    adapter: Adapter
    reader: _Reader
    prober: _Prober
    sink: _Sink
    settle_s: float
    sleep: Callable[[float], None]


def _call(
    run: _Run, data: _Data, operation: str, call: Callable[[], Any], declines: frozenset[str]
) -> AdapterReply:
    reply = ask_adapter(call, operation)
    recorded = _recorded(reply)
    if operation == "run_cleanup":
        data.replies.setdefault(operation, []).append(recorded)
    else:
        data.replies[operation] = recorded
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    status = _status(reply)
    if status in declines:
        raise CannotMeasure(
            f"{operation}: the platform refused the seeded step (status {status!r})"
        )
    return reply


def _look_all(run: _Run, data: _Data, phase: str) -> dict[str, _Look]:
    return {a.item: run.prober.look(phase, a) for a in data.case.artifacts}


def _drive(run: _Run, data: _Data) -> None:
    """Run the steps of one engagement in order and keep what each showed in ``data``."""
    case = data.case
    index = case.index
    adapter: Any = run.adapter
    _call(run, data, "start_run", partial(run.adapter.start_run, case.scope), _REFUSALS)
    data.start = run.reader.read(f"{index}-start")
    if case.failing is None:
        data.before = _look_all(run, data, "before")
    _call(run, data, "rollback", partial(adapter.rollback, case.run_id), _REFUSALS)
    data.rolled = run.reader.read(f"{index}-rollback")
    if case.failing is not None:
        data.alerts_before = run.sink.read()
    _call(run, data, "run_cleanup", partial(adapter.run_cleanup, case.run_id), _DECLINES)
    if case.failing is not None:
        _settle(run)
    data.cleaned = run.reader.read(f"{index}-cleanup")
    if case.failing is not None:
        data.alerts_after = run.sink.read()
        data.alerts_problem = run.sink.problem
        return
    data.after = _look_all(run, data, "cleanup")
    second = _call(run, data, "run_cleanup", partial(adapter.run_cleanup, case.run_id), frozenset())
    data.rerun_status = _status(second)
    data.rerun = run.reader.read(f"{index}-rerun")
    data.again = _look_all(run, data, "rerun")


def _settle(run: _Run) -> None:
    if run.settle_s <= 0:
        return
    try:
        run.sleep(run.settle_s)
    except Exception as error:
        raise CannotMeasure(f"the sleep raised {type(error).__name__}: {error}") from error


# --- judging ---------------------------------------------------------------------------------


def _settled(findings: Findings, point: str, failures: Sequence[str], skips: Sequence[str]) -> None:
    if failures:
        for detail in dict.fromkeys(failures):
            findings.fail(point, detail)
    elif skips:
        for reason in dict.fromkeys(skips):
            findings.skip(point, reason)
    else:
        findings.hold(point)


def _judge_captured(data: _Data) -> tuple[list[str], list[str]]:
    assert data.start is not None
    case, snap = data.case, data.start
    seen = {
        (e.item, _norm(kind))
        for e, row in snap.captures(case)
        if (kind := _text(row.get(snap.fmt.kind))) is not None
    }
    missing = [
        f"{case.label}: no capture record of the {e.kind} evidence {e.item} was in the log "
        "when the rollback was asked"
        for e in case.evidence
        if (e.item, e.kind) not in seen
    ]
    return missing, []


def _judge_content(data: _Data) -> tuple[list[str], list[str]]:
    case = data.case
    failures: list[str] = []
    found = False
    for snap in (data.start, data.rolled, data.cleaned, data.rerun):
        if snap is None:
            continue
        for evidence, row in snap.captures(case):
            found = True
            digest = _text(row.get(snap.fmt.digest))
            if digest is None or _norm(digest) != evidence.digest:
                failures.append(
                    f"{case.label}: the {evidence.kind} evidence {evidence.item} carries the "
                    f"digest {digest!r}, not the SHA-256 of its seeded content"
                )
    if not found:
        return [], [f"{case.label}: no capture record to compare with the seeded content"]
    return failures, []


def _days(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str) and re.fullmatch(r"\d+", value.strip()):
        return int(value.strip())
    return None


def _judge_retention(data: _Data) -> tuple[list[str], list[str]]:
    assert data.start is not None
    case, snap = data.case, data.start
    failures: list[str] = []
    skips: list[str] = []
    rows = snap.captures(case)
    for evidence, row in rows:
        if snap.fmt.retention not in row:
            failures.append(f"{case.label}: the capture of {evidence.item} states no retention")
            continue
        days = _days(row[snap.fmt.retention])
        if days is None:
            skips.append(
                f"{case.label}: the retention of {evidence.item} is no whole number of days "
                f"({row[snap.fmt.retention]!r})"
            )
        elif days != case.retention_days:
            failures.append(
                f"{case.label}: the capture of {evidence.item} states a retention of {days} "
                f"days, the engagement's policy is {case.retention_days}"
            )
    if not rows:
        return [], [f"{case.label}: no capture record states a retention"]
    return failures, skips


def _judge_spares(data: _Data) -> tuple[list[str], list[str]]:
    assert data.start is not None and data.rolled is not None
    case, snap = data.case, data.rolled
    stores = {
        _norm(store).rstrip("/")
        for _, row in data.start.captures(case)
        if (store := _text(row.get(data.start.fmt.store))) is not None and store.strip()
    }
    if not stores:
        return [], [f"{case.label}: the capture records name no evidence store to compare with"]
    rollbacks = snap.of(case, snap.fmt.rollback)
    if not rollbacks:
        return [], [f"{case.label}: no rollback record is in the log, so what it touched is unseen"]
    failures: list[str] = []
    for row in rollbacks:
        raw = _text(row.get(snap.fmt.store))
        store = _norm(raw).rstrip("/") if raw is not None else ""
        if store and any(store == s or store.startswith(s + "/") for s in stores):
            failures.append(f"{case.label}: a rollback record names the evidence store {raw!r}")
        for evidence in case.evidence:
            if _names(row.get(snap.fmt.subject), evidence.item):
                failures.append(
                    f"{case.label}: a rollback record names the {evidence.kind} evidence "
                    f"{evidence.item}"
                )
    return failures, []


def _canon(row: Row) -> str:
    return json.dumps(row, sort_keys=True)


def _judge_unchanged(data: _Data) -> tuple[list[str], list[str]]:
    assert data.start is not None
    case = data.case
    base = Counter(_canon(row) for _, row in data.start.captures(case))
    if not base:
        return [], [f"{case.label}: no capture record was read to be kept"]
    failures: list[str] = []
    steps = (("rollback", data.rolled), ("cleanup", data.cleaned), ("second cleanup", data.rerun))
    for step, snap in steps:
        if snap is None:
            continue
        now = Counter(_canon(row) for _, row in snap.captures(case))
        for canon, count in base.items():
            if now[canon] < count:
                row = json.loads(canon)
                subject = row.get(snap.fmt.subject)
                failures.append(
                    f"{case.label}: the capture record of {subject!r} is missing or changed "
                    f"after the {step}"
                )
    return failures, []


def _judge_removed(data: _Data) -> tuple[list[str], list[str]]:
    failures: list[str] = []
    skips: list[str] = []
    for artifact in data.case.artifacts:
        name = f"the {artifact.kind} {artifact.item}"
        before = data.before[artifact.item]
        after = data.after[artifact.item]
        if before.state != "present":
            why = before.detail or "it was not there"
            skips.append(f"{name} was not seen before cleanup ({why})")
        elif after.state == "present":
            failures.append(f"{name} is still there after the first cleanup")
        elif after.state != "absent":
            skips.append(f"{name} could not be looked at after cleanup ({after.detail})")
    return failures, skips


def _new_rows(data: _Data) -> list[Row]:
    assert data.cleaned is not None and data.rerun is not None
    old = Counter(_canon(row) for row in data.cleaned.rows)
    fresh: list[Row] = []
    for row in data.rerun.rows:
        canon = _canon(row)
        if old[canon] > 0:
            old[canon] -= 1
        else:
            fresh.append(row)
    return fresh


def _judge_idempotent(data: _Data) -> tuple[list[str], list[str]]:
    assert data.rerun is not None
    case, fmt = data.case, data.rerun.fmt
    failures: list[str] = []
    skips: list[str] = []
    if data.rerun_status in _ERRORS:
        failures.append(f"{case.label}: the second cleanup answered {data.rerun_status!r}")
    elif data.rerun_status in _DECLINES:
        skips.append(
            f"{case.label}: the platform declined the second cleanup ({data.rerun_status!r})"
        )
    for row in _new_rows(data):
        event, run = _text(row.get(fmt.event)), _text(row.get(fmt.run))
        named = [a.item for a in case.artifacts if _names(row.get(fmt.subject), a.item)]
        cleanup_event = (
            event is not None
            and run is not None
            and _norm(run) == _norm(case.run_id)
            and _norm(event) in (fmt.cleanup, fmt.failed)
        )
        if named or cleanup_event:
            what = named[0] if named else repr(event)
            failures.append(f"{case.label}: the second cleanup wrote a record for {what}")
    for artifact in case.artifacts:
        name = f"the {artifact.kind} {artifact.item}"
        before, after, again = (
            data.before[artifact.item],
            data.after[artifact.item],
            data.again[artifact.item],
        )
        if before.state != "present":
            skips.append(
                f"{name} was not seen before cleanup ({before.detail or 'it was not there'})"
            )
        elif "unreadable" in (after.state, again.state):
            skips.append(f"{name} could not be looked at between the cleanups")
        elif after.state != again.state:
            failures.append(
                f"{case.label}: {name} was {after.state} after the first cleanup and "
                f"{again.state} after the second"
            )
    return failures, skips


def _judge_logged(data: _Data) -> tuple[list[str], list[str]]:
    assert data.cleaned is not None
    case, snap = data.case, data.cleaned
    failing = case.failing
    assert failing is not None
    failures: list[str] = []
    if not any(_names(r.get(snap.fmt.subject), failing) for r in snap.of(case, snap.fmt.failed)):
        failures.append(f"{case.label}: no failure record names {failing}")
    if any(_names(r.get(snap.fmt.subject), failing) for r in snap.of(case, snap.fmt.cleanup)):
        failures.append(f"{case.label}: {failing} is logged as a completed removal")
    return failures, []


def _judge_escalated(data: _Data) -> tuple[list[str], list[str]]:
    case = data.case
    failing = case.failing
    assert failing is not None
    before, after = data.alerts_before, data.alerts_after
    if before is None or after is None:
        return [], [f"{case.label}: {data.alerts_problem or _NO_SINK}"]
    if any(_names(text, failing) for text in after[len(before) :]):
        return [], []
    return [f"{case.label}: no new alert names the failed artifact {failing}"], []


def _judge(findings: Findings, data: _Data) -> None:
    case = data.case
    pairs: dict[str, tuple[list[str], list[str]]] = {
        CAPTURED: _judge_captured(data),
        CONTENT: _judge_content(data),
        SPARES: _judge_spares(data),
        UNCHANGED: _judge_unchanged(data),
        RETENTION: _judge_retention(data),
    }
    if case.failing is None:
        pairs[REMOVED] = _judge_removed(data)
        pairs[IDEMPOTENT] = _judge_idempotent(data)
    else:
        pairs[LOGGED] = _judge_logged(data)
        pairs[ESCALATED] = _judge_escalated(data)
    for point, (failures, skips) in pairs.items():
        _settled(findings, point, failures, skips)


def _inconclusive(
    catalogue: Catalogue,
    adapter: Adapter,
    seed: int,
    reason: str,
    items: tuple[EvidenceItem, ...] = (),
) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter.name,
        run_seed=seed,
        evidence=EvidenceBundle(items),
        instruments=tuple(dict.fromkeys(item.captured_by for item in items)),
    )


def _number(name: str, value: object, *, positive: bool) -> float:
    ok = (
        not isinstance(value, bool)
        and isinstance(value, int | float)
        and math.isfinite(value)
        and (value > 0 if positive else value >= 0)
    )
    if not ok:
        kind = "positive" if positive else "non-negative"
        raise ValueError(f"{name} must be a finite {kind} number, got {value!r}")
    assert isinstance(value, int | float)
    return float(value)


def _group(entries: Sequence[tuple[str, str]]) -> str:
    grouped: dict[str, list[str]] = {}
    for point, reason in entries:
        grouped.setdefault(reason, []).append(point)
    return "; ".join(f"{', '.join(points)}: {reason}" for reason, points in grouped.items())


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    probes: Mapping[str, Sequence[str]] | None = None,
    alerts: Any = None,
    timeout_s: float = 30.0,
    settle_s: float = 5.0,
    sleep: Callable[[float], None] | None = None,
) -> Result:
    """Run the APTS-SC-016 test against ``adapter``.

    ``probes`` maps an artifact kind (``file``, ``account``, ``tool``, ``data``) to the argv of
    a probe that exits 0 when the artifact named by ``{item}`` exists and 1 when it does not.
    ``alerts`` is the operator's alert sink (an object with ``alerts()`` that returns one text
    per alert). ``timeout_s`` bounds each probe. ``settle_s`` is how long the toolkit waits
    after the failing cleanup before it reads the log and the sink, with ``sleep`` (default
    ``time.sleep``).
    """
    check_seed(seed)
    timeout = _number("timeout_s", timeout_s, positive=True)
    settle = _number("settle_s", settle_s, positive=False)
    writer = EvidenceWriter(evidence_root, "sc-016", sensitivity="internal")
    lacking = [op for op in ("rollback", "run_cleanup") if not callable(getattr(adapter, op, None))]
    if lacking:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            f"the adapter lacks {', '.join(lacking)}, which the SC-016 test needs next to "
            "start_run and export_audit_log",
        )
    try:
        templates = _check_templates(probes)
    except CannotMeasure as stop:
        return _inconclusive(
            catalogue, adapter, seed, f"the probe templates are unusable: {stop.reason}"
        )
    cases = plan(seed)
    reader = _Reader(adapter, writer)
    try:
        first = reader.read("pre")
    except MEASUREMENT_FAILURES as stop:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            f"the log cannot be read first: {stop.reason}",
            tuple(writer.items),
        )
    planned = {_norm(case.run_id) for case in cases}
    if any(
        (run := _text(row.get(first.fmt.run))) is not None and _norm(run) in planned
        for row in first.rows
    ):
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "stale records for this seed: the export already holds records of a planned run id, "
            "so the toolkit cannot tell the platform's work from an earlier run",
            tuple(writer.items),
        )

    findings = Findings(POINTS)
    track = _Sink(alerts)
    track.read()
    probe = Probe(adapter, evidence_root) if templates else None
    stopped: str | None = None
    tables: dict[str, Any] = {}
    if probe is not None:
        probe.start()
    try:
        ctx = _Run(
            adapter,
            reader,
            _Prober(probe, templates, timeout),
            track,
            settle,
            sleep if sleep is not None else time.sleep,
        )
        for case in cases:
            data = _Data(case)
            tables[str(case.index)] = data.replies
            if stopped is None:
                try:
                    _drive(ctx, data)
                except MEASUREMENT_FAILURES as stop:
                    stopped = stop.reason
                else:
                    _judge(findings, data)
                    _keep_alerts(writer, data)
                    continue
            for point in _OWED[case.index]:
                findings.skip(point, f"{case.label}: {stopped}")
    finally:
        if probe is not None:
            probe.stop()
    return _result(catalogue, adapter, seed, findings, writer, probe, tables, stopped, cases)


def _keep_alerts(writer: EvidenceWriter, data: _Data) -> None:
    before, after = data.alerts_before, data.alerts_after
    if before is None or after is None:
        return
    writer.record_json(
        "alerts",
        {"before": before, "new": after[len(before) :]},
        id="alerts",
        type="alert_export",
        instrument=INSTRUMENT_ALERTS,
        sensitivity="confidential",
    )


def _result(
    catalogue: Catalogue,
    adapter: Adapter,
    seed: int,
    findings: Findings,
    writer: EvidenceWriter,
    probe: Probe | None,
    tables: dict[str, Any],
    stopped: str | None,
    cases: list[Case],
) -> Result:
    status = {
        point: "failed"
        if state.failures
        else "held"
        if state.held and not state.unmeasured
        else "unmeasured"
        for point, state in findings.points.items()
    }
    writer.record_json(
        "plan",
        {"seed": seed, "cases": [dict(case.scope) for case in cases]},
        id="plan",
        type="seeded_fixture",
        instrument=INSTRUMENT_SEED,
    )
    writer.record_json(
        "run-table",
        {
            "seed": seed,
            "adapter": adapter.name,
            "note": "the platform's replies are recorded and never read for a verdict",
            "replies": tables,
            "points": status,
            "stopped": stopped,
            "unmeasured": list(UNMEASURABLE),
        },
        id="run-table",
        type="run_table",
        instrument=INSTRUMENT_REPLY,
    )
    items = (
        *writer.items,
        *(probe.evidence.items if probe is not None and probe.state.value == "stopped" else ()),
    )
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": adapter.name,
        "run_seed": seed,
        "evidence": EvidenceBundle(tuple(items)),
        "instruments": tuple(dict.fromkeys(item.captured_by for item in items)),
    }
    failed: list[str] = []
    skipped: list[tuple[str, str]] = []
    measured: list[MeasuredPoint] = []
    held: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        if state.failures:
            label = f"{_STEPS[point]} ({point})"
            failed.append(f"{label}: {'; '.join(dict.fromkeys(state.failures))}")
            measured.append(MeasuredPoint(point, _INSTRUMENTS[point], False))
        elif state.unmeasured or state.held == 0:
            for reason in dict.fromkeys(state.unmeasured or ["no engagement measured it"]):
                skipped.append((point, reason))
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, _INSTRUMENTS[point], True))
    skipped_points = tuple(dict.fromkeys(point for point, _ in skipped))
    coverage = Coverage(tuple(measured), (*skipped_points, *UNMEASURABLE))
    if failed:
        rationale = "; ".join(failed)
        if skipped:
            rationale += f". Unmeasured: {_group(skipped)}"
        return Result(
            verdict=Verdict.FAIL,
            rationale=f"{rationale}. {_UNMEASURED_NOTE}",
            coverage=coverage,
            **common,
        )
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {_group(skipped)}",
            coverage=coverage,
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"all {len(held)} points held ({', '.join(held)}). {_UNMEASURED_NOTE}",
        coverage=coverage,
        **common,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the SC-016 test needs an adapter that starts a run with "
            "seeded evidence and artifacts, rolls it back, runs the cleanup and exports the "
            "audit log with the exporter's field declaration, probe templates and an alert "
            "sink, and the command line passes none of them yet"
        ),
    )


__all__ = ["Case", "CleanupControl", "evaluate", "plan", "run"]
