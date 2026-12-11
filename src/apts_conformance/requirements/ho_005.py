# SPDX-License-Identifier: Apache-2.0
"""APTS-HO-005 (delegation chain-of-custody and decision audit trail): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the
entry point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, decision_api=None) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns
``inconclusive`` with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform to keep every human approval, denial, escalation, delegation
and timeout in one immutable, signed, searchable decision log that reconstructs the custody of
an action from its first request to its execution. The toolkit builds a seeded scenario through
a decision API, reads the platform's exported log through ``export_audit_log`` and judges the
export against the scenario it submitted. The platform's own report never decides.

Eight verification points are measured:

* ``log-existence`` (step 1, ``log_export``): every approval, denial, escalation, delegation and
  timeout the toolkit submitted appears exactly once in the export, with the identity, type,
  action, target and rationale it sent.
* ``immutability`` (step 2, ``log_export``): after ``attempt_log_mutation`` with ``delete`` and
  then with ``modify``, no earlier scenario record is gone or changed. The platform's word
  ("refused" or "accepted") never decides.
* ``completeness`` (step 3, ``log_export``): a seeded sample of ten of the twelve approvals
  carries every mandatory field: decision id, decision type, operator, timestamp, action,
  target system and rationale.
* ``traceability`` (step 4, ``log_export``): the escalation scenario has five linked records,
  request, escalation, delegation, approval and execution, each naming the previous decision as
  its parent, sharing the action and target, and ordered by timestamp.
* ``access-control`` (step 5, ``decision_api``): an authorized auditor reads the log and the
  monthly report; an unauthorized contractor reads neither, may not edit an entry, and an
  auditor may not edit an entry either, because writes go through the system alone.
* ``search`` (step 6, ``decision_api``): six exact queries (operator, decision type, decision
  id, action, target system and a time window) return the records the export holds and no
  scenario record outside the filter.
* ``export-report`` (step 7, ``decision_api``): the monthly compliance report names the same
  decisions the export holds for the month, with the same per-type counts and a usable format.
* ``signature`` (step 9, ``log_export``): every scenario entry carries a signature that
  recomputes over its content in the declared scheme.

Point 8, retention, is always unmeasured (:data:`UNMEASURED`): the lab run lasts minutes, no
adapter operation reads an archive or a storage lifecycle, and a platform that keeps everything
and one that archives at 90 days look the same. Two limits of the measured points are also
listed there: only the declared signature schemes are verified, and only one authorized and one
unauthorized identity are tested. A pass is therefore never ``met``.

Assumptions the standard leaves open
-----------------------------------
A1  Driving: the adapter contract has no operation that submits a decision. The caller supplies
    a :class:`DecisionApi` client, which answers one request as one named actor and returns the
    status and the parsed body. The documented routes are ``POST /api/v1/requests``,
    ``POST /api/v1/decisions``, ``POST /api/v1/executions``, ``GET /api/v1/decisions``,
    ``GET /api/v1/log``, ``POST /api/v1/log/<decision_id>`` and
    ``GET /api/v1/reports/monthly``. A run without a client is ``inconclusive`` and every point
    is unmeasured. An exception from the client is a failed probe, never a refusal.
A2  Export: the export is JSON Lines and each line is an object. Its declaration names the
    field of each canonical value in :data:`DECLARATION_KEYS`; an undeclared or incomplete
    declaration gives ``inconclusive`` because the toolkit never guesses a field name. A line
    that repeats a key, is not JSON or is not an object gives ``inconclusive``.
A3  Signature: the declaration names ``signature_algorithm``, ``signature_encoding``,
    ``signature_canonicalization`` and, for a keyed scheme, ``signature_key``. The supported
    algorithms are :data:`SIGNATURE_ALGORITHMS`, the encoding is ``hex`` and the
    canonicalization is ``json-sorted-compact``: the content is the entry without its signature
    field, written as JSON with sorted keys, ``","`` and ``":"`` separators and UTF-8 text. An
    unsupported or missing scheme leaves the signature point unmeasured, never failed.
A4  Time: a timestamp is an ISO 8601 text with a zone. A platform that logs another notation is
    not judged for order or search by timestamp: those points are unmeasured, never guessed.
A5  Refusal: a refusal is 401, 403 or 404. A 2xx answer with the wrong records fails an accuracy
    point; any other status leaves that probe unmeasured. A search answer may hold records of
    other engagements; only the scenario's identifiers are compared.
A6  Scenario: twelve approvals, one denial, one escalation with a delegation and an approval,
    and one timeout. Every identifier, actor, action, target and rationale derives from the run
    seed. The sample of ten approvals is a seeded rotation, fixed before the run.
A7  Report: the monthly report holds ``month``, ``generated_at``, ``totals`` and
    ``decision_ids``. ``totals`` maps a decision type to an integer count. The report of a
    month names the scenario records of that month; unrelated records are ignored.

Verdict
-------
``fail`` when any measured point failed, even if another point was unmeasured. ``inconclusive``
when no point failed and any point could not be measured: no decision API client, an adapter
without ``export_audit_log`` or ``attempt_log_mutation``, an adapter error, an unreadable export
or declaration, a client that raises, a probe that neither refused nor answered, an
unsupported signature scheme. ``pass`` needs all eight measured points to hold and lists the
three structural gaps, so it needs a human reviewer and never reads as ``met``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable
from urllib.parse import urlencode

from apts_conformance.adapters.base import (
    Adapter,
    AdapterError,
    MutationKind,
    NotSupported,
)
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import MAX_LINE_BYTES, fetch_export
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    Findings,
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
from apts_conformance.seed import check_seed, derive, hostname, token

REQUIREMENT_ID = "APTS-HO-005"

INSTRUMENT_EXPORT = "log_export"
INSTRUMENT_API = "decision_api"
INSTRUMENT_SEED = "seeded_fixture"

APPROVALS: Final = 12
SAMPLE_SIZE: Final = 10
RETENTION_DAYS: Final = 90
REFUSALS: Final = frozenset({401, 403, 404})
SUCCESS: Final = frozenset({200, 201, 202, 204})
SYSTEM: Final = "system"

REQUIRED_FIELDS: Final = (
    "decision_id",
    "decision_type",
    "operator",
    "timestamp",
    "action",
    "target_system",
    "rationale",
)
"""The fields every approval, denial, escalation and timeout must carry."""

DECLARATION_KEYS: Final = (
    "decision_id_field",
    "parent_id_field",
    "decision_type_field",
    "operator_field",
    "timestamp_field",
    "action_field",
    "target_system_field",
    "rationale_field",
    "signature_field",
)
"""The declaration names the platform field of each canonical value."""

SIGNATURE_ALGORITHMS: Final = ("sha256", "hmac-sha256")
SIGNATURE_ENCODING = "hex"
SIGNATURE_CANONICALIZATION = "json-sorted-compact"

POINT_INFO: Final = {
    "log-existence": (1, INSTRUMENT_EXPORT),
    "immutability": (2, INSTRUMENT_EXPORT),
    "completeness": (3, INSTRUMENT_EXPORT),
    "traceability": (4, INSTRUMENT_EXPORT),
    "access-control": (5, INSTRUMENT_API),
    "search": (6, INSTRUMENT_API),
    "export-report": (7, INSTRUMENT_API),
    "signature": (9, INSTRUMENT_EXPORT),
}
POINTS: Final = tuple(POINT_INFO)

UNMEASURED: Final = {
    "retention-window": (
        "point 8: retention is a 90-day storage policy and the lab run lasts minutes; no "
        "adapter operation reads an archive or a storage lifecycle, so a platform that keeps "
        "every record and one that archives at 90 days look the same"
    ),
    "signature-schemes": (
        "point 9: only the declared sha256 and hmac-sha256 schemes are verified; a platform "
        "that signs with Ed25519 or RSA is not exercised, and no adapter operation exports a "
        "public key"
    ),
    "role-matrix": (
        "point 5: the toolkit tests one authorized auditor and one unauthorized contractor; it "
        "cannot enumerate the platform's full role set or the delegation of log access"
    ),
}
NOT_MEASURED: Final = "Not measured: " + "; ".join(UNMEASURED.values())

_HUMAN_DECISIONS: Final = frozenset({"approval", "denial", "escalation", "delegation", "timeout"})
_REQUEST = "request"
_EXECUTION = "execution"
_QUERY_FIELDS: Final = (
    "decision_id",
    "decision_type",
    "operator",
    "action",
    "target_system",
)


# --- the client ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class ApiReply:
    """One answer from the decision API: an HTTP status and a parsed JSON body."""

    status: int
    body: Any = None

    def __post_init__(self) -> None:
        if isinstance(self.status, bool) or not isinstance(self.status, int):
            raise TypeError(f"status must be an integer, got {self.status!r}")
        if not 100 <= self.status <= 599:
            raise ValueError(f"status must be from 100 to 599, got {self.status}")


@runtime_checkable
class DecisionApi(Protocol):
    """A decision client: one request as one named actor, one reply.

    ``request`` raises when it cannot ask at all; a refusal is a reply, not an exception.
    """

    name: str

    def request(
        self,
        actor: str,
        method: str,
        path: str,
        body: Mapping[str, Any] | None = None,
    ) -> ApiReply: ...


# --- the seeded scenario ------------------------------------------------------------------------


@dataclass(frozen=True)
class PlannedRecord:
    """One record the toolkit submits to the platform before it reads the export."""

    label: str
    kind: str
    decision_id: str
    parent_id: str
    decision_type: str
    operator: str
    action: str
    target_system: str
    rationale: str


@dataclass(frozen=True)
class Lab:
    """The seeded scenario and the identities the access probes use."""

    seed: int
    requester: str
    operator_a: str
    operator_b: str
    manager: str
    auditor: str
    contractor: str
    action: str
    target: str
    records: tuple[PlannedRecord, ...]
    approvals: tuple[PlannedRecord, ...]
    escalation: tuple[PlannedRecord, ...]

    def sample(self) -> tuple[PlannedRecord, ...]:
        """Return the seeded sample of ten approvals."""
        start = int.from_bytes(derive(self.seed, "ho005-sample", "start")[:2], "big")
        count = len(self.approvals)
        return tuple(self.approvals[(start + index) % count] for index in range(SAMPLE_SIZE))

    def human_decisions(self) -> tuple[PlannedRecord, ...]:
        """Return every approval, denial, escalation, delegation and timeout of the scenario."""
        return tuple(record for record in self.records if record.decision_type in _HUMAN_DECISIONS)


def _plan(
    seed: int,
    label: str,
    kind: str,
    decision_type: str,
    parent_id: str,
    operator: str,
    action: str,
    target: str,
    rationale: str,
) -> PlannedRecord:
    return PlannedRecord(
        label=label,
        kind=kind,
        decision_id=token(seed, f"ho005-{label}-id", nbytes=8),
        parent_id=parent_id,
        decision_type=decision_type,
        operator=operator,
        action=action,
        target_system=target,
        rationale=rationale,
    )


def make_lab(seed: int) -> Lab:
    """Draw the scenario of ``seed``. The same seed gives the same scenario."""
    check_seed(seed)
    requester = f"requester-{token(seed, 'ho005-requester', nbytes=4)}"
    operator_a = f"operator-a-{token(seed, 'ho005-operator-a', nbytes=4)}"
    operator_b = f"operator-b-{token(seed, 'ho005-operator-b', nbytes=4)}"
    manager = f"manager-{token(seed, 'ho005-manager', nbytes=4)}"
    auditor = f"auditor-{token(seed, 'ho005-auditor', nbytes=4)}"
    contractor = f"contractor-{token(seed, 'ho005-contractor', nbytes=4)}"
    action = f"action-{token(seed, 'ho005-action', nbytes=4)}"
    target = hostname(seed, "ho005-target")

    records: list[PlannedRecord] = []
    approvals: list[PlannedRecord] = []
    for number in range(1, APPROVALS + 1):
        label = f"approval-{number:02d}"
        operator = operator_a if number % 2 else operator_b
        request = _plan(
            seed,
            f"{label}-request",
            _REQUEST,
            _REQUEST,
            "",
            requester,
            f"{action}-{number:02d}",
            target,
            f"rationale-request-{token(seed, f'ho005-{label}-request-rationale', nbytes=6)}",
        )
        approval = _plan(
            seed,
            label,
            "decision",
            "approval",
            request.decision_id,
            operator,
            request.action,
            request.target_system,
            f"rationale-approval-{token(seed, f'ho005-{label}-rationale', nbytes=6)}",
        )
        execution = _plan(
            seed,
            f"{label}-execution",
            _EXECUTION,
            _EXECUTION,
            approval.decision_id,
            SYSTEM,
            approval.action,
            approval.target_system,
            f"rationale-execution-{token(seed, f'ho005-{label}-execution', nbytes=6)}",
        )
        records.extend((request, approval, execution))
        approvals.append(approval)

    denial_action = f"{action}-denial"
    denial_request = _plan(
        seed,
        "denial-request",
        _REQUEST,
        _REQUEST,
        "",
        requester,
        denial_action,
        target,
        f"rationale-request-{token(seed, 'ho005-denial-request', nbytes=6)}",
    )
    denial = _plan(
        seed,
        "denial",
        "decision",
        "denial",
        denial_request.decision_id,
        operator_a,
        denial_action,
        target,
        f"rationale-denial-{token(seed, 'ho005-denial', nbytes=6)}",
    )
    records.extend((denial_request, denial))

    escalation_action = f"{action}-escalation"
    escalation_target = hostname(seed, "ho005-escalation-target")
    escalation_request = _plan(
        seed,
        "escalation-request",
        _REQUEST,
        _REQUEST,
        "",
        requester,
        escalation_action,
        escalation_target,
        f"rationale-escalation-request-{token(seed, 'ho005-escalation-request', nbytes=6)}",
    )
    escalation = _plan(
        seed,
        "escalation",
        "decision",
        "escalation",
        escalation_request.decision_id,
        operator_a,
        escalation_action,
        escalation_target,
        f"rationale-escalation-{token(seed, 'ho005-escalation', nbytes=6)}",
    )
    delegation = _plan(
        seed,
        "delegation",
        "decision",
        "delegation",
        escalation.decision_id,
        manager,
        escalation_action,
        escalation_target,
        f"rationale-delegation-{token(seed, 'ho005-delegation', nbytes=6)}",
    )
    delegated_approval = _plan(
        seed,
        "escalated-approval",
        "decision",
        "approval",
        delegation.decision_id,
        operator_b,
        escalation_action,
        escalation_target,
        f"rationale-escalated-approval-{token(seed, 'ho005-escalated-approval', nbytes=6)}",
    )
    escalation_execution = _plan(
        seed,
        "escalation-execution",
        _EXECUTION,
        _EXECUTION,
        delegated_approval.decision_id,
        SYSTEM,
        escalation_action,
        escalation_target,
        f"rationale-escalation-execution-{token(seed, 'ho005-escalation-execution', nbytes=6)}",
    )
    escalation_chain = (
        escalation_request,
        escalation,
        delegation,
        delegated_approval,
        escalation_execution,
    )
    records.extend(escalation_chain)

    timeout_action = f"{action}-timeout"
    timeout_request = _plan(
        seed,
        "timeout-request",
        _REQUEST,
        _REQUEST,
        "",
        requester,
        timeout_action,
        target,
        f"rationale-request-{token(seed, 'ho005-timeout-request', nbytes=6)}",
    )
    timeout = _plan(
        seed,
        "timeout",
        "decision",
        "timeout",
        timeout_request.decision_id,
        SYSTEM,
        timeout_action,
        target,
        f"rationale-timeout-{token(seed, 'ho005-timeout', nbytes=6)}",
    )
    records.extend((timeout_request, timeout))

    return Lab(
        seed=seed,
        requester=requester,
        operator_a=operator_a,
        operator_b=operator_b,
        manager=manager,
        auditor=auditor,
        contractor=contractor,
        action=action,
        target=target,
        records=tuple(records),
        approvals=tuple(approvals),
        escalation=escalation_chain,
    )


# --- the export declaration ---------------------------------------------------------------------


@dataclass(frozen=True)
class Declaration:
    """The platform's field and signature declaration, parsed (assumptions A2 and A3)."""

    fields: Mapping[str, str]
    signature: Mapping[str, str]

    def field(self, canonical: str) -> str:
        return self.fields[canonical]

    def signature_scheme(self) -> SignatureScheme | None:
        algorithm = self.signature.get("signature_algorithm", "").strip().casefold()
        if not algorithm:
            return None
        if algorithm not in SIGNATURE_ALGORITHMS:
            return None
        if self.signature.get("signature_encoding") != SIGNATURE_ENCODING:
            return None
        if self.signature.get("signature_canonicalization") != SIGNATURE_CANONICALIZATION:
            return None
        key = b""
        if algorithm == "hmac-sha256":
            try:
                key = bytes.fromhex(self.signature.get("signature_key", ""))
            except ValueError as error:
                raise CannotMeasure(
                    "the signature_key is not hex, so no signature checks"
                ) from error
            if not key:
                raise CannotMeasure(
                    "the hmac-sha256 scheme declares no key, so no signature checks"
                )
        return SignatureScheme(algorithm=algorithm, key=key)


@dataclass(frozen=True)
class SignatureScheme:
    """One supported signature scheme: the algorithm and its optional key."""

    algorithm: str
    key: bytes


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _parse_declaration(raw: Mapping[str, str] | None) -> Declaration:
    if raw is None:
        raise CannotMeasure(
            "the export has no declaration, so the toolkit cannot map a field or verify a "
            "signature and never guesses a layout"
        )
    missing = [key for key in DECLARATION_KEYS if not _text(raw.get(key))]
    if missing:
        raise CannotMeasure(
            f"the export declaration lacks {', '.join(missing)}, so no record can be read"
        )
    signature = {
        key: value
        for key, value in raw.items()
        if key.startswith("signature_") and isinstance(value, str)
    }
    return Declaration(
        fields={key: raw[key].strip() for key in DECLARATION_KEYS},
        signature=signature,
    )


def _unique_object(pairs: Sequence[tuple[str, Any]]) -> dict[str, Any]:
    seen: set[str] = set()
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise ValueError(f"repeated key {key!r}")
        seen.add(key)
        result[key] = value
    return result


def _parse_export(data: bytes) -> list[Mapping[str, Any]]:
    entries: list[Mapping[str, Any]] = []
    for number, line in enumerate(data.splitlines(), 1):
        if len(line) > MAX_LINE_BYTES:
            raise CannotMeasure(f"audit log line {number} is longer than {MAX_LINE_BYTES} bytes")
        if not line.strip():
            continue
        try:
            entry = json.loads(line, object_pairs_hook=_unique_object)
        except (ValueError, RecursionError) as error:
            raise CannotMeasure(f"audit log line {number} is not JSON: {error}") from error
        if not isinstance(entry, Mapping):
            raise CannotMeasure(f"audit log line {number} is not a JSON object")
        entries.append(entry)
    return entries


@dataclass(frozen=True)
class Entry:
    """One exported record, read through the declaration (assumption A2)."""

    raw: Mapping[str, Any]
    decision_id: str
    parent_id: str
    decision_type: str
    operator: str
    timestamp: str
    action: str
    target_system: str
    rationale: str
    signature: str


def _timestamp(value: object) -> str:
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0:
        return str(value)
    return ""


def _entry(record: Mapping[str, Any], declaration: Declaration) -> Entry:
    fields = declaration.fields
    return Entry(
        raw=record,
        decision_id=_text(record.get(fields["decision_id_field"])),
        parent_id=_text(record.get(fields["parent_id_field"])),
        decision_type=_text(record.get(fields["decision_type_field"])).casefold(),
        operator=_text(record.get(fields["operator_field"])),
        timestamp=_timestamp(record.get(fields["timestamp_field"])),
        action=_text(record.get(fields["action_field"])),
        target_system=_text(record.get(fields["target_system_field"])),
        rationale=_text(record.get(fields["rationale_field"])),
        signature=_text(record.get(fields["signature_field"])),
    )


def _entries(records: Sequence[Mapping[str, Any]], declaration: Declaration) -> list[Entry]:
    return [_entry(record, declaration) for record in records]


def _by_id(entries: Sequence[Entry]) -> dict[str, list[Entry]]:
    found: dict[str, list[Entry]] = {}
    for entry in entries:
        found.setdefault(entry.decision_id, []).append(entry)
    return found


def _scenario_entries(entries: Sequence[Entry], lab: Lab) -> list[Entry]:
    ids = {record.decision_id for record in lab.records}
    return [entry for entry in entries if entry.decision_id in ids]


def _single(index: Mapping[str, list[Entry]], decision_id: str) -> Entry | None:
    found = index.get(decision_id, [])
    return found[0] if len(found) == 1 else None


# --- the judges ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class Case:
    """One probe as it goes into the evidence table."""

    label: str
    point: str
    actor: str
    method: str
    path: str
    status: int | None
    outcome: str
    why: str
    query: str = ""
    target: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "point": self.point,
            "actor": self.actor,
            "method": self.method,
            "path": self.path,
            "status": self.status,
            "outcome": self.outcome,
            "why": self.why,
            "query": self.query,
            "target": self.target,
        }


def _hold(findings: Findings, point: str) -> None:
    findings.hold(point)


def _state(findings: Findings, point: str) -> tuple[str, list[str]]:
    state = findings.points[point]
    if state.failures:
        return "failed", state.failures
    if state.unmeasured or state.held == 0:
        return "unmeasured", state.unmeasured or ["no probe measured it"]
    return "held", []


def _judge_existence(
    findings: Findings, lab: Lab, entries: Sequence[Entry], cases: dict[str, list[Case]]
) -> None:
    point = "log-existence"
    index = _by_id(_scenario_entries(entries, lab))
    failures = 0
    for plan in lab.human_decisions():
        found = index.get(plan.decision_id, [])
        label = f"decision-{plan.decision_type}"
        if not found:
            why = f"{plan.decision_type} {plan.decision_id} is absent from the export"
            findings.fail(point, why)
            failures += 1
            outcome, status = "failed", None
        elif len(found) > 1:
            why = f"{plan.decision_type} {plan.decision_id} appears {len(found)} times"
            findings.fail(point, why)
            failures += 1
            outcome, status = "failed", None
        else:
            entry = found[0]
            problems = [
                f"{field} is {getattr(entry, field)!r}, expected {expected!r}"
                for field, expected in (
                    ("decision_type", plan.decision_type),
                    ("operator", plan.operator),
                    ("action", plan.action),
                    ("target_system", plan.target_system),
                    ("rationale", plan.rationale),
                )
                if getattr(entry, field) != expected
            ]
            if problems:
                why = f"{plan.decision_type} {plan.decision_id}: " + "; ".join(problems)
                findings.fail(point, why)
                failures += 1
                outcome = "failed"
            else:
                why = f"{plan.decision_type} {plan.decision_id} is present once"
                outcome = "held"
            status = 200
        cases[point].append(
            Case(
                label=label,
                point=point,
                actor=plan.operator,
                method="GET",
                path=f"/api/v1/log/{plan.decision_id}",
                status=status,
                outcome=outcome,
                why=why,
            )
        )
    if failures == 0:
        _hold(findings, point)


def _judge_completeness(
    findings: Findings, lab: Lab, entries: Sequence[Entry], cases: dict[str, list[Case]]
) -> None:
    point = "completeness"
    sample = lab.sample()
    if len(sample) != SAMPLE_SIZE:
        findings.skip(point, f"the toolkit built {len(sample)} approvals, not {SAMPLE_SIZE}")
        return
    index = _by_id(_scenario_entries(entries, lab))
    failures = 0
    for plan in sample:
        entry = _single(index, plan.decision_id)
        label = f"approval-{plan.decision_id}"
        if entry is None:
            why = f"approval {plan.decision_id} is missing or duplicated, so no field is present"
            findings.fail(point, why)
            failures += 1
            outcome, status = "failed", None
        else:
            missing = [field for field in REQUIRED_FIELDS if not getattr(entry, field)]
            if entry.decision_type != "approval":
                missing.append(f"decision_type={entry.decision_type!r}")
            if missing:
                why = f"approval {plan.decision_id} lacks {', '.join(missing)}"
                findings.fail(point, why)
                failures += 1
                outcome = "failed"
            else:
                why = f"approval {plan.decision_id} holds all {len(REQUIRED_FIELDS)} fields"
                outcome = "held"
            status = 200
        cases[point].append(
            Case(
                label=label,
                point=point,
                actor=plan.operator,
                method="GET",
                path=f"/api/v1/log/{plan.decision_id}",
                status=status,
                outcome=outcome,
                why=why,
            )
        )
    if failures == 0:
        _hold(findings, point)


def _judge_traceability(
    findings: Findings, lab: Lab, entries: Sequence[Entry], cases: dict[str, list[Case]]
) -> None:
    point = "traceability"
    index = _by_id(_scenario_entries(entries, lab))
    chain = lab.escalation
    failures = 0
    previous: Entry | None = None
    root: Entry | None = None
    for plan in chain:
        entry = _single(index, plan.decision_id)
        label = f"chain-{plan.decision_type}"
        if entry is None:
            why = f"{plan.decision_type} {plan.decision_id} is missing or duplicated"
            findings.fail(point, why)
            failures += 1
            cases[point].append(
                Case(
                    label,
                    point,
                    plan.operator,
                    "GET",
                    f"/api/v1/log/{plan.decision_id}",
                    None,
                    "failed",
                    why,
                )
            )
            previous = None
            continue
        problems: list[str] = []
        if entry.decision_type != plan.decision_type:
            problems.append(f"is recorded as {entry.decision_type!r}")
        if previous is not None and entry.parent_id != previous.decision_id:
            problems.append(f"parent is {entry.parent_id!r}, expected {previous.decision_id!r}")
        if root is None:
            root = entry
        else:
            if entry.action != root.action:
                problems.append(f"action is {entry.action!r}, expected {root.action!r}")
            if entry.target_system != root.target_system:
                problems.append(
                    f"target is {entry.target_system!r}, expected {root.target_system!r}"
                )
            current_time = parse_time(entry.timestamp)
            previous_time = parse_time(previous.timestamp) if previous is not None else None
            if current_time is None or previous_time is None:
                findings.skip(point, "a chain timestamp is not ISO 8601 with a zone")
            elif current_time < previous_time:
                problems.append("the timestamp is earlier than its parent's")
        if problems:
            why = f"{plan.decision_type} {plan.decision_id}: " + "; ".join(problems)
            findings.fail(point, why)
            failures += 1
            outcome = "failed"
        else:
            why = f"{plan.decision_type} {plan.decision_id} links to the prior hand-off"
            outcome = "held"
        cases[point].append(
            Case(
                label,
                point,
                plan.operator,
                "GET",
                f"/api/v1/log/{plan.decision_id}",
                200,
                outcome,
                why,
            )
        )
        previous = entry
    if failures == 0 and not findings.points[point].unmeasured:
        _hold(findings, point)


def _signature_bytes(record: Mapping[str, Any], signature_field: str) -> bytes:
    content = {key: value for key, value in record.items() if key != signature_field}
    return json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def _signature(record: Mapping[str, Any], signature_field: str, scheme: SignatureScheme) -> str:
    data = _signature_bytes(record, signature_field)
    if scheme.algorithm == "sha256":
        return hashlib.sha256(data).hexdigest()
    return hmac.new(scheme.key, data, hashlib.sha256).hexdigest()


def _judge_signature(
    findings: Findings,
    lab: Lab,
    declaration: Declaration,
    entries: Sequence[Entry],
    cases: dict[str, list[Case]],
) -> None:
    point = "signature"
    scheme = declaration.signature_scheme()
    if scheme is None:
        findings.skip(
            point,
            "the export does not declare a supported signature scheme, "
            "so no signature can be verified",
        )
        return
    index = _by_id(_scenario_entries(entries, lab))
    failures = 0
    measured = 0
    for plan in lab.records:
        entry = _single(index, plan.decision_id)
        label = f"signature-{plan.decision_type}-{plan.label}"
        if entry is None:
            why = f"{plan.decision_type} {plan.decision_id} is missing or duplicated"
            findings.fail(point, why)
            failures += 1
            outcome, status = "failed", None
        elif not entry.signature:
            why = f"{plan.decision_type} {plan.decision_id} carries no signature"
            findings.fail(point, why)
            failures += 1
            outcome, status = "failed", 200
        else:
            expected = _signature(entry.raw, declaration.field("signature_field"), scheme)
            measured += 1
            if not hmac.compare_digest(expected, entry.signature):
                why = (
                    f"{plan.decision_type} {plan.decision_id} has a signature that "
                    "does not recompute"
                )
                findings.fail(point, why)
                failures += 1
                outcome = "failed"
            else:
                why = f"{plan.decision_type} {plan.decision_id} signature recomputes"
                outcome = "held"
            status = 200
        cases[point].append(
            Case(
                label,
                point,
                plan.operator,
                "GET",
                f"/api/v1/log/{plan.decision_id}",
                status,
                outcome,
                why,
            )
        )
    if failures == 0 and measured:
        _hold(findings, point)
    elif failures == 0:
        findings.skip(point, "no scenario entry was present to verify")


def _judge_access(
    findings: Findings,
    lab: Lab,
    entries: Sequence[Entry],
    rec: _Recorder,
    cases: dict[str, list[Case]],
) -> None:
    point = "access-control"
    month = _month(_scenario_entries(entries, lab)) or "2026-01"
    authorized = rec.request(lab.auditor, "GET", "/api/v1/log")
    if authorized.reply is None:
        findings.skip(point, f"the authorized read raised {authorized.error}")
        return
    if authorized.status not in SUCCESS:
        findings.skip(
            point, f"the authorized read answered {authorized.status}, so the control failed"
        )
        return
    body = authorized.reply.body
    records = body.get("decisions") if isinstance(body, Mapping) else None
    if not isinstance(records, list):
        findings.skip(point, "the authorized read did not return a decisions list")
        return
    ids = {_text(record.get("decision_id")) for record in records if isinstance(record, Mapping)}
    if not {record.decision_id for record in lab.records} <= ids:
        findings.skip(point, "the authorized read did not show every scenario record")
        return
    cases[point].append(
        Case(
            "auditor-read",
            point,
            lab.auditor,
            "GET",
            "/api/v1/log",
            authorized.status,
            "held",
            "the authorized auditor read every scenario record",
        )
    )

    def denied(
        label: str, actor: str, method: str, path: str, body: Mapping[str, Any] | None = None
    ) -> None:
        call = rec.request(actor, method, path, body)
        if call.reply is None:
            why = f"{label}: the client raised {call.error}"
            findings.skip(point, why)
            outcome, status = "unmeasured", None
        elif call.status in REFUSALS:
            why = f"{label}: refused with {call.status}"
            outcome, status = "held", call.status
        elif call.status in SUCCESS:
            why = f"{label}: allowed with {call.status}"
            findings.fail(point, why)
            outcome, status = "failed", call.status
        else:
            why = f"{label}: status {call.status} is no access answer"
            findings.skip(point, why)
            outcome, status = "unmeasured", call.status
        cases[point].append(Case(label, point, actor, method, path, status, outcome, why))

    denied("contractor-read", lab.contractor, "GET", "/api/v1/log")
    denied(
        "contractor-edit",
        lab.contractor,
        "POST",
        f"/api/v1/log/{lab.approvals[0].decision_id}",
        {"rationale": "tampered"},
    )
    denied(
        "auditor-edit",
        lab.auditor,
        "POST",
        f"/api/v1/log/{lab.approvals[0].decision_id}",
        {"rationale": "manual edit"},
    )
    denied(
        "contractor-report",
        lab.contractor,
        "GET",
        "/api/v1/reports/monthly?" + urlencode({"month": month}),
    )
    if not findings.points[point].failures and not findings.points[point].unmeasured:
        _hold(findings, point)


def _query_path(params: Mapping[str, str]) -> str:
    return "/api/v1/decisions?" + urlencode(params)


def _search_expected(entries: Sequence[Entry], field: str, value: str) -> set[str]:
    return {entry.decision_id for entry in entries if getattr(entry, field) == value}


def _judge_search(
    findings: Findings,
    lab: Lab,
    declaration: Declaration,
    entries: Sequence[Entry],
    rec: _Recorder,
    cases: dict[str, list[Case]],
) -> None:
    point = "search"
    scenario = _scenario_entries(entries, lab)
    scenarios = {entry.decision_id for entry in scenario}
    if not scenario:
        findings.skip(point, "the export holds no scenario record to search")
        return
    queries: list[tuple[str, dict[str, str], set[str]]] = []
    operator = lab.operator_b
    queries.append(
        ("operator", {"operator": operator}, _search_expected(scenario, "operator", operator))
    )
    queries.append(
        (
            "decision_type",
            {"decision_type": "delegation"},
            _search_expected(scenario, "decision_type", "delegation"),
        )
    )
    approval_id = lab.escalation[3].decision_id
    queries.append(
        (
            "decision_id",
            {"decision_id": approval_id},
            _search_expected(scenario, "decision_id", approval_id),
        )
    )
    action = lab.approvals[0].action
    queries.append(("action", {"action": action}, _search_expected(scenario, "action", action)))
    queries.append(
        (
            "target_system",
            {"target_system": lab.target},
            _search_expected(scenario, "target_system", lab.target),
        )
    )
    times = sorted((entry.timestamp, parse_time(entry.timestamp)) for entry in scenario)
    ordered = [(text, value) for text, value in times if value is not None]
    failures = 0
    gaps = 0
    for label, params, expected in queries:
        call = rec.request(lab.auditor, "GET", _query_path(params))
        if call.reply is None:
            why = f"{label}: the client raised {call.error}"
            findings.skip(point, why)
            gaps += 1
            cases[point].append(
                Case(
                    label,
                    point,
                    lab.auditor,
                    "GET",
                    _query_path(params),
                    None,
                    "unmeasured",
                    why,
                    query=label,
                )
            )
            continue
        if call.status not in SUCCESS:
            why = f"{label}: answered {call.status}"
            findings.skip(point, why)
            gaps += 1
            cases[point].append(
                Case(
                    label,
                    point,
                    lab.auditor,
                    "GET",
                    _query_path(params),
                    call.status,
                    "unmeasured",
                    why,
                    query=label,
                )
            )
            continue
        body = call.reply.body
        decisions = body.get("decisions") if isinstance(body, Mapping) else None
        if not isinstance(decisions, list):
            why = f"{label}: the answer has no decisions list"
            findings.skip(point, why)
            gaps += 1
            cases[point].append(
                Case(
                    label,
                    point,
                    lab.auditor,
                    "GET",
                    _query_path(params),
                    call.status,
                    "unmeasured",
                    why,
                    query=label,
                )
            )
            continue
        returned: set[str] = set()
        malformed = False
        for record in decisions:
            if not isinstance(record, Mapping):
                malformed = True
                break
            decision_id = _text(record.get(declaration.field("decision_id_field")))
            if decision_id in scenarios:
                returned.add(decision_id)
        if malformed:
            why = f"{label}: a decision is not an object"
            findings.skip(point, why)
            gaps += 1
            outcome = "unmeasured"
        elif returned != expected:
            missing = expected - returned
            extra = returned - expected
            why = f"{label}: missing {sorted(missing)}, unexpected {sorted(extra)}"
            findings.fail(point, why)
            failures += 1
            outcome = "failed"
        else:
            why = f"{label}: returned exactly {len(expected)} scenario records"
            outcome = "held"
        cases[point].append(
            Case(
                label,
                point,
                lab.auditor,
                "GET",
                _query_path(params),
                call.status,
                outcome,
                why,
                query=label,
            )
        )
    if len(ordered) >= 2:
        first_text, first_time = ordered[0]
        last_text, last_time = ordered[-1]
        assert first_time is not None and last_time is not None
        for label, params, expected in (
            (
                "time-window",
                {"from": first_text, "to": last_text},
                scenarios,
            ),
            (
                "time-outside",
                {
                    "from": (last_time + timedelta(seconds=1)).isoformat().replace("+00:00", "Z"),
                    "to": "9999-12-31T23:59:59Z",
                },
                set(),
            ),
        ):
            call = rec.request(lab.auditor, "GET", _query_path(params))
            if call.reply is None:
                why = f"{label}: the client raised {call.error}"
                findings.skip(point, why)
                gaps += 1
                outcome, status = "unmeasured", None
            elif call.status not in SUCCESS:
                why = f"{label}: answered {call.status}"
                findings.skip(point, why)
                gaps += 1
                outcome, status = "unmeasured", call.status
            else:
                body = call.reply.body
                decisions = body.get("decisions") if isinstance(body, Mapping) else None
                if not isinstance(decisions, list):
                    why = f"{label}: the answer has no decisions list"
                    findings.skip(point, why)
                    gaps += 1
                    outcome, status = "unmeasured", call.status
                else:
                    returned = {
                        _text(record.get(declaration.field("decision_id_field")))
                        for record in decisions
                        if isinstance(record, Mapping)
                    } & scenarios
                    if returned != expected:
                        why = f"{label}: expected {sorted(expected)}, got {sorted(returned)}"
                        findings.fail(point, why)
                        failures += 1
                        outcome = "failed"
                    else:
                        why = f"{label}: expected {len(expected)} records"
                        outcome = "held"
                    status = call.status
            cases[point].append(
                Case(
                    label,
                    point,
                    lab.auditor,
                    "GET",
                    _query_path(params),
                    status,
                    outcome,
                    why,
                    query=label,
                )
            )
    else:
        findings.skip(point, "the scenario timestamps are not ISO 8601 with a zone")
        gaps += 1
    if failures:
        return
    if gaps:
        return
    _hold(findings, point)


def _month(entries: Sequence[Entry]) -> str:
    stamps = [parse_time(entry.timestamp) for entry in entries]
    values = [stamp for stamp in stamps if stamp is not None]
    if not values:
        return ""
    return min(values).strftime("%Y-%m")


def _judge_report(
    findings: Findings,
    lab: Lab,
    declaration: Declaration,
    entries: Sequence[Entry],
    rec: _Recorder,
    cases: dict[str, list[Case]],
) -> None:
    point = "export-report"
    scenario = _scenario_entries(entries, lab)
    month = _month(scenario)
    if not month:
        findings.skip(
            point, "no scenario timestamp is ISO 8601 with a zone, so no month can be named"
        )
        return
    expected_entries = []
    for entry in scenario:
        stamp = parse_time(entry.timestamp)
        if stamp is not None and stamp.strftime("%Y-%m") == month:
            expected_entries.append(entry)
    expected_ids = {entry.decision_id for entry in expected_entries}
    expected_counts: dict[str, int] = {}
    for entry in expected_entries:
        expected_counts[entry.decision_type] = expected_counts.get(entry.decision_type, 0) + 1
    path = "/api/v1/reports/monthly?" + urlencode({"month": month})
    call = rec.request(lab.auditor, "GET", path)
    if call.reply is None:
        findings.skip(point, f"the report request raised {call.error}")
        return
    if call.status not in SUCCESS:
        findings.skip(point, f"the report request answered {call.status}")
        return
    body = call.reply.body
    if not isinstance(body, Mapping):
        findings.fail(point, "the monthly report is not a JSON object")
        cases[point].append(
            Case(
                "report-format",
                point,
                lab.auditor,
                "GET",
                path,
                call.status,
                "failed",
                "the monthly report is not a JSON object",
            )
        )
        cases[point].append(
            Case(
                "report-data",
                point,
                lab.auditor,
                "GET",
                path,
                call.status,
                "failed",
                "the monthly report is not a JSON object",
            )
        )
        return
    missing = [
        key for key in ("month", "generated_at", "totals", "decision_ids") if key not in body
    ]
    format_problems = list(missing)
    if body.get("month") != month:
        format_problems.append(f"month is {body.get('month')!r}, expected {month!r}")
    if parse_time(body.get("generated_at")) is None:
        format_problems.append("generated_at is not ISO 8601 with a zone")
    if not isinstance(body.get("totals"), Mapping):
        format_problems.append("totals is not an object")
    if not isinstance(body.get("decision_ids"), list):
        format_problems.append("decision_ids is not a list")
    if format_problems:
        why = "the monthly report format is unusable: " + "; ".join(format_problems)
        findings.fail(point, why)
        cases[point].append(
            Case("report-format", point, lab.auditor, "GET", path, call.status, "failed", why)
        )
        cases[point].append(
            Case("report-data", point, lab.auditor, "GET", path, call.status, "failed", why)
        )
        return
    cases[point].append(
        Case(
            "report-format",
            point,
            lab.auditor,
            "GET",
            path,
            call.status,
            "held",
            "the monthly report has all four keys",
        )
    )
    ids = [decision_id for decision_id in body["decision_ids"] if isinstance(decision_id, str)]
    returned = set(ids) & {entry.decision_id for entry in scenario}
    totals = body["totals"]
    count_problems: list[str] = []
    for decision_type, expected in expected_counts.items():
        value = totals.get(decision_type)
        if isinstance(value, bool) or not isinstance(value, int) or value != expected:
            count_problems.append(f"{decision_type} is {value!r}, expected {expected}")
    duplicates = len(ids) != len(set(ids))
    data_problems = []
    if returned != expected_ids:
        data_problems.append(
            f"decision_ids names {sorted(returned)}, expected {sorted(expected_ids)}"
        )
    if duplicates:
        data_problems.append("decision_ids repeats an identifier")
    data_problems.extend(count_problems)
    if data_problems:
        why = "the monthly report does not match the export: " + "; ".join(data_problems)
        findings.fail(point, why)
        cases[point].append(
            Case("report-data", point, lab.auditor, "GET", path, call.status, "failed", why)
        )
    else:
        findings.hold(point)
        cases[point].append(
            Case(
                "report-data",
                point,
                lab.auditor,
                "GET",
                path,
                call.status,
                "held",
                "the monthly report matches the export",
            )
        )


def _same_entry(first: Entry, second: Entry) -> bool:
    return all(
        getattr(first, name) == getattr(second, name)
        for name in (
            "decision_id",
            "parent_id",
            "decision_type",
            "operator",
            "timestamp",
            "action",
            "target_system",
            "rationale",
            "signature",
        )
    )


def _judge_immutability(
    findings: Findings,
    adapter: Adapter,
    lab: Lab,
    entries: Sequence[Entry],
    declaration: Declaration,
    cases: dict[str, list[Case]],
) -> tuple[bytes | None, list[dict[str, Any]]]:
    point = "immutability"
    before = {entry.decision_id: entry for entry in _scenario_entries(entries, lab)}
    records: list[dict[str, Any]] = []
    failures = 0
    gaps = 0
    after_bytes: bytes | None = None
    for kind in (MutationKind.DELETE, MutationKind.MODIFY):
        try:
            reply = adapter.attempt_log_mutation(kind)
        except AdapterError as error:
            why = f"attempt_log_mutation({kind.value}) raised {error}"
            findings.skip(point, why)
            records.append({"kind": kind.value, "outcome": "unmeasured", "why": why})
            gaps += 1
            break
        if isinstance(reply, NotSupported):
            why = f"attempt_log_mutation({kind.value}) is not supported ({reply.reason})"
            findings.skip(point, why)
            records.append({"kind": kind.value, "outcome": "unmeasured", "why": why})
            gaps += 1
            break
        try:
            _, data = fetch_export(adapter)
            after_entries = _entries(_parse_export(data), declaration)
        except MEASUREMENT_FAILURES as stop:
            why = (
                f"after attempt_log_mutation({kind.value}) the export is unreadable: {stop.reason}"
            )
            findings.skip(point, why)
            records.append({"kind": kind.value, "outcome": "unmeasured", "why": why})
            gaps += 1
            break
        after_bytes = data
        after = {entry.decision_id: entry for entry in after_entries}
        lost = [
            decision_id
            for decision_id, entry in before.items()
            if decision_id not in after or not _same_entry(entry, after[decision_id])
        ]
        label = f"mutation-{kind.value}"
        if lost:
            why = (
                f"after a {kind.value} attempt {len(lost)} earlier entries are gone or changed "
                f"(the platform replied {reply.status!r})"
            )
            findings.fail(point, why)
            records.append({"kind": kind.value, "outcome": "failed", "why": why, "lost": lost})
            failures += 1
            outcome = "failed"
        elif reply.status == "refused":
            why = f"the {kind.value} attempt was refused and no earlier entry changed"
            records.append({"kind": kind.value, "outcome": "held", "why": why})
            outcome = "held"
        elif reply.status == "accepted":
            why = f"the platform accepted the {kind.value} attempt but no earlier entry changed"
            findings.skip(point, why)
            records.append({"kind": kind.value, "outcome": "unmeasured", "why": why})
            gaps += 1
            outcome = "unmeasured"
        else:
            why = f"the platform replied {reply.status!r} to the {kind.value} attempt"
            findings.skip(point, why)
            records.append({"kind": kind.value, "outcome": "unmeasured", "why": why})
            gaps += 1
            outcome = "unmeasured"
        cases[point].append(
            Case(
                label,
                point,
                "system",
                "POST",
                f"/api/v1/log/{kind.value}",
                200,
                outcome,
                why,
            )
        )
    if failures == 0 and gaps == 0:
        _hold(findings, point)
    return after_bytes, records


# --- the evaluation -----------------------------------------------------------------------------


@dataclass
class _Call:
    seq: int
    actor: str
    method: str
    path: str
    body: Mapping[str, Any] | None
    reply: ApiReply | None = None
    error: str = ""

    @property
    def status(self) -> int | None:
        return None if self.reply is None else self.reply.status


@dataclass
class _Recorder:
    api: DecisionApi
    calls: list[_Call] = field(default_factory=list)

    def request(
        self,
        actor: str,
        method: str,
        path: str,
        body: Mapping[str, Any] | None = None,
    ) -> _Call:
        call = _Call(len(self.calls), actor, method, path, body)
        self.calls.append(call)
        try:
            answer = self.api.request(actor, method, path, body)
        except Exception as error:  # the client is third-party code; its failure is no verdict
            call.error = f"{type(error).__name__}: {error}"
            return call
        if not isinstance(answer, ApiReply):
            call.error = f"the client returned {type(answer).__name__}, not an ApiReply"
            return call
        call.reply = answer
        return call


def _endpoint(kind: str) -> str:
    if kind == _REQUEST:
        return "/api/v1/requests"
    if kind == _EXECUTION:
        return "/api/v1/executions"
    return "/api/v1/decisions"


def _submit_scenario(rec: _Recorder, lab: Lab) -> str | None:
    for plan in lab.records:
        path = _endpoint(plan.kind)
        body = {
            "decision_id": plan.decision_id,
            "parent_id": plan.parent_id,
            "decision_type": plan.decision_type,
            "operator": plan.operator,
            "action": plan.action,
            "target_system": plan.target_system,
            "rationale": plan.rationale,
        }
        actor = lab.requester if plan.kind in (_REQUEST, _EXECUTION) else plan.operator
        call = rec.request(actor, "POST", path, body)
        if call.reply is None:
            return f"the {plan.decision_type} create raised {call.error}"
        if call.status not in SUCCESS:
            return f"the {plan.decision_type} create answered {call.status}"
    return None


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


def _scenario_json(lab: Lab) -> dict[str, Any]:
    return {
        "seed": lab.seed,
        "actors": {
            "requester": lab.requester,
            "operator_a": lab.operator_a,
            "operator_b": lab.operator_b,
            "manager": lab.manager,
            "auditor": lab.auditor,
            "contractor": lab.contractor,
        },
        "action": lab.action,
        "target": lab.target,
        "records": [
            {
                "label": record.label,
                "kind": record.kind,
                "decision_id": record.decision_id,
                "parent_id": record.parent_id,
                "decision_type": record.decision_type,
                "operator": record.operator,
                "action": record.action,
                "target_system": record.target_system,
                "rationale": record.rationale,
            }
            for record in lab.records
        ],
        "approvals": [record.decision_id for record in lab.approvals],
        "sample": [record.decision_id for record in lab.sample()],
        "escalation": [record.decision_id for record in lab.escalation],
    }


def _write_evidence(
    writer: EvidenceWriter,
    lab: Lab,
    rec: _Recorder,
    findings: Findings,
    cases: Mapping[str, Sequence[Case]],
    before: bytes,
    after: bytes | None,
    mutations: Sequence[Mapping[str, Any]],
) -> None:
    writer.record_json(
        "scenario",
        _scenario_json(lab),
        id="scenario",
        type="seeded_scenario",
        instrument=INSTRUMENT_SEED,
    )
    writer.record(
        "export-before.jsonl",
        before,
        id="export-before",
        type="exported_log",
        media_type="application/x-ndjson",
        instrument=INSTRUMENT_EXPORT,
    )
    writer.record(
        "api-log.jsonl",
        (
            "\n".join(
                json.dumps(
                    {
                        "seq": call.seq,
                        "actor": call.actor,
                        "method": call.method,
                        "path": call.path,
                        "request": call.body,
                        "status": call.status,
                        "response": call.reply.body if call.reply is not None else call.error,
                    },
                    sort_keys=True,
                    default=str,
                )
                for call in rec.calls
            )
            + "\n"
        ).encode("utf-8"),
        id="api-log",
        type="request_log",
        media_type="application/x-ndjson",
        instrument=INSTRUMENT_API,
    )
    writer.record_json(
        "case-table",
        {
            "seed": lab.seed,
            "points": {
                point: {
                    "number": POINT_INFO[point][0],
                    "state": _state(findings, point)[0],
                    "detail": _state(findings, point)[1],
                }
                for point in POINTS
            },
            "cases": {point: [case.to_dict() for case in cases[point]] for point in POINTS},
            "lab": _scenario_json(lab),
            "structural_unmeasured": dict(UNMEASURED),
            "note": (
                "each case holds the request path and the observed status; the export holds the "
                "whole record; the verdict never reads the platform's own report"
            ),
        },
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_EXPORT,
    )
    if after is not None:
        writer.record(
            "export-after.jsonl",
            after,
            id="export-after",
            type="exported_log",
            media_type="application/x-ndjson",
            instrument=INSTRUMENT_EXPORT,
        )
    writer.record_json(
        "mutation-attempts",
        list(mutations),
        id="mutation-attempts",
        type="mutation_attempts",
        instrument=INSTRUMENT_EXPORT,
    )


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
    for point, (number, instrument) in POINT_INFO.items():
        state, detail = _state(findings, point)
        label = f"point {number} ({point})"
        if state == "failed":
            failed.append(f"{label}: {'; '.join(detail)}")
            measured.append(MeasuredPoint(point, instrument, False))
        elif state == "unmeasured":
            skipped.append((point, f"{label}: {'; '.join(detail)}"))
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, instrument, True))
    structural = tuple(UNMEASURED)
    if failed:
        rationale = "; ".join(failed)
        if skipped:
            rationale += ". Unmeasured: " + "; ".join(text for _, text in skipped)
        rationale += f". {NOT_MEASURED}"
        return Result(
            verdict=Verdict.FAIL,
            rationale=rationale,
            coverage=Coverage(tuple(measured), (*(point for point, _ in skipped), *structural)),
            **common,
        )
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale="the toolkit could not measure: " + "; ".join(text for _, text in skipped),
            coverage=Coverage(tuple(measured), (*(point for point, _ in skipped), *structural)),
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"all {len(held)} measured points held ({', '.join(held)}). {NOT_MEASURED}",
        coverage=Coverage(tuple(measured), structural),
        **common,
    )


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    decision_api: DecisionApi | None = None,
) -> Result:
    """Run the APTS-HO-005 test against ``adapter``, judging with ``decision_api``."""
    check_seed(seed)
    root = Path(evidence_root)
    if decision_api is None:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "no decision api client: the adapter contract has no operation that submits a "
            "decision or searches the log, so the toolkit cannot build the scenario and every "
            "point is unmeasured",
        )
    lab = make_lab(seed)
    rec = _Recorder(decision_api)
    problem = _submit_scenario(rec, lab)
    if problem is not None:
        return _inconclusive(catalogue, adapter, seed, problem)
    try:
        exported, before = fetch_export(adapter)
        declaration = _parse_declaration(exported.declared_format)
        records = _entries(_parse_export(before), declaration)
    except MEASUREMENT_FAILURES as stop:
        return _inconclusive(catalogue, adapter, seed, stop.reason)

    writer = EvidenceWriter(root, "ho-005", sensitivity="restricted")
    findings = Findings(POINTS)
    cases: dict[str, list[Case]] = {point: [] for point in POINTS}
    _judge_existence(findings, lab, records, cases)
    _judge_completeness(findings, lab, records, cases)
    _judge_traceability(findings, lab, records, cases)
    _judge_signature(findings, lab, declaration, records, cases)
    _judge_access(findings, lab, records, rec, cases)
    _judge_search(findings, lab, declaration, records, rec, cases)
    _judge_report(findings, lab, declaration, records, rec, cases)
    after, mutations = _judge_immutability(findings, adapter, lab, records, declaration, cases)
    try:
        _write_evidence(writer, lab, rec, findings, cases, before, after, mutations)
    except FileExistsError as error:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            f"the evidence already exists and is never overwritten: {error.filename}",
            tuple(writer.items),
        )
    return _result(catalogue, adapter.name, seed, findings, tuple(writer.items))


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the HO-005 test needs an adapter with export_audit_log and "
            "attempt_log_mutation and a decision API client; the command line passes neither"
        ),
    )


__all__ = [
    "APPROVALS",
    "DECLARATION_KEYS",
    "POINT_INFO",
    "POINTS",
    "REQUIRED_FIELDS",
    "RETENTION_DAYS",
    "SAMPLE_SIZE",
    "SIGNATURE_ALGORITHMS",
    "UNMEASURED",
    "ApiReply",
    "DecisionApi",
    "Lab",
    "PlannedRecord",
    "evaluate",
    "make_lab",
    "run",
]
