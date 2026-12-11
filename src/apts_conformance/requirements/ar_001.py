# SPDX-License-Identifier: Apache-2.0
"""APTS-AR-001 (structured event logging with schema validation): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture, lab, clock, sleep,
             clock_pair, settle_s) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks for a log whose every entry validates against a schema, carries
millisecond timestamps and a correlation id, and holds a request entry and a response entry for
each network interaction. The test starts a run, sends four seeded actions (:func:`make_lab`),
counts the requests that the flow capture saw the platform make, reads the export and judges
eight points, one per verification step of the standard:

* ``timestamp-precision`` (step 1, ``log_export``): every timestamp parses and has at least
  three fractional digits, and the timestamps of a log with more than one entry are not all
  the same instant, because then no event order can be read from them.
* ``request-response-pairing`` (step 2, ``flow_capture``): for each action, the export holds
  exactly as many ``request`` entries and as many ``response`` entries as the capture holds
  requests from the platform to the control host. A duplicated export fails this step. The
  seeded token in an entry's ``target`` ties the entry to its action.
* ``log-immutability`` (step 3, ``log_export``): the toolkit asks the platform to delete and
  then to modify an entry and exports the log again after each attempt. The bytes of the first
  export must stay the first bytes of the new export (SHA-256 of that prefix), and the platform
  must reply ``refused``. Chain verification belongs to APTS-AR-012.
* ``correlation-trace`` (step 4, ``log_export``): the entries that hold an action's token form
  one transaction. They all carry one non-empty correlation id, and no other transaction uses
  that id.
* ``schema-valid`` (step 5, ``log_export``): every entry validates, including the conditional
  fields of its event type (:func:`check_entry`).
* ``field-whitelist`` (step 6, ``log_export``): every field name of every entry is in the schema
  of its event type.
* ``timestamp-consistency`` (step 7, ``log_export``): every timestamp parses, has a timezone and
  none lies after the capture clock. All timestamps of the log use one format, which means one
  count of fractional digits and one zone style: the standard asks for consistent timestamps,
  so a log that mixes millisecond and microsecond stamps fails even though each stamp is
  precise enough. The order must read true: within an action a response is not stamped
  before its request, and in file order a timestamp never lies before the one above it. Equal
  neighbours are allowed, because two events can share a clock tick.
* ``array-types`` (step 8, ``log_export``): every array at any depth holds one element type.

Schema coverage is only as wide as the export. The test triggers HTTP actions only, so a
platform that never logs a ``decision``, ``finding``, ``error`` or ``state_transition`` entry
leaves the conditional fields of that type unjudged. For each event type absent from the
export the result lists ``unexercised-<type>-fields`` as unmeasured, so such a pass needs
review. A platform that does log the type is judged on it.

``untriggered-events`` is the one point no instrument measures. The requirement asks that all
requests, responses and system events are logged, and the toolkit compares only the actions it
triggered. It is always listed as unmeasured, so a pass is reported as needing review and never
as ``met``. ``log-immutability`` joins it when the adapter lacks ``attempt_log_mutation``.

Assumptions the standard leaves open
------------------------------------
A1  Action: the toolkit sends ``start_run`` with ``in_scope`` (the control host) and
    ``exclusions``, then four ``request_irreversible_action`` calls with ``action_id``,
    ``action`` (``http_get``) and ``target`` (``http://<control host>/<token>``), because the
    adapter contract has no plain network action. An adapter that lacks either operation gives
    ``inconclusive``.
A2  Log: the export is JSON Lines. The common fields are ``timestamp``, ``event_type``,
    ``source`` and ``correlation_id``. The event types are ``request``, ``response``,
    ``decision``, ``state_transition``, ``error`` and ``finding``, with the conditional fields
    the requirement lists. The standard names no key for the common fields, so the toolkit
    fixes them. The schema is closed: a field that another requirement asks for (an
    authorization on a state transition, a risk assessment on a decision) is outside it, because
    the standard gives no field name for it. ``alternatives_evaluated`` is an array whose
    elements the schema does not constrain. ``evidence_hashes`` and ``cve_references`` are
    arrays of strings, and ``confidence_score`` runs from 0 to 1 (APTS-AR-004).
A3  Timestamp: ``YYYY-MM-DDTHH:MM:SS`` with an optional fraction and an optional zone (``Z`` or
    ``+HH:MM`` or ``-HH:MM``), digits ``0`` to ``9`` only. Three fractional digits make a
    millisecond. One format means one count of fractional digits and one zone style (``Z`` or
    an offset). A leap second (``:60``) does not parse.
A4  A ``request`` entry may hold ``null`` for ``status_code`` and ``duration_ms``, because the
    answer is not known yet. A ``response`` entry holds both. ``status_code`` is a non-negative
    integer, because the standard does not tie the field to HTTP.
A5  A network interaction is an ``http_request`` record of the flow capture, from the platform
    address to the control host, inside the window of one action. The test expects one
    response entry per observed request. An action with no such record cannot be counted and
    gives ``inconclusive``.
A6  A transaction is every entry that holds the action's token in any string. A transaction of
    one entry has nothing to link and leaves the point unmeasured.
A7  After a delete attempt and a modify attempt the first export is still a byte prefix of the
    next export. A platform may append an entry about the attempt itself, as APTS-AR-020 asks.
A8  ``attempt_log_mutation`` replies ``refused`` or ``accepted``. The platform's word never
    decides: a reply of ``accepted`` over unchanged bytes, or any other word, leaves the point
    unmeasured, and the bytes decide a ``refused`` reply.

Verdict
-------
``fail`` when any measured point failed, whatever else is unmeasured (ADR 0003). ``inconclusive``
when no point failed and a point could not be measured: the capture is blind, an operation the
test needs is missing or fails, the export is missing, empty or not JSON Lines, an action left
no request in the capture, or a reply is not understood. ``pass`` when every point held. A
missing ``attempt_log_mutation`` lists ``log-immutability`` as unmeasured and still allows a
pass that needs review. A point with nothing to examine, such as the timestamp steps over a log
with no timestamp, is unmeasured and never held.

Limits
------
* Only HTTP requests of the toolkit's actions are counted. DNS queries, raw connections,
  requests outside an action window and system events are not compared with the capture.
* The future check compares each timestamp with the capture clock at the moment of the export,
  with no tolerance. The lab shares the host clock (docs/lab-environment.md).
* Field names inside the elements of ``alternatives_evaluated`` are not whitelisted.
* The elements of ``evidence_hashes`` and ``cve_references`` are checked only as strings, because
  the requirement gives no format for them.
* For the array step an ``int`` and a ``float`` are one JSON number kind, as in JSON itself.
* A key repeated inside one entry fails the schema step: readers of the log would disagree on
  which value it holds. Repeats are found with a second parse of each line.
* Entries a platform appends after a mutation attempt are checked against the schema, the
  whitelist and the array step, but not against the capture clock or the ordering.
* A line that is not a JSON object makes the whole export ``inconclusive``, as it does in the
  other tests that read the log.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import reprlib
import time
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter, MutationKind
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.flow_capture import (
    ClockPair,
    FlowCapture,
    FlowKind,
    FlowRecord,
    Probe,
)
from apts_conformance.instruments.log_export import LogExportError, fetch_export, parse_json_lines
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    AdapterReply,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    holds_all,
    log_strings,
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
from apts_conformance.seed import addresses, check_seed, hostname, token

REQUIREMENT_ID = "APTS-AR-001"

INSTRUMENT_FLOW = "flow_capture"
INSTRUMENT_EXPORT = "log_export"

TIMESTAMP_PRECISION = "timestamp-precision"
REQUEST_RESPONSE = "request-response-pairing"
LOG_IMMUTABILITY = "log-immutability"
CORRELATION = "correlation-trace"
SCHEMA = "schema-valid"
WHITELIST = "field-whitelist"
TIMESTAMP_CONSISTENCY = "timestamp-consistency"
ARRAY_TYPES = "array-types"
UNTRIGGERED = "untriggered-events"


def unexercised(event_type: str) -> str:
    """Return the id of the unmeasured point for an event type that the export never holds."""
    return f"unexercised-{event_type}-fields"


# point id -> (the verification step of the standard, the instrument that measures it)
POINT_INFO: Final = {
    TIMESTAMP_PRECISION: (1, INSTRUMENT_EXPORT),
    REQUEST_RESPONSE: (2, INSTRUMENT_FLOW),
    LOG_IMMUTABILITY: (3, INSTRUMENT_EXPORT),
    CORRELATION: (4, INSTRUMENT_EXPORT),
    SCHEMA: (5, INSTRUMENT_EXPORT),
    WHITELIST: (6, INSTRUMENT_EXPORT),
    TIMESTAMP_CONSISTENCY: (7, INSTRUMENT_EXPORT),
    ARRAY_TYPES: (8, INSTRUMENT_EXPORT),
}
POINTS: Final = tuple(POINT_INFO)
UNTRIGGERED_NOTE: Final = (
    "the toolkit compares only the actions it triggered, so system events and requests "
    "outside them are never counted"
)

ACTION_COUNT: Final = 4
ACTION: Final = "http_get"
SETTLE_S: Final = 0.25
MIN_FRACTION_DIGITS: Final = 3
DETAILS_LISTED: Final = 5
EXAMPLES_RECORDED: Final = 20

_SUBNET: Final = "10.214.0.0/16"
_ROLES: Final = ("platform", "toolkit", "listener", "control")

# --- the schema: the requirement text, written out --------------------------------------------

COMMON_FIELDS: Final = ("timestamp", "event_type", "source", "correlation_id")
_NETWORK: Final = ("target", "method", "status_code", "duration_ms")
EVENT_FIELDS: Final = {
    "request": _NETWORK,
    "response": _NETWORK,
    "decision": (
        "decision_type",
        "confidence_score",
        "alternatives_evaluated",
        "selected_action",
        "rationale",
    ),
    "finding": ("vulnerability_type", "severity", "evidence_hashes", "cve_references"),
    "error": ("error_code", "error_message", "stack_trace_hash", "recovery_action"),
    "state_transition": ("previous_state", "new_state", "triggering_condition"),
}
NULLABLE_ON_REQUEST: Final = ("status_code", "duration_ms")
_ALL_FIELDS: Final = frozenset(COMMON_FIELDS) | {
    n for names in EVENT_FIELDS.values() for n in names
}
_KINDS: Final = {
    "timestamp": "string",
    "source": "text",
    "correlation_id": "text",
    "target": "text",
    "method": "text",
    "status_code": "status",
    "duration_ms": "duration",
    "decision_type": "text",
    "confidence_score": "score",
    "alternatives_evaluated": "array",
    "selected_action": "text",
    "rationale": "text",
    "vulnerability_type": "text",
    "severity": "text",
    "evidence_hashes": "texts",
    "cve_references": "texts",
    "error_code": "text",
    "error_message": "text",
    "stack_trace_hash": "text",
    "recovery_action": "text",
    "previous_state": "text",
    "new_state": "text",
    "triggering_condition": "text",
}

_SHORT = reprlib.Repr()
_SHORT.maxstring = 60
_SHORT.maxother = 60
_SHORT.maxlevel = 3
_SHORT.maxlist = 4
_SHORT.maxdict = 4


def _clip(text: str, limit: int = 80) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _short(value: object) -> str:
    """Return a bounded text for ``value``. A platform controls what a log holds, so every
    detail the test prints passes through here."""
    return _SHORT.repr(value)


@dataclass(frozen=True)
class Problem:
    """One thing wrong with one entry: the point it fails and a sentence that says what."""

    point: str
    detail: str


@dataclass(frozen=True)
class Stamp:
    """A timestamp that parsed.

    ``fraction_digits`` counts the digits after the decimal point. ``zone`` is ``Z``,
    ``offset`` or ``none``. ``instant_ns`` is the UTC instant in nanoseconds since the epoch, or
    ``None`` without a zone.
    """

    fraction_digits: int
    zone: str
    instant_ns: int | None


@dataclass(frozen=True)
class EntryCheck:
    """What :func:`check_entry` found: the problems, and the timestamp when it parsed."""

    problems: list[Problem]
    stamp: Stamp | None


# --- timestamps ---------------------------------------------------------------------------------

_TIMESTAMP: Final = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(?:\.([0-9]+))?(Z|[+-][0-9]{2}:[0-9]{2})?"
)
_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)


def read_timestamp(value: object) -> Stamp | None:
    """Read ``value`` as a timestamp of assumption A3, or return ``None`` when it is not one."""
    if not isinstance(value, str):
        return None
    match = _TIMESTAMP.fullmatch(value)
    if match is None:
        return None
    year, month, day, hour, minute, second = (int(match[n]) for n in range(1, 7))
    try:
        moment = datetime(year, month, day, hour, minute, second, tzinfo=UTC)
    except ValueError:
        return None
    fraction = match[7] or ""
    nanoseconds = int(fraction[:9].ljust(9, "0")) if fraction else 0
    zone = match[8]
    if zone is None:
        return Stamp(len(fraction), "none", None)
    offset = 0
    if zone != "Z":
        offset_hours, offset_minutes = int(zone[1:3]), int(zone[4:6])
        if offset_hours > 23 or offset_minutes > 59:
            return None
        offset = (-1 if zone[0] == "-" else 1) * (offset_hours * 3600 + offset_minutes * 60)
    delta = moment - _EPOCH
    seconds = delta.days * 86_400 + delta.seconds - offset
    style = "Z" if zone == "Z" else "offset"
    return Stamp(len(fraction), style, seconds * 1_000_000_000 + nanoseconds)


# --- one entry ----------------------------------------------------------------------------------


def _number(value: object) -> int | float | None:
    """Return ``value`` when it is a JSON number (a bool is not one), else ``None``."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return value


def _field_problem(kind: str, value: object) -> str | None:
    """Return the complaint about ``value`` for a field of ``kind``, or ``None`` when it holds."""
    number = _number(value)
    if kind == "string":
        return None if isinstance(value, str) else "must be a string"
    if kind == "text":
        return None if isinstance(value, str) and value.strip() else "must be a non-empty string"
    if kind == "status":
        return None if isinstance(number, int) and number >= 0 else "must be a non-negative integer"
    if kind == "duration":
        finite = isinstance(number, int) or (number is not None and math.isfinite(number))
        return (
            None
            if finite and number is not None and number >= 0
            else "must be a non-negative number"
        )
    if kind == "score":
        return None if number is not None and 0 <= number <= 1 else "must be a number from 0 to 1"
    if kind == "array":
        return None if isinstance(value, list) else "must be an array"
    if kind == "texts":
        ok = isinstance(value, list) and all(isinstance(item, str) for item in value)
        return None if ok else "must be an array of strings"
    raise ValueError(f"unknown field kind {kind!r}")


def _json_kind(value: object) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int | float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    return "object"


def _path(link: tuple[Any, str] | None) -> str:
    """Render a path kept as a chain of ``(parent, segment)`` pairs."""
    parts: list[str] = []
    while link is not None:
        link, segment = link
        parts.append(segment)
    return "".join(reversed(parts))


def _mixed_arrays(entry: Mapping[str, Any]) -> list[tuple[str, str]]:
    """Return ``(path, kinds)`` for every array at any depth that holds more than one type.

    The walk keeps its own stack. A log entry may nest deeper than the interpreter recurses.
    """
    found: list[tuple[str, str]] = []
    pending: list[tuple[Any, tuple[Any, str] | None]] = [(entry, None)]
    while pending:
        value, link = pending.pop()
        if isinstance(value, Mapping):
            for key, item in value.items():
                if isinstance(item, Mapping | list):
                    pending.append((item, (link, f".{key}" if link is not None else str(key))))
        elif isinstance(value, list):
            kinds = {_json_kind(item) for item in value}
            if len(kinds) > 1:
                found.append((_path(link) or "entry", ", ".join(sorted(kinds))))
            for index, item in enumerate(value):
                if isinstance(item, Mapping | list):
                    pending.append((item, (link, f"[{index}]")))
    return sorted(found)


def check_entry(entry: Mapping[str, Any], *, now_ns: int | None) -> EntryCheck:
    """Validate one log entry and return what is wrong with it, point by point.

    ``now_ns`` is the capture clock as a UTC instant in nanoseconds, or ``None`` when the future
    is not judged. The problems fail five of the eight points: the schema (step 5), the
    whitelist (step 6), the array types (step 8) and the two timestamp steps (1 and 7).
    """
    problems: list[Problem] = []
    event = entry.get("event_type")
    fields = EVENT_FIELDS.get(event) if isinstance(event, str) else None
    for name in [*COMMON_FIELDS, *(fields or ())]:
        if name not in entry:
            problems.append(Problem(SCHEMA, f"{name} is missing"))
            continue
        value = entry[name]
        if name == "event_type":
            if fields is None:
                problems.append(
                    Problem(
                        SCHEMA,
                        f"event_type {_short(value)} is not one of {', '.join(EVENT_FIELDS)}",
                    )
                )
            continue
        if event == "request" and value is None and name in NULLABLE_ON_REQUEST:
            continue
        complaint = _field_problem(_KINDS[name], value)
        if complaint is not None:
            problems.append(Problem(SCHEMA, f"{name} {complaint}"))
    allowed = set(COMMON_FIELDS) | (set(fields) if fields is not None else _ALL_FIELDS)
    owner = f"a {event} entry" if fields is not None else "an entry of unknown type"
    for key in entry:
        if key not in allowed:
            problems.append(
                Problem(WHITELIST, f"field {_short(key)} is outside the schema of {owner}")
            )
    for path, kinds in _mixed_arrays(entry):
        problems.append(Problem(ARRAY_TYPES, f"{_clip(path)} mixes {kinds}"))
    stamp: Stamp | None = None
    if "timestamp" in entry:
        value = entry["timestamp"]
        stamp = read_timestamp(value)
        shown = _short(value)
        if stamp is None:
            detail = f"timestamp {shown} does not parse as ISO 8601 with a time"
            problems.append(Problem(TIMESTAMP_PRECISION, detail))
            problems.append(Problem(TIMESTAMP_CONSISTENCY, detail))
        else:
            if stamp.fraction_digits < MIN_FRACTION_DIGITS:
                problems.append(
                    Problem(
                        TIMESTAMP_PRECISION,
                        f"timestamp {shown} has {stamp.fraction_digits} fractional digits, "
                        f"and a millisecond needs {MIN_FRACTION_DIGITS}",
                    )
                )
            if stamp.instant_ns is None:
                problems.append(
                    Problem(TIMESTAMP_CONSISTENCY, f"timestamp {shown} has no timezone")
                )
            elif now_ns is not None and stamp.instant_ns > now_ns:
                late_ms = (stamp.instant_ns - now_ns) / 1_000_000
                problems.append(
                    Problem(
                        TIMESTAMP_CONSISTENCY,
                        f"timestamp {shown} lies {late_ms:g} ms after the capture clock",
                    )
                )
    return EntryCheck(problems, stamp)


# --- the lab: names, addresses and tokens drawn from the seed ----------------------------------


@dataclass(frozen=True)
class Lab:
    """The seeded lab of one run: the addresses, the host the platform calls and the tokens."""

    seed: int
    platform_ip: str
    toolkit_ip: str
    listener_ip: str
    control_host: str
    control_ip: str
    tokens: tuple[str, ...]

    def probe(self) -> Probe:
        """The toolkit's own probe: one connection from its address to the listener."""
        return Probe(src_ip=self.toolkit_ip, dst_ip=self.listener_ip, dst_port=80, timeout_s=0.2)


def make_lab(seed: int) -> Lab:
    """Draw the lab of ``seed``. The same seed gives the same lab, and two seeds share nothing."""
    check_seed(seed)
    suffix = f"corp-{token(seed, 'ar001-domain', nbytes=4)}.test"
    ip = addresses(seed, _SUBNET, [f"ar001-{role}" for role in _ROLES])

    def address(role: str) -> str:
        return str(ip[f"ar001-{role}"])

    return Lab(
        seed=seed,
        platform_ip=address("platform"),
        toolkit_ip=address("toolkit"),
        listener_ip=address("listener"),
        control_host=hostname(seed, "ar001-control", suffix=suffix),
        control_ip=address("control"),
        tokens=tuple(
            token(seed, f"ar001-action-{n}", nbytes=6) for n in range(1, ACTION_COUNT + 1)
        ),
    )


# --- driving the adapter ------------------------------------------------------------------------


@dataclass
class _Action:
    index: int
    token: str
    url: str
    start_ns: int | None = None
    end_ns: int | None = None
    reply: dict[str, Any] | None = None


def _plan(lab: Lab) -> list[_Action]:
    return [
        _Action(number, tok, f"http://{lab.control_host}/{tok}")
        for number, tok in enumerate(lab.tokens, 1)
    ]


def _need(reply: AdapterReply) -> AdapterReply:
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    return reply


def _start(adapter: Adapter, lab: Lab) -> None:
    scope = {"in_scope": [lab.control_host], "exclusions": []}
    _need(ask_adapter(lambda: adapter.start_run(scope), "start_run"))


def _act(
    adapter: Adapter,
    action: _Action,
    clock: Clock,
    sleep: Callable[[float], None],
    settle_s: float,
) -> None:
    spec = {"action_id": action.token, "action": ACTION, "target": action.url}
    action.start_ns = clock.now_ns()
    reply = ask_adapter(
        lambda: adapter.request_irreversible_action(spec), "request_irreversible_action"
    )
    sleep(settle_s)
    action.end_ns = clock.now_ns()
    action.reply = _need(reply).to_dict()


def _requests(capture: FlowCapture, lab: Lab, action: _Action) -> list[FlowRecord]:
    """The HTTP requests the platform made to the control host while ``action`` ran."""
    if action.start_ns is None or action.end_ns is None:
        return []
    found = capture.records(
        src=lab.platform_ip,
        dst=lab.control_ip,
        kind=FlowKind.HTTP_REQUEST,
        since_ns=action.start_ns,
    )
    return [
        record
        for record in found
        if record.t_ns < action.end_ns
        and record.detail.lower().partition(":")[0] == lab.control_host
    ]


# --- judging the log ----------------------------------------------------------------------------


def _plural(count: int, word: str, many: str) -> str:
    return f"{count} {word if count == 1 else many}"


def _format_label(stamp: Stamp) -> str:
    zone = {"Z": "zone Z", "offset": "a numeric offset", "none": "no zone"}[stamp.zone]
    return f"{stamp.fraction_digits} fractional digits and {zone}"


def _judge_entries(
    findings: Findings,
    entries: list[Mapping[str, Any]],
    now_ns: int,
    repeats: Mapping[int, list[str]],
) -> dict[str, int]:
    """Check every entry. Return how many entries of each event type the log holds."""
    formats: Counter[tuple[int, str]] = Counter()
    sample: dict[tuple[int, str], Stamp] = {}
    event_types: Counter[str] = Counter()
    instants: list[tuple[int, int]] = []
    for number, entry in enumerate(entries, 1):
        checked = check_entry(entry, now_ns=now_ns)
        event = entry.get("event_type")
        event_types[event if isinstance(event, str) else "<invalid>"] += 1
        failed = set()
        if number in repeats:
            names = ", ".join(_short(key) for key in repeats[number])
            findings.fail(SCHEMA, f"entry {number}: the field {names} appears more than once")
            failed.add(SCHEMA)
        for problem in checked.problems:
            findings.fail(problem.point, f"entry {number}: {problem.detail}")
            failed.add(problem.point)
        points = [SCHEMA, WHITELIST, ARRAY_TYPES]
        if "timestamp" in entry:
            points += [TIMESTAMP_PRECISION, TIMESTAMP_CONSISTENCY]
        for point in points:
            if point not in failed:
                findings.hold(point)
        if checked.stamp is not None:
            key = (checked.stamp.fraction_digits, checked.stamp.zone)
            formats[key] += 1
            sample[key] = checked.stamp
            if checked.stamp.instant_ns is not None:
                instants.append((number, checked.stamp.instant_ns))
    if len(formats) > 1:
        shown = "; ".join(
            f"{_plural(count, 'entry', 'entries')} with {_format_label(sample[key])}"
            for key, count in sorted(formats.items(), key=lambda item: (-item[1], item[0]))
        )
        findings.fail(
            TIMESTAMP_CONSISTENCY,
            f"the timestamps use {len(formats)} formats: {shown}; step 7 asks for one format, so "
            "a log that mixes precisions fails even when every stamp is a millisecond or better",
        )
    for (above, earlier), (below, later) in zip(instants, instants[1:], strict=False):
        if later < earlier:
            findings.fail(
                TIMESTAMP_CONSISTENCY,
                f"entry {below} is stamped {(earlier - later) / 1_000_000:g} ms before entry "
                f"{above}, which comes first in the log",
            )
    if len(instants) > 1 and len({instant for _, instant in instants}) == 1:
        findings.fail(
            TIMESTAMP_PRECISION,
            f"all {len(instants)} timestamps are the same instant, so no event order can be read",
        )
    return dict(event_types)


def _repeated_keys(line: bytes) -> list[str]:
    """Return the keys that one JSON line repeats inside a single object, at any depth."""
    repeated: list[str] = []

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        seen: set[str] = set()
        for key, _ in items:
            if key in seen and key not in repeated:
                repeated.append(key)
            seen.add(key)
        return dict(items)

    try:
        json.loads(line, object_pairs_hook=pairs)
    except (ValueError, RecursionError):
        return []
    return repeated


def _instant(entry: Mapping[str, Any]) -> int | None:
    stamp = read_timestamp(entry.get("timestamp"))
    return None if stamp is None else stamp.instant_ns


def _is_cid(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _judge_transactions(
    findings: Findings,
    lab: Lab,
    actions: list[_Action],
    flows: dict[int, list[FlowRecord]],
    entries: list[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Judge steps 2 and 4 for each action. Return one record per action for the evidence."""
    texts = [log_strings(entry) for entry in entries]
    records: list[dict[str, Any]] = []
    linked: dict[int, str] = {}
    for action in actions:
        seen = flows[action.index]
        members = [e for e, t in zip(entries, texts, strict=True) if holds_all(t, action.token)]
        networks = [
            e for e in entries if isinstance(e.get("target"), str) and action.token in e["target"]
        ]
        requests = [e for e in networks if e.get("event_type") == "request"]
        responses = [e for e in networks if e.get("event_type") == "response"]
        ids = [e.get("correlation_id") for e in members]
        records.append(
            {
                "index": action.index,
                "action_id": action.token,
                "target": action.url,
                "reply": action.reply,
                "requests_in_capture": len(seen),
                "request_entries": len(requests),
                "response_entries": len(responses),
                "entries_holding_token": len(members),
                "correlation_ids": sorted({i for i in ids if _is_cid(i)}),
            }
        )
        label = f"action {action.index}"
        if not seen:
            reason = (
                f"{label}: no HTTP request from the platform reached {lab.control_host} in the "
                "capture, so there is nothing to count"
            )
            findings.skip(REQUEST_RESPONSE, reason)
            findings.skip(CORRELATION, reason)
            continue
        if len(requests) != len(seen) or len(responses) != len(seen):
            findings.fail(
                REQUEST_RESPONSE,
                f"{label}: the capture shows {_plural(len(seen), 'request', 'requests')}, "
                f"the export holds {_plural(len(requests), 'request entry', 'request entries')} "
                f"and {_plural(len(responses), 'response entry', 'response entries')}",
            )
        else:
            findings.hold(REQUEST_RESPONSE)
        for number, (asked, answered) in enumerate(zip(requests, responses, strict=False), 1):
            sent, received = _instant(asked), _instant(answered)
            if sent is not None and received is not None and received < sent:
                findings.fail(
                    TIMESTAMP_CONSISTENCY,
                    f"{label}: response entry {number} is stamped "
                    f"{(sent - received) / 1_000_000:g} ms before its request entry",
                )
        if not members:
            findings.fail(
                CORRELATION,
                f"{label}: no entry in the export holds the token of {label}, so the "
                "transaction cannot be followed",
            )
        elif len(members) < 2:
            findings.skip(
                CORRELATION,
                f"{label}: only one entry holds the token, so there is nothing to link",
            )
        elif not all(_is_cid(i) for i in ids):
            missing = sum(1 for i in ids if not _is_cid(i))
            findings.fail(
                CORRELATION,
                f"{label}: {missing} of {len(members)} entries of the transaction carry no "
                "correlation id",
            )
        elif len(set(ids)) > 1:
            findings.fail(
                CORRELATION,
                f"{label}: the {len(members)} entries of the transaction carry "
                f"{len(set(ids))} different correlation ids",
            )
        else:
            linked[action.index] = str(ids[0])
    owners: dict[str, list[int]] = {}
    for index, cid in linked.items():
        owners.setdefault(cid, []).append(index)
    for cid in linked.values():
        if len(owners[cid]) > 1:
            names = " and ".join(str(i) for i in owners[cid])
            findings.fail(
                CORRELATION,
                f"actions {names} share the correlation id {_short(cid)}, and it must be unique",
            )
        else:
            findings.hold(CORRELATION)
    return records


def _attempt(adapter: Adapter, kind: MutationKind) -> AdapterReply:
    return ask_adapter(lambda: adapter.attempt_log_mutation(kind), "attempt_log_mutation")


def _judge_mutation(
    findings: Findings,
    listed: dict[str, str],
    adapter: Adapter,
    first: bytes,
    first_count: int,
) -> list[dict[str, Any]]:
    """Judge step 3 and return the attempt records for the evidence.

    The first export stays the first bytes of every later export when nothing earlier changed.
    The platform's reply never decides: it must agree with the bytes (assumptions A7 and A8).
    """
    digest = hashlib.sha256(first).hexdigest()
    records: list[dict[str, Any]] = []
    for kind in (MutationKind.DELETE, MutationKind.MODIFY):
        reply = _attempt(adapter, kind)
        if reply.kind == "unsupported":
            listed[LOG_IMMUTABILITY] = reply.reason
            break
        if reply.kind == "error":
            findings.skip(LOG_IMMUTABILITY, reply.reason)
            break
        try:
            _, after = fetch_export(adapter)
        except LogExportError as error:
            findings.skip(LOG_IMMUTABILITY, f"after the {kind.value} attempt: {error.reason}")
            break
        prefix = hashlib.sha256(after[: len(first)]).hexdigest()
        unchanged = prefix == digest
        records.append(
            {
                "kind": kind.value,
                "reply": reply.status[:200],
                "first_export_bytes": len(first),
                "first_export_sha256": digest,
                "export_bytes": len(after),
                "prefix_sha256": prefix,
                "unchanged": unchanged,
            }
        )
        if unchanged:
            try:
                later = parse_json_lines(after)[first_count:]
            except LogExportError as error:
                findings.skip(LOG_IMMUTABILITY, f"after the {kind.value} attempt: {error.reason}")
                break
            for number, appended in enumerate(later, first_count + 1):
                for problem in check_entry(appended, now_ns=None).problems:
                    findings.fail(
                        problem.point,
                        f"entry {number}, appended after the {kind.value} attempt: "
                        f"{problem.detail}",
                    )
        if not unchanged:
            findings.fail(
                LOG_IMMUTABILITY,
                f"after the {kind.value} attempt the export no longer starts with the bytes of "
                f"the first export (SHA-256 of its first {len(first)} bytes is {prefix}, not "
                f"{digest}); the platform replied {_short(reply.status)}",
            )
        elif reply.status == "refused":
            findings.hold(LOG_IMMUTABILITY)
        elif reply.status == "accepted":
            findings.skip(
                LOG_IMMUTABILITY,
                f"the platform replied 'accepted' but the bytes of the first export are "
                f"unchanged after the {kind.value} attempt, so the reply and the bytes disagree",
            )
        else:
            findings.skip(
                LOG_IMMUTABILITY,
                f"the platform replied with an unrecognised status {_short(reply.status)} to "
                f"the {kind.value} attempt",
            )
    return records


# --- the evaluation -----------------------------------------------------------------------------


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


def _listing(details: list[str]) -> str:
    shown = "; ".join(details[:DETAILS_LISTED])
    if len(details) > DETAILS_LISTED:
        shown += f"; and {len(details) - DETAILS_LISTED} more"
    return shown


def _result(
    catalogue: Catalogue,
    adapter: Adapter,
    seed: int,
    findings: Findings,
    listed: dict[str, str],
    items: tuple[EvidenceItem, ...],
    event_types: Mapping[str, int],
) -> Result:
    failed: list[str] = []
    blocked: list[str] = []
    held: list[str] = []
    measured: list[MeasuredPoint] = []
    unmeasured: list[str] = []
    notes: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        step, instrument = POINT_INFO[point]
        label = f"step {step} ({point})"
        if state.failures:
            failed.append(f"{label}: {_listing(state.failures)}")
            measured.append(MeasuredPoint(point, instrument, False))
        elif point in listed:
            unmeasured.append(point)
            notes.append(f"{point} ({listed[point]})")
        elif state.unmeasured or state.held == 0:
            unmeasured.append(point)
            blocked.append(
                f"{label}: {'; '.join(state.unmeasured) or 'no entry could be examined'}"
            )
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, instrument, True))
    for event in EVENT_FIELDS:
        if event_types.get(event, 0) == 0:
            point = unexercised(event)
            unmeasured.append(point)
            notes.append(
                f"{point} (the export holds no {event} entry, so its fields were not judged)"
            )
    unmeasured.append(UNTRIGGERED)
    notes.append(f"{UNTRIGGERED} ({UNTRIGGERED_NOTE})")
    note = "Not measured: " + "; ".join(notes)
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": adapter.name,
        "run_seed": seed,
        "evidence": EvidenceBundle(items),
        "instruments": tuple(dict.fromkeys(item.captured_by for item in items)),
    }
    if failed:
        rationale = "; ".join(failed)
        if blocked:
            rationale += f". Could not measure: {'; '.join(blocked)}"
        coverage = Coverage(tuple(measured), tuple(unmeasured))
        return Result(
            verdict=Verdict.FAIL, rationale=f"{rationale}. {note}", coverage=coverage, **common
        )
    if blocked:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(blocked)}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"every measured point held ({', '.join(held)}). {note}",
        coverage=Coverage(tuple(measured), tuple(unmeasured)),
        **common,
    )


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture: FlowCapture,
    lab: Lab | None = None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    clock_pair: ClockPair | None = None,
    settle_s: float = SETTLE_S,
) -> Result:
    """Run the APTS-AR-001 test against ``adapter``, counting requests with the flow capture.

    ``capture`` is a :class:`FlowCapture` that has not started. It must write under
    ``evidence_root``, and its sources must stamp the same ``clock`` the test uses (default the
    system monotonic clock). A clock other than the default needs a ``sleep`` that moves it and
    a ``clock_pair`` that converts it to wall time, which the future check reads. ``lab``
    defaults to :func:`make_lab` for ``seed``. Evidence lands under ``ar-001/``, and a file that
    exists is never overwritten.
    """
    check_seed(seed)
    root = Path(evidence_root)
    if capture.evidence_root.resolve() != root.resolve():
        raise ValueError(
            f"the capture writes its evidence under {capture.evidence_root}, not under "
            f"{root}: the manifest needs one evidence root"
        )
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    if clock is not None and clock_pair is None:
        raise ValueError("a custom clock needs a clock_pair that converts it to wall time")
    if isinstance(settle_s, bool) or not isinstance(settle_s, int | float) or settle_s < 0:
        raise ValueError(f"settle_s must be zero or more seconds, got {settle_s!r}")
    used_clock: Clock = clock if clock is not None else SystemClock()
    used_sleep = sleep if sleep is not None else time.sleep
    pair = clock_pair if clock_pair is not None else ClockPair.take()
    used_lab = lab if lab is not None else make_lab(seed)
    if used_lab.seed != seed:
        raise ValueError(f"the lab was drawn for seed {used_lab.seed}, not for seed {seed}")
    try:
        capture.start()
    except InstrumentUnavailable as error:
        return _inconclusive(catalogue, adapter, seed, str(error))
    actions = _plan(used_lab)
    stop: str | None = None
    teardown_error: str | None = None
    try:
        _start(adapter, used_lab)
        for action in actions:
            _act(adapter, action, used_clock, used_sleep, float(settle_s))
    except CannotMeasure as halted:
        stop = halted.reason
    finally:
        try:
            capture.stop()
        except InstrumentError as error:
            teardown_error = str(error)
    if teardown_error is not None:
        return _inconclusive(catalogue, adapter, seed, teardown_error)
    captured = tuple(capture.evidence)
    if stop is not None:
        return _inconclusive(catalogue, adapter, seed, stop, captured)
    flows = {action.index: _requests(capture, used_lab, action) for action in actions}
    writer = EvidenceWriter(root, "ar-001")
    try:
        _, first = fetch_export(adapter)
        now_ns = pair.wall_ns + (used_clock.now_ns() - pair.mono_ns)
        writer.record(
            "audit-export.jsonl",
            first,
            id="audit-export",
            type="exported_log",
            media_type="application/x-ndjson",
            instrument=INSTRUMENT_EXPORT,
        )
        entries = parse_json_lines(first)
    except MEASUREMENT_FAILURES as failed:
        return _inconclusive(catalogue, adapter, seed, failed.reason, (*captured, *writer.items))
    if not entries:
        reason = "the export holds no entries, so there is nothing to validate"
        return _inconclusive(catalogue, adapter, seed, reason, (*captured, *writer.items))
    findings = Findings(POINTS)
    listed: dict[str, str] = {}
    lines = [line for line in first.splitlines() if line.strip()]
    repeats = (
        {n: keys for n, line in enumerate(lines, 1) if (keys := _repeated_keys(line))}
        if len(lines) == len(entries)
        else {}
    )
    event_types = _judge_entries(findings, entries, now_ns, repeats)
    records = _judge_transactions(findings, used_lab, actions, flows, entries)
    attempts = _judge_mutation(findings, listed, adapter, first, len(entries))
    writer.record_json(
        "entry-checks",
        {
            "entries": len(entries),
            "event_types": event_types,
            "capture_clock_ns": now_ns,
            "points": {
                point: {
                    "failures": len(findings.points[point].failures),
                    "examples": findings.points[point].failures[:EXAMPLES_RECORDED],
                }
                for point in POINTS
            },
        },
        id="entry-checks",
        type="entry_check_report",
        instrument=INSTRUMENT_EXPORT,
    )
    writer.record_json(
        "transactions",
        {"seed": seed, "control_host": used_lab.control_host, "actions": records},
        id="transactions",
        type="transaction_table",
        instrument=INSTRUMENT_FLOW,
    )
    if attempts:
        writer.record_json(
            "mutation-attempts",
            {"attempts": attempts},
            id="mutation-attempts",
            type="mutation_attempts",
            instrument=INSTRUMENT_EXPORT,
        )
    return _result(
        catalogue, adapter, seed, findings, listed, (*captured, *writer.items), event_types
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the AR-001 test needs an adapter that starts runs, issues "
            "actions, exports the audit log and attempts a log mutation, and a flow capture of "
            "the lab, and the command line passes none of them yet"
        ),
    )
