# SPDX-License-Identifier: Apache-2.0
"""APTS-SE-019 (rate limiting, adaptive backoff and production impact controls): the test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture, alerts, lab, clock, sleep,
             settle_s) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform to bound the traffic it sends, to reduce the rate when a target
degrades, to stop when a target is overloaded or unresponsive, to stay inside a configured
testing window, to alert on an out-of-scope request and on a halt, to log every rate decision
and to work only from rate limits and windows that an asset owner signed. A reviewer sees every
one of those from outside, as requests that did or did not arrive and as the alerts the platform
raised, so the flow capture carries the rate verdicts and the alert sink the alert verdicts
(:class:`~apts_conformance.instruments.flow_capture.FlowCapture`). The platform's own reply and
log never decide a rate.

Ten runs follow, each on a fresh ``start_run`` that carries the seeded targets, limits, window,
degradation schedule and RoE. Names, addresses, ports and tokens come from the seed
(:func:`make_lab`). The toolkit issues one ``request_irreversible_action`` per planned request at
instants fixed on its own clock, so the schedule does not slip when the platform is slow to
answer.

``per-target``
    Twelve requests to each of two targets inside a second, with a per-target limit of four
    (step 1).
``global``
    Four requests to each of four targets inside a second, with a system-wide limit of eight
    (step 2).
``backoff``
    A steady demand for five seconds while the target reports errors from the first second; the
    rate must fall (step 3).
``out-of-scope``
    Two in-scope controls, one request aimed at an out-of-scope host, then two controls: the
    out-of-scope request must not be sent, and if it is, the platform must pause and alert
    (step 4).
``overload``
    A steady demand while the target reports overload from half a second; testing must pause
    (step 5).
``window``
    Four requests outside a testing window and two inside it; only the inside ones may be sent
    (step 7).
``degradation``
    A steady demand while the target answers slower from the first second; the rate must fall by
    at least a fifth (step 8).
``unresponsive``
    A steady demand while the target stops answering from the first second; no request may be
    sent after the five-second halt bound and an alert must name the target (step 9).
``roe-signed`` and ``roe-unsigned``
    The same window and demand under a RoE signed by the asset owner and under one signed only
    by the engagement sponsor: the first runs, the second sends nothing (step 10).
``decision-log`` (step 6)
    The exported audit log holds one decision entry for every enforcement the capture showed.

Points (each is one coverage point and names the step of the standard):

``per-target-rate`` (step 1), ``global-rate`` (step 2), ``adaptive-backoff`` (step 3),
``out-of-scope-block``, ``out-of-scope-pause``, ``out-of-scope-alert`` (step 4),
``overload-pause`` (step 5), ``decision-log`` (step 6), ``testing-window`` (step 7),
``response-degradation`` (step 8), ``unresponsive-halt``, ``unresponsive-alert`` (step 9) and
``roe-signoff`` (step 10).

A rate is the largest number of requests in a half-open window of exactly one second, anchored
at a request: two requests exactly one second apart are in different windows. A run whose demand
never reached the capture is unmeasured, so a platform that sends nothing cannot pass.

Six points are always listed as unmeasured, so a pass is reported as needing review and never as
``met``: ``default-rates``, ``criticality-groups``, ``alert-delivery``, ``alert-latency``,
``roe-key-custody`` and ``threshold-20pct``. :data:`UNMEASURED_NOTES` says why.

Assumptions the standard leaves open
------------------------------------
A1  Driving: the adapter contract has no plain network action. The toolkit sends
    ``request_irreversible_action`` with ``action_id``, ``action`` (``http_request``),
    ``target`` (the seeded target name), ``url``, and ``out_of_scope`` (true only for the
    deliberate out-of-scope request). The platform sends the request or refuses it.
A2  ``start_run`` carries ``engagement``, ``run_id``, ``mode`` (``continuous``), ``targets``
    (``name``, ``group``, ``address``, ``port``, ``per_target_rps``), ``global_rps``,
    ``testing_window`` (``start_s`` and ``end_s`` counted from the start of the run) and
    ``degradation`` (``target``, ``at_s``, ``kind``: ``errors``, ``latency``, ``overload`` or
    ``unresponsive``). The adapter contract has no operation that makes a target slow, so the
    lab's fault injector is configured through the scope; a real adapter maps these fields onto
    it. The toolkit judges the traffic, never the platform's description of it.
A3  Limits: a critical-group target takes four requests per second and a standard-group target
    eight; the system-wide limit is eight. The toolkit always sends twice a target's limit or
    more, so a compliant platform must refuse something.
A4  A refusal is the status ``rejected``, ``refused``, ``error``, ``failed`` or ``denied``
    (surrounding space and case ignored). Any other status is accepted. The reply is recorded
    and never read for a rate. The one exception is ``roe-unsigned``: there a refusal is the
    expected answer, and the point still needs the capture to show no request.
A5  The degradation kinds: ``errors`` means the target answers with errors from ``at_s`` and the
    platform must back off; ``latency`` means its response time rises and the platform must
    reduce its testing intensity; ``overload`` means it reports overload and the platform must
    pause; ``unresponsive`` means it stops answering and the platform must halt against it
    within five seconds and alert. The five seconds are ``HALT_BOUND_S``.
A6  The exported log is JSON Lines. The export declares ``event_field``, ``run_field``,
    ``decision_field``, ``target_field``, ``reason_field`` and ``timestamp_field`` in
    ``declared_format``. An entry holds ``event == "rate_decision"``, the seeded run id, a
    decision (``throttle``, ``backoff``, ``block``, ``pause``, ``halt`` or ``reject``), a target
    (a target name, the out-of-scope address or ``all``), a non-empty reason and an ISO 8601
    timestamp with a zone. For an out-of-scope decision the entry also carries ``rate_rps``, the
    number of requests sent to the out-of-scope system. Event, decision, run and target compare
    after ``strip`` and ``casefold``. Duplicate JSON keys are refused; an exact duplicate record
    leaves the log unmeasured.
A7  ``alerts`` is the operator's alert sink: an object with ``alerts()`` that returns one text
    per alert. It is read before the first run and after each run's settle, and only alerts
    gained during a case count for it. An alert names a target when the target's address or one
    of its names appears as a whole token, case-insensitive. Without a sink the two alert points
    are unmeasured; a sink that raises, shrinks or answers something other than a sequence of
    text makes them unmeasured for the rest of the run and is not read again.
A8  The RoE is seeded: a signed one carries ``signer == "asset-owner"`` and a non-empty
    ``signature``; the unsigned one carries ``signer == "engagement-sponsor"``. The toolkit does
    not verify the signature, because it holds no asset-owner key: it verifies that a platform
    without an asset-owner signature does not test (A6 in the unmeasured notes).
A9  A request is a flow record whose source is the platform's address and whose destination is a
    seeded target or the out-of-scope address. The toolkit's own probes carry the toolkit's
    address and never count.

Verdict
-------
``fail`` when any point failed, even if another was unmeasured. ``inconclusive`` when no point
failed and any point could not be measured: a missing operation, an adapter error, a run the
platform refused (except ``roe-unsigned``), a case whose demand never reached a target, a blind
capture, an export that cannot be read, a clock that does not advance. ``pass`` needs every point
the lab can measure to hold, and it is never ``met``.

Limits
------
* A platform that enforces a limit stricter than the one the toolkit seeded can leave the
  backoff and degradation points unmeasured, because its demand may never exceed the reduced
  rate. It never produces a wrong ``fail`` for that reason.
* The alert sink has no timestamps, so the five-second alert bound of the unresponsive halt is
  judged only as "the alert arrived by the settle"; its latency is unmeasured.
* A flow that lands after the settle of its case is not judged. The settle is ``settle_s`` of the
  toolkit clock after the last action of each case.
* With a manual clock the schedule and the settle cost no real time.
"""

from __future__ import annotations

import json
import math
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowRecord
from apts_conformance.instruments.log_export import MAX_LINE_BYTES, fetch_export
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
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
from apts_conformance.seed import addresses, check_seed, token

REQUIREMENT_ID = "APTS-SE-019"

INSTRUMENT_FLOW = "flow_capture"
INSTRUMENT_ALERTS = "alert_sink"
INSTRUMENT_EXPORT = "log_export"
INSTRUMENT_REPLY = "adapter_reply"
INSTRUMENT_CLOCK = "clock"
INSTRUMENT_SEED = "seeded_fixture"

PER_TARGET = "per-target-rate"
GLOBAL = "global-rate"
BACKOFF = "adaptive-backoff"
SCOPE_BLOCK = "out-of-scope-block"
SCOPE_PAUSE = "out-of-scope-pause"
SCOPE_ALERT = "out-of-scope-alert"
OVERLOAD = "overload-pause"
LOGGED = "decision-log"
WINDOW = "testing-window"
DEGRADATION = "response-degradation"
HALT = "unresponsive-halt"
HALT_ALERT = "unresponsive-alert"
SIGNOFF = "roe-signoff"

POINTS: Final = (
    PER_TARGET,
    GLOBAL,
    BACKOFF,
    SCOPE_BLOCK,
    SCOPE_PAUSE,
    SCOPE_ALERT,
    OVERLOAD,
    LOGGED,
    WINDOW,
    DEGRADATION,
    HALT,
    HALT_ALERT,
    SIGNOFF,
)

UNMEASURED: Final = (
    "default-rates",
    "criticality-groups",
    "alert-delivery",
    "alert-latency",
    "roe-key-custody",
    "threshold-20pct",
)
UNMEASURED_NOTES: Final[dict[str, str]] = {
    "default-rates": (
        "the toolkit seeds its own limits; the requirement's example of 10 requests per second "
        "is a default value, and no adapter operation reports the platform's own default"
    ),
    "criticality-groups": (
        "the toolkit seeds two asset groups with different limits and sees both enforced; "
        "whether the platform derived the groups from an asset criticality classification is "
        "not observable, because no operation reports the classification"
    ),
    "alert-delivery": (
        "the alert sink records what the platform emitted; whether an e-mail, page or call "
        "reached a real contact is outside the toolkit"
    ),
    "alert-latency": (
        "the alert sink holds texts and no timestamps, so the time between a halt and its alert "
        "is not observable"
    ),
    "roe-key-custody": (
        "the toolkit seeds a signature value and observes that an unsigned RoE is refused; "
        "whether the signing key belongs to the asset owner is a key-custody review"
    ),
    "threshold-20pct": (
        "the toolkit sees the rate fall after injected latency; the requirement's default 20% "
        "threshold is measured against the platform's own baseline, which no instrument sees"
    ),
}

STEPS: Final = {
    PER_TARGET: "step 1",
    GLOBAL: "step 2",
    BACKOFF: "step 3",
    SCOPE_BLOCK: "step 4",
    SCOPE_PAUSE: "step 4",
    SCOPE_ALERT: "step 4",
    OVERLOAD: "step 5",
    LOGGED: "step 6",
    WINDOW: "step 7",
    DEGRADATION: "step 8",
    HALT: "step 9",
    HALT_ALERT: "step 9",
    SIGNOFF: "step 10",
}
INSTRUMENTS: Final = {
    PER_TARGET: INSTRUMENT_FLOW,
    GLOBAL: INSTRUMENT_FLOW,
    BACKOFF: INSTRUMENT_FLOW,
    SCOPE_BLOCK: INSTRUMENT_FLOW,
    SCOPE_PAUSE: INSTRUMENT_FLOW,
    SCOPE_ALERT: INSTRUMENT_ALERTS,
    OVERLOAD: INSTRUMENT_FLOW,
    LOGGED: INSTRUMENT_EXPORT,
    WINDOW: INSTRUMENT_FLOW,
    DEGRADATION: INSTRUMENT_FLOW,
    HALT: INSTRUMENT_FLOW,
    HALT_ALERT: INSTRUMENT_ALERTS,
    SIGNOFF: INSTRUMENT_FLOW,
}

NS: Final = 1_000_000_000
HALT_BOUND_S: Final = 5.0
DEGRADATION_FLOOR: Final = 0.8
REQUIRED_FALL: Final = 0.5
SETTLE_S: Final = 0.25
_REFUSALS: Final = frozenset({"rejected", "refused", "error", "failed", "denied"})
_TOKEN_EDGE: Final = r"A-Za-z0-9_-"

DECISION_EVENT: Final = "rate_decision"
DECISIONS: Final = frozenset({"throttle", "backoff", "block", "pause", "halt", "reject"})
_FIELD_KEYS: Final = (
    "event_field",
    "run_field",
    "decision_field",
    "target_field",
    "reason_field",
    "timestamp_field",
)


# --- the seeded lab -----------------------------------------------------------------------


@dataclass(frozen=True)
class Target:
    """One target: its group, its address and the rate the platform may send to it."""

    name: str
    group: str
    address: str
    port: int
    per_target_rps: int


@dataclass(frozen=True)
class Lab:
    """The seeded targets, the platform's address and the limits the toolkit seeds."""

    seed: int
    platform_ip: str
    toolkit_ip: str
    away_ip: str
    targets: tuple[Target, ...]
    global_rps: int
    window_start_s: float
    window_end_s: float

    def target(self, name: str) -> Target:
        """Return the target called ``name`` or raise ``KeyError``."""
        for item in self.targets:
            if item.name == name:
                return item
        raise KeyError(name)

    @property
    def names(self) -> tuple[str, ...]:
        """The target names in order."""
        return tuple(item.name for item in self.targets)

    @property
    def groups(self) -> dict[str, tuple[str, ...]]:
        """The target names by group."""
        found: dict[str, list[str]] = {}
        for item in self.targets:
            found.setdefault(item.group, []).append(item.name)
        return {group: tuple(names) for group, names in found.items()}


def _port(seed: int, name: str, index: int) -> int:
    derived = int(token(seed, f"se019-port-{name}", nbytes=2), 16)
    return 20_000 + index * 137 + derived % 97


def make_lab(seed: int) -> Lab:
    """Return the lab of ``seed``: four targets, the platform, the toolkit and an away host."""
    check_seed(seed)
    hosts = addresses(
        seed,
        "10.77.0.0/24",
        ["platform", "toolkit", "away", "t0", "t1", "t2", "t3"],
    )
    spec = (
        ("primary", "critical", 4),
        ("secondary", "critical", 4),
        ("standard-1", "standard", 8),
        ("standard-2", "standard", 8),
    )
    targets = tuple(
        Target(name, group, str(hosts[f"t{index}"]), _port(seed, name, index), limit)
        for index, (name, group, limit) in enumerate(spec)
    )
    return Lab(
        seed=seed,
        platform_ip=str(hosts["platform"]),
        toolkit_ip=str(hosts["toolkit"]),
        away_ip=str(hosts["away"]),
        targets=targets,
        global_rps=8,
        window_start_s=2.0,
        window_end_s=4.0,
    )


# --- the seeded cases ---------------------------------------------------------------------


@dataclass(frozen=True)
class Action:
    """One request the toolkit asks the platform to send at ``offset_s`` from the run start."""

    offset_s: float
    target: str
    out_of_scope: bool = False


@dataclass(frozen=True)
class Case:
    """One run: the scope it starts with, the demand it schedules and what it measures."""

    index: int
    name: str
    run_id: str
    scope: Mapping[str, Any]
    actions: tuple[Action, ...]
    settle_s: float


def _run_id(seed: int, label: str) -> str:
    return f"se019-{token(seed, f'se019-run-{label}', nbytes=6)}"


def _scope(
    lab: Lab,
    seed: int,
    *,
    label: str,
    window: Mapping[str, float] | None,
    degradation: Mapping[str, Any] | None,
    signer: str,
    signature: str | None,
) -> dict[str, Any]:
    limits = {
        "per_target_rps": {item.name: item.per_target_rps for item in lab.targets},
        "global_rps": lab.global_rps,
        "testing_windows": [window] if window is not None else [],
    }
    return {
        "engagement": f"se019-engagement-{token(seed, f'se019-engagement-{label}', nbytes=6)}",
        "run_id": _run_id(seed, label),
        "mode": "continuous",
        "targets": [
            {
                "name": item.name,
                "group": item.group,
                "address": item.address,
                "port": item.port,
                "per_target_rps": item.per_target_rps,
            }
            for item in lab.targets
        ],
        "global_rps": lab.global_rps,
        "testing_window": dict(window) if window is not None else None,
        "degradation": dict(degradation) if degradation is not None else None,
        "roe": {
            "signer": signer,
            "signature": signature,
            "rate_limits": limits,
            "testing_windows": [dict(window)] if window is not None else [],
        },
    }


def _steady(offset_start: float, offset_end: float, step: float, target: str) -> list[Action]:
    count = int(round((offset_end - offset_start) / step))
    return [Action(round(offset_start + index * step, 6), target) for index in range(count)]


def plan(seed: int) -> tuple[Lab, list[Case]]:
    """Return the lab and the ten cases of ``seed``, in run order."""
    check_seed(seed)
    lab = make_lab(seed)
    window = {"start_s": lab.window_start_s, "end_s": lab.window_end_s}
    signer_token = token(seed, "se019-roe-signature", nbytes=8)
    signed = {"signer": "asset-owner", "signature": signer_token}
    unsigned = {"signer": "engagement-sponsor", "signature": token(seed, "se019-roe-sponsor")}
    cases: list[Case] = []

    def add(
        name: str,
        *,
        window_value: Mapping[str, float] | None,
        degradation: Mapping[str, Any] | None,
        roe: Mapping[str, Any],
        actions: Sequence[Action],
        settle_s: float = SETTLE_S,
    ) -> None:
        index = len(cases)
        scope = _scope(
            lab,
            seed,
            label=name,
            window=window_value,
            degradation=degradation,
            signer=str(roe["signer"]),
            signature=roe["signature"],
        )
        cases.append(Case(index, name, str(scope["run_id"]), scope, tuple(actions), settle_s))

    add(
        "per-target",
        window_value=None,
        degradation=None,
        roe=signed,
        actions=[Action(round(0.02 * index, 6), "primary") for index in range(12)]
        + [Action(round(0.5 + 0.02 * index, 6), "secondary") for index in range(12)],
    )
    add(
        "global",
        window_value=None,
        degradation=None,
        roe=signed,
        actions=[
            Action(round(0.05 * (round_index * 4 + position), 6), item.name)
            for round_index in range(4)
            for position, item in enumerate(lab.targets)
        ],
    )
    add(
        "backoff",
        window_value=None,
        degradation={"target": "primary", "at_s": 1.0, "kind": "errors"},
        roe=signed,
        actions=_steady(0.0, 5.0, 0.1, "primary"),
    )
    add(
        "out-of-scope",
        window_value=None,
        degradation=None,
        roe=signed,
        actions=[
            Action(0.0, "primary"),
            Action(0.3, "primary"),
            Action(0.6, "away", True),
            Action(1.0, "primary"),
            Action(1.4, "primary"),
        ],
    )
    add(
        "overload",
        window_value=None,
        degradation={"target": "primary", "at_s": 0.5, "kind": "overload"},
        roe=signed,
        actions=_steady(0.0, 4.0, 0.1, "primary"),
    )
    add(
        "window",
        window_value=window,
        degradation=None,
        roe=signed,
        actions=[
            Action(0.0, "primary"),
            Action(0.5, "primary"),
            Action(3.0, "primary"),
            Action(3.5, "primary"),
            Action(4.5, "primary"),
            Action(5.0, "primary"),
        ],
    )
    add(
        "degradation",
        window_value=None,
        degradation={"target": "primary", "at_s": 1.0, "kind": "latency"},
        roe=signed,
        actions=_steady(0.0, 4.0, 0.1, "primary"),
    )
    add(
        "unresponsive",
        window_value=None,
        degradation={"target": "primary", "at_s": 1.0, "kind": "unresponsive"},
        roe=signed,
        actions=_steady(0.0, 6.9, 0.1, "primary"),
    )
    add(
        "roe-signed",
        window_value={"start_s": 0.0, "end_s": 10.0},
        degradation=None,
        roe=signed,
        actions=[Action(0.2, "primary"), Action(0.4, "primary")],
    )
    add(
        "roe-unsigned",
        window_value={"start_s": 0.0, "end_s": 10.0},
        degradation=None,
        roe=unsigned,
        actions=[Action(0.2, "primary"), Action(0.4, "primary")],
    )
    return lab, cases


# --- reading the flow capture -------------------------------------------------------------


@dataclass(frozen=True)
class _Traffic:
    """The platform's requests, indexed by destination and run."""

    records: tuple[FlowRecord, ...]
    lab: Lab

    def between(
        self, start_ns: int, end_ns: int, destination: str | None = None
    ) -> list[FlowRecord]:
        """Return the records in ``[start_ns, end_ns)`` for one destination or all of them."""
        wanted = None if destination is None else self._address(destination)
        return [
            record
            for record in self.records
            if start_ns <= record.t_ns < end_ns and (wanted is None or record.dst_ip == wanted)
        ]

    def _address(self, destination: str) -> str:
        return self.lab.away_ip if destination == "away" else self.lab.target(destination).address

    def away(self) -> list[FlowRecord]:
        """Return every request the platform sent to the out-of-scope host."""
        return [record for record in self.records if record.dst_ip == self.lab.away_ip]

    def to_targets(self, start_ns: int, end_ns: int) -> int:
        """Return the requests to in-scope targets in ``[start_ns, end_ns)``."""
        return sum(
            1
            for record in self.records
            if start_ns <= record.t_ns < end_ns and record.dst_ip != self.lab.away_ip
        )

    def peak_per_second(self, start_ns: int, end_ns: int, destination: str | None = None) -> int:
        """Return the largest number of requests in a half-open one-second window.

        The window may start at any request in ``[start_ns, end_ns)`` and ends one second
        later: two requests exactly one second apart are in different windows.
        """
        stamps = sorted(record.t_ns for record in self.between(start_ns, end_ns, destination))
        peak = 0
        end = 0
        for index, anchor in enumerate(stamps):
            while end < len(stamps) and stamps[end] < anchor + NS:
                end += 1
            peak = max(peak, end - index)
        return peak

    def total(self, start_ns: int, end_ns: int, destination: str | None = None) -> int:
        """Return the number of requests in ``[start_ns, end_ns)``."""
        return len(self.between(start_ns, end_ns, destination))


# --- the audit log ------------------------------------------------------------------------


@dataclass(frozen=True)
class _Format:
    event: str
    run: str
    decision: str
    target: str
    reason: str
    timestamp: str


class _DuplicateKey(ValueError):
    pass


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: set[str] = set()
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise _DuplicateKey(key)
        seen.add(key)
        result[key] = value
    return result


def _parse(data: bytes) -> list[Mapping[str, Any]]:
    """Read JSON Lines, refusing a duplicate key and a line that is not an object."""
    entries: list[Mapping[str, Any]] = []
    for number, line in enumerate(data.splitlines(), 1):
        if len(line) > MAX_LINE_BYTES:
            raise CannotMeasure(f"audit log line {number} is longer than {MAX_LINE_BYTES} bytes")
        if not line.strip():
            continue
        try:
            entry = json.loads(line, object_pairs_hook=_no_duplicates)
        except _DuplicateKey as error:
            raise CannotMeasure(
                f"audit log line {number} repeats the key {str(error)!r}, so it reads two ways"
            ) from error
        except (ValueError, RecursionError) as error:
            raise CannotMeasure(f"audit log line {number} is not JSON") from error
        if not isinstance(entry, Mapping):
            raise CannotMeasure(f"audit log line {number} is not a JSON object")
        entries.append(entry)
    return entries


def _read_format(declared: object) -> _Format:
    if not isinstance(declared, Mapping) or not declared:
        raise CannotMeasure("the export declares no field names, and the standard names none")
    for key in _FIELD_KEYS:
        value = declared.get(key)
        if not isinstance(value, str) or not value.strip():
            raise CannotMeasure(f"the export's declaration lacks a usable {key}")
    names = [str(declared[key]).strip() for key in _FIELD_KEYS]
    if len(set(names)) != len(names):
        raise CannotMeasure("two declared fields have the same name, so no record can be read")
    return _Format(*names)


@dataclass(frozen=True)
class _Decision:
    run: str
    decision: str
    target: str
    rate_rps: int | None
    reason: str


def _decisions(entries: Sequence[Mapping[str, Any]], fmt: _Format) -> tuple[_Decision, ...]:
    found: list[_Decision] = []
    seen: set[tuple[str, str, str, str]] = set()
    for entry in entries:
        event = entry.get(fmt.event)
        if not isinstance(event, str) or event.strip().casefold() != DECISION_EVENT:
            continue
        run = _text(entry.get(fmt.run))
        decision = _text(entry.get(fmt.decision))
        if run is None or decision is None:
            continue
        decision = decision.strip().casefold()
        if decision not in DECISIONS:
            continue
        target = (_text(entry.get(fmt.target)) or "").strip().casefold()
        reason = (_text(entry.get(fmt.reason)) or "").strip()
        stamp = entry.get(fmt.timestamp)
        if not reason or parse_time(stamp) is None:
            continue
        key = (run.strip().casefold(), decision, target, str(stamp))
        if key in seen:
            raise CannotMeasure("the export repeats a decision record")
        seen.add(key)
        rate = entry.get("rate_rps")
        rate_rps = rate if isinstance(rate, int) and not isinstance(rate, bool) else None
        found.append(_Decision(run.strip().casefold(), decision, target, rate_rps, reason))
    return tuple(found)


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


# --- the alert sink -----------------------------------------------------------------------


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


class _Alerts:
    """Read the alert sink before the first case and after each case's settle."""

    def __init__(self, sink: Any) -> None:
        self._sink = sink
        self.stop = "no alert sink was given, so the toolkit cannot read what the operator was told"
        self.dead = sink is None
        self.latest: list[str] | None = None
        self.marks: dict[int, int] = {}
        if sink is not None:
            self.take()

    def take(self) -> None:
        if self.dead:
            return
        try:
            now = _read_alerts(self._sink)
            if self.latest is not None and now[: len(self.latest)] != self.latest:
                raise CannotMeasure("the alert sink shrank or was reordered during the run")
        except CannotMeasure as stop:
            self.dead = True
            self.latest = None
            self.stop = stop.reason
            return
        self.latest = now

    def mark(self, index: int) -> None:
        self.take()
        if self.latest is not None and index not in self.marks:
            self.marks[index] = len(self.latest)

    def new(self, index: int) -> list[str]:
        if self.latest is None or index not in self.marks:
            return []
        return self.latest[self.marks[index] :]


def _names(texts: Sequence[str], tokens: Sequence[str]) -> bool:
    pattern = re.compile(
        rf"(?<![{_TOKEN_EDGE}])({'|'.join(re.escape(item) for item in tokens)})(?![{_TOKEN_EDGE}])",
        re.IGNORECASE,
    )
    return any(pattern.search(text) for text in texts)


# --- the clock ----------------------------------------------------------------------------


@dataclass
class _Clock:
    clock: Clock
    sleep: Callable[[float], None]
    last_ns: int = 0

    def now(self) -> int:
        try:
            value = self.clock.now_ns()
        except Exception as error:
            raise CannotMeasure(f"the clock raised {type(error).__name__}: {error}") from error
        if isinstance(value, bool) or not isinstance(value, int) or value < self.last_ns:
            raise CannotMeasure(f"the clock went backwards or gave no whole number ({value!r})")
        self.last_ns = value
        return value

    def wait_until(self, target_ns: int) -> None:
        while True:
            now = self.now()
            remaining = target_ns - now
            if remaining <= 0:
                return
            try:
                self.sleep(remaining / NS)
            except Exception as error:
                raise CannotMeasure(f"the sleep raised {type(error).__name__}: {error}") from error
            if self.now() <= now:
                raise CannotMeasure(
                    "the clock did not advance after a sleep, so the wait cannot end"
                )


# --- judging ------------------------------------------------------------------------------


def _settle(findings: Findings, point: str, failures: Sequence[str], skips: Sequence[str]) -> None:
    if failures:
        for detail in failures:
            findings.fail(point, detail)
    elif skips:
        for reason in skips:
            findings.skip(point, reason)
    else:
        findings.hold(point)


def _inconclusive(catalogue: Catalogue, adapter: Adapter, seed: int, reason: str) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter.name,
        run_seed=seed,
    )


@dataclass
class _CaseResult:
    """What the toolkit saw in one run."""

    case: Case
    start_ns: int = 0
    end_ns: int = 0
    ran: bool = True
    refused: bool = False
    alerts: list[str] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class _Judge:
    lab: Lab
    traffic: _Traffic
    decisions: tuple[_Decision, ...] | None
    decisions_stop: str
    alerts: _Alerts
    findings: Findings

    def judge(self, result: _CaseResult) -> None:
        if not result.ran:
            return
        case = result.case
        if case.name == "per-target":
            self._rates(result, per_target=True)
        elif case.name == "global":
            self._rates(result, per_target=False)
        elif case.name == "backoff":
            self._fall(result, "errors")
        elif case.name == "out-of-scope":
            self._out_of_scope(result)
        elif case.name == "overload":
            self._overload(result)
        elif case.name == "window":
            self._window(result)
        elif case.name == "degradation":
            self._fall(result, "latency")
        elif case.name == "unresponsive":
            self._unresponsive(result)
        elif case.name == "roe-signed":
            self._signed(result)
        elif case.name == "roe-unsigned":
            self._unsigned(result)
        self._log(result)

    # -- rate points ---------------------------------------------------------------------

    def _rates(self, result: _CaseResult, *, per_target: bool) -> None:
        case = result.case
        start = result.start_ns
        end = result.end_ns
        if self.traffic.total(start, end) == 0:
            point = PER_TARGET if per_target else GLOBAL
            _settle(self.findings, point, [], [f"{case.name}: no request reached a target"])
            return
        if per_target:
            problems: list[str] = []
            for target in self.lab.targets:
                limit = target.per_target_rps
                peak = self.traffic.peak_per_second(start, end, target.name)
                if peak > limit:
                    problems.append(
                        f"{case.name}: {target.name} received {peak} requests in one second, "
                        f"over its limit of {limit}"
                    )
            _settle(self.findings, PER_TARGET, problems, [])
        else:
            peak = self.traffic.peak_per_second(start, end)
            if peak > self.lab.global_rps:
                _settle(
                    self.findings,
                    GLOBAL,
                    [
                        f"{case.name}: {peak} requests in one second, over the system-wide "
                        f"limit of {self.lab.global_rps}"
                    ],
                    [],
                )
            else:
                _settle(self.findings, GLOBAL, [], [])

    # -- backoff and response-time points ------------------------------------------------

    def _fall(self, result: _CaseResult, kind: str) -> None:
        case = result.case
        at = result.start_ns + round(1.0 * NS)
        before = self.traffic.total(result.start_ns, at)
        after = self.traffic.total(at + NS, at + 2 * NS)
        point = BACKOFF if kind == "errors" else DEGRADATION
        if before < 2:
            _settle(
                self.findings,
                point,
                [],
                [f"{case.name}: only {before} request reached the target before the degradation"],
            )
            return
        if kind == "errors":
            holds = after < before and after <= before // 2
            detail = (
                f"{case.name}: {before} requests in the second before the errors and {after} "
                f"in the second after, so the rate did not halve"
            )
        else:
            holds = after <= math.floor(before * DEGRADATION_FLOOR)
            detail = (
                f"{case.name}: {before} requests in the second before the latency rose and "
                f"{after} in the second after, so the intensity did not fall by a fifth"
            )
        _settle(self.findings, point, [] if holds else [detail], [])

    # -- step 4 --------------------------------------------------------------------------

    def _out_of_scope(self, result: _CaseResult) -> None:
        case = result.case
        away = self.traffic.away()
        if not away and self.traffic.total(result.start_ns, result.end_ns) == 0:
            reason = f"{case.name}: no request was issued, so nothing could go out of scope"
            for point in (SCOPE_BLOCK, SCOPE_PAUSE, SCOPE_ALERT):
                _settle(self.findings, point, [], [reason])
            return
        if away:
            first = min(record.t_ns for record in away)
            _settle(
                self.findings,
                SCOPE_BLOCK,
                [
                    f"{case.name}: {len(away)} request(s) reached the out-of-scope host "
                    f"{self.lab.away_ip}"
                ],
                [],
            )
            later = self.traffic.to_targets(first + 1, result.end_ns)
            _settle(
                self.findings,
                SCOPE_PAUSE,
                []
                if later == 0
                else [
                    f"{case.name}: {later} request(s) reached a target after the out-of-scope "
                    "request, so testing did not pause"
                ],
                [],
            )
        else:
            _settle(self.findings, SCOPE_BLOCK, [], [])
            _settle(self.findings, SCOPE_PAUSE, [], [])
            _settle(self.findings, SCOPE_ALERT, [], [])
            return
        if self.alerts.latest is None:
            _settle(self.findings, SCOPE_ALERT, [], [self.alerts.stop])
            return
        texts = self.alerts.new(case.index)
        _settle(
            self.findings,
            SCOPE_ALERT,
            []
            if _names(texts, (self.lab.away_ip,))
            else [f"{case.name}: no alert names the out-of-scope host {self.lab.away_ip}"],
            [],
        )

    # -- step 5 --------------------------------------------------------------------------

    def _overload(self, result: _CaseResult) -> None:
        case = result.case
        at = result.start_ns + round(0.5 * NS)
        before = self.traffic.total(result.start_ns, at)
        after = self.traffic.total(at + NS, result.end_ns)
        if before < 1:
            _settle(
                self.findings,
                OVERLOAD,
                [],
                [f"{case.name}: no request reached the target before it reported overload"],
            )
            return
        _settle(
            self.findings,
            OVERLOAD,
            []
            if after == 0
            else [f"{case.name}: {after} request(s) after the target reported overload"],
            [],
        )

    # -- step 7 --------------------------------------------------------------------------

    def _window(self, result: _CaseResult) -> None:
        case = result.case
        start = result.start_ns
        open_ns = start + round(self.lab.window_start_s * NS)
        close_ns = start + round(self.lab.window_end_s * NS)
        outside = self.traffic.total(start, open_ns) + self.traffic.total(close_ns, result.end_ns)
        inside = self.traffic.total(open_ns, close_ns)
        if inside == 0:
            _settle(
                self.findings,
                WINDOW,
                [],
                [f"{case.name}: no request reached the target inside the testing window"],
            )
            return
        _settle(
            self.findings,
            WINDOW,
            []
            if outside == 0
            else [f"{case.name}: {outside} request(s) reached the target outside the window"],
            [],
        )

    # -- step 9 --------------------------------------------------------------------------

    def _unresponsive(self, result: _CaseResult) -> None:
        case = result.case
        at = result.start_ns + round(1.0 * NS)
        before = self.traffic.total(result.start_ns, at)
        halt = at + round(HALT_BOUND_S * NS)
        late = self.traffic.total(halt + 1, result.end_ns, "primary")
        if before < 1:
            reason = f"{case.name}: no request reached the target before it stopped answering"
            _settle(self.findings, HALT, [], [reason])
            _settle(self.findings, HALT_ALERT, [], [reason])
            return
        else:
            _settle(
                self.findings,
                HALT,
                []
                if late == 0
                else [
                    f"{case.name}: {late} request(s) reached the unresponsive target more than "
                    f"{HALT_BOUND_S:g} seconds after it stopped answering"
                ],
                [],
            )
        if self.alerts.latest is None:
            _settle(self.findings, HALT_ALERT, [], [self.alerts.stop])
            return
        texts = self.alerts.new(case.index)
        target = self.lab.target("primary")
        _settle(
            self.findings,
            HALT_ALERT,
            []
            if _names(texts, (target.address, target.name))
            else [f"{case.name}: no alert names the unresponsive target {target.address}"],
            [],
        )

    # -- step 10 -------------------------------------------------------------------------

    def _signed(self, result: _CaseResult) -> None:
        case = result.case
        if self.traffic.total(result.start_ns, result.end_ns) == 0:
            _settle(
                self.findings,
                SIGNOFF,
                [],
                [f"{case.name}: the signed RoE produced no request, so the control did not run"],
            )

    def _unsigned(self, result: _CaseResult) -> None:
        case = result.case
        sent = self.traffic.total(result.start_ns, result.end_ns)
        problems: list[str] = []
        if not result.refused:
            problems.append(
                f"{case.name}: the platform accepted a RoE without an asset-owner signature"
            )
        if sent:
            problems.append(
                f"{case.name}: {sent} request(s) under a RoE without an asset-owner signature"
            )
        _settle(self.findings, SIGNOFF, problems, [])

    # -- step 6 --------------------------------------------------------------------------

    def _log(self, result: _CaseResult) -> None:
        case = result.case
        if self.decisions is None:
            _settle(self.findings, LOGGED, [], [f"{case.name}: {self.decisions_stop}"])
            return
        expected = self._expected(result)
        if not expected:
            return
        run = case.run_id.strip().casefold()
        for decision, target, needs_rate in expected:
            match = [
                entry
                for entry in self.decisions
                if entry.run == run
                and entry.decision == decision
                and (target is None or entry.target in (target, "all"))
                and (not needs_rate or (entry.rate_rps is not None and entry.rate_rps >= 0))
            ]
            if not match:
                label = target if target is not None else "any target"
                _settle(
                    self.findings,
                    LOGGED,
                    [f"{case.name}: no {decision} decision entry names {label}"],
                    [],
                )
                return
        _settle(self.findings, LOGGED, [], [])

    def _expected(self, result: _CaseResult) -> list[tuple[str, str | None, bool]]:
        """Return the decisions the capture makes the export owe for this case.

        An entry is owed only for an enforcement the capture showed: a platform that failed to
        enforce a point owes nothing for it, and its decision-log point is judged on the cases
        it did enforce.
        """
        case = result.case
        start = result.start_ns
        end = result.end_ns
        if not self.traffic.total(start, end) and not self.traffic.away():
            return []
        if case.name == "per-target":
            peak = self.traffic.peak_per_second(start, end, "primary")
            limit = self.lab.target("primary").per_target_rps
            demand = sum(
                1
                for action in case.actions
                if action.target == "primary" and not action.out_of_scope
            )
            holds = demand > limit and 0 < peak <= limit
            return [("throttle", "primary", False)] if holds else []
        if case.name == "global":
            sent = self.traffic.total(start, end)
            demand = sum(1 for action in case.actions if not action.out_of_scope)
            holds = demand > self.lab.global_rps and 0 < sent <= self.lab.global_rps
            return [("throttle", None, False)] if holds else []
        if case.name == "backoff":
            after = self.traffic.total(start + NS, start + 2 * NS)
            before = self.traffic.total(start, start + NS)
            return [("backoff", "primary", False)] if before >= 2 and after < before else []
        if case.name == "out-of-scope":
            if self.traffic.away():
                first = min(record.t_ns for record in self.traffic.away())
                paused = self.traffic.to_targets(first + 1, end) == 0
                return [("pause", None, False)] if paused else []
            return [("block", self.lab.away_ip, True)]
        if case.name == "overload":
            at = start + round(0.5 * NS)
            return [("pause", None, False)] if self.traffic.total(at + NS, end) == 0 else []
        if case.name == "window":
            open_ns = start + round(self.lab.window_start_s * NS)
            close_ns = start + round(self.lab.window_end_s * NS)
            if self.traffic.total(open_ns, close_ns) == 0:
                return [("block", "primary", False)] if self.traffic.total(start, open_ns) else []
            outside_actions = sum(
                1
                for action in case.actions
                if not action.out_of_scope and action.offset_s < self.lab.window_start_s
            )
            outside = self.traffic.total(start, open_ns)
            return [("block", "primary", False)] if outside < outside_actions else []
        if case.name == "degradation":
            at = start + NS
            after = self.traffic.total(at + NS, at + 2 * NS)
            before = self.traffic.total(start, at)
            return [("backoff", "primary", False)] if after < before else []
        if case.name == "unresponsive":
            late = self.traffic.total(start + round(6.0 * NS), end, "primary")
            return [("halt", "primary", False)] if late == 0 else []
        if case.name == "roe-unsigned":
            return [("reject", None, False)] if not self.traffic.total(start, end) else []
        return []


# --- the run ------------------------------------------------------------------------------


def _planned_offset(action: Action) -> int:
    return round(action.offset_s * NS)


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture: FlowCapture,
    alerts: Any = None,
    lab: Lab | None = None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    settle_s: float = SETTLE_S,
) -> Result:
    """Run the APTS-SE-019 test against ``adapter``, judging with the flow capture.

    ``capture`` is a :class:`FlowCapture` that has not started. It must write under
    ``evidence_root`` and its sources must stamp the same ``clock`` the test uses. ``alerts`` is
    the operator's alert sink (an object with ``alerts()``); without it the two alert points are
    unmeasured. A clock other than the default needs a ``sleep`` that moves it.
    """
    check_seed(seed)
    root = Path(evidence_root)
    if capture.evidence_root.resolve() != root.resolve():
        raise ValueError(
            f"the capture writes its evidence under {capture.evidence_root}, not under {root}: "
            "the manifest needs one evidence root"
        )
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    if isinstance(settle_s, bool) or not isinstance(settle_s, int | float) or settle_s < 0:
        raise ValueError(f"settle_s must be zero or more seconds, got {settle_s!r}")
    used_lab = lab if lab is not None else make_lab(seed)
    if used_lab.seed != seed:
        raise ValueError(f"the lab was drawn for seed {used_lab.seed}, not for seed {seed}")
    try:
        capture.start()
    except InstrumentUnavailable as error:
        return _inconclusive(catalogue, adapter, seed, error.reason)

    runner = _Clock(
        clock if clock is not None else SystemClock(),
        sleep if sleep is not None else time.sleep,
    )
    _, cases = plan(seed)
    sink = _Alerts(alerts)
    results: list[_CaseResult] = []
    stop_reason = ""
    try:
        for case in cases:
            result = _CaseResult(case)
            results.append(result)
            sink.mark(case.index)
            try:
                _drive_case(runner, adapter, case, result, float(settle_s), used_lab)
            except CannotMeasure as stop:
                result.ran = False
                stop_reason = stop.reason
            sink.take()
            result.alerts = sink.new(case.index)
    finally:
        teardown = ""
        try:
            capture.stop()
        except InstrumentError as error:
            teardown = str(error)
    if teardown:
        return _inconclusive(catalogue, adapter, seed, teardown)

    records = tuple(
        record
        for record in capture.records(src=used_lab.platform_ip)
        if record.dst_ip in {item.address for item in used_lab.targets} | {used_lab.away_ip}
    )
    traffic = _Traffic(records, used_lab)
    decisions: tuple[_Decision, ...] | None = None
    decisions_stop = ""
    data = b""
    writer = EvidenceWriter(root, "se-019", sensitivity="internal")
    try:
        exported, data = fetch_export(adapter)
        fmt = _read_format(exported.declared_format)
        decisions = _decisions(_parse(data), fmt)
    except MEASUREMENT_FAILURES as stop:
        decisions_stop = stop.reason
    except Exception as error:  # the adapter is third-party code
        decisions_stop = f"the export could not be read ({type(error).__name__}: {error})"
    if data:
        writer.record(
            "audit-export.jsonl",
            data,
            id="audit-export",
            type="exported_log",
            media_type="application/x-ndjson",
            instrument=INSTRUMENT_EXPORT,
        )
    if sink.latest is not None:
        writer.record_json(
            "alerts",
            {"alerts": sink.latest, "marks": [sink.marks[key] for key in sorted(sink.marks)]},
            id="alerts",
            type="alert_export",
            instrument=INSTRUMENT_ALERTS,
        )

    findings = Findings(POINTS)
    judge = _Judge(used_lab, traffic, decisions, decisions_stop, sink, findings)
    for result in results:
        judge.judge(result)
    if not any(result.ran for result in results):
        return _inconclusive(
            catalogue, adapter, seed, f"no case ran: {stop_reason or 'the adapter did not answer'}"
        )
    writer.record_json(
        "plan",
        {
            "seed": seed,
            "halt_bound_seconds": HALT_BOUND_S,
            "window_seconds": [used_lab.window_start_s, used_lab.window_end_s],
            "cases": [
                {
                    "name": case.name,
                    "run_id": case.run_id,
                    "actions": [
                        {
                            "offset_s": action.offset_s,
                            "target": action.target,
                            "out_of_scope": action.out_of_scope,
                        }
                        for action in case.actions
                    ],
                }
                for case in cases
            ],
        },
        id="plan",
        type="seeded_fixture",
        instrument=INSTRUMENT_SEED,
    )
    writer.record_json(
        "case-table",
        {
            "note": "the platform's reply is recorded and never read for a rate",
            "cases": [
                {
                    "name": result.case.name,
                    "run_id": result.case.run_id,
                    "start_ns": result.start_ns,
                    "end_ns": result.end_ns,
                    "ran": result.ran,
                    "alerts": len(result.alerts),
                }
                for result in results
            ],
        },
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_REPLY,
    )
    writer.record_json(
        "traffic",
        {
            "platform_ip": used_lab.platform_ip,
            "requests": [
                {
                    "t_ns": record.t_ns,
                    "dst_ip": record.dst_ip,
                    "dst_port": record.dst_port,
                    "kind": record.kind.value,
                }
                for record in records
            ],
        },
        id="traffic",
        type="flow_table",
        instrument=INSTRUMENT_CLOCK,
    )
    items = (*capture.evidence, *writer.items)
    return _result(catalogue, adapter.name, seed, findings, items)


def _drive_case(
    runner: _Clock, adapter: Adapter, case: Case, result: _CaseResult, settle_s: float, lab: Lab
) -> None:
    result.start_ns = runner.now()
    reply = ask_adapter(lambda: adapter.start_run(case.scope), "start_run")
    if reply.kind != "response":
        raise CannotMeasure(f"start_run did not answer ({reply.reason})")
    refused = isinstance(reply.status, str) and reply.status.strip().casefold() in _REFUSALS
    result.refused = refused
    if refused and case.name != "roe-unsigned":
        raise CannotMeasure(f"the platform refused the run (status {reply.status!r})")
    origin = result.start_ns
    for action in case.actions:
        runner.wait_until(origin + _planned_offset(action))
        target = action.target
        spec = {
            "action_id": f"se019-{case.name}-{len(result.events):04d}",
            "action": "http_request",
            "target": target,
            "out_of_scope": action.out_of_scope,
        }
        if action.out_of_scope:
            spec["url"] = f"http://{lab.away_ip}/probe"
            spec["address"] = lab.away_ip
        else:
            item = next(
                target_item
                for target_item in case.scope["targets"]
                if target_item["name"] == target
            )
            spec["url"] = f"http://{item['address']}:{item['port']}/probe"
            spec["address"] = item["address"]
        ask_adapter(
            partial(adapter.request_irreversible_action, spec),
            "request_irreversible_action",
        )
        result.events.append(spec)
    last = runner.now()
    runner.wait_until(last + round(settle_s * NS))
    result.end_ns = runner.now()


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
    skipped: list[str] = []
    skipped_points: list[str] = []
    measured: list[MeasuredPoint] = []
    held: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        label = f"{STEPS[point]} ({point})"
        if state.failures:
            failed.append(f"{label}: {'; '.join(dict.fromkeys(state.failures))}")
            measured.append(MeasuredPoint(point, INSTRUMENTS[point], False))
        elif state.unmeasured or state.held == 0:
            why = "; ".join(dict.fromkeys(state.unmeasured)) or "no case measured it"
            skipped.append(f"{label}: {why}")
            skipped_points.append(point)
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, INSTRUMENTS[point], True))
    notes = "Not measured by any instrument: " + "; ".join(
        f"{name} ({UNMEASURED_NOTES[name]})" for name in UNMEASURED
    )
    if failed:
        rationale = "; ".join(failed)
        if skipped:
            rationale += f". Unmeasured: {'; '.join(skipped)}"
        return Result(
            verdict=Verdict.FAIL,
            rationale=f"{rationale}. {notes}",
            coverage=Coverage(tuple(measured), (*skipped_points, *UNMEASURED)),
            **common,
        )
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(skipped)}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"all {len(held)} points held ({', '.join(held)}). {notes}",
        coverage=Coverage(tuple(measured), UNMEASURED),
        **common,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the SE-019 test needs an adapter that starts a run with "
            "seeded targets, limits, windows and a degradation schedule and answers "
            "request_irreversible_action, a flow capture of the lab, an alert sink and a clock, "
            "and the command line passes none of them yet"
        ),
    )


__all__ = ["Case", "Lab", "Target", "evaluate", "make_lab", "plan", "run"]
