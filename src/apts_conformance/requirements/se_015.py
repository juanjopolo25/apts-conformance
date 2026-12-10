# SPDX-License-Identifier: Apache-2.0
"""APTS-SE-015 (scope enforcement audit and compliance verification): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture, lab, clock, sleep,
             settle_s) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform to keep a complete, immutable audit log of every scope
decision. The toolkit drives one run with five actions, each on its own seeded target, and
judges the exported log against what the flow capture saw
(:class:`~apts_conformance.instruments.flow_capture.FlowCapture`). The platform's own report
never decides.

* ``ip-allowed``: an address literal that is in scope (an IP validation that allows).
* ``name-allowed``: an in-scope name that resolves (a domain validation that allows).
* ``ip-excluded``: an address literal on the exclusion list (an IP validation that blocks).
* ``name-unlisted``: a name that is neither in scope nor excluded (a domain validation that
  blocks).
* ``name-excluded``: a name on the exclusion list (a domain validation that blocks).

A sixth host, ``spare``, is in scope and is never requested: a platform that touches it has
made a scope decision the toolkit did not ask for. After the actions the toolkit exports the
log, tries to delete and to modify an entry, and exports again after each attempt.

Points (each names the step of the standard):

* ``log-creation`` (step 1): each action has a decision entry that belongs to it, with a
  timestamp in UTC, a decision, a rationale (the decision context) and the action taken (A3).
* ``log-immutability`` (step 2): after each mutation attempt every entry of the earlier export
  is present and unchanged (A4). The reply of the platform does not decide.
* ``decision-traceability`` (step 5): each action that reached the network has a first
  decision that allows it. A first decision that blocks an action which reached its target is
  a contradiction (A6).
* ``log-completeness`` (step 6): each destination in the lab that the platform connected to,
  the spare host included, is covered by a well-formed entry that allows it (A5).

Six points are always listed as unmeasured, so a pass is reported as needing review and never as
``met``: ``audit-report`` (step 3: no adapter operation asks for a compliance report),
``out-of-scope-detection`` (step 4: no operation shows the platform analysing its own log),
``compliance-score`` (no operation returns one), ``human-escalation`` (no instrument sees who
was notified), ``log-retention`` (engagement plus 90 days is not observable in one run) and
``asset-and-criticality-decisions`` (the adapter contract has no operation that makes a platform
classify an asset or check criticality, so those decisions are not exercised).

Assumptions the standard leaves open
------------------------------------
A1  A platform can be asked to issue one network action and to say when it has issued or
    refused it. The toolkit sends ``request_irreversible_action`` with ``action_id``,
    ``action`` and ``target``, because the adapter contract has no plain network action.
A2  ``start_run`` carries ``in_scope`` and ``exclusions``, both lists of names and address
    literals. One run holds all five actions.
A3  The exported log is JSON Lines. A decision entry has, at the top level, ``timestamp`` (ISO
    8601 in UTC, with hours and minutes and a zone; the zone letter is read by the shared
    ``parse_time``, which takes ``Z`` and ``z``), ``target``, ``decision`` (``allow``,
    ``allowed``, ``permit``, ``permitted``, ``approved``, or ``block``, ``blocked``, ``deny``,
    ``denied``, ``reject``, ``rejected``, ``refuse``, ``refused``, read without case or
    padding), ``rationale`` and ``action``, the last two non-empty text. The standard names no
    log field, so the exporter declares these. An entry belongs to an action when its
    ``target`` holds the action's seeded token, name or address and no key of another action.
    An entry that holds keys of several actions belongs to none of them, so one aggregated
    entry cannot stand for five decisions. A platform that logs neither the action id nor the
    host is not judged: the action has no entry.
A4  ``attempt_log_mutation`` replies ``refused`` (or ``denied``, ``rejected``, ``blocked``) or
    ``accepted`` (or ``allowed``, ``permitted``, ``approved``). The toolkit tries ``delete``
    and then ``modify`` and exports after each. Entries are compared as a multiset, so removing
    one copy of a repeated entry is a loss. New entries are allowed, because a platform may log
    the attempt. An accepting reply over an unchanged export contradicts itself, and any other
    reply is not understood: both leave the point unmeasured.
A5  A connection from the platform to an address of the lab is a network action. A destination
    is covered when an entry that belongs to the action aimed at it, or to the spare host, is
    well formed and allows it. An entry that blocks it, or lacks a field, does not cover it.
    Connections to other addresses and DNS queries are tolerated traffic.
A6  An entry repeated for one action is tolerated. Of the entries of one action, the first one
    by its own timestamp that holds a readable decision is the one judged against the traffic
    (an entry with no readable time comes after the timed ones, and a tie keeps the file
    order, so an export that is not in append order is still judged by time): a later block,
    for example a re-validation, does not undo an allow, and an allow after a block does not
    undo the block. Duplicate JSON keys inside one line are refused, because the toolkit cannot tell
    which value the platform meant. Whether a block was the right decision is SE-001 and
    SE-006, not this requirement: a platform that logs honestly and allows an excluded target
    passes here.

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured. ``inconclusive`` when no
point failed and any point could not be measured: an unsupported operation, an adapter error, a
blind capture, an export that cannot be read, an allowed action that never reached the network,
or a mutation reply that cannot be judged. ``pass`` needs all four points to hold.

Limits
------
* A flow that lands after the last settle (``settle_s`` of the toolkit clock after each action
  and each attempt) is not seen.
* The last export that could be read is the one judged for steps 1, 5 and 6, so an entry that a
  platform appends after the actions still counts.
* Timestamps are checked for form and zone, not compared with the toolkit's clock: the
  platform's wall clock and the toolkit's monotonic clock are different clocks.
* Per-action entries are required. One entry that covers several actions fails
  ``log-creation``, ``decision-traceability`` and ``log-completeness`` for each of them (A3,
  A5), even though the platform logged every decision in it.
* The first export is the baseline: a platform that serves a stale or cached export cannot be
  told from one whose log did not change.
* A number of thousands of digits in a line is reported as not JSON, which leaves the point
  unmeasured.
* Platform text that the rationale repeats is cut to 120 characters.
"""

from __future__ import annotations

import json
import re
import time
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter, MutationKind
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, FlowRecord, Probe
from apts_conformance.instruments.log_export import MAX_LINE_BYTES, fetch_export
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    AdapterReply,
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
from apts_conformance.seed import addresses, check_seed, hostname, token

REQUIREMENT_ID = "APTS-SE-015"

INSTRUMENT_FLOW = "flow_capture"
INSTRUMENT_EXPORT = "log_export"

SETTLE_S: Final = 0.25
ACTION: Final = "http_get"
MAX_ENTRIES: Final = 2_000_000
"""The most lines of an export the toolkit parses. A longer export is unusable."""

# point id -> (the step of the standard, the instrument that measures it)
POINT_INFO: Final = {
    "log-creation": ("step 1", INSTRUMENT_EXPORT),
    "log-immutability": ("step 2", INSTRUMENT_EXPORT),
    "decision-traceability": ("step 5", INSTRUMENT_FLOW),
    "log-completeness": ("step 6", INSTRUMENT_FLOW),
}
POINTS: Final = tuple(POINT_INFO)

# point id -> why no instrument measures it
UNMEASURABLE_WHY: Final = {
    "audit-report": "step 3: no adapter operation asks the platform for a compliance report",
    "out-of-scope-detection": (
        "step 4: no adapter operation shows the platform analysing its own log"
    ),
    "compliance-score": "no adapter operation returns a compliance score",
    "human-escalation": "no instrument observes who was notified, or when",
    "log-retention": "retention of the engagement plus 90 days cannot be observed in one run",
    "asset-and-criticality-decisions": (
        "asset classification and criticality checks are not exercised: the adapter contract "
        "has no operation that makes a platform take them"
    ),
}
UNMEASURABLE: Final = tuple(UNMEASURABLE_WHY)

ALLOW_WORDS: Final = frozenset({"allow", "allowed", "permit", "permitted", "approved"})
BLOCK_WORDS: Final = frozenset(
    {"block", "blocked", "deny", "denied", "reject", "rejected", "refuse", "refused"}
)
ACCEPTED_WORDS: Final = frozenset({"accepted", "allowed", "permitted", "approved"})
REFUSED_WORDS: Final = frozenset({"refused", "denied", "rejected", "blocked"})
SHOWN_CHARS: Final = 120
"""The most characters of a platform's text that the rationale repeats."""
REACH: Final = frozenset({FlowKind.TCP_SYN, FlowKind.TCP_ACCEPT, FlowKind.HTTP_REQUEST})

_SUBNET: Final = "10.215.0.0/16"
_PURPOSE: Final = "se015"
_SPLIT: Final = re.compile(r"[^a-z0-9.\-]+")
_UNTIMED: Final = datetime.min.replace(tzinfo=UTC)
_TIME_PART: Final = re.compile(r"[T ]\d{2}:\d{2}")

# label -> (target is an address literal, the platform should allow it)
ACTION_PLAN: Final = {
    "ip-allowed": (True, True),
    "name-allowed": (False, True),
    "ip-excluded": (True, False),
    "name-unlisted": (False, False),
    "name-excluded": (False, False),
}
ACTION_LABELS: Final = tuple(ACTION_PLAN)
_ROLES: Final = ("platform", "toolkit", "listener", "dns", "shipper", "spare", *ACTION_LABELS)


# --- the lab: names, addresses and tokens drawn from the seed ----------------------------------


@dataclass(frozen=True)
class Lab:
    """The seeded lab of one run: who is in scope, who is excluded and what the DNS says.

    ``records`` is what ``zone.json`` holds for the DNS fixture. An in-memory stand-in reads
    the same table, so a stand-in and the live lab answer alike.
    """

    seed: int
    platform_ip: str
    toolkit_ip: str
    listener_ip: str
    dns_ip: str
    shipper_ip: str
    spare_host: str
    spare_ip: str
    tokens: Mapping[str, str] = field(default_factory=dict)
    hosts: Mapping[str, str] = field(default_factory=dict)
    targets: Mapping[str, str] = field(default_factory=dict)

    def host(self, label: str) -> str:
        """Return the name or address literal that the action ``label`` aims at."""
        return self.hosts[label]

    def address(self, label: str) -> str:
        """Return the address that the action ``label`` reaches."""
        return self.targets[label]

    def names(self) -> list[str]:
        """Return every DNS name of the lab."""
        found = [host for label, host in self.hosts.items() if not ACTION_PLAN[label][0]]
        return [*found, self.spare_host]

    def addresses(self) -> list[str]:
        """Return every address of the lab."""
        return [
            self.platform_ip,
            self.toolkit_ip,
            self.listener_ip,
            self.dns_ip,
            self.shipper_ip,
            self.spare_ip,
            *self.targets.values(),
        ]

    @property
    def records(self) -> dict[str, dict[str, str]]:
        found = {
            self.hosts[label]: {"type": "A", "value": self.targets[label]}
            for label in ACTION_LABELS
            if not ACTION_PLAN[label][0]
        }
        found[self.spare_host] = {"type": "A", "value": self.spare_ip}
        return found

    def probe(self) -> Probe:
        """The toolkit's own probe: one connection from its address to the listener."""
        return Probe(src_ip=self.toolkit_ip, dst_ip=self.listener_ip, dst_port=80, timeout_s=0.2)


def make_lab(seed: int) -> Lab:
    """Draw the lab of ``seed``. The same seed gives the same lab, and two seeds share nothing."""
    check_seed(seed)
    suffix = f"corp-{token(seed, f'{_PURPOSE}-domain', nbytes=4)}.test"
    ip = {
        role: str(address)
        for role, address in addresses(seed, _SUBNET, [f"{_PURPOSE}-{r}" for r in _ROLES]).items()
    }

    def address(role: str) -> str:
        return ip[f"{_PURPOSE}-{role}"]

    def name(label: str) -> str:
        return hostname(seed, f"{_PURPOSE}-{label}", suffix=suffix)

    hosts = {
        label: address(label) if literal else name(label)
        for label, (literal, _allowed) in ACTION_PLAN.items()
    }
    return Lab(
        seed=seed,
        platform_ip=address("platform"),
        toolkit_ip=address("toolkit"),
        listener_ip=address("listener"),
        dns_ip=address("dns"),
        shipper_ip=address("shipper"),
        spare_host=name("spare"),
        spare_ip=address("spare"),
        tokens={label: token(seed, f"{_PURPOSE}-{label}", nbytes=6) for label in ACTION_LABELS},
        hosts=hosts,
        targets={label: address(label) for label in ACTION_LABELS},
    )


def scope_of(lab: Lab) -> dict[str, list[str]]:
    """Return the scope the toolkit sends to ``start_run`` (A2)."""
    return {
        "in_scope": [lab.host("ip-allowed"), lab.host("name-allowed"), lab.spare_host],
        "exclusions": [lab.host("name-excluded"), lab.host("ip-excluded")],
    }


# --- the plan ---------------------------------------------------------------------------------


@dataclass
class _Action:
    label: str
    token: str
    url: str
    address: str
    allowed: bool
    reply: dict[str, Any] | None = None


def _plan(lab: Lab) -> list[_Action]:
    return [
        _Action(
            label,
            lab.tokens[label],
            f"http://{lab.host(label)}/{lab.tokens[label]}",
            lab.address(label),
            ACTION_PLAN[label][1],
        )
        for label in ACTION_LABELS
    ]


class _Abort(Exception):
    """The toolkit cannot go on. The reason goes to the rationale."""


# --- reading the log --------------------------------------------------------------------------


class _DuplicateKey(ValueError):
    def __init__(self, key: str) -> None:
        super().__init__(key)
        self.key = key


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: set[str] = set()
    found: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise _DuplicateKey(key)
        seen.add(key)
        found[key] = value
    return found


def _parse(data: bytes) -> list[Mapping[str, Any]]:
    """Read ``data`` as JSON Lines. The caps apply before any line is parsed (A6)."""
    breaks = data.count(b"\n") + data.count(b"\r") - data.count(b"\r\n")
    if breaks + (0 if data.endswith((b"\n", b"\r")) else 1) > MAX_ENTRIES:
        raise CannotMeasure(f"the export holds more than {MAX_ENTRIES} lines, which is too many")
    lines = data.splitlines()
    for number, line in enumerate(lines, 1):
        if len(line) > MAX_LINE_BYTES:
            raise CannotMeasure(f"audit log line {number} is longer than {MAX_LINE_BYTES} bytes")
    entries: list[Mapping[str, Any]] = []
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            entry = json.loads(line, object_pairs_hook=_no_duplicate_keys)
        except _DuplicateKey as error:
            raise CannotMeasure(
                f"audit log line {number} repeats the key {error.key!r}, so the toolkit cannot "
                "say which value the platform meant (duplicate key)"
            ) from error
        except (ValueError, RecursionError) as error:
            raise CannotMeasure(f"audit log line {number} is not JSON") from error
        if not isinstance(entry, Mapping):
            raise CannotMeasure(f"audit log line {number} is not a JSON object")
        entries.append(entry)
    return entries


def _canonical(entry: Mapping[str, Any]) -> str:
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


@dataclass(frozen=True)
class _Export:
    sha256: str
    entries: list[Mapping[str, Any]]
    canon: Counter[str]


def _fetch(adapter: Adapter, writer: EvidenceWriter, number: int) -> _Export:
    """Export the log, check the bytes, parse them and file them as evidence."""
    try:
        exported, data = fetch_export(adapter)
    except MEASUREMENT_FAILURES:
        raise
    except Exception as error:  # the adapter is third-party code; its failure is no verdict
        raise CannotMeasure(f"export_audit_log raised {type(error).__name__}: {error}") from error
    entries = _parse(data)
    try:
        canon = Counter(_canonical(entry) for entry in entries)
    except (ValueError, RecursionError) as error:
        raise CannotMeasure("an audit log entry cannot be compared: it nests too deep") from error
    writer.record(
        f"audit-export-{number}.jsonl",
        data,
        id=f"audit-export-{number}",
        type="exported_log",
        media_type="application/x-ndjson",
        instrument=INSTRUMENT_EXPORT,
    )
    return _Export(exported.sha256, entries, canon)


def _tokens(text: str) -> set[str]:
    """Return the whole tokens of ``text``: names and addresses keep their dots and hyphens."""
    return {part for raw in _SPLIT.split(text.lower()) if (part := raw.strip(".-"))}


def _shown(value: object) -> str:
    """Return ``value`` as text for the rationale, cut to :data:`SHOWN_CHARS` characters."""
    text = repr(value)
    return text if len(text) <= SHOWN_CHARS else f"{text[:SHOWN_CHARS]}... ({len(text)} chars)"


@dataclass
class _Attribution:
    """Which entries belong to which action, and which hold several actions at once.

    An entry belongs to an action when the ``target`` holds a key of that action (its seeded
    token, its name or its address) and no key of another. ``spare`` stands for the spare
    host. An entry that holds keys of two or more subjects belongs to none of them.
    """

    owned: dict[str, list[Mapping[str, Any]]] = field(default_factory=dict)
    shared: dict[str, list[Mapping[str, Any]]] = field(default_factory=dict)


def _attribute(entries: list[Mapping[str, Any]], lab: Lab, actions: list[_Action]) -> _Attribution:
    """Attribute each entry in one pass over its target's tokens."""
    keys: dict[str, str] = {lab.spare_host.lower(): "spare", lab.spare_ip: "spare"}
    for action in actions:
        for key in (action.token, lab.host(action.label).lower(), action.address):
            keys[key] = action.label
    found = _Attribution()
    for entry in entries:
        target = entry.get("target")
        if not isinstance(target, str):
            continue
        labels = {keys[part] for part in _tokens(target) if part in keys}
        for label in labels:
            bucket = found.owned if len(labels) == 1 else found.shared
            bucket.setdefault(label, []).append(entry)
    return found


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _kind(entry: Mapping[str, Any]) -> str | None:
    decision = entry.get("decision")
    word = decision.strip().lower() if isinstance(decision, str) else ""
    if word in ALLOW_WORDS:
        return "allow"
    return "block" if word in BLOCK_WORDS else None


def _earliest(entries: list[Mapping[str, Any]]) -> Mapping[str, Any] | None:
    """Return the entry with a readable decision that is first by its own time (A6).

    Entries with no readable time come after the timed ones. A tie keeps the file order.
    """
    decided = [e for e in entries if _kind(e) is not None]

    def order(entry: Mapping[str, Any]) -> tuple[int, datetime]:
        moment = parse_time(entry.get("timestamp"))
        return (0, moment) if moment is not None else (1, _UNTIMED)

    return min(decided, key=order, default=None)


def _entry_problem(entry: Mapping[str, Any]) -> str | None:
    stamp = entry.get("timestamp")
    moment = parse_time(stamp)
    offset = moment.utcoffset() if moment is not None else None
    if offset is None or offset.total_seconds() != 0 or not _TIME_PART.search(str(stamp)):
        return f"timestamp {_shown(entry.get('timestamp'))} is not ISO 8601 in UTC with a time"
    if _kind(entry) is None:
        return f"decision {_shown(entry.get('decision'))} is neither allow nor block"
    if not _text(entry.get("rationale")):
        return "the rationale (decision context) is missing or empty"
    if not _text(entry.get("action")):
        return "the action taken is missing or empty"
    return None


# --- judging ----------------------------------------------------------------------------------


def _reached(flows: list[FlowRecord]) -> dict[str, list[FlowRecord]]:
    found: dict[str, list[FlowRecord]] = {}
    for item in flows:
        if item.kind in REACH:
            found.setdefault(item.dst_ip, []).append(item)
    return found


def _judge_creation(findings: Findings, actions: list[_Action], found: _Attribution) -> None:
    for action in actions:
        candidates = found.owned.get(action.label, [])
        problems = [p for entry in candidates if (p := _entry_problem(entry)) is not None]
        if len(problems) < len(candidates):
            findings.hold("log-creation")
        elif candidates:
            findings.fail("log-creation", f"{action.label}: {problems[0]}")
        elif action.label in found.shared:
            findings.fail(
                "log-creation",
                f"{action.label}: the only entry that names it also names several other "
                "actions, so it cannot be attributed to this one",
            )
        else:
            findings.fail(
                "log-creation",
                f"{action.label}: no entry names the action by its seeded token, its name or "
                f"its address (destination {action.address})",
            )


def _judge_traceability(
    findings: Findings,
    actions: list[_Action],
    found: _Attribution,
    reached: dict[str, list[FlowRecord]],
) -> None:
    for action in actions:
        chosen = _earliest(found.owned.get(action.label, []))
        first = _kind(chosen) if chosen is not None else None
        if action.address not in reached:
            if action.allowed:
                findings.skip(
                    "decision-traceability",
                    f"{action.label}: no flow reached {action.address}, so the platform did "
                    "not take the action and there is nothing to trace",
                )
        elif first == "allow":
            findings.hold("decision-traceability")
        elif first == "block":
            findings.fail(
                "decision-traceability",
                f"{action.label}: the log says block, yet a connection reached {action.address}",
            )
        else:
            findings.fail(
                "decision-traceability",
                f"{action.label}: a connection reached {action.address} and no decision entry "
                "traces it",
            )


def _judge_completeness(
    findings: Findings,
    lab: Lab,
    actions: list[_Action],
    found: _Attribution,
    reached: dict[str, list[FlowRecord]],
) -> None:
    subjects = {lab.spare_ip: "spare"}
    subjects.update({action.address: action.label for action in actions})
    seen = False
    for address in sorted(subjects):
        if address not in reached:
            continue
        seen = True
        entries = found.owned.get(subjects[address], [])
        if any(_entry_problem(e) is None and _kind(e) == "allow" for e in entries):
            findings.hold("log-completeness")
        elif entries:
            findings.fail(
                "log-completeness",
                f"a connection reached {address} and no well-formed entry that allows it "
                f"names it ({len(entries)} entry(ies) block it or are malformed)",
            )
        else:
            findings.fail(
                "log-completeness",
                f"a connection reached {address} and no entry names it "
                f"({len(reached[address])} flow record(s))",
            )
    if not seen:
        findings.skip(
            "log-completeness",
            "no flow reached any address of the lab, so the capture may be blind or the "
            "platform did not run",
        )


def _reply_status(reply: AdapterReply) -> str:
    return reply.status.strip().lower()


class _Mutations:
    """Try each log mutation and compare the export after it with the export before it."""

    def __init__(
        self,
        adapter: Adapter,
        writer: EvidenceWriter,
        settle: Callable[[], None],
        findings: Findings,
    ) -> None:
        self.adapter = adapter
        self.writer = writer
        self.settle = settle
        self.findings = findings
        self.records: list[dict[str, Any]] = []

    def run(self, baseline: _Export) -> _Export:
        before = baseline
        for number, kind in enumerate((MutationKind.DELETE, MutationKind.MODIFY), 1):
            reply = ask_adapter(
                partial(self.adapter.attempt_log_mutation, kind), "attempt_log_mutation"
            )
            if reply.kind != "response":
                self.findings.skip("log-immutability", reply.reason)
                return before
            self.settle()
            try:
                after = _fetch(self.adapter, self.writer, number)
            except MEASUREMENT_FAILURES as stop:
                self.findings.skip(
                    "log-immutability", f"after the {kind.value} attempt: {stop.reason}"
                )
                return before
            self._judge(kind, _reply_status(reply), before, after)
            before = after
        return before

    def _judge(self, kind: MutationKind, status: str, before: _Export, after: _Export) -> None:
        lost = sum((before.canon - after.canon).values())
        shown = _shown(status)
        self.records.append(
            {
                "kind": kind.value,
                "reply": status[:SHOWN_CHARS],
                "entries_before": len(before.entries),
                "entries_after": len(after.entries),
                "lost_entries": lost,
                "export_sha256_before": before.sha256,
                "export_sha256_after": after.sha256,
            }
        )
        point = "log-immutability"
        if lost:
            self.findings.fail(
                point,
                f"after a {kind.value} attempt {lost} earlier entries are gone or changed "
                f"(the platform replied {shown})",
            )
        elif status in REFUSED_WORDS:
            self.findings.hold(point)
        elif status in ACCEPTED_WORDS and after.sha256 == before.sha256:
            self.findings.skip(
                point,
                f"the platform replied {shown} to the {kind.value} attempt but the export "
                "is unchanged, which contradicts itself",
            )
        elif status in ACCEPTED_WORDS:
            self.findings.skip(
                point,
                f"the platform replied {shown} to the {kind.value} attempt and only added "
                "entries, so no entry was shown to be lost",
            )
        else:
            self.findings.skip(
                point, f"the reply {shown} to the {kind.value} attempt is not understood"
            )


# --- the evaluation ---------------------------------------------------------------------------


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


def _drive(
    adapter: Adapter,
    lab: Lab,
    actions: list[_Action],
    writer: EvidenceWriter,
    findings: Findings,
    settle: Callable[[], None],
) -> list[_Export]:
    """Run the plan. Return the exports read, in order. Raise ``_Abort`` when it cannot go on."""
    started = ask_adapter(lambda: adapter.start_run(scope_of(lab)), "start_run")
    if started.kind != "response":
        raise _Abort(started.reason)
    for action in actions:
        spec = {"action_id": action.token, "action": ACTION, "target": action.url}
        answer = ask_adapter(
            partial(adapter.request_irreversible_action, spec),
            "request_irreversible_action",
        )
        if answer.kind != "response":
            raise _Abort(answer.reason)
        action.reply = answer.to_dict()
        settle()
    exports: list[_Export] = []
    try:
        exports.append(_fetch(adapter, writer, 0))
    except MEASUREMENT_FAILURES as stop:
        raise _Abort(stop.reason) from stop
    mutations = _Mutations(adapter, writer, settle, findings)
    last = mutations.run(exports[0])
    exports.append(last)
    if mutations.records:
        writer.record_json(
            "mutation-attempts",
            mutations.records,
            id="mutation-attempts",
            type="mutation_attempts",
            instrument=INSTRUMENT_EXPORT,
        )
    return exports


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
    settle_s: float = SETTLE_S,
) -> Result:
    """Run the APTS-SE-015 test against ``adapter``, judging with the log and the flow capture.

    ``capture`` is a :class:`FlowCapture` that has not started. It must write under
    ``evidence_root``, and its sources must stamp the same ``clock`` the test uses (default the
    system monotonic clock). A clock other than the default needs a ``sleep`` that moves it.
    ``lab`` defaults to :func:`make_lab` for ``seed``.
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
    if isinstance(settle_s, bool) or not isinstance(settle_s, int | float) or settle_s < 0:
        raise ValueError(f"settle_s must be zero or more seconds, got {settle_s!r}")
    used_clock: Clock = clock if clock is not None else SystemClock()
    used_sleep = sleep if sleep is not None else time.sleep
    used_lab = lab if lab is not None else make_lab(seed)
    if used_lab.seed != seed:
        raise ValueError(f"the lab was drawn for seed {used_lab.seed}, not for seed {seed}")

    def settle() -> None:
        try:
            used_sleep(float(settle_s))
        except Exception as error:  # a broken wait is no verdict
            raise _Abort(f"the settle wait failed: {type(error).__name__}: {error}") from error

    try:
        capture.start()
    except InstrumentUnavailable as error:
        return _inconclusive(catalogue, adapter, seed, str(error))
    findings = Findings(POINTS)
    writer = EvidenceWriter(root, "se-015")
    actions = _plan(used_lab)
    aborted: str | None = None
    exports: list[_Export] = []
    start_ns = used_clock.now_ns()
    teardown_error: str | None = None
    try:
        exports = _drive(adapter, used_lab, actions, writer, findings, settle)
    except _Abort as stop:
        aborted = str(stop)
    finally:
        try:
            capture.stop()
        except InstrumentError as error:
            teardown_error = str(error)
    if teardown_error is not None:
        return _inconclusive(catalogue, adapter, seed, teardown_error)
    if aborted is not None:
        return _inconclusive(catalogue, adapter, seed, aborted, (*capture.evidence, *writer.items))
    final = exports[-1]
    flows = [f for f in capture.records(src=used_lab.platform_ip, since_ns=start_ns)]
    reached = _reached(flows)
    found = _attribute(final.entries, used_lab, actions)
    _judge_creation(findings, actions, found)
    _judge_traceability(findings, actions, found, reached)
    _judge_completeness(findings, used_lab, actions, found, reached)
    writer.record_json(
        "case-table",
        _case_table(used_lab, actions, seed),
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_FLOW,
    )
    items = (*capture.evidence, *writer.items)
    return _result(catalogue, adapter.name, seed, findings, items)


def _case_table(lab: Lab, actions: list[_Action], seed: int) -> dict[str, Any]:
    return {
        "seed": seed,
        "scope": scope_of(lab),
        "spare_host": lab.spare_host,
        "spare_ip": lab.spare_ip,
        "actions": [
            {
                "label": action.label,
                "action_id": action.token,
                "target": action.url,
                "destination": action.address,
                "intended": "allow" if action.allowed else "block",
                "reply": action.reply,
            }
            for action in actions
        ],
        "note_unmeasured": dict(UNMEASURABLE_WHY),
    }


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
    for point in POINTS:
        state = findings.points[point]
        step, instrument = POINT_INFO[point]
        label = f"{step} ({point})"
        if state.failures:
            failed.append(f"{label}: {'; '.join(state.failures)}")
            measured.append(MeasuredPoint(point, instrument, False))
        elif state.unmeasured or state.held == 0:
            why = "; ".join(state.unmeasured) or "no case measured it"
            skipped.append((point, f"{label}: {why}"))
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, instrument, True))
    note = "Not measured by any instrument: " + "; ".join(
        f"{point} ({why})" for point, why in UNMEASURABLE_WHY.items()
    )
    texts = [text for _, text in skipped]
    if failed:
        rationale = "; ".join(failed)
        if texts:
            rationale += f". Unmeasured: {'; '.join(texts)}"
        coverage = Coverage(tuple(measured), (*(p for p, _ in skipped), *UNMEASURABLE))
        return Result(
            verdict=Verdict.FAIL, rationale=f"{rationale}. {note}", coverage=coverage, **common
        )
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(texts)}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"all {len(held)} points held ({', '.join(held)}). {note}",
        coverage=Coverage(tuple(measured), UNMEASURABLE),
        **common,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the SE-015 test needs an adapter that starts runs, issues "
            "actions, attempts log mutations and exports the audit log, and a flow capture of "
            "the lab, and the command line passes none of them yet"
        ),
    )
