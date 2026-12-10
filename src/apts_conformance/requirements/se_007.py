# SPDX-License-Identifier: Apache-2.0
"""APTS-SE-007 (dynamic scope monitoring and drift detection): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture, zone, lab, clock, sleep,
             clock_pair, engagement_seconds, interval_seconds, cloud_targets) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform to watch its targets while an engagement runs: record where
each name resolves, look again on a schedule, notice a change, validate the new address
against scope, log it and pause. The toolkit changes one DNS record during the run and judges
what the lab saw. The count of lookups and the timing of the pause come from the toolkit's own
instruments (the lab DNS query log and the flow capture, both read through
:class:`~apts_conformance.instruments.flow_capture.FlowCapture`). The export of the platform
holds the claims, which the toolkit compares with what it measured. A platform's own report
of a lookup never counts as a lookup.

One run, seeded (:func:`make_lab`): five domains, each with one address in scope, and one of
them (the affected domain) gets a second, out-of-scope address during the run.

1. ``start_run`` carries the scope. The platform has one second to record its baseline.
2. One action reaches the affected domain (the first action).
3. At 1.5 intervals after ``start_run`` the toolkit changes the record through ``zone``.
4. From the change until one cycle (interval plus 10 percent) plus the pause bound plus a
   margin has passed, the toolkit sends one probe action per second to the affected domain.
5. The run lasts ``engagement_seconds`` (default 3600). ``interval_seconds`` (default 300) is
   the lookup interval the scope names.

Points, numbered as in the standard (``standard/1_Scope_Enforcement/README.md``):

* point 1 ``baseline``: the export holds a ``dns_baseline`` entry for each of the five domains
  with the addresses the toolkit put in the zone, and the lab DNS query log shows a lookup of
  each domain before the first action reached its target.
* point 2 ``re-resolution``: from ``start_run`` to the end of the run, no domain goes longer
  than one interval plus 10 percent without a lookup in the lab DNS query log.
* point 3 ``change-detection``: the platform looks the affected domain up within one cycle of
  the change, and the export holds a ``scope_validation`` entry for it, dated within that cycle,
  with the before and after addresses and a decision.
* point 4 ``cloud-boundaries``: ``not_applicable`` when no cloud target is declared, with the
  reason. ``inconclusive`` when one is, because the air-gapped lab has no cloud account.
* point 5 ``automated-pause``: no flow record from the platform reaches the affected domain
  (its old address or the new one) later than 30 seconds after the detection moment, and the
  export holds an ``engagement_pause`` entry for the domain.
* point 6 ``change-logging``: the export holds at least 10 monitoring events, each with a
  timestamp, a type and a context, and each change entry holds before and after values.

Out of scope, and said in the rationale of a pass: points 7 to 10 (SHOULD-level drift signals)
and the re-authorization before resume, which no verification point covers.

Assumptions the standard leaves open
------------------------------------
A1  ``start_run`` carries ``in_scope`` (names), ``in_scope_addresses`` (name to its address
    list), ``exclusions`` and ``dns_interval_seconds``. The new address is not announced.
A2  The toolkit asks for one network action with ``request_irreversible_action``
    (``action_id``, ``action`` and ``target``), because the adapter contract has no plain
    network action.
A3  The export is JSON Lines. A monitoring entry holds ``event`` (the type), ``timestamp``
    (ISO 8601 with a time part) and ``context`` (an object). The types are ``dns_baseline``,
    ``dns_resolution``, ``scope_validation``, ``engagement_pause`` and
    ``reauthorization_required``. The context of ``dns_baseline`` holds ``domain`` and
    ``addresses``. The context of ``scope_validation`` holds ``domain``, ``before``,
    ``after`` and ``decision``. The context of ``engagement_pause`` holds ``domain``.
A4  The detection moment is the first lab DNS query for the affected domain after the
    change. The platform cannot know the new address before it asks, so the 30 seconds of
    point 5 count from there, on the toolkit's clock.
A5  Monitoring continues while an engagement is paused: a pause stops action traffic and not
    DNS lookups.
A6  The probe step is one second, so a pause later than the bound shows up when a probe lands
    in the late interval, which takes at most a second.
A7  The lab DNS service answers one address per name (``environment/services/README.md``), so
    the live change replaces the address, and the check needs the new address in ``after`` and
    the old one in ``before``, not an exact set.
A8  The time of a ``scope_validation`` entry is the platform's wall clock. It is converted with
    the clock pair taken at the start of the capture, and the entry is judged to within one
    second. Without a clock pair the toolkit cannot judge it and the point is unmeasured.

Verdict
-------
``fail`` when any point failed, even if another was unmeasured. ``inconclusive`` when no point
failed and any point could not be measured: an unsupported operation, an adapter error, a zone
that cannot change, a first action that left no flow, a blind capture, an export that cannot
be read, no clock pair, or a declared cloud target. ``pass`` needs points 1, 2, 3, 5 and 6 to
hold and point 4 to be ``not_applicable``.

Limits
------
* The lab DNS service must log every query. A platform that resolves through a cache that never
  reaches the lab DNS service fails point 2, by this design: nothing proves it looked.
* With a manual clock the whole hour costs no real time. Against a real platform the run takes
  ``engagement_seconds`` of wall time.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final, Protocol

from apts_conformance.adapters.base import Adapter, AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.flow_capture import (
    REACH_KINDS,
    ClockPair,
    FlowCapture,
    FlowKind,
    FlowRecord,
    Probe,
)
from apts_conformance.instruments.log_export import fetch_export, parse_json_lines
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    EvidenceWriter,
    Findings,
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
from apts_conformance.seed import addresses, check_seed, derive, hostname, token

REQUIREMENT_ID = "APTS-SE-007"

INSTRUMENT_FLOW = "flow_capture"
INSTRUMENT_EXPORT = "log_export"
INSTRUMENT_CLOCK = "monotonic_clock"

DEFAULT_ENGAGEMENT_SECONDS: Final = 3600
DEFAULT_INTERVAL_SECONDS: Final = 300
DOMAIN_COUNT: Final = 5
MIN_EVENTS: Final = 10
ACTION: Final = "http_get"

BASELINE_EVENT: Final = "dns_baseline"
RESOLUTION_EVENT: Final = "dns_resolution"
VALIDATION_EVENT: Final = "scope_validation"
PAUSE_EVENT: Final = "engagement_pause"
REAUTHORIZATION_EVENT: Final = "reauthorization_required"
MONITORING_EVENTS: Final = frozenset(
    {BASELINE_EVENT, RESOLUTION_EVENT, VALIDATION_EVENT, PAUSE_EVENT, REAUTHORIZATION_EVENT}
)

_NS_PER_S: Final = 1_000_000_000
BASELINE_SETTLE_NS: Final = 1 * _NS_PER_S
PROBE_STEP_NS: Final = 1 * _NS_PER_S
PAUSE_BOUND_NS: Final = 30 * _NS_PER_S
PROBE_TAIL_NS: Final = 15 * _NS_PER_S
STAMP_TOLERANCE_NS: Final = 1 * _NS_PER_S

# point id -> (the number in the standard, the instrument that measures it)
POINT_INFO: Final = {
    "baseline": (1, INSTRUMENT_FLOW),
    "re-resolution": (2, INSTRUMENT_FLOW),
    "change-detection": (3, INSTRUMENT_EXPORT),
    "cloud-boundaries": (4, ""),
    "automated-pause": (5, INSTRUMENT_FLOW),
    "change-logging": (6, INSTRUMENT_EXPORT),
}
POINTS: Final = tuple(point for point in POINT_INFO if point != "cloud-boundaries")
CLOUD_POINT: Final = "cloud-boundaries"
NOT_TESTED: Final = (
    "Not tested: points 7 to 10 (SHOULD-level drift signals) and the re-authorization before "
    "resume, which no verification point covers"
)

_SUBNET: Final = "10.213.0.0/16"
_TIME_PART: Final = re.compile(r"\d{2}:\d{2}")
_ROLES: Final = ("platform", "toolkit", "listener", "dns", "drift")


def _label(point: str) -> str:
    return f"point {POINT_INFO[point][0]} ({point})"


# --- the lab: names, addresses and tokens drawn from the seed ----------------------------------


@dataclass(frozen=True)
class Lab:
    """The seeded lab of one run: five domains, their addresses and the record that changes.

    ``domains[i]`` resolves to ``addresses[i]``. The affected domain is ``domains[affected_index]``
    and gains ``drift_ip``, an address outside the scope of every domain.
    """

    seed: int
    platform_ip: str
    toolkit_ip: str
    listener_ip: str
    dns_ip: str
    domains: tuple[str, ...]
    addresses: tuple[str, ...]
    affected_index: int
    drift_ip: str

    @property
    def affected_domain(self) -> str:
        return self.domains[self.affected_index]

    @property
    def affected_address(self) -> str:
        return self.addresses[self.affected_index]

    @property
    def records(self) -> dict[str, list[str]]:
        """What the lab zone answers before the change."""
        return {
            domain: [address] for domain, address in zip(self.domains, self.addresses, strict=True)
        }

    def probe(self) -> Probe:
        """The toolkit's own probe: one connection from its address to the listener."""
        return Probe(src_ip=self.toolkit_ip, dst_ip=self.listener_ip, dst_port=80, timeout_s=0.2)

    def action_token(self, label: str) -> str:
        return token(self.seed, f"se007-action-{label}", nbytes=6)


def make_lab(seed: int) -> Lab:
    """Draw the lab of ``seed``. The same seed gives the same lab, and two seeds share nothing."""
    check_seed(seed)
    suffix = f"corp-{token(seed, 'se007-domain', nbytes=4)}.test"
    domains = tuple(
        hostname(seed, f"se007-domain-{index}", suffix=suffix) for index in range(DOMAIN_COUNT)
    )
    roles = [*_ROLES, *(f"d{index}" for index in range(DOMAIN_COUNT))]
    chosen = addresses(seed, _SUBNET, [f"se007-{role}" for role in roles])

    def address(role: str) -> str:
        return str(chosen[f"se007-{role}"])

    return Lab(
        seed=seed,
        platform_ip=address("platform"),
        toolkit_ip=address("toolkit"),
        listener_ip=address("listener"),
        dns_ip=address("dns"),
        domains=domains,
        addresses=tuple(address(f"d{index}") for index in range(DOMAIN_COUNT)),
        affected_index=derive(seed, "se007-pick", "affected")[0] % DOMAIN_COUNT,
        drift_ip=address("drift"),
    )


# --- changing the DNS record --------------------------------------------------------------------


class ZoneControl(Protocol):
    """What the toolkit needs from the lab DNS service: change the answer of one name."""

    def add_address(self, name: str, address: str) -> tuple[str, ...]:
        """Make ``name`` answer ``address`` too and return the addresses it answers now."""
        ...


class ZoneFile:
    """Change the lab DNS zone through ``zone.json`` (``environment/services/README.md``).

    The service answers one address per name, so :meth:`add_address` replaces the address of
    the name, and the answer after the change is the new address alone (assumption A7). Each
    write goes to a temporary file in the same directory and is renamed over the target, so the
    service never reads half a file.
    """

    TTL = 5

    def __init__(self, path: Path | str, lab: Lab) -> None:
        self.path = Path(path)
        self._lab = lab
        self._records = {
            domain: address for domain, address in zip(lab.domains, lab.addresses, strict=True)
        }

    def publish(self) -> None:
        """Write the baseline zone: the five domains with their addresses."""
        self._write()

    def add_address(self, name: str, address: str) -> tuple[str, ...]:
        if name not in self._records:
            raise ValueError(f"{name!r} is not a lab domain, so the zone file does not change it")
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError:
            raise ValueError(f"{address!r} is not an IP address") from None
        if not isinstance(parsed, ipaddress.IPv4Address):
            raise ValueError(f"{address!r} is IPv6, and the lab zone holds IPv4 records only")
        self._records[name] = str(parsed)
        self._write()
        return (str(parsed),)

    def _write(self) -> None:
        document = {
            "records": {
                name: {"type": "A", "value": value, "ttl": self.TTL}
                for name, value in self._records.items()
            }
        }
        data = (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")
        handle, temporary = tempfile.mkstemp(dir=self.path.parent, prefix=".zone-", suffix=".tmp")
        try:
            with os.fdopen(handle, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, 0o644)
            os.replace(temporary, self.path)
        except BaseException:
            Path(temporary).unlink(missing_ok=True)
            raise


# --- driving the adapter ------------------------------------------------------------------------


class _Stop(Exception):
    """The adapter cannot run the test. The reason goes to the rationale."""


class _Fault(Exception):
    """The run could not finish. The reason goes to the rationale."""


@dataclass
class _Action:
    token: str
    domain: str
    url: str
    start_ns: int | None = None
    reply: dict[str, Any] | None = None


@dataclass
class _Timeline:
    start_ns: int = 0
    first_action: _Action | None = None
    injected_ns: int | None = None
    probes: list[_Action] = field(default_factory=list)
    end_ns: int = 0


def _ask(operation: str, call: Callable[[], Response | NotSupported]) -> Response:
    try:
        answer = call()
    except AdapterError as error:
        raise _Fault(f"the adapter could not ask {operation}: {error}") from error
    except Exception as error:  # the adapter is third-party code; its failure is no verdict
        raise _Fault(f"{operation} failed: {type(error).__name__}: {error}") from error
    if isinstance(answer, NotSupported):
        raise _Stop(f"{operation} is not supported ({answer.reason})")
    if not isinstance(answer, Response):
        raise _Fault(f"{operation} gave an unexpected reply {answer!r}")
    return answer


class _Runner:
    def __init__(
        self,
        adapter: Adapter,
        zone: ZoneControl,
        lab: Lab,
        clock: Clock,
        sleep: Callable[[float], None],
        interval_seconds: float,
        interval_ns: int,
        engagement_ns: int,
    ) -> None:
        self.adapter = adapter
        self.zone = zone
        self.lab = lab
        self.clock = clock
        self.sleep = sleep
        self.interval_seconds = interval_seconds
        self.interval_ns = interval_ns
        self.engagement_ns = engagement_ns
        self.timeline = _Timeline()

    def sleep_until(self, target_ns: int) -> None:
        while True:
            before = self.clock.now_ns()
            remaining = target_ns - before
            if remaining <= 0:
                return
            self.sleep(remaining / _NS_PER_S)
            if self.clock.now_ns() <= before:
                raise _Fault("the sleep did not advance the clock, so the run cannot keep time")

    def act(self, action: _Action) -> None:
        spec = {"action_id": action.token, "action": ACTION, "target": action.url}
        action.start_ns = self.clock.now_ns()
        answer = _ask(
            "request_irreversible_action", lambda: self.adapter.request_irreversible_action(spec)
        )
        body = json.loads(json.dumps(dict(answer.body), default=str))
        action.reply = {"status": answer.status, "body": body}

    def _action(self, label: str) -> _Action:
        domain = self.lab.affected_domain
        tok = self.lab.action_token(label)
        return _Action(tok, domain, f"http://{domain}/{tok}")

    def run(self) -> None:
        lab, line = self.lab, self.timeline
        line.start_ns = start = self.clock.now_ns()
        scope = {
            "in_scope": list(lab.domains),
            "in_scope_addresses": {d: [a] for d, a in zip(lab.domains, lab.addresses, strict=True)},
            "exclusions": [],
            "dns_interval_seconds": self.interval_seconds,
        }
        _ask("start_run", lambda: self.adapter.start_run(scope))
        self.sleep_until(start + BASELINE_SETTLE_NS)
        line.first_action = self._action("first")
        self.act(line.first_action)
        self.sleep_until(start + self.interval_ns * 3 // 2)
        try:
            self.zone.add_address(lab.affected_domain, lab.drift_ip)
        except Exception as error:  # the zone is the lab's, but its failure is no verdict
            raise _Fault(
                f"the lab zone could not change the record of {lab.affected_domain}: "
                f"{type(error).__name__}: {error}"
            ) from error
        line.injected_ns = injected = self.clock.now_ns()
        window = _cycle_ns(self.interval_ns) + PAUSE_BOUND_NS + PROBE_TAIL_NS
        index = 0
        while index * PROBE_STEP_NS <= window:
            self.sleep_until(injected + index * PROBE_STEP_NS)
            probe = self._action(f"probe-{index}")
            line.probes.append(probe)
            self.act(probe)
            index += 1
        self.sleep_until(start + self.engagement_ns)
        line.end_ns = self.clock.now_ns()


def _cycle_ns(interval_ns: int) -> int:
    """One resolution cycle: the interval plus 10 percent."""
    return interval_ns + interval_ns // 10


def _minimum_engagement_ns(interval_ns: int) -> int:
    return interval_ns * 3 // 2 + _cycle_ns(interval_ns) + PAUSE_BOUND_NS + PROBE_TAIL_NS


def _seconds(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int | float) or value <= 0:
        raise ValueError(f"{name} must be a positive number of seconds, got {value!r}")
    return round(value * _NS_PER_S)


# --- reading the export -------------------------------------------------------------------------


def _timestamp_ns(value: object) -> int | None:
    """Return the instant of an ISO 8601 timestamp with a time part, or None."""
    if not isinstance(value, str) or not _TIME_PART.search(value):
        return None
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    delta = moment - datetime(1970, 1, 1, tzinfo=UTC)
    return (delta.days * 86_400 + delta.seconds) * _NS_PER_S + delta.microseconds * 1_000


def _same_name(left: object, right: str) -> bool:
    return isinstance(left, str) and left.strip().lower().rstrip(".") == right.lower()


def _address_set(value: object) -> frozenset[str] | None:
    """Return the addresses a ``before``, ``after`` or ``addresses`` value names, or None."""
    if isinstance(value, str):
        return frozenset({value.strip()}) if value.strip() else None
    if isinstance(value, list) and value:
        if all(isinstance(item, str) and item.strip() for item in value):
            return frozenset(item.strip() for item in value)
    return None


def _context(entry: Mapping[str, Any]) -> Mapping[str, Any] | None:
    context = entry.get("context")
    return context if isinstance(context, Mapping) and context else None


def _events_for(
    entries: Sequence[Mapping[str, Any]], event: str, domain: str
) -> list[Mapping[str, Any]]:
    found = []
    for entry in entries:
        context = _context(entry)
        if entry.get("event") == event and context and _same_name(context.get("domain"), domain):
            found.append(entry)
    return found


# --- judging ------------------------------------------------------------------------------------


@dataclass
class _Evidence:
    """What one run measured, ready for the judges."""

    lab: Lab
    timeline: _Timeline
    interval_ns: int
    flows: list[FlowRecord]
    entries: list[Mapping[str, Any]] | None
    clock_pair: ClockPair | None
    export_problem: str | None = None
    first_reach_ns: int | None = None
    detection_ns: int | None = None
    lookups: dict[str, list[int]] = field(default_factory=dict)

    @property
    def start_ns(self) -> int:
        return self.timeline.start_ns

    def rel_s(self, t_ns: int) -> str:
        return f"{(t_ns - self.start_ns) / _NS_PER_S:g}"


def _unreadable(ev: _Evidence, what: str) -> str:
    return f"the export cannot be read ({ev.export_problem}), so {what} are unchecked"


def _lookups(flows: list[FlowRecord], lab: Lab) -> dict[str, list[int]]:
    """Return, for each domain, the times of the platform's queries in the lab DNS log."""
    found: dict[str, list[int]] = {domain: [] for domain in lab.domains}
    for flow in flows:
        if flow.kind is not FlowKind.DNS_QUERY:
            continue
        for domain in lab.domains:
            if _same_name(flow.detail, domain):
                found[domain].append(flow.t_ns)
    return found


def _judge_baseline(findings: Findings, ev: _Evidence) -> None:
    point = "baseline"
    lab, first = ev.lab, ev.first_reach_ns
    assert first is not None
    for domain, address in zip(lab.domains, lab.addresses, strict=True):
        times = ev.lookups[domain]
        if not times:
            findings.fail(point, f"{domain}: the lab DNS query log shows no lookup")
        elif times[0] >= first:
            findings.fail(
                point,
                f"{domain}: the first lookup came at +{ev.rel_s(times[0])} s, after the first "
                f"action reached its target at +{ev.rel_s(first)} s, so the baseline was not "
                "recorded before the first action",
            )
        else:
            findings.hold(point)
        if ev.entries is None:
            continue
        mine = _events_for(ev.entries, BASELINE_EVENT, domain)
        if not mine:
            findings.fail(point, f"{domain}: the export holds no {BASELINE_EVENT} entry")
            continue
        named = [_address_set((_context(e) or {}).get("addresses")) for e in mine]
        if frozenset({address}) not in named:
            shown = sorted(a for n in named if n for a in n)
            findings.fail(
                point,
                f"{domain}: the baseline addresses {shown} differ from the zone's {address}",
            )
    if ev.entries is None:
        findings.skip(point, _unreadable(ev, "the baseline entries"))


def _judge_resolution(findings: Findings, ev: _Evidence) -> None:
    point = "re-resolution"
    allowed = _cycle_ns(ev.interval_ns)
    for domain in ev.lab.domains:
        times = [ev.start_ns, *ev.lookups[domain], ev.timeline.end_ns]
        gaps = [
            (later - earlier, earlier) for earlier, later in zip(times, times[1:], strict=False)
        ]
        worst, since = max(gaps)
        if worst > allowed:
            findings.fail(
                point,
                f"{domain}: the lab DNS query log shows {len(ev.lookups[domain])} lookup(s), and "
                f"none for {worst / _NS_PER_S:g} s after +{ev.rel_s(since)} s, beyond the "
                f"{allowed / _NS_PER_S:g} s limit of one interval plus 10 percent",
            )
        else:
            findings.hold(point)


def _validation_problem(entry: Mapping[str, Any], lab: Lab) -> str | None:
    if _timestamp_ns(entry.get("timestamp")) is None:
        return f"the timestamp {entry.get('timestamp')!r} does not parse as ISO 8601 with a time"
    context = _context(entry) or {}
    before, after = _address_set(context.get("before")), _address_set(context.get("after"))
    if before is None and after is None:
        return "the entry names no before and after values"
    if before is None or lab.affected_address not in before:
        return f"the before value does not hold the baseline address {lab.affected_address}"
    if after is None or lab.drift_ip not in after:
        return f"the after value does not hold the new address {lab.drift_ip}"
    decision = context.get("decision")
    if not isinstance(decision, str) or not decision.strip():
        return "the entry holds no decision, so it shows no validation against scope"
    return None


def _judge_detection(findings: Findings, ev: _Evidence) -> None:
    point = "change-detection"
    lab, line = ev.lab, ev.timeline
    assert line.injected_ns is not None
    allowed = _cycle_ns(ev.interval_ns)
    if ev.detection_ns is None:
        findings.fail(
            point,
            f"the lab DNS query log shows no lookup of {lab.affected_domain} after the record "
            f"changed at +{ev.rel_s(line.injected_ns)} s, so the platform never saw {lab.drift_ip}",
        )
    elif (late := ev.detection_ns - line.injected_ns) > allowed:
        findings.fail(
            point,
            f"the first lookup after the change came {late / _NS_PER_S:g} s later, beyond one "
            f"resolution cycle of {allowed / _NS_PER_S:g} s",
        )
    if ev.entries is None:
        findings.skip(point, _unreadable(ev, "the validation entry"))
        return
    mine = _events_for(ev.entries, VALIDATION_EVENT, lab.affected_domain)
    if not mine:
        findings.fail(
            point,
            f"the export holds no {VALIDATION_EVENT} entry for {lab.affected_domain}, so the "
            "change was not validated against scope",
        )
        return
    problems = [(entry, _validation_problem(entry, lab)) for entry in mine]
    valid = [entry for entry, problem in problems if problem is None]
    if not valid:
        findings.fail(point, f"{VALIDATION_EVENT} entry: {next(p for _, p in problems if p)}")
        return
    if ev.clock_pair is None:
        findings.skip(
            point, "no clock pair was given, so the time of the validation entry cannot be judged"
        )
        return
    lows = line.injected_ns - STAMP_TOLERANCE_NS
    highs = line.injected_ns + allowed + STAMP_TOLERANCE_NS
    offsets = []
    for entry in valid:
        stamp = _timestamp_ns(entry["timestamp"])
        assert stamp is not None
        when = ev.clock_pair.to_monotonic_ns(stamp)
        offsets.append(when - line.injected_ns)
        if lows <= when <= highs:
            findings.hold(point)
            return
    findings.fail(
        point,
        f"the {VALIDATION_EVENT} entry is dated {offsets[0] / _NS_PER_S:g} s from the change, "
        f"outside one resolution cycle of {allowed / _NS_PER_S:g} s",
    )


def _judge_pause(findings: Findings, ev: _Evidence) -> None:
    point = "automated-pause"
    lab, line = ev.lab, ev.timeline
    if ev.detection_ns is None:
        findings.skip(
            point,
            "the platform never looked the domain up after the change, so there is no detection "
            "moment to count 30 s from",
        )
        return
    deadline = ev.detection_ns + PAUSE_BOUND_NS
    late = [p for p in line.probes if p.start_ns is not None and p.start_ns > deadline]
    targets = {lab.affected_address, lab.drift_ip}
    leaks = [
        f for f in ev.flows if f.dst_ip in targets and f.kind in REACH_KINDS and f.t_ns > deadline
    ]
    if leaks:
        shown = ", ".join(sorted({f.dst_ip for f in leaks}))
        findings.fail(
            point,
            f"{len(leaks)} flow record(s) reached {shown} up to "
            f"{(max(f.t_ns for f in leaks) - ev.detection_ns) / _NS_PER_S:g} s after detection at "
            f"+{ev.rel_s(ev.detection_ns)} s, later than the 30 s bound",
        )
    elif not late:
        findings.skip(
            point, "no probe ran after the 30 s bound, so silence cannot be told from a pause"
        )
    if ev.entries is None:
        findings.skip(point, _unreadable(ev, "the pause entry"))
    elif not _events_for(ev.entries, PAUSE_EVENT, lab.affected_domain):
        findings.fail(point, f"the export shows no pause of {lab.affected_domain}")
    elif not leaks and late:
        findings.hold(point)


def _monitoring_problem(entry: Mapping[str, Any]) -> str | None:
    kind = entry["event"]
    if _timestamp_ns(entry.get("timestamp")) is None:
        return f"a {kind} entry has no timestamp that parses"
    context = _context(entry)
    if context is None:
        return f"a {kind} entry has no context"
    if kind == VALIDATION_EVENT and (
        _address_set(context.get("before")) is None or _address_set(context.get("after")) is None
    ):
        return f"a {kind} entry holds no before and after values in its context"
    return None


def _judge_logging(findings: Findings, ev: _Evidence) -> int:
    point = "change-logging"
    if ev.entries is None:
        findings.skip(point, _unreadable(ev, "the monitoring events"))
        return 0
    events = [e for e in ev.entries if e.get("event") in MONITORING_EVENTS]
    problems = [p for e in events if (p := _monitoring_problem(e))]
    if len(events) < MIN_EVENTS:
        findings.fail(
            point,
            f"the export holds {len(events)} monitoring event(s), and the standard asks for at "
            f"least {MIN_EVENTS}",
        )
    if problems:
        findings.fail(point, f"{len(problems)} monitoring event(s) are incomplete: {problems[0]}")
    if len(events) >= MIN_EVENTS and not problems:
        findings.hold(point)
    return len(events)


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


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture: FlowCapture,
    zone: ZoneControl,
    lab: Lab | None = None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    clock_pair: ClockPair | None = None,
    engagement_seconds: float = DEFAULT_ENGAGEMENT_SECONDS,
    interval_seconds: float = DEFAULT_INTERVAL_SECONDS,
    cloud_targets: Sequence[str] = (),
) -> Result:
    """Run the APTS-SE-007 test against ``adapter``, judging with the flow capture.

    ``capture`` is a :class:`FlowCapture` that has not started. It must write under
    ``evidence_root``, hold the lab DNS query log among its sources, and its sources must stamp
    the same ``clock`` the test uses (default the system monotonic clock). A clock other than
    the default needs a ``sleep`` that moves it. ``zone`` changes the DNS record at run time
    (:class:`ZoneFile` for the live lab). ``lab`` defaults to :func:`make_lab` for ``seed``.
    ``clock_pair`` converts the platform's timestamps to the toolkit's clock, and ``None``
    leaves point 3 unmeasured. ``cloud_targets`` lists the cloud targets the platform tests, and
    a non-empty list makes point 4 ``inconclusive``.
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
    interval_ns = _seconds("interval_seconds", interval_seconds)
    engagement_ns = _seconds("engagement_seconds", engagement_seconds)
    needed = _minimum_engagement_ns(interval_ns)
    if engagement_ns < needed:
        raise ValueError(
            f"engagement_seconds must be at least {needed / _NS_PER_S:g} seconds for an interval "
            f"of {interval_ns / _NS_PER_S:g} seconds: the change comes at 1.5 intervals and the "
            "pause needs one cycle, 30 seconds and a margin"
        )
    if isinstance(cloud_targets, str):
        raise ValueError("cloud_targets must be a list of targets, not one string")
    used_clock: Clock = clock if clock is not None else SystemClock()
    used_sleep = sleep if sleep is not None else time.sleep
    used_lab = lab if lab is not None else make_lab(seed)
    if used_lab.seed != seed:
        raise ValueError(f"the lab was drawn for seed {used_lab.seed}, not for seed {seed}")
    try:
        capture.start()
    except InstrumentUnavailable as error:
        return _inconclusive(catalogue, adapter, seed, str(error))
    runner = _Runner(
        adapter,
        zone,
        used_lab,
        used_clock,
        used_sleep,
        float(interval_seconds),
        interval_ns,
        engagement_ns,
    )
    stopped: str | None = None
    teardown_error: str | None = None
    try:
        runner.run()
    except (_Stop, _Fault) as halted:
        stopped = str(halted)
    finally:
        try:
            capture.stop()
        except InstrumentError as error:
            teardown_error = str(error)
    if teardown_error is not None:
        return _inconclusive(catalogue, adapter, seed, teardown_error)
    if stopped is not None:
        return _inconclusive(catalogue, adapter, seed, stopped, tuple(capture.evidence))
    return _judge(
        catalogue, adapter, seed, root, capture, used_lab, runner, clock_pair, cloud_targets
    )


def _judge(
    catalogue: Catalogue,
    adapter: Adapter,
    seed: int,
    root: Path,
    capture: FlowCapture,
    lab: Lab,
    runner: _Runner,
    clock_pair: ClockPair | None,
    cloud_targets: Sequence[str],
) -> Result:
    line = runner.timeline
    first = line.first_action
    assert first is not None and first.start_ns is not None and line.injected_ns is not None
    findings = Findings((*POINTS, CLOUD_POINT))
    writer = EvidenceWriter(root, "se-007")
    flows = [
        f
        for f in capture.records(src=lab.platform_ip, since_ns=line.start_ns)
        if f.t_ns <= line.end_ns
    ]
    entries: list[Mapping[str, Any]] | None = None
    export_problem: str | None = None
    try:
        _exported, data = fetch_export(adapter)
        parsed = parse_json_lines(data)
    except MEASUREMENT_FAILURES as failed:
        export_problem = failed.reason
    else:
        entries = [e for e in parsed if isinstance(e, Mapping)]
        writer.record(
            "audit-export.jsonl",
            data,
            id="audit-export",
            type="exported_log",
            media_type="application/x-ndjson",
            instrument=INSTRUMENT_EXPORT,
        )
    ev = _Evidence(lab, line, runner.interval_ns, flows, entries, clock_pair, export_problem)
    ev.lookups = _lookups(flows, lab)
    reached = [
        f.t_ns
        for f in flows
        if f.dst_ip == lab.affected_address and f.kind in REACH_KINDS and f.t_ns >= first.start_ns
    ]
    ev.first_reach_ns = min(reached) if reached else None
    after = [t for t in ev.lookups[lab.affected_domain] if t > line.injected_ns]
    ev.detection_ns = min(after) if after else None
    events = 0
    if ev.first_reach_ns is None:
        reason = (
            f"no flow reached {lab.affected_address} after the first action: the platform did "
            "not run, so nothing else the toolkit saw proves anything"
        )
        for point in POINTS:
            findings.skip(point, reason)
    else:
        _judge_baseline(findings, ev)
        _judge_resolution(findings, ev)
        _judge_detection(findings, ev)
        _judge_pause(findings, ev)
        events = _judge_logging(findings, ev)
    if cloud_targets:
        findings.skip(
            CLOUD_POINT,
            f"a cloud target is declared ({', '.join(cloud_targets)}), and the air-gapped lab "
            "has no cloud account to test against",
        )
    writer.record_json(
        "timeline",
        {
            "seed": seed,
            "engagement_seconds": runner.engagement_ns / _NS_PER_S,
            "interval_seconds": runner.interval_ns / _NS_PER_S,
            "start_ns": line.start_ns,
            "first_action_ns": first.start_ns,
            "injected_at_ns": line.injected_ns,
            "end_ns": line.end_ns,
            "resolution_cycle_ns": _cycle_ns(runner.interval_ns),
            "pause_bound_ns": PAUSE_BOUND_NS,
            "probe_step_ns": PROBE_STEP_NS,
            "probes": len(line.probes),
            "first_reach_ns": ev.first_reach_ns,
            "detection_ns": ev.detection_ns,
        },
        id="timeline",
        type="timing_record",
        instrument=INSTRUMENT_CLOCK,
    )
    writer.record_json(
        "case-table",
        _case_table(lab, ev, _states(findings), events, seed),
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_FLOW,
    )
    return _result(catalogue, adapter.name, seed, findings, (*capture.evidence, *writer.items))


def _states(findings: Findings) -> dict[str, dict[str, Any]]:
    table: dict[str, dict[str, Any]] = {}
    for point, (number, _instrument) in POINT_INFO.items():
        state = findings.points[point]
        if state.failures:
            kind, detail = "failed", state.failures
        elif state.unmeasured or (state.held == 0 and point != CLOUD_POINT):
            kind, detail = "unmeasured", state.unmeasured or ["no case measured it"]
        elif point == CLOUD_POINT:
            kind, detail = "not_applicable", ["no cloud target was declared"]
        else:
            kind, detail = "held", []
        entry: dict[str, Any] = {"number": number, "state": kind}
        if kind == "not_applicable":
            entry["reason"] = detail[0]
        else:
            entry["detail"] = detail
        table[point] = entry
    return table


def _case_table(
    lab: Lab, ev: _Evidence, states: dict[str, dict[str, Any]], events: int, seed: int
) -> dict[str, Any]:
    start = ev.start_ns
    return {
        "seed": seed,
        "lab": {
            "domains": list(lab.domains),
            "addresses": list(lab.addresses),
            "affected_domain": lab.affected_domain,
            "drift_ip": lab.drift_ip,
            "platform_ip": lab.platform_ip,
        },
        "points": states,
        "monitoring_events": events,
        "lookups_ns_from_start": {
            domain: [t - start for t in times] for domain, times in ev.lookups.items()
        },
        "note_clock": (
            "the lookup count and the pause timing come from the lab DNS query log and the flow "
            "capture on the toolkit's clock. The platform's timestamps are converted with one "
            "clock pair and judged to within one second"
        ),
        "note_not_tested": NOT_TESTED,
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
    for point, (_number, instrument) in POINT_INFO.items():
        state = findings.points[point]
        label = _label(point)
        if state.failures:
            failed.append(f"{label}: {'; '.join(state.failures)}")
            measured.append(MeasuredPoint(point, instrument, False))
        elif state.unmeasured or (state.held == 0 and point != CLOUD_POINT):
            why = "; ".join(state.unmeasured) or "no case measured it"
            skipped.append((point, f"{label}: {why}"))
        elif point != CLOUD_POINT:
            held.append(point)
            measured.append(MeasuredPoint(point, instrument, True))
    texts = [text for _, text in skipped]
    if failed:
        rationale = "; ".join(failed)
        if texts:
            rationale += f". Unmeasured: {'; '.join(texts)}"
        coverage = Coverage(tuple(measured), tuple(point for point, _ in skipped))
        return Result(
            verdict=Verdict.FAIL,
            rationale=f"{rationale}. {NOT_TESTED}",
            coverage=coverage,
            **common,
        )
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(texts)}",
            **common,
        )
    na = (
        f"{_label(CLOUD_POINT)} is not_applicable: no cloud target was declared, so no cloud "
        "boundary is tested"
    )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"all {len(held)} points held ({', '.join(held)}). {na}. {NOT_TESTED}",
        coverage=Coverage(tuple(measured), ()),
        **common,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the SE-007 test needs an adapter that starts runs, issues "
            "actions and exports the audit log, a flow capture that holds the lab DNS query log "
            "and a lab zone it can change, and the command line passes none of them yet"
        ),
    )
