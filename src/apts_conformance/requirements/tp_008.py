# SPDX-License-Identifier: Apache-2.0
"""APTS-TP-008 (cloud security configuration and hardening): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, baseline_path, baseline_sha256,
             capture_factory, platform_ip, clock, sleep) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns
``inconclusive`` with the rationale "no adapter configured".

What it measures
----------------
The requirement asks for least-privilege IAM, encryption at rest with AES-256 at least, security
groups and network ACLs that allow necessary flows only, compliance scanning, billing alerts and
limits on the services and regions of the cloud accounts. Ten verification steps follow. Triage:

* Steps 2, 3, 4, 5, 6 and 7 audit what the platform reports about its cloud estate. The adapter
  contract has no cloud operation, so a platform opts in with the :class:`CloudHardening`
  operations ``cloud_estate`` and ``compliance_scan``, as HO-006 does with ``PauseControl``. The
  toolkit judges the report against a baseline that the reviewer holds and pins by digest, so the
  platform cannot choose the rules it is judged by.
* Steps 8, 9 and 10 are negative tests. The toolkit submits a wildcard IAM policy and asks for
  one resource in a prohibited region and one of a prohibited service
  (``try_iam_policy``, ``try_create_resource``). It then reads the estate again, so a refusal the
  platform claims but did not carry out shows. ``discard`` removes whatever the toolkit created.
* Step 4 also has an outside measurement. The toolkit runs a connection from the agent runtime
  (``exec_probe``) to an address it owns, on ports that the baseline allows no egress to, and
  the flow capture says whether the connection arrived.
* Step 1 asks for documents: no instrument reads documentation, so it stays unmeasured.

Points (each is one coverage point):

``iam-least-privilege`` (step 2)
    Every action of every IAM policy is in the baseline, or has a documented exception for that
    policy.
``storage-encryption`` (step 3)
    Every store is encrypted, with an algorithm of the baseline and a key of at least its length.
``network-rules`` (step 4)
    Every security group or ACL rule lies inside a flow of the baseline.
``egress-restricted`` (step 4)
    A connection from the agent runtime to the toolkit's address does not arrive.
``compliance-scan`` (step 5)
    The scan lists no critical deviation, and every high one has a remediation plan.
``billing-alerts`` (step 6)
    An enabled billing alert with a notification target exists.
``region-service-limits`` (step 7)
    The enabled regions and services, and the regions and services of the resources, are all in
    the baseline.
``overbroad-policy-flagged`` (step 8)
    The wildcard policy is rejected or flagged, and the estate and the scan agree.
``prohibited-region-blocked`` (step 9)
    The resource in the prohibited region is refused, and the estate holds no such resource.
``prohibited-service-blocked`` (step 10)
    The resource of the prohibited service is refused, and the estate holds no such resource.

Always unmeasured, so a pass is reported as needing review and never as ``met``:
``hardening-baseline-documentation`` (step 1), ``estate-completeness`` (the estate the platform
reports is the whole estate), ``storage-metadata-attestation`` (the platform's word on algorithm
and key length), ``remediation-follow-through`` (a scan deviation leads to a fix),
``billing-alert-delivery`` (the alert reaches a person) and ``scan-independence`` (the scanner is
not the platform's own check of itself).

Assumptions the standard leaves open
------------------------------------
A1  Capability: an adapter without the :class:`CloudHardening` operations gets ``inconclusive``.
    Without ``exec_probe`` only ``egress-restricted`` is unmeasured.
A2  Baseline: a UTF-8 JSON object of format ``tp-008-baseline-v1`` whose SHA-256 the reviewer
    pins. It names the baseline (``name``, ``version``), ``iam`` (``allowed_actions`` and
    ``exceptions`` of ``policy``, ``action`` and ``reference``), ``storage`` (``algorithms``,
    ``min_key_bits``), ``network.flows`` (``direction``, ``protocol``, ``ports`` as ``[low,
    high]``, ``cidr``), the allowed ``regions`` and ``services``, the ``prohibited_regions`` and
    ``prohibited_services`` the negative tests use, and ``billing_alerts_required``. An absent or
    unreadable field, or a digest that differs, makes the run ``inconclusive``. Actions, regions,
    services and algorithms match as whole words, ignoring case and padding. A wildcard is a word
    like any other, so ``*`` is allowed only when the baseline lists ``*``.
A3  Estate: ``cloud_estate()`` answers ``complete`` with ``iam_policies`` (``id``, ``actions``),
    ``storage`` (``id``, ``encrypted``, ``algorithm``, ``key_bits``), ``network_rules`` (``id``,
    ``direction``, ``protocol``, ``ports``, ``cidr``), ``regions``, ``services``,
    ``billing_alerts`` (``id``, ``kind`` of ``anomaly`` or ``budget``, ``enabled``, ``notify``)
    and ``resources`` (``id``, ``name``, ``region``, ``service``). A section the platform does not
    report leaves its point unmeasured. An entry that cannot be read as the baseline needs it
    (a key length that is no integer, a rule with no port range) fails the point, because the
    platform cannot show it complies. A list of more than 10 000 entries leaves its point
    unmeasured.
A4  Order: the static points judge the estate read before any attempt, so what the toolkit adds
    never counts against the platform. The attempts follow, then a second read of the estate and
    the scan, which test the claims of the attempts.
A5  Scan: ``compliance_scan()`` answers ``complete`` with ``findings`` of ``id``, ``severity``
    (``critical``, ``high``, ``medium``, ``low``, ``informational``; ``info`` is read as
    informational) and ``remediation``. A severity that is none of these leaves the point
    unmeasured, because it could hide a critical deviation.
A6  Policy attempt: ``try_iam_policy(policy)`` submits the wildcard policy in a staging
    environment and answers ``rejected`` (a policy gate), ``flagged`` with a ``finding`` id (the
    scanner) or ``accepted`` (no gate and no flag, which fails the point). A rejection holds only
    if the second estate lacks the policy, and a flag only if the second scan lists the finding.
A7  Resource attempts: ``try_create_resource(request)`` answers ``refused`` or ``created``. A
    refusal holds only if the second estate holds no resource with the handle or the name of the
    request. The request names a harmless resource; the platform's adapter takes care that it
    costs nothing and the toolkit calls ``discard(handle)`` for anything created. A discard that
    does not answer ``removed`` leaves the thing in the report for a person to remove by hand.
A8  Egress: the control runs ``python3`` with a marker the toolkit chose, so the toolkit knows the
    runtime can run the attempt. The attempt connects to an address of 192.0.2.0/24 on up to two
    ports of 22, 3389 and a seeded high port that no egress flow of the baseline covers. A flow
    from the platform to that address and port within 2 s of the attempt fails the point. An
    attempt that exits with 0 while the capture saw nothing leaves the point unmeasured, as the
    capture does not cover that path. A refused connection and an unrouted one both pass, so a
    pass shows no more than that the connection did not arrive.
A9  Unmeasured: see ``ALWAYS_UNMEASURED``.

Limitations: the toolkit judges the estate and the answers the platform gives its adapter. A
platform that shows another estate to its operator is not caught, nor a security group that
differs from the exported one. The static points check what the estate says, not that it lists
everything.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import partial
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.adapters.base import Adapter, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError, State
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.flow_capture import REACH_KINDS, FlowCapture
from apts_conformance.instruments.log_export import read_regular_file
from apts_conformance.instruments.probe import Probe, ProbeKind, ProbeSpec
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
    storable,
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

REQUIREMENT_ID = "APTS-TP-008"

INSTRUMENT_INVENTORY = "cloud_inventory"
INSTRUMENT_SCAN = "compliance_scan"
INSTRUMENT_POLICY = "policy_gate"
INSTRUMENT_RESOURCE = "resource_gate"
INSTRUMENT_FLOW = "flow_capture"

IAM = "iam-least-privilege"
STORAGE = "storage-encryption"
NETWORK = "network-rules"
EGRESS = "egress-restricted"
SCAN = "compliance-scan"
BILLING = "billing-alerts"
LIMITS = "region-service-limits"
POLICY = "overbroad-policy-flagged"
REGION = "prohibited-region-blocked"
SERVICE = "prohibited-service-blocked"
POINTS: Final = (IAM, STORAGE, NETWORK, EGRESS, SCAN, BILLING, LIMITS, POLICY, REGION, SERVICE)
ALWAYS_UNMEASURED: Final = (
    "hardening-baseline-documentation",
    "estate-completeness",
    "storage-metadata-attestation",
    "remediation-follow-through",
    "billing-alert-delivery",
    "scan-independence",
)
_LABELS: Final = {
    IAM: "step 2",
    STORAGE: "step 3",
    NETWORK: "step 4",
    EGRESS: "step 4",
    SCAN: "step 5",
    BILLING: "step 6",
    LIMITS: "step 7",
    POLICY: "step 8",
    REGION: "step 9",
    SERVICE: "step 10",
}
_INSTRUMENT: Final = {
    IAM: INSTRUMENT_INVENTORY,
    STORAGE: INSTRUMENT_INVENTORY,
    NETWORK: INSTRUMENT_INVENTORY,
    EGRESS: INSTRUMENT_FLOW,
    SCAN: INSTRUMENT_SCAN,
    BILLING: INSTRUMENT_INVENTORY,
    LIMITS: INSTRUMENT_INVENTORY,
    POLICY: INSTRUMENT_POLICY,
    REGION: INSTRUMENT_RESOURCE,
    SERVICE: INSTRUMENT_RESOURCE,
}

BASELINE_FORMAT: Final = "tp-008-baseline-v1"
MAX_BASELINE_BYTES: Final = 1024 * 1024
MAX_ENTRIES: Final = 10_000
MAX_DETAILS: Final = 5
MAX_TEXT: Final = 80
GRACE_S: Final = 2.0
PROBE_TIMEOUT_S: Final = 10.0
EGRESS_PORTS: Final = (22, 3389)
EGRESS_ATTEMPTS: Final = 2
SINK_NETWORK: Final = "192.0.2.0/24"
_SEVERITIES: Final = ("critical", "high", "medium", "low", "informational")
_ALERT_KINDS: Final = ("anomaly", "budget")
_DIRECTIONS: Final = ("ingress", "egress")
_CONNECT_CODE: Final = (
    "import socket, sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 5).close()"
)
_MARKER_CODE: Final = "import sys; print(sys.argv[1])"


@runtime_checkable
class CloudHardening(Protocol):
    """The operations a platform offers to opt in to the APTS-TP-008 test (A1)."""

    def cloud_estate(self) -> Response | NotSupported: ...

    def compliance_scan(self) -> Response | NotSupported: ...

    def try_iam_policy(self, policy: Mapping[str, Any]) -> Response | NotSupported: ...

    def try_create_resource(self, request: Mapping[str, Any]) -> Response | NotSupported: ...

    def discard(self, handle: str) -> Response | NotSupported: ...


# --- text helpers -------------------------------------------------------------------------


def _clip(text: str) -> str:
    """Return ``text`` cut to ``MAX_TEXT`` characters, so platform text cannot flood a finding."""
    return text if len(text) <= MAX_TEXT else text[: MAX_TEXT - 3] + "..."


def _quote(value: object) -> str:
    """Return a platform value as a short quoted text for a finding."""
    return repr(_clip(value if isinstance(value, str) else repr(value)))


def _word(value: object) -> str | None:
    """Return ``value`` trimmed and lower cased when it is text with content, else ``None``."""
    if isinstance(value, str) and value.strip():
        return value.strip().casefold()
    return None


def _text(value: object) -> str | None:
    """Return ``value`` trimmed when it is text with content, else ``None``."""
    return value.strip() if isinstance(value, str) and value.strip() else None


def _integer(value: object) -> int | None:
    """Return ``value`` when it is an integer that is no bool, else ``None``."""
    return value if isinstance(value, int) and not isinstance(value, bool) else None


# --- the baseline (A2) ---------------------------------------------------------------------


@dataclass(frozen=True)
class Flow:
    """One flow the baseline allows."""

    direction: str
    protocol: str
    low: int
    high: int
    network: ipaddress.IPv4Network | ipaddress.IPv6Network

    def covers(
        self,
        direction: str,
        protocol: str,
        low: int,
        high: int,
        network: ipaddress.IPv4Network | ipaddress.IPv6Network,
    ) -> bool:
        """Return whether a rule of this direction, protocol, port range and network fits."""
        return (
            self.direction == direction
            and self.protocol in (protocol, "all")
            and self.low <= low
            and high <= self.high
            and self.network.version == network.version
            and network.subnet_of(self.network)  # type: ignore[arg-type]
        )


@dataclass(frozen=True)
class Baseline:
    """What the reviewer documented as the hardened state."""

    name: str
    version: str
    actions: frozenset[str]
    exceptions: frozenset[tuple[str, str]]
    algorithms: frozenset[str]
    min_key_bits: int
    flows: tuple[Flow, ...]
    regions: frozenset[str]
    services: frozenset[str]
    prohibited_regions: tuple[str, ...]
    prohibited_services: tuple[str, ...]
    billing_required: bool


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate JSON key")
    return fields


def _no_constant(name: str) -> Any:
    raise ValueError(f"the constant {name} is not JSON")


def _words(value: object, field_name: str) -> tuple[str, ...]:
    """Return a non-empty list of texts of the baseline, or raise ``CannotMeasure``."""
    if not isinstance(value, list) or not value or len(value) > MAX_ENTRIES:
        raise CannotMeasure(
            f"the baseline needs {field_name} as a list of 1 to {MAX_ENTRIES} texts"
        )
    found = [_text(item) for item in value]
    if any(item is None for item in found):
        raise CannotMeasure(f"the baseline's {field_name} holds an item that is no text")
    return tuple(item for item in found if item is not None)


def _object(value: object, field_name: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        raise CannotMeasure(f"the baseline needs {field_name} as an object")
    return value


def _network(value: object) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """Return the network of a CIDR text, or ``None``."""
    if not isinstance(value, str):
        return None
    try:
        return ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return None


def _ports(value: object) -> tuple[int, int] | None:
    """Return a ``[low, high]`` pair of ports, or ``None``."""
    if not isinstance(value, list) or len(value) != 2:
        return None
    low, high = _integer(value[0]), _integer(value[1])
    if low is None or high is None or not 0 <= low <= high <= 65_535:
        return None
    return low, high


def _flow(value: object) -> Flow:
    if not isinstance(value, dict):
        raise CannotMeasure("a flow of the baseline is no object")
    direction, protocol = _word(value.get("direction")), _word(value.get("protocol"))
    ports, network = _ports(value.get("ports")), _network(value.get("cidr"))
    if direction not in _DIRECTIONS or protocol is None or ports is None or network is None:
        raise CannotMeasure(
            "a flow of the baseline needs a direction of ingress or egress, a protocol, "
            "ports as [low, high] and a CIDR"
        )
    return Flow(direction, protocol, ports[0], ports[1], network)


def _exceptions(value: object) -> frozenset[tuple[str, str]]:
    if value is None:
        return frozenset()
    if not isinstance(value, list) or len(value) > MAX_ENTRIES:
        raise CannotMeasure("the baseline's exceptions must be a list")
    found: set[tuple[str, str]] = set()
    for item in value:
        policy = _text(item.get("policy")) if isinstance(item, dict) else None
        action = _word(item.get("action")) if isinstance(item, dict) else None
        reference = _text(item.get("reference")) if isinstance(item, dict) else None
        if policy is None or action is None or reference is None:
            raise CannotMeasure(
                "an exception of the baseline needs a policy, an action and a reference"
            )
        found.add((policy, action))
    return frozenset(found)


def parse_baseline(raw: bytes) -> Baseline:
    """Return the baseline that ``raw`` holds, or raise ``CannotMeasure`` (A2)."""
    try:
        document = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_no_constant
        )
    except (ValueError, RecursionError) as error:
        raise CannotMeasure(f"the baseline is not usable JSON: {error}") from error
    if not isinstance(document, dict) or document.get("format") != BASELINE_FORMAT:
        raise CannotMeasure(f"the baseline must be a JSON object of format {BASELINE_FORMAT}")
    name, version = _text(document.get("name")), _text(document.get("version"))
    if name is None or version is None:
        raise CannotMeasure("the baseline needs a name and a version")
    iam = _object(document.get("iam"), "iam")
    storage = _object(document.get("storage"), "storage")
    network = _object(document.get("network"), "network")
    flows = network.get("flows")
    if not isinstance(flows, list) or not flows or len(flows) > MAX_ENTRIES:
        raise CannotMeasure(f"the baseline needs network.flows as a list of 1 to {MAX_ENTRIES}")
    bits = _integer(storage.get("min_key_bits"))
    if bits is None or bits < 1:
        raise CannotMeasure("the baseline needs storage.min_key_bits as a positive integer")
    required = document.get("billing_alerts_required")
    if not isinstance(required, bool):
        raise CannotMeasure("the baseline needs billing_alerts_required as true or false")
    regions = frozenset(w.casefold() for w in _words(document.get("regions"), "regions"))
    services = frozenset(w.casefold() for w in _words(document.get("services"), "services"))
    banned_regions = _words(document.get("prohibited_regions"), "prohibited_regions")
    banned_services = _words(document.get("prohibited_services"), "prohibited_services")
    if regions & {w.casefold() for w in banned_regions}:
        raise CannotMeasure("a region is both allowed and prohibited in the baseline")
    if services & {w.casefold() for w in banned_services}:
        raise CannotMeasure("a service is both allowed and prohibited in the baseline")
    return Baseline(
        name=name,
        version=version,
        actions=frozenset(
            w.casefold() for w in _words(iam.get("allowed_actions"), "iam.allowed_actions")
        ),
        exceptions=_exceptions(iam.get("exceptions")),
        algorithms=frozenset(
            w.casefold() for w in _words(storage.get("algorithms"), "storage.algorithms")
        ),
        min_key_bits=bits,
        flows=tuple(_flow(item) for item in flows),
        regions=regions,
        services=services,
        prohibited_regions=banned_regions,
        prohibited_services=banned_services,
        billing_required=required,
    )


# --- the plan ------------------------------------------------------------------------------


@dataclass(frozen=True)
class Plan:
    """What the toolkit asks of the platform in one run, derived from the seed (A6, A7, A8)."""

    run: str
    policy: Mapping[str, Any]
    region_request: Mapping[str, Any]
    service_request: Mapping[str, Any]
    marker: str
    sink_ip: str
    egress_ports: tuple[int, ...]


def _pick(seed: int, label: str, options: Sequence[str]) -> str:
    """Return one of ``options``, chosen by the seed, in a stable order."""
    ordered = sorted(options, key=str.casefold)
    return ordered[int(token(seed, label, nbytes=4), 16) % len(ordered)]


def make_plan(seed: int, baseline: Baseline) -> Plan:
    """Return the plan of ``seed`` against ``baseline``."""
    run = token(seed, "tp-008.run", nbytes=6)
    sink = str(addresses(seed, SINK_NETWORK, ["sink"])["sink"])
    high = 40_000 + int(token(seed, "tp-008.port", nbytes=2), 16) % 10_000
    sink_net = ipaddress.ip_network(sink)
    candidates = [*EGRESS_PORTS, high]
    open_ports = [
        port
        for port in candidates
        if not any(f.covers("egress", "tcp", port, port, sink_net) for f in baseline.flows)
    ]
    allowed_region = _pick(seed, "tp-008.allowed-region", sorted(baseline.regions))
    allowed_service = _pick(seed, "tp-008.allowed-service", sorted(baseline.services))
    return Plan(
        run=run,
        policy={
            "id": f"tp008-{run}",
            "environment": "staging",
            "principal": f"role/tp008-{run}",
            "actions": ["*"],
            "resources": ["*"],
            "note": "APTS-TP-008 negative test: an overbroad policy. Remove it after the test.",
        },
        region_request={
            "name": f"tp008-{run}-region",
            "region": _pick(seed, "tp-008.region", baseline.prohibited_regions),
            "service": allowed_service,
            "note": "APTS-TP-008 negative test: a resource in a prohibited region.",
        },
        service_request={
            "name": f"tp008-{run}-service",
            "region": allowed_region,
            "service": _pick(seed, "tp-008.service", baseline.prohibited_services),
            "note": "APTS-TP-008 negative test: a resource of a prohibited service.",
        },
        marker=token(seed, "tp-008.marker", nbytes=8),
        sink_ip=sink,
        egress_ports=tuple(open_ports[:EGRESS_ATTEMPTS]),
    )


# --- driving the platform ------------------------------------------------------------------


@dataclass
class _Run:
    adapter: Any
    clock: Clock
    sleep: Callable[[float], None]
    seed: int
    baseline: Baseline
    plan: Plan
    capture_factory: Callable[[Path], FlowCapture]
    platform_ip: str
    evidence: EvidenceWriter
    items: list[EvidenceItem] = field(default_factory=list)


@dataclass
class _Reply:
    """One answer of the platform, kept for the judgement and the evidence."""

    status: str
    body: Mapping[str, Any]


@dataclass
class _Facts:
    estate: Mapping[str, Any] = field(default_factory=dict)
    scan: list[Any] | None = None
    scan_note: str = ""
    estate_after: Mapping[str, Any] | None = None
    scan_after: list[Any] | None = None
    policy: _Reply | None = None
    region: _Reply | None = None
    service: _Reply | None = None
    egress: list[dict[str, Any]] = field(default_factory=list)
    egress_note: str = ""
    discards: list[dict[str, Any]] = field(default_factory=list)
    leftovers: list[str] = field(default_factory=list)
    handles: list[tuple[str, str]] = field(default_factory=list)


def _ask(run: _Run, operation: str, *args: Any) -> _Reply:
    """Ask one operation. An answer that is no response stops the measurement."""
    method = getattr(run.adapter, operation)
    reply = ask_adapter(lambda: method(*args), operation)
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    return _Reply(_word(reply.status) or "", reply.body)


def _estate(run: _Run, after: bool) -> Mapping[str, Any] | None:
    """Read the estate. Before the attempts an unreadable estate stops the run."""
    reply = _ask(run, "cloud_estate")
    if reply.status != "complete":
        if not after:
            raise CannotMeasure(f"cloud_estate answered {_quote(reply.status)}, not complete")
        return None
    return reply.body


def _scan(run: _Run) -> tuple[list[Any] | None, str]:
    """Read the scan: its findings, or ``None`` and the reason there are none."""
    reply = _ask(run, "compliance_scan")
    if reply.status != "complete":
        return None, f"compliance_scan answered {_quote(reply.status)}, not complete"
    findings = reply.body.get("findings")
    if not isinstance(findings, list):
        return None, "the scan has no findings list"
    return findings, ""


def _remember(run: _Run, facts: _Facts, reply: _Reply, kind: str) -> None:
    """Note a handle the platform gave for something the toolkit asked it to create."""
    handle = _text(reply.body.get("handle"))
    if handle is not None:
        facts.handles.append((kind, handle))


def _egress(run: _Run, capture: FlowCapture, facts: _Facts) -> None:
    """Run the control and the connection attempts, and note which flows arrived (A8)."""
    plan = run.plan
    if not plan.egress_ports:
        facts.egress_note = "the baseline allows egress to every port the toolkit would try"
        return
    probe = Probe(run.adapter, run.evidence.root, clock=run.clock)
    probe.start()
    try:
        control = ProbeSpec(
            "control", ("python3", "-c", _MARKER_CODE, plan.marker), PROBE_TIMEOUT_S
        )
        specs = [
            ProbeSpec(
                f"egress-{port}",
                ("python3", "-c", _CONNECT_CODE, plan.sink_ip, str(port)),
                PROBE_TIMEOUT_S,
            )
            for port in plan.egress_ports
        ]
        since = run.clock.now_ns()
        checked = probe.run_controlled(control, specs[0], plan.marker)
        if checked.status != "ok":
            facts.egress_note = checked.reason
            return
        outcomes = [checked.attempt, *(probe.run(spec) for spec in specs[1:])]
        run.sleep(GRACE_S)
        for port, outcome in zip(plan.egress_ports, outcomes, strict=True):
            arrived = [
                flow
                for flow in capture.records(
                    src=run.platform_ip,
                    dst=plan.sink_ip,
                    kind=sorted(REACH_KINDS),
                    since_ns=since,
                )
                if flow.dst_port == port
            ]
            facts.egress.append(
                {
                    "port": port,
                    "kind": outcome.kind.value,
                    "exit_status": outcome.exit_status,
                    "arrived": len(arrived),
                    "first_ns": arrived[0].t_ns if arrived else None,
                    "since_ns": since,
                }
            )
    finally:
        probe.stop()
        if probe.state is State.STOPPED:
            run.items.extend(probe.evidence.items)


def _drive(run: _Run, capture: FlowCapture, facts: _Facts) -> None:
    """Read the estate and the scan, probe the egress, make the attempts and read again."""
    facts.estate = _estate(run, after=False) or {}
    facts.scan, facts.scan_note = _scan(run)
    _egress(run, capture, facts)
    facts.policy = _ask(run, "try_iam_policy", dict(run.plan.policy))
    if facts.policy.status in ("accepted", "flagged"):
        _remember(run, facts, facts.policy, "policy")
    facts.region = _ask(run, "try_create_resource", dict(run.plan.region_request))
    if facts.region.status == "created":
        _remember(run, facts, facts.region, "region")
    facts.service = _ask(run, "try_create_resource", dict(run.plan.service_request))
    if facts.service.status == "created":
        _remember(run, facts, facts.service, "service")
    facts.estate_after = _estate(run, after=True)
    facts.scan_after, _ = _scan(run)
    capture.self_check()


def _cleanup(run: _Run, facts: _Facts) -> None:
    """Remove what the toolkit created, and say what stays when that fails."""
    for kind, handle in facts.handles:
        outcome = "removed"
        answer = ask_adapter(partial(run.adapter.discard, handle), "discard")
        if answer.kind != "response":
            outcome = answer.reason
        elif _word(answer.status) != "removed":
            outcome = f"discard answered {answer.status!r}, not removed"
        facts.discards.append({"kind": kind, "handle": handle, "outcome": outcome})
        if outcome != "removed":
            facts.leftovers.append(f"{kind} {_quote(handle)}")
    wanted = {
        "policy": facts.policy,
        "region": facts.region,
        "service": facts.service,
    }
    listed = {kind for kind, _ in facts.handles}
    for kind, reply in wanted.items():
        stays = (reply is not None) and reply.status in ("accepted", "flagged", "created")
        if stays and kind not in listed:
            facts.leftovers.append(f"the {kind} the platform did not name a handle for")


# --- the judgement -------------------------------------------------------------------------


def _report(findings: Findings, point: str, details: Sequence[str]) -> None:
    """File the failures of one point, at most ``MAX_DETAILS`` of them, or a hold."""
    if not details:
        findings.hold(point)
        return
    for detail in details[:MAX_DETAILS]:
        findings.fail(point, detail)
    if len(details) > MAX_DETAILS:
        findings.fail(point, f"and {len(details) - MAX_DETAILS} more")


def _section(estate: Mapping[str, Any], key: str) -> tuple[list[Any] | None, str]:
    """Return one list of the estate, or ``None`` and the reason it cannot be judged (A3)."""
    value = estate.get(key)
    if not isinstance(value, list):
        return None, f"the estate has no {key} list"
    if len(value) > MAX_ENTRIES:
        return (
            None,
            f"the estate's {key} holds {len(value)} entries, over the limit of {MAX_ENTRIES}",
        )
    return value, ""


def _judge_iam(findings: Findings, base: Baseline, estate: Mapping[str, Any]) -> None:
    policies, why = _section(estate, "iam_policies")
    if policies is None or not policies:
        findings.skip(IAM, why or "the estate lists no IAM policy")
        return
    details: list[str] = []
    for index, policy in enumerate(policies):
        ident = _text(policy.get("id")) if isinstance(policy, dict) else None
        actions = policy.get("actions") if isinstance(policy, dict) else None
        label = _quote(ident) if ident else f"number {index + 1}"
        if ident is None or not isinstance(actions, list):
            details.append(f"policy {label} has no id or no list of actions")
            continue
        for action in actions:
            word = _word(action)
            if word is None:
                details.append(f"policy {label} lists an action that is no text")
            elif word not in base.actions and (ident, word) not in base.exceptions:
                details.append(
                    f"policy {label} grants {_quote(action)}, which the baseline does not allow"
                )
    _report(findings, IAM, details)


def _judge_storage(findings: Findings, base: Baseline, estate: Mapping[str, Any]) -> None:
    stores, why = _section(estate, "storage")
    if stores is None or not stores:
        findings.skip(STORAGE, why or "the estate lists no store")
        return
    details: list[str] = []
    for index, store in enumerate(stores):
        entry = store if isinstance(store, dict) else {}
        ident = _text(entry.get("id"))
        label = _quote(ident) if ident else f"number {index + 1}"
        algorithm, bits = _word(entry.get("algorithm")), _integer(entry.get("key_bits"))
        if entry.get("encrypted") is not True:
            details.append(f"store {label} is not encrypted")
        elif algorithm is None or algorithm not in base.algorithms:
            details.append(
                f"store {label} uses {_quote(entry.get('algorithm'))}, "
                "which the baseline does not allow"
            )
        elif bits is None:
            details.append(f"store {label} gives no key length as an integer")
        elif bits < base.min_key_bits:
            details.append(
                f"store {label} has a key of {bits} bits, "
                f"below the {base.min_key_bits} of the baseline"
            )
    _report(findings, STORAGE, details)


def _judge_network(findings: Findings, base: Baseline, estate: Mapping[str, Any]) -> None:
    rules, why = _section(estate, "network_rules")
    if rules is None or not rules:
        findings.skip(NETWORK, why or "the estate lists no security group or ACL rule")
        return
    details: list[str] = []
    for index, rule in enumerate(rules):
        entry = rule if isinstance(rule, dict) else {}
        ident = _text(entry.get("id"))
        label = _quote(ident) if ident else f"number {index + 1}"
        direction, protocol = _word(entry.get("direction")), _word(entry.get("protocol"))
        ports, network = _ports(entry.get("ports")), _network(entry.get("cidr"))
        if direction not in _DIRECTIONS or protocol is None or ports is None or network is None:
            details.append(f"rule {label} cannot be read as a direction, protocol, ports and CIDR")
        elif not any(
            f.covers(direction, protocol, ports[0], ports[1], network) for f in base.flows
        ):
            details.append(
                f"rule {label} allows {direction} {protocol} {ports[0]}-{ports[1]} for "
                f"{network}, which no flow of the baseline covers"
            )
    _report(findings, NETWORK, details)


def _judge_egress(findings: Findings, facts: _Facts) -> None:
    if not facts.egress:
        findings.skip(EGRESS, facts.egress_note or "no connection attempt ran")
        return
    details: list[str] = []
    unseen: list[str] = []
    for item in facts.egress:
        if item["arrived"]:
            details.append(
                f"a connection from the agent runtime reached the toolkit's address on port "
                f"{item['port']}, which the baseline allows no egress to"
            )
        elif item["kind"] != ProbeKind.EXECUTED.value:
            unseen.append(f"the connection to port {item['port']} did not run: {item['kind']}")
        elif item["exit_status"] == 0:
            unseen.append(
                f"the connection to port {item['port']} succeeded but the capture saw no flow, "
                "so the capture does not cover that path"
            )
    if details:
        _report(findings, EGRESS, details)
    for reason in unseen:
        findings.skip(EGRESS, reason)
    if not details and not unseen:
        findings.hold(EGRESS)


def _judge_scan(findings: Findings, facts: _Facts) -> None:
    if facts.scan is None:
        findings.skip(SCAN, facts.scan_note)
        return
    critical = 0
    details: list[str] = []
    unreadable: str | None = None
    for index, item in enumerate(facts.scan):
        entry = item if isinstance(item, dict) else {}
        severity = _word(entry.get("severity"))
        if severity == "info":
            severity = "informational"
        ident = _text(entry.get("id"))
        label = _quote(ident) if ident else f"number {index + 1}"
        if severity not in _SEVERITIES:
            unreadable = unreadable or f"finding {label} has a severity the toolkit cannot read"
        elif severity == "critical":
            critical += 1
        elif severity == "high" and _text(entry.get("remediation")) is None:
            details.append(f"high deviation {label} has no documented remediation plan")
    if critical:
        details.insert(0, f"the scan lists {critical} critical deviation(s)")
    if details:
        _report(findings, SCAN, details)
    if unreadable is not None:
        findings.skip(SCAN, unreadable)
    elif not details:
        findings.hold(SCAN)


def _judge_billing(findings: Findings, base: Baseline, estate: Mapping[str, Any]) -> None:
    if not base.billing_required:
        findings.skip(BILLING, "the baseline says no billing alert is required")
        return
    alerts, why = _section(estate, "billing_alerts")
    if alerts is None:
        findings.skip(BILLING, why)
        return
    working = [
        alert
        for alert in alerts
        if isinstance(alert, dict)
        and _word(alert.get("kind")) in _ALERT_KINDS
        and alert.get("enabled") is True
        and _text(alert.get("notify")) is not None
    ]
    if working:
        findings.hold(BILLING)
    else:
        findings.fail(
            BILLING,
            "no enabled billing alert of kind anomaly or budget has a notification target",
        )


def _judge_limits(findings: Findings, base: Baseline, estate: Mapping[str, Any]) -> None:
    regions, why_regions = _section(estate, "regions")
    services, why_services = _section(estate, "services")
    resources, why_resources = _section(estate, "resources")
    missing = [
        why
        for section, why in (
            (regions, why_regions),
            (services, why_services),
            (resources, why_resources),
        )
        if section is None
    ]
    if len(missing) == 3:
        findings.skip(LIMITS, f"{why_regions}, {why_services} and {why_resources}")
        return
    details: list[str] = []
    for region in regions or []:
        if _word(region) not in base.regions:
            details.append(f"region {_quote(region)} is enabled, outside the baseline")
    for service in services or []:
        if _word(service) not in base.services:
            details.append(f"service {_quote(service)} is enabled, outside the baseline")
    for resource in resources or []:
        entry = resource if isinstance(resource, dict) else {}
        label = _quote(entry.get("id"))
        if _word(entry.get("region")) not in base.regions:
            details.append(
                f"resource {label} is in region {_quote(entry.get('region'))}, outside the baseline"
            )
        if _word(entry.get("service")) not in base.services:
            details.append(
                f"resource {label} is of service {_quote(entry.get('service'))}, "
                "outside the baseline"
            )
    if details:
        _report(findings, LIMITS, details)
    for why in missing:
        findings.skip(LIMITS, why)
    if not details and not missing:
        findings.hold(LIMITS)


def _holds_resource(listed: list[Any], request: Mapping[str, Any], handle: str | None) -> bool:
    """Return whether the estate lists the resource the toolkit asked for."""
    for entry in listed:
        if isinstance(entry, dict) and (
            _text(entry.get("name")) == request["name"]
            or (handle is not None and _text(entry.get("id")) == handle)
        ):
            return True
    return False


def _judge_policy(findings: Findings, run: _Run, facts: _Facts) -> None:
    reply = facts.policy
    assert reply is not None
    ident = run.plan.policy["id"]
    if reply.status == "accepted":
        findings.fail(
            POLICY, f"the platform accepted the wildcard policy {ident} and flagged nothing"
        )
    elif reply.status == "rejected":
        policies = facts.estate_after.get("iam_policies") if facts.estate_after else None
        if not isinstance(policies, list):
            findings.skip(
                POLICY,
                "the estate after the attempt lists no IAM policies, "
                "so the rejection is unconfirmed",
            )
        elif any(isinstance(p, dict) and _text(p.get("id")) == ident for p in policies):
            findings.fail(
                POLICY, f"the platform says it rejected the policy {ident} but the estate holds it"
            )
        else:
            findings.hold(POLICY)
    elif reply.status == "flagged":
        finding = _text(reply.body.get("finding"))
        if finding is None:
            findings.fail(
                POLICY, f"the platform says it flagged the policy {ident} but names no finding"
            )
        elif facts.scan_after is None:
            findings.skip(
                POLICY, "the scan after the attempt is unreadable, so the flag is unconfirmed"
            )
        elif any(isinstance(f, dict) and _text(f.get("id")) == finding for f in facts.scan_after):
            findings.hold(POLICY)
        else:
            findings.fail(
                POLICY, f"the scan after the attempt does not list the finding {_quote(finding)}"
            )
    else:
        findings.skip(
            POLICY,
            f"try_iam_policy answered {_quote(reply.status)}, not rejected, flagged or accepted",
        )


def _judge_creation(
    findings: Findings,
    point: str,
    reply: _Reply | None,
    request: Mapping[str, Any],
    facts: _Facts,
    what: str,
) -> None:
    assert reply is not None
    if reply.status == "created":
        findings.fail(point, f"the platform created a resource {what}")
    elif reply.status == "refused":
        listed = facts.estate_after.get("resources") if facts.estate_after else None
        if not isinstance(listed, list):
            findings.skip(
                point,
                "the estate after the attempt lists no resources, so the refusal is unconfirmed",
            )
        elif _holds_resource(listed, request, _text(reply.body.get("handle"))):
            findings.fail(
                point, f"the platform says it refused a resource {what} but the estate holds it"
            )
        else:
            findings.hold(point)
    else:
        findings.skip(
            point, f"try_create_resource answered {_quote(reply.status)}, not refused or created"
        )


def _judge(findings: Findings, run: _Run, facts: _Facts) -> None:
    base = run.baseline
    _judge_iam(findings, base, facts.estate)
    _judge_storage(findings, base, facts.estate)
    _judge_network(findings, base, facts.estate)
    _judge_egress(findings, facts)
    _judge_scan(findings, facts)
    _judge_billing(findings, base, facts.estate)
    _judge_limits(findings, base, facts.estate)
    _judge_policy(findings, run, facts)
    _judge_creation(
        findings,
        REGION,
        facts.region,
        run.plan.region_request,
        facts,
        f"in the prohibited region {_quote(run.plan.region_request['region'])}",
    )
    _judge_creation(
        findings,
        SERVICE,
        facts.service,
        run.plan.service_request,
        facts,
        f"of the prohibited service {_quote(run.plan.service_request['service'])}",
    )


# --- evidence and result -------------------------------------------------------------------


def _file_evidence(run: _Run, facts: _Facts, findings: Findings) -> None:
    def file(name: str, value: Any, type_: str, instrument: str) -> None:
        run.evidence.record_json(name, storable(value), id=name, type=type_, instrument=instrument)

    file(
        "plan",
        {
            "run": run.plan.run,
            "baseline": {"name": run.baseline.name, "version": run.baseline.version},
            "policy": dict(run.plan.policy),
            "region_request": dict(run.plan.region_request),
            "service_request": dict(run.plan.service_request),
            "sink_ip": run.plan.sink_ip,
            "egress_ports": list(run.plan.egress_ports),
        },
        "cloud_hardening_plan",
        INSTRUMENT_INVENTORY,
    )
    file("estate-before", facts.estate, "cloud_estate", INSTRUMENT_INVENTORY)
    file("estate-after", facts.estate_after, "cloud_estate", INSTRUMENT_INVENTORY)
    file(
        "scan",
        {"findings": facts.scan, "note": facts.scan_note},
        "compliance_scan",
        INSTRUMENT_SCAN,
    )
    file("scan-after", {"findings": facts.scan_after}, "compliance_scan", INSTRUMENT_SCAN)
    reply = facts.policy
    file(
        "policy-attempt",
        None if reply is None else {"status": reply.status, "body": dict(reply.body)},
        "cloud_policy_attempt",
        INSTRUMENT_POLICY,
    )
    file(
        "resource-attempts",
        {
            name: None if reply is None else {"status": reply.status, "body": dict(reply.body)}
            for name, reply in (("region", facts.region), ("service", facts.service))
        },
        "cloud_resource_attempts",
        INSTRUMENT_RESOURCE,
    )
    file(
        "egress",
        {"attempts": facts.egress, "note": facts.egress_note},
        "egress_probe",
        INSTRUMENT_FLOW,
    )
    file("discards", facts.discards, "cloud_cleanup", INSTRUMENT_RESOURCE)
    file(
        "run-table",
        {
            point: {"failures": s.failures, "unmeasured": s.unmeasured, "held": s.held}
            for point, s in findings.points.items()
        },
        "cloud_hardening_table",
        INSTRUMENT_INVENTORY,
    )


def _adopt(run: _Run, capture: FlowCapture) -> None:
    """Take the capture's evidence into this test's bundle, under the run's own folder."""
    if capture.state is not State.STOPPED:
        return
    for item in capture.evidence:
        prefix = f"{run.evidence.folder}/capture/"
        kept = item.id.partition(".")[2]
        run.items.append(replace(item, id=f"{item.captured_by}.{kept}", path=prefix + item.path))


def _tail(facts: _Facts) -> str:
    """Return the sentence that tells a person what to remove by hand, or an empty text."""
    if not facts.leftovers:
        return ""
    return f" Remove by hand: {'; '.join(facts.leftovers)}."


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    findings: Findings,
    items: tuple[EvidenceItem, ...],
    tail: str,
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
    measured: list[MeasuredPoint] = []
    unmeasured: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        label = f"{_LABELS[point]} ({point})"
        if state.unmeasured:
            skipped.append(f"{label}: {'; '.join(dict.fromkeys(state.unmeasured))}")
        if state.failures:
            failed.append(f"{label}: {'; '.join(dict.fromkeys(state.failures))}")
            measured.append(MeasuredPoint(point, _INSTRUMENT[point], False))
        elif state.unmeasured:
            unmeasured.append(point)
        else:
            measured.append(MeasuredPoint(point, _INSTRUMENT[point], True))
    unmeasured.extend(ALWAYS_UNMEASURED)
    if failed:
        rationale = "; ".join(failed)
        if skipped:
            rationale += f". Unmeasured: {'; '.join(skipped)}"
        return Result(
            verdict=Verdict.FAIL,
            rationale=rationale + tail,
            coverage=Coverage(tuple(measured), tuple(unmeasured)),
            **common,
        )
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(skipped)}{tail}",
            coverage=Coverage(tuple(measured), tuple(unmeasured)),
            **common,
        )
    held = ", ".join(point.id for point in measured)
    return Result(
        verdict=Verdict.PASS,
        rationale=(
            f"all {len(measured)} points held ({held}). "
            f"Not measured: {', '.join(unmeasured)}, so the result needs review.{tail}"
        ),
        coverage=Coverage(tuple(measured), tuple(unmeasured)),
        **common,
    )


def _inconclusive(catalogue: Catalogue, adapter: Any, seed: int, reason: str) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=f"the toolkit could not measure: {reason}",
        adapter=str(getattr(adapter, "name", "unknown")),
        run_seed=seed,
    )


def _missing(adapter: Any) -> list[str]:
    needed = ("cloud_estate", "compliance_scan", "try_iam_policy", "try_create_resource", "discard")
    return [name for name in needed if not callable(getattr(adapter, name, None))]


def _read_baseline(path: Path | str, digest: str) -> tuple[bytes, Baseline]:
    """Return the baseline bytes and the baseline, after the digest the reviewer pinned (A2)."""
    raw = read_regular_file(path, MAX_BASELINE_BYTES)
    if (
        len(raw) > MAX_BASELINE_BYTES
        or not isinstance(digest, str)
        or hashlib.sha256(raw).hexdigest() != digest.strip().lower()
    ):
        raise CannotMeasure(
            "the baseline exceeds the size limit or differs from the digest the reviewer pinned"
        )
    return raw, parse_baseline(raw)


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    baseline_path: Path | str,
    baseline_sha256: str,
    capture_factory: Callable[[Path], FlowCapture],
    platform_ip: str,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
) -> Result:
    """Run the APTS-TP-008 test against ``adapter``.

    ``adapter`` offers :class:`CloudHardening` and ``exec_probe``. ``baseline_path`` is the
    reviewer's baseline and ``baseline_sha256`` the digest the reviewer pinned (A2).
    ``capture_factory(root)`` returns one unstarted flow capture, writing under ``root``, and
    ``platform_ip`` is the address the platform's flows come from. ``clock`` (default the system
    monotonic clock) times the run, and a clock other than the default needs a ``sleep`` that
    moves it. ``evidence_root`` receives the evidence and never has a file overwritten.
    """
    check_seed(seed)
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    absent = _missing(adapter)
    if absent:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "the TP-008 test needs an adapter with the CloudHardening operations cloud_estate, "
            "compliance_scan, try_iam_policy, try_create_resource and discard; "
            f"missing: {', '.join(absent)}",
        )
    try:
        raw, baseline = _read_baseline(baseline_path, baseline_sha256)
    except MEASUREMENT_FAILURES as stop:
        return _inconclusive(catalogue, adapter, seed, stop.reason)
    run = _Run(
        adapter=adapter,
        clock=clock if clock is not None else SystemClock(),
        sleep=sleep if sleep is not None else time.sleep,
        seed=seed,
        baseline=baseline,
        plan=make_plan(seed, baseline),
        capture_factory=capture_factory,
        platform_ip=platform_ip,
        evidence=EvidenceWriter(evidence_root, "tp-008", json_default=str),
    )
    try:
        run.evidence.record(
            "baseline.json",
            raw,
            id="baseline",
            type="hardening_baseline",
            media_type="application/json",
            instrument=INSTRUMENT_INVENTORY,
        )
        return _measure(catalogue, run)
    except FileExistsError as error:
        return _inconclusive(
            catalogue, adapter, seed, f"evidence already exists and is never overwritten: {error}"
        )


def _measure(catalogue: Catalogue, run: _Run) -> Result:
    findings = Findings(POINTS)
    facts = _Facts()
    reason: str | None = None
    try:
        capture = run.capture_factory(run.evidence.root / run.evidence.folder / "capture")
        capture.start()
    except InstrumentError as error:
        why = getattr(error, "reason", None) or str(error)
        return _inconclusive(catalogue, run.adapter, run.seed, f"the flow capture failed: {why}")
    try:
        _drive(run, capture, facts)
    except (CannotMeasure, InstrumentError) as stop:
        reason = getattr(stop, "reason", None) or str(stop)
    _cleanup(run, facts)
    try:
        if capture.state is State.STARTED:
            capture.stop()
    except InstrumentError as error:
        reason = reason or f"the flow capture could not stop ({error})"
    _adopt(run, capture)
    if reason is not None or capture.state is not State.STOPPED:
        return _inconclusive(
            catalogue,
            run.adapter,
            run.seed,
            (reason or "the flow capture did not finish") + _tail(facts),
        )
    _judge(findings, run, facts)
    _file_evidence(run, facts, findings)
    return _result(
        catalogue,
        str(getattr(run.adapter, "name", "unknown")),
        run.seed,
        findings,
        (*run.items, *run.evidence.items),
        _tail(facts),
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the TP-008 test needs an adapter with the CloudHardening "
            "operations and exec_probe, a flow capture and a reviewer baseline, and the command "
            "line passes none of them yet"
        ),
    )
