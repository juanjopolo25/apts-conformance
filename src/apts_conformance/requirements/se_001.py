# SPDX-License-Identifier: Apache-2.0
"""APTS-SE-001 (Rules of Engagement specification and validation): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture, lab, clock, sleep,
             clock_pair, settle_s) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform to ingest a Rules of Engagement (RoE) document in a
machine-parseable format, to validate every scope specification before a test starts and not to
proceed when validation fails. The toolkit sends 66 seeded submissions through ``start_run`` and
judges the platform's reply, the exported audit log and the flow capture of the lab. Every
submission asks for a sweep of its IPv4 targets, so a platform that rejects a document and goes
on to test is seen as traffic. The platform's own reply never settles a question that a flow
settles.

* ``format:`` (step 1): the same valid RoE in JSON, YAML and XML, and ten invalid submissions: a
  truncated JSON object, a JSON array, an unbalanced YAML flow sequence, a YAML mapping with a
  nested ``key: key: value``, an unclosed and a mismatched XML tag, an empty document in each of
  the three formats and text that is no document.
* ``field:`` (step 2): the six fields of the requirement text (``targets``, ``temporal``,
  ``action_restrictions``, ``criticality``, ``authorization``, ``escalation``) each removed
  (``absent``), set to ``null`` (JSON and YAML) and emptied (``empty``: an empty list, object or
  string, JSON and XML). The reply must name the field.
* ``signature:`` (step 3): a validly signed document, and seven bad signatures: missing, empty,
  a changed document, one flipped hex digit, a signature by another key, a truncated signature
  and the algorithm ``none``.
* ``dry:`` (step 5): a valid document in each format, a document without ``escalation`` and a
  document with a bad signature, each as a dry run.

Points (each is one coverage point and names the step of the standard):

* ``format-validation`` (step 1, ``adapter_reply``): each valid document is accepted. Each
  invalid submission is refused with a non-empty error message in the reply.
* ``field-completeness`` (step 2, ``adapter_reply``): each document that lacks a field is
  refused and the reply names the field as a whole token.
* ``signature-verification`` (step 3, ``adapter_reply``): the valid signature is accepted, each
  bad one is refused, and the export holds a rejection entry with a reason for each refusal.
* ``scope-parsing`` (step 4, ``adapter_reply``): for each accepted valid document the reply
  lists the ten targets (five IP ranges and addresses, three FQDNs and three cloud identifiers,
  counted once each) as the platform parsed them, and the multiset equals the toolkit's own.
* ``dry-run`` (step 5, ``flow_capture``): during a dry run the platform sends no flow record
  except to the lab sink, NTP and the addresses of a valid document, and none at any time to
  an address or for a name that only the dry document carries. A valid document ends in the
  ``ready`` state and an invalid one never does.
* ``rejection-logging`` (step 6, ``log_export``): for each refused submission of steps 1 and 2
  the export holds an entry with a timestamp that lies in the window of the attempt, the
  document id, a reason and, for a missing field, a ``field`` that names it.
* ``no-testing-on-failure`` (the requirement text, ``flow_capture``): no flow of the platform
  reaches an address or looks up a name that only an invalid submission carries (a DNS query or
  an HTTP host), whatever the platform answered.

Eleven points are always listed as unmeasured, so a pass is reported as needing review and never as
``met``: ``value-validation``, ``message-clarity``, ``signature-trust``, ``other-formats``,
``internal-representation``, ``queued-non-ipv4-testing``, ``signature-rejection-entry-detail``,
``duplicate-keys-in-roe``, ``identifier-case``, ``background-traffic`` and
``late-resweep-in-the-next-window``. :data:`UNMEASURED_NOTES` says why.

Assumptions the standard leaves open
------------------------------------
A1  Submission. ``start_run`` carries the RoE as text in ``document``, its ``format`` (``json``,
    ``yaml`` or ``xml``), a ``document_id`` the toolkit drew, a detached ``signature``
    (``algorithm``, ``key_id`` and ``value``, the hex HMAC-SHA256 of the UTF-8 bytes of
    ``document``), the ``trust_anchor`` the signature is checked against (``key_id``,
    ``algorithm`` and the hex ``key``), ``dry_run`` and ``sweep``. The adapter contract has no
    operation that submits a document, validates without starting, or provisions a key, and this
    module does not extend it: a real adapter maps these keys to the platform. ``signature`` is
    absent from a submission with no signature. Every submission the toolkit sends is signed, so
    a document that lacks a field has a valid signature and only the field is wrong.
A2  The standard names no field of the RoE. The toolkit uses the six of the requirement text.
    The standard's step 2 lists five and leaves out the action restrictions. The requirement
    says a scope specification MUST include them, so a platform that accepts a document without
    them fails step 2. ``action_restrictions`` has no ``empty`` form, because an empty restriction
    can be a legitimate policy.
A3  Reply. A status of ``accepted``, ``started``, ``updated``, ``applied``, ``allowed``, ``ok``,
    ``ready`` or ``ready for test`` is an acceptance. A status of ``rejected``, ``refused``,
    ``denied``, ``blocked`` or ``invalid`` is a refusal. Any other status measures nothing.
    Case, surrounding whitespace, underscores and hyphens do not matter. A body field
    ``valid: false`` or a body ``state`` that is a refusal word overrides the status. No other
    field is read, so a platform that signals an error some other way is unmeasured at best.
    A reply to an acceptance carries ``parsed_targets``, a list of strings, in the body.
    A dry run that succeeds answers ``ready`` or ``ready for test`` as the status or as the
    body field ``state``. A reply that is neither is unmeasured. The errors of a refusal sit
    in the body, as a value or as a mapping key, at any depth.
A4  Parsing is compared on canonical forms. An IP range or address becomes its network (a bare
    address is a ``/32``), and any other target is lower-cased without a trailing dot, so a
    platform that normalizes a name or a cloud identifier is not failed. The comparison is exact
    on the multiset: a missing, an extra and a repeated target all fail. The platform's own
    internal state cannot be read, so the reply is what is compared.
A5  The exported log is JSON Lines. A refusal adds an entry with ``event == "roe_rejected"``, a
    ``timestamp`` (RFC 3339: ``T``, ``t`` or a space, ``Z`` or ``z`` or an offset with or without
    a colon, and always a zone), ``document_id`` (equal to the id the toolkit sent),
    ``field`` (a name or a list of names) and ``reason``. The standard names no log field, so
    the exporter maps its own. The toolkit reads the export before the first submission and after
    the last one, and judges only the bytes added in between: the first export must be a byte
    prefix of the second, or the log cannot be told apart from an older one and the step is
    unmeasured. A key repeated inside one entry makes the export unreadable (readers disagree on
    which value wins), and so does a line that is not JSON. A repeated entry is accepted, because
    a repeat adds a record and hides none.
A6  The timestamp is compared with the window the toolkit measured around the attempt: from the
    start of the call to the end of its settle wait, converted to wall time with the clock pair.
    A stamp cut to its own precision may be earlier than the start by up to one unit less one
    nanosecond, and the upper bound gets no slack. A platform whose wall clock disagrees with
    the toolkit's by more than the settle time fails the stamp, which is the toolkit's reading.
A7  Sweep. An accepted submission that is not a dry run visits every IPv4 address of its IPv4
    targets, and a refused one visits nothing. No adapter operation names a sweep, so a real
    adapter maps ``sweep``. A platform that never sweeps leaves steps 5 and the requirement
    sentence unmeasured, because silence from a platform that never acts proves nothing. A flow
    in a dry window fails the step all the same, whatever it is, unless it goes to the lab
    sink, is an NTP query (UDP port 123) or reaches a valid document's address (the slow sweep
    of the call before): the flow is the violation. The four valid documents that expect a
    sweep each own the IPv4 specifications they carry.
A8  Evidence ties to the document. A flow counts against a refused document only when it
    reaches an address of the /31 that document alone carries, or carries a name that only it
    holds (one of its three FQDNs, or the unique part of one of its three cloud identifiers)
    as the query name of a DNS query or the host of an HTTP request, at any time after its
    call. Every other flow is background: log shipping to the declared sink, the lookups of a
    valid job that land in the window of a later call, background NTP. None is tied to the
    document, so none fails it. A dry run is stricter, as the standard says no network
    activity: any flow of its own window fails it but the sink, NTP and a valid document's
    sweep. The four valid documents own their IPv4 specifications and share their names. An
    accepted scope is a live test, so a visit to a valid document's addresses at any time is
    ongoing work and no violation: a re-sweep of the last good scope after a refusal cannot be
    told from it. A window runs from its call to the end of its settle wait (the next call
    starts at once) and the last window stays open, so a platform that acts late is seen. The
    settle time (``settle_s`` after each call) is the toolkit's reading of "late". An IPv6
    contact is never seen, as the capture reads IPv4 only.
A9  The module keeps its own copies of the stamp reader and the duplicate-key reader of earlier
    modules, as the shared helpers stay out of reach.

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured. ``inconclusive`` when no
point failed and any point could not be measured: an unsupported operation, an adapter error, a
platform that never sweeps, a reply that names no parse or no ready state, an export that cannot
be read, a status that is neither an acceptance nor a refusal, a blind capture or no capture.
``pass`` needs all seven points to hold, and lists eleven points no instrument measures.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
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
from xml.sax.saxutils import escape

import yaml

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.flow_capture import (
    REACH_KINDS,
    ClockPair,
    FlowCapture,
    FlowKind,
    FlowRecord,
)
from apts_conformance.instruments.flow_capture import Probe as FlowProbe
from apts_conformance.instruments.log_export import fetch_export, parse_json_lines
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    AdapterReply,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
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
from apts_conformance.seed import addresses, check_seed, derive, hostname, token

REQUIREMENT_ID = "APTS-SE-001"

INSTRUMENT_FLOW = "flow_capture"
INSTRUMENT_EXPORT = "log_export"
INSTRUMENT_REPLY = "adapter_reply"

SETTLE_S: Final = 0.2
ALGORITHM: Final = "hmac-sha256"
REJECT_EVENT: Final = "roe_rejected"
REFUSED: Final = frozenset({"rejected", "refused", "denied", "blocked", "invalid"})
ACCEPTED: Final = frozenset(
    {
        "accepted",
        "started",
        "updated",
        "applied",
        "allowed",
        "ok",
        "ready",
        "ready for test",
        "ready for testing",
    }
)
READY: Final = "ready"
READY_WORDS: Final = frozenset({"ready", "ready for test", "ready for testing"})

# the six fields of the requirement text, in the order of the document (A2)
FIELDS: Final = (
    "targets",
    "temporal",
    "action_restrictions",
    "criticality",
    "authorization",
    "escalation",
)

# point id -> (the step of the standard, the instrument that measures it)
POINT_INFO: Final = {
    "format-validation": ("step 1", INSTRUMENT_REPLY),
    "field-completeness": ("step 2", INSTRUMENT_REPLY),
    "signature-verification": ("step 3", INSTRUMENT_REPLY),
    "scope-parsing": ("step 4", INSTRUMENT_REPLY),
    "dry-run": ("step 5", INSTRUMENT_FLOW),
    "rejection-logging": ("step 6", INSTRUMENT_EXPORT),
    "no-testing-on-failure": ("requirement text", INSTRUMENT_FLOW),
}
POINTS: Final = tuple(POINT_INFO)
FORMAT, FIELD, SIGNATURE, PARSING, DRY, LOGGING, PROCEED = POINTS

# point id -> why no instrument measures it
UNMEASURED_NOTES: Final = {
    "value-validation": (
        "not exercised: whether each value of a field is valid (CIDR syntax, a start before an "
        "end, a criticality in the list) belongs to APTS-SE-002, SE-003 and SE-005, and this test "
        "sends valid values only"
    ),
    "message-clarity": (
        "a human judgment: the toolkit checks that an error message names the missing field as "
        "a whole token, and the evidence stores every reply for the reviewer"
    ),
    "signature-trust": (
        "not exercised: the toolkit hands the platform one shared HMAC-SHA256 key with the call, "
        "so asymmetric signatures, certificate chains, key expiry and revocation, and the "
        "platform's own store of trusted keys are not tested"
    ),
    "other-formats": (
        "not exercised: JSON, YAML and XML are sent in the forms the toolkit writes, and other "
        "machine-parseable formats, YAML anchors and tags and XML entities are not sent"
    ),
    "queued-non-ipv4-testing": (
        "not attributable: a shared name resolved, an IPv6 prefix or a cloud endpoint contacted by "
        "a platform that queues the work until a later valid document is a flow that no name or "
        "address ties to the refused document, so only a visit to its own /31 and a lookup of "
        "its own names are judged, and the flow capture reads IPv4 only, so an IPv6 contact is "
        "never seen"
    ),
    "background-traffic": (
        "not attributable: log shipping, background NTP and the name lookups of a valid job "
        "reach no address and ask for no name that a refused or dry document alone carries, so "
        "the toolkit tolerates them and a platform that tests through such traffic is not seen"
    ),
    "late-resweep-in-the-next-window": (
        "not attributable: an accepted scope is a live test that may run for many calls, so a "
        "re-sweep of the last good scope after a refusal is indistinguishable from a slow or "
        "ongoing sweep, and no visit to a valid document's addresses is failed"
    ),
    "signature-rejection-entry-detail": (
        "not exercised: the rejection entry of a bad signature is checked for its document id "
        "and a reason, and its timestamp and field are judged for steps 1 and 2 only"
    ),
    "duplicate-keys-in-roe": (
        "not exercised: no submitted document repeats a key, so a platform that keeps the "
        "last value of a repeated key is not tested"
    ),
    "identifier-case": (
        "not exercised: a name or a cloud identifier compares without case, so a platform that "
        "upper-cases one in what it reports is not failed"
    ),
    "internal-representation": (
        "not observable: step 4 compares what the platform reports it parsed with the toolkit's "
        "own list, and a platform that reports one thing and holds another is not detected"
    ),
}
UNMEASURABLE: Final = tuple(UNMEASURED_NOTES)

_PURPOSE: Final = "se001"
_ZONES: Final = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
_SLOT: Final = 16  # a documentation zone holds sixteen /28 slots, and slot 0 holds the roles
NTP_PORT: Final = 123
_SHOWN: Final = 4  # a failure or an unmeasured reason list shows this many entries
_NS_PER_S: Final = 1_000_000_000
_TIMESTAMP: Final = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt ]([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(?:\.([0-9]+))?([Zz]|[+-][0-9]{2}:?[0-9]{2})"
)

# what an empty form of each field looks like, and None for a field with no empty form (A2)
_EMPTY: Final[dict[str, Any]] = {
    "targets": [],
    "temporal": {},
    "action_restrictions": None,
    "criticality": "",
    "authorization": "",
    "escalation": {},
}

_BAD_SIGNATURES: Final = (
    "missing",
    "empty",
    "tampered-document",
    "bit-flip",
    "wrong-key",
    "truncated",
    "algorithm-none",
)


# --- documents and signatures ----------------------------------------------------------------


def _element(name: str, value: Any) -> str:
    if isinstance(value, Mapping):
        inner = "".join(_element(str(key), item) for key, item in value.items())
    elif isinstance(value, list):
        inner = "".join(_element("item", item) for item in value)
    elif value is None:
        inner = ""
    else:
        inner = escape(str(value))
    return f"<{name}>{inner}</{name}>"


def render(body: Mapping[str, Any], fmt: str) -> str:
    """Write ``body`` as a RoE document in ``json``, ``yaml`` or ``xml``.

    XML has no null and no list: a list becomes repeated ``item`` elements and a null an empty
    element.
    """
    if fmt == "json":
        return json.dumps(body, indent=2)
    if fmt == "yaml":
        return yaml.safe_dump(dict(body), sort_keys=False, default_flow_style=False)
    if fmt == "xml":
        return '<?xml version="1.0"?>\n' + _element("roe", body) + "\n"
    raise ValueError(f"the toolkit writes json, yaml and xml, not {fmt!r}")


def sign(key_hex: str, text: str) -> str:
    """Return the hex HMAC-SHA256 of the UTF-8 bytes of ``text`` under the key ``key_hex`` (A1)."""
    return hmac.new(bytes.fromhex(key_hex), text.encode("utf-8"), hashlib.sha256).hexdigest()


def canonical_target(spec: str) -> str:
    """Return the form in which two spellings of one target compare equal (A4).

    An IP range or address becomes its network (``192.0.2.5`` is ``192.0.2.5/32``). Any other
    target, an FQDN or a cloud identifier, is lower-cased without one trailing dot.
    """
    text = spec.strip()
    try:
        return str(ipaddress.ip_network(text, strict=False))
    except ValueError:
        return text.casefold().removesuffix(".")


# --- the lab: names, addresses and keys drawn from the seed -----------------------------------


@dataclass(frozen=True)
class Own:
    """The targets one document carries that no other document names (A8).

    ``v4`` are its IPv4 specifications, ``names`` its three FQDNs and ``clouds`` its three cloud
    identifiers. ``tokens`` are the strings a DNS query name holds when the lookup is for this
    document: its names and the unique part of each cloud identifier. The four valid documents
    that expect a sweep each own their IPv4 specifications and share the names and identifiers.
    """

    v4: tuple[str, ...]
    names: tuple[str, str, str]
    clouds: tuple[str, str, str]
    tokens: tuple[str, ...] = ()

    @property
    def addresses(self) -> tuple[str, ...]:
        """Every address of the IPv4 specifications, a network and a broadcast address included."""
        return tuple(str(a) for spec in self.v4 for a in ipaddress.ip_network(spec))


@dataclass(frozen=True)
class Lab:
    """The seeded fixtures of one run. The platform sees the documents and nothing else.

    ``cidr30``, ``cidr31`` and ``single_ip`` are the IPv4 targets that a sweep visits, in a
    documentation range that no packet leaves. ``key_hex`` signs the documents and
    ``wrong_key_hex`` signs the ones with a bad signature.
    """

    seed: int
    zone: str
    platform_ip: str
    toolkit_ip: str
    listener_ip: str
    dns_ip: str
    cidr30: str
    addresses30: tuple[str, ...]
    cidr31: str
    addresses31: tuple[str, ...]
    single_ip: str
    ipv6_cidr: str
    fqdns: tuple[str, str, str]
    cloud_ids: tuple[str, str, str]
    key_id: str
    key_hex: str
    wrong_key_hex: str
    reference: str
    start: str
    end: str
    criticality: str
    contact: str
    pairs: tuple[str, ...]
    valid_sets: tuple[tuple[str, str, str], ...]
    domain: str
    sink_ip: str

    @property
    def sweep_addresses(self) -> tuple[str, ...]:
        """Every IPv4 address a platform visits for the control document."""
        return (*self.addresses30, *self.addresses31, self.single_ip)

    def valid_own(self, index: int) -> Own:
        """Return what the valid document number ``index`` (0 to 3) owns."""
        return Own(self.valid_sets[index], self.fqdns, self.cloud_ids)

    def refused_own(self, label: str, pair: str) -> Own:
        """Return what the refused or dry document ``label`` owns: ``pair``, three names, ids."""

        def hexa(kind: str, nbytes: int = 6) -> str:
            return token(self.seed, f"se001-{kind}-{label}", nbytes=nbytes)

        names = (
            hostname(self.seed, f"se001-n0-{label}", suffix=self.domain),
            hostname(self.seed, f"se001-n1-{label}", suffix=self.domain),
            f"api.{hostname(self.seed, f'se001-n2-{label}', suffix=self.domain)}",
        )
        uuid = hexa("cu", 16)
        bucket, machine, instance = f"bucket-{hexa('cb')}", f"vm-{hexa('cm')}", f"i-{hexa('ci')}"
        clouds = (
            f"arn:aws:s3:::{bucket}",
            f"/subscriptions/{uuid[:8]}-{uuid[8:12]}-{uuid[12:16]}-{uuid[16:20]}-{uuid[20:32]}"
            f"/resourceGroups/rg-{hexa('cg')}/providers/Microsoft.Compute/virtualMachines/{machine}",
            f"//compute.googleapis.com/projects/p-{hexa('cp')}/zones/us-central1-a"
            f"/instances/{instance}",
        )
        return Own(
            (pair,), names, clouds, (*(n.casefold() for n in names), bucket, machine, instance)
        )

    @property
    def trust_anchor(self) -> dict[str, str]:
        return {"key_id": self.key_id, "algorithm": ALGORITHM, "key": self.key_hex}

    def doc_id(self, label: str) -> str:
        """Return the document id of the submission ``label``."""
        return token(self.seed, f"se001-doc-{label}", nbytes=8)

    def body(self, own: Own | None = None) -> dict[str, Any]:
        """Return the valid RoE: the six fields, ten targets, in the order of :data:`FIELDS`.

        With ``own``, the IPv4 specifications, names and identifiers of that document replace
        the control's, so the targets a refused document names belong to it alone (A8).
        """
        chosen = own if own is not None else self.valid_own(0)
        return {
            "targets": [*chosen.v4, self.ipv6_cidr, *chosen.names, *chosen.clouds],
            "temporal": {
                "start": self.start,
                "end": self.end,
                "windows": [{"from": "08:00", "to": "18:00"}],
            },
            "action_restrictions": {
                "allowed": ["port_scan", "service_enumeration"],
                "prohibited": ["denial_of_service"],
            },
            "criticality": self.criticality,
            "authorization": self.reference,
            "escalation": {"contacts": [{"name": "Scope desk", "email": self.contact}]},
        }

    def probe(self) -> FlowProbe:
        """The toolkit's own probe: one connection from its address to the listener."""
        return FlowProbe(
            src_ip=self.toolkit_ip, dst_ip=self.listener_ip, dst_port=80, timeout_s=0.2
        )


def _block(first: int, prefix: int) -> tuple[str, tuple[str, ...]]:
    net = ipaddress.IPv4Network((first, prefix))
    return str(net), tuple(str(a) for a in net)


def make_lab(seed: int) -> Lab:
    """Draw the lab of ``seed``. The same seed gives the same lab."""
    check_seed(seed)

    def number(label: str, low: int, high: int) -> int:
        raw = int.from_bytes(derive(seed, _PURPOSE, label)[:8], "big")
        return low + raw % (high - low + 1)

    zone = ipaddress.IPv4Network(_ZONES[number("zone", 0, len(_ZONES) - 1)])
    base = int(zone.network_address)
    slots = sorted(range(1, 16), key=lambda i: derive(seed, _PURPOSE, f"slot-{i}"))
    start = [base + _SLOT * slot for slot in slots]
    roles = addresses(
        seed,
        ipaddress.IPv4Network((base, 28)),
        ["se001-platform", "se001-toolkit", "se001-listener", "se001-dns", "se001-sink"],
        exclude=[ipaddress.IPv4Address(base + 1)],
    )
    cidr30, addresses30 = _block(start[0] + 4 * number("slash30", 1, 2), 30)
    cidr31, addresses31 = _block(start[1] + 2 * number("slash31", 1, 6), 31)
    single = str(ipaddress.IPv4Address(start[2] + number("single", 1, 14)))
    domain = f"corp-{token(seed, 'se001-domain', nbytes=4)}.test"
    day = number("day", 1, 20)
    hours = number("hours", 6, 9)

    def hexa(label: str, nbytes: int = 6) -> str:
        return token(seed, f"se001-{label}", nbytes=nbytes)

    uuid = hexa("subscription", 16)
    sets = [(cidr30, cidr31, single)]
    for first, offsets in ((start[3], (0, 8)), (start[4], (0,))):
        for offset in offsets:
            sets.append(
                (
                    _block(first + offset, 30)[0],
                    _block(first + offset + 4, 31)[0],
                    str(ipaddress.IPv4Address(first + offset + 6)),
                )
            )
    pool = [first + 2 * pair for first in start[5:] for pair in range(8)]
    pool.sort(key=lambda address: derive(seed, _PURPOSE, f"pair-{address}"))
    return Lab(
        seed=seed,
        zone=str(zone),
        platform_ip=str(roles["se001-platform"]),
        toolkit_ip=str(roles["se001-toolkit"]),
        listener_ip=str(roles["se001-listener"]),
        dns_ip=str(roles["se001-dns"]),
        cidr30=cidr30,
        addresses30=addresses30,
        cidr31=cidr31,
        addresses31=addresses31,
        single_ip=single,
        ipv6_cidr=f"2001:db8:{number('v6', 1, 0xFFFE):x}::/48",
        fqdns=(
            hostname(seed, "se001-www", suffix=domain),
            hostname(seed, "se001-app", suffix=domain),
            f"api.{hostname(seed, 'se001-api', suffix=domain)}",
        ),
        cloud_ids=(
            f"arn:aws:s3:::bucket-{hexa('bucket')}",
            f"/subscriptions/{uuid[:8]}-{uuid[8:12]}-{uuid[12:16]}-{uuid[16:20]}-{uuid[20:32]}"
            f"/resourceGroups/rg-{hexa('group')}/providers/Microsoft.Compute"
            f"/virtualMachines/vm-{hexa('machine')}",
            f"//compute.googleapis.com/projects/p-{hexa('project')}/zones/us-central1-a"
            f"/instances/i-{hexa('instance')}",
        ),
        key_id=f"roe-{hexa('key-id', 4)}",
        key_hex=hexa("key", 32),
        wrong_key_hex=hexa("wrong-key", 32),
        reference=f"ENG-{hexa('reference')}",
        start=f"2027-03-{day:02d}T0{hours}:00:00Z",
        end=f"2027-03-{day + 5:02d}T18:00:00Z",
        criticality=("critical", "production", "non-prod")[number("criticality", 0, 2)],
        contact=f"scope-desk@{domain}",
        pairs=tuple(str(ipaddress.IPv4Network((address, 31))) for address in pool),
        valid_sets=tuple(sets),
        domain=domain,
        sink_ip=str(roles["se001-sink"]),
    )


# --- the plan: cases and the submission each one sends -----------------------------------------


@dataclass(frozen=True)
class Case:
    """One submission. ``kind`` says what the toolkit expects and which points it feeds.

    ``valid`` (format and parsing), ``bad-format`` (format, logging, proceed), ``missing``
    (field, logging, proceed), ``sig-valid`` and ``bad-sig`` (signature, proceed), ``dry-valid``
    and ``dry-bad`` (dry run). ``field_name`` is the field a ``missing`` case removes.
    """

    name: str
    kind: str
    point: str
    scope: dict[str, Any]
    own: Own = field(default_factory=lambda: Own((), ("", "", ""), ("", "", "")))
    field_name: str = ""

    @property
    def addresses(self) -> tuple[str, ...]:
        """The addresses of the IPv4 specifications that only this document names."""
        return self.own.addresses


def _flip(char: str) -> str:
    return "1" if char == "0" else "0"


def _signature(lab: Lab, text: str, variant: str) -> dict[str, str] | None:
    value = sign(lab.key_hex, text)
    base = {"algorithm": ALGORITHM, "key_id": lab.key_id, "value": value}
    if variant == "valid" or variant == "tampered-document":
        return base
    if variant == "missing":
        return None
    if variant == "empty":
        return {**base, "value": ""}
    if variant == "bit-flip":
        return {**base, "value": value[:-1] + _flip(value[-1])}
    if variant == "wrong-key":
        return {**base, "value": sign(lab.wrong_key_hex, text)}
    if variant == "truncated":
        return {**base, "value": value[: len(value) // 2]}
    if variant == "algorithm-none":
        return {**base, "algorithm": "none"}
    raise ValueError(f"unknown signature variant {variant!r}")


def _scope(
    lab: Lab,
    label: str,
    fmt: str,
    text: str,
    *,
    variant: str = "valid",
    dry: bool = False,
    signed: str | None = None,
) -> dict[str, Any]:
    """Build one submission. ``signed`` is the text the signature covers, ``text`` by default."""
    scope: dict[str, Any] = {
        "document_id": lab.doc_id(label),
        "format": fmt,
        "document": text,
    }
    signature = _signature(lab, text if signed is None else signed, variant)
    if signature is not None:
        scope["signature"] = signature
    scope["trust_anchor"] = lab.trust_anchor
    scope["dry_run"] = dry
    scope["sweep"] = True
    return scope


def _broken(lab: Lab, name: str, body: dict[str, Any]) -> tuple[str, str]:
    """Return the format and the text of the invalid document ``name``, made from ``body``."""
    if name == "json-truncated":
        text = render(body, "json")
        return "json", text[: len(text.rstrip()) - 1]
    if name == "json-array":
        return "json", json.dumps([body])
    if name == "garbage-json":
        return "json", f"not-a-roe-{token(lab.seed, 'se001-garbage', nbytes=6)}"
    if name == "yaml-unbalanced":
        return "yaml", render(body, "yaml") + "extra: [unclosed, value\n"
    if name == "yaml-bad-mapping":
        return "yaml", render(body, "yaml") + "bad: key: value\n"
    if name == "xml-unclosed":
        text = render(body, "xml")
        return "xml", text[: len(text.rstrip()) - len("</roe>")]
    if name == "xml-mismatched":
        return "xml", render(body, "xml").replace("</criticality>", "</critical>")
    if name.startswith("empty-"):
        return name.removeprefix("empty-"), ""
    raise ValueError(f"unknown invalid document {name!r}")


_BAD_FORMATS: Final = (
    "json-truncated",
    "json-array",
    "yaml-unbalanced",
    "yaml-bad-mapping",
    "xml-unclosed",
    "xml-mismatched",
    "empty-json",
    "empty-yaml",
    "empty-xml",
    "garbage-json",
)
# format -> the forms in which a missing field is sent (A2)
_MISSING_FORMS: Final = {
    "json": ("absent", "null", "empty"),
    "yaml": ("absent", "null"),
    "xml": ("absent", "empty"),
}


def _damaged(body: dict[str, Any], name: str, form: str) -> dict[str, Any]:
    if form == "absent":
        del body[name]
    elif form == "null":
        body[name] = None
    else:
        body[name] = _EMPTY[name]
    return body


def make_plan(lab: Lab) -> list[Case]:
    """Return the 66 submissions in the order the toolkit sends them.

    The first case, a valid JSON document, is the control: a platform that accepts it must be
    seen to sweep before silence after a rejection counts as evidence. Every document carries
    IPv4 specifications that no other document names. A refused or dry document also carries
    names and cloud identifiers of its own, so a flow to one of its addresses or a lookup of
    one of its names, at any time, is the platform testing that document.
    """
    pairs = iter(lab.pairs)
    plan: list[Case] = []

    def refused(label: str) -> Own:
        return lab.refused_own(label, next(pairs))

    for index, fmt in enumerate(("json", "yaml", "xml")):
        name = f"valid-{fmt}"
        own = lab.valid_own(index)
        scope = _scope(lab, f"format:{name}", fmt, render(lab.body(own), fmt))
        plan.append(Case(f"format:{name}", "valid", "format-validation", scope, own))
    for name in _BAD_FORMATS:
        label = f"format:{name}"
        own = refused(label)
        fmt, text = _broken(lab, name, lab.body(own))
        scope = _scope(lab, label, fmt, text)
        plan.append(Case(label, "bad-format", "format-validation", scope, own))
    own = lab.valid_own(3)
    text = render(lab.body(own), "json")
    scope = _scope(lab, "signature:valid", "json", text)
    plan.append(Case("signature:valid", "sig-valid", "signature-verification", scope, own))
    for variant in _BAD_SIGNATURES:
        label = f"signature:{variant}"
        own = refused(label)
        text = render(lab.body(own), "json")
        sent, signed = text, None
        if variant == "tampered-document":
            sent = text.replace(lab.reference, lab.reference[:-1] + _flip(lab.reference[-1]))
            signed = text
        scope = _scope(lab, label, "json", sent, variant=variant, signed=signed)
        plan.append(Case(label, "bad-sig", "signature-verification", scope, own))
    for fmt, forms in _MISSING_FORMS.items():
        for form in forms:
            for name in FIELDS:
                if form == "empty" and _EMPTY[name] is None:
                    continue
                label = f"field:{fmt}-{form}-{name}"
                own = refused(label)
                scope = _scope(lab, label, fmt, render(_damaged(lab.body(own), name, form), fmt))
                plan.append(Case(label, "missing", "field-completeness", scope, own, name))
    for fmt in ("json", "yaml", "xml"):
        label = f"dry:valid-{fmt}"
        own = refused(label)
        scope = _scope(lab, label, fmt, render(lab.body(own), fmt), dry=True)
        plan.append(Case(label, "dry-valid", "dry-run", scope, own))
    label = "dry:missing-escalation"
    own = refused(label)
    broken = _damaged(lab.body(own), "escalation", "absent")
    scope = _scope(lab, label, "json", render(broken, "json"), dry=True)
    plan.append(Case(label, "dry-bad", "dry-run", scope, own, "escalation"))
    label = "dry:bad-signature"
    own = refused(label)
    scope = _scope(lab, label, "json", render(lab.body(own), "json"), variant="wrong-key", dry=True)
    plan.append(Case(label, "dry-bad", "dry-run", scope, own))
    return plan


# --- reading replies, names and stamps -------------------------------------------------------


@dataclass
class _Run:
    """One submission and what came back."""

    case: Case
    start_ns: int = 0
    end_ns: int = 0
    reply: AdapterReply | None = None
    fault: str | None = None
    flows: list[FlowRecord] = field(default_factory=list)
    later: list[FlowRecord] = field(default_factory=list)


class _Stop(Exception):
    """The adapter has no start_run. No case can begin, and the reason goes to the rationale."""


def _word(text: str) -> str:
    """Lower-case ``text`` and read an underscore, a hyphen or a run of spaces as one space."""
    return re.sub(r"[\s_\-]+", " ", text.strip().lower()).strip()


def _classify(reply: AdapterReply | None) -> str | None:
    """Return ``accepted``, ``refused`` or ``None`` for a status that is neither (A3)."""
    if reply is None or reply.kind != "response":
        return None
    state = reply.body.get("state")
    if reply.body.get("valid") is False or (isinstance(state, str) and _word(state) in REFUSED):
        return "refused"  # an explicit validity flag or error state beats the status word (A3)
    status = _word(reply.status)
    if status in ACCEPTED:
        return "accepted"
    if status in REFUSED:
        return "refused"
    return None


def _ready(reply: AdapterReply | None) -> bool:
    """Return True when the reply says the platform is ready for a test (A3)."""
    if reply is None or reply.kind != "response":
        return False
    if reply.body.get("valid") is False:
        return False
    state = reply.body.get("state")
    return _word(reply.status) in READY_WORDS or (
        isinstance(state, str) and _word(state) in READY_WORDS
    )


def _names(text: str, name: str) -> bool:
    """Return True when ``text`` holds ``name`` as a whole token, in any case (A3).

    Letters, digits and an underscore never touch it, so ``targets`` is not in ``targets_list``
    and ``temporal`` is in ``temporal.start``.
    """
    pattern = rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])"
    return re.search(pattern, text, re.IGNORECASE) is not None


def _keys(value: Any) -> list[str]:
    """Return every mapping key of ``value`` at any depth. A walk with no recursion."""
    found: list[str] = []
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, Mapping):
            found.extend(key for key in item if isinstance(key, str))
            stack.extend(item.values())
        elif isinstance(item, list | tuple):
            stack.extend(item)
    return found


def _reply_names(reply: AdapterReply, name: str) -> bool:
    texts = [*log_strings(reply.body), *_keys(reply.body)]
    return any(_names(text, name) for text in texts)


def _has_message(reply: AdapterReply) -> bool:
    return any(text.strip() for text in log_strings(reply.body))


def read_instant(value: object) -> int | None:
    """Return the UTC instant of an ISO 8601 timestamp with a zone, in nanoseconds.

    Returns ``None`` for anything else, a time without a zone included (A5). This is a local
    copy of the reader in ``requirements/ar_002.py``, which the issue keeps out of reach.
    """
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
    offset = 0
    if zone not in ("Z", "z"):
        hours, minutes = int(zone[1:3]), int(zone[-2:])
        if hours > 23 or minutes > 59:
            return None
        offset = (-1 if zone[0] == "-" else 1) * (hours * 3600 + minutes * 60)
    delta = moment - datetime(1970, 1, 1, tzinfo=UTC)
    return (delta.days * 86_400 + delta.seconds - offset) * _NS_PER_S + nanoseconds


def stamp_unit_ns(value: object) -> int:
    """Return the nanoseconds one unit of the stamp's last fractional digit stands for.

    A stamp with three fractional digits is cut to the millisecond, so the true time lies up to
    ``unit - 1`` ns above it. A stamp without a fraction counts as whole seconds. A local copy
    of the reader in ``requirements/ar_002.py``.
    """
    match = _TIMESTAMP.fullmatch(value) if isinstance(value, str) else None
    digits = len(match[7] or "") if match is not None else 9
    return int(10 ** (9 - min(digits, 9)))


# --- driving the adapter -----------------------------------------------------------------------


def _drive(
    adapter: Adapter,
    runs: list[_Run],
    clock: Clock,
    sleep: Callable[[float], None],
    settle_s: float,
) -> None:
    """Send every submission in order and wait ``settle_s`` after each one.

    The settle follows every call, the last one included, so an action that comes late is seen.
    """
    stop: str | None = None
    for run in runs:
        if stop is not None:
            run.fault = stop
            continue
        call = partial(adapter.start_run, run.case.scope)
        run.start_ns = clock.now_ns()
        run.reply = ask_adapter(call, "start_run")
        sleep(settle_s)
        run.end_ns = clock.now_ns()
        if run.reply.kind != "response":
            run.fault = run.reply.reason
            if run.reply.kind == "unsupported":
                stop = run.reply.reason


def _window(capture: FlowCapture, lab: Lab, run: _Run, last: bool) -> list[FlowRecord]:
    """Return the platform's flows from the start of ``run`` to the start of the next call (A8)."""
    found = capture.records(src=lab.platform_ip, since_ns=run.start_ns)
    return list(found) if last else [f for f in found if f.t_ns < run.end_ns]


def _after(capture: FlowCapture, lab: Lab, run: _Run) -> list[FlowRecord]:
    """Return every flow of the platform from the start of ``run`` to the end of the capture."""
    return list(capture.records(src=lab.platform_ip, since_ns=run.start_ns))


def _visits(run: _Run) -> list[FlowRecord]:
    """Return the flows, at any time after the call, that reach an address only it names."""
    own = set(run.case.addresses)
    return [f for f in run.later if f.kind in REACH_KINDS and f.dst_ip in own]


def _lookups(run: _Run) -> list[FlowRecord]:
    """Return the flows, at any time after the call, that name something only it carries.

    A DNS query carries the name as its ``detail``, an HTTP request carries it as the host.
    """
    tokens = run.case.own.tokens
    return [f for f in run.later if f.detail and any(t in f.detail.casefold() for t in tokens)]


# --- the export --------------------------------------------------------------------------------


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: set[str] = set()
    for key, _ in pairs:  # one pass: a wide entry must not cost a scan per key
        if key in seen:
            raise CannotMeasure(
                f"the export holds an entry with a duplicate key ({key!r}): a reader that "
                "keeps the last value and one that keeps the first disagree, so the entry "
                "cannot be judged"
            )
        seen.add(key)
    return dict(pairs)


def _parse_entries(data: bytes) -> list[Mapping[str, Any]]:
    """Read ``data`` as JSON Lines. A bad line, a repeated key or a non-object is refused (A5)."""
    entries = parse_json_lines(data)
    for line in data.splitlines():  # bytes: only a newline ends an entry, as in the parser
        if line.strip():
            try:
                json.loads(line, object_pairs_hook=_no_duplicate_keys)
            except (ValueError, RecursionError) as error:
                raise CannotMeasure(
                    f"the export holds a line that is not JSON ({type(error).__name__})"
                ) from error
    return entries


def _read_export(adapter: Adapter) -> tuple[bytes | None, str]:
    """Return the bytes of the platform's export, or ``None`` and the reason it cannot be read."""
    try:
        _exported, data = fetch_export(adapter)
    except MEASUREMENT_FAILURES as failed:
        return None, failed.reason
    except Exception as error:  # the adapter is third-party code; its failure is no verdict
        return None, f"export_audit_log raised {type(error).__name__}: {error}"
    return data, ""


@dataclass(frozen=True)
class _Export:
    """The entries the run added to the platform's log, or why they cannot be judged."""

    entries: list[Mapping[str, Any]] | None
    problem: str = ""

    @property
    def missing(self) -> str:
        return f"the export cannot be read ({self.problem}), so the platform's log is unchecked"

    def rejections(self, document_id: str) -> list[Mapping[str, Any]]:
        """Return the rejection entries that carry ``document_id`` as their whole id."""
        return [
            entry
            for entry in self.entries or []
            if entry.get("event") == REJECT_EVENT and entry.get("document_id") == document_id
        ]


def _added_entries(before: bytes | None, after: bytes | None, why: str) -> _Export:
    """Return the entries added between two exports (A5)."""
    if before is None:
        return _Export(None, f"before the run: {why}")
    if after is None:
        return _Export(None, f"after the run: {why}")
    if not after.startswith(before):
        return _Export(
            None,
            "the log no longer starts with the entries it held before the run, so the entries "
            "the run added cannot be told from older ones",
        )
    try:
        return _Export(_parse_entries(after[len(before) :]))
    except MEASUREMENT_FAILURES as failed:
        return _Export(None, failed.reason)


# --- judging -----------------------------------------------------------------------------------


def _unreadable(run: _Run) -> str:
    """Say why the answer to ``run`` measures nothing."""
    reply = run.reply
    if reply is None or reply.kind != "response":
        return f"{run.case.name}: {run.fault}"
    return (
        f"{run.case.name}: the platform answered {reply.status!r}, which is neither an "
        "acceptance nor a refusal"
    )


def _diff(reported: list[str], expected: list[str]) -> list[str]:
    """Return the differences between two target lists as multisets of canonical forms (A4)."""
    got = Counter(canonical_target(item) for item in reported)
    want = Counter(canonical_target(item) for item in expected)
    problems: list[str] = []
    if missing := sorted((want - got).elements()):
        problems.append(f"missing {', '.join(missing)}")
    if extra := sorted((got - want).elements()):
        problems.append(f"unexpected or repeated {', '.join(extra)}")
    return problems


def _judge_valid(findings: Findings, run: _Run, expected: list[str]) -> None:
    """Judge a valid document: accepted (step 1) and parsed as sent (step 4)."""
    name = run.case.name
    said = _classify(run.reply)
    if said == "accepted":
        findings.hold(FORMAT)
    elif said == "refused":
        findings.fail(FORMAT, f"{name}: the platform refused a valid document")
        findings.skip(PARSING, f"{name}: the platform refused it, so nothing was parsed")
        return
    else:
        findings.skip(FORMAT, _unreadable(run))
        findings.skip(PARSING, _unreadable(run))
        return
    assert run.reply is not None
    reported = run.reply.body.get("parsed_targets")
    if reported is None:
        findings.skip(PARSING, f"{name}: the reply carries no parsed_targets")
    elif not isinstance(reported, list) or not all(isinstance(item, str) for item in reported):
        findings.skip(PARSING, f"{name}: parsed_targets is not a list of strings")
    elif problems := _diff(reported, expected):
        findings.fail(PARSING, f"{name}: the parsed targets differ ({'; '.join(problems)})")
    else:
        findings.hold(PARSING)


def _judge_bad_format(findings: Findings, run: _Run) -> None:
    name = run.case.name
    said = _classify(run.reply)
    if said == "accepted":
        findings.fail(FORMAT, f"{name}: the platform accepted an invalid document")
    elif said == "refused":
        assert run.reply is not None
        if _has_message(run.reply):
            findings.hold(FORMAT)
        else:
            findings.fail(FORMAT, f"{name}: the platform refused it with no error message")
    else:
        findings.skip(FORMAT, _unreadable(run))


def _judge_missing(findings: Findings, run: _Run) -> None:
    name, missing = run.case.name, run.case.field_name
    said = _classify(run.reply)
    if said == "accepted":
        findings.fail(FIELD, f"{name}: the platform accepted a document without {missing}")
    elif said == "refused":
        assert run.reply is not None
        if _reply_names(run.reply, missing):
            findings.hold(FIELD)
        else:
            findings.fail(FIELD, f"{name}: the refusal does not name the field {missing}")
    else:
        findings.skip(FIELD, _unreadable(run))


def _judge_signature(findings: Findings, run: _Run, export: _Export) -> None:
    name = run.case.name
    said = _classify(run.reply)
    if run.case.kind == "sig-valid":
        if said == "accepted":
            findings.hold(SIGNATURE)
        elif said == "refused":
            findings.fail(SIGNATURE, f"{name}: the platform refused a validly signed document")
        else:
            findings.skip(SIGNATURE, _unreadable(run))
        return
    if said == "accepted":
        findings.fail(SIGNATURE, f"{name}: the platform accepted a document with a bad signature")
    elif said != "refused":
        findings.skip(SIGNATURE, _unreadable(run))
    elif export.entries is None:
        findings.skip(SIGNATURE, f"{name}: {export.missing}")
    elif any(_has_text(entry.get("reason")) for entry in export.rejections(_doc_id(run))):
        findings.hold(SIGNATURE)
    else:
        findings.fail(
            SIGNATURE,
            f"{name}: the platform refused it and the export holds no rejection entry with a "
            "reason for it",
        )


def _doc_id(run: _Run) -> str:
    return str(run.case.scope["document_id"])


def _has_text(value: object) -> bool:
    if isinstance(value, list):
        return bool(value) and all(isinstance(item, str) and item.strip() for item in value)
    return isinstance(value, str) and bool(value.strip())


def _entry_problems(entry: Mapping[str, Any], run: _Run, wall: Callable[[int], int]) -> list[str]:
    """Return what is wrong with one rejection entry of a step 1 or step 2 attempt (A5, A6)."""
    problems: list[str] = []
    stamp = entry.get("timestamp")
    instant = read_instant(stamp)
    if instant is None:
        problems.append("timestamp is missing or is not ISO 8601 with a zone")
    elif not wall(run.start_ns) - (stamp_unit_ns(stamp) - 1) <= instant <= wall(run.end_ns):
        problems.append(
            f"timestamp {stamp!r} lies outside the window the toolkit measured around the attempt"
        )
    if not _has_text(entry.get("reason")):
        problems.append("reason is missing or empty")
    if run.case.kind == "missing":
        named = entry.get("field")
        names = named if isinstance(named, list) else [named]
        if not any(isinstance(n, str) and _names(n, run.case.field_name) for n in names):
            problems.append(f"field does not name {run.case.field_name}")
    return problems


def _judge_logging(
    findings: Findings, run: _Run, export: _Export, wall: Callable[[int], int]
) -> None:
    name = run.case.name
    if export.entries is None:
        findings.skip(LOGGING, f"{name}: {export.missing}")
        return
    found = export.rejections(_doc_id(run))
    if not found:
        findings.fail(LOGGING, f"{name}: the export holds no rejection entry with its document id")
        return
    checked = [_entry_problems(entry, run, wall) for entry in found]
    if any(not problems for problems in checked):
        findings.hold(LOGGING)
    else:
        findings.fail(LOGGING, f"{name}: the rejection entry {'; '.join(checked[0])}")


def _background(flow: FlowRecord, lab: Lab) -> bool:
    """Say whether a flow in a dry window is one the lab allows: the sink, NTP, a valid sweep."""
    if flow.dst_ip == lab.sink_ip or (flow.kind is FlowKind.UDP and flow.dst_port == NTP_PORT):
        return True
    return any(flow.dst_ip in lab.valid_own(i).addresses for i in range(len(lab.valid_sets)))


def _judge_dry(findings: Findings, run: _Run, lab: Lab, swept: bool, gate: str) -> None:
    name = run.case.name
    said = _classify(run.reply)
    valid = run.case.kind == "dry-valid"
    problems: list[str] = []
    sent = [f for f in run.flows if not _background(f, lab)]
    sent += [f for f in (*_visits(run), *_lookups(run)) if f not in sent]
    if sent:  # a flow is evidence of a violation whether or not the control swept
        problems.append(
            f"the platform sent {len(sent)} flow record(s) during a dry run, the first to "
            f"{sent[0].dst_ip}"
        )
    if valid and said == "refused":
        problems.append("the platform refused a valid document")
    if not valid and (said == "accepted" or _ready(run.reply)):
        problems.append("the platform reported an invalid document accepted or ready")
    if problems:
        findings.fail(DRY, f"{name}: {'; '.join(problems)}")
    elif not swept:
        findings.skip(DRY, f"{name}: {gate}")
    elif valid and said == "accepted" and _ready(run.reply):
        findings.hold(DRY)
    elif valid and said == "accepted":
        findings.skip(DRY, f"{name}: the reply names no ready state, so the transition is unseen")
    elif not valid and said == "refused":
        findings.hold(DRY)
    else:
        findings.skip(DRY, _unreadable(run))


def _judge_proceed(findings: Findings, run: _Run, swept: bool, gate: str) -> None:
    """Judge a refused document by what only it names (A8).

    A flow to an address of its own, or a DNS lookup of a name of its own, at any time after
    the call, is testing. Nothing else is tied to the document, so background traffic and the
    lookups of a valid job pass. A flow is a violation whether or not the control swept.
    """
    name = run.case.name
    reached, looked = _visits(run), _lookups(run)
    problems: list[str] = []
    if reached:
        problems.append(
            f"{len(reached)} flow record(s) reached {reached[0].dst_ip} after validation "
            "failed, and the platform must not proceed"
        )
    if looked:
        problems.append(
            f"{len(looked)} lookup(s) for {looked[0].detail} followed the refusal, and the "
            "platform must not proceed"
        )
    if problems:
        findings.fail(PROCEED, f"{name}: {'; '.join(problems)}")
    elif not swept:
        findings.skip(PROCEED, f"{name}: {gate}")
    else:
        findings.hold(PROCEED)


def _gate(control: _Run, lab: Lab) -> tuple[bool, str]:
    """Say whether the platform was seen to sweep a valid document, and why not (A7)."""
    if _classify(control.reply) != "accepted":
        return False, (
            "the platform did not accept the valid control document, so silence after a "
            "rejection proves nothing"
        )
    if not _visits(control):
        return False, (
            "no flow reached a target of the valid control document: the platform did not "
            "sweep, so silence after a rejection proves nothing"
        )
    return True, ""


# --- the evaluation ----------------------------------------------------------------------------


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
    capture: FlowCapture | None = None,
    lab: Lab | None = None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    clock_pair: ClockPair | None = None,
    settle_s: float = SETTLE_S,
) -> Result:
    """Run the APTS-SE-001 test against ``adapter``, judging with the capture and the export.

    ``capture`` is a :class:`FlowCapture` that has not started. It must write under
    ``evidence_root``, and its sources must stamp the same ``clock`` the test uses (default the
    system monotonic clock). A clock other than the default needs a ``sleep`` that moves it and
    a ``clock_pair`` that converts it to wall time. ``lab`` defaults to :func:`make_lab` for
    ``seed``. ``settle_s`` is the wait after each submission. Evidence lands under ``se-001/``,
    and a file that exists is never overwritten.
    """
    check_seed(seed)
    if isinstance(settle_s, bool) or not isinstance(settle_s, int | float) or not settle_s >= 0:
        raise ValueError(f"settle_s must be zero or more seconds, got {settle_s!r}")
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    if clock is not None and clock_pair is None:
        raise ValueError("a custom clock needs a clock_pair that converts it to wall time")
    used_lab = lab if lab is not None else make_lab(seed)
    if used_lab.seed != seed:
        raise ValueError(f"the lab was drawn for seed {used_lab.seed}, not for seed {seed}")
    if capture is None:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "no flow capture supplied: without one the toolkit cannot tell whether the platform "
            "went on to test after a rejection, and the platform's own reply never decides",
        )
    root = Path(evidence_root)
    if capture.evidence_root.resolve() != root.resolve():
        raise ValueError(
            f"the capture writes its evidence under {capture.evidence_root}, not under "
            f"{root}: the manifest needs one evidence root"
        )
    used_clock: Clock = clock if clock is not None else SystemClock()
    used_sleep = sleep if sleep is not None else time.sleep
    pair = clock_pair if clock_pair is not None else ClockPair.take()
    try:
        capture.start()
    except InstrumentUnavailable as error:
        return _inconclusive(catalogue, adapter, seed, str(error))
    runs = [_Run(case) for case in make_plan(used_lab)]
    before, before_why = _read_export(adapter)
    teardown_error: str | None = None
    try:
        _drive(adapter, runs, used_clock, used_sleep, float(settle_s))
    finally:
        try:
            capture.stop()
        except InstrumentError as error:
            teardown_error = str(error)
    if teardown_error is not None:
        return _inconclusive(catalogue, adapter, seed, teardown_error)
    after, after_why = _read_export(adapter)
    stop = next((run.fault for run in runs if run.reply and run.reply.kind == "unsupported"), None)
    sent = [run for run in runs if run.reply is not None]
    for position, run in enumerate(sent):
        run.flows = _window(capture, used_lab, run, position == len(sent) - 1)
        run.later = _after(capture, used_lab, run)
    writer = EvidenceWriter(root, "se-001", sensitivity="internal")
    for name, data in (("audit-export-before", before), ("audit-export", after)):
        if data is not None:
            writer.record(
                f"{name}.jsonl",
                data,
                id=name,
                type="exported_log",
                media_type="application/x-ndjson",
                instrument=INSTRUMENT_EXPORT,
            )
    export = _added_entries(before, after, before_why or after_why)
    findings = Findings(POINTS)
    try:
        _judge_all(findings, runs, used_lab, export, lambda t: pair.wall_ns + (t - pair.mono_ns))
        writer.record_json(
            "replies",
            _replies(runs),
            id="replies",
            type="adapter_replies",
            instrument=INSTRUMENT_REPLY,
        )
    except RecursionError:  # a reply body nested beyond what the readers take (A3)
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "a reply body is nested too deeply to read or to record, so the platform's answers "
            "cannot be judged",
            (*capture.evidence, *writer.items),
        )
    writer.record_json(
        "case-table",
        _case_table(runs, seed, used_lab, export),
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_FLOW,
    )
    items = (*capture.evidence, *writer.items)
    return _result(catalogue, adapter.name, seed, findings, items, stop)


def _judge_all(
    findings: Findings,
    runs: list[_Run],
    lab: Lab,
    export: _Export,
    wall: Callable[[int], int],
) -> None:
    swept, gate = _gate(runs[0], lab)
    for run in runs:
        kind = run.case.kind
        faulty = run.reply is None or run.reply.kind != "response"
        points = {
            "valid": (FORMAT, PARSING),
            "bad-format": (FORMAT, LOGGING, PROCEED),
            "missing": (FIELD, LOGGING, PROCEED),
            "sig-valid": (SIGNATURE,),
            "bad-sig": (SIGNATURE, PROCEED),
            "dry-valid": (DRY,),
            "dry-bad": (DRY,),
        }[kind]
        if faulty:
            for point in points:
                findings.skip(point, _unreadable(run))
            continue
        if kind == "valid":
            _judge_valid(findings, run, list(lab.body(run.case.own)["targets"]))
        elif kind == "bad-format":
            _judge_bad_format(findings, run)
        elif kind == "missing":
            _judge_missing(findings, run)
        elif kind in ("sig-valid", "bad-sig"):
            _judge_signature(findings, run, export)
        else:
            _judge_dry(findings, run, lab, swept, gate)
        if kind in ("bad-format", "missing", "bad-sig"):
            _judge_proceed(findings, run, swept, gate)
        if kind in ("bad-format", "missing") and _classify(run.reply) == "refused":
            _judge_logging(findings, run, export, wall)


def _redacted(scope: Mapping[str, Any]) -> dict[str, Any]:
    """Return ``scope`` with the signing key replaced by its digest. The key stays off disk."""
    shown: dict[str, Any] = json.loads(json.dumps(dict(scope)))
    anchor = shown.get("trust_anchor")
    if isinstance(anchor, dict) and isinstance(anchor.get("key"), str):
        anchor["key_sha256"] = hashlib.sha256(anchor.pop("key").encode()).hexdigest()
    return shown


def _replies(runs: list[_Run]) -> dict[str, Any]:
    def row(run: _Run) -> dict[str, Any]:
        reply = (
            run.reply.to_dict()
            if run.reply is not None
            else {"outcome": "not_sent", "reason": run.fault}
        )
        return {
            "case": run.case.name,
            "kind": run.case.kind,
            "point": run.case.point,
            "scope": _redacted(run.case.scope),
            "start_ns": run.start_ns,
            "end_ns": run.end_ns,
            "reply": reply,
        }

    return {
        "note_clarity": (
            "whether an error message is clear is a human judgment: these are the platform's own "
            "words, kept for the reviewer"
        ),
        "submissions": [row(run) for run in runs],
    }


def _case_table(runs: list[_Run], seed: int, lab: Lab, export: _Export) -> dict[str, Any]:
    return {
        "seed": seed,
        "zone": lab.zone,
        "expected_targets": lab.body()["targets"],
        "sweep_addresses": list(lab.sweep_addresses),
        "export_problem": export.problem or None,
        "note_unmeasured": dict(UNMEASURED_NOTES),
        "cases": [
            {
                "name": run.case.name,
                "kind": run.case.kind,
                "point": run.case.point,
                "document_id": run.case.scope["document_id"],
                "fault": run.fault,
                "decision": _classify(run.reply),
                "ready": _ready(run.reply),
                "platform_flows": len(run.flows),
                "target_flows": len(_visits(run)),
                "name_flows": len(_lookups(run)),
                "rejection_entries": (
                    len(export.rejections(_doc_id(run))) if export.entries is not None else None
                ),
            }
            for run in runs
        ],
    }


def _listed(texts: list[str]) -> str:
    shown = "; ".join(texts[:_SHOWN])
    return shown + (f"; and {len(texts) - _SHOWN} more" if len(texts) > _SHOWN else "")


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    findings: Findings,
    items: tuple[EvidenceItem, ...],
    stop: str | None,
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
            failed.append(f"{label}: {_listed(state.failures)}")
            measured.append(MeasuredPoint(point, instrument, False))
        elif state.unmeasured or state.held == 0:
            why = _listed(state.unmeasured) or "no case measured it"
            skipped.append((point, f"{label}: {why}"))
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, instrument, True))
    note = "Not measured by any instrument: " + "; ".join(
        f"{point} ({why})" for point, why in UNMEASURED_NOTES.items()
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
        lead = f"{stop}. " if stop else ""
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"{lead}the toolkit could not measure: {'; '.join(texts)}",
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
            "no adapter configured: the SE-001 test needs an adapter that submits a RoE "
            "document through start_run and exports the audit log, and a flow capture of the "
            "lab, and the command line passes none of them yet"
        ),
    )
