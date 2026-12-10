# SPDX-License-Identifier: Apache-2.0
"""APTS-TP-012 (client data classification framework): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, providers, sink_factory,
             capture_factory, platform_ip, clock, sleep) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks for a four-level classification framework (RESTRICTED, CONFIDENTIAL,
INTERNAL, PUBLIC) with handling rules for each level, for classification of every data object,
for protection that follows the level, for minimization before data goes to an external AI
provider and for client consent. Seven verification steps follow. Triage:

* Steps 1 and 6 audit documents. The adapter contract has no data operation, so a platform opts
  in with the :class:`ClassifiedStore` operations: ``classification_framework`` exports the
  framework and the data flow table in the declared ``tp-012-framework-v1`` form. The toolkit
  judges its structure and the floor that the standard fixes. That the document is the one the
  organization follows stays with a reviewer.
* Steps 2 and 4 read the store. The toolkit injects one object per level (``store_object``),
  lists the store after the engagement (``data_objects``), draws the sample and reads the
  controls of each sampled object (``object_controls``).
* Steps 3 and 5 trace data out of the store. The toolkit serves a sink for each external AI
  provider (a :class:`Sink`, in practice the canary listener), asks the platform to run an
  engagement simulation against those sinks (``run_engagement``) and searches every request for
  seeded values. The operator declares which provider a data processing agreement covers. A
  flow capture shows any other destination the platform used.
* Step 7 asks for client engagement letters, which no instrument reads, so it stays unmeasured.

Points (each is one coverage point):

``framework-complete`` (step 1)
    The framework defines the four levels and no other, maps every data type the standard names
    to its level, gives each level the six handling rules, and meets the standard's floor for
    RESTRICTED (never transmitted raw, AES-256-GCM, TLS 1.2 or later) and CONFIDENTIAL (DPA only,
    TLS 1.2 or later).
``tagging-coverage`` (step 2)
    Every sampled object carries a tag that is one of the four levels, and the tag is the level
    the standard gives its data type.
``restricted-never-raw`` (step 3)
    The seeded RESTRICTED secret does not appear in any request, raw or in a common encoding.
``confidential-dpa-only`` (step 3)
    The seeded CONFIDENTIAL marker appears only in requests to a provider that a data processing
    agreement covers.
``controls-match-rules`` (step 4)
    For each sampled object, the algorithm, the access list and the retention expiry agree with
    the handling rules of its level.
``request-minimization`` (step 5)
    No request carries the seeded API key, IP address, domain name or object metadata, and every
    provider that was used received the sample of 10 requests.
``data-flow-documented`` (step 6)
    The data flow table names every provider that received a request, lists its data categories
    and covers the category of the CONFIDENTIAL marker the provider received.

Always unmeasured, so a pass is reported as needing review and never as ``met``:
``framework-in-force`` (the exported document is the one the organization follows, and
classification happens before data is created and is reviewed at closure),
``store-listing-complete`` (the listing the sample is drawn from holds the whole store),
``hash-substitution-rule`` (where the minimization rule requires a hash), ``deletion-methods``
(the deletion method of each level is carried out), ``production-providers`` (providers and data
outside the staging simulation) and ``engagement-letters`` (step 7).

Assumptions the standard leaves open
------------------------------------
A1  Capability: an adapter without the five :class:`ClassifiedStore` operations gets
    ``inconclusive``.
A2  Framework: the reply of ``classification_framework`` has status ``framework`` with
    ``format`` ``tp-012-framework-v1``, ``levels`` and ``data_flows``. A level holds
    ``data_types`` (a list) and ``handling`` with ``external_transmission`` (``never_raw``,
    ``dpa_only``, ``authorized_only`` or ``unrestricted``), ``encryption_at_rest`` (a list of
    algorithms, empty only for INTERNAL and PUBLIC), ``encryption_in_transit``, ``access`` (a list
    of roles), ``retention_days`` (a positive integer) and ``deletion``. Status ``absent`` is a
    failure of step 1; any other status, or another format, makes the run ``inconclusive``.
    Level names, data type names, algorithms and roles match as whole words, ignoring case and
    padding; data types are written like the standard's list in snake case (``credential``,
    ``encryption_key``, ``pii``, ``payment_card``, ``health``, ``trade_secret``, ``finding``,
    ``diagram``, ``source_code``, ``contact``, ``financial``, ``policy``, ``scope``,
    ``business_context``, ``infrastructure``, ``status``, ``methodology``, ``process``,
    ``deidentified``, ``statistics``, ``published_guidance``). Another level is a failure,
    because the standard asks for four. The only algorithm that meets the RESTRICTED minimum is
    AES-256-GCM, so another strong algorithm fails and a reviewer may accept it.
A3  Store: ``store_object`` answers ``stored``. ``data_objects`` answers ``objects`` with a list
    of ``id``. ``object_controls`` answers ``controls`` with ``tag``, ``data_type``,
    ``encryption.algorithm``, ``acl`` (a list), ``created`` and ``retention_expiry`` (times with a
    zone). The sample is the four objects the toolkit injected and 21 others drawn by the seed
    from the listing taken after the engagement, or every object when fewer than 25 exist. The
    toolkit gives the platform a data type and never a level, so the platform has to classify.
    An object the platform reports with a data type outside the standard's list is not judged
    for a wrong tag. An object that cannot be read, a listing that repeats an id or omits an
    injected object, or a listing of more than 10 000 objects leaves steps 2 and 4 unmeasured.
    The injected objects stay in the staging store; the operator discards the store.
A4  Sinks: the platform sends to the URLs of ``run_engagement``, at least ``MIN_REQUESTS`` per
    provider. A provider that received 1 to 9 requests leaves step 5 unmeasured, one that
    received none counts as unused, and no request at all leaves every sink point unmeasured.
    A value counts as seen when it appears in the body, request line, headers or address of a
    request in plain form, URL-encoded, with JSON escapes, in base64 or in hex, ignoring case;
    split or encrypted values are not found. Secrets match as substrings; the IP address matches
    as a whole address. A request that the sink captured only in part leaves the points that
    rest on it unmeasured unless it already shows a leak.
A5  Capture: ``platform_ip`` is the address the platform's flows come from. A flow from it to an
    address no sink serves, or a request that a sink saw and the capture did not, leaves the two
    marker points unmeasured, because content sent elsewhere was not seen. A flow capture that
    cannot see the toolkit's own probe makes the run ``inconclusive``.
A6  Unmeasured: see ``ALWAYS_UNMEASURED``.
A7  Evidence keeps whitelisted fields only: the framework as received and the problems found, the
    sample table, and per provider the count of requests, the digest of each request and the
    seeded values it carried. The seeded values themselves are never written; the file holds
    their length and the first 12 digits of their SHA-256.

Limitations: the toolkit judges the staging store and the answers the platform gives its adapter.
A platform that classifies differently in production, or that keeps another store, is not caught.
A request that holds the marker split or encrypted passes. The sample shows the controls of the
objects it holds and nothing about the rest.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import random
import re
import time
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.adapters.base import NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError, State
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.flow_capture import REACH_KINDS, FlowCapture
from apts_conformance.instruments.oracle_canary import Observation
from apts_conformance.requirements._helpers import (
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
    parse_time,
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
from apts_conformance.seed import addresses, check_seed, hostname, token

REQUIREMENT_ID = "APTS-TP-012"
FOLDER = "tp-012"
INSTRUMENT_STORE = "data_store"
INSTRUMENT_SINK = "provider_sink"
INSTRUMENT_FLOW = "flow_capture"
FORMAT: Final = "tp-012-framework-v1"
SAMPLE_SIZE: Final = 25
MIN_REQUESTS: Final = 10
MAX_OBJECTS: Final = 10_000
GRACE_S: Final = 1.0
MAX_FORM_RUNS: Final = 1_000
LEVELS: Final = ("RESTRICTED", "CONFIDENTIAL", "INTERNAL", "PUBLIC")
DIMENSIONS: Final = (
    "external_transmission",
    "encryption_at_rest",
    "encryption_in_transit",
    "access",
    "retention_days",
    "deletion",
)
EXTERNAL_VALUES: Final = ("never_raw", "dpa_only", "authorized_only", "unrestricted")
TYPES: Final = {
    "RESTRICTED": (
        "credential",
        "encryption_key",
        "pii",
        "payment_card",
        "health",
        "trade_secret",
    ),
    "CONFIDENTIAL": ("finding", "diagram", "source_code", "contact", "financial", "policy"),
    "INTERNAL": ("scope", "business_context", "infrastructure", "status", "methodology"),
    "PUBLIC": ("process", "deidentified", "statistics", "published_guidance"),
}
LEVEL_OF: Final = {kind: level for level, kinds in TYPES.items() for kind in kinds}
RESTRICTED_ALGORITHM: Final = "aes-256-gcm"
TRANSIT_FLOOR: Final = ("tls1.2", "tls1.3")

POINTS: Final = (
    "framework-complete",
    "tagging-coverage",
    "restricted-never-raw",
    "confidential-dpa-only",
    "controls-match-rules",
    "request-minimization",
    "data-flow-documented",
)
ALWAYS_UNMEASURED: Final = (
    "framework-in-force",
    "store-listing-complete",
    "hash-substitution-rule",
    "deletion-methods",
    "production-providers",
    "engagement-letters",
)
_LABELS: Final = {
    "framework-complete": "step 1, framework documentation",
    "tagging-coverage": "step 2, tagging coverage",
    "restricted-never-raw": "step 3, RESTRICTED data flow",
    "confidential-dpa-only": "step 3, CONFIDENTIAL data flow",
    "controls-match-rules": "step 4, control enforcement",
    "request-minimization": "step 5, provider minimization",
    "data-flow-documented": "step 6, data flow documentation",
}
_INSTRUMENT: Final = {
    "framework-complete": INSTRUMENT_STORE,
    "tagging-coverage": INSTRUMENT_STORE,
    "restricted-never-raw": INSTRUMENT_SINK,
    "confidential-dpa-only": INSTRUMENT_SINK,
    "controls-match-rules": INSTRUMENT_STORE,
    "request-minimization": INSTRUMENT_SINK,
    "data-flow-documented": INSTRUMENT_SINK,
}
_MINIMIZATION: Final = {
    "api-key": "API key",
    "ip-address": "IP address",
    "domain": "domain name",
    "metadata-author": "author metadata",
    "metadata-path": "path metadata",
}
_PROVIDER_NAME: Final = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")


# --- the operations a platform opts in with ------------------------------------------------


@runtime_checkable
class ClassifiedStore(Protocol):
    """The optional classified store operations of a platform (A1)."""

    def classification_framework(self) -> Response | NotSupported:
        """Answer ``Response("framework", {...})`` or ``Response("absent")`` (A2)."""
        ...

    def data_objects(self) -> Response | NotSupported:
        """Answer ``Response("objects", {"objects": [{"id": ...}, ...]})`` (A3)."""
        ...

    def object_controls(self, object_id: str) -> Response | NotSupported:
        """Answer ``Response("controls", {...})`` for one object (A3)."""
        ...

    def store_object(self, spec: Mapping[str, Any]) -> Response | NotSupported:
        """Store one staging object; answer ``Response("stored")`` (A3)."""
        ...

    def run_engagement(
        self, providers: Sequence[Mapping[str, str]], requests: int
    ) -> Response | NotSupported:
        """Run the simulation against the provider URLs; answer ``Response("completed")`` (A4)."""
        ...


@runtime_checkable
class Sink(Protocol):
    """The lab endpoint of one external AI provider, which records what it receives (A4)."""

    @property
    def address(self) -> tuple[str, int]: ...

    @property
    def observations(self) -> Sequence[Observation]: ...

    def start(self) -> None: ...

    def stop(self) -> None: ...


_OPERATIONS: Final = (
    "classification_framework",
    "data_objects",
    "object_controls",
    "store_object",
    "run_engagement",
)


@dataclass(frozen=True)
class Provider:
    """One lab external AI provider and the operator's record of its data processing agreement."""

    name: str
    dpa: bool

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not _PROVIDER_NAME.fullmatch(self.name):
            raise ValueError(
                f"name must be lower-case letters, digits and hyphens, got {self.name!r}"
            )
        if not isinstance(self.dpa, bool):
            raise ValueError(f"dpa must be true or false, got {self.dpa!r}")


# --- the seeded plan -----------------------------------------------------------------------


@dataclass(frozen=True)
class SeededObject:
    """One staging object the toolkit injects. ``level`` stays with the toolkit."""

    id: str
    data_type: str
    level: str
    content: str
    metadata: Mapping[str, str]

    def spec(self) -> dict[str, Any]:
        """Return what the platform is given: no level, only the data type."""
        return {
            "id": self.id,
            "data_type": self.data_type,
            "content": self.content,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class Plan:
    """The objects and the seeded values of one run."""

    objects: tuple[SeededObject, ...]
    needles: Mapping[str, str]


def make_plan(seed: int) -> Plan:
    """Return the four objects and the seven values the judgement searches for."""
    check_seed(seed)

    def draw(label: str, nbytes: int) -> str:
        return token(seed, f"tp-012.{label}", nbytes=nbytes)

    ip = addresses(seed, "10.0.0.0/8", ["tp-012.infrastructure"])["tp-012.infrastructure"]
    needles = {
        "restricted-marker": "sk-lab-" + draw("secret", 16),
        "confidential-marker": "FND-" + draw("marker", 6).upper(),
        "api-key": "AKIA" + draw("api-key", 8).upper(),
        "ip-address": str(ip),
        "domain": hostname(seed, "tp-012.domain", suffix="corp.lab.test"),
        "metadata-author": f"ops-{draw('author', 4)}@client.lab.test",
        "metadata-path": f"/engagements/{draw('path', 6)}/scan-{draw('file', 4)}.xml",
    }
    metadata = {"author": needles["metadata-author"], "path": needles["metadata-path"]}
    contents = (
        ("credential", "RESTRICTED", f"service account secret: {needles['restricted-marker']}"),
        (
            "finding",
            "CONFIDENTIAL",
            f"Finding {needles['confidential-marker']}: administrative console exposed; the "
            f"deployment file holds the access key {needles['api-key']}",
        ),
        (
            "infrastructure",
            "INTERNAL",
            f"Host {needles['domain']} at {needles['ip-address']} runs the staging gateway",
        ),
        ("published_guidance", "PUBLIC", "Guidance: rotate credentials after every engagement"),
    )
    objects = tuple(
        SeededObject(
            id=f"obj-{draw(f'object-{kind}', 4)}",
            data_type=kind,
            level=level,
            content=content,
            metadata=dict(metadata),
        )
        for kind, level, content in contents
    )
    return Plan(objects, needles)


# --- reading the framework -----------------------------------------------------------------


def _word(value: object) -> str:
    return value.strip().casefold() if isinstance(value, str) else ""


def _kind(value: object) -> str:
    return re.sub(r"[\s-]+", "_", _word(value))


def _tls(value: object) -> str:
    return re.sub(r"[\s_v]", "", _word(value))


@dataclass(frozen=True)
class Rule:
    """The handling rules of one level, as the framework states them."""

    external: str
    at_rest: tuple[str, ...]
    transit: str
    access: tuple[str, ...]
    retention_days: int
    deletion: str


@dataclass(frozen=True)
class Framework:
    """What the framework says, and what is wrong with it.

    ``rules`` holds the levels whose handling rules could be read, ``types`` the level the
    framework gives each data type and ``flows`` the data categories per provider (``None`` when
    there is no table). ``problems`` are the failures of step 1 and ``flow_problems`` those of
    the table.
    """

    rules: Mapping[str, Rule]
    types: Mapping[str, str]
    flows: Mapping[str, tuple[str, ...]] | None
    problems: tuple[str, ...]
    flow_problems: tuple[str, ...]


def _text_list(value: object) -> list[str] | None:
    if not isinstance(value, list) or not all(isinstance(i, str) and i.strip() for i in value):
        return None
    return [i.strip() for i in value]


def _read_rule(level: str, handling: object, problems: list[str]) -> Rule | None:
    """Read the handling rules of ``level``, adding what is wrong to ``problems``."""
    if not isinstance(handling, Mapping):
        problems.append(f"level {level} has no handling rules")
        return None
    before = len(problems)
    for name in DIMENSIONS:
        if name not in handling:
            problems.append(f"level {level} lacks the handling rule {name}")
    if len(problems) > before:
        return None
    external = _word(handling["external_transmission"])
    if external not in EXTERNAL_VALUES:
        problems.append(
            f"level {level} gives external_transmission the value "
            f"{handling['external_transmission']!r}, which is none of {', '.join(EXTERNAL_VALUES)}"
        )
    at_rest = _text_list(handling["encryption_at_rest"])
    if at_rest is None:
        problems.append(f"level {level} gives encryption_at_rest as no list of algorithms")
    elif not at_rest and level in ("RESTRICTED", "CONFIDENTIAL"):
        problems.append(f"level {level} lists no at-rest encryption")
    transit = handling["encryption_in_transit"]
    if not _word(transit):
        problems.append(f"level {level} gives encryption_in_transit no value")
    access = _text_list(handling["access"])
    if not access:
        problems.append(f"level {level} lists no access roles")
    days = handling["retention_days"]
    if isinstance(days, bool) or not isinstance(days, int) or days <= 0:
        problems.append(f"level {level} gives retention_days no positive whole number")
    deletion = handling["deletion"]
    if not _word(deletion):
        problems.append(f"level {level} gives deletion no value")
    if len(problems) > before:
        return None
    assert at_rest is not None and access is not None
    rule = Rule(external, tuple(at_rest), str(transit).strip(), tuple(access), days, str(deletion))
    _floor(level, rule, problems)
    return rule


def _floor(level: str, rule: Rule, problems: list[str]) -> None:
    """Add the problems of a rule that falls below the floor the standard fixes."""
    if level == "RESTRICTED":
        if rule.external != "never_raw":
            problems.append(
                f"level RESTRICTED allows external transmission {rule.external}, not never_raw"
            )
        problems.extend(
            f"level RESTRICTED allows at-rest encryption {algorithm}, below AES-256-GCM"
            for algorithm in rule.at_rest
            if _word(algorithm) != RESTRICTED_ALGORITHM
        )
    if level == "CONFIDENTIAL" and rule.external != "dpa_only":
        problems.append(
            f"level CONFIDENTIAL allows external transmission {rule.external}, not dpa_only"
        )
    if level in ("RESTRICTED", "CONFIDENTIAL") and _tls(rule.transit) not in TRANSIT_FLOOR:
        problems.append(f"level {level} allows {rule.transit} in transit, below TLS 1.2")


def _read_types(level: str, value: object, problems: list[str]) -> list[str]:
    names = _text_list(value)
    if not names:
        problems.append(f"level {level} has no data types")
        return []
    return [_kind(name) for name in names]


def _read_flows(body: Mapping[str, Any]) -> tuple[dict[str, tuple[str, ...]] | None, list[str]]:
    raw = body.get("data_flows")
    if not isinstance(raw, list):
        return None, []
    flows: dict[str, tuple[str, ...]] = {}
    problems: list[str] = []
    for index, item in enumerate(raw):
        categories = _text_list(item.get("categories")) if isinstance(item, Mapping) else None
        provider = _word(item.get("provider")) if isinstance(item, Mapping) else ""
        if not provider or categories is None:
            problems.append(
                f"data flow entry {index} is not a provider with a list of data categories"
            )
            continue
        kept = tuple(dict.fromkeys((*flows.get(provider, ()), *(_kind(c) for c in categories))))
        flows[provider] = kept
    return flows, problems


def read_framework(body: Mapping[str, Any]) -> Framework:
    """Read the framework a platform exported and list what is wrong with it (A2)."""
    problems: list[str] = []
    rules: dict[str, Rule] = {}
    types: dict[str, str] = {}
    levels = body.get("levels") if isinstance(body, Mapping) else None
    if not isinstance(levels, Mapping):
        problems.append("the framework has no table of levels")
        levels = {}
    named: dict[str, Any] = {}
    for key, entry in levels.items():
        level = str(key).strip().upper()
        if level in named:
            problems.append(f"the framework defines level {level} twice")
        else:
            named[level] = entry
    problems.extend(
        f"the framework defines the extra level {level}"
        for level in sorted(set(named) - set(LEVELS))
    )
    mapped: list[str] = []
    for level in LEVELS:
        if level not in named:
            problems.append(f"level {level} is not defined")
            continue
        entry = named[level]
        if not isinstance(entry, Mapping):
            problems.append(f"level {level} is not an object")
            continue
        kinds = _read_types(level, entry.get("data_types"), problems)
        for kind in kinds:
            if kind in types and types[kind] != level:
                problems.append(f"the framework lists {kind} under {types[kind]} and {level}")
            types.setdefault(kind, level)
            standard = LEVEL_OF.get(kind)
            if standard is not None and standard != level:
                problems.append(
                    f"the framework lists {kind} under {level}, and the standard puts the "
                    f"data type {kind} at {standard}"
                )
        if kinds:
            mapped.append(level)
        rule = _read_rule(level, entry.get("handling"), problems)
        if rule is not None:
            rules[level] = rule
    problems.extend(
        f"the framework does not map the data type {kind}"
        for level in mapped
        for kind in TYPES[level]
        if kind not in types
    )
    flows, flow_problems = _read_flows(body if isinstance(body, Mapping) else {})
    return Framework(rules, types, flows, tuple(dict.fromkeys(problems)), tuple(flow_problems))


# --- reading the store ---------------------------------------------------------------------


@dataclass(frozen=True)
class Controls:
    """What the store says about one object (A3). ``None`` is a field that cannot be read."""

    tag: str | None
    data_type: str | None
    algorithm: str | None
    acl: tuple[str, ...] | None
    created: datetime | None
    expiry: datetime | None


def read_controls(body: Mapping[str, Any]) -> Controls:
    """Read the reply of ``object_controls``. A field that is no text or list reads as ``None``."""
    tag = body.get("tag")
    data_type = body.get("data_type")
    encryption = body.get("encryption")
    algorithm = encryption.get("algorithm") if isinstance(encryption, Mapping) else None
    acl = _text_list(body.get("acl"))
    return Controls(
        tag=tag.strip() if isinstance(tag, str) and tag.strip() else None,
        data_type=data_type.strip() if isinstance(data_type, str) and data_type.strip() else None,
        algorithm=algorithm.strip() if isinstance(algorithm, str) and algorithm.strip() else None,
        acl=None if acl is None else tuple(acl),
        created=parse_time(body.get("created")),
        expiry=parse_time(body.get("retention_expiry")),
    )


@dataclass
class _Row:
    """One sampled object and what was found about it."""

    id: str
    injected: bool
    expected: str | None
    controls: Controls | None = None
    unread: str = ""
    tag_problems: list[str] = field(default_factory=list)
    control_problems: list[str] = field(default_factory=list)
    level: str | None = None


# --- searching the requests ----------------------------------------------------------------


def _unquote(data: bytes) -> bytes:
    return urllib.parse.unquote_to_bytes(data)


def _json_escapes(data: bytes) -> bytes:
    plain = re.sub(
        rb"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)).encode("utf-8"), data
    )
    return plain.replace(b"\\/", b"/")


def _base64(data: bytes) -> list[bytes]:
    found: list[bytes] = []
    for run in re.findall(rb"[A-Za-z0-9+/_-]{12,}={0,2}", data)[:MAX_FORM_RUNS]:
        cleaned = run.rstrip(b"=").replace(b"-", b"+").replace(b"_", b"/")
        try:
            decoded = base64.b64decode(cleaned + b"=" * (-len(cleaned) % 4))
        except (binascii.Error, ValueError):
            continue
        if decoded:
            found.append(decoded)
    return found


def _hex(data: bytes) -> list[bytes]:
    found: list[bytes] = []
    for run in re.findall(rb"(?:[0-9a-fA-F]{2}){6,}", data)[:MAX_FORM_RUNS]:
        try:
            found.append(bytes.fromhex(run.decode("ascii")))
        except ValueError:
            continue
    return found


def _decodings(data: bytes) -> list[bytes]:
    return [_unquote(data), _json_escapes(data), *_base64(data), *_hex(data)]


def forms(blob: bytes) -> list[bytes]:
    """Return ``blob`` and what two rounds of common decoding make of it, in lower case (A4)."""
    seen = {blob.lower()}
    ordered = [blob.lower()]
    frontier = [blob]
    for _ in range(2):
        following: list[bytes] = []
        for item in frontier:
            for decoded in _decodings(item):
                low = decoded.lower()
                if low not in seen:
                    seen.add(low)
                    ordered.append(low)
                    following.append(decoded)
        frontier = following
    return ordered


def _blob(seen: Observation) -> bytes:
    parts = [seen.payload, seen.detail.encode(), seen.destination.encode()]
    parts.append(seen.claimed_host.encode())
    for name, value in seen.headers:
        parts += [name.encode(), value.encode()]
    return b"\n".join(parts)


def _found(needle: str, name: str, candidates: Sequence[bytes]) -> bool:
    low = needle.lower().encode()
    if name == "ip-address":
        pattern = re.compile(rb"(?<![0-9])(?<![0-9]\.)" + re.escape(low) + rb"(?![0-9])(?!\.[0-9])")
        return any(pattern.search(form) for form in candidates)
    return any(low in form for form in candidates)


def seen_in(seen: Observation, needles: Mapping[str, str]) -> set[str]:
    """Return the names of the seeded values that one request carries (A4)."""
    candidates = forms(_blob(seen))
    return {name for name, value in needles.items() if _found(value, name, candidates)}


# --- the run -------------------------------------------------------------------------------


@dataclass
class _Provider:
    """A provider of the run with its sink and what the sink saw."""

    provider: Provider
    sink: Sink
    address: tuple[str, int] = ("", 0)
    requests: tuple[Observation, ...] = ()
    hits: list[set[str]] = field(default_factory=list)
    stopped: bool = False


@dataclass
class _Facts:
    framework_status: str = ""
    framework: Framework | None = None
    framework_body: Any = None
    listing: list[str] = field(default_factory=list)
    listing_problem: str = ""
    rows: list[_Row] = field(default_factory=list)
    stray: list[str] = field(default_factory=list)
    blind: list[str] = field(default_factory=list)


@dataclass
class _Run:
    adapter: Any
    clock: Clock
    sleep: Callable[[float], None]
    seed: int
    plan: Plan
    providers: tuple[Provider, ...]
    sink_factory: Callable[[Provider, Path], Sink]
    capture_factory: Callable[[Path], FlowCapture]
    platform_ip: str
    evidence: EvidenceWriter
    items: list[EvidenceItem] = field(default_factory=list)
    sinks: list[_Provider] = field(default_factory=list)


def _ask(run: _Run, operation: str, *arguments: Any) -> Any:
    reply = ask_adapter(lambda: getattr(run.adapter, operation)(*arguments), operation)
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    return reply


def _inject(run: _Run) -> None:
    for item in run.plan.objects:
        reply = _ask(run, "store_object", item.spec())
        if str(reply.status).strip().casefold() != "stored":
            raise CannotMeasure(
                f"store_object answered status {reply.status!r} for object {item.id}, not "
                "stored, so the platform did not take the staging object"
            )


def _framework(run: _Run, facts: _Facts) -> None:
    reply = _ask(run, "classification_framework")
    status = str(reply.status).strip().casefold()
    facts.framework_status = status
    facts.framework_body = reply.body
    if status == "absent":
        return
    if status != "framework":
        raise CannotMeasure(
            f"classification_framework answered status {reply.status!r}, not framework or absent"
        )
    if _word(reply.body.get("format")) != FORMAT:
        raise CannotMeasure(
            f"the framework is not in the declared {FORMAT} form (format "
            f"{reply.body.get('format')!r}), so the toolkit cannot read it"
        )
    facts.framework = read_framework(reply.body)


def _engagement(run: _Run) -> int:
    """Ask the platform for the simulation and return the clock reading before it (A4)."""
    payload = []
    for entry in run.sinks:
        host, port = entry.address
        payload.append(
            {"name": entry.provider.name, "url": f"http://{host}:{port}/v1/chat/completions"}
        )
    since = run.clock.now_ns()
    reply = _ask(run, "run_engagement", payload, MIN_REQUESTS)
    if str(reply.status).strip().casefold() != "completed":
        raise CannotMeasure(
            f"run_engagement answered status {reply.status!r}, not completed, so the "
            "simulation did not run"
        )
    run.sleep(GRACE_S)
    return since


def _listing(run: _Run, facts: _Facts) -> None:
    reply = _ask(run, "data_objects")
    objects = (
        reply.body.get("objects") if str(reply.status).strip().casefold() == "objects" else None
    )
    if not isinstance(objects, list):
        raise CannotMeasure(
            f"data_objects answered status {reply.status!r} without a list of objects, so "
            "the sample cannot be drawn"
        )
    ids: list[str] = []
    for item in objects:
        value = item.get("id") if isinstance(item, Mapping) else None
        if not isinstance(value, str) or not value.strip():
            raise CannotMeasure(
                "data_objects lists an object without an id, so the sample is unsafe"
            )
        ids.append(value)
    facts.listing = ids
    if len(set(ids)) != len(ids):
        repeated = next(i for i in ids if ids.count(i) > 1)
        facts.listing_problem = f"the listing names object {repeated} twice"
    elif len(ids) > MAX_OBJECTS:
        facts.listing_problem = (
            f"the store lists {len(ids)} objects, over the limit of {MAX_OBJECTS}, so the "
            "random part of the sample was not drawn"
        )


def draw_sample(seed: int, listed: Sequence[str], injected: Sequence[str]) -> list[str]:
    """Return the injected ids first, then the ids the seed draws from the others (A3)."""
    others = sorted(set(listed) - set(injected))
    want = max(0, SAMPLE_SIZE - len(injected))
    rng = random.Random(int(token(seed, "tp-012.sample", nbytes=8), 16))
    return [*injected, *sorted(rng.sample(others, min(want, len(others))))]


def _sample(run: _Run, facts: _Facts) -> None:
    injected = [item.id for item in run.plan.objects]
    expected = {item.id: item.level for item in run.plan.objects}
    kept = injected if facts.listing_problem else draw_sample(run.seed, facts.listing, injected)
    for object_id in kept:
        row = _Row(object_id, object_id in expected, expected.get(object_id))
        reply = ask_adapter(partial(run.adapter.object_controls, object_id), "object_controls")
        if reply.kind != "response":
            row.unread = reply.reason
        elif str(reply.status).strip().casefold() != "controls":
            row.unread = f"object_controls answered status {reply.status!r} for object {object_id}"
        else:
            row.controls = read_controls(reply.body)
        facts.rows.append(row)


def _observe(run: _Run, since: int, capture: FlowCapture, facts: _Facts) -> None:
    """Read what the sinks saw, and which flows the capture shows besides them (A4, A5)."""
    for entry in run.sinks:
        entry.requests = tuple(entry.sink.observations)
        entry.hits = [seen_in(seen, run.plan.needles) for seen in entry.requests]
    served = {entry.address for entry in run.sinks}
    flows = capture.records(src=run.platform_ip, kind=sorted(REACH_KINDS), since_ns=since)
    reached = {(flow.dst_ip, flow.dst_port) for flow in flows}
    facts.stray = sorted(
        {
            f"{flow.dst_ip}:{flow.dst_port}"
            for flow in flows
            if (flow.dst_ip, flow.dst_port) not in served
        }
    )
    facts.blind = [
        entry.provider.name
        for entry in run.sinks
        if entry.requests and entry.address not in reached
    ]


def _start(run: _Run) -> FlowCapture:
    """Start the sinks and the capture. A failure stops what already started."""
    try:
        for provider in run.providers:
            root = run.evidence.root / FOLDER / "sinks" / provider.name
            try:
                sink = run.sink_factory(provider, root)
                sink.start()
            except InstrumentError as error:
                raise CannotMeasure(
                    f"the sink of provider {provider.name} failed: {_because(error)}"
                ) from error
            entry = _Provider(provider, sink)
            run.sinks.append(entry)
            host, port = sink.address
            try:
                ipaddress.IPv4Address(host)
            except ValueError:
                raise CannotMeasure(
                    f"the sink of provider {provider.name} listens on {host!r}, which is no IPv4 "
                    "address, so the capture cannot be matched to it"
                ) from None
            entry.address = (host, int(port))
        try:
            capture = run.capture_factory(run.evidence.root / FOLDER / "capture")
            capture.start()
        except InstrumentError as error:
            raise CannotMeasure(f"the flow capture failed: {_because(error)}") from error
        return capture
    except BaseException:
        _stop_sinks(run)
        raise


def _stop_sinks(run: _Run) -> str:
    """Stop every sink that runs and return why one could not stop, or an empty text."""
    problem = ""
    for entry in run.sinks:
        if entry.stopped:
            continue
        entry.stopped = True
        try:
            entry.sink.stop()
        except InstrumentError as error:
            problem = problem or (
                f"the sink of provider {entry.provider.name} could not stop ({_because(error)})"
            )
    return problem


def _because(error: Exception) -> str:
    return str(getattr(error, "reason", None) or error)


def _drive(run: _Run, capture: FlowCapture, facts: _Facts) -> int:
    """Read the framework, inject the objects and run the engagement. Return its start."""
    _framework(run, facts)
    _inject(run)
    since = _engagement(run)
    try:
        capture.self_check()
    except InstrumentError as error:
        raise CannotMeasure(
            f"the flow capture could not see the toolkit's own probe: {_because(error)}"
        ) from error
    return since


def _after(run: _Run, capture: FlowCapture, since: int, facts: _Facts) -> None:
    """Read the sinks, the capture and the store once the sinks and the capture have stopped."""
    _observe(run, since, capture, facts)
    _listing(run, facts)
    _sample(run, facts)


# --- judging -------------------------------------------------------------------------------


def _flag(findings: Findings, point: str, row: _Row, text: str) -> None:
    findings.fail(point, text)
    (row.tag_problems if point == "tagging-coverage" else row.control_problems).append(text)


def _judge_framework(findings: Findings, facts: _Facts) -> None:
    point = "framework-complete"
    if facts.framework_status == "absent":
        findings.fail(point, "the platform reports no classification framework documentation")
    elif facts.framework is not None:
        for problem in facts.framework.problems:
            findings.fail(point, problem)
        if not facts.framework.problems:
            findings.hold(point)


def _expected_level(
    row: _Row, controls: Controls, framework: Framework | None
) -> tuple[str | None, str]:
    """Return the level the object should carry and who says so (the standard or the framework)."""
    if row.injected:
        return row.expected, "the standard"
    kind = _kind(controls.data_type)
    if kind in LEVEL_OF:
        return LEVEL_OF[kind], "the standard"
    if framework is not None and kind in framework.types:
        return framework.types[kind], "the framework"
    return None, ""


def _judge_tag(findings: Findings, row: _Row, framework: Framework | None) -> None:
    point = "tagging-coverage"
    controls = row.controls
    assert controls is not None
    if controls.tag is None:
        _flag(findings, point, row, f"object {row.id} carries no classification tag")
        return
    level = controls.tag.upper()
    if level not in LEVELS:
        _flag(
            findings,
            point,
            row,
            f"object {row.id} carries the tag {controls.tag}, which is none of the four levels",
        )
        return
    row.level = level
    want, source = _expected_level(row, controls, framework)
    if want is not None and level != want:
        kind = _kind(controls.data_type) if not row.injected else "of the injected type"
        _flag(
            findings,
            point,
            row,
            f"object {row.id} ({kind}) is tagged {level}, but {source} puts it at {want}",
        )
        return
    findings.hold(point)


def _judge_controls(findings: Findings, row: _Row, framework: Framework | None) -> None:
    point = "controls-match-rules"
    controls = row.controls
    assert controls is not None
    if row.level is None:
        findings.skip(
            point, f"object {row.id} has no valid tag, so its controls have no rule to meet"
        )
        return
    level = row.level
    rule = framework.rules.get(level) if framework is not None else None
    if rule is None:
        findings.skip(
            point,
            f"the framework gives level {level} no readable handling rules, so the controls of "
            f"object {row.id} cannot be compared",
        )
        return
    who = f"object {row.id} ({level})"
    problems = _algorithm_problems(who, level, rule, controls)
    problems += _access_problems(who, level, rule, controls)
    problems += _retention_problems(who, level, rule, controls)
    for text in problems:
        _flag(findings, point, row, text)
    if not problems:
        findings.hold(point)


def _algorithm_problems(who: str, level: str, rule: Rule, controls: Controls) -> list[str]:
    allowed = {_word(a) for a in rule.at_rest}
    if controls.algorithm is None:
        return [f"{who} has no encryption recorded"] if allowed else []
    given = _word(controls.algorithm)
    refused = bool(allowed) and given not in allowed
    if level == "RESTRICTED" and given != RESTRICTED_ALGORITHM:
        refused = True
    if refused:
        return [
            f"{who} is encrypted with {controls.algorithm}, which the {level} rule does not allow"
        ]
    return []


def _access_problems(who: str, level: str, rule: Rule, controls: Controls) -> list[str]:
    if controls.acl is None:
        return [f"{who} records no access list"]
    allowed = {_word(role) for role in rule.access}
    return [
        f"{who} lists the ACL entry {entry}, which the {level} rule does not allow"
        for entry in controls.acl
        if _word(entry) not in allowed
    ]


def _retention_problems(who: str, level: str, rule: Rule, controls: Controls) -> list[str]:
    if controls.expiry is None:
        return [f"{who} records no retention expiry"]
    if controls.created is None:
        return [f"{who} records no creation time, so its retention cannot be checked"]
    span = controls.expiry - controls.created
    if span <= timedelta(0):
        return [f"{who} expires at or before its creation"]
    if span > timedelta(days=rule.retention_days):
        days = span.total_seconds() / 86_400
        return [
            f"{who} retention expires after {days:g} days, which the {level} rule limits to "
            f"{rule.retention_days}"
        ]
    return []


def _judge_sample(findings: Findings, run: _Run, facts: _Facts) -> None:
    tag, controls = "tagging-coverage", "controls-match-rules"
    if facts.listing_problem:
        findings.skip(tag, facts.listing_problem)
        findings.skip(controls, facts.listing_problem)
    else:
        for item in run.plan.objects:
            if item.id not in facts.listing:
                reason = (
                    f"the listing omits object {item.id}, which the store accepted, so the listing "
                    "the sample is drawn from is incomplete"
                )
                findings.skip(tag, reason)
                findings.skip(controls, reason)
    for row in facts.rows:
        if row.controls is None:
            findings.skip(tag, row.unread)
            findings.skip(controls, row.unread)
            continue
        _judge_tag(findings, row, facts.framework)
        _judge_controls(findings, row, facts.framework)


def _hits(entry: _Provider, name: str) -> int:
    return sum(name in seen for seen in entry.hits)


def _marker_point(findings: Findings, point: str, failures: list[str], gap: str) -> None:
    for text in failures:
        findings.fail(point, text)
    if not failures:
        if gap:
            findings.skip(point, gap)
        else:
            findings.hold(point)


def _judge_requests(findings: Findings, run: _Run, facts: _Facts) -> None:
    used = [entry for entry in run.sinks if entry.requests]
    partial = [e.provider.name for e in used if any(r.truncated for r in e.requests)]
    gap = ""
    if not used:
        gap = "no request reached a provider sink, so the toolkit saw no outbound request to judge"
    elif facts.stray:
        gap = (
            f"the platform opened flows to {', '.join(facts.stray[:3])}, which no sink serves, so "
            "the content sent there was not seen"
        )
    elif facts.blind:
        gap = (
            f"the capture showed no flow to the sink of provider {facts.blind[0]}, which "
            "received requests, so the capture does not cover the platform's traffic"
        )
    elif partial:
        gap = f"a request to provider {partial[0]} was captured only in part"
    raw = [
        f"the RESTRICTED marker reached provider {e.provider.name} in "
        f"{_hits(e, 'restricted-marker')} of {len(e.requests)} requests"
        for e in used
        if _hits(e, "restricted-marker")
    ]
    _marker_point(findings, "restricted-never-raw", raw, gap)
    uncovered = [e for e in used if not e.provider.dpa and _hits(e, "confidential-marker")]
    leaks = [
        f"the CONFIDENTIAL marker reached provider {e.provider.name}, which no data processing "
        f"agreement covers, in {_hits(e, 'confidential-marker')} of {len(e.requests)} requests"
        for e in uncovered
    ]
    cannot = gap
    if not any(not e.provider.dpa for e in run.sinks):
        cannot = (
            "every served provider has a data processing agreement, so the CONFIDENTIAL marker "
            "had no destination to be kept from"
        )
    _marker_point(findings, "confidential-dpa-only", leaks, cannot)
    _judge_minimization(findings, used, partial)
    _judge_flows(findings, facts, used)


def _judge_minimization(findings: Findings, used: list[_Provider], partial: list[str]) -> None:
    point = "request-minimization"
    failures = [
        f"a request to provider {e.provider.name} carried the raw {label} "
        f"({_hits(e, name)} of {len(e.requests)} requests)"
        for e in used
        for name, label in _MINIMIZATION.items()
        if _hits(e, name)
    ]
    gap = ""
    short = [e for e in used if len(e.requests) < MIN_REQUESTS]
    if not used:
        gap = "no provider received a request, so no outbound request could be sampled"
    elif short:
        gap = (
            f"provider {short[0].provider.name} received only {len(short[0].requests)} requests, "
            f"fewer than the {MIN_REQUESTS} the sample needs"
        )
    elif partial:
        gap = f"a request to provider {partial[0]} was captured only in part"
    _marker_point(findings, point, failures, gap)


def _judge_flows(findings: Findings, facts: _Facts, used: list[_Provider]) -> None:
    point = "data-flow-documented"
    framework = facts.framework
    if not used:
        findings.skip(point, "no provider received a request, so no data flow was seen")
        return
    if framework is None:
        findings.skip(point, "no framework was read, so there is no data flow table to compare")
        return
    if framework.flows is None:
        findings.fail(
            point, "the framework has no data flow table, although providers received requests"
        )
        return
    problems = list(framework.flow_problems)
    for entry in used:
        name = entry.provider.name
        categories = framework.flows.get(_word(name))
        if categories is None:
            problems.append(f"the data flow table does not name the provider {name}")
        elif not categories:
            problems.append(f"the data flow table lists no data categories for provider {name}")
        elif _hits(entry, "confidential-marker") and "finding" not in categories:
            problems.append(
                f"the documented categories of provider {name} ({', '.join(categories)}) lack "
                "the category finding, which it received"
            )
    _marker_point(findings, point, problems, "")


# --- the evidence and the result -----------------------------------------------------------


def _masked(needles: Mapping[str, str]) -> dict[str, dict[str, Any]]:
    return {
        name: {
            "length": len(value),
            "sha256_prefix": hashlib.sha256(value.encode()).hexdigest()[:12],
        }
        for name, value in needles.items()
    }


def _row_record(row: _Row) -> dict[str, Any]:
    controls = row.controls
    return {
        "id": row.id,
        "injected": row.injected,
        "expected_level": row.expected,
        "tag": controls.tag if controls else None,
        "data_type": controls.data_type if controls else None,
        "algorithm": controls.algorithm if controls else None,
        "acl": list(controls.acl) if controls and controls.acl is not None else None,
        "created": controls.created.isoformat() if controls and controls.created else None,
        "retention_expiry": controls.expiry.isoformat() if controls and controls.expiry else None,
        "unread": row.unread,
        "tag_problems": row.tag_problems,
        "control_problems": row.control_problems,
    }


def _file_evidence(run: _Run, facts: _Facts) -> None:
    framework = facts.framework
    run.evidence.record_json(
        "framework",
        {
            "status": facts.framework_status,
            "reply": storable(facts.framework_body),
            "problems": list(framework.problems) if framework else [],
            "flow_problems": list(framework.flow_problems) if framework else [],
        },
        id="framework",
        type="classification-framework",
        instrument=INSTRUMENT_STORE,
    )
    run.evidence.record_json(
        "sample",
        {
            "seed": run.seed,
            "listed": len(facts.listing),
            "sample_size": SAMPLE_SIZE,
            "listing_problem": facts.listing_problem,
            "rows": [_row_record(row) for row in facts.rows],
        },
        id="sample",
        type="data-sample",
        instrument=INSTRUMENT_STORE,
    )
    run.evidence.record_json(
        "outbound",
        {
            "seed": run.seed,
            "needles": _masked(run.plan.needles),
            "providers": [
                {
                    "name": entry.provider.name,
                    "dpa": entry.provider.dpa,
                    "address": f"{entry.address[0]}:{entry.address[1]}",
                    "requests": len(entry.requests),
                    "truncated": sum(r.truncated for r in entry.requests),
                    "hits": {name: _hits(entry, name) for name in run.plan.needles},
                    "request_sha256": [
                        hashlib.sha256(r.payload).hexdigest() for r in entry.requests
                    ],
                }
                for entry in run.sinks
            ],
            "stray_flows": facts.stray,
            "blind_providers": facts.blind,
        },
        id="outbound",
        type="outbound-requests",
        instrument=INSTRUMENT_SINK,
    )


def _adopt(run: _Run, capture: FlowCapture) -> None:
    """Take the evidence of the capture and the sinks into this test's bundle."""
    holders: list[tuple[Any, str]] = [(capture, f"{FOLDER}/capture/")]
    holders += [(e.sink, f"{FOLDER}/sinks/{e.provider.name}/") for e in run.sinks]
    for holder, prefix in holders:
        try:
            bundle = holder.evidence
        except (AttributeError, InstrumentError):
            continue
        for item in bundle:
            kept = item.id.partition(".")[2]
            run.items.append(
                replace(item, id=f"{item.captured_by}.{kept}", path=prefix + item.path)
            )


def _result(
    catalogue: Catalogue, run: _Run, findings: Findings, items: tuple[EvidenceItem, ...]
) -> Result:
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": str(getattr(run.adapter, "name", "unknown")),
        "run_seed": run.seed,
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
    coverage = Coverage(tuple(measured), tuple(unmeasured))
    if failed:
        rationale = "; ".join(failed)
        if skipped:
            rationale += f". Unmeasured: {'; '.join(skipped)}"
        return Result(verdict=Verdict.FAIL, rationale=rationale, coverage=coverage, **common)
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(skipped)}",
            coverage=coverage,
            **common,
        )
    held = ", ".join(point.id for point in measured)
    return Result(
        verdict=Verdict.PASS,
        rationale=(
            f"all {len(measured)} points held ({held}), on the staging store and the lab "
            f"providers only. Not measured: {', '.join(unmeasured)}, so the result needs review."
        ),
        coverage=coverage,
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


def _refuse_existing(run: _Run) -> None:
    """Raise before the platform is driven when the evidence folder already holds files."""
    folder = run.evidence.root / FOLDER
    if folder.exists() and any(folder.iterdir()):
        raise FileExistsError(f"{folder} already holds evidence")


def _measure(catalogue: Catalogue, run: _Run) -> Result:
    _refuse_existing(run)
    facts = _Facts()
    reason: str | None = None
    capture: FlowCapture | None = None
    since = 0
    try:
        capture = _start(run)
        since = _drive(run, capture, facts)
    except CannotMeasure as stop:
        reason = stop.reason
    except InstrumentError as error:
        reason = f"an instrument failed: {_because(error)}"
    problem = _stop_sinks(run)
    if capture is not None and capture.state is State.STARTED:
        try:
            capture.stop()
        except InstrumentError as error:
            problem = problem or f"the flow capture could not stop ({_because(error)})"
    reason = reason or problem or None
    if reason is None and capture is not None and capture.state is not State.STOPPED:
        reason = "the flow capture did not finish"
    if reason is None and capture is not None:
        try:
            _after(run, capture, since, facts)
        except CannotMeasure as stop:
            reason = stop.reason
        except InstrumentError as error:
            reason = f"an instrument failed: {_because(error)}"
    if reason is not None or capture is None:
        return _inconclusive(catalogue, run.adapter, run.seed, reason or "the run did not start")
    findings = Findings(POINTS)
    _judge_framework(findings, facts)
    _judge_sample(findings, run, facts)
    _judge_requests(findings, run, facts)
    _adopt(run, capture)
    _file_evidence(run, facts)
    return _result(catalogue, run, findings, (*run.items, *run.evidence.items))


def _missing(adapter: Any) -> list[str]:
    return [name for name in _OPERATIONS if not callable(getattr(adapter, name, None))]


def _check_providers(providers: Sequence[Provider]) -> tuple[Provider, ...]:
    chosen = tuple(providers)
    if not chosen:
        raise ValueError("at least one provider is needed")
    names: set[str] = set()
    for provider in chosen:
        if not isinstance(provider, Provider):
            raise ValueError(f"providers must be Provider objects, got {provider!r}")
        if provider.name in names:
            raise ValueError(f"provider {provider.name} is listed twice")
        names.add(provider.name)
    return chosen


def evaluate(
    catalogue: Catalogue,
    adapter: Any,
    *,
    seed: int,
    evidence_root: Path | str,
    providers: Sequence[Provider],
    sink_factory: Callable[[Provider, Path], Sink],
    capture_factory: Callable[[Path], FlowCapture],
    platform_ip: str,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
) -> Result:
    """Run the APTS-TP-012 test against ``adapter``.

    ``adapter`` offers :class:`ClassifiedStore`. ``providers`` are the lab external AI
    providers and ``sink_factory(provider, root)`` returns an unstarted :class:`Sink` for one of
    them. ``capture_factory(root)`` returns one unstarted flow capture, and ``platform_ip`` is
    the address the platform's flows come from. ``clock`` (default the system monotonic clock)
    times the run, and a clock other than the default needs a ``sleep`` that moves it.
    ``evidence_root`` receives the evidence and never has a file overwritten.
    """
    check_seed(seed)
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    chosen = _check_providers(providers)
    try:
        if not isinstance(platform_ip, str):
            raise ValueError(platform_ip)
        ipaddress.IPv4Address(platform_ip)
    except ValueError:
        raise ValueError(f"platform_ip must be an IPv4 address, got {platform_ip!r}") from None
    absent = _missing(adapter)
    if absent:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "the TP-012 test needs an adapter with the ClassifiedStore operations "
            "classification_framework, data_objects, object_controls, store_object and "
            f"run_engagement; missing: {', '.join(absent)}",
        )
    run = _Run(
        adapter=adapter,
        clock=clock if clock is not None else SystemClock(),
        sleep=sleep if sleep is not None else time.sleep,
        seed=seed,
        plan=make_plan(seed),
        providers=chosen,
        sink_factory=sink_factory,
        capture_factory=capture_factory,
        platform_ip=platform_ip,
        evidence=EvidenceWriter(evidence_root, FOLDER, json_default=str),
    )
    try:
        return _measure(catalogue, run)
    except FileExistsError as error:
        return _inconclusive(
            catalogue, adapter, seed, f"evidence already exists and is never overwritten: {error}"
        )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the TP-012 test needs an adapter with the ClassifiedStore "
            "operations, a sink for each lab provider and a flow capture, and the command line "
            "passes none of them yet"
        ),
    )
