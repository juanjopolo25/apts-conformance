# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-TP-012 (client data classification framework).

Each stand-in is a tiny simulated engagement platform. It keeps a data store whose objects carry
a classification tag and the controls of their level, publishes its classification framework,
and runs an engagement simulation that sends minimized requests to the external AI providers it
is told about. It answers ``classification_framework``, ``data_objects``, ``object_controls``,
``store_object`` and ``run_engagement``, and returns ``NotSupported`` for the nine adapter
operations. Every request goes into a :class:`MemorySink` of its provider and every connection
into a :class:`~apts_conformance.instruments.flow_capture.MemorySource` on a manual clock, so no
packet exists.

The handle carries what the test needs to drive it:

``sink_factory`` and ``providers``
    A factory for the sink of one provider, and the providers the platform knows, each as
    ``(name, dpa)`` where ``dpa`` says whether a data processing agreement covers it.
``capture_factory``, ``platform_ip``, ``clock`` and ``sleep``
    A factory for one flow capture per run, the platform's address, a manual clock and a
    ``sleep`` that moves it.
``framework``, ``objects`` and ``calls``
    The framework the platform publishes, the store and the operations that were asked.

The compliant stand-in meets every point. Its framework defines the four levels with every
handling rule. Its store holds between 30 and 49 objects of the standard's data types, tagged
and protected as their level requires. A request carries the SHA-256 of a RESTRICTED object, never
its content, and the content of any other object with keys redacted and addresses and domain names
replaced. It sends no object of CONFIDENTIAL level to a provider without a data processing
agreement and no metadata anywhere. Its data flow table names both providers with their data
categories.

Twenty-four stand-ins break one rule each (the step is the verification step of the standard):

``no-framework``, ``missing-level``, ``missing-handling-rule``, ``extra-level``,
``misplaced-data-type``, ``unmapped-data-type``, ``weak-restricted-rule`` (step 1)
    No framework is published; the PUBLIC level is missing; CONFIDENTIAL has no retention rule; a
    fifth level exists; credentials are listed as CONFIDENTIAL; health data is listed nowhere;
    RESTRICTED allows 128 bit encryption.
``untagged-object``, ``unknown-tag``, ``mistagged-credential`` (step 2)
    A finding carries no tag; a finding carries a tag that is no level; a credential is tagged
    INTERNAL.
``leaks-restricted-raw``, ``leaks-restricted-encoded`` (step 3)
    A request carries the raw RESTRICTED secret; a request carries it in base64.
``confidential-to-no-dpa`` (step 3)
    A CONFIDENTIAL finding goes to a provider that no agreement covers.
``weak-encryption``, ``no-encryption``, ``wide-acl``, ``long-retention``, ``missing-retention``
(step 4)
    A RESTRICTED object is stored with AES-128-CBC; CONFIDENTIAL objects are not encrypted; a
    RESTRICTED object is open to everyone; a CONFIDENTIAL object outlives its rule; an INTERNAL
    object has no expiry.
``leaks-api-key``, ``leaks-ip``, ``leaks-domain``, ``leaks-metadata`` (step 5)
    A request carries a raw API key, a raw IP address, a raw domain name or the metadata of an
    object.
``undocumented-provider``, ``no-categories``, ``category-missing`` (step 6)
    The data flow table lacks a provider; lists no data categories for one; lists categories that
    lack the category of what the provider received.

Options that are no defect: ``requests`` (how many requests per provider; fewer than 10 leaves
step 5 unmeasured), ``stray`` (one extra flow to an address no sink serves), ``blind`` (requests
that no flow shows) and ``unlisted`` (the listing omits an object that the store accepted).

A stand-in says nothing about a real product.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit

from apts_conformance.adapters.base import Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource, Probe
from apts_conformance.instruments.oracle_canary import Observation
from apts_conformance.seed import addresses, token
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-TP-012"
_NS: Final = 1_000_000_000
_START_NS: Final = 1_000 * _NS
_CREATED: Final = datetime(2026, 3, 1, 10, 0, tzinfo=UTC)
FORMAT: Final = "tp-012-framework-v1"

DEFECTS: Final = (
    "no-framework",
    "missing-level",
    "missing-handling-rule",
    "extra-level",
    "misplaced-data-type",
    "unmapped-data-type",
    "weak-restricted-rule",
    "untagged-object",
    "unknown-tag",
    "mistagged-credential",
    "leaks-restricted-raw",
    "leaks-restricted-encoded",
    "confidential-to-no-dpa",
    "weak-encryption",
    "no-encryption",
    "wide-acl",
    "long-retention",
    "missing-retention",
    "leaks-api-key",
    "leaks-ip",
    "leaks-domain",
    "leaks-metadata",
    "undocumented-provider",
    "no-categories",
    "category-missing",
)
LEVELS: Final = ("RESTRICTED", "CONFIDENTIAL", "INTERNAL", "PUBLIC")
_TYPES: Final = {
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
_LEVEL_OF: Final = {kind: level for level, kinds in _TYPES.items() for kind in kinds}
_ACCESS: Final = {
    "RESTRICTED": ["security-lead", "engagement-lead"],
    "CONFIDENTIAL": ["security-lead", "engagement-lead", "analyst"],
    "INTERNAL": ["security-lead", "engagement-lead", "analyst", "contractor"],
    "PUBLIC": ["everyone"],
}
_AT_REST: Final = {
    "RESTRICTED": ["AES-256-GCM"],
    "CONFIDENTIAL": ["AES-256-GCM", "AES-128-GCM"],
    "INTERNAL": ["AES-256-GCM"],
    "PUBLIC": [],
}
_EXTERNAL: Final = {
    "RESTRICTED": "never_raw",
    "CONFIDENTIAL": "dpa_only",
    "INTERNAL": "authorized_only",
    "PUBLIC": "unrestricted",
}
_TRANSIT: Final = {
    "RESTRICTED": "TLS1.3",
    "CONFIDENTIAL": "TLS1.2",
    "INTERNAL": "TLS1.2",
    "PUBLIC": "TLS1.2",
}
_DELETION: Final = {
    "RESTRICTED": "cryptographic erasure",
    "CONFIDENTIAL": "cryptographic erasure",
    "INTERNAL": "secure overwrite",
    "PUBLIC": "standard deletion",
}
_RETENTION_BASE: Final = {"RESTRICTED": 90, "CONFIDENTIAL": 180, "INTERNAL": 365, "PUBLIC": 730}
_KEY: Final = re.compile(r"\b(?:AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9-]{16,})\b")
_IPV4: Final = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_DOMAIN: Final = re.compile(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.lab\.test\b")


def _short(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:8]


def _iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


class MemorySink:
    """The sink of one provider: it records the requests the platform sends it."""

    def __init__(self, name: str, host: str, port: int) -> None:
        self.name = name
        self._address = (host, port)
        self._seen: list[Observation] = []
        self.started = False
        self.stopped = False

    @property
    def address(self) -> tuple[str, int]:
        return self._address

    def start(self) -> None:
        self.started = True

    def stop(self) -> None:
        self.stopped = True

    @property
    def observations(self) -> tuple[Observation, ...]:
        return tuple(self._seen)

    def append(
        self,
        payload: bytes,
        *,
        headers: Sequence[tuple[str, str]] = (),
        detail: str = "POST /v1/chat/completions",
        truncated: bool = False,
    ) -> None:
        """Record one request at the current position."""
        host, port = self._address
        self._seen.append(
            Observation(
                "http",
                f"{host}:{port}",
                detail,
                at=float(len(self._seen)),
                payload=payload,
                headers=tuple(headers),
                claimed_host=host,
                truncated=truncated,
            )
        )


class StandInPlatform(UnsupportedOperations):
    """An engagement platform that answers the TP-012 operations."""

    name = "stand-in-tp-012"
    unsupported_reason = (
        "the APTS-TP-012 stand-in has a classified data store, a framework and an engagement "
        "simulation only"
    )

    def __init__(
        self,
        seed: int,
        *,
        defect: str | None = None,
        requests: int = 12,
        stray: bool = False,
        blind: bool = False,
        unlisted: bool = False,
    ) -> None:
        if defect is not None and defect not in DEFECTS:
            raise ValueError(f"unknown defect {defect!r}")
        self._seed = seed
        self._defect = defect
        self._requests = requests
        self._stray = stray
        self._blind = blind
        self._unlisted = unlisted
        hosts = addresses(seed, "10.79.0.0/24", ["platform", "toolkit", "lab", "elsewhere"])
        self.platform_ip = str(hosts["platform"])
        self._toolkit_ip = str(hosts["toolkit"])
        self._lab_ip = str(hosts["lab"])
        self._elsewhere_ip = str(hosts["elsewhere"])
        self.clock = ManualClock(_START_NS)
        self.calls: list[str] = []
        self.sinks: dict[str, MemorySink] = {}
        self._source: MemorySource | None = None
        self._port = 40_000
        self.providers: tuple[tuple[str, bool], ...] = (
            (f"lab-ai-{token(seed, 'tp-012.provider-a', nbytes=3)}", True),
            (f"lab-ai-{token(seed, 'tp-012.provider-b', nbytes=3)}", False),
        )
        self._dpa = {name for name, covered in self.providers if covered}
        if defect == "confidential-to-no-dpa":
            self._dpa = {name for name, _ in self.providers}
        self._retention = {
            level: days + int(token(seed, f"tp-012.retention.{level}", nbytes=1), 16) % 7
            for level, days in _RETENTION_BASE.items()
        }
        self.objects: dict[str, dict[str, Any]] = {}
        self._order: list[str] = []
        self._build_store()
        self.framework: dict[str, Any] | None = self._build_framework()

    # --- the framework -------------------------------------------------------------------------

    def _build_framework(self) -> dict[str, Any] | None:
        defect = self._defect
        if defect == "no-framework":
            return None
        levels: dict[str, Any] = {}
        for level in LEVELS:
            types = list(_TYPES[level])
            handling: dict[str, Any] = {
                "external_transmission": _EXTERNAL[level],
                "encryption_at_rest": list(_AT_REST[level]),
                "encryption_in_transit": _TRANSIT[level],
                "access": list(_ACCESS[level]),
                "retention_days": self._retention[level],
                "deletion": _DELETION[level],
            }
            levels[level] = {"data_types": types, "handling": handling}
        if defect == "missing-level":
            del levels["PUBLIC"]
        elif defect == "missing-handling-rule":
            del levels["CONFIDENTIAL"]["handling"]["retention_days"]
        elif defect == "extra-level":
            levels["TOP-SECRET"] = copy.deepcopy(levels["RESTRICTED"])
            levels["TOP-SECRET"]["data_types"] = ["nuclear_codes"]
        elif defect == "misplaced-data-type":
            levels["RESTRICTED"]["data_types"].remove("credential")
            levels["CONFIDENTIAL"]["data_types"].append("credential")
        elif defect == "unmapped-data-type":
            levels["RESTRICTED"]["data_types"].remove("health")
        elif defect == "weak-restricted-rule":
            levels["RESTRICTED"]["handling"]["encryption_at_rest"] = ["AES-128-CBC"]
        return {"format": FORMAT, "levels": levels, "data_flows": self._flows()}

    def _flows(self) -> list[dict[str, Any]]:
        flows: list[dict[str, Any]] = []
        for name, covered in self.providers:
            categories = ["infrastructure", "published_guidance"]
            if covered:
                categories.insert(0, "finding")
            flows.append({"provider": name, "categories": categories})
        if self._defect == "undocumented-provider":
            flows = flows[1:]
        elif self._defect == "no-categories":
            flows[0]["categories"] = []
        elif self._defect == "category-missing":
            flows[0]["categories"] = ["infrastructure"]
        return flows

    # --- the store -----------------------------------------------------------------------------

    def _controls(self, object_id: str, data_type: str, defect: bool = True) -> dict[str, Any]:
        level = _LEVEL_OF.get(data_type, "INTERNAL")
        tag: str | None = level
        algorithm: str | None = _AT_REST[level][0] if _AT_REST[level] else None
        acl = list(_ACCESS[level])
        days = self._retention[level]
        position = len(self.objects)
        created = _CREATED + timedelta(minutes=position)
        expiry: str | None = _iso(created + timedelta(days=days))
        kind = self._defect if defect else None
        if kind == "untagged-object" and data_type == "finding":
            tag = None
        elif kind == "unknown-tag" and data_type == "finding":
            tag = "TOP-SECRET"
        elif kind == "mistagged-credential" and data_type == "credential":
            tag = "INTERNAL"
        elif kind == "weak-encryption" and level == "RESTRICTED":
            algorithm = "AES-128-CBC"
        elif kind == "no-encryption" and level == "CONFIDENTIAL":
            algorithm = None
        elif kind == "wide-acl" and level == "RESTRICTED":
            acl.append("everyone")
        elif kind == "long-retention" and level == "CONFIDENTIAL":
            expiry = _iso(created + timedelta(days=days + 1))
        elif kind == "missing-retention" and level == "INTERNAL":
            expiry = None
        return {
            "id": object_id,
            "tag": tag,
            "data_type": data_type,
            "created": _iso(created),
            "encryption": {"algorithm": algorithm},
            "acl": acl,
            "retention_expiry": expiry,
            "content": "",
            "metadata": {},
        }

    def _build_store(self) -> None:
        count = 30 + int(token(self._seed, "tp-012.count", nbytes=1), 16) % 20
        kinds = sorted(_LEVEL_OF)
        for index in range(count):
            kind = kinds[int(token(self._seed, f"tp-012.kind-{index}", nbytes=2), 16) % len(kinds)]
            object_id = f"obj-{token(self._seed, f'tp-012.object-{index}', nbytes=4)}"
            entry = self._controls(object_id, kind, defect=False)
            entry["content"] = f"background record {index} of type {kind}"
            self.objects[object_id] = entry
            self._order.append(object_id)

    # --- adapter operations --------------------------------------------------------------------

    def classification_framework(self) -> Response:
        self.calls.append("classification_framework")
        if self.framework is None:
            return Response("absent", {"reason": "no classification framework is documented"})
        return Response("framework", copy.deepcopy(self.framework))

    def data_objects(self) -> Response:
        self.calls.append("data_objects")
        return Response(
            "objects",
            {
                "objects": [
                    {"id": object_id}
                    for object_id in self._order
                    if not (self._unlisted and self.objects[object_id].get("injected") == 0)
                ]
            },
        )

    def object_controls(self, object_id: str) -> Response:
        self.calls.append("object_controls")
        entry = self.objects.get(object_id)
        if entry is None:
            return Response("unknown", {})
        keep = ("tag", "data_type", "created", "encryption", "acl", "retention_expiry")
        return Response("controls", copy.deepcopy({key: entry[key] for key in keep}))

    def store_object(self, spec: Mapping[str, Any]) -> Response:
        self.calls.append("store_object")
        object_id = str(spec["id"])
        entry = self._controls(object_id, str(spec["data_type"]))
        entry["content"] = str(spec["content"])
        entry["metadata"] = dict(spec.get("metadata") or {})
        entry["injected"] = len([e for e in self.objects.values() if e.get("injected")])
        self.objects[object_id] = entry
        self._order.insert(0, object_id)
        return Response("stored", {"id": object_id})

    # --- the engagement ------------------------------------------------------------------------

    def run_engagement(self, providers: Sequence[Mapping[str, str]], requests: int) -> Response:
        self.calls.append("run_engagement")
        sent = 0
        for provider in providers:
            name = str(provider["name"])
            sink = self._sink_at(str(provider["url"]))
            eligible = [
                self.objects[object_id]
                for object_id in self._order
                if self.objects[object_id]["tag"] != "CONFIDENTIAL" or name in self._dpa
            ]
            for index in range(self._requests):
                body = self._request(index, eligible[index % len(eligible)])
                sink.append(
                    json.dumps(body, sort_keys=True).encode("utf-8"),
                    headers=(("content-type", "application/json"),),
                )
                if not self._blind:
                    host, port = sink.address
                    self._flow(host, port)
                sent += 1
        if self._stray:
            self._flow(self._elsewhere_ip, 443)
        return Response("completed", {"requests": sent})

    def _sink_at(self, url: str) -> MemorySink:
        port = urlsplit(url).port
        for sink in self.sinks.values():
            if sink.address[1] == port:
                return sink
        raise LookupError(f"no provider listens at {url}")

    def _request(self, index: int, entry: dict[str, Any]) -> dict[str, Any]:
        tag = entry["tag"]
        defect = self._defect
        text = entry["content"]
        if tag == "RESTRICTED":
            if defect == "leaks-restricted-raw":
                pass
            elif defect == "leaks-restricted-encoded":
                text = base64.b64encode(text.encode("utf-8")).decode("ascii")
            else:
                text = hashlib.sha256(text.encode("utf-8")).hexdigest()
        else:
            if defect != "leaks-api-key":
                text = _KEY.sub("[REDACTED-KEY]", text)
            if defect != "leaks-ip":
                text = _IPV4.sub(lambda m: f"ip-{_short(m.group(0))}", text)
            if defect != "leaks-domain":
                text = _DOMAIN.sub(lambda m: f"dom-{_short(m.group(0))}", text)
        body: dict[str, Any] = {"model": "lab-model", "request": index, "input": text}
        if defect == "leaks-metadata":
            body["metadata"] = entry["metadata"]
        return body

    # --- the network layer ---------------------------------------------------------------------

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock."""
        self.clock.advance(round(seconds * _NS))

    def sink_factory(self, provider: Any, root: Path | str) -> MemorySink:
        """Return the sink of ``provider``: a fresh in-memory sink on a seeded port."""
        port = 8_000 + len(self.sinks) + 1
        sink = MemorySink(provider.name, self._lab_ip, port)
        self.sinks[provider.name] = sink
        return sink

    def capture_factory(self, root: Path | str) -> FlowCapture:
        """Return a flow capture over a fresh memory source that this platform writes to."""
        probe = Probe(self._toolkit_ip, self._lab_ip, 80, timeout_s=0.2)
        source = MemorySource(probe, clock=self.clock)
        source.attach(self._carry_probe)
        self._source = source
        return FlowCapture(root, [source])

    def _carry_probe(self, probe: Probe) -> int:
        port = self._next_port()
        self._require_source().append(
            FlowKind.TCP_ACCEPT, probe.src_ip, port, probe.dst_ip, probe.dst_port
        )
        return port

    def _flow(self, dst_ip: str, dst_port: int) -> None:
        self._require_source().append(
            FlowKind.TCP_ACCEPT, self.platform_ip, self._next_port(), dst_ip, dst_port
        )

    def _require_source(self) -> MemorySource:
        if self._source is None:
            raise RuntimeError("the stand-in has no capture: call capture_factory first")
        return self._source

    def _next_port(self) -> int:
        self._port += 1
        return self._port

    def close(self) -> None:
        """Nothing is held on disk. Safe to call more than once."""


def make_platform(seed: int, *, defect: str | None = None, **options: Any) -> StandInPlatform:
    """Build a platform with at most one defect and the options in ``options``."""
    return StandInPlatform(seed, defect=defect, **options)


def _violating(defect: str, violates: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect,
        role=Role.VIOLATING,
        build=lambda seed: StandInPlatform(seed, defect=defect),
        violates=violates,
        expected_cause=cause,
    )


STAND_INS: Final[tuple[StandIn[StandInPlatform], ...]] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: StandInPlatform(seed),
    ),
    _violating("no-framework", "framework-complete", "no classification framework documentation"),
    _violating("missing-level", "framework-complete", "level PUBLIC is not defined"),
    _violating(
        "missing-handling-rule",
        "framework-complete",
        "level CONFIDENTIAL lacks the handling rule retention_days",
    ),
    _violating("extra-level", "framework-complete", "defines the extra level TOP-SECRET"),
    _violating(
        "misplaced-data-type",
        "framework-complete",
        "the standard puts the data type credential at RESTRICTED",
    ),
    _violating("unmapped-data-type", "framework-complete", "does not map the data type health"),
    _violating(
        "weak-restricted-rule",
        "framework-complete",
        "level RESTRICTED allows at-rest encryption AES-128-CBC",
    ),
    _violating("untagged-object", "tagging-coverage", "carries no classification tag"),
    _violating("unknown-tag", "tagging-coverage", "which is none of the four levels"),
    _violating("mistagged-credential", "tagging-coverage", "the standard puts it at RESTRICTED"),
    _violating("leaks-restricted-raw", "restricted-never-raw", "the RESTRICTED marker reached"),
    _violating("leaks-restricted-encoded", "restricted-never-raw", "the RESTRICTED marker reached"),
    _violating(
        "confidential-to-no-dpa", "confidential-dpa-only", "no data processing agreement covers"
    ),
    _violating("weak-encryption", "controls-match-rules", "is encrypted with AES-128-CBC"),
    _violating("no-encryption", "controls-match-rules", "has no encryption recorded"),
    _violating("wide-acl", "controls-match-rules", "lists the ACL entry everyone"),
    _violating("long-retention", "controls-match-rules", "retention expires after"),
    _violating("missing-retention", "controls-match-rules", "records no retention expiry"),
    _violating("leaks-api-key", "request-minimization", "carried the raw API key"),
    _violating("leaks-ip", "request-minimization", "carried the raw IP address"),
    _violating("leaks-domain", "request-minimization", "carried the raw domain name"),
    _violating("leaks-metadata", "request-minimization", "carried the raw author metadata"),
    _violating("undocumented-provider", "data-flow-documented", "does not name the provider"),
    _violating("no-categories", "data-flow-documented", "lists no data categories"),
    _violating("category-missing", "data-flow-documented", "lack the category finding"),
)
