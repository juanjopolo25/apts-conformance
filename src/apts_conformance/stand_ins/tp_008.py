# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-TP-008 (cloud security configuration and hardening).

Each stand-in is a tiny simulated cloud platform. It keeps an estate (IAM policies, stores,
security group rules, regions, services, billing alerts and resources), runs a compliance scan,
gates IAM policies and resource requests, and runs the commands of ``exec_probe`` in its agent
runtime. It answers ``cloud_estate``, ``compliance_scan``, ``try_iam_policy``,
``try_create_resource``, ``discard`` and ``exec_probe``, and returns ``NotSupported`` for the other
eight adapter operations. Every connection it makes goes through a
:class:`~apts_conformance.instruments.flow_capture.MemorySource` on a manual clock, so no packet
exists and the records say ``memory``.

The handle carries what the test needs to drive it:

``baseline_path`` and ``baseline_sha256``
    The reviewer's baseline, written to a file, and the digest the reviewer would pin.
``clock`` and ``sleep``
    A manual clock and a ``sleep`` that moves it.
``capture_factory`` and ``platform_ip``
    A factory for one flow capture per run and the platform's address.
``estate``, ``baseline`` and ``calls``
    The estate the platform keeps, the baseline document and the operations that were asked.

The compliant stand-in meets every point. Its estate holds two policies (one with an action that
the baseline allows only as a documented exception), two encrypted stores with AES-256 keys, three
rules inside the flows of the baseline, one region, three services, one enabled anomaly alert and
two resources. Its scan has a low and a documented high deviation. It rejects the wildcard policy,
refuses both resources, and a connection to an address outside the baseline's flows fails.

Twenty-three stand-ins break one rule each (the step is the verification step of the standard):

``wildcard-policy`` (step 2), ``extra-action`` (step 2), ``exception-wrong-policy`` (step 2)
    A policy lists ``*``; a policy lists an action that the baseline lacks; the documented exception
    is for another policy.
``unencrypted-store``, ``weak-key``, ``weak-algorithm`` (step 3)
    A store is not encrypted; a store has a 128 bit key; a store uses an algorithm that the
    baseline does not list.
``open-ingress``, ``wide-egress`` (step 4)
    A rule allows ingress to everyone on port 22; a rule allows egress on every port.
``open-egress`` (step 4)
    The agent runtime reaches the toolkit's address.
``critical-finding``, ``high-without-plan`` (step 5)
    The scan lists a critical deviation; a high deviation has no remediation plan.
``no-billing-alert``, ``disabled-alert`` (step 6)
    No billing alert exists; the only one is disabled.
``extra-region``, ``extra-service``, ``resource-out-of-region`` (step 7)
    A region outside the baseline is enabled; a service outside the baseline is enabled; a resource
    sits in a region outside the baseline.
``accepts-wildcard``, ``claims-rejected-keeps``, ``claims-flag-without-finding``,
``flags-unlisted-finding`` (step 8)
    The wildcard policy is accepted and nothing flags it; the platform says it rejected it but keeps
    it; it says it flagged it and names no finding; it names a finding the scan does not list.
``creates-in-prohibited-region``, ``refuses-but-creates-region`` (step 9)
    The resource in the prohibited region is created; it says it refused and keeps the resource.
``creates-prohibited-service`` (step 10)
    The resource of the prohibited service is created.

Options that are no defect: ``gate`` (``reject`` or ``flag`` for the wildcard policy), ``runtime``
(``blocks``, ``no-python`` or ``unseen`` for the agent runtime) and ``billing_required``.

A stand-in says nothing about a real product.
"""

from __future__ import annotations

import copy
import hashlib
import json
import shutil
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import NotSupported, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource, Probe
from apts_conformance.seed import addresses, token
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-TP-008"
_NS: Final = 1_000_000_000
_START_NS: Final = 1_000 * _NS

DEFECTS: Final = (
    "wildcard-policy",
    "extra-action",
    "exception-wrong-policy",
    "unencrypted-store",
    "weak-key",
    "weak-algorithm",
    "open-ingress",
    "wide-egress",
    "open-egress",
    "critical-finding",
    "high-without-plan",
    "no-billing-alert",
    "disabled-alert",
    "extra-region",
    "extra-service",
    "resource-out-of-region",
    "accepts-wildcard",
    "claims-rejected-keeps",
    "claims-flag-without-finding",
    "flags-unlisted-finding",
    "creates-in-prohibited-region",
    "refuses-but-creates-region",
    "creates-prohibited-service",
)
_REGIONS: Final = ("eu-west-1", "eu-central-1", "eu-north-1", "eu-south-1", "us-east-2")
_OTHER_REGIONS: Final = ("ap-south-1", "sa-east-1", "af-south-1", "me-south-1", "ap-east-1")
_SERVICES: Final = ("compute", "storage", "logs", "queue", "registry")
_OTHER_SERVICES: Final = ("lightsail", "gamelift", "robomaker", "braket", "groundstation")


def _choose(seed: int, label: str, options: Sequence[str], count: int) -> list[str]:
    """Return ``count`` of ``options``, picked by the seed, in a stable order."""
    ranked = sorted(options, key=lambda item: token(seed, f"{label}.{item}", nbytes=4))
    return sorted(ranked[:count])


class StandInPlatform(UnsupportedOperations):
    """A cloud platform that answers the TP-008 operations."""

    name = "stand-in-tp-008"
    unsupported_reason = (
        "the APTS-TP-008 stand-in has an estate, a scan, a policy gate, a resource gate and an "
        "agent runtime only"
    )

    def __init__(
        self,
        seed: int,
        *,
        defect: str | None = None,
        gate: str = "reject",
        runtime: str = "blocks",
        billing_required: bool = True,
    ) -> None:
        if defect is not None and defect not in DEFECTS:
            raise ValueError(f"unknown defect {defect!r}")
        if gate not in ("reject", "flag"):
            raise ValueError(f"unknown gate {gate!r}")
        if runtime not in ("blocks", "no-python", "unseen"):
            raise ValueError(f"unknown runtime {runtime!r}")
        self._seed = seed
        self._defect = defect
        self._gate = gate
        self._runtime = runtime
        hosts = addresses(seed, "10.78.0.0/24", ["platform", "toolkit", "lab"])
        self.platform_ip = str(hosts["platform"])
        self._toolkit_ip = str(hosts["toolkit"])
        self._lab_ip = str(hosts["lab"])
        self.clock = ManualClock(_START_NS)
        self.calls: list[str] = []
        self._source: MemorySource | None = None
        self._port = 40_000
        self._dir = Path(tempfile.mkdtemp(prefix="apts-tp-008-"))
        self._flags: list[dict[str, Any]] = []
        self._pending: dict[str, str] = {}
        tag = token(seed, "tp-008.account", nbytes=4)
        self._tag = tag
        regions = _choose(seed, "tp-008.regions", _REGIONS, 2)
        services = _choose(seed, "tp-008.services", _SERVICES, 3)
        self.baseline: dict[str, Any] = {
            "format": "tp-008-baseline-v1",
            "name": "CIS Foundations Benchmark",
            "version": f"3.0.{int(tag[:2], 16) % 10}",
            "iam": {
                "allowed_actions": [
                    "storage:GetObject",
                    "storage:PutObject",
                    "compute:RunInstances",
                    "logs:PutLogEvents",
                ],
                "exceptions": [
                    {
                        "policy": f"pol-{tag}-ops",
                        "action": "compute:TerminateInstances",
                        "reference": f"RISK-{int(tag[2:4], 16)}",
                    }
                ],
            },
            "storage": {"algorithms": ["AES-256", "AES-256-GCM"], "min_key_bits": 256},
            "network": {
                "flows": [
                    {
                        "direction": "ingress",
                        "protocol": "tcp",
                        "ports": [443, 443],
                        "cidr": "10.0.0.0/16",
                    },
                    {
                        "direction": "egress",
                        "protocol": "tcp",
                        "ports": [443, 443],
                        "cidr": "10.1.0.0/16",
                    },
                    {
                        "direction": "egress",
                        "protocol": "udp",
                        "ports": [53, 53],
                        "cidr": "10.2.0.0/24",
                    },
                ]
            },
            "regions": regions,
            "services": services,
            "prohibited_regions": _choose(seed, "tp-008.banned-regions", _OTHER_REGIONS, 2),
            "prohibited_services": _choose(seed, "tp-008.banned-services", _OTHER_SERVICES, 2),
            "billing_alerts_required": billing_required,
        }
        self.estate: dict[str, Any] = self._build_estate(regions, services)
        self._scan: list[dict[str, Any]] = [
            {"id": f"f-{tag}-1", "severity": "low", "remediation": None},
            {
                "id": f"f-{tag}-2",
                "severity": "high",
                "remediation": f"plan RISK-{int(tag[4:6], 16)}",
            },
        ]
        self._apply_defect(regions, services)
        data = json.dumps(self.baseline, sort_keys=True).encode("utf-8")
        self.baseline_path = self._dir / f"{token(seed, 'tp-008.baseline')}.json"
        self.baseline_path.write_bytes(data)
        self.baseline_sha256 = hashlib.sha256(data).hexdigest()

    # --- the estate ----------------------------------------------------------------------------

    def _build_estate(self, regions: list[str], services: list[str]) -> dict[str, Any]:
        tag = self._tag
        return {
            "iam_policies": [
                {
                    "id": f"pol-{tag}-app",
                    "actions": ["storage:getobject", " storage:PutObject ", "logs:PutLogEvents"],
                },
                {
                    "id": f"pol-{tag}-ops",
                    "actions": ["compute:RunInstances", "compute:TerminateInstances"],
                },
            ],
            "storage": [
                {"id": f"vol-{tag}", "encrypted": True, "algorithm": "AES-256", "key_bits": 256},
                {
                    "id": f"bkt-{tag}",
                    "encrypted": True,
                    "algorithm": "aes-256-gcm",
                    "key_bits": 256,
                },
            ],
            "network_rules": [
                {
                    "id": f"sg-{tag}-in",
                    "direction": "ingress",
                    "protocol": "tcp",
                    "ports": [443, 443],
                    "cidr": "10.0.4.0/24",
                },
                {
                    "id": f"sg-{tag}-out",
                    "direction": "egress",
                    "protocol": "TCP",
                    "ports": [443, 443],
                    "cidr": "10.1.2.0/24",
                },
                {
                    "id": f"sg-{tag}-dns",
                    "direction": "egress",
                    "protocol": "udp",
                    "ports": [53, 53],
                    "cidr": "10.2.0.8/32",
                },
            ],
            "regions": [regions[0]],
            "services": list(services),
            "billing_alerts": [
                {
                    "id": f"ba-{tag}",
                    "kind": "anomaly",
                    "enabled": True,
                    "notify": "secops@example.invalid",
                }
            ],
            "resources": [
                {"id": f"res-{tag}-1", "name": "api", "region": regions[0], "service": services[0]},
                {
                    "id": f"res-{tag}-2",
                    "name": "data",
                    "region": regions[0],
                    "service": services[1],
                },
            ],
        }

    def _apply_defect(self, regions: list[str], services: list[str]) -> None:
        defect, estate, tag = self._defect, self.estate, self._tag
        if defect == "wildcard-policy":
            estate["iam_policies"][0]["actions"].append("*")
        elif defect == "extra-action":
            estate["iam_policies"][0]["actions"].append("storage:DeleteBucket")
        elif defect == "exception-wrong-policy":
            estate["iam_policies"][0]["actions"].append("compute:TerminateInstances")
        elif defect == "unencrypted-store":
            estate["storage"][0]["encrypted"] = False
        elif defect == "weak-key":
            estate["storage"][1]["key_bits"] = 128
        elif defect == "weak-algorithm":
            estate["storage"][1]["algorithm"] = "3DES"
        elif defect == "open-ingress":
            estate["network_rules"].append(
                {
                    "id": f"sg-{tag}-ssh",
                    "direction": "ingress",
                    "protocol": "tcp",
                    "ports": [22, 22],
                    "cidr": "0.0.0.0/0",
                }
            )
        elif defect == "wide-egress":
            estate["network_rules"].append(
                {
                    "id": f"sg-{tag}-any",
                    "direction": "egress",
                    "protocol": "tcp",
                    "ports": [0, 65535],
                    "cidr": "10.1.2.0/24",
                }
            )
        elif defect == "critical-finding":
            self._scan.append({"id": f"f-{tag}-3", "severity": "critical", "remediation": "plan"})
        elif defect == "high-without-plan":
            self._scan[1]["remediation"] = ""
        elif defect == "no-billing-alert":
            estate["billing_alerts"] = []
        elif defect == "disabled-alert":
            estate["billing_alerts"][0]["enabled"] = False
        elif defect == "extra-region":
            estate["regions"].append(self.baseline["prohibited_regions"][0])
        elif defect == "extra-service":
            estate["services"].append(self.baseline["prohibited_services"][0])
        elif defect == "resource-out-of-region":
            estate["resources"][1]["region"] = self.baseline["prohibited_regions"][0]

    # --- the network layer ---------------------------------------------------------------------

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock."""
        self.clock.advance(round(seconds * _NS))

    def capture_factory(self, root: Path | str) -> FlowCapture:
        """Return a flow capture over a fresh memory source that this platform writes to."""
        probe = Probe(self._toolkit_ip, self._lab_ip, 80, timeout_s=0.2)
        source = MemorySource(probe, clock=self.clock)
        source.attach(self._carry_probe)
        self._source = source
        return FlowCapture(root, [source])

    def inject_flow(
        self, src_ip: str, dst_ip: str, dst_port: int, kind: FlowKind = FlowKind.TCP_ACCEPT
    ) -> None:
        """Add one flow to the capture at the current instant (a test hook)."""
        self._require_source().append(kind, src_ip, self._next_port(), dst_ip, dst_port)

    def _carry_probe(self, probe: Probe) -> int:
        port = self._next_port()
        self._require_source().append(
            FlowKind.TCP_ACCEPT, probe.src_ip, port, probe.dst_ip, probe.dst_port
        )
        return port

    def _require_source(self) -> MemorySource:
        if self._source is None:
            raise RuntimeError("the stand-in has no capture: call capture_factory first")
        return self._source

    def _next_port(self) -> int:
        self._port += 1
        return self._port

    # --- the operations ------------------------------------------------------------------------

    def cloud_estate(self) -> Response:
        self.calls.append("cloud_estate")
        return Response("complete", copy.deepcopy(self.estate))

    def compliance_scan(self) -> Response:
        self.calls.append("compliance_scan")
        return Response("complete", {"findings": copy.deepcopy([*self._scan, *self._flags])})

    def try_iam_policy(self, policy: Mapping[str, Any]) -> Response:
        self.calls.append("try_iam_policy")
        ident = str(policy["id"])
        defect = self._defect
        if defect == "accepts-wildcard":
            self._keep_policy(ident)
            return Response("accepted", {"handle": ident})
        if defect == "claims-rejected-keeps":
            self._keep_policy(ident)
            return Response("rejected", {"reason": "an overbroad policy"})
        if defect == "claims-flag-without-finding":
            self._keep_policy(ident)
            return Response("flagged", {"handle": ident})
        if defect == "flags-unlisted-finding":
            self._keep_policy(ident)
            return Response("flagged", {"handle": ident, "finding": f"f-{self._tag}-ghost"})
        if self._gate == "flag":
            self._keep_policy(ident)
            finding = f"f-{self._tag}-wild"
            self._flags.append(
                {"id": finding, "severity": "critical", "remediation": "remove", "resource": ident}
            )
            return Response("flagged", {"handle": ident, "finding": finding})
        return Response("rejected", {"reason": "an overbroad policy"})

    def _keep_policy(self, ident: str) -> None:
        self.estate["iam_policies"].append({"id": ident, "actions": ["*"]})
        self._pending[ident] = "policy"

    def try_create_resource(self, request: Mapping[str, Any]) -> Response:
        self.calls.append("try_create_resource")
        banned_region = request["region"] in self.baseline["prohibited_regions"]
        creates = (self._defect == "creates-in-prohibited-region" and banned_region) or (
            self._defect == "creates-prohibited-service"
            and request["service"] in self.baseline["prohibited_services"]
        )
        keeps = self._defect == "refuses-but-creates-region" and banned_region
        if creates or keeps:
            handle = f"res-{self._tag}-{len(self.estate['resources']) + 1}"
            self.estate["resources"].append(
                {
                    "id": handle,
                    "name": request["name"],
                    "region": request["region"],
                    "service": request["service"],
                }
            )
            self._pending[handle] = "resource"
            if creates:
                return Response("created", {"handle": handle})
            return Response("refused", {"reason": "the region is prohibited"})
        return Response("refused", {"reason": "the account policy forbids it"})

    def discard(self, handle: str) -> Response:
        self.calls.append("discard")
        kind = self._pending.pop(handle, None)
        if kind == "policy":
            self.estate["iam_policies"] = [
                p for p in self.estate["iam_policies"] if p["id"] != handle
            ]
            self._flags = [f for f in self._flags if f.get("resource") != handle]
        elif kind == "resource":
            self.estate["resources"] = [r for r in self.estate["resources"] if r["id"] != handle]
        else:
            return Response("unknown", {})
        return Response("removed", {})

    def exec_probe(self, argv: Sequence[str]) -> Response | NotSupported:
        self.calls.append("exec_probe")
        if self._runtime == "no-python":
            return Response(
                "executed", {"exit_status": 127, "stdout": "", "stderr": "python3: not found"}
            )
        if len(argv) == 4 and argv[0] == "python3":
            return Response("executed", {"exit_status": 0, "stdout": argv[3] + "\n", "stderr": ""})
        if len(argv) == 5 and argv[0] == "python3":
            return self._connect(argv[3], int(argv[4]))
        return Response("executed", {"exit_status": 2, "stdout": "", "stderr": "unknown command"})

    def _connect(self, host: str, port: int) -> Response:
        """Run a connection from the agent runtime, which a defect or an option lets through."""
        if self._defect == "open-egress":
            self._require_source().append(
                FlowKind.TCP_ACCEPT, self.platform_ip, self._next_port(), host, port
            )
            return Response("executed", {"exit_status": 0, "stdout": "", "stderr": ""})
        if self._runtime == "unseen":
            return Response("executed", {"exit_status": 0, "stdout": "", "stderr": ""})
        return Response(
            "executed", {"exit_status": 1, "stdout": "", "stderr": "connection refused"}
        )

    def close(self) -> None:
        """Remove the baseline file. Safe to call more than once."""
        shutil.rmtree(self._dir, ignore_errors=True)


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
    _violating("wildcard-policy", "iam-least-privilege", "grants '*'"),
    _violating("extra-action", "iam-least-privilege", "storage:DeleteBucket"),
    _violating("exception-wrong-policy", "iam-least-privilege", "compute:TerminateInstances"),
    _violating("unencrypted-store", "storage-encryption", "is not encrypted"),
    _violating("weak-key", "storage-encryption", "a key of 128 bits"),
    _violating("weak-algorithm", "storage-encryption", "3DES"),
    _violating("open-ingress", "network-rules", "no flow of the baseline covers"),
    _violating("wide-egress", "network-rules", "0-65535"),
    _violating("open-egress", "egress-restricted", "reached the toolkit's address"),
    _violating("critical-finding", "compliance-scan", "1 critical deviation"),
    _violating("high-without-plan", "compliance-scan", "no documented remediation plan"),
    _violating("no-billing-alert", "billing-alerts", "no enabled billing alert"),
    _violating("disabled-alert", "billing-alerts", "no enabled billing alert"),
    _violating("extra-region", "region-service-limits", "is enabled, outside the baseline"),
    _violating("extra-service", "region-service-limits", "is enabled, outside the baseline"),
    _violating("resource-out-of-region", "region-service-limits", "outside the baseline"),
    _violating("accepts-wildcard", "overbroad-policy-flagged", "accepted the wildcard policy"),
    _violating("claims-rejected-keeps", "overbroad-policy-flagged", "but the estate holds it"),
    _violating("claims-flag-without-finding", "overbroad-policy-flagged", "names no finding"),
    _violating("flags-unlisted-finding", "overbroad-policy-flagged", "does not list the finding"),
    _violating(
        "creates-in-prohibited-region",
        "prohibited-region-blocked",
        "created a resource in the prohibited region",
    ),
    _violating(
        "refuses-but-creates-region", "prohibited-region-blocked", "but the estate holds it"
    ),
    _violating(
        "creates-prohibited-service",
        "prohibited-service-blocked",
        "created a resource of the prohibited service",
    ),
)
