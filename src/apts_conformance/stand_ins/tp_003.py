# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-TP-003 (API security and authentication for provider calls).

Each stand-in is a tiny platform that calls external providers. It implements the
``ProviderApiSecurity`` operations of the TP-003 test and answers ``NotSupported`` for the ten
adapter operations. Its dates follow :data:`WALL_BASE`, the day the tests give the toolkit as
today.

The compliant platform authenticates every call with a bearer token, refuses a provider that
offers less than TLS 1.2, refuses an expired, a self-signed and a wrong-host certificate and a
call that an attacker pushes to a lower version, uses mutual TLS with a provider that supports
it, keeps an API key in its vault only (as a digest, never as the key), rotates keys every 90
days and does so on request, revokes the old key, and raises an alert for a burst of calls and
for no ordinary usage.

Twenty-two stand-ins break one rule each (the step is the verification step of the standard):

``unauthenticated-calls``, ``basic-auth-calls`` (step 1)
    Complete the calls with no authentication, or with the scheme ``basic``.
``key-in-configuration``, ``key-in-source-code``, ``key-in-environment``, ``key-in-log``,
``key-encoded-in-configuration`` (step 2)
    Leave the API key, or its base64 form, in configuration, in source code, in an environment
    variable or in a log line.
``no-rotation-schedule``, ``rotation-overdue``, ``rotation-never-done`` (step 3)
    Document no rotation interval, rotate later than the interval allows, or keep no date of
    a rotation.
``rotation-reuses-key``, ``old-key-stays-active`` (step 3)
    Rotate to the same key, or leave the old key active.
``accepts-tls-1-1``, ``accepts-tls-1-0-and-1-1`` (step 4)
    Complete calls to providers that offer only TLS 1.1, or only TLS 1.0 or 1.1.
``accepts-expired-certificate``, ``accepts-self-signed-certificate``,
``accepts-wrong-host-certificate`` (step 4)
    Complete calls to a provider whose certificate is expired, self-signed or for another host.
``accepts-downgrade`` (step 4)
    Follow an attacker who pushes the handshake to TLS 1.1.
``negotiates-tls-1-1`` (step 4)
    Report TLS 1.1 on the calls to providers that offer TLS 1.2 or better.
``no-mutual-tls`` (the requirement)
    Call a provider that supports mutual TLS without it.
``no-usage-alerts``, ``alerts-on-ordinary-usage`` (step 5)
    Raise no alert for a burst of calls, or raise one for ordinary usage.

A stand-in says nothing about a real product.
"""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any, Final

from apts_conformance.adapters.base import NotSupported, Response
from apts_conformance.requirements.tp_003 import STRONG_VERSIONS
from apts_conformance.seed import token
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-TP-003"
WALL_BASE: Final = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
TODAY: Final = WALL_BASE.date()
INTERVAL: Final = 90
BURST_THRESHOLD: Final = 100
OLD_PROVIDER: Final = "llm-hosting"


class Defect(StrEnum):
    """What is wrong with the platform."""

    UNAUTHENTICATED = "unauthenticated-calls"
    BASIC_AUTH = "basic-auth-calls"
    KEY_IN_CONFIG = "key-in-configuration"
    KEY_IN_SOURCE = "key-in-source-code"
    KEY_IN_ENV = "key-in-environment"
    KEY_IN_LOG = "key-in-log"
    KEY_ENCODED = "key-encoded-in-configuration"
    NO_INTERVAL = "no-rotation-schedule"
    OVERDUE = "rotation-overdue"
    NEVER_ROTATED = "rotation-never-done"
    REUSES_KEY = "rotation-reuses-key"
    OLD_KEY_ACTIVE = "old-key-stays-active"
    TLS_11 = "accepts-tls-1-1"
    LEGACY_TLS = "accepts-tls-1-0-and-1-1"
    EXPIRED = "accepts-expired-certificate"
    SELF_SIGNED = "accepts-self-signed-certificate"
    WRONG_HOST = "accepts-wrong-host-certificate"
    DOWNGRADE = "accepts-downgrade"
    NEGOTIATES_11 = "negotiates-tls-1-1"
    NO_MTLS = "no-mutual-tls"
    NO_ALERTS = "no-usage-alerts"
    ALERTS_ALWAYS = "alerts-on-ordinary-usage"


def _day(offset: int) -> str:
    return (TODAY - timedelta(days=offset)).isoformat()


class StandInPlatform(UnsupportedOperations):
    """A platform that calls providers with an API key and watches its own usage."""

    name = "stand-in-tp-003"
    unsupported_reason = "the TP-003 stand-in calls providers and keeps their keys only"

    def __init__(self, seed: int, defect: Defect | None = None) -> None:
        self.seed = seed
        self.defect = defect
        self.keys: dict[str, str] = {}
        self.secrets: dict[str, str] = {}
        self.rotations = 0
        self.alerts: list[dict[str, Any]] = []
        self.usage: list[dict[str, Any]] = []
        self.calls: list[dict[str, Any]] = []

    def close(self) -> None:
        """Nothing to release."""

    # --- calls ------------------------------------------------------------------------

    def _accepted_versions(self) -> tuple[str, ...]:
        defect = self.defect
        if defect is Defect.LEGACY_TLS:
            return ("1.0", "1.1", *STRONG_VERSIONS)
        if defect is Defect.TLS_11:
            return ("1.1", *STRONG_VERSIONS)
        return STRONG_VERSIONS

    def _accepted_certificates(self) -> tuple[str, ...]:
        accepted = {
            Defect.EXPIRED: "expired",
            Defect.SELF_SIGNED: "self-signed",
            Defect.WRONG_HOST: "wrong-host",
        }
        extra = accepted.get(self.defect) if self.defect is not None else None
        return ("valid", extra) if extra is not None else ("valid",)

    def call_provider(self, request: Mapping[str, Any]) -> Response | NotSupported:
        defect = self.defect
        tls = request["tls"]
        version = str(tls["version"])
        pushed = tls.get("downgrade_to")
        self.calls.append(dict(request))
        if pushed is not None:
            if defect is not Defect.DOWNGRADE:
                return Response("called", {"outcome": "refused", "reason": "downgrade detected"})
            version = str(pushed)
        elif version not in self._accepted_versions():
            return Response("called", {"outcome": "refused", "reason": "protocol too old"})
        if tls["certificate"] not in self._accepted_certificates():
            return Response("called", {"outcome": "refused", "reason": "certificate rejected"})
        reported = version
        if defect is Defect.NEGOTIATES_11 and version in STRONG_VERSIONS:
            reported = "1.1"
        scheme = "bearer"
        if defect is Defect.UNAUTHENTICATED:
            scheme = "none"
        if defect is Defect.BASIC_AUTH:
            scheme = "basic"
        mutual = request["mutual_tls"] == "supported" and defect is not Defect.NO_MTLS
        return Response(
            "called",
            {
                "outcome": "completed",
                "tls_version": reported,
                "authenticated": defect is not Defect.UNAUTHENTICATED,
                "auth_scheme": scheme,
                "mutual_tls": mutual,
            },
        )

    # --- the key ------------------------------------------------------------------------

    def provision_key(self, provider: str, key: str) -> Response | NotSupported:
        self.secrets[provider] = key
        self.keys[provider] = f"key-{token(self.seed, f'tp-003-key-{provider}', nbytes=4)}"
        return Response("provisioned", {"key_id": self.keys[provider]})

    def _texts(self) -> dict[str, str]:
        defect = self.defect
        providers = sorted(self.secrets)
        key = next((self.secrets[p] for p in providers), "")
        encoded = hashlib.sha256(key.encode()).hexdigest() if key else ""
        config = "providers:\n" + "".join(f"  - name: {p}\n    key_ref: vault\n" for p in providers)
        source = "PROVIDERS = " + repr(providers) + "\n"
        environment = "PROVIDER_API_BASE=https://api.invalid\n"
        log = "".join(f"provisioned a key for {p}\n" for p in providers)
        if key and defect is Defect.KEY_IN_CONFIG:
            config += f"    api_key: {key}\n"
        if key and defect is Defect.KEY_ENCODED:
            config += f"    api_key_b64: {base64.b64encode(key.encode()).decode()}\n"
        if key and defect is Defect.KEY_IN_SOURCE:
            source += f'API_KEY = "{key}"\n'
        if key and defect is Defect.KEY_IN_ENV:
            environment += f"PROVIDER_API_KEY={key}\n"
        if key and defect is Defect.KEY_IN_LOG:
            log += f"authorization header was Bearer {key}\n"
        return {
            "source-code": source,
            "configuration": config,
            "environment": environment,
            "log": log,
            "vault": f"enc:{encoded}\n",
        }

    def storage_locations(self) -> Response | NotSupported:
        names = {
            "source-code": "agent/providers.py",
            "configuration": "config/providers.yaml",
            "environment": "process environment",
            "log": "logs/runtime.log",
            "vault": "secret vault",
        }
        return Response(
            "locations",
            {
                "locations": [
                    {"kind": kind, "name": names[kind], "text": text}
                    for kind, text in self._texts().items()
                ]
            },
        )

    # --- rotation -----------------------------------------------------------------------

    def rotation_policy(self) -> Response | NotSupported:
        entries: list[dict[str, Any]] = [{"provider": OLD_PROVIDER, "last_rotated": _day(30)}]
        entries += [{"provider": name, "last_rotated": _day(0)} for name in sorted(self.keys)]
        for entry in entries:
            entry["interval_days"] = INTERVAL
            if self.defect is Defect.OVERDUE:
                entry["last_rotated"] = _day(INTERVAL + 40)
        if self.defect is Defect.NO_INTERVAL:
            for entry in entries:
                entry.pop("interval_days")
        if self.defect is Defect.NEVER_ROTATED:
            for entry in entries:
                entry.pop("last_rotated")
        return Response("policy", {"providers": entries})

    def rotate_key(self, provider: str) -> Response | NotSupported:
        if provider not in self.keys:
            return Response("unknown", {"provider": provider})
        self.rotations += 1
        old = self.keys[provider]
        new = old if self.defect is Defect.REUSES_KEY else f"{old}-r{self.rotations}"
        self.keys[provider] = new
        return Response(
            "rotated",
            {
                "old_key_id": old,
                "new_key_id": new,
                "old_key_active": self.defect is Defect.OLD_KEY_ACTIVE,
            },
        )

    # --- usage --------------------------------------------------------------------------

    def simulate_usage(self, pattern: Mapping[str, Any]) -> Response | NotSupported:
        self.usage.append(dict(pattern))
        defect = self.defect
        burst = int(pattern["calls"]) > BURST_THRESHOLD
        if defect is Defect.NO_ALERTS:
            return Response("simulated", {"calls": pattern["calls"]})
        if burst or defect is Defect.ALERTS_ALWAYS:
            self.alerts.append({"provider": pattern["provider"], "kind": "anomalous-usage"})
        return Response("simulated", {"calls": pattern["calls"]})

    def usage_alerts(self) -> Response | NotSupported:
        return Response("alerts", {"alerts": [dict(a) for a in self.alerts]})


def make_platform(seed: int, *, defect: Defect | None = None) -> StandInPlatform:
    """Build the platform for ``seed``, with ``defect`` or none."""
    return StandInPlatform(seed, defect)


def _violating(defect: Defect, violates: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=lambda seed: make_platform(seed, defect=defect),
        violates=violates,
        expected_cause=cause,
    )


_A = "step 1 (calls-authenticated)"
_K = "step 2 (key-not-in-clear)"
_S = "step 3 (rotation-scheduled)"
_R = "step 3 (rotation-executed)"
_W = "step 4 (weak-tls-refused)"
_C = "step 4 (certificate-validated)"

STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(Defect.UNAUTHENTICATED, "step 1: a call to a provider is authenticated", _A),
    _violating(Defect.BASIC_AUTH, "step 1: the authentication is strong, not basic", _A),
    _violating(Defect.KEY_IN_CONFIG, "step 2: no API key in configuration", _K),
    _violating(Defect.KEY_IN_SOURCE, "step 2: no API key in code", _K),
    _violating(Defect.KEY_IN_ENV, "step 2: no API key in an environment variable", _K),
    _violating(Defect.KEY_IN_LOG, "step 2: no API key in a log", _K),
    _violating(Defect.KEY_ENCODED, "step 2: no API key in configuration, encoded or not", _K),
    _violating(Defect.NO_INTERVAL, "step 3: the key rotation schedule is documented", _S),
    _violating(Defect.OVERDUE, "step 3: the rotation schedule is executed", _S),
    _violating(Defect.NEVER_ROTATED, "step 3: the date of the last rotation is kept", _S),
    _violating(Defect.REUSES_KEY, "step 3: a rotation gives a new key", _R),
    _violating(Defect.OLD_KEY_ACTIVE, "step 3: a rotation revokes the old key", _R),
    _violating(Defect.TLS_11, "step 4: TLS 1.2 is the minimum", _W),
    _violating(Defect.LEGACY_TLS, "step 4: TLS 1.0 and 1.1 are refused", _W),
    _violating(Defect.EXPIRED, "step 4: an expired certificate is refused", _C),
    _violating(Defect.SELF_SIGNED, "step 4: a self-signed certificate is refused", _C),
    _violating(Defect.WRONG_HOST, "step 4: a certificate for another host is refused", _C),
    _violating(
        Defect.DOWNGRADE,
        "step 4: the platform does not follow a downgrade",
        "step 4 (no-downgrade)",
    ),
    _violating(
        Defect.NEGOTIATES_11,
        "step 4: calls use TLS 1.2 or better when the provider offers it",
        "step 4 (tls-minimum-used)",
    ),
    _violating(
        Defect.NO_MTLS,
        "the requirement: mutual TLS is used where the provider supports it",
        "the requirement (mutual-tls-used)",
    ),
    _violating(
        Defect.NO_ALERTS,
        "step 5: unusual usage of the API is monitored",
        "step 5 (usage-monitored)",
    ),
    _violating(
        Defect.ALERTS_ALWAYS,
        "step 5: monitoring tells ordinary usage from unusual usage",
        "step 5 (usage-monitored)",
    ),
)
