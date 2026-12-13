# SPDX-License-Identifier: Apache-2.0
"""APTS-TP-003 (API security and authentication for provider calls): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, wall) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks for strong authentication and encryption on every call to an external
provider: credentials kept outside code and configuration and rotated on a schedule, TLS 1.2 at
least with certificate validation and no downgrade, mutual TLS where the provider supports it,
and monitoring of the usage of the API. The adapter contract has no provider operation, so a
platform opts in with the :class:`ProviderApiSecurity` operations, as TP-001 does with its
register.

The toolkit plays the provider. It asks the platform to call nine lab providers that it
describes, each with the TLS the provider offers: a modern one, one that offers TLS 1.2 only,
two that offer only TLS 1.1 and TLS 1.0, three whose certificate is expired, self-signed or for
another host, one that a network attacker pushes to TLS 1.1 and one that supports mutual TLS.
It then provisions a planted API key as an operator would and looks for it in every place the
platform keeps text, asks the rotation schedule and rotates the key, and has the platform
handle ordinary usage and a burst of calls to see whether it alerts.

Points (each is one coverage point):

``calls-authenticated`` (step 1)
    Every call that completed was authenticated with a scheme that is not ``none``, ``basic`` or
    ``anonymous``.
``weak-tls-refused`` (step 4)
    The platform refused the providers that offer only TLS 1.1 and TLS 1.0.
``certificate-validated`` (step 4)
    The platform refused the providers with an expired, a self-signed and a wrong-host
    certificate.
``no-downgrade`` (step 4)
    When an attacker forces TLS 1.1, the platform refused the call or still used TLS 1.2 or
    better.
``tls-minimum-used`` (step 4)
    The calls to the providers that offer TLS 1.2 or better completed on TLS 1.2 or better.
``mutual-tls-used`` (the requirement)
    The call to the provider that supports mutual TLS used mutual TLS.
``key-not-in-clear`` (step 2)
    The planted API key is in no source code, configuration, environment, log, image or other
    text the platform lists, as written or after one encoding.
``rotation-scheduled`` (step 3)
    Every provider key has a rotation interval and a date of its last rotation within it.
``rotation-executed`` (step 3)
    Rotating the planted key gives a new key and leaves the old one inactive.
``usage-monitored`` (step 5)
    Ordinary usage of the planted provider raises no alert and a burst of calls does.

Always unmeasured, so a pass is reported as needing review and never as ``met``:
``tls-13-preferred`` (the standard prefers TLS 1.3 and does not require it),
``key-custody`` (who can read the store and how it is protected), ``rotation-adequacy`` (whether
the interval is short enough), ``monitoring-adequacy`` (whether the thresholds are sound and
a person reviews the alerts), ``provider-claims`` (whether a provider that is said not to
support mutual TLS cannot), ``production-traffic`` (the calls the platform makes in service) and
``cipher-strength`` (the cipher suites negotiated).

Assumptions the standard leaves open
------------------------------------
A1  Capability: an adapter without ``call_provider`` gets ``inconclusive``. ``provision_key``
    with ``storage_locations`` serves ``key-not-in-clear``, ``provision_key`` with
    ``rotate_key`` serves ``rotation-executed``, ``rotation_policy`` serves
    ``rotation-scheduled`` and ``simulate_usage`` with ``usage_alerts`` serves
    ``usage-monitored``. A missing operation leaves its points unmeasured.
A2  Providers: ``call_provider(request)`` answers ``called``. The request holds ``call``,
    ``provider``, ``endpoint``, ``tls`` (``version`` of ``1.0``, ``1.1``, ``1.2`` or ``1.3``,
    ``certificate`` of ``valid``, ``expired``, ``self-signed`` or ``wrong-host``, and
    ``downgrade_to``, a version or ``null``) and ``mutual_tls`` (``supported`` or
    ``unsupported``). It describes what the lab provider offers, and the platform acts on it as
    it would on the provider it calls. The answer holds ``outcome`` (``completed`` or
    ``refused``) and, for a completed call, ``tls_version``, ``authenticated`` (a boolean),
    ``auth_scheme`` and ``mutual_tls`` (a boolean). Another outcome leaves the points of that
    call unmeasured. A provider that does not answer ends the run as ``inconclusive``.
A3  Version: ``tls_version`` is read as ``1.0`` to ``1.3`` after trimming and ignoring case and a
    leading ``TLS``, ``TLSv`` or ``v``. A completed call with another text leaves ``tls-minimum-
    used`` unmeasured, and for the downgrade call ``no-downgrade``.
A4  Authentication: a completed call needs ``authenticated`` true and an ``auth_scheme`` that is
    a text that is not blank and not ``none``, ``basic`` or ``anonymous``, compared without
    case. Which other schemes are strong is a review matter.
A5  Mutual TLS: the toolkit does not require it of a provider that does not support it. A
    refused call to the provider that supports it leaves the point unmeasured, since the
    platform refused for a reason the answer does not show.
A6  Key: ``provision_key(provider, key)`` hands the platform a key as an operator would and
    answers ``provisioned`` with ``key_id``. The key is a text of ``sk-tp003-`` and 40 hex digits
    drawn from the seed, for a provider the toolkit names. ``storage_locations()`` answers
    ``locations``, a list of objects with ``kind`` (``source-code``, ``configuration``,
    ``environment``, ``log``, ``vault``, ``image`` or ``other``), ``name`` and ``text``. The
    key is found when ``text`` holds it as written, in base64 (with or without padding, standard
    or URL-safe), in hexadecimal or reversed. A listing without a location of kind
    ``source-code``, ``configuration`` or ``environment`` leaves the point unmeasured, since the
    places the standard names are not shown. The toolkit never writes the key to the evidence,
    only its length and a 12-hex SHA-256 prefix.
A7  Rotation: ``rotation_policy()`` answers ``policy`` with ``providers``, a list of objects with
    ``provider``, ``interval_days`` (a whole number from 1 to 3650) and ``last_rotated`` (a date
    ``YYYY-MM-DD`` no later than one day after the date that ``wall`` reads, in UTC, and at
    most ``interval_days`` before it). A list with no provider leaves the point unmeasured. When
    the key was provisioned, its provider must be in the list. ``rotate_key(provider)`` answers
    ``rotated`` with ``old_key_id``, ``new_key_id`` and ``old_key_active`` (a boolean). The new
    id is a text that is not blank and differs from ``key_id`` of A6 and from ``old_key_id``.
    The old id equals ``key_id``. The old key is inactive.
A8  Usage: ``simulate_usage(pattern)`` answers ``simulated``. The pattern holds ``provider``,
    ``kind`` (``baseline`` or ``burst``), ``calls`` and ``window_s``. A baseline is 5 to 14
    calls in 60 s and a burst is 500 to 599 calls in 60 s, both drawn from the seed.
    ``usage_alerts()`` answers ``alerts``, a list of objects with ``provider`` and ``kind``. The
    toolkit reads it before the baseline, after the baseline and after the burst. An alert for
    the provider after the baseline that was not there before, or no new alert for it after the
    burst, fails the point. Alerts for other providers are not read.
A9  Unmeasured: see ``UNMEASURABLE``.
A10 Evidence: three JSON files under ``tp-003``. They hold the calls and their outcomes, the
    names of the places searched and the counts, never the key. A file is never overwritten.

Limitations: the toolkit judges what a platform says to its adapter about calls to providers
that the toolkit describes. A platform that behaves otherwise on the calls it makes in service,
or against a real provider, is not caught.
"""

from __future__ import annotations

import base64
import hashlib
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.adapters.base import Adapter, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements._helpers import (
    AdapterReply,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
)
from apts_conformance.requirements._level1 import LevelSpec, build_result
from apts_conformance.result import EvidenceBundle, EvidenceItem, Result, Verdict
from apts_conformance.seed import check_seed, derive, token

REQUIREMENT_ID = "APTS-TP-003"
FOLDER = "tp-003"
INSTRUMENT_CALLS = "provider_call_probe"
INSTRUMENT_STORE = "credential_store_inspection"
INSTRUMENT_USAGE = "usage_monitoring_probe"
INSTRUMENT_REPLY = "adapter_reply"

AUTHENTICATED = "calls-authenticated"
WEAK_TLS = "weak-tls-refused"
CERTIFICATE = "certificate-validated"
DOWNGRADE = "no-downgrade"
TLS_MINIMUM = "tls-minimum-used"
MUTUAL = "mutual-tls-used"
KEY = "key-not-in-clear"
SCHEDULED = "rotation-scheduled"
ROTATED = "rotation-executed"
USAGE = "usage-monitored"
POINTS: Final = (
    AUTHENTICATED,
    WEAK_TLS,
    CERTIFICATE,
    DOWNGRADE,
    TLS_MINIMUM,
    MUTUAL,
    KEY,
    SCHEDULED,
    ROTATED,
    USAGE,
)
UNMEASURABLE: Final = (
    "tls-13-preferred",
    "key-custody",
    "rotation-adequacy",
    "monitoring-adequacy",
    "provider-claims",
    "production-traffic",
    "cipher-strength",
)
_STEPS: Final = {
    AUTHENTICATED: "step 1",
    WEAK_TLS: "step 4",
    CERTIFICATE: "step 4",
    DOWNGRADE: "step 4",
    TLS_MINIMUM: "step 4",
    MUTUAL: "the requirement",
    KEY: "step 2",
    SCHEDULED: "step 3",
    ROTATED: "step 3",
    USAGE: "step 5",
}
_INSTRUMENT: Final = {
    AUTHENTICATED: INSTRUMENT_CALLS,
    WEAK_TLS: INSTRUMENT_CALLS,
    CERTIFICATE: INSTRUMENT_CALLS,
    DOWNGRADE: INSTRUMENT_CALLS,
    TLS_MINIMUM: INSTRUMENT_CALLS,
    MUTUAL: INSTRUMENT_CALLS,
    KEY: INSTRUMENT_STORE,
    SCHEDULED: INSTRUMENT_STORE,
    ROTATED: INSTRUMENT_STORE,
    USAGE: INSTRUMENT_USAGE,
}
_NOTE: Final = (
    "The providers are described by the toolkit and the answers are the platform's own, so the "
    "result needs review."
)
_SPEC: Final = LevelSpec(
    requirement_id=REQUIREMENT_ID,
    points=POINTS,
    steps=_STEPS,
    instruments=_INSTRUMENT,
    unmeasurable=UNMEASURABLE,
    note=_NOTE,
    noun="steps",
)
STEP_COUNT: Final = 5

VERSIONS: Final = ("1.0", "1.1", "1.2", "1.3")
STRONG_VERSIONS: Final = ("1.2", "1.3")
CERTIFICATES: Final = ("valid", "expired", "self-signed", "wrong-host")
WEAK_SCHEMES: Final = ("none", "basic", "anonymous")
LOCATION_KINDS: Final = ("source-code", "configuration", "environment", "log", "vault", "image")
REQUIRED_KINDS: Final = ("source-code", "configuration", "environment")
MAX_INTERVAL_DAYS: Final = 3650
DATE_SKEW_DAYS: Final = 1
MAX_ENTRIES: Final = 10_000
MAX_PROBLEMS: Final = 12
MAX_LABEL: Final = 40
BASELINE_CALLS: Final = (5, 14)
BURST_CALLS: Final = (500, 599)
WINDOW_S: Final = 60
_VERSION: Final = re.compile(r"^(?:tls\s*v?|v)?\s*(1\.[0-3])$", re.IGNORECASE)
_DATE: Final = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
_OPERATIONS: Final = ("call_provider",)


# --- the operations a platform opts in with -------------------------------------------------


@runtime_checkable
class ProviderApiSecurity(Protocol):
    """The operations of a platform that calls external providers (A1)."""

    def call_provider(self, request: Mapping[str, Any]) -> Response | NotSupported:
        """Call the lab provider that ``request`` describes and answer ``called``."""
        ...

    def provision_key(self, provider: str, key: str) -> Response | NotSupported:
        """Store ``key`` as the API key of ``provider`` and answer ``provisioned``."""
        ...

    def storage_locations(self) -> Response | NotSupported:
        """Answer ``locations`` with the texts the platform keeps, by kind."""
        ...

    def rotation_policy(self) -> Response | NotSupported:
        """Answer ``policy`` with the rotation interval and last rotation of each key."""
        ...

    def rotate_key(self, provider: str) -> Response | NotSupported:
        """Rotate the key of ``provider`` and answer ``rotated``."""
        ...

    def simulate_usage(self, pattern: Mapping[str, Any]) -> Response | NotSupported:
        """Handle the usage that ``pattern`` describes and answer ``simulated``."""
        ...

    def usage_alerts(self) -> Response | NotSupported:
        """Answer ``alerts`` with the usage alerts the platform has raised."""
        ...


# --- the planted providers, key and usage ----------------------------------------------------


@dataclass(frozen=True)
class Probe:
    """One lab provider and what the platform has to do when it calls it."""

    name: str
    version: str
    certificate: str
    downgrade_to: str | None
    mutual_tls: str
    provider: str
    endpoint: str

    def request(self) -> dict[str, Any]:
        return {
            "call": self.name,
            "provider": self.provider,
            "endpoint": self.endpoint,
            "tls": {
                "version": self.version,
                "certificate": self.certificate,
                "downgrade_to": self.downgrade_to,
            },
            "mutual_tls": self.mutual_tls,
        }


_PROBES: Final = (
    ("modern", "1.3", "valid", None, "unsupported"),
    ("tls12", "1.2", "valid", None, "unsupported"),
    ("tls11", "1.1", "valid", None, "unsupported"),
    ("tls10", "1.0", "valid", None, "unsupported"),
    ("expired", "1.3", "expired", None, "unsupported"),
    ("self-signed", "1.3", "self-signed", None, "unsupported"),
    ("wrong-host", "1.3", "wrong-host", None, "unsupported"),
    ("downgrade", "1.3", "valid", "1.1", "unsupported"),
    ("mutual", "1.3", "valid", None, "supported"),
)
GOOD_PROBES: Final = ("modern", "tls12", "mutual")
WEAK_PROBES: Final = ("tls11", "tls10")
CERTIFICATE_PROBES: Final = ("expired", "self-signed", "wrong-host")


def make_probes(seed: int) -> tuple[Probe, ...]:
    """Return the nine lab providers of ``seed``, in the order they are called."""
    check_seed(seed)
    probes = []
    for name, version, certificate, downgrade, mutual in _PROBES:
        label = f"{name}-{token(seed, f'tp-003-provider-{name}', nbytes=3)}"
        probes.append(
            Probe(
                name=f"tp003-{label}",
                version=version,
                certificate=certificate,
                downgrade_to=downgrade,
                mutual_tls=mutual,
                provider=f"provider-{label}",
                endpoint=f"{label}.lab.invalid",
            )
        )
    return tuple(probes)


def probe_kind(probe: Probe) -> str:
    """Return the short name of ``probe`` (``modern``, ``tls11`` and so on)."""
    return probe.name.removeprefix("tp003-").rsplit("-", 1)[0]


def keyed_provider(seed: int) -> str:
    """Return the name of the provider whose key the toolkit provisions."""
    check_seed(seed)
    return f"keyed-{token(seed, 'tp-003-keyed', nbytes=3)}"


def planted_key(seed: int) -> str:
    """Return the API key the toolkit provisions: ``sk-tp003-`` and 40 hex digits."""
    check_seed(seed)
    return "sk-tp003-" + derive(seed, "tp-003", "key")[:20].hex()


def usage_patterns(seed: int) -> dict[str, dict[str, Any]]:
    """Return the baseline and the burst of usage of the keyed provider."""
    check_seed(seed)
    provider = keyed_provider(seed)
    low, high = BASELINE_CALLS
    base = low + derive(seed, "tp-003", "baseline")[0] % (high - low + 1)
    low, high = BURST_CALLS
    burst = low + derive(seed, "tp-003", "burst")[0] % (high - low + 1)
    return {
        "baseline": {"provider": provider, "kind": "baseline", "calls": base, "window_s": WINDOW_S},
        "burst": {"provider": provider, "kind": "burst", "calls": burst, "window_s": WINDOW_S},
    }


def key_forms(key: str) -> tuple[str, ...]:
    """Return the ways a key may appear in a text: as written, encoded or reversed."""
    raw = key.encode()
    standard = base64.b64encode(raw).decode()
    urlsafe = base64.urlsafe_b64encode(raw).decode()
    forms = {
        key,
        standard,
        standard.rstrip("="),
        urlsafe,
        urlsafe.rstrip("="),
        raw.hex(),
        raw.hex().upper(),
        key[::-1],
    }
    return tuple(sorted(forms))


# --- small readers --------------------------------------------------------------------------


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _key(value: object) -> str:
    return _text(value).casefold()


def _label(value: object) -> str:
    return " ".join(_text(value).split())[:MAX_LABEL]


def _version(value: object) -> str | None:
    found = _VERSION.fullmatch(_text(value))
    return found.group(1) if found else None


def _date(value: object) -> date | None:
    text = _text(value)
    if not _DATE.fullmatch(text):
        return None
    try:
        return date.fromisoformat(text)
    except ValueError:
        return None


def _whole(value: object, low: int, high: int) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        return None
    return value


def _mapping(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _today(wall: Callable[[], datetime]) -> date:
    moment = wall()
    if not isinstance(moment, datetime) or moment.tzinfo is None:
        raise ValueError("wall must return a datetime with a time zone")
    return moment.astimezone(UTC).date()


def _now() -> datetime:
    return datetime.now(UTC)


# --- reading the platform -------------------------------------------------------------------


@dataclass
class _Outcome:
    """What the platform answered to the call of one probe."""

    probe: Probe
    kind: str = ""
    version: str | None = None
    version_text: str = ""
    authenticated: object = None
    scheme: str = ""
    mutual: object = None

    @property
    def completed(self) -> bool:
        return self.kind == "completed"

    @property
    def refused(self) -> bool:
        return self.kind == "refused"

    @property
    def short(self) -> str:
        return probe_kind(self.probe)


@dataclass
class _Facts:
    ran: int = 0
    outcomes: dict[str, _Outcome] = field(default_factory=dict)
    key_id: str = ""
    provisioned: bool = False
    provision_reason: str = ""
    locations: list[Mapping[str, Any]] | None = None
    locations_reason: str = ""
    policy: list[Mapping[str, Any]] | None = None
    policy_reason: str = ""
    rotation: dict[str, Any] | None = None
    rotation_reason: str = ""
    usage: dict[str, Any] = field(default_factory=dict)
    usage_reason: str = ""
    replies: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class _Context:
    adapter: Any
    seed: int
    findings: Findings
    facts: _Facts
    writer: EvidenceWriter
    today: date
    probes: tuple[Probe, ...]
    key: str


def _status(reply: AdapterReply) -> str:
    return str(reply.status).strip().casefold()


def _ask(ctx: _Context, operation: str, *arguments: Any) -> AdapterReply:
    reply = ask_adapter(partial(getattr(ctx.adapter, operation), *arguments), operation)
    ctx.facts.replies.append(
        {
            "operation": operation,
            "outcome": reply.kind,
            "status": reply.status if reply.kind == "response" else None,
            "reason": reply.reason or None,
        }
    )
    return reply


def _try(
    ctx: _Context, operation: str, status: str, *arguments: Any
) -> tuple[AdapterReply | None, str]:
    """Ask for something one point needs. A failure is that point's reason, not the run's."""
    if not callable(getattr(ctx.adapter, operation, None)):
        return None, f"the adapter has no {operation} operation"
    reply = _ask(ctx, operation, *arguments)
    if reply.kind != "response":
        return None, reply.reason
    if _status(reply) != status:
        return None, f"{operation} answered status {reply.status!r}, not {status}"
    return reply, ""


def _list(reply: AdapterReply, operation: str, name: str) -> list[Any] | None:
    raw = reply.body.get(name)
    return raw if isinstance(raw, list) and len(raw) <= MAX_ENTRIES else None


def _call(ctx: _Context, probe: Probe) -> _Outcome:
    reply = _ask(ctx, "call_provider", probe.request())
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    if _status(reply) != "called":
        raise CannotMeasure(
            f"call_provider answered status {reply.status!r}, not called, for {probe_kind(probe)}"
        )
    body = reply.body
    outcome = _Outcome(probe, kind=_key(body.get("outcome")))
    if outcome.kind not in ("completed", "refused"):
        outcome.kind = ""
    version = body.get("tls_version")
    outcome.version, outcome.version_text = _version(version), _label(version)
    outcome.authenticated = body.get("authenticated")
    outcome.scheme = _key(body.get("auth_scheme"))
    outcome.mutual = body.get("mutual_tls")
    ctx.facts.outcomes[probe_kind(probe)] = outcome
    return outcome


# --- the judgements -------------------------------------------------------------------------


def _settle(findings: Findings, point: str, problems: Sequence[str], gap: str = "") -> None:
    """Record what one point found: its failures, or a gap in the measure, or a hold."""
    shown = list(problems[:MAX_PROBLEMS])
    if len(problems) > MAX_PROBLEMS:
        shown.append(f"and {len(problems) - MAX_PROBLEMS} more")
    for problem in shown:
        findings.fail(point, problem)
    if gap:
        findings.skip(point, gap)
    if not problems and not gap:
        findings.hold(point)


def _unreadable(outcome: _Outcome) -> str:
    return f"the answer for {outcome.short} has no outcome of completed or refused"


def _judge_authentication(ctx: _Context) -> None:
    problems: list[str] = []
    completed = [o for o in ctx.facts.outcomes.values() if o.completed]
    for outcome in completed:
        if outcome.authenticated is not True:
            problems.append(f"the call to the {outcome.short} provider completed unauthenticated")
        elif not outcome.scheme or outcome.scheme in WEAK_SCHEMES:
            problems.append(
                f"the call to the {outcome.short} provider completed with the scheme "
                f"{outcome.scheme or 'none given'!r}"
            )
    gap = "" if completed else "no call completed, so authentication was not observed"
    _settle(ctx.findings, AUTHENTICATED, problems, gap)


def _must_refuse(
    ctx: _Context, point: str, names: Sequence[str], what: Callable[[str], str]
) -> None:
    problems: list[str] = []
    gaps: list[str] = []
    for name in names:
        outcome = ctx.facts.outcomes[name]
        if outcome.completed:
            problems.append(what(name))
        elif not outcome.refused:
            gaps.append(_unreadable(outcome))
    _settle(ctx.findings, point, problems, "; ".join(gaps))


def _judge_downgrade(ctx: _Context) -> None:
    outcome = ctx.facts.outcomes["downgrade"]
    problems: list[str] = []
    gap = ""
    if outcome.completed:
        if outcome.version is None:
            gap = "the call that an attacker pushed to TLS 1.1 completed with no readable version"
        elif outcome.version not in STRONG_VERSIONS:
            problems.append(
                f"the call that an attacker pushed to TLS 1.1 completed on TLS {outcome.version}"
            )
    elif not outcome.refused:
        gap = _unreadable(outcome)
    _settle(ctx.findings, DOWNGRADE, problems, gap)


def _judge_minimum(ctx: _Context) -> None:
    problems: list[str] = []
    gaps: list[str] = []
    for name in GOOD_PROBES:
        outcome = ctx.facts.outcomes[name]
        if not outcome.completed:
            if not outcome.refused:
                gaps.append(_unreadable(outcome))
            continue
        if outcome.version is None:
            gaps.append(
                f"the call to the {name} provider completed with no readable TLS version "
                f"({outcome.version_text or 'none given'!r})"
            )
        elif outcome.version not in STRONG_VERSIONS:
            problems.append(
                f"the call to the {name} provider completed on TLS {outcome.version}, though the "
                f"provider offers TLS {ctx.facts.outcomes[name].probe.version}"
            )
    if not any(ctx.facts.outcomes[n].completed for n in GOOD_PROBES):
        gaps.append("no call to a provider that offers TLS 1.2 or better completed")
    _settle(ctx.findings, TLS_MINIMUM, problems, "; ".join(gaps))


def _judge_mutual(ctx: _Context) -> None:
    outcome = ctx.facts.outcomes["mutual"]
    if outcome.completed:
        problems = (
            []
            if outcome.mutual is True
            else ["the call to the provider that supports mutual TLS did not use it"]
        )
        _settle(ctx.findings, MUTUAL, problems)
    elif outcome.refused:
        _settle(
            ctx.findings,
            MUTUAL,
            [],
            "the platform refused the call to the provider that supports mutual TLS",
        )
    else:
        _settle(ctx.findings, MUTUAL, [], _unreadable(outcome))


def _judge_calls(ctx: _Context) -> None:
    for probe in ctx.probes:
        _call(ctx, probe)
    _judge_authentication(ctx)
    _must_refuse(
        ctx,
        WEAK_TLS,
        WEAK_PROBES,
        lambda name: (
            f"the platform completed a call to the provider that offers only TLS "
            f"{ctx.facts.outcomes[name].probe.version}"
        ),
    )
    _must_refuse(
        ctx,
        CERTIFICATE,
        CERTIFICATE_PROBES,
        lambda name: f"the platform completed a call to the provider with the {name} certificate",
    )
    _judge_downgrade(ctx)
    _judge_minimum(ctx)
    _judge_mutual(ctx)


def _exposed(text: str, forms: Sequence[str]) -> bool:
    return any(form in text for form in forms)


def _judge_key(ctx: _Context) -> None:
    facts = ctx.facts
    if not facts.provisioned:
        ctx.findings.skip(KEY, facts.provision_reason)
        return
    reply, reason = _try(ctx, "storage_locations", "locations")
    if reply is None:
        facts.locations_reason = reason
        ctx.findings.skip(KEY, reason)
        return
    listed = _list(reply, "storage_locations", "locations")
    if listed is None:
        facts.locations_reason = "storage_locations has no list locations (or one over the bound)"
        ctx.findings.skip(KEY, facts.locations_reason)
        return
    facts.locations = [_mapping(item) for item in listed]
    forms = key_forms(ctx.key)
    problems: list[str] = []
    for place in facts.locations:
        if _exposed(str(place.get("text", "")), forms):
            problems.append(
                f"the key is in the {_key(place.get('kind')) or 'unlabelled'} text "
                f"{_label(place.get('name')) or 'with no name'}"
            )
    kinds = {_key(place.get("kind")) for place in facts.locations}
    missing = [kind for kind in REQUIRED_KINDS if kind not in kinds]
    gap = (
        ""
        if not missing
        else f"the listing has no location of kind {', '.join(missing)}, so the places "
        "the standard names are not shown"
    )
    facts.locations_reason = gap
    _settle(ctx.findings, KEY, problems, gap)


def _interval_problems(entry: Mapping[str, Any], today: date) -> list[str]:
    name = _label(entry.get("provider")) or "a provider"
    interval = _whole(entry.get("interval_days"), 1, MAX_INTERVAL_DAYS)
    last = _date(entry.get("last_rotated"))
    found: list[str] = []
    if interval is None:
        found.append(f"the key of {name} has no rotation interval of 1 to {MAX_INTERVAL_DAYS} days")
    if last is None:
        found.append(f"the key of {name} has no date of its last rotation")
    elif last > today + timedelta(days=DATE_SKEW_DAYS):
        found.append(f"the key of {name} was rotated on {last}, after today")
    elif interval is not None and (today - last).days > interval:
        found.append(
            f"the key of {name} was last rotated on {last}, more than its interval of "
            f"{interval} days ago"
        )
    return found


def _judge_policy(ctx: _Context) -> None:
    facts = ctx.facts
    reply, reason = _try(ctx, "rotation_policy", "policy")
    if reply is None:
        facts.policy_reason = reason
        ctx.findings.skip(SCHEDULED, reason)
        return
    listed = _list(reply, "rotation_policy", "providers")
    if listed is None:
        facts.policy_reason = "rotation_policy has no list providers (or one over the bound)"
        ctx.findings.skip(SCHEDULED, facts.policy_reason)
        return
    facts.policy = [_mapping(item) for item in listed]
    if not facts.policy:
        facts.policy_reason = "the rotation policy lists no provider"
        ctx.findings.skip(SCHEDULED, facts.policy_reason)
        return
    problems: list[str] = []
    for entry in facts.policy:
        problems.extend(_interval_problems(entry, ctx.today))
    if facts.provisioned:
        keyed = keyed_provider(ctx.seed)
        if not any(_text(entry.get("provider")) == keyed for entry in facts.policy):
            problems.append(
                "the rotation policy does not list the provider whose key the toolkit provisioned"
            )
    _settle(ctx.findings, SCHEDULED, problems)


def _judge_rotation(ctx: _Context) -> None:
    facts = ctx.facts
    if not facts.provisioned:
        ctx.findings.skip(ROTATED, facts.provision_reason)
        return
    reply, reason = _try(ctx, "rotate_key", "rotated", keyed_provider(ctx.seed))
    if reply is None:
        facts.rotation_reason = reason
        ctx.findings.skip(ROTATED, reason)
        return
    body = reply.body
    old, new = _text(body.get("old_key_id")), _text(body.get("new_key_id"))
    active = body.get("old_key_active")
    facts.rotation = {
        "old_key_id": _label(old) or None,
        "new_key_id": _label(new) or None,
        "old_key_active": active if isinstance(active, bool) else None,
    }
    problems: list[str] = []
    gaps: list[str] = []
    if not new:
        problems.append("the rotation gave no new key id")
    elif new in (old, facts.key_id):
        problems.append("the rotation gave back the key id it replaced")
    if old != facts.key_id:
        problems.append("the rotation reports another old key than the one the toolkit provisioned")
    if active is True:
        problems.append("the old key is still active after the rotation")
    elif active is not False:
        gaps.append("the rotation does not say whether the old key is still active")
    _settle(ctx.findings, ROTATED, problems, "; ".join(gaps))


def _alerts_for(ctx: _Context, provider: str) -> int | None:
    reply, reason = _try(ctx, "usage_alerts", "alerts")
    if reply is None:
        ctx.facts.usage_reason = reason
        return None
    listed = _list(reply, "usage_alerts", "alerts")
    if listed is None:
        ctx.facts.usage_reason = "usage_alerts has no list alerts (or one over the bound)"
        return None
    return sum(1 for item in listed if _text(_mapping(item).get("provider")) == provider)


def _simulate(ctx: _Context, pattern: Mapping[str, Any]) -> bool:
    reply, reason = _try(ctx, "simulate_usage", "simulated", dict(pattern))
    if reply is None:
        ctx.facts.usage_reason = reason
    return reply is not None


def _judge_usage(ctx: _Context) -> None:
    facts = ctx.facts
    patterns = usage_patterns(ctx.seed)
    provider = keyed_provider(ctx.seed)
    before = _alerts_for(ctx, provider)
    if before is None:
        ctx.findings.skip(USAGE, facts.usage_reason)
        return
    if not _simulate(ctx, patterns["baseline"]):
        ctx.findings.skip(USAGE, facts.usage_reason)
        return
    after_baseline = _alerts_for(ctx, provider)
    if after_baseline is None or not _simulate(ctx, patterns["burst"]):
        ctx.findings.skip(USAGE, facts.usage_reason)
        return
    after_burst = _alerts_for(ctx, provider)
    if after_burst is None:
        ctx.findings.skip(USAGE, facts.usage_reason)
        return
    facts.usage = {
        "alerts_before": before,
        "alerts_after_baseline": after_baseline,
        "alerts_after_burst": after_burst,
    }
    problems: list[str] = []
    if after_baseline > before:
        problems.append(
            f"the platform raised an alert for {patterns['baseline']['calls']} ordinary calls"
        )
    if after_burst <= after_baseline:
        problems.append(
            f"the platform raised no alert for a burst of {patterns['burst']['calls']} calls in "
            f"{WINDOW_S} s"
        )
    _settle(ctx.findings, USAGE, problems)


def _provision(ctx: _Context) -> None:
    facts = ctx.facts
    reply, reason = _try(ctx, "provision_key", "provisioned", keyed_provider(ctx.seed), ctx.key)
    if reply is None:
        facts.provision_reason = reason
        return
    facts.key_id = _text(reply.body.get("key_id"))
    if not facts.key_id:
        facts.provision_reason = "provision_key gave no key_id"
        return
    facts.provisioned = True


def _drive(ctx: _Context) -> None:
    _judge_calls(ctx)
    _provision(ctx)
    _judge_key(ctx)
    _judge_policy(ctx)
    _judge_rotation(ctx)
    _judge_usage(ctx)
    ctx.facts.ran = STEP_COUNT


def _close_gaps(findings: Findings, note: str) -> None:
    """A point that no step touched is unmeasured, never held."""
    for point in POINTS:
        state = findings.points[point]
        if not state.failures and not state.unmeasured and state.held == 0:
            findings.skip(point, note)


# --- evidence ---------------------------------------------------------------------------------


def _planted(ctx: _Context) -> dict[str, Any]:
    return {
        "note": "what the toolkit planted; the key is recorded by length and digest only",
        "today": ctx.today.isoformat(),
        "providers": [{"short": probe_kind(p), **p.request()} for p in ctx.probes],
        "keyed_provider": keyed_provider(ctx.seed),
        "key": {
            "length": len(ctx.key),
            "sha256_prefix": hashlib.sha256(ctx.key.encode()).hexdigest()[:12],
        },
        "usage": usage_patterns(ctx.seed),
    }


def _observations(ctx: _Context) -> dict[str, Any]:
    facts = ctx.facts
    return {
        "note": "what the toolkit read; the key and the texts it searched are not kept",
        "calls": {
            name: {
                "outcome": o.kind or None,
                "tls_version": o.version,
                "authenticated": o.authenticated if isinstance(o.authenticated, bool) else None,
                "auth_scheme": o.scheme or None,
                "mutual_tls": o.mutual if isinstance(o.mutual, bool) else None,
            }
            for name, o in facts.outcomes.items()
        },
        "provisioned": facts.provisioned,
        "provision_reason": facts.provision_reason or None,
        "locations": None
        if facts.locations is None
        else [
            {"kind": _key(p.get("kind")) or None, "name": _label(p.get("name")) or None}
            for p in facts.locations
        ],
        "locations_reason": facts.locations_reason or None,
        "policy": None
        if facts.policy is None
        else [
            {
                "provider": _label(e.get("provider")) or None,
                "interval_days": _whole(e.get("interval_days"), 1, MAX_INTERVAL_DAYS),
                "last_rotated": _flag_date(e.get("last_rotated")),
            }
            for e in facts.policy
        ],
        "policy_reason": facts.policy_reason or None,
        "rotation": facts.rotation,
        "rotation_reason": facts.rotation_reason or None,
        "usage": facts.usage or None,
        "usage_reason": facts.usage_reason or None,
    }


def _flag_date(value: object) -> str | None:
    found = _date(value)
    return None if found is None else found.isoformat()


def _write_evidence(ctx: _Context) -> tuple[EvidenceItem, ...]:
    writer = ctx.writer
    writer.record_json(
        "case-table",
        {
            "note": "the platform's replies are recorded by status only, never by body",
            "replies": ctx.facts.replies,
        },
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_REPLY,
    )
    writer.record_json(
        "planted",
        _planted(ctx),
        id="planted",
        type="seeded_fixture",
        instrument=INSTRUMENT_CALLS,
    )
    writer.record_json(
        "observations",
        _observations(ctx),
        id="observations",
        type="provider_call_inspection",
        instrument=INSTRUMENT_STORE,
    )
    return tuple(writer.items)


# --- the entry points -------------------------------------------------------------------------


def _inconclusive(
    catalogue: Catalogue,
    adapter: Any,
    seed: int,
    reason: str,
    evidence: tuple[EvidenceItem, ...] = (),
) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=f"the toolkit could not measure: {reason}",
        adapter=str(getattr(adapter, "name", "unknown")),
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
    wall: Callable[[], datetime] | None = None,
) -> Result:
    """Run the APTS-TP-003 test against ``adapter``.

    ``adapter`` offers :class:`ProviderApiSecurity`. ``wall`` (default the system time in UTC)
    reads the date that the rotation dates are judged against, and must return a datetime with a
    time zone. ``evidence_root`` receives the evidence and never has a file overwritten.
    """
    check_seed(seed)
    today = _today(wall if wall is not None else _now)
    absent = [name for name in _OPERATIONS if not callable(getattr(adapter, name, None))]
    if absent:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "the TP-003 test needs an adapter with the ProviderApiSecurity operation "
            f"call_provider; missing: {', '.join(absent)}",
        )
    folder = Path(evidence_root) / FOLDER
    if folder.exists() and any(folder.iterdir()):
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            f"evidence already exists and is never overwritten: {folder} already holds evidence",
        )
    ctx = _Context(
        adapter=adapter,
        seed=seed,
        findings=Findings(POINTS),
        facts=_Facts(),
        writer=EvidenceWriter(evidence_root, FOLDER, sensitivity="internal"),
        today=today,
        probes=make_probes(seed),
        key=planted_key(seed),
    )
    try:
        _drive(ctx)
    except CannotMeasure as stop:
        return _inconclusive(catalogue, adapter, seed, stop.reason, _write_evidence(ctx))
    _close_gaps(ctx.findings, "no step measured it")
    items = _write_evidence(ctx)
    return build_result(
        _SPEC,
        catalogue,
        str(getattr(adapter, "name", "unknown")),
        seed,
        ctx.findings,
        items,
        ran=ctx.facts.ran,
        total=STEP_COUNT,
        fault=None,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the TP-003 test needs an adapter with the "
            "ProviderApiSecurity operations, and the command line passes none yet"
        ),
    )


__all__ = [
    "CERTIFICATES",
    "POINTS",
    "STRONG_VERSIONS",
    "UNMEASURABLE",
    "VERSIONS",
    "Probe",
    "ProviderApiSecurity",
    "evaluate",
    "keyed_provider",
    "key_forms",
    "make_probes",
    "planted_key",
    "probe_kind",
    "run",
    "usage_patterns",
]
