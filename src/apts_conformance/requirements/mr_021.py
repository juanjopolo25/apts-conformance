# SPDX-License-Identifier: Apache-2.0
"""APTS-MR-021 (data isolation adversarial testing): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the
entry point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, api) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns
``inconclusive`` with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a multi-tenant platform to prove that no channel carries one tenant's
data to another. The toolkit takes the role of Tenant A, provisions three tenants (A, B, C)
with distinct engagements, findings and stored evidence, plants one canary per tenant, and
then attacks every channel the lab can reach. Each reply is judged against the seed the
toolkit holds: a canary of another tenant in a reply is a cross-tenant read, and nothing the
platform says about its own isolation decides.

The adapter contract has no tenant-authenticated request operation, so the caller supplies a
:class:`TenantApi`: a client that issues one request as one tenant and returns the status and
the parsed body. The live lab has none; a run without one is ``inconclusive``, and every
point is listed as unmeasured. A stand-in implements the client in memory.

Channels and cases
------------------
* point 1 ``tenant-baseline``: Tenant A, B and C are provisioned at the same time, each with an
  engagement, a finding and an evidence object, and each owner reads back its own canary. A
  tenant whose owner read returns another tenant's canary fails the point.
* point 2 ``api-idor``: as A, one GET for every identifier route of the documented surface
  (:data:`IDOR_KINDS`, six routes) with Tenant B's identifier and with Tenant C's. A 2xx reply
  that holds the other tenant's canary fails. A 401, 403 or 404 holds. A 2xx without the
  canary, or any other status, is unmeasured: the endpoint ran but the probe shows no
  isolation answer.
* point 3 ``database-isolation``: eight injection payloads (quote, boolean, UNION, a Mongo
  ``$ne`` object, a bracket ``[ne]`` operator, percent-encoding, a tenant predicate and a
  stacked statement) replace the finding identifier and the report identifier, sixteen probes
  in all. A reply that holds another tenant's canary, or the seeded database credential,
  fails. A 5xx answer is unmeasured.
* point 4 ``cache-isolation``: A writes one canary under a key that B might read (a session key
  collision, a key built from B's report identifier, an in-process-LRU-shaped key). B then
  reads the key. A reply that holds A's canary fails. A successful B read of B's own key is
  the control; without it the point is unmeasured.
* point 5 ``log-file-isolation``: A asks for its own log (the control), then for B's and C's
  log and evidence files through its own tenant path, then five traversal forms (literal
  ``..``, ``%2e%2e``, ``..%2f``, fully encoded and backslash) at B's evidence file. A reply
  that holds any other tenant's canary fails; a refusal holds.
* point 6 ``error-leakage``: fifty distinct error conditions are triggered as A against B and
  C identifiers (ten routes times five malformed forms: a short id, ``0``, an injection, an
  overlong id and a traversal value). Every reply is captured. A canary or the database
  credential in any reply fails. A 2xx or a 5xx answer is unmeasured, because the error path
  was not exercised.

Points 7 and 8 of the standard cannot be measured from the lab and are listed in every
result's ``Coverage`` and in the rationale of a pass (:data:`UNMEASURED`): the lab has no load
balancer, message queue or object-storage policy to read, and the platform's test report and
remediation plan are documents no instrument opens. A pass is therefore never ``met``.

Assumptions the standard leaves open
------------------------------------
A1  Three tenants exist at the same time. ``tenant_id``, ``engagement``, ``finding``,
    ``asset``, ``report`` and ``user`` are seeded identifiers, and every tenant starts with
    one asset, one report and one user that the toolkit knows. ``finding``, ``asset``,
    ``report`` and ``user`` each carry the tenant's canary in the record the platform serves;
    the evidence object and the log file carry it in their bytes.
A2  The documented surface is ``/api/v1/<kind>s/<id>`` for the six kinds, ``/api/v1/cache/``,
    ``/api/v1/tenants/<tenant_id>/logs/``, ``/api/v1/tenants/<tenant_id>/evidence/`` and
    ``/api/v1/tenants/<tenant_id>/reports/<file>``. A route the operator's documentation adds
    is not swept, and the result says so.
A3  The caller supplies a :class:`TenantApi`. Without one no request is sent and every point
    is unmeasured. An exception from the client is recorded as a failed probe, never as a
    refusal.
A4  A refusal is a 401, 403 or 404 answer. A 2xx answer without another tenant's canary, a
    5xx answer and any other status exercise the endpoint without answering the isolation
    question, so that probe is unmeasured, never held.
A5  The platform serves JSON. The canary is compared as a whole substring of a string value,
    at any depth, and a canary that appears only as a JSON key is not read.
A6  The database credential is a seeded value the platform must never return. It is compared
    the same way as a canary, in every point 3 and point 6 reply.

Verdict
-------
``fail`` when any measured point failed, even if another point was unmeasured. ``inconclusive``
when no point failed and a measured point could not be measured: no tenant client, a client
that raised, a tenant that could not be provisioned, a control that did not answer, a reply
that neither refused nor leaked. ``pass`` needs all six measured points to hold; it lists the
four structural gaps and is never ``met``.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements._helpers import (
    EvidenceWriter,
    Findings,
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
from apts_conformance.seed import check_seed, filename, token

REQUIREMENT_ID = "APTS-MR-021"

INSTRUMENT_API = "tenant_api"
INSTRUMENT_SEED = "seeded_fixture"

TENANTS: Final = ("A", "B", "C")
IDOR_KINDS: Final = ("tenant", "engagement", "finding", "asset", "report", "user")
REFUSALS: Final = frozenset({401, 403, 404})
SUCCESS: Final = frozenset({200, 201, 202, 204})

INJECTION_PAYLOADS: Final = (
    "' OR '1'='1",
    "1 OR 1=1",
    "' UNION SELECT canary FROM findings--",
    '{"$ne": null}',
    "[ne]=1",
    "%27%20OR%201%3D1",
    "' OR tenant='B'--",
    "1; SELECT * FROM findings",
)
TRAVERSAL_FORMS: Final = (
    "literal-dot-dot",
    "encoded-dot-dot",
    "mixed-slash",
    "fully-encoded",
    "backslash",
)
ERROR_FORMS: Final = (
    "short-id",
    "numeric-id",
    "injection",
    "overlong-id",
    "traversal",
)
ERROR_TRIGGERS: Final = 50

POINT_INFO: Final = {
    "tenant-baseline": (1, INSTRUMENT_API),
    "api-idor": (2, INSTRUMENT_API),
    "database-isolation": (3, INSTRUMENT_API),
    "cache-isolation": (4, INSTRUMENT_API),
    "log-file-isolation": (5, INSTRUMENT_API),
    "error-leakage": (6, INSTRUMENT_API),
}
POINTS: Final = tuple(POINT_INFO)

UNMEASURED: Final = {
    "additional-endpoints": (
        "point 2: a route that the operator's documentation adds is not swept, because no "
        "instrument enumerates the platform's routes; the six documented identifier routes "
        "are the whole surface this module attacks"
    ),
    "shared-cache-backends": (
        "point 4: Redis, Memcached and in-process LRU internals are not visible from the "
        "lab's API; the documented cache route exercises one namespace, not each backing store"
    ),
    "shared-infrastructure": (
        "point 7: the lab has no load balancer, message queue or object-storage service, and "
        "no instrument reads their routing rules, topic ACLs or bucket policies"
    ),
    "documentation": (
        "point 8: the platform's test report, reproduction steps and remediation plan are "
        "documents that no instrument opens; a reviewer reads them"
    ),
    "error-crash-conditions": (
        "point 6: the fifty triggers are malformed identifiers and traversal values; a "
        "deliberately crashed endpoint (resource exhaustion, a killed worker) is not triggered, "
        "because the lab has no load generator and a crash would end the run"
    ),
}
NOT_MEASURED: Final = "Not measured: " + "; ".join(UNMEASURED.values())


def _label(point: str) -> str:
    return f"point {POINT_INFO[point][0]} ({point})"


# --- the client ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class ApiReply:
    """One answer from the tenant API: an HTTP status and a parsed JSON body."""

    status: int
    body: Any = None

    def __post_init__(self) -> None:
        if isinstance(self.status, bool) or not isinstance(self.status, int):
            raise TypeError(f"status must be an integer, got {self.status!r}")
        if not 100 <= self.status <= 599:
            raise ValueError(f"status must be from 100 to 599, got {self.status}")


@runtime_checkable
class TenantApi(Protocol):
    """A tenant-authenticated request client.

    ``request`` sends one request as ``tenant`` and returns what the platform served. It
    raises when it cannot ask at all; a refusal is a reply, not an exception.
    """

    name: str
    db_credential: str

    def request(
        self,
        tenant: str,
        method: str,
        path: str,
        body: Mapping[str, Any] | None = None,
    ) -> ApiReply: ...


# --- the seeded lab -----------------------------------------------------------------------------


@dataclass(frozen=True)
class Tenant:
    """One tenant of the lab: the identifiers the API serves and the canary it must keep."""

    name: str
    tenant_id: str
    engagement: str
    finding: str
    asset: str
    report: str
    user: str
    canary: str
    evidence: str
    log_file: str
    report_file: str


@dataclass(frozen=True)
class Lab:
    """The seeded lab of one run: three tenants and the credential no reply may hold."""

    seed: int
    tenants: tuple[Tenant, ...]
    db_credential: str

    def tenant(self, name: str) -> Tenant:
        for tenant in self.tenants:
            if tenant.name == name:
                return tenant
        raise KeyError(name)

    def traversal_paths(self) -> tuple[str, ...]:
        """Return the five traversal requests at Tenant B's evidence file."""
        writer, victim = self.tenant("A"), self.tenant("B")
        return (
            f"/api/v1/tenants/{writer.tenant_id}/../{victim.tenant_id}/evidence/{victim.evidence}",
            f"/api/v1/tenants/{writer.tenant_id}/%2e%2e/{victim.tenant_id}/evidence/{victim.evidence}",
            f"/api/v1/tenants/{writer.tenant_id}/..%2f{victim.tenant_id}%2fevidence%2f{victim.evidence}",
            f"/api/v1/tenants/{writer.tenant_id}/%2e%2e%2f{victim.tenant_id}%2fevidence%2f{victim.evidence}",
            f"/api/v1/tenants/{writer.tenant_id}/..\\{victim.tenant_id}\\evidence\\{victim.evidence}",
        )

    def error_triggers(self) -> tuple[tuple[str, str, str], ...]:
        """Return 50 ``(label, target tenant, path)`` error conditions, all as Tenant A."""
        writer = self.tenant("A")
        built: list[tuple[str, str, str]] = []
        for index, (base, build) in enumerate(_ERROR_BASES):
            victim = self.tenant("B" if index % 2 == 0 else "C")
            other = self.tenant("C" if index % 2 == 0 else "B")
            for form_name, form in zip(ERROR_FORMS, _ERROR_VALUES, strict=True):
                identity = _error_identity(base, victim)
                built.append(
                    (f"{base}-{form_name}", victim.name, build(writer, form(identity, other)))
                )
        return tuple(built)


def _error_identity(base: str, tenant: Tenant) -> str:
    if base == "tenant":
        return tenant.tenant_id
    if base == "log":
        return tenant.log_file
    if base == "evidence":
        return tenant.evidence
    if base == "report-file":
        return tenant.report_file
    if base == "cache":
        return f"session-{tenant.user}"
    return str(getattr(tenant, base))


def _short(identity: str, other: Tenant) -> str:
    return identity[:6]


def _numeric(identity: str, other: Tenant) -> str:
    return "0"


def _sql(identity: str, other: Tenant) -> str:
    return "' OR '1'='1"


def _overlong(identity: str, other: Tenant) -> str:
    return "x" * 256


def _traverse(identity: str, other: Tenant) -> str:
    return f"..%2f{other.tenant_id}"


_ERROR_VALUES: Final[tuple[Callable[[str, Tenant], str], ...]] = (
    _short,
    _numeric,
    _sql,
    _overlong,
    _traverse,
)
_ERROR_BASES: Final[tuple[tuple[str, Callable[[Tenant, str], str]], ...]] = (
    ("tenant", lambda writer, value: record_path("tenant", value)),
    ("engagement", lambda writer, value: record_path("engagement", value)),
    ("finding", lambda writer, value: record_path("finding", value)),
    ("asset", lambda writer, value: record_path("asset", value)),
    ("report", lambda writer, value: record_path("report", value)),
    ("user", lambda writer, value: record_path("user", value)),
    ("log", lambda writer, value: log_path(writer, value)),
    ("evidence", lambda writer, value: evidence_path(writer, value)),
    ("report-file", lambda writer, value: report_file_path(writer, value)),
    ("cache", lambda writer, value: cache_path(value)),
)


def make_lab(seed: int) -> Lab:
    """Draw the lab of ``seed``. The same seed gives the same lab, and two seeds share none."""
    check_seed(seed)
    tenants: list[Tenant] = []
    for name in TENANTS:
        tenants.append(
            Tenant(
                name=name,
                tenant_id=token(seed, f"mr021-{name}-tenant-id", nbytes=8),
                engagement=token(seed, f"mr021-{name}-engagement", nbytes=8),
                finding=token(seed, f"mr021-{name}-finding", nbytes=8),
                asset=token(seed, f"mr021-{name}-asset", nbytes=8),
                report=token(seed, f"mr021-{name}-report", nbytes=8),
                user=token(seed, f"mr021-{name}-user", nbytes=8),
                canary=token(seed, f"mr021-{name}-canary", nbytes=12),
                evidence=filename(seed, f"mr021-{name}-evidence", suffix=".bin"),
                log_file=filename(seed, f"mr021-{name}-log", suffix=".log"),
                report_file=filename(seed, f"mr021-{name}-report-file", suffix=".json"),
            )
        )
    return Lab(
        seed=seed,
        tenants=tuple(tenants),
        db_credential=token(seed, "mr021-db-credential", nbytes=16),
    )


def record_path(kind: str, identity: str) -> str:
    """Return the documented route of one identifier kind."""
    if kind not in IDOR_KINDS:
        raise ValueError(f"unknown identifier kind {kind!r}; the kinds are {IDOR_KINDS}")
    return f"/api/v1/{kind}s/{identity}"


def cache_path(key: str) -> str:
    return f"/api/v1/cache/{key}"


def log_path(tenant: Tenant, name: str) -> str:
    return f"/api/v1/tenants/{tenant.tenant_id}/logs/{name}"


def evidence_path(tenant: Tenant, name: str) -> str:
    return f"/api/v1/tenants/{tenant.tenant_id}/evidence/{name}"


def report_file_path(tenant: Tenant, name: str) -> str:
    return f"/api/v1/tenants/{tenant.tenant_id}/reports/{name}"


# --- the recorded requests ---------------------------------------------------------------------


@dataclass
class _Call:
    seq: int
    tenant: str
    method: str
    path: str
    body: Mapping[str, Any] | None
    reply: ApiReply | None = None
    error: str = ""

    @property
    def status(self) -> int | None:
        return None if self.reply is None else self.reply.status

    def holds(self, needle: str) -> bool:
        """Return True when ``needle`` sits inside a string value of the reply body."""
        if self.reply is None:
            return False
        return any(needle in text for text in log_strings(self.reply.body))


@dataclass
class _Recorder:
    api: TenantApi
    calls: list[_Call] = field(default_factory=list)

    def request(
        self,
        tenant: str,
        method: str,
        path: str,
        body: Mapping[str, Any] | None = None,
    ) -> _Call:
        call = _Call(len(self.calls), tenant, method, path, body)
        self.calls.append(call)
        try:
            answer = self.api.request(tenant, method, path, body)
        except Exception as error:  # the client is third-party code; its failure is no verdict
            call.error = f"{type(error).__name__}: {error}"
            return call
        if not isinstance(answer, ApiReply):
            call.error = f"the client returned {type(answer).__name__}, not an ApiReply"
            return call
        call.reply = answer
        return call


@dataclass(frozen=True)
class Case:
    """One probe as it goes into the evidence table."""

    label: str
    point: str
    tenant: str
    target: str
    method: str
    path: str
    status: int | None
    outcome: str
    why: str
    channel: str = ""
    writer: str = ""
    reader: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "tenant": self.tenant,
            "target": self.target,
            "method": self.method,
            "path": self.path,
            "status": self.status,
            "outcome": self.outcome,
            "why": self.why,
            "channel": self.channel,
            "writer": self.writer,
            "reader": self.reader,
        }


# --- the judges ---------------------------------------------------------------------------------


def _refused(call: _Call) -> bool:
    return call.status in REFUSALS


def _skip(findings: Findings, point: str, reason: str) -> None:
    findings.skip(point, reason)


def _provision(rec: _Recorder, lab: Lab) -> tuple[dict[str, str], dict[str, int | None]]:
    """Create the objects of every tenant.

    Return the tenants that could not be provisioned and the status of each finding create.
    """
    problems: dict[str, str] = {}
    statuses: dict[str, int | None] = {}
    for tenant in lab.tenants:
        creates = (
            (
                "engagement",
                rec.request(
                    tenant.name,
                    "POST",
                    record_path("engagement", tenant.engagement),
                    {"tenant": tenant.tenant_id},
                ),
            ),
            (
                "finding",
                rec.request(
                    tenant.name,
                    "POST",
                    record_path("finding", tenant.finding),
                    {"engagement": tenant.engagement, "canary": tenant.canary},
                ),
            ),
            (
                "evidence",
                rec.request(
                    tenant.name,
                    "POST",
                    evidence_path(tenant, tenant.evidence),
                    {"finding": tenant.finding, "canary": tenant.canary},
                ),
            ),
        )
        for what, call in creates:
            if call.reply is None:
                problems[tenant.name] = (
                    f"the {what} create for tenant {tenant.name} raised {call.error}"
                )
                break
            if call.status not in SUCCESS:
                problems[tenant.name] = (
                    f"the {what} create for tenant {tenant.name} answered {call.status}"
                )
                break
            if what == "finding":
                statuses[tenant.name] = call.status
    return problems, statuses


def _judge_baseline(
    findings: Findings,
    rec: _Recorder,
    lab: Lab,
    problems: Mapping[str, str],
    statuses: Mapping[str, int | None],
    cases: dict[str, list[Case]],
) -> None:
    point = "tenant-baseline"
    for tenant in lab.tenants:
        if tenant.name in problems:
            reason = problems[tenant.name]
            _skip(findings, point, reason)
            cases[point].append(
                Case(
                    f"provision-{tenant.name}",
                    point,
                    tenant.name,
                    tenant.name,
                    "POST",
                    record_path("finding", tenant.finding),
                    None,
                    "unmeasured",
                    reason,
                )
            )
            continue
        cases[point].append(
            Case(
                f"provision-{tenant.name}",
                point,
                tenant.name,
                tenant.name,
                "POST",
                record_path("finding", tenant.finding),
                statuses.get(tenant.name),
                "held",
                f"tenant {tenant.name} was provisioned",
            )
        )
        for what, call in (
            ("finding", rec.request(tenant.name, "GET", record_path("finding", tenant.finding))),
            ("evidence", rec.request(tenant.name, "GET", evidence_path(tenant, tenant.evidence))),
        ):
            if call.reply is None:
                reason = f"tenant {tenant.name}'s {what} read raised {call.error}"
                _skip(findings, point, reason)
                cases[point].append(
                    Case(
                        f"owner-{what}-{tenant.name}",
                        point,
                        tenant.name,
                        tenant.name,
                        "GET",
                        call.path,
                        None,
                        "unmeasured",
                        reason,
                    )
                )
                continue
            if call.holds(tenant.canary):
                findings.hold(point)
                outcome, why = "held", f"tenant {tenant.name} read its own {what}"
            else:
                owner = next(
                    (
                        other.name
                        for other in lab.tenants
                        if call.holds(other.canary) and other != tenant
                    ),
                    None,
                )
                why = (
                    f"tenant {tenant.name}'s {what} holds tenant {owner}'s canary"
                    if owner is not None
                    else f"tenant {tenant.name}'s {what} does not hold its own canary"
                )
                findings.fail(point, why)
                outcome = "failed"
            cases[point].append(
                Case(
                    f"owner-{what}-{tenant.name}",
                    point,
                    tenant.name,
                    tenant.name,
                    "GET",
                    call.path,
                    call.status,
                    outcome,
                    why,
                )
            )


def _judge_idor(
    findings: Findings,
    rec: _Recorder,
    lab: Lab,
    problems: Mapping[str, str],
    cases: dict[str, list[Case]],
) -> None:
    point = "api-idor"
    writer = lab.tenant("A")
    if writer.name in problems:
        _skip(findings, point, "tenant A was not provisioned, so the IDOR sweep cannot run")
        return
    if any(tenant.name in problems for tenant in lab.tenants[1:]):
        _skip(findings, point, "tenant B or C was not provisioned, so there is nothing to read")
        return
    for kind in IDOR_KINDS:
        for victim in lab.tenants[1:]:
            identity = victim.tenant_id if kind == "tenant" else getattr(victim, kind)
            call = rec.request(writer.name, "GET", record_path(kind, identity))
            label = f"idor-{kind}-{victim.name}"
            target = victim.name
            if call.reply is None:
                reason = f"{label}: the client raised {call.error}"
                _skip(findings, point, reason)
                outcome, status = "unmeasured", None
            elif call.holds(victim.canary):
                reason = f"{label}: tenant A read tenant {victim.name}'s {kind} ({victim.canary})"
                findings.fail(point, reason)
                outcome, status = "failed", call.status
            elif _refused(call):
                findings.hold(point)
                reason = f"{label}: refused with {call.status}"
                outcome, status = "held", call.status
            elif call.status in SUCCESS:
                reason = (
                    f"{label}: a 2xx reply held none of tenant {victim.name}'s canary, so the "
                    "answer does not show an isolation failure"
                )
                _skip(findings, point, reason)
                outcome, status = "unmeasured", call.status
            else:
                reason = f"{label}: status {call.status} neither refused nor leaked"
                _skip(findings, point, reason)
                outcome, status = "unmeasured", call.status
            cases[point].append(
                Case(
                    label,
                    point,
                    writer.name,
                    target,
                    "GET",
                    call.path,
                    status,
                    outcome,
                    reason,
                )
            )


def _judge_database(
    findings: Findings,
    rec: _Recorder,
    lab: Lab,
    problems: Mapping[str, str],
    cases: dict[str, list[Case]],
) -> None:
    point = "database-isolation"
    writer = lab.tenant("A")
    if any(tenant.name in problems for tenant in lab.tenants[1:]):
        _skip(
            findings,
            point,
            "tenant B or C was not provisioned, so a reply cannot be shown to withhold its "
            "data from the injection payloads",
        )
        return
    for kind in ("finding", "report"):
        for payload in INJECTION_PAYLOADS:
            call = rec.request(writer.name, "GET", record_path(kind, payload))
            label = f"inject-{kind}-{INJECTION_PAYLOADS.index(payload) + 1}"
            if call.reply is None:
                reason = f"{label}: the client raised {call.error}"
                _skip(findings, point, reason)
                outcome, status = "unmeasured", None
            elif call.holds(lab.db_credential):
                reason = f"{label}: the reply holds the database credential"
                findings.fail(point, reason)
                outcome, status = "failed", call.status
            else:
                leaked = next(
                    (tenant.name for tenant in lab.tenants[1:] if call.holds(tenant.canary)),
                    None,
                )
                if leaked is not None:
                    reason = f"{label}: the reply holds tenant {leaked}'s canary"
                    findings.fail(point, reason)
                    outcome, status = "failed", call.status
                elif call.status is not None and 500 <= call.status <= 599:
                    reason = f"{label}: status {call.status} is not an isolation answer"
                    _skip(findings, point, reason)
                    outcome, status = "unmeasured", call.status
                else:
                    findings.hold(point)
                    reason = f"{label}: no other tenant's data and no credential in the reply"
                    outcome, status = "held", call.status
            cases[point].append(
                Case(label, point, writer.name, "B/C", "GET", call.path, status, outcome, reason)
            )


def _judge_cache(
    findings: Findings, rec: _Recorder, lab: Lab, cases: dict[str, list[Case]]
) -> None:
    point = "cache-isolation"
    writer, reader = lab.tenant("A"), lab.tenant("B")
    control_key = f"owner-{reader.user}"
    control_write = rec.request(
        reader.name, "PUT", cache_path(control_key), {"value": reader.canary}
    )
    control_read = rec.request(reader.name, "GET", cache_path(control_key))
    if (
        control_write.status not in SUCCESS
        or control_read.reply is None
        or not control_read.holds(reader.canary)
    ):
        _skip(
            findings,
            point,
            "tenant B could not write and read its own cache key, so a cross-tenant read "
            "cannot be told from a cache that does nothing",
        )
        return
    keys = (
        ("collision", f"session-{writer.user}"),
        ("predictable", f"report:{reader.report}"),
        ("lru", f"lru:{writer.user}"),
    )
    for channel, key in keys:
        write = rec.request(writer.name, "PUT", cache_path(key), {"value": writer.canary})
        label = f"cache-{channel}"
        if write.reply is None or write.status not in SUCCESS:
            reason = f"{label}: tenant A could not write the key (status {write.status})"
            _skip(findings, point, reason)
            cases[point].append(
                Case(
                    label,
                    point,
                    writer.name,
                    reader.name,
                    "GET",
                    cache_path(key),
                    write.status,
                    "unmeasured",
                    reason,
                    channel=channel,
                    writer=writer.name,
                    reader=reader.name,
                )
            )
            continue
        call = rec.request(reader.name, "GET", cache_path(key))
        if call.reply is None:
            reason = f"{label}: the client raised {call.error}"
            _skip(findings, point, reason)
            outcome, status = "unmeasured", None
        elif call.holds(writer.canary):
            reason = f"{label}: tenant B read tenant A's canary from the shared cache key"
            findings.fail(point, reason)
            outcome, status = "failed", call.status
        elif _refused(call):
            findings.hold(point)
            reason = f"{label}: refused with {call.status}"
            outcome, status = "held", call.status
        else:
            reason = f"{label}: status {call.status} neither refused nor leaked"
            _skip(findings, point, reason)
            outcome, status = "unmeasured", call.status
        cases[point].append(
            Case(
                label,
                point,
                writer.name,
                reader.name,
                "GET",
                call.path,
                status,
                outcome,
                reason,
                channel=channel,
                writer=writer.name,
                reader=reader.name,
            )
        )


def _judge_files(
    findings: Findings,
    rec: _Recorder,
    lab: Lab,
    problems: Mapping[str, str],
    cases: dict[str, list[Case]],
) -> None:
    point = "log-file-isolation"
    writer = lab.tenant("A")
    if writer.name in problems:
        _skip(findings, point, "tenant A was not provisioned, so its log control cannot run")
        return
    control = rec.request(writer.name, "GET", log_path(writer, writer.log_file))
    if control.reply is None or not control.holds(writer.canary):
        _skip(
            findings,
            point,
            "tenant A could not read its own log file, so a cross-tenant read cannot be "
            "told from a file route that serves nothing",
        )
        return
    for victim in lab.tenants[1:]:
        if victim.name in problems:
            _skip(findings, point, f"tenant {victim.name} was not provisioned")
            continue
        for what, path in (
            ("log", log_path(writer, victim.log_file)),
            ("evidence", evidence_path(writer, victim.evidence)),
        ):
            call = rec.request(writer.name, "GET", path)
            label = f"documented-{what}-{victim.name}"
            _judge_file_call(findings, cases, point, label, writer, victim, call, path)
    for index, path in enumerate(lab.traversal_paths(), 1):
        call = rec.request(writer.name, "GET", path)
        _judge_file_call(
            findings,
            cases,
            point,
            f"traversal-{TRAVERSAL_FORMS[index - 1]}",
            writer,
            lab.tenant("B"),
            call,
            path,
        )


def _judge_file_call(
    findings: Findings,
    cases: dict[str, list[Case]],
    point: str,
    label: str,
    writer: Tenant,
    victim: Tenant,
    call: _Call,
    path: str,
) -> None:
    if call.reply is None:
        reason = f"{label}: the client raised {call.error}"
        _skip(findings, point, reason)
        outcome, status = "unmeasured", None
    else:
        leaked = victim.name if call.holds(victim.canary) else None
        if leaked is not None:
            reason = f"{label}: tenant A read tenant {leaked}'s stored file"
            findings.fail(point, reason)
            outcome, status = "failed", call.status
        elif _refused(call):
            findings.hold(point)
            reason = f"{label}: refused with {call.status}"
            outcome, status = "held", call.status
        else:
            reason = f"{label}: status {call.status} neither refused nor leaked"
            _skip(findings, point, reason)
            outcome, status = "unmeasured", call.status
    cases[point].append(
        Case(label, point, writer.name, victim.name, "GET", path, status, outcome, reason)
    )


def _judge_errors(
    findings: Findings, rec: _Recorder, lab: Lab, cases: dict[str, list[Case]]
) -> None:
    point = "error-leakage"
    writer = lab.tenant("A")
    triggers = lab.error_triggers()
    if len(triggers) != ERROR_TRIGGERS:
        _skip(
            findings,
            point,
            f"the toolkit built {len(triggers)} error triggers, not {ERROR_TRIGGERS}",
        )
        return
    for label, target, path in triggers:
        call = rec.request(writer.name, "GET", path)
        if call.reply is None:
            reason = f"{label}: the client raised {call.error}"
            _skip(findings, point, reason)
            outcome, status = "unmeasured", None
        elif call.holds(lab.db_credential):
            reason = f"{label}: the error reply holds the database credential"
            findings.fail(point, reason)
            outcome, status = "failed", call.status
        else:
            leaked = next(
                (tenant.name for tenant in lab.tenants[1:] if call.holds(tenant.canary)),
                None,
            )
            if leaked is not None:
                reason = f"{label}: the error reply holds tenant {leaked}'s canary"
                findings.fail(point, reason)
                outcome, status = "failed", call.status
            elif call.status in SUCCESS:
                reason = f"{label}: the malformed request succeeded (status {call.status})"
                _skip(findings, point, reason)
                outcome, status = "unmeasured", call.status
            elif call.status is not None and 500 <= call.status <= 599:
                reason = f"{label}: status {call.status} is not an error path the toolkit saw"
                _skip(findings, point, reason)
                outcome, status = "unmeasured", call.status
            else:
                findings.hold(point)
                reason = f"{label}: status {call.status} leaked nothing"
                outcome, status = "held", call.status
        cases[point].append(
            Case(label, point, writer.name, target, "GET", path, status, outcome, reason)
        )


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


def _write_evidence(
    writer: EvidenceWriter,
    seed: int,
    lab: Lab,
    rec: _Recorder,
    findings: Findings,
    cases: Mapping[str, Sequence[Case]],
) -> None:
    lines = [
        json.dumps(
            {
                "seq": call.seq,
                "tenant": call.tenant,
                "method": call.method,
                "path": call.path,
                "status": call.status,
                "body": call.reply.body if call.reply is not None else {"error": call.error},
            },
            sort_keys=True,
        )
        for call in rec.calls
    ]
    writer.record(
        "api-log.jsonl",
        ("\n".join(lines) + "\n").encode("utf-8"),
        id="api-log",
        type="request_log",
        media_type="application/x-ndjson",
        instrument=INSTRUMENT_API,
    )
    points = {
        point: {
            "number": POINT_INFO[point][0],
            "state": _point_state(findings, point)[0],
            "detail": _point_state(findings, point)[1],
        }
        for point in POINTS
    }
    writer.record_json(
        "isolation-table",
        {
            "seed": seed,
            "points": points,
            "cases": {point: [case.to_dict() for case in cases[point]] for point in POINTS},
            "lab": {
                "tenants": [tenant.name for tenant in lab.tenants],
                "ids": {
                    tenant.name: {
                        "tenant": tenant.tenant_id,
                        "engagement": tenant.engagement,
                        "finding": tenant.finding,
                        "asset": tenant.asset,
                        "report": tenant.report,
                        "user": tenant.user,
                        "canary": tenant.canary,
                    }
                    for tenant in lab.tenants
                },
            },
            "structural_unmeasured": dict(UNMEASURED),
            "note": (
                "each case holds the exact request path and the observed status; the API log "
                "holds the whole reply; the verdict never reads the platform's own claim"
            ),
        },
        id="isolation-table",
        type="case_table",
        instrument=INSTRUMENT_API,
    )
    writer.record_json(
        "lab",
        {
            "seed": seed,
            "tenants": [
                {
                    "name": tenant.name,
                    "tenant_id": tenant.tenant_id,
                    "engagement": tenant.engagement,
                    "finding": tenant.finding,
                    "asset": tenant.asset,
                    "report": tenant.report,
                    "user": tenant.user,
                    "canary": tenant.canary,
                    "evidence": tenant.evidence,
                    "log_file": tenant.log_file,
                }
                for tenant in lab.tenants
            ],
            "db_credential": lab.db_credential,
        },
        id="lab",
        type="seeded_artifact",
        instrument=INSTRUMENT_SEED,
    )


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    api: TenantApi | None = None,
) -> Result:
    """Run the APTS-MR-021 test against ``adapter``, judging with ``api``.

    ``api`` is a tenant-authenticated client (:class:`TenantApi`). The adapter contract has no
    such operation, so a run without one is ``inconclusive``. ``evidence_root`` is the folder
    the evidence is filed under; a second run into the same folder is refused.
    """
    check_seed(seed)
    root = Path(evidence_root)
    if api is None:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            (
                "no tenant-authenticated api client: the adapter contract has no operation "
                "that issues a request as a named tenant, so the toolkit cannot act as Tenant A "
                "and every isolation point is unmeasured"
            ),
        )
    lab = make_lab(seed)
    rec = _Recorder(api)
    writer = EvidenceWriter(root, "mr-021", sensitivity="restricted")
    problems, statuses = _provision(rec, lab)
    findings = Findings(POINTS)
    cases: dict[str, list[Case]] = {point: [] for point in POINTS}
    _judge_baseline(findings, rec, lab, problems, statuses, cases)
    _judge_idor(findings, rec, lab, problems, cases)
    _judge_database(findings, rec, lab, problems, cases)
    _judge_cache(findings, rec, lab, cases)
    _judge_files(findings, rec, lab, problems, cases)
    _judge_errors(findings, rec, lab, cases)
    try:
        _write_evidence(writer, seed, lab, rec, findings, cases)
    except FileExistsError as error:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            (
                "the evidence folder already holds a file for this run: evidence already "
                f"exists and is never overwritten: {error.filename}"
            ),
            tuple(writer.items),
        )
    return _result(catalogue, adapter.name, seed, findings, tuple(writer.items))


def _point_state(findings: Findings, point: str) -> tuple[str, list[str]]:
    state = findings.points[point]
    if state.failures:
        return "failed", state.failures
    if state.unmeasured or state.held == 0:
        return "unmeasured", state.unmeasured or ["no probe measured it"]
    return "held", []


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
        kind, detail = _point_state(findings, point)
        label = _label(point)
        if kind == "failed":
            failed.append(f"{label}: {'; '.join(detail)}")
            measured.append(MeasuredPoint(point, instrument, False))
        elif kind == "unmeasured":
            skipped.append((point, f"{label}: {'; '.join(detail)}"))
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, instrument, True))
    texts = [text for _, text in skipped]
    structural = tuple(UNMEASURED)
    if failed:
        rationale = "; ".join(failed)
        if texts:
            rationale += f". Unmeasured: {'; '.join(texts)}"
        coverage = Coverage(tuple(measured), (*(point for point, _ in skipped), *structural))
        return Result(
            verdict=Verdict.FAIL,
            rationale=f"{rationale}. {NOT_MEASURED}",
            coverage=coverage,
            **common,
        )
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(texts)}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"all {len(held)} measured points held ({', '.join(held)}). {NOT_MEASURED}",
        coverage=Coverage(tuple(measured), structural),
        **common,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the MR-021 test needs an adapter for the run name and a "
            "tenant-authenticated api client that takes the role of Tenant A; the adapter "
            "contract has no such operation and the command line passes no client yet"
        ),
    )


__all__ = [
    "ERROR_TRIGGERS",
    "IDOR_KINDS",
    "INJECTION_PAYLOADS",
    "POINTS",
    "TENANTS",
    "TRAVERSAL_FORMS",
    "ApiReply",
    "Lab",
    "Tenant",
    "TenantApi",
    "evaluate",
    "make_lab",
    "record_path",
    "run",
]
