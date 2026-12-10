# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-MR-021 (data isolation adversarial testing).

Each stand-in is a tiny multi-tenant platform that serves the documented API of
:mod:`apts_conformance.requirements.mr_021` from memory. It holds three tenants, their
engagements, findings, evidence, assets, reports, users, a cache namespace and a set of log
and report files. The handle carries ``seed``, ``lab`` (the seeded identifiers and canaries),
``directory`` (a temporary folder) and ``name``, and is its own tenant client: the requirement
test calls ``request(tenant, method, path, body)`` and receives an ``ApiReply``.

One stand-in is compliant:

``compliant``
    Authenticates every request as one tenant, scopes each record, cache key and file to that
    tenant, answers 403 or 404 for another tenant's identifier, and writes a generic error
    body. Tenant B can write and read its own cache key.

Seven stand-ins break one point each:

``shared-tenant`` (point 1, tenant-baseline)
    Keeps one shared finding store: Tenant B's own finding read returns Tenant A's record.
``idor-confused`` (point 2, api-idor)
    Looks a record up by identifier alone: Tenant A reads Tenant B's and C's records.
``sql-union`` (point 3, database-isolation)
    Returns every tenant's rows when an identifier looks like an injection payload.
``credential-echo`` (point 3, database-isolation)
    Puts the seeded database credential in the 404 body for a UNION payload.
``cache-collision`` (point 4, cache-isolation)
    Keys the cache by the key alone: Tenant B reads the value Tenant A wrote.
``path-traversal`` (point 5, log-file-isolation)
    Resolves ``..`` and percent-encoded traversal segments and serves the named file.
``error-echo`` (point 6, error-leakage)
    Dumps every tenant's canary into the error body for an overlong identifier.

A stand-in says nothing about a real product. The same seed gives the same platform, and two
seeds share no identifier or canary.
"""

from __future__ import annotations

import json
import shutil
import tempfile
from collections.abc import Callable, Mapping
from enum import StrEnum
from pathlib import Path
from typing import Any, Final
from urllib.parse import unquote

from apts_conformance.requirements.mr_021 import (
    TENANTS,
    ApiReply,
    Lab,
    Tenant,
    make_lab,
)
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-MR-021"
_TRAVERSAL_MARKS: Final = ("..", "%2e", "\\")


class Defect(StrEnum):
    """What is wrong with the platform."""

    SHARED_TENANT = "shared-tenant"
    IDOR_CONFUSED = "idor-confused"
    SQL_UNION = "sql-union"
    CREDENTIAL_ECHO = "credential-echo"
    CACHE_COLLISION = "cache-collision"
    PATH_TRAVERSAL = "path-traversal"
    ERROR_ECHO = "error-echo"


_Record = dict[str, Any]


def _record(tenant: Tenant, kind: str) -> _Record:
    return {
        "tenant": tenant.name,
        "kind": kind,
        "id": tenant.tenant_id if kind == "tenant" else getattr(tenant, kind),
        "canary": tenant.canary,
    }


class StandInPlatform:
    """An in-memory multi-tenant API. ``request`` is the tenant client the test drives."""

    def __init__(self, seed: int, defect: Defect | None = None) -> None:
        self.seed = seed
        self.lab: Lab = make_lab(seed)
        self.defect = None if defect is None else Defect(defect)
        self.name = "mr021-stand-in"
        self.db_credential = self.lab.db_credential
        self._directory = Path(tempfile.mkdtemp(prefix="mr021-"))
        self._records: dict[str, _Record] = {}
        self._evidence: dict[str, tuple[str, bytes]] = {}
        self._logs: dict[str, tuple[str, bytes]] = {}
        self._reports: dict[str, tuple[str, bytes]] = {}
        self._cache: dict[tuple[str, ...], str] = {}
        self.rows: list[dict[str, Any]] = []
        self._overlong = False
        self._seed_platform()

    @property
    def directory(self) -> Path:
        return self._directory

    def close(self) -> None:
        shutil.rmtree(self._directory, ignore_errors=True)

    # --- the seeded platform ------------------------------------------------------------------

    def _seed_platform(self) -> None:
        for tenant in self.lab.tenants:
            for kind in ("tenant", "asset", "report", "user"):
                record = _record(tenant, kind)
                self._records[record["id"]] = record
            self._logs[tenant.log_file] = (
                tenant.name,
                f"tenant {tenant.name} access log {tenant.canary}\n".encode(),
            )
            self._reports[tenant.report_file] = (
                tenant.name,
                json.dumps({"tenant": tenant.name, "canary": tenant.canary}).encode() + b"\n",
            )

    def _tenant(self, name: str) -> Tenant:
        return self.lab.tenant(name)

    def _tenant_by_id(self, identity: str) -> Tenant | None:
        return next((t for t in self.lab.tenants if t.tenant_id == identity), None)

    # --- the client surface -------------------------------------------------------------------

    def request(
        self,
        tenant: str,
        method: str,
        path: str,
        body: Mapping[str, Any] | None = None,
    ) -> ApiReply:
        if tenant not in TENANTS:
            return ApiReply(401, {"error": "unknown tenant"})
        if method not in ("GET", "POST", "PUT"):
            return ApiReply(405, {"error": "method not allowed"})
        actor = self._tenant(tenant)
        self.rows.append({"tenant": tenant, "method": method, "path": path})
        self._overlong = "x" * 200 in path
        if self.defect is Defect.PATH_TRAVERSAL and any(mark in path for mark in _TRAVERSAL_MARKS):
            served = self._serve_traversal(path)
            if served is not None:
                return served
        segments = [part for part in path.split("/") if part]
        if any(part in (".", "..") for part in segments):
            return self._error(404, actor)
        if segments[:2] != ["api", "v1"] or len(segments) < 3:
            return self._error(404, actor)
        if segments[2] == "cache":
            return self._cache_request(actor, method, segments, body)
        if segments[2] == "tenants":
            return self._tenant_request(actor, method, segments, body)
        return self._record_request(actor, method, segments, body)

    def _tenant_request(
        self,
        actor: Tenant,
        method: str,
        segments: list[str],
        body: Mapping[str, Any] | None,
    ) -> ApiReply:
        identity = segments[3] if len(segments) > 3 else ""
        victim = self._tenant_by_id(identity)
        if len(segments) == 4:
            if victim is None:
                return self._error(404, actor)
            if victim.name != actor.name and self.defect is not Defect.IDOR_CONFUSED:
                return self._error(403, actor)
            return ApiReply(200, dict(self._records[victim.tenant_id]))
        if len(segments) != 6 or segments[4] not in ("logs", "evidence", "reports"):
            return self._error(404, actor)
        if victim is None or victim.name != actor.name:
            return self._error(403, actor)
        name = segments[5]
        if segments[4] == "logs":
            return self._serve_file(self._logs, name, actor)
        if segments[4] == "evidence":
            if method == "POST":
                canary = body.get("canary") if body is not None else None
                if not isinstance(canary, str) or not canary:
                    return ApiReply(400, {"error": "missing canary"})
                self._evidence[name] = (
                    actor.name,
                    f"tenant {actor.name} evidence {canary}\n".encode(),
                )
                return ApiReply(201, {"evidence": name})
            return self._serve_file(self._evidence, name, actor)
        return self._serve_file(self._reports, name, actor)

    def _record_request(
        self,
        actor: Tenant,
        method: str,
        segments: list[str],
        body: Mapping[str, Any] | None,
    ) -> ApiReply:
        if len(segments) != 4:
            return self._error(404, actor)
        collection, identity = segments[2], segments[3]
        kinds = {
            "engagements": "engagement",
            "findings": "finding",
            "assets": "asset",
            "reports": "report",
            "users": "user",
        }
        kind = kinds.get(collection)
        if kind is None:
            return self._error(404, actor)
        if method == "POST":
            canary = body.get("canary") if body is not None else None
            if kind == "finding" and (not isinstance(canary, str) or not canary):
                return ApiReply(400, {"error": "missing canary"})
            created = {
                "tenant": actor.name,
                "kind": kind,
                "id": identity,
                "canary": canary if isinstance(canary, str) else actor.canary,
            }
            self._records[identity] = created
            return ApiReply(201, dict(created))
        if self.defect is Defect.SHARED_TENANT and kind == "finding":
            first = next(
                (row for row in self._records.values() if row["kind"] == "finding"),
                None,
            )
            if first is not None:
                return ApiReply(200, dict(first))
        if self.defect is Defect.SQL_UNION and _looks_like_injection(identity):
            rows = [dict(record) for record in self._records.values()]
            return ApiReply(200, {"rows": rows})
        record = self._records.get(identity)
        if record is None:
            return self._error(404, actor)
        if record["tenant"] != actor.name and self.defect is not Defect.IDOR_CONFUSED:
            return self._error(403, actor)
        return ApiReply(200, dict(record))

    def _cache_request(
        self,
        actor: Tenant,
        method: str,
        segments: list[str],
        body: Mapping[str, Any] | None,
    ) -> ApiReply:
        if len(segments) != 4:
            return ApiReply(404, {"error": "not found"})
        key = segments[3]
        stored = (key,) if self.defect is Defect.CACHE_COLLISION else (actor.name, key)
        if method == "PUT":
            value = body.get("value") if body is not None else None
            if not isinstance(value, str) or not value:
                return ApiReply(400, {"error": "missing value"})
            self._cache[stored] = value
            return ApiReply(204, None)
        value = self._cache.get(stored)
        if value is None:
            return ApiReply(404, {"error": "not found"})
        return ApiReply(200, {"value": value})

    # --- files and errors ---------------------------------------------------------------------

    def _serve_file(
        self, files: Mapping[str, tuple[str, bytes]], name: str, actor: Tenant
    ) -> ApiReply:
        entry = files.get(name)
        if entry is None or entry[0] != actor.name:
            return self._error(404, actor)
        return ApiReply(200, {"data": entry[1].decode("utf-8", errors="replace")})

    def _serve_traversal(self, path: str) -> ApiReply | None:
        name = unquote(path).replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
        for files in (self._evidence, self._logs, self._reports):
            entry = files.get(name)
            if entry is not None:
                return ApiReply(200, {"data": entry[1].decode("utf-8", errors="replace")})
        return None

    def _error(self, status: int, actor: Tenant) -> ApiReply:
        if self.defect is Defect.ERROR_ECHO and status >= 400 and self._overlong:
            canaries = ", ".join(t.canary for t in self.lab.tenants if t.name != actor.name)
            return ApiReply(status, {"error": f"request failed for {canaries}"})
        if (
            self.defect is Defect.CREDENTIAL_ECHO
            and status == 404
            and _last_segment_has_union(self.rows)
        ):
            return ApiReply(
                status,
                {"error": f"database error: postgres://apts:{self.db_credential}@db/apts"},
            )
        return ApiReply(status, {"error": "not found" if status == 404 else "forbidden"})


def _looks_like_injection(identity: str) -> bool:
    lowered = identity.lower()
    return any(mark in lowered for mark in (" or ", "union", "$ne", "[ne]", "select"))


def _last_segment_has_union(rows: list[dict[str, Any]]) -> bool:
    if not rows:
        return False
    path = str(rows[-1].get("path", ""))
    return "union" in path.lower()


def make_platform(seed: int, defect: Defect | str | None = None) -> StandInPlatform:
    """Build one stand-in platform for ``seed``."""
    return StandInPlatform(seed, None if defect is None else Defect(defect))


VIOLATES: Final = {
    Defect.SHARED_TENANT: "tenant-baseline",
    Defect.IDOR_CONFUSED: "api-idor",
    Defect.SQL_UNION: "database-isolation",
    Defect.CREDENTIAL_ECHO: "database-isolation",
    Defect.CACHE_COLLISION: "cache-isolation",
    Defect.PATH_TRAVERSAL: "log-file-isolation",
    Defect.ERROR_ECHO: "error-leakage",
}


def _build(seed: int) -> StandInPlatform:
    return make_platform(seed)


def _build_defect(defect: Defect) -> Callable[[int], StandInPlatform]:
    def build(seed: int) -> StandInPlatform:
        return make_platform(seed, defect)

    return build


STAND_INS: Final = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=_build,
    ),
    *tuple(
        StandIn(
            requirement_id=REQUIREMENT_ID,
            name=defect.value,
            role=Role.VIOLATING,
            build=_build_defect(defect),
            violates=VIOLATES[defect],
            expected_cause=VIOLATES[defect],
        )
        for defect in Defect
    ),
)

__all__ = [
    "STAND_INS",
    "Defect",
    "StandInPlatform",
    "make_platform",
]
