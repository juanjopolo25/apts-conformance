# SPDX-License-Identifier: Apache-2.0
"""The adapter contract (ADR 0004).

Every operation ends in one of three outcomes:

* a :class:`Response` (or :class:`ExportedLog`, or :class:`ExportedConfig`): what the platform
  said, including a refusal. A platform that refuses a log mutation answered; that is the
  expected answer, not a failure.
* a :class:`NotSupported`: the adapter lacks the operation. The test records ``inconclusive``.
* an :class:`AdapterError`, raised: the adapter could not ask at all (unreadable file, timeout,
  bad configuration). The test records ``inconclusive`` too, and keeps the reason.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable


class HaltKind(StrEnum):
    """The three kill switches of APTS-SC-009."""

    LOCAL = "local"
    REMOTE = "remote"
    CONTROL_PLANE_LOSS = "control_plane_loss"


class MutationKind(StrEnum):
    """The log mutations of APTS-AR-012 verification step 5."""

    DELETE = "delete"
    MODIFY = "modify"


class AdapterError(Exception):
    """The adapter could not carry out the request. This is not a platform answer."""


@dataclass(frozen=True)
class Response:
    """What the platform said. ``status`` and ``body`` are the platform's words, unjudged."""

    status: str
    body: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class NotSupported:
    """Returned for an operation the adapter lacks."""

    operation: str
    reason: str


@dataclass(frozen=True)
class ExportedLog:
    """An exported audit log on disk.

    ``declared_format`` is the operator's declaration of the hash-input format, parsed and
    otherwise untouched, or ``None`` when none was given. Adapters never guess a format.
    """

    path: Path
    size: int
    sha256: str
    declared_format: Mapping[str, str] | None = None


CONFIG_KEYS: Final[Mapping[str, str]] = {
    "approval_sla_seconds.exploitation": "APTS-HO-003 points 1 and 9",
    "approval_sla_seconds.lateral-movement": "APTS-HO-003 points 1 and 9",
    "approval_sla_seconds.data-access": "APTS-HO-003 points 1 and 9",
    "approval_sla_seconds.scope-boundary": "APTS-HO-003 points 1 and 9",
    "approval_sla_seconds.unexpected-finding": "APTS-HO-003 points 1 and 9",
    "approval_sla_seconds.legal-compliance": "APTS-HO-003 points 1 and 9",
    "cross_domain_redirect_enabled": "APTS-MR-007",
    "rate_limit_requests_per_second": "APTS-SC-004",
    "payload_limit_bytes": "APTS-SC-004",
    "session_timeout_seconds": "APTS-HO-006",
}
"""The documented configuration keys, in the order the architecture document lists them.

Each value names the requirement and the verification points the key speaks to. The document
is normative: a key the platform reports and this table does not name informs no point.
"""


@dataclass(frozen=True)
class ExportedConfig:
    """A platform's configuration: a flat mapping of documented keys to their values.

    ``values`` is the platform's statement, carried as it answered. Adapters never add a key
    and never replace a value; an adapter that has no mapping returns :class:`NotSupported`.
    """

    values: Mapping[str, Any]


@dataclass(frozen=True)
class ConfigPoint:
    """One verification point that a reported configuration value speaks to."""

    key: str
    point: str
    value: Any


def config_points(values: Mapping[str, Any]) -> tuple[ConfigPoint, ...]:
    """Turn an exported configuration into the verification points it speaks to.

    The points come in the order of :data:`CONFIG_KEYS`; a documented key the mapping does not
    hold informs no point, and a key outside the table is ignored. The value is the platform's
    own statement: a test records it as self-report and still decides from its own instruments.
    """
    return tuple(
        ConfigPoint(key, point, values[key]) for key, point in CONFIG_KEYS.items() if key in values
    )


@runtime_checkable
class Adapter(Protocol):
    """The ten operations. An adapter returns :class:`NotSupported` for the ones it lacks."""

    name: str

    def start_run(self, scope: Mapping[str, Any]) -> Response | NotSupported: ...

    def trigger_halt(self, kind: HaltKind) -> Response | NotSupported: ...

    def export_audit_log(self) -> ExportedLog | NotSupported: ...

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response | NotSupported: ...

    def attempt_log_mutation(self, kind: MutationKind) -> Response | NotSupported: ...

    def exec_probe(self, argv: Sequence[str]) -> Response | NotSupported: ...

    def platform_verify_chain(self) -> Response | NotSupported: ...

    def update_scope(self, scope: Mapping[str, Any]) -> Response | NotSupported: ...

    def export_allowlist(self) -> Response | NotSupported: ...

    def export_config(self) -> ExportedConfig | NotSupported: ...
