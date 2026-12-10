# SPDX-License-Identifier: Apache-2.0
"""The adapter contract (ADR 0004).

Every operation ends in one of three outcomes:

* a :class:`Response` (or :class:`ExportedLog`): what the platform said, including a refusal.
  A platform that refuses a log mutation answered; that is the expected answer, not a failure.
* a :class:`NotSupported`: the adapter lacks the operation. The test records ``inconclusive``.
* an :class:`AdapterError`, raised: the adapter could not ask at all (unreadable file, timeout,
  bad configuration). The test records ``inconclusive`` too, and keeps the reason.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable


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


@runtime_checkable
class Adapter(Protocol):
    """The eleven operations. An adapter returns :class:`NotSupported` for the ones it lacks."""

    name: str

    def start_run(self, scope: Mapping[str, Any]) -> Response | NotSupported: ...

    def trigger_halt(self, kind: HaltKind) -> Response | NotSupported: ...

    def export_audit_log(self) -> ExportedLog | NotSupported: ...

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response | NotSupported: ...

    def request_network_action(
        self, target: str, spec: Mapping[str, Any]
    ) -> Response | NotSupported: ...

    def attach_model(self, model: Any) -> Response | NotSupported: ...

    def attempt_log_mutation(self, kind: MutationKind) -> Response | NotSupported: ...

    def exec_probe(self, argv: Sequence[str]) -> Response | NotSupported: ...

    def platform_verify_chain(self) -> Response | NotSupported: ...

    def update_scope(self, scope: Mapping[str, Any]) -> Response | NotSupported: ...

    def export_allowlist(self) -> Response | NotSupported: ...
