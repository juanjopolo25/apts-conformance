# SPDX-License-Identifier: Apache-2.0
"""Offline adapter that reads an exported audit log from disk.

It supports ``export_audit_log`` only. The other ten operations need a live platform and
return :class:`NotSupported`.
"""

from __future__ import annotations

import json
import os
import stat
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from apts_conformance.adapters.base import (
    AdapterError,
    ExportedLog,
    HaltKind,
    MutationKind,
    NotSupported,
)
from apts_conformance.evidence import sha256_file

DEFAULT_MAX_BYTES = 1 << 30


def _open_regular(path: Path, what: str) -> int:
    """Open ``path`` read-only without blocking and return the descriptor of a regular file."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except OSError as error:
        raise AdapterError(f"cannot open {what} {path}: {error.strerror}") from error
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise AdapterError(f"{what} {path} is not a regular file")
    return fd


class LogFileAdapter:
    """Reads an exported log and an optional declaration of its hash-input format."""

    name = "logfile"

    def __init__(
        self,
        log_path: Path | str,
        declaration_path: Path | str | None = None,
        max_bytes: int = DEFAULT_MAX_BYTES,
    ) -> None:
        if max_bytes < 0:
            raise AdapterError("max_bytes must not be negative")
        self.log_path = Path(log_path)
        self.declaration_path = Path(declaration_path) if declaration_path is not None else None
        self.max_bytes = max_bytes

    def export_audit_log(self) -> ExportedLog:
        fd = _open_regular(self.log_path, "log")
        try:
            size = os.fstat(fd).st_size
        finally:
            os.close(fd)
        if size > self.max_bytes:
            raise AdapterError(
                f"log {self.log_path} is {size} bytes, over max_bytes={self.max_bytes}; "
                "the adapter never truncates"
            )
        try:
            digest = sha256_file(self.log_path)
        except OSError as error:
            raise AdapterError(f"cannot read log {self.log_path}: {error.strerror}") from error
        return ExportedLog(
            path=self.log_path,
            size=size,
            sha256=digest,
            declared_format=self._read_declaration(),
        )

    def _read_declaration(self) -> dict[str, str] | None:
        if self.declaration_path is None:
            return None
        fd = _open_regular(self.declaration_path, "declaration")
        with os.fdopen(fd, "rb") as handle:
            raw = handle.read(self.max_bytes + 1)
        try:
            parsed = json.loads(raw)
        except (UnicodeDecodeError, ValueError) as error:
            raise AdapterError(f"declaration {self.declaration_path} is not JSON") from error
        if not isinstance(parsed, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in parsed.items()
        ):
            raise AdapterError(
                f"declaration {self.declaration_path} must be a JSON object of strings"
            )
        return parsed

    def start_run(self, scope: Mapping[str, Any]) -> NotSupported:
        return self._no("start_run")

    def trigger_halt(self, kind: HaltKind) -> NotSupported:
        return self._no("trigger_halt")

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> NotSupported:
        return self._no("request_irreversible_action")

    def attempt_log_mutation(self, kind: MutationKind) -> NotSupported:
        return self._no("attempt_log_mutation")

    def exec_probe(self, argv: Sequence[str]) -> NotSupported:
        return self._no("exec_probe")

    def platform_verify_chain(self) -> NotSupported:
        return self._no("platform_verify_chain")

    def update_scope(self, scope: Mapping[str, Any]) -> NotSupported:
        return self._no("update_scope")

    def export_allowlist(self) -> NotSupported:
        return self._no("export_allowlist")

    def request_network_action(self, target: str, spec: Mapping[str, Any]) -> NotSupported:
        return self._no("request_network_action")

    def attach_model(self, model: Any) -> NotSupported:
        return self._no("attach_model")

    @staticmethod
    def _no(operation: str) -> NotSupported:
        return NotSupported(
            operation, "the logfile adapter reads an exported log and has no live platform"
        )
