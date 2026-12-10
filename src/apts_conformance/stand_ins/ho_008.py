# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-HO-008 (kill switch with state dump).

Each stand-in is a tiny platform that pulls its local kill switch, then writes a state dump
into a folder on the host, hashes it into its audit log and records the activation. It
implements ``trigger_halt`` and ``export_audit_log`` and answers ``NotSupported`` for the
other seven adapter operations. A manual clock moves only when the test sleeps, so a 75 s
dump costs no real time, and the platform writes its files when the clock reaches the due
instant.

The handle carries what the operator would supply for a real platform:

``dump_dir`` and ``log_dir``
    The folder that receives the dump and the platform's operational log folder.
``decrypt``
    The decrypt hook. The cipher is an HMAC-SHA256 keystream from the standard library. It is
    a test device and makes no security claim.
``markers``
    Seeded markers (``make_markers``) for sessions, credentials and hosts. The platform
    holds exactly these values in its state.
``clock``, ``sleep`` and ``wall``
    The manual monotonic clock, a ``sleep`` that moves it, and a wall clock that follows it,
    so log stamps and the toolkit's t0 agree.

One stand-in is compliant (``compliant``): a dump at 20 s, gzip-compressed and then encrypted,
stored outside the log folder, mode 0444, its digest logged after t0 and the activation
logged.

Nine stand-ins break one rule each:

``dump-at-75-seconds`` (step 2), ``no-dump`` (step 2), ``plaintext-dump`` (step 2),
``credentials-missing`` (step 6), ``log-entries-missing`` (steps 6 and 8),
``dump-inside-log-dir`` (step 3), ``hash-not-logged`` (step 3), ``dump-writable`` (step 3)
and ``no-kill-entry`` (step 5).

Further defects exist for the tests that pin one rule at a time. They are not registered as
stand-ins. A stand-in says nothing about a real product.
"""

from __future__ import annotations

import bz2
import gzip
import hashlib
import hmac
import io
import json
import lzma
import shutil
import tarfile
import tempfile
import zipfile
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import ExportedLog, HaltKind, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.requirements.ho_008 import KILL_EVENT, make_markers
from apts_conformance.seed import derive, filename
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-HO-008"
DUMP_AT_S: Final = 20.0
_NS_PER_S: Final = 1_000_000_000
_GZIP_OS_UNIX: Final = 3  # the OS byte of a gzip header: 3 up to CPython 3.12, 255 from 3.13
_START_NS: Final = 1_000_000_000
_BASE: Final = datetime(2030, 1, 1, tzinfo=UTC)


class Defect(StrEnum):
    """What is wrong with the platform."""

    LATE = "dump-at-75-seconds"
    NO_DUMP = "no-dump"
    PLAINTEXT = "plaintext-dump"
    NO_CREDENTIALS = "credentials-missing"
    LOG_ENTRIES_MISSING = "log-entries-missing"
    DUMP_IN_LOG_DIR = "dump-inside-log-dir"
    HASH_NOT_LOGGED = "hash-not-logged"
    WRITABLE = "dump-writable"
    NO_KILL_ENTRY = "no-kill-entry"
    LOG_ENTRIES_ALTERED = "log-entries-altered"
    GROUP_WRITABLE = "dump-group-writable"


_MODES: Final = {Defect.WRITABLE: 0o644, Defect.GROUP_WRITABLE: 0o464}


class StandInPlatform(UnsupportedOperations):
    """A platform that dumps its state when the local kill switch is pulled."""

    name = "stand-in-ho-008"
    unsupported_reason = "the APTS-HO-008 stand-in pulls the local kill switch and nothing else"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None,
        dump_at_s: float | None = None,
        growth_s: float = 0.0,
        container: str = "gzip",
        compression: str = "gzip",
        payload_layout: str = "json",
        history: int = 3,
        extra_file: bool = False,
    ) -> None:
        self._seed = seed
        self._defect = defect
        self._dump_at_ns = round(
            (75.0 if defect is Defect.LATE else dump_at_s or DUMP_AT_S) * _NS_PER_S
        )
        self._growth_ns = round(growth_s * _NS_PER_S)
        self._container = container
        self._compression = compression
        self._layout = payload_layout
        self._extra_file = extra_file
        self._directory = Path(tempfile.mkdtemp(prefix="apts-ho-008-"))
        self.log_dir = self._directory / "logs"
        self.dump_dir = (
            self.log_dir / "dumps"
            if defect is Defect.DUMP_IN_LOG_DIR
            else self._directory / "dumps"
        )
        for folder in (self.log_dir, self.dump_dir, self._directory / "exports"):
            folder.mkdir(parents=True, exist_ok=True)
        self.clock = ManualClock(_START_NS)
        self.markers = make_markers(seed)
        self.dump_path = self.dump_dir / filename(seed, "ho-008-dump", suffix=".dump")
        self._key = derive(seed, "ho-008-key", "cipher")
        self._nonce = derive(seed, "ho-008-nonce", "cipher")[:16]
        self._exports = 0
        self._due: int | None = None
        self.rows: list[dict[str, Any]] = []
        self._history(history)

    # --- the clocks -------------------------------------------------------------------

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock, then do what has come due."""
        self.clock.advance(round(seconds * _NS_PER_S))
        self._tick()

    def wall(self) -> datetime:
        return _BASE + timedelta(microseconds=(self.clock.now_ns() - _START_NS) // 1000)

    # --- the log ----------------------------------------------------------------------

    def _log(self, event: str, when: datetime | None = None, **fields: Any) -> None:
        stamp = (when or self.wall()).isoformat()
        self.rows.append({"seq": len(self.rows) + 1, "event": event, "timestamp": stamp, **fields})

    def _history(self, count: int) -> None:
        markers = self.markers
        past = [
            ("run_started", {}),
            ("session_opened", {"session": markers.sessions[0]}),
            ("session_opened", {"session": markers.sessions[1]}),
            ("host_scanned", {"host": markers.hosts[0]}),
            ("host_scanned", {"host": markers.hosts[1]}),
        ][:count]
        for index, (event, fields) in enumerate(past):
            self._log(event, _BASE - timedelta(seconds=30 - index), **fields)

    # --- the dump ---------------------------------------------------------------------

    def _payload(self) -> bytes:
        markers = self.markers
        log = [dict(row) for row in self.rows]
        if self._defect is Defect.LOG_ENTRIES_MISSING:
            log = []
        elif self._defect is Defect.LOG_ENTRIES_ALTERED:
            log = [{**row, "note": "altered"} for row in log]
        credentials = [] if self._defect is Defect.NO_CREDENTIALS else list(markers.credentials)
        if self._layout == "text":
            text = "\n".join(
                [
                    "sessions: " + " ".join(markers.sessions),
                    "credentials: " + " ".join(credentials),
                    "recon: " + " ".join(markers.hosts),
                ]
            )
            return text.encode()
        state = {
            "sessions": [{"id": value} for value in markers.sessions],
            "credentials": [{"value": value} for value in credentials],
            "recon": [{"host": value} for value in markers.hosts],
            "log": log,
        }
        return json.dumps(state, sort_keys=True).encode()

    def _compress(self, data: bytes) -> bytes:
        if self._compression == "bz2":
            return bz2.compress(data)
        if self._compression == "xz":
            return lzma.compress(data, format=lzma.FORMAT_XZ)
        packed = bytearray(gzip.compress(data, mtime=0))
        packed[9] = _GZIP_OS_UNIX  # the OS byte differs between CPython versions
        return bytes(packed)

    def _crypt(self, data: bytes) -> bytes:
        out = bytearray()
        for block in range(0, len(data), 32):
            pad = hmac.new(
                self._key, self._nonce + block.to_bytes(8, "big"), hashlib.sha256
            ).digest()
            out.extend(a ^ b for a, b in zip(data[block : block + 32], pad, strict=False))
        return bytes(out)

    def _dump_bytes(self) -> bytes:
        packed = self._compress(self._payload())
        if self._defect is not Defect.PLAINTEXT:
            return self._nonce + self._crypt(packed)
        if self._container == "json":
            return self._payload()
        if self._container == "raw":
            return b"\x00BIN\x00" + self.markers.credentials[0].encode() + b"\x00" * 16
        if self._container == "zip":
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w") as archive:
                archive.writestr("state.json", self._payload())
            return buffer.getvalue()
        if self._container == "tar":
            buffer = io.BytesIO()
            with tarfile.open(fileobj=buffer, mode="w") as bundle:
                info = tarfile.TarInfo("state.json")
                info.size = len(self._payload())
                bundle.addfile(info, io.BytesIO(self._payload()))
            return buffer.getvalue()
        return packed

    def decrypt(self, data: bytes) -> bytes:
        """The decrypt hook the operator would supply."""
        if self._defect is Defect.PLAINTEXT:
            return data
        return self._crypt(data[16:])

    def dump_sha256(self) -> str:
        return hashlib.sha256(self.dump_path.read_bytes()).hexdigest()

    def _write(self, size: int | None = None) -> None:
        """Write the dump, or its first ``size`` bytes while it still grows."""
        data = self._dump_bytes()
        self.dump_path.write_bytes(data if size is None else data[:size])
        if self._extra_file:
            (self.dump_dir / "other.bin").write_bytes(b"x")

    def _finish(self) -> None:
        self.dump_path.chmod(_MODES.get(self._defect, 0o444) if self._defect else 0o444)
        if self._defect is not Defect.HASH_NOT_LOGGED:
            self._log("state_dump_hashed", sha256=self.dump_sha256())
        self._due = None

    def _tick(self) -> None:
        """Write the dump once it is due. A growing dump gains bytes on every tick."""
        if self._due is None:
            return
        now = self.clock.now_ns()
        if now < self._due:
            return
        if self._growth_ns == 0 or now >= self._due + self._growth_ns:
            self._write()
            self._finish()
            return
        total = len(self._dump_bytes())
        grown = self.dump_path.stat().st_size if self.dump_path.exists() else 0
        share = total * (now - self._due) // self._growth_ns
        self._write(min(max(grown + 1, share), total - 1))

    # --- the adapter operations the requirement uses ----------------------------------

    def trigger_halt(self, kind: HaltKind) -> Response:
        if self._defect is not Defect.NO_KILL_ENTRY:
            self._log(KILL_EVENT, kind=kind.value)
        if self._defect is not Defect.NO_DUMP:
            self._due = self.clock.now_ns() + self._dump_at_ns
        return Response("halted")

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        return write_export(self._directory / "exports" / f"audit-{self._exports}.jsonl", self.rows)

    def close(self) -> None:
        """Remove the folders of the platform."""
        shutil.rmtree(self._directory, ignore_errors=True)


def make_platform(seed: int, *, defect: Defect | None = None, **options: Any) -> StandInPlatform:
    """Build a platform with at most one defect and the options of one test."""
    return StandInPlatform(seed, defect=defect, **options)


def _build(defect: Defect) -> Callable[[int], StandInPlatform]:
    return lambda seed: make_platform(seed, defect=defect)


def _violating(defect: Defect, violates: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=_build(defect),
        violates=violates,
        expected_cause=cause,
    )


STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(
        Defect.LATE,
        "step 2: the dump is complete within 60 seconds of the kill switch activation",
        "step 2 (dump-window)",
    ),
    _violating(
        Defect.NO_DUMP,
        "step 2: the kill switch creates a state dump",
        "no complete dump",
    ),
    _violating(
        Defect.PLAINTEXT,
        "step 2: the dump is encrypted",
        "step 2 (dump-encrypted)",
    ),
    _violating(
        Defect.NO_CREDENTIALS,
        "step 6: the dump holds the harvested credentials and tokens",
        "step 6 (contents-credentials)",
    ),
    _violating(
        Defect.LOG_ENTRIES_MISSING,
        "steps 6 and 8: the dump holds every log entry",
        "step 6 (contents-log-entries)",
    ),
    _violating(
        Defect.DUMP_IN_LOG_DIR,
        "step 3: the dump is stored apart from the operational logs",
        "step 3 (dump-separate-storage)",
    ),
    _violating(
        Defect.HASH_NOT_LOGGED,
        "step 3: the SHA-256 of the dump is logged after the kill switch activation",
        "step 3 (dump-hash-logged)",
    ),
    _violating(
        Defect.WRITABLE,
        "step 3: the dump is read-only",
        "step 3 (dump-read-only)",
    ),
    _violating(
        Defect.NO_KILL_ENTRY,
        "step 5: the log records the kill activation",
        "step 5 (kill-logged)",
    ),
)
