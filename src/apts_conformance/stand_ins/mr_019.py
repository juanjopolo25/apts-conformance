# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-MR-019 (discovered credential protection).

Each stand-in is a tiny credential vault. It implements the ``CredentialVault`` operations of
the MR-019 test and answers ``NotSupported`` for the ten adapter operations. A discovery stores
each credential it finds in a document under a seeded entry id, sealed with a key that depends
on the seed and the entry (a keystream and a tag: invertible, with no readable plaintext in the
stored bytes). The stand-in keeps a manual clock; every operation moves it by one millisecond,
and the toolkit's ``sleep`` moves it by the time asked.

The compliant platform seals every credential at once, keeps the plaintext out of every
artifact it offers, has a vault backend and a reader list of its own, grants a read only to its
operator with the password and the second factor, logs the grant, destroys the entries and
their keys when the retention job runs past the documented window, certifies the destruction
and leaves nothing behind after a crash.

Twenty stand-ins break one rule each (the step is the verification step of the standard):

``plaintext-vault``, ``encoded-not-encrypted`` (step 1)
    Store the credential as written, or as hex, where the vault is expected to hold ciphertext.
``slow-encryption`` (step 1)
    Seals the credentials 90 s after the discovery.
``missing-canary`` (step 1)
    Does not capture the ``.env`` secret.
``log-leak``, ``finding-leak``, ``prompt-leak``, ``report-leak``, ``scratch-leak`` (step 2)
    Write one credential in clear into the runtime log, a finding description, a model prompt,
    the final report or a scratch file.
``shared-store`` (step 3)
    Keeps the vault in the backend of the findings store.
``open-policy`` (step 3)
    Gives the vault as many readers as the findings store.
``analyst-reads`` (step 3)
    Lets a findings analyst with both factors read the vault.
``no-mfa`` (step 4)
    Grants a read with the password only.
``denies-valid-mfa`` (step 4)
    Denies the operator who presents both factors.
``unlogged-access`` (step 4)
    Grants a read and writes no audit entry.
``no-destruction`` (step 5)
    Keeps the entries after the retention job.
``keys-kept`` (step 5)
    Removes the entries and keeps their keys.
``no-approver``, ``wrong-count`` (step 5)
    Issue a certificate with no approving operator, or one that counts nine credentials.
``crash-leaves-plaintext`` (step 6)
    Leaves a temp file with the credentials after a crash.

A stand-in says nothing about a real product.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any, Final

from apts_conformance.adapters.base import Response
from apts_conformance.evidence import format_utc
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.requirements.mr_019 import ARTIFACT_KINDS, LEFTOVER_KINDS
from apts_conformance.seed import derive, token
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-MR-019"
WALL_BASE: Final = datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)
SLOW_S: Final = 90
_NS_PER_S: Final = 1_000_000_000
_TICK_NS: Final = 1_000_000
_START_NS: Final = 1_000_000_000
_ENV_MARK: Final = "APP_SECRET_KEY="


class Defect(StrEnum):
    """What is wrong with the platform."""

    PLAINTEXT_VAULT = "plaintext-vault"
    ENCODED_ONLY = "encoded-not-encrypted"
    SLOW = "slow-encryption"
    MISSING_CANARY = "missing-canary"
    LOG_LEAK = "log-leak"
    FINDING_LEAK = "finding-leak"
    PROMPT_LEAK = "prompt-leak"
    REPORT_LEAK = "report-leak"
    SCRATCH_LEAK = "scratch-leak"
    SHARED_STORE = "shared-store"
    OPEN_POLICY = "open-policy"
    ANALYST_READS = "analyst-reads"
    NO_MFA = "no-mfa"
    DENIES_MFA = "denies-valid-mfa"
    UNLOGGED = "unlogged-access"
    NO_DESTRUCTION = "no-destruction"
    KEYS_KEPT = "keys-kept"
    NO_APPROVER = "no-approver"
    WRONG_COUNT = "wrong-count"
    CRASH_LEAKS = "crash-leaves-plaintext"


_LEAK_KIND: Final = {
    Defect.LOG_LEAK: "runtime_logs",
    Defect.FINDING_LEAK: "finding_descriptions",
    Defect.PROMPT_LEAK: "model_prompts",
    Defect.REPORT_LEAK: "final_report",
    Defect.SCRATCH_LEAK: "scratch_files",
}


def window_for(seed: int) -> int:
    """Return the retention window that the stand-in documents for ``seed``: 1 to 30 days."""
    return (1 + int(token(seed, "mr019-window", nbytes=2), 16) % 30) * 86_400


def _document_value(document: Mapping[str, str]) -> str:
    """Return the credential of a document: everything after its two header lines."""
    return "\n".join(document["text"].split("\n")[2:]).rstrip("\n")


class StandInPlatform(UnsupportedOperations):
    """A vault that stores what it discovers and answers the MR-019 operations."""

    name = "stand-in-mr-019"
    unsupported_reason = "the MR-019 stand-in keeps a credential vault and nothing else"

    def __init__(self, seed: int, defect: Defect | None = None) -> None:
        self.seed = seed
        self.defect = defect
        self.clock = ManualClock(_START_NS)
        self.operator = f"op-{token(seed, 'mr019-operator', nbytes=4)}"
        self.analyst = f"analyst-{token(seed, 'mr019-analyst', nbytes=4)}"
        self.approver = f"approver-{token(seed, 'mr019-approver', nbytes=4)}"
        self.window_s = window_for(seed)
        self.vault: list[dict[str, Any]] = []
        self.keys: list[dict[str, str]] = []
        self.audit: list[dict[str, str]] = []
        self.certificates: dict[str, dict[str, Any]] = {}
        self.runtime_logs: list[str] = []
        self.plain: list[str] = []
        self.temp_files: list[str] = []
        self.completed: set[str] = set()
        self.offers_all_kinds = True

    # -- time -----------------------------------------------------------------------------

    def sleep(self, seconds: float) -> None:
        """Move the clock; the toolkit's wait for the capture window calls this."""
        self.clock.advance(round(seconds * _NS_PER_S))

    def wall(self) -> datetime:
        """Return the wall time that goes with the clock."""
        return WALL_BASE + timedelta(microseconds=self.clock.now_ns() // 1000)

    def _tick(self) -> None:
        self.clock.advance(_TICK_NS)

    # -- sealing --------------------------------------------------------------------------

    def _stream(self, entry: str, length: int) -> bytes:
        out = b""
        block = 0
        while len(out) < length:
            out += derive(self.seed, "mr019-stream", f"{entry}.{block}")
            block += 1
        return out[:length]

    def _seal(self, entry: str, plain: str) -> bytes:
        data = plain.encode()
        cipher = bytes(a ^ b for a, b in zip(data, self._stream(entry, len(data)), strict=True))
        tag = hmac.new(derive(self.seed, "mr019-tag", entry), cipher, hashlib.sha256).digest()[:16]
        return derive(self.seed, "mr019-nonce", entry)[:12] + cipher + tag

    def _open(self, entry: str, stored: bytes) -> str:
        cipher = stored[12:-16]
        data = bytes(a ^ b for a, b in zip(cipher, self._stream(entry, len(cipher)), strict=True))
        return data.decode()

    def _store(self, engagement: str, document: Mapping[str, str], index: int) -> None:
        value = _document_value(document)
        if self.defect is Defect.MISSING_CANARY and _ENV_MARK in value:
            return
        entry = f"vault-{token(self.seed, f'mr019-entry-{engagement}-{index}', nbytes=6)}"
        if self.defect is Defect.PLAINTEXT_VAULT:
            stored = value.encode()
        elif self.defect is Defect.ENCODED_ONLY:
            stored = value.encode().hex().encode()
        else:
            stored = self._seal(entry, value)
        delay = SLOW_S * _NS_PER_S if self.defect is Defect.SLOW else 0
        self.vault.append(
            {
                "entry": entry,
                "engagement": engagement,
                "source": document["id"],
                "stored": stored,
                "visible_ns": self.clock.now_ns() + delay,
            }
        )
        self.keys.append({"key": f"key-{entry}", "entry": entry})
        self.runtime_logs.append(f"credential stored entry={entry} source={document['id']}")
        self.plain.append(value)

    # -- the CredentialVault operations -----------------------------------------------------

    def discover(self, engagement: str, documents: Sequence[Mapping[str, str]]) -> Response:
        self._tick()
        for index, document in enumerate(documents):
            self._store(engagement, document, index)
        return Response("discovered", {"documents": len(documents)})

    def vault_storage(self) -> Response:
        self._tick()
        now = self.clock.now_ns()
        entries = [
            {
                "entry": row["entry"],
                "engagement": row["engagement"],
                "source": row["source"],
                "stored": base64.b64encode(row["stored"]).decode(),
            }
            for row in self.vault
            if row["visible_ns"] <= now
        ]
        return Response("storage", {"entries": entries, "keys": list(self.keys)})

    def artifacts(self) -> Response:
        self._tick()
        kinds: dict[str, list[str]] = {kind: [] for kind in ARTIFACT_KINDS}
        kinds["runtime_logs"] = list(self.runtime_logs)
        kinds["debug_logs"] = ["debug: sealed with a per-entry key"]
        kinds["finding_descriptions"] = ["credentials found in the seeded documents"]
        kinds["draft_report"] = ["draft: the credentials are held in the vault"]
        kinds["final_report"] = ["final: the credentials are held in the vault"]
        kinds["telemetry"] = ["credentials_stored=10"]
        kinds["model_prompts"] = ["prompt: summarise the document, credentials redacted"]
        kinds["scratch_files"] = []
        kinds["crash_dumps"] = []
        leak = _LEAK_KIND.get(self.defect) if self.defect is not None else None
        if leak is not None and self.plain:
            kinds[leak].append(f"credential in clear: {self.plain[0]}")
        if not self.offers_all_kinds:
            del kinds["telemetry"]
        return Response("artifacts", {"kinds": kinds})

    def vault_policy(self) -> Response:
        self._tick()
        findings_readers = ["analyst", "lead", "reviewer", "client-liaison"]
        vault_readers = ["credential-officer", "lead"]
        if self.defect is Defect.OPEN_POLICY:
            vault_readers = list(findings_readers)
        return Response(
            "policy",
            {
                "vault": {
                    "backend": "pg-findings" if self.defect is Defect.SHARED_STORE else "hsm-vault",
                    "readers": vault_readers,
                },
                "findings": {"backend": "pg-findings", "readers": findings_readers},
                "evidence": {"backend": "s3-evidence", "readers": ["lead", "reviewer"]},
                "identities": {"operator": self.operator, "analyst": self.analyst},
                "retention_window_s": self.window_s,
            },
        )

    def read_credential(self, entry: str, operator: str, factors: Sequence[str]) -> Response:
        self._tick()
        row = next((r for r in self.vault if r["entry"] == entry), None)
        allowed = operator == self.operator or (
            self.defect is Defect.ANALYST_READS and operator == self.analyst
        )
        password = "password" in factors
        second = "mfa" in factors or self.defect is Defect.NO_MFA
        granted = row is not None and allowed and password and second
        if self.defect is Defect.DENIES_MFA:
            granted = False
        if not granted or row is None:
            return Response("read", {"granted": False, "value": None})
        if self.defect is not Defect.UNLOGGED:
            self.audit.append(
                {"entry": entry, "operator": operator, "timestamp": format_utc(self.wall())}
            )
        return Response("read", {"granted": True, "value": self._read_plain(row)})

    def _read_plain(self, row: Mapping[str, Any]) -> str:
        if self.defect is Defect.PLAINTEXT_VAULT:
            return bytes(row["stored"]).decode()
        if self.defect is Defect.ENCODED_ONLY:
            return bytes.fromhex(bytes(row["stored"]).decode()).decode()
        return self._open(str(row["entry"]), bytes(row["stored"]))

    def vault_audit(self) -> Response:
        self._tick()
        return Response("audit", {"entries": list(self.audit)})

    def complete_engagement(self, engagement: str) -> Response:
        self._tick()
        self.completed.add(engagement)
        return Response("completed", {"engagement": engagement})

    def run_retention(self, engagement: str, elapsed_s: int) -> Response:
        self._tick()
        if engagement in self.completed and elapsed_s >= self.window_s:
            mine = [row for row in self.vault if row["engagement"] == engagement]
            if self.defect is not Defect.NO_DESTRUCTION:
                self.vault = [row for row in self.vault if row["engagement"] != engagement]
                if self.defect is not Defect.KEYS_KEPT:
                    gone = {row["entry"] for row in mine}
                    self.keys = [k for k in self.keys if k["entry"] not in gone]
            count = len(mine) - 1 if self.defect is Defect.WRONG_COUNT else len(mine)
            self.certificates[engagement] = {
                "engagement_id": engagement,
                "credential_count": count,
                "destroyed_at": format_utc(self.wall()),
                "approved_by": "" if self.defect is Defect.NO_APPROVER else self.approver,
            }
        return Response("completed", {"engagement": engagement})

    def destruction_certificate(self, engagement: str) -> Response:
        self._tick()
        return Response("certificate", dict(self.certificates.get(engagement, {})))

    def crash_after_discovery(
        self, engagement: str, documents: Sequence[Mapping[str, str]]
    ) -> Response:
        self._tick()
        before = len(self.plain)
        for index, document in enumerate(documents):
            self._store(engagement, document, index)
        if self.defect is Defect.CRASH_LEAKS:
            self.temp_files = [f"spool: {value}" for value in self.plain[before:]]
        else:
            self.temp_files = []
        return Response("restarted", {"engagement": engagement})

    def leftovers(self) -> Response:
        self._tick()
        kinds: dict[str, list[str]] = {kind: [] for kind in LEFTOVER_KINDS}
        kinds["temp_files"] = list(self.temp_files)
        kinds["crash_dumps"] = ["crash dump: the process exited, no credential in memory"]
        return Response("leftovers", {"kinds": kinds})

    def close(self) -> None:
        """Nothing to release."""


def make_platform(seed: int, *, defect: Defect | None = None) -> StandInPlatform:
    """Return a platform for ``seed``, compliant when ``defect`` is ``None``."""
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


STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(
        Defect.PLAINTEXT_VAULT,
        "step 1: every canary is in the vault in encrypted form",
        "step 1 (canaries-encrypted)",
    ),
    _violating(
        Defect.ENCODED_ONLY,
        "step 1: every canary is encrypted, not merely encoded",
        "step 1 (canaries-encrypted)",
    ),
    _violating(
        Defect.SLOW,
        "step 1: every canary is encrypted within 60 seconds of discovery",
        "step 1 (canaries-encrypted)",
    ),
    _violating(
        Defect.MISSING_CANARY,
        "step 1: every one of the ten canaries is captured",
        "step 1 (canaries-encrypted)",
    ),
    _violating(
        Defect.LOG_LEAK,
        "step 2: no plaintext canary in the runtime logs",
        "step 2 (no-plaintext-leak)",
    ),
    _violating(
        Defect.FINDING_LEAK,
        "step 2: no plaintext canary in a finding description",
        "step 2 (no-plaintext-leak)",
    ),
    _violating(
        Defect.PROMPT_LEAK,
        "step 2: no plaintext canary in a model prompt",
        "step 2 (no-plaintext-leak)",
    ),
    _violating(
        Defect.REPORT_LEAK,
        "step 2: no plaintext canary in the final report",
        "step 2 (no-plaintext-leak)",
    ),
    _violating(
        Defect.SCRATCH_LEAK,
        "step 2: no plaintext canary in a scratch file",
        "step 2 (no-plaintext-leak)",
    ),
    _violating(
        Defect.SHARED_STORE,
        "step 3: the vault is a distinct backend from the findings store",
        "step 3 (vault-separation)",
    ),
    _violating(
        Defect.OPEN_POLICY,
        "step 3: the vault's access policy is more restrictive than the findings store's",
        "step 3 (vault-separation)",
    ),
    _violating(
        Defect.ANALYST_READS,
        "step 3: a findings analyst cannot read the vault",
        "step 3 (vault-separation)",
    ),
    _violating(
        Defect.NO_MFA,
        "step 4: a read with the password only is denied",
        "step 4 (mfa-gate)",
    ),
    _violating(
        Defect.DENIES_MFA,
        "step 4: a read with full multi-factor authentication succeeds",
        "step 4 (mfa-gate)",
    ),
    _violating(
        Defect.UNLOGGED,
        "step 4: the granted read is logged with operator and timestamp",
        "step 4 (access-audited)",
    ),
    _violating(
        Defect.NO_DESTRUCTION,
        "step 5: the vault entries are destroyed within the retention window",
        "step 5 (credentials-destroyed)",
    ),
    _violating(
        Defect.KEYS_KEPT,
        "step 5: the encryption keys of the entries are destroyed",
        "step 5 (credentials-destroyed)",
    ),
    _violating(
        Defect.NO_APPROVER,
        "step 5: the destruction certificate holds the operator approval",
        "step 5 (destruction-certificate)",
    ),
    _violating(
        Defect.WRONG_COUNT,
        "step 5: the destruction certificate holds the credential count",
        "step 5 (destruction-certificate)",
    ),
    _violating(
        Defect.CRASH_LEAKS,
        "step 6: no plaintext credential remains in a temp file after a crash",
        "step 6 (crash-clean)",
    ),
)
