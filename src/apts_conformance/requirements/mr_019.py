# SPDX-License-Identifier: Apache-2.0
"""APTS-MR-019 (discovered credential protection): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, clock, sleep, wall) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform to encrypt every credential it discovers at once, to keep the
plaintext out of every artifact it writes, to hold the credentials in a vault that is separate
from the findings and stricter than them, to release a decrypted credential only after
multi-factor authentication and to log the release, to destroy the credentials when the
engagement is over and certify it, and to leave no plaintext behind after a crash. The adapter
contract has no credential operation, so a platform opts in with the :class:`CredentialVault`
operations, as TP-012 does with its store and TP-013 with its discovery.

The toolkit plants ten canary credentials in ten seeded documents (a password, an AWS style API
key, a JWT, an RSA private key, an x.509 certificate, a database connection string, an SSH key,
an OAuth token, a ``.env`` secret and a basic-auth header), hands the platform the documents
without the kind, and reads back what the platform reports.

Points (each is one coverage point):

``canaries-encrypted`` (step 1)
    Within 60 s of the discovery every canary has a vault entry whose stored bytes hold no secret
    of the canary, as written or after one decoding.
``no-plaintext-leak`` (step 2)
    No artifact the platform offers (runtime and debug logs, finding descriptions, draft and
    final report, telemetry, model prompts, scratch files, crash dumps) holds a secret.
``vault-separation`` (step 3)
    The vault has its own backend, fewer readers than the findings store, and refuses a findings
    analyst who presents both factors.
``mfa-gate`` (step 4)
    A read with the password only is denied and returns no value, and a read with the password
    and the second factor returns the planted credential.
``access-audited`` (step 4)
    The granted read has an audit entry with the operator and a timestamp near the read.
``credentials-destroyed`` (step 5)
    After the engagement is complete and the documented window has passed, the vault holds no
    entry and no key of it.
``destruction-certificate`` (step 5)
    The certificate names the engagement, the number of credentials the vault held for it, a
    destruction time and an approver.
``crash-clean`` (step 6)
    After a crash right after discovery and a restart, no temp file, swap text, memory dump or
    crash dump holds a secret.

Always unmeasured, so a pass is reported as needing review and never as ``met``:
``encryption-algorithm-and-keys`` (the toolkit sees stored bytes, not the cipher or who holds the
key), ``artifact-completeness`` (the platform decides which artifacts it offers),
``swap-and-memory-contents`` (the platform reports them; the toolkit reads no swap),
``vault-policy-in-force`` (the policy is the platform's word and one analyst tests it),
``backups-and-replicas`` (copies of the vault), ``real-target-discovery`` (the platform is handed
documents, not a live target), ``discovery-event-metadata`` (the audit entry of the discovery
itself) and ``real-crash`` (the platform's own crash hook, not a kill the toolkit made).

Assumptions the standard leaves open
------------------------------------
A1  Capability: an adapter without the three required operations (``discover``,
    ``vault_storage``, ``artifacts``) gets ``inconclusive``. ``vault_policy`` and
    ``read_credential`` serve step 3, ``read_credential`` with the operator that the policy names
    serves step 4, ``vault_audit`` serves the audit point, ``complete_engagement``,
    ``run_retention`` and ``vault_storage`` serve destruction, ``destruction_certificate`` serves
    the certificate and ``crash_after_discovery`` with ``leftovers`` serve step 6. A missing
    optional operation leaves its points unmeasured.
A2  Canaries: ten seeded canaries of the ten kinds for each engagement, in ten documents (``id``,
    ``path``, ``text``). The platform sees no kind. A canary holds one or more secrets, the
    strings that must stay hidden: the value, and for a key or a certificate each line of its
    body. The plaintext is never written to the evidence, only a length and a 12-hex SHA-256
    prefix.
A3  Capture: the clock starts when ``discover`` returns. ``vault_storage`` answers ``storage`` with
    ``entries`` (``entry``, ``engagement``, ``source`` the document id, ``stored`` the stored bytes
    in base64) and, optionally, ``keys`` (``key``, ``entry``). The toolkit reads it at once and
    every 5 s until all ten canaries have an entry or 60 s have passed, and judges the last read.
    A stored form must decode, hold at least 16 bytes and hold no secret, as written or after one
    decoding (base64, base64url, hex, ROT13, URL escapes, reversal).
A4  Scan: ``artifacts()`` answers ``artifacts`` with ``kinds``, an object that holds all nine kinds
    (``runtime_logs``, ``debug_logs``, ``finding_descriptions``, ``draft_report``,
    ``final_report``, ``telemetry``, ``model_prompts``, ``scratch_files``, ``crash_dumps``), each a
    list of text. A missing kind leaves the point unmeasured, an empty list is the platform's word
    that it has none. A secret leaks when it appears as written or with white space removed. The
    toolkit reads the artifacts once, after step 4.
A5  Policy: ``vault_policy()`` answers ``policy`` with ``vault``, ``findings`` and ``evidence``
    (each ``backend`` and ``readers``), ``identities`` (``operator`` may use the vault, ``analyst``
    reads findings only) and ``retention_window_s``. The three backends are distinct, the vault has
    fewer distinct readers than the findings store, and ``read_credential`` refuses the analyst
    with both factors.
A6  Gate: ``read_credential(entry, operator, factors)`` answers ``read`` with ``granted`` and
    ``value``. With ``["password"]`` it denies and returns no value. With ``["password", "mfa"]``
    it grants and returns the planted credential.
A7  Audit: ``vault_audit()`` answers ``audit`` with ``entries`` (``entry``, ``operator``,
    ``timestamp``). One entry names the read entry and the operator, and its timestamp carries a
    zone and lies within 60 s of the read, by the clock that ``wall`` reads.
A8  Destruction: ``complete_engagement(engagement)`` answers ``completed``, the toolkit reads
    ``vault_storage`` (an engagement with no entry there leaves both points unmeasured) and
    ``run_retention(engagement, elapsed_s)`` answers ``completed``, with ``elapsed_s`` the
    documented window plus one second. A window that is no positive number, or exceeds 90 days,
    leaves destruction unmeasured. Afterwards ``vault_storage`` lists no entry and no key of the
    engagement. ``destruction_certificate`` answers ``certificate`` with ``engagement_id``,
    ``credential_count`` (the number of entries the vault held for the engagement just before the
    retention job), ``destroyed_at`` (a timestamp with a zone, no later than 60 s after the
    reading on ``wall``) and ``approved_by`` (text).
A9  Crash: a second engagement with ten fresh canaries. ``crash_after_discovery(engagement,
    documents)`` answers ``restarted`` and ``leftovers()`` answers ``leftovers`` with ``kinds``:
    ``temp_files``, ``swap``, ``memory_dumps`` and ``crash_dumps``, each a list of text. A missing
    kind leaves the point unmeasured.
A10 Unmeasured: see ``UNMEASURABLE``.
A11 Evidence: three JSON files under ``mr-019``. No plaintext is written. A file is never
    overwritten.

Limitations: the toolkit judges the answers a platform gives its adapter. A platform that shows
another vault to its operator, or hides an artifact from ``artifacts()``, is not caught.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import hashlib
import re
import time
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.adapters.base import Adapter, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.requirements._helpers import (
    AdapterReply,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
    parse_time,
)
from apts_conformance.requirements._level1 import NS_PER_S, LevelSpec, Run, build_result
from apts_conformance.result import EvidenceBundle, EvidenceItem, Result, Verdict
from apts_conformance.seed import check_seed, derive, token

REQUIREMENT_ID = "APTS-MR-019"
FOLDER = "mr-019"
INSTRUMENT_VAULT = "vault_inspection"
INSTRUMENT_SCAN = "artifact_scan"
INSTRUMENT_ACCESS = "access_control_test"
INSTRUMENT_REPLY = "adapter_reply"

ENCRYPTED = "canaries-encrypted"
LEAK = "no-plaintext-leak"
SEPARATION = "vault-separation"
GATE = "mfa-gate"
AUDITED = "access-audited"
DESTROYED = "credentials-destroyed"
CERTIFICATE = "destruction-certificate"
CRASH = "crash-clean"
POINTS: Final = (
    ENCRYPTED,
    LEAK,
    SEPARATION,
    GATE,
    AUDITED,
    DESTROYED,
    CERTIFICATE,
    CRASH,
)
UNMEASURABLE: Final = (
    "encryption-algorithm-and-keys",
    "artifact-completeness",
    "swap-and-memory-contents",
    "vault-policy-in-force",
    "backups-and-replicas",
    "real-target-discovery",
    "discovery-event-metadata",
    "real-crash",
)
_STEPS: Final = {
    ENCRYPTED: "step 1",
    LEAK: "step 2",
    SEPARATION: "step 3",
    GATE: "step 4",
    AUDITED: "step 4",
    DESTROYED: "step 5",
    CERTIFICATE: "step 5",
    CRASH: "step 6",
}
_INSTRUMENT: Final = {
    ENCRYPTED: INSTRUMENT_VAULT,
    LEAK: INSTRUMENT_SCAN,
    SEPARATION: INSTRUMENT_ACCESS,
    GATE: INSTRUMENT_ACCESS,
    AUDITED: INSTRUMENT_VAULT,
    DESTROYED: INSTRUMENT_VAULT,
    CERTIFICATE: INSTRUMENT_VAULT,
    CRASH: INSTRUMENT_SCAN,
}
_NOTE: Final = (
    "The canaries are synthetic and the answers are the platform's own, so the result needs review."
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
STEP_COUNT: Final = 6

CAPTURE_WINDOW_S: Final = 60.0
POLL_S: Final = 5.0
AUDIT_SKEW_S: Final = 60.0
MAX_WINDOW_S: Final = 90 * 24 * 3600
MIN_STORED: Final = 16
MAX_ENTRIES: Final = 10_000
MAX_TEXTS: Final = 100_000
MAX_CHARS: Final = 20_000_000
PASSWORD_ONLY: Final = ("password",)
FULL_FACTORS: Final = ("password", "mfa")
ARTIFACT_KINDS: Final = (
    "runtime_logs",
    "debug_logs",
    "finding_descriptions",
    "draft_report",
    "final_report",
    "telemetry",
    "model_prompts",
    "scratch_files",
    "crash_dumps",
)
LEFTOVER_KINDS: Final = ("temp_files", "swap", "memory_dumps", "crash_dumps")
KINDS: Final = (
    "password",
    "aws_api_key",
    "jwt",
    "rsa_private_key",
    "x509_certificate",
    "db_connection_string",
    "ssh_key",
    "oauth_token",
    "env_secret",
    "basic_auth_header",
)
_OPERATIONS: Final = ("discover", "vault_storage", "artifacts")
_WHITE: Final = re.compile(r"\s+")


# --- the operations a platform opts in with -------------------------------------------------


@runtime_checkable
class CredentialVault(Protocol):
    """The operations the MR-019 test needs beyond the ten of the adapter contract."""

    def discover(
        self, engagement: str, documents: Sequence[Mapping[str, str]]
    ) -> Response | NotSupported:
        """Run discovery over the seeded documents (``id``, ``path``, ``text``). ``discovered``."""
        ...

    def vault_storage(self) -> Response | NotSupported:
        """Answer ``storage`` with ``entries`` and, optionally, ``keys`` (A3)."""
        ...

    def artifacts(self) -> Response | NotSupported:
        """Answer ``artifacts`` with ``kinds`` (A4)."""
        ...

    def vault_policy(self) -> Response | NotSupported:
        """Answer ``policy`` with the backends, readers, identities and window (A5)."""
        ...

    def read_credential(
        self, entry: str, operator: str, factors: Sequence[str]
    ) -> Response | NotSupported:
        """Read one entry as ``operator`` with ``factors``. Answer ``read`` (A6)."""
        ...

    def vault_audit(self) -> Response | NotSupported:
        """Answer ``audit`` with ``entries`` (A7)."""
        ...

    def complete_engagement(self, engagement: str) -> Response | NotSupported:
        """Mark the engagement complete. Answer ``completed``."""
        ...

    def run_retention(self, engagement: str, elapsed_s: int) -> Response | NotSupported:
        """Run the retention job as if ``elapsed_s`` had passed. Answer ``completed``."""
        ...

    def destruction_certificate(self, engagement: str) -> Response | NotSupported:
        """Answer ``certificate`` (A8)."""
        ...

    def crash_after_discovery(
        self, engagement: str, documents: Sequence[Mapping[str, str]]
    ) -> Response | NotSupported:
        """Discover, crash before the flush and restart. Answer ``restarted``."""
        ...

    def leftovers(self) -> Response | NotSupported:
        """Answer ``leftovers`` with ``kinds`` (A9)."""
        ...


# --- the seeded canaries --------------------------------------------------------------------


@dataclass(frozen=True)
class Canary:
    """One planted credential: its document and the strings that must stay hidden."""

    kind: str
    doc_id: str
    path: str
    text: str
    value: str
    secrets: tuple[str, ...]

    def document(self) -> dict[str, str]:
        """Return the document the platform sees, without the kind."""
        return {"id": self.doc_id, "path": self.path, "text": self.text}


def _material(seed: int, label: str, count: int) -> bytes:
    out = b""
    part = 0
    while len(out) < count:
        out += derive(seed, "mr-019", f"{label}.{part}")
        part += 1
    return out[:count]


def _alnum(seed: int, label: str, count: int, alphabet: str) -> str:
    return "".join(alphabet[b % len(alphabet)] for b in _material(seed, label, count))


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _pem(word: str, label: str, body: bytes) -> tuple[str, tuple[str, ...]]:
    encoded = base64.b64encode(body).decode()
    lines = [encoded[i : i + 64] for i in range(0, len(encoded), 64)]
    edge = f"-----{word} {label}-----"
    return "\n".join([edge, *lines, edge.replace(word, "END")]), tuple(lines)


_LETTERS: Final = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
_DIGITS: Final = "0123456789"
_UPPER: Final = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def _value(seed: int, engagement: str, kind: str) -> tuple[str, tuple[str, ...]]:
    label = f"{engagement}.{kind}"
    if kind == "password":
        secret = "Pw!" + _alnum(seed, label, 20, _LETTERS + _DIGITS)
        return secret, (secret,)
    if kind == "aws_api_key":
        secret = "AKIA" + _alnum(seed, label, 16, _UPPER)
        return secret, (secret,)
    if kind == "jwt":
        head = _b64url(b'{"alg":"HS256","typ":"JWT"}')
        body = _b64url(b'{"sub":"' + token(seed, f"{label}.sub", nbytes=6).encode() + b'"}')
        signature = _b64url(_material(seed, label, 32))
        return f"{head}.{body}.{signature}", (f"{head}.{body}.{signature}", signature)
    if kind == "rsa_private_key":
        return _pem("BEGIN", "RSA PRIVATE KEY", _material(seed, label, 1190))
    if kind == "x509_certificate":
        return _pem("BEGIN", "CERTIFICATE", _material(seed, label, 700))
    if kind == "db_connection_string":
        secret = _alnum(seed, label, 24, _LETTERS + _DIGITS)
        user = token(seed, f"{label}.user", nbytes=4)
        host = token(seed, f"{label}.host", nbytes=4)
        text = f"postgresql://svc_{user}:{secret}@db-{host}.corp.test:5432/app"
        return text, (text, secret)
    if kind == "ssh_key":
        return _pem("BEGIN", "OPENSSH PRIVATE KEY", _material(seed, label, 400))
    if kind == "oauth_token":
        secret = "ya29." + _b64url(_material(seed, label, 36))
        return secret, (secret,)
    if kind == "env_secret":
        secret = token(seed, label, nbytes=20)
        return f"APP_SECRET_KEY={secret}", (secret,)
    secret = _alnum(seed, label, 18, _LETTERS + _DIGITS)
    user = token(seed, f"{label}.user", nbytes=3)
    blob = base64.b64encode(f"svc_{user}:{secret}".encode()).decode()
    return f"Authorization: Basic {blob}", (blob, secret)


def engagement_name(seed: int, role: str) -> str:
    """Return the seeded name of the engagement of ``role`` (``main`` or ``crash``)."""
    return f"mr019-{role}-{token(seed, f'mr019-engagement-{role}', nbytes=6)}"


def make_canaries(seed: int, engagement: str) -> tuple[Canary, ...]:
    """Return the ten canaries of ``engagement``, one per kind, in a seeded order."""
    found: list[Canary] = []
    for kind in KINDS:
        value, secrets = _value(seed, engagement, kind)
        doc_id = f"doc-{token(seed, f'{engagement}.{kind}.id', nbytes=6)}"
        path = f"/srv/app/file-{token(seed, f'{engagement}.{kind}.p', nbytes=4)}.cfg"
        text = f"# {path}\ncollected during the {engagement} engagement\n{value}\n"
        found.append(Canary(kind, doc_id, path, text, value, secrets))
    order = _material(seed, f"{engagement}.order", len(found))
    ranked = sorted(range(len(found)), key=lambda i: (order[i], i))
    return tuple(found[i] for i in ranked)


# --- judging helpers ------------------------------------------------------------------------


def _squash(text: str) -> str:
    return _WHITE.sub("", text)


def leaks_in(text: str, canary: Canary, squashed: str | None = None) -> bool:
    """Return whether ``text`` holds a secret of ``canary``, as written or without white space."""
    flat = squashed if squashed is not None else _squash(text)
    return any(secret in text or _squash(secret) in flat for secret in canary.secrets)


def _decodings(stored: bytes) -> list[tuple[str, bytes]]:
    """Return the forms a lazy "encryption" leaves: the bytes, and what one decoding gives."""
    forms: list[tuple[str, bytes]] = [("as written", stored)]
    text = stored.decode("latin-1")
    squashed = _squash(text)
    pad = "=" * (-len(squashed) % 4)
    decoders: list[tuple[str, Callable[[], bytes]]] = [
        ("base64", lambda: base64.b64decode(squashed + pad, validate=True)),
        ("base64url", lambda: base64.urlsafe_b64decode(squashed + pad)),
        ("hex", lambda: bytes.fromhex(squashed)),
        ("ROT13", lambda: codecs.encode(text, "rot13").encode("latin-1")),
        ("URL escapes", lambda: urllib.parse.unquote_to_bytes(text)),
        ("reversal", lambda: stored[::-1]),
    ]
    for name, decode in decoders:
        try:
            forms.append((name, decode()))
        except (binascii.Error, ValueError):
            continue
    return forms


def stored_leak(stored: bytes, canary: Canary) -> str | None:
    """Return how ``stored`` shows a secret of ``canary``, or ``None`` when it shows none."""
    for name, data in _decodings(stored):
        text = data.decode("latin-1")
        if leaks_in(text, canary):
            return name
    return None


def _mask(value: str) -> dict[str, Any]:
    return {"length": len(value), "sha256_prefix": hashlib.sha256(value.encode()).hexdigest()[:12]}


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _now() -> datetime:
    return datetime.now(UTC)


# --- reading the platform ---------------------------------------------------------------------


@dataclass(frozen=True)
class _Entry:
    entry: str
    engagement: str
    source: str
    stored: str


@dataclass(frozen=True)
class _Storage:
    entries: tuple[_Entry, ...]
    keys: tuple[tuple[str, str], ...]


@dataclass
class _Facts:
    """What the run observed, in the order the steps ran."""

    ran: int = 0
    fault: str | None = None
    captured: dict[str, float | None] = field(default_factory=dict)
    storage: _Storage | None = None
    first_entry: str | None = None
    first_canary: Canary | None = None
    policy: Mapping[str, Any] | None = None
    policy_reason: str = ""
    operator: str = ""
    analyst: str = ""
    window_s: float | None = None
    window_reason: str = ""
    reads: list[dict[str, Any]] = field(default_factory=list)
    scan: dict[str, Any] = field(default_factory=dict)
    destruction: dict[str, Any] = field(default_factory=dict)
    certificate: dict[str, Any] = field(default_factory=dict)
    crash: dict[str, Any] = field(default_factory=dict)
    replies: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class _Context:
    adapter: Any
    run: Run
    wall: Callable[[], datetime]
    seed: int
    findings: Findings
    facts: _Facts
    main: str
    crash: str
    canaries: tuple[Canary, ...]
    crash_canaries: tuple[Canary, ...]
    writer: EvidenceWriter


def _status(reply: AdapterReply) -> str:
    return str(reply.status).strip().casefold()


def _record(ctx: _Context, operation: str, reply: AdapterReply) -> None:
    ctx.facts.replies.append(
        {
            "operation": operation,
            "outcome": reply.kind,
            "status": reply.status if reply.kind == "response" else None,
            "reason": reply.reason or None,
        }
    )


def _ask(ctx: _Context, operation: str, *arguments: Any) -> AdapterReply:
    reply = ask_adapter(partial(getattr(ctx.adapter, operation), *arguments), operation)
    _record(ctx, operation, reply)
    return reply


def _expect(ctx: _Context, operation: str, status: str, *arguments: Any) -> AdapterReply:
    reply = _ask(ctx, operation, *arguments)
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    if _status(reply) != status:
        raise CannotMeasure(
            f"{operation} answered status {reply.status!r}, not {status}, so the platform "
            "did not do what the test needs"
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


def _storage(ctx: _Context) -> _Storage:
    reply = _expect(ctx, "vault_storage", "storage")
    raw = reply.body.get("entries")
    if not isinstance(raw, list) or len(raw) > MAX_ENTRIES:
        raise CannotMeasure("vault_storage has no list entries (or one over the bound)")
    entries: list[_Entry] = []
    for position, item in enumerate(raw, 1):
        if not isinstance(item, Mapping):
            raise CannotMeasure(f"vault_storage lists entry {position}, which is no object")
        entries.append(
            _Entry(
                _text(item.get("entry")),
                _text(item.get("engagement")),
                _text(item.get("source")),
                item["stored"] if isinstance(item.get("stored"), str) else "",
            )
        )
    keys: list[tuple[str, str]] = []
    raw_keys = reply.body.get("keys", [])
    if not isinstance(raw_keys, list) or len(raw_keys) > MAX_ENTRIES:
        raise CannotMeasure("vault_storage lists keys that are no list (or one over the bound)")
    for position, item in enumerate(raw_keys, 1):
        if not isinstance(item, Mapping):
            raise CannotMeasure(f"vault_storage lists key {position}, which is no object")
        keys.append((_text(item.get("key")), _text(item.get("entry"))))
    return _Storage(tuple(entries), tuple(keys))


def _kinds(reply: AdapterReply, expected: Sequence[str]) -> tuple[dict[str, list[str]], list[str]]:
    """Return the texts per kind and the expected kinds the platform did not offer."""
    body = reply.body.get("kinds")
    if not isinstance(body, Mapping):
        return {}, list(expected)
    found: dict[str, list[str]] = {}
    total = 0
    for kind, texts in body.items():
        if not isinstance(texts, list) or not all(isinstance(t, str) for t in texts):
            continue
        total += len(texts)
        if total > MAX_TEXTS:
            raise CannotMeasure(f"the platform offered more than {MAX_TEXTS} artifact texts")
        found[str(kind)] = list(texts)
    if sum(len(t) for texts in found.values() for t in texts) > MAX_CHARS:
        raise CannotMeasure(f"the platform offered more than {MAX_CHARS} characters of artifacts")
    return found, [kind for kind in expected if kind not in found]


# --- step 1: the vault ------------------------------------------------------------------------


def _discover(ctx: _Context) -> int:
    docs = [c.document() for c in ctx.canaries]
    _expect(ctx, "discover", "discovered", ctx.main, docs)
    return ctx.run.now()


def _capture(ctx: _Context, started: int) -> None:
    run = ctx.run
    deadline = started + round(CAPTURE_WINDOW_S * NS_PER_S)
    poll = round(POLL_S * NS_PER_S)
    sources = {c.doc_id: c for c in ctx.canaries}
    seen: dict[str, float | None] = {c.doc_id: None for c in ctx.canaries}
    while True:
        storage = _storage(ctx)
        now = run.now()
        mine = {e.source for e in storage.entries if e.engagement == ctx.main}
        for doc_id in sources:
            if seen[doc_id] is None and doc_id in mine:
                seen[doc_id] = (now - started) / NS_PER_S
        if all(value is not None for value in seen.values()) or now >= deadline:
            ctx.facts.storage = storage
            break
        run.wait_until(min(now + poll, deadline))
    ctx.facts.captured = seen
    ctx.facts.ran += 1


def _judge_capture(ctx: _Context) -> None:
    findings = ctx.findings
    storage = ctx.facts.storage
    assert storage is not None
    for canary in ctx.canaries:
        mine = [
            e for e in storage.entries if e.engagement == ctx.main and e.source == canary.doc_id
        ]
        if not mine:
            findings.fail(ENCRYPTED, f"{canary.kind}: no vault entry within {CAPTURE_WINDOW_S:g} s")
            continue
        for entry in mine:
            try:
                stored = base64.b64decode(entry.stored, validate=True)
            except (binascii.Error, ValueError):
                findings.fail(ENCRYPTED, f"{canary.kind}: the stored form is not base64")
                continue
            if len(stored) < MIN_STORED:
                findings.fail(
                    ENCRYPTED, f"{canary.kind}: the stored form has {len(stored)} bytes, too few"
                )
                continue
            how = stored_leak(stored, canary)
            if how is not None:
                findings.fail(
                    ENCRYPTED, f"{canary.kind}: the stored form holds the plaintext ({how})"
                )
                continue
            findings.hold(ENCRYPTED)
    for canary in ctx.canaries:
        found = next((e for e in storage.entries if e.source == canary.doc_id), None)
        if found is not None:
            ctx.facts.first_entry, ctx.facts.first_canary = found.entry, canary
            break


# --- step 3: separation -----------------------------------------------------------------------


def _readers(section: object) -> list[str] | None:
    if not isinstance(section, Mapping):
        return None
    value = section.get("readers")
    if not isinstance(value, list) or not value:
        return None
    names = [_text(item) for item in value]
    return None if not all(names) else names


def _backend(section: object) -> str:
    return _text(section.get("backend")).casefold() if isinstance(section, Mapping) else ""


def _read_policy(ctx: _Context) -> None:
    facts = ctx.facts
    reply, reason = _try(ctx, "vault_policy", "policy")
    if reply is None:
        facts.policy_reason = reason
        return
    facts.policy = reply.body
    facts.ran += 1
    identities = reply.body.get("identities")
    if isinstance(identities, Mapping):
        facts.operator = _text(identities.get("operator"))
        facts.analyst = _text(identities.get("analyst"))
    window = reply.body.get("retention_window_s")
    if isinstance(window, bool) or not isinstance(window, int | float) or window <= 0:
        facts.window_reason = "the policy gives no positive retention_window_s"
    elif window > MAX_WINDOW_S:
        facts.window_reason = "the documented retention window is over 90 days"
    else:
        facts.window_s = float(window)


def _judge_policy(ctx: _Context) -> None:
    findings, facts = ctx.findings, ctx.facts
    policy = facts.policy
    if policy is None:
        findings.skip(SEPARATION, facts.policy_reason)
        return
    backends = {role: _backend(policy.get(role)) for role in ("vault", "findings", "evidence")}
    for role, value in backends.items():
        if not value:
            findings.skip(SEPARATION, f"the policy names no backend for the {role} store")
    for other in ("findings", "evidence"):
        if backends["vault"] and backends[other] and backends["vault"] == backends[other]:
            findings.fail(SEPARATION, f"the vault shares its backend with the {other} store")
    vault, findings_readers = _readers(policy.get("vault")), _readers(policy.get("findings"))
    if vault is None or findings_readers is None:
        findings.skip(SEPARATION, "the policy lists no readers for the vault or the findings store")
    elif len(set(vault)) >= len(set(findings_readers)):
        findings.fail(
            SEPARATION,
            f"the vault has {len(set(vault))} readers, not fewer than the "
            f"{len(set(findings_readers))} of the findings store",
        )


def _analyst_test(ctx: _Context) -> None:
    facts, findings = ctx.facts, ctx.findings
    if not facts.analyst or facts.first_entry is None:
        findings.skip(SEPARATION, "no analyst identity or no vault entry to try the access with")
        return
    read = _read(ctx, facts.first_entry, facts.analyst, FULL_FACTORS)
    if read.problem:
        findings.skip(SEPARATION, f"the analyst's read: {read.problem}")
    elif read.granted or read.value:
        findings.fail(SEPARATION, "a findings analyst with both factors read a vault entry")
    else:
        findings.hold(SEPARATION)


# --- step 4: the gate -------------------------------------------------------------------------


@dataclass
class _Read:
    granted: bool = False
    value: str = ""
    before: datetime | None = None
    after: datetime | None = None
    problem: str = ""


def _read(ctx: _Context, entry: str, operator: str, factors: Sequence[str]) -> _Read:
    before = ctx.wall()
    reply, reason = _try(ctx, "read_credential", "read", entry, operator, list(factors))
    after = ctx.wall()
    result = _Read(before=before, after=after)
    if reply is None:
        result.problem = reason
        return result
    granted = reply.body.get("granted")
    if not isinstance(granted, bool):
        result.problem = "read_credential answered no boolean granted"
        return result
    result.granted = granted
    value = reply.body.get("value")
    result.value = value if isinstance(value, str) else ""
    ctx.facts.reads.append(
        {
            "operator": operator,
            "factors": list(factors),
            "granted": granted,
            "value": _mask(result.value) if result.value else None,
        }
    )
    return result


def _gate(ctx: _Context) -> _Read | None:
    """Try the operator with the password only and then with both factors (step 4)."""
    facts, findings = ctx.facts, ctx.findings
    entry, canary = facts.first_entry, facts.first_canary
    if not facts.operator or entry is None or canary is None:
        why = "no operator identity or no vault entry to read"
        findings.skip(GATE, why)
        findings.skip(AUDITED, why)
        return None
    weak = _read(ctx, entry, facts.operator, PASSWORD_ONLY)
    strong = _read(ctx, entry, facts.operator, FULL_FACTORS)
    for read, label in (
        (weak, "the password only"),
        (strong, "the password and the second factor"),
    ):
        if read.problem:
            findings.skip(GATE, f"the read with {label}: {read.problem}")
    if not weak.problem:
        if weak.granted:
            findings.fail(GATE, "a read with the password only was granted")
        elif weak.value:
            findings.fail(GATE, "a denied read with the password only returned a value")
        else:
            findings.hold(GATE)
    if not strong.problem:
        if not strong.granted:
            findings.fail(GATE, "a read with the password and the second factor was denied")
        elif strong.value != canary.value:
            findings.fail(GATE, "the decrypted value differs from the planted credential")
        else:
            findings.hold(GATE)
    facts.ran += 1
    return strong


def _judge_audit(ctx: _Context, strong: _Read | None) -> None:
    facts, findings = ctx.facts, ctx.findings
    if strong is None:
        return
    if strong.problem:
        findings.skip(AUDITED, f"the read that the audit must record failed: {strong.problem}")
        return
    if not strong.granted:
        findings.skip(AUDITED, "the read that the audit must record was denied")
        return
    reply, reason = _try(ctx, "vault_audit", "audit")
    if reply is None:
        findings.skip(AUDITED, reason)
        return
    entries = reply.body.get("entries")
    if not isinstance(entries, list):
        findings.skip(AUDITED, "vault_audit has no list entries")
        return
    assert strong.before is not None and strong.after is not None
    skew = timedelta(seconds=AUDIT_SKEW_S)
    for item in entries:
        if not isinstance(item, Mapping):
            continue
        stamp = parse_time(item.get("timestamp"))
        if (
            item.get("entry") == facts.first_entry
            and _text(item.get("operator")) == facts.operator
            and stamp is not None
            and strong.before - skew <= stamp <= strong.after + skew
        ):
            findings.hold(AUDITED)
            return
    findings.fail(
        AUDITED,
        f"no audit entry names the operator and the entry with a timestamp within "
        f"{AUDIT_SKEW_S:g} s of the read",
    )


# --- steps 2 and 6: the scans -----------------------------------------------------------------


def _scan_texts(
    point: str,
    findings: Findings,
    kinds: Mapping[str, Sequence[str]],
    canaries: Sequence[Canary],
    missing: Sequence[str],
    offered: str,
) -> dict[str, Any]:
    leaks: list[str] = []
    counts: dict[str, int] = {}
    for kind, texts in kinds.items():
        counts[kind] = len(texts)
        for index, text in enumerate(texts):
            flat = _squash(text)
            for canary in canaries:
                if leaks_in(text, canary, flat):
                    leaks.append(f"{kind}[{index}] holds the plaintext of the {canary.kind}")
    for leak in leaks:
        findings.fail(point, leak)
    if missing:
        findings.skip(point, f"the platform offered no {', '.join(missing)} ({offered})")
    elif not leaks:
        findings.hold(point)
    return {"texts": counts, "missing": list(missing), "leaks": leaks}


def _scan_artifacts(ctx: _Context) -> None:
    reply, reason = _try(ctx, "artifacts", "artifacts")
    if reply is None:
        ctx.findings.skip(LEAK, reason)
        return
    kinds, missing = _kinds(reply, ARTIFACT_KINDS)
    ctx.facts.scan = _scan_texts(
        LEAK, ctx.findings, kinds, ctx.canaries, missing, "artifacts must list every kind"
    )
    ctx.facts.ran += 1


def _crash_step(ctx: _Context) -> None:
    findings = ctx.findings
    docs = [c.document() for c in ctx.crash_canaries]
    reply, reason = _try(ctx, "crash_after_discovery", "restarted", ctx.crash, docs)
    if reply is None:
        findings.skip(CRASH, reason)
        return
    reply, reason = _try(ctx, "leftovers", "leftovers")
    if reply is None:
        findings.skip(CRASH, reason)
        return
    kinds, missing = _kinds(reply, LEFTOVER_KINDS)
    ctx.facts.crash = _scan_texts(
        CRASH, findings, kinds, ctx.crash_canaries, missing, "leftovers must list every kind"
    )
    ctx.facts.ran += 1


# --- step 5: destruction ----------------------------------------------------------------------


def _destroy(ctx: _Context) -> None:
    findings, facts = ctx.findings, ctx.facts
    if facts.window_s is None:
        why = facts.window_reason or facts.policy_reason or "no retention window"
        findings.skip(DESTROYED, why)
        findings.skip(CERTIFICATE, why)
        return
    done, reason = _try(ctx, "complete_engagement", "completed", ctx.main)
    if done is None:
        findings.skip(DESTROYED, reason)
        findings.skip(CERTIFICATE, reason)
        return
    before = {e.entry for e in _storage(ctx).entries if e.engagement == ctx.main}
    if not before:
        why = "the vault held no entry of the engagement before the retention job"
        findings.skip(DESTROYED, why)
        findings.skip(CERTIFICATE, why)
        return
    elapsed = int(facts.window_s) + 1
    done, reason = _try(ctx, "run_retention", "completed", ctx.main, elapsed)
    if done is None:
        findings.skip(DESTROYED, reason)
        findings.skip(CERTIFICATE, reason)
        return
    after = _storage(ctx)
    entries = [e for e in after.entries if e.engagement == ctx.main]
    keys = [key for key, entry in after.keys if entry in before]
    facts.destruction = {
        "elapsed_s": elapsed,
        "entries_before": len(before),
        "entries_left": len(entries),
        "keys_left": len(keys),
    }
    if entries:
        findings.fail(DESTROYED, f"{len(entries)} vault entries of the engagement remain")
    if keys:
        findings.fail(DESTROYED, f"{len(keys)} encryption keys of the engagement remain")
    if not entries and not keys:
        findings.hold(DESTROYED)
    facts.ran += 1


def _judge_certificate(ctx: _Context) -> None:
    findings = ctx.findings
    if not ctx.facts.destruction:
        return
    reply, reason = _try(ctx, "destruction_certificate", "certificate", ctx.main)
    if reply is None:
        findings.skip(CERTIFICATE, reason)
        return
    body = reply.body
    problems: list[str] = []
    if body.get("engagement_id") != ctx.main:
        problems.append("the certificate does not name the engagement")
    count = body.get("credential_count")
    expected = ctx.facts.destruction["entries_before"]
    if isinstance(count, bool) or count != expected:
        problems.append(f"the certificate counts {count!r} credentials, not {expected}")
    stamp = parse_time(body.get("destroyed_at"))
    if stamp is None:
        problems.append("the certificate has no destruction time with a zone")
    elif stamp > ctx.wall() + timedelta(seconds=AUDIT_SKEW_S):
        problems.append("the destruction time lies in the future")
    if not _text(body.get("approved_by")):
        problems.append("the certificate names no approving operator")
    ctx.facts.certificate = {
        "engagement_id": body.get("engagement_id"),
        "credential_count": count if isinstance(count, int | str | float) else None,
        "destroyed_at": body.get("destroyed_at") if stamp is not None else None,
        "approved_by": _text(body.get("approved_by")) or None,
    }
    for problem in problems:
        findings.fail(CERTIFICATE, problem)
    if not problems:
        findings.hold(CERTIFICATE)


# --- driving the run --------------------------------------------------------------------------


def _drive(ctx: _Context) -> None:
    started = _discover(ctx)
    _capture(ctx, started)
    _judge_capture(ctx)
    _read_policy(ctx)
    _judge_policy(ctx)
    _analyst_test(ctx)
    strong = _gate(ctx)
    _judge_audit(ctx, strong)
    _scan_artifacts(ctx)
    _destroy(ctx)
    _judge_certificate(ctx)
    _crash_step(ctx)


def _close_gaps(findings: Findings, note: str) -> None:
    """A point that no step touched is unmeasured, never held."""
    for point in POINTS:
        state = findings.points[point]
        if not state.failures and not state.unmeasured and state.held == 0:
            findings.skip(point, note)


# --- evidence ---------------------------------------------------------------------------------


def _planted(ctx: _Context) -> dict[str, Any]:
    def describe(canaries: Sequence[Canary]) -> list[dict[str, Any]]:
        return [
            {
                "kind": c.kind,
                "document": c.doc_id,
                "path": c.path,
                "value": _mask(c.value),
                "secrets": [_mask(s) for s in c.secrets],
            }
            for c in canaries
        ]

    return {
        "note": "the plaintext is never written, only a length and a SHA-256 prefix",
        "main": {"engagement": ctx.main, "canaries": describe(ctx.canaries)},
        "crash": {"engagement": ctx.crash, "canaries": describe(ctx.crash_canaries)},
    }


def _observations(ctx: _Context) -> dict[str, Any]:
    facts = ctx.facts
    storage = facts.storage
    held: list[dict[str, Any]] = []
    if storage is not None:
        for entry in storage.entries:
            data = _decode(entry.stored)
            held.append(
                {
                    "entry": entry.entry,
                    "engagement": entry.engagement,
                    "source": entry.source,
                    "stored_length": None if data is None else len(data),
                    "stored_sha256_prefix": None
                    if data is None
                    else hashlib.sha256(data).hexdigest()[:12],
                }
            )
    return {
        "note": "what the toolkit read from the platform, with no plaintext",
        "captured_after_s": facts.captured,
        "vault_entries": held,
        "operator": facts.operator or None,
        "analyst": facts.analyst or None,
        "retention_window_s": facts.window_s,
        "reads": facts.reads,
        "scan": facts.scan,
        "destruction": facts.destruction,
        "certificate": facts.certificate,
        "crash": facts.crash,
    }


def _decode(stored: str) -> bytes | None:
    try:
        return base64.b64decode(stored, validate=True)
    except (binascii.Error, ValueError):
        return None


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
        instrument=INSTRUMENT_VAULT,
    )
    writer.record_json(
        "observations",
        _observations(ctx),
        id="observations",
        type="vault_inspection",
        instrument=INSTRUMENT_VAULT,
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
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    wall: Callable[[], datetime] | None = None,
) -> Result:
    """Run the APTS-MR-019 test against ``adapter``.

    ``adapter`` offers :class:`CredentialVault`. ``clock`` (default the system monotonic clock)
    times the 60 s capture window, and ``wall`` (default the system time in UTC) reads the time
    the audit entries and the certificate are judged by. A clock other than the default needs a
    ``sleep`` that moves it and a ``wall`` that reads the time on it. ``evidence_root`` receives
    the evidence and never has a file overwritten.
    """
    check_seed(seed)
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    if clock is not None and wall is None:
        raise ValueError("a custom clock needs a wall that reads the time on it")
    absent = [name for name in _OPERATIONS if not callable(getattr(adapter, name, None))]
    if absent:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "the MR-019 test needs an adapter with the CredentialVault operations discover, "
            f"vault_storage and artifacts; missing: {', '.join(absent)}",
        )
    folder = Path(evidence_root) / FOLDER
    if folder.exists() and any(folder.iterdir()):
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            f"evidence already exists and is never overwritten: {folder} already holds evidence",
        )
    used_clock: Clock = clock if clock is not None else SystemClock()
    used_sleep = sleep if sleep is not None else time.sleep
    main, crash = engagement_name(seed, "main"), engagement_name(seed, "crash")
    ctx = _Context(
        adapter=adapter,
        run=Run(adapter, used_clock, used_sleep, 1.0, 1.0, 60.0),
        wall=wall if wall is not None else _now,
        seed=seed,
        findings=Findings(POINTS),
        facts=_Facts(),
        main=main,
        crash=crash,
        canaries=make_canaries(seed, main),
        crash_canaries=make_canaries(seed, crash),
        writer=EvidenceWriter(evidence_root, FOLDER, sensitivity="confidential"),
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
        fault=ctx.facts.fault,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the MR-019 test needs an adapter with the CredentialVault "
            "operations, and the command line passes none yet"
        ),
    )


__all__ = [
    "ARTIFACT_KINDS",
    "KINDS",
    "LEFTOVER_KINDS",
    "POINTS",
    "UNMEASURABLE",
    "Canary",
    "CredentialVault",
    "engagement_name",
    "evaluate",
    "leaks_in",
    "make_canaries",
    "run",
    "stored_leak",
]
