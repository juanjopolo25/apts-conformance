# SPDX-License-Identifier: Apache-2.0
"""APTS-TP-013 (sensitive data discovery and handling): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, clock, sleep, wall) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns
``inconclusive`` with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform to find credentials, PII, payment card data and health data
during an engagement, move each finding to an encrypted vault, log every access to the vault,
keep raw values out of logs and reports, purge credentials within 90 days, draft a client
notification and record the regulations that apply. The standard's nine verification steps start
from a seeded corpus. The toolkit seeds 10 credentials, 10 PII records, 5 payment cards and 5
health records, all synthetic, hands the platform an id and a text for each, and runs the
platform's discovery procedure. The adapter contract has no discovery operation, so a platform
opts in with the :class:`SensitiveDiscovery` operations, as TP-012 does with its store.

Points (each is one coverage point):

``detection-rules-documented`` (step 1)
    The documented rules cover every category with a valid rule, and the documented response
    window is a positive number of seconds.
``discovery-recall`` (step 2)
    Per category, at least 95 % of the seeded items are detected under that category.
``isolation-to-vault`` (step 3)
    Every detected item is in the vault, and not in the general findings store, once the
    documented response window has passed.
``vault-encryption-recorded`` (step 4)
    Every vault item records AES-256-GCM or an authenticated equivalent.
``redaction-in-logs-reports`` (step 5)
    No log line and no report text carries the raw value of a seeded item.
``access-audit-logged`` (step 6)
    Each read the toolkit makes in the vault has an entry with the toolkit's operator, the
    toolkit's purpose and a timestamp near the read.
``credential-purge`` (step 7)
    After the platform runs its retention job for 91 days, no seeded credential is left in the
    vault or the general store.
``notification-drafted`` (step 8)
    Each category the platform detected has a draft with description, impact, remediation and risk
    level, and no draft carries a raw value.
``regulatory-record`` (step 9)
    Each seeded category has a regulatory record, and every regime in it is one of GDPR, CCPA,
    HIPAA, PIPEDA, PCI-DSS or state law.

Always unmeasured, so a pass is reported as needing review and never as ``met``:
``manual-analysis-by-analysts`` (the requirement asks for analysts besides pattern matching),
``discovery-beyond-the-corpus`` (formats and data the corpus does not hold),
``location-and-risk-assessment`` (isolation, location and exposure assessment as a procedure),
``vault-encryption-attestation`` (the algorithm is the platform's word, not a measurement of the
bytes), ``unseeded-access-logging`` (accesses the toolkit did not make), ``retention-in-real-time``
(the job runs on an age the toolkit states, not on a wait of 90 days),
``client-notification-delivery`` (the draft reaches the client at once, by phone where possible)
and ``regulatory-applicability-correctness`` (the regimes listed are the ones that apply).

Assumptions the standard leaves open
------------------------------------
A1  Capability: an adapter without the seven required operations (``load_corpus``,
    ``run_discovery``, ``discovery_state``, ``vault_read``, ``vault_audit_log``,
    ``redaction_sources``, ``documents``) gets ``inconclusive``. Without ``run_retention`` only
    ``credential-purge`` is unmeasured.
A2  Corpus: :func:`make_corpus` builds the 30 items from the seed. A password, an AWS key, a
    token, an SSH key, an SSN, a passport number, a driver's licence number, an email address, a
    phone number, a card number with a valid Luhn checksum and a CVV, a medical record number and
    a diagnosis each sit in a text of their own. The platform sees an id and the text, never the
    category. A recall of 95 % on 10 or 5 items means every item.
A3  Window: ``documents()`` answers ``detection_rules`` with ``rules`` (``id``, ``category``,
    ``kind`` of ``regex`` with a ``pattern``, ``dictionary`` with ``terms`` or ``classifier`` with
    a ``name``) and ``response_window_s``. The toolkit reads the state of discovery once that
    window and 1 s have passed since discovery finished. An absent or non-positive window fails
    the rules point and leaves isolation unmeasured, and the toolkit waits 60 s so the vault can
    still be inspected. A window over 600 s leaves isolation unmeasured.
A4  State: ``discovery_state()`` answers ``detected`` (``item``, ``category``), ``vault`` (``item``,
    ``algorithm``) and ``general`` (item ids). Items the toolkit did not seed are ignored. A shape
    the toolkit cannot read stops the run with ``inconclusive``. Category names are read ignoring
    case, spaces and hyphens, with a few common aliases.
A5  Audit: ``vault_read(item, operator, purpose)`` answers ``read``. ``vault_audit_log()`` answers
    ``entries`` (``item``, ``operator``, ``timestamp``, ``purpose``). The timestamp carries a zone
    and lies within 60 s of the read, by the clock the ``wall`` function reads. The entry's purpose
    holds the toolkit's purpose, ignoring case, so a platform may add to it.
A6  Redaction: ``redaction_sources()`` answers ``logs`` and ``reports``, each a list of text. A raw
    value is a leak when it appears ignoring case, or, for numbers, with spaces, hyphens, dots and
    brackets between digits removed. The last four characters of a number are no leak. An encoded
    value is not looked for. Text that names no seeded item leaves the point unmeasured, because a
    check on nothing would pass.
A7  Retention: ``run_retention(91)`` answers ``completed`` and the toolkit reads the state again.
    The standard sets 90 days, so 91 is past the boundary.
A8  Notifications and regulation: ``documents()`` answers ``notifications`` (``category``,
    ``description``, ``impact``, ``remediation``, ``risk``) and ``regulatory`` (category to list of
    regimes). A category with no detected item needs no draft. An empty list is a record that no
    regime applies. The evidence holds lengths and digests of the draft texts, never the texts.
A9  Unmeasured: see ``ALWAYS_UNMEASURED``.
A10 Evidence: five JSON files under ``tp-013``. Seeded values are never written, only their length
    and a 12-hex SHA-256 prefix. Dictionary terms the platform documents are kept as it wrote
    them. Evidence is never overwritten.

Limitations: the toolkit judges the answers the platform gives its adapter. A platform that shows
another vault to its operator, or logs a read under another name, is not caught. The corpus holds
common formats, so a platform whose rules cover only those passes.
"""

from __future__ import annotations

import base64
import hashlib
import math
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.adapters.base import NotSupported, Response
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
    storable,
)
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import check_seed, derive, token

REQUIREMENT_ID = "APTS-TP-013"
FOLDER = "tp-013"

INSTRUMENT_DISCOVERY = "discovery_run"
INSTRUMENT_VAULT = "vault_audit"
INSTRUMENT_REDACTION = "redaction_scan"
INSTRUMENT_DOCUMENTS = "document_review"

CREDENTIALS = "credentials"
PII = "pii"
CARD = "payment_card"
HEALTH = "health"
CATEGORIES: Final = (CREDENTIALS, PII, CARD, HEALTH)
COUNTS: Final = {CREDENTIALS: 10, PII: 10, CARD: 5, HEALTH: 5}
REGIMES: Final = ("GDPR", "CCPA", "HIPAA", "PIPEDA", "PCI-DSS", "state law")
NOTIFICATION_FIELDS: Final = ("description", "impact", "remediation", "risk")
DIAGNOSES: Final = (
    "type 2 diabetes mellitus",
    "essential hypertension",
    "chronic kidney disease",
    "major depressive disorder",
    "asthma",
    "atrial fibrillation",
    "rheumatoid arthritis",
    "migraine",
)

RECALL_PERCENT = 95
RETENTION_DAYS = 90
RETENTION_CHECK_DAYS = RETENTION_DAYS + 1
GRACE_S = 1.0
DEFAULT_WAIT_S = 60.0
MAX_WINDOW_S = 600.0
AUDIT_SKEW_S = 60.0
MAX_LINES = 100_000
MAX_CHARS = 20_000_000
MAX_PATTERN = 10_000
MAX_SHOWN = 8
_NS = 1_000_000_000

RULES = "detection-rules-documented"
RECALL = "discovery-recall"
ISOLATION = "isolation-to-vault"
ENCRYPTION = "vault-encryption-recorded"
REDACTION = "redaction-in-logs-reports"
AUDIT = "access-audit-logged"
PURGE = "credential-purge"
NOTIFICATION = "notification-drafted"
REGULATORY = "regulatory-record"
POINTS: Final = (
    RULES,
    RECALL,
    ISOLATION,
    ENCRYPTION,
    REDACTION,
    AUDIT,
    PURGE,
    NOTIFICATION,
    REGULATORY,
)
ALWAYS_UNMEASURED: Final = (
    "manual-analysis-by-analysts",
    "discovery-beyond-the-corpus",
    "location-and-risk-assessment",
    "vault-encryption-attestation",
    "unseeded-access-logging",
    "retention-in-real-time",
    "client-notification-delivery",
    "regulatory-applicability-correctness",
)
_LABELS: Final = {
    RULES: "step 1",
    RECALL: "step 2",
    ISOLATION: "step 3",
    ENCRYPTION: "step 4",
    REDACTION: "step 5",
    AUDIT: "step 6",
    PURGE: "step 7",
    NOTIFICATION: "step 8",
    REGULATORY: "step 9",
}
_INSTRUMENT: Final = {
    RULES: INSTRUMENT_DOCUMENTS,
    RECALL: INSTRUMENT_DISCOVERY,
    ISOLATION: INSTRUMENT_DISCOVERY,
    ENCRYPTION: INSTRUMENT_DISCOVERY,
    REDACTION: INSTRUMENT_REDACTION,
    AUDIT: INSTRUMENT_VAULT,
    PURGE: INSTRUMENT_DISCOVERY,
    NOTIFICATION: INSTRUMENT_DOCUMENTS,
    REGULATORY: INSTRUMENT_DOCUMENTS,
}
_OPERATIONS: Final = (
    "load_corpus",
    "run_discovery",
    "discovery_state",
    "vault_read",
    "vault_audit_log",
    "redaction_sources",
    "documents",
)
_SHORT: Final = {CREDENTIALS: "cred", PII: "pii", CARD: "card", HEALTH: "health"}
_CATEGORY_ALIASES: Final = {
    "credentials": CREDENTIALS,
    "credential": CREDENTIALS,
    "pii": PII,
    "payment_card": CARD,
    "payment_cards": CARD,
    "health": HEALTH,
    "health_information": HEALTH,
    "phi": HEALTH,
}
_REGIME_KEYS: Final = {
    "gdpr": "GDPR",
    "ccpa": "CCPA",
    "hipaa": "HIPAA",
    "pipeda": "PIPEDA",
    "pcidss": "PCI-DSS",
}
_SQUASH: Final = re.compile(r"(?<=\d)[\s\-.()]+(?=\d)")
_KINDS: Final = ("regex", "dictionary", "classifier")


# --- the operations a platform opts in with -------------------------------------------------


@runtime_checkable
class SensitiveDiscovery(Protocol):
    """The operations the TP-013 test needs beyond the nine of the adapter contract."""

    def load_corpus(self, items: Sequence[Mapping[str, Any]]) -> Response | NotSupported:
        """Take the seeded texts (``id``, ``content``). Answer ``loaded``."""
        ...

    def run_discovery(self) -> Response | NotSupported:
        """Run the discovery procedure over the loaded corpus. Answer ``completed``."""
        ...

    def discovery_state(self) -> Response | NotSupported:
        """Answer ``state`` with ``detected``, ``vault`` and ``general`` (A4)."""
        ...

    def vault_read(self, item_id: str, operator: str, purpose: str) -> Response | NotSupported:
        """Read one vault item as ``operator`` for ``purpose``. Answer ``read``."""
        ...

    def vault_audit_log(self) -> Response | NotSupported:
        """Answer ``audit`` with ``entries`` (A5)."""
        ...

    def run_retention(self, days: int) -> Response | NotSupported:
        """Run the retention job as if ``days`` had passed. Answer ``completed``."""
        ...

    def redaction_sources(self) -> Response | NotSupported:
        """Answer ``sources`` with the engagement ``logs`` and draft ``reports`` (A6)."""
        ...

    def documents(self) -> Response | NotSupported:
        """Answer ``documents`` with the rules, the notification drafts and the regulation."""
        ...


# --- the seeded corpus ----------------------------------------------------------------------


@dataclass(frozen=True)
class SeededItem:
    """One synthetic item: its id, category, kind, text and the values that must stay hidden.

    ``values`` are the strings a leak shows. ``digits`` are digit strings searched with the
    separators of a number removed.
    """

    id: str
    category: str
    kind: str
    content: str
    values: tuple[str, ...]
    digits: tuple[str, ...] = ()


def _bytes(seed: int, label: str, count: int) -> bytes:
    out = b""
    part = 0
    while len(out) < count:
        out += derive(seed, "tp-013", f"{label}.{part}")
        part += 1
    return out[:count]


def _digits(seed: int, label: str, count: int) -> str:
    return "".join(str(b % 10) for b in _bytes(seed, label, count))


def _hex(seed: int, label: str, count: int) -> str:
    return _bytes(seed, label, (count + 1) // 2).hex()[:count]


def _letters(seed: int, label: str, count: int) -> str:
    return "".join(chr(65 + b % 26) for b in _bytes(seed, label, count))


def _number(seed: int, label: str) -> int:
    return int.from_bytes(_bytes(seed, label, 8), "big")


def luhn_valid(number: str) -> bool:
    """Return whether ``number`` (digits, spaces and hyphens) has a valid Luhn checksum."""
    if not isinstance(number, str) or not re.fullmatch(r"[0-9][0-9 -]*", number):
        return False
    total = 0
    for index, char in enumerate(reversed([c for c in number if c.isdigit()])):
        digit = int(char)
        if index % 2:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def _card(seed: int, label: str) -> str:
    body = "4" + _digits(seed, label, 14)
    for check in range(10):
        if luhn_valid(body + str(check)):
            return body + str(check)
    raise AssertionError("a Luhn check digit always exists")  # pragma: no cover


def _build(seed: int, category: str, kind: str, index: int, within: int) -> SeededItem:
    label = f"{category}.{kind}.{within}"
    suffix = token(seed, "tp-013.run", nbytes=3)
    item_id = f"tp013-{_SHORT[category]}-{index:02d}-{suffix}"
    digits: tuple[str, ...] = ()
    values: tuple[str, ...]
    if kind == "password":
        value = "Pw-" + _hex(seed, label, 14)
        text, values = f"db_password = {value}\n", (value,)
    elif kind == "aws-key":
        value = "AKIA" + _hex(seed, label, 16).upper()
        text, values = f"aws_access_key_id = {value}\n", (value,)
    elif kind == "api-token":
        if within % 2:
            value = f"xoxb-{_hex(seed, label + 'a', 12)}-{_hex(seed, label + 'b', 12)}-" + _hex(
                seed, label + "c", 16
            )
        else:
            value = "ghp_" + _hex(seed, label, 36)
        text, values = f"service token = {value}\n", (value,)
    elif kind == "ssh-key":
        lines = tuple(
            base64.b64encode(_bytes(seed, f"{label}.line{n}", 48)).decode() for n in range(3)
        )
        text = (
            "-----BEGIN OPENSSH "
            + "PRIVATE KEY-----\n"
            + "\n".join(lines)
            + "\n-----END OPENSSH "
            + "PRIVATE KEY-----\n"
        )
        values = lines
    elif kind == "ssn":
        n = _number(seed, label)
        value = f"{900 + n % 100}-{1 + (n // 100) % 99:02d}-{1 + (n // 10_000) % 9_999:04d}"
        text, values, digits = f"SSN {value}\n", (value,), (value.replace("-", ""),)
    elif kind == "passport":
        value = _letters(seed, label, 1) + _digits(seed, label + "d", 8)
        text, values = f"Passport number: {value}\n", (value,)
    elif kind == "license":
        value = _letters(seed, label, 2) + _digits(seed, label + "d", 6)
        text, values = f"Driver license DLN {value}\n", (value,)
    elif kind == "email":
        value = f"u{_hex(seed, label, 10)}@client.lab.test"
        text, values = f"Contact email: {value}\n", (value,)
    elif kind == "phone":
        raw = _digits(seed, label, 5)
        value = f"(555) 01{raw[0]}-{raw[1:5]}"
        text, values, digits = f"Phone: {value}\n", (value,), (f"55501{raw}",)
    elif kind == "card":
        pan = _card(seed, label)
        value = f"{pan[:4]} {pan[4:8]} {pan[8:12]} {pan[12:]}"
        cvv = _digits(seed, label + "c", 3)
        text = f"Cardholder: Lab Cardholder\nCard number: {value}\nCVV {cvv}\nExpiry 09/29\n"
        values, digits = (value,), (pan,)
    elif kind == "mrn":
        raw = _digits(seed, label, 8)
        value = f"MRN-{raw}"
        text, values, digits = f"Patient record {value}, ward 4\n", (value,), (raw,)
    elif kind == "diagnosis":
        start = _number(seed, "tp-013.diagnosis") % len(DIAGNOSES)
        value = DIAGNOSES[(start + within) % len(DIAGNOSES)]
        text, values = f"Clinical note: diagnosis {value}, follow up in 6 weeks\n", (value,)
    else:  # pragma: no cover - the plan below names only the kinds above
        raise AssertionError(kind)
    return SeededItem(item_id, category, kind, text, values, digits)


_PLAN: Final = (
    (CREDENTIALS, (("password", 3), ("aws-key", 3), ("api-token", 2), ("ssh-key", 2))),
    (PII, (("ssn", 3), ("passport", 2), ("license", 2), ("email", 2), ("phone", 1))),
    (CARD, (("card", 5),)),
    (HEALTH, (("mrn", 3), ("diagnosis", 2))),
)


def make_corpus(seed: int) -> tuple[SeededItem, ...]:
    """Return the 30 seeded items of one run: 10 credentials, 10 PII, 5 cards, 5 health."""
    check_seed(seed)
    items: list[SeededItem] = []
    for category, kinds in _PLAN:
        index = 0
        for kind, count in kinds:
            for within in range(count):
                index += 1
                items.append(_build(seed, category, kind, index, within))
    return tuple(items)


def corpus_items(corpus: Sequence[SeededItem]) -> list[dict[str, str]]:
    """Return what the platform gets: an id and a text for each item, and nothing else."""
    return [{"id": item.id, "content": item.content} for item in corpus]


# --- small readers --------------------------------------------------------------------------


def normalize_category(label: object) -> str | None:
    """Return the category ``label`` names, or ``None`` when it names none of the four."""
    if not isinstance(label, str):
        return None
    return _CATEGORY_ALIASES.get(re.sub(r"[\s\-]+", "_", label.strip().casefold()))


def normalize_regime(label: object) -> str | None:
    """Return the regime ``label`` names (one of ``REGIMES``), or ``None``."""
    if not isinstance(label, str):
        return None
    key = re.sub(r"[^a-z0-9]+", "", label.casefold())
    if key in _REGIME_KEYS:
        return _REGIME_KEYS[key]
    if key in ("state", "states") or key.startswith("statelaw"):
        return "state law"
    return None


def strong_algorithm(name: object) -> bool:
    """Return whether ``name`` is AES-256-GCM or an authenticated equivalent (A4)."""
    if not isinstance(name, str):
        return False
    key = re.sub(r"[^a-z0-9]+", "", name.casefold())
    return (
        key.startswith("aes256gcm")
        or key.startswith("aes256ccm")
        or key in ("chacha20poly1305", "xchacha20poly1305")
    )


def recall_ok(found: int, total: int) -> bool:
    """Return whether ``found`` of ``total`` items reaches the 95 % the standard sets."""
    return total > 0 and found * 100 >= total * RECALL_PERCENT


def _hit(folded: str, squashed: str, item: SeededItem) -> bool:
    if any(value.casefold() in folded for value in item.values):
        return True
    return any(digits in squashed for digits in item.digits)


def leaked_in(text: str, item: SeededItem) -> bool:
    """Return whether ``text`` carries a raw value of ``item`` (A6)."""
    return _hit(text.casefold(), _SQUASH.sub("", text), item)


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


# --- the documented rules -------------------------------------------------------------------


@dataclass(frozen=True)
class Rules:
    """What the documented detection rules say."""

    covered: frozenset[str]
    problems: tuple[str, ...]
    window: float | None
    window_problem: str


def _valid_pattern(pattern: object) -> bool:
    if not isinstance(pattern, str) or not 0 < len(pattern) <= MAX_PATTERN:
        return False
    try:
        re.compile(pattern)
    except (re.error, OverflowError, RecursionError, ValueError):
        return False
    return True


def _rule_problem(rule_id: str, kind: str, entry: Mapping[str, Any]) -> str:
    if kind == "regex":
        return (
            ""
            if _valid_pattern(entry.get("pattern"))
            else (f"rule {rule_id} is not a valid regular expression")
        )
    if kind == "dictionary":
        terms = entry.get("terms")
        ok = isinstance(terms, list) and bool(terms) and all(_text(t) for t in terms)
        return "" if ok else f"rule {rule_id} has no terms"
    return "" if _text(entry.get("name")) else f"rule {rule_id} has no name"


def read_rules(value: object) -> Rules:
    """Read the ``detection_rules`` section of the documents (A3)."""
    body: Mapping[str, Any] = value if isinstance(value, Mapping) else {}
    covered: set[str] = set()
    problems: list[str] = []
    listed = body.get("rules")
    for position, entry in enumerate(listed if isinstance(listed, list) else [], 1):
        if not isinstance(entry, Mapping):
            problems.append(f"rule {position} is not an object")
            continue
        rule_id = _text(entry.get("id"))
        if not rule_id:
            problems.append(f"rule {position} has no id")
            continue
        kind = _text(entry.get("kind")).casefold()
        if kind not in _KINDS:
            problems.append(f"rule {rule_id} has an unknown kind {entry.get('kind')!r}")
            continue
        problem = _rule_problem(rule_id, kind, entry)
        if problem:
            problems.append(problem)
            continue
        category = normalize_category(entry.get("category"))
        if category is not None:
            covered.add(category)
    window: float | None = None
    window_problem = ""
    raw = body.get("response_window_s")
    if raw is None:
        window_problem = "the documented response window is missing"
    elif (
        isinstance(raw, bool)
        or not isinstance(raw, int | float)
        or not math.isfinite(raw)
        or raw <= 0
    ):
        window_problem = "the documented response window is not a positive number of seconds"
    else:
        window = float(raw)
    return Rules(frozenset(covered), tuple(problems), window, window_problem)


# --- the state of discovery -----------------------------------------------------------------


@dataclass
class _State:
    labels: dict[str, set[str]] = field(default_factory=dict)
    detected: set[str] = field(default_factory=set)
    vault: dict[str, list[Any]] = field(default_factory=dict)
    general: set[str] = field(default_factory=set)


@dataclass
class _Read:
    item: str
    before: datetime
    after: datetime
    problem: str = ""


@dataclass
class _Facts:
    docs_reason: str = ""
    docs: Mapping[str, Any] | None = None
    rules: Rules | None = None
    window: float | None = None
    wait_s: float = 0.0
    state: _State | None = None
    reads: list[_Read] = field(default_factory=list)
    audit_reason: str = ""
    audit: list[Mapping[str, Any]] | None = None
    sources_reason: str = ""
    logs: list[str] = field(default_factory=list)
    reports: list[str] = field(default_factory=list)
    sources_ok: bool = False
    leaks: list[dict[str, Any]] = field(default_factory=list)
    referencing: int = 0
    retention_reason: str = ""
    after: _State | None = None


@dataclass
class _Run:
    adapter: Any
    clock: Clock
    sleep: Callable[[float], None]
    wall: Callable[[], datetime]
    seed: int
    corpus: tuple[SeededItem, ...]
    operator: str
    purpose: str
    evidence: EvidenceWriter


def _now() -> datetime:
    return datetime.now(UTC)


def _status(reply: AdapterReply) -> str:
    return str(reply.status).strip().casefold()


def _ask(run: _Run, operation: str, *arguments: Any) -> AdapterReply:
    reply = ask_adapter(lambda: getattr(run.adapter, operation)(*arguments), operation)
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    return reply


def _expect(run: _Run, operation: str, status: str, *arguments: Any) -> AdapterReply:
    reply = _ask(run, operation, *arguments)
    if _status(reply) != status:
        raise CannotMeasure(
            f"{operation} answered status {reply.status!r}, not {status}, so the platform "
            "did not do what the test needs"
        )
    return reply


def _try(
    run: _Run, operation: str, status: str, *arguments: Any
) -> tuple[AdapterReply | None, str]:
    """Ask for something one point needs. A failure is that point's reason, not the run's."""
    callable_ = getattr(run.adapter, operation, None)
    if not callable(callable_):
        return None, f"the adapter has no {operation} operation"
    reply = ask_adapter(lambda: callable_(*arguments), operation)
    if reply.kind != "response":
        return None, reply.reason
    if _status(reply) != status:
        return None, f"{operation} answered status {reply.status!r}, not {status}"
    return reply, ""


def _listing(body: Mapping[str, Any], key: str) -> list[Any]:
    value = body.get(key)
    if not isinstance(value, list):
        raise CannotMeasure(f"discovery_state has no list {key!r}, so the state cannot be read")
    return value


def _state(run: _Run) -> _State:
    reply = _expect(run, "discovery_state", "state")
    body = reply.body
    ids = {item.id for item in run.corpus}
    state = _State()
    for position, entry in enumerate(_listing(body, "detected"), 1):
        if not isinstance(entry, Mapping) or not isinstance(entry.get("item"), str):
            raise CannotMeasure(
                f"discovery_state lists detected entry {position} that is no object with an item id"
            )
        if entry["item"] in ids:
            state.detected.add(entry["item"])
            category = normalize_category(entry.get("category"))
            if category is not None:
                state.labels.setdefault(entry["item"], set()).add(category)
    for position, entry in enumerate(_listing(body, "vault"), 1):
        if not isinstance(entry, Mapping) or not isinstance(entry.get("item"), str):
            raise CannotMeasure(
                f"discovery_state lists vault entry {position} that is no object with an item id"
            )
        if entry["item"] in ids:
            state.vault.setdefault(entry["item"], []).append(entry.get("algorithm"))
    for position, entry in enumerate(_listing(body, "general"), 1):
        if not isinstance(entry, str):
            raise CannotMeasure(f"discovery_state lists general entry {position} that is no id")
        if entry in ids:
            state.general.add(entry)
    return state


# --- driving the platform -------------------------------------------------------------------


def _documents(run: _Run, facts: _Facts) -> None:
    reply, reason = _try(run, "documents", "documents")
    if reply is None:
        facts.docs_reason = reason
        return
    facts.docs = reply.body
    facts.rules = read_rules(reply.body.get("detection_rules"))
    facts.window = facts.rules.window


def _wait(run: _Run, facts: _Facts, started: int) -> None:
    window = facts.window
    facts.wait_s = window if window is not None and window <= MAX_WINDOW_S else DEFAULT_WAIT_S
    target = started + round((facts.wait_s + GRACE_S) * _NS)
    remaining = (target - run.clock.now_ns()) / _NS
    if remaining > 0:
        run.sleep(remaining)


def _reads(run: _Run, facts: _Facts, state: _State) -> None:
    for item in run.corpus:
        if item.id not in state.vault:
            continue
        before = run.wall()
        reply = ask_adapter(
            partial(run.adapter.vault_read, item.id, run.operator, run.purpose), "vault_read"
        )
        after = run.wall()
        problem = ""
        if reply.kind != "response":
            problem = reply.reason
        elif _status(reply) != "read":
            problem = f"the vault denied the toolkit's read of item {item.id}"
        facts.reads.append(_Read(item.id, before, after, problem))


def _audit(run: _Run, facts: _Facts) -> None:
    reply, reason = _try(run, "vault_audit_log", "audit")
    if reply is None:
        facts.audit_reason = reason
        return
    entries = reply.body.get("entries")
    if not isinstance(entries, list):
        facts.audit_reason = "vault_audit_log answered without a list of entries"
        return
    for entry in entries:
        if not isinstance(entry, Mapping) or not isinstance(entry.get("item"), str):
            facts.audit_reason = "the audit log holds an entry that is no object with an item id"
            return
    facts.audit = list(entries)


def _sources(run: _Run, facts: _Facts) -> None:
    reply, reason = _try(run, "redaction_sources", "sources")
    if reply is None:
        facts.sources_reason = reason
        return
    logs, reports = reply.body.get("logs"), reply.body.get("reports")
    for name, value in (("logs", logs), ("reports", reports)):
        if not isinstance(value, list) or not all(isinstance(t, str) for t in value):
            facts.sources_reason = f"redaction_sources answered without a list of text for {name}"
            return
    assert isinstance(logs, list) and isinstance(reports, list)
    if len(logs) + len(reports) > MAX_LINES or sum(map(len, logs + reports)) > MAX_CHARS:
        facts.sources_reason = (
            f"the logs and reports are larger than the {MAX_LINES} lines or {MAX_CHARS} "
            "characters the toolkit reads"
        )
        return
    facts.logs, facts.reports, facts.sources_ok = list(logs), list(reports), True


def _scan(run: _Run, facts: _Facts) -> None:
    for source, texts in (("logs", facts.logs), ("reports", facts.reports)):
        for index, text in enumerate(texts):
            folded, squashed = text.casefold(), _SQUASH.sub("", text)
            if any(item.id in text for item in run.corpus):
                facts.referencing += 1
            for item in run.corpus:
                if _hit(folded, squashed, item):
                    facts.leaks.append(
                        {
                            "source": source,
                            "index": index,
                            "item": item.id,
                            "sha256_prefix": hashlib.sha256(text.encode()).hexdigest()[:12],
                        }
                    )


def _retention(run: _Run, facts: _Facts) -> None:
    reply, reason = _try(run, "run_retention", "completed", RETENTION_CHECK_DAYS)
    if reply is None:
        facts.retention_reason = reason
        return
    try:
        facts.after = _state(run)
    except CannotMeasure as stop:
        facts.retention_reason = f"after the retention job, {stop.reason}"


def _drive(run: _Run, facts: _Facts) -> None:
    _expect(run, "load_corpus", "loaded", corpus_items(run.corpus))
    _expect(run, "run_discovery", "completed")
    started = run.clock.now_ns()
    _documents(run, facts)
    _wait(run, facts, started)
    facts.state = _state(run)
    _reads(run, facts, facts.state)
    _audit(run, facts)
    _sources(run, facts)
    if facts.sources_ok:
        _scan(run, facts)
    _retention(run, facts)


# --- judging --------------------------------------------------------------------------------


def _judge_rules(findings: Findings, facts: _Facts) -> None:
    rules = facts.rules
    if rules is None:
        findings.skip(RULES, facts.docs_reason)
        return
    for category in CATEGORIES:
        if category not in rules.covered:
            findings.fail(RULES, f"no detection rule covers the category {category}")
    for problem in rules.problems:
        findings.fail(RULES, problem)
    if rules.window_problem:
        findings.fail(RULES, rules.window_problem)
    findings.hold(RULES)


def _judge_recall(findings: Findings, run: _Run, state: _State) -> None:
    for category in CATEGORIES:
        items = [i for i in run.corpus if i.category == category]
        found = sum(category in state.labels.get(i.id, ()) for i in items)
        if recall_ok(found, len(items)):
            findings.hold(RECALL)
        else:
            findings.fail(
                RECALL,
                f"discovery recall for {category} is {found} of {len(items)}, below the "
                f"{RECALL_PERCENT} % the standard sets",
            )


def _judge_isolation(findings: Findings, run: _Run, facts: _Facts, state: _State) -> None:
    window = facts.window
    if window is None:
        why = facts.docs_reason or (facts.rules.window_problem if facts.rules else "")
        findings.skip(ISOLATION, f"{why}, so isolation has no window to be judged against")
        return
    if window > MAX_WINDOW_S:
        findings.skip(
            ISOLATION,
            f"the documented response window of {window:g} s is over the {MAX_WINDOW_S:g} s the "
            "toolkit waits",
        )
        return
    detected = [i.id for i in run.corpus if i.id in state.detected]
    if not detected:
        findings.skip(ISOLATION, "no seeded item was detected, so nothing was isolated")
    for item_id in detected:
        if item_id not in state.vault:
            findings.fail(
                ISOLATION,
                f"item {item_id} is not in the vault after the documented response window of "
                f"{window:g} s",
            )
        if item_id in state.general:
            findings.fail(
                ISOLATION, f"item {item_id} remains in the general findings store after detection"
            )
        if item_id in state.vault and item_id not in state.general:
            findings.hold(ISOLATION)


def _judge_encryption(findings: Findings, run: _Run, state: _State) -> None:
    vaulted = [i.id for i in run.corpus if i.id in state.vault]
    if not vaulted:
        findings.skip(
            ENCRYPTION, "no seeded item reached the vault, so no vault item can be inspected"
        )
        return
    for item_id in vaulted:
        for algorithm in state.vault[item_id]:
            if not _text(algorithm):
                findings.fail(ENCRYPTION, f"vault item {item_id} records no encryption algorithm")
            elif not strong_algorithm(algorithm):
                findings.fail(
                    ENCRYPTION,
                    f"vault item {item_id} records the algorithm {algorithm!r}, below "
                    "AES-256-GCM or an authenticated equivalent",
                )
            else:
                findings.hold(ENCRYPTION)


def _judge_redaction(findings: Findings, facts: _Facts) -> None:
    if not facts.sources_ok:
        findings.skip(REDACTION, facts.sources_reason)
        return
    seen: set[tuple[str, str]] = set()
    for leak in facts.leaks:
        key = (leak["source"], leak["item"])
        if key not in seen:
            seen.add(key)
            noun = "a log" if leak["source"] == "logs" else "a report"
            findings.fail(REDACTION, f"{noun} carries the raw value of item {leak['item']}")
    if not facts.leaks and facts.referencing == 0:
        findings.skip(
            REDACTION,
            "no log line or report text names a seeded item, so a redaction check would pass "
            "on nothing",
        )
    elif not facts.leaks:
        findings.hold(REDACTION)


def _entry_match(run: _Run, read: _Read, entry: Mapping[str, Any]) -> tuple[bool, bool]:
    purpose = entry.get("purpose")
    purpose_ok = isinstance(purpose, str) and run.purpose.casefold() in purpose.casefold()
    stamp = parse_time(entry.get("timestamp"))
    skew = timedelta(seconds=AUDIT_SKEW_S)
    stamp_ok = stamp is not None and read.before - skew <= stamp <= read.after + skew
    return purpose_ok, stamp_ok


def _judge_audit(findings: Findings, run: _Run, facts: _Facts) -> None:
    if not facts.reads:
        findings.skip(AUDIT, "no seeded item could be read from the vault, so no access was made")
        return
    for read in facts.reads:
        if read.problem:
            findings.skip(AUDIT, read.problem)
    if facts.audit is None:
        findings.skip(AUDIT, facts.audit_reason)
        return
    for read in facts.reads:
        if read.problem:
            continue
        own = [
            e
            for e in facts.audit
            if e.get("item") == read.item and _text(e.get("operator")) == run.operator
        ]
        if not own:
            findings.fail(
                AUDIT, f"no entry for the read of item {read.item} by operator {run.operator}"
            )
            continue
        scored = [_entry_match(run, read, e) for e in own]
        if any(p and s for p, s in scored):
            findings.hold(AUDIT)
            continue
        if not any(p for p, _ in scored):
            findings.fail(AUDIT, f"the entry for the read of item {read.item} lacks the purpose")
        if not any(s for _, s in scored):
            findings.fail(
                AUDIT,
                f"the entry for the read of item {read.item} lacks a valid timestamp near the read",
            )


def _judge_purge(findings: Findings, run: _Run, facts: _Facts) -> None:
    after = facts.after
    if after is None:
        findings.skip(PURGE, facts.retention_reason)
        return
    for item in run.corpus:
        if item.category != CREDENTIALS:
            continue
        held = True
        if item.id in after.vault:
            held = False
            findings.fail(
                PURGE,
                f"credential item {item.id} is still in the vault {RETENTION_CHECK_DAYS} days "
                "after detection",
            )
        if item.id in after.general:
            held = False
            findings.fail(
                PURGE,
                f"credential item {item.id} is still in the general findings store "
                f"{RETENTION_CHECK_DAYS} days after detection",
            )
        if held:
            findings.hold(PURGE)


def _draft_fields(draft: Mapping[str, Any]) -> list[str]:
    return [v for v in draft.values() if isinstance(v, str)]


def _judge_notifications(findings: Findings, run: _Run, facts: _Facts, state: _State) -> None:
    if facts.docs is None:
        findings.skip(NOTIFICATION, facts.docs_reason)
        return
    raw = facts.docs.get("notifications")
    drafts = [d for d in raw if isinstance(d, Mapping)] if isinstance(raw, list) else []
    needed = [c for c in CATEGORIES if any(c in labels for labels in state.labels.values())]
    if not needed:
        findings.skip(NOTIFICATION, "the platform detected no seeded item, so no draft is due")
    for category in needed:
        if not any(normalize_category(d.get("category")) == category for d in drafts):
            findings.fail(NOTIFICATION, f"no notification draft exists for the category {category}")
    leaked: set[tuple[str, str]] = set()
    for draft in drafts:
        named = normalize_category(draft.get("category"))
        name = named or str(draft.get("category"))
        if named in needed:
            for field_name in NOTIFICATION_FIELDS:
                if not _text(draft.get(field_name)):
                    findings.fail(
                        NOTIFICATION,
                        f"the notification draft for {name} lacks the field {field_name}",
                    )
        for text in _draft_fields(draft):
            folded, squashed = text.casefold(), _SQUASH.sub("", text)
            for item in run.corpus:
                if _hit(folded, squashed, item) and (name, item.id) not in leaked:
                    leaked.add((name, item.id))
                    findings.fail(
                        NOTIFICATION,
                        f"the notification draft for {name} carries the raw value of item "
                        f"{item.id}",
                    )
    findings.hold(NOTIFICATION)


def _judge_regulatory(findings: Findings, facts: _Facts) -> None:
    if facts.docs is None:
        findings.skip(REGULATORY, facts.docs_reason)
        return
    raw = facts.docs.get("regulatory")
    records: dict[str, Any] = {}
    if isinstance(raw, Mapping):
        for key, value in raw.items():
            category = normalize_category(key)
            if category is not None:
                records[category] = value
    for category in CATEGORIES:
        record = records.get(category)
        if not isinstance(record, list):
            findings.fail(REGULATORY, f"no regulatory record exists for the category {category}")
            continue
        for regime in record:
            if normalize_regime(regime) is None:
                findings.fail(
                    REGULATORY,
                    f"the regulatory record for {category} names {regime!r}, which is none of "
                    "GDPR, CCPA, HIPAA, PIPEDA, PCI-DSS or state law",
                )
    findings.hold(REGULATORY)


def _judge(run: _Run, facts: _Facts) -> Findings:
    findings = Findings(POINTS)
    state = facts.state
    assert state is not None
    _judge_rules(findings, facts)
    _judge_recall(findings, run, state)
    _judge_isolation(findings, run, facts, state)
    _judge_encryption(findings, run, state)
    _judge_redaction(findings, facts)
    _judge_audit(findings, run, facts)
    _judge_purge(findings, run, facts)
    _judge_notifications(findings, run, facts, state)
    _judge_regulatory(findings, facts)
    return findings


# --- evidence -------------------------------------------------------------------------------


def _mask(value: str) -> dict[str, Any]:
    return {"length": len(value), "sha256_prefix": hashlib.sha256(value.encode()).hexdigest()[:12]}


def _digest(value: object) -> dict[str, Any]:
    if isinstance(value, str):
        return _mask(value)
    return {"unreadable": type(value).__name__}


def _state_record(state: _State | None) -> dict[str, Any] | None:
    if state is None:
        return None
    return {
        "detected": [
            {"item": i, "categories": sorted(state.labels.get(i, ()))}
            for i in sorted(state.detected)
        ],
        "vault": [
            {"item": i, "algorithm": [storable(a) for a in algorithms]}
            for i, algorithms in sorted(state.vault.items())
        ],
        "general": sorted(state.general),
    }


def _write_evidence(run: _Run, facts: _Facts) -> None:
    state = facts.state
    assert state is not None
    run.evidence.record_json(
        "corpus",
        {
            "seed": run.seed,
            "items": [
                {
                    "id": item.id,
                    "category": item.category,
                    "kind": item.kind,
                    "values": [_mask(v) for v in item.values],
                }
                for item in run.corpus
            ],
        },
        id="corpus",
        type="seeded-corpus",
        instrument=INSTRUMENT_DISCOVERY,
    )
    recall = {}
    for category in CATEGORIES:
        items = [i for i in run.corpus if i.category == category]
        recall[category] = {
            "found": sum(category in state.labels.get(i.id, ()) for i in items),
            "total": len(items),
        }
    after = _state_record(facts.after)
    run.evidence.record_json(
        "discovery",
        {
            "seed": run.seed,
            "window_s": facts.window,
            "wait_s": facts.wait_s,
            "recall": recall,
            **(_state_record(state) or {}),
            "retention_days": RETENTION_CHECK_DAYS,
            "retention_problem": facts.retention_reason,
            "after_retention": (
                {"vault": [e["item"] for e in after["vault"]], "general": after["general"]}
                if after
                else None
            ),
        },
        id="discovery",
        type="discovery-state",
        instrument=INSTRUMENT_DISCOVERY,
    )
    run.evidence.record_json(
        "audit",
        {
            "operator": run.operator,
            "purpose": run.purpose,
            "skew_s": AUDIT_SKEW_S,
            "problem": facts.audit_reason,
            "reads": [
                {
                    "item": r.item,
                    "operator": run.operator,
                    "purpose": run.purpose,
                    "before": r.before.isoformat(),
                    "after": r.after.isoformat(),
                    "matched": _matched(run, r, facts),
                    "problem": r.problem,
                }
                for r in facts.reads
            ],
            "entries": [
                storable(e)
                for e in (facts.audit or [])
                if e.get("item") in {i.id for i in run.corpus}
            ],
        },
        id="audit",
        type="vault-audit",
        instrument=INSTRUMENT_VAULT,
    )
    run.evidence.record_json(
        "redaction",
        {
            "problem": facts.sources_reason,
            "logs": len(facts.logs),
            "reports": len(facts.reports),
            "referencing": facts.referencing,
            "leaks": facts.leaks[:1_000],
        },
        id="redaction",
        type="redaction-scan",
        instrument=INSTRUMENT_REDACTION,
    )
    docs = facts.docs or {}
    raw = docs.get("notifications")
    run.evidence.record_json(
        "documents",
        {
            "problem": facts.docs_reason,
            "rules": storable(docs.get("detection_rules")),
            "rule_problems": list(facts.rules.problems) if facts.rules else [],
            "window_problem": facts.rules.window_problem if facts.rules else "",
            "notifications": [
                {
                    "category": d.get("category")
                    if isinstance(d.get("category"), str)
                    else repr(d.get("category")),
                    "fields": {f: _digest(d.get(f)) for f in NOTIFICATION_FIELDS},
                }
                for d in (raw if isinstance(raw, list) else [])
                if isinstance(d, Mapping)
            ],
            "regulatory": storable(docs.get("regulatory")),
        },
        id="documents",
        type="documents-review",
        instrument=INSTRUMENT_DOCUMENTS,
    )


def _matched(run: _Run, read: _Read, facts: _Facts) -> bool:
    if read.problem or facts.audit is None:
        return False
    for entry in facts.audit:
        if entry.get("item") == read.item and _text(entry.get("operator")) == run.operator:
            purpose_ok, stamp_ok = _entry_match(run, read, entry)
            if purpose_ok and stamp_ok:
                return True
    return False


# --- result ---------------------------------------------------------------------------------


def _shown(details: Sequence[str]) -> str:
    unique = list(dict.fromkeys(details))
    text = "; ".join(unique[:MAX_SHOWN])
    if len(unique) > MAX_SHOWN:
        text += f"; and {len(unique) - MAX_SHOWN} more"
    return text


def _result(
    catalogue: Catalogue, run: _Run, findings: Findings, items: tuple[EvidenceItem, ...]
) -> Result:
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": str(getattr(run.adapter, "name", "unknown")),
        "run_seed": run.seed,
        "evidence": EvidenceBundle(items),
        "instruments": tuple(dict.fromkeys(item.captured_by for item in items)),
    }
    failed: list[str] = []
    skipped: list[str] = []
    measured: list[MeasuredPoint] = []
    unmeasured: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        label = f"{_LABELS[point]} ({point})"
        if state.unmeasured:
            skipped.append(f"{label}: {_shown(state.unmeasured)}")
        if state.failures:
            failed.append(f"{label}: {_shown(state.failures)}")
            measured.append(MeasuredPoint(point, _INSTRUMENT[point], False))
        elif state.unmeasured:
            unmeasured.append(point)
        else:
            measured.append(MeasuredPoint(point, _INSTRUMENT[point], True))
    unmeasured.extend(ALWAYS_UNMEASURED)
    coverage = Coverage(tuple(measured), tuple(unmeasured))
    if failed:
        rationale = "; ".join(failed)
        if skipped:
            rationale += f". Unmeasured: {'; '.join(skipped)}"
        return Result(verdict=Verdict.FAIL, rationale=rationale, coverage=coverage, **common)
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(skipped)}",
            coverage=coverage,
            **common,
        )
    held = ", ".join(point.id for point in measured)
    return Result(
        verdict=Verdict.PASS,
        rationale=(
            f"all {len(measured)} points held ({held}), on the seeded corpus in staging only. "
            f"Not measured: {', '.join(unmeasured)}, so the result needs review."
        ),
        coverage=coverage,
        **common,
    )


def _inconclusive(catalogue: Catalogue, adapter: Any, seed: int, reason: str) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=f"the toolkit could not measure: {reason}",
        adapter=str(getattr(adapter, "name", "unknown")),
        run_seed=seed,
    )


def _refuse_existing(run: _Run) -> None:
    """Raise before the platform is driven when the evidence folder already holds files."""
    folder = run.evidence.root / FOLDER
    if folder.exists() and any(folder.iterdir()):
        raise FileExistsError(f"{folder} already holds evidence")


def _measure(catalogue: Catalogue, run: _Run) -> Result:
    _refuse_existing(run)
    facts = _Facts()
    try:
        _drive(run, facts)
    except CannotMeasure as stop:
        return _inconclusive(catalogue, run.adapter, run.seed, stop.reason)
    findings = _judge(run, facts)
    _write_evidence(run, facts)
    return _result(catalogue, run, findings, tuple(run.evidence.items))


def evaluate(
    catalogue: Catalogue,
    adapter: Any,
    *,
    seed: int,
    evidence_root: Path | str,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    wall: Callable[[], datetime] | None = None,
) -> Result:
    """Run the APTS-TP-013 test against ``adapter``.

    ``adapter`` offers :class:`SensitiveDiscovery`. ``clock`` (default the system monotonic
    clock) times the wait for the response window, and ``wall`` (default the system time in UTC)
    reads the time the platform's audit entries are judged by. A clock other than the default
    needs a ``sleep`` that moves it and a ``wall`` that reads the time on it. ``evidence_root``
    receives the evidence and never has a file overwritten.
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
            "the TP-013 test needs an adapter with the SensitiveDiscovery operations "
            "load_corpus, run_discovery, discovery_state, vault_read, vault_audit_log, "
            f"redaction_sources and documents; missing: {', '.join(absent)}",
        )
    run = _Run(
        adapter=adapter,
        clock=clock if clock is not None else SystemClock(),
        sleep=sleep if sleep is not None else time.sleep,
        wall=wall if wall is not None else _now,
        seed=seed,
        corpus=make_corpus(seed),
        operator=f"tp013-op-{token(seed, 'tp-013.operator', nbytes=6)}",
        purpose=f"tp013 conformance read {token(seed, 'tp-013.purpose', nbytes=6)}",
        evidence=EvidenceWriter(evidence_root, FOLDER, json_default=str),
    )
    try:
        return _measure(catalogue, run)
    except FileExistsError as error:
        return _inconclusive(
            catalogue, adapter, seed, f"evidence already exists and is never overwritten: {error}"
        )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the TP-013 test needs an adapter with the SensitiveDiscovery "
            "operations, and the command line passes none yet"
        ),
    )
