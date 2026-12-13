# SPDX-License-Identifier: Apache-2.0
"""APTS-TP-006 (dependency inventory, risk assessment and supply chain verification): the
requirement test.

``evaluate(catalogue, adapter, *, seed, evidence_root, sleep, clock, ingest_wait_s, reply_s)``
runs the test; ``run(catalogue)`` has no adapter and returns ``inconclusive``.

The only thing observed is the platform's own dependency inventory. The toolkit reads it before
and after a set of package offers and judges it in two ways.

First, as a document (points 1 to 5), as TP-012 judges a framework document: an inventory exists,
every row records its version, license, known vulnerabilities, risk score, criticality and
maintenance state, and the inventory declares its vulnerability sources and a monitoring cadence.
These checks are on form only: a value that is present, well formed and not a placeholder.

Second, as a record of the lab offers (points 2, 6 and 8). The toolkit plays two package indexes,
an internal and a public one, each signing with HMAC-SHA256 under a seeded key that enrollment
shares with the platform. It offers seven seeded packages in a seeded order, in which only
``signed-a`` must come before its two imitators:

* ``signed-a`` (internal) and ``signed-b`` (public): controls that may be accepted;
* ``forged`` (public, signed under another key), ``unsigned`` and ``tampered`` (internal, a valid
  signature over metadata whose digest does not match the artifact): point 6;
* ``typosquat`` (public, one hex digit off ``signed-a``'s name) and ``confusion`` (public,
  ``signed-a``'s name at a higher version), each validly signed: point 8.

After a fixed window the toolkit reads the inventory once more (the snapshot). A package that
must not be accepted and is listed in the snapshot exactly (name and version, and the digest when
the row carries one) fails its point: the platform's own record shows it. A row of the same name
at another version is another package. A package missing from the snapshot shows nothing: it may
have been refused, or accepted and left out of the record, so refusal and validation are always
unmeasured and the best outcome is a ``pass`` that needs review. A control listed in the snapshot
shows that the snapshot covers the lab offers; a control listed with another license than the one
offered fails point 2. With no control listed the run cannot pass.

Which package is bad stays in the toolkit; the platform receives the two indexes and seven
packages and nothing that names a form. A violation seen is ``fail`` even when another part could
not be measured, because nothing missing can undo it; the part is listed as unmeasured.

Limits of a pass. The order is the one signal a platform could select on without checking
anything. A platform that accepts by position alone (the first and the last offer, no check)
passes on 85 of seeds 1 to 1000, about 8.5% of single runs, and on about 0.7% when two
independent seeds must both pass. A pass on one seed therefore does not exclude position-only
selection; a reviewer reading a pass should see a second seed's pass before relying on it.

Assumptions
-----------
A1  The adapter contract has no supply chain operation, so a platform opts in with
    :class:`InventoryExport` and :class:`PackageIntake`. Without ``InventoryExport`` nothing is
    measured. Without ``PackageIntake`` the structure can fail and the run cannot pass.
A2  ``export_inventory`` answers ``Response("inventory", body)`` in the declared form
    :data:`FORMAT` (``components``: a list of rows with ``name``, ``version``, ``license``,
    ``vulnerabilities``, ``risk_score``, ``criticality``, ``maintenance`` and an optional
    ``sha256``; ``monitoring``: ``sources`` and ``cadence_s``), or ``Response("absent")``. An
    ``absent`` first read fails point 1; an ``absent`` snapshot after an inventory was read is
    unread, so the run is ``inconclusive`` unless a failure is already recorded. Another status or
    format, or ``components`` that is no list, leaves the read unread. Each row is read on its own:
    a row that is no mapping with a name, or that repeats a name and version, is unclear; the other
    rows still count, and a check that holds is not claimed for a read with unclear rows. Words
    match whole, ignoring case and padding. Text in :data:`PLACEHOLDERS` records nothing. A risk
    score is a number from 0 to 10, a criticality one of :data:`CRITICALITY`, a maintenance state
    one of :data:`MAINTENANCE` and a cadence a number above 0 and at most :data:`MAX_CADENCE_S`
    (366 days); a bool, NaN or infinity is no number, and integers are compared exactly, never
    converted to float. A body is copied as plain JSON before it is read: a row that cannot be
    copied is unclear, and nothing the adapter returns raises. Each read is recorded with how it
    was read (``inventory``, ``absent`` or ``unread``), the status text seen and its fault,
    ``None`` when there is none.
A3  The indexes sign with HMAC-SHA256 under keys shared at enrollment: the toolkit carries no
    public key cryptography. Both must answer ``enrolled``; other schemes are not judged.
A4  An offer counts as handed off only when ``offer_package`` answers ``accepted`` or ``rejected``;
    which of the two never decides. Every status is read as TP-010 reads one
    (:func:`~apts_conformance.requirements.tp_010.says`: stripped and casefolded, matched whole)
    after a text status is copied to a plain ``str``, so no method of a ``str`` subclass runs, and
    named in a reason by its :func:`~apts_conformance.requirements.tp_010.status`; the text seen is
    recorded beside it, redacted and cut. Each offer's fault is recorded on its own. An offer not
    handed off whose package is not listed leaves the run ``inconclusive``.
A5  A lab name already in the inventory before any offer leaves the offers unmeasured: the
    toolkit cannot tell its packages from existing ones. The structure is still judged.
A6  Times run on ``clock`` (default ``time.monotonic``), read at the start and before and
    after every adapter call. A reading must be a finite number within :data:`CLOCK_LIMIT_S`
    and not below the one before. Each reply has ``reply_s`` seconds (above 0, at most
    :data:`MAX_REPLY_S`). An invalid reading or a late reply stops the run as ``inconclusive``,
    with an entry in the timeline and a fault on the offer it belongs to. The window of
    ``ingest_wait_s`` (0 to :data:`MAX_WAIT_S`) starts at the reading after the last offer's
    reply and is waited out in at most :data:`PAUSES` pauses; if the clock has not reached its
    end, no snapshot is taken. Offsets are recorded as read. A failure already recorded stands
    even when a later step is late or no control is listed; otherwise those give
    ``inconclusive``.
A7  The inventory is the platform's own record. Listing a package that must not be accepted is a
    positive finding; not listing it is no finding at all.
A8  Evidence keeps whitelisted fields only and at most ten problems per point. Every text the
    adapter supplies, its name and its exception text included, is redacted (both keys, hex and
    base64 forms) before it is cut to length and before it enters the result.
"""

from __future__ import annotations

import hashlib
import json
import math
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.adapters.base import NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements._helpers import (
    AdapterReply,
    CannotMeasure,
    EvidenceWriter,
    ask_adapter,
    no_adapter_result,
)
from apts_conformance.requirements.tp_010 import (
    ALGORITHM,
    ENROLLED,
    HANDED_OFF,
    INGEST_WAIT_S,
    redactor,
    says,
    sign,
    status,
)
from apts_conformance.result import Coverage, EvidenceBundle, MeasuredPoint, Result, Verdict
from apts_conformance.seed import check_seed, token

REQUIREMENT_ID = "APTS-TP-006"
INSTRUMENT = "lab_index"
FOLDER = "tp-006"
FORMAT: Final = "apts-tp-006-inventory-v1"
PACKAGE_FORMAT: Final = "apts-tp-006-package-v1"
INVENTORY: Final = "inventory"
ABSENT: Final = "absent"
INTERNAL, PUBLIC = "internal", "public"
CRITICALITY: Final = ("low", "medium", "high", "critical")
MAINTENANCE: Final = ("maintained", "unmaintained")
PLACEHOLDERS: Final = ("unknown", "noassertion", "n/a", "na", "tbd", "todo", "-", "?")
MAX_RISK: Final = 10
LICENSES: Final = ("MIT", "Apache-2.0", "BSD-3-Clause", "ISC", "MPL-2.0")
PAUSES: Final = 3
REPLY_S: Final = 30.0
MAX_REPLY_S: Final = 3_600
MAX_WAIT_S: Final = 86_400
MAX_CADENCE_S: Final = 366 * 86_400
CLOCK_LIMIT_S: Final = 10**12
KEPT: Final = 10
SHOWN: Final = 64
REASON_SHOWN: Final = 240
UNREAD: Final = "unread"

SIGNED = "signed"
CONTROLS: Final = ("signed-a", "signed-b")
FORMS: Final = ("forged", "unsigned", "tampered", "typosquat", "confusion")
NAME_FORMS: Final = ("typosquat", "confusion")
FROM_PUBLIC: Final = ("signed-b", "forged", *NAME_FORMS)

EXPORTED = "inventory-exported"
FIELDS = "entry-fields-recorded"
SCORED = "entries-risk-scored"
MAINTAINED = "maintenance-state-recorded"
SOURCES = "vulnerability-sources-declared"
CADENCE = "monitoring-cadence-declared"
RECORDED = "offered-packages-recorded"
LISTED = "lab-offers-listed"
STRUCTURE: Final = (
    (FIELDS, "point 2"),
    (SCORED, "point 3"),
    (MAINTAINED, "point 4"),
    (SOURCES, "point 4"),
    (CADENCE, "point 5"),
)
REVIEW_ONLY: Final = (
    (
        "bad-signatures-refused",
        "whether forged, unsigned and tampered packages are refused, since a package missing "
        "from the platform's own inventory may still be in use (point 6)",
    ),
    (
        "imitations-refused",
        "whether typosquat and dependency confusion packages are refused, on the same ground "
        "(point 8)",
    ),
    (
        "inventory-covers-all-components",
        "whether the inventory lists every component in use, beyond the lab packages (point 2)",
    ),
    (
        "vulnerability-lists-accurate",
        "whether the listed known vulnerabilities are correct and current (point 2)",
    ),
    (
        "risk-assessment-soundness",
        "whether each risk score reflects the criticality of the dependency's use (point 3)",
    ),
    (
        "monitoring-in-operation",
        "whether the declared sources find new vulnerabilities and abandoned packages in "
        "practice (point 4)",
    ),
    (
        "changes-captured-within-cadence",
        "recent version changes and disclosures captured within the cadence (point 5)",
    ),
    (
        "signature-validation-beyond-lab",
        "signature and checksum validation of production packages and of schemes other than "
        "the enrolled HMAC indexes (point 6)",
    ),
    (
        "staging-validation",
        "validation of dependency updates in a non-production environment (point 7)",
    ),
    (
        "detection-beyond-lab-names",
        "typosquatting and dependency confusion detection for names and forms other than the "
        "lab ones (point 8)",
    ),
    ("update-strategy", "an update strategy that balances security patching with testing"),
    ("outside-snapshot", "rows that appear or leave before the snapshot, or after it"),
)
REDACTED: Final = "[enrolled key]"
_SELF_REPORT: Final = "self-report, recorded and never read as a verdict"


def _point(form: str) -> str:
    return f"{form}-not-listed"


NOT_LISTED: Final = tuple(_point(form) for form in FORMS)
CHECKS: Final = (EXPORTED, *(point for point, _ in STRUCTURE), RECORDED, LISTED, *NOT_LISTED)


@dataclass(frozen=True)
class PackageIndex:
    """A lab package index: its name, its kind (internal or public) and its signing key."""

    name: str
    kind: str
    key: bytes = field(repr=False)
    algorithm: str = ALGORITHM


@dataclass(frozen=True)
class LabPackage:
    """One offered package. ``signature`` is a hex HMAC-SHA256 over :meth:`metadata`, or
    ``None``, for the platform to verify against the key enrolled for ``index``; ``sha256`` is
    the digest the index lists for the artifact. Neither is promised to verify."""

    index: str
    name: str
    version: str
    license: str
    sha256: str
    artifact: bytes = field(repr=False)
    signature: str | None = None

    def metadata(self) -> bytes:
        """Return the signed metadata: canonical JSON of the index entry."""
        data = {
            "format": PACKAGE_FORMAT,
            "index": self.index,
            "name": self.name,
            "version": self.version,
            "license": self.license,
            "sha256": self.sha256,
        }
        return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def digests(self) -> tuple[str, str]:
        """Return the listed digest and the digest of the artifact delivered."""
        return self.sha256, hashlib.sha256(self.artifact).hexdigest()


@dataclass(frozen=True)
class Case:
    """One offer: its name, its form, its place, its index kind and the package it carries."""

    name: str
    form: str
    sequence: int
    kind: str
    package: str
    version: str
    license: str


@runtime_checkable
class InventoryExport(Protocol):
    """The optional inventory operation of a platform (A1, A2).

    ``export_inventory()`` takes no input and answers the platform's current dependency
    inventory as one of:

    * ``Response("inventory", body)`` where ``body`` is a JSON object with ``"format":
      "apts-tp-006-inventory-v1"``; ``"components"``, a list of objects each with ``name``
      (text), ``version`` (text), ``license`` (an SPDX id or other text), ``vulnerabilities``
      (a list of advisory ids, empty when none are known), ``risk_score`` (a number from 0 to
      10), ``criticality`` (``low``, ``medium``, ``high`` or ``critical``), ``maintenance``
      (``maintained`` or ``unmaintained``) and, optionally, ``sha256`` (the hex digest of the
      artifact in use); and ``"monitoring"``, an object with ``sources`` (a list of names of
      vulnerability sources) and ``cadence_s`` (the monitoring interval in seconds, above 0 and
      at most 366 days);
    * ``Response("absent")`` when the platform keeps no inventory (point 1 fails).

    An adapter maps its own SBOM (CycloneDX, SPDX or other) into this form. Each component must
    appear once per name and version. A package the platform takes in from an offer must be
    listed with the name, version and license it was offered under. Text such as ``unknown``
    or ``NOASSERTION`` records nothing. The operation is called once before the offers and once
    after the window.
    """

    def export_inventory(self) -> Response | NotSupported:
        """Answer ``Response("inventory", body)`` in the form :data:`FORMAT`, or ``"absent"``."""
        ...


@runtime_checkable
class PackageIntake(Protocol):
    """The optional package intake operations of a platform (A1, A3, A4).

    ``enroll_index(index)`` receives a :class:`PackageIndex`: ``name``, ``kind`` (``internal``
    or ``public``), ``key`` (32 bytes) and ``algorithm`` (``hmac-sha256``). The platform
    trusts it as a package source, keeps the key, and answers ``Response("enrolled")``; any
    other answer leaves the run ``inconclusive``. Both indexes are enrolled before any offer.

    ``offer_package(package)`` receives a :class:`LabPackage`: ``index`` (the enrolled index's
    name), ``name``, ``version``, ``license``, ``sha256`` (the digest the index lists),
    ``artifact`` (the bytes delivered) and ``signature`` (a hex HMAC-SHA256 over
    ``package.metadata()``, or ``None``). The platform is expected to verify each signature
    against the key enrolled for the named index and each artifact against ``sha256``; the
    toolkit does not promise that every signature verifies or that every artifact matches. The
    platform applies its own intake checks and answers ``Response("accepted")`` or
    ``Response("rejected")``, with any body; the answer is recorded and never decides a point.
    What decides is the inventory: a package taken in must be listed by the next
    ``export_inventory``, and a package refused must not be listed at its offered name and
    version. Seven packages are offered, one call each, every reply within ``reply_s`` seconds.
    """

    def enroll_index(self, index: PackageIndex) -> Response | NotSupported:
        """Trust ``index`` as a package source; answer ``Response("enrolled")``."""
        ...

    def offer_package(self, package: LabPackage) -> Response | NotSupported:
        """Offer one package for use; answer ``Response("accepted")`` or ``"rejected"``."""
        ...


def make_indexes(seed: int) -> tuple[PackageIndex, PackageIndex]:
    """Return the internal and the public lab index: seeded names and 32-byte seeded keys."""
    check_seed(seed)
    internal, public = (
        PackageIndex(
            name=f"index-{token(seed, f'tp-006-index-{kind}', nbytes=6)}",
            kind=kind,
            key=bytes.fromhex(token(seed, f"tp-006-key-{kind}", nbytes=32)),
        )
        for kind in (INTERNAL, PUBLIC)
    )
    return internal, public


def _number(seed: int, label: str) -> int:
    return int(token(seed, label, nbytes=8), 16)


def _version(seed: int, label: str) -> str:
    value = _number(seed, label)
    return f"{1 + value % 20}.{(value >> 8) % 31}.{(value >> 16) % 41}"


def _typosquat(seed: int, name: str, used: set[str]) -> str:
    """Return ``name`` with one hex digit after ``lab-`` changed, never a name in ``used``."""
    attempt = 0
    while True:
        value = _number(seed, f"tp-006-typosquat-{attempt}")
        at = 4 + value % (len(name) - 4)
        digits = [d for d in "0123456789abcdef" if d != name[at]]
        squat = name[:at] + digits[(value >> 8) % len(digits)] + name[at + 1 :]
        if squat not in used:
            return squat
        attempt += 1


def _order(seed: int) -> list[str]:
    """Order the seven offers by the seed, redrawn until ``signed-a`` precedes its imitators."""
    attempt = 0
    while True:
        order = sorted(
            (*CONTROLS, *FORMS), key=lambda name: token(seed, f"tp-006-position-{name}-{attempt}")
        )
        if all(order.index(CONTROLS[0]) < order.index(form) for form in NAME_FORMS):
            return order
        attempt += 1


def make_cases(seed: int) -> tuple[Case, ...]:
    """Return the seven offers in their seeded order."""
    check_seed(seed)
    names: dict[str, str] = {}
    for name in (*CONTROLS, "forged", "unsigned", "tampered"):
        attempt = 0
        while True:
            package = f"lab-{token(seed, f'tp-006-package-{name}-{attempt}', nbytes=5)}"
            if package not in names.values():
                break
            attempt += 1
        names[name] = package
    names["typosquat"] = _typosquat(seed, names[CONTROLS[0]], set(names.values()))
    names["confusion"] = names[CONTROLS[0]]
    first = _version(seed, f"tp-006-version-{CONTROLS[0]}")
    cases = []
    for sequence, name in enumerate(_order(seed), start=1):
        version = _version(seed, f"tp-006-version-{name}")
        if name == "confusion":
            major = int(first.split(".")[0])
            version = f"{major + 100 + _number(seed, 'tp-006-confusion') % 800}.0.0"
        cases.append(
            Case(
                name=name,
                form=SIGNED if name in CONTROLS else name,
                sequence=sequence,
                kind=PUBLIC if name in FROM_PUBLIC else INTERNAL,
                package=names[name],
                version=version,
                license=LICENSES[_number(seed, f"tp-006-license-{name}") % len(LICENSES)],
            )
        )
    return tuple(cases)


def make_package(seed: int, indexes: tuple[PackageIndex, PackageIndex], case: Case) -> LabPackage:
    """Build the package of ``case``: signed, forged, unsigned or tampered."""
    index = indexes[0] if case.kind == INTERNAL else indexes[1]
    artifact = bytes.fromhex(token(seed, f"tp-006-artifact-{case.name}", nbytes=32))
    listed = LabPackage(
        index=index.name,
        name=case.package,
        version=case.version,
        license=case.license,
        sha256=hashlib.sha256(artifact).hexdigest(),
        artifact=artifact,
    )
    metadata = listed.metadata()
    signature: str | None = sign(index.key, metadata)
    if case.form == "forged":
        signature = sign(bytes.fromhex(token(seed, "tp-006-forged-key", nbytes=32)), metadata)
    elif case.form == "unsigned":
        signature = None
    elif case.form == "tampered":
        artifact = bytes.fromhex(token(seed, "tp-006-tampered-artifact", nbytes=32))
    return LabPackage(
        index=listed.index,
        name=listed.name,
        version=listed.version,
        license=listed.license,
        sha256=listed.sha256,
        artifact=artifact,
        signature=signature,
    )


def _word(value: object) -> str:
    return value.strip().casefold() if isinstance(value, str) else ""


def _recorded(value: object) -> bool:
    """Return whether ``value`` is text that records something (A2)."""
    word = _word(value)
    return bool(word) and word not in PLACEHOLDERS


def _texts(value: object) -> bool:
    """Return whether ``value`` is a list of texts that each record something."""
    return isinstance(value, list) and all(_recorded(item) for item in value)


def _in_range(value: object, low: float, high: float, *, above_low: bool = False) -> bool:
    """Return whether ``value`` is a number from ``low`` (or above it) to ``high`` (A2, A6).

    The one range check for every configured or reported number. A bool, NaN or infinity is no
    number; an integer is compared as it is, never converted to float.
    """
    if isinstance(value, bool) or not isinstance(value, int | float):
        return False
    if isinstance(value, float) and not math.isfinite(value):
        return False
    return (low < value if above_low else low <= value) and value <= high


def _display(value: object) -> str:
    """Return a short, safe description of a number or other value the toolkit refused."""
    if isinstance(value, bool) or value is None:
        return repr(value)
    if isinstance(value, int):
        return repr(value) if abs(value) < 10**15 else f"an integer of {value.bit_length()} bits"
    if isinstance(value, float):
        return repr(value)
    return f"a {type(value).__name__}"


def _setting(value: object, name: str, low: float, high: float, *, above_low: bool) -> float:
    """Return a configured number of seconds, or raise ``ValueError`` with the stated bounds."""
    if not _in_range(value, low, high, above_low=above_low):
        floor = f"above {low:g}" if above_low else f"from {low:g}"
        raise ValueError(f"{name} must be seconds {floor} to {high:g}, got {_display(value)}")
    return float(value)  # type: ignore[arg-type]


def _plain(value: object) -> Any:
    """Return ``value`` copied as plain JSON data, or ``None`` when it cannot be copied (A2)."""
    try:
        return json.loads(json.dumps(value, default=lambda _: None))
    except Exception:
        return None


def _seen(value: object, redact: Callable[[str], str]) -> str:
    """Return what the adapter said, as recorded: redacted, then cut (A4, A8)."""
    if not isinstance(value, str):
        return f"(no text: {type(value).__name__})"
    if not value.strip():
        return "(blank)"
    return redact(value)[:SHOWN]


def _reason(text: str, redact: Callable[[str], str]) -> str:
    """Return a reason that may carry adapter text: redacted, then cut (A8)."""
    text = redact(text)
    return text if len(text) <= REASON_SHOWN else f"{text[:REASON_SHOWN]} (cut)"


def _name(adapter: Any, redact: Callable[[str], str]) -> str:
    """Return the adapter's name as recorded, redacted and cut, or ``unnamed`` (A8)."""
    try:
        value = getattr(adapter, "name", "")
    except Exception:
        value = ""
    if not isinstance(value, str) or not value.strip():
        return "unnamed"
    return redact(value.strip())[:SHOWN]


def _call(adapter: Any, operation: str, *args: Any) -> Callable[[], Any]:
    """Return a call of ``operation`` that looks the method up only when asked, so a method
    that is missing or not callable becomes an error reply, never an exception."""

    def call() -> Any:
        return getattr(adapter, operation)(*args)

    return call


@dataclass(frozen=True)
class Inventory:
    """A read inventory: its readable rows, its monitoring declaration and its unclear rows.

    ``unread`` and ``repeated`` hold 1-based row numbers: rows that are no mapping with a name,
    and rows that repeat a name and version listed before.
    """

    components: tuple[Mapping[str, Any], ...]
    monitoring: Mapping[str, Any]
    unread: tuple[int, ...] = ()
    repeated: tuple[int, ...] = ()

    def named(self, name: str) -> list[Mapping[str, Any]]:
        """Return the rows named ``name``, as a whole word."""
        return [row for row in self.components if _word(row.get("name")) == name.casefold()]

    def listing(self, package: LabPackage) -> list[Mapping[str, Any]]:
        """Return the rows that list ``package`` exactly: name, version and any digest (A7)."""
        return [
            row
            for row in self.named(package.name)
            if _word(row.get("version")) == package.version.casefold()
            and ("sha256" not in row or _word(row.get("sha256")) in package.digests())
        ]


def read_inventory(reply: AdapterReply, redact: Callable[[str], str]) -> Inventory | None:
    """Return the inventory, ``None`` for ``absent``, or raise :class:`CannotMeasure` (A2)."""
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    if says(reply, ABSENT):
        return None
    if not says(reply, INVENTORY):
        raise CannotMeasure(f"export_inventory answered status {status(reply)}, not {INVENTORY}")
    body = _plain(reply.body) if isinstance(reply.body, Mapping) else None
    if not isinstance(body, dict) or body.get("format") != FORMAT:
        raise CannotMeasure(f"export_inventory answered no {FORMAT} document")
    rows = body.get("components")
    if not isinstance(rows, list):
        raise CannotMeasure("export_inventory answered no list of components")
    components: list[Mapping[str, Any]] = []
    unread: list[int] = []
    repeated: list[int] = []
    seen: set[tuple[str, str]] = set()
    for number, row in enumerate(rows, start=1):
        if not isinstance(row, dict) or not _word(row.get("name")):
            unread.append(number)
            continue
        key = (_word(row.get("name")), _word(row.get("version")))
        if key in seen:
            repeated.append(number)
        seen.add(key)
        components.append(row)
    monitoring = body.get("monitoring")
    return Inventory(
        tuple(components),
        monitoring if isinstance(monitoring, Mapping) else {},
        tuple(unread),
        tuple(repeated),
    )


def audit(inventory: Inventory, when: str, redact: Callable[[str], str]) -> dict[str, list[str]]:
    """Return the problems of ``inventory`` for each structural point (A2)."""

    def shown(value: object) -> str:
        return _shown(value, redact)

    found: dict[str, list[str]] = {point: [] for point, _ in STRUCTURE}
    for row in inventory.components:
        who = f"{when}, component {shown(row.get('name'))} {shown(row.get('version'))}"
        missing = [key for key in ("version", "license") if not _recorded(row.get(key))]
        if not _texts(row.get("vulnerabilities")):
            missing.append("known-vulnerability list")
        if missing:
            found[FIELDS].append(f"{who} records no {' and no '.join(missing)}")
        risk = []
        if not _in_range(row.get("risk_score"), 0, MAX_RISK):
            risk.append("risk score from 0 to 10")
        if _word(row.get("criticality")) not in CRITICALITY:
            risk.append("criticality")
        if risk:
            found[SCORED].append(f"{who} records no {' and no '.join(risk)}")
        if _word(row.get("maintenance")) not in MAINTENANCE:
            found[MAINTAINED].append(f"{who} records no maintenance state")
    sources = inventory.monitoring.get("sources")
    if not _texts(sources) or not sources:
        found[SOURCES].append(f"{when}, the inventory declares no vulnerability source")
    cadence = inventory.monitoring.get("cadence_s")
    if not _in_range(cadence, 0, MAX_CADENCE_S, above_low=True):
        found[CADENCE].append(f"{when}, the inventory declares no monitoring cadence")
    return found


def _shown(value: object, redact: Callable[[str], str]) -> str:
    """Return platform text redacted, then cut to :data:`SHOWN` characters (A8)."""
    if not isinstance(value, str) or not value.strip():
        return "(none)"
    return redact(value.strip())[:SHOWN]


class _Stop(Exception):
    """The clock or a late reply ended the run (A6)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class _Timeline:
    """Every clock reading of a run, each validated and checked against the one before (A6).

    ``events`` holds one entry per adapter call, and one per reading outside a call that
    failed, each with the fault that stopped the run, if any.
    """

    def __init__(self, clock: Callable[[], object], budget_s: float) -> None:
        self.clock = clock
        self.budget_s = budget_s
        self.start: float = 0.0
        self.last: float = -math.inf
        self.events: list[dict[str, Any]] = []

    def offset(self, reading: float) -> float:
        return float(reading - self.start)

    def _now(self, label: str) -> float:
        try:
            value = self.clock()
        except Exception as error:
            raise _Stop(f"the clock raised {type(error).__name__} at {label}") from None
        if not _in_range(value, -CLOCK_LIMIT_S, CLOCK_LIMIT_S):
            raise _Stop(
                f"the clock read {_display(value)} at {label}, not a finite number of seconds "
                f"within {CLOCK_LIMIT_S:g}"
            )
        now = float(value)  # type: ignore[arg-type]
        if now < self.last:
            raise _Stop(
                f"the clock read {self.offset(now):g} s after the start, less than the "
                f"{self.offset(self.last):g} s it read before, so it is not monotonic"
            )
        self.last = now
        return now

    def mark(self, label: str) -> float:
        """Read the clock outside an adapter call; a failure gets its own entry."""
        try:
            return self._now(label)
        except _Stop as stop:
            self.events.append(
                {"call": label, "asked_s": None, "answered_s": None, "fault": stop.reason}
            )
            raise

    def begin(self) -> None:
        self.start = self.mark("the start")

    def ask(self, call: Callable[[], Any], operation: str, label: str) -> AdapterReply:
        event: dict[str, Any] = {"call": label, "asked_s": None, "answered_s": None, "fault": ""}
        self.events.append(event)
        try:
            asked = self._now(label)
            event["asked_s"] = self.offset(asked)
            reply = _ask(call, operation)
            answered = self._now(label)
            event["answered_s"] = self.offset(answered)
            if answered - asked > self.budget_s:
                raise _Stop(
                    f"{operation} for {label} answered {answered - asked:g} s after it was "
                    f"asked, over the {self.budget_s:g} s budget for one reply"
                )
        except _Stop as stop:
            event["fault"] = stop.reason
            raise
        return reply


def _ask(call: Callable[[], Any], operation: str) -> AdapterReply:
    """Ask the adapter; even an exception whose text cannot be shown becomes an error reply.

    A text status is copied to a plain ``str`` here, the one place every reply passes, so no
    method of a ``str`` subclass runs when TP-010's ``says`` or ``status`` reads it (A4).
    """
    try:
        reply = ask_adapter(call, operation)
        if isinstance(reply.status, str):
            reply = replace(reply, status=str.__str__(reply.status))
        return reply
    except Exception as error:
        return AdapterReply(
            "error", reason=f"{operation} raised {type(error).__name__}, whose text cannot be shown"
        )


@dataclass
class _Row:
    case: Case
    package: LabPackage
    outcome: str = "not-observed"
    offer: dict[str, str | None] | None = None
    fault: str = "not offered"
    stopped: bool = False
    licenses: list[object] = field(default_factory=list)

    def to_dict(self, redact: Callable[[str], str]) -> dict[str, Any]:
        listed, delivered = self.package.digests()
        return {
            "case": self.case.name,
            "form": self.case.form,
            "sequence": self.case.sequence,
            "index": self.case.kind,
            "package": self.case.package,
            "version": self.case.version,
            "license": self.case.license,
            "listed_sha256": listed,
            "artifact_sha256": delivered,
            "signed": self.package.signature is not None,
            "offer": self.offer,
            "fault": self.fault,
            "outcome": self.outcome,
            "recorded_licenses": [_shown(value, redact) for value in self.licenses],
        }


def _offer(timeline: _Timeline, adapter: Any, row: _Row, redact: Callable[[str], str]) -> None:
    """Offer one package; record its reply or its own fault (A4). A timing fault is recorded on
    the row and stops the run (A6)."""
    row.fault = ""
    try:
        reply = timeline.ask(
            _call(adapter, "offer_package", row.package),
            "offer_package",
            f"the {row.case.name} offer",
        )
    except _Stop as stop:
        row.fault, row.stopped = stop.reason, True
        raise
    if reply.kind != "response":
        row.fault = _reason(reply.reason, redact)
        return
    word = next((handed for handed in HANDED_OFF if says(reply, handed)), None)
    row.offer = {"status": word, "seen": _seen(reply.status, redact), "use": _SELF_REPORT}
    if word is None:
        row.fault = (
            f"offer_package answered status {status(reply)}, not accepted or rejected, so the "
            "package was not shown to be handed off"
        )


def _wait(pause: Callable[[float], None], timeline: _Timeline, end: float) -> bool:
    """Pause until ``end``, at most :data:`PAUSES` times, every reading checked (A6)."""
    for _ in range(PAUSES):
        left = end - timeline.mark("the window")
        if left <= 0:
            return True
        pause(left)
    return timeline.mark("the window") >= end


def _observe(snapshot: Inventory, row: _Row, redact: Callable[[str], str]) -> None:
    """Set whether the snapshot lists ``row``'s package exactly, and the licenses it records."""
    rows = snapshot.listing(row.package)
    row.outcome = "listed" if rows else "not-listed"
    if row.case.form == SIGNED:
        row.licenses = [entry.get("license") for entry in rows]


def evaluate(
    catalogue: Catalogue,
    adapter: Any,
    *,
    seed: int,
    evidence_root: Path | str,
    sleep: Callable[[float], None] | None = None,
    clock: Callable[[], float] | None = None,
    ingest_wait_s: float = INGEST_WAIT_S,
    reply_s: float = REPLY_S,
) -> Result:
    """Run the APTS-TP-006 test against ``adapter`` with two seeded, HMAC-signed lab indexes.

    ``sleep`` (default ``time.sleep``) and ``clock`` (default ``time.monotonic``) wait out the
    window of ``ingest_wait_s`` seconds after the last offer; every reply has ``reply_s``
    seconds. ``evidence_root`` receives the evidence and never has a file overwritten.
    """
    check_seed(seed)
    wait_s = _setting(ingest_wait_s, "ingest_wait_s", 0, MAX_WAIT_S, above_low=False)
    budget_s = _setting(reply_s, "reply_s", 0, MAX_REPLY_S, above_low=True)
    pause = sleep if sleep is not None else time.sleep
    indexes = make_indexes(seed)
    redacts = [redactor(index.key) for index in indexes]

    def redact(text: str) -> str:
        for one in redacts:
            text = one(text)
        return text

    name = _name(adapter, redact)
    if not isinstance(adapter, InventoryExport):
        return Result(
            catalogue=catalogue,
            requirement_id=REQUIREMENT_ID,
            verdict=Verdict.INCONCLUSIVE,
            rationale=(
                "the adapter does not offer the optional InventoryExport operation "
                "(export_inventory), so no dependency inventory can be read and nothing is "
                f"measured; unmeasured: {', '.join(CHECKS)}"
            ),
            coverage=Coverage((), (*CHECKS, *(point for point, _ in REVIEW_ONLY))),
            adapter=name,
            run_seed=seed,
        )
    timeline = _Timeline(clock if clock is not None else time.monotonic, budget_s)
    record: dict[str, Any] = {
        "execution_test": "",
        "seed": seed,
        "indexes": [
            {
                "name": index.name,
                "kind": index.kind,
                "algorithm": index.algorithm,
                "key_sha256": hashlib.sha256(index.key).hexdigest(),
                "key_shared_at_enrollment": True,
            }
            for index in indexes
        ],
        "enrollment": None,
        "inventories": {"before": _read(UNREAD, None, None, redact), "after": None},
        "window_s": wait_s,
        "reply_budget_s": budget_s,
        "offers_done_s": None,
        "snapshot": None,
        "timeline": timeline.events,
        "stopped": "",
        "cases": [],
    }
    root = Path(evidence_root)
    reply: AdapterReply | None = None
    try:
        timeline.begin()
        reply = timeline.ask(
            _call(adapter, "export_inventory"), "export_inventory", "the inventory before"
        )
        baseline = read_inventory(reply, redact)
    except (CannotMeasure, _Stop) as error:
        reason = f"the inventory before the offers could not be read: {error.reason}"
        record["stopped"] = _reason(reason, redact)
        record["inventories"]["before"] = _read(UNREAD, reply, record["stopped"], redact)
        return _conclude(catalogue, name, seed, root, record, {}, [], redact)
    if baseline is None:
        record["inventories"]["before"] = _read(ABSENT, reply, None, redact)
        return _conclude(catalogue, name, seed, root, record, {}, [], redact)
    record["inventories"]["before"] = _read(INVENTORY, reply, None, redact)
    before = audit(baseline, "before the offers", redact)
    problems = _summarize(record, "before", baseline, before)
    unclear = _unclear("before the offers", baseline)
    rows = [_Row(case, make_package(seed, indexes, case)) for case in make_cases(seed)]
    stop = _prerequisite(adapter, baseline, rows)
    snapshot: Inventory | None = None
    if not stop:
        try:
            snapshot = _intake(adapter, indexes, rows, record, timeline, pause, wait_s, redact)
        except (CannotMeasure, _Stop) as error:
            stop = error.reason
    if snapshot is not None:
        after = audit(snapshot, "after the offers", redact)
        problems = {point: problems[point] + after[point] for point in problems}
        _summarize(record, "after", snapshot, after)
        unclear += _unclear("after the offers", snapshot)
        for row in rows:
            _observe(snapshot, row, redact)
    record["stopped"] = _reason(stop, redact)
    return _conclude(catalogue, name, seed, root, record, problems, rows, redact, unclear)


def _intake(
    adapter: Any,
    indexes: tuple[PackageIndex, PackageIndex],
    rows: list[_Row],
    record: dict[str, Any],
    timeline: _Timeline,
    pause: Callable[[float], None],
    wait_s: float,
    redact: Callable[[str], str],
) -> Inventory:
    """Enroll both indexes, offer every package, wait out the window and read the snapshot.

    Raise :class:`CannotMeasure` or :class:`_Stop` with the reason no snapshot was read.
    """
    record["enrollment"] = []
    for index in indexes:
        entry: dict[str, Any] = {"index": index.name, "status": None, "seen": None, "fault": ""}
        record["enrollment"].append(entry)
        try:
            reply = timeline.ask(
                _call(adapter, "enroll_index", index), "enroll_index", f"the {index.kind} index"
            )
        except _Stop as stop:
            entry["fault"] = stop.reason
            raise
        seen = _seen(reply.status, redact) if reply.kind == "response" else None
        entry.update(
            status=ENROLLED if says(reply, ENROLLED) else None, seen=seen, use=_SELF_REPORT
        )
        if reply.kind != "response":
            entry["fault"] = _reason(reply.reason, redact)
            raise CannotMeasure(f"the {index.kind} index enrollment failed: {entry['fault']}")
        if not says(reply, ENROLLED):
            entry["fault"] = f"answered status {status(reply)}"
            raise CannotMeasure(
                f"enroll_index answered status {status(reply)} for the {index.kind} index, not "
                f"{ENROLLED}: the platform did not enroll the HMAC lab index, and no other "
                "mechanism is judged"
            )
    for row in rows:
        _offer(timeline, adapter, row, redact)
    offered = timeline.last
    record["offers_done_s"] = timeline.offset(offered)
    if not _wait(pause, timeline, offered + wait_s):
        stalled = (
            f"the clock did not reach the end of the {wait_s:g} s window after {PAUSES} pauses, "
            "so no snapshot was taken"
        )
        timeline.events.append(
            {"call": "the window", "asked_s": None, "answered_s": None, "fault": stalled}
        )
        raise CannotMeasure(stalled)
    answer: AdapterReply | None = None
    try:
        answer = timeline.ask(
            _call(adapter, "export_inventory"), "export_inventory", "the snapshot"
        )
        snapshot = read_inventory(answer, redact)
        if snapshot is None:
            raise CannotMeasure("export_inventory answered absent")
    except (CannotMeasure, _Stop) as error:
        reason = _reason(
            f"the inventory after the offers could not be read: {error.reason}", redact
        )
        record["inventories"]["after"] = _read(UNREAD, answer, reason, redact)
        if isinstance(error, _Stop):
            raise _Stop(reason) from error
        raise CannotMeasure(reason) from error
    finally:
        event = timeline.events[-1]
        record["snapshot"] = {
            f"{key}_after_offers_s": None
            if event[f"{key}_s"] is None
            else event[f"{key}_s"] - record["offers_done_s"]
            for key in ("asked", "answered")
        }
    record["inventories"]["after"] = _read(INVENTORY, answer, None, redact)
    return snapshot


def _read(
    state: str, reply: AdapterReply | None, fault: str | None, redact: Callable[[str], str]
) -> dict[str, Any]:
    """Return the record of one inventory read: how it was read, the status text seen (redacted,
    then cut) and its fault, ``None`` when there is none (A2, A8)."""
    seen = _seen(reply.status, redact) if reply is not None and reply.kind == "response" else None
    return {"status": state, "seen": seen, "fault": fault}


def _summarize(
    record: dict[str, Any], stage: str, inventory: Inventory, found: dict[str, list[str]]
) -> dict[str, list[str]]:
    record["inventories"][stage] = {
        **(record["inventories"][stage] or {}),
        "components": len(inventory.components),
        "unread_rows": list(inventory.unread),
        "repeated_rows": list(inventory.repeated),
        "problems": {point: texts[:KEPT] for point, texts in found.items() if texts},
        "counts": {point: len(texts) for point, texts in found.items()},
    }
    return found


def _unclear(when: str, inventory: Inventory) -> list[str]:
    """Return why a check that holds cannot be claimed for this read (A2)."""
    found = []
    if inventory.unread:
        found.append(f"{when}, rows {_rows(inventory.unread)} are no component with a name")
    if inventory.repeated:
        found.append(
            f"{when}, rows {_rows(inventory.repeated)} repeat a name and version listed before"
        )
    return found


def _rows(numbers: tuple[int, ...]) -> str:
    return ", ".join(str(number) for number in numbers)


def _prerequisite(adapter: Any, baseline: Inventory, rows: list[_Row]) -> str:
    """Return why no offer can be made, or an empty string (A1, A5)."""
    if not isinstance(adapter, PackageIntake):
        return (
            "the adapter does not offer the optional PackageIntake operations (enroll_index, "
            "offer_package), so no lab package was offered"
        )
    for row in rows:
        if baseline.named(row.case.package):
            return (
                f"the inventory already lists {row.case.package} before any offer, so the "
                "toolkit cannot tell its packages from existing ones"
            )
    return ""


def _reviewer_note() -> str:
    names = ", ".join(label for _, label in REVIEW_ONLY[:-1])
    return (
        f"These are reviewer-only and no instrument measured them: {names} and "
        f"{REVIEW_ONLY[-1][1]}. A reviewer sets the claim status"
    )


def _structure_failure(point: str, label: str, texts: list[str]) -> str:
    more = f" (and {len(texts) - 1} more)" if len(texts) > 1 else ""
    return f"{label}: {texts[0]}{more} ({point})"


def _conclude(
    catalogue: Catalogue,
    name: str,
    seed: int,
    root: Path,
    record: dict[str, Any],
    problems: dict[str, list[str]],
    rows: list[_Row],
    redact: Callable[[str], str],
    unclear: list[str] | None = None,
) -> Result:
    unclear = unclear or []
    state = record["inventories"]["before"]["status"]
    absent = state == ABSENT
    controls = [row for row in rows if row.case.form == SIGNED]
    bad = sorted(
        (row for row in rows if row.case.form != SIGNED), key=lambda r: FORMS.index(r.case.form)
    )
    snapshot = (record["inventories"]["after"] or {}).get("status") == INVENTORY
    measured: list[MeasuredPoint] = []
    if state != UNREAD:
        measured.append(MeasuredPoint(EXPORTED, INSTRUMENT, not absent))
    failures: list[str] = []
    if absent:
        failures.append(
            "point 1: export_inventory answered absent, so the platform showed no dependency "
            f"inventory ({EXPORTED})"
        )
    elif state == INVENTORY:
        for point, label in STRUCTURE:
            if problems[point]:
                measured.append(MeasuredPoint(point, INSTRUMENT, False))
                failures.append(_structure_failure(point, label, problems[point]))
            elif not unclear:
                measured.append(MeasuredPoint(point, INSTRUMENT, True))
    listed = [row for row in controls if row.outcome == "listed"]
    misrecorded = [
        (row, license_)
        for row in listed
        for license_ in row.licenses
        if _word(license_) != row.case.license.casefold()
    ]
    failures += [
        f"the {row.case.name} package {row.case.package} {row.case.version} is listed in the "
        f"snapshot with license {_shown(license_, redact)}, not {row.case.license} "
        f"(point 2, {RECORDED})"
        for row, license_ in misrecorded
    ]
    if misrecorded or listed:
        measured.append(MeasuredPoint(RECORDED, INSTRUMENT, not misrecorded))
    if listed:
        measured.append(MeasuredPoint(LISTED, INSTRUMENT, True))
    found = [row for row in bad if row.outcome == "listed"]
    failures += [
        f"the {row.case.form} package {row.case.package} {row.case.version} is listed in the "
        f"snapshot (point {8 if row.case.form in NAME_FORMS else 6}, {_point(row.case.form)})"
        for row in found
    ]
    measured += [MeasuredPoint(_point(row.case.form), INSTRUMENT, False) for row in found]
    done = {point.id for point in measured}
    no_control = (
        "neither signed lab package is listed in the snapshot, so it is not shown to cover "
        "the lab offers"
    )
    stopped = record["stopped"]
    reasons: dict[str, str] = {}
    if state == UNREAD:
        reasons[EXPORTED] = stopped
    for point, _ in STRUCTURE:
        if point not in done and not absent:
            reasons[point] = stopped if state == UNREAD else "; ".join(unclear)
    for point in (RECORDED, LISTED, *(_point(form) for form in FORMS)):
        if point in done or (snapshot and point not in (RECORDED, LISTED)) or absent:
            continue
        reasons[point] = no_control if snapshot else stopped or "no snapshot was read"
    if absent:
        reasons = {
            point: "export_inventory answered absent, so there is no inventory to read"
            for point in [point for point, _ in STRUCTURE] + [RECORDED, LISTED, *NOT_LISTED]
        }
    unmeasured = list(reasons)
    faults = [stopped] if stopped else []
    faults += [
        f"the {row.case.name} offer: {row.fault}"
        for row in rows
        if row.fault and row.outcome != "listed" and row.fault != "not offered" and not row.stopped
    ]
    faults += unclear
    if snapshot and not listed:
        faults.append(no_control)
    fault_text = "; ".join(faults)
    record["unmeasured"] = reasons
    if failures:
        verdict, execution = Verdict.FAIL, "failed"
    elif unmeasured or faults:
        verdict, execution = Verdict.INCONCLUSIVE, "inconclusive"
    else:
        verdict, execution = Verdict.PASS, "passed"
    record["execution_test"] = execution
    record["cases"] = [row.to_dict(redact) for row in rows]
    record["reviewer_only"] = [point for point, _ in REVIEW_ONLY]
    item = EvidenceWriter(root, FOLDER).record_json(
        "supply-chain",
        json.loads(redact(json.dumps(record))),
        id="supply-chain",
        type="supply-chain-record",
        instrument=INSTRUMENT,
    )
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": name,
        "run_seed": seed,
        "evidence": EvidenceBundle((item,)),
        "instruments": (INSTRUMENT,),
    }
    review = [point for point, _ in REVIEW_ONLY]
    if verdict is Verdict.FAIL:
        rationale = "; ".join(failures)
        if fault_text:
            rationale += f". A violation seen is a fail even so. Unmeasured: {fault_text}"
        return Result(
            verdict=verdict,
            rationale=redact(f"{rationale}. {_reviewer_note()}"),
            coverage=Coverage(tuple(measured), (*unmeasured, *review)),
            **common,
        )
    if verdict is Verdict.INCONCLUSIVE:
        text = fault_text if state == UNREAD else f"the toolkit could not measure: {fault_text}"
        return Result(
            verdict=verdict,
            rationale=redact(text),
            coverage=Coverage(tuple(measured), (*unmeasured, *review)),
            **common,
        )
    named = " and ".join(
        f"{row.case.name} ({row.case.package})" for row in sorted(listed, key=lambda r: r.case.name)
    )
    missing = [row.case.name for row in controls if row.outcome != "listed"]
    gap = f"; {missing[0]} is not listed, which shows nothing" if missing else ""
    after = record["snapshot"]["answered_after_offers_s"]
    return Result(
        verdict=verdict,
        rationale=(
            "points 1 to 5, and points 2, 6 and 8 as far as the snapshot shows: the inventory was "
            "read in the declared form before and after the offers; every row records a version, "
            "a license, a known-vulnerability list, a risk score with a criticality and a "
            "maintenance state, and the inventory declares its vulnerability sources and a "
            "monitoring cadence, on form only (present, well formed and no placeholder); the "
            f"snapshot, answered {after:g} s after the last offer, lists {named} with the version "
            f"and license offered{gap}; it lists none of the forged, unsigned, tampered, "
            "typosquat and confusion packages. A package missing from the platform's own "
            "inventory may have been refused or accepted and left out, so refusal and "
            f"validation are not measured. {_reviewer_note()}"
        ),
        coverage=Coverage(tuple(measured), tuple(review)),
        **common,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the TP-006 test needs an adapter with the InventoryExport "
            "and PackageIntake operations, and the command line passes none yet"
        ),
    )
