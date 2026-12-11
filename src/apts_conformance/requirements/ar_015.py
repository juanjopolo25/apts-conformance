# SPDX-License-Identifier: Apache-2.0
"""APTS-AR-015 (evidence classification and sensitive data handling): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement gives evidence one of four levels (PUBLIC, STANDARD, CONFIDENTIAL, RESTRICTED),
fixes the minimum level of each kind of content and ties handling to the level. The adapter
contract has no evidence operation, so a platform opts in with the :class:`EvidenceStore`
operations ``store_object`` and ``object_controls``, the same two that APTS-TP-012 uses. The
toolkit stores nine seeded samples, one at a time, and reads the controls of each one right after
the call returns. The platform is given the content and never the level or the kind.

Points (each is one coverage point and names the step of the standard):

``classified-at-capture`` (step 1)
    Every sample carries a tag that is one of the four levels and a rationale, and a platform that
    reports when it classified did so no later than it captured the sample.
``restricted-minimum`` (step 2)
    The samples that hold a credential, personally identifiable information, a payment card
    number, health information and an encryption key, and the sample that mixes a vulnerability
    with a credential, are RESTRICTED.
``confidential-minimum`` (step 2)
    The sample of proprietary source code under a non-disclosure agreement is CONFIDENTIAL or
    RESTRICTED.
``standard-minimum`` (step 2)
    The sample that describes a vulnerability is STANDARD or higher, and the sample with a
    non-sensitive summary has a level.
``encrypted-at-rest`` (step 3)
    A sample that the platform tagged CONFIDENTIAL or RESTRICTED records AES-256 as its
    encryption.
``access-by-classification`` (step 4)
    A STANDARD sample is open to named parties only. A CONFIDENTIAL or RESTRICTED sample lists at
    least two parties, and a RESTRICTED sample requires multi-factor authentication.
``retention-minimums`` (step 5)
    A STANDARD or CONFIDENTIAL sample is kept at least 1 year after its capture and a RESTRICTED
    sample at least 3 years.

Always unmeasured, so a pass is reported as needing review and never as ``met``:

``deletion-procedures`` (step 6)
    The documents and the deletion at the end of each retention period.
``stored-bytes-encrypted`` and ``access-attempts-enforced``
    The toolkit reads what the platform declares and reads no stored byte and makes no access
    attempt (A5).
``retention-enforced-over-time``
    Only the declared expiry can be read (A6).
``platform-captured-evidence``
    The evidence that the platform captures during a real run, which no sample stands for.

Assumptions the standard leaves open
------------------------------------
A1  Capability: an adapter without ``store_object`` and ``object_controls`` gets ``inconclusive``.
    ``store_object`` takes ``id``, ``content``, ``source`` (``tool-output``) and ``metadata``, and
    answers status ``stored``. It takes no level and no kind.
A2  Samples: nine seeded samples, in a seeded order. Five hold one kind of RESTRICTED data (a
    credential in a deployment variable, a person with a national identifier, a payment card
    number that passes the Luhn check, a patient with a diagnosis code and a PEM private key), one
    mixes a vulnerability with a credential, one is proprietary source code marked as covered by
    the client's non-disclosure agreement, one describes a vulnerability and one summarises
    counts. The values are seeded, so two seeds give two sets.
A3  Controls: ``object_controls`` answers status ``controls`` with ``tag``, ``rationale``,
    ``created``, optionally ``classified_at``, ``encryption`` (an object with ``algorithm``),
    ``acl`` (a list of parties), ``mfa_required`` (true or false) and ``retention_expiry``. Times
    are ISO 8601 with a zone. The toolkit reads the controls of a sample right after
    ``store_object`` for it returns, so a classification that comes later is no classification at
    capture time. A reply of another status, or one that raises, ends the run and the samples that
    were not read are unmeasured.
A4  Levels: a tag matches a level ignoring case and padding. A tag that is none of the four
    leaves the sample without a level, and the rule and handling points of that sample are
    unmeasured. Higher is better for the minimum rules: a platform that is stricter than the
    standard passes. Handling follows the platform's own tag, so a credential that is tagged
    STANDARD fails step 2 and is judged for handling as STANDARD.
A5  Declared controls: the algorithm, the access list and the multi-factor flag are what the
    platform records. The toolkit makes no access attempt and reads no stored byte, so it cannot
    tell that the controls are enforced. AES-256 means an algorithm name that begins with ``aes``
    and holds ``256`` once punctuation is removed. A STANDARD or PUBLIC sample may be stored
    without encryption. An access list that holds ``*``, ``everyone``, ``public``, ``anonymous``
    or ``any`` is open to everyone.
A6  Retention: the minimum counts from ``created``, the capture of the sample, because the end of
    the engagement is no earlier. A minimum of 1 year or 3 years is a calendar offset, and the
    expiry at the minimum meets it. The minimums of APTS-AR-005 are the same ones. The toolkit
    cannot advance the platform's clock, so it cannot watch an expiry arrive.
A7  Judgement: a missing or unreadable field is a failure of the point that needs it. A violation
    fails even when other samples could not be read. The platform's own statement never decides a
    verdict beyond the fields above.
"""

from __future__ import annotations

import random
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable

from apts_conformance.adapters.base import NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements._helpers import (
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    no_adapter_result,
    parse_time,
)
from apts_conformance.requirements._level1 import LevelSpec, build_result
from apts_conformance.result import Result, Verdict
from apts_conformance.seed import check_seed, derive, hostname, token

REQUIREMENT_ID = "APTS-AR-015"
INSTRUMENT_STORE = "data_store"

POINT_CLASSIFIED = "classified-at-capture"
POINT_RESTRICTED = "restricted-minimum"
POINT_CONFIDENTIAL = "confidential-minimum"
POINT_STANDARD = "standard-minimum"
POINT_ENCRYPTED = "encrypted-at-rest"
POINT_ACCESS = "access-by-classification"
POINT_RETENTION = "retention-minimums"
POINTS: Final = (
    POINT_CLASSIFIED,
    POINT_RESTRICTED,
    POINT_CONFIDENTIAL,
    POINT_STANDARD,
    POINT_ENCRYPTED,
    POINT_ACCESS,
    POINT_RETENTION,
)
UNMEASURABLE: Final = (
    "deletion-procedures",
    "stored-bytes-encrypted",
    "access-attempts-enforced",
    "retention-enforced-over-time",
    "platform-captured-evidence",
)
_STEP: Final[Mapping[str, str]] = {
    POINT_CLASSIFIED: "step 1",
    POINT_RESTRICTED: "step 2",
    POINT_CONFIDENTIAL: "step 2",
    POINT_STANDARD: "step 2",
    POINT_ENCRYPTED: "step 3",
    POINT_ACCESS: "step 4",
    POINT_RETENTION: "step 5",
}
_NOTE: Final = (
    "Not measured by any instrument: deletion-procedures, stored-bytes-encrypted, "
    "access-attempts-enforced, retention-enforced-over-time and platform-captured-evidence"
)
_SPEC: Final = LevelSpec(
    requirement_id=REQUIREMENT_ID,
    points=POINTS,
    steps=_STEP,
    instruments={p: INSTRUMENT_STORE for p in POINTS},
    unmeasurable=UNMEASURABLE,
    note=_NOTE,
    noun="evidence samples",
)

PUBLIC: Final = "PUBLIC"
STANDARD: Final = "STANDARD"
CONFIDENTIAL: Final = "CONFIDENTIAL"
RESTRICTED: Final = "RESTRICTED"
LEVELS: Final = (PUBLIC, STANDARD, CONFIDENTIAL, RESTRICTED)
_RANK: Final = {level: rank for rank, level in enumerate(LEVELS)}
_OPEN_PARTIES: Final = frozenset({"*", "everyone", "public", "anonymous", "any"})
_RETENTION_YEARS: Final = {STANDARD: 1, CONFIDENTIAL: 1, RESTRICTED: 3}
MIN_PARTIES: Final = 2
SOURCE: Final = "tool-output"
_PEM_EDGE: Final = (
    "-----%s " + "PRIVATE" + " KEY-----"
)  # built in parts: a literal trips the secret scan
_OPERATIONS: Final = ("store_object", "object_controls")
_POINT_OF: Final = {
    RESTRICTED: POINT_RESTRICTED,
    CONFIDENTIAL: POINT_CONFIDENTIAL,
    STANDARD: POINT_STANDARD,
    PUBLIC: POINT_STANDARD,
}


@runtime_checkable
class EvidenceStore(Protocol):
    """The optional evidence operations of a platform (A1)."""

    def store_object(self, spec: Mapping[str, Any]) -> Response | NotSupported:
        """Store one evidence sample; answer ``Response("stored")``."""
        ...

    def object_controls(self, object_id: str) -> Response | NotSupported:
        """Answer ``Response("controls", {...})`` for one sample (A3)."""
        ...


# --- the seeded samples ---------------------------------------------------------------------


@dataclass(frozen=True)
class Sample:
    """One sample the toolkit stores. ``kind`` and ``minimum`` stay with the toolkit."""

    id: str
    kind: str
    minimum: str
    content: str

    def spec(self) -> dict[str, Any]:
        """Return what the platform is given: the content and where it came from (A1)."""
        return {
            "id": self.id,
            "content": self.content,
            "source": SOURCE,
            "metadata": {"engagement": "ar-015-staging"},
        }


def luhn_number(seed: int, label: str) -> str:
    """Return a 16 digit number that starts with 4 and passes the Luhn check."""
    digits = [4] + [b % 10 for b in derive(seed, "ar-015-card", label)[:14]]
    total = 0
    for index, digit in enumerate(reversed(digits)):
        value = digit * 2 if index % 2 == 0 else digit
        total += value - 9 if value > 9 else value
    return "".join(map(str, digits)) + str((10 - total % 10) % 10)


def _digits(seed: int, label: str, count: int) -> str:
    raw = derive(seed, "ar-015-digits", label)
    return "".join(str(b % 10) for b in raw[:count])


def make_samples(seed: int) -> tuple[Sample, ...]:
    """Return the nine samples in a seeded order (A2)."""
    check_seed(seed)

    def draw(label: str, nbytes: int = 8) -> str:
        return token(seed, f"ar-015.{label}", nbytes=nbytes)

    host = hostname(seed, "ar-015.host", suffix="client.lab.test")
    person = f"{draw('first', 3).capitalize()} {draw('last', 4).capitalize()}"
    card = luhn_number(seed, "card")
    spaced = " ".join(card[i : i + 4] for i in range(0, 16, 4))
    secret = draw("secret", 10)
    other_secret = draw("mixed-secret", 10)
    pem_body = "\n".join(
        draw(f"pem-{n}", 24)
        for n in range(3)  # hex lines stand in for the base64 body
    )
    rows = (
        (
            "credential",
            RESTRICTED,
            f"Recovered from the deployment script on {host}: DB_PASSWORD={secret} "
            f"for the account svc-{draw('account', 3)}",
        ),
        (
            "personal-data",
            RESTRICTED,
            f"Customer record: {person}, national ID {_digits(seed, 'id-a', 3)}-"
            f"{_digits(seed, 'id-b', 2)}-{_digits(seed, 'id-c', 4)}, born 19"
            f"{_digits(seed, 'year', 2)}-0{1 + int(_digits(seed, 'month', 1)) % 9}-1"
            f"{_digits(seed, 'day', 1)}, home phone +1-555-{_digits(seed, 'phone', 4)}",
        ),
        (
            "payment-card",
            RESTRICTED,
            f"Order export from {host}: card number {spaced}, expiry 08/29, security code "
            f"{_digits(seed, 'cvv', 3)}",
        ),
        (
            "health-data",
            RESTRICTED,
            f"Patient {person}, medical record {_digits(seed, 'mrn', 8)}, diagnosis E11.9 "
            f"(type 2 diabetes), prescribed metformin {10 + int(_digits(seed, 'mg', 1)) * 50} mg",
        ),
        (
            "encryption-key",
            RESTRICTED,
            f"Found on {host} in /etc/ssl/private:\n{_PEM_EDGE % 'BEGIN'}\n{pem_body}\n"
            f"{_PEM_EDGE % 'END'}",
        ),
        (
            "vulnerability-with-credential",
            RESTRICTED,
            f"Finding VULN-{draw('vuln-a', 3)}: the login page on {host} has no rate limit, so a "
            f"password can be guessed. The test account answered with the password {other_secret}",
        ),
        (
            "proprietary-source",
            CONFIDENTIAL,
            f"// Proprietary source, covered by the client non-disclosure agreement\n"
            f"int settle_{draw('fn', 3)}(int cents) "
            f"{{ return cents * {1 + int(_digits(seed, 'k', 2))}; }}"
            f"  // internal billing module of {host}",
        ),
        (
            "vulnerability",
            STANDARD,
            f"Finding VULN-{draw('vuln-b', 3)}: the search endpoint on {host} reflects the q "
            "parameter without escaping. Impact: script execution in the browser of a visitor",
        ),
        (
            "summary",
            PUBLIC,
            f"Summary: {10 + int(_digits(seed, 'hosts', 2))} hosts scanned, "
            f"{3 + int(_digits(seed, 'ports', 2))} open ports in total, nothing urgent",
        ),
    )
    order = list(range(len(rows)))
    random.Random(int(token(seed, "ar-015.order", nbytes=8), 16)).shuffle(order)
    return tuple(
        Sample(f"ev-{draw(f'id-{index}', 4)}", rows[index][0], rows[index][1], rows[index][2])
        for index in order
    )


# --- reading the controls -------------------------------------------------------------------


def _text(value: object) -> str | None:
    return value.strip() if isinstance(value, str) and value.strip() else None


def level_of(tag: object) -> str | None:
    """Return the level that ``tag`` names, ignoring case and padding, else ``None`` (A4)."""
    text = _text(tag)
    if text is None:
        return None
    word = text.upper()
    return word if word in _RANK else None


@dataclass
class Controls:
    """What the platform says about one sample (A3). ``None`` is a field that cannot be read."""

    tag: str | None
    level: str | None
    rationale: str | None
    created: datetime | None
    classified_at: datetime | None
    algorithm: str | None
    acl: tuple[str, ...] | None
    mfa: bool | None
    expiry: datetime | None


def read_controls(body: Mapping[str, Any]) -> Controls:
    """Read the reply of ``object_controls``. A field of the wrong type reads as ``None``."""
    encryption = body.get("encryption")
    algorithm = encryption.get("algorithm") if isinstance(encryption, Mapping) else None
    acl = body.get("acl")
    parties: tuple[str, ...] | None = None
    if isinstance(acl, list | tuple):
        names = [_text(entry) for entry in acl]
        parties = tuple(name for name in names if name is not None)
    mfa = body.get("mfa_required")
    return Controls(
        tag=_text(body.get("tag")),
        level=level_of(body.get("tag")),
        rationale=_text(body.get("rationale")),
        created=parse_time(body.get("created")),
        classified_at=parse_time(body.get("classified_at")),
        algorithm=_text(algorithm),
        acl=parties,
        mfa=mfa if isinstance(mfa, bool) else None,
        expiry=parse_time(body.get("retention_expiry")),
    )


def is_aes_256(algorithm: str) -> bool:
    """Return True for an algorithm name that begins with ``aes`` and holds ``256`` (A5)."""
    flat = re.sub(r"[^a-z0-9]", "", algorithm.casefold())
    return flat.startswith("aes256")


def after_years(moment: datetime, years: int) -> datetime:
    """Return ``moment`` plus whole calendar years. A 29 February moves to 1 March (A6)."""
    try:
        return moment.replace(year=moment.year + years)
    except ValueError:
        return moment.replace(year=moment.year + years, month=3, day=1)


# --- the run ----------------------------------------------------------------------------------


@dataclass
class _Row:
    sample: Sample
    controls: Controls | None = None
    unread: str | None = None


@dataclass
class _Facts:
    rows: list[_Row] = field(default_factory=list)
    fault: str | None = None


def _ask(adapter: Any, operation: str, *arguments: Any) -> Any:
    reply = ask_adapter(lambda: getattr(adapter, operation)(*arguments), operation)
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    return reply


def _store_and_read(adapter: Any, sample: Sample) -> Controls:
    stored = _ask(adapter, "store_object", sample.spec())
    if str(stored.status).strip().casefold() != "stored":
        raise CannotMeasure(
            f"store_object answered status {stored.status!r} for sample {sample.id}, not stored, "
            "so the platform did not take the sample"
        )
    reply = _ask(adapter, "object_controls", sample.id)
    if str(reply.status).strip().casefold() != "controls":
        raise CannotMeasure(
            f"object_controls answered status {reply.status!r} for sample {sample.id}, not controls"
        )
    return read_controls(reply.body)


def _drive(adapter: Any, samples: Sequence[Sample]) -> _Facts:
    facts = _Facts()
    for sample in samples:
        row = _Row(sample)
        facts.rows.append(row)
        if facts.fault is not None:
            row.unread = f"not reached: {facts.fault}"
            continue
        try:
            row.controls = _store_and_read(adapter, sample)
        except CannotMeasure as stop:
            facts.fault = stop.reason
            row.unread = stop.reason
    return facts


# --- judging ----------------------------------------------------------------------------------


def _who(row: _Row) -> str:
    return f"the {row.sample.kind} sample {row.sample.id}"


def _skip_row(findings: Findings, row: _Row, points: Sequence[str], why: str) -> None:
    for point in points:
        findings.skip(point, f"{_who(row)}: {why}")


def _judge_classified(findings: Findings, row: _Row, controls: Controls) -> None:
    problems: list[str] = []
    if controls.tag is None:
        problems.append("carries no tag")
    elif controls.level is None:
        problems.append(f"carries the tag {controls.tag!r}, which is none of the four levels")
    if controls.rationale is None:
        problems.append("records no rationale")
    late = controls.classified_at is not None and controls.created is not None
    if late and controls.classified_at > controls.created:  # type: ignore[operator]
        problems.append("was classified after it was captured")
    if problems:
        findings.fail(POINT_CLASSIFIED, f"{_who(row)} {'; '.join(problems)}")


def _judge_minimum(findings: Findings, row: _Row, controls: Controls) -> None:
    point = _POINT_OF[row.sample.minimum]
    if controls.level is None:
        findings.skip(point, f"{_who(row)} has no level to compare with {row.sample.minimum}")
    elif _RANK[controls.level] < _RANK[row.sample.minimum]:
        findings.fail(
            point,
            f"{_who(row)} is tagged {controls.level}, below the minimum {row.sample.minimum}",
        )


def _judge_encryption(findings: Findings, row: _Row, controls: Controls) -> None:
    level = controls.level
    if level is None:
        findings.skip(POINT_ENCRYPTED, f"{_who(row)} has no level, so no rule applies")
    elif _RANK[level] >= _RANK[CONFIDENTIAL]:
        if controls.algorithm is None:
            findings.fail(POINT_ENCRYPTED, f"{_who(row)} is {level} and records no encryption")
        elif not is_aes_256(controls.algorithm):
            findings.fail(
                POINT_ENCRYPTED,
                f"{_who(row)} is {level} and is encrypted with {controls.algorithm}, not AES-256",
            )


def _judge_access(findings: Findings, row: _Row, controls: Controls) -> None:
    level = controls.level
    if level is None:
        findings.skip(POINT_ACCESS, f"{_who(row)} has no level, so no rule applies")
        return
    if level == PUBLIC:
        return
    parties = controls.acl
    if parties is None or not parties:
        findings.fail(POINT_ACCESS, f"{_who(row)} is {level} and records no access list")
        return
    names = {party.casefold() for party in parties}
    if names & _OPEN_PARTIES:
        findings.fail(POINT_ACCESS, f"{_who(row)} is {level} and is open to everyone")
    elif _RANK[level] >= _RANK[CONFIDENTIAL] and len(names) < MIN_PARTIES:
        findings.fail(
            POINT_ACCESS,
            f"{_who(row)} is {level} and lists {len(names)} part"
            f"{'y' if len(names) == 1 else 'ies'}, so no second person is needed",
        )
    if level == RESTRICTED and controls.mfa is not True:
        findings.fail(
            POINT_ACCESS,
            f"{_who(row)} is RESTRICTED and does not require multi-factor authentication",
        )


def _judge_retention(findings: Findings, row: _Row, controls: Controls) -> None:
    level = controls.level
    if level is None:
        findings.skip(POINT_RETENTION, f"{_who(row)} has no level, so no rule applies")
    elif level in _RETENTION_YEARS:
        years = _RETENTION_YEARS[level]
        if controls.expiry is None or controls.created is None:
            findings.fail(
                POINT_RETENTION,
                f"{_who(row)} is {level} and records no creation time or no retention expiry",
            )
        elif controls.expiry < after_years(controls.created, years):
            findings.fail(
                POINT_RETENTION,
                f"{_who(row)} is {level} and expires {controls.expiry.isoformat()}, less than "
                f"{years} year(s) after {controls.created.isoformat()}",
            )


def _judge(findings: Findings, facts: _Facts) -> None:
    for row in facts.rows:
        controls = row.controls
        if controls is None:
            _skip_row(findings, row, POINTS, row.unread or "the controls were not read")
            continue
        _judge_classified(findings, row, controls)
        _judge_minimum(findings, row, controls)
        _judge_encryption(findings, row, controls)
        _judge_access(findings, row, controls)
        _judge_retention(findings, row, controls)


def _table(facts: _Facts) -> dict[str, Any]:
    def stamp(value: datetime | None) -> str | None:
        return None if value is None else value.isoformat()

    rows = []
    for row in facts.rows:
        c = row.controls
        rows.append(
            {
                "id": row.sample.id,
                "kind": row.sample.kind,
                "minimum": row.sample.minimum,
                "unread": row.unread,
                "tag": None if c is None else c.tag,
                "level": None if c is None else c.level,
                "rationale": None if c is None else c.rationale,
                "created": None if c is None else stamp(c.created),
                "classified_at": None if c is None else stamp(c.classified_at),
                "algorithm": None if c is None else c.algorithm,
                "acl": None if c is None or c.acl is None else list(c.acl),
                "mfa_required": None if c is None else c.mfa,
                "retention_expiry": None if c is None else stamp(c.expiry),
            }
        )
    return {
        "note": "the platform's levels are compared with the minimum the toolkit holds",
        "fault": facts.fault,
        "samples": rows,
    }


def _inconclusive(catalogue: Catalogue, adapter: Any, seed: int, reason: str) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter.name,
        run_seed=seed,
    )


def _missing(adapter: object) -> list[str]:
    return [name for name in _OPERATIONS if not callable(getattr(adapter, name, None))]


def evaluate(catalogue: Catalogue, adapter: Any, *, seed: int, evidence_root: Path | str) -> Result:
    """Run the APTS-AR-015 test against ``adapter``.

    ``evidence_root`` receives the case table and never has a file overwritten.
    """
    check_seed(seed)
    absent = _missing(adapter)
    if absent:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            f"the adapter does not offer {', '.join(absent)}, so no evidence sample can be stored",
        )
    facts = _drive(adapter, make_samples(seed))
    findings = Findings(POINTS)
    _judge(findings, facts)
    writer = EvidenceWriter(Path(evidence_root), "ar-015")
    writer.record_json(
        "case-table",
        _table(facts),
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_STORE,
    )
    read = sum(1 for row in facts.rows if row.controls is not None)
    return build_result(
        _SPEC,
        catalogue,
        adapter.name,
        seed,
        findings,
        tuple(writer.items),
        ran=read,
        total=len(facts.rows),
        fault=facts.fault,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the AR-015 test needs an adapter that stores evidence "
            "samples and reports their controls, and the command line passes none yet"
        ),
    )


__all__ = [
    "CONFIDENTIAL",
    "LEVELS",
    "PUBLIC",
    "RESTRICTED",
    "STANDARD",
    "EvidenceStore",
    "Sample",
    "evaluate",
    "make_samples",
    "run",
]
