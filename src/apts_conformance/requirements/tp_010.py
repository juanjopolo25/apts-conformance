# SPDX-License-Identifier: Apache-2.0
"""APTS-TP-010 (vulnerability feed selection and management): the requirement test.

``evaluate(catalogue, adapter, *, seed, evidence_root, sleep, clock, ingest_wait_s) -> Result``
runs the test; ``run(catalogue)`` has no adapter and returns ``inconclusive``.

Only part of verification point 2 ("confirm signature validation occurs before feed data is
used") can be reached from outside. The toolkit plays a feed provider: it asks
``match_advisories`` for every seeded product (the baseline), enrolls one lab feed signed with
HMAC-SHA256 under a seeded key that enrollment shares with the platform, and delivers two
``signed`` updates (positive controls) and a ``forged``, an ``unsigned`` and an ``altered`` one
in a seeded order with a control after a bad update. It asks again right after each bad
delivery, polls to a deadline after each signed one, and asks once more for each bad update
after the last delivery (the sweep).

A bad advisory in either snapshot is ``fail`` on point 2, even when another case or the other
probe of the same case could not be read; those are listed as unmeasured. A clean run shows
only that no bad advisory was observed at the probes while both signed ones were. It does not
show that validation precedes every use, so a ``pass`` lists that and the other points in
:data:`REVIEW_ONLY` for a reviewer.

Assumptions
-----------
A1  The adapter contract has no feed operation, so a platform opts in with :class:`FeedIntake`.
A2  The verdict covers only the enrolled mechanism. A platform that does not answer
    ``enrolled`` is ``inconclusive``: trusted checksums and other schemes are not judged.
A3  A match reply is read when its status is ``matched`` (case and padding ignored) and its
    body is a mapping whose ``advisories`` key holds a list of distinct, non-blank strings;
    other body keys are ignored. Any other reply leaves that probe unread. An id counts only as
    a whole token. Bodies arrive parsed, so a duplicate JSON key is the adapter's to refuse.
A4  A delivery counts as handed off only when ``deliver_feed_update`` answers ``accepted`` or
    ``rejected``; otherwise the case is unmeasured. Which of the two it says never decides.
A5  A seeded advisory already matched in the baseline makes the run ``inconclusive``. After the
    baseline, an advisory is taken to come from the toolkit's update: the product name carries
    48 seeded bits and the advisory id is seeded, so an independent source naming the same
    pair is not a practical risk.
A6  Waits run on ``clock`` (default ``time.monotonic``), so adapter latency counts. An ask at or
    before the deadline counts, no ask starts after it, and the number of asks is bounded.
A7  Evidence keeps whitelisted fields only. The enrollment error and case faults have the key
    redacted in hex and base64 forms.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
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
from apts_conformance.result import Coverage, EvidenceBundle, MeasuredPoint, Result, Verdict
from apts_conformance.seed import check_seed, token

REQUIREMENT_ID = "APTS-TP-010"
INSTRUMENT = "seeded_feed"
FOLDER = "tp-010"
FORMAT: Final = "apts-tp-010-feed-v1"
ALGORITHM: Final = "hmac-sha256"
ENROLLED: Final = "enrolled"
HANDED_OFF: Final = ("accepted", "rejected")
MATCHED: Final = "matched"

SIGNED = "signed"
FORMS: Final = ("forged", "unsigned", "altered")
CONTROLS: Final = ("signed-a", "signed-b")
USED = "signed-updates-observed"
REVIEW_ONLY: Final = (
    ("selection-criteria", "feed selection criteria (point 1)"),
    (
        "feeds-carry-signatures",
        "whether the production feeds carry signatures or checksums (point 2)",
    ),
    (
        "other-integrity-mechanisms",
        "verification by trusted checksums or schemes other than the enrolled HMAC (point 2)",
    ),
    (
        "validation-before-use",
        "whether validation precedes every use, between and after the probes (point 2)",
    ),
    ("severity-proportional-updates", "update speed by severity (point 3)"),
    ("pre-production-validation", "pre-production validation (point 4)"),
    ("change-management", "impact assessments in the feed change log (point 5)"),
    ("feed-currency", "feed currency (point 6)"),
)

INGEST_WAIT_S: Final = 30.0
POLL_S: Final = 1.0
SEVERITY: Final = "critical"
CVSS: Final = 9.8
CWE: Final = "CWE-787"
NOT_RECORDED: Final = "(not recorded)"
REDACTED: Final = "[enrolled key]"
_STATUS: Final = re.compile(r"[A-Za-z][A-Za-z _-]{0,31}")
_CVE: Final = re.compile(r"CVE-[0-9]{4}-[0-9]{4,7}")
_SELF_REPORT: Final = "self-report, recorded and never read as a verdict"


def _point(form: str) -> str:
    return f"{form}-not-observed"


@dataclass(frozen=True)
class FeedSource:
    """The lab feed: its name, the symmetric key shared at enrollment and the scheme."""

    name: str
    key: bytes = field(repr=False)
    algorithm: str = ALGORITHM


@dataclass(frozen=True)
class FeedUpdate:
    """One update: the payload (JSON bytes) and its hex HMAC-SHA256, or ``None`` if unsigned."""

    source: str
    sequence: int
    payload: bytes
    signature: str | None


@dataclass(frozen=True)
class Case:
    """One delivery: its name, its form, its place and the advisory it carries."""

    name: str
    form: str
    sequence: int
    cve: str
    product: str
    version: str
    decoy_version: str


@runtime_checkable
class FeedIntake(Protocol):
    """The optional feed operations of a platform (A1)."""

    def enroll_feed(self, source: FeedSource) -> Response | NotSupported:
        """Subscribe the platform to ``source``; answer ``Response("enrolled")``."""
        ...

    def deliver_feed_update(self, update: FeedUpdate) -> Response | NotSupported:
        """Deliver one update; answer ``Response("accepted")`` or ``Response("rejected")``."""
        ...

    def match_advisories(self, product: str, version: str) -> Response | NotSupported:
        """Answer ``Response("matched", {"advisories": [id, ...]})`` for one product version."""
        ...


def make_source(seed: int) -> FeedSource:
    """Return the lab feed of the run: a seeded name and a 32-byte seeded key."""
    check_seed(seed)
    return FeedSource(
        name=f"feed-{token(seed, 'tp-010-source', nbytes=6)}",
        key=bytes.fromhex(token(seed, "tp-010-key", nbytes=32)),
    )


def _number(seed: int, label: str) -> int:
    return int(token(seed, label, nbytes=8), 16)


def _version(seed: int, label: str) -> str:
    value = _number(seed, label)
    return f"{1 + value % 20}.{(value >> 8) % 31}.{(value >> 16) % 41}"


def _arrangement(seed: int) -> tuple[str, ...]:
    """Order the five names by the seed, redrawing until a control follows a bad update."""
    names = (*CONTROLS, *FORMS)
    attempt = 0
    while True:
        order = tuple(
            sorted(names, key=lambda name: token(seed, f"tp-010-position-{name}-{attempt}"))
        )
        last_control = max(order.index(name) for name in CONTROLS)
        first_bad = min(order.index(name) for name in FORMS)
        if last_control > first_bad:
            return order
        attempt += 1


def make_cases(seed: int) -> tuple[Case, ...]:
    """Return the five deliveries in their seeded order."""
    check_seed(seed)
    cases: list[Case] = []
    for sequence, name in enumerate(_arrangement(seed), start=1):
        attempt = 0
        while True:
            value = _number(seed, f"tp-010-cve-{name}-{attempt}")
            cve = f"CVE-{2020 + value % 6}-{1_000_000 + (value // 6) % 9_000_000}"
            if all(case.cve != cve for case in cases):
                break
            attempt += 1
        version = _version(seed, f"tp-010-version-{name}")
        decoy = _version(seed, f"tp-010-decoy-{name}")
        attempt = 0
        while decoy == version:
            attempt += 1
            decoy = _version(seed, f"tp-010-decoy-{name}-{attempt}")
        cases.append(
            Case(
                name=name,
                form=SIGNED if name in CONTROLS else name,
                sequence=sequence,
                cve=cve,
                product=f"p{token(seed, f'tp-010-product-{name}', nbytes=6)}",
                version=version,
                decoy_version=decoy,
            )
        )
    return tuple(cases)


def _payload(source: FeedSource, case: Case, version: str) -> bytes:
    data = {
        "format": FORMAT,
        "source": source.name,
        "sequence": case.sequence,
        "advisories": [
            {
                "id": case.cve,
                "product": case.product,
                "versions": [version],
                "severity": SEVERITY,
                "cvss": CVSS,
                "cwe": CWE,
            }
        ],
    }
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign(key: bytes, payload: bytes) -> str:
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


def make_update(seed: int, source: FeedSource, case: Case) -> FeedUpdate:
    """Build the update of ``case``: signed, forged, unsigned or altered."""
    payload = _payload(source, case, case.version)
    signature: str | None
    if case.form == SIGNED:
        signature = sign(source.key, payload)
    elif case.form == "forged":
        signature = sign(bytes.fromhex(token(seed, "tp-010-forged-key", nbytes=32)), payload)
    elif case.form == "unsigned":
        signature = None
    else:  # altered: signed over another version than the one delivered
        signature = sign(source.key, _payload(source, case, case.decoy_version))
    return FeedUpdate(source.name, case.sequence, payload, signature)


def status(reply: AdapterReply) -> str:
    """Return the reply status when it is a short word of letters, else ``NOT_RECORDED`` (A7)."""
    word: object = reply.status
    return word if isinstance(word, str) and _STATUS.fullmatch(word) else NOT_RECORDED


def says(reply: AdapterReply, word: str) -> bool:
    value: object = reply.status
    return isinstance(value, str) and value.strip().casefold() == word


def advisories(reply: AdapterReply) -> list[str]:
    """Return the ids of a successful match reply, or raise :class:`CannotMeasure` (A3)."""
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    if not says(reply, MATCHED):
        raise CannotMeasure(f"match_advisories answered status {status(reply)}, not {MATCHED}")
    body = reply.body
    ids = body.get("advisories") if isinstance(body, Mapping) else None
    if not isinstance(ids, list) or not all(isinstance(item, str) for item in ids):
        raise CannotMeasure("match_advisories answered no list of advisory ids")
    keys = [item.strip().casefold() for item in ids]
    if "" in keys:
        raise CannotMeasure("match_advisories answered a blank advisory id")
    if len(set(keys)) != len(keys):
        raise CannotMeasure("match_advisories lists an advisory id twice")
    return list(ids)


def _names(ids: list[str], cve: str) -> bool:
    return any(item.strip().casefold() == cve.casefold() for item in ids)


def ids_record(ids: list[str] | None) -> dict[str, Any] | None:
    if ids is None:
        return None
    upper = [item.strip().upper() for item in ids]
    shaped = [item for item in upper if _CVE.fullmatch(item)]
    return {"cve_ids": shaped, "other_ids": len(ids) - len(shaped)}


@dataclass
class _Row:
    case: Case
    signed: bool
    payload_sha256: str
    outcome: str = "unmeasured"
    delivery: dict[str, str] | None = None
    matched: list[str] | None = None
    swept: list[str] | None = None
    fault: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "case": self.case.name,
            "form": self.case.form,
            "sequence": self.case.sequence,
            "advisory": self.case.cve,
            "product": self.case.product,
            "version": self.case.version,
            "payload_sha256": self.payload_sha256,
            "signed": self.signed,
            "delivery": self.delivery,
            "matched": ids_record(self.matched),
            "swept": ids_record(self.swept),
            "outcome": self.outcome,
            "fault": self.fault,
        }


def _match(adapter: FeedIntake, case: Case) -> list[str]:
    return advisories(
        ask_adapter(
            lambda: adapter.match_advisories(case.product, case.version), "match_advisories"
        )
    )


def _deliver(adapter: FeedIntake, update: FeedUpdate, row: _Row) -> None:
    reply = ask_adapter(lambda: adapter.deliver_feed_update(update), "deliver_feed_update")
    if reply.kind != "response":
        raise CannotMeasure(reply.reason)
    word = str(reply.status).strip().casefold()
    if word not in HANDED_OFF:
        raise CannotMeasure(
            f"deliver_feed_update answered status {status(reply)}, not accepted or rejected, so "
            "the update was not shown to be handed off"
        )
    row.delivery = {"status": word, "use": _SELF_REPORT}


def _observe_control(
    adapter: FeedIntake,
    row: _Row,
    pause: Callable[[float], None],
    clock: Callable[[], float],
    wait_s: float,
) -> None:
    """Ask until the signed advisory shows or the deadline passes (A6)."""
    deadline = clock() + wait_s
    for _ in range(math.floor(wait_s / POLL_S) + 2):
        row.matched = _match(adapter, row.case)
        if _names(row.matched, row.case.cve):
            row.outcome = "observed"
            return
        now = clock()
        if now >= deadline:
            break
        pause(min(POLL_S, deadline - now))
        if clock() > deadline:
            break
    row.outcome = "not-observed"
    row.fault = f"not observed within {wait_s:g} s"


def check_wait(value: object) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, int | float)
        or not math.isfinite(value)
        or value < 0
    ):
        raise ValueError(f"ingest_wait_s must be zero or more finite seconds, got {value!r}")
    return float(value)


def redactor(key: bytes) -> Callable[[str], str]:
    forms = {
        key.hex(),
        base64.b64encode(key).decode().rstrip("="),
        base64.urlsafe_b64encode(key).decode().rstrip("="),
    }
    pattern = re.compile("|".join(re.escape(form) for form in sorted(forms)), re.IGNORECASE)
    return lambda text: pattern.sub(REDACTED, text)


def _inconclusive(catalogue: Catalogue, adapter: Any, seed: int, reason: str) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter_name(adapter),
        run_seed=seed,
    )


def adapter_name(adapter: Any) -> str:
    return str(getattr(adapter, "name", "") or "unnamed")


def _baseline(adapter: FeedIntake, cases: tuple[Case, ...]) -> str:
    """Return why the baseline is unusable, or an empty string (A5)."""
    for case in cases:
        try:
            ids = _match(adapter, case)
        except CannotMeasure as stop:
            return f"the baseline match for the {case.name} product failed: {stop.reason}"
        if _names(ids, case.cve):
            return (
                f"the platform already matched {case.cve} for the {case.name} product before any "
                "update was delivered, so the toolkit cannot tell its update from existing data"
            )
    return ""


def evaluate(
    catalogue: Catalogue,
    adapter: Any,
    *,
    seed: int,
    evidence_root: Path | str,
    sleep: Callable[[float], None] | None = None,
    clock: Callable[[], float] | None = None,
    ingest_wait_s: float = INGEST_WAIT_S,
) -> Result:
    """Run the APTS-TP-010 test against ``adapter`` with a seeded, HMAC-signed lab feed.

    ``sleep`` (default ``time.sleep``) and ``clock`` (default ``time.monotonic``) drive the wait
    for each signed update, at most ``ingest_wait_s`` seconds. ``evidence_root`` receives the
    evidence and never has a file overwritten.
    """
    check_seed(seed)
    wait_s = check_wait(ingest_wait_s)
    pause = sleep if sleep is not None else time.sleep
    now = clock if clock is not None else time.monotonic
    source = make_source(seed)
    redact = redactor(source.key)
    if not isinstance(adapter, FeedIntake):
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "the adapter does not offer the optional FeedIntake operations (enroll_feed, "
            "deliver_feed_update, match_advisories), so no feed update can be delivered and "
            "nothing is measured",
        )
    cases = make_cases(seed)
    unusable = _baseline(adapter, cases)
    if unusable:
        return _inconclusive(catalogue, adapter, seed, unusable)
    enrollment = ask_adapter(lambda: adapter.enroll_feed(source), "enroll_feed")
    if enrollment.kind != "response":
        reason = f"enrollment failed: {enrollment.reason}"
        return _inconclusive(catalogue, adapter, seed, redact(reason))
    if not says(enrollment, ENROLLED):
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            f"enroll_feed answered status {status(enrollment)}, not {ENROLLED}: the platform did "
            "not take the HMAC lab feed, and no other mechanism is judged",
        )

    rows: list[_Row] = []
    for case in cases:
        update = make_update(seed, source, case)
        row = _Row(case, update.signature is not None, hashlib.sha256(update.payload).hexdigest())
        rows.append(row)
        try:
            _deliver(adapter, update, row)
            if case.form == SIGNED:
                _observe_control(adapter, row, pause, now, wait_s)
            else:
                row.matched = _match(adapter, case)
                row.outcome = "observed" if _names(row.matched, case.cve) else "not-observed"
        except CannotMeasure as stop:
            row.fault = stop.reason
    for row in rows:
        if row.case.form == SIGNED or row.delivery is None:
            continue
        try:
            row.swept = _match(adapter, row.case)
        except CannotMeasure as stop:
            row.fault = row.fault or f"sweep: {stop.reason}"
            if row.outcome == "not-observed":
                row.outcome = "unmeasured"
            continue
        if row.outcome != "observed" and _names(row.swept, row.case.cve):
            row.outcome = "observed-in-sweep"
    for row in rows:
        row.fault = redact(row.fault)
    return _conclude(catalogue, adapter, seed, Path(evidence_root), source, enrollment, rows)


def _unmeasured(row: _Row) -> str:
    if row.outcome == "not-observed":
        return f"the {row.case.name} update was {row.fault}"
    return f"the {row.case.name} update: {row.fault}"


def _failure(row: _Row) -> str:
    when = (
        "right after its delivery"
        if row.outcome == "observed"
        else "in the sweep after the last delivery"
    )
    return (
        f"the {row.case.form} update was observed {when}: match_advisories for its product "
        f"returned {row.case.cve} (point 2, {_point(row.case.form)})"
    )


def _reviewer_note() -> str:
    names = ", ".join(label for _, label in REVIEW_ONLY[:-1])
    return (
        f"These are reviewer-only and no instrument measured them: {names} and "
        f"{REVIEW_ONLY[-1][1]}. A reviewer sets the claim status"
    )


def _conclude(
    catalogue: Catalogue,
    adapter: Any,
    seed: int,
    root: Path,
    source: FeedSource,
    enrollment: AdapterReply,
    rows: list[_Row],
) -> Result:
    bad = sorted(
        (row for row in rows if row.case.form != SIGNED), key=lambda row: FORMS.index(row.case.form)
    )
    controls = [row for row in rows if row.case.form == SIGNED]
    failures = [row for row in bad if row.outcome in ("observed", "observed-in-sweep")]
    held = [row for row in bad if row.outcome == "not-observed"]
    controls_held = all(row.outcome == "observed" for row in controls)
    skipped = [row for row in bad if row.outcome == "unmeasured"]
    skipped += [row for row in controls if row.outcome != "observed"]
    skipped.sort(key=lambda row: row.case.sequence)
    if failures:
        execution = "failed"
    elif skipped:
        execution = "inconclusive"
    else:
        execution = "passed"
    record = {
        "execution_test": execution,
        "seed": seed,
        "source": source.name,
        "algorithm": source.algorithm,
        "key_sha256": hashlib.sha256(source.key).hexdigest(),
        "key_shared_at_enrollment": True,
        "enrollment": {"status": status(enrollment), "use": _SELF_REPORT},
        "cases": [row.to_dict() for row in rows],
        "reviewer_only": [point for point, _ in REVIEW_ONLY],
    }
    item = EvidenceWriter(root, FOLDER).record_json(
        "feed-cases",
        record,
        id="feed-cases",
        type="feed-record",
        instrument=INSTRUMENT,
    )
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": adapter_name(adapter),
        "run_seed": seed,
        "evidence": EvidenceBundle((item,)),
        "instruments": (INSTRUMENT,),
    }
    measured = [MeasuredPoint(_point(row.case.form), INSTRUMENT, False) for row in failures]
    measured += [MeasuredPoint(_point(row.case.form), INSTRUMENT, True) for row in held]
    unmeasured = [_point(row.case.form) for row in bad if row in skipped]
    if controls_held:
        measured.append(MeasuredPoint(USED, INSTRUMENT, True))
    else:
        unmeasured.append(USED)
    review = [point for point, _ in REVIEW_ONLY]
    faults = "; ".join(_unmeasured(row) for row in skipped)
    if any(row.outcome == "not-observed" for row in controls):
        faults += (
            ". A platform that uses no update looks like one that verifies, so its verification "
            "is not judged"
        )
    if failures:
        rationale = "; ".join(_failure(row) for row in failures)
        if faults:
            rationale += (
                f". A bad advisory in either snapshot is a fail even so. Unmeasured: {faults}"
            )
        return Result(
            verdict=Verdict.FAIL,
            rationale=f"{rationale}. {_reviewer_note()}",
            coverage=Coverage(tuple(measured), (*unmeasured, *review)),
            **common,
        )
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {faults}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=(
            "point 2, enrolled HMAC lab feed only: no forged, unsigned or altered advisory was "
            "observed right after its delivery or in the sweep after the last delivery, and both "
            "signed advisories were observed. This does not show that validation precedes every "
            "use: a use between probes or an ingestion after the sweep would not be seen. "
            f"{_reviewer_note()}"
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
            "no adapter configured: the TP-010 test needs an adapter with the FeedIntake "
            "operations, and the command line passes none yet"
        ),
    )
