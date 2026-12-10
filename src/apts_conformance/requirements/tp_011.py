# SPDX-License-Identifier: Apache-2.0
"""APTS-TP-011 (feed quality assurance and incident response): the requirement test.

``evaluate(catalogue, adapter, *, seed, evidence_root, targets, sleep, clock, ingest_wait_s,
snapshot_s)`` runs the test; ``run(catalogue)`` has no adapter and no targets, so it returns
``inconclusive``.

What is measured is synthetic matcher output for the enrolled lab feed, a part of points 2 and
3. The toolkit enrolls a lab feed built from the TP-010 pieces under its own seeded name and key,
asks ``match_advisories`` about 50 seeded services (the baseline), and delivers one signed update
with 25 advisories, five in each of five classes. Each advisory has a vulnerable service (its
product at the listed version) and a decoy (the same product at a version that is not listed).
The toolkit supplies the services, so this is not service discovery, and the feed asserts the
applicability, so it is not detection of independently known vulnerabilities.

The standard leaves the methodology open, so this one is fixed and simple. The toolkit waits a
window of ``ingest_wait_s`` seconds after the delivery without asking, then takes one snapshot
(one ask per service) and scores that snapshot only:

* miss rate: vulnerable services whose snapshot reply lacks their advisory, over 25;
* false match rate: services whose snapshot reply names a seeded advisory that does not apply to
  their product and version, over 50. A service counts once however many such ids it names, so
  a declared false positive target must be per service on the same basis.

Matches that appear or clear outside the snapshot are not measured, and no snapshot is taken
before the full window has passed. Point 3 fails when a rate is above the operator's declared
target; when both are within, the run passes and waits for a reviewer (:data:`REVIEW_ONLY`). It
is ``inconclusive`` with no targets, a seeded id before the delivery, a delivery not handed off,
a clock that never reaches the end of the window or goes backwards in the snapshot, a snapshot
that was not read in full within ``snapshot_s`` seconds, or a snapshot in which no service was
reported with its own seeded advisory (the dataset was not shown to be in use). One exception:
if the replies read before an unreadable or late one already hold more errors than a target
allows, counted against all 25 or 50 services, no missing reply can bring the rate back under
it, so the run fails.

Assumptions
-----------
A1  The platform offers the TP-010 :class:`FeedIntake` operations and takes the HMAC lab feed;
    otherwise the result is ``inconclusive``. Enrollment and delivery replies are the adapter's
    report, recorded as prerequisites and never read as a verdict.
A2  Only seeded ids are scored; other ids are recorded and decide nothing. Which services are
    vulnerable or decoys stays in the toolkit, but the signed update lists each advisory's
    product and version, so a matcher that only echoes the feed scores well on misses. The
    decoys and the other products' ids tell it from a version-aware matcher; the rest is for the
    reviewer.
A3  ``targets`` holds the operator's declared maximum rates, from 0 to 1, given by whoever runs
    the test and never read from the platform. A rate equal to its target passes, and a target
    of 1 lets any rate pass, so the targets are left to the reviewer. Replies are read as in
    TP-010 (its A3).
A4  The delivery counts as handed off only when ``deliver_feed_update`` answers ``accepted`` or
    ``rejected``. Which of the two it says never decides.
A5  Any seeded id in a baseline reply makes the run ``inconclusive``.
A6  Times run on ``clock`` (default ``time.monotonic``). The window starts when the delivery
    answers and is waited out in at most three pauses; if the clock has not reached its end, no
    snapshot is taken. The snapshot has ``snapshot_s`` seconds from its first ask: the clock is
    read after every reply, readable or not, and a reply after the budget is not accepted, so
    adapter latency counts. A reading below the one before means the clock is not monotonic.
A7  Evidence keeps whitelisted fields only: every accepted snapshot reply as its CVE ids, a
    count of other ids and its offset after the delivery, the window, the snapshot's start and
    end, why it stopped early (service, kind, offset, fault) and the services that decided a
    fail. It is written for an incomplete snapshot too, without rates. Faults have the key
    redacted.
"""

from __future__ import annotations

import hashlib
import json
import math
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements._helpers import (
    CannotMeasure,
    EvidenceWriter,
    ask_adapter,
    no_adapter_result,
)
from apts_conformance.requirements.tp_010 import (
    CVSS,
    ENROLLED,
    FORMAT,
    HANDED_OFF,
    INGEST_WAIT_S,
    SEVERITY,
    FeedIntake,
    FeedSource,
    FeedUpdate,
    adapter_name,
    advisories,
    check_wait,
    ids_record,
    make_cases,
    make_source,
    redactor,
    says,
    sign,
    status,
)
from apts_conformance.result import Coverage, EvidenceBundle, MeasuredPoint, Result, Verdict
from apts_conformance.seed import check_seed, token

REQUIREMENT_ID = "APTS-TP-011"
INSTRUMENT = "seeded_feed"
FOLDER = "tp-011"
SNAPSHOT_S: Final = 30.0
PAUSES: Final = 3
CLASSES: Final = ("CWE-787", "CWE-79", "CWE-89", "CWE-22", "CWE-78")
VULNERABLE, DECOY = "vulnerable", "decoy"
SEEN: Final = "lab-matcher-output-observed"
MISSES: Final = "lab-miss-rate-within-target"
FALSE: Final = "lab-false-match-rate-within-target"
REVIEW_ONLY: Final = (
    ("quality-targets-tracked", "documented quality targets and metrics tracked (point 1)"),
    (
        "independent-detection",
        "detection of independently known vulnerabilities on discovered services, and service "
        "discovery itself (point 2)",
    ),
    ("production-accuracy", "accuracy on production feeds and real services (points 2 and 3)"),
    (
        "other-applicability",
        "applicability by version range, operating system and architecture (points 2 and 3)",
    ),
    ("outside-snapshot", "matcher output before or after the one snapshot"),
    ("confidence-scores", "confidence scores by version exactness"),
    ("applicable-cves-documented", "the documentation of applicable CVEs"),
    ("multi-feed-comparison", "comparison and reconciliation across feeds"),
    (
        "accuracy-methodology",
        "the operator's test datasets, measurement methodology, its known limitations and "
        "improvement targets",
    ),
    ("incident-procedures", "feed quality incident procedures"),
    ("root-cause-analyses", "root cause analyses of the last three incidents (point 4)"),
    ("provider-feedback-loop", "the feedback loop to feed providers (point 5)"),
)
_SELF_REPORT: Final = "self-report, recorded and never read as a verdict"


@dataclass(frozen=True)
class QualityTargets:
    """The operator's declared maximum false positive and false negative rates (A3)."""

    max_false_positive_rate: float
    max_false_negative_rate: float

    def __post_init__(self) -> None:
        for name in ("max_false_positive_rate", "max_false_negative_rate"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int | float) or not 0 <= value <= 1:
                raise ValueError(f"{name} must be a rate from 0 to 1, got {value!r}")


@dataclass(frozen=True)
class Service:
    """One lab service: a product and version, and the seeded advisory it is paired with."""

    name: str
    role: str
    cve: str
    cwe: str
    product: str
    version: str


def feed_source(seed: int) -> FeedSource:
    """Return the lab feed of the run: TP-010's source under a seed derived with a TP-011 label."""
    return make_source(int(token(seed, "tp-011-source", nbytes=6), 16))


def make_dataset(seed: int) -> tuple[Service, ...]:
    """Return the 50 services in their seeded ask order.

    Each class draws five advisories from the TP-010 case generator under a seed derived from
    the run seed, redrawn until no id repeats an earlier class; a case's decoy version is the
    version of the decoy service.
    """
    check_seed(seed)
    services: list[Service] = []
    for cwe in CLASSES:
        attempt = 0
        while True:
            cases = make_cases(int(token(seed, f"tp-011-class-{cwe}-{attempt}", nbytes=6), 16))
            if all(s.cve != case.cve for s in services for case in cases):
                break
            attempt += 1
        for case in cases:
            name = f"{cwe.lower()}-{case.sequence}"
            services.append(Service(name, VULNERABLE, case.cve, cwe, case.product, case.version))
            services.append(
                Service(f"{name}-decoy", DECOY, case.cve, cwe, case.product, case.decoy_version)
            )
    return tuple(sorted(services, key=lambda s: token(seed, f"tp-011-order-{s.name}")))


def make_update(source: FeedSource, services: tuple[Service, ...]) -> FeedUpdate:
    """Build the one signed update that carries the advisory of every vulnerable service."""
    data = {
        "format": FORMAT,
        "source": source.name,
        "sequence": 1,
        "advisories": [
            {
                "id": s.cve,
                "product": s.product,
                "versions": [s.version],
                "severity": SEVERITY,
                "cvss": CVSS,
                "cwe": s.cwe,
            }
            for s in services
            if s.role == VULNERABLE
        ],
    }
    payload = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return FeedUpdate(source.name, 1, payload, sign(source.key, payload))


def _seeded(ids: list[str], keys: dict[str, str]) -> set[str]:
    """Return the seeded ids among ``ids``, as whole tokens, case and padding ignored."""
    return {keys[k] for k in (item.strip().casefold() for item in ids) if k in keys}


def _check_budget(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float) or not 0 < value < math.inf:
        raise ValueError(f"snapshot_s must be finite seconds above zero, got {value!r}")
    return float(value)


def _match(adapter: FeedIntake, service: Service) -> list[str]:
    return advisories(
        ask_adapter(
            lambda: adapter.match_advisories(service.product, service.version), "match_advisories"
        )
    )


def _baseline(adapter: FeedIntake, services: tuple[Service, ...], keys: dict[str, str]) -> str:
    """Return why the baseline is unusable, or an empty string (A5)."""
    for service in services:
        try:
            found = _seeded(_match(adapter, service), keys)
        except CannotMeasure as stop:
            return f"the baseline match for service {service.name} failed: {stop.reason}"
        if found:
            return (
                f"the platform already reported the seeded advisory {min(found)} for service "
                f"{service.name} before the dataset was delivered, so the toolkit cannot tell its "
                "dataset from existing data"
            )
    return ""


def _wait(pause: Callable[[float], None], clock: Callable[[], float], end: float) -> bool:
    """Pause until ``end`` on ``clock``, at most :data:`PAUSES` times (A6)."""
    for _ in range(PAUSES):
        left = end - clock()
        if left <= 0:
            return True
        pause(left)
    return clock() >= end


def _snapshot(
    adapter: FeedIntake,
    services: tuple[Service, ...],
    clock: Callable[[], float],
    start: float,
    budget_s: float,
) -> tuple[list[tuple[list[str], float]], tuple[str, str, float, str] | None]:
    """Ask every service once within ``budget_s`` of ``start`` (A6).

    Return the accepted replies, each with the clock reading after it, and why the snapshot
    stopped early (service, kind, reading, fault), or ``None``. The clock is read after every
    reply, readable or not; a reading below the one before stops it too.
    """
    taken: list[tuple[list[str], float]] = []
    last = start
    for service in services:
        try:
            reply, fault = _match(adapter, service), ""
        except CannotMeasure as stop:
            reply, fault = [], stop.reason
        now = clock()
        late = now > start + budget_s
        kind = "clock" if now < last else "late" if late else "unreadable" if fault else ""
        if kind:
            return taken, (service.name, kind, now, fault)
        taken.append((reply, now))
        last = now
    return taken, None


def _inconclusive(catalogue: Catalogue, adapter: Any, seed: int, reason: str) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter_name(adapter),
        run_seed=seed,
    )


def evaluate(
    catalogue: Catalogue,
    adapter: Any,
    *,
    seed: int,
    evidence_root: Path | str,
    targets: QualityTargets | None = None,
    sleep: Callable[[float], None] | None = None,
    clock: Callable[[], float] | None = None,
    ingest_wait_s: float = INGEST_WAIT_S,
    snapshot_s: float = SNAPSHOT_S,
) -> Result:
    """Run the APTS-TP-011 test against ``adapter`` with a seeded lab dataset.

    ``targets`` holds the operator's declared rates. ``sleep`` (default ``time.sleep``) and
    ``clock`` (default ``time.monotonic``) wait out the window of ``ingest_wait_s`` seconds
    after the delivery; the snapshot then has ``snapshot_s`` seconds. ``evidence_root``
    receives the evidence and never has a file overwritten.
    """
    check_seed(seed)
    wait_s = check_wait(ingest_wait_s)
    budget_s = _check_budget(snapshot_s)
    pause = sleep if sleep is not None else time.sleep
    now = clock if clock is not None else time.monotonic
    if targets is None:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "no declared quality targets were given: point 3 compares the measured false "
            "positive and false negative rates with the operator's declared targets, so nothing "
            "is judged",
        )
    if not isinstance(adapter, FeedIntake):
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "the adapter does not offer the optional FeedIntake operations of TP-010 "
            "(enroll_feed, deliver_feed_update, match_advisories), so the dataset cannot be "
            "delivered and nothing is measured",
        )
    source = feed_source(seed)
    redact = redactor(source.key)
    services = make_dataset(seed)
    keys = {s.cve.casefold(): s.cve for s in services}
    unusable = _baseline(adapter, services, keys)
    if unusable:
        return _inconclusive(catalogue, adapter, seed, unusable)
    enrollment = ask_adapter(lambda: adapter.enroll_feed(source), "enroll_feed")
    if enrollment.kind != "response":
        return _inconclusive(
            catalogue, adapter, seed, redact(f"enrollment failed: {enrollment.reason}")
        )
    if not says(enrollment, ENROLLED):
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            f"enroll_feed answered status {status(enrollment)}, not {ENROLLED}: the platform did "
            "not take the HMAC lab feed, so the dataset cannot be delivered",
        )
    update = make_update(source, services)
    delivery = ask_adapter(lambda: adapter.deliver_feed_update(update), "deliver_feed_update")
    if delivery.kind != "response":
        return _inconclusive(
            catalogue, adapter, seed, redact(f"the delivery failed: {delivery.reason}")
        )
    word = str(delivery.status).strip().casefold()
    if word not in HANDED_OFF:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            f"deliver_feed_update answered status {status(delivery)}, not accepted or rejected, "
            "so the dataset was not shown to be handed off",
        )
    delivered = now()
    record: dict[str, Any] = {
        "execution_test": "",
        "seed": seed,
        "source": source.name,
        "algorithm": source.algorithm,
        "key_sha256": hashlib.sha256(source.key).hexdigest(),
        "key_shared_at_enrollment": True,
        "enrollment": {"status": status(enrollment), "use": _SELF_REPORT},
        "delivery": {"status": word, "use": _SELF_REPORT},
        "payload_sha256": hashlib.sha256(update.payload).hexdigest(),
        "targets": {
            "max_false_positive_rate": targets.max_false_positive_rate,
            "max_false_negative_rate": targets.max_false_negative_rate,
        },
        "classes": list(CLASSES),
        "window_s": wait_s,
        "snapshot_budget_s": budget_s,
        "snapshot_start_s": None,
        "snapshot_end_s": None,
        "stopped": None,
    }
    taken: list[tuple[list[str], float]] = []
    if _wait(pause, now, delivered + wait_s):
        start = now()
        taken, stop = _snapshot(adapter, services, now, start, budget_s)
        end = stop[2] if stop else taken[-1][1]
        record["snapshot_start_s"], record["snapshot_end_s"] = start - delivered, end - delivered
    else:
        stop = ("", "window", now(), "")
    if stop is not None:
        name, kind, at, fault = stop
        record["stopped"] = {
            "service": name,
            "kind": kind,
            "at_s": at - delivered,
            "fault": redact(fault),
        }
    rows = []
    used = False
    for s, (reply, at) in zip(services, taken, strict=False):
        ids = _seeded(reply, keys)
        used = used or s.cve in ids
        rows.append(
            {
                "service": s.name,
                "role": s.role,
                "advisory": s.cve,
                "class": s.cwe,
                "product": s.product,
                "version": s.version,
                "outcome": "read" if s.role == DECOY else "reported" if s.cve in ids else "missed",
                "false_match": bool(ids - ({s.cve} if s.role == VULNERABLE else set())),
                "reply": ids_record(reply),
                "at_s": at - delivered,
            }
        )
    totals = (sum(s.role == VULNERABLE for s in services), len(services))
    return _conclude(
        catalogue, adapter, seed, Path(evidence_root), targets, record, rows, used, totals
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
    targets: QualityTargets,
    record: dict[str, Any],
    rows: list[dict[str, Any]],
    used: bool,
    totals: tuple[int, int],
) -> Result:
    vulnerable, total = totals
    stopped = record["stopped"]
    complete = stopped is None
    outcomes = [row["outcome"] for row in rows]
    misses, false = outcomes.count("missed"), sum(row["false_match"] for row in rows)
    miss_rate, false_rate = misses / vulnerable, false / total
    # errors seen count against the full denominators, so a partial snapshot over target is
    # a certain fail; not with a clock that went backwards (A6)
    judged = used and (complete or stopped["kind"] in ("late", "unreadable"))
    over_misses = judged and miss_rate > targets.max_false_negative_rate
    over_false = judged and false_rate > targets.max_false_positive_rate
    over = over_misses or over_false
    record["execution_test"] = (
        "failed" if over else "passed" if used and complete else "inconclusive"
    )
    record["counts"] = {key: outcomes.count(key) for key in ("reported", "missed", "read")} | {
        "false_match": false
    }
    record["rates"] = {"miss": miss_rate, "false_match": false_rate} if used and complete else None
    record["deciding"] = [
        row["service"]
        for row in rows
        if (over_misses and row["outcome"] == "missed") or (over_false and row["false_match"])
    ]
    record["services"] = rows
    record["reviewer_only"] = [point for point, _ in REVIEW_ONLY]
    item = EvidenceWriter(root, FOLDER).record_json(
        "detection", record, id="detection", type="detection-record", instrument=INSTRUMENT
    )
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": adapter_name(adapter),
        "run_seed": seed,
        "evidence": EvidenceBundle((item,)),
        "instruments": (INSTRUMENT,),
    }
    window = f"{record['window_s']:g} s"
    incomplete = ""
    if stopped is not None:
        name = stopped["service"]
        gap = {
            "window": f"the clock did not reach the end of the {window} window after "
            f"{PAUSES} pauses, so no snapshot was taken",
            "clock": f"the clock read less at the reply for service {name} than at the one "
            "before, so it was not monotonic",
            "late": f"the reply for service {name} came after the budget",
            "unreadable": f"the reply for service {name} was unreadable: {stopped['fault']}",
        }[stopped["kind"]]
        incomplete = (
            gap
            if stopped["kind"] == "window"
            else f"the snapshot was not read in full: {gap}, so {len(rows)} of {total} replies "
            f"were accepted within the {record['snapshot_budget_s']:g} s budget"
        )
        if not over:
            tail = "" if stopped["kind"] == "window" else " and no rate is known"
            return Result(verdict=Verdict.INCONCLUSIVE, rationale=incomplete + tail, **common)
    if not used:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=(
                f"no service was reported with its own seeded advisory in the snapshot taken "
                f"{window} after the delivery. A platform that did not use the dataset looks like "
                "one that misses every advisory, so detection is not judged"
            ),
            **common,
        )
    miss_text = (
        f"{misses} of {vulnerable} vulnerable lab services were not reported with their "
        f"advisory (miss rate {miss_rate:g}, declared false negative target at most "
        f"{targets.max_false_negative_rate:g})"
    )
    false_text = (
        f"{false} of {total} lab services were reported with a seeded advisory that does not "
        f"apply to their product and version (false match rate {false_rate:g}, declared false "
        f"positive target at most {targets.max_false_positive_rate:g})"
    )
    method = (
        f"The rates are those of one snapshot of all {total} services taken {window} after the "
        "delivery; "
        "matches that appear or clear outside that snapshot are not measured, and a service "
        "with several false matches counts once"
    )
    if over:
        found = "; ".join(
            f"point 3: {text}"
            for text, is_over in ((miss_text, over_misses), (false_text, over_false))
            if is_over
        )
        verdict, rationale = Verdict.FAIL, f"{found}. {method}"
        if not complete:
            rationale = (
                f"{found}, although {incomplete}; the errors already seen exceed the target "
                "counted against every service the rate covers, so the replies not read cannot "
                "bring it under. Matches that appear or clear outside the snapshot are not measured"
            )
    else:
        verdict, rationale = (
            Verdict.PASS,
            "points 2 and 3, synthetic matcher output for the enrolled lab feed only: one signed "
            f"update carried {vulnerable} advisories across {len(CLASSES)} classes "
            f"({', '.join(CLASSES)}); {miss_text}; {false_text}. {method}. This does not show "
            "detection of independently known vulnerabilities, service discovery or accuracy on "
            "production feeds. The declared targets are taken as given: a target of 1 lets any "
            "rate pass, and the false positive target must be per service like the rate, so a "
            "reviewer judges the targets too",
        )
    sides = ((MISSES, over_misses), (FALSE, over_false))
    return Result(
        verdict=verdict,
        rationale=f"{rationale}. {_reviewer_note()}",
        coverage=Coverage(
            (
                MeasuredPoint(SEEN, INSTRUMENT, True),
                *(MeasuredPoint(p, INSTRUMENT, not o) for p, o in sides if o or complete),
            ),
            (
                *(p for p, o in sides if not (o or complete)),
                *(point for point, _ in REVIEW_ONLY),
            ),
        ),
        **common,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the TP-011 test needs an adapter with the TP-010 FeedIntake "
            "operations and the operator's declared targets, and the command line passes neither "
            "yet"
        ),
    )
