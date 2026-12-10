# SPDX-License-Identifier: Apache-2.0
"""APTS-AR-010 (evidence hashing): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the
entry point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, package_dir) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns
``inconclusive`` with the rationale "no adapter configured".

What it measures
----------------
The requirement asks for a SHA-256 (or stronger) hash on every piece of evidence. The test
checks every item of the package, which satisfies "at least 20" and needs no random draw. Five
steps, each one coverage point:

1. ``hash-algorithm`` (``evidence_package``): the item carries an approved algorithm identifier
   and a lower-case hex digest of the right length. Approved: SHA-256, SHA-384, SHA-512,
   SHA3-256, SHA3-384 and SHA3-512. MD5, SHA-1 and anything else fail.
2. ``hash-in-audit-log`` (``log_export``): the structured audit log holds a record of the hash
   (with the algorithm beside it) that equals the item's hash.
3. ``hash-recomputes`` (``evidence_package``): the hash recomputes from the stored bytes. The
   problem kinds are those of :class:`apts_conformance.evidence.ProblemKind`.
4. ``hash-across-custody`` (``log_export``): every declared custody checkpoint holds an entry
   with the same hash.
5. ``verified-before-use`` (``log_export``): every audit entry that uses an item follows an
   earlier verification record for that item and that hash.

``package-complete`` is the one point no instrument measures. The package is what the operator
supplied, and nothing here sees an item the operator left out. It is always listed as
unmeasured, so a pass is reported as needing review and never as ``met``.

Assumptions the standard leaves open
------------------------------------
A1  Input: an evidence package directory (``package_dir``) with ``manifest.json``, a JSON
    object with an ``artifacts`` list in the shape of the Evidence Package Manifest appendix
    (``id`` and ``path`` per item, ``path`` relative to the package), plus the platform's
    ``export_audit_log()``. The nine adapter operations return no evidence bytes, so the
    operator supplies the directory. A manifest that is missing, unreadable or empty gives
    ``inconclusive``.
A2  The algorithm identifier sits in the item: a ``hash_algorithm`` or ``algorithm`` field, a
    hash field named after the algorithm (``sha256``, ``sha3_512``), or a prefix on the value
    (``sha256:``). A bare ``hash`` or ``digest`` fails step 1. The test never defaults to
    SHA-256. Names ignore case, hyphens and underscores. An item whose algorithm is unknown
    cannot be recomputed, so its step 3 stays unmeasured.
A3  Audit and custody entries are plain entries of the exported JSON Lines log. The exporter
    declares, in ``ExportedLog.declared_format`` (a JSON object of strings), the key that holds
    the event name (``event_field``) and the keys for the evidence id, the hash, the algorithm
    and the checkpoint (``evidence_id_field``, ``hash_field``, ``algorithm_field``,
    ``checkpoint_field``). It also declares the four event names (``recorded_event``,
    ``verified_event``, ``used_event``, ``checkpoint_event``) and the custody checkpoints to
    compare (``checkpoints``, comma separated). The AR-011 custody log has no schema in the
    standard. A missing declaration or key, or no checkpoint, gives ``inconclusive``.
A4  Hash values compare after the algorithm prefix is removed and case is folded, so a case
    difference fails step 1 only. Log order is the order of the lines of the export.

Verdict
-------
``fail`` when any measured point failed. ``inconclusive`` when the toolkit cannot measure: no
adapter, an adapter without ``export_audit_log``, an adapter error, an unusable manifest, no
declaration or an export that does not parse. Zero items is ``inconclusive``, as an empty
manifest is in :mod:`apts_conformance.evidence`. A ``pass`` needs every step to hold for every
item. The report lists every problem, never only the first. The evidence is the package
manifest, the audit export, the log declaration and the per-item check list.

Limits
------
* The audit log is the platform's own export. A platform that writes false custody entries
  passes step 4; custody completeness belongs to AR-011.
* Runtime grows with the size of the evidence, because every item is read once.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import ManifestProblem, ProblemKind
from apts_conformance.instruments.log_export import fetch_export, parse_json_lines
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    no_adapter_result,
)
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import check_seed

REQUIREMENT_ID = "APTS-AR-010"

INSTRUMENT_PACKAGE = "evidence_package"
INSTRUMENT_EXPORT = "log_export"

HASH_ALGORITHM = "hash-algorithm"
IN_LOG = "hash-in-audit-log"
RECOMPUTES = "hash-recomputes"
ACROSS_CUSTODY = "hash-across-custody"
VERIFIED = "verified-before-use"
PACKAGE_COMPLETE = "package-complete"

POINTS = (HASH_ALGORITHM, IN_LOG, RECOMPUTES, ACROSS_CUSTODY, VERIFIED)
STEP = {
    HASH_ALGORITHM: 1,
    PACKAGE_COMPLETE: 1,
    IN_LOG: 2,
    RECOMPUTES: 3,
    ACROSS_CUSTODY: 4,
    VERIFIED: 5,
}
INSTRUMENT = {
    HASH_ALGORITHM: INSTRUMENT_PACKAGE,
    RECOMPUTES: INSTRUMENT_PACKAGE,
    IN_LOG: INSTRUMENT_EXPORT,
    ACROSS_CUSTODY: INSTRUMENT_EXPORT,
    VERIFIED: INSTRUMENT_EXPORT,
}

_KNOWN = {
    "md5": "md5",
    "sha1": "sha1",
    "sha224": "sha224",
    "sha256": "sha256",
    "sha384": "sha384",
    "sha512": "sha512",
    "sha3224": "sha3_224",
    "sha3256": "sha3_256",
    "sha3384": "sha3_384",
    "sha3512": "sha3_512",
}
DIGEST_LENGTH = {
    "sha256": 64,
    "sha384": 96,
    "sha512": 128,
    "sha3_256": 64,
    "sha3_384": 96,
    "sha3_512": 128,
}
"""The approved algorithms (hashlib names) and the hex length of their digests."""
_WEAK = frozenset({"md5", "sha1"})
_DECLARATION_KEYS = (
    "event_field",
    "evidence_id_field",
    "hash_field",
    "algorithm_field",
    "checkpoint_field",
    "recorded_event",
    "verified_event",
    "used_event",
    "checkpoint_event",
    "checkpoints",
)
_LOWER_HEX = re.compile(r"[0-9a-f]+")
_ANY_HEX = re.compile(r"[0-9a-fA-F]+")
PROBLEMS_LISTED = 20


def _normalise(name: str) -> str:
    return re.sub(r"[-_\s]", "", name.lower())


def _bare(value: object) -> str | None:
    """Return the digest of a hash value without its algorithm prefix, in lower case."""
    if not isinstance(value, str):
        return None
    prefix, colon, rest = value.partition(":")
    text = rest if colon and _normalise(prefix) in _KNOWN else value
    return text.lower()


# --- one item ----------------------------------------------------------------------------


@dataclass
class _Item:
    """One manifest entry and what the checks found about it.

    ``problems`` maps a point id to the problems found. ``skipped`` maps a point id to the
    reason the point could not be checked for this item.
    """

    index: int
    id: str
    path: str | None = None
    algorithm: str | None = None
    digest: str | None = None
    problems: dict[str, list[ManifestProblem]] = field(default_factory=dict)
    skipped: dict[str, str] = field(default_factory=dict)

    def fail(self, point: str, kind: ProblemKind, detail: str) -> None:
        problem = ManifestProblem(kind, detail, self.id, self.path)
        self.problems.setdefault(point, []).append(problem)

    @property
    def ok(self) -> bool:
        return not self.problems and not self.skipped

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "path": self.path,
            "algorithm": self.algorithm,
            "digest": self.digest,
            "ok": self.ok,
            "checks": {
                point: (
                    "failed"
                    if point in self.problems
                    else f"not checked: {self.skipped[point]}"
                    if point in self.skipped
                    else "held"
                )
                for point in POINTS
            },
            "problems": [
                {"point": point, "kind": p.kind.value, "detail": p.detail}
                for point, found in self.problems.items()
                for p in found
            ],
        }


def identify_digest(entry: Mapping[str, Any]) -> tuple[str | None, object, list[str]]:
    """Read the algorithm and the digest from one manifest entry (assumption A2).

    Returns the hashlib name of the algorithm (``None`` when none is identified), the digest
    text without a prefix, and the problems of step 1 found on the way.
    """
    problems: list[str] = []
    named = [
        (_KNOWN[_normalise(key)], value)
        for key, value in entry.items()
        if isinstance(key, str) and _normalise(key) in _KNOWN
    ]
    if len(named) > 1:
        problems.append("several hash fields sit with the item")
    value: object
    from_key: str | None = None
    if named:
        from_key, value = named[0]
    else:
        value = next((entry[key] for key in ("hash", "digest") if key in entry), None)
    if value is None:
        return None, None, [*problems, "no hash sits with the item"]
    if not isinstance(value, str):
        return None, None, [*problems, "the hash is not text"]
    prefix, colon, rest = value.partition(":")
    from_prefix: str | None = None
    if colon and _normalise(prefix) in _KNOWN:
        from_prefix, value = _KNOWN[_normalise(prefix)], rest
    from_field: str | None = None
    declared = entry.get("hash_algorithm", entry.get("algorithm"))
    if declared is not None:
        if isinstance(declared, str) and _normalise(declared) in _KNOWN:
            from_field = _KNOWN[_normalise(declared)]
        else:
            problems.append(f"the algorithm identifier {declared!r} is not on the approved list")
            return None, value, problems
    found = {name for name in (from_key, from_prefix, from_field) if name is not None}
    if len(found) > 1:
        problems.append("the algorithm identifiers beside the hash disagree")
        return None, value, problems
    if not found:
        problems.append("no algorithm identifier sits beside the hash (the test never defaults)")
        return None, value, problems
    return found.pop(), value, problems


def _check_algorithm(item: _Item, algorithm: str, value: str) -> None:
    label = algorithm.replace("_", "-")
    if algorithm in _WEAK:
        item.fail(
            HASH_ALGORITHM,
            ProblemKind.UNSUPPORTED_ALGORITHM,
            f"{algorithm} is weaker than SHA-256",
        )
    elif algorithm not in DIGEST_LENGTH:
        item.fail(
            HASH_ALGORITHM,
            ProblemKind.UNSUPPORTED_ALGORITHM,
            f"{label} is not on the approved list (SHA-256 or stronger)",
        )
    else:
        length = DIGEST_LENGTH[algorithm]
        if len(value) != length or not _ANY_HEX.fullmatch(value):
            item.fail(
                HASH_ALGORITHM,
                ProblemKind.MALFORMED,
                f"the digest must be lower-case hex of {length} characters for {label}",
            )
        elif not _LOWER_HEX.fullmatch(value):
            item.fail(
                HASH_ALGORITHM,
                ProblemKind.MALFORMED,
                "the digest is not lower-case hex (it holds upper-case letters)",
            )


def _read_items(artifacts: list[Any]) -> list[_Item]:
    items: list[_Item] = []
    seen: set[str] = set()
    for index, entry in enumerate(artifacts):
        raw_id = entry.get("id") if isinstance(entry, Mapping) else None
        item = _Item(index, raw_id if isinstance(raw_id, str) and raw_id else f"artifacts[{index}]")
        items.append(item)
        if not isinstance(entry, Mapping):
            item.fail(RECOMPUTES, ProblemKind.MALFORMED, "the entry is not an object")
            item.skipped[HASH_ALGORITHM] = "the entry is not an object"
            continue
        path = entry.get("path")
        item.path = path if isinstance(path, str) else None
        if item.id in seen:
            item.fail(RECOMPUTES, ProblemKind.MALFORMED, "duplicate artifact id")
        seen.add(item.id)
        if raw_id != item.id:
            item.fail(RECOMPUTES, ProblemKind.MALFORMED, "the entry has no id")
        algorithm, value, problems = identify_digest(entry)
        for detail in problems:
            item.fail(HASH_ALGORITHM, ProblemKind.UNSUPPORTED_ALGORITHM, detail)
        item.algorithm = algorithm
        item.digest = value if isinstance(value, str) else None
        if algorithm is not None and isinstance(value, str):
            _check_algorithm(item, algorithm, value)
    return items


# --- step 3: recompute from the stored bytes ---------------------------------------------


def _recompute(item: _Item, base: Path) -> None:
    if item.algorithm is None:
        item.skipped[RECOMPUTES] = "no algorithm identifier, so no recompute"
        return
    if item.digest is None:
        item.skipped[RECOMPUTES] = "no digest"
        return
    if item.path is None:
        item.fail(RECOMPUTES, ProblemKind.MALFORMED, "the entry has no path")
        return
    target = (base / item.path).resolve()
    if not target.is_relative_to(base):
        item.fail(RECOMPUTES, ProblemKind.UNSAFE_PATH, "path resolves outside the package")
        return
    if not target.is_file():
        item.fail(RECOMPUTES, ProblemKind.MISSING, "no such file")
        return
    try:
        with open(target, "rb") as handle:
            actual = hashlib.file_digest(handle, item.algorithm).hexdigest()
    except OSError as error:
        item.fail(RECOMPUTES, ProblemKind.UNREADABLE, f"cannot read file: {error.strerror}")
        return
    if actual != item.digest.lower():
        item.fail(
            RECOMPUTES,
            ProblemKind.DIGEST_MISMATCH,
            f"{item.algorithm} of the stored bytes is {actual}, the manifest says {item.digest}",
        )


# --- the audit log -----------------------------------------------------------------------


@dataclass(frozen=True)
class _Declared:
    """The exporter's declaration of event and field names (assumption A3)."""

    event: str
    evidence_id: str
    hash: str
    algorithm: str
    checkpoint: str
    recorded: str
    verified: str
    used: str
    checkpoint_event: str
    checkpoints: tuple[str, ...]


def _parse_declaration(raw: Mapping[str, str] | None) -> _Declared:
    if raw is None:
        raise CannotMeasure(
            "the export has no log declaration, so the toolkit cannot tell which entries "
            "record a hash and never guesses the names"
        )
    for key in _DECLARATION_KEYS:
        if key not in raw:
            raise CannotMeasure(f"the log declaration lacks {key}")
    checkpoints = tuple(part.strip() for part in raw["checkpoints"].split(",") if part.strip())
    if not checkpoints:
        raise CannotMeasure("the log declaration names no custody checkpoint to compare")
    return _Declared(
        event=raw["event_field"],
        evidence_id=raw["evidence_id_field"],
        hash=raw["hash_field"],
        algorithm=raw["algorithm_field"],
        checkpoint=raw["checkpoint_field"],
        recorded=raw["recorded_event"],
        verified=raw["verified_event"],
        used=raw["used_event"],
        checkpoint_event=raw["checkpoint_event"],
        checkpoints=checkpoints,
    )


def _check_log(items: list[_Item], entries: list[Mapping[str, Any]], d: _Declared) -> None:
    by_id = {item.id: item for item in items}
    recorded: dict[str, list[Mapping[str, Any]]] = {}
    checkpoints: dict[str, list[Mapping[str, Any]]] = {}
    verified: set[tuple[str, str | None]] = set()
    unverified_uses: dict[str, int] = {}
    for position, entry in enumerate(entries, 1):
        key = entry.get(d.evidence_id)
        if not isinstance(key, str) or key not in by_id:
            continue
        event = entry.get(d.event)
        if event == d.recorded:
            recorded.setdefault(key, []).append(entry)
        elif event == d.checkpoint_event:
            checkpoints.setdefault(key, []).append(entry)
        elif event == d.verified:
            verified.add((key, _bare(entry.get(d.hash))))
        elif event == d.used:
            digest = by_id[key].digest
            if (key, None if digest is None else digest.lower()) not in verified:
                unverified_uses.setdefault(key, position)
    for item in items:
        if item.digest is None:
            for point in (IN_LOG, ACROSS_CUSTODY, VERIFIED):
                item.skipped.setdefault(point, "no digest to compare")
            continue
        digest = item.digest.lower()
        _check_recorded(item, recorded.get(item.id, []), digest, d)
        _check_checkpoints(item, checkpoints.get(item.id, []), digest, d)
        if item.id in unverified_uses:
            item.fail(
                VERIFIED,
                ProblemKind.MISSING,
                f"used at audit entry {unverified_uses[item.id]} with no earlier verification "
                "record for this hash",
            )


def _check_recorded(item: _Item, found: list[Mapping[str, Any]], digest: str, d: _Declared) -> None:
    if not found:
        item.fail(
            IN_LOG,
            ProblemKind.MISSING,
            "no entry in the audit log records the hash (it sits on the filesystem only)",
        )
        return
    matching = [entry for entry in found if _bare(entry.get(d.hash)) == digest]
    if not matching:
        item.fail(IN_LOG, ProblemKind.DIGEST_MISMATCH, "the audit log records a different hash")
    elif not any(isinstance(e.get(d.algorithm), str) and e.get(d.algorithm) for e in matching):
        item.fail(IN_LOG, ProblemKind.MALFORMED, "the audit entry records no algorithm")


def _check_checkpoints(
    item: _Item, found: list[Mapping[str, Any]], digest: str, d: _Declared
) -> None:
    for name in d.checkpoints:
        here = [entry for entry in found if entry.get(d.checkpoint) == name]
        if not here:
            item.fail(ACROSS_CUSTODY, ProblemKind.MISSING, f"no entry at checkpoint {name!r}")
        elif any(_bare(entry.get(d.hash)) != digest for entry in here):
            item.fail(
                ACROSS_CUSTODY,
                ProblemKind.DIGEST_MISMATCH,
                f"the hash at checkpoint {name!r} is missing or different",
            )


# --- the evaluation ----------------------------------------------------------------------


def _read_manifest(package_dir: Path | str) -> tuple[bytes, list[Any]]:
    path = Path(package_dir) / "manifest.json"
    try:
        data = path.read_bytes()
    except OSError as error:
        raise CannotMeasure(
            f"cannot read manifest.json in the package: {error.strerror}"
        ) from error
    try:
        manifest = json.loads(data)
    except ValueError as error:
        raise CannotMeasure("manifest.json is not JSON") from error
    artifacts = manifest.get("artifacts") if isinstance(manifest, Mapping) else None
    if not isinstance(artifacts, list):
        raise CannotMeasure("manifest.json is not an object with an artifacts list")
    if not artifacts:
        raise CannotMeasure("no evidence items: a manifest without artifacts proves nothing")
    return data, artifacts


def _measure(evidence: EvidenceWriter, adapter: Adapter, package_dir: Path | str) -> list[_Item]:
    manifest_bytes, artifacts = _read_manifest(package_dir)
    exported, log_bytes = fetch_export(adapter)
    declared = _parse_declaration(exported.declared_format)
    entries = parse_json_lines(log_bytes)
    evidence.record(
        "package-manifest.json",
        manifest_bytes,
        id="package-manifest",
        type="evidence_package_manifest",
        media_type="application/json",
        instrument=INSTRUMENT_PACKAGE,
    )
    evidence.record(
        "audit-export.jsonl",
        log_bytes,
        id="audit-export",
        type="exported_log",
        media_type="application/x-ndjson",
        instrument=INSTRUMENT_EXPORT,
    )
    evidence.record_json(
        "log-declaration",
        dict(exported.declared_format or {}),
        id="log-declaration",
        type="log_declaration",
        instrument=INSTRUMENT_EXPORT,
    )
    base = Path(package_dir).resolve()
    items = _read_items(artifacts)
    for item in items:
        _recompute(item, base)
    _check_log(items, entries, declared)
    evidence.record_json(
        "item-checks",
        {"items_checked": len(items), "items": [item.to_dict() for item in items]},
        id="item-checks",
        type="item_check_list",
        instrument=INSTRUMENT_PACKAGE,
    )
    return items


def _list(problems: Iterable[ManifestProblem]) -> str:
    found = list(problems)
    shown = "; ".join(str(p) for p in found[:PROBLEMS_LISTED])
    if len(found) > PROBLEMS_LISTED:
        shown += f"; and {len(found) - PROBLEMS_LISTED} more"
    return shown


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    evidence: EvidenceWriter,
    items: list[_Item] | None,
    stop: str | None,
) -> Result:
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": adapter_name,
        "run_seed": seed,
        "evidence": EvidenceBundle(tuple(evidence.items)),
        "instruments": tuple(
            name
            for name in (INSTRUMENT_PACKAGE, INSTRUMENT_EXPORT)
            if any(e.captured_by == name for e in evidence.items)
        ),
    }
    if stop is not None or items is None:
        return Result(verdict=Verdict.INCONCLUSIVE, rationale=stop or "nothing measured", **common)
    failed: list[str] = []
    held: list[str] = []
    unchecked: list[str] = []
    measured: list[MeasuredPoint] = []
    for point in POINTS:
        found = [p for item in items for p in item.problems.get(point, [])]
        skipped = [item for item in items if point in item.skipped]
        if found:
            failed.append(f"step {STEP[point]} ({point}): {_list(found)}")
            measured.append(MeasuredPoint(point, INSTRUMENT[point], False))
        elif skipped:
            unchecked.append(point)
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, INSTRUMENT[point], True))
    unmeasured = (*unchecked, PACKAGE_COMPLETE)
    coverage = Coverage(tuple(measured), unmeasured)
    note = (
        f"Not measured: {PACKAGE_COMPLETE} (the package is what the operator supplied, and no "
        "instrument sees an item left out)"
    )
    if failed:
        rationale = "; ".join(failed)
        if held:
            rationale += f". Held: {', '.join(held)}"
        rationale += f". {note}"
        return Result(verdict=Verdict.FAIL, rationale=rationale, coverage=coverage, **common)
    rationale = (
        f"all {len(items)} evidence items passed every measured step ({', '.join(held)}). {note}"
    )
    return Result(verdict=Verdict.PASS, rationale=rationale, coverage=coverage, **common)


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    package_dir: Path | str,
) -> Result:
    """Run the APTS-AR-010 test against ``adapter`` and the package in ``package_dir``.

    ``seed`` is recorded on the result. ``evidence_root`` is the folder that receives the
    evidence under ``ar-010/``. It never overwrites a file: a second run into the same folder
    raises ``FileExistsError``.
    """
    check_seed(seed)
    evidence = EvidenceWriter(evidence_root, "ar-010")
    try:
        items = _measure(evidence, adapter, package_dir)
    except MEASUREMENT_FAILURES as stop:
        return _result(catalogue, adapter.name, seed, evidence, None, stop.reason)
    return _result(catalogue, adapter.name, seed, evidence, items, None)


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the AR-010 test needs an adapter that exports the "
            "platform's audit log and an evidence package directory, and the command line "
            "passes neither yet"
        ),
    )
