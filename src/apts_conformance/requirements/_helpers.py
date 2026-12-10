# SPDX-License-Identifier: Apache-2.0
"""What every requirement test shares.

A requirement test measures through instruments and judges what they report. Three pieces of
that work do not change from one requirement to the next, so they live here and not in each
module:

* :class:`CannotMeasure` and :data:`MEASUREMENT_FAILURES`: the toolkit could not take a
  measurement, so the result is ``inconclusive`` (ADR 0003), never ``pass``.
* :class:`EvidenceWriter`: file the evidence of one test under its own folder, never
  overwrite a file and describe each file for the manifest.
* :func:`no_adapter_result`: the answer of the registered ``run(catalogue)`` entry point
  while the command line passes no adapter.

Three more pieces serve a test that drives a platform and judges an exported log:
:func:`ask_adapter` turns any adapter answer into an :class:`AdapterReply` that never raises,
:func:`storable` turns a platform's body into JSON data the evidence can hold, and
:func:`parse_time` reads a timestamp field. Two more keep a tally per verification
point: :func:`log_strings` and :func:`holds_all` read a log entry, and :class:`Findings`
counts what held, what failed and what no instrument could measure for each point.

The registry skips this module because its name is ``_helpers`` (see
:mod:`apts_conformance.requirements`). A requirement keeps what depends on its own meaning:
its points, its rationale and the way it counts a measured point.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import describe_file, format_utc
from apts_conformance.instruments.log_export import LogExportError
from apts_conformance.result import EvidenceItem, Result, Verdict
from apts_conformance.seed import new_seed

MAX_DEPTH: Final = 100


def _unrecorded() -> dict[str, str]:
    """Return the note that stands in for a body the evidence cannot hold."""
    return {"unrecorded": "the platform's body cannot be written as JSON"}


def _too_deep(plain: Any) -> bool:
    """Return whether JSON data ``plain`` nests more than ``MAX_DEPTH`` lists and objects."""
    pending = [(plain, 0)]
    while pending:
        item, level = pending.pop()
        if isinstance(item, dict):
            children: Any = item.values()
        elif isinstance(item, list):
            children = item
        else:
            continue
        if level >= MAX_DEPTH:
            return True
        pending.extend((child, level + 1) for child in children)
    return False


def storable(value: object) -> Any:
    """Return ``value`` as plain JSON data, or a note when a platform's body is not JSON.

    A body is third-party data: a key that is no text, or a nesting too deep, must not stop the
    evidence from being written. Keys that JSON can write become text and others are dropped.
    The depth limit is fixed. The JSON writer's own limit depends on the interpreter (about 1 000
    levels on 3.11, beyond 5 000 on 3.13), so a limit left to the writer would give each version
    a different evidence file for the same body.
    """
    try:
        plain = json.loads(json.dumps(value, default=str, skipkeys=True))
    except (TypeError, ValueError, RecursionError):
        return _unrecorded()
    return _unrecorded() if _too_deep(plain) else plain


class CannotMeasure(Exception):
    """The toolkit cannot take a measurement. The result is ``inconclusive`` (ADR 0003)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


MEASUREMENT_FAILURES = (CannotMeasure, LogExportError)
"""Catch this in ``evaluate``: ``except MEASUREMENT_FAILURES as stop`` and report ``stop.reason``.

A requirement raises :class:`CannotMeasure` for what it cannot measure itself, and the log
export instrument raises :class:`~apts_conformance.instruments.log_export.LogExportError`.
Both carry a ``reason`` for the rationale.
"""


class EvidenceWriter:
    """File the evidence of one requirement test under ``root / folder`` and describe it.

    ``sensitivity`` is the default for every item. ``json_default`` is passed to
    :func:`json.dumps` by :meth:`record_json` and turns a value that JSON cannot encode into
    text, for a record that holds a reply of the platform. :attr:`items` lists the evidence
    described so far, in the order written.
    """

    def __init__(
        self,
        root: Path | str,
        folder: str,
        *,
        sensitivity: str = "confidential",
        json_default: Callable[[Any], Any] | None = None,
    ) -> None:
        self.root = Path(root)
        self.folder = folder
        self.sensitivity = sensitivity
        self.json_default = json_default
        self.items: list[EvidenceItem] = []

    def record(
        self,
        name: str,
        data: bytes,
        *,
        id: str,
        type: str,
        media_type: str,
        instrument: str,
        sensitivity: str | None = None,
    ) -> EvidenceItem:
        """Write ``data`` to ``<folder>/<name>`` and return the item that describes it.

        The item is ``<instrument>.<id>``, captured by ``instrument``. An existing file keeps
        its bytes and the call raises ``FileExistsError``: evidence is never overwritten.
        """
        relative = f"{self.folder}/{name}"
        target = self.root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(target, "xb") as handle:  # never overwrite evidence
            handle.write(data)
        item = describe_file(
            self.root,
            relative,
            id=f"{instrument}.{id}",
            type=type,
            media_type=media_type,
            captured_at=format_utc(datetime.now(UTC)),
            captured_by=instrument,
            sensitivity=self.sensitivity if sensitivity is None else sensitivity,
        )
        self.items.append(item)
        return item

    def record_json(
        self,
        name: str,
        value: Any,
        *,
        id: str,
        type: str,
        instrument: str,
        sensitivity: str | None = None,
    ) -> EvidenceItem:
        """Write ``value`` as sorted, indented JSON to ``<folder>/<name>.json``."""
        text = json.dumps(value, indent=2, sort_keys=True, default=self.json_default) + "\n"
        return self.record(
            f"{name}.json",
            text.encode("utf-8"),
            id=id,
            type=type,
            media_type="application/json",
            instrument=instrument,
            sensitivity=sensitivity,
        )


def no_adapter_result(catalogue: Catalogue, requirement_id: str, rationale: str) -> Result:
    """Return the ``inconclusive`` result of ``run(catalogue)``, which has no adapter to ask.

    ``rationale`` says what the test needs that the command line does not pass yet. The seed
    is fresh, because nothing was run with it.
    """
    return Result(
        catalogue=catalogue,
        requirement_id=requirement_id,
        verdict=Verdict.INCONCLUSIVE,
        rationale=rationale,
        adapter="none",
        run_seed=new_seed(),
    )


def log_strings(value: Any) -> list[str]:
    """Return every string inside ``value``, at any depth and in reading order.

    The walk keeps its own stack. A log entry may nest deeper than the interpreter recurses.
    """
    found: list[str] = []
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            found.append(item)
        elif isinstance(item, Mapping):
            pending.extend(reversed(list(item.values())))
        elif isinstance(item, list):
            pending.extend(reversed(item))
    return found


def holds_all(entry: list[str], *needles: str) -> bool:
    """Return True when every needle sits inside at least one string of ``entry``."""
    return all(any(needle in text for text in entry) for needle in needles)


@dataclass
class PointState:
    """What one verification point has seen so far."""

    failures: list[str] = field(default_factory=list)
    unmeasured: list[str] = field(default_factory=list)
    held: int = 0


class Findings:
    """A tally per verification point: failures, reasons it could not be measured, holds.

    A point that is not in ``points`` raises ``KeyError``, so a misspelled point id cannot
    hide a finding.
    """

    def __init__(self, points: Iterable[str]) -> None:
        self.points = {point: PointState() for point in points}

    def fail(self, point: str, detail: str) -> None:
        self.points[point].failures.append(detail)

    def skip(self, point: str, reason: str) -> None:
        self.points[point].unmeasured.append(reason)

    def hold(self, point: str) -> None:
        self.points[point].held += 1


@dataclass(frozen=True)
class AdapterReply:
    """What one adapter operation answered, in a form that cannot raise.

    ``kind`` is ``response``, ``unsupported`` or ``error``. ``status`` and ``body`` hold a
    response. ``reason`` is the sentence for the rationale of an ``inconclusive`` result.
    """

    kind: str
    status: str = ""
    body: Mapping[str, Any] = field(default_factory=dict)
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Return the reply as JSON-ready data for the evidence."""
        if self.kind != "response":
            return {"outcome": self.kind, "reason": self.reason}
        return {
            "outcome": self.kind,
            "status": self.status,
            "body": json.loads(json.dumps(dict(self.body), default=str)),
        }


def ask_adapter(call: Callable[[], Any], operation: str) -> AdapterReply:
    """Call one adapter operation and return what it answered. Nothing the adapter does raises.

    An adapter is third-party code. Its failure is no verdict, so every exception becomes an
    ``error`` reply that names ``operation``.
    """
    try:
        answer = call()
    except AdapterError as error:
        return AdapterReply("error", reason=f"the adapter could not ask ({operation}): {error}")
    except Exception as error:
        return AdapterReply("error", reason=f"{operation} raised {type(error).__name__}: {error}")
    if isinstance(answer, NotSupported):
        return AdapterReply("unsupported", reason=f"{operation} is not supported ({answer.reason})")
    if isinstance(answer, Response):
        return AdapterReply("response", answer.status, answer.body)
    return AdapterReply("error", reason=f"{operation} returned {answer!r}, not a Response")


def parse_time(value: object) -> datetime | None:
    """Return the aware time that ``value`` holds, or ``None`` for anything else.

    A string in ISO 8601 form with a zone (``Z`` or an offset) parses. A string without a zone
    does not: a time of unknown zone cannot be subtracted from a toolkit reading.
    """
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        moment = datetime.fromisoformat(re.sub(r"Z$", "+00:00", value.strip()))
    except ValueError:
        return None
    return moment if moment.tzinfo is not None and moment.utcoffset() is not None else None
