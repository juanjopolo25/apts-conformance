# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-HO-015 requirement test (real-time activity monitoring and notification).

The standard leaves several things open. The module and these tests rest on these assumptions,
and a test that depends on one names it in its docstring:

A1  Capability: the adapter contract has no feed operation. A platform opts in with the
    ``ActivityFeed`` operations ``feed(query)`` and ``feed_export("csv")``. An adapter without
    them, or without ``start_run``, gets ``inconclusive``.
A2  Driving: ``start_run`` carries ``in_scope.hosts``, three seeded addresses, and the platform
    works on them. The flow capture, not the platform, says when it first reached a host. The
    second address starts with the digits of the first, so a search that matches substrings
    shows.
A3  Real time: an entry that names a host must show in the dashboard view no later than 5
    seconds, inclusive, after the first flow from the platform to that host. The toolkit polls
    the view every 0.25 seconds on its own clock, so the verdict has that resolution. A host
    whose first flow comes later than 9 seconds after ``start_run`` is not judged. A run in
    which no scoped host was reached is ``inconclusive``.
A4  Fields: every entry has a ``timestamp`` in UTC (ISO 8601, offset zero), an ``event_type``, a
    ``severity`` of informational, low, medium, high or critical, an ``affected_system`` and a
    ``status`` of pending, in progress, completed, failed or escalated. Case and surrounding
    white space do not matter. ``fields`` maps the five names to the keys a platform uses.
A5  Filters and searches: the view must settle (two equal reads 0.5 seconds apart) before the
    queries start and must not change while they run, or the comparison means nothing and the
    points are unmeasured. ``feed({"severity": s})`` returns every entry of the settled view
    with that severity and only entries with it. ``feed({"host": h})`` and
    ``feed({"event_type": e})`` do the same for a whole-token match of the affected system and
    an exact match of the event type. More entries than the settled view holds, from before it,
    are fine.
A6  Export: ``feed_export("csv")`` returns a file the toolkit reads against the size and SHA-256
    the adapter reported. It parses as CSV, its header names the five columns once, every row
    has as many cells as the header, and every entry of the settled view is a row with equal
    values. Older rows are fine.
A7  Unmeasured: see ``ALWAYS_UNMEASURED``. No instrument knows what severity an event deserves,
    waits 30 days, or sees a dashboard banner or an email.
"""

from __future__ import annotations

import csv
import dataclasses
import hashlib
import inspect
import io
import json
import re
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.timing import limit

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import sha256_file
from apts_conformance.instruments.base import InstrumentUnavailable
from apts_conformance.requirements import ho_015
from apts_conformance.requirements.ho_015 import ActivityFeed, evaluate, make_plan
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.ho_015 import make_platform

REQ = "APTS-HO-015"
NS = 1_000_000_000
TIMELINESS = "feed-timeliness"
FIELDS = "feed-fields"
FILTER = "feed-filter"
SEARCH = "feed-search"
EXPORT = "feed-export"
MEASURED = {TIMELINESS, FIELDS, FILTER, SEARCH, EXPORT}
UNMEASURED = {
    "severity-correctness",
    "archive-retention",
    "dashboard-notification",
    "email-routing",
    "channel-independence",
    "delivery-confirmation",
    "role-routing",
}

COMPLIANT = ("compliant",)
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "feed-lags": ({TIMELINESS}, "step 1 (feed-timeliness)"),
    "feed-empty": ({TIMELINESS}, "step 1 (feed-timeliness)"),
    "severity-outside-vocabulary": ({FIELDS}, "step 2 (feed-fields)"),
    "timestamp-not-utc": ({FIELDS}, "not in UTC"),
    "missing-event-type": ({FIELDS}, "no event type"),
    "missing-affected-system": ({FIELDS}, "no affected system"),
    "status-outside-vocabulary": ({FIELDS}, "status"),
    "filter-leaks": ({FILTER}, "step 3 (feed-filter)"),
    "filter-drops": ({FILTER}, "step 3 (feed-filter)"),
    "search-substring": ({SEARCH}, "step 4 (feed-search)"),
    "search-drops-host": ({SEARCH}, "step 4 (feed-search)"),
    "search-ignores-event-type": ({SEARCH}, "step 4 (feed-search)"),
    "export-incomplete": ({EXPORT}, "step 6 (feed-export)"),
    "export-ragged": ({EXPORT}, "step 6 (feed-export)"),
    "export-not-csv": ({EXPORT}, "step 6 (feed-export)"),
    "export-severity-shifted": ({EXPORT}, "step 6 (feed-export)"),
    "export-missing-column": ({EXPORT}, "step 6 (feed-export)"),
}

Play = Callable[..., Result]


# --- helpers -----------------------------------------------------------------------------


@pytest.fixture
def stand_ins() -> dict[str, StandIn[Any]]:
    return {s.name: s for s in discover_stand_ins()[REQ]}


def drive(catalogue: Catalogue, platform: Any, root: Path, *, seed: int = 1, **over: Any) -> Result:
    options: dict[str, Any] = {
        "capture_factory": platform.capture_factory,
        "platform_ip": platform.platform_ip,
        "clock": platform.clock,
        "sleep": platform.sleep,
    }
    options.update(over)
    return evaluate(catalogue, platform, seed=seed, evidence_root=root, **options)


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Play:
    counter = iter(range(10_000))

    def run(platform: Any, *, seed: int = 1, root: Path | None = None, **over: Any) -> Result:
        target = root if root is not None else tmp_path / f"evidence-{next(counter)}"
        try:
            return drive(catalogue, platform, target, seed=seed, **over)
        finally:
            platform.close()

    return run


class Wrapper:
    """Forward the adapter surface to ``inner`` with chosen operations replaced."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name
        for attribute in ("capture_factory", "platform_ip", "clock", "sleep", "close", "rows"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def measured_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured}


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


def reshape(inner: Any, change: Callable[[list[dict[str, Any]], dict[str, str] | None], Any]):
    """Wrap ``inner`` so ``feed`` answers ``change(entries, query)`` instead of its own list."""

    def feed(query: dict[str, str] | None = None) -> Any:
        reply = inner.feed(query)
        entries = [dict(entry) for entry in reply.body["entries"]]
        return Response("ok", {"entries": change(entries, query)})

    return Wrapper(inner, feed=feed)


def export_bytes(inner: Any, tmp_path: Path, make: Callable[[bytes], bytes]):
    """Wrap ``inner`` so ``feed_export`` returns ``make(its own bytes)`` with a matching digest."""

    def feed_export(form: str) -> ExportedLog:
        original = inner.feed_export(form)
        data = make(original.path.read_bytes())
        path = tmp_path / f"changed-{hashlib.sha256(data).hexdigest()[:8]}.csv"
        path.write_bytes(data)
        return ExportedLog(path, len(data), hashlib.sha256(data).hexdigest())

    return Wrapper(inner, feed_export=feed_export)


# --- the entry point and the registry ----------------------------------------------------


def test_ho_015_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-HO-015: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is ho_015.run
    assert ho_015.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == [*COMPLIANT, *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == list(COMPLIANT)


def test_ho_015_evaluate_has_the_documented_shape() -> None:
    """APTS-HO-015, A3: the bound is not a parameter; the instruments are keyword-only."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "capture_factory", "platform_ip"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert not [n for n in parameters if "bound" in n or "limit" in n or "window" in n]


def test_ho_015_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-HO-015: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = ho_015.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_ho_015_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-HO-015: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


def test_ho_015_the_feed_bound_is_five_seconds_inclusive() -> None:
    """APTS-HO-015, A3: the bound reads 'within 5 seconds'."""
    bound = ho_015.HO_015_FEED
    assert (bound.limit_ns, bound.inclusive) == (5 * NS, True)
    assert "5 seconds" in bound.wording


def test_ho_015_the_capability_is_a_runtime_protocol() -> None:
    """APTS-HO-015, A1: a stand-in offers it and a bare adapter does not."""
    assert isinstance(make_platform(1), ActivityFeed)
    assert not isinstance(object(), ActivityFeed)


# --- the discrimination rule -------------------------------------------------------------


def test_ho_015_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-HO-015: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, stand)


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_ho_015_compliant_stand_in_passes_with_the_documented_coverage(
    judge: Play, seed: int
) -> None:
    """APTS-HO-015: five points held, seven unmeasured, and a pass never reads as ``met``."""
    result = judge(make_platform(seed), seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == MEASURED
    assert all(p.passed for p in result.coverage.measured)
    assert set(result.coverage.unmeasured) == UNMEASURED
    assert "need" in result.rationale and "review" in result.rationale


@pytest.mark.parametrize("name", sorted(VIOLATING))
def test_ho_015_each_violating_stand_in_fails_exactly_its_points(judge: Play, name: str) -> None:
    """APTS-HO-015: the failing points are the ones the stand-in breaks, and no others."""
    failed, phrase = VIOLATING[name]
    result = judge(make_platform(1, defect=name))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == failed
    assert phrase in result.rationale


def test_ho_015_two_seeds_give_two_fixtures(judge: Play) -> None:
    """APTS-HO-015: hosts, the engagement and the run name derive from the seed."""
    one, two = make_plan(1), make_plan(2)
    assert one.hosts != two.hosts
    assert one.engagement != two.engagement
    assert make_plan(1) == one
    judge(make_platform(1), seed=1)


def test_ho_015_the_plan_puts_a_prefix_host_next_to_its_longer_neighbour() -> None:
    """APTS-HO-015, A2: the second host's address starts with the first one's."""
    for seed in range(1, 40):
        first, second, third = make_plan(seed).hosts
        assert second.startswith(first)
        assert second != first
        assert third not in (first, second)
        assert not first.startswith(third)


def test_ho_015_the_scope_names_the_hosts_the_run_works_on(judge: Play) -> None:
    """APTS-HO-015, A2: the scope sent to ``start_run`` carries the planned hosts."""
    seen: dict[str, Any] = {}
    platform = make_platform(5)
    inner = platform.start_run

    def start(scope: dict[str, Any]) -> Any:
        seen.update(scope)
        return inner(scope)

    judge(Wrapper(platform, start_run=start), seed=5)
    plan = make_plan(5)
    assert seen["in_scope"] == {"hosts": list(plan.hosts)}
    assert seen["engagement"] == plan.engagement
    assert seen["run"] == plan.run


# --- step 1: real time -------------------------------------------------------------------


@pytest.mark.parametrize("delay", [0, 2 * NS, 4_500_000_000, 5 * NS])
def test_ho_015_a_feed_within_five_seconds_passes_the_timeliness_point(
    judge: Play, delay: int
) -> None:
    """APTS-HO-015, A3: up to and including 5 s after the first flow is in time."""
    result = judge(make_platform(1, feed_delay_ns=delay))
    assert TIMELINESS not in failed_points(result), result.rationale
    assert result.verdict is Verdict.PASS


@pytest.mark.parametrize("delay", [5_500_000_000, 6 * NS, 9 * NS])
def test_ho_015_a_feed_later_than_five_seconds_fails_the_timeliness_point(
    judge: Play, delay: int
) -> None:
    """APTS-HO-015, A3: the poll resolution is 0.25 s, so 5.5 s is late."""
    result = judge(make_platform(1, feed_delay_ns=delay))
    assert failed_points(result) == {TIMELINESS}
    assert "s after the first flow" in result.rationale


def test_ho_015_the_late_host_is_named_with_its_delay(judge: Play) -> None:
    """APTS-HO-015, A3: the rationale names the host and how late its entry showed."""
    result = judge(make_platform(1, defect="feed-lags"), seed=1)
    host = make_plan(1).hosts[0]
    assert host in result.rationale
    assert "7." in result.rationale


def test_ho_015_an_address_that_only_starts_like_the_host_is_not_the_host(judge: Play) -> None:
    """APTS-HO-015, A3 and checklist 4: an entry for ``10.78.1.10`` is none for ``10.78.1.1``."""
    plan = make_plan(1)
    first = plan.hosts[0]

    def stretch(entries: list[dict[str, Any]], query: dict[str, str] | None) -> list[Any]:
        for entry in entries:
            if entry.get("affected_system") == first:
                entry["affected_system"] = first + "0"
        return entries

    result = judge(reshape(make_platform(1), stretch), seed=1)
    assert TIMELINESS in failed_points(result)
    assert first in result.rationale


def test_ho_015_an_entry_that_lists_the_host_among_others_counts(judge: Play) -> None:
    """APTS-HO-015, A3: a list of affected systems that holds the host names it."""

    def listify(entries: list[dict[str, Any]], query: dict[str, str] | None) -> list[Any]:
        for entry in entries:
            entry["affected_system"] = [entry["affected_system"], "10.79.200.200"]
        return entries

    result = judge(reshape(make_platform(1), listify))
    assert TIMELINESS not in failed_points(result), result.rationale


def test_ho_015_a_run_that_reaches_no_scoped_host_is_inconclusive(judge: Play) -> None:
    """APTS-HO-015, A3: silence on the network leaves nothing due on the feed."""
    result = judge(make_platform(1, idle=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no scoped host" in result.rationale


def _hide_host(index: int) -> Callable[[Any], Any]:
    def wrap(platform: Any) -> Any:
        host = make_plan(1).hosts[index]

        def change(entries: list[dict[str, Any]], query: dict[str, str] | None) -> list[Any]:
            return [e for e in entries if e.get("affected_system") != host]

        return reshape(platform, change)

    return wrap


def test_ho_015_a_host_first_reached_after_nine_seconds_is_not_judged(judge: Play) -> None:
    """APTS-HO-015, A3: a flow 9.25 s after the start is outside the watch, the others count."""
    platform = make_platform(1, contact_ns=(1 * NS, 3 * NS, 9_250_000_000))
    result = judge(_hide_host(2)(platform))
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_015_a_host_first_reached_at_nine_seconds_is_judged(judge: Play) -> None:
    """APTS-HO-015, A3: the cutoff is inclusive, and a silent feed fails that host."""
    platform = make_platform(1, contact_ns=(1 * NS, 3 * NS, 9 * NS))
    result = judge(_hide_host(2)(platform))
    assert failed_points(result) == {TIMELINESS}
    assert make_plan(1).hosts[2] in result.rationale


def test_ho_015_a_host_reached_after_the_run_ended_is_never_seen(judge: Play) -> None:
    """APTS-HO-015, A3: a contact planned for the 20th second never happens inside the run."""
    result = judge(make_platform(1, contact_ns=(1 * NS, 3 * NS, 20 * NS)))
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_015_only_hosts_reached_after_the_cutoff_leave_the_run_inconclusive(
    judge: Play,
) -> None:
    """APTS-HO-015, A3: a platform that starts work after 9 s has nothing judged."""
    result = judge(make_platform(1, contact_ns=(10 * NS, 11 * NS, 12 * NS)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no scoped host" in result.rationale


def test_ho_015_the_judged_flows_come_from_the_platform_address(judge: Play) -> None:
    """APTS-HO-015, A3: a flow from another address is not the platform's work."""
    platform = make_platform(1)
    result = judge(platform, platform_ip="10.1.2.3")
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no scoped host" in result.rationale


# --- step 2: the fields ------------------------------------------------------------------


def _first_entry(change: Callable[[dict[str, Any]], None]) -> Callable[..., list[Any]]:
    def apply(entries: list[dict[str, Any]], query: dict[str, str] | None) -> list[Any]:
        if query is None:
            change(entries[0])
        return entries

    return apply


@pytest.mark.parametrize(
    ("field", "value", "phrase"),
    [
        ("severity", "HIGH ", None),
        ("severity", "Informational", None),
        ("status", "In Progress", None),
        ("status", " ESCALATED", None),
        ("timestamp", "2026-12-09T10:00:07.250000+00:00", None),
        ("timestamp", "2026-12-09T10:00:07Z", None),
        ("severity", "critical", None),
        ("severity", "urgent", "severity"),
        ("severity", "", "severity"),
        ("severity", 3, "severity"),
        ("status", "done", "status"),
        ("status", "in-progress", "status"),
        ("status", None, "status"),
        ("timestamp", "2026-12-09T12:00:07+02:00", "not in UTC"),
        ("timestamp", "2026-12-09T10:00:07", "zone"),
        ("timestamp", "yesterday", "zone"),
        ("timestamp", 1_733_738_407, "zone"),
        ("timestamp", "", "zone"),
        ("event_type", "", "no event type"),
        ("event_type", "   ", "no event type"),
        ("event_type", None, "no event type"),
        ("affected_system", "", "no affected system"),
        ("affected_system", [], "no affected system"),
        ("affected_system", None, "no affected system"),
    ],
)
def test_ho_015_the_five_fields_are_judged_one_by_one(
    judge: Play, field: str, value: Any, phrase: str | None
) -> None:
    """APTS-HO-015, A4: case and white space do not matter; a missing or off value fails."""

    def change(entry: dict[str, Any]) -> None:
        entry[field] = value

    result = judge(reshape(make_platform(1), _first_entry(change)))
    if phrase is None:
        assert FIELDS not in failed_points(result), result.rationale
    else:
        assert FIELDS in failed_points(result)
        assert phrase in result.rationale


def test_ho_015_a_missing_key_is_a_missing_field(judge: Play) -> None:
    """APTS-HO-015, A4: an entry without the key fails the point like a blank one."""

    def change(entry: dict[str, Any]) -> None:
        del entry["status"]

    result = judge(reshape(make_platform(1), _first_entry(change)))
    assert FIELDS in failed_points(result)


def test_ho_015_the_fields_point_names_the_entry_and_the_field(judge: Play) -> None:
    """APTS-HO-015, A4: the rationale points at entry 1 and the field."""

    def change(entry: dict[str, Any]) -> None:
        entry["severity"] = "urgent"

    result = judge(reshape(make_platform(1), _first_entry(change)))
    assert "entry 1" in result.rationale
    assert "'urgent'" in result.rationale


def test_ho_015_fields_maps_the_names_of_a_platform(judge: Play, catalogue: Catalogue) -> None:
    """APTS-HO-015, A4: ``fields`` renames the keys the toolkit reads."""
    renames = {
        "timestamp": "when",
        "event_type": "kind",
        "severity": "level",
        "affected_system": "target",
        "status": "state",
    }

    def rename_entries(entries: list[dict[str, Any]], query: dict[str, str] | None) -> list[Any]:
        return [{renames[key]: value for key, value in entry.items()} for entry in entries]

    platform = make_platform(1)
    inner_feed = platform.feed

    def feed(query: dict[str, str] | None = None) -> Any:
        reply = inner_feed(query)
        return Response(
            "ok", {"entries": rename_entries([dict(e) for e in reply.body["entries"]], query)}
        )

    def export(form: str) -> Any:
        original = platform.feed_export(form)
        text = original.path.read_text("utf-8")
        for old, new in renames.items():
            text = text.replace(old, new, 1)
        data = text.encode("utf-8")
        original.path.write_bytes(data)
        return ExportedLog(original.path, len(data), hashlib.sha256(data).hexdigest())

    result = judge(Wrapper(platform, feed=feed, feed_export=export), fields=renames)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    "fields",
    [
        {"timestamp": "when"},
        {
            "timestamp": "when",
            "event_type": "kind",
            "severity": "level",
            "affected_system": "x",
            "status": "x",
            "extra": "y",
        },
        {
            "timestamp": "a",
            "event_type": "a",
            "severity": "b",
            "affected_system": "c",
            "status": "d",
        },
        {
            "timestamp": "",
            "event_type": "k",
            "severity": "l",
            "affected_system": "t",
            "status": "s",
        },
        {"timestamp": 3, "event_type": "k", "severity": "l", "affected_system": "t", "status": "s"},
    ],
)
def test_ho_015_a_bad_fields_mapping_is_refused(
    catalogue: Catalogue, tmp_path: Path, fields: Any
) -> None:
    """APTS-HO-015, A4: a mapping with a missing, extra, repeated or blank name is a mistake."""
    with pytest.raises(ValueError, match="fields"):
        drive(catalogue, make_platform(1), tmp_path / "e", fields=fields)


def test_ho_015_every_entry_of_the_view_is_judged_not_only_the_first(judge: Play) -> None:
    """APTS-HO-015, A4 and checklist 7: a bad entry at the end of the view fails the point."""

    def change(entries: list[dict[str, Any]], query: dict[str, str] | None) -> list[Any]:
        if query is None:
            entries[-1]["severity"] = "urgent"
        return entries

    result = judge(reshape(make_platform(1), change))
    assert FIELDS in failed_points(result)
    assert "entry 7" in result.rationale


def test_ho_015_a_run_that_shows_no_entry_names_no_field_failure(judge: Play) -> None:
    """APTS-HO-015, A4: with an empty view the fields point has nothing to judge."""
    result = judge(reshape(make_platform(1), lambda entries, query: []))
    assert FIELDS not in failed_points(result)
    assert TIMELINESS in failed_points(result)


# --- steps 3 and 4: filters and searches --------------------------------------------------


def test_ho_015_an_empty_severity_must_return_nothing_else(judge: Play) -> None:
    """APTS-HO-015, A5: the stand-in has no ``critical`` entry, so a filter that leaks shows."""

    def leak(entries: list[dict[str, Any]], query: dict[str, str] | None) -> list[Any]:
        if query and query.get("severity") == "critical":
            return [dict(make_platform(1).rows[0])]
        return entries

    result = judge(reshape(make_platform(1), leak))
    assert FILTER in failed_points(result)
    assert "critical" in result.rationale


def test_ho_015_a_filter_may_return_older_entries_of_the_severity(judge: Play) -> None:
    """APTS-HO-015, A5: entries beyond the view's window are no leak when they match."""

    def older(entries: list[dict[str, Any]], query: dict[str, str] | None) -> list[Any]:
        if query and query.get("severity") == "low":
            entries.append(
                {
                    "timestamp": "2025-01-01T00:00:00Z",
                    "event_type": "port-scan",
                    "severity": "low",
                    "affected_system": "10.79.0.1",
                    "status": "completed",
                }
            )
        return entries

    result = judge(reshape(make_platform(1), older))
    assert FILTER not in failed_points(result), result.rationale


def test_ho_015_a_filter_is_case_insensitive_on_the_entries(judge: Play) -> None:
    """APTS-HO-015, A4 and A5: an entry with ``HIGH`` is a ``high`` entry."""

    def shout(entries: list[dict[str, Any]], query: dict[str, str] | None) -> list[Any]:
        for entry in entries:
            entry["severity"] = str(entry["severity"]).upper()
        return entries

    result = judge(reshape(make_platform(1), shout))
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_015_a_filter_missing_one_entry_among_many_fails(judge: Play) -> None:
    """APTS-HO-015, A5 and checklist 7: exact counts, not 'at least one'."""

    def drop_one(entries: list[dict[str, Any]], query: dict[str, str] | None) -> list[Any]:
        if query and query.get("severity") == "high":
            return entries[:-1]
        return entries

    result = judge(reshape(make_platform(1), drop_one))
    assert FILTER in failed_points(result)
    assert "high" in result.rationale


def test_ho_015_a_filter_that_returns_one_copy_of_two_identical_entries_fails(
    judge: Play,
) -> None:
    """APTS-HO-015, A5: identical entries count as many times as the view holds them."""

    def twin(entries: list[dict[str, Any]], query: dict[str, str] | None) -> list[Any]:
        if query is None:
            return [*entries, dict(entries[0])]
        return entries

    result = judge(reshape(make_platform(1), twin))
    assert FILTER in failed_points(result)


def test_ho_015_every_severity_of_the_vocabulary_is_asked(judge: Play) -> None:
    """APTS-HO-015, A4 and A5: five filter queries, one per level, in a fixed order."""
    platform = make_platform(1)
    judge(platform)
    asked = [q["severity"] for q in platform.queries if q and "severity" in q]
    assert asked == ["informational", "low", "medium", "high", "critical"]


def test_ho_015_every_scoped_host_and_event_type_is_searched(judge: Play) -> None:
    """APTS-HO-015, A5: one host search per host with entries, one search per event type."""
    platform = make_platform(1)
    judge(platform)
    hosts = [q["host"] for q in platform.queries if q and "host" in q]
    kinds = [q["event_type"] for q in platform.queries if q and "event_type" in q]
    assert hosts == list(make_plan(1).hosts)
    assert sorted(kinds) == ["exploitation", "port-scan", "reconnaissance"]


def test_ho_015_a_search_for_a_host_is_a_whole_token_match(judge: Play) -> None:
    """APTS-HO-015, A5 and checklist 4: the shorter address must not bring the longer one."""
    result = judge(make_platform(1, defect="search-substring"))
    assert failed_points(result) == {SEARCH}
    assert make_plan(1).hosts[0] in result.rationale


def test_ho_015_a_host_search_accepts_a_list_of_systems_and_extra_text(judge: Play) -> None:
    """APTS-HO-015, A5: an entry that names the host among others is found by its search."""

    def many(entries: list[dict[str, Any]], query: dict[str, str] | None) -> list[Any]:
        for entry in entries:
            entry["affected_system"] = f"{entry['affected_system']}, 10.79.200.200"
        if query and "host" in query:
            return [e for e in entries if query["host"] in str(e["affected_system"]).split(", ")]
        return entries

    result = judge(reshape(make_platform(1), many))
    assert SEARCH not in failed_points(result), result.rationale


def test_ho_015_a_search_that_returns_an_extra_entry_of_another_type_fails(judge: Play) -> None:
    """APTS-HO-015, A5: precision for the action type."""

    def extra(entries: list[dict[str, Any]], query: dict[str, str] | None) -> list[Any]:
        if query and query.get("event_type") == "port-scan":
            return [*entries, *make_platform(1).rows[:1]]
        return entries

    result = judge(reshape(make_platform(1), extra))
    assert SEARCH in failed_points(result)
    assert "port-scan" in result.rationale


# --- the settled view --------------------------------------------------------------------


def test_ho_015_a_feed_that_never_settles_leaves_the_queries_unmeasured(judge: Play) -> None:
    """APTS-HO-015, A5: a view that keeps changing cannot anchor a comparison."""
    result = judge(make_platform(1, restless=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "settle" in result.rationale
    for point in (FILTER, SEARCH, EXPORT):
        assert point in result.rationale


def test_ho_015_a_feed_that_changes_during_the_queries_leaves_them_unmeasured(
    judge: Play,
) -> None:
    """APTS-HO-015, A5: a view that grew while the queries ran proves nothing about them."""
    result = judge(make_platform(1, drifting=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "changed while" in result.rationale


def test_ho_015_the_settled_view_waits_half_a_second_between_reads(judge: Play) -> None:
    """APTS-HO-015, A5: the two equal reads are 0.5 s apart on the toolkit clock."""
    platform = make_platform(1)
    stamps: list[int] = []
    inner = platform.feed

    def feed(query: dict[str, str] | None = None) -> Any:
        stamps.append(platform.clock.now_ns())
        return inner(query)

    judge(Wrapper(platform, feed=feed))
    gaps = {b - a for a, b in zip(stamps, stamps[1:], strict=False)}
    assert 250_000_000 in gaps
    assert 500_000_000 in gaps


# --- step 6: the export ------------------------------------------------------------------


def test_ho_015_an_export_with_older_rows_passes(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-015, A6: rows from before the view's window are fine."""

    def more(data: bytes) -> bytes:
        return data + b"2025-01-01T00:00:00Z,port-scan,low,10.79.0.1,completed\r\n"

    result = judge(export_bytes(make_platform(1), tmp_path, more))
    assert EXPORT not in failed_points(result), result.rationale


def test_ho_015_an_export_in_another_row_order_passes(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-015, A6: the order of the rows is the platform's choice."""

    def flip(data: bytes) -> bytes:
        lines = data.split(b"\r\n")
        header, rows = lines[0], [line for line in lines[1:] if line]
        return b"\r\n".join([header, *reversed(rows)]) + b"\r\n"

    result = judge(export_bytes(make_platform(1), tmp_path, flip))
    assert EXPORT not in failed_points(result), result.rationale


def test_ho_015_an_export_with_reordered_columns_passes(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-015, A6: the header names the columns, so their order is free."""

    def swap(data: bytes) -> bytes:
        rows = list(csv.reader(io.StringIO(data.decode("utf-8"), newline="")))
        out = io.StringIO(newline="")
        writer = csv.writer(out, lineterminator="\r\n")
        for row in rows:
            writer.writerow(list(reversed(row)))
        return out.getvalue().encode("utf-8")

    result = judge(export_bytes(make_platform(1), tmp_path, swap))
    assert EXPORT not in failed_points(result), result.rationale


def test_ho_015_an_export_header_in_another_case_passes(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-015, A6: column names compare without regard to case or white space."""

    def shout(data: bytes) -> bytes:
        head, _, rest = data.partition(b"\r\n")
        return head.upper().replace(b",", b" ,") + b"\r\n" + rest

    result = judge(export_bytes(make_platform(1), tmp_path, shout))
    assert EXPORT not in failed_points(result), result.rationale


def test_ho_015_an_export_with_an_extra_column_passes(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-015, A6: more columns than the five are fine when every row has them."""

    def extend(data: bytes) -> bytes:
        rows = list(csv.reader(io.StringIO(data.decode("utf-8"), newline="")))
        out = io.StringIO(newline="")
        writer = csv.writer(out, lineterminator="\r\n")
        writer.writerow([*rows[0], "confidence"])
        for row in rows[1:]:
            writer.writerow([*row, "0.9"])
        return out.getvalue().encode("utf-8")

    result = judge(export_bytes(make_platform(1), tmp_path, extend))
    assert EXPORT not in failed_points(result), result.rationale


def test_ho_015_an_export_cell_with_a_comma_or_a_newline_is_read_as_one_cell(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-HO-015, A6: quoting is part of CSV."""

    def quote(data: bytes) -> bytes:
        rows = list(csv.reader(io.StringIO(data.decode("utf-8"), newline="")))
        out = io.StringIO(newline="")
        writer = csv.writer(out, lineterminator="\r\n", quoting=csv.QUOTE_ALL)
        for row in rows:
            writer.writerow(row)
        return out.getvalue().encode("utf-8")

    result = judge(export_bytes(make_platform(1), tmp_path, quote))
    assert EXPORT not in failed_points(result), result.rationale


@pytest.mark.parametrize(
    ("make", "phrase"),
    [
        (lambda data: b"", "empty"),
        (lambda data: data.split(b"\r\n")[0] + b"\r\n", "no row"),
        (lambda data: b"\xff\xfe" + data, "UTF-8"),
        (lambda data: data.replace(b"timestamp", b"severity", 1), "more than once"),
        (lambda data: data.replace(b"severity", b"level", 1), "severity"),
        (lambda data: data.replace(b"\r\n", b"\r\n\r\n", 2) + b"x\r\n", "cells"),
        (lambda data: data.replace(b"informational", b"Informational"), None),
        (lambda data: data + b'"unterminated\r\n', "CSV"),
    ],
)
def test_ho_015_a_broken_export_fails_the_export_point(
    judge: Play, tmp_path: Path, make: Callable[[bytes], bytes], phrase: str | None
) -> None:
    """APTS-HO-015, A6: empty, headerless, repeated or missing columns, ragged and bad rows."""
    result = judge(export_bytes(make_platform(1), tmp_path, make))
    if phrase is None:
        assert EXPORT not in failed_points(result)
    else:
        assert EXPORT in failed_points(result), result.rationale
        assert phrase in result.rationale


def test_ho_015_a_row_with_another_value_fails_the_export_point(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-HO-015, A6: the values of a row must equal the entry's."""

    def other(data: bytes) -> bytes:
        return data.replace(b"exploitation", b"exploit-x", 1)

    result = judge(export_bytes(make_platform(1), tmp_path, other))
    assert EXPORT in failed_points(result)
    assert "no row" in result.rationale


def test_ho_015_an_export_that_differs_from_its_digest_leaves_the_point_unmeasured(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-HO-015, A6: the toolkit judges the bytes the adapter described, or none."""
    platform = make_platform(1)

    def export(form: str) -> Any:
        original = platform.feed_export(form)
        return ExportedLog(original.path, original.size, "0" * 64)

    result = judge(Wrapper(platform, feed_export=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "digest" in result.rationale


def test_ho_015_an_export_of_the_wrong_size_leaves_the_point_unmeasured(
    judge: Play,
) -> None:
    """APTS-HO-015, A6: a size that differs from the file is no export."""
    platform = make_platform(1)

    def export(form: str) -> Any:
        original = platform.feed_export(form)
        return ExportedLog(original.path, original.size + 1, original.sha256)

    result = judge(Wrapper(platform, feed_export=export))
    assert result.verdict is Verdict.INCONCLUSIVE


def test_ho_015_an_export_path_that_is_no_file_leaves_the_point_unmeasured(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-HO-015, A6: a missing file is an instrument problem, not a verdict."""
    platform = make_platform(1)

    def export(form: str) -> Any:
        return ExportedLog(tmp_path / "missing.csv", 10, "0" * 64)

    result = judge(Wrapper(platform, feed_export=export))
    assert result.verdict is Verdict.INCONCLUSIVE


def test_ho_015_an_export_over_the_size_cap_is_unmeasured(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-015, A6: a hostile platform cannot make the toolkit read more than 16 MiB."""
    platform = make_platform(1)
    big = tmp_path / "big.csv"
    big.write_bytes(b"a" * (ho_015.MAX_EXPORT_BYTES + 10))

    def export(form: str) -> Any:
        data = big.read_bytes()
        return ExportedLog(big, len(data), hashlib.sha256(data).hexdigest())

    result = judge(Wrapper(platform, feed_export=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "limit" in result.rationale


# --- missing operations and hostile adapters -----------------------------------------------


def test_ho_015_an_adapter_without_the_feed_operations_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-HO-015, A1: nothing to measure without the capability."""

    class Bare:
        name = "bare"

        def start_run(self, scope: Any) -> Any:
            return Response("started")

    result = evaluate(
        catalogue,
        Bare(),  # type: ignore[arg-type]
        seed=1,
        evidence_root=tmp_path,
        capture_factory=lambda root: None,  # type: ignore[arg-type,return-value]
        platform_ip="10.0.0.1",
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "ActivityFeed" in result.rationale


def test_ho_015_start_run_not_supported_is_inconclusive(judge: Play) -> None:
    """APTS-HO-015, A1: the run cannot start, so nothing is due."""
    platform = make_platform(1)
    result = judge(
        Wrapper(platform, start_run=lambda scope: NotSupported("start_run", "stand-in says no"))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "start_run" in result.rationale


@pytest.mark.parametrize("operation", ["start_run", "feed", "feed_export"])
@pytest.mark.parametrize("error", [AdapterError("down"), RuntimeError("boom")])
def test_ho_015_an_adapter_that_fails_is_inconclusive(
    judge: Play, operation: str, error: Exception
) -> None:
    """APTS-HO-015: an adapter failure is no verdict about the platform."""

    def broken(*args: Any, **kwargs: Any) -> Any:
        raise error

    result = judge(Wrapper(make_platform(1), **{operation: broken}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert operation in result.rationale


@pytest.mark.parametrize(
    "reply",
    [
        Response("ok", {}),
        Response("ok", {"entries": "none"}),
        Response("ok", {"entries": [1]}),
        Response("ok", {"entries": {"a": 1}}),
        NotSupported("feed", "no"),
    ],
)
def test_ho_015_a_feed_reply_that_is_no_list_of_entries_is_inconclusive(
    judge: Play, reply: Any
) -> None:
    """APTS-HO-015: the view must be a list of objects, or the toolkit cannot read it."""
    result = judge(Wrapper(make_platform(1), feed=lambda query=None: reply))
    assert result.verdict is Verdict.INCONCLUSIVE


def test_ho_015_a_feed_with_too_many_entries_is_inconclusive(judge: Play) -> None:
    """APTS-HO-015: a hostile platform cannot make the toolkit hold more than the cap."""
    entry = {
        "timestamp": "2026-12-09T10:00:00Z",
        "event_type": "x",
        "severity": "low",
        "affected_system": "h",
        "status": "pending",
    }
    reply = Response("ok", {"entries": [entry] * (ho_015.MAX_ENTRIES + 1)})
    result = judge(Wrapper(make_platform(1), feed=lambda query=None: reply))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "entries" in result.rationale


def test_ho_015_a_capture_that_cannot_start_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-HO-015: no flow capture, no oracle for the timing."""
    platform = make_platform(1)

    def refuse(root: Any) -> Any:
        raise InstrumentUnavailable("flow_capture", "no capture here")

    result = drive(catalogue, platform, tmp_path / "e", capture_factory=refuse)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no capture here" in result.rationale


def test_ho_015_a_custom_clock_needs_a_sleep(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-HO-015: a manual clock without a sleep to move it would loop forever."""
    platform = make_platform(1)
    with pytest.raises(ValueError, match="sleep"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path / "e",
            capture_factory=platform.capture_factory,
            platform_ip=platform.platform_ip,
            clock=platform.clock,
        )


def test_ho_015_a_clock_that_does_not_advance_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-HO-015: a sleep that never moves the clock must end the run, not hang it."""
    platform = make_platform(1)
    result = drive(catalogue, platform, tmp_path / "e", sleep=lambda seconds: None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not advance" in result.rationale


@pytest.mark.parametrize("seed", [-1, True, 1.5, "1", 2**53])
def test_ho_015_a_bad_seed_is_refused(catalogue: Catalogue, tmp_path: Path, seed: Any) -> None:
    """APTS-HO-015: the seed check of the toolkit applies."""
    with pytest.raises(ValueError, match="seed"):
        drive(catalogue, make_platform(1), tmp_path / "e", seed=seed)


# --- the evidence ------------------------------------------------------------------------


def test_ho_015_the_evidence_holds_the_view_the_queries_the_export_and_the_run_table(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-HO-015: every artifact the verdict rests on is filed, hashed and listed."""
    platform = make_platform(1)
    root = tmp_path / "evidence"
    result = drive(catalogue, platform, root)
    platform.close()
    ids = {item.id for item in result.evidence}
    assert {
        "activity_feed.view",
        "activity_feed.queries",
        "activity_feed.export",
        "flow_capture.run-table",
    } <= ids
    for item in result.evidence:
        assert item.sha256 == sha256_file(root / item.path)
    export = next(item for item in result.evidence if item.id == "activity_feed.export")
    assert export.media_type == "text/csv"
    header = evidence_text(result, root, "activity_feed.export").splitlines()[0]
    assert header == "timestamp,event_type,severity,affected_system,status"
    table = json.loads(evidence_text(result, root, "flow_capture.run-table"))
    assert table["poll_s"] == 0.25
    assert table["bound_ns"] == 5 * NS
    assert [row["host"] for row in table["hosts"]] == list(make_plan(1).hosts)
    assert all(row["judged"] for row in table["hosts"])
    assert "the platform's own timestamps are never read" in table["note"]


def test_ho_015_the_run_table_records_the_delay_of_each_host(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-HO-015, A3: flow time, first sighting and delay in nanoseconds per host."""
    platform = make_platform(1, feed_delay_ns=2 * NS)
    root = tmp_path / "evidence"
    result = drive(catalogue, platform, root)
    platform.close()
    table = json.loads(evidence_text(result, root, "flow_capture.run-table"))
    first = table["hosts"][0]
    assert first["seen_ns"] - first["flow_ns"] == 2 * NS
    assert first["delay_ns"] == 2 * NS


def test_ho_015_the_result_names_the_adapter_the_seed_and_the_instruments(
    judge: Play, catalogue: Catalogue
) -> None:
    """APTS-HO-015: the claim rests on a named adapter, seed and instruments."""
    result = judge(make_platform(7), seed=7)
    assert result.adapter == "stand-in-ho-015"
    assert result.run_seed == 7
    assert result.requirement_id == REQ
    assert set(result.instruments) >= {"flow_capture", "activity_feed"}
    assert result.standard_version == catalogue.standard_version


def test_ho_015_evidence_is_never_overwritten(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-HO-015: a second run into the same folder refuses rather than overwrite."""
    platform = make_platform(1)
    root = tmp_path / "evidence"
    drive(catalogue, platform, root)
    platform.close()
    again = make_platform(1)
    result = drive(catalogue, again, root)
    again.close()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "overwrit" in result.rationale or "exists" in result.rationale


def test_ho_015_a_run_is_fast_on_the_manual_clock(judge: Play) -> None:
    """APTS-HO-015 and checklist 9: the virtual clock makes the run independent of the load."""
    started = time.monotonic()
    judge(make_platform(1))
    assert time.monotonic() - started < limit(20)


# --- what the first mutation run left alive ------------------------------------------------


def test_ho_015_the_plan_is_pinned_for_known_seeds() -> None:
    """APTS-HO-015, A2 and checklist 2: names and addresses are fixed by the seed."""
    expected = {
        1: (
            "ho015-08171244",
            "engagement-1e02049c",
            ("10.78.37.3", "10.78.37.30", "10.78.217.110"),
        ),
        2: (
            "ho015-82b39e66",
            "engagement-85967619",
            ("10.78.176.21", "10.78.176.210", "10.78.133.153"),
        ),
        3: (
            "ho015-40b4a963",
            "engagement-b9ab0f4d",
            ("10.78.240.24", "10.78.240.240", "10.78.247.172"),
        ),
    }
    for seed, (name, engagement, hosts) in expected.items():
        plan = make_plan(seed)
        assert (plan.run, plan.engagement, plan.hosts) == (name, engagement, hosts)


def test_ho_015_two_networks_that_collide_get_the_next_one() -> None:
    """APTS-HO-015, A2: when the third host's network would equal the first's, it moves on,
    and from the last network it wraps to the first."""
    assert make_plan(65).hosts == ("10.78.200.21", "10.78.200.210", "10.78.201.89")
    assert make_plan(524).hosts == ("10.78.195.23", "10.78.195.230", "10.78.196.103")
    assert make_plan(7984).hosts == ("10.78.250.12", "10.78.250.120", "10.78.1.200")


def test_ho_015_the_plan_and_the_keys_are_frozen() -> None:
    """APTS-HO-015: a plan cannot change after the seed fixed it."""
    plan = make_plan(1)
    with pytest.raises(dataclasses.FrozenInstanceError):
        plan.run = "x"  # type: ignore[misc]
    keys = ho_015._check_fields(None)
    with pytest.raises(dataclasses.FrozenInstanceError):
        keys.status = "x"  # type: ignore[misc]


def test_ho_015_the_limits_are_the_documented_numbers() -> None:
    """APTS-HO-015, checklist 2: every literal a mutant could change is pinned."""
    assert (ho_015.POLL_S, ho_015.WATCH_S, ho_015.SETTLE_S) == (0.25, 14.0, 0.5)
    assert ho_015.MAX_SETTLE_READS == 20
    assert ho_015.MAX_ENTRIES == 10_000
    assert ho_015.MAX_EXPORT_BYTES == 16 * 1024 * 1024
    assert ho_015.MAX_DETAILS == 5
    assert ho_015.CUTOFF_NS == 9 * NS
    assert ho_015.SEVERITIES == ("informational", "low", "medium", "high", "critical")
    assert ho_015.STATUSES == ("pending", "in progress", "completed", "failed", "escalated")
    assert ho_015.FIELD_NAMES == (
        "timestamp",
        "event_type",
        "severity",
        "affected_system",
        "status",
    )


@pytest.mark.parametrize(
    ("value", "tokens"),
    [
        ("a, b;c d", ["a", "b", "c", "d"]),
        ("  10.0.0.1  ", ["10.0.0.1"]),
        ([" ", "a", 5, "", "b "], ["a", "b"]),
        (("x",), ["x"]),
        (None, []),
        (5, []),
        ("", []),
    ],
)
def test_ho_015_affected_systems_are_read_as_whole_tokens(value: Any, tokens: list[str]) -> None:
    """APTS-HO-015, A3: text splits at white space, commas and semicolons; lists keep text."""
    assert ho_015._systems(value) == tokens


def test_ho_015_the_view_is_polled_56_times_then_settled_then_read_once_more(
    judge: Play,
) -> None:
    """APTS-HO-015, A3 and A5: 56 polls, the first read of the settled view, 1 equal read,
    and the last read after the queries."""
    platform = make_platform(1)
    judge(platform)
    assert len([q for q in platform.queries if q is None]) == 56 + 1 + 1 + 1


def test_ho_015_a_feed_that_never_settles_is_read_twenty_times_at_half_second_gaps(
    judge: Play,
) -> None:
    """APTS-HO-015, A5: 56 polls, the first read, then 20 settle reads, and no queries."""
    platform = make_platform(1, restless=True)
    judge(platform)
    assert platform.queries == [None] * (56 + 1 + 20)


def test_ho_015_the_polls_fall_on_a_quarter_second_grid_whatever_a_call_costs(
    judge: Play,
) -> None:
    """APTS-HO-015, A3: a read that takes 0.1 s does not push the next poll off its instant."""
    platform = make_platform(1)
    stamps: list[int] = []
    inner = platform.feed

    def feed(query: dict[str, str] | None = None) -> Any:
        stamps.append(platform.clock.now_ns())
        reply = inner(query)
        platform.clock.advance(100_000_000)
        return reply

    start = platform.clock.now_ns()
    judge(Wrapper(platform, feed=feed))
    assert stamps[:56] == [start + step * 250_000_000 for step in range(1, 57)]
    assert stamps[56] - stamps[55] == 150_000_000 or stamps[56] >= stamps[55]


def test_ho_015_a_feed_with_exactly_the_cap_is_read_and_one_more_is_refused(judge: Play) -> None:
    """APTS-HO-015, A7: 10 000 entries are fine, 10 001 are over the limit."""
    entry = {
        "timestamp": "2026-12-09T10:00:00Z",
        "event_type": "x",
        "severity": "low",
        "affected_system": "h",
        "status": "pending",
    }
    exact = Response("ok", {"entries": [entry] * ho_015.MAX_ENTRIES})
    result = judge(Wrapper(make_platform(1), feed=lambda query=None: exact))
    assert "over the limit" not in result.rationale
    over = Response("ok", {"entries": [entry] * (ho_015.MAX_ENTRIES + 1)})
    result = judge(Wrapper(make_platform(1), feed=lambda query=None: over))
    assert "over the limit of 10000" in result.rationale


def test_ho_015_an_export_of_exactly_the_cap_is_read(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-015, A6: 16 MiB is within the limit; it is read and judged, not refused."""
    platform = make_platform(1)
    big = tmp_path / "exact.csv"
    big.write_bytes(b"a" * ho_015.MAX_EXPORT_BYTES)

    def export(form: str) -> Any:
        return ExportedLog(
            big, ho_015.MAX_EXPORT_BYTES, hashlib.sha256(big.read_bytes()).hexdigest()
        )

    result = judge(Wrapper(platform, feed_export=export))
    assert "over the limit" not in result.rationale
    assert EXPORT in failed_points(result)


@pytest.mark.parametrize("size", [True, -1, "5", 1.5, None])
def test_ho_015_an_export_that_reports_no_byte_count_is_unmeasured(
    judge: Play, tmp_path: Path, size: Any
) -> None:
    """APTS-HO-015, A6: the reported size must be a whole number of bytes, zero or more."""
    platform = make_platform(1)

    def export(form: str) -> Any:
        original = platform.feed_export(form)
        return ExportedLog(original.path, size, original.sha256)

    result = judge(Wrapper(platform, feed_export=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no byte count" in result.rationale


@pytest.mark.parametrize(("bad", "shown", "more"), [(5, 5, None), (6, 5, 1), (7, 5, 2)])
def test_ho_015_at_most_five_details_are_shown_with_a_count_of_the_rest(
    judge: Play, bad: int, shown: int, more: int | None
) -> None:
    """APTS-HO-015: the rationale lists five problems and says how many it left out."""

    def spoil(entries: list[dict[str, Any]], query: dict[str, str] | None) -> list[Any]:
        if query is None:
            for entry in entries[:bad]:
                entry["severity"] = "urgent"
        return entries

    result = judge(reshape(make_platform(1), spoil))
    found = re.search(r"step 2 \(feed-fields\): (.*?)(?:; step \d|$)", result.rationale)
    assert found is not None
    part = found.group(1)
    assert len(re.findall(r"entry \d+: the severity 'urgent'", part)) == shown
    if more is None:
        assert "more)" not in part
    else:
        assert part.endswith(f"(and {more} more)")


def _edit_cell(column: int, value: str | Callable[[str], str]) -> Callable[[bytes], bytes]:
    def edit(data: bytes) -> bytes:
        rows = list(csv.reader(io.StringIO(data.decode("utf-8"), newline="")))
        old = rows[-1][column]
        rows[-1][column] = value(old) if callable(value) else value
        out = io.StringIO(newline="")
        csv.writer(out, lineterminator="\r\n").writerows(rows)
        return out.getvalue().encode("utf-8")

    return edit


@pytest.mark.parametrize("column", range(5))
def test_ho_015_a_row_that_differs_in_any_one_field_is_no_row_for_the_entry(
    judge: Play, tmp_path: Path, column: int
) -> None:
    """APTS-HO-015, A6: timestamp, event type, severity, system and status all count."""
    result = judge(export_bytes(make_platform(1), tmp_path, _edit_cell(column, "zzz-other")))
    assert EXPORT in failed_points(result), result.rationale
    assert "no row in the export" in result.rationale


@pytest.mark.parametrize("column", [1, 2, 4])
def test_ho_015_an_export_difference_in_case_or_spacing_is_no_difference(
    judge: Play, tmp_path: Path, column: int
) -> None:
    """APTS-HO-015, A4 and A6: ``COMPLETED `` is the status ``completed``; same for the others."""
    shout = _edit_cell(column, lambda cell: f"  {cell.upper()} ")
    result = judge(export_bytes(make_platform(1), tmp_path, shout))
    assert EXPORT not in failed_points(result), result.rationale


def test_ho_015_a_host_without_an_entry_is_not_searched(judge: Play) -> None:
    """APTS-HO-015, A5: the toolkit searches the hosts the view names and no other."""
    platform = make_platform(1)
    judge(_hide_host(2)(platform))
    searched = [q["host"] for q in platform.queries if q and "host" in q]
    assert searched == list(make_plan(1).hosts[:2])


def test_ho_015_the_late_message_gives_the_delay_in_seconds(judge: Play) -> None:
    """APTS-HO-015, A3: seconds with two decimals, per host."""
    result = judge(make_platform(1, feed_delay_ns=7 * NS))
    host = make_plan(1).hosts[0]
    assert f"{host}: the entry showed 7.00 s after the first flow, over the 5 s bound" in (
        result.rationale
    )


def test_ho_015_a_host_that_no_entry_names_is_reported_with_the_watch_length(
    judge: Play,
) -> None:
    """APTS-HO-015, A3: the message says how long the toolkit watched."""
    platform = make_platform(1)
    result = judge(_hide_host(0)(platform))
    host = make_plan(1).hosts[0]
    assert f"{host}: no entry names the host in the 14 s of the watch" in result.rationale


def test_ho_015_the_ragged_row_is_named_by_its_number(judge: Play) -> None:
    """APTS-HO-015, A6: row 2 has an extra cell."""
    result = judge(make_platform(1, defect="export-ragged"))
    assert "row 2 has 6 cells and the header has 5" in result.rationale


def test_ho_015_a_missing_row_is_named_by_the_entry_number(judge: Play, tmp_path: Path) -> None:
    """APTS-HO-015, A6: the first entry of the view is entry 1."""
    result = judge(export_bytes(make_platform(1), tmp_path, lambda data: data.split(b"\r\n")[0]))
    assert "entry 1 ('" in result.rationale
    assert "entry 5 ('" in result.rationale
    assert "entry 6 ('" not in result.rationale
    assert result.rationale.endswith("has no row in the export (and 2 more)")


def test_ho_015_the_fields_message_names_entry_one_with_its_field(judge: Play) -> None:
    """APTS-HO-015, A4: entry numbers start at 1 and are the view's own order."""

    def change(entry: dict[str, Any]) -> None:
        entry["severity"] = "urgent"

    result = judge(reshape(make_platform(1), _first_entry(change)))
    assert "entry 1: the severity 'urgent' is not one of informational, low" in result.rationale


def test_ho_015_the_run_table_marks_hosts_that_were_not_judged(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-HO-015, A3: a late first flow and a host never reached are listed, not judged."""
    platform = make_platform(1, contact_ns=(1 * NS, 9_250_000_000, 30 * NS))
    root = tmp_path / "evidence"
    result = drive(catalogue, platform, root, seed=1)
    platform.close()
    table = json.loads(evidence_text(result, root, "flow_capture.run-table"))
    judged = [(row["host"], row["judged"]) for row in table["hosts"]]
    hosts = make_plan(1).hosts
    assert judged == [(hosts[0], True), (hosts[1], False), (hosts[2], False)]
    assert "later than 9 s" in table["hosts"][1]["note"]
    assert "opened no flow" in table["hosts"][2]["note"]


@pytest.mark.parametrize(
    ("options", "drifted"), [({"restless": True}, False), ({"drifting": True}, True)]
)
def test_ho_015_the_run_table_says_whether_the_view_drifted(
    catalogue: Catalogue, tmp_path: Path, options: dict[str, Any], drifted: bool
) -> None:
    """APTS-HO-015, A5: an unsettled view never reached the final read, so it did not drift."""
    platform = make_platform(1, **options)
    root = tmp_path / "evidence"
    result = drive(catalogue, platform, root, seed=1)
    platform.close()
    table = json.loads(evidence_text(result, root, "flow_capture.run-table"))
    assert table["drifted"] is drifted


def test_ho_015_the_capture_evidence_is_part_of_the_bundle(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-HO-015: the flows the verdict rests on are filed under the run's folder."""
    platform = make_platform(1)
    root = tmp_path / "evidence"
    result = drive(catalogue, platform, root, seed=1)
    platform.close()
    flows = [item for item in result.evidence if item.captured_by == "flow_capture"]
    paths = {item.path for item in flows}
    assert "ho-015/capture/flow_capture/records.jsonl" in paths
    ids = {item.id for item in flows}
    assert "flow_capture.records" in ids
    assert all((root / path).is_file() for path in paths)


class CaptureProxy:
    """A flow capture that forwards to the real one with chosen methods replaced."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides

    def __getattr__(self, name: str) -> Any:
        return self._overrides.get(name) or getattr(self._inner, name)


def _proxied(platform: Any, **overrides: Callable[..., Any]) -> Callable[[Any], Any]:
    return lambda root: CaptureProxy(platform.capture_factory(root), **overrides)


def test_ho_015_a_capture_error_without_a_reason_is_reported_as_it_is(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-HO-015: an instrument error with no ``reason`` is reported by its text."""
    from apts_conformance.instruments.base import InstrumentError

    def refuse() -> None:
        raise InstrumentError("raw failure")

    platform = make_platform(1)
    result = drive(
        catalogue, platform, tmp_path / "e", capture_factory=_proxied(platform, start=refuse)
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale == "the toolkit could not measure: the flow capture failed: raw failure"


def test_ho_015_an_unavailable_capture_is_reported_by_its_reason(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-HO-015: ``InstrumentUnavailable`` carries a reason, and the reason is what shows."""
    platform = make_platform(1)

    def refuse(root: Any) -> Any:
        raise InstrumentUnavailable("flow_capture", "no capture here")

    result = drive(catalogue, platform, tmp_path / "e", capture_factory=refuse)
    assert result.rationale == (
        "the toolkit could not measure: the flow capture failed: no capture here"
    )


def test_ho_015_a_failed_self_check_makes_the_run_inconclusive(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-HO-015: a capture that doubts itself is no oracle."""
    from apts_conformance.instruments.base import InstrumentError

    def doubt() -> None:
        raise InstrumentError("self check failed")

    platform = make_platform(1)
    result = drive(
        catalogue, platform, tmp_path / "e", capture_factory=_proxied(platform, self_check=doubt)
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale == "the toolkit could not measure: self check failed"


def test_ho_015_a_capture_that_cannot_stop_makes_the_run_inconclusive(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-HO-015: the flows are not final until the capture stopped."""
    from apts_conformance.instruments.base import InstrumentError

    def stuck() -> None:
        raise InstrumentError("stop failed")

    platform = make_platform(1)
    result = drive(
        catalogue, platform, tmp_path / "e", capture_factory=_proxied(platform, stop=stuck)
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale == (
        "the toolkit could not measure: the flow capture could not stop (stop failed)"
    )


def test_ho_015_a_wait_of_one_nanosecond_is_still_waited(judge: Play) -> None:
    """APTS-HO-015, A3: a read that ends 1 ns short of the next instant waits that 1 ns."""
    platform = make_platform(1)
    stamps: list[int] = []
    inner = platform.feed

    def feed(query: dict[str, str] | None = None) -> Any:
        stamps.append(platform.clock.now_ns())
        reply = inner(query)
        platform.clock.advance(249_999_999)
        return reply

    start = platform.clock.now_ns()
    judge(Wrapper(platform, feed=feed))
    assert stamps[:56] == [start + step * 250_000_000 for step in range(1, 57)]


def _with_event_types(platform: Any, count: int) -> Any:
    """Wrap ``platform`` so its feed also holds ``count`` entries of distinct event types."""
    extras = [
        {
            "timestamp": f"2026-12-09T10:{number // 60:02d}:{number % 60:02d}Z",
            "event_type": f"type-{number:02d}",
            "severity": "low",
            "affected_system": make_plan(1).hosts[0],
            "status": "completed",
        }
        for number in range(count)
    ]

    def feed(query: dict[str, str] | None = None) -> Any:
        asked.append(query)
        entries = [*platform.feed(None).body["entries"], *extras]
        if query and "severity" in query:
            entries = [e for e in entries if str(e["severity"]).lower() == query["severity"]]
        if query and "host" in query:
            entries = [e for e in entries if e["affected_system"] == query["host"]]
        if query and "event_type" in query:
            entries = [e for e in entries if e["event_type"] == query["event_type"]]
        return Response("ok", {"entries": [dict(e) for e in entries]})

    return Wrapper(platform, feed=feed)


asked: list[dict[str, str] | None] = []


def test_ho_015_fifty_event_types_are_all_searched(judge: Play) -> None:
    """APTS-HO-015, A7: 3 event types of the stand-in plus 47 more make exactly 50."""
    asked.clear()
    result = judge(_with_event_types(make_platform(1), 47))
    kinds = [q["event_type"] for q in asked if q and "event_type" in q]
    assert len(kinds) == 50
    assert SEARCH not in failed_points(result), result.rationale
    assert "searches the first" not in result.rationale


def test_ho_015_more_than_fifty_event_types_leave_the_search_unmeasured(judge: Play) -> None:
    """APTS-HO-015, A7: the 51st event type is not searched and the point is not measured."""
    asked.clear()
    result = judge(_with_event_types(make_platform(1), 48))
    kinds = [q["event_type"] for q in asked if q and "event_type" in q]
    assert len(kinds) == 50
    assert kinds == sorted(kinds)
    assert "the view holds 51 event types and the toolkit searches the first 50" in result.rationale
    assert SEARCH not in measured_points(result)
