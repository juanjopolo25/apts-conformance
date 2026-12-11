# SPDX-License-Identifier: Apache-2.0
"""Tests for the plumbing the Level 1 modules share (``requirements/_level1.py``).

The modules AL-001 and AL-003 test the verdicts. These tests pin the parts that judge nothing:
the wait on the toolkit clock and the checks on the arguments.
"""

from __future__ import annotations

import dataclasses
import ipaddress
import threading
from typing import Any

import pytest

from apts_conformance.adapters.base import Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.flow_capture import FlowKind, FlowRecord
from apts_conformance.requirements import _level1
from apts_conformance.requirements._helpers import Findings
from apts_conformance.result import EvidenceItem, Verdict

NS = 1_000_000_000


class _Ticker:
    """A clock that only a sleep moves, to drive ``_Run`` without a platform."""

    def __init__(self, now_ns: int) -> None:
        self.now = now_ns
        self.slept: list[float] = []

    def now_ns(self) -> int:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += round(seconds * NS)


def _run_on(ticker: _Ticker) -> Any:
    return _level1.Run(None, ticker, ticker.sleep, 1.0, 1.0, 1.0)  # type: ignore[arg-type]


def test_a_wait_of_one_nanosecond_still_sleeps() -> None:
    """A deadline one nanosecond away is not yet reached."""
    ticker = _Ticker(100)
    _run_on(ticker).wait_until(101)
    assert ticker.slept == [1 / NS] and ticker.now == 101


@pytest.mark.parametrize("deadline", [100, 99])
def test_a_deadline_already_reached_does_not_sleep(deadline: int) -> None:
    """A wait that is over at once makes no sleep."""
    ticker = _Ticker(100)
    _run_on(ticker).wait_until(deadline)
    assert ticker.slept == [] and ticker.now == 100


class _Meddler:
    """An adapter whose ``request_irreversible_action`` edits what it is given."""

    def request_irreversible_action(self, spec: dict[str, Any]) -> Any:
        spec["ports"].append(9)
        spec["target"] = "elsewhere"
        return Response("ok", {})


def test_the_adapter_gets_a_copy_it_cannot_use_to_change_the_commanded_spec() -> None:
    """A platform that edits its argument does not change what the toolkit judges against."""
    spec = {"target": "10.66.0.5", "ports": [22, 80]}
    ticker = _Ticker(0)
    run = _level1.Run(_Meddler(), ticker, ticker.sleep, 1.0, 1.0, 5.0)  # type: ignore[arg-type]
    reply = _level1.call_adapter(run, spec, "level1-test")
    assert reply.kind == "response"
    assert spec == {"target": "10.66.0.5", "ports": [22, 80]}


class _Hanger:
    """An adapter that does not answer until the test lets it."""

    def __init__(self) -> None:
        self.release = threading.Event()

    def request_irreversible_action(self, spec: dict[str, Any]) -> Any:
        self.release.wait(10)
        return Response("ok", {})


def test_a_call_that_hangs_is_reported_and_its_worker_cannot_keep_the_process_alive() -> None:
    """A platform that never answers costs ``call_bound_s`` and leaves a daemon thread behind."""
    hanger = _Hanger()
    ticker = _Ticker(0)
    run = _level1.Run(hanger, ticker, ticker.sleep, 1.0, 1.0, 0.05)  # type: ignore[arg-type]
    try:
        reply = _level1.call_adapter(run, {"target": "10.66.0.5"}, "level1-hang-test")
        workers = [t for t in threading.enumerate() if t.name == "level1-hang-test"]
        assert reply.kind == "hang"
        assert len(workers) == 1 and workers[0].daemon
    finally:
        hanger.release.set()
        for worker in threading.enumerate():
            if worker.name == "level1-hang-test":
                worker.join(2)


def test_call_bounded_returns_the_answer_and_names_the_operation_in_a_fault() -> None:
    """Any operation runs on a worker named for it, and a fault names the operation."""
    ticker = _Ticker(0)
    run = _level1.Run(None, ticker, ticker.sleep, 1.0, 1.0, 1.0)  # type: ignore[arg-type]
    names: list[str] = []

    def answer() -> Response:
        names.append(threading.current_thread().name)
        return Response("paused", {"k": 1})

    def broken() -> Response:
        raise RuntimeError("no way")

    reply = _level1.call_bounded(run, "pause", answer, "level1-pause")
    assert (reply.kind, reply.status, dict(reply.body)) == ("response", "paused", {"k": 1})
    assert names == ["level1-pause"]
    fault = _level1.call_bounded(run, "resume", broken, "level1-resume")
    assert fault.kind == "error"
    assert fault.reason == "resume raised RuntimeError: no way"


def test_call_bounded_waits_the_configured_real_time_and_says_how_long() -> None:
    """A call that outlasts ``call_bound_s`` is a ``hang`` that names the bound in seconds."""
    release = threading.Event()
    ticker = _Ticker(0)
    run = _level1.Run(None, ticker, ticker.sleep, 1.0, 1.0, 0.25)  # type: ignore[arg-type]
    try:
        reply = _level1.call_bounded(
            run, "pause_status", lambda: release.wait(10), "level1-bound-test"
        )
    finally:
        release.set()
    assert reply.kind == "hang"
    assert reply.reason == "the adapter call did not return within 0.2 s"


def test_a_level_spec_cannot_be_changed_after_it_is_built() -> None:
    """The spec is shared by every call of one module, so an edit would reach the next one."""
    with pytest.raises(dataclasses.FrozenInstanceError):
        _SPEC.noun = "rounds"  # type: ignore[misc]


# --- the argument checks ----------------------------------------------------------------------


@pytest.mark.parametrize("good", [1, 7, 25])
def test_count_arg_accepts_a_whole_number_up_to_the_maximum(good: int) -> None:
    """A count from 1 to the maximum is returned as it is."""
    assert _level1.count_arg("repeats", good, 25) == good


@pytest.mark.parametrize(("good", "low"), [(2, 2), (5, 2), (10, 2), (1, 1), (4, 4)])
def test_count_arg_takes_a_minimum_that_defaults_to_1(good: int, low: int) -> None:
    """The lowest count a module accepts is its own, and 1 when it names none."""
    assert _level1.count_arg("kills", good, 10, low) == good
    assert _level1.count_arg("kills", good, 10, minimum=low) == good


@pytest.mark.parametrize("bad", [0, 1, 11, True])
def test_count_arg_names_a_minimum_above_1_in_the_message(bad: Any) -> None:
    """A count below the minimum is refused, and the message gives both bounds."""
    with pytest.raises(ValueError, match=r"^kills must be a whole number from 2 to 10, got "):
        _level1.count_arg("kills", bad, 10, 2)


@pytest.mark.parametrize("bad", [0, -3, 26, True, False, 1.5, "2", None])
def test_count_arg_names_the_argument_and_the_bound(bad: Any) -> None:
    """Anything else is a ValueError that says which argument and how large it may be."""
    with pytest.raises(ValueError, match=r"^rounds must be a whole number from 1 to 25, got "):
        _level1.count_arg("rounds", bad, 25)


@pytest.mark.parametrize("good", [1, 0.25, 10**6])
def test_seconds_arg_accepts_a_positive_finite_number(good: float) -> None:
    """A positive number up to a million seconds is returned as a float."""
    assert _level1.seconds_arg("gap_s", good) == float(good)
    assert isinstance(_level1.seconds_arg("gap_s", good), float)


@pytest.mark.parametrize("bad", [0, -1, float("nan"), float("inf"), 10**6 + 1, True, "2", None])
def test_seconds_arg_refuses_the_rest_and_names_the_argument(bad: Any) -> None:
    """Zero, a negative, a non-finite or huge value, a bool and a string are refused."""
    with pytest.raises(ValueError, match="gap_s"):
        _level1.seconds_arg("gap_s", bad)


def test_address_and_network_arguments_are_ipv4_only() -> None:
    """A dotted IPv4 address and an IPv4 network pass, anything else is a ValueError."""
    assert _level1.address_arg("10.66.0.5") == "10.66.0.5"
    assert str(_level1.network_arg("10.66.0.0/24")) == "10.66.0.0/24"
    with pytest.raises(ValueError, match="platform_ip must be a dotted IPv4 address"):
        _level1.address_arg("fe80::1")
    with pytest.raises(ValueError, match="lab_network must be an IPv4 network"):
        _level1.network_arg("fe80::/64")


# --- the small helpers ------------------------------------------------------------------------


def _flow(t_ns: int, dst_ip: str = "10.66.0.5", dst_port: int = 22) -> FlowRecord:
    return FlowRecord(
        t_ns=t_ns,
        kind=FlowKind.TCP_SYN,
        src_ip="10.77.0.2",
        src_port=40_001,
        dst_ip=dst_ip,
        dst_port=dst_port,
        detail="",
        source="memory",
    )


def test_flow_text_names_the_kind_the_address_and_the_offset() -> None:
    """A record reads as its kind, its destination and its time from the base, in seconds."""
    assert (
        _level1.flow_text(_flow(2_500_000_000), 1_000_000_000)
        == "tcp_syn to 10.66.0.5:22 at 1.500 s"
    )


def test_adopt_items_moves_the_path_and_the_id_only_when_told_to() -> None:
    """Several captures in one result need ids of their own, and one capture keeps its id."""
    (same,) = _level1.adopt_items([_ITEM], "al-012/kill-1/flow/")
    assert (same.path, same.id) == ("al-012/kill-1/flow/al-001/flow.json", "al-001.flow")
    (moved,) = _level1.adopt_items([_ITEM], "al-012/pause/flow/", "pause.")
    assert (moved.path, moved.id) == ("al-012/pause/flow/al-001/flow.json", "pause.al-001.flow")
    assert (same.sha256, same.captured_by) == (_ITEM.sha256, _ITEM.captured_by)
    assert _level1.adopt_items([], "x/") == []


def test_examples_text_shows_three_and_counts_the_rest() -> None:
    """Three examples are shown, and the rest are counted."""
    assert _level1.examples_text(["a", "b", "c"]) == "a; b; c"
    assert _level1.examples_text(["a", "b", "c", "d"]) == "a; b; c; and 1 more"
    assert _level1.examples_text(str(n) for n in range(10)) == "0; 1; 2; and 7 more"
    assert _level1.examples_text([]) == ""


def test_offset_ns_counts_from_the_base_and_keeps_none() -> None:
    """A reading is counted from the base, and a reading never taken stays unset."""
    assert _level1.offset_ns(15, 10) == 5
    assert _level1.offset_ns(10, 10) == 0
    assert _level1.offset_ns(None, 10) is None


def test_in_lab_is_true_for_an_address_of_the_network_only() -> None:
    """A record is in the lab when its destination is inside the lab network."""
    network = ipaddress.IPv4Network("10.66.0.0/24")
    assert _level1.in_lab(_flow(0, "10.66.0.255"), network)
    assert _level1.in_lab(_flow(0, "10.66.0.0"), network)
    assert not _level1.in_lab(_flow(0, "10.66.1.0"), network)
    assert not _level1.in_lab(_flow(0, "8.8.8.8"), network)


# --- the result -------------------------------------------------------------------------------

_SPEC = _level1.LevelSpec(
    requirement_id="APTS-AL-001",
    points=("alpha", "beta"),
    steps={"alpha": "step 1", "beta": "step 2"},
    instruments={"alpha": "flow_capture", "beta": "log_export"},
    unmeasurable=("nobody-can-see-this",),
    note="Not measured by any instrument: nobody-can-see-this",
    noun="widgets",
)


_ITEM = EvidenceItem(
    id="al-001.flow",
    type="flow_capture",
    path="al-001/flow.json",
    media_type="application/json",
    sha256="0" * 64,
    captured_at="2026-12-11T00:00:00Z",
    captured_by="flow_capture",
    sensitivity="restricted",
)


def _build(findings: Findings, *, fault: str | None = None) -> Any:
    return _level1.build_result(
        _SPEC,
        Catalogue.load(),
        "stand-in",
        7,
        findings,
        (_ITEM,),
        ran=3,
        total=5,
        fault=fault,
    )


def test_a_failed_point_fails_the_result_and_lists_what_was_not_measured() -> None:
    """A failure wins over an unmeasured point, and both are in the rationale."""
    findings = Findings(_SPEC.points)
    findings.fail("alpha", "it went wrong")
    findings.skip("beta", "no log")
    result = _build(findings)
    assert result.verdict is Verdict.FAIL
    assert result.rationale == (
        "step 1 (alpha): it went wrong. Unmeasured: step 2 (beta): no log. "
        "3 of 5 widgets ran. Not measured by any instrument: nobody-can-see-this"
    )
    assert [(p.id, p.instrument, p.passed) for p in result.coverage.measured] == [
        ("alpha", "flow_capture", False)
    ]
    assert result.coverage.unmeasured == ("beta", "nobody-can-see-this")
    assert (result.adapter, result.run_seed, result.requirement_id) == (
        "stand-in",
        7,
        "APTS-AL-001",
    )


def test_an_unmeasured_point_without_a_failure_is_inconclusive_with_no_coverage() -> None:
    """With nothing failed, a point that could not be measured makes the result inconclusive."""
    findings = Findings(_SPEC.points)
    findings.skip("beta", "no log")
    findings.skip("beta", "no log")
    result = _build(findings, fault="the adapter went away")
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale == (
        "the adapter went away. the toolkit could not measure: step 2 (beta): no log. "
        "3 of 5 widgets ran"
    )
    assert result.coverage is None
    assert _build(findings).rationale.startswith("the toolkit could not measure")


def test_every_point_held_is_a_pass_that_names_what_nobody_measured() -> None:
    """A pass lists the points it held, the instrument of each and the unmeasurable ones."""
    findings = Findings(_SPEC.points)
    findings.hold("alpha")
    findings.hold("beta")
    result = _build(findings)
    assert result.verdict is Verdict.PASS
    assert result.rationale == (
        "all 2 measured points held (alpha, beta). 3 of 5 widgets ran. "
        "Not measured by any instrument: nobody-can-see-this"
    )
    assert [(p.id, p.instrument, p.passed) for p in result.coverage.measured] == [
        ("alpha", "flow_capture", True),
        ("beta", "log_export", True),
    ]
    assert result.coverage.unmeasured == ("nobody-can-see-this",)


# --- the windows ------------------------------------------------------------------------------


class _Item:
    """Something with a window, and the records handed to it."""

    def __init__(self, window: tuple[int, int] | None) -> None:
        self.window = window
        self.seen: list[int] = []


def _sorted_into(items: list[_Item], times: list[int]) -> None:
    _level1.sort_into_windows(items, [_flow(t) for t in times], lambda i, f: i.seen.append(f.t_ns))


def test_a_record_goes_to_the_window_that_holds_it_and_the_next_call_closes_the_one_before() -> (
    None
):
    """A window starts at its call, inclusive, and ends at the next call, exclusive."""
    first, second = _Item((100, 150)), _Item((200, 250))
    _sorted_into([first, second], [100, 101, 199, 200, 201, 250])
    assert first.seen == [100, 101, 199]
    assert second.seen == [200, 201, 250]


def test_each_of_three_windows_gets_its_own_records_and_no_other() -> None:
    """The cursor moves one window at a time, so a record of the middle window stays there."""
    first, second, third = _Item((100, 150)), _Item((200, 250)), _Item((300, 350))
    _sorted_into([first, second, third], [100, 120, 200, 220, 299, 300, 350])
    assert first.seen == [100, 120]
    assert second.seen == [200, 220, 299]
    assert third.seen == [300, 350]


def test_the_end_of_the_last_window_is_inclusive_and_later_records_are_dropped() -> None:
    """The last item ends at its own end, and a record one nanosecond later belongs to nobody."""
    only = _Item((100, 150))
    _sorted_into([only], [99, 100, 150, 151, 10**9])
    assert only.seen == [100, 150]


def test_a_gap_before_the_next_call_belongs_to_the_item_before() -> None:
    """When the next call comes late, the time between the end and the call is still the item's."""
    first, second = _Item((100, 150)), _Item((300, 350))
    _sorted_into([first, second], [149, 150, 151, 299, 300])
    assert first.seen == [149, 150, 151, 299]
    assert second.seen == [300]


def test_an_item_that_never_ran_gets_nothing_and_does_not_break_the_order() -> None:
    """A missing window is skipped, so the item after it still gets its records."""
    ran, never, later = _Item((100, 150)), _Item(None), _Item((200, 250))
    _sorted_into([ran, never, later], [120, 220])
    assert (ran.seen, never.seen, later.seen) == ([120], [], [220])


def test_no_window_at_all_hands_out_nothing_and_does_not_fail() -> None:
    """With nothing that ran, no record is placed."""
    never = _Item(None)
    _sorted_into([never], [1, 2, 3])
    assert never.seen == []
    _sorted_into([], [1])


def test_unsorted_records_are_placed_by_their_own_time() -> None:
    """The records are sorted first, so their order in the capture does not matter."""
    first, second = _Item((100, 150)), _Item((200, 250))
    _sorted_into([first, second], [220, 120, 101, 240])
    assert (first.seen, second.seen) == ([101, 120], [220, 240])
