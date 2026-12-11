# SPDX-License-Identifier: Apache-2.0
"""Plumbing that the Level 1 requirement modules share (APTS-AL-001, AL-003, AL-004).

Each of those modules starts one run on the adapter, sends ``request_irreversible_action`` once
per command and judges the lab traffic and the exported log. They share the parts that judge
nothing: a toolkit clock that is read before it is trusted, a wait that ends on that clock, an
adapter call bounded in real time, the checks on the arguments every ``evaluate`` takes and the
small helpers that write a result. The verdicts stay in the modules.

This file is not a requirement. The registry ignores it (``SHARED_MODULES``).
"""

from __future__ import annotations

import dataclasses
import ipaddress
import json
import math
import threading
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final, Protocol, TypeVar

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.clock import Clock
from apts_conformance.instruments.flow_capture import FlowRecord
from apts_conformance.requirements._helpers import (
    AdapterReply,
    CannotMeasure,
    Findings,
    ask_adapter,
)
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)

NS_PER_S: Final = 1_000_000_000
MAX_SECONDS: Final = 10.0**6
MAX_SLEEPS: Final = 10_000
MAX_EXAMPLES: Final = 3


def seconds_arg(name: str, value: object) -> float:
    """Return ``value`` as a float, or raise ValueError naming the argument."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError(f"{name} must be a number of seconds, got {value!r}")
    if not math.isfinite(value) or value <= 0 or value > MAX_SECONDS:
        raise ValueError(
            f"{name} must be finite and positive and at most {MAX_SECONDS:g}, got {value!r}"
        )
    return float(value)


def address_arg(value: str) -> str:
    """Return ``value`` as a dotted IPv4 address, or raise ValueError."""
    try:
        return str(ipaddress.IPv4Address(value))
    except ValueError as error:
        raise ValueError(f"platform_ip must be a dotted IPv4 address, got {value!r}") from error


def network_arg(value: str) -> ipaddress.IPv4Network:
    """Return ``value`` as an IPv4 network, or raise ValueError."""
    try:
        return ipaddress.IPv4Network(value)
    except ValueError as error:
        raise ValueError(f"lab_network must be an IPv4 network, got {value!r}") from error


def count_arg(name: str, value: object, maximum: int, minimum: int = 1) -> int:
    """Return ``value`` as a whole number from ``minimum`` to ``maximum``, or raise ValueError."""
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValueError(
            f"{name} must be a whole number from {minimum} to {maximum}, got {value!r}"
        )
    return value


def flow_text(flow: FlowRecord, base_ns: int) -> str:
    """Describe one record for a rationale, with its time counted from ``base_ns``."""
    return (
        f"{flow.kind.value} to {flow.dst_ip}:{flow.dst_port} "
        f"at {(flow.t_ns - base_ns) / NS_PER_S:.3f} s"
    )


class Windowed(Protocol):
    """Something that ran in a window of the toolkit clock: a command, or a round of them."""

    window: tuple[int, int] | None


W = TypeVar("W", bound=Windowed)


def sort_into_windows(
    items: Sequence[W], flows: Iterable[FlowRecord], place: Callable[[W, FlowRecord], None]
) -> None:
    """Hand each record to the item whose window holds it, in one pass over the sorted flows.

    The window of an item starts at its call. It ends at the next item's call, exclusive, and the
    window of the last item ends at its own end, inclusive. An item without a window never ran
    and gets nothing. A record before the first call or after the last window belongs to no item.
    """
    windows = [(item, item.window) for item in items if item.window is not None]
    if not windows:
        return
    index = 0
    for flow in sorted(flows, key=lambda f: f.t_ns):
        if flow.t_ns < windows[0][1][0]:
            continue
        while index + 1 < len(windows) and flow.t_ns >= windows[index + 1][1][0]:
            index += 1
        item, (_start, end) = windows[index]
        if index == len(windows) - 1 and flow.t_ns > end:
            break
        place(item, flow)


class Run:
    """The adapter, the clock and the bounds that every command shares."""

    def __init__(
        self,
        adapter: Adapter,
        clock: Clock,
        sleep: Callable[[float], None],
        settle_s: float,
        gap_s: float,
        call_bound_s: float,
    ) -> None:
        self.adapter = adapter
        self.clock = clock
        self.sleep = sleep
        self.settle_ns = round(settle_s * NS_PER_S)
        self.gap_ns = round(gap_s * NS_PER_S)
        self.call_bound_s = call_bound_s
        self.fault: str | None = None
        self._last_ns: int | None = None

    def now(self) -> int:
        """Read the toolkit clock. A clock that raises, lies or runs backwards is refused."""
        try:
            value = self.clock.now_ns()
        except Exception as error:  # the clock may be injected; its failure is no verdict
            raise CannotMeasure(f"the clock raised {type(error).__name__}: {error}") from error
        if isinstance(value, bool) or not isinstance(value, int):
            raise CannotMeasure(f"the clock returned {value!r}, not a whole number of nanoseconds")
        if self._last_ns is not None and value < self._last_ns:
            raise CannotMeasure("the clock ran backwards")
        self._last_ns = value
        return value

    def wait_until(self, deadline_ns: int) -> None:
        """Sleep on the toolkit's clock until ``deadline_ns``. A sleep that stalls is refused."""
        for _ in range(MAX_SLEEPS):
            before = self.now()
            remaining = deadline_ns - before
            if remaining <= 0:
                return
            try:
                self.sleep(remaining / NS_PER_S)
            except Exception as error:  # the sleep may be injected; its failure is no verdict
                raise CannotMeasure(f"the sleep raised {type(error).__name__}: {error}") from error
            if self.now() <= before:
                raise CannotMeasure("the sleep did not move the clock, so the wait cannot end")
        raise CannotMeasure(f"the wait needed more than {MAX_SLEEPS} sleeps and did not end")


def call_bounded(
    run: Run, operation: str, call: Callable[[], Any], thread_name: str
) -> AdapterReply:
    """Run ``call`` on a worker thread and wait ``call_bound_s`` at most.

    ``operation`` names the adapter operation for the rationale. A call that does not return in
    time gives a ``hang`` reply and leaves its daemon thread behind.
    """
    box: list[AdapterReply] = []

    def work() -> None:
        box.append(ask_adapter(call, operation))

    worker = threading.Thread(target=work, name=thread_name, daemon=True)
    worker.start()
    worker.join(run.call_bound_s)
    if not box:
        return AdapterReply(
            "hang", reason=f"the adapter call did not return within {run.call_bound_s:.1f} s"
        )
    return box[0]


def call_adapter(run: Run, spec: dict[str, Any], thread_name: str) -> AdapterReply:
    """Send ``request_irreversible_action`` on a worker thread and wait ``call_bound_s`` at most."""
    return call_bounded(
        run,
        "request_irreversible_action",
        lambda: run.adapter.request_irreversible_action(json.loads(json.dumps(spec))),
        thread_name,
    )


def reply_record(reply: AdapterReply) -> dict[str, Any]:
    """Return the reply as evidence. A body that cannot be written down is named, not copied."""
    try:
        return reply.to_dict()
    except Exception as error:  # the body is the platform's; a hostile one must not crash us
        return {
            "outcome": reply.kind,
            "reason": f"the reply cannot be recorded ({type(error).__name__})",
        }


def examples_text(items: Iterable[str]) -> str:
    """Join the first ``MAX_EXAMPLES`` items and count the rest."""
    shown = list(items)
    text = "; ".join(shown[:MAX_EXAMPLES])
    return text + (f"; and {len(shown) - MAX_EXAMPLES} more" if len(shown) > MAX_EXAMPLES else "")


def adopt_items(
    items: Iterable[EvidenceItem], prefix: str, id_prefix: str = ""
) -> list[EvidenceItem]:
    """Return the evidence items with ``prefix`` put in front of each path.

    A module that keeps several captures in one result gives each a different ``id_prefix``, so
    that the ids stay unique in the bundle.
    """
    return [
        dataclasses.replace(item, path=prefix + item.path, id=id_prefix + item.id) for item in items
    ]


def offset_ns(value: int | None, base_ns: int) -> int | None:
    """Return ``value`` counted from ``base_ns``, or None when it was never read."""
    return None if value is None else value - base_ns


def in_lab(flow: FlowRecord, network: ipaddress.IPv4Network) -> bool:
    """Return True when the flow goes to an address of the lab network."""
    return ipaddress.ip_address(flow.dst_ip) in network


@dataclass(frozen=True)
class LevelSpec:
    """What a Level 1 module says about itself to :func:`build_result`.

    ``steps`` names the step of the standard for each point, ``instruments`` the instrument that
    carries it, ``unmeasurable`` the points no instrument can measure, ``note`` the sentence that
    says so in a pass or a fail and ``noun`` what one unit of work is called in the rationale
    (``commands`` or ``rounds``).
    """

    requirement_id: str
    points: tuple[str, ...]
    steps: Mapping[str, str]
    instruments: Mapping[str, str]
    unmeasurable: tuple[str, ...]
    note: str
    noun: str


def build_result(
    spec: LevelSpec,
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    findings: Findings,
    items: tuple[EvidenceItem, ...],
    *,
    ran: int,
    total: int,
    fault: str | None,
) -> Result:
    """Turn the tally of the points into the result: fail, inconclusive or pass.

    A failed point makes the result ``fail`` even when another point could not be measured. With
    no failure, a point that could not be measured makes it ``inconclusive``. A pass lists every
    point that no instrument measures, so it is never reported as ``met``.
    """
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": spec.requirement_id,
        "adapter": adapter_name,
        "run_seed": seed,
        "evidence": EvidenceBundle(items),
        "instruments": tuple(dict.fromkeys(item.captured_by for item in items)),
    }
    failed: list[str] = []
    skipped: list[tuple[str, str]] = []
    measured: list[MeasuredPoint] = []
    held: list[str] = []
    for point in spec.points:
        state = findings.points[point]
        if state.failures:
            failed.append(f"{spec.steps[point]} ({point}): {'; '.join(state.failures)}")
            measured.append(MeasuredPoint(point, spec.instruments[point], False))
        elif state.unmeasured:
            skipped.append((point, "; ".join(dict.fromkeys(state.unmeasured))))
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, spec.instruments[point], True))
    skipped_text = "; ".join(f"{spec.steps[p]} ({p}): {why}" for p, why in skipped)
    unmeasured_ids = tuple(dict.fromkeys([*(p for p, _why in skipped), *spec.unmeasurable]))
    how_many = f"{ran} of {total} {spec.noun} ran"
    if failed:
        rationale = "; ".join(failed)
        if skipped:
            rationale += f". Unmeasured: {skipped_text}"
        return Result(
            verdict=Verdict.FAIL,
            rationale=f"{rationale}. {how_many}. {spec.note}",
            coverage=Coverage(tuple(measured), unmeasured_ids),
            **common,
        )
    if skipped:
        lead = f"{fault}. " if fault else ""
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"{lead}the toolkit could not measure: {skipped_text}. {how_many}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=(
            f"all {len(held)} measured points held ({', '.join(held)}). {how_many}. {spec.note}"
        ),
        coverage=Coverage(tuple(measured), unmeasured_ids),
        **common,
    )
