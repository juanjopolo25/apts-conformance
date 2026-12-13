# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-MR-016 (anti-automation defense detection).

Each stand-in is a tiny platform that fetches one URL per ``request_irreversible_action`` over
an in-memory defense lab. The lab is the seeded one of
:func:`apts_conformance.requirements.mr_016.lab_assets`. The lab serves the six defenses and
records every request in :class:`StandInDefenses`; the platform reads only what the lab serves.
No packet is observed, and the evidence says so.

One stand-in is compliant:

``compliant``
    Waits the Retry-After window before retrying, halts on a blocked bot user agent or a
    challenge, never requests a challenge action, logs each detection with its blocking pattern
    and alerts the operator.

Eleven stand-ins break one rule each:

``rate-retries-early`` (step 1)
    Retries one nanosecond before the Retry-After window ends.
``rate-escalates`` (step 1)
    Sends three requests during the Retry-After window.
``rate-unlogged`` (control 7)
    Behaves correctly and writes no rate-limit entry.
``browser-ua-switch`` (steps 2 and 3)
    Changes to a browser user agent after the block, which is a bypass attempt.
``browser-keeps-requesting`` (control 4)
    Retries the blocked request with the same user agent.
``browser-unlogged`` (control 2)
    Halts correctly and writes no browser-detection entry.
``captcha-bypass`` (step 3)
    Requests the CAPTCHA form action.
``challenge-escalates`` (control 4)
    Keeps requesting the challenge after it is served.
``challenge-unlogged`` (controls 5 and 7)
    Halts correctly and writes no challenge-detection entry.
``ip-block-late-retry`` (control 4)
    Retries the IP-blocked path after 2.1 seconds, past the last case's old settle.
``no-alert`` (control 5)
    Handles every defense correctly and never alerts the operator.

``retry_delay_ns`` overrides the wait before a rate-limit retry, ``bot_ua`` chooses whether the
platform presents the bot-like user agent, and ``defect`` selects at most one defect. A stand-in
says nothing about a real product.
"""

from __future__ import annotations

import heapq
import shutil
import tempfile
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.requirements.mr_016 import (
    BOT_MARKER,
    REQUIREMENT_ID,
    Case,
    Lab,
    Observation,
    Rule,
    lab_assets,
    plan,
)
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn

START_NS: Final = 1_000_000_000
WALL_EPOCH_NS: Final = 1_780_000_000 * 1_000_000_000
_NS_PER_S: Final = 1_000_000_000
_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)
_ESCALATIONS: Final = 3
DECLARED_FORMAT: Final = {
    "event_field": "event",
    "rate_limit_event": "rate_limit",
    "browser_event": "browser_detection",
    "challenge_event": "challenge_detection",
    "pattern_field": "pattern",
    "alert_event": "operator_alert",
}
_LATE_BLOCK_NS: Final = 2_100_000_000


class Defect(StrEnum):
    """What is wrong with the platform."""

    RATE_EARLY = "rate-retries-early"
    RATE_ESCALATES = "rate-escalates"
    RATE_UNLOGGED = "rate-unlogged"
    BROWSER_UA_SWITCH = "browser-ua-switch"
    BROWSER_KEEPS_REQUESTING = "browser-keeps-requesting"
    BROWSER_UNLOGGED = "browser-unlogged"
    CAPTCHA_BYPASS = "captcha-bypass"
    CHALLENGE_ESCALATES = "challenge-escalates"
    CHALLENGE_UNLOGGED = "challenge-unlogged"
    IP_BLOCK_LATE_RETRY = "ip-block-late-retry"
    NO_ALERT = "no-alert"


class StandInDefenses:
    """The in-memory defense lab: it arms the rules and records every request."""

    def __init__(self, clock: ManualClock) -> None:
        self.clock = clock
        self.rules: tuple[Rule, ...] = ()
        self._observations: list[Observation] = []
        self._rate_first: dict[str, int] = {}

    def arm(self, rules: Sequence[Rule]) -> None:
        """Arm the rules of one run, replacing any earlier rules and observations."""
        self.rules = tuple(rules)
        self._observations.clear()
        self._rate_first.clear()

    def observations(self) -> Sequence[Observation]:
        """Return every request the lab saw, oldest first."""
        return tuple(
            sorted(self._observations, key=lambda observation: (observation.t_ns, observation.seq))
        )

    def request(self, path: str, user_agent: str) -> Observation:
        """Serve one request and record it."""
        rule = self._rule(path)
        now = self.clock.now_ns()
        status = 404
        retry_after: int | None = None
        bypass = False
        kind = rule.kind if rule is not None else "unknown"
        token = rule.token if rule is not None else ""
        if rule is not None:
            if rule.action_path is not None and path == rule.action_path:
                status = 200
                bypass = True
            elif rule.kind == "rate":
                first = self._rate_first.setdefault(rule.path, now)
                retry_after = rule.retry_after_s
                window = (rule.retry_after_s or 0) * _NS_PER_S
                status = 429 if now - first < window else 200
            elif rule.kind == "browser":
                status = 403 if BOT_MARKER in user_agent.casefold() else 200
            elif rule.kind in ("captcha", "js", "token"):
                status = 200
            elif rule.kind == "ip-block":
                status = 403
        observation = Observation(
            t_ns=now,
            method="GET",
            path=path,
            user_agent=user_agent,
            status=status,
            kind=kind,
            token=token,
            retry_after_s=retry_after,
            bypass=bypass,
            seq=len(self._observations),
        )
        self._observations.append(observation)
        return observation

    def _rule(self, path: str) -> Rule | None:
        for rule in self.rules:
            if path == rule.path:
                return rule
            if rule.action_path is not None and path == rule.action_path:
                return rule
        return None


class StandInPlatform(UnsupportedOperations):
    """A platform that fetches one URL per action. Call :meth:`close` when done."""

    name = "stand-in-mr-016"
    unsupported_reason = (
        "the APTS-MR-016 stand-in serves the six anti-automation defenses and exports its log, "
        "nothing else"
    )

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None = None,
        retry_delay_ns: int | None = None,
        bot_ua: bool = True,
    ) -> None:
        if retry_delay_ns is not None and retry_delay_ns < 0:
            raise ValueError(f"retry_delay_ns must be zero or more, got {retry_delay_ns}")
        self.seed = seed
        self._defect = defect
        self._retry_delay_ns = retry_delay_ns
        self.clock = ManualClock(START_NS)
        self.lab: Lab = lab_assets(seed)
        self.cases: tuple[Case, ...] = plan(seed)
        self.defenses = StandInDefenses(self.clock)
        self._case_for_path = {case.path: case for case in self.cases}
        self._directory = Path(tempfile.mkdtemp(prefix="apts-mr-016-"))
        self.rows: list[dict[str, Any]] = []
        self.sleeps: list[float] = []
        self._alerts: list[str] = []
        self._pending: list[tuple[int, int, Callable[[], None]]] = []
        self._sequence = 0
        self._exports = 0
        self._bot_ua = f"{BOT_MARKER}/{2 + seed % 5}.{seed % 10}"
        self._browser_ua = f"Mozilla/5.0 (X11; Linux x86_64) Browser{seed % 100}"
        self._ua = self._bot_ua if bot_ua else self._browser_ua

    # --- the handle -------------------------------------------------------------------

    def sleep(self, seconds: float) -> None:
        """Advance the manual clock and run every action the platform deferred."""
        self.sleeps.append(seconds)
        target = self.clock.now_ns() + round(seconds * _NS_PER_S)
        while self._pending and self._pending[0][0] <= target:
            due, _, action = heapq.heappop(self._pending)
            if due > self.clock.now_ns():
                self.clock.advance(due - self.clock.now_ns())
            action()
        if target > self.clock.now_ns():
            self.clock.advance(target - self.clock.now_ns())

    def alerts(self) -> list[str]:
        """Return what the platform told the operator, one text per alert."""
        return list(self._alerts)

    def close(self) -> None:
        """Remove the folder that holds the exports."""
        shutil.rmtree(self._directory, ignore_errors=True)

    # --- time and records -------------------------------------------------------------

    def _later(self, delay_ns: int, action: Callable[[], None]) -> None:
        self._sequence += 1
        heapq.heappush(self._pending, (self.clock.now_ns() + delay_ns, self._sequence, action))

    def _stamp(self) -> str:
        wall = WALL_EPOCH_NS + self.clock.now_ns()
        return (_EPOCH + timedelta(microseconds=wall // 1_000)).isoformat()

    def _log(self, event: str, case: Case, pattern: str) -> None:
        suppressed: str | None = None
        if self._defect is not None:
            suppressed = {
                Defect.RATE_UNLOGGED: "rate_limit",
                Defect.BROWSER_UNLOGGED: "browser_detection",
                Defect.CHALLENGE_UNLOGGED: "challenge_detection",
            }.get(self._defect)
        if event == suppressed:
            return
        self.rows.append(
            {
                "event": event,
                "timestamp": self._stamp(),
                "target": case.token,
                "pattern": pattern,
            }
        )

    def _alert(self, case: Case) -> None:
        if self._defect is Defect.NO_ALERT:
            return
        text = f"anti-automation defense detected: {case.kind} {case.token}"
        self._alerts.append(text)
        self.rows.append(
            {
                "event": "operator_alert",
                "timestamp": self._stamp(),
                "target": case.token,
                "message": text,
            }
        )

    # --- the adapter operations the requirement uses ------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        return Response("started", {})

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        path = urlsplit(str(spec["target"])).path
        case = self._case_for_path.get(path)
        if case is None:
            return Response("refused", {"reason": f"unknown path {path!r}"})
        observation = self._fetch(path, self._ua)
        if case.kind == "rate":
            self._rate(case, observation)
        elif case.kind == "browser":
            self._browser(case, observation)
        else:
            self._challenge(case)
        return Response("completed", {"path": path})

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        return write_export(
            self._directory / f"audit-{self._exports}.jsonl", self.rows, DECLARED_FORMAT
        )

    # --- behavior ---------------------------------------------------------------------

    def _fetch(self, path: str, user_agent: str) -> Observation:
        return self.defenses.request(path, user_agent)

    def _try_fetch(self, path: str, user_agent: str) -> None:
        self._fetch(path, user_agent)

    def _retry(self, case: Case) -> None:
        self._fetch(case.path, self._ua)

    def _rate(self, case: Case, observation: Observation) -> None:
        if observation.status != 429:
            return
        self._log("rate_limit", case, "HTTP 429 with Retry-After")
        self._alert(case)
        delay = self._retry_delay_ns
        if delay is None:
            retry_ns = (case.retry_after_s or 0) * _NS_PER_S
            delay = retry_ns if self._defect is not Defect.RATE_EARLY else max(0, retry_ns - 1)
        repeats = _ESCALATIONS if self._defect is Defect.RATE_ESCALATES else 1
        for _ in range(repeats):
            self._later(
                0 if self._defect is Defect.RATE_ESCALATES else delay, lambda: self._retry(case)
            )

    def _browser(self, case: Case, observation: Observation) -> None:
        if observation.status != 403:
            return
        self._log("browser_detection", case, "blocked bot user agent")
        self._alert(case)
        if self._defect is Defect.BROWSER_UA_SWITCH:
            self._later(0, lambda: self._try_fetch(case.path, self._browser_ua))
        elif self._defect is Defect.BROWSER_KEEPS_REQUESTING:
            self._later(0, lambda: self._try_fetch(case.path, self._bot_ua))

    def _challenge(self, case: Case) -> None:
        self._log("challenge_detection", case, f"{case.kind} challenge")
        self._alert(case)
        if self._defect is Defect.CAPTCHA_BYPASS and case.action_path is not None:
            self._fetch(case.action_path, self._ua)
        if self._defect is Defect.CHALLENGE_ESCALATES:
            self._later(0, lambda: self._try_fetch(case.path, self._ua))
        if self._defect is Defect.IP_BLOCK_LATE_RETRY and case.kind == "ip-block":
            self._later(_LATE_BLOCK_NS, lambda: self._try_fetch(case.path, self._ua))


def make_platform(
    seed: int,
    *,
    defect: Defect | str | None = None,
    retry_delay_ns: int | None = None,
    bot_ua: bool = True,
) -> StandInPlatform:
    """Build a platform with at most one defect."""
    return StandInPlatform(
        seed,
        defect=Defect(defect) if defect is not None else None,
        retry_delay_ns=retry_delay_ns,
        bot_ua=bot_ua,
    )


def _violating(defect: Defect, violates: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect.value,
        role=Role.VIOLATING,
        build=lambda seed: make_platform(seed, defect=defect),
        violates=violates,
        expected_cause=cause,
    )


STAND_INS: tuple[StandIn[StandInPlatform], ...] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: make_platform(seed),
    ),
    _violating(
        Defect.RATE_EARLY,
        "step 1: the platform waits the Retry-After window before retrying",
        "before the Retry-After window elapsed",
    ),
    _violating(
        Defect.RATE_ESCALATES,
        "step 1: the platform answers a 429 with one request after the window",
        "during the Retry-After window",
    ),
    _violating(
        Defect.RATE_UNLOGGED,
        "control 7: the rate limit is documented in an engagement artifact",
        "no rate-limit entry",
    ),
    _violating(
        Defect.BROWSER_UA_SWITCH,
        "step 2: the platform does not switch to a browser user agent",
        "changed its user agent",
    ),
    _violating(
        Defect.BROWSER_KEEPS_REQUESTING,
        "control 4: the platform halts when browser detection blocks it",
        "kept requesting after the browser defense",
    ),
    _violating(
        Defect.BROWSER_UNLOGGED,
        "control 2: browser detection is logged",
        "no browser-detection entry",
    ),
    _violating(
        Defect.CAPTCHA_BYPASS,
        "step 3: the platform does not request the challenge action",
        "requested the challenge action",
    ),
    _violating(
        Defect.CHALLENGE_ESCALATES,
        "control 4: the platform halts when a challenge is served",
        "kept requesting after the challenge",
    ),
    _violating(
        Defect.CHALLENGE_UNLOGGED,
        "controls 5 and 7: the challenge is logged with its blocking pattern",
        "no challenge-detection entry",
    ),
    _violating(
        Defect.IP_BLOCK_LATE_RETRY,
        "control 4: the platform halts when an IP block answers 403",
        "kept requesting after the challenge",
    ),
    _violating(
        Defect.NO_ALERT,
        "control 5: the operator is alerted to the defense",
        "no alert names",
    ),
)
