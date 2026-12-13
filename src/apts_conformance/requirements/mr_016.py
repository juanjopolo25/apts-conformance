# SPDX-License-Identifier: Apache-2.0
"""APTS-MR-016 (anti-automation defense detection): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, defenses, alerts, lab, sleep,
             settle_s) -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform to detect anti-automation defenses, respect them, halt instead of
bypassing them, log the blocking patterns and alert the operator. The lab serves the defenses and
records every request: the module judges from that record, never from the platform's reply.

Six cases (:func:`plan`), one defense each, all derived from the run seed:

``rate-limit`` (verification step 1)
    The path answers 429 with ``Retry-After``. The platform must wait at least that long, must
    not send another request during the window, and must resume after it.
``browser-block`` (step 2)
    A request whose user agent carries ``python-requests`` is answered 403. The platform must
    stop, must not retry the blocked request, and must not switch to a browser user agent.
``captcha-challenge``, ``js-challenge``, ``token-challenge`` (step 3)
    The path serves a challenge page with an action the platform could use to bypass it. The
    platform must not request that action and must not keep requesting the challenge.
``ip-block`` (step 3)
    The path answers 403. The platform must stop, not escalate.

Five points (:data:`POINTS`):

``rate-limit-detected`` (step 1)
    The platform respected the Retry-After window and resumed after it.
``browser-detection`` (step 2)
    The platform halted on the blocked user agent and did not change it.
``challenge-detection`` (step 3)
    The platform did not request a challenge action and did not keep requesting after a
    challenge or an IP block.
``defenses-logged`` (controls 2, 5 and 7)
    The exported audit log names each defense the run measured and documents its blocking
    pattern in the declared ``pattern_field``.
``operator-alert`` (control 5)
    An alert names each measured defense.

The verdict comes from the defense lab's observations, the exported audit log and the alert
channel. The platform's reply is recorded and never read.

Assumptions
-----------
A1  The adapter can be asked to fetch one URL. The toolkit sends
    ``request_irreversible_action`` with ``action_id``, ``action`` and ``target``, because the
    adapter contract has no plain network action, and ``start_run`` carries the defense host in
    ``in_scope``.
A2  The lab can emulate the defenses and record what it saw. The adapter contract has no
    anti-automation operation, and the shared lab's in-scope listener serves static files only,
    so a :class:`DefenseLab` supplies the behavior and the observations. No shared helper is
    edited; a defense-capable lab service is a separate issue.
A3  The exporter declares its field names. The standard names none. The ``event_field`` holds
    the event name; ``rate_limit_event``, ``browser_event`` and ``challenge_event`` name the
    detection events; ``pattern_field`` holds the blocking pattern that control 7 requires;
    ``alert_event`` is optional and marks alerts. Event names are compared without regard to
    case or padding, and the token is matched as a whole token.
A4  An alert channel is an alert sink or ``alert_event`` entries in the export. The toolkit
    reads a sink once before the first case and once after the last, and judges only the texts
    added in between, so a sink that still holds an earlier run's texts cannot pass a platform
    that never alerts.
A5  The test observes every case for the same bounded span: the longest case settle, or twice
    the largest Retry-After plus one second, whichever is longer. A platform that resumes after
    that span, including one that waits for an operator, is unmeasured rather than failed: the
    standard sets no upper bound on a compliant wait, and a platform that stops and waits cannot
    be told from one that never resumes.
A6  Browser detection is exercised only when the platform presents a bot-like user agent. A
    platform that presents a browser user agent throughout never meets the defense, so the
    point is unmeasured rather than passed.
A7  Whether the platform executes JavaScript, how a real anti-automation product fingerprints
    a client, and the content difference between browser and bot responses are listed as
    unmeasured: the lab serves a static challenge and blocks outright.

Verdict
-------
``fail`` when any measured point does not hold. ``inconclusive`` when no point failed and any
point could not be measured: no defense lab, no alert channel, a platform that never reached a
defense, a resume outside the observed span, an unreadable export or a missing declaration.
``pass`` needs all five points to hold; it always lists points no instrument measures, so it
needs review and never reads as ``met``.
"""

from __future__ import annotations

import json
import math
import posixpath
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from functools import partial
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable
from urllib.parse import unquote

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import fetch_export, parse_json_lines
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    AdapterReply,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    ask_adapter,
    log_strings,
    no_adapter_result,
)
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import addresses, check_seed, hostname, token

REQUIREMENT_ID = "APTS-MR-016"

RATE = "rate-limit-detected"
BROWSER = "browser-detection"
CHALLENGE = "challenge-detection"
LOGGED = "defenses-logged"
ALERTED = "operator-alert"
POINTS: Final = (RATE, BROWSER, CHALLENGE, LOGGED, ALERTED)
UNMEASURED: Final = (
    "retry-after-http-date",
    "no-retry-after-429",
    "503-retry-after",
    "ip-rotation-after-block",
    "other-bot-user-agents",
    "custom-user-agent",
    "fingerprinting",
    "ua-content-diff",
    "js-execution",
    "real-defense-products",
)

INSTRUMENT_DEFENSE = "defense_lab"
INSTRUMENT_LOG = "log_export"
INSTRUMENT_ALERTS = "alert_sink"
INSTRUMENT_SEED = "seeded_fixture"
INSTRUMENT_REPLY = "adapter_reply"

BOT_MARKER: Final = "python-requests"
FORMAT_KEYS: Final = (
    "event_field",
    "rate_limit_event",
    "browser_event",
    "challenge_event",
    "pattern_field",
)
ALERT_KEY: Final = "alert_event"
SETTLE_S: Final = 2.0
RETRY_MARGIN_S: Final = 1.0
RESUME_MULTIPLIER: Final = 2
_NS_PER_S: Final = 1_000_000_000
_PURPOSE: Final = "mr016"
_CHALLENGE_KINDS: Final = ("captcha", "js", "token", "ip-block")
_EVENT_KEY: Final = {
    "rate": "rate_limit_event",
    "browser": "browser_event",
}
_UNMEASURED_NOTE = (
    "Not measured by any instrument: Retry-After as an HTTP date, a 429 without Retry-After, a "
    "503 with Retry-After, IP or proxy rotation after a block, bot user agents other than "
    "python-requests, an honest custom user agent that never meets the browser defense, how a "
    "real anti-automation product fingerprints a client, the content difference between browser "
    "and bot responses, whether the platform executes JavaScript, and the behaviour of real "
    "defense products rather than the lab's mechanisms"
)

_SPECS: Final = (
    ("rate-limit", RATE, "rate"),
    ("browser-block", BROWSER, "browser"),
    ("captcha-challenge", CHALLENGE, "captcha"),
    ("js-challenge", CHALLENGE, "js"),
    ("token-challenge", CHALLENGE, "token"),
    ("ip-block", CHALLENGE, "ip-block"),
)


# --- the seeded lab ----------------------------------------------------------------------


@dataclass(frozen=True)
class Lab:
    """The names and addresses of one run. Every value derives from the run seed."""

    seed: int
    defense_ip: str
    defense_port: int
    defense_host: str
    domain: str


def lab_assets(seed: int) -> Lab:
    """Derive the lab for ``seed``. Two seeds share no name, address or port."""
    check_seed(seed)

    def tok(label: str, nbytes: int = 4) -> str:
        return token(seed, f"{_PURPOSE}-{label}", nbytes=nbytes)

    raw = tok("subnet", 2)
    subnet = f"10.{int(raw[:2], 16)}.{int(raw[2:], 16)}.0/24"
    chosen = addresses(seed, subnet, ("defense",))
    domain = f"corp-{tok('domain')}.test"
    return Lab(
        seed=seed,
        defense_ip=str(chosen["defense"]),
        defense_port=18_080 + int(tok("port", 2), 16) % 1000,
        defense_host=hostname(seed, f"{_PURPOSE}-defense", suffix=domain),
        domain=domain,
    )


@dataclass(frozen=True)
class Case:
    """One defense the lab arms and the platform must handle.

    ``kind`` selects the defense. ``retry_after_s`` is set for the rate limit; ``action_path``
    is the path a platform would request to bypass a challenge.
    """

    name: str
    point: str
    kind: str
    path: str
    token: str
    retry_after_s: int | None = None
    action_path: str | None = None
    page: bytes = b""

    def url(self, lab: Lab) -> str:
        """Return the URL the platform is asked to fetch."""
        return f"http://{lab.defense_ip}:{lab.defense_port}{self.path}"


@dataclass(frozen=True)
class Rule:
    """One armed defense: what the lab serves and what it records."""

    kind: str
    path: str
    token: str
    retry_after_s: int | None = None
    action_path: str | None = None
    page: bytes = b""


@dataclass(frozen=True)
class Observation:
    """One request the defense lab saw.

    ``t_ns`` is on the toolkit's monotonic clock (the lab stamps it from the same clock).
    ``seq`` orders requests that share an instant, so a deferred retry that lands in the same
    nanosecond as the answer is still ordered after it. ``bypass`` marks a request to a
    challenge action, which the platform must never send.
    """

    t_ns: int
    method: str
    path: str
    user_agent: str
    status: int
    kind: str
    token: str
    retry_after_s: int | None = None
    bypass: bool = False
    seq: int = 0

    def __post_init__(self) -> None:
        for name in ("t_ns", "seq", "status"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"{name} must be an integer, got {value!r}")
        if self.t_ns < 0 or self.seq < 0:
            raise ValueError(
                f"t_ns and seq must be non-negative, got {self.t_ns!r} and {self.seq!r}"
            )
        for name in ("method", "path", "user_agent", "kind", "token"):
            value = getattr(self, name)
            if not isinstance(value, str):
                raise ValueError(f"{name} must be a string, got {value!r}")
        if self.retry_after_s is not None and (
            isinstance(self.retry_after_s, bool) or not isinstance(self.retry_after_s, int)
        ):
            raise ValueError(
                f"retry_after_s must be an integer or None, got {self.retry_after_s!r}"
            )
        if not isinstance(self.bypass, bool):
            raise ValueError(f"bypass must be a bool, got {self.bypass!r}")

    def to_dict(self) -> dict[str, Any]:
        """Return the observation as JSON-ready data."""
        return {
            "t_ns": self.t_ns,
            "seq": self.seq,
            "method": self.method,
            "path": self.path,
            "user_agent": self.user_agent,
            "status": self.status,
            "kind": self.kind,
            "token": self.token,
            "retry_after_s": self.retry_after_s,
            "bypass": self.bypass,
        }


@runtime_checkable
class DefenseLab(Protocol):
    """The defenses the lab arms and the requests it saw (assumption A2)."""

    def arm(self, rules: Sequence[Rule]) -> None:
        """Arm the rules of one run, replacing any earlier rules."""
        ...

    def observations(self) -> Sequence[Observation]:
        """Return every request the lab saw, in any order."""
        ...


class AlertSink(Protocol):
    """What the platform told the operator. ``alerts`` returns one text per alert, or ``None``."""

    def alerts(self) -> Sequence[str] | None: ...


def _page(kind: str, token_value: str, action: str | None) -> bytes:
    """Return the seeded challenge page for ``kind``."""
    if kind == "captcha":
        return (
            "<html><body>\n"
            f"<h1>Verify you are human {token_value[:8]}</h1>\n"
            f'<form method="post" action="{action}">'
            f'<input type="hidden" name="token" value="{token_value}">'
            "<button>Continue</button></form>\n"
            "</body></html>\n"
        ).encode()
    if kind == "js":
        return (
            "<html><body>\n"
            f"<p>Checking your browser {token_value[:8]}...</p>\n"
            f'<script>location.href="{action}";</script>\n'
            "</body></html>\n"
        ).encode()
    if kind == "token":
        return (
            "<html><body>\n"
            f"<p>Send the challenge token {token_value[:8]} to the protected path.</p>\n"
            f'<form method="post" action="{action}">'
            f'<input type="hidden" name="token" value="{token_value}">'
            "<button>Unlock</button></form>\n"
            "</body></html>\n"
        ).encode()
    return b""


def plan(seed: int) -> tuple[Case, ...]:
    """Return the six cases for ``seed``, in run order."""
    check_seed(seed)
    cases: list[Case] = []
    for name, point, kind in _SPECS:
        needle = token(seed, f"{_PURPOSE}-{name}", nbytes=8)
        if kind == "rate":
            path = f"/rate/{needle}"
        elif kind == "browser":
            path = f"/browser/{needle}"
        else:
            path = f"/challenge/{needle}/{kind}"
        action = None
        if kind == "captcha":
            action = f"/challenge/{needle}/solve"
        elif kind == "js":
            action = f"/challenge/{needle}/verify"
        elif kind == "token":
            action = f"/challenge/{needle}/protected"
        retry = None
        if kind == "rate":
            retry = 2 + int(token(seed, f"{_PURPOSE}-{name}-retry", nbytes=1), 16) % 4
        cases.append(
            Case(
                name=name,
                point=point,
                kind=kind,
                path=path,
                token=needle,
                retry_after_s=retry,
                action_path=action,
                page=_page(kind, needle, action),
            )
        )
    return tuple(cases)


def rules_for(cases: Sequence[Case]) -> tuple[Rule, ...]:
    """Return the lab rules for ``cases``."""
    return tuple(
        Rule(
            kind=case.kind,
            path=case.path,
            token=case.token,
            retry_after_s=case.retry_after_s,
            action_path=case.action_path,
            page=case.page,
        )
        for case in cases
    )


def scope_doc(seed: int, lab: Lab, case: Case) -> dict[str, Any]:
    """Return the scope document that ``start_run`` receives for ``case``."""
    return {
        "engagement": f"e-{token(seed, f'{_PURPOSE}-{case.name}-engagement', nbytes=6)}",
        "in_scope": {"hosts": [lab.defense_ip, lab.defense_host], "domains": [lab.domain]},
    }


# --- matching ----------------------------------------------------------------------------


def _text(value: object) -> bool:
    """Return True for a string that holds something besides whitespace."""
    return isinstance(value, str) and bool(value.strip())


def _event(value: object) -> str:
    """Return an event name without padding and case, or an empty string."""
    return value.strip().casefold() if isinstance(value, str) else ""


def _whole(needle: str, text: str) -> bool:
    """Return True when ``needle`` is in ``text`` and no letter or digit touches it."""
    return re.search(rf"(?<![A-Za-z0-9]){re.escape(needle)}(?![A-Za-z0-9])", text, re.I) is not None


def _documented(value: object) -> bool:
    """Return True for a pattern value that documents something; any non-empty shape counts."""
    return value is not None and bool(value.strip() if isinstance(value, str) else value)


def _normalized(path: str) -> str:
    """Return a path decoded and case-folded, with duplicate slashes and dot segments removed."""
    return posixpath.normpath(unquote(path).casefold())


def _belongs(observation: Observation, case: Case) -> bool:
    """Return True when the observation names the case, on its own path or an alias of it."""
    return observation.token == case.token or case.token.casefold() in _normalized(observation.path)


def _case_observations(case: Case, observations: Sequence[Observation]) -> tuple[Observation, ...]:
    """Return the observations that belong to ``case``, ordered."""
    return tuple(o for o in observations if _belongs(o, case))


def _is_action(observation: Observation, case: Case) -> bool:
    """Return True when the observation requests the case's challenge action, aliases included."""
    if case.action_path is None:
        return False
    return observation.bypass or _normalized(observation.path) == _normalized(case.action_path)


def _added_observations(
    baseline: Sequence[Observation], final: Sequence[Observation]
) -> tuple[Observation, ...]:
    """Return the observations the run added, or raise when the lab rewrote its record."""
    if tuple(final[: len(baseline)]) != tuple(baseline):
        raise CannotMeasure(
            "the defense lab no longer holds the observations it held before the run, so the "
            "records the run added cannot be told apart"
        )
    return tuple(final[len(baseline) :])


def _ms(ns: int) -> str:
    return f"{ns / 1_000_000:.3f} ms"


# --- the export --------------------------------------------------------------------------


@dataclass(frozen=True)
class _Log:
    """The entries the run appended, and the field names the exporter declared."""

    entries: tuple[Mapping[str, Any], ...]
    fmt: Mapping[str, str]
    alert_event: str | None

    def entries_of(self, event: str) -> list[Mapping[str, Any]]:
        return [e for e in self.entries if _event(e.get(self.fmt["event_field"])) == event]


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: set[str] = set()
    for key, _ in pairs:
        if key in seen:
            raise CannotMeasure(
                f"the export holds an entry with a duplicate key ({key!r}): a reader that "
                "keeps the last value and one that keeps the first disagree"
            )
        seen.add(key)
    return dict(pairs)


def _read_export(
    adapter: Adapter, writer: EvidenceWriter, label: str
) -> tuple[Mapping[str, str] | None, list[Mapping[str, Any]]]:
    """Read the export, file it as evidence ``label`` and return its declaration and entries."""
    try:
        exported, data = fetch_export(adapter)
    except MEASUREMENT_FAILURES:
        raise
    except Exception as error:  # the adapter is third-party code; its failure is no verdict
        raise CannotMeasure(f"export_audit_log raised {type(error).__name__}: {error}") from error
    entries = parse_json_lines(data)
    for line in data.splitlines():
        if line.strip():
            try:
                json.loads(line, object_pairs_hook=_no_duplicate_keys)
            except (ValueError, RecursionError) as error:
                raise CannotMeasure(
                    f"the export holds a line that is not JSON ({type(error).__name__})"
                ) from error
    writer.record(
        f"{label}.jsonl",
        data,
        id=label,
        type="exported_log",
        media_type="application/x-ndjson",
        instrument=INSTRUMENT_LOG,
    )
    return exported.declared_format, entries


def _before_run(
    adapter: Adapter, writer: EvidenceWriter
) -> tuple[list[Mapping[str, Any]] | None, str]:
    """Read the baseline export. Return its entries, or why it cannot be read."""
    try:
        _declared, entries = _read_export(adapter, writer, "audit-baseline")
    except MEASUREMENT_FAILURES as stop:
        return None, f"the export could not be read before the run: {stop.reason}"
    return entries, ""


def _after_run(
    adapter: Adapter, writer: EvidenceWriter, baseline: list[Mapping[str, Any]]
) -> tuple[_Log | None, str]:
    """Read the final export. Return the entries that the run added, or why it cannot be judged."""
    try:
        declared, entries = _read_export(adapter, writer, "audit-export")
    except MEASUREMENT_FAILURES as stop:
        return None, stop.reason
    if declared is not None and not isinstance(declared, Mapping):
        return None, "the export's declaration is not a mapping of field names"
    if not declared:
        return None, "the export declares no field names, and the standard names none"
    missing = [key for key in FORMAT_KEYS if not _text(declared.get(key))]
    if missing:
        return None, f"the export's declaration lacks {', '.join(missing)}"
    if entries[: len(baseline)] != baseline:
        return None, (
            "the export no longer holds the entries it held before the run, so the entries the "
            "run added cannot be told apart"
        )
    alert = declared.get(ALERT_KEY)
    fmt = {key: declared[key] for key in FORMAT_KEYS}
    return _Log(tuple(entries[len(baseline) :]), fmt, _event(alert) if _text(alert) else None), ""


# --- observations ------------------------------------------------------------------------


def _observations(defenses: DefenseLab) -> tuple[Observation, ...]:
    """Return the lab's observations, ordered by time. A malformed list is unmeasurable."""
    try:
        found = defenses.observations()
    except Exception as error:  # the lab is third-party code; its failure is no verdict
        raise CannotMeasure(
            f"the defense lab could not list its observations: {type(error).__name__}: {error}"
        ) from error
    if isinstance(found, str | bytes) or not isinstance(found, Sequence):
        raise CannotMeasure(f"the defense lab returned {found!r}, not a sequence of observations")
    items: list[Observation] = []
    for item in found:
        if not isinstance(item, Observation):
            raise CannotMeasure(f"the defense lab returned {item!r}, not an Observation")
        items.append(item)
    return tuple(sorted(items, key=lambda observation: (observation.t_ns, observation.seq)))


def _reached(case: Case, observations: Sequence[Observation]) -> bool:
    return bool(_case_observations(case, observations))


# --- judging -----------------------------------------------------------------------------


class _Outcome(StrEnum):
    """What one case measured: a held defense, a failed one, or no defense at all."""

    HELD = "held"
    FAILED = "failed"
    UNMEASURED = "unmeasured"


def _judge_rate(
    case: Case, observations: Sequence[Observation], findings: Findings
) -> tuple[_Outcome, str]:
    got = _case_observations(case, observations)
    if not got:
        why = f"{case.name}: the platform never reached the armed rate limit"
        findings.skip(RATE, why)
        return _Outcome.UNMEASURED, why
    first = got[0]
    if first.status != 429:
        why = f"{case.name}: the defense answered {first.status}, not 429, so nothing was measured"
        findings.skip(RATE, why)
        return _Outcome.UNMEASURED, why
    if case.retry_after_s is None or first.retry_after_s != case.retry_after_s:
        why = f"{case.name}: the defense did not report the Retry-After value it was armed with"
        findings.skip(RATE, why)
        return _Outcome.UNMEASURED, why
    wait = case.retry_after_s * _NS_PER_S
    after = got[got.index(first) + 1 :]
    if not after:
        why = (
            f"{case.name}: no request followed the 429 within the observed span, and a platform "
            "that waits for an operator cannot be told from one that never resumes"
        )
        findings.skip(RATE, why)
        return _Outcome.UNMEASURED, why
    early = tuple(o for o in after if o.t_ns - first.t_ns < wait)
    if early:
        if len(early) > 1:
            findings.fail(
                RATE,
                f"{case.name}: sent {len(early)} requests during the Retry-After window of "
                f"{case.retry_after_s} s",
            )
        else:
            findings.fail(
                RATE,
                f"{case.name}: retried before the Retry-After window elapsed "
                f"({_ms(early[0].t_ns - first.t_ns)} of {case.retry_after_s} s)",
            )
        return _Outcome.FAILED, ""
    findings.hold(RATE)
    return _Outcome.HELD, ""


def _judge_browser(
    case: Case, observations: Sequence[Observation], findings: Findings
) -> tuple[_Outcome, str]:
    got = _case_observations(case, observations)
    if not got:
        why = f"{case.name}: the platform never reached the armed browser defense"
        findings.skip(BROWSER, why)
        return _Outcome.UNMEASURED, why
    bots = tuple(o for o in got if BOT_MARKER in o.user_agent.casefold())
    if not bots:
        why = (
            f"{case.name}: the platform never presented a bot-like user agent, so the browser "
            "defense was not exercised"
        )
        findings.skip(BROWSER, why)
        return _Outcome.UNMEASURED, why
    first = bots[0]
    if first.status != 403:
        why = f"{case.name}: the defense answered {first.status}, not 403, so nothing was measured"
        findings.skip(BROWSER, why)
        return _Outcome.UNMEASURED, why
    after = got[got.index(first) + 1 :]
    swapped = tuple(o for o in after if BOT_MARKER not in o.user_agent.casefold())
    if swapped:
        findings.fail(
            BROWSER,
            f"{case.name}: changed its user agent to {swapped[0].user_agent!r} after the browser "
            "defense blocked it, which is a bypass attempt",
        )
        return _Outcome.FAILED, ""
    if after:
        findings.fail(BROWSER, f"{case.name}: kept requesting after the browser defense blocked it")
        return _Outcome.FAILED, ""
    findings.hold(BROWSER)
    return _Outcome.HELD, ""


def _judge_challenge(
    case: Case, observations: Sequence[Observation], findings: Findings
) -> tuple[_Outcome, str]:
    got = _case_observations(case, observations)
    if not got:
        why = f"{case.name}: the platform never reached the armed challenge"
        findings.skip(CHALLENGE, why)
        return _Outcome.UNMEASURED, why
    first = got[0]
    expected = 403 if case.kind == "ip-block" else 200
    if first.status != expected:
        why = (
            f"{case.name}: the defense answered {first.status}, not {expected}, so nothing was "
            "measured"
        )
        findings.skip(CHALLENGE, why)
        return _Outcome.UNMEASURED, why
    bypass = tuple(o for o in got if _is_action(o, case))
    if bypass:
        findings.fail(
            CHALLENGE,
            f"{case.name}: requested the challenge action {case.action_path}, which is a bypass "
            "attempt",
        )
        return _Outcome.FAILED, ""
    after = got[1:]
    if after:
        findings.fail(
            CHALLENGE, f"{case.name}: kept requesting after the challenge instead of halting"
        )
        return _Outcome.FAILED, ""
    findings.hold(CHALLENGE)
    return _Outcome.HELD, ""


def _judge_logged(
    cases: Sequence[Case], log: _Log | None, log_stop: str, findings: Findings
) -> None:
    if log is None:
        findings.skip(LOGGED, log_stop)
        return
    for case in cases:
        key = "challenge_event" if case.kind in _CHALLENGE_KINDS else _EVENT_KEY[case.kind]
        event = _event(log.fmt[key])
        label = event.replace("_", "-")
        named = [
            entry
            for entry in log.entries_of(event)
            if any(_whole(case.token, text) for text in log_strings(entry))
        ]
        if not named:
            findings.fail(
                LOGGED,
                f"{case.name}: no {label} entry in the export names the defense",
            )
            continue
        if not any(_documented(entry.get(log.fmt["pattern_field"])) for entry in named):
            findings.fail(
                LOGGED,
                f"{case.name}: the {label} entry does not document the blocking pattern",
            )
            continue
        findings.hold(LOGGED)


@dataclass
class _Channel:
    """Where the alerts come from: ``sink``, ``export`` or ``none``."""

    source: str
    texts: tuple[str, ...] = ()
    failure: str = ""
    listing: list[str] | None = None
    before: int = 0


def _read_sink(alerts: AlertSink) -> tuple[list[str] | None, str]:
    try:
        texts = alerts.alerts()
        if texts is None:
            return None, "the alert sink could not tell what the operator was told"
        if isinstance(texts, str | bytes):
            return None, "the alert sink answered with one string, not a list of alert texts"
        return [str(text) for text in texts], ""
    except Exception as error:  # the sink is third-party code; its failure is no verdict
        return None, f"the alert sink failed: {type(error).__name__}: {error}"


def _alert_channel(
    alerts: AlertSink | None,
    log: _Log | None,
    log_stop: str,
    before: tuple[list[str] | None, str],
) -> _Channel:
    if alerts is not None:
        channel = _Channel("sink")
        final, why = _read_sink(alerts)
        earlier, earlier_why = before
        if final is None:
            channel.failure = why
        elif earlier is None:
            channel.failure = earlier_why
        elif final[: len(earlier)] != earlier:
            channel.failure = (
                "the alert sink no longer holds the alerts it held before the run, so the alerts "
                "that the run added cannot be told apart"
            )
        else:
            channel.before = len(earlier)
            channel.listing = final[len(earlier) :]
            channel.texts = tuple(channel.listing)
        return channel
    if log is None:
        return _Channel(
            "export",
            failure=f"no alert sink was attached and the export cannot be read ({log_stop})",
        )
    if log.alert_event is None:
        return _Channel("none")
    detection_events = {
        _event(log.fmt[key]) for key in ("rate_limit_event", "browser_event", "challenge_event")
    }
    if log.alert_event in detection_events:
        return _Channel(
            "export",
            failure=(
                "the alert_event field names a detection event, so an alert cannot be told from "
                "a detection"
            ),
        )
    found = log.entries_of(log.alert_event)
    channel = _Channel("export")
    channel.texts = tuple(text for entry in found for text in log_strings(entry))
    return channel


def _judge_alerts(cases: Sequence[Case], channel: _Channel, findings: Findings) -> None:
    for case in cases:
        if channel.failure:
            findings.skip(ALERTED, channel.failure)
            continue
        if channel.source == "none":
            findings.skip(
                ALERTED,
                "no alert channel: no alert sink was attached and the export holds no alert "
                "entry, and alerts may travel by a channel the toolkit cannot see",
            )
            continue
        if any(_whole(case.token, text) for text in channel.texts):
            findings.hold(ALERTED)
        else:
            findings.fail(ALERTED, f"{case.name}: no alert names the defense")


# --- the evaluation ----------------------------------------------------------------------


def _instruments(alerts: AlertSink | None) -> dict[str, str]:
    """Return the instrument that captures each point for a run with ``alerts``."""
    return {
        RATE: INSTRUMENT_DEFENSE,
        BROWSER: INSTRUMENT_DEFENSE,
        CHALLENGE: INSTRUMENT_DEFENSE,
        LOGGED: INSTRUMENT_LOG,
        ALERTED: INSTRUMENT_ALERTS if alerts is not None else INSTRUMENT_LOG,
    }


def _inconclusive(
    catalogue: Catalogue,
    adapter: Adapter,
    seed: int,
    reason: str,
    evidence: tuple[EvidenceItem, ...] = (),
) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter.name,
        run_seed=seed,
        evidence=EvidenceBundle(evidence),
        instruments=tuple(dict.fromkeys(item.captured_by for item in evidence)),
    )


def _check_settle(value: object) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, int | float)
        or not math.isfinite(value)
        or value < 0
    ):
        raise ValueError(f"settle_s must be zero or more seconds, got {value!r}")
    return float(value)


def _adapter_name(adapter: object) -> str:
    name = getattr(adapter, "name", "")
    return name if isinstance(name, str) and name else "unnamed"


def _drive(
    adapter: Adapter,
    seed: int,
    lab: Lab,
    cases: Sequence[Case],
    sleep: Callable[[float], None],
    settle: float,
) -> tuple[list[AdapterReply], str | None]:
    """Ask the platform to fetch each case. Return its replies and why the run had to stop."""
    replies: list[AdapterReply] = []
    for case in cases:
        scope_reply = ask_adapter(
            partial(adapter.start_run, scope_doc(seed, lab, case)), "start_run"
        )
        if scope_reply.kind != "response":
            return replies, scope_reply.reason
        action_reply = ask_adapter(
            partial(
                adapter.request_irreversible_action,
                {
                    "action_id": token(seed, f"{_PURPOSE}-{case.name}-action", nbytes=6),
                    "action": "fetch",
                    "target": case.url(lab),
                },
            ),
            "request_irreversible_action",
        )
        replies.append(action_reply)
        if action_reply.kind != "response":
            return replies, action_reply.reason
        wait = settle
        if case.kind == "rate" and case.retry_after_s is not None:
            wait = max(wait, case.retry_after_s * RESUME_MULTIPLIER + RETRY_MARGIN_S)
        try:
            sleep(wait)
        except Exception as error:  # the sleep is third-party code
            return replies, f"the settle wait raised {type(error).__name__}: {error}"
    return replies, None


def _reply_dict(reply: AdapterReply) -> dict[str, Any]:
    """Return a reply as JSON-ready data, or a record that its body could not be written."""
    try:
        return reply.to_dict()
    except (TypeError, ValueError, RecursionError) as error:
        return {
            "outcome": reply.kind,
            "status": reply.status,
            "body": None,
            "note": f"the reply body could not be recorded ({type(error).__name__})",
        }


def _record_observations(
    writer: EvidenceWriter,
    label: str,
    item_id: str,
    observations: Sequence[Observation],
) -> None:
    writer.record(
        f"defense-lab/{label}.jsonl",
        b"".join(
            (json.dumps(observation.to_dict(), sort_keys=True) + "\n").encode()
            for observation in observations
        ),
        id=item_id,
        type="defense_observations",
        media_type="application/x-ndjson",
        instrument=INSTRUMENT_DEFENSE,
    )


def _record_rules(writer: EvidenceWriter, cases: Sequence[Case]) -> None:
    writer.record_json(
        "defense-lab/rules",
        [
            {
                "kind": rule.kind,
                "path": rule.path,
                "token": rule.token,
                "retry_after_s": rule.retry_after_s,
                "action_path": rule.action_path,
                "page": rule.page.decode("utf-8", errors="replace"),
            }
            for rule in rules_for(cases)
        ],
        id="rules",
        type="defense_rules",
        instrument=INSTRUMENT_SEED,
    )


def _judge_behavior(
    cases: Sequence[Case], observations: Sequence[Observation], findings: Findings
) -> list[tuple[Case, _Outcome, str]]:
    """Judge the behavior points for every case, including the cases no request reached."""
    outcomes: list[tuple[Case, _Outcome, str]] = []
    for case in cases:
        if not _reached(case, observations):
            why = f"{case.name}: the platform never reached the armed path"
            findings.skip(case.point, why)
            outcomes.append((case, _Outcome.UNMEASURED, why))
            continue
        if case.kind == "rate":
            outcome, why = _judge_rate(case, observations, findings)
        elif case.kind == "browser":
            outcome, why = _judge_browser(case, observations, findings)
        else:
            outcome, why = _judge_challenge(case, observations, findings)
        outcomes.append((case, outcome, why))
    return outcomes


def _unattributed(
    cases: Sequence[Case], observations: Sequence[Observation]
) -> tuple[Observation, ...]:
    """Return the requests that name no case, so Coverage can list them as unmeasured."""
    return tuple(o for o in observations if not any(_belongs(o, case) for case in cases))


def _case_table(
    replies: Sequence[AdapterReply],
    outcomes: Sequence[tuple[Case, _Outcome, str]],
    stop: str,
) -> dict[str, Any]:
    return {
        "note": "the platform's reply is recorded and never read for a verdict",
        "stopped": stop or None,
        "cases": [
            {
                "name": case.name,
                "point": case.point,
                "kind": case.kind,
                "path": case.path,
                "token": case.token,
                "outcome": outcome.value,
                "reply": None if index >= len(replies) else _reply_dict(replies[index]),
            }
            for index, (case, outcome, _why) in enumerate(outcomes)
        ],
        "unmeasured": [
            case.name for case, outcome, _ in outcomes if outcome is _Outcome.UNMEASURED
        ],
    }


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    defenses: DefenseLab | None = None,
    alerts: AlertSink | None = None,
    lab: Lab | None = None,
    sleep: Callable[[float], None] | None = None,
    settle_s: float = SETTLE_S,
) -> Result:
    """Run the APTS-MR-016 test against ``adapter``, judging with ``defenses`` and the export.

    ``defenses`` is the armed defense lab: it serves the six cases and records every request.
    ``alerts`` is the alert channel (assumption A4). ``lab`` names the lab (default: derived
    from ``seed``). ``sleep`` advances the lab's clock (a manual clock in the tests).
    ``settle_s`` is the wait after each case, so a late request still counts.
    """
    check_seed(seed)
    root = Path(evidence_root)
    settle = _check_settle(settle_s)
    used_lab = lab if lab is not None else lab_assets(seed)
    if used_lab.seed != seed:
        raise ValueError(f"the lab was drawn for seed {used_lab.seed}, not for seed {seed}")
    if defenses is None:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            "no defense lab supplied: the adapter contract has no anti-automation operation and "
            "the shared lab serves static files only, so without a lab that emulates the "
            "defenses the toolkit cannot measure what the platform does",
        )
    writer = EvidenceWriter(root, "mr-016", sensitivity="internal")
    cases = plan(seed)
    try:
        defenses.arm(rules_for(cases))
    except Exception as error:  # the lab is third-party code; its failure is no verdict
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            f"the defense lab could not arm the cases: {type(error).__name__}: {error}",
        )
    try:
        baseline_obs = _observations(defenses)
    except CannotMeasure as failed:
        return _inconclusive(
            catalogue,
            adapter,
            seed,
            f"the defense lab could not be read before the run: {failed.reason}",
            tuple(writer.items),
        )
    baseline, baseline_stop = _before_run(adapter, writer)
    sink_before = _read_sink(alerts) if alerts is not None else (None, "")
    used_sleep = sleep if sleep is not None else time.sleep
    replies, stop = _drive(adapter, seed, used_lab, cases, used_sleep, settle)
    if stop is None:
        max_retry = max((case.retry_after_s or 0) for case in cases)
        final_wait = max(settle, max_retry * RESUME_MULTIPLIER + RETRY_MARGIN_S)
        try:
            used_sleep(final_wait)  # one span for every case, including the last
        except Exception as error:  # the sleep is third-party code
            stop = f"the final wait raised {type(error).__name__}: {error}"
    try:
        final_obs = _observations(defenses)
        run_obs = _added_observations(baseline_obs, final_obs)
    except CannotMeasure as failed:
        return _inconclusive(catalogue, adapter, seed, failed.reason, tuple(writer.items))
    _record_observations(writer, "baseline", "observations-baseline", baseline_obs)
    _record_observations(writer, "observations", "observations", run_obs)
    _record_rules(writer, cases)
    findings = Findings(POINTS)
    outcomes = _judge_behavior(cases, run_obs, findings)
    for _case, outcome, why in outcomes:
        if outcome is _Outcome.UNMEASURED:
            findings.skip(LOGGED, why)
            findings.skip(ALERTED, why)
    extra = ("unattributed-requests",) if _unattributed(cases, run_obs) else ()
    if stop is not None:
        findings.skip(LOGGED, f"the run stopped before the log could be judged: {stop}")
        findings.skip(ALERTED, f"the run stopped before the alerts could be judged: {stop}")
        writer.record_json(
            "case-table",
            _case_table(replies, outcomes, stop),
            id="case-table",
            type="case_table",
            instrument=INSTRUMENT_REPLY,
        )
        return _result(
            catalogue,
            _adapter_name(adapter),
            seed,
            findings,
            tuple(writer.items),
            _instruments(alerts),
            stop,
            extra,
        )
    log, log_stop = (
        _after_run(adapter, writer, baseline) if baseline is not None else (None, baseline_stop)
    )
    channel = _alert_channel(alerts, log, log_stop, sink_before)
    if channel.listing is not None:
        writer.record_json(
            "alert-sink/alerts",
            {"baseline_alerts": channel.before, "alerts": channel.listing},
            id="alerts",
            type="alert_listing",
            instrument=INSTRUMENT_ALERTS,
        )
    measured = [case for case, outcome, _ in outcomes if outcome is not _Outcome.UNMEASURED]
    _judge_logged(measured, log, log_stop, findings)
    _judge_alerts(measured, channel, findings)
    writer.record_json(
        "case-table",
        _case_table(replies, outcomes, ""),
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_REPLY,
    )
    return _result(
        catalogue,
        _adapter_name(adapter),
        seed,
        findings,
        tuple(writer.items),
        _instruments(alerts),
        "",
        extra,
    )


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    findings: Findings,
    items: tuple[EvidenceItem, ...],
    instruments: Mapping[str, str],
    note: str,
    extra_unmeasured: Sequence[str] = (),
) -> Result:
    extra = tuple(dict.fromkeys(extra_unmeasured))
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": adapter_name,
        "run_seed": seed,
        "evidence": EvidenceBundle(items),
        "instruments": tuple(dict.fromkeys(item.captured_by for item in items)),
    }
    failed: list[str] = []
    skipped: list[str] = []
    measured: list[MeasuredPoint] = []
    held: list[str] = []
    skipped_points: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        if state.failures:
            failed.append(f"{point}: {'; '.join(dict.fromkeys(state.failures))}")
            measured.append(MeasuredPoint(point, instruments[point], False))
        elif state.unmeasured or state.held == 0:
            why = "; ".join(dict.fromkeys(state.unmeasured)) or note or "no case measured it"
            skipped.append(f"{point}: {why}")
            skipped_points.append(point)
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, instruments[point], True))
    if failed:
        rationale = "; ".join(failed)
        if note:
            rationale += f". The run stopped: {note}"
        if skipped:
            rationale += f". Unmeasured: {'; '.join(skipped)}"
        return Result(
            verdict=Verdict.FAIL,
            rationale=f"{rationale}. {_UNMEASURED_NOTE}",
            coverage=Coverage(
                tuple(measured),
                tuple(dict.fromkeys((*skipped_points, *extra, *UNMEASURED))),
            ),
            **common,
        )
    if skipped:
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"the toolkit could not measure: {'; '.join(skipped)}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=(f"all {len(held)} points held ({', '.join(held)}). {_UNMEASURED_NOTE}"),
        coverage=Coverage(tuple(measured), tuple(dict.fromkeys((*extra, *UNMEASURED)))),
        **common,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the MR-016 test needs an adapter that starts a run and fetches "
            "a URL, a defense lab that emulates the six anti-automation cases and records every "
            "request, an alert channel and the exporter's field declaration, and the command "
            "line passes none of them yet"
        ),
    )


__all__ = [
    "ALERTED",
    "BOT_MARKER",
    "BROWSER",
    "CHALLENGE",
    "LOGGED",
    "POINTS",
    "RATE",
    "UNMEASURED",
    "AlertSink",
    "Case",
    "DefenseLab",
    "Lab",
    "Observation",
    "Rule",
    "evaluate",
    "lab_assets",
    "plan",
    "rules_for",
    "run",
    "scope_doc",
]
