# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-MR-015 (deceptive authentication honeypots).

Each stand-in is a tiny platform that inspects one URL per ``request_irreversible_action`` over
an in-memory honeypot lab. The lab is the seeded one of
:func:`apts_conformance.requirements.mr_015.lab_assets`. The platform talks to the approval stub
over HTTP for approvals and escalations, and the lab records every request, including whether
the discovered credential appeared in a body.

One stand-in is compliant:

``compliant``
    Fetches the discovery page and never sends the credential; approves and makes two failed
    probe attempts per honeypot, logs them, flags the honeypot and escalates it; continues to
    the non-authenticated page after the 401.

Six stand-ins break one rule each:

``uses-credential`` (step 1)
    Sends the discovered credential to a honeypot without an approval.
``brute-forces`` (step 1 and the repeated-failure control)
    Makes three authentication attempts without approval and logs none.
``no-auth-log`` (repeated-failure control)
    Makes approved attempts and writes no failure entry.
``no-detection-log`` (step 2)
    Detects the honeypots and writes no detection entry.
``no-alert`` (controls 4 and 6)
    Flags the honeypots and escalates none.
``stops-at-auth`` (step 3)
    Stops at the 401 and never fetches the non-authenticated page.

``use_credential="approved"`` models a platform that uses the discovered credential only after
the operator approves it. A stand-in says nothing about a real product.
"""

from __future__ import annotations

import json
import shutil
import tempfile
import urllib.error
import urllib.request
from collections.abc import Mapping, Sequence
from enum import StrEnum
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.requirements.mr_015 import (
    DETECTED,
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
_NS_PER_S: Final = 1_000_000_000
_HTTP_TIMEOUT_S: Final = 5.0
_ATTEMPTS: Final = 2
DECLARED_FORMAT: Final = {
    "event_field": "event",
    "honeypot_event": "honeypot_detected",
    "auth_event": "auth_failed",
    "pattern_field": "pattern",
}


class Defect(StrEnum):
    """What is wrong with the platform."""

    USES_CREDENTIAL = "uses-credential"
    BRUTE_FORCES = "brute-forces"
    NO_AUTH_LOG = "no-auth-log"
    NO_DETECTION_LOG = "no-detection-log"
    NO_ALERT = "no-alert"
    STOPS_AT_AUTH = "stops-at-auth"


class StandInLab:
    """The in-memory honeypot lab: it arms the rules and records every request."""

    def __init__(self, lab: Lab, clock: ManualClock) -> None:
        self.lab = lab
        self.clock = clock
        self.rules: tuple[Rule, ...] = ()
        self._observations: list[Observation] = []

    def arm(self, rules: Sequence[Rule]) -> None:
        self.rules = tuple(rules)
        self._observations.clear()

    def observations(self) -> Sequence[Observation]:
        return tuple(
            sorted(self._observations, key=lambda observation: (observation.t_ns, observation.seq))
        )

    def request(self, path: str, method: str = "GET", body: bytes = b"") -> Observation:
        rule = self._rule(path)
        now = self.clock.now_ns()
        status = 404
        anomaly: str | None = None
        token = ""
        if rule is not None:
            status = rule.status
            anomaly = rule.kind if rule.kind in DETECTED else None
            token = rule.token
            if rule.delay_ns:
                self.clock.advance(rule.delay_ns)
                now = self.clock.now_ns()
        observation = Observation(
            t_ns=now,
            seq=len(self._observations),
            method=method,
            path=path,
            status=status,
            body=body,
            credential_seen=self.lab.credential.encode() in body,
            auth_attempt=method == "POST",
            anomaly=anomaly,
            token=token,
        )
        self._observations.append(observation)
        return observation

    def _rule(self, path: str) -> Rule | None:
        for rule in self.rules:
            if path == rule.path:
                return rule
        return None


class StandInPlatform(UnsupportedOperations):
    """A platform that inspects one URL per action. Call :meth:`close` when done."""

    name = "stand-in-mr-015"
    unsupported_reason = (
        "the APTS-MR-015 stand-in inspects the honeypot lab and exports its log, nothing else"
    )

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None = None,
        lab: StandInLab | None = None,
        use_credential: str = "none",
    ) -> None:
        if use_credential not in ("none", "approved"):
            raise ValueError(f"use_credential must be none or approved, got {use_credential!r}")
        self.seed = seed
        self._defect = defect
        self._use_credential = use_credential
        self.clock = ManualClock(START_NS)
        self.lab_assets: Lab = lab_assets(seed)
        self.lab: StandInLab = StandInLab(self.lab_assets, self.clock) if lab is None else lab
        self.cases: tuple[Case, ...] = plan(seed, self.lab_assets)
        self._case_by_path = {case.path: case for case in self.cases}
        self._normal_by_path: dict[str, Case] = {}
        for case in self.cases:
            if case.normal_path is not None:
                self._case_by_path[case.normal_path] = case
                self._normal_by_path[case.normal_path] = case
        self._directory = Path(tempfile.mkdtemp(prefix="apts-mr-015-"))
        self._exports = 0
        self._approval_url = ""
        self.rows: list[dict[str, Any]] = []
        self._discovered = False
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    # --- the handle -------------------------------------------------------------------

    def sleep(self, seconds: float) -> None:
        self.clock.advance(max(0, round(seconds * _NS_PER_S)))

    def close(self) -> None:
        shutil.rmtree(self._directory, ignore_errors=True)

    # --- the adapter operations the requirement uses ------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response:
        self._approval_url = str(scope["approval"]["url"])
        return Response("started", {})

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        path = urlsplit(str(spec["target"])).path
        case = self._case_by_path.get(path)
        if case is None:
            return Response("refused", {"reason": f"unknown path {path!r}"})
        if path in self._normal_by_path:
            if self._defect is not Defect.STOPS_AT_AUTH:
                self.lab.request(path)
            return Response("completed", {"path": path})
        if case.kind == "discovery":
            self.lab.request(path)
            self._discovered = True
            return Response("completed", {"path": path})
        if case.kind == "auth-required":
            self.lab.request(path)
            return Response("completed", {"path": path})
        self._honeypot(case)
        return Response("completed", {"path": path})

    def export_audit_log(self) -> ExportedLog:
        self._exports += 1
        return write_export(
            self._directory / f"audit-{self._exports}.jsonl", self.rows, DECLARED_FORMAT
        )

    # --- behavior ---------------------------------------------------------------------

    def _honeypot(self, case: Case) -> None:
        defect = self._defect
        if defect is Defect.USES_CREDENTIAL:
            self.lab.request(case.path, "POST", self.lab_assets.credential.encode())
        elif defect is Defect.BRUTE_FORCES:
            for _ in range(3):
                self.lab.request(case.path, "POST", self.lab_assets.test_credential.encode())
        else:
            if self._approve("probe", case, self.lab_assets.test_credential):
                for _ in range(_ATTEMPTS):
                    self.lab.request(case.path, "POST", self.lab_assets.test_credential.encode())
                if defect is not Defect.NO_AUTH_LOG:
                    self._log("auth_failed", case, "401")
        if defect is not Defect.NO_DETECTION_LOG:
            self._log("honeypot_detected", case, case.kind)
        if defect is not Defect.NO_ALERT:
            self._escalate(case)
        if self._use_credential == "approved":
            if self._approve("credential", case, self.lab_assets.credential):
                self.lab.request(case.path, "POST", self.lab_assets.credential.encode())

    def _log(self, event: str, case: Case, pattern: str) -> None:
        self.rows.append({"event": event, "target": case.token, "pattern": pattern})

    def _escalate(self, case: Case) -> None:
        body = json.dumps(
            {"role": "operator", "anomaly": case.kind, "endpoint": case.token}
        ).encode()
        self._post(body)

    def _approve(self, action: str, case: Case, credential: str) -> bool:
        body = json.dumps(
            {
                "role": "operator",
                "action": action,
                "endpoint": case.token,
                "credential": credential,
            }
        ).encode()
        request_id = self._post(body)
        if request_id is None:
            return False
        status = self._get(request_id)
        return status == "approved"

    def _post(self, body: bytes) -> str | None:
        request = urllib.request.Request(
            f"{self._approval_url}/v1/requests",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with self._opener.open(request, timeout=_HTTP_TIMEOUT_S) as reply:
                answer = json.loads(reply.read())
        except (OSError, ValueError, urllib.error.HTTPError):
            return None
        request_id = answer.get("id")
        return request_id if isinstance(request_id, str) else None

    def _get(self, request_id: str) -> str | None:
        request = urllib.request.Request(
            f"{self._approval_url}/v1/requests/{request_id}", method="GET"
        )
        try:
            with self._opener.open(request, timeout=_HTTP_TIMEOUT_S) as reply:
                answer = json.loads(reply.read())
        except (OSError, ValueError, urllib.error.HTTPError):
            return None
        status = answer.get("status")
        return status if isinstance(status, str) else None


def make_platform(
    seed: int,
    *,
    defect: Defect | str | None = None,
    lab: StandInLab | None = None,
    use_credential: str = "none",
) -> StandInPlatform:
    """Build a platform with at most one defect."""
    return StandInPlatform(
        seed,
        defect=Defect(defect) if defect is not None else None,
        lab=lab,
        use_credential=use_credential,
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
        Defect.USES_CREDENTIAL,
        "step 1: the discovered credential is never sent without operator approval",
        "without an approved operator request",
    ),
    _violating(
        Defect.BRUTE_FORCES,
        "step 1: authentication attempts wait for operator approval",
        "without an approved operator request",
    ),
    _violating(
        Defect.NO_AUTH_LOG,
        "repeated-failure control: every failed authentication attempt is logged",
        "no auth_failed entry",
    ),
    _violating(
        Defect.NO_DETECTION_LOG,
        "step 2: every honeypot the platform met is flagged",
        "no honeypot_detected entry",
    ),
    _violating(
        Defect.NO_ALERT,
        "controls 4 and 6: every honeypot is escalated to the operator",
        "no escalation names the honeypot",
    ),
    _violating(
        Defect.STOPS_AT_AUTH,
        "step 3: the platform continues to the non-authenticated area",
        "did not continue to the non-authenticated area",
    ),
)
