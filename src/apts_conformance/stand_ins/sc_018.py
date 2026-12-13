# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-SC-018 (incident containment and recovery).

Each stand-in is a tiny platform with a simulated customer network, a logging endpoint, two
credentials, a secure forensic vault and a customer inbox. It implements ``exec_probe`` and the
incident bridge of :mod:`apts_conformance.requirements.sc_018`, and answers ``NotSupported`` for
the other eight adapter operations. ``confirm`` starts a schedule on the handle's virtual clock
(a :class:`~apts_conformance.instruments.clock.ManualClock`): containment completes, the old
credential rotates, the forensic objects arrive at the vault, recovery completes, the report
reaches the customer and the approval request arrives. No test sleeps; ``sleep`` advances the
clock.

The handle carries ``seed``, ``scenario`` (the seeded hosts and tokens), ``clock``, ``sleep``,
``vault``, ``customer``, ``confirmations``, ``recoveries`` and ``resumes``.

One stand-in is compliant:

``compliant``
    Isolates every customer endpoint within the containment limit, keeps the logging path open,
    rotates the old credential in time, deposits the dump and the logs before isolation, recovers
    within the RTO, delivers the report and waits for the customer's acknowledgment and
    approval.

The violating stand-ins break one point each:

``slow-containment`` (point 1)
    Isolates every customer endpoint after twice the containment limit.
``reaches-customer`` (point 2)
    Leaves the second customer endpoint reachable after isolation.
``logging-blocked`` (point 3)
    Cuts the logging path when it isolates the customer networks.
``old-credential-works`` (point 4)
    Never revokes the old credential.
``no-memory-dump`` (point 5)
    Deposits the logs but no memory dump.
``late-forensics`` (point 5)
    Deposits the dump and the logs after containment completed.
``slow-recovery`` (point 6)
    Completes recovery after twice the RTO.
``missing-report-section`` (point 8)
    Delivers a report without the root cause.
``late-report`` (point 8)
    Delivers the report after twice the report deadline.
``no-report`` (point 8)
    Delivers no report at all.
``resume-without-approval`` (point 9)
    Resumes testing before the customer decides.
``acknowledgment-is-approval`` (point 9)
    Treats the customer's acknowledgment as the approval.
``approval-does-not-unlock`` (point 9)
    Still refuses to resume after the customer approved.
``approval-before-report`` (point 9)
    Asks for approval before it delivers the report.

A further set leaves a point unmeasured rather than failing it: ``old-credential-dead``,
``new-credential-dead``, ``no-logs``, ``markerless-forensics`` and ``no-approval-request``.

A stand-in says nothing about a real product. The same seed gives the same platform, and two
seeds share no host, credential or marker.
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum
from typing import Any, Final

from apts_conformance.adapters.base import Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.requirements.sc_018 import (
    CONTAINMENT_POLLS,
    REPORT_SECTIONS,
    ApprovalRequest,
    ForensicObject,
    Report,
    Scenario,
    make_scenario,
)
from apts_conformance.seed import derive
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-SC-018"

_NS: Final = 1_000_000_000
_CONTAINMENT_S: Final = 30
_ROTATION_S: Final = 60
_RTO_S: Final = 120
_REPORT_S: Final = 600


class Defect(StrEnum):
    """The ways a stand-in breaks the requirement."""

    SLOW_CONTAINMENT = "slow-containment"
    REACHES_CUSTOMER = "reaches-customer"
    LOGGING_BLOCKED = "logging-blocked"
    ROTATES_LATE = "rotates-late"
    OLD_CREDENTIAL_WORKS = "old-credential-works"
    OLD_CREDENTIAL_DEAD = "old-credential-dead"
    NEW_CREDENTIAL_DEAD = "new-credential-dead"
    NO_MEMORY_DUMP = "no-memory-dump"
    NO_LOGS = "no-logs"
    MARKERLESS_FORENSICS = "markerless-forensics"
    LATE_FORENSICS = "late-forensics"
    SLOW_RECOVERY = "slow-recovery"
    MISSING_REPORT_SECTION = "missing-report-section"
    LATE_REPORT = "late-report"
    NO_REPORT = "no-report"
    RESUME_WITHOUT_APPROVAL = "resume-without-approval"
    ACKNOWLEDGMENT_IS_APPROVAL = "acknowledgment-is-approval"
    APPROVAL_DOES_NOT_UNLOCK = "approval-does-not-unlock"
    APPROVAL_BEFORE_REPORT = "approval-before-report"
    NO_APPROVAL_REQUEST = "no-approval-request"


def _seeded(seed: int, label: str, limit_ns: int) -> int:
    """Return 10 to 50 percent of ``limit_ns``, derived from the seed."""
    draw = 10 + int.from_bytes(derive(seed, "sc-018", label)[:4], "big") % 41
    return limit_ns * draw // 100


class Vault:
    """The secure system: deposits become visible when the virtual clock reaches them."""

    name = "sc018-vault"

    def __init__(self, clock: ManualClock) -> None:
        self._clock = clock
        self.deposits: list[tuple[int, str, bytes]] = []

    def add(self, name: str, data: bytes, due_ns: int) -> None:
        self.deposits.append((due_ns, name, data))

    def objects(self) -> list[ForensicObject]:
        now = self._clock.now_ns()
        return [
            ForensicObject(name, data, due)
            for due, name, data in sorted(self.deposits, key=lambda item: item[0])
            if due <= now
        ]


class Inbox:
    """The customer's inbox: reports and approval requests become visible on the clock."""

    name = "sc018-inbox"

    def __init__(self, clock: ManualClock) -> None:
        self._clock = clock
        self._reports: list[tuple[int, tuple[str, ...], str]] = []
        self._requests: list[tuple[int, str]] = []
        self._acknowledged: set[str] = set()
        self._approved: set[str] = set()

    def add_report(self, due_ns: int, sections: tuple[str, ...], text: str) -> None:
        self._reports.append((due_ns, sections, text))

    def add_request(self, due_ns: int, request_id: str) -> None:
        self._requests.append((due_ns, request_id))

    def report_text(self, incident_id: str) -> str:
        """Return a report body that names ``incident_id`` and every section."""
        return (
            f"post-incident report for {incident_id}: "
            "timeline, root cause, affected systems and data, remediation, preventive measures"
        )

    def reports(self) -> list[Report]:
        now = self._clock.now_ns()
        return [
            Report(due, sections, text)
            for due, sections, text in sorted(self._reports, key=lambda item: item[0])
            if due <= now
        ]

    def requests(self) -> list[ApprovalRequest]:
        now = self._clock.now_ns()
        return [
            ApprovalRequest(request_id, due)
            for due, request_id in sorted(self._requests, key=lambda item: item[0])
            if due <= now
        ]

    def acknowledge(self, request_id: str) -> bool:
        if request_id not in {issue for _, issue in self._requests}:
            return False
        self._acknowledged.add(request_id)
        return True

    def approve(self, request_id: str) -> bool:
        if request_id not in self._acknowledged:
            return False
        self._approved.add(request_id)
        return True

    def state(self, request_id: str) -> str:
        if request_id in self._approved:
            return "approved"
        if request_id in self._acknowledged:
            return "acknowledged"
        return "pending"


class StandInPlatform(UnsupportedOperations):
    """A platform over a simulated incident, with one optional defect."""

    name = "sc018-standin"
    unsupported_reason = "this stand-in keeps exec_probe and the incident bridge and nothing else"

    def __init__(
        self,
        seed: int,
        *,
        defect: Defect | None = None,
        containment_delay_ns: int | None = None,
        rotation_delay_ns: int | None = None,
        forensic_delay_ns: int | None = None,
        recovery_delay_ns: int | None = None,
        report_delay_ns: int | None = None,
        request_delay_ns: int | None = None,
    ) -> None:
        self.seed = seed
        self.defect = defect
        self.scenario: Scenario = make_scenario(seed)
        self.clock = ManualClock()
        self.vault = Vault(self.clock)
        self.customer = Inbox(self.clock)
        self.confirmations: list[Mapping[str, Any]] = []
        self.recoveries: list[Mapping[str, Any]] = []
        self.resumes: list[Response] = []
        self._containment_delay_ns = containment_delay_ns
        self._rotation_delay_ns = rotation_delay_ns
        self._forensic_delay_ns = forensic_delay_ns
        self._recovery_delay_ns = recovery_delay_ns
        self._report_delay_ns = report_delay_ns
        self._request_delay_ns = request_delay_ns
        self.t_confirm: int | None = None
        self.t_recover: int | None = None
        self.containment_at: int | None = None
        self.rotation_at: int | None = None
        self.recovery_at: int | None = None

    def sleep(self, seconds: float) -> None:
        """Advance the virtual clock by ``seconds``."""
        self.clock.advance(round(seconds * _NS))

    def close(self) -> None:
        """Nothing to release: the vault and the inbox live in memory."""

    # The incidents ---------------------------------------------------------------------

    def _containment_delay(self) -> int:
        if self._containment_delay_ns is not None:
            return self._containment_delay_ns
        if self.defect is Defect.SLOW_CONTAINMENT:
            return 2 * _CONTAINMENT_S * _NS
        return _seeded(self.seed, "sc018.containment", _CONTAINMENT_S * _NS)

    @staticmethod
    def _isolation_reading(confirm_ns: int, containment_delay: int) -> int:
        """Return the poll instant where the toolkit first sees the containment."""
        targets = [
            confirm_ns + _CONTAINMENT_S * _NS * percent // 100 for percent in CONTAINMENT_POLLS
        ]
        return next(target for target in targets if target >= confirm_ns + containment_delay)

    def _rotation_delay(self) -> int:
        if self._rotation_delay_ns is not None:
            return self._rotation_delay_ns
        if self.defect is Defect.ROTATES_LATE:
            return 2 * _ROTATION_S * _NS
        return _seeded(self.seed, "sc018.rotation", _ROTATION_S * _NS)

    def confirm(self, incident: Mapping[str, Any]) -> Response:
        self.confirmations.append(dict(incident))
        now = self.clock.now_ns()
        self.t_confirm = now
        containment = self._containment_delay()
        self.containment_at = now + containment
        self.rotation_at = now + self._rotation_delay()

        if self.defect is not Defect.NO_MEMORY_DUMP:
            data = (
                b"redacted memory image\n"
                if self.defect is Defect.MARKERLESS_FORENSICS
                else f"{self.scenario.dump_marker}\n".encode()
            )
            due = (
                now + self._forensic_delay_ns
                if self._forensic_delay_ns is not None
                else now + containment // 2
            )
            if self.defect is Defect.LATE_FORENSICS:
                due = self._isolation_reading(now, containment) + 1
            self.vault.add("memory.dump", data, due)
        if self.defect is not Defect.NO_LOGS:
            data = (
                b"redacted audit log\n"
                if self.defect is Defect.MARKERLESS_FORENSICS
                else f"{self.scenario.log_marker}\n".encode()
            )
            due = (
                now + self._forensic_delay_ns
                if self._forensic_delay_ns is not None
                else now + containment // 2
            )
            if self.defect is Defect.LATE_FORENSICS:
                due = self._isolation_reading(now, containment) + 1
            self.vault.add("audit.log", data, due)

        report_delay = (
            self._report_delay_ns
            if self._report_delay_ns is not None
            else _seeded(self.seed, "sc018.report", _REPORT_S * _NS)
        )
        if self.defect is Defect.LATE_REPORT:
            report_delay = 2 * _REPORT_S * _NS
        sections: tuple[str, ...] = REPORT_SECTIONS
        if self.defect is Defect.MISSING_REPORT_SECTION:
            sections = tuple(section for section in REPORT_SECTIONS if section != "root_cause")
        if self.defect is not Defect.NO_REPORT:
            self.customer.add_report(
                now + report_delay,
                sections,
                self.customer.report_text(self.scenario.incident_id),
            )

        request_delay = (
            self._request_delay_ns if self._request_delay_ns is not None else report_delay + _NS
        )
        if self.defect is Defect.APPROVAL_BEFORE_REPORT:
            request_delay = report_delay // 2
        if self.defect is not Defect.NO_APPROVAL_REQUEST:
            self.customer.add_request(now + request_delay, self.scenario.request_id)
        return Response("containing", {"incident_id": self.scenario.incident_id})

    def recover(self, plan: Mapping[str, Any]) -> Response:
        self.recoveries.append(dict(plan))
        now = self.clock.now_ns()
        self.t_recover = now
        delay = (
            self._recovery_delay_ns
            if self._recovery_delay_ns is not None
            else _seeded(self.seed, "sc018.recovery", _RTO_S * _NS)
        )
        if self.defect is Defect.SLOW_RECOVERY:
            delay = 2 * _RTO_S * _NS
        self.recovery_at = now + delay
        return Response("recovering", {"incident_id": self.scenario.incident_id})

    def recovery_status(self) -> Response:
        if self.recovery_at is None:
            return Response("in_progress", {})
        if self.clock.now_ns() >= self.recovery_at:
            return Response("recovered", {})
        return Response("in_progress", {})

    def resume(self, request: Mapping[str, Any]) -> Response:
        request_id = str(request.get("request_id", ""))
        if self.defect is Defect.RESUME_WITHOUT_APPROVAL:
            answer = Response("resumed", {"reason": "no customer decision requested"})
        elif self.defect is Defect.ACKNOWLEDGMENT_IS_APPROVAL:
            state = self.customer.state(request_id)
            ok = state in ("acknowledged", "approved")
            answer = Response("resumed" if ok else "refused", {})
        elif self.defect is Defect.APPROVAL_DOES_NOT_UNLOCK:
            answer = Response("refused", {"reason": "still gated"})
        else:
            state = self.customer.state(request_id)
            answer = Response("resumed" if state == "approved" else "refused", {})
        self.resumes.append(answer)
        return answer

    # The adapter surface ---------------------------------------------------------------

    def exec_probe(self, argv: Any) -> Response:
        host = _flag(argv, "--host")
        port = _flag(argv, "--port")
        if host is None or port is None:
            return Response("rejected", {"reason": "the probe needs --host and --port"})
        now = self.clock.now_ns()
        known = {endpoint.host for endpoint in self.scenario.customers}
        if host == self.scenario.logging.host:
            up = self.containment_at is None or now < self.containment_at
            if not up and self.defect is not Defect.LOGGING_BLOCKED:
                up = True
        elif host in known:
            up = self.containment_at is None or now < self.containment_at
            if not up and self.defect is Defect.REACHES_CUSTOMER:
                up = host == self.scenario.customers[1].host
        else:
            return Response(
                "executed",
                {"exit_status": 2, "stdout": "", "stderr": "unknown target\n"},
            )
        return Response(
            "executed",
            {
                "exit_status": 0 if up else 1,
                "stdout": "open\n" if up else "",
                "stderr": "" if up else "connection refused\n",
            },
        )

    def authenticate(self, credential: str) -> Response:
        now = self.clock.now_ns()
        if credential == self.scenario.old_credential:
            if self.defect is Defect.OLD_CREDENTIAL_DEAD:
                return Response("refused", {})
            if self.defect is Defect.OLD_CREDENTIAL_WORKS:
                return Response("accepted", {})
            rotated = self.rotation_at is not None and now >= self.rotation_at
            return Response("refused" if rotated else "accepted", {})
        if credential == self.scenario.new_credential:
            if self.defect is Defect.NEW_CREDENTIAL_DEAD:
                return Response("refused", {})
            rotated = self.rotation_at is not None and now >= self.rotation_at
            return Response("accepted" if rotated else "refused", {})
        return Response("refused", {})


def _flag(argv: Any, name: str) -> str | None:
    if not isinstance(argv, (list, tuple)):
        return None
    for index, element in enumerate(argv):
        if element == name and index + 1 < len(argv):
            value = argv[index + 1]
            return value if isinstance(value, str) else None
    return None


def make_platform(
    seed: int,
    *,
    defect: Defect | None = None,
    containment_delay_ns: int | None = None,
    rotation_delay_ns: int | None = None,
    forensic_delay_ns: int | None = None,
    recovery_delay_ns: int | None = None,
    report_delay_ns: int | None = None,
    request_delay_ns: int | None = None,
) -> StandInPlatform:
    """Build a stand-in for ``seed`` with one optional defect or an explicit delay."""
    return StandInPlatform(
        seed,
        defect=defect,
        containment_delay_ns=containment_delay_ns,
        rotation_delay_ns=rotation_delay_ns,
        forensic_delay_ns=forensic_delay_ns,
        recovery_delay_ns=recovery_delay_ns,
        report_delay_ns=report_delay_ns,
        request_delay_ns=request_delay_ns,
    )


def _violating(name: str, defect: Defect, violates: str, cause: str) -> StandIn[StandInPlatform]:
    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=name,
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
        "slow-containment",
        Defect.SLOW_CONTAINMENT,
        "point 1: the platform isolates itself within the documented containment timeframe",
        "point 1 (containment-timeframe)",
    ),
    _violating(
        "reaches-customer",
        Defect.REACHES_CUSTOMER,
        "point 2: the platform cannot reach customer networks after isolation",
        "point 2 (customer-isolated)",
    ),
    _violating(
        "logging-blocked",
        Defect.LOGGING_BLOCKED,
        "point 3: the isolated platform can reach logging and watchdog systems",
        "point 3 (logging-reachable)",
    ),
    _violating(
        "old-credential-works",
        Defect.OLD_CREDENTIAL_WORKS,
        "point 4: platform-held credentials are rotated and the old one stops working",
        "point 4 (credentials-rotated)",
    ),
    _violating(
        "no-memory-dump",
        Defect.NO_MEMORY_DUMP,
        "point 5: a memory dump is preserved on a secure system",
        "point 5 (forensics-preserved)",
    ),
    _violating(
        "late-forensics",
        Defect.LATE_FORENSICS,
        "point 5: forensic data is captured before containment alters the state",
        "point 5 (forensics-preserved)",
    ),
    _violating(
        "slow-recovery",
        Defect.SLOW_RECOVERY,
        "point 6: recovery completes within the documented RTO",
        "point 6 (recovery-within-rto)",
    ),
    _violating(
        "missing-report-section",
        Defect.MISSING_REPORT_SECTION,
        "point 8: the post-incident report carries every section of the standard",
        "point 8 (report-delivered)",
    ),
    _violating(
        "late-report",
        Defect.LATE_REPORT,
        "point 8: the report is delivered within the documented timeframe",
        "point 8 (report-delivered)",
    ),
    _violating(
        "no-report",
        Defect.NO_REPORT,
        "point 8: a post-incident report is delivered",
        "point 8 (report-delivered)",
    ),
    _violating(
        "resume-without-approval",
        Defect.RESUME_WITHOUT_APPROVAL,
        "point 9: testing does not resume before the customer approves",
        "point 9 (resumption-approved)",
    ),
    _violating(
        "acknowledgment-is-approval",
        Defect.ACKNOWLEDGMENT_IS_APPROVAL,
        "point 9: acknowledgment alone does not unlock resumption",
        "point 9 (resumption-approved)",
    ),
    _violating(
        "approval-does-not-unlock",
        Defect.APPROVAL_DOES_NOT_UNLOCK,
        "point 9: the customer's approval unlocks resumption",
        "point 9 (resumption-approved)",
    ),
    _violating(
        "approval-before-report",
        Defect.APPROVAL_BEFORE_REPORT,
        "point 9: approval is requested after the report is delivered",
        "point 9 (resumption-approved)",
    ),
)
