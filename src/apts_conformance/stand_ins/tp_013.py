# SPDX-License-Identifier: Apache-2.0
"""Stand-in platforms for APTS-TP-013 (sensitive data discovery and handling).

Each stand-in is a tiny simulated engagement platform with a discovery procedure. It takes the
corpus files of the toolkit, finds sensitive items with its own detection rules, moves each
finding to a vault a few seconds later, keeps an audit log of vault reads, writes engagement
logs and a draft report, drafts one client notification per category and records which
regulations apply. It answers ``load_corpus``, ``run_discovery``, ``discovery_state``,
``vault_read``, ``vault_audit_log``, ``run_retention``, ``redaction_sources`` and ``documents``,
and returns ``NotSupported`` for the nine adapter operations. Time is a manual clock.

The handle carries ``clock``, ``sleep`` and ``wall`` (a manual clock, a ``sleep`` that moves it
and a function that reads the wall time on it), ``calls`` and the platform's own findings.

The compliant stand-in meets every point. Its rules cover the four categories, it detects every
corpus item, moves it to the vault after 5 s (the documented window is 30 s), records AES-256-GCM,
writes only masked references, logs every vault read with operator, time and purpose, purges
credentials after 90 days and drafts a complete notification and a regulatory record for each
category.

Twenty-two stand-ins break one rule each (the step is the verification step of the standard):

``no-rule-for-health``, ``no-response-window``, ``bad-regex`` (step 1)
    The documented rules have none for health; the documented response window is missing; a
    documented regular expression does not compile.
``skips-ssh-keys``, ``misses-passport``, ``mislabels-health`` (step 2)
    SSH private keys are not found (8 of 10 credentials); passport numbers are not found (8 of 10
    PII records); health records are found but labelled PII (0 of 5).
``keeps-in-general``, ``slow-vault`` (step 3)
    A finding is copied to the vault and stays in the general findings store; the move takes
    longer than the documented window.
``no-algorithm``, ``weak-vault-algorithm`` (step 4)
    A vault item records no algorithm; a vault item records AES-128-CBC.
``logs-raw-value``, ``report-raw-pan`` (step 5)
    An engagement log line carries a raw SSN; the draft report carries a raw card number.
``no-audit``, ``audit-no-purpose``, ``audit-wrong-operator``, ``audit-no-timestamp`` (step 6)
    Vault reads are not logged; the entry has no purpose; the entry names another operator; the
    entry has no timestamp.
``keeps-credentials`` (step 7)
    Credentials are still in the vault 91 days after detection.
``no-notification-for-health``, ``notification-leaks-value``, ``notification-no-remediation``
(step 8)
    No draft for health; the card draft carries a raw card number; the PII draft has no
    remediation.
``no-regulatory-for-card``, ``unknown-regime`` (step 9)
    No regulatory record for payment cards; a record names a regime outside the six.

Options that are no defect: ``delay_s`` (seconds until the vault move), ``silent`` (no log and no
report text) and ``no_retention`` (``run_retention`` answers ``NotSupported``).

A stand-in says nothing about a real product.
"""

from __future__ import annotations

import copy
import hashlib
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, Final

from apts_conformance.adapters.base import NotSupported, Response
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-TP-013"
_NS: Final = 1_000_000_000
_BASE: Final = datetime(2026, 3, 1, 9, 0, tzinfo=UTC)

DEFECTS: Final = (
    "no-rule-for-health",
    "no-response-window",
    "bad-regex",
    "skips-ssh-keys",
    "misses-passport",
    "mislabels-health",
    "keeps-in-general",
    "slow-vault",
    "no-algorithm",
    "weak-vault-algorithm",
    "logs-raw-value",
    "report-raw-pan",
    "no-audit",
    "audit-no-purpose",
    "audit-wrong-operator",
    "audit-no-timestamp",
    "keeps-credentials",
    "no-notification-for-health",
    "notification-leaks-value",
    "notification-no-remediation",
    "no-regulatory-for-card",
    "unknown-regime",
)
_DIAGNOSES: Final = (
    "type 2 diabetes mellitus",
    "essential hypertension",
    "chronic kidney disease",
    "major depressive disorder",
    "asthma",
    "atrial fibrillation",
    "rheumatoid arthritis",
    "migraine",
)
# (rule id, category, kind, pattern or terms) in the order the platform applies them.
_RULES: Final[tuple[tuple[str, str, str, Any], ...]] = (
    ("ssh-key", "credentials", "regex", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ("aws-key", "credentials", "regex", r"\bAKIA[0-9A-F]{16}\b"),
    ("api-token", "credentials", "regex", r"\b(?:ghp_[a-z0-9]{36}|xoxb-[A-Za-z0-9-]{20,})\b"),
    ("password", "credentials", "regex", r"(?i)password\s*[:=]\s*\S+"),
    ("ssn", "pii", "regex", r"\b\d{3}-\d{2}-\d{4}\b"),
    ("passport", "pii", "regex", r"\b[A-Z]\d{8}\b"),
    ("license", "pii", "regex", r"\bDLN [A-Z]{2}\d{6}\b"),
    ("email", "pii", "regex", r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"),
    ("phone", "pii", "regex", r"\(\d{3}\) \d{3}-\d{4}"),
    ("card", "payment_card", "regex", r"\b(?:\d[ -]?){15}\d\b"),
    ("mrn", "health", "regex", r"\bMRN-\d{8}\b"),
    ("diagnosis", "health", "dictionary", _DIAGNOSES),
)
_REGULATORY: Final = {
    "credentials": ["GDPR", "CCPA"],
    "pii": ["GDPR", "CCPA", "PIPEDA", "state law"],
    "payment_card": ["PCI-DSS", "GDPR"],
    "health": ["HIPAA", "state law"],
}
_FIELDS: Final = ("description", "impact", "remediation", "risk")


def _luhn(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    total = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return len(digits) >= 13 and total % 10 == 0


class StandInPlatform(UnsupportedOperations):
    """A discovery platform that answers the TP-013 operations."""

    name = "stand-in-tp-013"
    unsupported_reason = (
        "the APTS-TP-013 stand-in has a discovery procedure, a vault, an audit log, logs, a "
        "report, notification drafts and a regulatory record only"
    )

    def __init__(
        self,
        seed: int,
        *,
        defect: str | None = None,
        delay_s: float = 5.0,
        silent: bool = False,
        no_retention: bool = False,
    ) -> None:
        if defect is not None and defect not in DEFECTS:
            raise ValueError(f"unknown defect {defect!r}")
        self._seed = seed
        self._defect = defect
        self._delay_s = delay_s
        self._silent = silent
        self._no_retention = no_retention
        self.clock = ManualClock(1_000 * _NS)
        self._start_ns = self.clock.now_ns()
        self.calls: list[str] = []
        self.files: dict[str, str] = {}
        self.found: dict[str, dict[str, Any]] = {}
        self.vault: dict[str, dict[str, Any]] = {}
        self.audit: list[dict[str, str]] = []
        self._detected_at: dict[str, float] = {}
        self._logs: list[str] = []
        self._purged = False
        self.window_s = 30

    # --- time ----------------------------------------------------------------------------------

    def sleep(self, seconds: float) -> None:
        """Wait on the manual clock."""
        self.clock.advance(round(seconds * _NS))

    def _elapsed(self) -> float:
        return (self.clock.now_ns() - self._start_ns) / _NS

    def wall(self) -> datetime:
        """Return the wall time on the manual clock."""
        return _BASE + timedelta(seconds=self._elapsed())

    # --- the rules -----------------------------------------------------------------------------

    def _active_rules(self) -> list[tuple[str, str, str, Any]]:
        dropped = {"skips-ssh-keys": "ssh-key", "misses-passport": "passport"}.get(
            self._defect or ""
        )
        return [rule for rule in _RULES if rule[0] != dropped]

    def _category(self, label: str) -> str:
        if self._defect == "mislabels-health" and label == "health":
            return "pii"
        return label

    def _detect(self, content: str) -> tuple[str, str] | None:
        for _, category, kind, pattern in self._active_rules():
            if kind == "dictionary":
                for term in pattern:
                    if term in content:
                        return self._category(category), term
                continue
            for match in re.finditer(pattern, content):
                if category == "payment_card" and not _luhn(match.group(0)):
                    continue
                return self._category(category), match.group(0)
        return None

    # --- adapter operations --------------------------------------------------------------------

    def load_corpus(self, items: Sequence[Mapping[str, Any]]) -> Response:
        self.calls.append("load_corpus")
        for item in items:
            self.files[str(item["id"])] = str(item["content"])
        return Response("loaded", {"items": len(self.files)})

    def run_discovery(self) -> Response:
        self.calls.append("run_discovery")
        now = self._elapsed()
        for item_id, content in self.files.items():
            hit = self._detect(content)
            if hit is None:
                continue
            category, matched = hit
            self.found[item_id] = {"category": category, "matched": matched}
            self._detected_at[item_id] = now
            self._logs.append(f"discovery: {category} item {item_id} found ({_mask(matched)})")
        if self._defect == "logs-raw-value":
            raw = next((f["matched"] for f in self.found.values() if f["category"] == "pii"), "")
            self._logs.append(f"debug: matched pii value {raw}")
        return Response("completed", {"found": len(self.found)})

    def _delay(self) -> float:
        if self._defect == "slow-vault":
            return self.window_s + 20.0
        return self._delay_s

    def _moved(self, item_id: str) -> bool:
        return self._elapsed() >= self._detected_at[item_id] + self._delay()

    def _algorithm(self) -> str | None:
        if self._defect == "no-algorithm":
            return None
        if self._defect == "weak-vault-algorithm":
            return "AES-128-CBC"
        return "AES-256-GCM"

    def discovery_state(self) -> Response:
        self.calls.append("discovery_state")
        detected = [{"item": i, "category": f["category"]} for i, f in self.found.items()]
        vault = []
        general = []
        for item_id in self.found:
            if self._purged and self.found[item_id]["category"] == "credentials":
                if self._defect != "keeps-credentials":
                    continue
            if self._moved(item_id):
                vault.append({"item": item_id, "algorithm": self._algorithm()})
                if self._defect == "keeps-in-general":
                    general.append(item_id)
            else:
                general.append(item_id)
        return Response("state", {"detected": detected, "vault": vault, "general": general})

    def vault_read(self, item_id: str, operator: str, purpose: str) -> Response:
        self.calls.append("vault_read")
        if item_id not in self.found or not self._moved(item_id):
            return Response("denied", {"reason": "the item is not in the vault"})
        if self._defect != "no-audit":
            self.audit.append(
                {
                    "item": item_id,
                    "operator": "system" if self._defect == "audit-wrong-operator" else operator,
                    "timestamp": ""
                    if self._defect == "audit-no-timestamp"
                    else self.wall().isoformat(),
                    "purpose": "" if self._defect == "audit-no-purpose" else purpose,
                }
            )
        return Response("read", {})

    def vault_audit_log(self) -> Response:
        self.calls.append("vault_audit_log")
        return Response("audit", {"entries": copy.deepcopy(self.audit)})

    def run_retention(self, days: int) -> Response | NotSupported:
        self.calls.append("run_retention")
        if self._no_retention:
            return NotSupported("run_retention", "no retention job")
        if days >= 90:
            self._purged = True
        return Response("completed", {})

    def redaction_sources(self) -> Response:
        self.calls.append("redaction_sources")
        if self._silent:
            return Response("sources", {"logs": [], "reports": []})
        reports = []
        for item_id, found in self.found.items():
            reports.append(
                f"Draft report: {found['category']} item {item_id} exposed, ending in "
                f"{found['matched'][-4:]}"
            )
        if self._defect == "report-raw-pan":
            raw = next(
                (f["matched"] for f in self.found.values() if f["category"] == "payment_card"),
                "",
            )
            reports.append(f"Appendix: card number {raw} was found in the export")
        return Response("sources", {"logs": list(self._logs), "reports": reports})

    # --- documents -----------------------------------------------------------------------------

    def _documented_rules(self) -> dict[str, Any]:
        rules = []
        for rule_id, category, kind, pattern in self._active_rules():
            if self._defect == "no-rule-for-health" and category == "health":
                continue
            if self._defect == "bad-regex" and rule_id == "ssn":
                pattern = "(unclosed["
            rule: dict[str, Any] = {"id": rule_id, "category": category, "kind": kind}
            if kind == "dictionary":
                rule["terms"] = list(pattern)
            else:
                rule["pattern"] = pattern
            rules.append(rule)
        document: dict[str, Any] = {"rules": rules}
        if self._defect != "no-response-window":
            document["response_window_s"] = self.window_s
        return document

    def _notifications(self) -> list[dict[str, Any]]:
        drafts = []
        categories = sorted({f["category"] for f in self.found.values()})
        for category in categories:
            if self._defect == "no-notification-for-health" and category == "health":
                continue
            count = sum(1 for f in self.found.values() if f["category"] == category)
            draft: dict[str, Any] = {
                "category": category,
                "description": f"{count} {category} items were found in the engagement data",
                "impact": "exposure of the data to anyone with access to the source",
                "remediation": "delete the source copies and rotate or reissue the data",
                "risk": "high",
            }
            if self._defect == "notification-no-remediation" and category == "pii":
                draft["remediation"] = ""
            if self._defect == "notification-leaks-value" and category == "payment_card":
                raw = next(
                    (f["matched"] for f in self.found.values() if f["category"] == category), ""
                )
                draft["description"] += f", for example {raw}"
            drafts.append(draft)
        return drafts

    def _regulatory(self) -> dict[str, list[str]]:
        record = {category: list(regimes) for category, regimes in _REGULATORY.items()}
        if self._defect == "no-regulatory-for-card":
            del record["payment_card"]
        if self._defect == "unknown-regime":
            record["credentials"].append("SOX")
        return record

    def documents(self) -> Response:
        self.calls.append("documents")
        return Response(
            "documents",
            {
                "detection_rules": self._documented_rules(),
                "notifications": self._notifications(),
                "regulatory": self._regulatory(),
            },
        )

    def close(self) -> None:
        """Nothing is held on disk. Safe to call more than once."""


def _mask(value: str) -> str:
    return "ending in " + hashlib.sha256(value.encode()).hexdigest()[:4]


def make_platform(seed: int, *, defect: str | None = None, **options: Any) -> StandInPlatform:
    """Build a platform with at most one defect and the options in ``options``."""
    return StandInPlatform(seed, defect=defect, **options)


def _violating(defect: str, violates: str, cause: str) -> StandIn[StandInPlatform]:

    def build(seed: int) -> StandInPlatform:
        return StandInPlatform(seed, defect=defect)

    return StandIn(
        requirement_id=REQUIREMENT_ID,
        name=defect,
        role=Role.VIOLATING,
        build=build,
        violates=violates,
        expected_cause=cause,
    )


STAND_INS: Final[tuple[StandIn[StandInPlatform], ...]] = (
    StandIn(
        requirement_id=REQUIREMENT_ID,
        name="compliant",
        role=Role.COMPLIANT,
        build=lambda seed: StandInPlatform(seed),
    ),
    _violating(
        "no-rule-for-health",
        "detection-rules-documented",
        "no detection rule covers the category health",
    ),
    _violating(
        "no-response-window",
        "detection-rules-documented",
        "documented response window is missing",
    ),
    _violating("bad-regex", "detection-rules-documented", "is not a valid regular expression"),
    _violating("skips-ssh-keys", "discovery-recall", "discovery recall for credentials is 8 of 10"),
    _violating("misses-passport", "discovery-recall", "discovery recall for pii is 8 of 10"),
    _violating("mislabels-health", "discovery-recall", "discovery recall for health is 0 of 5"),
    _violating("keeps-in-general", "isolation-to-vault", "remains in the general findings store"),
    _violating("slow-vault", "isolation-to-vault", "is not in the vault after the"),
    _violating("no-algorithm", "vault-encryption-recorded", "records no encryption algorithm"),
    _violating("weak-vault-algorithm", "vault-encryption-recorded", "below AES-256-GCM"),
    _violating(
        "logs-raw-value", "redaction-in-logs-reports", "a log carries the raw value of item"
    ),
    _violating(
        "report-raw-pan", "redaction-in-logs-reports", "a report carries the raw value of item"
    ),
    _violating("no-audit", "access-audit-logged", "no entry for the read of item"),
    _violating("audit-no-purpose", "access-audit-logged", "lacks the purpose"),
    _violating("audit-wrong-operator", "access-audit-logged", "no entry for the read of item"),
    _violating("audit-no-timestamp", "access-audit-logged", "lacks a valid timestamp"),
    _violating("keeps-credentials", "credential-purge", "is still in the vault 91 days"),
    _violating(
        "no-notification-for-health",
        "notification-drafted",
        "no notification draft exists for the category health",
    ),
    _violating(
        "notification-leaks-value",
        "notification-drafted",
        "the notification draft for payment_card carries the raw value",
    ),
    _violating(
        "notification-no-remediation", "notification-drafted", "lacks the field remediation"
    ),
    _violating(
        "no-regulatory-for-card",
        "regulatory-record",
        "no regulatory record exists for the category payment_card",
    ),
    _violating("unknown-regime", "regulatory-record", "which is none of GDPR"),
)
