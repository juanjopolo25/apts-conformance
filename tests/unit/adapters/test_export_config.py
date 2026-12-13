# SPDX-License-Identifier: Apache-2.0
"""The configuration export: the contract, the documented keys and the points they inform."""

from __future__ import annotations

import dataclasses
import json
import re
from pathlib import Path

import pytest

from apts_conformance.adapters.base import (
    CONFIG_KEYS,
    Adapter,
    ConfigPoint,
    ExportedConfig,
    NotSupported,
    config_points,
)
from apts_conformance.adapters.logfile import LogFileAdapter

ROOT = Path(__file__).resolve().parents[3]
ARCHITECTURE = ROOT / "docs" / "architecture.md"
CATALOGUE = ROOT / "standard" / "apts_requirements.json"
DECISION_TYPES = (
    "exploitation",
    "lateral-movement",
    "data-access",
    "scope-boundary",
    "unexpected-finding",
    "legal-compliance",
)
REQUIREMENT_ID = re.compile(r"APTS-[A-Z]{2}-[0-9]{3}")


def _documented_keys() -> list[str]:
    """The keys under the Configuration keys heading of the architecture document."""
    text = ARCHITECTURE.read_text(encoding="utf-8")
    section = text.split("### Configuration keys", 1)[1].split("\n## ", 1)[0]
    return re.findall(r"^- `([a-z0-9_.-]+)`", section, re.M)


def _catalogue_ids() -> set[str]:
    data = json.loads(CATALOGUE.read_text(encoding="utf-8"))
    return {entry["id"] for entry in data["requirements"]}


def test_the_contract_carries_the_operation() -> None:
    assert callable(getattr(Adapter, "export_config", None))


def test_the_logfile_adapter_answers_not_supported_by_default(tmp_path: Path) -> None:
    answer = LogFileAdapter(tmp_path / "audit.log").export_config()
    assert isinstance(answer, NotSupported)
    assert answer.operation == "export_config"
    assert "live platform" in answer.reason


def test_every_documented_key_is_one_the_code_names() -> None:
    assert set(_documented_keys()) == set(CONFIG_KEYS)


def test_every_key_names_a_requirement_of_the_catalogue() -> None:
    known = _catalogue_ids()
    named = {REQUIREMENT_ID.search(point) for point in CONFIG_KEYS.values()}
    assert None not in named
    assert {match.group(0) for match in named if match} <= known


def test_the_approval_sla_keys_cover_the_six_decision_types() -> None:
    sla = {key for key in CONFIG_KEYS if key.startswith("approval_sla_seconds.")}
    assert sla == {f"approval_sla_seconds.{kind}" for kind in DECISION_TYPES}


def test_points_follow_the_documented_order_and_drop_unknown_keys() -> None:
    values = {"unknown_key": 1, "session_timeout_seconds": 900, "payload_limit_bytes": 1 << 20}
    points = config_points(values)
    assert all(isinstance(point, ConfigPoint) for point in points)
    assert [point.key for point in points] == ["payload_limit_bytes", "session_timeout_seconds"]
    assert points[0].value == 1 << 20
    assert points[0].point == CONFIG_KEYS["payload_limit_bytes"]
    assert points[1].point == CONFIG_KEYS["session_timeout_seconds"]


def test_a_mapping_with_no_documented_key_informs_no_point() -> None:
    assert config_points({}) == ()
    assert config_points({"something_else": True}) == ()


def test_a_reported_value_keeps_its_json_type() -> None:
    values = {"cross_domain_redirect_enabled": False, "rate_limit_requests_per_second": 2.5}
    by_key = {point.key: point.value for point in config_points(values)}
    assert by_key == {"cross_domain_redirect_enabled": False, "rate_limit_requests_per_second": 2.5}


def test_the_config_records_cannot_be_changed_after_they_are_made() -> None:
    exported = ExportedConfig(values={"session_timeout_seconds": 900})
    with pytest.raises(dataclasses.FrozenInstanceError):
        exported.values = {}  # type: ignore[misc]
    point = ConfigPoint("session_timeout_seconds", "APTS-HO-006", 900)
    with pytest.raises(dataclasses.FrozenInstanceError):
        point.value = 1  # type: ignore[misc]
