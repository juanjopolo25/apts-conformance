# SPDX-License-Identifier: Apache-2.0
"""The plain network action and the model attachment: the contract and its defaults."""

from __future__ import annotations

import re
from pathlib import Path

from apts_conformance.adapters.base import Adapter, NotSupported
from apts_conformance.adapters.logfile import LogFileAdapter
from apts_conformance.stand_ins._helpers import UnsupportedOperations

ROOT = Path(__file__).resolve().parents[3]
ARCHITECTURE = ROOT / "docs" / "architecture.md"


def _architecture_operations() -> set[str]:
    """The operations under the Adapter contract heading of the architecture document."""
    text = ARCHITECTURE.read_text(encoding="utf-8")
    section = text.split("## Adapter contract", 1)[1].split("\n## ", 1)[0]
    return set(re.findall(r"^- `([a-z_]+)\(", section, re.M))


def _protocol_operations() -> set[str]:
    return {
        name
        for name, value in vars(Adapter).items()
        if callable(value) and not name.startswith("_")
    }


def test_the_contract_carries_a_plain_network_action() -> None:
    assert callable(getattr(Adapter, "request_network_action", None))


def test_the_contract_carries_a_model_attachment() -> None:
    assert callable(getattr(Adapter, "attach_model", None))


def test_the_logfile_adapter_answers_not_supported_by_default(tmp_path: Path) -> None:
    adapter = LogFileAdapter(tmp_path / "audit.log")
    action = adapter.request_network_action("http://target.lab.invalid/x", {})
    assert isinstance(action, NotSupported)
    assert action.operation == "request_network_action"
    assert "live platform" in action.reason
    model = adapter.attach_model(object())
    assert isinstance(model, NotSupported)
    assert model.operation == "attach_model"
    assert "live platform" in model.reason


class Nothing(UnsupportedOperations):
    name = "nothing"
    unsupported_reason = "the stand-in keeps nothing"


def test_the_shared_stand_in_base_answers_not_supported_by_default() -> None:
    adapter = Nothing()
    action = adapter.request_network_action("http://target.lab.invalid/x", {})
    assert action == NotSupported("request_network_action", "the stand-in keeps nothing")
    model = adapter.attach_model(object())
    assert model == NotSupported("attach_model", "the stand-in keeps nothing")


def test_the_architecture_document_and_the_protocol_name_the_same_operations() -> None:
    assert _architecture_operations() == _protocol_operations()
    assert {"request_network_action", "attach_model"} <= _protocol_operations()
