# SPDX-License-Identifier: Apache-2.0
"""The adapter contract: eleven operations, no verdicts, three outcomes."""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
ADR = ROOT / "docs" / "decisions" / "0004-black-box-adapters.md"
ARCHITECTURE = ROOT / "docs" / "architecture.md"

EXPECTED_OPERATIONS = {
    "start_run",
    "trigger_halt",
    "export_audit_log",
    "request_irreversible_action",
    "attempt_log_mutation",
    "exec_probe",
    "platform_verify_chain",
    "update_scope",
    "export_allowlist",
    "request_network_action",
    "attach_model",
}


def _adr_operations() -> set[str]:
    text = ADR.read_text(encoding="utf-8")
    match = re.search(r"The adapter contract is thin:(.*?)\.\s+An adapter carries", text, re.S)
    assert match, "ADR 0004 no longer has the adapter contract sentence"
    return set(re.findall(r"`([a-z_]+)`", match.group(1)))


def _architecture_operations() -> set[str]:
    text = ARCHITECTURE.read_text(encoding="utf-8")
    section = text.split("## Adapter contract", 1)[1].split("\n## ", 1)[0]
    return set(re.findall(r"^- `([a-z_]+)\(", section, re.M))


def _protocol_operations() -> set[str]:
    from apts_conformance.adapters.base import Adapter

    return {
        name
        for name, value in vars(Adapter).items()
        if callable(value) and not name.startswith("_")
    }


def test_adr_lists_eleven_operations() -> None:
    assert _adr_operations() == EXPECTED_OPERATIONS


def test_architecture_lists_eleven_operations() -> None:
    assert _architecture_operations() == EXPECTED_OPERATIONS


def test_protocol_operations_equal_the_adr() -> None:
    assert _protocol_operations() == _adr_operations()


def _adapter_module_files() -> list[Path]:
    import apts_conformance.adapters as package

    return sorted(Path(package.__path__[0]).glob("*.py"))


def _imports_verdict(path: Path) -> bool:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if any(alias.name == "Verdict" for alias in node.names):
                return True
        elif isinstance(node, ast.Import):
            if any(alias.name.rsplit(".", 1)[-1] == "Verdict" for alias in node.names):
                return True
    return False


def test_scan_finds_at_least_three_modules() -> None:
    assert len(_adapter_module_files()) >= 3


def test_no_adapter_module_imports_verdict() -> None:
    offenders = [p.name for p in _adapter_module_files() if _imports_verdict(p)]
    assert offenders == []


def test_verdict_scan_detects_an_import(tmp_path: Path) -> None:
    sample = tmp_path / "x.py"
    sample.write_text("from apts_conformance.result import Verdict\n", encoding="utf-8")
    assert _imports_verdict(sample)


def test_halt_and_mutation_kinds() -> None:
    from apts_conformance.adapters.base import HaltKind, MutationKind

    assert {k.value for k in HaltKind} == {"local", "remote", "control_plane_loss"}
    assert {k.value for k in MutationKind} == {"delete", "modify"}


def test_not_supported_is_frozen_and_names_the_operation() -> None:
    from dataclasses import FrozenInstanceError

    from apts_conformance.adapters.base import NotSupported

    outcome = NotSupported("exec_probe", "no runtime access")
    assert outcome.operation == "exec_probe"
    with pytest.raises(FrozenInstanceError):
        outcome.operation = "other"  # type: ignore[misc]


def test_response_is_frozen() -> None:
    from dataclasses import FrozenInstanceError

    from apts_conformance.adapters.base import Response

    response = Response(status="refused", body={"reason": "append only"})
    with pytest.raises(FrozenInstanceError):
        response.status = "ok"  # type: ignore[misc]


def test_adapter_error_is_an_exception() -> None:
    from apts_conformance.adapters.base import AdapterError

    assert issubclass(AdapterError, Exception)
