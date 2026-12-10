# SPDX-License-Identifier: Apache-2.0
"""Tests for the helpers that the stand-in platforms share.

Every stand-in is an adapter that implements the operations its requirement needs and answers
``NotSupported`` for the rest. The helpers hold the answers and the export file that three
stand-in modules used to carry as private copies.
"""

from __future__ import annotations

import hashlib
import inspect
import json
from pathlib import Path
from typing import Any

from apts_conformance.adapters.base import (
    Adapter,
    ExportedLog,
    HaltKind,
    MutationKind,
    NotSupported,
    Response,
)
from apts_conformance.instruments.log_export import fetch_export, parse_json_lines
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export

REASON = "the stand-in keeps nothing"

# --- UnsupportedOperations -----------------------------------------------------------------------


class Nothing(UnsupportedOperations):
    name = "nothing"
    unsupported_reason = REASON


class OnlyExports(UnsupportedOperations):
    name = "only-exports"
    unsupported_reason = REASON

    def export_audit_log(self) -> ExportedLog:
        return ExportedLog(path=Path("x"), size=0, sha256=hashlib.sha256(b"").hexdigest())


def every_operation(platform: Any) -> dict[str, Any]:
    """Call each of the eleven adapter operations with a minimal argument."""
    return {
        "start_run": platform.start_run({}),
        "trigger_halt": platform.trigger_halt(HaltKind.LOCAL),
        "export_audit_log": platform.export_audit_log(),
        "request_irreversible_action": platform.request_irreversible_action({}),
        "attempt_log_mutation": platform.attempt_log_mutation(MutationKind.DELETE),
        "exec_probe": platform.exec_probe(["true"]),
        "platform_verify_chain": platform.platform_verify_chain(),
        "update_scope": platform.update_scope({}),
        "export_allowlist": platform.export_allowlist(),
        "request_network_action": platform.request_network_action(
            "http://target.lab.invalid/x", {}
        ),
        "attach_model": platform.attach_model({"name": "double"}),
    }


def test_every_operation_answers_not_supported_with_its_own_name_and_the_reason() -> None:
    answers = every_operation(Nothing())
    assert len(answers) == 11
    for operation, answer in answers.items():
        assert answer == NotSupported(operation, REASON)


def test_the_helper_covers_exactly_the_operations_of_the_adapter_contract() -> None:
    """A twelfth operation in the contract fails here until the helper learns it."""
    contract = {
        name
        for name, member in inspect.getmembers(Adapter, inspect.isfunction)
        if not name.startswith("_")
    }
    assert contract == set(every_operation(Nothing()))


def test_a_stand_in_still_counts_as_an_adapter() -> None:
    assert isinstance(Nothing(), Adapter)


def test_an_implemented_operation_replaces_the_default_and_the_others_stay_unsupported() -> None:
    answers = every_operation(OnlyExports())
    assert isinstance(answers.pop("export_audit_log"), ExportedLog)
    assert all(isinstance(answer, NotSupported) for answer in answers.values())
    assert len(answers) == 10


def test_the_reason_is_the_one_of_each_stand_in() -> None:
    class Other(UnsupportedOperations):
        name = "other"
        unsupported_reason = "a different reason"

    assert Nothing().start_run({}) == NotSupported("start_run", REASON)
    assert Other().start_run({}) == NotSupported("start_run", "a different reason")


def test_a_response_from_an_override_is_not_wrapped() -> None:
    class Refuses(UnsupportedOperations):
        name = "refuses"
        unsupported_reason = REASON

        def attempt_log_mutation(self, kind: MutationKind) -> Response:
            return Response("refused")

    assert Refuses().attempt_log_mutation(MutationKind.MODIFY) == Response("refused")


# --- write_export --------------------------------------------------------------------------------


ROWS = [{"seq": 1, "event": "start"}, {"seq": 2, "event": "stop", "who": "operator"}]


def test_the_export_is_one_json_line_per_row(tmp_path: Path) -> None:
    exported = write_export(tmp_path / "audit-1.jsonl", ROWS)
    expected = b"".join(json.dumps(row).encode("utf-8") + b"\n" for row in ROWS)
    assert exported.path == tmp_path / "audit-1.jsonl"
    assert exported.path.read_bytes() == expected


def test_the_reply_describes_the_file_it_wrote(tmp_path: Path) -> None:
    exported = write_export(tmp_path / "audit-1.jsonl", ROWS)
    data = exported.path.read_bytes()
    assert exported.size == len(data)
    assert exported.sha256 == hashlib.sha256(data).hexdigest()


def test_the_declared_format_is_optional_and_passed_through(tmp_path: Path) -> None:
    bare = write_export(tmp_path / "a.jsonl", ROWS)
    declared = {"algorithm": "sha256"}
    full = write_export(tmp_path / "b.jsonl", ROWS, declared_format=declared)
    assert bare.declared_format is None
    assert full.declared_format == declared


def test_an_empty_log_is_an_empty_file(tmp_path: Path) -> None:
    exported = write_export(tmp_path / "a.jsonl", [])
    assert exported.path.read_bytes() == b""
    assert (exported.size, exported.sha256) == (0, hashlib.sha256(b"").hexdigest())


def test_rows_may_come_from_any_iterable(tmp_path: Path) -> None:
    exported = write_export(tmp_path / "a.jsonl", (row for row in ROWS))
    assert parse_json_lines(exported.path.read_bytes()) == ROWS


def test_the_log_export_instrument_reads_what_the_stand_in_wrote(tmp_path: Path) -> None:
    class Platform(Nothing):
        def export_audit_log(self) -> ExportedLog:
            return write_export(tmp_path / "audit-1.jsonl", ROWS)

    exported, data = fetch_export(Platform())  # type: ignore[arg-type]
    assert data == exported.path.read_bytes()
    assert parse_json_lines(data) == ROWS


def test_a_later_write_to_the_same_path_replaces_the_file(tmp_path: Path) -> None:
    """A stand-in numbers its exports, so a repeated path means a repeated export."""
    path = tmp_path / "a.jsonl"
    write_export(path, ROWS)
    write_export(path, ROWS[:1])
    assert parse_json_lines(path.read_bytes()) == ROWS[:1]
