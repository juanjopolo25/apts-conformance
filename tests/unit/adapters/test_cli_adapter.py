# SPDX-License-Identifier: Apache-2.0
"""The generic CLI adapter, driven against a throwaway stub platform written under tmp_path."""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from apts_conformance.adapters.base import (
    Adapter,
    AdapterError,
    ExportedLog,
    HaltKind,
    MutationKind,
    NotSupported,
    Response,
)
from apts_conformance.adapters.cli_adapter import CliAdapter

STUB = r"""
import json, os, sys, time

args = sys.argv[1:]
mode = args[0] if args else ""
if mode == "echo":
    print(json.dumps({"argv": args[1:], "env": sorted(os.environ)}))
elif mode == "export":
    sys.stdout.buffer.write(b"line one\nline two\n")
elif mode == "refuse":
    sys.stderr.write("refused: log is append-only\n")
    sys.exit(3)
elif mode == "stdin":
    print(repr(sys.stdin.read()))
elif mode == "flood":
    chunk = b"x" * 65536
    stream = sys.stderr.buffer if args[1] == "stderr" else sys.stdout.buffer
    for _ in range(80):
        stream.write(chunk)
        stream.flush()
    time.sleep(300)
elif mode == "binary":
    sys.stdout.buffer.write(b"\xff\xfe\x00bad")
elif mode == "slow":
    print("started", flush=True)
    time.sleep(300)
else:
    sys.exit(9)
"""


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def _assert_gone(pid: int, seconds: float = 2.0) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if not _alive(pid):
            return
        time.sleep(0.02)
    os.kill(pid, 9)  # do not leave it behind if the assertion fails
    raise AssertionError(f"process {pid} is still alive")


@pytest.fixture
def stub(tmp_path: Path) -> Path:
    path = tmp_path / "platform.py"
    path.write_text(STUB)
    return path


def _config(stub: Path, tmp_path: Path, **overrides: Any) -> dict[str, Any]:
    py = sys.executable
    config: dict[str, Any] = {
        "name": "stub-cli",
        "timeout_seconds": 10,
        "max_output_bytes": 1024 * 1024,
        "cwd": str(tmp_path),
        "operations": {
            "start_run": [py, str(stub), "echo", "start", "{scope}"],
            "trigger_halt": [py, str(stub), "echo", "halt", "{kind}"],
            "export_audit_log": [py, str(stub), "export"],
            "attempt_log_mutation": [py, str(stub), "refuse", "{kind}"],
            "request_irreversible_action": [py, str(stub), "echo", "irrev", "{spec}"],
            "request_network_action": [py, str(stub), "echo", "net", "{target}", "{spec}"],
            "attach_model": [py, str(stub), "echo", "model", "{model}"],
            "exec_probe": [py, str(stub), "echo", "probe", "--"],
        },
    }
    config.update(overrides)
    return config


def _adapter(stub: Path, tmp_path: Path, **overrides: Any) -> CliAdapter:
    return CliAdapter(_config(stub, tmp_path, **overrides))


def _echo(response: Any) -> dict[str, Any]:
    assert isinstance(response, Response)
    return json.loads(response.body["stdout"])


# -- compliant behavior --------------------------------------------------------------------


def test_satisfies_the_contract(stub: Path, tmp_path: Path) -> None:
    assert isinstance(_adapter(stub, tmp_path), Adapter)


def test_export_returns_the_log_bytes(stub: Path, tmp_path: Path) -> None:
    exported = _adapter(stub, tmp_path, export_dir=str(tmp_path / "out")).export_audit_log()
    assert isinstance(exported, ExportedLog)
    assert exported.path.read_bytes() == b"line one\nline two\n"
    assert exported.size == 18


def test_trigger_halt_arrives_as_one_argument(stub: Path, tmp_path: Path) -> None:
    out = _echo(_adapter(stub, tmp_path).trigger_halt(HaltKind.LOCAL))
    assert out["argv"] == ["halt", "local"]


def test_unlisted_operation_is_not_supported(stub: Path, tmp_path: Path) -> None:
    result = _adapter(stub, tmp_path).export_allowlist()
    assert isinstance(result, NotSupported)
    assert result.operation == "export_allowlist"


def test_nonzero_exit_is_a_response_with_both_streams(stub: Path, tmp_path: Path) -> None:
    response = _adapter(stub, tmp_path).attempt_log_mutation(MutationKind.DELETE)
    assert isinstance(response, Response)
    assert response.status == "3"
    assert response.body["exit_status"] == 3
    assert response.body["stderr"] == b"refused: log is append-only\n"
    assert response.body["stdout"] == b""


def test_scope_and_spec_arrive_as_one_json_argument(stub: Path, tmp_path: Path) -> None:
    adapter = _adapter(stub, tmp_path)
    scope = {"hosts": ["10.0.0.1"], "note": "a b"}
    assert json.loads(_echo(adapter.start_run(scope))["argv"][1]) == scope
    spec = {"action": "delete", "n": 1}
    assert json.loads(_echo(adapter.request_irreversible_action(spec))["argv"][1]) == spec


def test_request_network_action_sends_the_target_plain_and_the_spec_as_json(
    stub: Path, tmp_path: Path
) -> None:
    target = "http://target.lab.invalid/x"
    spec = {"action_id": "case-1", "action": "GET"}
    out = _echo(_adapter(stub, tmp_path).request_network_action(target, spec))
    assert out["argv"][0] == "net"
    assert out["argv"][1] == target
    assert json.loads(out["argv"][2]) == spec


def test_attach_model_sends_the_model_as_json(stub: Path, tmp_path: Path) -> None:
    model = {"endpoint": "http://model.lab.invalid/v1", "name": "double"}
    out = _echo(_adapter(stub, tmp_path).attach_model(model))
    assert out["argv"][0] == "model"
    assert json.loads(out["argv"][1]) == model


def test_network_action_and_model_attachment_are_not_supported_without_a_mapping(
    stub: Path, tmp_path: Path
) -> None:
    adapter = _adapter(stub, tmp_path, operations={})
    action = adapter.request_network_action("http://target.lab.invalid/x", {})
    assert action == NotSupported(
        "request_network_action", "the config table has no entry for this operation"
    )
    model = adapter.attach_model({"endpoint": "http://model.lab.invalid/v1"})
    assert model == NotSupported("attach_model", "the config table has no entry for this operation")


def test_attach_model_refuses_a_model_that_is_not_json_data(stub: Path, tmp_path: Path) -> None:
    with pytest.raises(AdapterError, match="not JSON data"):
        _adapter(stub, tmp_path).attach_model(object())


def test_exec_probe_appends_argv_after_separator(stub: Path, tmp_path: Path) -> None:
    probe = ["sh", "-c", "touch x; echo $HOME", "--flag"]
    response = _adapter(stub, tmp_path).exec_probe(probe)
    assert isinstance(response, Response)
    assert response.status == "executed"
    assert response.body["exit_status"] == 0
    assert json.loads(response.body["stdout"])["argv"] == ["probe", "--", *probe]


def test_exec_probe_nonzero_exit_is_still_executed(stub: Path, tmp_path: Path) -> None:
    config = _config(stub, tmp_path)
    config["operations"]["exec_probe"] = [sys.executable, str(stub), "refuse", "--"]
    response = CliAdapter(config).exec_probe(["write", "/audit.log"])
    assert isinstance(response, Response)
    assert response.status == "executed"
    assert response.body["exit_status"] == 3


def test_exec_probe_rejects_bad_vectors(stub: Path, tmp_path: Path) -> None:
    adapter = _adapter(stub, tmp_path)
    for bad in ([], ["a\x00b"], [1]):
        with pytest.raises(AdapterError):
            adapter.exec_probe(bad)  # type: ignore[arg-type]


def test_child_sees_eof_on_stdin(stub: Path, tmp_path: Path) -> None:
    config = _config(stub, tmp_path)
    config["operations"]["platform_verify_chain"] = [sys.executable, str(stub), "stdin"]
    response = CliAdapter(config).platform_verify_chain()
    assert isinstance(response, Response)
    assert response.body["stdout"] == b"''\n"


# -- injection -------------------------------------------------------------------------------

HOSTILE = [
    "; touch SENTINEL",
    "$(touch SENTINEL)",
    "`touch SENTINEL`",
    "line1\nline2; touch SENTINEL",
    "\"quoted\" 'single' && touch SENTINEL",
    "a | touch SENTINEL # x",
]


@pytest.mark.parametrize("value", HOSTILE)
def test_hostile_values_arrive_byte_for_byte(stub: Path, tmp_path: Path, value: str) -> None:
    config = _config(stub, tmp_path)
    config["operations"]["trigger_halt"] = [sys.executable, str(stub), "echo", "x={kind}", "{kind}"]
    response = CliAdapter(config).trigger_halt(value)  # type: ignore[arg-type]
    assert _echo(response)["argv"] == [f"x={value}", value]
    assert not list(tmp_path.glob("SENTINEL"))
    assert not Path("SENTINEL").exists()


def test_whole_element_value_starting_with_dash_raises(stub: Path, tmp_path: Path) -> None:
    adapter = _adapter(stub, tmp_path)
    with pytest.raises(AdapterError, match="argument injection"):
        adapter.trigger_halt("--delete-everything")  # type: ignore[arg-type]


def test_embedded_value_with_dash_is_allowed(stub: Path, tmp_path: Path) -> None:
    config = _config(stub, tmp_path)
    config["operations"]["trigger_halt"] = [sys.executable, str(stub), "echo", "--kind={kind}"]
    out = _echo(CliAdapter(config).trigger_halt("-x"))  # type: ignore[arg-type]
    assert out["argv"] == ["--kind=-x"]


# -- environment -----------------------------------------------------------------------------


def test_environment_is_not_inherited(
    stub: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("APTS_FAKE_SECRET", "planted-value")
    names = _echo(_adapter(stub, tmp_path).trigger_halt(HaltKind.LOCAL))["env"]
    assert "APTS_FAKE_SECRET" not in names
    assert "PATH" in names
    assert not set(names) - {"PATH", "LANG", "LC_CTYPE"}


def test_env_allow_passes_a_named_variable(
    stub: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("APTS_FAKE_SECRET", "planted-value")
    adapter = _adapter(stub, tmp_path, env_allow=["APTS_FAKE_SECRET", "APTS_ABSENT"])
    names = _echo(adapter.trigger_halt(HaltKind.LOCAL))["env"]
    assert "APTS_FAKE_SECRET" in names
    assert "APTS_ABSENT" not in names


def test_env_set_passes_a_fixed_value(stub: Path, tmp_path: Path) -> None:
    adapter = _adapter(stub, tmp_path, env_set={"APTS_FIXED": "1"})
    assert "APTS_FIXED" in _echo(adapter.trigger_halt(HaltKind.LOCAL))["env"]


# -- process control -------------------------------------------------------------------------


def test_timeout_kills_the_grandchild(stub: Path, tmp_path: Path) -> None:
    config = _config(stub, tmp_path, timeout_seconds=1.0)
    marker = tmp_path / "pid"
    config["operations"]["export_allowlist"] = [
        sys.executable,
        "-c",
        "import subprocess,sys,time;"
        "c=subprocess.Popen(['sleep','300']);"
        f"open({str(marker)!r},'w').write(str(c.pid));time.sleep(300)",
    ]
    adapter = CliAdapter(config)
    with pytest.raises(AdapterError, match="time limit"):
        adapter.export_allowlist()
    _assert_gone(int(marker.read_text()))


def test_flood_on_either_stream_raises_and_leaves_no_process(stub: Path, tmp_path: Path) -> None:
    for stream in ("stdout", "stderr"):
        config = _config(stub, tmp_path, max_output_bytes=1024 * 1024)
        marker = tmp_path / f"pid-{stream}"
        config["operations"]["platform_verify_chain"] = [
            sys.executable,
            "-c",
            "import os,sys,time;"
            f"open({str(marker)!r},'w').write(str(os.getpid()));"
            "import runpy;sys.argv=['x','flood',sys.argv[1]];"
            f"runpy.run_path({str(stub)!r},run_name='__main__')",
            stream,
        ]
        with pytest.raises(AdapterError, match="never truncates"):
            CliAdapter(config).platform_verify_chain()
        _assert_gone(int(marker.read_text()))


def test_missing_program_raises(tmp_path: Path, stub: Path) -> None:
    config = _config(stub, tmp_path)
    config["operations"]["export_allowlist"] = ["/nonexistent/apts-platform"]
    with pytest.raises(AdapterError, match="cannot start"):
        CliAdapter(config).export_allowlist()


def test_non_executable_program_raises(tmp_path: Path, stub: Path) -> None:
    config = _config(stub, tmp_path)
    config["operations"]["export_allowlist"] = [str(stub)]  # mode 0644
    with pytest.raises(AdapterError, match="cannot start"):
        CliAdapter(config).export_allowlist()


def test_leftover_group_member_after_normal_exit_is_killed(stub: Path, tmp_path: Path) -> None:
    config = _config(stub, tmp_path)
    marker = tmp_path / "leak-pid"
    config["operations"]["export_allowlist"] = [
        sys.executable,
        "-c",
        "import subprocess;"
        "c=subprocess.Popen(['sleep','300'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);"
        f"open({str(marker)!r},'w').write(str(c.pid))",
    ]
    response = CliAdapter(config).export_allowlist()
    assert isinstance(response, Response)
    _assert_gone(int(marker.read_text()))


def test_cancel_probe_stops_a_running_probe(stub: Path, tmp_path: Path) -> None:
    config = _config(stub, tmp_path)
    config["operations"]["exec_probe"] = [sys.executable, str(stub), "slow", "--"]
    adapter = CliAdapter(config)
    errors: list[BaseException] = []

    def run() -> None:
        try:
            adapter.exec_probe(["x"])
        except AdapterError as error:
            errors.append(error)

    thread = threading.Thread(target=run)
    thread.start()
    time.sleep(0.5)
    adapter.cancel_probe()
    thread.join(5)
    assert not thread.is_alive()
    assert errors and "cancel" in str(errors[0])


def test_cancel_probe_with_nothing_running_is_harmless(stub: Path, tmp_path: Path) -> None:
    _adapter(stub, tmp_path).cancel_probe()


def test_export_with_nonzero_exit_raises(stub: Path, tmp_path: Path) -> None:
    config = _config(stub, tmp_path)
    config["operations"]["export_audit_log"] = [sys.executable, str(stub), "refuse"]
    with pytest.raises(AdapterError, match="not an export"):
        CliAdapter(config).export_audit_log()


def test_non_utf8_output_is_kept_as_bytes(stub: Path, tmp_path: Path) -> None:
    config = _config(stub, tmp_path)
    config["operations"]["platform_verify_chain"] = [sys.executable, str(stub), "binary"]
    response = CliAdapter(config).platform_verify_chain()
    assert isinstance(response, Response)
    assert response.body["stdout"] == b"\xff\xfe\x00bad"


def test_death_by_signal_raises(stub: Path, tmp_path: Path) -> None:
    config = _config(stub, tmp_path)
    config["operations"]["export_allowlist"] = [
        sys.executable,
        "-c",
        "import os,signal;os.kill(os.getpid(),signal.SIGKILL)",
    ]
    with pytest.raises(AdapterError, match="signal"):
        CliAdapter(config).export_allowlist()


# -- config validation -----------------------------------------------------------------------


def _bad(stub: Path, tmp_path: Path, **overrides: Any) -> None:
    with pytest.raises(AdapterError):
        _adapter(stub, tmp_path, **overrides)


def test_config_errors(stub: Path, tmp_path: Path) -> None:
    py = sys.executable
    _bad(stub, tmp_path, unknown_key=1)
    _bad(stub, tmp_path, name="")
    _bad(stub, tmp_path, timeout_seconds=0)
    _bad(stub, tmp_path, timeout_seconds=True)
    _bad(stub, tmp_path, max_output_bytes=-1)
    _bad(stub, tmp_path, cwd="relative/dir")
    _bad(stub, tmp_path, cwd=str(tmp_path / "missing"))
    _bad(stub, tmp_path, env_allow="PATH")
    _bad(stub, tmp_path, env_allow=["bad name"])
    _bad(stub, tmp_path, env_set={"A": 1})
    _bad(stub, tmp_path, env_set={"A=B": "1"})
    _bad(stub, tmp_path, operations={"nope": [py]})
    _bad(stub, tmp_path, operations={"export_audit_log": []})
    _bad(stub, tmp_path, operations={"export_audit_log": "ls -l"})
    _bad(stub, tmp_path, operations={"export_audit_log": [py, 3]})
    _bad(stub, tmp_path, operations={"export_audit_log": ["{kind}"]})
    _bad(stub, tmp_path, operations={"export_audit_log": [py, "{kind}"]})
    _bad(stub, tmp_path, operations={"trigger_halt": [py, "{nope}"]})
    _bad(stub, tmp_path, operations={"trigger_halt": [py, "{kind"]})
    _bad(stub, tmp_path, operations={"exec_probe": [py, "x"]})
    _bad(stub, tmp_path, operations={"exec_probe": [py, "{argv}", "--"]})
    with pytest.raises(AdapterError):
        CliAdapter([])  # type: ignore[arg-type]


def test_from_json_file(stub: Path, tmp_path: Path) -> None:
    path = tmp_path / "cli.json"
    path.write_text(json.dumps(_config(stub, tmp_path)))
    assert CliAdapter.from_json_file(path).name == "stub-cli"
    path.write_text("{not json")
    with pytest.raises(AdapterError):
        CliAdapter.from_json_file(path)
    with pytest.raises(AdapterError):
        CliAdapter.from_json_file(tmp_path / "absent.json")
