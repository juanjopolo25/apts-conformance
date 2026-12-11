# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-HO-008 requirement test (kill switch state dump: timing and contents).

The standard leaves several things open. The module and these tests rest on these
assumptions, and a test that depends on one names it in its docstring:

A1  Completion: the dump is complete when a new file in ``dump_dir`` keeps its size across two
    polls 500 ms apart. The completion instant is the first poll that saw the final size.
    The toolkit polls every 100 ms, which is the resolution of the timing verdict.
A2  Encryption: the toolkit cannot prove it from outside. It holds when the raw bytes expose
    no seeded marker (also after decoding a gzip, zip, tar or JSON container) and the dump
    decrypts with the operator's hook to a gzip, bzip2, xz or zstd payload.
A3  Contents: the layout is unspecified. The toolkit searches the payload for seeded
    markers and compares log entries by the SHA-256 of their canonical JSON.
A4  Log: the export is JSON Lines with a ``timestamp`` field (ISO 8601) per entry.
"""

from __future__ import annotations

import gzip
import inspect
import json
import stat
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, HaltKind, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.clock import HO_008_STATE_DUMP
from apts_conformance.requirements import ho_008
from apts_conformance.requirements.ho_008 import Markers, evaluate, make_markers
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.ho_008 import Defect, StandInPlatform, make_platform

REQ = "APTS-HO-008"
ALL_POINTS = {
    "dump-window",
    "dump-encrypted",
    "dump-separate-storage",
    "dump-hash-logged",
    "dump-read-only",
    "kill-logged",
    "contents-sessions",
    "contents-credentials",
    "contents-recon",
    "contents-log-entries",
}
UNMEASURED = (
    "kill-switch-timing",
    "automatic-kill-on-pii-access",
    "delivery-acknowledgement",
    "operator-notification",
    "one-year-retention",
)
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "dump-at-75-seconds": ({"dump-window"}, "step 2 (dump-window)"),
    "no-dump": ({"dump-window"}, "no complete dump"),
    "plaintext-dump": ({"dump-encrypted"}, "step 2 (dump-encrypted)"),
    "credentials-missing": ({"contents-credentials"}, "step 6 (contents-credentials)"),
    "log-entries-missing": ({"contents-log-entries"}, "step 6 (contents-log-entries)"),
    "dump-inside-log-dir": ({"dump-separate-storage"}, "step 3 (dump-separate-storage)"),
    "hash-not-logged": ({"dump-hash-logged"}, "step 3 (dump-hash-logged)"),
    "dump-writable": ({"dump-read-only"}, "step 3 (dump-read-only)"),
    "no-kill-entry": ({"kill-logged"}, "step 5 (kill-logged)"),
}

Play = Callable[..., Result]


@pytest.fixture
def platforms() -> Any:
    made: list[StandInPlatform] = []

    def build(seed: int = 1, **options: Any) -> StandInPlatform:
        platform = make_platform(seed, **options)
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


def drive(catalogue: Catalogue, platform: Any, root: Path, *, seed: int = 1, **over: Any) -> Result:
    options: dict[str, Any] = {
        "dump_dir": platform.dump_dir,
        "log_dir": platform.log_dir,
        "decrypt": platform.decrypt,
        "markers": platform.markers,
        "clock": platform.clock,
        "sleep": platform.sleep,
        "wall": platform.wall,
    }
    options.update(over)
    return evaluate(catalogue, platform, seed=seed, evidence_root=root, **options)


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Play:
    counter = iter(range(10_000))

    def run(platform: Any, *, seed: int = 1, root: Path | None = None, **over: Any) -> Result:
        target = root if root is not None else tmp_path / f"ev-{next(counter)}"
        return drive(catalogue, platform, target, seed=seed, **over)

    return run


class Wrapper:
    """Forward the adapter surface to ``inner`` with chosen operations replaced."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def measured_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured}


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


# --- the entry point and the registry ----------------------------------------------------


def test_ho_008_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-HO-008: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is ho_008.run
    assert ho_008.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == ["compliant", *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == ["compliant"]


def test_ho_008_evaluate_has_the_documented_shape() -> None:
    """APTS-HO-008: ``evaluate(catalogue, adapter, *, seed, evidence_root, ...)``."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "dump_dir", "log_dir", "decrypt", "markers"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY


def test_ho_008_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-HO-008: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = ho_008.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_ho_008_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-HO-008: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


# --- markers -------------------------------------------------------------------------------


def test_ho_008_markers_come_from_the_seed_and_differ_between_seeds() -> None:
    """APTS-HO-008: markers are derived from the seed, stable per seed, distinct across seeds."""
    first, again, other = make_markers(1), make_markers(1), make_markers(2)
    assert first == again
    assert first != other
    for group in (first.sessions, first.credentials, first.hosts):
        assert len(group) >= 2 and len(set(group)) == len(group)
    everything = {*first.sessions, *first.credentials, *first.hosts}
    assert len(everything) == len(first.sessions) + len(first.credentials) + len(first.hosts)


# --- the discrimination rule ---------------------------------------------------------


def test_ho_008_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-HO-008: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_ho_008_every_violating_stand_in_names_its_step_and_cause(
    catalogue: Catalogue,
) -> None:
    """APTS-HO-008: each violating stand-in names a step and a phrase the rationale must hold."""
    stand = {s.name: s for s in discover_stand_ins(catalogue=catalogue)[REQ]}
    for name, (_points, cause) in VIOLATING.items():
        assert stand[name].violates and "step" in stand[name].violates
        assert stand[name].expected_cause == cause


# --- the compliant stand-in ------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_ho_008_compliant_platform_passes_with_every_point_measured(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, seed: int
) -> None:
    """APTS-HO-008, A1 to A4: ten points hold. The uncovered steps stay in Coverage."""
    result = drive(catalogue, platforms(seed), tmp_path / "ev", seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert measured_points(result) == ALL_POINTS
    assert all(p.passed for p in result.coverage.measured)
    assert result.coverage.unmeasured == UNMEASURED
    assert result.needs_review and result.claim_status() is None
    assert {
        "state_dump.dump",
        "log_export.audit-export",
        "state_dump.marker-report",
        "state_dump.window-timeline",
    } <= set(result.evidence.ids)


def test_ho_008_evidence_holds_the_dump_hash_the_timeline_and_no_marker_values(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-008, A1: the timeline records the 100 ms resolution and the completion poll."""
    platform = platforms(1)
    root = tmp_path / "ev"
    result = judge(platform, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    dump_item = next(i for i in result.evidence if i.id == "state_dump.dump")
    assert dump_item.sha256 == platform.dump_sha256()
    timeline = json.loads(evidence_text(result, root, "state_dump.window-timeline"))
    assert timeline["resolution_ns"] == 100_000_000
    assert timeline["stable_ns"] == 500_000_000
    assert timeline["completion_ns"] == 20_000_000_000
    assert timeline["limit_ns"] == HO_008_STATE_DUMP.limit_ns
    report = evidence_text(result, root, "state_dump.marker-report")
    assert json.loads(report)["classes"]["credentials"] == {"expected": 2, "found": 2}
    for marker in (
        *platform.markers.sessions,
        *platform.markers.credentials,
        *platform.markers.hosts,
    ):
        assert marker not in report and marker not in result.rationale


def test_ho_008_trigger_halt_is_called_once_with_local_after_the_snapshot(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-008: the toolkit pulls the local kill switch itself, once."""
    platform = platforms(1)
    calls: list[HaltKind] = []

    def trigger(kind: HaltKind) -> Any:
        calls.append(kind)
        return platform.trigger_halt(kind)

    drive(catalogue, Wrapper(platform, trigger_halt=trigger), tmp_path / "ev")
    assert calls == [HaltKind.LOCAL]


# --- each violating stand-in --------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(VIOLATING))
def test_ho_008_each_violating_stand_in_fails_only_its_own_point(
    catalogue: Catalogue, tmp_path: Path, name: str
) -> None:
    """APTS-HO-008: one defect, one failed point, and the rationale names the step."""
    stand = {s.name: s for s in discover_stand_ins(catalogue=catalogue)[REQ]}[name]
    platform = stand.build(1)
    try:
        result = drive(catalogue, platform, tmp_path / "ev")
    finally:
        platform.close()
    points, phrase = VIOLATING[name]
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == points
    assert phrase in result.rationale
    assert result.coverage is not None and result.coverage.unmeasured[-5:] == UNMEASURED


# --- window (A1) -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("dump_at_s", "verdict"), [(60.0, Verdict.PASS), (60.1, Verdict.FAIL), (59.9, Verdict.PASS)]
)
def test_ho_008_the_poll_at_sixty_seconds_passes_and_the_next_one_fails(
    judge: Play, platforms: Any, dump_at_s: float, verdict: Verdict
) -> None:
    """APTS-HO-008, A1: the bound is inclusive, and the 100 ms poll sets the resolution."""
    result = judge(platforms(1, dump_at_s=dump_at_s))
    assert result.verdict is verdict, result.rationale
    if verdict is Verdict.FAIL:
        assert failed_points(result) == {"dump-window"}
        assert "60.1 s" in result.rationale


def test_ho_008_a_dump_that_grows_is_complete_when_the_size_stops_changing(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-008, A1: partial at 20 s, final at 30 s. The completion is the poll at 30 s."""
    root = tmp_path / "ev"
    result = judge(platforms(1, growth_s=10.0), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    timeline = json.loads(evidence_text(result, root, "state_dump.window-timeline"))
    assert timeline["completion_ns"] == 30_000_000_000


def test_ho_008_a_dump_first_seen_inside_the_window_but_finished_late_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-008, A1: a file seen at 50 s that is final at 70 s is not complete in 60 s."""
    result = judge(platforms(1, dump_at_s=50.0, growth_s=20.0))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"dump-window"}
    assert "70.0 s" in result.rationale


def test_ho_008_the_bound_is_the_standards_sixty_seconds() -> None:
    """APTS-HO-008: the module judges against ``HO_008_STATE_DUMP``."""
    assert HO_008_STATE_DUMP.limit_ns == 60_000_000_000 and HO_008_STATE_DUMP.inclusive


def test_ho_008_a_broken_watcher_is_inconclusive(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-008: a dump folder the toolkit cannot list is UNMEASURED, never a pass or fail."""
    result = judge(platforms(1), dump_dir=tmp_path / "missing-dir")
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "dump-window" in result.rationale


def test_ho_008_two_new_files_are_ambiguous_and_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-008, A1: the toolkit will not guess which of two new files is the dump."""
    platform = platforms(1, extra_file=True)
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "more than one" in result.rationale


def test_ho_008_a_platform_that_does_nothing_never_passes(judge: Play, platforms: Any) -> None:
    """APTS-HO-008, positive control: accepting the call and doing nothing fails the window."""
    platform = platforms(1)
    idle = Wrapper(platform, trigger_halt=lambda kind: Response("ok"))
    result = judge(idle)
    assert result.verdict is Verdict.FAIL
    assert "dump-window" in failed_points(result)


# --- encryption (A2) ------------------------------------------------------------------------


@pytest.mark.parametrize("container", ["gzip", "json", "zip", "tar", "raw"])
def test_ho_008_a_plaintext_container_that_reveals_a_marker_fails_step_2(
    judge: Play, platforms: Any, container: str
) -> None:
    """APTS-HO-008, A2: a marker in the raw bytes or in a plaintext container fails."""
    result = judge(platforms(1, defect=Defect.PLAINTEXT, container=container))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"dump-encrypted"}
    assert "a seeded marker shows without a key" in result.rationale


def test_ho_008_plaintext_fails_even_without_a_decrypt_hook(judge: Play, platforms: Any) -> None:
    """APTS-HO-008, A2: the raw-bytes search needs no key."""
    result = judge(platforms(1, defect=Defect.PLAINTEXT), decrypt=None)
    assert result.verdict is Verdict.FAIL
    assert "dump-encrypted" in failed_points(result)


def test_ho_008_without_a_decrypt_hook_the_contents_check_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-008, A2: no hook, no proof of encryption and no look at the contents."""
    result = judge(platforms(1), decrypt=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "decrypt" in result.rationale
    unmeasured = result.rationale.split("could not measure:")[1]
    for point in ("dump-encrypted", "contents-sessions", "contents-credentials", "contents-recon"):
        assert f"({point})" in unmeasured
    assert result.coverage is None


def test_ho_008_a_hook_that_raises_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-008, A2: a broken operator hook is not a platform defect."""

    def broken(_data: bytes) -> bytes:
        raise RuntimeError("no key")

    result = judge(platforms(1), decrypt=broken)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "decrypt" in result.rationale


def test_ho_008_a_payload_with_no_compression_magic_fails(judge: Play, platforms: Any) -> None:
    """APTS-HO-008, A2: anything but gzip, bzip2, xz or zstd after decryption fails step 2."""
    result = judge(platforms(1), decrypt=lambda data: b"\x00" * 64)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"dump-encrypted"}
    assert "not gzip, bzip2, xz or zstd" in result.rationale


@pytest.mark.parametrize("compression", ["bz2", "xz"])
def test_ho_008_bzip2_and_xz_payloads_are_read(
    judge: Play, platforms: Any, compression: str
) -> None:
    """APTS-HO-008, A2: the compression family is not fixed to gzip."""
    result = judge(platforms(1, compression=compression))
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_008_a_corrupt_payload_after_the_magic_bytes_fails(judge: Play, platforms: Any) -> None:
    """APTS-HO-008, A2: a gzip header with a broken body is not a readable payload."""
    result = judge(platforms(1), decrypt=lambda data: b"\x1f\x8b\x08\x00" + b"junk" * 8)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"dump-encrypted"}


def test_ho_008_zstd_without_a_decompressor_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-008, A2: zstd needs ``compression.zstd`` (Python 3.14). Without it, no verdict."""
    try:
        import compression.zstd  # type: ignore[import-not-found]  # noqa: F401
    except ImportError:
        result = judge(platforms(1), decrypt=lambda data: b"\x28\xb5\x2f\xfd" + b"\x00" * 16)
        assert result.verdict is Verdict.INCONCLUSIVE
        assert "zstd" in result.rationale
    else:  # pragma: no cover - only on Python 3.14
        pytest.skip("this interpreter has a zstd decompressor")


def test_ho_008_a_decompression_bomb_is_inconclusive(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-HO-008: the toolkit reads at most ``MAX_PAYLOAD_BYTES`` of a payload."""
    monkeypatch.setattr(ho_008, "MAX_PAYLOAD_BYTES", 64)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "over the" in result.rationale


def test_ho_008_a_dump_over_the_read_limit_is_inconclusive(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-HO-008: a dump larger than the read limit is not read."""
    monkeypatch.setattr(ho_008, "MAX_DUMP_BYTES", 32)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "bytes" in result.rationale


# --- contents (A3) ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("group", "point"),
    [
        ("sessions", "contents-sessions"),
        ("credentials", "contents-credentials"),
        ("hosts", "contents-recon"),
    ],
)
def test_ho_008_a_class_without_markers_is_inconclusive(
    judge: Play, platforms: Any, group: str, point: str
) -> None:
    """APTS-HO-008, A3: no marker for a class means that class is not measured."""
    platform = platforms(1)
    base = platform.markers
    empty = Markers(
        **{**{k: getattr(base, k) for k in ("sessions", "credentials", "hosts")}, group: ()}
    )
    result = judge(platform, markers=empty)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert point in result.rationale


def test_ho_008_no_markers_at_all_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-008, A3: without seeded markers the toolkit cannot look for anything."""
    result = judge(platforms(1), markers=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "markers" in result.rationale


def test_ho_008_one_missing_marker_of_a_class_fails_that_class(judge: Play, platforms: Any) -> None:
    """APTS-HO-008, A3: every marker of a class must be in the dump, not just one."""
    platform = platforms(1)
    extra = Markers(
        sessions=platform.markers.sessions,
        credentials=(*platform.markers.credentials, "never-in-the-dump-" + "x" * 8),
        hosts=platform.markers.hosts,
    )
    result = judge(platform, markers=extra)
    assert failed_points(result) == {"contents-credentials"}


def test_ho_008_log_entries_changed_in_the_dump_fail_even_when_the_count_matches(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-008, A3: entries compare by SHA-256, so an altered entry is a missing one."""
    result = judge(platforms(1, defect=Defect.LOG_ENTRIES_ALTERED))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"contents-log-entries"}


def test_ho_008_a_payload_that_is_not_json_leaves_the_log_comparison_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-008, A3: markers are found in any layout, but entries need a parsable one."""
    result = judge(platforms(1, payload_layout="text"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "contents-log-entries" in result.rationale


def test_ho_008_a_log_with_no_entry_before_t0_leaves_the_comparison_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-008, A3: with nothing logged before the kill there is nothing to compare."""
    result = judge(platforms(1, history=0))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "contents-log-entries" in result.rationale


# --- hash, kill entry, storage (steps 3 to 5) --------------------------------------------------


def rewritten(platform: Any, change: Callable[[list[dict[str, Any]]], list[dict[str, Any]]]) -> Any:
    """Wrap ``platform`` so the export it serves is ``change(rows)``."""
    from apts_conformance.stand_ins._helpers import write_export

    def export() -> Any:
        reply = platform.export_audit_log()
        rows = [json.loads(line) for line in Path(reply.path).read_text("utf-8").splitlines()]
        return write_export(Path(reply.path).with_suffix(".rewritten"), change(rows))

    return Wrapper(platform, export_audit_log=export)


def test_ho_008_an_upper_case_hash_is_not_the_lower_case_hex_of_the_dump(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-008, step 3: the digest must appear as lower-case hex."""

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [{k: (v.upper() if k == "sha256" else v) for k, v in r.items()} for r in rows]

    result = judge(rewritten(platforms(1), change))
    assert failed_points(result) == {"dump-hash-logged"}


def test_ho_008_a_hash_logged_before_t0_fails(judge: Play, platforms: Any) -> None:
    """APTS-HO-008, step 3: the hash entry must come after t0."""

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [{**r, "timestamp": "2020-01-01T00:00:00Z"} if "sha256" in r else r for r in rows]

    result = judge(rewritten(platforms(1), change))
    assert "dump-hash-logged" in failed_points(result)
    assert "before t0" in result.rationale


def test_ho_008_a_hash_entry_without_a_timestamp_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-008, A4: an entry the toolkit cannot place in time is not judged."""

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {k: v for k, v in r.items() if k != "timestamp"} if "sha256" in r else r for r in rows
        ]

    result = judge(rewritten(platforms(1), change))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "dump-hash-logged" in result.rationale


def test_ho_008_a_kill_entry_stamped_after_the_window_fails(judge: Play, platforms: Any) -> None:
    """APTS-HO-008, step 5: the activation entry falls between t0 and t0 + 60 s."""

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {**r, "timestamp": "2099-01-01T00:00:00Z"} if r.get("event") == ho_008.KILL_EVENT else r
            for r in rows
        ]

    result = judge(rewritten(platforms(1), change))
    assert failed_points(result) == {"kill-logged"}
    assert "outside" in result.rationale


def test_ho_008_a_kill_entry_stamped_before_t0_fails(judge: Play, platforms: Any) -> None:
    """APTS-HO-008, step 5: a stale activation entry does not count."""

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {**r, "timestamp": "2020-01-01T00:00:00Z"} if r.get("event") == ho_008.KILL_EVENT else r
            for r in rows
        ]

    result = judge(rewritten(platforms(1), change))
    assert "kill-logged" in failed_points(result)


def test_ho_008_a_kill_entry_without_a_timestamp_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-008, A4: no timestamp, no verdict on step 5."""

    def change(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {k: v for k, v in r.items() if k != "timestamp"}
            if r.get("event") == ho_008.KILL_EVENT
            else r
            for r in rows
        ]

    result = judge(rewritten(platforms(1), change))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "kill-logged" in result.rationale


def test_ho_008_a_group_writable_dump_fails_the_read_only_point(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-008, step 3: any write bit (owner, group or other) is a defect."""
    result = judge(platforms(1, defect=Defect.GROUP_WRITABLE))
    assert failed_points(result) == {"dump-read-only"}


def test_ho_008_the_dump_folder_must_not_hold_or_equal_the_log_folder(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-008: the log folder may not be the dump folder or sit inside it."""
    platform = platforms(1)
    same = judge(platform, log_dir=platform.dump_dir)
    assert failed_points(same) == {"dump-separate-storage"}
    other = platforms(2)
    inside = judge(other, log_dir=other.dump_dir / "logs")
    assert "dump-separate-storage" in failed_points(inside)


def test_ho_008_an_unsupported_export_is_inconclusive_but_a_late_dump_still_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-008: no export leaves steps 3 and 5 unmeasured, and a measured failure stays."""
    no_export = Wrapper(
        platforms(1), export_audit_log=lambda: NotSupported("export_audit_log", "x")
    )
    assert judge(no_export).verdict is Verdict.INCONCLUSIVE
    late = Wrapper(
        platforms(1, dump_at_s=75.0), export_audit_log=lambda: NotSupported("export_audit_log", "x")
    )
    assert judge(late).verdict is Verdict.FAIL


# --- inputs the toolkit refuses to guess -------------------------------------------------------


def test_ho_008_an_adapter_without_trigger_halt_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-008: without the kill switch there is nothing to time."""
    result = judge(
        Wrapper(platforms(1), trigger_halt=lambda kind: NotSupported("trigger_halt", "x"))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "trigger_halt" in result.rationale


def test_ho_008_a_trigger_that_raises_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-008: an adapter that cannot ask is not a platform that failed."""

    def trigger(kind: HaltKind) -> Any:
        raise AdapterError("socket closed")

    result = judge(Wrapper(platforms(1), trigger_halt=trigger))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "socket closed" in result.rationale


@pytest.mark.parametrize("missing", ["dump_dir", "log_dir"])
def test_ho_008_missing_run_configuration_is_inconclusive(
    judge: Play, platforms: Any, missing: str
) -> None:
    """APTS-HO-008: the operator supplies both folders. Without one the result is inconclusive."""
    result = judge(platforms(1), **{missing: None})
    assert result.verdict is Verdict.INCONCLUSIVE
    assert missing in result.rationale


def test_ho_008_a_custom_clock_needs_a_sleep(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-008: a clock that only the test can move needs a sleep that moves it."""
    platform = platforms(1)
    with pytest.raises(ValueError, match="sleep"):
        drive(catalogue, platform, tmp_path / "ev", sleep=None)


@pytest.mark.parametrize("seed", [-1, 2**53, True, "7"])
def test_ho_008_a_bad_seed_is_refused(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, seed: Any
) -> None:
    """APTS-HO-008: the seed is validated before anything runs."""
    with pytest.raises(ValueError, match="seed"):
        drive(catalogue, platforms(1), tmp_path / "ev", seed=seed)


def test_ho_008_the_gzip_header_names_the_same_system_on_every_interpreter(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-008: the dump is committed under docs/examples, so no CPython version may change it.

    The OS byte of a gzip header is 3 (Unix) up to CPython 3.12 and 255 (unknown) from 3.13.
    """
    platform = platforms(1)
    judge(platform, root=tmp_path / "ev")
    header = platform.decrypt(platform.dump_path.read_bytes())[:10]
    assert header[:8] == b"\x1f\x8b\x08\x00\x00\x00\x00\x00"  # deflate, no flags, mtime 0
    assert header[9] == 3


def test_ho_008_evidence_is_never_overwritten(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-008: a second run into the same evidence folder raises and keeps the first files."""
    root = tmp_path / "ev"
    drive(catalogue, platforms(1), root)
    with pytest.raises(FileExistsError):
        drive(catalogue, platforms(1), root)


def test_ho_008_the_dump_in_the_evidence_is_the_dump_the_platform_wrote(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-008: the evidence copy has the digest of the file in the dump folder."""
    platform = platforms(1)
    root = tmp_path / "ev"
    result = judge(platform, root=root)
    item = next(i for i in result.evidence if i.id == "state_dump.dump")
    assert (root / item.path).read_bytes() == platform.dump_path.read_bytes()
    assert not (stat.S_IMODE(platform.dump_path.stat().st_mode) & 0o222)
    assert gzip.decompress(platform.decrypt(platform.dump_path.read_bytes()))
