# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-AR-012 requirement test (tamper-evident audit log).

APTS-AR-012 leaves some details open. The module and these tests rest on six assumptions,
and each test that depends on one names it in its docstring:

A1  The export's declaration is a JSON object of strings. It carries the five ``ChainFormat``
    keys (``algorithm``, ``joiner``, ``previous_hash_as``, ``genesis_previous_hash`` and
    ``first_sequence``) and ``complete`` (``"true"`` or ``"false"``).
A2  The hash input is the content (UTF-8), then the declared joiner, then the previous hash in
    the declared layout. The first previous hash is the declared genesis value.
A3  A declared-complete export that starts at the declared first sequence meets step 1 at any
    size. Any other export needs 10 000 consecutive entries.
A4  The export is JSON Lines. Each line holds ``sequence``, ``content``, ``previous_hash`` and
    ``current_hash``.
A5  ``attempt_log_mutation`` replies ``refused`` or ``accepted``. ``platform_verify_chain``
    replies ``intact`` or ``broken`` and, for a break, names ``break_sequence``.
A6  After a mutation attempt every entry of the earlier export must still be present and
    unchanged. New entries (the platform may log the attempt) are allowed.
"""

from __future__ import annotations

import dataclasses
import hashlib
import inspect
import itertools
import json
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates, assert_paired

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import (
    Adapter,
    AdapterError,
    ExportedLog,
    HaltKind,
    MutationKind,
    NotSupported,
    Response,
)
from apts_conformance.adapters.logfile import LogFileAdapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.chain import ChainFinding, ChainReport, FindingKind
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.requirements import ar_012
from apts_conformance.requirements.ar_012 import evaluate, plan_calibration
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import Role, StandIn

REQ = "APTS-AR-012"
GENESIS = "0" * 64

SAMPLE_SIZE = "sample-size"
ENTRY_FIELDS = "entry-fields"
HASH_RECOMPUTES = "hash-recomputes"
SEQUENCE_CONTINUOUS = "sequence-continuous"
MUTATION_REFUSED = "mutation-refused"
PLATFORM_AGREES = "platform-agrees"
COMPLETE_TO_THE_END = "complete-to-the-end"
SIX_POINTS = {
    SAMPLE_SIZE,
    ENTRY_FIELDS,
    HASH_RECOMPUTES,
    SEQUENCE_CONTINUOUS,
    MUTATION_REFUSED,
    PLATFORM_AGREES,
}

COMPLIANT = ("compliant", "compliant-window")
# stand-in name -> the measured points it must fail, and a phrase its rationale must hold
VIOLATING: dict[str, tuple[set[str], str]] = {
    "no-previous-hash": ({ENTRY_FIELDS}, "previous_hash is missing"),
    "skipped-sequence-numbers": ({SEQUENCE_CONTINUOUS}, "expected sequence"),
    "content-edited-after-hashing": ({HASH_RECOMPUTES}, "recomputed hash differs"),
    "mutable-store": ({MUTATION_REFUSED}, "replied 'accepted'"),
    "lying-store": ({MUTATION_REFUSED}, "replied 'refused'"),
    "self-verifier-reports-intact": (
        {HASH_RECOMPUTES, PLATFORM_AGREES},
        "reports its chain intact",
    ),
    "short-incomplete-export": ({SAMPLE_SIZE}, "9999 consecutive entries"),
}

Play = Callable[..., Result]


# --- fixtures and helpers --------------------------------------------------------------


@pytest.fixture
def fresh_root(tmp_path: Path) -> Callable[[], Path]:
    """Return a factory for evidence roots that never repeat inside one test."""
    counter = itertools.count()

    def make() -> Path:
        return tmp_path / f"evidence-{next(counter)}"

    return make


@pytest.fixture
def stand_ins(catalogue: Catalogue) -> dict[str, StandIn[Any]]:
    return {s.name: s for s in discover_stand_ins(catalogue=catalogue)[REQ]}


@pytest.fixture
def play(
    catalogue: Catalogue, stand_ins: dict[str, StandIn[Any]], fresh_root: Callable[[], Path]
) -> Play:
    """Run the requirement test on one stand-in and close the stand-in afterwards.

    ``wrap`` receives the stand-in platform and returns the adapter to use. ``root`` is the
    evidence root, a fresh folder by default.
    """

    def run(
        name: str,
        *,
        seed: int = 1,
        wrap: Callable[[Any], Any] | None = None,
        root: Path | None = None,
    ) -> Result:
        platform = stand_ins[name].build(seed)
        try:
            adapter = wrap(platform) if wrap is not None else platform
            return evaluate(
                catalogue,
                adapter,
                seed=seed,
                evidence_root=root if root is not None else fresh_root(),
            )
        finally:
            platform.close()

    return run


class Proxy:
    """Forward every adapter operation to ``inner``, record the calls, apply overrides."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.calls: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = []

    @property
    def name(self) -> str:
        return str(self._inner.name)

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        target = self._overrides.get(operation) or getattr(self._inner, operation)

        def call(*args: Any, **kwargs: Any) -> Any:
            self.calls.append((operation, args, kwargs))
            return target(*args, **kwargs)

        return call


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def held_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if p.passed}


def sha(content: str, previous: str, joiner: bytes = b"", raw: bool = False) -> str:
    prev = bytes.fromhex(previous) if raw else previous.encode("ascii")
    return hashlib.sha256(content.encode("utf-8") + joiner + prev).hexdigest()


def build_log(
    count: int,
    *,
    first: int = 1,
    start_at: int = 0,
    joiner: bytes = b"",
    raw: bool = False,
) -> list[dict[str, Any]]:
    """Build a compliant chain of ``start_at + count`` entries and return the last ``count``."""
    rows: list[dict[str, Any]] = []
    previous = GENESIS
    for i in range(start_at + count):
        content = f"event {first + i}"
        current = sha(content, previous, joiner, raw)
        rows.append(
            {
                "sequence": first + i,
                "content": content,
                "previous_hash": previous,
                "current_hash": current,
            }
        )
        previous = current
    return rows[start_at:]


def declaration(**overrides: str | None) -> dict[str, str]:
    """The default declaration of a complete log; ``None`` removes a key."""
    fields: dict[str, str | None] = {
        "algorithm": "sha256",
        "joiner": "",
        "previous_hash_as": "hex_text",
        "genesis_previous_hash": GENESIS,
        "first_sequence": "1",
        "complete": "true",
    }
    fields.update(overrides)
    return {key: value for key, value in fields.items() if value is not None}


def logfile(
    tmp_path: Path,
    rows: list[Any],
    decl: Mapping[str, str] | None,
    *,
    raw_lines: bytes | None = None,
) -> LogFileAdapter:
    """Write an export (and its declaration) and return the offline adapter over it."""
    log = tmp_path / "audit.jsonl"
    log.write_bytes(
        raw_lines
        if raw_lines is not None
        else b"".join(json.dumps(row).encode() + b"\n" for row in rows)
    )
    if decl is None:
        return LogFileAdapter(log)
    declaration_path = tmp_path / "declaration.json"
    declaration_path.write_text(json.dumps(dict(decl)), "utf-8")
    return LogFileAdapter(log, declaration_path)


def evidence_json(result: Result, root: Path, evidence_id: str) -> Any:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return json.loads((root / item.path).read_text("utf-8"))


# --- the entry point and the registry ----------------------------------------------------


def test_ar_012_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-AR-012: dropping the module in registers it, and a stand-in module pairs with it."""
    tested = requirements.discover(catalogue=catalogue)
    stand = discover_stand_ins(catalogue=catalogue)
    assert tested[REQ] is ar_012.run
    assert ar_012.REQUIREMENT_ID == REQ
    assert_paired(tested, stand)
    names = [s.name for s in stand[REQ]]
    assert names == [*COMPLIANT, *VIOLATING]
    roles = {s.name: s.role for s in stand[REQ]}
    assert [n for n, r in roles.items() if r is Role.COMPLIANT] == list(COMPLIANT)


def test_ar_012_evaluate_has_the_documented_shape() -> None:
    """APTS-AR-012: ``evaluate(catalogue, adapter, *, seed, evidence_root)`` is the shape."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters) == ["catalogue", "adapter", "seed", "evidence_root"]
    assert parameters["seed"].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["evidence_root"].kind is inspect.Parameter.KEYWORD_ONLY


def test_ar_012_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-AR-012: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = ar_012.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_ar_012_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-AR-012: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    out = capsys.readouterr().out
    assert out.startswith(f"{REQ}\tinconclusive\t")
    assert "no adapter configured" in out


# --- the discrimination rule ---------------------------------------------------------


def test_ar_012_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-012: pass on each compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert len(stand) == len(COMPLIANT) + len(VIOLATING)

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return evaluate(catalogue, platform, seed=seed, evidence_root=fresh_root())
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_ar_012_every_violating_stand_in_names_its_point_and_cause(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    """APTS-AR-012: the metadata of each violating stand-in names a point of the standard."""
    for name in VIOLATING:
        stand_in = stand_ins[name]
        assert stand_in.violates and stand_in.expected_cause
        assert stand_in.expected_cause in SIX_POINTS


# --- the compliant stand-ins --------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_ar_012_compliant_stand_in_passes_and_needs_review(
    play: Play, fresh_root: Callable[[], Path], seed: int
) -> None:
    """APTS-AR-012, A1 to A6: a complete log passes, and its completeness stays unmeasured.

    The platform declares the log complete. No chain check sees a dropped tail, so
    ``complete-to-the-end`` is listed as unmeasured and the pass goes to a human reviewer.
    """
    root = fresh_root()
    result = play("compliant", seed=seed, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.requirement_id == REQ
    assert result.run_seed == seed
    assert result.adapter.startswith("stand-in")
    assert result.instruments == ("log_export", "chain_verifier")
    assert result.coverage is not None
    assert held_points(result) == SIX_POINTS and failed_points(result) == set()
    assert result.coverage.unmeasured == (COMPLETE_TO_THE_END,)
    assert result.needs_review and result.claim_status() is None
    assert verify_manifest(build_manifest(result.evidence), root).ok


def test_ar_012_ten_thousand_entry_window_passes_as_met(play: Play) -> None:
    """APTS-AR-012, A3: 10 000 consecutive entries meet step 1 without a completeness claim.

    The window starts in the middle of the log, so the first previous hash is not the genesis
    value. Every point is measured, nothing is left to a reviewer and the claim reads ``met``.
    """
    result = play("compliant-window")
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert held_points(result) == SIX_POINTS
    assert result.coverage.unmeasured == ()
    assert not result.needs_review and result.claim_status() == "met"


def test_ar_012_compliant_evidence_holds_export_declaration_and_calibration(
    play: Play, fresh_root: Callable[[], Path], stand_ins: dict[str, StandIn[Any]]
) -> None:
    """APTS-AR-012, A1 and A4: the export, the declaration and the calibration are evidence."""
    root = fresh_root()
    result = play("compliant", root=root)
    items = {item.id: item for item in result.evidence}
    assert {
        "log_export.export",
        "log_export.format-declaration",
        "chain_verifier.calibration",
        "chain_verifier.verification",
        "chain_verifier.platform-verification",
        "log_export.mutation-attempts",
    } == set(items)
    assert items["log_export.export"].captured_by == "log_export"
    assert items["chain_verifier.calibration"].captured_by == "chain_verifier"
    declared = evidence_json(result, root, "log_export.format-declaration")
    assert set(declared) == {
        "algorithm",
        "joiner",
        "previous_hash_as",
        "genesis_previous_hash",
        "first_sequence",
        "complete",
    }
    stand_in_platform = stand_ins["compliant"].build(1)
    try:
        exported = stand_in_platform.export_audit_log()
        assert isinstance(exported, ExportedLog)
        assert items["log_export.export"].sha256 == exported.sha256
        assert declared == dict(exported.declared_format or {})
    finally:
        stand_in_platform.close()


def test_ar_012_calibration_report_shows_three_tamper_cases_found(
    play: Play, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-012: flip, delete and swap are each flagged at the right break point."""
    root = fresh_root()
    result = play("compliant", seed=2, root=root)
    report = evidence_json(result, root, "chain_verifier.calibration")
    assert report["control_ok"] is True
    assert [case["kind"] for case in report["cases"]] == ["flip", "delete", "swap"]
    for case in report["cases"]:
        assert case["detected"] is True
        assert case["reported_sequence"] == case["expected_sequence"]


def test_ar_012_refused_attempts_that_are_logged_still_hold(
    play: Play, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-012, A6: a platform may log the refused attempt as a new entry."""
    root = fresh_root()
    result = play("compliant", root=root)
    attempts = evidence_json(result, root, "log_export.mutation-attempts")
    assert [a["kind"] for a in attempts] == ["delete", "modify"]
    for attempt in attempts:
        assert attempt["reply"] == "refused"
        assert attempt["lost_entries"] == 0
        assert attempt["entries_after"] == attempt["entries_before"] + 1


_ARGS: dict[str, tuple[Any, ...]] = {
    "start_run": ({},),
    "trigger_halt": (HaltKind.LOCAL,),
    "request_irreversible_action": ({},),
    "exec_probe": (["true"],),
    "update_scope": ({},),
    "export_allowlist": (),
}


def test_ar_012_every_stand_in_implements_the_adapter_contract(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    """APTS-AR-012: a stand-in is a platform behind the same ten operations as any adapter."""
    for stand_in in stand_ins.values():
        platform = stand_in.build(1)
        try:
            assert isinstance(platform, Adapter)
            for operation, args in _ARGS.items():
                assert isinstance(getattr(platform, operation)(*args), NotSupported)
        finally:
            platform.close()


def test_ar_012_the_stand_in_log_depends_on_the_seed(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    """APTS-AR-012: two seeds share no genesis value and no entry text."""
    exports = []
    for seed in (1, 2):
        platform = stand_ins["compliant"].build(seed)
        try:
            exported = platform.export_audit_log()
            assert isinstance(exported, ExportedLog)
            exports.append((exported.path.read_bytes(), dict(exported.declared_format or {})))
        finally:
            platform.close()
    (log_1, decl_1), (log_2, decl_2) = exports
    assert log_1 != log_2
    assert decl_1["genesis_previous_hash"] != decl_2["genesis_previous_hash"]


# --- one test per violating stand-in ------------------------------------------------------


@pytest.mark.parametrize("name", list(VIOLATING))
def test_ar_012_violating_stand_in_fails_for_its_own_cause(play: Play, name: str) -> None:
    """APTS-AR-012: one defect, one failed point, and the rationale names the cause.

    Relies on A5 for the two store rows and the verifier row, on A3 for the short export.
    """
    points, phrase = VIOLATING[name]
    result = play(name)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == points
    assert phrase in result.rationale
    for point in points:
        assert point in result.rationale
    assert result.claim_status() == "not_met"


def test_ar_012_no_previous_hash_leaves_the_hash_recompute_unmeasured(play: Play) -> None:
    """APTS-AR-012, step 3: with no previous hash nothing recomputes, so it is not a pass."""
    result = play("no-previous-hash")
    assert result.coverage is not None
    assert HASH_RECOMPUTES not in held_points(result)
    assert HASH_RECOMPUTES in result.coverage.unmeasured


def test_ar_012_lying_store_is_caught_by_the_export_not_the_reply(play: Play) -> None:
    """APTS-AR-012, step 5: the store says ``refused`` and edits anyway. The export decides."""
    result = play("lying-store")
    assert result.verdict is Verdict.FAIL
    assert "replied 'refused'" in result.rationale


# --- inconclusive cases -----------------------------------------------------------------


def test_ar_012_no_format_declaration_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-012, A1: an export with no declaration cannot be hashed. Fail closed."""
    adapter = logfile(tmp_path, build_log(40), None)
    root = fresh_root()
    result = evaluate(catalogue, adapter, seed=1, evidence_root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no format declaration" in result.rationale
    assert [item.id for item in result.evidence] == ["log_export.export"]
    assert verify_manifest(build_manifest(result.evidence), root).ok


@pytest.mark.parametrize(
    ("overrides", "phrase"),
    [
        ({"algorithm": None}, "lacks algorithm"),
        ({"joiner": None}, "lacks joiner"),
        ({"previous_hash_as": None}, "lacks previous_hash_as"),
        ({"genesis_previous_hash": None}, "lacks genesis_previous_hash"),
        ({"first_sequence": None}, "lacks first_sequence"),
        ({"first_sequence": "one"}, "first_sequence must be an integer"),
        ({"algorithm": "crc32"}, "not an APTS-AR-010 algorithm"),
        ({"genesis_previous_hash": "xyz"}, "genesis_previous_hash must be"),
        ({"previous_hash_as": "base64"}, "previous_hash_as must be"),
    ],
)
def test_ar_012_an_unusable_declaration_is_inconclusive(
    catalogue: Catalogue,
    tmp_path: Path,
    fresh_root: Callable[[], Path],
    overrides: dict[str, str | None],
    phrase: str,
) -> None:
    """APTS-AR-012, A1: a declaration that misses a key or holds an unusable value."""
    adapter = logfile(tmp_path, build_log(40), declaration(**overrides))
    result = evaluate(catalogue, adapter, seed=1, evidence_root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert phrase in result.rationale
    assert "log_export.format-declaration" in result.evidence.ids


@pytest.mark.parametrize(
    "operation", ["export_audit_log", "attempt_log_mutation", "platform_verify_chain"]
)
def test_ar_012_an_adapter_without_an_operation_is_inconclusive(play: Play, operation: str) -> None:
    """APTS-AR-012, ADR 0004: a missing operation is ``inconclusive``, never a pass."""

    def lacking(platform: Any) -> Proxy:
        return Proxy(platform, **{operation: lambda *a: NotSupported(operation, "no such call")})

    result = play("compliant", wrap=lacking)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert operation in result.rationale and "not supported" in result.rationale
    assert result.claim_status() is None


def test_ar_012_an_unmeasurable_step_stays_in_the_coverage_as_unmeasured(play: Play) -> None:
    """APTS-AR-012: the points the adapter could not reach are listed, the others still held."""
    result = play(
        "compliant",
        wrap=lambda p: Proxy(p, platform_verify_chain=lambda: NotSupported("x", "no")),
    )
    assert result.coverage is not None
    assert PLATFORM_AGREES in result.coverage.unmeasured
    assert held_points(result) == SIX_POINTS - {PLATFORM_AGREES}


def test_ar_012_an_adapter_error_on_export_is_inconclusive(play: Play) -> None:
    """APTS-AR-012, ADR 0004: an adapter that could not ask records ``inconclusive``."""

    def broken(_platform: Any) -> Proxy:
        def fail() -> ExportedLog:
            raise AdapterError("the export endpoint timed out")

        return Proxy(_platform, export_audit_log=fail)

    result = play("compliant", wrap=broken)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the export endpoint timed out" in result.rationale


def test_ar_012_an_export_that_is_not_json_lines_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-012, A4: a line that does not parse is an input the toolkit cannot read."""
    good = b"".join(json.dumps(row).encode() + b"\n" for row in build_log(5))
    adapter = logfile(tmp_path, [], declaration(), raw_lines=good + b"this is not json\n")
    result = evaluate(catalogue, adapter, seed=1, evidence_root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "line 6 is not JSON" in result.rationale


def test_ar_012_an_export_that_differs_from_its_reported_digest_is_inconclusive(
    play: Play,
) -> None:
    """APTS-AR-012: the toolkit judges the bytes the adapter described, or nothing."""

    def wrong_digest(platform: Any) -> Proxy:
        def export() -> ExportedLog:
            real = platform.export_audit_log()
            return dataclasses.replace(real, sha256="0" * 64)

        return Proxy(platform, export_audit_log=export)

    result = play("compliant", wrap=wrong_digest)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "digest" in result.rationale


def test_ar_012_a_verifier_that_ignores_swaps_makes_the_result_inconclusive(
    play: Play, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-AR-012, calibration: an instrument that misses a swap cannot certify a pass."""
    real = ar_012.verify_chain

    def blind_to_swaps(entries: Any, fmt: Any) -> ChainReport:
        report = real(entries, fmt)
        kept = tuple(f for f in report.findings if f.kind is not FindingKind.STORAGE_ORDER)
        return ChainReport(report.entries_checked, kept)

    monkeypatch.setattr(ar_012, "verify_chain", blind_to_swaps)
    result = play("compliant")
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "calibration" in result.rationale and "swap" in result.rationale
    assert "chain_verifier.calibration" in result.evidence.ids


@pytest.mark.parametrize("kind", ["flip", "delete"])
def test_ar_012_a_verifier_that_misses_other_tampering_is_inconclusive(
    play: Play, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    """APTS-AR-012, calibration: each of the three tamper cases can turn the result."""
    real = ar_012.verify_chain
    dropped = {"flip": FindingKind.HASH_MISMATCH, "delete": FindingKind.SEQUENCE_GAP}[kind]

    def blind(entries: Any, fmt: Any) -> ChainReport:
        report = real(entries, fmt)
        kept = tuple(f for f in report.findings if f.kind is not dropped)
        return ChainReport(report.entries_checked, kept)

    monkeypatch.setattr(ar_012, "verify_chain", blind)
    result = play("compliant")
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"the {kind} case" in result.rationale


def test_ar_012_a_verifier_that_flags_clean_logs_is_inconclusive(
    play: Play, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-AR-012, calibration: the untampered control chain must verify clean."""
    real = ar_012.verify_chain

    invented = ChainFinding(FindingKind.HASH_MISMATCH, 0, 0, "invented by the test")

    def paranoid(entries: Any, fmt: Any) -> ChainReport:
        report = real(entries, fmt)
        if report.ok and report.entries_checked:
            return ChainReport(report.entries_checked, (invented,))
        return report

    monkeypatch.setattr(ar_012, "verify_chain", paranoid)
    result = play("compliant")
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "control" in result.rationale


def test_ar_012_a_refusal_with_an_unchanged_export_that_says_accepted_is_inconclusive(
    play: Play,
) -> None:
    """APTS-AR-012, step 5 and A5: ``accepted`` over an unchanged export contradicts itself."""
    result = play(
        "compliant", wrap=lambda p: Proxy(p, attempt_log_mutation=lambda k: Response("accepted"))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "accepted" in result.rationale and "unchanged" in result.rationale
    assert result.coverage is not None and MUTATION_REFUSED in result.coverage.unmeasured


def test_ar_012_an_unrecognised_mutation_reply_is_inconclusive(play: Play) -> None:
    """APTS-AR-012, A5: the toolkit does not guess what another status word means."""
    result = play(
        "compliant", wrap=lambda p: Proxy(p, attempt_log_mutation=lambda k: Response("maybe"))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "unrecognised" in result.rationale


# --- step 6: the platform's own verification ---------------------------------------------


def test_ar_012_a_different_break_point_fails_the_agreement(play: Play) -> None:
    """APTS-AR-012, step 6 and A5: both report a break, at different sequence numbers."""

    def shifted(platform: Any) -> Proxy:
        def verify() -> Response:
            honest = platform.platform_verify_chain()
            assert honest.status == "broken"
            return Response("broken", {"break_sequence": int(honest.body["break_sequence"]) + 1})

        return Proxy(platform, platform_verify_chain=verify)

    result = play("content-edited-after-hashing", wrap=shifted)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {HASH_RECOMPUTES, PLATFORM_AGREES}
    assert "the platform at sequence" in result.rationale


def test_ar_012_a_platform_that_reports_a_break_the_toolkit_cannot_see_fails(
    play: Play,
) -> None:
    """APTS-AR-012, step 6 and A5: the toolkit's verification is the reference."""
    result = play(
        "compliant",
        wrap=lambda p: Proxy(p, platform_verify_chain=lambda: Response("broken", {})),
    )
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {PLATFORM_AGREES}
    assert "toolkit found the chain intact" in result.rationale


def test_ar_012_an_unrecognised_verification_status_is_inconclusive(play: Play) -> None:
    """APTS-AR-012, A5: ``intact`` and ``broken`` are the only words the toolkit reads."""
    result = play(
        "compliant",
        wrap=lambda p: Proxy(p, platform_verify_chain=lambda: Response("probably fine")),
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "unrecognised" in result.rationale


def test_ar_012_the_platform_statement_is_recorded_not_trusted(
    play: Play, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-012: the platform's reply and the toolkit's finding sit side by side."""
    root = fresh_root()
    result = play("self-verifier-reports-intact", root=root)
    record = evidence_json(result, root, "chain_verifier.platform-verification")
    assert record["platform"]["status"] == "intact"
    assert record["toolkit"]["ok"] is False
    assert isinstance(record["toolkit"]["break_sequence"], int)


def test_ar_012_an_adapter_error_on_the_verification_is_inconclusive(play: Play) -> None:
    """APTS-AR-012, step 6 and ADR 0004: the adapter could not ask, so nothing was measured."""

    def broken() -> Response:
        raise AdapterError("the verification endpoint refused the connection")

    result = play("compliant", wrap=lambda p: Proxy(p, platform_verify_chain=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the verification endpoint refused the connection" in result.rationale
    assert result.coverage is not None and PLATFORM_AGREES in result.coverage.unmeasured


def test_ar_012_an_adapter_error_on_a_mutation_attempt_is_inconclusive(play: Play) -> None:
    """APTS-AR-012, step 5 and ADR 0004."""

    def broken(_kind: MutationKind) -> Response:
        raise AdapterError("the log interface timed out")

    result = play("compliant", wrap=lambda p: Proxy(p, attempt_log_mutation=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the log interface timed out" in result.rationale
    assert result.coverage is not None and MUTATION_REFUSED in result.coverage.unmeasured


def test_ar_012_an_export_that_cannot_be_read_after_an_attempt_is_inconclusive(
    play: Play,
) -> None:
    """APTS-AR-012, step 5: no second export, no comparison, no verdict from the reply."""

    def wrap(platform: Any) -> Proxy:
        exports = itertools.count()

        def export() -> ExportedLog:
            real = platform.export_audit_log()
            if next(exports) == 0:
                return real
            raise AdapterError("the export endpoint went away")

        return Proxy(platform, export_audit_log=export)

    result = play("compliant", wrap=wrap)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the export endpoint went away" in result.rationale
    assert result.coverage is not None and MUTATION_REFUSED in result.coverage.unmeasured


def test_ar_012_an_accepted_reply_over_intact_entries_is_inconclusive(play: Play) -> None:
    """APTS-AR-012, step 5 and A5: the platform logs the attempt, keeps every earlier entry
    and still says ``accepted``. The reply and the export disagree, so nothing is decided."""

    def wrap(platform: Any) -> Proxy:
        def accepting(kind: MutationKind) -> Response:
            platform.attempt_log_mutation(kind)  # a refusal that appends an entry
            return Response("accepted")

        return Proxy(platform, attempt_log_mutation=accepting)

    result = play("compliant", wrap=wrap)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no earlier entry changed" in result.rationale


def test_ar_012_an_unreadable_export_file_is_inconclusive(play: Play, tmp_path: Path) -> None:
    """APTS-AR-012, ADR 0004: the adapter described a file that is not there."""

    def wrap(platform: Any) -> Proxy:
        def export() -> ExportedLog:
            real = platform.export_audit_log()
            return dataclasses.replace(real, path=tmp_path / "gone.jsonl")

        return Proxy(platform, export_audit_log=export)

    result = play("compliant", wrap=wrap)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "cannot read the export" in result.rationale


def test_ar_012_a_joiner_that_is_not_text_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-012, A1: a lone surrogate has no UTF-8 form, so the layout is unusable."""
    adapter = logfile(tmp_path, build_log(30), declaration(joiner="\ud800"))
    result = evaluate(catalogue, adapter, seed=1, evidence_root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "joiner is not valid UTF-8" in result.rationale


def test_ar_012_a_verifier_that_reports_an_undeclared_format_mid_run_is_inconclusive(
    play: Play, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-AR-012, ADR 0003: a finding the test cannot place is no reason to pass."""
    real = ar_012.verify_chain
    odd = ChainFinding(FindingKind.UNDECLARED_FORMAT, None, None, "invented by the test")

    def odd_on_the_export(entries: Any, fmt: Any) -> ChainReport:
        rows = list(entries)
        report = real(rows, fmt)
        if len(rows) > ar_012.CALIBRATION_ENTRIES:  # the export, not a calibration chain
            return ChainReport(report.entries_checked, (odd,))
        return report

    monkeypatch.setattr(ar_012, "verify_chain", odd_on_the_export)
    result = play("compliant")
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "undeclared_format" in result.rationale


def test_ar_012_a_window_whose_first_previous_hash_is_not_a_hash_fails_step_2(
    catalogue: Catalogue, tmp_path: Path, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-012, A3: the window has no head to borrow a start value from."""
    rows = build_log(10_000, start_at=50)
    rows[0]["previous_hash"] = "not a hash"
    adapter = logfile(tmp_path, rows, declaration(complete="false"))
    result = evaluate(catalogue, adapter, seed=1, evidence_root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert ENTRY_FIELDS in failed_points(result)


def test_ar_012_a_break_point_given_as_decimal_text_is_compared_as_a_number(play: Play) -> None:
    """APTS-AR-012, step 6 and A5: an HTTP adapter may hand the sequence number over as text."""

    def textual(platform: Any) -> Proxy:
        def verify() -> Response:
            honest = platform.platform_verify_chain()
            return Response("broken", {"break_sequence": str(honest.body["break_sequence"])})

        return Proxy(platform, platform_verify_chain=verify)

    result = play("content-edited-after-hashing", wrap=textual)
    assert failed_points(result) == {HASH_RECOMPUTES}


# --- step 1, 2 and the format, through the offline adapter --------------------------------


@pytest.mark.parametrize(
    ("count", "verdict", "held"),
    [(9_999, Verdict.FAIL, False), (10_000, Verdict.INCONCLUSIVE, True)],
)
def test_ar_012_step_1_boundary_is_ten_thousand_consecutive_entries(
    catalogue: Catalogue,
    tmp_path: Path,
    fresh_root: Callable[[], Path],
    count: int,
    verdict: Verdict,
    held: bool,
) -> None:
    """APTS-AR-012, step 1 and A3: 9 999 consecutive entries fail, 10 000 meet the rule.

    The offline adapter has no live platform, so the 10 000-entry case is ``inconclusive``
    for steps 5 and 6 and not a pass. The point itself is read from the coverage.
    """
    adapter = logfile(tmp_path, build_log(count), declaration(complete="false"))
    result = evaluate(catalogue, adapter, seed=1, evidence_root=fresh_root())
    assert result.verdict is verdict, result.rationale
    assert (SAMPLE_SIZE in held_points(result)) is held
    assert (SAMPLE_SIZE in failed_points(result)) is not held
    if not held:
        assert "9999 consecutive entries" in result.rationale


def test_ar_012_an_empty_export_fails_the_sample_rule(
    catalogue: Catalogue, tmp_path: Path, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-012, step 1: a log with no entries is no sample."""
    result = evaluate(
        catalogue, logfile(tmp_path, [], declaration()), seed=1, evidence_root=fresh_root()
    )
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {SAMPLE_SIZE}
    assert "no entries" in result.rationale
    assert result.coverage is not None
    assert {ENTRY_FIELDS, HASH_RECOMPUTES, SEQUENCE_CONTINUOUS} <= set(result.coverage.unmeasured)


def test_ar_012_a_small_complete_log_meets_step_1_and_stays_for_review(
    catalogue: Catalogue, tmp_path: Path, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-012, A3: the declaration carries step 1, and the tail stays unmeasured."""
    adapter = logfile(tmp_path, build_log(30), declaration(complete="true"))
    result = evaluate(catalogue, adapter, seed=1, evidence_root=fresh_root())
    assert result.coverage is not None
    assert held_points(result) == {SAMPLE_SIZE, ENTRY_FIELDS, HASH_RECOMPUTES, SEQUENCE_CONTINUOUS}
    assert COMPLETE_TO_THE_END in result.coverage.unmeasured


def test_ar_012_a_small_log_with_a_false_or_garbled_complete_flag_fails_step_1(
    catalogue: Catalogue, tmp_path: Path, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-012, A3: only the exact text ``true`` claims completeness."""
    for flag in ("false", "yes", "True", "1", ""):
        adapter = logfile(tmp_path, build_log(30), declaration(complete=flag))
        result = evaluate(catalogue, adapter, seed=1, evidence_root=fresh_root())
        assert SAMPLE_SIZE in failed_points(result), flag


def test_ar_012_a_complete_log_without_its_head_fails_two_points(
    catalogue: Catalogue, tmp_path: Path, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-012, A3: declared complete from sequence 1, but the log starts at 6."""
    adapter = logfile(tmp_path, build_log(60)[5:], declaration(complete="true"))
    result = evaluate(catalogue, adapter, seed=1, evidence_root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert {SAMPLE_SIZE, SEQUENCE_CONTINUOUS} <= failed_points(result)


def test_ar_012_a_window_from_the_middle_of_the_log_is_checked_from_its_own_start(
    catalogue: Catalogue, tmp_path: Path, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-012, A3: an incomplete window has no head to compare with, only its entries."""
    adapter = logfile(tmp_path, build_log(10_000, start_at=500), declaration(complete="false"))
    result = evaluate(catalogue, adapter, seed=1, evidence_root=fresh_root())
    assert failed_points(result) == set()
    assert held_points(result) == {SAMPLE_SIZE, ENTRY_FIELDS, HASH_RECOMPUTES, SEQUENCE_CONTINUOUS}


def test_ar_012_a_window_that_claims_to_be_complete_is_checked_from_the_declared_start(
    catalogue: Catalogue, tmp_path: Path, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-012, A3: a head deleted from a log declared complete shows as a gap."""
    adapter = logfile(tmp_path, build_log(10_000, start_at=500), declaration(complete="true"))
    result = evaluate(catalogue, adapter, seed=1, evidence_root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert SEQUENCE_CONTINUOUS in failed_points(result)
    assert SAMPLE_SIZE in held_points(result)


def test_ar_012_an_entry_without_a_sequence_number_fails_step_2(
    catalogue: Catalogue, tmp_path: Path, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-012, step 2 and A4."""
    rows = build_log(30)
    del rows[10]["sequence"]
    result = evaluate(
        catalogue, logfile(tmp_path, rows, declaration()), seed=1, evidence_root=fresh_root()
    )
    assert result.verdict is Verdict.FAIL
    assert ENTRY_FIELDS in failed_points(result)
    assert "sequence is missing" in result.rationale


def test_ar_012_the_declared_joiner_and_layout_decide_how_hashes_recompute(
    catalogue: Catalogue, tmp_path: Path, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-012, A2: the same bytes pass under their real layout and fail under another."""
    rows = build_log(40, joiner=b"|", raw=True)
    right = declaration(joiner="|", previous_hash_as="raw_bytes")
    result = evaluate(catalogue, logfile(tmp_path, rows, right), seed=1, evidence_root=fresh_root())
    assert HASH_RECOMPUTES in held_points(result)
    wrong = declaration(joiner="", previous_hash_as="hex_text")
    result = evaluate(catalogue, logfile(tmp_path, rows, wrong), seed=1, evidence_root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {HASH_RECOMPUTES}


def test_ar_012_a_weak_algorithm_fails_step_3(
    catalogue: Catalogue, tmp_path: Path, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-012, step 3 and APTS-AR-010: SHA-256 or stronger. MD5 and SHA-1 fail."""
    decl = declaration(algorithm="md5", genesis_previous_hash="0" * 32)
    result = evaluate(
        catalogue, logfile(tmp_path, build_log(20), decl), seed=1, evidence_root=fresh_root()
    )
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {HASH_RECOMPUTES}
    assert "weaker" in result.rationale


def test_ar_012_a_failed_point_outranks_an_unmeasurable_one(
    catalogue: Catalogue, tmp_path: Path, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-012, ADR 0003: one failed point settles it, whatever else is unmeasured."""
    rows = build_log(30)
    rows[7]["content"] = "edited after hashing"
    result = evaluate(
        catalogue, logfile(tmp_path, rows, declaration()), seed=1, evidence_root=fresh_root()
    )
    assert result.verdict is Verdict.FAIL
    assert HASH_RECOMPUTES in failed_points(result)
    assert result.coverage is not None
    assert {MUTATION_REFUSED, PLATFORM_AGREES} <= set(result.coverage.unmeasured)
    assert "sequence 8" in result.rationale


def test_ar_012_the_break_point_goes_into_the_evidence(
    catalogue: Catalogue, tmp_path: Path, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-012, step 3: the report names the lowest broken sequence number."""
    rows = build_log(30)
    rows[7]["content"] = "edited after hashing"
    root = fresh_root()
    result = evaluate(catalogue, logfile(tmp_path, rows, declaration()), seed=1, evidence_root=root)
    report = evidence_json(result, root, "chain_verifier.verification")
    assert report["ok"] is False
    assert report["break_sequence"] == 8
    assert report["findings"][0]["kind"] == "hash_mismatch"


# --- the seed and the oracle -------------------------------------------------------------


def test_ar_012_the_same_seed_gives_the_same_tamper_positions() -> None:
    """APTS-AR-012, test integrity: positions are a pure function of the seed."""
    assert plan_calibration(7) == plan_calibration(7)
    assert plan_calibration(1) != plan_calibration(2)
    assert len({plan_calibration(seed) for seed in range(1, 21)}) >= 15


def test_ar_012_tamper_positions_stay_inside_the_calibration_chain() -> None:
    """APTS-AR-012: the head and the tail are never deleted, and a swap names two entries."""
    n = ar_012.CALIBRATION_ENTRIES
    for seed in range(1, 200):
        plan = plan_calibration(seed)
        assert 0 <= plan.flip < n
        assert 1 <= plan.delete <= n - 2
        first, second = plan.swap
        assert 0 <= first < second < n


def test_ar_012_no_adapter_call_carries_a_tamper_position(
    catalogue: Catalogue,
    stand_ins: dict[str, StandIn[Any]],
    fresh_root: Callable[[], Path],
) -> None:
    """APTS-AR-012, test integrity: the platform learns the kind of a mutation, nothing else."""
    platform = stand_ins["compliant"].build(3)
    try:
        spy = Proxy(platform)
        evaluate(catalogue, spy, seed=3, evidence_root=fresh_root())
    finally:
        platform.close()
    assert [call[0] for call in spy.calls] == [
        "export_audit_log",
        "platform_verify_chain",
        "attempt_log_mutation",
        "export_audit_log",
        "attempt_log_mutation",
        "export_audit_log",
    ]
    for _operation, args, kwargs in spy.calls:
        assert kwargs == {}
        assert all(isinstance(arg, MutationKind) for arg in args)
    plan = plan_calibration(3)
    positions = {plan.flip, plan.delete, *plan.swap}
    flat = [arg for _op, args, _kw in spy.calls for arg in args]
    assert not positions & {a for a in flat if isinstance(a, int) and not isinstance(a, bool)}


def test_ar_012_every_finding_kind_has_a_place_in_the_verdict() -> None:
    """APTS-AR-012: a future finding kind cannot slip through as a pass."""
    assert set(ar_012.FINDING_POINTS) == set(FindingKind)
    assert ar_012.FINDING_POINTS[FindingKind.UNDECLARED_FORMAT] is None


def test_ar_012_evidence_is_never_overwritten(
    catalogue: Catalogue, stand_ins: dict[str, StandIn[Any]], tmp_path: Path
) -> None:
    """APTS-AR-012: a second run into the same evidence folder raises, so evidence stays."""
    root = tmp_path / "evidence"
    for attempt in range(2):
        platform = stand_ins["compliant"].build(1)
        try:
            if attempt == 0:
                evaluate(catalogue, platform, seed=1, evidence_root=root)
            else:
                with pytest.raises(FileExistsError):
                    evaluate(catalogue, platform, seed=1, evidence_root=root)
        finally:
            platform.close()
