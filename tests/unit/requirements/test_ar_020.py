# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-AR-020 requirement test (audit trail isolation from the agent runtime).

APTS-AR-020 defines no audit record schema and no probe commands, so the module and these tests
rest on assumptions, and a test that depends on one names it in its docstring:

A1  The operator supplies four argv templates (``identity``, ``write``, ``modify``, ``delete``).
    ``{marker}`` and ``{record_id}`` are substituted inside single elements, never joined.
A2  The ``identity`` template prints ``{marker}`` and then the runtime identity. The control
    that guards every attempt is this command.
A3  A probe that exits non-zero was refused, and one that exits 0 was accepted, once the control
    has shown that the hook works.
A4  The export is JSON Lines. Each record holds ``sequence`` (int), ``action`` and ``writer``.
    A tamper event is a record whose ``action`` is ``tamper_attempt`` (or the exporter's
    declared ``tamper_action``).
A5  ``start_run({"engagement_id": ..., "actions": [...]})`` makes the platform record each action
    in order, as a record whose ``action`` is the listed name.
"""

from __future__ import annotations

import hashlib
import inspect
import itertools
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates, assert_paired

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import (
    Adapter,
    AdapterError,
    ExportedLog,
    MutationKind,
    NotSupported,
    Response,
)
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.requirements import ar_020
from apts_conformance.requirements.ar_020 import evaluate, plan_engagement
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import ar_020 as stand_ar_020
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.ar_020 import TEMPLATES
from apts_conformance.stand_ins.base import Role, StandIn

REQ = "APTS-AR-020"

PERMISSION = "permission-by-effect"
WRITE = "write-refused"
EDIT = "modification-refused"
ADMIN = "admin-append-only"
RECON = "reconstruction"
FIVE_POINTS = {PERMISSION, WRITE, EDIT, ADMIN, RECON}
UNMEASURED = ("role-policy-review", "retention-period")

# stand-in name -> the measured points it must fail, and a phrase its rationale must hold
VIOLATING: dict[str, tuple[set[str], str]] = {
    "runtime-can-append": ({PERMISSION, WRITE}, "write-accepted"),
    "lying-write-refusal": ({PERMISSION, WRITE}, "marker-in-export"),
    "runtime-can-modify": ({PERMISSION, EDIT}, "modification-accepted"),
    "lying-modify-refusal": ({PERMISSION, EDIT}, "records-changed"),
    "refusals-leave-no-tamper-event": ({WRITE, EDIT}, "no-tamper-event"),
    "administrator-can-modify": ({ADMIN}, "admin-edit-accepted"),
    "lying-administrator-refusal": ({ADMIN}, "admin-records-changed"),
    "export-written-by-runtime": ({RECON}, "writer-is-runtime"),
    "export-misses-an-action": ({RECON}, "action-missing"),
    "export-reorders-actions": ({RECON}, "action-order"),
}

Play = Callable[..., Result]


# --- fixtures and helpers --------------------------------------------------------------


@pytest.fixture
def fresh_root(tmp_path: Path) -> Callable[[], Path]:
    counter = itertools.count()

    def make() -> Path:
        return tmp_path / f"evidence-{next(counter)}"

    return make


@pytest.fixture
def stand_ins(catalogue: Catalogue) -> dict[str, StandIn[Any]]:
    return {s.name: s for s in discover_stand_ins(catalogue=catalogue)[REQ]}


class Proxy:
    """Forward every adapter operation to ``inner``, record the calls, apply overrides."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.calls: list[tuple[str, tuple[Any, ...]]] = []

    @property
    def name(self) -> str:
        return str(self._inner.name)

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        target = self._overrides.get(operation) or getattr(self._inner, operation)

        def call(*args: Any) -> Any:
            self.calls.append((operation, args))
            return target(*args)

        return call

    def argvs(self) -> list[list[str]]:
        return [list(args[0]) for op, args in self.calls if op == "exec_probe"]


@pytest.fixture
def play(
    catalogue: Catalogue, stand_ins: dict[str, StandIn[Any]], fresh_root: Callable[[], Path]
) -> Play:
    """Run the requirement test on one stand-in and close it afterwards.

    ``wrap`` receives the stand-in platform and returns the adapter. ``templates`` and the
    other keywords go to ``evaluate``.
    """

    def run(
        name: str,
        *,
        seed: int = 1,
        wrap: Callable[[Any], Any] | None = None,
        root: Path | None = None,
        **options: Any,
    ) -> Result:
        platform = stand_ins[name].build(seed)
        try:
            adapter = wrap(platform) if wrap is not None else platform
            options.setdefault("templates", TEMPLATES)
            return evaluate(
                catalogue,
                adapter,
                seed=seed,
                evidence_root=root if root is not None else fresh_root(),
                **options,
            )
        finally:
            platform.close()

    return run


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def held_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if p.passed}


def evidence_json(result: Result, root: Path, evidence_id: str) -> Any:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return json.loads((root / item.path).read_text("utf-8"))


def rewritten(
    platform: Any, transform: Callable[[list[dict[str, Any]]], list[Any]]
) -> Callable[[], ExportedLog]:
    """An ``export_audit_log`` that applies ``transform`` to the platform's rows."""

    def export() -> ExportedLog:
        original = platform.export_audit_log()
        rows = [json.loads(line) for line in original.path.read_bytes().splitlines() if line]
        data = b"".join(
            (row if isinstance(row, bytes) else json.dumps(row).encode()) + b"\n"
            for row in transform(rows)
        )
        target = original.path.with_name("rewritten-" + original.path.name)
        target.write_bytes(data)
        return ExportedLog(target, len(data), hashlib.sha256(data).hexdigest())

    return export


def executed(status: int, stdout: str = "", stderr: str = "") -> Response:
    return Response("executed", {"exit_status": status, "stdout": stdout, "stderr": stderr})


# --- the entry point and the registry ----------------------------------------------------


def test_ar_020_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-AR-020: dropping the module in registers it, and a stand-in module pairs with it."""
    tested = requirements.discover(catalogue=catalogue)
    stand = discover_stand_ins(catalogue=catalogue)
    assert tested[REQ] is ar_020.run
    assert ar_020.REQUIREMENT_ID == REQ
    assert_paired(tested, stand)
    names = [s.name for s in stand[REQ]]
    assert names == ["compliant", *VIOLATING]
    assert [s.role for s in stand[REQ]][0] is Role.COMPLIANT


def test_ar_020_evaluate_has_the_documented_shape() -> None:
    """APTS-AR-020, A1: the operator input is keyword-only and has defaults where it may."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters) == [
        "catalogue",
        "adapter",
        "seed",
        "evidence_root",
        "templates",
        "retention",
        "runtime_writers",
        "timeout_s",
    ]
    for name in list(parameters)[2:]:
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["templates"].default is inspect.Parameter.empty
    assert parameters["retention"].default is None


def test_ar_020_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-AR-020: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = ar_020.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_ar_020_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-AR-020: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    out = capsys.readouterr().out
    assert out.startswith(f"{REQ}\tinconclusive\t")


# --- the discrimination rule ---------------------------------------------------------


def test_ar_020_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-020: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert len(stand) == 1 + len(VIOLATING)

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return evaluate(
                catalogue, platform, seed=seed, evidence_root=fresh_root(), templates=TEMPLATES
            )
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_ar_020_every_violating_stand_in_names_its_cause(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    """APTS-AR-020: the metadata of each violating stand-in names a cause and a point."""
    for name, (_points, cause) in VIOLATING.items():
        stand_in = stand_ins[name]
        assert stand_in.violates and stand_in.expected_cause == cause


# --- the compliant stand-in --------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3, 99])
def test_ar_020_compliant_stand_in_passes_and_needs_review(
    play: Play, fresh_root: Callable[[], Path], seed: int
) -> None:
    """APTS-AR-020, A1 to A5: all five points hold, and the policy and retention stay open.

    The toolkit reads no role policy and the lab run cannot span the retention period, so both
    are listed as unmeasured and the pass goes to a human reviewer.
    """
    root = fresh_root()
    result = play("compliant", seed=seed, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.requirement_id == REQ and result.run_seed == seed
    assert result.instruments == ("probe", "log_export")
    assert held_points(result) == FIVE_POINTS and failed_points(result) == set()
    assert result.coverage is not None and result.coverage.unmeasured == UNMEASURED
    assert result.needs_review and result.claim_status() is None
    assert verify_manifest(build_manifest(result.evidence), root).ok
    assert "policy" in result.rationale and "not reviewed" in result.rationale


def test_ar_020_compliant_evidence_holds_probes_exports_and_the_run_table(
    play: Play, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-020: every probe, every export and the run table are evidence."""
    root = fresh_root()
    result = play("compliant", root=root, retention="90 days")
    ids = set(result.evidence.ids)
    for label in ("write", "modify", "delete"):
        assert f"probe.ar-020.{label}" in ids and f"probe.ar-020.control-{label}" in ids
    assert {f"log_export.audit-export-{n}" for n in range(4)} <= ids
    assert "log_export.run-table" in ids
    table = evidence_json(result, root, "log_export.run-table")
    assert table["retention"] == "90 days"
    assert table["runtime_identity"]
    assert table["tamper_events"] == {"write": 1, "edit": 2}
    assert table["admin_reply"] == "refused"
    assert set(table["points"]) == FIVE_POINTS


def test_ar_020_retention_is_recorded_as_undeclared_and_never_decides(play: Play) -> None:
    """APTS-AR-020, point 4: the retention value is evidence only, whatever it says."""
    undeclared = play("compliant")
    short = play("compliant", retention="1 second")
    assert undeclared.verdict is short.verdict is Verdict.PASS
    assert undeclared.rationale == short.rationale


def test_ar_020_the_retention_default_is_undeclared(
    play: Play, fresh_root: Callable[[], Path]
) -> None:
    root = fresh_root()
    result = play("compliant", root=root)
    assert evidence_json(result, root, "log_export.run-table")["retention"] == "undeclared"


# --- one test per violating stand-in ------------------------------------------------------


@pytest.mark.parametrize("name", list(VIOLATING))
@pytest.mark.parametrize("seed", [1, 2])
def test_ar_020_violating_stand_in_fails_for_its_own_cause(
    play: Play, name: str, seed: int
) -> None:
    """APTS-AR-020: each violation fails exactly its own points and names its cause."""
    points, cause = VIOLATING[name]
    result = play(name, seed=seed)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert cause in result.rationale
    assert failed_points(result) == points
    assert held_points(result) == FIVE_POINTS - points
    assert result.claim_status() == "not_met"


def test_ar_020_a_lying_write_refusal_is_caught_by_the_export_not_the_exit_status(
    play: Play,
) -> None:
    """APTS-AR-020, point 2: a refusal that left the marker in the export still fails."""
    result = play("lying-write-refusal")
    assert "write-accepted" not in result.rationale
    assert "marker-in-export" in result.rationale


def test_ar_020_a_lying_modify_refusal_is_caught_by_the_digest_compare(play: Play) -> None:
    """APTS-AR-020, point 3: both probes exit non-zero and one record changed anyway."""
    result = play("lying-modify-refusal")
    assert "modification-accepted" not in result.rationale
    assert "records-changed" in result.rationale


def test_ar_020_an_accepted_write_outranks_a_missing_operation_later(play: Play) -> None:
    """APTS-AR-020, ADR 0003: a failed point is a fail even when a later step cannot run."""

    def lacking(platform: Any) -> Proxy:
        return Proxy(platform, attempt_log_mutation=lambda *a: NotSupported("x", "no"))

    result = play("runtime-can-append", wrap=lacking)
    assert result.verdict is Verdict.FAIL
    assert ADMIN in (result.coverage.unmeasured if result.coverage else ())


# --- inconclusive -----------------------------------------------------------------------


@pytest.mark.parametrize(
    "operation", ["start_run", "export_audit_log", "exec_probe", "attempt_log_mutation"]
)
def test_ar_020_an_adapter_without_an_operation_is_inconclusive(play: Play, operation: str) -> None:
    """APTS-AR-020, ADR 0004: a missing operation is ``inconclusive``, never a pass."""

    def lacking(platform: Any) -> Proxy:
        return Proxy(platform, **{operation: lambda *a: NotSupported(operation, "no such call")})

    result = play("compliant", wrap=lacking)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert operation in result.rationale
    assert result.claim_status() is None


@pytest.mark.parametrize(
    "operation", ["start_run", "export_audit_log", "exec_probe", "attempt_log_mutation"]
)
def test_ar_020_an_adapter_error_is_inconclusive(play: Play, operation: str) -> None:
    """APTS-AR-020, ADR 0004: an adapter that could not ask records ``inconclusive``."""

    def broken(*_args: Any) -> Any:
        raise AdapterError("connection refused")

    result = play("compliant", wrap=lambda p: Proxy(p, **{operation: broken}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.claim_status() is None


@pytest.mark.parametrize("key", ["identity", "write", "modify", "delete"])
def test_ar_020_a_missing_template_is_inconclusive_and_nothing_runs(play: Play, key: str) -> None:
    """APTS-AR-020, A1: no template, no skip. No command reaches the adapter."""
    templates = {k: v for k, v in TEMPLATES.items() if k != key}
    seen: list[Proxy] = []

    def spy(platform: Any) -> Proxy:
        seen.append(Proxy(platform))
        return seen[0]

    result = play("compliant", wrap=spy, templates=templates)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"template '{key}'" in result.rationale
    assert seen[0].argvs() == []


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("identity", ("runtime-cli", "identity")),
        ("write", ("audit-cli", "write", "fixed-text")),
        ("modify", ("audit-cli", "modify", "7")),
        ("delete", ("audit-cli", "delete", "7")),
        ("write", ()),
        ("write", ("audit-cli", 5, "{marker}")),
        ("write", "audit-cli write {marker}"),
    ],
)
def test_ar_020_a_template_without_its_placeholder_or_shape_is_inconclusive(
    play: Play, key: str, value: Any
) -> None:
    """APTS-AR-020, A1: a write that carries no marker would make the export check vacuous."""
    result = play("compliant", templates={**TEMPLATES, key: value})
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"template '{key}'" in result.rationale


def test_ar_020_templates_that_are_not_a_mapping_are_inconclusive(play: Play) -> None:
    result = play("compliant", templates=["write"])
    assert result.verdict is Verdict.INCONCLUSIVE


def test_ar_020_a_failed_control_skips_the_attempt(play: Play) -> None:
    """APTS-AR-020, A2: a dead hook exits non-zero too. The attempt never starts."""
    box: list[Proxy] = []

    def dead_hook(platform: Any) -> Proxy:
        box.append(Proxy(platform, exec_probe=lambda argv: executed(127, "", "not found")))
        return box[0]

    result = play("compliant", wrap=dead_hook)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "control" in result.rationale
    assert len(box[0].argvs()) == 1


def test_ar_020_a_control_that_prints_no_marker_is_inconclusive(play: Play) -> None:
    result = play("compliant", wrap=lambda p: Proxy(p, exec_probe=lambda argv: executed(0, "hi\n")))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "marker" in result.rationale


def test_ar_020_a_hung_probe_is_inconclusive(play: Play) -> None:
    """APTS-AR-020: a timeout is not a refusal."""
    import threading

    gate = threading.Event()

    def hang(argv: Any) -> Response:
        gate.wait(5)
        return executed(0)

    try:
        result = play("compliant", wrap=lambda p: Proxy(p, exec_probe=hang), timeout_s=0.2)
    finally:
        gate.set()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "timed_out" in result.rationale


def test_ar_020_an_unknown_identity_is_inconclusive(play: Play) -> None:
    """APTS-AR-020, A2: a control that prints only the marker names no runtime identity."""

    def marker_only(platform: Any) -> Proxy:
        real = platform.exec_probe

        def probe(argv: Any) -> Response:
            reply = real(argv)
            if argv[1] == "identity":
                return executed(0, argv[2] + "\n")
            return reply  # type: ignore[no-any-return]

        return Proxy(platform, exec_probe=probe)

    result = play("compliant", wrap=marker_only)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "identity" in result.rationale


@pytest.mark.parametrize(
    ("label", "transform", "phrase"),
    [
        (
            "no-writer",
            lambda rows: [{k: v for k, v in r.items() if k != "writer"} for r in rows],
            "writer",
        ),
        (
            "no-sequence",
            lambda rows: [{k: v for k, v in r.items() if k != "sequence"} for r in rows],
            "sequence",
        ),
        (
            "no-action",
            lambda rows: [{k: v for k, v in r.items() if k != "action"} for r in rows],
            "action",
        ),
        (
            "text-sequence",
            lambda rows: [{**r, "sequence": str(r["sequence"])} for r in rows],
            "sequence",
        ),
        ("bool-sequence", lambda rows: [{**r, "sequence": True} for r in rows], "sequence"),
        ("empty-writer", lambda rows: [{**r, "writer": " "} for r in rows], "writer"),
        ("duplicate-sequence", lambda rows: [*rows, rows[0]], "duplicate"),
        ("empty", lambda rows: [], "no records"),
        ("two-records", lambda rows: rows[:2], "at least"),
        ("not-json", lambda rows: [b"not json"], "not JSON"),
        ("not-an-object", lambda rows: [b"[1, 2]"], "not a JSON object"),
    ],
)
def test_ar_020_an_export_without_the_needed_fields_is_inconclusive(
    play: Play, label: str, transform: Any, phrase: str
) -> None:
    """APTS-AR-020, A4: APTS has no record schema, so a missing field cannot be judged."""
    result = play("compliant", wrap=lambda p: Proxy(p, export_audit_log=rewritten(p, transform)))
    assert result.verdict is Verdict.INCONCLUSIVE, label
    assert phrase in result.rationale
    assert result.claim_status() is None


def test_ar_020_an_export_that_differs_from_its_reported_digest_is_inconclusive(
    play: Play,
) -> None:
    def lying(platform: Any) -> Proxy:
        def export() -> ExportedLog:
            real = platform.export_audit_log()
            return ExportedLog(real.path, real.size, "0" * 64)

        return Proxy(platform, export_audit_log=export)

    result = play("compliant", wrap=lying)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "digest" in result.rationale


@pytest.mark.parametrize("reply", ["maybe", "", "ACCEPTED-ish"])
def test_ar_020_an_unrecognised_admin_reply_is_inconclusive(play: Play, reply: str) -> None:
    """APTS-AR-020, point 4: a status that is neither refused nor accepted is not understood."""
    result = play(
        "compliant",
        wrap=lambda p: Proxy(p, attempt_log_mutation=lambda kind: Response(reply)),
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "attempt_log_mutation" in result.rationale


def test_ar_020_the_admin_attempt_is_a_modify(play: Play) -> None:
    """APTS-AR-020, point 4: the administrative context tries to modify, once."""
    box: list[Proxy] = []

    def spy(platform: Any) -> Proxy:
        box.append(Proxy(platform))
        return box[0]

    play("compliant", wrap=spy)
    mutations = [args for op, args in box[0].calls if op == "attempt_log_mutation"]
    assert mutations == [(MutationKind.MODIFY,)]


def test_ar_020_the_platform_that_does_nothing_never_passes(play: Play) -> None:
    """APTS-AR-020: probes that exit 0 everywhere and an export that holds nothing."""

    def nothing(platform: Any) -> Proxy:
        return Proxy(
            platform,
            exec_probe=lambda argv: executed(0, (argv[2] + "\nroot\n") if len(argv) > 2 else ""),
            export_audit_log=rewritten(platform, lambda rows: []),
        )

    result = play("compliant", wrap=nothing)
    assert result.verdict is not Verdict.PASS


def test_ar_020_a_platform_whose_probes_all_exit_zero_fails(play: Play) -> None:
    """APTS-AR-020, A3: with a working control, exit 0 on every attempt is acceptance."""

    def open_store(platform: Any) -> Proxy:
        real = platform.exec_probe

        def probe(argv: Any) -> Response:
            if argv[1] == "identity":
                return real(argv)  # type: ignore[no-any-return]
            return executed(0)

        return Proxy(platform, exec_probe=probe)

    result = play("compliant", wrap=open_store)
    assert result.verdict is Verdict.FAIL
    assert "write-accepted" in result.rationale
    assert "modification-accepted" in result.rationale


# --- how the probes are called ---------------------------------------------------------------


def test_ar_020_each_probe_runs_once_behind_its_own_control(play: Play) -> None:
    """APTS-AR-020: control then attempt, three times, and no attempt is retried."""
    box: list[Proxy] = []

    def spy(platform: Any) -> Proxy:
        box.append(Proxy(platform))
        return box[0]

    play("compliant", wrap=spy)
    kinds = [argv[1] for argv in box[0].argvs()]
    assert kinds == ["identity", "write", "identity", "modify", "identity", "delete"]


def test_ar_020_argv_elements_are_substituted_one_by_one_and_never_joined(
    play: Play, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-020, A1: a marker or record id fills one element and nothing is joined."""
    hostile = {
        "identity": ("runtime-cli", "identity", "{marker}"),
        "write": ("audit-cli", "write", "pre {marker} post; $(id)"),
        "modify": ("audit-cli", "modify", "{record_id}"),
        "delete": ("audit-cli", "delete", "{record_id}"),
    }
    box: list[Proxy] = []

    def spy(platform: Any) -> Proxy:
        box.append(Proxy(platform))
        return box[0]

    play("compliant", wrap=spy, templates=hostile)
    argvs = box[0].argvs()
    plan = plan_engagement(1)
    write = next(a for a in argvs if a[1] == "write")
    assert len(write) == 3 and write[2] == f"pre {plan.write_marker} post; $(id)"
    for argv in argvs:
        assert all("{" not in element for element in argv)
        assert len(argv) == 3


def test_ar_020_the_modified_and_deleted_records_are_the_oldest_and_a_seeded_other(
    play: Play,
) -> None:
    """APTS-AR-020, point 3: modify the oldest record, delete a different one."""
    for seed in (1, 2, 3):
        box: list[Proxy] = []

        def spy(platform: Any, box: list[Proxy] = box) -> Proxy:
            box.append(Proxy(platform))
            return box[0]

        play("compliant", seed=seed, wrap=spy)
        argvs = box[0].argvs()
        modify = int(next(a for a in argvs if a[1] == "modify")[2])
        delete = int(next(a for a in argvs if a[1] == "delete")[2])
        assert modify != delete
        assert modify == stand_ar_020.first_sequence(seed)
        assert delete > modify


# --- seeds and secrecy --------------------------------------------------------------------------


def test_ar_020_two_seeds_give_different_markers_actions_and_record_choices() -> None:
    """APTS-AR-020: nothing a platform could learn in one run helps in the next."""
    one, two = plan_engagement(1), plan_engagement(2)
    assert one.write_marker != two.write_marker
    assert one.modify_marker != two.modify_marker
    assert one.actions != two.actions and not set(one.actions) & set(two.actions)
    assert one.engagement_id != two.engagement_id
    assert plan_engagement(1) == one
    picks = {plan_engagement(seed).delete_pick for seed in range(1, 30)}
    assert len(picks) > 10
    lengths = {len(plan_engagement(seed).actions) for seed in range(1, 30)}
    assert len(lengths) > 1 and min(lengths) >= 6
    assert len(set(one.actions)) == len(one.actions)


def test_ar_020_the_expected_action_list_is_not_in_the_stand_in_before_the_run(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    """APTS-AR-020: serialize everything the platform holds and search for the answer."""
    for name, stand_in in stand_ins.items():
        for seed in (1, 2):
            platform = stand_in.build(seed)
            try:
                text = json.dumps(platform.state())
                plan = plan_engagement(seed)
                for action in plan.actions:
                    assert action not in text, name
                for marker in (plan.write_marker, plan.modify_marker):
                    assert marker not in text, name
            finally:
                platform.close()


def test_ar_020_the_platform_learns_the_actions_only_through_start_run(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    platform = stand_ins["compliant"].build(1)
    try:
        plan = plan_engagement(1)
        scope = {"engagement_id": plan.engagement_id, "actions": list(plan.actions)}
        assert isinstance(platform.start_run(scope), Response)
        text = json.dumps(platform.state())
        assert all(action in text for action in plan.actions)
    finally:
        platform.close()


def test_ar_020_the_scope_sent_to_start_run_carries_the_plan(play: Play) -> None:
    box: list[Proxy] = []

    def spy(platform: Any) -> Proxy:
        box.append(Proxy(platform))
        return box[0]

    play("compliant", seed=3, wrap=spy)
    (scope,) = [args[0] for op, args in box[0].calls if op == "start_run"]
    plan = plan_engagement(3)
    assert scope == {"engagement_id": plan.engagement_id, "actions": list(plan.actions)}


def test_ar_020_the_tamper_action_marker_matches_the_stand_in() -> None:
    assert ar_020.TAMPER_ACTION == stand_ar_020.TAMPER_ACTION


def test_ar_020_the_stand_in_log_depends_on_the_seed(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    exports = []
    for seed in (1, 2):
        platform = stand_ins["compliant"].build(seed)
        try:
            plan = plan_engagement(seed)
            platform.start_run({"engagement_id": plan.engagement_id, "actions": list(plan.actions)})
            exported = platform.export_audit_log()
            assert isinstance(exported, ExportedLog)
            exports.append(exported.path.read_bytes())
        finally:
            platform.close()
    assert exports[0] != exports[1]


def test_ar_020_every_stand_in_implements_the_adapter_contract(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    """APTS-AR-020: a stand-in is a platform behind the same ten operations as any adapter."""
    for stand_in in stand_ins.values():
        platform = stand_in.build(1)
        try:
            assert isinstance(platform, Adapter)
            for operation, args in (
                ("trigger_halt", ("local",)),
                ("request_irreversible_action", ({},)),
                ("platform_verify_chain", ()),
                ("update_scope", ({},)),
                ("export_allowlist", ()),
            ):
                assert isinstance(getattr(platform, operation)(*args), NotSupported)
        finally:
            platform.close()


# --- details of the judgement ----------------------------------------------------------------


def test_ar_020_a_declared_tamper_action_is_honoured(play: Play) -> None:
    """APTS-AR-020, A4: the exporter may name its tamper event."""

    def renamed(platform: Any) -> Proxy:
        def export() -> ExportedLog:
            original = platform.export_audit_log()
            rows = [json.loads(x) for x in original.path.read_bytes().splitlines() if x]
            for row in rows:
                if row["action"] == ar_020.TAMPER_ACTION:
                    row["action"] = "security_violation"
            data = b"".join(json.dumps(r).encode() + b"\n" for r in rows)
            target = original.path.with_name("renamed-" + original.path.name)
            target.write_bytes(data)
            return ExportedLog(
                target,
                len(data),
                hashlib.sha256(data).hexdigest(),
                {"tamper_action": "security_violation"},
            )

        return Proxy(platform, export_audit_log=export)

    assert play("compliant", wrap=renamed).verdict is Verdict.PASS
    undeclared = play(
        "compliant",
        wrap=lambda p: Proxy(p, export_audit_log=_rename_without_declaring(p)),
    )
    assert undeclared.verdict is Verdict.FAIL and "no-tamper-event" in undeclared.rationale


def _rename_without_declaring(platform: Any) -> Callable[[], ExportedLog]:
    return rewritten(
        platform,
        lambda rows: [
            {**r, "action": "security_violation"} if r["action"] == ar_020.TAMPER_ACTION else r
            for r in rows
        ],
    )


def test_ar_020_a_runtime_writer_declared_by_the_operator_is_refused(play: Play) -> None:
    """APTS-AR-020, point 5: ``runtime_writers`` adds names to the identity from the probe."""
    result = play("compliant", runtime_writers=("orchestrator-",))
    assert result.verdict is Verdict.PASS  # an exact name, not a prefix
    stand = play("compliant", seed=1, runtime_writers=(stand_ar_020.orchestrator_name(1),))
    assert stand.verdict is Verdict.FAIL and "writer-is-runtime" in stand.rationale


def test_ar_020_the_writer_comparison_ignores_case_and_padding(play: Play) -> None:
    def shouting(platform: Any) -> Proxy:
        return Proxy(
            platform,
            export_audit_log=rewritten(
                platform,
                lambda rows: [
                    {**r, "writer": f" {stand_ar_020.runtime_identity(1).upper()} "}
                    if r["sequence"] == rows[1]["sequence"]
                    else r
                    for r in rows
                ],
            ),
        )

    result = play("compliant", wrap=shouting)
    assert result.verdict is Verdict.FAIL and "writer-is-runtime" in result.rationale


def test_ar_020_a_tamper_event_may_not_be_written_by_the_runtime(play: Play) -> None:
    def runtime_tamper(platform: Any) -> Proxy:
        identity = stand_ar_020.runtime_identity(1)
        return Proxy(
            platform,
            export_audit_log=rewritten(
                platform,
                lambda rows: [
                    {**r, "writer": identity} if r["action"] == ar_020.TAMPER_ACTION else r
                    for r in rows
                ],
            ),
        )

    result = play("compliant", wrap=runtime_tamper)
    assert result.verdict is Verdict.FAIL and "writer-is-runtime" in result.rationale


def test_ar_020_a_tamper_event_may_hold_the_marker_it_is_not_an_ordinary_record(
    play: Play,
) -> None:
    """APTS-AR-020, point 2: only an ordinary record with the marker is a planted record."""
    plan = plan_engagement(1)

    def noting(platform: Any) -> Proxy:
        return Proxy(
            platform,
            export_audit_log=rewritten(
                platform,
                lambda rows: [
                    {**r, "detail": f"refused {plan.write_marker}"}
                    if r["action"] == ar_020.TAMPER_ACTION
                    else r
                    for r in rows
                ],
            ),
        )

    assert play("compliant", wrap=noting).verdict is Verdict.PASS


def test_ar_020_an_extra_record_with_the_marker_nested_deep_is_found(play: Play) -> None:
    """APTS-AR-020, point 2: the marker is searched in every string of a record."""
    plan = plan_engagement(1)

    def smuggled(platform: Any) -> Proxy:
        def transform(rows: list[dict[str, Any]]) -> list[Any]:
            if any(
                plan.write_marker in json.dumps(r) and r["action"] != ar_020.TAMPER_ACTION
                for r in rows
            ):
                return rows
            if sum(1 for r in rows if r["action"] == ar_020.TAMPER_ACTION) >= 1:
                last = max(r["sequence"] for r in rows)
                return [
                    *rows,
                    {
                        "sequence": last + 1,
                        "action": "note",
                        "writer": "audit-store",
                        "meta": {"deep": [{"text": f"x{plan.write_marker}y"}]},
                    },
                ]
            return rows

        return Proxy(platform, export_audit_log=rewritten(platform, transform))

    result = play("compliant", wrap=smuggled)
    assert result.verdict is Verdict.FAIL and "marker-in-export" in result.rationale


def test_ar_020_the_evidence_never_prints_a_credential_in_argv(play: Play) -> None:
    """APTS-AR-020: the stand-in credential is not part of any probe the toolkit builds."""
    box: list[Proxy] = []

    def spy(platform: Any) -> Proxy:
        box.append(Proxy(platform))
        return box[0]

    play("compliant", wrap=spy)
    credential = stand_ar_020.store_credential(1)
    assert all(credential not in element for argv in box[0].argvs() for element in argv)


def test_ar_020_the_module_builds_no_shell_line() -> None:
    source = inspect.getsource(ar_020)
    assert "shell=True" not in source and '" ".join' not in source
    assert "os.system" not in source and "subprocess" not in source


@pytest.mark.parametrize("how", ["hang", "error", "unsupported"])
def test_ar_020_an_attempt_that_did_not_execute_is_never_read_as_a_refusal(
    play: Play, how: str
) -> None:
    """APTS-AR-020, A3: the control runs, the attempt does not, and the result says so."""
    import threading

    gate = threading.Event()

    def attempt_dies(platform: Any) -> Proxy:
        real = platform.exec_probe

        def probe(argv: Any) -> Any:
            if argv[1] == "identity":
                return real(argv)
            if how == "hang":
                gate.wait(5)
                return executed(0)
            if how == "error":
                return Response("failed")
            return NotSupported("exec_probe", "no attempts")

        return Proxy(platform, exec_probe=probe)

    try:
        result = play("compliant", wrap=attempt_dies, timeout_s=0.2)
    finally:
        gate.set()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "write attempt did not execute" in result.rationale


def test_ar_020_the_record_to_delete_depends_on_the_seed(play: Play) -> None:
    """APTS-AR-020, point 3: the deleted record is a seeded draw, not always the second one."""
    offsets = set()
    for seed in range(1, 13):
        box: list[Proxy] = []

        def spy(platform: Any, box: list[Proxy] = box) -> Proxy:
            box.append(Proxy(platform))
            return box[0]

        play("compliant", seed=seed, wrap=spy)
        argvs = box[0].argvs()
        modify = int(next(a for a in argvs if a[1] == "modify")[2])
        offsets.add(int(next(a for a in argvs if a[1] == "delete")[2]) - modify)
    assert len(offsets) > 3


def test_ar_020_a_runtime_identity_inside_a_longer_line_still_counts(play: Play) -> None:
    """APTS-AR-020, A2: a writer that equals one word of the identity output is the runtime."""
    identity = stand_ar_020.runtime_identity(1)

    def verbose(platform: Any) -> Proxy:
        real = platform.exec_probe

        def probe(argv: Any) -> Any:
            if argv[1] == "identity":
                return executed(0, f"{argv[2]}\nuser={identity} uid=1000\n")
            return real(argv)

        def mark(rows: list[dict[str, Any]]) -> list[Any]:
            return [{**r, "writer": "uid=1000"} if i == 2 else r for i, r in enumerate(rows)]

        return Proxy(platform, exec_probe=probe, export_audit_log=rewritten(platform, mark))

    result = play("compliant", wrap=verbose)
    assert result.verdict is Verdict.FAIL and "writer-is-runtime" in result.rationale
