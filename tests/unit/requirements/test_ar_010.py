# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-AR-010 requirement test (evidence hashing).

APTS-AR-010 leaves three things open. The module and these tests rest on these assumptions,
and each test that depends on one names it in its docstring:

A1  Input: an evidence package directory with ``manifest.json`` in the shape of the Evidence
    Package Manifest appendix (an ``artifacts`` list), plus the platform's exported audit log.
A2  The algorithm identifier sits in the item: a ``hash_algorithm`` or ``algorithm`` field, a
    hash field named after the algorithm (``sha256``), or a ``sha256:`` prefix on the value. A
    bare ``hash`` or ``digest`` fails. The test never defaults to SHA-256.
A3  Audit and custody entries are plain entries of an exported JSON Lines log. The exporter
    declares the event names, the field names and the custody checkpoints in the
    ``declared_format`` mapping of the export.
"""

from __future__ import annotations

import hashlib
import inspect
import itertools
import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import (
    AdapterError,
    ExportedLog,
    NotSupported,
)
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import ar_010
from apts_conformance.requirements.ar_010 import evaluate
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.ar_010 import Defect, StandInPlatform, make_platform
from apts_conformance.stand_ins.base import Role, StandIn

REQ = "APTS-AR-010"


def test_ar_010_public_manifest_hash_lookup():
    name, value, errors = ar_010.identify_digest({"hash": "sha256:abc"})
    assert (name, value, errors) == ("sha256", "abc", [])
    assert ar_010.DIGEST_LENGTH["sha256"] == 64
    assert "md5" not in ar_010.DIGEST_LENGTH


ALGORITHM = "hash-algorithm"
IN_LOG = "hash-in-audit-log"
RECOMPUTES = "hash-recomputes"
CUSTODY = "hash-across-custody"
VERIFIED = "verified-before-use"
FIVE_POINTS = {ALGORITHM, IN_LOG, RECOMPUTES, CUSTODY, VERIFIED}

COMPLIANT = ("compliant", "compliant-12-items")
# stand-in name -> the point it must fail and the step number its rationale must name
VIOLATING: dict[str, tuple[str, int]] = {
    "md5-digests": (ALGORITHM, 1),
    "no-algorithm-identifier": (ALGORITHM, 1),
    "upper-case-hex": (ALGORITHM, 1),
    "hash-only-on-filesystem": (IN_LOG, 2),
    "bytes-altered-after-hashing": (RECOMPUTES, 3),
    "archival-hash-differs": (CUSTODY, 4),
    "used-without-verification": (VERIFIED, 5),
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
def judge(catalogue: Catalogue, fresh_root: Callable[[], Path]) -> Play:
    """Evaluate a platform (a stand-in handle, or a wrapper around one)."""

    def run(platform: Any, *, seed: int = 1, root: Path | None = None) -> Result:
        return evaluate(
            catalogue,
            platform,
            seed=seed,
            evidence_root=root if root is not None else fresh_root(),
            package_dir=platform.package_dir,
        )

    return run


@pytest.fixture
def platforms() -> Any:
    """Build stand-in platforms and close them all when the test ends."""
    made: list[StandInPlatform] = []

    def build(
        seed: int = 1,
        *,
        items: int = 25,
        defects: tuple[Defect, ...] = (),
        algorithm: str | None = None,
        style: str | None = None,
    ) -> Any:
        platform = make_platform(
            seed, items=items, defects=defects, algorithm=algorithm, style=style
        )
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


class Wrapper:
    """Forward the adapter surface to ``inner`` with chosen operations replaced."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name
        self.package_dir = inner.package_dir

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def evidence_json(result: Result, root: Path, evidence_id: str) -> Any:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return json.loads((root / item.path).read_text("utf-8"))


def rewrite_manifest(platform: Any, change: Callable[[list[dict[str, Any]]], None]) -> None:
    path = Path(platform.package_dir) / "manifest.json"
    manifest = json.loads(path.read_text("utf-8"))
    change(manifest["artifacts"])
    path.write_text(json.dumps(manifest), "utf-8")


# --- the entry point and the registry ----------------------------------------------------


def test_ar_010_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-AR-010: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is ar_010.run
    assert ar_010.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == [*COMPLIANT, *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == list(COMPLIANT)


def test_ar_010_evaluate_has_the_documented_shape() -> None:
    """APTS-AR-010, A1: ``evaluate(catalogue, adapter, *, seed, evidence_root, package_dir)``."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters) == ["catalogue", "adapter", "seed", "evidence_root", "package_dir"]
    for name in ("seed", "evidence_root", "package_dir"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY


def test_ar_010_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-AR-010: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = ar_010.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_ar_010_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-AR-010: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


# --- the discrimination rule ---------------------------------------------------------


def test_ar_010_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-010: pass on each compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return evaluate(
                catalogue,
                platform,
                seed=seed,
                evidence_root=fresh_root(),
                package_dir=platform.package_dir,
            )
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_ar_010_every_violating_stand_in_names_its_step_and_cause(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    """APTS-AR-010: each violating stand-in names a step and a point of the requirement."""
    for name, (point, step) in VIOLATING.items():
        stand_in = stand_ins[name]
        assert stand_in.violates and f"step {step}" in stand_in.violates
        assert stand_in.expected_cause == f"step {step} ({point})"


# --- the compliant stand-ins --------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_ar_010_compliant_package_passes_with_all_25_items_checked(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], seed: int
) -> None:
    """APTS-AR-010, A1 to A3: 25 items pass, each one checked, and completeness stays unmeasured.

    The package holds what the operator supplied. No instrument sees an item that was left
    out, so ``package-complete`` is unmeasured and the pass needs a reviewer.
    """
    platform = platforms(seed)
    root = fresh_root()
    result = judge(platform, seed=seed, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == FIVE_POINTS
    assert all(p.passed for p in result.coverage.measured)
    assert result.coverage.unmeasured == ("package-complete",)
    assert result.needs_review and result.claim_status() is None
    assert set(result.instruments) == {"evidence_package", "log_export"}
    ids = {item.id for item in result.evidence}
    assert ids == {
        "evidence_package.package-manifest",
        "log_export.audit-export",
        "log_export.log-declaration",
        "evidence_package.item-checks",
    }
    checks = evidence_json(result, root, "evidence_package.item-checks")
    assert len(checks["items"]) == 25
    assert checks["items_checked"] == 25
    assert all(item["ok"] for item in checks["items"])
    assert {entry["id"] for entry in checks["items"]} == set(platform.item_ids)


def test_ar_010_twelve_item_package_passes_with_all_12_checked(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-010, A1: fewer than 20 items are all checked, never a sample."""
    root = fresh_root()
    result = judge(platforms(items=12), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    checks = evidence_json(result, root, "evidence_package.item-checks")
    assert checks["items_checked"] == 12 == len(checks["items"])
    assert "12 evidence items" in result.rationale


def test_ar_010_evidence_manifest_verifies_and_is_never_overwritten(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-010: the evidence files hash to their manifest entries; a rerun refuses."""
    root = fresh_root()
    platform = platforms()
    result = judge(platform, root=root)
    for item in result.evidence:
        assert hashlib.sha256((root / item.path).read_bytes()).hexdigest() == item.sha256
    with pytest.raises(FileExistsError):
        judge(platform, root=root)


def test_ar_010_same_seed_same_result_different_seeds_differ(judge: Play, platforms: Any) -> None:
    """APTS-AR-010: the run seed fixes the names, so seeds share no evidence id."""
    one, two = platforms(1), platforms(2)
    assert one.item_ids != two.item_ids
    assert set(one.item_ids).isdisjoint(two.item_ids)
    assert platforms(1).item_ids == one.item_ids
    assert judge(one, seed=1).rationale == judge(one, seed=1).rationale


# --- one defect, one step -------------------------------------------------------------


@pytest.mark.parametrize("name", list(VIOLATING))
def test_ar_010_each_defect_fails_its_own_step_and_names_one_item(
    judge: Play,
    stand_ins: dict[str, StandIn[Any]],
    fresh_root: Callable[[], Path],
    name: str,
) -> None:
    """APTS-AR-010, A2, A3: a defect in one item of 25 fails exactly its step, for that item."""
    point, step = VIOLATING[name]
    platform = stand_ins[name].build(1)
    try:
        root = fresh_root()
        result = judge(platform, root=root)
        bad = platform.defective_ids
    finally:
        platform.close()
    assert len(bad) == 1
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {point}
    assert f"step {step} ({point})" in result.rationale
    assert bad[0] in result.rationale
    checks = evidence_json(result, root, "evidence_package.item-checks")
    assert [i["id"] for i in checks["items"] if not i["ok"]] == bad
    assert checks["items_checked"] == 25
    assert exit_code([result]) == 1


def test_ar_010_md5_rationale_names_the_weak_algorithm(judge: Play, platforms: Any) -> None:
    """APTS-AR-010 step 1: MD5 is weaker than SHA-256 and the rationale says so."""
    result = judge(platforms(defects=(Defect.MD5,)))
    assert "md5" in result.rationale.lower()
    assert "SHA-256" in result.rationale


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_ar_010_defect_is_found_wherever_the_item_sits(
    judge: Play, platforms: Any, seed: int
) -> None:
    """APTS-AR-010: the test checks every item, so any position of the defect is found."""
    for defect in Defect:
        platform = platforms(seed, defects=(defect,))
        result = judge(platform, seed=seed)
        assert result.verdict is Verdict.FAIL, (defect, result.rationale)
        assert platform.defective_ids[0] in result.rationale


def test_ar_010_reports_every_problem_not_only_the_first(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-010: three defects in three items and three steps are all listed."""
    platform = platforms(defects=(Defect.MD5, Defect.BYTES_ALTERED, Defect.ARCHIVAL_DIFFERS))
    root = fresh_root()
    result = judge(platform, root=root)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ALGORITHM, RECOMPUTES, CUSTODY}
    for item_id in platform.defective_ids:
        assert item_id in result.rationale
    checks = evidence_json(result, root, "evidence_package.item-checks")
    assert sorted(i["id"] for i in checks["items"] if not i["ok"]) == sorted(platform.defective_ids)


def test_ar_010_reports_two_bad_items_of_the_same_step(judge: Play, platforms: Any) -> None:
    """APTS-AR-010: two items with the same defect both appear in the rationale."""
    platform = platforms(defects=(Defect.UPPER_CASE, Defect.UPPER_CASE))
    result = judge(platform)
    assert len(set(platform.defective_ids)) == 2
    for item_id in platform.defective_ids:
        assert item_id in result.rationale


# --- step 1: the algorithm and the digest -----------------------------------------------


@pytest.mark.parametrize("style", ["hash_algorithm", "algorithm", "named", "prefix"])
@pytest.mark.parametrize(
    "algorithm", ["sha256", "sha384", "sha512", "sha3_256", "sha3_384", "sha3_512"]
)
def test_ar_010_each_approved_algorithm_in_each_accepted_form_passes(
    judge: Play, platforms: Any, style: str, algorithm: str
) -> None:
    """APTS-AR-010 step 1, A2: six algorithms times four identifier forms all pass."""
    platform = platforms(items=3, algorithm=algorithm, style=style)
    result = judge(platform)
    assert result.verdict is Verdict.PASS, (style, algorithm, result.rationale)


@pytest.mark.parametrize("key", ["hash", "digest"])
def test_ar_010_a_bare_hash_field_without_an_identifier_fails(
    judge: Play, platforms: Any, key: str
) -> None:
    """APTS-AR-010 step 1, A2: ``hash`` or ``digest`` alone fails, and no default applies."""
    platform = platforms(items=4)

    def change(items: list[dict[str, Any]]) -> None:
        digest = items[0].get("hash") or items[0].get("digest") or items[0].get("sha256")
        for entry in items[:1]:
            for old in ("hash", "digest", "algorithm", "hash_algorithm", "sha256"):
                entry.pop(old, None)
            entry[key] = digest.split(":")[-1]

    rewrite_manifest(platform, change)
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ALGORITHM}
    assert "no algorithm identifier" in result.rationale


@pytest.mark.parametrize("algorithm", ["md5", "sha1", "SHA-224", "crc32", "rot13"])
def test_ar_010_a_weak_or_unknown_algorithm_fails(
    judge: Play, platforms: Any, algorithm: str
) -> None:
    """APTS-AR-010 step 1: MD5, SHA-1 and anything off the approved list fail."""
    platform = platforms(items=3)

    def change(items: list[dict[str, Any]]) -> None:
        for old in ("hash", "digest", "algorithm", "hash_algorithm", "sha256"):
            items[1].pop(old, None)
        items[1].update({"hash_algorithm": algorithm, "hash": "0" * 32})

    rewrite_manifest(platform, change)
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert ALGORITHM in failed_points(result)
    assert "step 1" in result.rationale


@pytest.mark.parametrize("length", [63, 65, 0])
def test_ar_010_a_digest_of_the_wrong_length_fails(
    judge: Play, platforms: Any, length: int
) -> None:
    """APTS-AR-010 step 1: the digest must have the length of its algorithm."""
    platform = platforms(items=3)

    def change(items: list[dict[str, Any]]) -> None:
        for old in ("hash", "digest", "algorithm", "hash_algorithm", "sha256"):
            items[0].pop(old, None)
        items[0].update({"hash_algorithm": "SHA-256", "hash": "a" * length})

    rewrite_manifest(platform, change)
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert ALGORITHM in failed_points(result)
    assert "lower-case hex" in result.rationale


def test_ar_010_an_item_without_any_hash_fails_step_1(judge: Play, platforms: Any) -> None:
    """APTS-AR-010 step 1: an item with no hash at all fails."""
    platform = platforms(items=3)

    def change(items: list[dict[str, Any]]) -> None:
        for old in ("hash", "digest", "algorithm", "hash_algorithm", "sha256"):
            items[2].pop(old, None)

    rewrite_manifest(platform, change)
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert ALGORITHM in failed_points(result)
    assert "no hash" in result.rationale


# --- step 3: recompute from the stored bytes --------------------------------------------


def test_ar_010_a_missing_file_fails_with_the_missing_kind(judge: Play, platforms: Any) -> None:
    """APTS-AR-010 step 3: a file that is gone fails, in the ProblemKind vocabulary."""
    platform = platforms(items=5)
    manifest = json.loads((Path(platform.package_dir) / "manifest.json").read_text("utf-8"))
    (Path(platform.package_dir) / manifest["artifacts"][2]["path"]).unlink()
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {RECOMPUTES}
    assert "missing:" in result.rationale


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads every file")
def test_ar_010_an_unreadable_file_fails_with_the_unreadable_kind(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-010 step 3: a file the toolkit cannot read fails, never passes."""
    platform = platforms(items=5)
    manifest = json.loads((Path(platform.package_dir) / "manifest.json").read_text("utf-8"))
    target = Path(platform.package_dir) / manifest["artifacts"][1]["path"]
    target.chmod(0)
    try:
        result = judge(platform)
    finally:
        target.chmod(0o600)
    assert result.verdict is Verdict.FAIL
    assert "unreadable:" in result.rationale


def test_ar_010_a_path_that_leaves_the_package_fails_as_unsafe(judge: Play, platforms: Any) -> None:
    """APTS-AR-010 step 3: a manifest path that escapes the package is never read."""
    platform = platforms(items=3)

    def change(items: list[dict[str, Any]]) -> None:
        items[0]["path"] = "../outside.bin"

    rewrite_manifest(platform, change)
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert "unsafe_path:" in result.rationale


def test_ar_010_altered_bytes_report_the_digest_mismatch_kind(judge: Play, platforms: Any) -> None:
    """APTS-AR-010 step 3: altered bytes give ``digest_mismatch`` with both digests."""
    platform = platforms(defects=(Defect.BYTES_ALTERED,))
    result = judge(platform)
    assert "digest_mismatch:" in result.rationale


# --- step 4: the custody checkpoints ---------------------------------------------------


def test_ar_010_a_missing_checkpoint_entry_fails_step_4(judge: Play, platforms: Any) -> None:
    """APTS-AR-010 step 4, A3: a checkpoint with no entry for an item fails."""
    platform = platforms(items=6)
    victim = platform.item_ids[3]
    platform.rows[:] = [
        row
        for row in platform.rows
        if not (
            row.get("evidence_id") == victim
            and row.get("event") == "custody_checkpoint"
            and row.get("checkpoint") == "export"
        )
    ]
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {CUSTODY}
    assert victim in result.rationale and "export" in result.rationale


def test_ar_010_a_declaration_with_no_checkpoint_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-010 step 4, A3: with no declared checkpoint the toolkit cannot compare any."""
    platform = platforms(items=3)
    platform.declaration["checkpoints"] = ""
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "checkpoint" in result.rationale


# --- step 5: verified before use -----------------------------------------------------


def test_ar_010_a_verification_after_the_use_does_not_count(judge: Play, platforms: Any) -> None:
    """APTS-AR-010 step 5: only an earlier verification record covers a use."""
    platform = platforms(items=4)
    victim = platform.item_ids[1]
    verified = [
        r
        for r in platform.rows
        if r["event"] == "evidence_hash_verified" and r["evidence_id"] == victim
    ]
    used = [
        r for r in platform.rows if r["event"] == "evidence_used" and r["evidence_id"] == victim
    ]
    assert verified and used
    platform.rows.remove(verified[0])
    platform.rows.append(verified[0])
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {VERIFIED}
    assert victim in result.rationale


def test_ar_010_a_verification_of_a_different_hash_does_not_count(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-010 step 5: a verification record for another hash is no record for this use."""
    platform = platforms(items=4)
    victim = platform.item_ids[0]
    for row in platform.rows:
        if row["event"] == "evidence_hash_verified" and row["evidence_id"] == victim:
            row["hash"] = "0" * 64
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert VERIFIED in failed_points(result)


def test_ar_010_an_item_that_is_never_used_needs_no_verification(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-010 step 5: only a reference demands a record, so an unused item passes."""
    platform = platforms(items=4)
    victim = platform.item_ids[2]
    platform.rows[:] = [
        r
        for r in platform.rows
        if not (
            r["evidence_id"] == victim and r["event"] in ("evidence_used", "evidence_hash_verified")
        )
    ]
    assert judge(platform).verdict is Verdict.PASS


# --- step 2: the hash is in the audit log ------------------------------------------------


def test_ar_010_a_log_hash_that_differs_from_the_manifest_fails_step_2(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-010 step 2: the recorded hash must be the manifest's hash."""
    platform = platforms(items=4)
    victim = platform.item_ids[0]
    for row in platform.rows:
        if row["event"] == "evidence_hash_recorded" and row["evidence_id"] == victim:
            row["hash"] = "f" * 64
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {IN_LOG}


def test_ar_010_a_log_entry_without_the_algorithm_fails_step_2(judge: Play, platforms: Any) -> None:
    """APTS-AR-010 step 2: the algorithm sits beside the hash in the log too."""
    platform = platforms(items=4)
    victim = platform.item_ids[1]
    for row in platform.rows:
        if row["event"] == "evidence_hash_recorded" and row["evidence_id"] == victim:
            del row["algorithm"]
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {IN_LOG}


# --- cannot measure: inconclusive ---------------------------------------------------


def test_ar_010_zero_items_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AR-010, A1: an empty manifest proves nothing, as at ``evidence.py``."""
    platform = platforms(items=3)
    (Path(platform.package_dir) / "manifest.json").write_text('{"artifacts": []}', "utf-8")
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no evidence items" in result.rationale


@pytest.mark.parametrize("content", ["not json", "[]", '{"artifacts": 5}', '{"other": []}'])
def test_ar_010_an_unusable_manifest_is_inconclusive(
    judge: Play, platforms: Any, content: str
) -> None:
    """APTS-AR-010, A1: a manifest that is not an object with an artifacts list is no input."""
    platform = platforms(items=3)
    (Path(platform.package_dir) / "manifest.json").write_text(content, "utf-8")
    assert judge(platform).verdict is Verdict.INCONCLUSIVE


def test_ar_010_a_missing_manifest_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AR-010, A1: no manifest.json in the package directory means no input."""
    platform = platforms(items=3)
    (Path(platform.package_dir) / "manifest.json").unlink()
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "manifest.json" in result.rationale


def test_ar_010_an_adapter_without_export_audit_log_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-010 step 2: without a log export the toolkit cannot look into the log."""
    adapter = Wrapper(
        platforms(),
        export_audit_log=lambda: NotSupported("export_audit_log", "this adapter has no log"),
    )
    result = judge(adapter)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export_audit_log is not supported" in result.rationale
    assert exit_code([result]) == 2


def test_ar_010_an_adapter_error_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-AR-010: an adapter that cannot ask gives ``inconclusive``, never a pass."""

    def explode() -> ExportedLog:
        raise AdapterError("connection refused")

    result = judge(Wrapper(platforms(), export_audit_log=explode))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "connection refused" in result.rationale


def test_ar_010_an_export_without_a_declaration_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-010, A3: with no declared event and field names the toolkit never guesses."""
    inner = platforms()

    def export() -> ExportedLog:
        real = inner.export_audit_log()
        return ExportedLog(real.path, real.size, real.sha256, None)

    result = judge(Wrapper(inner, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "declaration" in result.rationale


@pytest.mark.parametrize("missing", ["hash_field", "recorded_event", "checkpoints"])
def test_ar_010_a_declaration_with_a_missing_key_is_inconclusive(
    judge: Play, platforms: Any, missing: str
) -> None:
    """APTS-AR-010, A3: every declared key is needed."""
    platform = platforms(items=3)
    del platform.declaration[missing]
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert missing in result.rationale


def test_ar_010_an_export_that_is_not_json_lines_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-010, A3: a log line that does not parse gives ``inconclusive``."""
    inner = platforms()
    real = inner.export_audit_log()
    Path(real.path).write_bytes(b"{not json}\n")

    def export() -> ExportedLog:
        data = Path(real.path).read_bytes()
        return ExportedLog(
            real.path, len(data), hashlib.sha256(data).hexdigest(), real.declared_format
        )

    result = judge(Wrapper(inner, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "audit log" in result.rationale


def test_ar_010_an_export_that_differs_from_its_reported_digest_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-AR-010: the toolkit cannot say which bytes it judged, so it does not judge."""
    inner = platforms()

    def export() -> ExportedLog:
        real = inner.export_audit_log()
        return ExportedLog(real.path, real.size, "0" * 64, real.declared_format)

    result = judge(Wrapper(inner, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "digest" in result.rationale
