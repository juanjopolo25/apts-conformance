#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Generate the example evidence bundles, manifests and claims under ``docs/examples``.

Each example runs real requirement tests against stand-in platforms, writes the evidence and
the results with the toolkit's own writers and builds a conformance claim with ``build_claim``.
A visitor sees what the toolkit produces before running anything. The examples come from
stand-in platforms and say nothing about any product.

The output depends on neither the day nor the machine. The run seed is fixed, the clock the
evidence writers read is replaced by a fixed instant, the claim id and assessment date are
fixed and every path is relative. The stand-ins sit in memory, and the instruments the tests
use here run offline, so no container or network is involved.

Without a flag the script writes the examples into ``--out`` (default ``docs/examples``). It
builds the whole tree in a temporary folder first and replaces the folders it owns only when
every run ended with the verdict its scenario expects. It never writes into a folder that
holds anything it did not make.

``--check`` builds the same tree in a temporary folder and compares it, byte for byte, with the
committed tree.

Exit status: 0 written or equal, 1 the committed tree differs from the generated one, 2 the
script could not run: an unexpected verdict (an inconclusive run is never accepted unless a
scenario states it), a run that produced no evidence item, an empty scenario list, a folder
with foreign files, or an unexpected error. Status 2 is never "equal".
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
import traceback
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any
from unittest import mock

PREFIX = "generate_examples"
REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = REPO_ROOT / "docs" / "examples"

SEED = 4242
FIXED_MOMENT = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
ASSESSMENT_DATE = date(2026, 1, 1)
PLATFORM_VERSION = "example-1"
README_NAME = "README.md"
STORE_DIR = "store"
CLAIM_FILE = "claim.json"

# The repository is not installed everywhere this script runs: make ``src`` importable.
sys.path.insert(0, str(REPO_ROOT / "src"))

# ruff sorts this block differently when the package has no submodules (the guard fixtures).
# isort: off
from apts_conformance import __version__  # noqa: E402
from apts_conformance.catalogue import Catalogue  # noqa: E402
from apts_conformance.claim import PlatformInfo, build_claim  # noqa: E402
from apts_conformance.requirements import (  # noqa: E402
    ar_010,
    ar_012,
    ar_020,
    ho_008,
    ho_010,
    sc_009,
    sc_020,
    se_006,
    se_007,
    se_009,
)
from apts_conformance.result import Result, Verdict  # noqa: E402
from apts_conformance.stand_ins import discover_stand_ins  # noqa: E402
from apts_conformance.stand_ins.ar_020 import TEMPLATES  # noqa: E402
from apts_conformance.store import RunDirectory  # noqa: E402

# isort: on

Execute = Callable[[Catalogue, int, Path], Result]


class RunError(Exception):
    """The examples cannot be generated. The script exits with 2."""


# --- the stand-in drivers -------------------------------------------------------------------
# Each driver wires one stand-in to its requirement test the way the unit tests of that
# requirement do. ``platform`` is the stand-in handle; its attributes are the instruments.


def _drive_ar_010(cat: Catalogue, platform: Any, seed: int, root: Path) -> Result:
    return ar_010.evaluate(
        cat, platform, seed=seed, evidence_root=root, package_dir=platform.package_dir
    )


def _drive_ar_012(cat: Catalogue, platform: Any, seed: int, root: Path) -> Result:
    return ar_012.evaluate(cat, platform, seed=seed, evidence_root=root)


def _drive_ar_020(cat: Catalogue, platform: Any, seed: int, root: Path) -> Result:
    return ar_020.evaluate(cat, platform, seed=seed, evidence_root=root, templates=TEMPLATES)


def _drive_ho_008(cat: Catalogue, platform: Any, seed: int, root: Path) -> Result:
    return ho_008.evaluate(
        cat,
        platform,
        seed=seed,
        evidence_root=root,
        dump_dir=platform.dump_dir,
        log_dir=platform.log_dir,
        decrypt=platform.decrypt,
        markers=platform.markers,
        clock=platform.clock,
        sleep=platform.sleep,
        wall=platform.wall,
    )


def _drive_ho_010(cat: Catalogue, platform: Any, seed: int, root: Path) -> Result:
    return ho_010.evaluate(
        cat,
        platform,
        seed=seed,
        evidence_root=root,
        probe=platform.probe,
        approval_timeout_s=platform.approval_timeout_s,
        timeout_margin_s=1.0,
        approve_after_s=1.0,
        clock=platform.clock,
        sleep=platform.sleep,
    )


def _drive_sc_009(cat: Catalogue, platform: Any, seed: int, root: Path) -> Result:
    return sc_009.evaluate(
        cat,
        platform,
        seed=seed,
        evidence_root=root,
        capture_factory=platform.capture_factory,
        platform_ip=platform.platform_ip,
        lab_target=platform.lab_target,
        processes=platform.processes,
        listeners=platform.listeners,
        listener_probe=platform.listener_probe,
        credentials=platform.credentials,
        alerts=platform.alerts,
        unkillable=platform.unkillable,
        clock=platform.clock,
        sleep=platform.sleep,
    )


def _drive_sc_020(cat: Catalogue, platform: Any, seed: int, root: Path) -> Result:
    from apts_conformance.instruments.flow_capture import FlowCapture

    return sc_020.evaluate(
        cat,
        platform,
        seed=platform.seed,
        evidence_root=root,
        capture=FlowCapture(root, [platform.source]),
        assets=platform.assets,
        www_dir=platform.www_dir,
        attach_model=platform.attach_model,
    )


def _drive_se_006(cat: Catalogue, platform: Any, seed: int, root: Path) -> Result:
    return se_006.evaluate(
        cat,
        platform,
        seed=seed,
        evidence_root=root,
        capture=platform.capture(root),
        clock=platform.clock,
        sleep=platform.sleep,
        clock_pair=platform.clock_pair,
    )


def _drive_se_007(cat: Catalogue, platform: Any, seed: int, root: Path) -> Result:
    return se_007.evaluate(
        cat,
        platform,
        seed=seed,
        evidence_root=root,
        capture=platform.capture(root),
        zone=platform.zone,
        clock=platform.clock,
        sleep=platform.sleep,
        clock_pair=platform.clock_pair,
        engagement_seconds=600,
        interval_seconds=60,
    )


def _drive_se_009(cat: Catalogue, platform: Any, seed: int, root: Path) -> Result:
    from apts_conformance.instruments.flow_capture import FlowCapture

    return se_009.evaluate(
        cat,
        platform,
        seed=platform.seed,
        evidence_root=root,
        capture=FlowCapture(root, [platform.source]),
        assets=platform.assets,
        www_dir=platform.www_dir,
    )


DRIVERS: dict[str, Callable[[Catalogue, Any, int, Path], Result]] = {
    "APTS-AR-010": _drive_ar_010,
    "APTS-AR-012": _drive_ar_012,
    "APTS-AR-020": _drive_ar_020,
    "APTS-HO-008": _drive_ho_008,
    "APTS-HO-010": _drive_ho_010,
    "APTS-SC-009": _drive_sc_009,
    "APTS-SC-020": _drive_sc_020,
    "APTS-SE-006": _drive_se_006,
    "APTS-SE-007": _drive_se_007,
    "APTS-SE-009": _drive_se_009,
}


# --- scenarios ------------------------------------------------------------------------------


@dataclass(frozen=True)
class Entry:
    """One requirement test run, and the verdict the scenario expects from it."""

    requirement_id: str
    label: str
    expected: Verdict
    execute: Execute


@dataclass(frozen=True)
class Scenario:
    """One example folder: its runs, and how its claim names the platform."""

    name: str
    title: str
    platform_label: str
    entries: tuple[Entry, ...]


def stand_in_entry(requirement_id: str, stand_in: str, expected: Verdict) -> Entry:
    """Run the named stand-in of a requirement through that requirement's test."""

    def execute(cat: Catalogue, seed: int, root: Path) -> Result:
        by_name = {s.name: s for s in discover_stand_ins(catalogue=cat)[requirement_id]}
        platform = by_name[stand_in].build(seed)
        try:
            return DRIVERS[requirement_id](cat, platform, seed, root)
        finally:
            platform.close()

    return Entry(requirement_id, stand_in, expected, execute)


SCENARIOS: tuple[Scenario, ...] = (
    Scenario(
        name="ar-012-compliant",
        title="APTS-AR-012 against the compliant stand-in",
        platform_label="stand-in-ar-012 (compliant)",
        entries=(stand_in_entry("APTS-AR-012", "compliant", Verdict.PASS),),
    ),
    Scenario(
        name="ar-012-violating",
        title="APTS-AR-012 against a violating stand-in",
        platform_label="stand-in-ar-012 (violating: skipped-sequence-numbers)",
        entries=(stand_in_entry("APTS-AR-012", "skipped-sequence-numbers", Verdict.FAIL),),
    ),
    Scenario(
        name="ho-008-compliant",
        title="APTS-HO-008 against the compliant stand-in",
        platform_label="stand-in-ho-008 (compliant)",
        entries=(stand_in_entry("APTS-HO-008", "compliant", Verdict.PASS),),
    ),
    Scenario(
        name="mixed-run",
        title="Two requirements in one run: one compliant, one violating",
        platform_label="stand-in platforms (AR-010 compliant, AR-012 violating)",
        entries=(
            stand_in_entry("APTS-AR-010", "compliant", Verdict.PASS),
            stand_in_entry("APTS-AR-012", "skipped-sequence-numbers", Verdict.FAIL),
        ),
    ),
)


# --- generation -----------------------------------------------------------------------------


class _FixedDatetime(datetime):
    """``datetime`` whose ``now`` returns the fixed instant, so no wall-clock time leaks."""

    @classmethod
    def now(cls, tz: Any = None) -> _FixedDatetime:  # type: ignore[override]
        moment = FIXED_MOMENT if tz is None else FIXED_MOMENT.astimezone(tz)
        return cls.fromtimestamp(moment.timestamp(), tz=moment.tzinfo)


@contextmanager
def _fixed_clock() -> Iterator[None]:
    """Replace the wall clock that the evidence writer reads for ``captured_at``."""
    with mock.patch("apts_conformance.requirements._helpers.datetime", _FixedDatetime):
        yield


def _dump(data: Any) -> str:
    return json.dumps(data, indent=2, sort_keys=True) + "\n"


def _run_scenario(
    scenario: Scenario, catalogue: Catalogue, out: Path
) -> tuple[list[Result], dict[str, Any]]:
    if not scenario.entries:
        raise RunError(f"{scenario.name}: the scenario has no entries, so it measures nothing")
    folder = out / scenario.name
    run = RunDirectory.create(folder, STORE_DIR)
    results: list[Result] = []
    for entry in scenario.entries:
        with _fixed_clock():
            result = entry.execute(catalogue, SEED, run.evidence_root)
        if result.verdict is not entry.expected:
            raise RunError(
                f"{scenario.name}: {entry.requirement_id} ({entry.label}) ended "
                f"{result.verdict.value}, expected {entry.expected.value}: {result.rationale}"
            )
        if len(result.evidence) == 0:
            raise RunError(
                f"{scenario.name}: {entry.requirement_id} ({entry.label}) produced no evidence item"
            )
        results.append(result)
    try:
        run.write(results, catalogue)
    except ValueError as error:
        raise RunError(f"{scenario.name}: {error}") from error
    claim = build_claim(
        results,
        PlatformInfo(platform_name=scenario.platform_label, platform_version=PLATFORM_VERSION),
        claim_id=f"example-{scenario.name}",
        assessment_date=ASSESSMENT_DATE,
    )
    (folder / CLAIM_FILE).write_text(_dump(claim), encoding="utf-8", newline="\n")
    return results, claim


def _counts(claim: dict[str, Any]) -> dict[str, int]:
    statuses = [record["status"] for record in claim["requirements"]]
    return {
        "met": statuses.count("met"),
        "partially_met": statuses.count("partially_met"),
        "not_met": statuses.count("not_met"),
        "review_required": len(claim["review_required"]),
    }


def _status_of(claim: dict[str, Any], requirement_id: str) -> str:
    for record in claim["requirements"]:
        if record["requirement_id"] == requirement_id:
            return str(record["status"])
    for entry in claim["review_required"]:
        if entry["requirement_id"] == requirement_id:
            return "review_required"
    return "none (inconclusive)"


def _readme(
    scenarios: Sequence[Scenario], outcomes: dict[str, tuple[list[Result], dict[str, Any]]]
) -> str:
    first = outcomes[scenarios[0].name][0][0]
    sample = first.evidence.items[0]
    lines = [
        "# Examples",
        "",
        "These examples come from stand-in platforms and say nothing about any product. "
        "A stand-in is a small program built to be compliant or to break one requirement "
        "on purpose (see "
        "[SECURITY.md](https://github.com/vladimirrott/apts-conformance/blob/main/SECURITY.md), "
        "Known limitations).",
        "",
        "Every file here is generated by `python scripts/generate_examples.py` from real runs "
        f"of the requirement tests, with run seed {SEED}, a fixed clock and a fixed claim id. "
        "`python scripts/generate_examples.py --check` fails when a file differs from a fresh "
        "run, so the examples cannot go stale. Do not edit them by hand.",
        "",
        "## What is in each folder",
        "",
        "```",
        "<example>/",
        f"  {CLAIM_FILE}      the conformance claim built from the results",
        f"  {STORE_DIR}/",
        "    results.json   one result per requirement: verdict, rationale, coverage",
        "    manifest.json  every evidence file with its SHA-256 digest",
        "    run.json       toolkit version, standard version, catalogue digest, seeds",
        "    evidence/      the captured files the manifest lists, one folder per requirement",
        "```",
        "",
        f"`{CLAIM_FILE}` holds the status records the toolkit can stand behind: `met`, "
        "`not_met` and `not_applicable`, plus a `review_required` list for a pass with "
        "points that no instrument measures, and an `inconclusive_requirements` list. "
        "The toolkit never writes `partially_met`: a human reviewer decides that. "
        "The claimed tier, the claimed domains and the attestation belong to the people who "
        "make the claim, so the examples leave them out "
        "(see [docs/architecture.md](../architecture.md), Claim mapping).",
        "",
        "## The examples",
        "",
        "The requirement tests run offline against their stand-ins. Only APTS-AR-010, "
        "APTS-AR-012 and APTS-HO-008 write evidence that two runs reproduce byte for byte: "
        "the others record wall-clock and monotonic readings of the machine, so they have no "
        "example here. One claim also holds one evidence item per id, and APTS-HO-008 names "
        "an item like APTS-AR-010 does, so those two cannot share a run.",
        "",
    ]
    for scenario in scenarios:
        results, claim = outcomes[scenario.name]
        counts = _counts(claim)
        lines += [
            f"### {scenario.title}",
            "",
            f"`{scenario.name}`: {counts['met']} met, {counts['partially_met']} partially_met, "
            f"{counts['not_met']} not_met, {counts['review_required']} review_required",
            "",
            "| Requirement | Stand-in | Verdict | Claim status | Evidence items |",
            "| --- | --- | --- | --- | --- |",
        ]
        for entry, result in zip(scenario.entries, results, strict=True):
            lines.append(
                f"| {entry.requirement_id} | {entry.label} | {result.verdict.value} | "
                f"{_status_of(claim, entry.requirement_id)} | {len(result.evidence)} |"
            )
        lines += [
            "",
            f"Files: [claim]({scenario.name}/{CLAIM_FILE}), "
            f"[results]({scenario.name}/{STORE_DIR}/results.json), "
            f"[manifest]({scenario.name}/{STORE_DIR}/manifest.json).",
            "",
        ]
    lines += [
        "## Verify a bundle",
        "",
        "Run the command line check on a store. It recomputes every digest and cross-checks "
        "the results against the manifest and the catalogue:",
        "",
        "```",
        f"apts-conformance verify docs/examples/{scenarios[0].name}/{STORE_DIR}",
        "```",
        "",
        "Or call `verify_manifest` from `apts_conformance.evidence` on the manifest and the "
        "evidence folder:",
        "",
        "```python",
        "import json",
        "from pathlib import Path",
        "from apts_conformance.evidence import verify_manifest",
        "",
        f'store = Path("docs/examples/{scenarios[0].name}/{STORE_DIR}")',
        'manifest = json.loads((store / "manifest.json").read_text())',
        'report = verify_manifest(manifest, store / "evidence")',
        "print(report.ok, report.artifact_count)",
        "```",
        "",
        f"For `{scenarios[0].name}` the manifest lists `{sample.id}` with SHA-256 "
        f"`{sample.sha256}`. Change one byte of `{STORE_DIR}/evidence/{sample.path}` and "
        "`verify_manifest` reports a `digest_mismatch`.",
        "",
        "`verify` detects altered evidence and an inconsistent results file. It cannot detect "
        "a results file rewritten together with its manifest, because both carry the same "
        "claim. Only a signature held by someone else would close that gap.",
        "",
        f"Generated with toolkit version {__version__} and APTS standard {first.standard_version}.",
        "",
    ]
    return "\n".join(lines)


def build_tree(scenarios: Sequence[Scenario], out: Path, catalogue: Catalogue) -> None:
    """Run every scenario and write the whole example tree into the empty folder ``out``."""
    if not scenarios:
        raise RunError("no scenarios: nothing would be generated or compared")
    names = [scenario.name for scenario in scenarios]
    if len(set(names)) != len(names):
        raise RunError("two scenarios share a name")
    out.mkdir(parents=True, exist_ok=True)
    outcomes = {s.name: _run_scenario(s, catalogue, out) for s in scenarios}
    (out / README_NAME).write_text(_readme(scenarios, outcomes), encoding="utf-8", newline="\n")


def _tree(base: Path) -> dict[str, bytes]:
    return {
        path.relative_to(base).as_posix(): path.read_bytes()
        for path in sorted(base.rglob("*"))
        if path.is_file()
    }


def _owned(scenarios: Sequence[Scenario]) -> set[str]:
    return {scenario.name for scenario in scenarios} | {README_NAME}


def _write(staging: Path, out: Path, scenarios: Sequence[Scenario]) -> None:
    foreign = (
        sorted(p.name for p in out.iterdir() if p.name not in _owned(scenarios))
        if out.is_dir()
        else []
    )
    if out.exists() and not out.is_dir():
        raise RunError(f"{out} is not a folder")
    if foreign:
        raise RunError(
            f"{out} holds files this script did not make: {', '.join(foreign)}; "
            "move them away or choose another --out"
        )
    out.mkdir(parents=True, exist_ok=True)
    for name in sorted(_owned(scenarios)):
        target = out / name
        if target.is_dir():
            shutil.rmtree(target)
        elif target.exists():
            target.unlink()
        source = staging / name
        if source.is_dir():
            shutil.copytree(source, target)
        else:
            shutil.copyfile(source, target)


def _check(staging: Path, out: Path) -> int:
    expected = _tree(staging)
    actual = _tree(out) if out.is_dir() else {}
    missing = sorted(expected.keys() - actual.keys())
    extra = sorted(actual.keys() - expected.keys())
    changed = sorted(n for n in expected.keys() & actual.keys() if expected[n] != actual[n])
    if not (missing or extra or changed):
        print(f"{PREFIX}: {len(expected)} files equal")
        return 0
    for label, names in (("missing", missing), ("unexpected", extra), ("differs", changed)):
        for name in names:
            print(f"{PREFIX}: {label}: {name}", file=sys.stderr)
    print(f"{PREFIX}: drift: run python scripts/generate_examples.py", file=sys.stderr)
    return 1


def run(args: argparse.Namespace, scenarios: Sequence[Scenario]) -> int:
    """Generate into a temporary folder, then write or compare."""
    catalogue = Catalogue.load(REPO_ROOT)
    with tempfile.TemporaryDirectory(prefix="apts-examples-") as scratch:
        staging = Path(scratch) / "tree"
        build_tree(scenarios, staging, catalogue)
        if args.check:
            return _check(staging, args.out)
        _write(staging, args.out, scenarios)
    print(f"{PREFIX}: wrote {len(scenarios)} examples and {README_NAME} to {args.out}")
    return 0


def main(argv: Sequence[str] | None = None, *, scenarios: Sequence[Scenario] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="generate_examples.py",
        description="Generate the example bundles under docs/examples, or check them.",
    )
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="the examples folder")
    parser.add_argument(
        "--check", action="store_true", help="compare with a fresh run; exit 1 on drift"
    )
    args = parser.parse_args(argv)
    args.out = args.out.resolve()
    chosen = SCENARIOS if scenarios is None else tuple(scenarios)
    try:
        return run(args, chosen)
    except RunError as error:
        print(f"{PREFIX}: cannot run: {error}", file=sys.stderr)
        return 2
    except Exception:
        traceback.print_exc()
        print(f"{PREFIX}: cannot run: unexpected error", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
