# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/release_rehearsal.sh and .github/workflows/release.yml.

The script runs against a toy project built in ``tmp_path``: a git repository with a
``pyproject.toml``, a package, a CHANGELOG and a console script. Every ``git`` call here
clears the ``GIT_*`` variables, so a test started from inside a hook cannot reach the real
repository. The workflow is parsed with PyYAML and its raw text is read for the checks YAML
cannot express (comments).
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "release_rehearsal.sh"
WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
BASH = shutil.which("bash") or "/bin/bash"

PYPROJECT = """\
[build-system]
requires = ["setuptools>=68"]
build-backend = "setuptools.build_meta"

[project]
name = "toyproj"
version = "{version}"
requires-python = ">=3.11"

[project.scripts]
toy = "toyproj:main"

[tool.setuptools.packages.find]
where = ["src"]
"""

INIT = """\
__version__ = "{version}"


def main() -> int:
    print("toy ok")
    return 0
"""

CHANGELOG = """\
# Changelog

## [Unreleased]

## [{version}] - 2026-12-07

### Added

- First release.
"""


def _git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        GIT_CONFIG_GLOBAL="/dev/null",
        GIT_CONFIG_SYSTEM="/dev/null",
        GIT_AUTHOR_NAME="t",
        GIT_AUTHOR_EMAIL="t@example.invalid",
        GIT_COMMITTER_NAME="t",
        GIT_COMMITTER_EMAIL="t@example.invalid",
    )
    return env


def _script_env() -> dict[str, str]:
    """The environment of the script: the git settings above, and the interpreter of this run first.

    The script builds with ``python -m pip wheel --no-build-isolation``, so the ``python`` it
    finds needs setuptools. The release workflow installs it. A CI runner puts the toolchain
    python on the PATH, which has setuptools up to 3.11 and none from 3.12 on, so the tests
    hand the script the interpreter that runs them, which has it as a dependency.
    """
    env = _git_env()
    env["PATH"] = os.pathsep.join([str(Path(sys.executable).parent), env.get("PATH", "")])
    return env


def git(repo: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
        env=_git_env(),
    )
    return done.stdout.strip()


def commit_all(repo: Path, message: str = "change") -> None:
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", message)


def write_project(repo: Path, version: str = "1.2.3") -> None:
    (repo / "src" / "toyproj").mkdir(parents=True, exist_ok=True)
    (repo / "changelog.d").mkdir(exist_ok=True)
    (repo / "changelog.d" / "README.md").write_text("# Fragments\n")
    (repo / "pyproject.toml").write_text(PYPROJECT.format(version=version))
    (repo / "src" / "toyproj" / "__init__.py").write_text(INIT.format(version=version))
    (repo / "CHANGELOG.md").write_text(CHANGELOG.format(version=version))
    (repo / ".gitignore").write_text("build/\n*.egg-info/\ndist/\nout/\n")


@pytest.fixture
def toy(tmp_path: Path) -> Path:
    repo = tmp_path / "toy"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    write_project(repo)
    commit_all(repo, "release 1.2.3")
    git(repo, "tag", "-a", "v1.2.3", "-m", "v1.2.3")
    return repo


class Run:
    def __init__(self, done: subprocess.CompletedProcess[str]) -> None:
        self.rc = done.returncode
        self.out = done.stdout
        self.err = done.stderr
        self.text = done.stdout + done.stderr

    @property
    def passes(self) -> int:
        return len(re.findall(r"^PASS ", self.out, re.MULTILINE))

    @property
    def fails(self) -> list[str]:
        return re.findall(r"^FAIL .*$", self.out, re.MULTILINE)


def rehearse(
    repo: Path,
    *args: str,
    out: Path | None = None,
    smoke: str | None = "toy",
    env: dict[str, str] | None = None,
    tag: str | None = "v1.2.3",
) -> Run:
    target = out if out is not None else repo.parent / "out"
    cmd = [BASH, str(SCRIPT)]
    if tag is not None:
        cmd.append(tag)
    cmd += ["--out", str(target), "--main-ref", "main"]
    if smoke is not None:
        cmd += ["--smoke", smoke]
    cmd += list(args)
    done = subprocess.run(
        cmd,
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
        env=env if env is not None else _script_env(),
        timeout=300,
    )
    return Run(done)


def expect_fail(run: Run, cause: str) -> None:
    assert run.rc == 1, run.text
    assert run.fails, run.text
    assert cause in run.fails[0], run.text


# --- the script is committed executable -----------------------------------------------------


def test_the_script_is_executable_and_parses() -> None:
    assert SCRIPT.stat().st_mode & stat.S_IXUSR
    assert subprocess.run([BASH, "-n", str(SCRIPT)], check=False).returncode == 0
    tracked = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files", "-s", "scripts/release_rehearsal.sh"],
        capture_output=True,
        text=True,
        check=False,
        env=_git_env(),
    ).stdout
    assert tracked == "" or tracked.startswith("100755 ")


# --- the compliant release ------------------------------------------------------------------


def test_a_compliant_release_passes_all_eight_steps(toy: Path) -> None:
    out = toy.parent / "out"
    run = rehearse(toy, out=out)
    assert run.rc == 0, run.text
    assert run.passes == 8, run.text
    assert not run.fails
    assert len(list(out.glob("*.whl"))) == 1
    assert len(list(out.glob("*.tar.gz"))) == 1
    assert sorted(p.name for p in out.iterdir()) == sorted(
        ["SHA256SUMS", "toyproj-1.2.3-py3-none-any.whl", "toyproj-1.2.3.tar.gz"]
    )
    check = subprocess.run(
        ["sha256sum", "-c", "SHA256SUMS"], cwd=out, capture_output=True, text=True, check=False
    )
    assert check.returncode == 0, check.stderr
    assert check.stdout.count(": OK") == 2


def test_the_rehearsal_leaves_the_checkout_untouched(toy: Path) -> None:
    rehearse(toy)
    assert git(toy, "status", "--porcelain", "--ignored") == ""


def test_a_release_candidate_tag_passes(toy: Path) -> None:
    write_project(toy, "1.3.0rc1")
    commit_all(toy, "rc")
    git(toy, "tag", "-a", "v1.3.0rc1", "-m", "rc")
    run = rehearse(toy, tag="v1.3.0rc1")
    assert run.rc == 0, run.text
    assert run.passes == 8


def test_notes_hold_the_changelog_section(toy: Path) -> None:
    notes = toy.parent / "notes.md"
    run = rehearse(toy, "--notes", str(notes))
    assert run.rc == 0, run.text
    assert notes.read_text() == "### Added\n\n- First release.\n"


def _with_entries(toy: Path, count: int, width: int) -> None:
    lines = "".join(f"- Entry {n} {'x' * width}\n" for n in range(count))
    (toy / "CHANGELOG.md").write_text(CHANGELOG.format(version="1.2.3") + "\n" + lines)
    commit_all(toy, "many entries")
    git(toy, "tag", "-d", "v1.2.3")
    git(toy, "tag", "-a", "v1.2.3", "-m", "v1.2.3")


def test_notes_that_exceed_the_github_limit_point_to_the_changelog(toy: Path) -> None:
    _with_entries(toy, 130, 1000)
    notes = toy.parent / "notes.md"
    run = rehearse(
        toy, "--notes", str(notes), env={**_script_env(), "GITHUB_REPOSITORY": "owner/toy"}
    )
    assert run.rc == 0, run.text
    text = notes.read_text()
    assert len(text) < 1000
    assert "131 entries" in text
    assert "https://github.com/owner/toy/blob/v1.2.3/CHANGELOG.md" in text


def test_notes_at_the_limit_stay_whole(toy: Path) -> None:
    _with_entries(toy, 100, 1000)
    notes = toy.parent / "notes.md"
    run = rehearse(toy, "--notes", str(notes))
    assert run.rc == 0, run.text
    assert 100_000 < len(notes.read_text()) <= 120_000
    assert "Entry 99" in notes.read_text()


def test_the_smoke_runs_from_outside_the_checkout_against_the_wheel(toy: Path) -> None:
    probe = (
        "python -c 'import sys, toyproj; print(toyproj.__file__); "
        'sys.exit(0 if "site-packages" in toyproj.__file__ else 1)\''
    )
    run = rehearse(toy, smoke=probe)
    assert run.rc == 0, run.text


# --- tag format -----------------------------------------------------------------------------


@pytest.mark.parametrize("bad", ["1.2.3", "v1.2", "v1.2.3-x", "v1.2.3rc", "vv1.2.3"])
def test_a_malformed_tag_fails_first(toy: Path, bad: str) -> None:
    run = rehearse(toy, tag=bad)
    expect_fail(run, "tag format")
    assert run.passes == 0


def test_a_missing_tag_argument_is_a_usage_error(toy: Path) -> None:
    run = rehearse(toy, tag=None)
    assert run.rc == 2, run.text


# --- versions -------------------------------------------------------------------------------


def test_a_pyproject_version_that_differs_fails(toy: Path) -> None:
    (toy / "pyproject.toml").write_text(PYPROJECT.format(version="1.2.4"))
    commit_all(toy)
    expect_fail(rehearse(toy), "pyproject.toml version 1.2.4")


def test_a_dunder_version_that_differs_fails(toy: Path) -> None:
    (toy / "src" / "toyproj" / "__init__.py").write_text(INIT.format(version="1.2.4"))
    commit_all(toy)
    expect_fail(rehearse(toy), "__version__ 1.2.4")


def test_a_missing_dunder_version_fails(toy: Path) -> None:
    (toy / "src" / "toyproj" / "__init__.py").write_text("")
    commit_all(toy)
    expect_fail(rehearse(toy), "__version__")


# --- changelog ------------------------------------------------------------------------------


def test_no_changelog_section_fails(toy: Path) -> None:
    (toy / "CHANGELOG.md").write_text("# Changelog\n\n## [Unreleased]\n")
    commit_all(toy)
    expect_fail(rehearse(toy), "no dated section")


def test_an_undated_changelog_section_fails(toy: Path) -> None:
    (toy / "CHANGELOG.md").write_text(
        "# Changelog\n\n## [Unreleased]\n\n## [1.2.3]\n\n- First release.\n"
    )
    commit_all(toy)
    expect_fail(rehearse(toy), "no dated section")


def test_an_entry_left_under_unreleased_fails(toy: Path) -> None:
    text = (
        (toy / "CHANGELOG.md")
        .read_text()
        .replace("## [Unreleased]\n", "## [Unreleased]\n\n### Fixed\n\n- Left behind.\n")
    )
    (toy / "CHANGELOG.md").write_text(text)
    commit_all(toy)
    expect_fail(rehearse(toy), "[Unreleased]")


def test_a_fragment_left_in_changelog_d_fails(toy: Path) -> None:
    (toy / "changelog.d" / "9-left.md").write_text("Added\n\n- left.\n")
    commit_all(toy)
    expect_fail(rehearse(toy), "changelog.d/9-left.md")


def test_an_empty_release_section_fails(toy: Path) -> None:
    (toy / "CHANGELOG.md").write_text(
        "# Changelog\n\n## [Unreleased]\n\n## [1.2.3] - 2026-12-07\n\n### Added\n\n"
    )
    commit_all(toy)
    expect_fail(rehearse(toy), "no entry")


def test_an_entry_in_another_release_does_not_count(toy: Path) -> None:
    (toy / "CHANGELOG.md").write_text(
        "# Changelog\n\n## [Unreleased]\n\n## [1.2.3] - 2026-12-07\n\n## [1.2.2] - 2026-01-01\n\n"
        "- Old.\n"
    )
    commit_all(toy)
    expect_fail(rehearse(toy), "no entry")


def test_a_version_that_is_a_prefix_of_another_does_not_match(toy: Path) -> None:
    (toy / "CHANGELOG.md").write_text(
        "# Changelog\n\n## [Unreleased]\n\n## [1.2.30] - 2026-12-07\n\n- Other.\n"
    )
    commit_all(toy)
    expect_fail(rehearse(toy), "no dated section")


# --- tree and tag ---------------------------------------------------------------------------


def test_a_dirty_tree_fails(toy: Path) -> None:
    (toy / "README.md").write_text("untracked\n")
    expect_fail(rehearse(toy), "working tree")


def test_a_modified_tracked_file_fails(toy: Path) -> None:
    (toy / "CHANGELOG.md").write_text((toy / "CHANGELOG.md").read_text() + "\nextra\n")
    expect_fail(rehearse(toy), "working tree")


def test_a_tag_behind_head_fails(toy: Path) -> None:
    (toy / "more.txt").write_text("x\n")
    commit_all(toy)
    expect_fail(rehearse(toy), "does not point at HEAD")


def test_a_missing_tag_fails(toy: Path) -> None:
    git(toy, "tag", "-d", "v1.2.3")
    expect_fail(rehearse(toy), "tag v1.2.3 does not exist")


def test_a_tag_on_a_side_branch_fails(toy: Path) -> None:
    git(toy, "tag", "-d", "v1.2.3")
    git(toy, "checkout", "-q", "-b", "side")
    (toy / "side.txt").write_text("x\n")
    commit_all(toy, "side work")
    git(toy, "tag", "-a", "v1.2.3", "-m", "side")
    expect_fail(rehearse(toy), "not an ancestor of main")


def test_an_unknown_main_ref_fails(toy: Path) -> None:
    run = rehearse(toy, "--main-ref", "origin/nowhere")
    expect_fail(run, "origin/nowhere")


# --- build, sums and smoke ------------------------------------------------------------------


def test_a_non_empty_out_fails(toy: Path, tmp_path: Path) -> None:
    out = tmp_path / "full"
    out.mkdir()
    (out / "stale.whl").write_text("old")
    expect_fail(rehearse(toy, out=out), "not empty")
    assert (out / "stale.whl").read_text() == "old"


def test_an_existing_empty_out_is_fine(toy: Path, tmp_path: Path) -> None:
    out = tmp_path / "empty"
    out.mkdir()
    assert rehearse(toy, out=out).rc == 0


def test_a_failing_smoke_command_fails(toy: Path) -> None:
    run = rehearse(toy, smoke="false")
    expect_fail(run, "smoke")
    assert run.passes == 7


def test_a_smoke_command_that_is_not_installed_fails(toy: Path) -> None:
    expect_fail(rehearse(toy, smoke="toy-missing-command"), "smoke")


def test_a_build_failure_fails(toy: Path) -> None:
    (toy / "pyproject.toml").write_text(
        PYPROJECT.format(version="1.2.3").replace('build-backend = "setuptools.build_meta"', "")
        + "\n[broken\n"
    )
    commit_all(toy)
    run = rehearse(toy)
    assert run.rc == 1, run.text
    assert run.fails


BACKEND = """\
from pathlib import Path

from setuptools import build_meta as _b


def _bump() -> None:
    path = Path("pyproject.toml")
    path.write_text(path.read_text().replace('version = "1.2.3"', 'version = "9.9.9"'))


def build_wheel(*args, **kwargs):
    if "WHEEL":
        _bump()
    return _b.build_wheel(*args, **kwargs)


def build_sdist(*args, **kwargs):
    if "SDIST":
        _bump()
    return _b.build_sdist(*args, **kwargs)
"""


def _bumping_backend(toy: Path, *, wheel: bool, sdist: bool) -> None:
    """Make the build write 9.9.9 although every file in the tree says 1.2.3."""
    backend = BACKEND.replace('"WHEEL"', str(wheel)).replace('"SDIST"', str(sdist))
    (toy / "bumper.py").write_text(backend)
    text = (
        (toy / "pyproject.toml")
        .read_text()
        .replace(
            'build-backend = "setuptools.build_meta"',
            'build-backend = "bumper"\nbackend-path = ["."]',
        )
    )
    (toy / "pyproject.toml").write_text(text)
    commit_all(toy)
    git(toy, "tag", "-f", "-a", "v1.2.3", "-m", "again")


def test_a_built_wheel_with_another_version_fails(toy: Path) -> None:
    _bumping_backend(toy, wheel=True, sdist=False)
    run = rehearse(toy)
    expect_fail(run, "build")
    assert "the wheel" in run.fails[0] and "9.9.9" in run.fails[0]


# --- missing tools --------------------------------------------------------------------------


def _shim_path(tmp_path: Path, omit: str) -> str:
    """A PATH holding shims for every tool the script may call, except ``omit``."""
    shims = tmp_path / "shims"
    shims.mkdir()
    for name in (
        "git",
        "python",
        "sha256sum",
        "tar",
        "mktemp",
        "grep",
        "sed",
        "awk",
        "rm",
        "mkdir",
        "ls",
        "cat",
        "head",
        "wc",
        "sort",
        "tr",
        "dirname",
        "basename",
        "cut",
        "date",
        "env",
        "bash",
    ):
        real = sys.executable if name == "python" else shutil.which(name)
        if name == omit or real is None:
            continue
        shim = shims / name
        shim.write_text(f'#!/bin/sh\nexec "{real}" "$@"\n')
        shim.chmod(0o755)
    return str(shims)


@pytest.mark.parametrize("tool", ["git", "python", "sha256sum", "tar"])
def test_a_missing_tool_exits_two_and_names_it(toy: Path, tmp_path: Path, tool: str) -> None:
    env = _git_env()
    env["PATH"] = _shim_path(tmp_path, tool)
    run = rehearse(toy, env=env)
    assert run.rc == 2, run.text
    assert tool in run.err
    assert run.passes == 0


def test_a_path_with_nothing_on_it_exits_two(toy: Path, tmp_path: Path) -> None:
    empty = tmp_path / "empty-bin"
    empty.mkdir()
    env = _git_env()
    env["PATH"] = str(empty)
    assert rehearse(toy, env=env).rc == 2


# --- the workflow ---------------------------------------------------------------------------


def _workflow() -> dict[str, Any]:
    loaded = yaml.safe_load(WORKFLOW.read_text())
    assert isinstance(loaded, dict)
    return loaded


def _triggers(wf: dict[str, Any]) -> dict[str, Any]:
    # PyYAML reads the bare key `on` as the boolean True.
    return wf.get("on", wf.get(True))  # type: ignore[no-any-return]


def _steps(wf: dict[str, Any]) -> list[dict[str, Any]]:
    return [step for job in wf["jobs"].values() for step in job["steps"]]


def test_the_workflow_triggers_only_on_version_tags() -> None:
    triggers = _triggers(_workflow())
    assert list(triggers) == ["push"]
    assert triggers["push"] == {"tags": ["v[0-9]*"]}


def test_the_workflow_has_no_pull_request_target() -> None:
    assert "pull_request_target" not in WORKFLOW.read_text()


def test_top_level_permissions_are_read_only() -> None:
    assert _workflow()["permissions"] == {"contents": "read"}


def test_only_the_release_job_can_write() -> None:
    wf = _workflow()
    writers = [
        name for name, job in wf["jobs"].items() if "write" in str(job.get("permissions", {}))
    ]
    assert writers == ["release"]
    assert wf["jobs"]["release"]["permissions"]["contents"] == "write"
    assert "write" not in str(wf["permissions"])
    assert wf["jobs"]["release"]["needs"] == "build"


def test_no_run_body_holds_an_expression() -> None:
    runs = [step["run"] for step in _steps(_workflow()) if "run" in step]
    assert runs
    for body in runs:
        assert "${{" not in body


def test_the_tag_reaches_the_shell_through_env() -> None:
    wf = _workflow()
    holders = [s for s in _steps(wf) if "run" in s and "$TAG" in s["run"]]
    assert holders
    for step in holders:
        assert step["env"]["TAG"] == "${{ github.ref_name }}"


def test_the_release_is_created_with_verify_tag_and_the_notes() -> None:
    wf = _workflow()
    bodies = "\n".join(s["run"] for s in wf["jobs"]["release"]["steps"] if "run" in s)
    assert "gh release create" in bodies
    assert "--verify-tag" in bodies
    assert "--notes-file" in bodies
    assert "--prerelease" in bodies
    assert '"$TAG"' in bodies


def test_the_build_job_runs_the_script_on_python_311() -> None:
    wf = _workflow()
    steps = wf["jobs"]["build"]["steps"]
    assert any("scripts/release_rehearsal.sh" in s.get("run", "") for s in steps)
    pythons = [s["with"]["python-version"] for s in steps if "setup-python" in s.get("uses", "")]
    assert pythons == ["3.11"]


def test_every_action_is_pinned_to_a_full_sha() -> None:
    uses = re.findall(r"^\s*-?\s*uses:\s*(\S+)(.*)$", WORKFLOW.read_text(), re.MULTILINE)
    assert len(uses) >= 4
    for ref, rest in uses:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", ref), ref
        assert re.match(r"\s+# v\d", rest), f"{ref} lacks a tag comment"


def test_checkout_does_not_keep_credentials() -> None:
    for step in _steps(_workflow()):
        if "checkout" in step.get("uses", ""):
            assert step["with"]["persist-credentials"] is False


def test_the_action_pin_gate_accepts_the_workflow() -> None:
    done = subprocess.run(
        [BASH, str(ROOT / "scripts" / "verify_action_pins.sh"), str(ROOT)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr


def test_a_wheel_without_the_package_fails(toy: Path) -> None:
    (toy / "pyproject.toml").write_text(
        PYPROJECT.format(version="1.2.3").replace(
            'where = ["src"]', 'where = ["src"]\nexclude = ["toyproj*"]'
        )
    )
    commit_all(toy)
    git(toy, "tag", "-f", "-a", "v1.2.3", "-m", "again")
    run = rehearse(toy, smoke="true")
    expect_fail(run, "install and smoke")
    assert "toyproj/__init__.py" in run.text
