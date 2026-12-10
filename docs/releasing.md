# Releasing

A release is a tag `vN.N.N` (or `vN.N.NrcN` for a release candidate) on a commit of `main`. A script checks the release and builds the files, and a workflow runs the same script when the tag is pushed. Nothing goes to PyPI: the project name is not claimed, and trusted publishing is a separate maintainer decision. Build provenance attestations and signing are not part of this process.

## Before you start

You need a clean checkout of `main` (`git switch main && git pull`), Python 3.11 or later with `setuptools` and `PyYAML` installed (`python -m pip install -e ".[dev]"` covers both), and the GitHub CLI `gh` for the last step.

## Procedure

1. Open a branch `release-X.Y.Z` from `main`.
2. Bump the version in both places, to the same value: `version` in `pyproject.toml` and `__version__` in `src/apts_conformance/__init__.py`. A release candidate reads `X.Y.ZrcN` in both files.
3. Fold the release notes: `python scripts/assemble_changelog.py vX.Y.Z`. It moves the fragments in `changelog.d/` and any entry under `[Unreleased]` into a dated `## [X.Y.Z]` section of `CHANGELOG.md` and deletes the fragments it used. Read the section it wrote and fix the wording by hand if needed.
4. Commit, push the branch and merge it through a pull request. The usual gate (`scripts/ci-local.sh`) runs on it.
5. Update your checkout to the merge commit: `git switch main && git pull`. The release is this commit.
6. Tag it: `git tag -a vX.Y.Z -m "vX.Y.Z"`. An annotated tag records who tagged and when.
7. Rehearse before the tag leaves your machine: `scripts/release_rehearsal.sh vX.Y.Z --out /tmp/apts-release`. Every step must print `PASS`. A `FAIL` line names the cause and stops the run. Fix the cause and, if it needed a new commit, delete the tag (`git tag -d vX.Y.Z`) and tag again.
8. Push the tag: `git push origin vX.Y.Z`. Push only the tag. The workflow starts from it.
9. Read the release page back: `gh release view vX.Y.Z`. It must show the CHANGELOG section as its notes, the wheel, the sdist and `SHA256SUMS` as assets, and `--prerelease` status for an `rc` tag.

## What the rehearsal checks

`scripts/release_rehearsal.sh vX.Y.Z [--out DIR] [--main-ref REF] [--smoke "CMD"] [--notes FILE]` runs eight steps and stops at the first failure.

| Step | Fails when |
| --- | --- |
| 1 tag format | the tag is not `vN.N.N` or `vN.N.NrcN` |
| 2 versions | `pyproject.toml` or `__version__` differs from the tag |
| 3 changelog | there is no dated `## [X.Y.Z] - YYYY-MM-DD` section, the section has no entry, a line is left under `[Unreleased]`, or a file other than `README.md` is left in `changelog.d/` |
| 4 clean tree | `git status --porcelain` lists anything, untracked files included |
| 5 tag position | the tag is missing, does not point at HEAD, or HEAD is not an ancestor of `--main-ref` (default `origin/main`) |
| 6 build | `--out` is not empty, the build fails, or the wheel or sdist version differs from the tag |
| 7 checksums | `SHA256SUMS` cannot be written or `sha256sum -c` does not verify both files |
| 8 install and smoke | the wheel lacks the package, cannot be installed in a fresh virtual environment, or the smoke command fails |

The build uses `git archive HEAD`, so the files hold the committed bytes and the checkout stays untouched. The smoke command (default `apts-conformance verify-catalogue`) runs from an empty directory outside the checkout, with the new environment first on `PATH`, so it exercises the installed wheel and not the source tree. `--notes FILE` writes the CHANGELOG section for the release notes. GitHub refuses a release body of more than 125 000 characters, so a section of more than 120 000 bytes becomes a short note that says how many entries the release has and points to `CHANGELOG.md` at the tag.

Exit status: 0 for a full pass, 1 for a failed step, 2 for a missing tool (`git`, `python`, `sha256sum`, `tar` and a few coreutils) or a usage error. A step that cannot verify something fails. It never passes.

## What the workflow does

`.github/workflows/release.yml` triggers only on a pushed tag matching `v[0-9]*`. The `build` job has `contents: read`, checks out the full history, installs `setuptools` and `PyYAML`, runs the rehearsal with the pushed tag and uploads the files and the notes as workflow artifacts. The `release` job needs the `build` job, holds `contents: write` alone, downloads both artifacts and runs `gh release create "$TAG" --verify-tag --notes-file ...`. `--verify-tag` makes `gh` refuse to create a tag of its own. An `rc` tag gets `--prerelease`. The tag name reaches the shell through an `env:` entry, never inside a `run:` body. Every action is pinned to a commit SHA.

A tag that fails the rehearsal in CI leaves no release behind. Delete the tag (below), fix the cause on `main` and tag again.

## Withdraw a bad release

1. Delete the release and its assets: `gh release delete vX.Y.Z --yes`.
2. Delete the tag on the remote and locally: `git push origin :refs/tags/vX.Y.Z` and `git tag -d vX.Y.Z`.
3. Fix the cause on `main` through a pull request. Do not move a tag that anyone may have fetched: a fixed release gets the next patch number.
4. Tell users who installed the withdrawn files, in the next release's `### Fixed` or `### Security` entry. Nothing was published to PyPI, so no index copy needs yanking.

Deleting a release does not recall files already downloaded. If the bad release exposed a secret, rotate the secret first and follow [SECURITY.md](https://github.com/vladimirrott/apts-conformance/blob/main/SECURITY.md).
