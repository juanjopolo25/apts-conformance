#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# release_rehearsal.sh: check a release before it is tagged, and build what it would ship.
#
# Usage:
#   release_rehearsal.sh vX.Y.Z [--out DIR] [--main-ref REF] [--smoke "CMD"] [--notes FILE]
#
#   vX.Y.Z         the release tag, vN.N.N with an optional rcN (v1.2.3, v1.2.3rc1)
#   --out DIR      where the wheel, the sdist and SHA256SUMS go; must be absent or empty
#                  (default: dist)
#   --main-ref REF the ref HEAD must be an ancestor of (default: origin/main)
#   --smoke CMD    run with bash from outside the checkout, with the installed wheel's bin
#                  directory first on PATH (default: apts-conformance verify-catalogue)
#   --notes FILE   write the CHANGELOG section of the release to FILE; a section of more than
#                  120 000 bytes (GitHub refuses a release body over 125 000 characters) is
#                  replaced by a short note that points to CHANGELOG.md at the tag
#
# Eight steps run in order. Each prints one `PASS n/8 name` or `FAIL n/8 name: cause` line
# and the first failure stops the run:
#   1 tag-format   2 versions   3 changelog   4 clean-tree
#   5 tag-position 6 build      7 checksums   8 install-smoke
#
# The script never publishes, never pushes and never tags. It builds from `git archive HEAD`,
# so the checkout stays untouched and the artifacts hold exactly the committed bytes.
#
# Exit status: 0 every step passed, 1 a step failed, 2 a needed tool is missing or the
# arguments are wrong. A step that cannot verify something fails; it never passes.
set -uo pipefail

STEPS=8
tag=""
out="dist"
main_ref="origin/main"
smoke="apts-conformance verify-catalogue"
notes=""

usage_error() {
    printf 'release_rehearsal: %s\n' "$1" >&2
    printf 'usage: release_rehearsal.sh vX.Y.Z [--out DIR] [--main-ref REF] [--smoke "CMD"] [--notes FILE]\n' >&2
    exit 2
}

# Tools first, before any other command runs, so a bare PATH ends in exit 2 and not in a
# half-run. Only builtins are used here.
for tool in git python sha256sum tar mktemp grep sed awk rm mkdir; do
    if ! command -v "$tool" > /dev/null 2>&1; then
        printf 'release_rehearsal: required tool not found: %s\n' "$tool" >&2
        exit 2
    fi
done

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out) [[ $# -ge 2 ]] || usage_error "--out needs a value"; out="$2"; shift 2 ;;
        --main-ref) [[ $# -ge 2 ]] || usage_error "--main-ref needs a value"; main_ref="$2"; shift 2 ;;
        --smoke) [[ $# -ge 2 ]] || usage_error "--smoke needs a value"; smoke="$2"; shift 2 ;;
        --notes) [[ $# -ge 2 ]] || usage_error "--notes needs a value"; notes="$2"; shift 2 ;;
        -h | --help) sed -n '3,26p' "${BASH_SOURCE[0]}"; exit 0 ;;
        -*) usage_error "unknown option: $1" ;;
        *) [[ -z "$tag" ]] || usage_error "more than one tag: $1"; tag="$1"; shift ;;
    esac
done
[[ -n "$tag" ]] || usage_error "missing tag argument"

# The environment must not point git or python at another repository or tree.
for name in $(compgen -v GIT_); do
    case "$name" in GIT_CONFIG_GLOBAL | GIT_CONFIG_SYSTEM | GIT_CONFIG_NOSYSTEM) ;; *) unset "$name" ;; esac
done
unset PYTHONPATH PYTHONHOME

# Absolute paths for --out and --notes, taken before the script changes directory.
case "$out" in /*) ;; *) out="$PWD/$out" ;; esac
if [[ -n "$notes" ]]; then
    case "$notes" in /*) ;; *) notes="$PWD/$notes" ;; esac
fi

root="$(git rev-parse --show-toplevel 2> /dev/null)" || {
    printf 'FAIL 0/%d checkout: the current directory is not inside a git work tree\n' "$STEPS"
    exit 1
}
cd "$root" || exit 1

work="$(mktemp -d)" || { printf 'release_rehearsal: mktemp failed\n' >&2; exit 2; }
cleanup() { rm -rf "$work"; }
trap cleanup EXIT

n=0
pass() { printf 'PASS %d/%d %s\n' "$n" "$STEPS" "$1"; }
fail() { printf 'FAIL %d/%d %s: %s\n' "$n" "$STEPS" "$1" "$2"; exit 1; }
step() { n=$((n + 1)); }

# --- 1 tag-format ---------------------------------------------------------------------------
step
if [[ ! "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(rc[0-9]+)?$ ]]; then
    fail "tag format" "'$tag' is not vN.N.N or vN.N.NrcN"
fi
version="${tag#v}"
pass "tag format: $tag"

# --- 2 versions -----------------------------------------------------------------------------
step
py_version="$(python - pyproject.toml << 'PY' 2> /dev/null
import sys, tomllib
with open(sys.argv[1], "rb") as handle:
    print(tomllib.load(handle)["project"]["version"])
PY
)" || py_version=""
[[ -n "$py_version" ]] || fail "versions" "cannot read the project version from pyproject.toml"
if [[ "$py_version" != "$version" ]]; then
    fail "versions" "pyproject.toml version $py_version differs from the tag version $version"
fi
shopt -s nullglob
inits=(src/*/__init__.py)
shopt -u nullglob
dunder=""
for file in "${inits[@]}"; do
    found="$(sed -n 's/^__version__ = "\([^"]*\)"[[:space:]]*$/\1/p' "$file")"
    if [[ -n "$found" ]]; then
        [[ -z "$dunder" ]] || fail "versions" "more than one __version__ under src/"
        dunder="$found"
    fi
done
[[ -n "$dunder" ]] || fail "versions" "no __version__ = \"...\" line in src/*/__init__.py"
if [[ "$dunder" != "$version" ]]; then
    fail "versions" "__version__ $dunder differs from the tag version $version"
fi
pass "versions: pyproject.toml and __version__ are $version"

# --- 3 changelog ----------------------------------------------------------------------------
step
[[ -f CHANGELOG.md ]] || fail "changelog" "CHANGELOG.md does not exist"
heading="$(grep -c -E "^## \[${version//./\\.}\] - [0-9]{4}-[0-9]{2}-[0-9]{2}$" CHANGELOG.md)"
if [[ "$heading" -ne 1 ]]; then
    fail "changelog" "no dated section '## [$version] - YYYY-MM-DD' (found $heading)"
fi
# The body of the release section: lines after its heading up to the next '## ' heading.
section="$(awk -v v="## [$version] - " '
    index($0, v) == 1 { inside = 1; next }
    inside && /^## / { exit }
    inside { print }
' CHANGELOG.md)"
entries="$(printf '%s\n' "$section" | grep -c -E '^- ')"
[[ "$entries" -ge 1 ]] || fail "changelog" "the [$version] section has no entry (a line starting with '- ')"
left="$(awk '
    $0 == "## [Unreleased]" { inside = 1; next }
    inside && /^## / { exit }
    inside && NF > 0 && $0 !~ /^### / { count++ }
    END { print count + 0 }
' CHANGELOG.md)"
[[ "$left" -eq 0 ]] || fail "changelog" "$left line(s) are still under [Unreleased]; run scripts/assemble_changelog.py $tag"
if [[ ! -d changelog.d ]]; then
    fail "changelog" "changelog.d/ does not exist"
fi
shopt -s nullglob dotglob
for fragment in changelog.d/*; do
    [[ "$fragment" == changelog.d/README.md ]] && continue
    shopt -u nullglob dotglob
    fail "changelog" "fragment left behind: $fragment; run scripts/assemble_changelog.py $tag"
done
shopt -u nullglob dotglob
if [[ -n "$notes" ]]; then
    # Command substitution already dropped the trailing blank lines; drop the leading ones.
    printf '%s\n' "$section" | sed -e '/./,$!d' > "$notes" || fail "changelog" "cannot write $notes"
    notes_bytes="$(wc -c < "$notes")"
    if [[ "$notes_bytes" -gt 120000 ]]; then
        where="CHANGELOG.md at the tag $tag"
        if [[ -n "${GITHUB_REPOSITORY:-}" ]]; then
            where="$where (https://github.com/${GITHUB_REPOSITORY}/blob/${tag}/CHANGELOG.md)"
        fi
        printf 'This release has %s entries, more than a GitHub release page can hold. Read them in %s.\n' \
            "$entries" "$where" > "$notes" || fail "changelog" "cannot write $notes"
    fi
fi
pass "changelog: [$version] has $entries entr(y/ies), [Unreleased] is empty, no fragment left"

# --- 4 clean-tree ---------------------------------------------------------------------------
step
status="$(git status --porcelain --untracked-files=all 2>&1)" || fail "clean tree" "git status failed: $status"
if [[ -n "$status" ]]; then
    count="$(printf '%s\n' "$status" | grep -c '')"
    fail "clean tree" "the working tree is not clean ($count path(s) differ)"
fi
pass "clean tree"

# --- 5 tag-position -------------------------------------------------------------------------
step
head_sha="$(git rev-parse --verify HEAD 2> /dev/null)" || fail "tag position" "cannot resolve HEAD"
tag_sha="$(git rev-parse --verify --quiet "refs/tags/${tag}^{commit}")" \
    || fail "tag position" "tag $tag does not exist"
if [[ "$tag_sha" != "$head_sha" ]]; then
    fail "tag position" "tag $tag (${tag_sha:0:12}) does not point at HEAD (${head_sha:0:12})"
fi
git rev-parse --verify --quiet "${main_ref}^{commit}" > /dev/null \
    || fail "tag position" "cannot resolve --main-ref $main_ref"
git merge-base --is-ancestor "$head_sha" "$main_ref" > /dev/null 2>&1
ancestry=$?
case "$ancestry" in
    0) ;;
    1) fail "tag position" "HEAD ${head_sha:0:12} is not an ancestor of $main_ref" ;;
    *) fail "tag position" "git merge-base failed (exit $ancestry)" ;;
esac
pass "tag position: $tag is HEAD ${head_sha:0:12}, an ancestor of $main_ref"

# --- 6 build --------------------------------------------------------------------------------
step
if [[ -e "$out" && ! -d "$out" ]]; then
    fail "build" "--out $out exists and is not a directory"
fi
if [[ -d "$out" ]] && [[ -n "$(ls -A "$out")" ]]; then
    fail "build" "--out $out is not empty"
fi
mkdir -p "$out" || fail "build" "cannot create $out"
mkdir "$work/src" || fail "build" "cannot create a build directory"
git archive --format=tar HEAD | tar -x -C "$work/src" || fail "build" "git archive failed"
if ! python -m pip wheel --no-deps --no-build-isolation --quiet -w "$out" "$work/src" > "$work/build.log" 2>&1; then
    tail -n 40 "$work/build.log" >&2
    fail "build" "pip wheel failed (see the lines above)"
fi
if ! (cd "$work/src" && python -c 'import sys, setuptools.build_meta as b; b.build_sdist(sys.argv[1])' "$out") > "$work/sdist.log" 2>&1; then
    tail -n 40 "$work/sdist.log" >&2
    fail "build" "sdist build failed (see the lines above)"
fi
shopt -s nullglob
wheels=("$out"/*.whl)
sdists=("$out"/*.tar.gz)
shopt -u nullglob
[[ ${#wheels[@]} -eq 1 ]] || fail "build" "expected one wheel in $out, found ${#wheels[@]}"
[[ ${#sdists[@]} -eq 1 ]] || fail "build" "expected one sdist in $out, found ${#sdists[@]}"
wheel_file="${wheels[0]##*/}"
sdist_file="${sdists[0]##*/}"
wheel_version="$(printf '%s\n' "$wheel_file" | awk -F- '{ print $2 }')"
if [[ "$wheel_version" != "$version" ]]; then
    fail "build" "the wheel ${wheel_file} carries version $wheel_version, the tag says $version"
fi
if [[ "$sdist_file" != *"-${version}.tar.gz" ]]; then
    fail "build" "the sdist ${sdist_file} does not carry version $version"
fi
pass "build: $wheel_file and $sdist_file"

# --- 7 checksums ----------------------------------------------------------------------------
step
(cd "$out" && sha256sum -- "$wheel_file" "$sdist_file" > SHA256SUMS) || fail "checksums" "cannot write SHA256SUMS"
sums_out="$(cd "$out" && sha256sum -c SHA256SUMS 2>&1)" || fail "checksums" "sha256sum -c failed: $sums_out"
ok_count="$(printf '%s\n' "$sums_out" | grep -c ': OK$')"
[[ "$ok_count" -eq 2 ]] || fail "checksums" "expected 2 verified files, sha256sum -c verified $ok_count"
pass "checksums: SHA256SUMS written and re-read, $ok_count OK"

# --- 8 install-smoke ------------------------------------------------------------------------
step
python -m venv --without-pip --system-site-packages "$work/venv" > "$work/venv.log" 2>&1 || fail "install and smoke" "cannot create a virtual environment"
if ! python -m pip --python "$work/venv/bin/python" install --no-deps --no-index --ignore-installed --quiet "$out/$wheel_file" > "$work/install.log" 2>&1; then
    tail -n 40 "$work/install.log" >&2
    fail "install and smoke" "pip install of the wheel failed (see the lines above)"
fi
# The environment may hold an editable install of the project. The wheel must carry the package
# itself, or the smoke test could pass on that copy.
package="${wheel_file%%-*}"
wheel_listing="$(python -m zipfile -l "$out/$wheel_file" 2>&1)" || fail "install and smoke" "cannot list the wheel"
if ! grep -q -E "(^| )${package}/__init__\.py( |$)" <<< "$wheel_listing"; then
    fail "install and smoke" "the wheel does not contain ${package}/__init__.py"
fi
mkdir "$work/outside" || fail "install and smoke" "cannot create a scratch directory"
smoke_out="$(cd "$work/outside" && PATH="$work/venv/bin:$PATH" VIRTUAL_ENV="$work/venv" bash -c "$smoke" 2>&1)"
smoke_rc=$?
if [[ "$smoke_rc" -ne 0 ]]; then
    printf '%s\n' "$smoke_out" | tail -n 5 >&2
    fail "install and smoke" "smoke command exited $smoke_rc: $smoke"
fi
pass "install and smoke: $smoke"

printf 'release_rehearsal: OK %s, artifacts in %s\n' "$tag" "$out"
exit 0
