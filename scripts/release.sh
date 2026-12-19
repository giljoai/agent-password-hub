#!/usr/bin/env bash
# Release candidate tooling for GiljoAI Agent Password Hub.
#
# Builds the allowlisted, deterministic source tarball, verifies lint /
# strict typing / tests, and builds + exports the versioned container
# image FROM THE EXTRACTED CANDIDATE (never from a working tree, so no
# untracked or unlisted file can reach the image).
#
# Commands:
#   verify                 ruff, strict mypy with zero errors,
#                          full pytest suite
#   check-wheel            build a wheel from the candidate source, prove the
#                          packaged Help and assets are byte-exact and served
#                          offline from the wheel alone
#   package [output-dir]   deterministic source tarball + SHA-256
#   image  [output-dir]    docker build from the extracted candidate tarball,
#                          docker-archive export + SHA-256 (no push)
#   all    [output-dir]    package + image
#
# Environment overrides:
#   PYTHON_BIN     python used for verify and the wheel-only serve check
#                  (needs the runtime dependencies installed)
#   TARBALL      candidate tarball for 'image' (default: the exact archive
#                  for the resolved version in the output dir)
#   SOURCE_DATE_EPOCH  fixed tar timestamp (default: 946684800 = 2000-01-01Z)
#   GPH_CANDIDATE_ID   unique CI build identifier (default: local-candidate)
#
# Everything is local: no registry push, no publish step; the only network
# use is package/image downloads performed by the builds themselves.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_NAME="giljo-agent-password-hub"
IMAGE_BASE="giljoai-agent-password-hub"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-946684800}"
PYTHON_BIN="${PYTHON_BIN:-python3}"

# The candidate ships exactly the files listed in
# packaging/candidate-manifest.txt — a literal file manifest, not a
# directory allowlist, so an unexpected file under an included directory
# cannot enter the candidate silently. Development-only files, local
# configuration and caches are excluded by omission.
MANIFEST="packaging/candidate-manifest.txt"
EXCLUDE_LIST="packaging/candidate-exclude.txt"

fail() { printf 'release.sh: %s\n' "$1" >&2; exit 1; }

# Verification changes working directories; a caller's relative interpreter
# path must keep referring to the same executable throughout.
PYTHON_BIN="$(command -v "$PYTHON_BIN")" || fail "Python executable not found"
case "$PYTHON_BIN" in
    /*) ;;
    *) PYTHON_BIN="$PWD/$PYTHON_BIN" ;;
esac

resolve_version() {
    "$PYTHON_BIN" - "$REPO_ROOT/pyproject.toml" <<'PY'
import sys, tomllib
with open(sys.argv[1], "rb") as handle:
    print(tomllib.load(handle)["project"]["version"])
PY
}

# Stage exactly the manifest-listed files into a fresh directory named
# after the distribution. The manifest is the contract: only listed,
# regular files are copied, so nothing unlisted can enter the candidate
# regardless of what else sits in the tree.
#
# In a git checkout the staging is additionally cross-checked against
# git's file list (tracked + untracked-not-ignored): every git-known file
# must be either manifest-listed or deliberately excluded via
# packaging/candidate-exclude.txt, and every manifest entry must exist.
# From a gitless clean extraction the git cross-check is skipped — the
# manifest-only copy above still guarantees unlisted content is omitted.
stage_candidate() {
    local staging="$1"
    mkdir -p "$staging"
    cd "$REPO_ROOT"

    # Manifest sanity: canonical relative paths only — no absolutes, no
    # ./ or ../ segments, no trailing slashes, no duplicates, no blanks.
    local dup noncanon
    dup="$(grep -v '^\s*#' "$REPO_ROOT/$MANIFEST" | grep -v '^\s*$' | sort | uniq -d)"
    if [ -n "$dup" ]; then
        fail "duplicate entries in $MANIFEST:
$dup"
    fi
    noncanon="$(grep -v '^\s*#' "$REPO_ROOT/$MANIFEST" | grep -v '^\s*$' \
        | grep -E '^/|^\./|(^|/)\.\.(/|$)|/\./|/$' || true)"
    if [ -n "$noncanon" ]; then
        fail "non-canonical paths in $MANIFEST (absolute, ./, .., trailing slash):
$noncanon"
    fi

    # Only regular files may ship: reject symlinks, directories listed as
    # files, and any manifest entry reachable through a symlinked parent.
    local entry parent
    while IFS= read -r entry; do
        [ -n "$entry" ] || continue
        case "$entry" in \#*) continue ;; esac
        if [ -L "$entry" ]; then
            fail "manifest entry is a symlink (rejected): $entry"
        fi
        if [ ! -f "$entry" ]; then
            fail "manifest entry is missing or not a regular file: $entry"
        fi
        parent="$(dirname "$entry")"
        while [ "$parent" != "." ]; do
            if [ -L "$parent" ]; then
                fail "manifest entry reaches through a symlinked parent (rejected): $entry"
            fi
            parent="$(dirname "$parent")"
        done
    done < <(grep -v '^\s*#' "$REPO_ROOT/$MANIFEST" | grep -v '^\s*$')

    # Use the same GNU tar required for packaging, including on minimal runners.
    tar -C "$REPO_ROOT" --no-recursion --verbatim-files-from -cf - -T "$REPO_ROOT/$MANIFEST" \
        | tar -C "$staging" -xf -

    # Checkout-only cross-check: git's view of the tree must be fully
    # classified (manifest or exclude list). Skipped when there is no
    # git repository (gitless clean extraction).
    if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        { git ls-files -z; git ls-files -z --others --exclude-standard; } \
            | tr '\0' '\n' | LC_ALL=C sort -u \
            | awk '
                NR == FNR {
                    if ($0 !~ /^[[:space:]]*(#|$)/) excluded[$0] = 1
                    next
                }
                !($0 in excluded) {
                    for (path in excluded) {
                        if (path ~ /\/$/ && index($0, path) == 1) next
                        if (path ~ /\*$/ && index($0, substr(path, 1, length(path) - 1)) == 1) next
                    }
                    print
                }
            ' "$REPO_ROOT/$EXCLUDE_LIST" - \
            > "$staging/.eligible-files"
        local unexpected
        unexpected="$(LC_ALL=C comm -23 "$staging/.eligible-files" <(LC_ALL=C sort -u "$REPO_ROOT/$MANIFEST"))"
        if [ -n "$unexpected" ]; then
            fail "files present in the tree but neither in $MANIFEST nor excluded via $EXCLUDE_LIST (classify them deliberately):
$unexpected"
        fi
        local missing
        missing="$(LC_ALL=C comm -13 "$staging/.eligible-files" <(LC_ALL=C sort -u "$REPO_ROOT/$MANIFEST"))"
        if [ -n "$missing" ]; then
            fail "manifest lists files that do not exist in the tree (stale manifest?):
$missing"
        fi
        rm -f "$staging/.eligible-files"
    else
        printf 'gitless tree: git cross-check skipped; manifest-only copy still enforces the file list\n'
    fi
}

# Deterministic gzip: sorted members, fixed mtime/owner/group, normalized
# modes, no gzip name/timestamp field.
write_tarball() {
    tar --format=gnu --sort=name --mtime="@$SOURCE_DATE_EPOCH" \
        --owner=0 --group=0 --numeric-owner \
        --mode='u+rwX,go+rX,go-w' \
        -cf - -C "$1" "$2" | gzip -n -9
}

require_clean_tree() {
    cd "$REPO_ROOT"
    # Gitless trees (clean extractions) have no git view to check; the
    # manifest-only staging in stage_candidate still enforces the file list.
    git rev-parse --is-inside-work-tree >/dev/null 2>&1 || return 0
    local untracked
    untracked="$(git ls-files --others --exclude-standard)"
    if [ -n "$untracked" ]; then
        printf 'untracked files (each must be listed in %s to ship):\n%s\n' "$MANIFEST" "$untracked"
    fi
}

cmd_package() {
    local out_dir="${1:-$REPO_ROOT/dist}"
    local version staging check_root
    version="$(resolve_version)"
    local dist_dir="$DIST_NAME-$version"
    local tar_name="$DIST_NAME-$version-source.tar.gz"

    require_clean_tree
    mkdir -p "$out_dir" "$REPO_ROOT/dist"
    staging="$(mktemp -d "$REPO_ROOT/dist/stage.XXXXXX")"
    stage_candidate "$staging/$dist_dir"

    local tar_path="$out_dir/$tar_name"
    write_tarball "$staging" "$dist_dir" > "$tar_path"

    # --- Proof 1: the tarball contains exactly the manifest files ---
    local members allowlisted
    members="$(tar -tzf "$tar_path" | grep -v '/$' | sed "s|^$dist_dir/||" | sort)"
    allowlisted="$(cd "$staging/$dist_dir" && find . -mindepth 1 \( -type f -o -type l \) -printf '%P\n' | sort)"
    if [ "$members" != "$allowlisted" ]; then
        fail "tarball members differ from staged manifest files"
    fi

    # --- Proof 2: byte-identical rebuild from two different parent paths ---
    check_root="$(mktemp -d "$REPO_ROOT/dist/pathcheck.XXXXXX")"
    local a="$check_root/first"
    local b="$check_root/a-much-longer-alternative-parent-path"
    mkdir -p "$a" "$b"
    tar -xzf "$tar_path" -C "$a"
    tar -xzf "$tar_path" -C "$b"
    write_tarball "$a" "$dist_dir" > "$check_root/rebuild-a.tar.gz"
    write_tarball "$b" "$dist_dir" > "$check_root/rebuild-b.tar.gz"

    local h1 h2 h3
    h1="$(sha256sum "$tar_path" | cut -d' ' -f1)"
    h2="$(sha256sum "$check_root/rebuild-a.tar.gz" | cut -d' ' -f1)"
    h3="$(sha256sum "$check_root/rebuild-b.tar.gz" | cut -d' ' -f1)"
    if [ "$h1" != "$h2" ] || [ "$h1" != "$h3" ]; then
        fail "path-independence proof failed: $h1 / $h2 / $h3"
    fi
    rm -rf "$check_root" "$staging"

    # --- Atomic checksums entry for the candidate artifacts ---
    write_checksums "$out_dir"

    printf 'candidate tarball : %s\n' "$tar_path"
    printf 'sha256            : %s\n' "$h1"
    printf 'members           : %s files, exactly the packaging/candidate-manifest.txt list\n' \
        "$(tar -tzf "$tar_path" | grep -vc '/$')"
    printf 'path-independence : identical bytes rebuilt from two different parent paths\n'
}

cmd_check_wheel() {
    local out_dir="${1:-$REPO_ROOT/dist}"
    local version work build_py
    cd "$REPO_ROOT"
    version="$(resolve_version)"
    mkdir -p "$out_dir" "$REPO_ROOT/dist"
    work="$(mktemp -d "$REPO_ROOT/dist/wheelcheck.XXXXXX")"
    mkdir "$work/project" "$work/wheel" "$work/installed" "$work/buildenv"

    # Build the wheel with the backend pinned in pyproject.toml
    # (build-system.requires), not whatever setuptools happens to be
    # installed in the ambient environment.
    local pinned_setuptools
    pinned_setuptools="$("$PYTHON_BIN" - "$REPO_ROOT/pyproject.toml" <<'PY'
import sys, tomllib
with open(sys.argv[1], "rb") as handle:
    requires = tomllib.load(handle)["build-system"]["requires"]
print(next(r for r in requires if r.lower().startswith("setuptools")))
PY
)"
    "$PYTHON_BIN" -m venv "$work/buildenv"
    "$work/buildenv/bin/pip" install --quiet --disable-pip-version-check "$pinned_setuptools"
    build_py="$work/buildenv/bin/python"
    printf 'wheel backend: %s (pinned in pyproject.toml)\n' "$pinned_setuptools"

    # Candidate source only: the same paths the tarball carries.
    stage_candidate "$work/project"

    ( cd "$work/project" && "$build_py" - "$work/wheel" <<'PY'
import sys
from setuptools.build_meta import build_wheel
build_wheel(sys.argv[1])
PY
    )

    local wheel
    wheel="$(printf '%s\n' "$work"/wheel/*.whl)"
    [ -f "$wheel" ] || fail "wheel build produced no wheel"
    [ "$(printf '%s\n' "$work"/wheel/*.whl | wc -l)" -eq 1 ] || fail "expected exactly one wheel"

    "$PYTHON_BIN" - "$wheel" "$work/installed" "$REPO_ROOT" <<'PY'
import sys
from pathlib import Path
from zipfile import ZipFile

wheel, installed, repo_root = sys.argv[1], sys.argv[2], sys.argv[3]
with ZipFile(wheel) as archive:
    names = archive.namelist()
    manifest = (Path(repo_root) / "packaging/candidate-manifest.txt").read_text().splitlines()
    expected = {name.removeprefix("src/") for name in manifest
                if name.startswith("src/password_hub/")}
    packaged = {name for name in names if name.startswith("password_hub/")}
    assert packaged == expected, (
        f"wheel package differs from release manifest: extra={sorted(packaged - expected)}, "
        f"missing={sorted(expected - packaged)}"
    )
    # Packaged Help and assets must be inside the wheel, byte-exact.
    for member in (
        "password_hub/data/help.md",
        "password_hub/templates/help.html",
        "password_hub/static/fonts/font-licenses.txt",
        "password_hub/static/mdi/LICENSE",
        "password_hub/static/mdi/Apache-2.0",
    ):
        assert member in names, f"missing from wheel: {member}"
        source = Path(repo_root) / member.replace("password_hub/", "src/password_hub/", 1)
        assert archive.read(member) == source.read_bytes(), f"byte drift: {member}"
    archive.extractall(installed)
print("wheel: Help, template and licence assets present and byte-exact")
PY

    # Serve /help from the wheel alone: no source tree on the path.
    ( cd "$work/installed" && PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$work/installed" \
        "$PYTHON_BIN" - <<'PY'
from pathlib import Path
from tempfile import TemporaryDirectory

from fastapi.testclient import TestClient
from password_hub.app import create_app
from password_hub.hub_state import AppConfig

with TemporaryDirectory() as root:
    app = create_app(config=AppConfig(db_path=Path(root) / "synthetic.db", secure_cookies=False))
    with TestClient(app) as client:
        response = client.get("/help")
        assert response.status_code == 200, response.status_code
        assert "data-copy-target=" in response.text
print("wheel-only import serves offline /help before bootstrap with copy controls")
PY
    )
    rm -rf "$work"
}

cmd_verify() {
    cd "$REPO_ROOT"
    mkdir -p dist

    printf '== ruff ==\n'
    "$PYTHON_BIN" -m ruff check .
    printf '== mypy (strict) ==\n'
    "$PYTHON_BIN" -m mypy src tests
    printf '== pytest ==\n'
    # shellcheck disable=SC2086  # PYTEST_ARGS is intentionally word-split
    "$PYTHON_BIN" -m pytest --disable-warnings -o addopts='' -q ${PYTEST_ARGS:-}
}

cmd_image() {
    local out_dir="${1:-$REPO_ROOT/dist}"
    local version tag extract stem
    cd "$REPO_ROOT"
    version="$(resolve_version)"
    # Exact versioned archive selection: never "the first archive found".
    local tar_path="$out_dir/$DIST_NAME-$version-source.tar.gz"
    if [ -z "${TARBALL:-}" ]; then
        [ -f "$tar_path" ] || fail "candidate tarball $tar_path not found; run 'package' first."
    else
        tar_path="$TARBALL"
        [ -f "$tar_path" ] || fail "TARBALL=$TARBALL does not exist"
    fi

    local candidate="${GPH_CANDIDATE_ID:-local-candidate}"
    [[ "$candidate" =~ ^[a-z0-9][a-z0-9.-]{0,89}$ ]] || fail "Invalid candidate identifier"
    tag="$IMAGE_BASE:$version-$candidate"
    stem="$(basename "$tar_path")"
    stem="${stem%-source.tar.gz}"
    extract="$(mktemp -d)"

    # The image is built ONLY from the extracted candidate tarball, whose
    # content is exactly the allowlisted manifest — never from a working
    # tree, so no untracked or unlisted file can reach the build context.
    tar -xzf "$tar_path" -C "$extract"
    local dist_dir="$extract/$stem"
    [ -f "$dist_dir/Dockerfile" ] || fail "extracted candidate has no Dockerfile"

    # Do not embed checkout locators or BuildKit attestations in a local archive.
    tar -C "$dist_dir" -cf - . | BUILDX_GIT_INFO=false BUILDX_GIT_LABELS=false \
        docker build --pull --no-cache --provenance=false --sbom=false -t "$tag" -

    # Verify the installed package, not just the build context. A stale or
    # unexpected packaged file must stop the release before the image is saved.
    "$PYTHON_BIN" - "$dist_dir" <<'PY' | docker run --rm --network none --read-only \
        -i --entrypoint /opt/venv/bin/python "$tag" -c '
import hashlib, importlib.util, json, sys
from pathlib import Path
expected = json.load(sys.stdin)
spec = importlib.util.find_spec("password_hub")
assert spec is not None and spec.origin is not None
root = Path(spec.origin).parent
actual = {str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
          for path in root.rglob("*") if path.is_file() and "__pycache__" not in path.parts}
assert actual == expected, "Installed package differs from candidate source: " + repr(
    sorted(name for name in actual.keys() | expected.keys()
           if actual.get(name) != expected.get(name)))
print("image package: every source file and asset matches the candidate byte-for-byte")
'
import hashlib, json, sys
from pathlib import Path
root = Path(sys.argv[1])
prefix = "src/password_hub/"
manifest = (root / "packaging/candidate-manifest.txt").read_text().splitlines()
print(json.dumps({name.removeprefix(prefix): hashlib.sha256((root / name).read_bytes()).hexdigest()
                  for name in manifest if name.startswith(prefix)}))
PY

    local archive="$out_dir/$stem-$candidate-docker-archive.tar"
    docker save "$tag" -o "$archive"
    write_checksums "$out_dir"

    printf 'image tag         : %s\n' "$tag"
    printf 'image archive     : %s\n' "$archive"
    printf 'archive sha256    : %s\n' "$(sha256sum "$archive" | cut -d' ' -f1)"
    docker image inspect "$tag" --format 'image id          : {{.Id}}
created           : {{.Created}}
arch              : {{.Architecture}}/{{.Os}}'
    rm -rf "$extract"
}

# Rewrite the candidate checksums file atomically from the artifacts
# actually present in the output directory — idempotent, never appended.
write_checksums() {
    local out_dir="$1"
    local tmp
    tmp="$(mktemp "$out_dir/candidate-SHA256SUMS.XXXXXX")"
    local artifact
    : > "$tmp"
    for artifact in "$out_dir"/*-source.tar.gz "$out_dir"/*-docker-archive.tar; do
        [ -f "$artifact" ] || continue
        ( cd "$out_dir" && sha256sum "$(basename "$artifact")" ) >> "$tmp"
    done
    [ -s "$tmp" ] || { rm -f "$tmp"; fail "no candidate artifacts found to checksum in $out_dir"; }
    mv -f "$tmp" "$out_dir/candidate-SHA256SUMS"
}

usage() {
    sed -n '2,24p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
    exit 0
}

case "${1:-}" in
    verify)      shift; cmd_verify "$@" ;;
    check-wheel) shift; cmd_check_wheel "$@" ;;
    package)     shift; cmd_package "$@" ;;
    image)       shift; cmd_image "$@" ;;
    all)         shift; out="${1:-$REPO_ROOT/dist}"; cmd_package "$out"; cmd_image "$out" ;;
    -h|--help|help) usage ;;
    *) usage ;;
esac
