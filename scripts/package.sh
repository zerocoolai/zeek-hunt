#!/usr/bin/env bash
set -euo pipefail
unset PYTHONPATH PYTHONHOME

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
repo_root=$(cd -- "$script_dir/.." && pwd -P)
python=${PYTHON:-python3}
output_dir=${ZEEK_HUNT_PACKAGE_DIR:-"$repo_root/dist"}
build_id=${BUILD_ID:-$(date -u +%Y%m%dT%H%M%SZ)}
if [[ "$output_dir" != /* ]]; then
    output_dir="$(pwd -P)/$output_dir"
fi
cd "$repo_root"

if ! command -v "$python" >/dev/null 2>&1; then
    printf 'Python interpreter not found: %s\n' "$python" >&2
    exit 1
fi
if [[ ! "$build_id" =~ ^[A-Za-z0-9._-]+$ ]]; then
    printf 'BUILD_ID may contain only letters, digits, period, underscore, and hyphen.\n' >&2
    exit 2
fi

platform_info=$(
    "$python" - <<'PY'
import platform
import sys
import tomllib
from pathlib import Path

with Path("pyproject.toml").open("rb") as stream:
    version = tomllib.load(stream)["project"]["version"]
system = platform.system().lower()
if system not in {"linux", "darwin"}:
    raise SystemExit("Packages can only be built on Linux or macOS.")
if sys.version_info < (3, 11):
    raise SystemExit("Python 3.11 or newer is required.")
if system == "linux":
    release = platform.freedesktop_os_release()
    os_id = release.get("ID", "linux").lower()
    os_version = release.get("VERSION_ID", platform.release())
else:
    os_id = "macos"
    os_version = platform.mac_ver()[0] or platform.release()
print(version, os_id, os_version, platform.machine().lower(),
      f"{sys.version_info.major}.{sys.version_info.minor}", sep="\t")
PY
)
IFS=$'\t' read -r version os_id os_version machine python_version <<< "$platform_info"
release_id="${version}-${os_id}${os_version}-${machine}-py${python_version//./}-${build_id}"
artifact_name="zeek-hunt-${release_id}"
archive="$output_dir/${artifact_name}.tar.gz"
checksum="$archive.sha256"

if [[ -e "$archive" || -e "$checksum" ]]; then
    printf 'Refusing to overwrite an existing package artifact: %s\n' "$archive" >&2
    exit 1
fi
mkdir -p "$output_dir"
if [[ -L "$output_dir" ]]; then
    printf 'Package output directory must not be a symbolic link: %s\n' "$output_dir" >&2
    exit 1
fi

work_dir=$(mktemp -d "${TMPDIR:-/tmp}/zeek-hunt-package.XXXXXXXX")
trap 'rm -rf "$work_dir"' EXIT
resolver="$work_dir/resolver"
wheelhouse="$work_dir/wheels"
bundle="$work_dir/$artifact_name"
mkdir -p "$wheelhouse" "$bundle"

"$python" -m venv "$resolver"
resolver_python="$resolver/bin/python"
"$resolver_python" -m pip install "$repo_root"
"$resolver_python" "$script_dir/package_metadata.py" pins \
    "$work_dir/requirements-pins.txt" \
    --project-name zeek-hunt
"$resolver_python" -m pip download \
    --only-binary=:all: \
    --no-deps \
    --dest "$wheelhouse" \
    -r "$work_dir/requirements-pins.txt"
"$resolver_python" -m pip wheel \
    --no-deps \
    --wheel-dir "$wheelhouse" \
    "$repo_root"

cp "$repo_root/pyproject.toml" "$bundle/"
cp "$repo_root/config.example.toml" "$bundle/"
cp "$repo_root/README.md" "$bundle/"
cp "$repo_root/CHANGELOG.md" "$bundle/"
cp "$repo_root/spec.md" "$bundle/"
cp "$repo_root/rollout.md" "$bundle/"
cp "$repo_root/LICENSE" "$bundle/"
cp -R "$repo_root/src" "$bundle/"
cp -R "$repo_root/scripts" "$bundle/"
cp -R "$repo_root/deploy" "$bundle/"
cp -R "$wheelhouse" "$bundle/wheels"
find "$bundle" -type d -name __pycache__ -prune -exec rm -rf {} +
find "$bundle" -type f -name '*.pyc' -delete

"$resolver_python" "$bundle/scripts/package_metadata.py" manifest \
    "$bundle" "$release_id"
"$resolver_python" "$bundle/scripts/package_metadata.py" hash-lock \
    "$bundle/wheels" "$work_dir/requirements-pins.txt" \
    "$bundle/requirements-hashed.txt" \
    --project-name zeek-hunt \
    --project-version "$version"

verification="$work_dir/verification"
"$python" -m venv "$verification"
"$verification/bin/python" -m pip install \
    --no-index \
    --find-links "$bundle/wheels" \
    --require-hashes \
    -r "$bundle/requirements-hashed.txt"
"$verification/bin/python" -c \
    'import duckdb, fastmcp, zeek_hunt; print("Offline wheel verification passed.")'

COPYFILE_DISABLE=1 tar -czf "$archive.tmp" -C "$work_dir" "$artifact_name"
mv "$archive.tmp" "$archive"
"$python" - "$archive" "$checksum" <<'PY'
import hashlib
import sys
from pathlib import Path

archive, checksum = map(Path, sys.argv[1:])
hasher = hashlib.sha256()
with archive.open("rb") as stream:
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        hasher.update(block)
digest = hasher.hexdigest()
checksum.write_text(f"{digest}  {archive.name}\n", encoding="ascii")
PY
printf 'Created %s\nChecksum: %s\n' "$archive" "$checksum"
