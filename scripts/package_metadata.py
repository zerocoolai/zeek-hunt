"""Create verified, platform-specific metadata for offline release bundles."""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import re
import sys
import sysconfig
import tomllib
import zipfile
from email import message_from_bytes
from pathlib import Path
from typing import Any


def main() -> int:
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)

    pins = commands.add_parser("pins")
    pins.add_argument("output", type=Path)
    pins.add_argument("--project-name", required=True)

    lock = commands.add_parser("hash-lock")
    lock.add_argument("wheel_dir", type=Path)
    lock.add_argument("pins_file", type=Path)
    lock.add_argument("output", type=Path)
    lock.add_argument("--project-name", required=True)
    lock.add_argument("--project-version", required=True)

    manifest = commands.add_parser("manifest")
    manifest.add_argument("root", type=Path)
    manifest.add_argument("release_id")
    args = parser.parse_args()

    if args.command == "pins":
        return _write_pins(args.output, args.project_name)
    if args.command == "hash-lock":
        return _write_hash_lock(
            args.wheel_dir,
            args.pins_file,
            args.output,
            args.project_name,
            args.project_version,
        )
    _write_manifest(args.root, args.release_id)
    return 0


def _write_pins(output: Path, project_name: str) -> int:
    import json as json_module
    import subprocess

    installed = json_module.loads(
        subprocess.check_output(
            [sys.executable, "-m", "pip", "list", "--format=json"],
            text=True,
        )
    )
    excluded = {_canonical(project_name), "pip", "setuptools", "wheel"}
    pins = sorted(
        (
            f"{_canonical(item['name'])}=={item['version']}"
            for item in installed
            if _canonical(item["name"]) not in excluded
        ),
        key=str.lower,
    )
    if not pins:
        raise ValueError("No runtime dependencies were found in the build environment.")
    output.write_text("\n".join(pins) + "\n", encoding="utf-8")
    return 0


def _write_hash_lock(
    wheel_dir: Path,
    pins_file: Path,
    output: Path,
    project_name: str,
    project_version: str,
) -> int:
    expected: dict[str, str] = {}
    for line in pins_file.read_text(encoding="utf-8").splitlines():
        name, separator, version = line.partition("==")
        if not separator or not name or not version:
            raise ValueError(f"Invalid pinned requirement: {line!r}")
        expected[_canonical(name)] = version
    project_name = _canonical(project_name)
    if project_name in expected:
        raise ValueError("The project must not be included in the dependency pins.")
    expected[project_name] = project_version

    wheels: dict[str, tuple[str, Path]] = {}
    for wheel in sorted(wheel_dir.glob("*.whl")):
        name, version = _wheel_identity(wheel)
        canonical_name = _canonical(name)
        if canonical_name in wheels:
            raise ValueError(f"Multiple wheels found for {name}=={version}.")
        wheels[canonical_name] = (version, wheel)

    if set(expected) != set(wheels):
        missing = sorted(set(expected) - set(wheels))
        unexpected = sorted(set(wheels) - set(expected))
        raise ValueError(
            f"Wheelhouse mismatch; missing={missing}, unexpected={unexpected}."
        )
    lines: list[str] = []
    for name in sorted(expected):
        version, wheel = wheels[name]
        if version != expected[name]:
            raise ValueError(
                f"Expected {name}=={expected[name]}, found wheel version {version}."
            )
        digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
        lines.append(f"{name}=={version} --hash=sha256:{digest}")
    output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return 0


def _wheel_identity(wheel: Path) -> tuple[str, str]:
    with zipfile.ZipFile(wheel) as archive:
        metadata_files = [
            item for item in archive.namelist() if item.endswith(".dist-info/METADATA")
        ]
        if len(metadata_files) != 1:
            raise ValueError(f"Invalid wheel metadata: {wheel.name}")
        metadata = message_from_bytes(archive.read(metadata_files[0]))
    name = metadata.get("Name")
    version = metadata.get("Version")
    if not name or not version:
        raise ValueError(f"Wheel has no Name or Version metadata: {wheel.name}")
    return name, version


def _write_manifest(root: Path, release_id: str) -> None:
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    system = platform.system().lower()
    os_id = system
    os_version = platform.release()
    if system == "linux":
        release = platform.freedesktop_os_release()
        os_id = release.get("ID", "linux")
        os_version = release.get("VERSION_ID", platform.release())
    elif system == "darwin":
        os_id = "macos"
        os_version = platform.mac_ver()[0] or platform.release()
    manifest: dict[str, Any] = {
        "name": project["project"]["name"],
        "version": project["project"]["version"],
        "release_id": release_id,
        "os_id": os_id.lower(),
        "os_version": os_version,
        "machine": platform.machine().lower(),
        "python": f"{sys.version_info.major}.{sys.version_info.minor}",
        "python_implementation": platform.python_implementation(),
        "python_platform": sysconfig.get_platform(),
    }
    (root / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def _canonical(value: str) -> str:
    return re.sub(r"[-_.]+", "-", value).lower()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as error:
        print(f"package metadata: {error}", file=sys.stderr)
        raise SystemExit(1) from error
