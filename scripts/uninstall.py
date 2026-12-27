"""Safely remove a Zeek Hunt installation and optionally its managed data."""

from __future__ import annotations

import argparse
import errno
import json
import os
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

_UNIT_PATH = Path("/etc/systemd/system/zeek-hunt.service")
_CONVERT_SERVICE_PATH = Path("/etc/systemd/system/zeek-hunt-convert.service")
_CONVERT_TIMER_PATH = Path("/etc/systemd/system/zeek-hunt-convert.timer")
_SERVICE_ENV = Path("/etc/zeek-hunt/service.env")
_MANAGED_UNITS = (
    (_UNIT_PATH, "zeek-hunt.service", "Description=Zeek Hunt authenticated MCP service"),
    (
        _CONVERT_SERVICE_PATH,
        "zeek-hunt-convert.service",
        "Description=Convert rotated Zeek logs to Parquet",
    ),
    (
        _CONVERT_TIMER_PATH,
        "zeek-hunt-convert.timer",
        "Description=Hourly conversion of rotated Zeek logs",
    ),
)
_ALLOWED_ROOT_ENTRIES = {
    "current",
    "versions",
    "install.sh",
    "uninstall.sh",
    "uninstall.py",
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--prefix",
        type=Path,
        default=Path(os.environ.get("ZEEK_HUNT_INSTALL_ROOT", "/opt/zeek-hunt")),
        help="Versioned application install root.",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=Path(os.environ.get("ZEEK_HUNT_CONFIG", "/etc/zeek-hunt/config.toml")),
        help="Configuration path used only by --purge.",
    )
    parser.add_argument(
        "--purge",
        action="store_true",
        help="Also remove validated configuration and project data after confirmation.",
    )
    args = parser.parse_args()

    try:
        prefix = _validate_install_root(args.prefix)
        _validate_managed_entries(prefix)
        service_settings = _read_service_environment()
        if service_settings and Path(
            service_settings["ZEEK_HUNT_INSTALL_ROOT"]
        ).resolve() != prefix:
            raise ValueError(
                "The installed system service points to a different prefix; "
                "refusing to remove it."
            )
        purge_targets = _purge_targets(args.config) if args.purge else []
        if args.purge:
            _confirm_purge(prefix, purge_targets)

        _remove_service(service_settings)
        _remove_install(prefix)
        if purge_targets:
            _remove_purge_targets(purge_targets)
        print("Zeek Hunt program and service removed.")
        if args.purge:
            print("Validated configuration and project data removed.")
        else:
            print("Configuration and data were preserved.")
        return 0
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"zeek-hunt uninstall: {error}", file=sys.stderr)
        return 1


def _validate_install_root(path: Path) -> Path:
    if not path.is_absolute() or path == Path("/"):
        raise ValueError("Install prefix must be an absolute non-root path.")
    if path.is_symlink():
        raise ValueError("Install prefix must not be a symbolic link.")
    resolved = path.resolve()
    protected = (Path.home().resolve(), Path("/home"), Path("/Users"), Path("/root"))
    if resolved == Path("/") or any(
        resolved == item or item.is_relative_to(resolved) for item in protected
    ):
        raise ValueError("Refusing to uninstall from a protected directory.")
    if not resolved.is_dir():
        raise FileNotFoundError(f"Install prefix does not exist: {resolved}")
    return resolved


def _validate_managed_entries(prefix: Path) -> None:
    entries = set(os.listdir(prefix))
    unexpected = entries - _ALLOWED_ROOT_ENTRIES
    if unexpected:
        raise ValueError(
            f"Install prefix contains unmanaged entries: {sorted(unexpected)}"
        )
    versions = prefix / "versions"
    if versions.is_symlink() or not versions.is_dir():
        raise ValueError("Install prefix has no safe managed versions directory.")
    for release in versions.iterdir():
        if release.is_symlink() or not release.is_dir():
            raise ValueError(f"Unmanaged version entry: {release}")
        manifest = release / "manifest.json"
        if manifest.is_symlink() or not manifest.is_file():
            raise ValueError(f"Unmanaged version directory: {release}")
        import_id = json.loads(manifest.read_text(encoding="utf-8")).get("release_id")
        if import_id != release.name:
            raise ValueError(f"Version manifest does not match directory: {release}")
    current = prefix / "current"
    if current.is_symlink():
        target = os.readlink(current)
        if (
            not target.startswith("versions/")
            or (prefix / target).parent != versions
            or not (prefix / target).is_dir()
        ):
            raise ValueError(f"Current symlink points outside managed versions: {target}")
    elif current.exists():
        raise ValueError("Current install path is not a symbolic link.")


def _read_service_environment() -> dict[str, str]:
    if not _SERVICE_ENV.exists():
        if any(path.exists() or path.is_symlink() for path, _, _ in _MANAGED_UNITS):
            raise ValueError(
                "Systemd unit exists without its managed environment file; "
                "inspect it before uninstalling."
            )
        return {}
    if _SERVICE_ENV.is_symlink() or not _SERVICE_ENV.is_file():
        raise ValueError("Service environment path is not a regular file.")
    settings: dict[str, str] = {}
    for line in _SERVICE_ENV.read_text(encoding="utf-8").splitlines():
        key, separator, value = line.partition("=")
        if not separator or key not in {
            "ZEEK_HUNT_INSTALL_ROOT",
            "ZEEK_HUNT_CONFIG",
            "ZEEK_HUNT_STATE_DIR",
        }:
            raise ValueError("Service environment file contains an invalid setting.")
        if not value.startswith("/") or any(char in value for char in "\r\n\t \"'"):
            raise ValueError("Service environment file contains an unsafe path.")
        settings[key] = value
    if "ZEEK_HUNT_INSTALL_ROOT" not in settings:
        raise ValueError("Service environment file has no install root.")
    return settings


def _purge_targets(config_path: Path) -> list[Path]:
    if not config_path.is_absolute() or config_path == Path("/"):
        raise ValueError("Purge configuration path must be absolute and specific.")
    config_path = _validate_exact_target(config_path, "config.toml")
    targets: list[Path] = [config_path] if config_path.exists() else []
    if not config_path.exists():
        return targets
    settings = tomllib.loads(config_path.read_text(encoding="utf-8"))
    if not isinstance(settings, dict):
        raise ValueError("Purge configuration must contain a TOML table.")
    paths = settings.get("paths", {})
    security = settings.get("security", {})
    audit = settings.get("audit", {})
    if not all(isinstance(section, dict) for section in (paths, security, audit)):
        raise ValueError("Purge configuration sections must be TOML tables.")
    zeek_log_dir = _config_path(paths.get("zeek_log_dir"), "paths.zeek_log_dir")
    parquet_dir = _config_path(paths.get("parquet_dir"), "paths.parquet_dir")
    logs = _resolved_no_symlinks(zeek_log_dir)
    parquet = _validate_exact_target(parquet_dir, "parquet")
    if parquet.exists():
        if not parquet.is_dir():
            raise ValueError(f"Configured Parquet purge target is not a directory: {parquet}")
        _protect_source_logs(parquet, logs)
        targets.append(parquet)
    token_value = security.get("token_file")
    if token_value is not None:
        token_file = _validate_exact_target(
            _config_path(token_value, "security.token_file"),
            "tokens.sqlite3",
        )
        if token_file.exists():
            if not token_file.is_file():
                raise ValueError(f"Token purge target is not a regular file: {token_file}")
            targets.append(token_file)
    audit_value = audit.get("log_file")
    if audit_value is not None:
        audit_file = _validate_exact_target(
            _config_path(audit_value, "audit.log_file"),
            "audit.jsonl",
        )
        if audit_file.exists():
            if not audit_file.is_file():
                raise ValueError(f"Audit purge target is not a regular file: {audit_file}")
            targets.append(audit_file)
            for backup in audit_file.parent.glob(f"{audit_file.name}.*"):
                if backup.is_symlink() or not backup.is_file():
                    raise ValueError(f"Unsafe audit backup path: {backup}")
                targets.append(backup)
    unique_targets = list(dict.fromkeys(targets))
    for target in unique_targets:
        _protect_source_logs(target, logs)
    return unique_targets


def _config_path(value: object, key: str) -> Path:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Configuration must define {key} as an absolute path.")
    path = Path(value).expanduser()
    if not path.is_absolute():
        raise ValueError(f"Configuration path {key} must be absolute.")
    return path


def _validate_exact_target(path: Path, name: str) -> Path:
    if not path.is_absolute() or path.name != name or path.parent == Path("/"):
        raise ValueError(
            f"Purge target must be a specific, named {name} path: {path}"
        )
    resolved = _resolved_no_symlinks(path)
    if resolved == Path("/") or resolved == Path.home():
        raise ValueError(f"Refusing to purge protected path: {resolved}")
    return resolved


def _resolved_no_symlinks(path: Path) -> Path:
    absolute = path if path.is_absolute() else Path.cwd() / path
    for component in (absolute, *absolute.parents):
        if component.is_symlink():
            raise ValueError(f"Purge paths cannot contain symbolic links: {component}")
    return absolute.resolve()


def _protect_source_logs(target: Path, logs: Path) -> None:
    if target == logs or target.is_relative_to(logs) or logs.is_relative_to(target):
        raise ValueError(
            f"Refusing to remove a path that contains or overlaps Zeek source logs: {target}"
        )


def _confirm_purge(prefix: Path, targets: list[Path]) -> None:
    print("The following configured targets will be permanently removed:")
    print(f"  application: {prefix}")
    for target in targets:
        print(f"  {target}")
    if input("Type PURGE to confirm: ").strip() != "PURGE":
        raise ValueError("Purge not confirmed; no files were removed.")


def _remove_service(settings: dict[str, str]) -> None:
    if not settings:
        return
    if os.geteuid() != 0:
        raise PermissionError("Run uninstall with sudo to remove the system service.")
    installed_units: list[tuple[Path, str, str]] = []
    for path, unit_name, description in _MANAGED_UNITS:
        if path.is_symlink():
            raise ValueError(f"Systemd unit path must not be a symbolic link: {path}")
        if not path.exists():
            continue
        if not path.is_file():
            raise ValueError(f"Systemd unit path is not a regular file: {path}")
        if description not in path.read_text(encoding="utf-8"):
            raise ValueError(f"Systemd unit does not match the managed unit: {path}")
        installed_units.append((path, unit_name, description))
    if installed_units:
        if shutil.which("systemctl") is None:
            raise FileNotFoundError("systemctl is required to remove the service.")
        for _, unit_name, _ in reversed(installed_units):
            if subprocess.run(
                ["systemctl", "is-active", "--quiet", unit_name],
                check=False,
            ).returncode == 0:
                subprocess.run(["systemctl", "stop", unit_name], check=True)
        for _, unit_name, _ in reversed(installed_units):
            if subprocess.run(
                ["systemctl", "is-enabled", "--quiet", unit_name],
                check=False,
            ).returncode == 0:
                subprocess.run(["systemctl", "disable", unit_name], check=True)
        for path, _, _ in installed_units:
            path.unlink()
        subprocess.run(["systemctl", "daemon-reload"], check=True)
    if _SERVICE_ENV.exists():
        _SERVICE_ENV.unlink()


def _remove_install(prefix: Path) -> None:
    current = prefix / "current"
    if current.is_symlink():
        current.unlink()
    versions = prefix / "versions"
    for release in versions.iterdir():
        shutil.rmtree(release)
    versions.rmdir()
    for filename in (
        "install.sh",
        "uninstall.sh",
        "uninstall.py",
    ):
        (prefix / filename).unlink(missing_ok=True)
    prefix.rmdir()


def _remove_purge_targets(targets: list[Path]) -> None:
    for target in sorted(targets, key=lambda item: len(item.parts), reverse=True):
        if target.is_symlink():
            raise ValueError(f"Refusing to remove a symbolic link: {target}")
        if target.is_dir():
            shutil.rmtree(target)
        elif target.exists():
            if not target.is_file():
                raise ValueError(f"Purge target is not a regular file: {target}")
            target.unlink()


if __name__ == "__main__":
    raise SystemExit(main())
