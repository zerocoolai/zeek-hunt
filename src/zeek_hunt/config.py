"""Configuration loading for Zeek Hunt."""

from __future__ import annotations

import os
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from ipaddress import ip_address
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


@dataclass(frozen=True)
class AppConfig:
    zeek_log_dir: Path
    parquet_dir: Path
    retention_days: int = 90
    token_store_path: Path | None = None
    audit_log_path: Path | None = None
    mcp_host: str = "127.0.0.1"
    mcp_port: int = 3141
    public_url: str | None = None
    min_free_disk_percent: int = 10

    def __post_init__(self) -> None:
        object.__setattr__(self, "mcp_host", _loopback_host(self.mcp_host))
        object.__setattr__(self, "mcp_port", _positive_port(self.mcp_port))
        object.__setattr__(self, "public_url", _https_public_url(self.public_url))
        object.__setattr__(
            self,
            "min_free_disk_percent",
            _positive_percent(self.min_free_disk_percent),
        )


def load_config(
    config_path: str | Path | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> AppConfig:
    """Load TOML configuration, with environment variables taking precedence."""
    env = os.environ if environ is None else environ
    selected_path = config_path if config_path is not None else env.get("ZEEK_HUNT_CONFIG")
    settings: dict[str, Any] = {}

    if selected_path is not None:
        if not str(selected_path).strip():
            raise ValueError("ZEEK_HUNT_CONFIG must not be empty.")
        with Path(selected_path).expanduser().open("rb") as config_file:
            settings = tomllib.load(config_file)
        if not isinstance(settings, dict):
            raise ValueError("The configuration file must contain a TOML table.")

    paths = _section(settings, "paths")
    storage = _section(settings, "storage")
    security = _section(settings, "security")
    audit = _section(settings, "audit")
    server = _section(settings, "server")

    zeek_log_dir = _required_path(
        env.get("ZEEK_LOG_DIR", paths.get("zeek_log_dir")),
        "paths.zeek_log_dir or ZEEK_LOG_DIR",
    )
    parquet_dir = _required_path(
        env.get("PARQUET_DIR", paths.get("parquet_dir")),
        "paths.parquet_dir or PARQUET_DIR",
    )

    retention_value: Any = env.get(
        "RETENTION_DAYS", storage.get("retention_days", 90)
    )
    if isinstance(retention_value, bool):
        raise ValueError("RETENTION_DAYS must be a positive integer.")
    if isinstance(retention_value, int):
        retention_days = retention_value
    elif (
        isinstance(retention_value, str)
        and retention_value.strip().isascii()
        and retention_value.strip().isdecimal()
    ):
        retention_days = int(retention_value)
    else:
        raise ValueError("RETENTION_DAYS must be a positive integer.")
    if retention_days < 1:
        raise ValueError("RETENTION_DAYS must be a positive integer.")
    min_free_disk_percent = _positive_percent(
        env.get(
            "MIN_FREE_DISK_PERCENT",
            storage.get("min_free_percent", 10),
        )
    )

    token_store_path = _optional_path(
        env.get("ZEEK_HUNT_TOKEN_FILE", security.get("token_file")),
        "security.token_file or ZEEK_HUNT_TOKEN_FILE",
    )
    audit_log_path = _optional_path(
        env.get("ZEEK_HUNT_AUDIT_LOG", audit.get("log_file")),
        "audit.log_file or ZEEK_HUNT_AUDIT_LOG",
    )
    mcp_host = env.get("ZEEK_HUNT_HOST", server.get("host", "127.0.0.1"))
    mcp_port = env.get("ZEEK_HUNT_PORT", server.get("port", 3141))
    public_url = env.get("ZEEK_HUNT_PUBLIC_URL", server.get("public_url"))

    return AppConfig(
        zeek_log_dir=zeek_log_dir,
        parquet_dir=parquet_dir,
        retention_days=retention_days,
        token_store_path=token_store_path,
        audit_log_path=audit_log_path,
        mcp_host=mcp_host,
        mcp_port=mcp_port,
        public_url=public_url,
        min_free_disk_percent=min_free_disk_percent,
    )


def _section(settings: dict[str, Any], name: str) -> dict[str, Any]:
    value = settings.get(name, {})
    if not isinstance(value, dict):
        raise ValueError(f"Configuration section [{name}] must be a table.")
    return value


def _required_path(value: Any, setting_name: str) -> Path:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Set {setting_name} in the config file or environment.")
    return Path(value).expanduser()


def _optional_path(value: Any, setting_name: str) -> Path | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{setting_name} must be a non-empty path.")
    return Path(value).expanduser()


def _loopback_host(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("server.host must be localhost or a loopback IP address.")
    host = value.strip()
    if host.lower() == "localhost":
        return host
    try:
        address = ip_address(host)
    except ValueError as error:
        raise ValueError(
            "server.host must be localhost or a loopback IP address."
        ) from error
    if not address.is_loopback:
        raise ValueError("server.host must be a loopback address.")
    return host


def _positive_port(value: Any) -> int:
    if isinstance(value, bool):
        raise ValueError("server.port must be an integer from 1 to 65535.")
    if isinstance(value, int):
        port = value
    elif (
        isinstance(value, str)
        and value.isascii()
        and value.isdecimal()
    ):
        port = int(value)
    else:
        raise ValueError("server.port must be an integer from 1 to 65535.")
    if not 1 <= port <= 65_535:
        raise ValueError("server.port must be an integer from 1 to 65535.")
    return port


def _positive_percent(value: Any) -> int:
    if isinstance(value, bool):
        raise ValueError("storage.min_free_percent must be an integer from 1 to 90.")
    if isinstance(value, int):
        percent = value
    elif isinstance(value, str) and value.strip().isascii() and value.strip().isdecimal():
        percent = int(value.strip())
    else:
        raise ValueError("storage.min_free_percent must be an integer from 1 to 90.")
    if not 1 <= percent <= 90:
        raise ValueError("storage.min_free_percent must be an integer from 1 to 90.")
    return percent


def _https_public_url(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError("server.public_url must be an HTTPS origin.")
    url = value.strip()
    parsed = urlsplit(url)
    try:
        port = parsed.port
    except ValueError as error:
        raise ValueError("server.public_url must contain a valid port.") from error
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.netloc.endswith(":")
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
        or any(character in url for character in "\r\n\t ?#")
        or (port is not None and not 1 <= port <= 65_535)
    ):
        raise ValueError(
            "server.public_url must be an HTTPS origin without credentials, "
            "path, query, or fragment."
        )
    hostname = parsed.hostname.lower()
    try:
        ip_address(hostname)
    except ValueError:
        if (
            len(hostname) > 253
            or any(
                not label
                or len(label) > 63
                or label.startswith("-")
                or label.endswith("-")
                or not label.isascii()
                or not all(character.isalnum() or character == "-" for character in label)
                for label in hostname.rstrip(".").split(".")
            )
        ):
            raise ValueError("server.public_url must contain a valid hostname.")
    if ":" in hostname:
        hostname = f"[{hostname}]"
    authority = hostname if port in (None, 443) else f"{hostname}:{port}"
    return f"https://{authority}"
