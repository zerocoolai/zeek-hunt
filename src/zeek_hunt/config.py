"""Configuration loading for Zeek Hunt."""

from __future__ import annotations

import os
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class AppConfig:
    zeek_log_dir: Path
    parquet_dir: Path
    retention_days: int = 90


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

    return AppConfig(
        zeek_log_dir=zeek_log_dir,
        parquet_dir=parquet_dir,
        retention_days=retention_days,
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
