"""Structured, rotating audit logs for MCP tool calls."""

from __future__ import annotations

import json
import logging
import os
import re
import stat
import sys
from collections.abc import Mapping
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any


_MAX_LOG_BYTES = 10 * 1024 * 1024
_BACKUP_COUNT = 10
_TOKEN_VALUE = re.compile(
    r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])"
)
_SENSITIVE_KEY_PARTS = (
    "accesskey",
    "apikey",
    "auth",
    "authorization",
    "bearer",
    "credential",
    "password",
    "privatekey",
    "secret",
    "token",
)


class AuditLogError(OSError):
    """Raised when an audit event cannot be safely persisted."""


class _StrictRotatingFileHandler(RotatingFileHandler):
    def _open(self):
        if os.name != "nt":
            _create_private_file(self.baseFilename)
        return super()._open()

    def handleError(self, record: logging.LogRecord) -> None:
        error = sys.exc_info()[1]
        raise AuditLogError("Unable to write the MCP audit log.") from error


class AuditLog:
    """Write JSONL audit events and rotate them at a bounded size."""

    def __init__(
        self,
        path: str | Path,
    ) -> None:
        self.path = Path(path).expanduser()
        self._validate_directory_permissions()
        self._prepare_file()
        self.validate_permissions()
        self._logger = logging.Logger(
            f"zeek_hunt.audit.{id(self)}",
            level=logging.INFO,
        )
        self._logger.propagate = False
        self._handler = _StrictRotatingFileHandler(
            self.path,
            maxBytes=_MAX_LOG_BYTES,
            backupCount=_BACKUP_COUNT,
            encoding="utf-8",
        )
        self._handler.setFormatter(logging.Formatter("%(message)s"))
        self._logger.addHandler(self._handler)

    def write(
        self,
        *,
        user: str,
        tool: str,
        parameters: Mapping[str, Any],
        result_count: int,
        outcome: str,
        error_type: str | None = None,
    ) -> None:
        if result_count < 0:
            raise ValueError("Audit result_count must not be negative.")
        event: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "user": user,
            "tool": tool,
            "parameters": _redact(parameters),
            "result_count": result_count,
            "outcome": outcome,
        }
        if error_type is not None:
            event["error_type"] = error_type
        self._logger.info(
            json.dumps(event, sort_keys=True, separators=(",", ":"), default=str)
        )

    def validate_permissions(self) -> None:
        if os.name == "nt":
            return
        file_stat = self.path.stat()
        if file_stat.st_uid != os.geteuid():
            raise PermissionError(
                "The MCP audit log must be owned by the service account."
            )
        if stat.S_IMODE(file_stat.st_mode) != 0o640:
            raise PermissionError(
                "The MCP audit log must have mode 0640 "
                "(owner read/write, service-group read only)."
            )

    def _validate_directory_permissions(self) -> None:
        parent = self.path.parent
        if not parent.is_dir():
            raise FileNotFoundError(
                f"Audit log parent directory does not exist: {parent}"
            )
        if os.name == "nt":
            return
        directories = (parent, *parent.parents)
        for directory in directories:
            if directory.is_symlink():
                raise AuditLogError(
                    "The audit log path must not contain symbolic links."
                )
            directory_stat = directory.stat()
            directory_mode = stat.S_IMODE(directory_stat.st_mode)
            if directory == parent and directory_stat.st_uid != os.geteuid():
                raise PermissionError(
                    "The audit log directory must be owned by the service account."
                )
            writable_by_others = directory_mode & (
                stat.S_IWGRP | stat.S_IWOTH
            )
            if writable_by_others and not directory_mode & stat.S_ISVTX:
                raise PermissionError(
                    "The audit log path must not include group- or "
                    "world-writable directories without the sticky bit."
                )

    def close(self) -> None:
        self._logger.removeHandler(self._handler)
        self._handler.close()

    def _prepare_file(self) -> None:
        if self.path.is_symlink():
            raise AuditLogError("The audit log must not be a symbolic link.")
        _create_private_file(self.path)
        if not self.path.is_file():
            raise AuditLogError("Audit log path must refer to a regular file.")


def _redact(value: Any, key: str = "") -> Any:
    normalized_key = "".join(
        character for character in key.lower() if character.isalnum()
    )
    if any(part in normalized_key for part in _SENSITIVE_KEY_PARTS):
        return "[REDACTED]"
    if isinstance(value, Mapping):
        return {
            str(child_key): _redact(child_value, str(child_key))
            for child_key, child_value in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_redact(item) for item in value]
    if isinstance(value, str) and _TOKEN_VALUE.search(value):
        return "[REDACTED]"
    return value


def _create_private_file(path: str | Path) -> None:
    try:
        file_descriptor = os.open(
            path,
            os.O_CREAT | os.O_EXCL | os.O_WRONLY,
            0o640,
        )
    except FileExistsError:
        return
    os.close(file_descriptor)
    if os.name != "nt":
        os.chmod(path, 0o640)
