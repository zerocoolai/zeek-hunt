"""One-time user tokens backed by a hash-only SQLite store."""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import sqlite3
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path


_USERNAME = re.compile(r"[A-Za-z0-9_.@-]{1,64}\Z")
_TOKEN_BYTES = 32
_MAX_TOKEN_LENGTH = 512


@dataclass(frozen=True)
class TokenUser:
    username: str
    created_at: str


class TokenStore:
    """Create, list, revoke, and verify user tokens without storing plaintext."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).expanduser()

    def add_user(self, username: str) -> str:
        """Create a user token and return its plaintext value exactly once."""
        checked_username = _validate_username(username)
        self._prepare_file(create=True)
        token = secrets.token_urlsafe(_TOKEN_BYTES)
        digest = _token_digest(token)
        created_at = datetime.now(timezone.utc).isoformat()
        connection = sqlite3.connect(self.path, timeout=30)
        try:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS tokens ("
                "username TEXT PRIMARY KEY, "
                "token_hash TEXT NOT NULL UNIQUE, "
                "created_at TEXT NOT NULL)"
            )
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                "INSERT INTO tokens (username, token_hash, created_at) "
                "VALUES (?, ?, ?)",
                (checked_username, digest, created_at),
            )
            connection.commit()
        except sqlite3.IntegrityError as error:
            connection.rollback()
            raise TokenStoreError(
                f"A token already exists for {checked_username}."
            ) from error
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()
        return token

    def list_users(self) -> tuple[TokenUser, ...]:
        """List token owners without exposing their token hashes."""
        self._prepare_file(create=False)
        connection = self._connect_readonly()
        try:
            rows = connection.execute(
                "SELECT username, created_at FROM tokens ORDER BY username"
            ).fetchall()
        finally:
            connection.close()
        return tuple(TokenUser(username=row[0], created_at=row[1]) for row in rows)

    def revoke_user(self, username: str) -> bool:
        """Revoke a user's token; return whether a token was removed."""
        checked_username = _validate_username(username)
        self._prepare_file(create=False)
        connection = sqlite3.connect(self.path, timeout=30)
        try:
            connection.execute("BEGIN IMMEDIATE")
            cursor = connection.execute(
                "DELETE FROM tokens WHERE username = ?", (checked_username,)
            )
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()
        return cursor.rowcount == 1

    def lookup_user(self, token: str) -> str | None:
        """Resolve a presented token against the current store contents."""
        if not isinstance(token, str) or not token or len(token) > _MAX_TOKEN_LENGTH:
            return None
        self._prepare_file(create=False)
        presented_hash = _token_digest(token)
        connection = self._connect_readonly()
        try:
            row = connection.execute(
                "SELECT username FROM tokens WHERE token_hash = ?",
                (presented_hash,),
            ).fetchone()
        finally:
            connection.close()
        return row[0] if row is not None else None

    def validate_permissions(self, *, require_root_owner: bool = False) -> None:
        """Validate the POSIX permissions required for an HTTP token store."""
        file_stat = self._prepare_file(create=False)
        if os.name == "nt":
            return
        if require_root_owner and file_stat.st_uid != 0:
            raise PermissionError(
                "The HTTP token store must be owned by root."
            )
        if not os.access(self.path, os.R_OK):
            raise PermissionError("The HTTP service account cannot read the token store.")
        if require_root_owner:
            directories = (self.path.parent, *self.path.parent.parents)
            for directory in directories:
                if directory.is_symlink():
                    raise TokenStoreError(
                        "The token store path must not contain symbolic links."
                    )
                directory_stat = directory.stat()
                if directory_stat.st_uid != 0:
                    raise PermissionError(
                        "The HTTP token store path must be under root-owned "
                        "directories."
                    )
                directory_mode = stat.S_IMODE(directory_stat.st_mode)
                writable_by_others = directory_mode & (
                    stat.S_IWGRP | stat.S_IWOTH
                )
                if writable_by_others and not directory_mode & stat.S_ISVTX:
                    raise PermissionError(
                        "The HTTP token store path must not include group- or "
                        "world-writable directories without the sticky bit."
                    )

    def _prepare_file(self, *, create: bool) -> os.stat_result:
        if self.path.is_symlink():
            raise TokenStoreError("The token store must not be a symbolic link.")
        if not self.path.exists():
            if not create:
                raise FileNotFoundError(f"Token store does not exist: {self.path}")
            if not self.path.parent.is_dir():
                raise FileNotFoundError(
                    f"Token store parent directory does not exist: {self.path.parent}"
                )
            try:
                file_descriptor = os.open(
                    self.path,
                    os.O_CREAT | os.O_EXCL | os.O_RDWR,
                    0o640,
                )
            except FileExistsError:
                pass
            else:
                os.close(file_descriptor)
                self._set_private_mode()
        file_stat = self.path.stat()
        if not stat.S_ISREG(file_stat.st_mode):
            raise TokenStoreError("Token store path must refer to a regular file.")
        if os.name != "nt" and stat.S_IMODE(file_stat.st_mode) != 0o640:
            raise PermissionError(
                "The token store must have mode 0640 (owner read/write, "
                "service-group read only)."
            )
        return file_stat

    def _set_private_mode(self) -> None:
        if os.name != "nt":
            os.chmod(self.path, 0o640)

    def _connect_readonly(self) -> sqlite3.Connection:
        uri = f"{self.path.resolve().as_uri()}?mode=ro"
        return sqlite3.connect(uri, timeout=5, uri=True)


class TokenStoreError(ValueError):
    """Raised when the token store cannot safely handle a request."""


def _validate_username(username: str) -> str:
    if not isinstance(username, str) or _USERNAME.fullmatch(username) is None:
        raise TokenStoreError(
            "Username must be 1-64 characters using letters, digits, "
            "period, underscore, at sign, or hyphen."
        )
    return username


def _token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
