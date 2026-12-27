"""Locate Zeek logs, including ZeekControl's dated archive folders."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import date, timedelta
from pathlib import Path


def iter_log_entries(
    log_root: Path, start: date | None = None, end: date | None = None
) -> Iterator[Path]:
    """Yield entries in the log root and its YYYY-MM-DD folders.

    Folders more than one day outside start..end are skipped, which allows
    for Zeek's local time differing from UTC. Symlinks are not followed.
    """
    for entry in sorted(log_root.iterdir(), key=lambda path: path.name):
        try:
            folder_date = date.fromisoformat(entry.name)
        except ValueError:
            yield entry
            continue
        if entry.is_symlink() or not entry.is_dir():
            continue
        if start is not None and folder_date < start - timedelta(days=1):
            continue
        if end is not None and folder_date > end + timedelta(days=1):
            continue
        yield from sorted(entry.iterdir(), key=lambda path: path.name)
