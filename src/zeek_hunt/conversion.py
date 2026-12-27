"""Scheduled conversion and bounded historical backfill of rotated Zeek logs."""

from __future__ import annotations

import math
import shutil
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

import duckdb

from zeek_hunt.discovery import iter_log_entries
from zeek_hunt.parquet import (
    ConversionResult,
    DiskSpaceError,
    convert_log_file,
)
from zeek_hunt.schemas import LOG_SCHEMAS
from zeek_hunt.tsv import read_tsv_header


@dataclass(frozen=True)
class RotatedLog:
    source: Path
    log_type: str
    opened_at: datetime
    size_bytes: int


@dataclass(frozen=True)
class ConversionIssue:
    source: Path
    message: str


@dataclass(frozen=True)
class ConversionSummary:
    sources_seen: int
    converted: int
    skipped: int
    rows_written: int
    rejected_lines: int
    source_bytes: int
    parquet_bytes: int
    missing_log_types: tuple[str, ...]
    backlog_files: int
    issues: tuple[ConversionIssue, ...]
    stopped_for_disk: bool
    free_disk_bytes: int
    minimum_free_bytes: int
    projected_parquet_bytes: int | None


def convert_recent_logs(
    log_dir: str | Path,
    parquet_dir: str | Path,
    *,
    retention_days: int = 90,
    min_free_disk_percent: int = 10,
    lookback_hours: int = 2,
    log_types: tuple[str, ...] | None = None,
    now: datetime | None = None,
) -> ConversionSummary:
    """Convert rotated logs opened recently, leaving older files for backfill."""
    if (
        isinstance(lookback_hours, bool)
        or not isinstance(lookback_hours, int)
        or not 1 <= lookback_hours <= 24 * 7
    ):
        raise ValueError("lookback_hours must be an integer from 1 to 168.")
    return _convert_logs(
        log_dir,
        parquet_dir,
        retention_days=retention_days,
        min_free_disk_percent=min_free_disk_percent,
        window=timedelta(hours=lookback_hours),
        project_retention=False,
        log_types=log_types,
        now=now,
    )


def backfill_logs(
    log_dir: str | Path,
    parquet_dir: str | Path,
    *,
    days: int = 1,
    retention_days: int = 90,
    min_free_disk_percent: int = 10,
    log_types: tuple[str, ...] | None = None,
    now: datetime | None = None,
) -> ConversionSummary:
    """Backfill up to the configured retention window by Zeek #open time."""
    if isinstance(days, bool) or not isinstance(days, int) or days < 1:
        raise ValueError("days must be a positive integer.")
    if days > retention_days:
        raise ValueError(
            f"Backfill days ({days}) cannot exceed retention_days ({retention_days})."
        )
    return _convert_logs(
        log_dir,
        parquet_dir,
        retention_days=retention_days,
        min_free_disk_percent=min_free_disk_percent,
        window=timedelta(days=days),
        project_retention=True,
        log_types=log_types,
        now=now,
    )


def _convert_logs(
    log_dir: str | Path,
    parquet_dir: str | Path,
    *,
    retention_days: int,
    min_free_disk_percent: int,
    window: timedelta,
    project_retention: bool,
    log_types: tuple[str, ...] | None,
    now: datetime | None,
) -> ConversionSummary:
    _validate_retention_days(retention_days)
    _validate_disk_percent(min_free_disk_percent)
    selected_types = tuple(LOG_SCHEMAS) if log_types is None else log_types
    if not selected_types or len(set(selected_types)) != len(selected_types):
        raise ValueError("Select one or more unique supported log types.")
    unknown_types = set(selected_types) - LOG_SCHEMAS.keys()
    if unknown_types:
        raise ValueError(
            f"Unsupported log types: {', '.join(sorted(unknown_types))}."
        )

    current_time = now or datetime.now(timezone.utc)
    if current_time.tzinfo is None or current_time.utcoffset() is None:
        raise ValueError("now must be timezone-aware.")
    current_time = current_time.astimezone(timezone.utc)
    log_root = _log_root(log_dir)
    candidates, issues = _discover_rotated_logs(log_root)
    selected_set = set(selected_types)
    candidates = tuple(
        candidate for candidate in candidates if candidate.log_type in selected_set
    )
    future_sources = tuple(
        candidate for candidate in candidates if candidate.opened_at > current_time
    )
    issues.extend(
        ConversionIssue(candidate.source, "Zeek #open timestamp is in the future.")
        for candidate in future_sources
    )
    candidates = tuple(
        candidate for candidate in candidates if candidate.opened_at <= current_time
    )

    retention_start = current_time - timedelta(days=retention_days)
    eligible = tuple(
        candidate
        for candidate in candidates
        if retention_start <= candidate.opened_at <= current_time
    )
    window_start = current_time - window
    selected = tuple(
        candidate for candidate in eligible if candidate.opened_at >= window_start
    )
    backlog_files = len(eligible) - len(selected)
    present_types = {candidate.log_type for candidate in selected}
    missing_types = tuple(
        log_type for log_type in selected_types if log_type not in present_types
    )

    total_volume, initial_free_bytes = _disk_usage(parquet_dir)
    minimum_free_bytes = math.ceil(total_volume * min_free_disk_percent / 100)
    free_disk_bytes = initial_free_bytes
    stopped_for_disk = free_disk_bytes < minimum_free_bytes
    converted = 0
    skipped = 0
    rows_written = 0
    rejected_lines = 0
    source_bytes = 0
    output_paths: set[Path] = set()

    if not stopped_for_disk:
        for candidate in selected:
            _, free_disk_bytes = _disk_usage(parquet_dir)
            if free_disk_bytes < minimum_free_bytes:
                stopped_for_disk = True
                break
            try:
                result: ConversionResult = convert_log_file(
                    candidate.source,
                    parquet_dir,
                    candidate.log_type,
                    retention_days=retention_days,
                    today=current_time.date(),
                    minimum_free_bytes=minimum_free_bytes,
                )
            except DiskSpaceError:
                stopped_for_disk = True
                break
            except (OSError, ValueError, sqlite3.Error, duckdb.Error) as error:
                issues.append(ConversionIssue(candidate.source, str(error)))
                continue

            if result.skipped:
                skipped += 1
            else:
                converted += 1
            rows_written += result.rows_written
            rejected_lines += result.rejected_lines
            source_bytes += candidate.size_bytes
            output_paths.update(result.output_files)

    parquet_bytes = sum(
        path.stat().st_size for path in output_paths if path.is_file()
    )
    _, free_disk_bytes = _disk_usage(parquet_dir)
    projected = None
    if (
        project_retention
        and source_bytes > 0
        and parquet_bytes > 0
        and not issues
        and not stopped_for_disk
    ):
        all_window_input_bytes = sum(
            candidate.size_bytes for candidate in eligible
        )
        projected = math.ceil(parquet_bytes * all_window_input_bytes / source_bytes)

    return ConversionSummary(
        sources_seen=len(selected),
        converted=converted,
        skipped=skipped,
        rows_written=rows_written,
        rejected_lines=rejected_lines,
        source_bytes=source_bytes,
        parquet_bytes=parquet_bytes,
        missing_log_types=missing_types,
        backlog_files=backlog_files,
        issues=tuple(issues),
        stopped_for_disk=stopped_for_disk,
        free_disk_bytes=free_disk_bytes,
        minimum_free_bytes=minimum_free_bytes,
        projected_parquet_bytes=projected,
    )


def _discover_rotated_logs(
    log_root: Path,
) -> tuple[tuple[RotatedLog, ...], list[ConversionIssue]]:
    candidates: list[RotatedLog] = []
    issues: list[ConversionIssue] = []
    for source in iter_log_entries(log_root):
        log_type = source.name.partition(".")[0]
        if (
            log_type not in LOG_SCHEMAS
            or not source.name.startswith(f"{log_type}.")
            or ".log" not in source.name
            or source.name == f"{log_type}.log"
        ):
            continue
        try:
            if source.is_symlink():
                raise ValueError("Rotated Zeek logs must not be symbolic links.")
            if not source.is_file():
                raise ValueError("Rotated Zeek log is not a regular file.")
            header = read_tsv_header(source)
            header_type = header.path or log_type
            if header_type not in LOG_SCHEMAS:
                raise ValueError(f"Unsupported #path value {header_type!r}.")
            if header_type != log_type:
                raise ValueError(
                    f"Filename indicates {log_type!r} but #path indicates "
                    f"{header_type!r}."
                )
            if header.opened is None:
                raise ValueError("Zeek TSV header is missing the #open directive.")
            opened_at = _parse_opened_time(header.opened)
            candidates.append(
                RotatedLog(
                    source=source.resolve(strict=True),
                    log_type=header_type,
                    opened_at=opened_at,
                    size_bytes=source.stat().st_size,
                )
            )
        except (OSError, ValueError) as error:
            issues.append(ConversionIssue(source, str(error)))
    return tuple(candidates), issues


def _parse_opened_time(value: str) -> datetime:
    try:
        parsed = datetime.strptime(value, "%Y-%m-%d-%H-%M-%S")
    except ValueError:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as error:
            raise ValueError(f"Invalid Zeek #open timestamp: {value!r}.") from error
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _log_root(path: str | Path) -> Path:
    root = Path(path).expanduser()
    if root.is_symlink():
        raise ValueError(f"ZEEK_LOG_DIR must not be a symbolic link: {root}")
    resolved = root.resolve(strict=True)
    if not resolved.is_dir():
        raise ValueError(f"ZEEK_LOG_DIR is not a directory: {root}")
    return resolved


def _disk_usage(path: str | Path) -> tuple[int, int]:
    candidate = Path(path).expanduser()
    if candidate.is_symlink():
        raise ValueError(f"PARQUET_DIR must not be a symbolic link: {candidate}")
    if candidate.exists() and not candidate.is_dir():
        raise ValueError(f"PARQUET_DIR is not a directory: {candidate}")
    probe = candidate
    while not probe.exists():
        parent = probe.parent
        if parent == probe:
            raise ValueError(f"No existing parent directory for PARQUET_DIR: {candidate}")
        probe = parent
    usage = shutil.disk_usage(probe)
    return usage.total, usage.free


def _validate_retention_days(value: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError("retention_days must be a positive integer.")


def _validate_disk_percent(value: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 90:
        raise ValueError("min_free_disk_percent must be an integer from 1 to 90.")
