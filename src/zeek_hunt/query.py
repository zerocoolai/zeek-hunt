"""Bounded DuckDB searches across converted and unconverted Zeek logs."""

from __future__ import annotations

import logging
import math
import sqlite3
import tempfile
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import duckdb

from zeek_hunt.discovery import iter_log_entries
from zeek_hunt.parquet import (
    _CATALOG_NAME,
    _managed_output_path,
    _record_to_values,
    _source_fingerprint,
    _storage_root,
    _validate_log_header,
)
from zeek_hunt.schemas import LOG_SCHEMAS, LogColumn
from zeek_hunt.tsv import TsvParseError, iter_tsv_file, read_tsv_header

logger = logging.getLogger(__name__)

DEFAULT_QUERY_LIMIT = 1_000
MAX_QUERY_ROWS = 10_000
MAX_QUERY_RANGE = timedelta(days=90)
MAX_QUERY_SECONDS = 300
MAX_CONCURRENT_QUERIES = 2
_QUERY_MEMORY_LIMIT = "4GB"
_RAW_BATCH_SIZE = 5_000
_QUERY_SLOTS = threading.BoundedSemaphore(MAX_CONCURRENT_QUERIES)
_UINT64_MAX = (1 << 64) - 1
_INT64_MIN = -(1 << 63)
_INT64_MAX = (1 << 63) - 1


class QueryValidationError(ValueError):
    """Raised when a search request is invalid or exceeds its allowed bounds."""


class QueryTimeoutError(TimeoutError):
    """Raised when a search exceeds its runtime limit."""


class QueryConcurrencyError(RuntimeError):
    """Raised when the maximum number of concurrent searches is already running."""


@dataclass(frozen=True)
class LogQueryResult:
    log_type: str
    columns: tuple[str, ...]
    rows: tuple[tuple[object, ...], ...]
    truncated: bool
    rejected_lines: int
    parquet_files: int
    unconverted_files: int
    warnings: tuple[str, ...]


@dataclass(frozen=True)
class _RawSource:
    path: Path
    fingerprint: str
    size: int
    mtime_ns: int


def search_logs(
    log_type: str,
    start_time: datetime,
    end_time: datetime,
    zeek_log_dir: str | Path,
    parquet_dir: str | Path,
    *,
    filters: Mapping[str, object] | None = None,
    limit: int = DEFAULT_QUERY_LIMIT,
    timeout_seconds: float = MAX_QUERY_SECONDS,
) -> LogQueryResult:
    """Search one log type over a UTC time range using safe equality filters."""
    columns = LOG_SCHEMAS.get(log_type) if isinstance(log_type, str) else None
    if columns is None:
        raise QueryValidationError(f"Unsupported Zeek log type: {log_type!r}.")
    start = _utc_datetime(start_time, "start_time")
    end = _utc_datetime(end_time, "end_time")
    if end <= start:
        raise QueryValidationError("end_time must be later than start_time.")
    if end - start > MAX_QUERY_RANGE:
        raise QueryValidationError("Search time range must not exceed 90 days.")
    if (
        isinstance(limit, bool)
        or not isinstance(limit, int)
        or not 1 <= limit <= MAX_QUERY_ROWS
    ):
        raise QueryValidationError(
            f"limit must be an integer from 1 to {MAX_QUERY_ROWS}."
        )
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or not _is_finite_number(timeout_seconds)
        or not 0 < timeout_seconds <= MAX_QUERY_SECONDS
    ):
        raise QueryValidationError(
            "timeout_seconds must be greater than zero and at most "
            f"{MAX_QUERY_SECONDS}."
        )
    checked_filters = _validate_filters(columns, filters)

    if not _QUERY_SLOTS.acquire(blocking=False):
        raise QueryConcurrencyError(
            f"At most {MAX_CONCURRENT_QUERIES} searches may run concurrently."
        )

    try:
        return _run_search(
            log_type,
            columns,
            start,
            end,
            zeek_log_dir,
            parquet_dir,
            checked_filters,
            limit,
            float(timeout_seconds),
        )
    finally:
        _QUERY_SLOTS.release()


def _run_search(
    log_type: str,
    columns: tuple[LogColumn, ...],
    start: datetime,
    end: datetime,
    zeek_log_dir: str | Path,
    parquet_dir: str | Path,
    filters: Mapping[str, object],
    limit: int,
    timeout_seconds: float,
) -> LogQueryResult:
    deadline = time.monotonic() + timeout_seconds
    timeout_expired = threading.Event()
    _check_deadline(deadline, timeout_expired)
    log_root = _log_root(zeek_log_dir)
    _check_deadline(deadline, timeout_expired)
    parquet_root = _query_storage_root(parquet_dir)
    raw_sources = _discover_raw_sources(
        log_root, log_type, deadline, timeout_expired, start.date(), end.date()
    )
    parquet_files, raw_sources, warnings = _select_sources(
        parquet_root, log_type, raw_sources, deadline, timeout_expired
    )
    _check_deadline(deadline, timeout_expired)
    rejected_lines = 0
    returned_columns = tuple(column.name for column in columns) + (
        "type",
        "date",
        "hour",
    )

    with tempfile.TemporaryDirectory(prefix="zeek-hunt-query-") as temp_dir:
        connection = duckdb.connect(str(Path(temp_dir) / "query.duckdb"))
        timer: threading.Timer | None = None
        try:
            connection.execute(f"SET memory_limit = '{_QUERY_MEMORY_LIMIT}'")
            connection.execute("SET threads = 1")
            connection.execute("SET TimeZone = 'UTC'")
            _check_deadline(deadline, timeout_expired)

            def interrupt_query() -> None:
                timeout_expired.set()
                try:
                    connection.interrupt()
                except duckdb.Error:
                    logger.debug("DuckDB connection closed while interrupting a query.")

            timer = threading.Timer(
                max(0.001, deadline - time.monotonic()), interrupt_query
            )
            timer.daemon = True
            timer.start()

            _check_deadline(deadline, timeout_expired)
            _create_raw_table(connection, columns)
            insert_sql = _raw_insert_sql(columns)
            batch: list[tuple[object, ...]] = []
            field_indexes = {column.name: index for index, column in enumerate(columns)}

            for source in raw_sources:
                source_rejects = 0

                def reject_line(line_number: int, error: TsvParseError) -> None:
                    nonlocal rejected_lines, source_rejects
                    rejected_lines += 1
                    source_rejects += 1
                    logger.warning(
                        "Rejected raw %s record in %s at line %d: %s",
                        log_type,
                        source.path.name,
                        line_number,
                        error,
                    )

                header = read_tsv_header(source.path)
                _validate_log_header(header, log_type, columns)
                _check_deadline(deadline, timeout_expired)
                for record in iter_tsv_file(source.path, on_reject=reject_line):
                    _check_deadline(deadline, timeout_expired)
                    try:
                        values, partition_date, partition_hour = _record_to_values(
                            record, log_type, columns
                        )
                    except TsvParseError as error:
                        rejected_lines += 1
                        source_rejects += 1
                        logger.warning(
                            "Rejected raw %s record in %s: %s",
                            log_type,
                            source.path.name,
                            error,
                        )
                        continue
                    event_time = values[0]
                    if not start <= event_time < end:
                        continue
                    if any(
                        values[field_indexes[field]] != value
                        for field, value in filters.items()
                    ):
                        continue
                    batch.append(
                        (*values, log_type, partition_date, f"{partition_hour:02d}")
                    )
                    if len(batch) >= _RAW_BATCH_SIZE:
                        connection.executemany(insert_sql, batch)
                        batch.clear()

                _check_deadline(deadline, timeout_expired)
                final_stat = source.path.stat()
                if (
                    final_stat.st_size != source.size
                    or final_stat.st_mtime_ns != source.mtime_ns
                ):
                    raise OSError(
                        f"Raw Zeek {log_type} log changed while being queried: "
                        f"{source.path}"
                    )
                if source_rejects:
                    warnings.append(
                        f"Skipped {source_rejects} malformed record(s) in "
                        f"{source.path.name}."
                    )

            if batch:
                connection.executemany(insert_sql, batch)

            _check_deadline(deadline, timeout_expired)
            query, parameters = _build_search_sql(
                columns, parquet_files, start, end, filters, limit
            )
            cursor = connection.execute(query, parameters)
            rows = cursor.fetchall()

            _check_deadline(deadline, timeout_expired)
            truncated = len(rows) > limit
            if truncated:
                rows = rows[:limit]
            rows = [
                (_datetime_from_epoch(row[0]), *row[1:])
                for row in rows
            ]
            if not parquet_files and not raw_sources:
                message = f"No {log_type} logs were found to search."
                warnings.append(message)
                logger.warning(message)
            return LogQueryResult(
                log_type=log_type,
                columns=returned_columns,
                rows=tuple(tuple(row) for row in rows),
                truncated=truncated,
                rejected_lines=rejected_lines,
                parquet_files=len(parquet_files),
                unconverted_files=len(raw_sources),
                warnings=tuple(warnings),
            )
        except duckdb.Error as error:
            if timeout_expired.is_set() or time.monotonic() >= deadline:
                raise QueryTimeoutError(
                    f"Search exceeded its {timeout_seconds:g}-second runtime limit."
                ) from error
            raise
        finally:
            if timer is not None:
                timer.cancel()
                timer.join()
            connection.close()


def _build_search_sql(
    columns: tuple[LogColumn, ...],
    parquet_files: tuple[Path, ...],
    start: datetime,
    end: datetime,
    filters: Mapping[str, object],
    limit: int,
) -> tuple[str, list[object]]:
    fields = ", ".join(f'"{column.name}"' for column in columns)
    partition_fields = '"type", "date", "hour"'
    sources: list[str] = []
    parameters: list[object] = []
    if parquet_files:
        sources.append(
            f"SELECT {fields}, {partition_fields} FROM read_parquet("
            "?, hive_partitioning = true, union_by_name = true)"
        )
        parameters.append([str(path) for path in parquet_files])
    sources.append(
        f"SELECT {fields}, {partition_fields} FROM raw_rows"
    )

    conditions = [
        'logs."ts" >= ?',
        'logs."ts" < ?',
        'logs."date" >= ?',
        'logs."date" <= ?',
    ]
    parameters.extend(
        (start, end, start.date(), (end - timedelta(microseconds=1)).date())
    )
    for field, value in filters.items():
        if value is None:
            conditions.append(f'logs."{field}" IS NULL')
        else:
            conditions.append(f'logs."{field}" = ?')
            parameters.append(value)
    parameters.append(limit + 1)
    selected_fields = []
    for column in columns:
        if column.name == "ts":
            selected_fields.append('epoch_us(logs."ts") AS "ts"')
        else:
            selected_fields.append(f'logs."{column.name}"')
    selected_fields.extend(('logs."type"', 'logs."date"', 'logs."hour"'))
    selected = ", ".join(selected_fields)
    query = (
        f"SELECT {selected} FROM ({' UNION ALL '.join(sources)}) AS logs "
        f"WHERE {' AND '.join(conditions)} "
        'ORDER BY logs."ts" DESC LIMIT ?'
    )
    return query, parameters


def _create_raw_table(
    connection: duckdb.DuckDBPyConnection, columns: tuple[LogColumn, ...]
) -> None:
    field_definitions = ", ".join(
        f'"{column.name}" {column.duckdb_type}'
        + (" NOT NULL" if column.required else "")
        for column in columns
    )
    connection.execute(
        "CREATE TABLE raw_rows ("
        + field_definitions
        + ', "type" VARCHAR NOT NULL, "date" DATE NOT NULL, "hour" VARCHAR NOT NULL)'
    )


def _raw_insert_sql(columns: tuple[LogColumn, ...]) -> str:
    placeholders = ", ".join("?" for _ in range(len(columns) + 3))
    return f"INSERT INTO raw_rows VALUES ({placeholders})"


def _discover_raw_sources(
    log_root: Path,
    log_type: str,
    deadline: float,
    timeout_expired: threading.Event,
    start_date: date,
    end_date: date,
) -> tuple[_RawSource, ...]:
    sources: list[_RawSource] = []
    for candidate in iter_log_entries(log_root, start_date, end_date):
        _check_deadline(deadline, timeout_expired)
        if (
            not candidate.name.startswith(f"{log_type}.")
            or ".log" not in candidate.name
        ):
            continue
        if candidate.is_symlink():
            raise ValueError(f"Raw Zeek log must not be a symbolic link: {candidate}")
        if not candidate.is_file():
            continue
        source = candidate.resolve(strict=True)
        if not source.is_relative_to(log_root):
            raise ValueError(f"Raw Zeek log is outside ZEEK_LOG_DIR: {source}")
        source_stat = source.stat()
        fingerprint = _source_fingerprint(
            source, source_stat.st_size, source_stat.st_mtime_ns
        )
        sources.append(
            _RawSource(
                source,
                fingerprint,
                source_stat.st_size,
                source_stat.st_mtime_ns,
            )
        )
    return tuple(sources)


def _select_sources(
    parquet_root: Path,
    log_type: str,
    raw_sources: tuple[_RawSource, ...],
    deadline: float,
    timeout_expired: threading.Event,
) -> tuple[tuple[Path, ...], tuple[_RawSource, ...], list[str]]:
    _check_deadline(deadline, timeout_expired)
    catalog_path = parquet_root / _CATALOG_NAME
    if not catalog_path.exists():
        return (), raw_sources, []
    if catalog_path.is_symlink():
        raise ValueError(f"Parquet catalog must not be a symbolic link: {catalog_path}")

    timeout = max(0.001, deadline - time.monotonic())
    catalog = sqlite3.connect(catalog_path, timeout=min(5, timeout))
    try:
        rows = catalog.execute(
            """
            SELECT files.source_path, files.fingerprint,
                   outputs.relative_path, outputs.expired
            FROM converted_files AS files
            JOIN converted_outputs AS outputs USING (source_path)
            """
        ).fetchall()
    finally:
        catalog.close()

    fingerprint_by_source: dict[str, str] = {}
    output_rows: list[tuple[str, str, bool]] = []
    for source_path, fingerprint, relative_path, expired in rows:
        _check_deadline(deadline, timeout_expired)
        relative = Path(relative_path)
        if not relative.parts or relative.parts[0] != f"type={log_type}":
            continue
        fingerprint_by_source[source_path] = fingerprint
        output_rows.append((source_path, relative_path, bool(expired)))

    current_sources = {str(source.path): source for source in raw_sources}
    stale_sources = {
        source_path
        for source_path, source in current_sources.items()
        if source_path in fingerprint_by_source
        and fingerprint_by_source[source_path] != source.fingerprint
    }
    warnings: list[str] = []
    available_outputs: list[tuple[str, Path]] = []
    for source_path, relative_path, expired in output_rows:
        _check_deadline(deadline, timeout_expired)
        if expired:
            continue
        output_path = _managed_output_path(parquet_root, relative_path)
        if output_path.is_file():
            available_outputs.append((source_path, output_path))
        else:
            message = f"Catalogued Parquet output is missing: {output_path}"
            logger.warning(message)
            warnings.append(message)
            if source_path in current_sources:
                stale_sources.add(source_path)

    parquet_files = tuple(
        sorted(
            {
                path
                for source_path, path in available_outputs
                if source_path not in stale_sources
            }
        )
    )
    raw = tuple(
        source
        for source in raw_sources
        if str(source.path) not in fingerprint_by_source
        or fingerprint_by_source[str(source.path)] != source.fingerprint
        or str(source.path) in stale_sources
    )
    return parquet_files, raw, warnings


def _log_root(path: str | Path) -> Path:
    root = Path(path).expanduser()
    if root.is_symlink():
        raise ValueError(f"ZEEK_LOG_DIR must not be a symbolic link: {root}")
    try:
        resolved = root.resolve(strict=True)
    except FileNotFoundError as error:
        raise ValueError(f"ZEEK_LOG_DIR does not exist: {root}") from error
    if not resolved.is_dir():
        raise ValueError(f"ZEEK_LOG_DIR is not a directory: {resolved}")
    return resolved


def _query_storage_root(path: str | Path) -> Path:
    root = Path(path).expanduser()
    if root.is_symlink():
        raise ValueError(f"PARQUET_DIR must not be a symbolic link: {root}")
    if root.exists():
        return _storage_root(root, create=False)
    resolved = root.resolve()
    if resolved == Path(resolved.anchor):
        raise ValueError("PARQUET_DIR must not be a filesystem root.")
    return resolved


def _validate_filters(
    columns: tuple[LogColumn, ...], filters: Mapping[str, object] | None
) -> dict[str, object]:
    if filters is None:
        return {}
    if not isinstance(filters, Mapping):
        raise QueryValidationError(
            "filters must be a mapping of field names to values."
        )
    column_by_name = {column.name: column for column in columns}
    checked: dict[str, object] = {}
    for field, value in filters.items():
        if not isinstance(field, str) or field not in column_by_name:
            raise QueryValidationError(f"Unsupported filter field: {field!r}.")
        checked[field] = _validate_filter_value(value, column_by_name[field])
    return checked


def _validate_filter_value(value: object, column: LogColumn) -> object:
    if value is None:
        return None
    collection = column.zeek_type.partition("[")
    if collection[1]:
        if not isinstance(value, (list, tuple)):
            raise QueryValidationError(
                f"Filter for {column.name!r} must be a list or tuple."
            )
        item_type = collection[2][:-1]
        return [_validate_scalar_filter(item, item_type, column.name) for item in value]
    return _validate_scalar_filter(value, column.zeek_type, column.name)


def _validate_scalar_filter(value: object, zeek_type: str, field: str) -> object:
    if zeek_type == "time":
        return _utc_datetime(value, f"filter for {field!r}")
    if zeek_type in {"addr", "enum", "string", "subnet"}:
        if isinstance(value, str):
            return value
    elif zeek_type == "bool":
        if isinstance(value, bool):
            return value
    elif zeek_type in {"count", "int", "port"}:
        if isinstance(value, int) and not isinstance(value, bool):
            if zeek_type == "count" and 0 <= value <= _UINT64_MAX:
                return value
            if zeek_type == "int" and _INT64_MIN <= value <= _INT64_MAX:
                return value
            if zeek_type == "port" and 0 <= value <= 65_535:
                return value
    elif zeek_type in {"double", "interval"}:
        if (
            isinstance(value, (int, float))
            and not isinstance(value, bool)
            and _is_finite_number(value)
        ):
            return float(value)
    raise QueryValidationError(
        f"Invalid filter value for {field!r} ({zeek_type})."
    )


def _utc_datetime(value: object, name: str) -> datetime:
    if (
        not isinstance(value, datetime)
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise QueryValidationError(f"{name} must be a timezone-aware datetime.")
    return value.astimezone(timezone.utc)


def _datetime_from_epoch(value: object) -> datetime:
    if isinstance(value, bool) or not isinstance(value, int):
        raise RuntimeError("DuckDB returned an invalid timestamp value.")
    return datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=value)


def _is_finite_number(value: int | float) -> bool:
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def _check_deadline(deadline: float, timeout_expired: threading.Event) -> None:
    if timeout_expired.is_set() or time.monotonic() >= deadline:
        timeout_expired.set()
        raise QueryTimeoutError("Search exceeded its configured runtime limit.")
