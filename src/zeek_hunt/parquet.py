"""Conversion of Zeek logs to partitioned Parquet."""

from __future__ import annotations

import hashlib
import logging
import os
import shutil
import sqlite3
import tempfile
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import duckdb

from zeek_hunt.schemas import LOG_SCHEMAS, LogColumn
from zeek_hunt.tsv import TsvHeader, TsvParseError, iter_tsv_file, read_tsv_header

logger = logging.getLogger(__name__)

_CATALOG_NAME = ".zeek-hunt-state.sqlite3"
_BATCH_SIZE = 5_000
_INSERT_BATCH_SIZE = 250
_UINT64_MAX = (1 << 64) - 1
_INT64_MIN = -(1 << 63)
_INT64_MAX = (1 << 63) - 1


@dataclass(frozen=True)
class ConversionResult:
    source: Path
    skipped: bool
    rows_written: int
    rejected_lines: int
    output_files: tuple[Path, ...]


class DiskSpaceError(OSError):
    """Raised before conversion consumes the configured disk reserve."""


def convert_conn_file(
    source_path: str | Path,
    parquet_dir: str | Path,
    *,
    retention_days: int = 90,
    today: date | None = None,
    minimum_free_bytes: int | None = None,
) -> ConversionResult:
    """Convert one rotated conn TSV file atomically into Zstandard Parquet."""
    return convert_log_file(
        source_path,
        parquet_dir,
        "conn",
        retention_days=retention_days,
        today=today,
        minimum_free_bytes=minimum_free_bytes,
    )


def convert_log_file(
    source_path: str | Path,
    parquet_dir: str | Path,
    log_type: str,
    *,
    retention_days: int = 90,
    today: date | None = None,
    minimum_free_bytes: int | None = None,
) -> ConversionResult:
    """Convert one supported Zeek TSV log atomically into Zstandard Parquet."""
    _validate_retention_days(retention_days)
    _validate_minimum_free_bytes(minimum_free_bytes)
    if not isinstance(log_type, str) or log_type not in LOG_SCHEMAS:
        supported = ", ".join(LOG_SCHEMAS)
        raise ValueError(
            f"Unsupported Zeek log type {log_type!r}; expected one of: {supported}."
        )
    columns = LOG_SCHEMAS[log_type]
    source = Path(source_path).expanduser().resolve(strict=True)
    if not source.is_file():
        raise ValueError(f"Zeek log source is not a file: {source}")

    parquet_root = _storage_root(parquet_dir, create=True)
    if source == parquet_root or source.is_relative_to(parquet_root):
        raise ValueError("Zeek log source must not be inside PARQUET_DIR.")
    _check_minimum_free_space(parquet_root, minimum_free_bytes)
    source_stat = source.stat()
    fingerprint = _source_fingerprint(
        source, source_stat.st_size, source_stat.st_mtime_ns
    )
    header = read_tsv_header(source)
    _validate_log_header(header, log_type, columns)

    catalog = _open_catalog(parquet_root)
    temporary_outputs: list[tuple[Path, Path]] = []
    committed = False
    skipped: tuple[int, int, tuple[tuple[str, bool], ...]] | None = None
    try:
        catalog.execute("BEGIN IMMEDIATE")
        previous = catalog.execute(
            "SELECT fingerprint, rows_written, rejected_lines "
            "FROM converted_files WHERE source_path = ?",
            [str(source)],
        ).fetchone()
        previous_outputs: tuple[tuple[str, bool], ...] = ()
        if previous is not None:
            previous_outputs = tuple(
                catalog.execute(
                    "SELECT relative_path, expired FROM converted_outputs "
                    "WHERE source_path = ? ORDER BY relative_path",
                    [str(source)],
                ).fetchall()
            )

        if (
            previous is not None
            and previous[0] == fingerprint
            and all(
                expired
                or _managed_output_path(parquet_root, relative_path).is_file()
                for relative_path, expired in previous_outputs
            )
        ):
            skipped = (previous[1], previous[2], previous_outputs)
            catalog.commit()
            committed = True
        else:
            source_key = hashlib.sha256(
                os.path.normcase(str(source)).encode("utf-8")
            ).hexdigest()[:16]
            old_paths = {relative_path for relative_path, _ in previous_outputs}
            rows_written, rejected_lines, temporary_outputs = _stage_log_file(
                source,
                parquet_root,
                source_stat.st_size,
                source_stat.st_mtime_ns,
                source_key,
                log_type,
                columns,
                minimum_free_bytes,
            )
            new_paths = {
                final.relative_to(parquet_root).as_posix()
                for _, final in temporary_outputs
            }

            for temporary, final in temporary_outputs:
                os.replace(temporary, final)

            for relative_path in old_paths - new_paths:
                _managed_output_path(parquet_root, relative_path).unlink(missing_ok=True)

            catalog.execute(
                """
                INSERT INTO converted_files
                    (source_path, fingerprint, rows_written, rejected_lines, converted_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(source_path) DO UPDATE SET
                    fingerprint = excluded.fingerprint,
                    rows_written = excluded.rows_written,
                    rejected_lines = excluded.rejected_lines,
                    converted_at = excluded.converted_at
                """,
                [
                    str(source),
                    fingerprint,
                    rows_written,
                    rejected_lines,
                    datetime.now(timezone.utc).isoformat(),
                ],
            )
            catalog.execute(
                "DELETE FROM converted_outputs WHERE source_path = ?", [str(source)]
            )
            catalog.executemany(
                "INSERT INTO converted_outputs (source_path, relative_path, expired) "
                "VALUES (?, ?, 0)",
                [
                    (str(source), relative_path)
                    for relative_path in sorted(new_paths)
                ],
            )
            catalog.commit()
            committed = True
    finally:
        try:
            if not committed:
                catalog.rollback()
        finally:
            try:
                catalog.close()
            finally:
                for temporary, _ in temporary_outputs:
                    temporary.unlink(missing_ok=True)

    apply_retention(parquet_root, retention_days, today=today)
    if skipped is not None:
        rows_written, rejected_lines, outputs = skipped
        output_files = tuple(
            _managed_output_path(parquet_root, relative_path)
            for relative_path, expired in outputs
            if not expired and _managed_output_path(parquet_root, relative_path).is_file()
        )
        return ConversionResult(
            source=source,
            skipped=True,
            rows_written=rows_written,
            rejected_lines=rejected_lines,
            output_files=output_files,
        )

    output_files = tuple(
        _managed_output_path(parquet_root, relative_path)
        for relative_path in sorted(new_paths)
        if _managed_output_path(parquet_root, relative_path).is_file()
    )
    return ConversionResult(
        source=source,
        skipped=False,
        rows_written=rows_written,
        rejected_lines=rejected_lines,
        output_files=output_files,
    )


def apply_retention(
    parquet_dir: str | Path,
    retention_days: int = 90,
    *,
    today: date | None = None,
) -> tuple[Path, ...]:
    """Delete expired type/date/hour partitions under the configured Parquet root."""
    _validate_retention_days(retention_days)
    raw_root = Path(parquet_dir).expanduser()
    if not raw_root.exists():
        return ()
    root = _storage_root(raw_root, create=False)
    cutoff = (today or datetime.now(timezone.utc).date()) - timedelta(
        days=retention_days
    )
    removed: list[Path] = []

    for type_dir in root.iterdir():
        if not type_dir.name.startswith("type="):
            continue
        if type_dir.is_symlink() or not type_dir.is_dir():
            logger.warning("Skipping unsafe Parquet type path: %s", type_dir)
            continue
        for date_dir in type_dir.iterdir():
            if not date_dir.name.startswith("date="):
                continue
            if date_dir.is_symlink() or not date_dir.is_dir():
                logger.warning("Skipping unsafe Parquet date path: %s", date_dir)
                continue
            partition_date = _partition_date(date_dir.name[5:])
            if partition_date is None:
                logger.warning("Skipping invalid Parquet date partition: %s", date_dir)
                continue
            if partition_date >= cutoff:
                continue
            for hour_dir in date_dir.iterdir():
                if not hour_dir.name.startswith("hour="):
                    continue
                if hour_dir.is_symlink() or not hour_dir.is_dir():
                    logger.warning("Skipping unsafe Parquet hour path: %s", hour_dir)
                    continue
                hour_value = hour_dir.name[5:]
                if (
                    len(hour_value) != 2
                    or not hour_value.isascii()
                    or not hour_value.isdecimal()
                    or int(hour_value) > 23
                ):
                    logger.warning("Skipping invalid Parquet hour partition: %s", hour_dir)
                    continue
                _assert_within_root(root, hour_dir)
                shutil.rmtree(hour_dir)
                removed.append(hour_dir)
                logger.info("Removed expired Parquet partition: %s", hour_dir)

    _mark_expired_outputs(root, cutoff)
    return tuple(removed)


def _stage_log_file(
    source: Path,
    parquet_root: Path,
    initial_size: int,
    initial_mtime_ns: int,
    source_key: str,
    log_type: str,
    columns: tuple[LogColumn, ...],
    minimum_free_bytes: int | None,
) -> tuple[int, int, list[tuple[Path, Path]]]:
    create_stage_table_sql = ", ".join(
        f'"{column.name}" {column.duckdb_type}'
        + (" NOT NULL" if column.required else "")
        for column in columns
    )
    row_width = len(columns) + 2
    rejected_lines = 0
    rows_written = 0
    batch: list[tuple[object, ...]] = []
    temporary_outputs: list[tuple[Path, Path]] = []

    with tempfile.TemporaryDirectory(
        prefix=".zeek-hunt-stage-", dir=parquet_root
    ) as stage_dir:
        connection = duckdb.connect(str(Path(stage_dir) / "stage.duckdb"))
        completed = False
        try:
            connection.execute("SET memory_limit = '2GB'")
            connection.execute("SET threads = 2")
            connection.execute("SET TimeZone = 'UTC'")
            connection.execute(
                "CREATE TABLE log_rows ("
                + create_stage_table_sql
                + ', "_partition_date" DATE NOT NULL, "_partition_hour" INTEGER NOT NULL)'
            )

            def reject_line(line_number: int, error: TsvParseError) -> None:
                nonlocal rejected_lines
                rejected_lines += 1
                logger.warning(
                    "Rejected %s record in %s at line %d: %s",
                    log_type,
                    source.name,
                    line_number,
                    error,
                )

            for record in iter_tsv_file(source, on_reject=reject_line):
                try:
                    values, partition_date, partition_hour = _record_to_values(
                        record, log_type, columns
                    )
                except TsvParseError as error:
                    rejected_lines += 1
                    logger.warning(
                        "Rejected %s record in %s: %s",
                        log_type,
                        source.name,
                        error,
                    )
                    continue
                batch.append((*values, partition_date, partition_hour))
                if len(batch) >= _BATCH_SIZE:
                    _insert_staged_rows(connection, batch, row_width)
                    rows_written += len(batch)
                    batch.clear()
                    _check_minimum_free_space(parquet_root, minimum_free_bytes)

            if batch:
                _insert_staged_rows(connection, batch, row_width)
                rows_written += len(batch)
                batch.clear()
                _check_minimum_free_space(parquet_root, minimum_free_bytes)

            final_stat = source.stat()
            if (
                final_stat.st_size != initial_size
                or final_stat.st_mtime_ns != initial_mtime_ns
            ):
                raise OSError(
                    f"Zeek {log_type} log changed while being converted: {source}"
                )

            partitions = connection.execute(
                """
                SELECT DISTINCT "_partition_date", "_partition_hour"
                FROM log_rows
                ORDER BY 1, 2
                """
            ).fetchall()
            selected_fields = ", ".join(f'"{column.name}"' for column in columns)
            for partition_date, partition_hour in partitions:
                _check_minimum_free_space(parquet_root, minimum_free_bytes)
                output_dir = (
                    parquet_root
                    / f"type={log_type}"
                    / f"date={partition_date.isoformat()}"
                    / f"hour={partition_hour:02d}"
                )
                _create_partition_directory(parquet_root, output_dir)
                final_path = output_dir / f"{log_type}-{source_key}.parquet"
                with tempfile.NamedTemporaryFile(
                    prefix=f".{log_type}-",
                    suffix=".parquet",
                    dir=output_dir,
                    delete=False,
                ) as temporary_file:
                    temporary_path = Path(temporary_file.name)
                temporary_path.unlink()
                temporary_outputs.append((temporary_path, final_path))
                sql_path = temporary_path.resolve().as_posix().replace("'", "''")
                copy_sql = (
                    f"COPY (SELECT {selected_fields} FROM log_rows "
                    'WHERE "_partition_date" = ? AND "_partition_hour" = ?) '
                    f"TO '{sql_path}' (FORMAT PARQUET, COMPRESSION ZSTD)"
                )
                connection.execute(copy_sql, [partition_date, partition_hour])
                _check_minimum_free_space(parquet_root, minimum_free_bytes)
            connection.close()
            completed = True
        finally:
            if not completed:
                try:
                    connection.close()
                finally:
                    for temporary, _ in temporary_outputs:
                        temporary.unlink(missing_ok=True)

    return rows_written, rejected_lines, temporary_outputs


def _insert_staged_rows(
    connection: duckdb.DuckDBPyConnection,
    rows: list[tuple[object, ...]],
    row_width: int,
) -> None:
    row_placeholders = "(" + ", ".join("?" for _ in range(row_width)) + ")"
    for offset in range(0, len(rows), _INSERT_BATCH_SIZE):
        batch = rows[offset : offset + _INSERT_BATCH_SIZE]
        sql = "INSERT INTO log_rows VALUES " + ", ".join(
            row_placeholders for _ in batch
        )
        parameters = [value for row in batch for value in row]
        connection.execute(sql, parameters)


def _record_to_values(
    record: dict[str, object],
    log_type: str,
    columns: tuple[LogColumn, ...],
) -> tuple[tuple[object, ...], date, int]:
    values: list[object] = []
    partition_date: date | None = None
    partition_hour: int | None = None

    for column in columns:
        value = record.get(column.name)
        if value is None:
            if column.required:
                raise TsvParseError(
                    f"Required {log_type} field {column.name!r} is unset."
                )
            values.append(None)
            continue

        # Some Zeek setups write conn.service as a comma-joined string.
        if isinstance(value, str) and _is_string_service(log_type, column.name, "string"):
            value = value.split(",")

        converted = _convert_column_value(value, column, log_type)
        if column.name == "ts":
            if not isinstance(converted, datetime):
                raise TsvParseError(f"Invalid {log_type} timestamp.")
            partition_date = converted.date()
            partition_hour = converted.hour
        values.append(converted)

    if partition_date is None or partition_hour is None:
        raise TsvParseError(f"{log_type} record is missing its timestamp.")
    return tuple(values), partition_date, partition_hour


def _convert_column_value(value: object, column: LogColumn, log_type: str) -> object:
    collection = column.zeek_type.partition("[")
    if collection[1]:
        collection_kind, _, item_type = column.zeek_type.partition("[")
        item_type = item_type[:-1]
        if collection_kind not in {"set", "vector"} or not isinstance(value, list):
            raise TsvParseError(
                f"Invalid {collection_kind} in {log_type} field {column.name!r}."
            )
        return [
            _convert_scalar(item, item_type, column.name, log_type)
            for item in value
        ]
    return _convert_scalar(value, column.zeek_type, column.name, log_type)


def _convert_scalar(
    value: object, zeek_type: str, field_name: str, log_type: str
) -> object:
    if zeek_type == "time":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise TsvParseError(f"Invalid time in {log_type} field {field_name!r}.")
        try:
            return datetime.fromtimestamp(float(value), timezone.utc)
        except (OverflowError, OSError, ValueError) as error:
            raise TsvParseError(
                f"Invalid time in {log_type} field {field_name!r}."
            ) from error
    if zeek_type == "port":
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or not 0 <= value <= 65_535
        ):
            raise TsvParseError(f"Invalid port in {log_type} field {field_name!r}.")
        return value
    if zeek_type == "count":
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or not 0 <= value <= _UINT64_MAX
        ):
            raise TsvParseError(f"Invalid count in {log_type} field {field_name!r}.")
        return value
    if zeek_type == "int":
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or not _INT64_MIN <= value <= _INT64_MAX
        ):
            raise TsvParseError(f"Invalid integer in {log_type} field {field_name!r}.")
        return value
    if zeek_type in {"interval", "double"}:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise TsvParseError(f"Invalid number in {log_type} field {field_name!r}.")
        return float(value)
    if zeek_type == "bool":
        if not isinstance(value, bool):
            raise TsvParseError(f"Invalid boolean in {log_type} field {field_name!r}.")
        return value
    if zeek_type in {"addr", "enum", "string", "subnet"}:
        if not isinstance(value, str):
            raise TsvParseError(f"Invalid text in {log_type} field {field_name!r}.")
        return value
    raise TsvParseError(f"Unsupported schema type {zeek_type!r} for {field_name!r}.")


def _is_string_service(log_type: str, name: str, zeek_type: str) -> bool:
    return (log_type, name, zeek_type) == ("conn", "service", "string")


def _validate_log_header(
    header: TsvHeader, log_type: str, columns: tuple[LogColumn, ...]
) -> None:
    if log_type != "conn" and header.path is None:
        raise TsvParseError(f"{log_type} header is missing the #path directive.")
    if header.path is not None and header.path != log_type:
        raise TsvParseError(
            f"Zeek log path {header.path!r} does not match requested type {log_type!r}."
        )
    header_types = dict(zip(header.fields, header.types))
    column_by_name = {column.name: column for column in columns}
    required = {column.name for column in columns if column.required}
    missing = sorted(required - header_types.keys())
    unknown = sorted(header_types.keys() - column_by_name.keys())
    if missing:
        raise TsvParseError(
            f"{log_type} header is missing required fields: {', '.join(missing)}."
        )
    if unknown:
        raise TsvParseError(
            f"{log_type} header has unsupported fields: {', '.join(unknown)}."
        )
    mismatched = [
        f"{column.name} (expected {column.zeek_type}, got {header_types[column.name]})"
        for column in columns
        if column.name in header_types
        and header_types[column.name] != column.zeek_type
        and not _is_string_service(log_type, column.name, header_types[column.name])
    ]
    if mismatched:
        raise TsvParseError(
            f"{log_type} header field types do not match the fixed schema: "
            + ", ".join(mismatched)
            + "."
        )


def _open_catalog(parquet_root: Path) -> sqlite3.Connection:
    catalog_path = parquet_root / _CATALOG_NAME
    if catalog_path.is_symlink():
        raise ValueError(f"Parquet catalog must not be a symbolic link: {catalog_path}")
    catalog = sqlite3.connect(catalog_path, timeout=30)
    catalog.execute("PRAGMA foreign_keys = ON")
    catalog.executescript(
        """
        CREATE TABLE IF NOT EXISTS converted_files (
            source_path TEXT PRIMARY KEY,
            fingerprint TEXT NOT NULL,
            rows_written INTEGER NOT NULL,
            rejected_lines INTEGER NOT NULL,
            converted_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS converted_outputs (
            source_path TEXT NOT NULL REFERENCES converted_files(source_path)
                ON DELETE CASCADE,
            relative_path TEXT NOT NULL,
            expired INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (source_path, relative_path)
        );
        """
    )
    catalog.commit()
    return catalog


def _managed_output_path(root: Path, relative_path: str) -> Path:
    candidate = Path(relative_path)
    if candidate.is_absolute():
        raise ValueError(f"Invalid Parquet catalog path: {relative_path!r}")
    output_path = root / candidate
    if output_path.is_symlink():
        raise ValueError(f"Parquet output must not be a symbolic link: {output_path}")
    _assert_within_root(root, output_path)
    return output_path


def _create_partition_directory(root: Path, partition_dir: Path) -> None:
    current = root
    for part in partition_dir.relative_to(root).parts:
        current = current / part
        if current.is_symlink():
            raise ValueError(f"Parquet partition must not traverse a symbolic link: {current}")
        _assert_within_root(root, current)
        current.mkdir(exist_ok=True)


def _assert_within_root(root: Path, path: Path) -> None:
    if not path.resolve().is_relative_to(root.resolve()):
        raise ValueError(f"Path is outside PARQUET_DIR: {path}")


def _source_fingerprint(source: Path, size: int, mtime_ns: int) -> str:
    identity = f"{os.path.normcase(str(source))}\0{size}\0{mtime_ns}"
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


def _storage_root(path: str | Path, *, create: bool) -> Path:
    root = Path(path).expanduser()
    if root.is_symlink():
        raise ValueError(f"PARQUET_DIR must not be a symbolic link: {root}")
    if create:
        root.mkdir(parents=True, exist_ok=True)
    if not root.exists() or not root.is_dir():
        raise ValueError(f"PARQUET_DIR is not a directory: {root}")
    resolved = root.resolve()
    if resolved == Path(resolved.anchor):
        raise ValueError("PARQUET_DIR must not be a filesystem root.")
    return resolved


def _validate_retention_days(retention_days: int) -> None:
    if (
        isinstance(retention_days, bool)
        or not isinstance(retention_days, int)
        or retention_days < 1
    ):
        raise ValueError("retention_days must be a positive integer.")


def _validate_minimum_free_bytes(minimum_free_bytes: int | None) -> None:
    if minimum_free_bytes is not None and (
        isinstance(minimum_free_bytes, bool)
        or not isinstance(minimum_free_bytes, int)
        or minimum_free_bytes < 1
    ):
        raise ValueError("minimum_free_bytes must be a positive integer.")


def _check_minimum_free_space(
    parquet_root: Path,
    minimum_free_bytes: int | None,
) -> None:
    if minimum_free_bytes is None:
        return
    free_bytes = shutil.disk_usage(parquet_root).free
    if free_bytes < minimum_free_bytes:
        raise DiskSpaceError(
            "Stopping conversion to preserve disk space: "
            f"{free_bytes} bytes free, {minimum_free_bytes} bytes required."
        )


def _partition_date(value: str) -> date | None:
    try:
        parsed = date.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.isoformat() == value else None


def _mark_expired_outputs(root: Path, cutoff: date) -> None:
    catalog_path = root / _CATALOG_NAME
    if not catalog_path.exists():
        return
    if catalog_path.is_symlink():
        raise ValueError(f"Parquet catalog must not be a symbolic link: {catalog_path}")
    catalog = sqlite3.connect(catalog_path, timeout=30)
    try:
        catalog.execute("PRAGMA foreign_keys = ON")
        outputs = catalog.execute(
            "SELECT source_path, relative_path FROM converted_outputs"
        ).fetchall()
        expired_rows = []
        for source_path, relative_path in outputs:
            partition_date = _output_partition_date(relative_path)
            if partition_date is not None and partition_date < cutoff:
                expired_rows.append((source_path, relative_path))
        with catalog:
            catalog.executemany(
                "UPDATE converted_outputs SET expired = 1 "
                "WHERE source_path = ? AND relative_path = ?",
                expired_rows,
            )
    finally:
        catalog.close()


def _output_partition_date(relative_path: str) -> date | None:
    parts = Path(relative_path).parts
    date_parts = [part[5:] for part in parts if part.startswith("date=")]
    if len(date_parts) != 1:
        return None
    return _partition_date(date_parts[0])
