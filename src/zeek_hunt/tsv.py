"""Streaming parser for Zeek TSV logs."""

from __future__ import annotations

import gzip
import math
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO


class TsvParseError(ValueError):
    """Raised when a Zeek TSV header or record is invalid."""


@dataclass(frozen=True)
class TsvHeader:
    separator: str
    set_separator: str
    empty_field: str
    unset_field: str
    fields: tuple[str, ...]
    types: tuple[str, ...]
    path: str | None = None
    opened: str | None = None


def parse_tsv_header(lines: Iterable[str]) -> TsvHeader:
    """Parse Zeek header directives and validate the field schema."""
    separator = "\t"
    set_separator = ","
    empty_field = "(empty)"
    unset_field = "-"
    path: str | None = None
    opened: str | None = None
    fields_value: str | None = None
    types_value: str | None = None

    for line in lines:
        line = line.rstrip("\r\n")
        if not line.startswith("#"):
            break
        match = re.match(r"^#([^ \t]+)[ \t]+(.*)$", line)
        if match is None:
            continue
        directive, value = match.groups()

        if directive == "separator":
            separator = _parse_separator(value)
        elif directive == "set_separator":
            set_separator = value
        elif directive == "empty_field":
            empty_field = value
        elif directive == "unset_field":
            unset_field = value
        elif directive == "path":
            path = value
        elif directive == "open":
            opened = value
        elif directive == "fields":
            fields_value = value
        elif directive == "types":
            types_value = value

    fields = fields_value.split(separator) if fields_value is not None else None
    types = types_value.split(separator) if types_value is not None else None
    if not fields or not types:
        raise TsvParseError("Zeek TSV header must contain #fields and #types.")
    if len(fields) != len(types):
        raise TsvParseError(
            f"Zeek TSV header has {len(fields)} fields but {len(types)} types."
        )
    if any(not field for field in fields) or len(set(fields)) != len(fields):
        raise TsvParseError("Zeek TSV header field names must be non-empty and unique.")
    if len(separator) != 1:
        raise TsvParseError("Zeek TSV field separator must be one character.")
    if not set_separator:
        raise TsvParseError("Zeek TSV set separator must not be empty.")

    return TsvHeader(
        separator=separator,
        set_separator=set_separator,
        empty_field=empty_field,
        unset_field=unset_field,
        fields=fields,
        types=types,
        path=path,
        opened=opened,
    )


def parse_tsv_record(line: str, header: TsvHeader) -> dict[str, object] | None:
    """Parse one record, returning None for comments and blank lines."""
    line = line.rstrip("\r\n")
    if not line.strip() or line.startswith("#"):
        return None

    values = line.split(header.separator)
    if len(values) != len(header.fields):
        raise TsvParseError(
            f"Expected {len(header.fields)} values, found {len(values)}."
        )

    record: dict[str, object] = {}
    for field, field_type, raw in zip(header.fields, header.types, values):
        if raw == header.unset_field:
            continue
        if raw == header.empty_field:
            record[field] = _empty_value(field_type)
            continue
        try:
            record[field] = _convert_value(raw, field_type, header.set_separator)
        except ValueError as error:
            raise TsvParseError(
                f"Invalid value for field {field!r} ({field_type})."
            ) from error

    return record


def iter_tsv_records(
    lines: Iterable[str],
    *,
    on_reject: Callable[[int, TsvParseError], None] | None = None,
) -> Iterator[dict[str, object]]:
    """Yield records without retaining the full log; report rejects when requested."""
    header_lines: list[str] = []
    header: TsvHeader | None = None

    for line_number, line in enumerate(lines, start=1):
        if header is None:
            if line_number == 1:
                if line.startswith("\ufeff"):
                    line = line[1:]
            if line.startswith("#"):
                header_lines.append(line)
                continue
            if not line.strip():
                continue
            try:
                header = parse_tsv_header(header_lines)
            except TsvParseError as error:
                raise TsvParseError(
                    f"Invalid header before line {line_number}: {error}"
                ) from error

        try:
            record = parse_tsv_record(line, header)
        except TsvParseError as error:
            if on_reject is not None:
                on_reject(line_number, error)
                continue
            raise TsvParseError(f"Line {line_number}: {error}") from error
        if record is not None:
            yield record

    if header is None:
        try:
            parse_tsv_header(header_lines)
        except TsvParseError as error:
            raise TsvParseError(f"Invalid or missing Zeek TSV header: {error}") from error


def parse_tsv_content(content: str) -> list[dict[str, object]]:
    """Parse TSV content in memory; use iter_tsv_file for large log files."""
    return list(iter_tsv_records(content.splitlines(keepends=True)))


def iter_tsv_file(
    path: str | Path,
    *,
    on_reject: Callable[[int, TsvParseError], None] | None = None,
) -> Iterator[dict[str, object]]:
    """Stream records from a UTF-8 Zeek TSV file, optionally gzip-compressed."""
    with _open_tsv_text(path) as log_file:
        yield from iter_tsv_records(log_file, on_reject=on_reject)


def read_tsv_header(path: str | Path) -> TsvHeader:
    """Read only the header of a Zeek TSV file."""
    header_lines: list[str] = []
    with _open_tsv_text(path) as log_file:
        for line_number, line in enumerate(log_file, start=1):
            if line_number == 1 and line.startswith("\ufeff"):
                line = line[1:]
            if line.startswith("#"):
                header_lines.append(line)
                continue
            if not line.strip():
                continue
            break
    return parse_tsv_header(header_lines)


def _open_tsv_text(path: str | Path) -> TextIO:
    log_path = Path(path)
    opener = gzip.open if log_path.suffix == ".gz" else open
    return opener(log_path, "rt", encoding="utf-8-sig", newline="")


def _parse_separator(value: str) -> str:
    if value.startswith(r"\x"):
        digits = value[2:]
        if not re.fullmatch(r"[0-9a-fA-F]{2}", digits):
            raise TsvParseError(f"Invalid Zeek TSV separator: {value!r}.")
        separator = chr(int(digits, 16))
    else:
        separator = value
    if len(separator) != 1 or separator in "\r\n":
        raise TsvParseError("Zeek TSV field separator must be one character.")
    return separator


def _empty_value(field_type: str) -> object:
    if _collection_type(field_type) is not None:
        return []
    if field_type in {"count", "int", "port", "double", "time", "interval"}:
        return 0
    if field_type == "bool":
        return False
    return ""


def _convert_value(raw: str, field_type: str, set_separator: str) -> object:
    collection = _collection_type(field_type)
    if collection is not None:
        if not raw:
            return []
        _, inner_type = collection
        values = raw.split(set_separator)
        return [_convert_scalar(value, inner_type) for value in values]
    return _convert_scalar(raw, field_type)


def _collection_type(field_type: str) -> tuple[str, str] | None:
    match = re.fullmatch(r"(set|vector)\[(.+)]", field_type)
    if match is None:
        return None
    return match.group(1), match.group(2)


def _convert_scalar(raw: str, field_type: str) -> object:
    if field_type in {"time", "double", "interval"}:
        value = float(raw)
        if not math.isfinite(value):
            raise ValueError("numeric value must be finite")
        return value
    if field_type in {"count", "int", "port"}:
        if not re.fullmatch(r"[+-]?[0-9]+", raw):
            raise ValueError("expected an integer")
        return int(raw)
    if field_type == "bool":
        if raw in {"T", "true"}:
            return True
        if raw in {"F", "false"}:
            return False
        raise ValueError("expected T, F, true, or false")
    return raw
