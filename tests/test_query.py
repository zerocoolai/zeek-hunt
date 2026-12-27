from __future__ import annotations

import shutil
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from zeek_hunt.parquet import convert_conn_file
from zeek_hunt.query import (
    MAX_QUERY_SECONDS,
    MAX_QUERY_ROWS,
    QueryConcurrencyError,
    QueryTimeoutError,
    QueryValidationError,
    search_logs,
)
from zeek_hunt.schemas import LOG_SCHEMAS

FIXTURE = Path(__file__).parent / "fixtures" / "logs" / "conn.tsv"
START = datetime(2026, 1, 1, tzinfo=timezone.utc)
END = START + timedelta(hours=1)
THIRD_ROW = (
    "1767225720.000000\tC-synthetic-0003\t192.0.2.12\t51000"
    "\t198.51.100.21\t443\ttcp\tssl\t2.0\t64\t128\tSF\n"
)


def _dns_content() -> str:
    columns = LOG_SCHEMAS["dns"]
    values = []
    for column in columns:
        if column.name == "ts":
            value = "1767225601.000000"
        elif column.name == "qtype_name":
            value = "AAAA"
        elif column.name == "uid":
            value = "C-synthetic-0002"
        elif column.zeek_type.startswith(("set[", "vector[")):
            value = "(empty)"
        else:
            value = {
                "addr": "192.0.2.10",
                "bool": "T",
                "count": "1",
                "double": "1.5",
                "enum": "synthetic",
                "int": "-1",
                "interval": "1.5",
                "port": "443",
                "string": "synthetic",
                "subnet": "192.0.2.0/24",
                "time": "1767225601.000000",
            }[column.zeek_type]
        values.append(value)
    return (
        "#separator \\x09\n"
        "#set_separator\t,\n"
        "#empty_field\t(empty)\n"
        "#unset_field\t-\n"
        "#path\tdns\n"
        + "#fields\t"
        + "\t".join(column.name for column in columns)
        + "\n#types\t"
        + "\t".join(column.zeek_type for column in columns)
        + "\n"
        + "\t".join(values)
        + "\n"
    )


class SearchLogsTests(unittest.TestCase):
    def test_searches_an_unconverted_typed_log(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            logs = root / "logs"
            logs.mkdir()
            (logs / "dns.log").write_text(_dns_content(), encoding="utf-8")

            result = search_logs(
                "dns",
                START,
                END,
                logs,
                root / "parquet",
                filters={"qtype_name": "AAAA"},
            )

        uid_index = result.columns.index("uid")
        timestamp_index = result.columns.index("ts")
        self.assertEqual(result.unconverted_files, 1)
        self.assertEqual(len(result.rows), 1)
        self.assertEqual(result.rows[0][uid_index], "C-synthetic-0002")
        self.assertEqual(result.rows[0][timestamp_index].tzinfo, timezone.utc)
        self.assertEqual(result.rows[0][result.columns.index("type")], "dns")

    def test_searches_converted_and_raw_logs_without_duplicates(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            logs = root / "logs"
            logs.mkdir()
            converted_source = logs / "conn.log.2026-01-01-00-00-00"
            shutil.copyfile(FIXTURE, converted_source)
            parquet = root / "parquet"
            convert_conn_file(converted_source, parquet, today=START.date())

            raw_source = logs / "conn.log"
            header = "".join(
                line
                for line in FIXTURE.read_text(encoding="utf-8").splitlines(
                    keepends=True
                )
                if line.startswith("#")
            )
            raw_source.write_text(
                header + THIRD_ROW + "malformed\n",
                encoding="utf-8",
            )

            result = search_logs(
                "conn", START, END, logs, parquet, limit=3
            )
            truncated = search_logs("conn", START, END, logs, parquet, limit=2)

        uid_index = result.columns.index("uid")
        self.assertEqual(result.parquet_files, 1)
        self.assertEqual(result.unconverted_files, 1)
        self.assertEqual(result.rejected_lines, 1)
        self.assertFalse(result.truncated)
        self.assertEqual(
            [row[uid_index] for row in result.rows],
            ["C-synthetic-0003", "C-synthetic-0002", "C-synthetic-0001"],
        )
        self.assertIn("malformed record", result.warnings[0])

        self.assertTrue(truncated.truncated)
        self.assertEqual(len(truncated.rows), 2)

    def test_applies_parameterized_filters_to_parquet_rows(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            logs = root / "logs"
            logs.mkdir()
            source = logs / "conn.log.2026-01-01-00-00-00"
            shutil.copyfile(FIXTURE, source)
            parquet = root / "parquet"
            convert_conn_file(source, parquet, today=START.date())

            range_start = START + timedelta(seconds=60)
            result = search_logs(
                "conn",
                range_start,
                range_start + timedelta(seconds=1),
                logs,
                parquet,
                filters={"uid": "C-synthetic-0002"},
            )

        uid_index = result.columns.index("uid")
        timestamp_index = result.columns.index("ts")
        self.assertEqual(result.parquet_files, 1)
        self.assertEqual(result.unconverted_files, 0)
        self.assertEqual(len(result.rows), 1)
        self.assertEqual(result.rows[0][uid_index], "C-synthetic-0002")
        self.assertEqual(result.rows[0][timestamp_index].tzinfo, timezone.utc)

    def test_changed_source_uses_raw_instead_of_stale_parquet(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            logs = root / "logs"
            logs.mkdir()
            source = logs / "conn.log.2026-01-01-00-00-00"
            shutil.copyfile(FIXTURE, source)
            parquet = root / "parquet"
            convert_conn_file(source, parquet, today=START.date())

            with source.open("a", encoding="utf-8") as log_file:
                log_file.write(THIRD_ROW)

            result = search_logs("conn", START, END, logs, parquet)

        uid_index = result.columns.index("uid")
        self.assertEqual(result.parquet_files, 0)
        self.assertEqual(result.unconverted_files, 1)
        self.assertEqual(
            {row[uid_index] for row in result.rows},
            {"C-synthetic-0001", "C-synthetic-0002", "C-synthetic-0003"},
        )

    def test_parameterized_filter_and_no_logs_warning(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            logs = root / "logs"
            logs.mkdir()

            result = search_logs(
                "conn",
                START,
                END,
                logs,
                root / "missing-parquet",
                filters={"uid": "' OR 1=1 --"},
            )

        self.assertEqual(result.rows, ())
        self.assertEqual(result.parquet_files, 0)
        self.assertEqual(result.unconverted_files, 0)
        self.assertTrue(any("No conn logs" in warning for warning in result.warnings))

    def test_rejects_unbounded_or_invalid_search_requests(self) -> None:
        with self.assertRaisesRegex(QueryValidationError, "timezone-aware"):
            search_logs(
                "conn",
                datetime(2026, 1, 1),
                END,
                ".",
                ".",
            )
        with self.assertRaisesRegex(QueryValidationError, "90 days"):
            search_logs(
                "conn",
                START,
                START + timedelta(days=91),
                ".",
                ".",
            )
        with self.assertRaisesRegex(QueryValidationError, "limit"):
            search_logs("conn", START, END, ".", ".", limit=MAX_QUERY_ROWS + 1)
        with self.assertRaisesRegex(QueryValidationError, "timeout_seconds"):
            search_logs(
                "conn",
                START,
                END,
                ".",
                ".",
                timeout_seconds=MAX_QUERY_SECONDS + 1,
            )
        with self.assertRaisesRegex(QueryValidationError, "Unsupported filter field"):
            search_logs(
                "conn",
                START,
                END,
                ".",
                ".",
                filters={"uid; DROP TABLE raw_rows": "bad"},
            )

    def test_rejects_search_when_concurrency_limit_is_reached(self) -> None:
        with patch("zeek_hunt.query._QUERY_SLOTS") as slots:
            slots.acquire.return_value = False
            with self.assertRaises(QueryConcurrencyError):
                search_logs("conn", START, END, ".", ".")
            slots.release.assert_not_called()

    def test_raises_when_runtime_budget_is_exhausted(self) -> None:
        with patch("zeek_hunt.query.time.monotonic", side_effect=[0.0, 2.0]):
            with self.assertRaises(QueryTimeoutError):
                search_logs(
                    "conn",
                    START,
                    END,
                    ".",
                    ".",
                    timeout_seconds=1,
                )


if __name__ == "__main__":
    unittest.main()
