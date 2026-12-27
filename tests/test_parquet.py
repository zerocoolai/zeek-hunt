from __future__ import annotations

import gzip
import shutil
import tempfile
import unittest
from datetime import date, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import duckdb

from zeek_hunt.parquet import (
    DiskSpaceError,
    apply_retention,
    convert_conn_file,
    convert_log_file,
)
from zeek_hunt.schemas import LOG_SCHEMAS


FIXTURES = Path(__file__).parent / "fixtures" / "logs"


class ConnParquetTests(unittest.TestCase):
    def test_conversion_stops_before_writing_below_free_space_reserve(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "conn.log.1"
            shutil.copyfile(FIXTURES / "conn.tsv", source)
            parquet_dir = root / "parquet"

            with patch(
                "zeek_hunt.parquet.shutil.disk_usage",
                return_value=SimpleNamespace(free=99),
            ):
                with self.assertRaises(DiskSpaceError):
                    convert_conn_file(
                        source, parquet_dir, minimum_free_bytes=100
                    )

            self.assertFalse(list(parquet_dir.rglob("*.parquet")))

    def test_frees_staged_data_if_reserve_is_reached_during_conversion(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "conn.log.1"
            shutil.copyfile(FIXTURES / "conn.tsv", source)
            parquet_dir = root / "parquet"
            disk_state = [
                SimpleNamespace(free=1000),
                SimpleNamespace(free=99),
            ]

            with patch(
                "zeek_hunt.parquet.shutil.disk_usage",
                side_effect=disk_state,
            ):
                with self.assertRaises(DiskSpaceError):
                    convert_conn_file(
                        source, parquet_dir, minimum_free_bytes=100
                    )

            self.assertFalse(list(parquet_dir.rglob("*.parquet")))
            self.assertFalse(list(parquet_dir.glob(".zeek-hunt-stage-*")))

    def test_rejects_invalid_free_space_reserve(self) -> None:
        for value in (0, -1, True):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "positive integer"):
                    convert_conn_file("missing.log", ".", minimum_free_bytes=value)

    def test_writes_typed_zstd_parquet_with_utc_partitions(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "conn.log.1.gz"
            with gzip.open(source, "wt", encoding="utf-8") as log_file:
                log_file.write((FIXTURES / "conn.tsv").read_text(encoding="utf-8"))
            parquet_dir = root / "parquet"

            result = convert_conn_file(
                source, parquet_dir, today=date(2026, 1, 2)
            )

            self.assertFalse(result.skipped)
            self.assertEqual(result.rows_written, 2)
            self.assertEqual(result.rejected_lines, 0)
            self.assertEqual(len(result.output_files), 1)
            output = result.output_files[0]
            self.assertEqual(
                output.relative_to(parquet_dir).as_posix().split("/")[:4],
                ["type=conn", "date=2026-01-01", "hour=00", output.name],
            )
            self.assertFalse(list(output.parent.glob(".conn-*.parquet")))

            connection = duckdb.connect()
            try:
                rows = connection.execute(
                    'SELECT uid, "id.orig_p", service, local_orig, epoch_us(ts) '
                    "FROM read_parquet(?) ORDER BY uid",
                    [str(output)],
                ).fetchall()
                compression = connection.execute(
                    "SELECT DISTINCT compression FROM parquet_metadata(?)",
                    [str(output)],
                ).fetchall()
                partition = connection.execute(
                    "SELECT type, date, hour FROM read_parquet(?)",
                    [str(output)],
                ).fetchone()
            finally:
                connection.close()

        self.assertEqual(rows[0][0:3], ("C-synthetic-0001", 54321, ["ssl"]))
        self.assertIsNone(rows[0][3])
        self.assertEqual(rows[0][4], 1_767_225_600_125_000)
        self.assertEqual(compression, [("ZSTD",)])
        self.assertEqual(partition, ("conn", date(2026, 1, 1), "00"))

    def test_rerun_skips_unchanged_source_and_rewrites_changed_source(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "conn.log.1"
            shutil.copyfile(FIXTURES / "conn.tsv", source)
            parquet_dir = root / "parquet"
            options = {"today": date(2026, 1, 2)}

            first = convert_conn_file(source, parquet_dir, **options)
            output = first.output_files[0]
            original_mtime = output.stat().st_mtime_ns
            unchanged = convert_conn_file(source, parquet_dir, **options)

            self.assertTrue(unchanged.skipped)
            self.assertEqual(unchanged.rows_written, 2)
            self.assertEqual(output.stat().st_mtime_ns, original_mtime)

            with source.open("a", encoding="utf-8") as log_file:
                log_file.write(
                    "1767225720.000000\tC-synthetic-0003\t192.0.2.12\t51000"
                    "\t198.51.100.21\t443\ttcp\tssl\t2.0\t64\t128\tSF\n"
                )
            changed = convert_conn_file(source, parquet_dir, **options)

            self.assertFalse(changed.skipped)
            self.assertEqual(changed.rows_written, 3)
            self.assertEqual(changed.output_files, (output,))
            connection = duckdb.connect()
            try:
                row_count = connection.execute(
                    "SELECT count(*) FROM read_parquet(?)", [str(output)]
                ).fetchone()[0]
            finally:
                connection.close()
            self.assertEqual(row_count, 3)

    def test_counts_rejected_rows_and_keeps_converting(self) -> None:
        content = (
            "#separator \\x09\n"
            "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p"
            "\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\n"
            "#types\ttime\tstring\taddr\tport\taddr\tport\tenum"
            "\tset[string]\tinterval\tcount\tcount\tstring\n"
            "1767225600.0\tbad\t192.0.2.1\tinvalid\t198.51.100.1"
            "\t443\ttcp\tssl\t1.0\t10\t20\tSF\n"
            "1767225660.0\tgood\t192.0.2.2\t53000\t198.51.100.2"
            "\t443\ttcp\tssl\t1.0\t10\t20\tSF\n"
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "conn.log.1"
            source.write_text(content, encoding="utf-8")

            result = convert_conn_file(
                source, root / "parquet", today=date(2026, 1, 2)
            )

            self.assertEqual(result.rows_written, 1)
            self.assertEqual(result.rejected_lines, 1)
            connection = duckdb.connect()
            try:
                uids = connection.execute(
                    "SELECT uid FROM read_parquet(?)", [str(result.output_files[0])]
                ).fetchall()
            finally:
                connection.close()
            self.assertEqual(uids, [("good",)])

    def test_rejects_unknown_conn_columns_without_writing_parquet(self) -> None:
        content = (FIXTURES / "conn.tsv").read_text(encoding="utf-8").replace(
            "#fields\tts", "#fields\tunknown_field\tts"
        ).replace("#types\ttime", "#types\tstring\ttime")
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "conn.log.1"
            source.write_text(content, encoding="utf-8")
            parquet_dir = root / "parquet"

            with self.assertRaisesRegex(ValueError, "unsupported fields"):
                convert_conn_file(source, parquet_dir, today=date(2026, 1, 2))

            self.assertFalse(list(parquet_dir.rglob("*.parquet")))

    def test_retention_removes_only_expired_hour_partitions(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir) / "parquet"
            today = date(2026, 12, 25)
            cutoff = today - timedelta(days=90)
            old_conn = root / "type=conn" / "date=2026-01-01" / "hour=00"
            old_dns = root / "type=dns" / "date=2026-01-01" / "hour=01"
            recent = root / "type=conn" / f"date={cutoff.isoformat()}" / "hour=02"
            for directory in (old_conn, old_dns, recent):
                directory.mkdir(parents=True)
                (directory / "sample.parquet").write_bytes(b"fixture")
            marker = root / "keep.txt"
            marker.write_text("not a partition", encoding="utf-8")

            removed = apply_retention(root, 90, today=today)

            self.assertEqual(set(removed), {old_conn, old_dns})
            self.assertFalse(old_conn.exists())
            self.assertFalse(old_dns.exists())
            self.assertTrue((recent / "sample.parquet").exists())
            self.assertTrue(marker.exists())

    def test_expired_outputs_stay_skipped_on_rerun(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "conn.log.1"
            shutil.copyfile(FIXTURES / "conn.tsv", source)
            parquet_dir = root / "parquet"

            first = convert_conn_file(
                source, parquet_dir, today=date(2026, 1, 2)
            )
            self.assertTrue(first.output_files[0].exists())

            removed = apply_retention(parquet_dir, 90, today=date(2026, 6, 1))
            rerun = convert_conn_file(
                source, parquet_dir, today=date(2026, 6, 1)
            )

            self.assertEqual(len(removed), 1)
            self.assertTrue(rerun.skipped)
            self.assertEqual(rerun.rows_written, 2)
            self.assertEqual(rerun.output_files, ())


class LogTypeParquetTests(unittest.TestCase):
    @staticmethod
    def _value(zeek_type: str) -> str:
        if zeek_type.startswith(("set[", "vector[")):
            item_type = zeek_type[zeek_type.index("[") + 1 : -1]
            return ",".join(LogTypeParquetTests._value(item_type) for _ in range(2))
        return {
            "addr": "192.0.2.23",
            "bool": "T",
            "count": "123",
            "double": "1.25",
            "enum": "synthetic",
            "int": "-12",
            "interval": "1.25",
            "port": "443",
            "string": "synthetic",
            "subnet": "192.0.2.0/24",
            "time": "1767225600.125000",
        }[zeek_type]

    @classmethod
    def _content(cls, log_type: str) -> str:
        columns = LOG_SCHEMAS[log_type]
        fields = "\t".join(column.name for column in columns)
        types = "\t".join(column.zeek_type for column in columns)
        values = "\t".join(cls._value(column.zeek_type) for column in columns)
        return (
            "#separator \\x09\n"
            "#set_separator\t,\n"
            "#empty_field\t(empty)\n"
            "#unset_field\t-\n"
            f"#path\t{log_type}\n"
            f"#fields\t{fields}\n"
            f"#types\t{types}\n"
            f"{values}\n"
        )

    def test_converts_each_fixed_log_schema_with_typed_fields(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            parquet_dir = root / "parquet"
            for log_type, columns in LOG_SCHEMAS.items():
                with self.subTest(log_type=log_type):
                    suffix = ".log.gz" if log_type == "dns" else ".log"
                    source = root / f"{log_type}{suffix}"
                    content = self._content(log_type)
                    if source.suffix == ".gz":
                        with gzip.open(source, "wt", encoding="utf-8") as log_file:
                            log_file.write(content)
                    else:
                        source.write_text(content, encoding="utf-8")

                    result = convert_log_file(
                        source, parquet_dir, log_type, today=date(2026, 1, 2)
                    )

                    self.assertEqual(result.rows_written, 1)
                    self.assertEqual(result.rejected_lines, 0)
                    self.assertEqual(len(result.output_files), 1)
                    output = result.output_files[0]
                    self.assertEqual(
                        output.relative_to(parquet_dir).parts[:3],
                        (
                            f"type={log_type}",
                            "date=2026-01-01",
                            "hour=00",
                        ),
                    )
                    connection = duckdb.connect()
                    try:
                        row = connection.execute(
                            "SELECT epoch_us(ts) FROM read_parquet(?)", [str(output)]
                        ).fetchone()
                        names = [
                            description[0]
                            for description in connection.execute(
                                "SELECT * FROM read_parquet(?) LIMIT 0", [str(output)]
                            ).description
                        ]
                    finally:
                        connection.close()

                    self.assertEqual(row, (1_767_225_600_125_000,))
                    self.assertEqual(
                        set(names),
                        {column.name for column in columns} | {"type", "date", "hour"},
                    )

    def test_preserves_dns_arrays_and_rejects_custom_columns(self) -> None:
        content = self._content("dns")
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "dns.log"
            source.write_text(content, encoding="utf-8")
            output = convert_log_file(
                source, root / "parquet", "dns", today=date(2026, 1, 2)
            ).output_files[0]
            connection = duckdb.connect()
            try:
                values = connection.execute(
                    "SELECT answers, TTLs FROM read_parquet(?)", [str(output)]
                ).fetchone()
            finally:
                connection.close()
            self.assertEqual(values, (["synthetic", "synthetic"], [1.25, 1.25]))

            mismatched_types = content.replace("#types\ttime", "#types\tstring", 1)
            source.write_text(mismatched_types, encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "field types do not match"):
                convert_log_file(
                    source, root / "parquet", "dns", today=date(2026, 1, 2)
                )

            changed_content = content.replace(
                "#fields\t", "#fields\tcustom_value\t"
            ).replace(
                "#types\t", "#types\tstring\t"
            )
            source.write_text(changed_content, encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unsupported fields"):
                convert_log_file(
                    source, root / "parquet", "dns", today=date(2026, 1, 2)
                )

    def test_rejects_a_log_path_that_does_not_match_the_requested_type(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "dns.log"
            source.write_text(
                self._content("dns").replace("#path\tdns", "#path\tconn"),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "does not match requested type"):
                convert_log_file(source, root / "parquet", "dns")

    def test_requires_path_directive_for_non_conn_logs(self) -> None:
        content = self._content("dns").replace("#path\tdns\n", "")
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "dns.log"
            source.write_text(content, encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "missing the #path directive"):
                convert_log_file(source, root / "parquet", "dns")


if __name__ == "__main__":
    unittest.main()
