import tempfile
import unittest
from datetime import date
from pathlib import Path

import duckdb

from zeek_hunt.parquet import convert_log_file


class StringServiceTests(unittest.TestCase):
    def test_converts_string_service_to_a_list(self) -> None:
        fields = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
                  "proto", "service", "conn_state"]
        types = ["time", "string", "addr", "port", "addr", "port",
                 "enum", "string", "string"]
        row = ["1767225600.0", "C1", "10.0.0.1", "1000", "10.0.0.2", "443",
               "tcp", "ssl,http", "SF"]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            source = root / "conn.log"
            source.write_text("\n".join([
                "#separator \\x09", "#set_separator\t,", "#empty_field\t(empty)",
                "#unset_field\t-", "#path\tconn",
                "#fields\t" + "\t".join(fields), "#types\t" + "\t".join(types),
                "\t".join(row), ""]), encoding="utf-8")
            result = convert_log_file(source, root / "pq", "conn", today=date(2026, 1, 2))
            self.assertEqual((result.rows_written, result.rejected_lines), (1, 0))
            found = duckdb.sql(
                "SELECT service FROM read_parquet(?)",
                params=[str(result.output_files[0])],
            ).fetchall()
            self.assertEqual(found, [(["ssl", "http"],)])
