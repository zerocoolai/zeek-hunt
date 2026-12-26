from __future__ import annotations

import gzip
import tempfile
import unittest
from pathlib import Path

from zeek_hunt.tsv import (
    TsvParseError,
    iter_tsv_file,
    iter_tsv_records,
    parse_tsv_content,
    parse_tsv_header,
    parse_tsv_record,
)


FIXTURES = Path(__file__).parent / "fixtures" / "logs"


class TsvParserTests(unittest.TestCase):
    def test_parses_synthetic_conn_fixture_with_header_types(self) -> None:
        records = parse_tsv_content((FIXTURES / "conn.tsv").read_text(encoding="utf-8"))

        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]["ts"], 1767225600.125)
        self.assertEqual(records[0]["id.orig_p"], 54321)
        self.assertEqual(records[0]["service"], ["ssl"])
        self.assertEqual(records[1]["id.resp_p"], 53)

    def test_parses_sets_vectors_empty_and_unset_fields(self) -> None:
        header = parse_tsv_header(
            [
                "#separator \\x09",
                "#empty_field\t(empty)",
                "#unset_field\t-",
                "#fields\ttags\tports\tname\tmissing\tok",
                "#types\tset[string]\tvector[port]\tstring\tcount\tbool",
            ]
        )

        record = parse_tsv_record("one,two\t53,443\t(empty)\t-\tT", header)

        self.assertIsNotNone(record)
        assert record is not None
        self.assertEqual(record["tags"], ["one", "two"])
        self.assertEqual(record["ports"], [53, 443])
        self.assertEqual(record["name"], "")
        self.assertNotIn("missing", record)
        self.assertIs(record["ok"], True)

    def test_rejects_header_with_mismatched_fields_and_types(self) -> None:
        with self.assertRaisesRegex(TsvParseError, "2 fields but 1 types"):
            parse_tsv_header(["#fields\tts\tuid", "#types\ttime"])

    def test_rejects_malformed_rows_with_line_number(self) -> None:
        content = "#fields\tts\tport\n#types\ttime\tport\n1.0\tnot-a-port\n"

        with self.assertRaisesRegex(TsvParseError, "Line 3: Invalid value for field 'port'"):
            list(iter_tsv_records(content.splitlines(keepends=True)))

        with self.assertRaisesRegex(TsvParseError, "Expected 2 values, found 1"):
            parse_tsv_content("#fields\tts\tuid\n#types\ttime\tstring\n1.0\n")

    def test_reports_rejected_lines_and_continues_when_callback_is_given(self) -> None:
        content = "#fields\tts\tport\n#types\ttime\tport\n1.0\tbad\n2.0\t80\n"
        rejected: list[tuple[int, TsvParseError]] = []

        records = list(
            iter_tsv_records(
                content.splitlines(keepends=True),
                on_reject=lambda line_number, error: rejected.append(
                    (line_number, error)
                ),
            )
        )

        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["port"], 80)
        self.assertEqual(len(rejected), 1)
        self.assertEqual(rejected[0][0], 3)

    def test_streams_gzip_tsv_file(self) -> None:
        content = (FIXTURES / "dns.tsv").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as temp_dir:
            compressed_path = Path(temp_dir) / "dns.tsv.gz"
            with gzip.open(compressed_path, "wt", encoding="utf-8") as log_file:
                log_file.write(content)

            records = list(iter_tsv_file(compressed_path))

        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]["query"], "example.test")
        self.assertEqual(records[1]["rcode_name"], "NXDOMAIN")


if __name__ == "__main__":
    unittest.main()
