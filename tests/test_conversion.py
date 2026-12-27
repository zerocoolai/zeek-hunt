from __future__ import annotations

import gzip
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from zeek_hunt.conversion import backfill_logs, convert_recent_logs


FIXTURE = Path(__file__).parent / "fixtures" / "logs" / "conn.tsv"


def _write_log(
    path: Path,
    opened: str,
    *,
    compressed: bool = False,
) -> bytes:
    content = FIXTURE.read_text(encoding="utf-8").replace(
        "#open\t2026-01-01-00-00-00",
        f"#open\t{opened}",
    )
    if compressed:
        with gzip.open(path, "wt", encoding="utf-8") as log_file:
            log_file.write(content)
    else:
        path.write_text(content, encoding="utf-8")
    return path.read_bytes()


class ConversionOrchestrationTests(unittest.TestCase):
    def test_backfill_defaults_to_one_day_and_reports_retention_projection(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            logs = root / "logs"
            logs.mkdir()
            current = _write_log(logs / "conn.log.1", "2026-01-02-00-00-00")
            _write_log(
                logs / "conn.log.2.gz",
                "2026-01-01-00-00-00",
                compressed=True,
            )
            active = _write_log(logs / "conn.log", "2026-01-02-23-00-00")

            summary = backfill_logs(
                logs,
                root / "parquet",
                now=datetime(2026, 1, 3, tzinfo=timezone.utc),
                min_free_disk_percent=1,
                log_types=("conn",),
            )

            self.assertEqual(summary.sources_seen, 1)
            self.assertEqual(summary.converted, 1)
            self.assertEqual(summary.rows_written, 2)
            self.assertEqual(summary.backlog_files, 1)
            self.assertEqual(summary.missing_log_types, ())
            self.assertGreater(summary.projected_parquet_bytes or 0, 0)
            self.assertEqual((logs / "conn.log.1").read_bytes(), current)
            self.assertEqual((logs / "conn.log").read_bytes(), active)
            self.assertFalse((root / "parquet" / "type=conn").is_symlink())

    def test_recent_conversion_skips_active_logs_and_reports_missing_types(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            logs = root / "logs"
            logs.mkdir()
            _write_log(logs / "conn.log.1", "2026-01-02-22-00-00")
            _write_log(logs / "conn.log", "2026-01-02-23-30-00")

            summary = convert_recent_logs(
                logs,
                root / "parquet",
                now=datetime(2026, 1, 3, tzinfo=timezone.utc),
                min_free_disk_percent=1,
            )

            self.assertEqual(summary.converted, 1)
            self.assertEqual(summary.sources_seen, 1)
            self.assertNotIn("conn", summary.missing_log_types)
            self.assertEqual(len(summary.missing_log_types), 14)
            self.assertEqual(summary.issues, ())
            self.assertIsNone(summary.projected_parquet_bytes)

    def test_low_disk_reserve_stops_before_processing_sources(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            logs = root / "logs"
            logs.mkdir()
            _write_log(logs / "conn.log.1", "2026-01-02-22-00-00")
            with (
                patch("zeek_hunt.conversion._disk_usage", return_value=(1000, 99)),
                patch("zeek_hunt.conversion.convert_log_file") as convert_file,
            ):
                summary = convert_recent_logs(
                    logs,
                    root / "parquet",
                    now=datetime(2026, 1, 3, tzinfo=timezone.utc),
                    min_free_disk_percent=10,
                    log_types=("conn",),
                )

            self.assertTrue(summary.stopped_for_disk)
            self.assertEqual(summary.converted, 0)
            convert_file.assert_not_called()

    def test_reports_malformed_and_future_open_timestamps(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            logs = root / "logs"
            logs.mkdir()
            _write_log(logs / "conn.log.1", "not-a-date")
            _write_log(logs / "conn.log.2", "2026-01-03-01-00-00")

            summary = convert_recent_logs(
                logs,
                root / "parquet",
                now=datetime(2026, 1, 3, tzinfo=timezone.utc),
                min_free_disk_percent=1,
                log_types=("conn",),
            )

            self.assertEqual(summary.converted, 0)
            self.assertEqual(len(summary.issues), 2)
            self.assertTrue(any("Invalid Zeek #open" in issue.message for issue in summary.issues))
            self.assertTrue(any("in the future" in issue.message for issue in summary.issues))

    def test_rejects_backfill_larger_than_retention(self) -> None:
        with self.assertRaisesRegex(ValueError, "cannot exceed retention_days"):
            backfill_logs(
                ".",
                ".",
                days=91,
                retention_days=90,
            )


if __name__ == "__main__":
    unittest.main()
