from __future__ import annotations

import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

from zeek_hunt.conversion import backfill_logs


TARGET_BYTES_PER_DAY = 20_000_000_000
SAMPLE_BYTES = 4 * 1024 * 1024
FIXTURE = Path(__file__).parent / "fixtures" / "logs" / "conn.tsv"


class ConversionCapacityTests(unittest.TestCase):
    def test_synthetic_throughput_meets_twenty_gigabytes_per_day(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            logs = root / "logs"
            logs.mkdir()
            source = logs / "conn.log.1"
            fixture = FIXTURE.read_text(encoding="utf-8")
            header, row = fixture.rsplit("\n", 2)[0], fixture.splitlines()[-1]
            with source.open("w", encoding="utf-8") as log_file:
                log_file.write(header)
                log_file.write("\n")
                bytes_written = len(header.encode("utf-8")) + 1
                row_bytes = len(row.encode("utf-8")) + 1
                while bytes_written < SAMPLE_BYTES:
                    log_file.write(row)
                    log_file.write("\n")
                    bytes_written += row_bytes

            started = time.perf_counter()
            summary = backfill_logs(
                logs,
                root / "parquet",
                days=1,
                now=datetime(2026, 1, 2, tzinfo=timezone.utc),
                min_free_disk_percent=1,
                log_types=("conn",),
            )
            elapsed = time.perf_counter() - started

            throughput_bytes_per_day = summary.source_bytes / elapsed * 86_400
            self.assertEqual(summary.converted, 1)
            self.assertGreaterEqual(summary.rows_written, 1)
            self.assertGreaterEqual(
                throughput_bytes_per_day,
                TARGET_BYTES_PER_DAY,
                msg=(
                    f"Synthetic throughput was {throughput_bytes_per_day:,.0f} "
                    f"bytes/day; target is {TARGET_BYTES_PER_DAY:,}."
                ),
            )


if __name__ == "__main__":
    unittest.main()
