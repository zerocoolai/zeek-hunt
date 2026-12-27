import tempfile
import unittest
from datetime import date
from pathlib import Path

from zeek_hunt.discovery import iter_log_entries


class DiscoveryTests(unittest.TestCase):
    def test_reads_dated_folders_and_applies_date_bounds(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for folder in ("2026-12-01", "2026-12-26", "other"):
                (root / folder).mkdir()
                (root / folder / "conn.00.log.gz").touch()
            everything = [p.parent.name for p in iter_log_entries(root) if p.is_file()]
            self.assertEqual(everything, ["2026-12-01", "2026-12-26"])
            day = date(2026, 12, 26)
            recent = [p.parent.name for p in iter_log_entries(root, day, day) if p.is_file()]
            self.assertEqual(recent, ["2026-12-26"])
