from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from zeek_hunt.audit import AuditLog


class AuditLogTests(unittest.TestCase):
    def test_records_search_metadata_and_redacts_sensitive_parameters(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "audit.jsonl"
            audit = AuditLog(path)
            try:
                audit.write(
                    user="alice",
                    tool="search_logs",
                    parameters={
                        "log_type": "conn",
                        "filters": {
                            "query": "example.org",
                            "uid": "A" * 43,
                            "note": f"Bearer {'B' * 43}",
                            "api_token": "never-log-this",
                            "password": "also-secret",
                        },
                    },
                    result_count=3,
                    outcome="success",
                )
            finally:
                audit.close()

            event = json.loads(path.read_text(encoding="utf-8"))

        self.assertEqual(event["user"], "alice")
        self.assertEqual(event["tool"], "search_logs")
        self.assertEqual(event["result_count"], 3)
        self.assertEqual(event["outcome"], "success")
        self.assertTrue(event["timestamp"])
        self.assertEqual(event["parameters"]["filters"]["query"], "example.org")
        self.assertEqual(event["parameters"]["filters"]["uid"], "[REDACTED]")
        self.assertEqual(event["parameters"]["filters"]["note"], "[REDACTED]")
        self.assertEqual(event["parameters"]["filters"]["api_token"], "[REDACTED]")
        self.assertEqual(event["parameters"]["filters"]["password"], "[REDACTED]")
        self.assertNotIn("never-log-this", json.dumps(event))
        self.assertNotIn("also-secret", json.dumps(event))

    def test_rotates_audit_file_when_size_limit_is_reached(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "audit.jsonl"
            with patch("zeek_hunt.audit._MAX_LOG_BYTES", 128):
                audit = AuditLog(path)
                try:
                    for index in range(3):
                        audit.write(
                            user="alice",
                            tool="search_logs",
                            parameters={"request": index},
                            result_count=index,
                            outcome="success",
                        )
                finally:
                    audit.close()

            self.assertTrue(Path(f"{path}.1").exists())
            self.assertTrue(path.read_text(encoding="utf-8"))

    @unittest.skipIf(
        os.name == "nt",
        "POSIX directory modes are not supported on Windows.",
    )
    def test_rejects_group_writable_audit_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            root.chmod(0o770)
            try:
                with self.assertRaisesRegex(
                    PermissionError, "writable directories"
                ):
                    AuditLog(root / "audit.jsonl")
            finally:
                root.chmod(0o700)


if __name__ == "__main__":
    unittest.main()
