from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path

from zeek_hunt.cli import main


class CliTests(unittest.TestCase):
    def test_backfill_command_converts_recent_log_and_reports_projection(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            logs = root / "logs"
            logs.mkdir()
            fixture = (
                Path(__file__).parent / "fixtures" / "logs" / "conn.tsv"
            ).read_text(encoding="utf-8")
            current_time = datetime.now(timezone.utc)
            opened = current_time.strftime("%Y-%m-%d-%H-%M-%S")
            lines = fixture.splitlines()
            record_index = 0
            for index, line in enumerate(lines):
                if line and not line.startswith("#"):
                    fields = line.split("\t")
                    fields[0] = str(current_time.timestamp() - 60 * record_index)
                    lines[index] = "\t".join(fields)
                    record_index += 1
            (logs / "conn.log.1").write_text(
                "\n".join(lines).replace(
                    "#open\t2026-01-01-00-00-00", f"#open\t{opened}"
                )
                + "\n",
                encoding="utf-8",
            )
            config_path = root / "config.toml"
            config_path.write_text(
                "[paths]\n"
                f"zeek_log_dir = {json.dumps(str(logs))}\n"
                f"parquet_dir = {json.dumps(str(root / 'parquet'))}\n",
                encoding="utf-8",
            )
            output = io.StringIO()
            with redirect_stdout(output):
                status = main(
                    [
                        "--config",
                        str(config_path),
                        "backfill",
                        "--log-type",
                        "conn",
                    ]
                )

        self.assertEqual(status, 0)
        self.assertIn("1-day backfill", output.getvalue())
        self.assertIn("projected_parquet_bytes_at_retention=", output.getvalue())

    def test_token_commands_issue_list_and_revoke(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            config_path = root / "config.toml"
            config_path.write_text(
                "[paths]\n"
                f"zeek_log_dir = {json.dumps(str(root / 'logs'))}\n"
                f"parquet_dir = {json.dumps(str(root / 'parquet'))}\n"
                "[security]\n"
                f"token_file = {json.dumps(str(root / 'tokens.sqlite3'))}\n",
                encoding="utf-8",
            )
            output = io.StringIO()
            with redirect_stdout(output):
                added = main(
                    ["--config", str(config_path), "tokens", "add", "alice"]
                )
            token = output.getvalue().strip().rsplit(" ", 1)[-1]

            listed_output = io.StringIO()
            with redirect_stdout(listed_output):
                listed = main(
                    ["--config", str(config_path), "tokens", "list"]
                )
            revoked_output = io.StringIO()
            with redirect_stdout(revoked_output):
                revoked = main(
                    ["--config", str(config_path), "tokens", "revoke", "alice"]
                )

        self.assertEqual(added, 0)
        self.assertEqual(len(token), 43)
        self.assertNotIn(token, listed_output.getvalue())
        self.assertIn("alice", listed_output.getvalue())
        self.assertEqual(revoked, 0)
        self.assertIn("Revoked", revoked_output.getvalue())

    def test_reports_missing_token_configuration(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            config_path = root / "config.toml"
            config_path.write_text(
                "[paths]\n"
                f"zeek_log_dir = {json.dumps(str(root / 'logs'))}\n"
                f"parquet_dir = {json.dumps(str(root / 'parquet'))}\n",
                encoding="utf-8",
            )
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                status = main(
                    [
                        "--config",
                        str(config_path),
                        "tokens",
                        "list",
                    ]
                )

        self.assertEqual(status, 1)
        self.assertIn("security.token_file", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
