from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from zeek_hunt.config import load_config


class LoadConfigTests(unittest.TestCase):
    def test_loads_paths_and_default_retention_from_file(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = Path(temp_dir) / "config.toml"
            config_path.write_text(
                '[paths]\n'
                'zeek_log_dir = "/sensor/logs"\n'
                'parquet_dir = "/data/parquet"\n',
                encoding="utf-8",
            )

            config = load_config(config_path, environ={})

        self.assertEqual(config.zeek_log_dir, Path("/sensor/logs"))
        self.assertEqual(config.parquet_dir, Path("/data/parquet"))
        self.assertEqual(config.retention_days, 90)

    def test_environment_overrides_file_values(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = Path(temp_dir) / "config.toml"
            config_path.write_text(
                '[paths]\n'
                'zeek_log_dir = "/sensor/logs"\n'
                'parquet_dir = "/data/parquet"\n'
                '[storage]\n'
                'retention_days = 90\n',
                encoding="utf-8",
            )

            config = load_config(
                config_path,
                environ={
                    "ZEEK_LOG_DIR": "/override/logs",
                    "PARQUET_DIR": "/override/parquet",
                    "RETENTION_DAYS": "30",
                },
            )

        self.assertEqual(config.zeek_log_dir, Path("/override/logs"))
        self.assertEqual(config.parquet_dir, Path("/override/parquet"))
        self.assertEqual(config.retention_days, 30)

    def test_requires_both_directories(self) -> None:
        with self.assertRaisesRegex(ValueError, "zeek_log_dir"):
            load_config(environ={})

        with self.assertRaisesRegex(ValueError, "parquet_dir"):
            load_config(environ={"ZEEK_LOG_DIR": "/sensor/logs"})

    def test_rejects_invalid_retention(self) -> None:
        with self.assertRaisesRegex(ValueError, "positive integer"):
            load_config(
                environ={
                    "ZEEK_LOG_DIR": "/sensor/logs",
                    "PARQUET_DIR": "/data/parquet",
                    "RETENTION_DAYS": "0",
                }
            )

        with self.assertRaisesRegex(ValueError, "positive integer"):
            load_config(
                environ={
                    "ZEEK_LOG_DIR": "/sensor/logs",
                    "PARQUET_DIR": "/data/parquet",
                    "RETENTION_DAYS": "many",
                }
            )

    def test_rejects_fractional_retention_in_file(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = Path(temp_dir) / "config.toml"
            config_path.write_text(
                '[paths]\n'
                'zeek_log_dir = "/sensor/logs"\n'
                'parquet_dir = "/data/parquet"\n'
                '[storage]\n'
                'retention_days = 30.5\n',
                encoding="utf-8",
            )

            with self.assertRaisesRegex(ValueError, "positive integer"):
                load_config(config_path, environ={})


if __name__ == "__main__":
    unittest.main()
