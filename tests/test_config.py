from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from zeek_hunt.config import AppConfig, load_config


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
        self.assertEqual(config.min_free_disk_percent, 10)

    def test_loads_configurable_free_disk_reserve(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = Path(temp_dir) / "config.toml"
            config_path.write_text(
                '[paths]\n'
                'zeek_log_dir = "/sensor/logs"\n'
                'parquet_dir = "/data/parquet"\n'
                '[storage]\n'
                'min_free_percent = 15\n',
                encoding="utf-8",
            )

            from_file = load_config(config_path, environ={})
            from_environment = load_config(
                config_path,
                environ={
                    "MIN_FREE_DISK_PERCENT": "20",
                },
            )

        self.assertEqual(from_file.min_free_disk_percent, 15)
        self.assertEqual(from_environment.min_free_disk_percent, 20)

    def test_rejects_invalid_free_disk_reserve(self) -> None:
        for value in ("0", "91", "ten"):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "1 to 90"):
                    load_config(
                        environ={
                            "ZEEK_LOG_DIR": "/sensor/logs",
                            "PARQUET_DIR": "/data/parquet",
                            "MIN_FREE_DISK_PERCENT": value,
                        }
                    )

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

    def test_loads_mcp_security_and_audit_settings(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = Path(temp_dir) / "config.toml"
            config_path.write_text(
                '[paths]\n'
                'zeek_log_dir = "/sensor/logs"\n'
                'parquet_dir = "/data/parquet"\n'
                '[security]\n'
                'token_file = "/etc/zeek-hunt/tokens.sqlite3"\n'
                '[audit]\n'
                'log_file = "/var/log/zeek-hunt/audit.jsonl"\n'
                '[server]\n'
                'host = "::1"\n'
                'port = 3142\n'
                'public_url = "https://zeek.example.test"\n',
                encoding="utf-8",
            )

            config = load_config(config_path, environ={})

        self.assertEqual(
            config.token_store_path,
            Path("/etc/zeek-hunt/tokens.sqlite3"),
        )
        self.assertEqual(
            config.audit_log_path,
            Path("/var/log/zeek-hunt/audit.jsonl"),
        )
        self.assertEqual(config.mcp_host, "::1")
        self.assertEqual(config.mcp_port, 3142)
        self.assertEqual(config.public_url, "https://zeek.example.test")

    def test_mcp_environment_settings_override_file(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = Path(temp_dir) / "config.toml"
            config_path.write_text(
                '[paths]\n'
                'zeek_log_dir = "/sensor/logs"\n'
                'parquet_dir = "/data/parquet"\n'
                '[security]\n'
                'token_file = "/etc/zeek-hunt/tokens.sqlite3"\n'
                '[audit]\n'
                'log_file = "/var/log/zeek-hunt/audit.jsonl"\n'
                '[server]\n'
                'host = "localhost"\n'
                'port = 3141\n',
                encoding="utf-8",
            )

            config = load_config(
                config_path,
                environ={
                    "ZEEK_HUNT_TOKEN_FILE": "/tmp/test-tokens.sqlite3",
                    "ZEEK_HUNT_AUDIT_LOG": "/tmp/test-audit.jsonl",
                    "ZEEK_HUNT_HOST": "127.0.0.1",
                    "ZEEK_HUNT_PORT": "4433",
                },
            )

        self.assertEqual(config.token_store_path, Path("/tmp/test-tokens.sqlite3"))
        self.assertEqual(config.audit_log_path, Path("/tmp/test-audit.jsonl"))
        self.assertEqual(config.mcp_host, "127.0.0.1")
        self.assertEqual(config.mcp_port, 4433)

    def test_loads_public_https_origin_for_reverse_proxy(self) -> None:
        config = load_config(
            environ={
                "ZEEK_LOG_DIR": "/sensor/logs",
                "PARQUET_DIR": "/data/parquet",
                "ZEEK_HUNT_PUBLIC_URL": "https://ZEEK.example.test:8443",
            }
        )

        self.assertEqual(config.public_url, "https://zeek.example.test:8443")
        default_port = load_config(
            environ={
                "ZEEK_LOG_DIR": "/sensor/logs",
                "PARQUET_DIR": "/data/parquet",
                "ZEEK_HUNT_PUBLIC_URL": "https://zeek.example.test:443",
            }
        )
        self.assertEqual(default_port.public_url, "https://zeek.example.test")

    def test_rejects_public_urls_that_are_not_https_origins(self) -> None:
        for public_url in (
            "http://zeek.example.test",
            "https://zeek.example.test/mcp",
            "https://user@zeek.example.test",
            "https://zeek.example.test:bad",
            "https://bad host",
        ):
            with self.subTest(public_url=public_url):
                with self.assertRaisesRegex(ValueError, "server.public_url"):
                    AppConfig(
                        zeek_log_dir=Path("/sensor/logs"),
                        parquet_dir=Path("/data/parquet"),
                        public_url=public_url,
                    )

    def test_rejects_non_loopback_server_host_and_invalid_port(self) -> None:
        with self.assertRaisesRegex(ValueError, "loopback"):
            load_config(
                environ={
                    "ZEEK_LOG_DIR": "/sensor/logs",
                    "PARQUET_DIR": "/data/parquet",
                    "ZEEK_HUNT_HOST": "0.0.0.0",
                }
            )

        with self.assertRaisesRegex(ValueError, "1 to 65535"):
            load_config(
                environ={
                    "ZEEK_LOG_DIR": "/sensor/logs",
                    "PARQUET_DIR": "/data/parquet",
                    "ZEEK_HUNT_PORT": "65536",
                }
            )

    def test_app_config_cannot_bypass_loopback_host_validation(self) -> None:
        with self.assertRaisesRegex(ValueError, "loopback"):
            AppConfig(
                zeek_log_dir=Path("/sensor/logs"),
                parquet_dir=Path("/data/parquet"),
                mcp_host="0.0.0.0",
            )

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
