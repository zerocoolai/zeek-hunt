from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import uninstall


class RemoveServiceTests(unittest.TestCase):
    def test_removes_conversion_timer_and_services(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            units = (
                (root / "zeek-hunt.service", "zeek-hunt.service",
                 "Description=Zeek Hunt authenticated MCP service"),
                (
                    root / "zeek-hunt-convert.service",
                    "zeek-hunt-convert.service",
                    "Description=Convert rotated Zeek logs to Parquet",
                ),
                (
                    root / "zeek-hunt-convert.timer",
                    "zeek-hunt-convert.timer",
                    "Description=Hourly conversion of rotated Zeek logs",
                ),
            )
            for path, _, description in units:
                path.write_text(f"[Unit]\n{description}\n", encoding="utf-8")
            environment_path = root / "service.env"
            environment_path.write_text("managed\n", encoding="utf-8")
            completed = subprocess.CompletedProcess([], 0)

            with (
                patch.object(uninstall, "_MANAGED_UNITS", units),
                patch.object(uninstall, "_SERVICE_ENV", environment_path),
                patch.object(uninstall.os, "geteuid", return_value=0),
                patch.object(uninstall.shutil, "which", return_value="/usr/bin/systemctl"),
                patch.object(uninstall.subprocess, "run", return_value=completed) as run,
            ):
                uninstall._remove_service(
                    {"ZEEK_HUNT_INSTALL_ROOT": "/opt/zeek-hunt"}
                )

            self.assertTrue(all(not path.exists() for path, _, _ in units))
            self.assertFalse(environment_path.exists())
            commands = [call.args[0] for call in run.call_args_list]
            self.assertIn(["systemctl", "stop", "zeek-hunt-convert.timer"], commands)
            self.assertIn(["systemctl", "disable", "zeek-hunt-convert.timer"], commands)
            self.assertEqual(commands[-1], ["systemctl", "daemon-reload"])

    def test_refuses_to_remove_unmanaged_conversion_unit(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            unit = root / "zeek-hunt-convert.timer"
            unit.write_text("[Unit]\nDescription=unmanaged\n", encoding="utf-8")
            units = ((unit, "zeek-hunt-convert.timer", "Description=Hourly conversion"),)
            with (
                patch.object(uninstall, "_MANAGED_UNITS", units),
                patch.object(uninstall.os, "geteuid", return_value=0),
                patch.object(uninstall.shutil, "which", return_value="/usr/bin/systemctl"),
                patch.object(uninstall.subprocess, "run") as run,
            ):
                with self.assertRaisesRegex(ValueError, "does not match the managed"):
                    uninstall._remove_service(
                        {"ZEEK_HUNT_INSTALL_ROOT": "/opt/zeek-hunt"}
                    )

            run.assert_not_called()
            self.assertTrue(unit.is_file())


if __name__ == "__main__":
    unittest.main()
