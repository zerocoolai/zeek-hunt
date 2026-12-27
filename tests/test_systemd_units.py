from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
RENDER_SCRIPT = REPOSITORY_ROOT / "scripts" / "render_systemd_units.py"
TEMPLATE_DIR = REPOSITORY_ROOT / "deploy" / "systemd"


class SystemdUnitRenderingTests(unittest.TestCase):
    def test_renders_absolute_paths_for_custom_installation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="zeek-hunt-systemd-") as temp_dir:
            root = Path(temp_dir)
            install_root = root / "zeek-hunt-install"
            state_dir = root / "zeek-hunt-state"
            output_dir = root / "rendered"
            result = subprocess.run(
                [
                    sys.executable,
                    str(RENDER_SCRIPT),
                    "--template-dir",
                    str(TEMPLATE_DIR),
                    "--output-dir",
                    str(output_dir),
                    "--install-root",
                    str(install_root),
                    "--state-dir",
                    str(state_dir),
                ],
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            for unit_name, command in (
                ("zeek-hunt.service", "serve --transport http"),
                ("zeek-hunt-convert.service", "convert"),
            ):
                unit = (output_dir / unit_name).read_text(encoding="utf-8")
                self.assertIn(f'WorkingDirectory="{state_dir}"', unit)
                self.assertIn(
                    f'ExecStart="{install_root}/current/venv/bin/zeek-hunt"',
                    unit,
                )
                self.assertIn(f"--config ${{ZEEK_HUNT_CONFIG}} {command}", unit)
                self.assertNotIn("@ZEEK_HUNT_", unit)


if __name__ == "__main__":
    unittest.main()
