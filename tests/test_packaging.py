from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]


class PackagingLifecycleTests(unittest.TestCase):
    def test_offline_package_install_upgrade_and_uninstall(self) -> None:
        with tempfile.TemporaryDirectory(prefix="zeek-hunt-package-test-") as temporary:
            root = Path(temporary)
            output = root / "artifacts"
            source_logs = root / "source-logs"
            managed = root / "zeek-hunt"
            parquet = managed / "parquet"
            config = managed / "config.toml"
            source_logs.mkdir()
            parquet.mkdir(parents=True)
            (source_logs / "conn.log").write_text(
                "# synthetic test data; not real Zeek telemetry\n",
                encoding="utf-8",
            )
            (parquet / "synthetic-fixture").write_text("fixture\n", encoding="utf-8")
            (managed / "tokens.sqlite3").write_text("synthetic token fixture\n", encoding="utf-8")
            (managed / "audit.jsonl").write_text('{"synthetic":true}\n', encoding="utf-8")
            config_contents = (
                "[paths]\n"
                f"zeek_log_dir = {json.dumps(str(source_logs))}\n"
                f"parquet_dir = {json.dumps(str(parquet))}\n"
                "[security]\n"
                f"token_file = {json.dumps(str(managed / 'tokens.sqlite3'))}\n"
                "[audit]\n"
                f"log_file = {json.dumps(str(managed / 'audit.jsonl'))}\n"
            )
            config.write_text(config_contents, encoding="utf-8")
            environment = os.environ.copy()
            environment.update(
                {
                    "PYTHON": sys.executable,
                    "ZEEK_HUNT_PYTHON": sys.executable,
                    "ZEEK_HUNT_PACKAGE_DIR": str(output),
                    "BUILD_ID": "lifecycle-test",
                }
            )
            self._run(
                ["bash", str(REPOSITORY_ROOT / "scripts" / "package.sh")],
                environment,
                cwd=root,
            )

            archives = list(output.glob("zeek-hunt-*.tar.gz"))
            self.assertEqual(len(archives), 1)
            archive = archives[0]
            checksum = archive.with_name(archive.name + ".sha256")
            expected_digest, expected_name = checksum.read_text(
                encoding="ascii"
            ).split()
            self.assertEqual(expected_name, archive.name)
            digest = hashlib.sha256()
            with archive.open("rb") as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(block)
            self.assertEqual(expected_digest, digest.hexdigest())

            extracted = root / "extracted"
            extracted.mkdir()
            with tarfile.open(archive, "r:gz") as package:
                members = package.getmembers()
                for member in members:
                    parts = Path(member.name).parts
                    self.assertFalse(Path(member.name).is_absolute())
                    self.assertNotIn("..", parts)
                    self.assertTrue(member.isdir() or member.isfile())
                package.extractall(extracted)
            bundle = next(item for item in extracted.iterdir() if item.is_dir())
            self.assertTrue(
                (bundle / "requirements-hashed.txt").is_file(),
                f"Unexpected bundle contents: {[item.name for item in bundle.iterdir()]}",
            )
            self.assertTrue(
                (bundle / "scripts" / "render_systemd_units.py").is_file()
            )
            self.assertTrue(any((bundle / "wheels").glob("*.whl")))
            for unit_name in (
                "zeek-hunt.service",
                "zeek-hunt-convert.service",
                "zeek-hunt-convert.timer",
            ):
                self.assertTrue((bundle / "deploy" / "systemd" / unit_name).is_file())

            prefix = root / "install"
            install_command = [
                "bash",
                str(bundle / "scripts" / "install.sh"),
                "--prefix",
                str(prefix),
                "--config",
                str(config),
                "--no-service",
            ]
            self._run(install_command, environment)
            first_target = os.readlink(prefix / "current")
            self._run(install_command, environment)
            self.assertEqual(os.readlink(prefix / "current"), first_target)

            upgraded_bundle = root / "upgraded-bundle"
            shutil.copytree(bundle, upgraded_bundle)
            manifest_path = upgraded_bundle / "manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["release_id"] += "-upgrade"
            manifest_path.write_text(
                json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            upgrade_command = [
                "bash",
                str(upgraded_bundle / "scripts" / "install.sh"),
                "--prefix",
                str(prefix),
                "--config",
                str(config),
                "--no-service",
            ]
            self._run(upgrade_command, environment)
            second_target = os.readlink(prefix / "current")
            self.assertNotEqual(first_target, second_target)
            self.assertFalse((prefix / first_target).exists())

            uninstall_command = [
                "bash",
                str(prefix / "uninstall.sh"),
                "--prefix",
                str(prefix),
                "--config",
                str(config),
            ]
            self._run(uninstall_command, environment)
            self.assertFalse(prefix.exists())
            self.assertTrue(config.is_file())
            self.assertTrue((parquet / "synthetic-fixture").is_file())
            self.assertTrue((source_logs / "conn.log").is_file())

            self._run(upgrade_command, environment)
            purge_command = [
                "bash",
                str(prefix / "uninstall.sh"),
                "--prefix",
                str(prefix),
                "--config",
                str(config),
                "--purge",
            ]
            config.write_text(
                config_contents.replace(
                    json.dumps(str(source_logs)),
                    json.dumps(str(parquet)),
                ),
                encoding="utf-8",
            )
            refused = subprocess.run(
                purge_command,
                check=False,
                capture_output=True,
                text=True,
                env=environment,
                input="PURGE\n",
            )
            self.assertNotEqual(refused.returncode, 0)
            self.assertTrue(prefix.is_dir())
            self.assertTrue((parquet / "synthetic-fixture").is_file())

            config.write_text(config_contents, encoding="utf-8")
            unconfirmed = subprocess.run(
                purge_command,
                check=False,
                capture_output=True,
                text=True,
                env=environment,
                input="no\n",
            )
            self.assertNotEqual(unconfirmed.returncode, 0)
            self.assertTrue(prefix.is_dir())
            self._run(purge_command, environment, input_text="PURGE\n")
            self.assertFalse(prefix.exists())
            self.assertFalse(config.exists())
            self.assertFalse(parquet.exists())
            self.assertFalse((managed / "tokens.sqlite3").exists())
            self.assertFalse((managed / "audit.jsonl").exists())
            self.assertTrue((source_logs / "conn.log").is_file())

    @staticmethod
    def _run(
        command: list[str],
        environment: dict[str, str],
        *,
        input_text: str | None = None,
        cwd: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            env=environment,
            input=input_text,
            cwd=cwd,
        )
        if result.returncode:
            raise AssertionError(
                f"Command failed ({result.returncode}): {command}\n"
                f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
            )
        return result


if __name__ == "__main__":
    unittest.main()
