from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).parents[1] / "scripts" / "manage_tls_certificate.sh"


@unittest.skipUnless(
    os.name != "nt" and shutil.which("bash") and shutil.which("openssl"),
    "TLS script tests require POSIX, bash, and openssl.",
)
class TlsCertificateScriptTests(unittest.TestCase):
    def test_issues_certificate_with_sans_and_private_key_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            cert_dir = Path(temp_dir) / "tls"
            result = self._run(
                "issue",
                "--hostname",
                "zeek.example.test",
                "--ip",
                "192.0.2.10",
                "--cert-dir",
                str(cert_dir),
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            san_output = subprocess.run(
                [
                    "openssl",
                    "x509",
                    "-in",
                    str(cert_dir / "server.crt"),
                    "-noout",
                    "-ext",
                    "subjectAltName",
                ],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            self.assertIn("DNS:zeek.example.test", san_output)
            self.assertIn("IP Address:192.0.2.10", san_output)
            trusted = subprocess.run(
                [
                    "openssl",
                    "verify",
                    "-CAfile",
                    str(cert_dir / "server.crt"),
                    str(cert_dir / "server.crt"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(trusted.returncode, 0, trusted.stderr)
            self.assertEqual(
                (cert_dir / "server.key").stat().st_mode & 0o777,
                0o600,
            )
            self.assertEqual(cert_dir.stat().st_mode & 0o777, 0o750)

    def test_renew_skips_valid_cert_and_replaces_near_expiry_cert(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            cert_dir = Path(temp_dir) / "tls"
            arguments = (
                "--hostname",
                "zeek.example.test",
                "--cert-dir",
                str(cert_dir),
                "--valid-days",
                "2",
            )
            issued = self._run("issue", *arguments)
            self.assertEqual(issued.returncode, 0, issued.stderr)
            cert_path = cert_dir / "server.crt"
            original = cert_path.read_bytes()

            not_due = self._run("renew", *arguments, "--renew-before-days", "1")
            self.assertEqual(not_due.returncode, 0, not_due.stderr)
            self.assertIn("no renewal needed", not_due.stdout)
            self.assertEqual(cert_path.read_bytes(), original)

            due = self._run("renew", *arguments, "--renew-before-days", "3")
            self.assertEqual(due.returncode, 0, due.stderr)
            self.assertNotEqual(cert_path.read_bytes(), original)

            renewed = cert_path.read_bytes()
            changed_hostname = "new.zeek.example.test"
            previous_host_check = subprocess.run(
                [
                    "openssl",
                    "verify",
                    "-CAfile",
                    str(cert_path),
                    "-verify_hostname",
                    changed_hostname,
                    str(cert_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(
                previous_host_check.returncode,
                0,
                "The existing certificate unexpectedly matches the changed hostname: "
                f"{previous_host_check.stdout}{previous_host_check.stderr}",
            )
            changed_name = self._run(
                "renew",
                "--hostname",
                changed_hostname,
                "--cert-dir",
                str(cert_dir),
                "--valid-days",
                "2",
                "--renew-before-days",
                "1",
            )
            self.assertEqual(changed_name.returncode, 0, changed_name.stderr)
            self.assertNotEqual(
                cert_path.read_bytes(),
                renewed,
                f"Hostname renewal did not replace the certificate: {changed_name.stdout}",
            )
            subprocess.run(
                [
                    "openssl",
                    "verify",
                    "-CAfile",
                    str(cert_path),
                    "-verify_hostname",
                    changed_hostname,
                    str(cert_path),
                ],
                capture_output=True,
                text=True,
                check=True,
            )

    def test_renew_replaces_certificate_when_ip_san_changes(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            cert_dir = Path(temp_dir) / "tls"
            issued = self._run(
                "issue",
                "--hostname",
                "192.0.2.10",
                "--ip",
                "192.0.2.11",
                "--cert-dir",
                str(cert_dir),
                "--valid-days",
                "2",
            )
            self.assertEqual(issued.returncode, 0, issued.stderr)
            cert_path = cert_dir / "server.crt"
            original = cert_path.read_bytes()

            renewed = self._run(
                "renew",
                "--hostname",
                "192.0.2.10",
                "--ip",
                "192.0.2.12",
                "--cert-dir",
                str(cert_dir),
                "--valid-days",
                "2",
                "--renew-before-days",
                "1",
            )

            self.assertEqual(renewed.returncode, 0, renewed.stderr)
            self.assertNotEqual(cert_path.read_bytes(), original)

    def test_rejects_invalid_hostname_without_creating_certificate(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            cert_dir = Path(temp_dir) / "tls"
            result = self._run(
                "issue",
                "--hostname",
                "bad/name",
                "--cert-dir",
                str(cert_dir),
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(cert_dir.exists())

    @staticmethod
    def _run(*arguments: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(SCRIPT), *arguments],
            capture_output=True,
            text=True,
            check=False,
        )


if __name__ == "__main__":
    unittest.main()
