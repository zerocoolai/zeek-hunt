from __future__ import annotations

import hashlib
import os
import sqlite3
import stat
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from zeek_hunt.tokens import TokenStore, TokenStoreError


class TokenStoreTests(unittest.TestCase):
    def test_token_is_random_stored_only_as_a_hash_and_revokes_immediately(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            database = Path(temp_dir) / "tokens.sqlite3"
            store = TokenStore(database)

            token = store.add_user("alice@example.com")
            users = store.list_users()
            with closing(sqlite3.connect(database)) as connection:
                stored_hash = connection.execute(
                    "SELECT token_hash FROM tokens WHERE username = ?",
                    ("alice@example.com",),
                ).fetchone()[0]

            self.assertEqual(len(token), 43)
            self.assertEqual(store.lookup_user(token), "alice@example.com")
            self.assertEqual(users[0].username, "alice@example.com")
            self.assertNotIn("token_hash", users[0].__dict__)
            self.assertEqual(stored_hash, hashlib.sha256(token.encode()).hexdigest())
            self.assertNotEqual(stored_hash, token)
            self.assertTrue(store.revoke_user("alice@example.com"))
            self.assertIsNone(store.lookup_user(token))
            self.assertFalse(store.revoke_user("alice@example.com"))

    def test_rejects_duplicate_and_malformed_usernames(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            store = TokenStore(Path(temp_dir) / "tokens.sqlite3")
            store.add_user("alice")

            with self.assertRaisesRegex(TokenStoreError, "already exists"):
                store.add_user("alice")
            with self.assertRaisesRegex(TokenStoreError, "Username must"):
                store.add_user("alice\nadmin")

    @unittest.skipIf(os.name == "nt", "POSIX file modes are not supported on Windows.")
    def test_rejects_token_database_with_open_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            database = Path(temp_dir) / "tokens.sqlite3"
            store = TokenStore(database)
            store.add_user("alice")
            self.assertEqual(stat.S_IMODE(database.stat().st_mode), 0o640)
            database.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IROTH)

            with self.assertRaisesRegex(PermissionError, "mode 0640"):
                store.lookup_user("invalid")

    @unittest.skipIf(os.name == "nt", "POSIX ownership is not supported on Windows.")
    def test_http_store_requires_root_owned_file_and_secure_parent_chain(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            store = TokenStore(root / "tokens.sqlite3")
            store.add_user("alice")

            if os.geteuid() != 0:
                with self.assertRaisesRegex(PermissionError, "owned by root"):
                    store.validate_permissions(require_root_owner=True)
                return

            store.validate_permissions(require_root_owner=True)
            root.chmod(0o770)
            try:
                with self.assertRaisesRegex(PermissionError, "writable directories"):
                    store.validate_permissions(require_root_owner=True)
            finally:
                root.chmod(0o700)

    def test_rejects_symlinked_token_store(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            database = root / "actual.sqlite3"
            TokenStore(database).add_user("alice")
            link = root / "tokens.sqlite3"
            try:
                link.symlink_to(database)
            except (OSError, NotImplementedError):
                self.skipTest("Symlink creation is not available.")

            with self.assertRaisesRegex(TokenStoreError, "symbolic link"):
                TokenStore(link).lookup_user("invalid")


if __name__ == "__main__":
    unittest.main()
