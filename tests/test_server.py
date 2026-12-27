from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from fastmcp import Client

from zeek_hunt.config import AppConfig
from zeek_hunt.server import (
    FileTokenVerifier,
    _MAX_HTTP_REQUEST_BYTES,
    _MAX_TOOL_OUTPUT_BYTES,
    _bounded_result,
    _serialized_size,
    create_mcp_server,
    _allowed_hosts,
    _allowed_origins,
)
from zeek_hunt.tokens import TokenStore


FIXTURE = Path(__file__).parent / "fixtures" / "logs" / "conn.tsv"
START = datetime(2026, 1, 1, tzinfo=timezone.utc)


class McpServerTests(unittest.TestCase):
    def test_search_logs_tool_returns_rows_and_audits_count(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            logs = root / "logs"
            logs.mkdir()
            (logs / "conn.log").write_bytes(FIXTURE.read_bytes())
            config = AppConfig(
                zeek_log_dir=logs,
                parquet_dir=root / "parquet",
                audit_log_path=root / "audit.jsonl",
            )
            server, audit = create_mcp_server(config)
            try:
                response = asyncio.run(
                    _call_search(server, "C-synthetic-0002")
                )
            finally:
                audit.close()

            event = json.loads(
                (root / "audit.jsonl").read_text(encoding="utf-8")
            )

        self.assertFalse(response.is_error)
        payload = response.structured_content
        self.assertEqual(payload["log_type"], "conn")
        self.assertEqual(len(payload["rows"]), 1)
        self.assertEqual(payload["rows"][0]["uid"], "C-synthetic-0002")
        self.assertEqual(event["tool"], "search_logs")
        self.assertEqual(event["result_count"], 1)
        self.assertEqual(event["outcome"], "success")

    def test_bearer_authentication_reflects_revocation_without_restart(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            store = TokenStore(Path(temp_dir) / "tokens.sqlite3")
            token = store.add_user("alice")
            verifier = FileTokenVerifier(store)

            access_token = asyncio.run(verifier.verify_token(token))
            self.assertIsNotNone(access_token)
            self.assertEqual(access_token.subject, "alice")
            self.assertEqual(access_token.scopes, ["zeek:read"])

            store.revoke_user("alice")
            self.assertIsNone(asyncio.run(verifier.verify_token(token)))

    def test_large_tool_results_are_capped_and_marked_truncated(self) -> None:
        result = SimpleNamespace(
            log_type="conn",
            columns=("uid",),
            rows=(("x" * (_MAX_TOOL_OUTPUT_BYTES + 10),),),
            truncated=False,
            rejected_lines=0,
            parquet_files=1,
            unconverted_files=0,
            warnings=(),
        )

        response = _bounded_result(result)

        self.assertEqual(response["rows"], [])
        self.assertTrue(response["response_truncated"])
        self.assertTrue(response["truncated"])
        self.assertLessEqual(_serialized_size(response), _MAX_TOOL_OUTPUT_BYTES)

    def test_tool_result_keeps_fitting_prefix_rows(self) -> None:
        result = SimpleNamespace(
            log_type="conn",
            columns=("uid",),
            rows=(("a" * 600_000,), ("b" * 600_000,)),
            truncated=False,
            rejected_lines=0,
            parquet_files=1,
            unconverted_files=0,
            warnings=(),
        )

        response = _bounded_result(result)

        self.assertEqual(len(response["rows"]), 1)
        self.assertEqual(response["rows"][0]["uid"], "a" * 600_000)
        self.assertTrue(response["response_truncated"])
        self.assertTrue(response["truncated"])
        self.assertLessEqual(_serialized_size(response), _MAX_TOOL_OUTPUT_BYTES)

    def test_http_app_rejects_untrusted_host_origin_and_oversized_body(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            store = TokenStore(root / "tokens.sqlite3")
            token = store.add_user("alice")
            config = AppConfig(
                zeek_log_dir=root / "logs",
                parquet_dir=root / "parquet",
                token_store_path=root / "tokens.sqlite3",
                audit_log_path=root / "audit.jsonl",
                mcp_port=3141,
                public_url="https://zeek.example.test",
            )
            server, audit = create_mcp_server(
                config,
                http_auth=True,
                require_root_owner=False,
            )
            app = server.http_app(
                transport="http",
                path="/mcp",
                host_origin_protection=True,
                allowed_hosts=_allowed_hosts(config.mcp_port, config.public_url),
                allowed_origins=_allowed_origins(config.mcp_port, config.public_url),
            )
            try:
                bad_host = asyncio.run(
                    _asgi_status(app, host="attacker.invalid:3141")
                )
                bad_origin = asyncio.run(
                    _asgi_status(
                        app,
                        host="localhost:3141",
                        origin="https://attacker.invalid",
                    )
                )
                unauthorized = asyncio.run(
                    _asgi_status(app, host="localhost:3141")
                )
                public_origin_unauthorized = asyncio.run(
                    _asgi_status(
                        app,
                        host="zeek.example.test",
                        origin="https://zeek.example.test",
                    )
                )
                oversized = asyncio.run(
                    _asgi_status(
                        app,
                        host="localhost:3141",
                        authorization=f"Bearer {token}",
                        body=b"x" * (_MAX_HTTP_REQUEST_BYTES + 1),
                    )
                )
            finally:
                audit.close()

        self.assertIn(bad_host, (403, 421))
        self.assertEqual(bad_origin, 403)
        self.assertEqual(unauthorized, 401)
        self.assertEqual(public_origin_unauthorized, 401)
        self.assertEqual(oversized, 413)


async def _call_search(server: Any, uid: str):
    async with Client(server) as client:
        return await client.call_tool(
            "search_logs",
            {
                "log_type": "conn",
                "start_time": START.isoformat(),
                "end_time": (START + timedelta(hours=1)).isoformat(),
                "filters": {"uid": uid},
                "limit": 5,
            },
        )


async def _asgi_status(
    app: Any,
    *,
    host: str,
    origin: str | None = None,
    authorization: str | None = None,
    body: bytes = b"{}",
) -> int:
    headers = [
        (b"host", host.encode("ascii")),
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    if origin is not None:
        headers.append((b"origin", origin.encode("ascii")))
    if authorization is not None:
        headers.append((b"authorization", authorization.encode("ascii")))
    messages: list[dict[str, Any]] = []
    body_sent = False

    async def receive() -> dict[str, Any]:
        nonlocal body_sent
        if not body_sent:
            body_sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        messages.append(message)

    async with app.router.lifespan_context(app):
        await app(
            {
                "type": "http",
                "asgi": {"version": "3.0", "spec_version": "2.3"},
                "http_version": "1.1",
                "method": "POST",
                "scheme": "http",
                "path": "/mcp",
                "raw_path": b"/mcp",
                "query_string": b"",
                "headers": headers,
                "client": ("127.0.0.1", 12345),
                "server": ("127.0.0.1", 3141),
            },
            receive,
            send,
        )
    return next(message["status"] for message in messages
                if message["type"] == "http.response.start")


if __name__ == "__main__":
    unittest.main()
