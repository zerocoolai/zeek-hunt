"""Command-line administration and MCP server entry point."""

from __future__ import annotations

import argparse
import sqlite3
import sys
from collections.abc import Sequence

from zeek_hunt.config import AppConfig, load_config
from zeek_hunt.server import create_mcp_server, run_http_server
from zeek_hunt.tokens import TokenStore


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="zeek-hunt")
    parser.add_argument(
        "--config",
        dest="config_path",
        help="Path to TOML configuration (or set ZEEK_HUNT_CONFIG).",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    token_commands = commands.add_parser("tokens", help="Manage user bearer tokens.")
    token_actions = token_commands.add_subparsers(
        dest="token_action",
        required=True,
    )
    add_command = token_actions.add_parser("add", help="Issue a user token.")
    add_command.add_argument("username")
    token_actions.add_parser("list", help="List token owners.")
    revoke_command = token_actions.add_parser("revoke", help="Revoke a user token.")
    revoke_command.add_argument("username")

    serve_command = commands.add_parser("serve", help="Run the MCP server.")
    serve_command.add_argument(
        "--transport",
        choices=("stdio", "http"),
        default="stdio",
        help="stdio for local clients or authenticated loopback HTTP.",
    )

    arguments = parser.parse_args(argv)
    try:
        config = load_config(arguments.config_path)
        if arguments.command == "tokens":
            return _manage_tokens(arguments, config)
        if arguments.command == "serve":
            return _serve(config, arguments.transport)
        parser.error(f"Unknown command: {arguments.command}")
    except (OSError, ValueError, sqlite3.Error, ImportError, RuntimeError) as error:
        print(f"zeek-hunt: {error}", file=sys.stderr)
        return 1
    return 0


def _manage_tokens(arguments: argparse.Namespace, config: AppConfig) -> int:
    if config.token_store_path is None:
        raise ValueError("Configure security.token_file before managing tokens.")
    token_store = TokenStore(config.token_store_path)

    if arguments.token_action == "add":
        token = token_store.add_user(arguments.username)
        print(f"Token for {arguments.username} (shown once): {token}")
        return 0
    if arguments.token_action == "list":
        print("USERNAME\tCREATED_AT")
        for user in token_store.list_users():
            print(f"{user.username}\t{user.created_at}")
        return 0
    if arguments.token_action == "revoke":
        if not token_store.revoke_user(arguments.username):
            raise ValueError(f"No token exists for {arguments.username}.")
        print(f"Revoked token for {arguments.username}.")
        return 0
    raise ValueError(f"Unsupported token action: {arguments.token_action}")


def _serve(config: AppConfig, transport: str) -> int:
    http_transport = transport == "http"
    server, audit_log = create_mcp_server(
        config,
        http_auth=http_transport,
        require_root_owner=http_transport,
    )
    try:
        if http_transport:
            run_http_server(server, config)
        else:
            server.run(transport="stdio")
    except KeyboardInterrupt:
        return 130
    finally:
        audit_log.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
