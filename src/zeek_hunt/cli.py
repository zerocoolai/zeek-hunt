"""Command-line administration and MCP server entry point."""

from __future__ import annotations

import argparse
import sqlite3
import sys
from collections.abc import Sequence

from zeek_hunt.config import AppConfig, load_config
from zeek_hunt.conversion import (
    ConversionSummary,
    backfill_logs,
    convert_recent_logs,
)
from zeek_hunt.schemas import LOG_SCHEMAS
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

    convert_command = commands.add_parser(
        "convert", help="Convert recently rotated Zeek logs."
    )
    convert_command.add_argument(
        "--lookback-hours",
        type=int,
        default=2,
        help="Include logs opened within this many hours (default: 2).",
    )
    convert_command.add_argument(
        "--log-type",
        action="append",
        choices=tuple(LOG_SCHEMAS),
        help="Convert only this log type; may be specified multiple times.",
    )

    backfill_command = commands.add_parser(
        "backfill", help="Backfill older rotated Zeek logs."
    )
    backfill_command.add_argument(
        "--days",
        type=int,
        default=1,
        help="Backfill this many recent days (default: 1; maximum: retention).",
    )
    backfill_command.add_argument(
        "--log-type",
        action="append",
        choices=tuple(LOG_SCHEMAS),
        help="Convert only this log type; may be specified multiple times.",
    )

    arguments = parser.parse_args(argv)
    try:
        config = load_config(arguments.config_path)
        if arguments.command == "tokens":
            return _manage_tokens(arguments, config)
        if arguments.command == "serve":
            return _serve(config, arguments.transport)
        if arguments.command == "convert":
            summary = convert_recent_logs(
                config.zeek_log_dir,
                config.parquet_dir,
                retention_days=config.retention_days,
                min_free_disk_percent=config.min_free_disk_percent,
                lookback_hours=arguments.lookback_hours,
                log_types=tuple(arguments.log_type) if arguments.log_type else None,
            )
            return _report_conversion(summary, "recent conversion")
        if arguments.command == "backfill":
            summary = backfill_logs(
                config.zeek_log_dir,
                config.parquet_dir,
                days=arguments.days,
                retention_days=config.retention_days,
                min_free_disk_percent=config.min_free_disk_percent,
                log_types=tuple(arguments.log_type) if arguments.log_type else None,
            )
            return _report_conversion(summary, f"{arguments.days}-day backfill")
        parser.error(f"Unknown command: {arguments.command}")
    except (OSError, ValueError, sqlite3.Error, ImportError, RuntimeError) as error:
        print(f"zeek-hunt: {error}", file=sys.stderr)
        return 1
    return 0


def _report_conversion(summary: ConversionSummary, label: str) -> int:
    print(f"Zeek Hunt {label}:")
    print(
        f"  sources={summary.sources_seen} converted={summary.converted} "
        f"skipped={summary.skipped} rows={summary.rows_written} "
        f"rejected={summary.rejected_lines}"
    )
    print(
        f"  input_bytes={summary.source_bytes} "
        f"parquet_bytes={summary.parquet_bytes} "
        f"free_disk_bytes={summary.free_disk_bytes} "
        f"minimum_free_bytes={summary.minimum_free_bytes}"
    )
    if summary.missing_log_types:
        print(
            "  no rotated logs found for: "
            + ", ".join(summary.missing_log_types)
        )
    if summary.backlog_files:
        print(
            f"  {summary.backlog_files} older source(s) remain; "
            "use backfill --days N to process an explicit larger window."
        )
    if summary.projected_parquet_bytes is not None:
        print(
            "  projected_parquet_bytes_at_retention="
            f"{summary.projected_parquet_bytes}"
        )
    for issue in summary.issues:
        print(f"  error: {issue.source}: {issue.message}", file=sys.stderr)
    if summary.stopped_for_disk:
        print(
            "zeek-hunt: conversion stopped to preserve the configured free-space reserve.",
            file=sys.stderr,
        )
        return 1
    return 1 if summary.issues else 0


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
