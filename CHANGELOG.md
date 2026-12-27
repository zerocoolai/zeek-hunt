# Changelog

## Unreleased

- Added hourly rotated-log conversion, a configurable filesystem free-space reserve, projected one-day-default backfill, 20 GB/day synthetic capacity testing, and systemd CPU/memory limits.
- Added versioned, platform-matched offline package bundles with pinned and SHA-256-verified dependency wheels, checksum verification, atomic version switching and rollback, systemd installation, and data-preserving uninstall with explicit guarded purge.
- Added an Nginx HTTPS reverse-proxy template and self-signed certificate issue/renew script, plus public HTTPS origin validation for proxy Host and Origin checks.
- Documented certificate trust and remote MCP setup for Claude Code and VS Code Copilot.
- Added the FastMCP `search_logs` server over stdio and authenticated loopback HTTP, with one-time SHA-256-hashed user tokens, live revocation, bounded responses, and rotating redacted audit logs.
- Added token administration commands, MCP server settings, and configuration for token storage, audit logs, and the loopback listener.
- Added bounded, parameterized DuckDB searches across converted Parquet and unconverted raw Zeek logs, with catalog-based source deduplication, time/row/concurrency/runtime limits, and truncation reporting.
- Added fixed-schema Parquet conversion for DNS, HTTP, SSL, files, SMB mapping/files, RDP, DHCP, SSH, Kerberos, NTLM, DCE/RPC, notice, and software logs.
- Added the generic `convert_log_file` API while preserving `convert_conn_file`.
- Added conversion tests for every supported log schema, gzip input, typed arrays, and strict header validation.
