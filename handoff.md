# Handoff: zeek-mcp rewrite

Read CLAUDE.md first, then this file, spec.md and rollout.md.

## Upstream reference
- https://github.com/lidless-labs/zeek-mcp (TypeScript in the 4.0.0 listing; MIT, keep the license notice)

## Current status
- Chunks 1–6 are merged to `main`; Chunk 7 is implemented on `chunk-07-https-proxy` pending review. The TypeScript upstream reference is under `upstream/`; the Python scaffold, configuration loader, streaming TSV parser, typed Parquet conversion for all 15 supported log types, bounded DuckDB search, and authenticated MCP service are in place.
- Chunk 4 adds a shared `convert_log_file` API, fixed schemas for standard Zeek 9.0 base logs, strict rejection of unsupported custom columns, and synthetic conversion tests for every schema.
- Chunk 5 adds `search_logs`, which searches converted Parquet and unconverted raw TSV without double-counting a changed source; it enforces query bounds and reports truncation and rejected raw rows.
- Chunk 6 exposes `search_logs` over stdio and authenticated loopback Streamable HTTP. User tokens are random, shown once, and stored as SHA-256 hashes; HTTP authorization reloads the token store so revocation takes effect immediately. Tool calls write rotating JSONL audit events with sensitive parameter keys redacted. Request and result sizes are bounded.
- Chunk 7 adds an Nginx TLS reverse-proxy template, a self-signed certificate issue/renew script, and a configurable HTTPS public origin that is added to the MCP server's Host/Origin allowlists. README documents certificate trust and Claude Code/VS Code Copilot setup.

## Next step
- Start Chunk 8 in rollout.md: package creation and install/upgrade/uninstall scripts. After Chunk 9, validate Ubuntu permissions, Nginx syntax, and live Claude Code/VS Code Copilot connections in staging.

## Setup and commands
- Python: `PYTHONPATH=src python3 -m unittest discover -s tests -v`
- macOS: use a virtual environment; if `/var` temporary paths trigger symlink protections, run tests with `TMPDIR` set to a non-symlinked path.
- Windows: `$env:PYTHONPATH = "src"; py -3.14 -m unittest discover -s tests -v`
- Development install: `py -3.14 -m pip install -e .`
- Upstream TypeScript: run npm commands from `upstream/`.
- Python runtime floor: 3.11 (uses the standard-library `tomllib` parser).

## Known issues and failed approaches
- Zeek logs with custom fields outside the fixed schemas are rejected; extend the corresponding schema deliberately when supporting them.
- Token database permissions are enforced on POSIX HTTP startup: root-owned mode `0640`. Windows development does not enforce POSIX ownership/modes; server deployment targets Linux.
- Ubuntu permission/runtime and Nginx validation are intentionally deferred until after Chunk 9. Live Claude Code and VS Code Copilot connections over the self-signed certificate also remain staging checks.
- Chunk 6 tests cover token lifecycle, redaction/rotation, MCP tool execution, live revocation, and HTTP Host/Origin/body-size guards. Chunk 7 tests certificate SANs, key permissions, renewal thresholds, and public-origin Host/Origin acceptance.
