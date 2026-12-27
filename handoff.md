# Handoff: zeek-mcp rewrite

Read CLAUDE.md first, then this file, spec.md and rollout.md.

## Upstream reference
- https://github.com/lidless-labs/zeek-mcp (TypeScript in the 4.0.0 listing; MIT, keep the license notice)

## Current status
- Chunks 1–5 are implemented; Chunk 6's MCP server, token, and audit implementation is on `chunk-06-mcp-server` and awaits Ubuntu permission/runtime validation and review. The TypeScript upstream reference is under `upstream/`; the Python scaffold, configuration loader, streaming TSV parser, typed Parquet conversion for all 15 supported log types, and bounded DuckDB search are in place.
- Chunk 4 adds a shared `convert_log_file` API, fixed schemas for standard Zeek 9.0 base logs, strict rejection of unsupported custom columns, and synthetic conversion tests for every schema.
- Chunk 5 adds `search_logs`, which searches converted Parquet and unconverted raw TSV without double-counting a changed source; it enforces query bounds and reports truncation and rejected raw rows.
- Chunk 6 exposes `search_logs` over stdio and authenticated loopback Streamable HTTP. User tokens are random, shown once, and stored as SHA-256 hashes; HTTP authorization reloads the token store so revocation takes effect immediately. Tool calls write rotating JSONL audit events with sensitive parameter keys redacted. Request and result sizes are bounded.

## Next step
- After Chunk 6 merges, start Chunk 7 in rollout.md: the HTTPS reverse proxy, certificate lifecycle, and AI client connection tests. Configure proxy Host/Origin forwarding to match the MCP server's allowlist.

## Setup and commands
- Python: `PYTHONPATH=src python3 -m unittest discover -s tests -v`
- Windows: `$env:PYTHONPATH = "src"; py -3.14 -m unittest discover -s tests -v`
- Development install: `py -3.14 -m pip install -e .`
- Upstream TypeScript: run npm commands from `upstream/`.
- Python runtime floor: 3.11 (uses the standard-library `tomllib` parser).

## Known issues and failed approaches
- Zeek logs with custom fields outside the fixed schemas are rejected; extend the corresponding schema deliberately when supporting them.
- Token database permissions are enforced on POSIX HTTP startup: root-owned mode `0640`. Windows development does not enforce POSIX ownership/modes; server deployment targets Linux.
- Windows/Python 3.14 suite passes (48 tests; four POSIX/symlink checks are skipped on this machine). WSL has no installed distribution and WSL1 is unsupported here, so Ubuntu permission/runtime behavior still needs validation before merge or deployment. Chunk 6 tests cover token lifecycle, redaction/rotation, MCP tool execution, live revocation, and HTTP Host/Origin/body-size guards.
