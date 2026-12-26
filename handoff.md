# Handoff: zeek-mcp rewrite

Read CLAUDE.md first, then this file, spec.md and rollout.md.

## Upstream reference
- https://github.com/lidless-labs/zeek-mcp (TypeScript in the 4.0.0 listing; MIT, keep the license notice)

## Current status
- Chunks 1–4 implemented: the TypeScript upstream reference is under `upstream/`; the Python scaffold, configuration loader, streaming TSV parser, and typed Parquet conversion for all 15 supported log types are in place.
- Chunk 4 adds a shared `convert_log_file` API, fixed schemas for standard Zeek 9.0 base logs, strict rejection of unsupported custom columns, and synthetic conversion tests for every schema.

## Next step
- Merge the Chunk 4 pull request, then start Chunk 5 in rollout.md: bounded DuckDB queries, including unconverted logs.

## Setup and commands
- Python: `PYTHONPATH=src python3 -m unittest discover -s tests -v`
- Upstream TypeScript: run npm commands from `upstream/`.
- Python runtime floor: 3.11 (uses the standard-library `tomllib` parser).

## Known issues and failed approaches
- Zeek logs with custom fields outside the fixed schemas are rejected; extend the corresponding schema deliberately when supporting them.
- Full Python test suite passes on Python 3.14 with `PYTHONPATH=src`.
