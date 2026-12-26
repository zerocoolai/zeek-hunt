# Handoff: zeek-mcp rewrite

Read CLAUDE.md first, then this file, spec.md and rollout.md.

## Upstream reference
- https://github.com/lidless-labs/zeek-mcp (TypeScript in the 4.0.0 listing; MIT, keep the license notice)

## Current status
- Chunks 1–3 complete: the TypeScript upstream reference is under `upstream/`; the Python scaffold, configuration loader, synthetic TSV fixtures, streaming TSV parser, and conn-to-Parquet writer are in place.

## Next step
- Chunk 4 in rollout.md: add the remaining supported Zeek log types to the conversion pipeline.

## Setup and commands
- Python: `PYTHONPATH=src python3 -m unittest discover -s tests -v`
- Upstream TypeScript: run npm commands from `upstream/`.
- Python runtime floor: 3.11 (uses the standard-library `tomllib` parser).

## Known issues and failed approaches
- The writer currently supports conn logs only; additional log types, queries, and MCP functionality are later rollout chunks.
- Full Python test suite passes on Python 3.14 with `PYTHONPATH=src`.
