# Handoff: zeek-mcp rewrite

Read CLAUDE.md first, then this file, spec.md and rollout.md.

## Upstream reference
- https://github.com/lidless-labs/zeek-mcp (TypeScript in the 4.0.0 listing; MIT, keep the license notice)

## Current status
- Chunk 1 complete: the TypeScript upstream reference is under `upstream/`; the Python scaffold, configuration loader, and synthetic TSV fixtures are in place.

## Next step
- Chunk 2 in rollout.md: implement the TSV parser.

## Setup and commands
- Python: `PYTHONPATH=src python3 -m unittest discover -s tests -v`
- Upstream TypeScript: run npm commands from `upstream/`.
- Python runtime floor: 3.11 (uses the standard-library `tomllib` parser).

## Known issues and failed approaches
- The Python package has no conversion, query, or MCP functionality yet; those are later rollout chunks.
