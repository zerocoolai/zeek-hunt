# Zeek Hunt

Zeek Hunt is a Python rewrite for converting Zeek TSV logs to Parquet and running bounded threat hunts. The original TypeScript project is preserved as a reference under [`upstream/`](./upstream/); the root [`LICENSE`](./LICENSE) remains in place.

This repository is an incremental rewrite. It provides configuration loading, a streaming Zeek TSV parser, and a conn-log-to-Parquet writer. Query, MCP, and hunt functionality is planned for later rollout chunks.

## Requirements

- Python 3.11 or newer

## Installation

For development, install the project and its pinned DuckDB dependency from the repository root:

```sh
python3 -m pip install -e .
```

On Windows PowerShell:

```powershell
py -3.14 -m pip install -e .
```

Server packaging and offline installation are planned for a later rollout chunk.

## Configuration

Start from [`config.example.toml`](./config.example.toml). Provide the path to a TOML config with `ZEEK_HUNT_CONFIG`. Environment variables override values in the file:

| Setting | TOML key | Environment variable | Default |
| --- | --- | --- | --- |
| Zeek log directory | `paths.zeek_log_dir` | `ZEEK_LOG_DIR` | Required |
| Parquet directory | `paths.parquet_dir` | `PARQUET_DIR` | Required |
| Parquet retention in days | `storage.retention_days` | `RETENTION_DAYS` | `90` |

The configuration loader is available as `zeek_hunt.config.load_config`. For example:

```sh
ZEEK_HUNT_CONFIG=/etc/zeek-hunt/config.toml PYTHONPATH=src python3 -c \
  'from zeek_hunt.config import load_config; print(load_config())'
```

## Parsing Zeek TSV logs

Use `zeek_hunt.tsv.iter_tsv_file` to stream records from a Zeek TSV log. Files ending in `.gz` are decompressed while reading, and field values are converted using the types declared in the log's `#types` header.

```python
from zeek_hunt.tsv import iter_tsv_file

for record in iter_tsv_file("/opt/zeek/logs/conn.log"):
    print(record["uid"], record["id.orig_h"], record["id.resp_h"])
```

Malformed headers or records raise `TsvParseError`; record errors include the source line number. `parse_tsv_content` is available for small in-memory inputs and tests.

## Converting conn logs

Convert a rotated conn TSV file to Zstandard-compressed Parquet using the configured Parquet directory. The writer stores the standard fixed conn schema, partitions by UTC event date and hour under `type=conn/date=YYYY-MM-DD/hour=HH`, tracks source files in a local SQLite catalog for safe reruns, and applies the configured retention period. Unsupported conn columns fail explicitly rather than being silently dropped; rejected records are counted and logged. Zeek source logs are never changed.

```python
from pathlib import Path

from zeek_hunt.config import load_config
from zeek_hunt.parquet import convert_conn_file

config = load_config()
source = Path(config.zeek_log_dir) / "conn.log.1.gz"
result = convert_conn_file(
    source,
    config.parquet_dir,
    retention_days=config.retention_days,
)
print(result.rows_written, result.rejected_lines, result.skipped)
```

## Tests

Run the Python tests from the repository root:

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

On Windows PowerShell:

```powershell
$env:PYTHONPATH = "src"
py -3.14 -m unittest discover -s tests -v
```

The TypeScript upstream reference and its tests are separate; run them from `upstream/`.
