# Zeek Hunt

Zeek Hunt is a Python rewrite for converting Zeek TSV logs to Parquet and running bounded threat hunts. The original TypeScript project is preserved as a reference under [`upstream/`](./upstream/); the root [`LICENSE`](./LICENSE) remains in place.

This repository is an incremental rewrite. It provides configuration loading, a streaming Zeek TSV parser, and conversion of supported Zeek logs to Parquet. Query, MCP, and hunt functionality is planned for later rollout chunks.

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

## Converting Zeek logs

`convert_log_file` converts one rotated TSV or gzip-compressed Zeek log to Zstandard-compressed Parquet. Supported types are `conn`, `dns`, `http`, `ssl`, `files`, `smb_mapping`, `smb_files`, `rdp`, `dhcp`, `ssh`, `kerberos`, `ntlm`, `dce_rpc`, `notice`, and `software`.

Each type has a fixed schema based on the standard Zeek 9.0 base logs. Optional fields absent from a particular input are written as NULL. Unsupported/custom columns, missing `#path` directives (except for conn), and mismatched `#path` values fail explicitly instead of silently dropping or misclassifying data; rejected rows are counted and logged. Output is partitioned by UTC event date and hour under `type=<log>/date=YYYY-MM-DD/hour=HH`. A local SQLite catalog supports safe reruns, and the configured retention period is applied after conversion. Zeek source logs are never changed.

```python
from pathlib import Path

from zeek_hunt.config import load_config
from zeek_hunt.parquet import convert_log_file

config = load_config()
source = Path(config.zeek_log_dir) / "dns.log.1.gz"
result = convert_log_file(
    source,
    config.parquet_dir,
    "dns",
    retention_days=config.retention_days,
)
print(result.rows_written, result.rejected_lines, result.skipped)
```

`convert_conn_file` remains available as a convenience wrapper for conn logs.

## Searching Zeek logs

Use `zeek_hunt.query.search_logs` to search any supported log type across
converted Parquet files and raw rotated TSV files that have not yet been
converted. The query checks the conversion catalog and file fingerprints so a
changed source is read as raw TSV instead of returning both its stale Parquet
output and current records.

Search times must be timezone-aware datetimes; the start is inclusive, the end
is exclusive, and the requested range cannot exceed 90 days. Equality filters
are restricted to fields in that log type's
fixed schema; filter values are bound parameters, not SQL. Each query returns
at most 1,000 rows by default (10,000 maximum) and reports whether results were
truncated. Searches are limited to two at once, one DuckDB thread and 4 GB per
query, and a five-minute runtime. Malformed raw rows are counted and reported
in the result; a missing log type produces a warning and an empty result.

```python
from datetime import datetime, timedelta, timezone

from zeek_hunt.config import load_config
from zeek_hunt.query import search_logs

config = load_config()
end = datetime.now(timezone.utc)
result = search_logs(
    "dns",
    end - timedelta(hours=1),
    end,
    config.zeek_log_dir,
    config.parquet_dir,
    filters={"query": "example.org"},
    limit=500,
)
for row in result.rows:
    for column, value in zip(result.columns, row):
        print(column, value)
if result.truncated:
    print("Results were truncated; narrow the time range or filters.")
for warning in result.warnings:
    print(warning)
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
