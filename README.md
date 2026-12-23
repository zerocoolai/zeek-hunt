# Zeek Hunt

Zeek Hunt is a Python rewrite for converting Zeek TSV logs to Parquet and running bounded threat hunts. The original TypeScript project is preserved as a reference under [`upstream/`](./upstream/); the root [`LICENSE`](./LICENSE) remains in place.

This repository is at the start of the rewrite. The initial scaffold provides configuration loading and synthetic TSV fixtures. Log conversion, queries, MCP tools, and hunts are not implemented yet.

## Requirements

- Python 3.11 or newer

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

## Tests

Run the Python tests from the repository root:

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

The TypeScript upstream reference and its tests are separate; run them from `upstream/`.
