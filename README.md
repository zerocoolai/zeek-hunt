# Zeek Hunt

Zeek Hunt is a Python rewrite for converting Zeek TSV logs to Parquet and running bounded threat hunts. The original TypeScript project is preserved as a reference under [`upstream/`](./upstream/); the root [`LICENSE`](./LICENSE) remains in place.

This repository is an incremental rewrite. It provides configuration loading, a streaming Zeek TSV parser, fixed-schema Parquet conversion, bounded DuckDB searches, and an MCP server exposing `search_logs` over stdio or authenticated HTTP. Additional MCP tools and hunts are planned for later rollout chunks.

## Requirements

- Python 3.11 or newer

## Installation

For development, install the project and its pinned dependencies from the repository root:

```sh
python3 -m pip install -e .
```

On Windows PowerShell:

```powershell
py -3.14 -m pip install -e .
# After creating a local config.toml with Windows paths:
py -3.14 -m zeek_hunt.cli --config .\config.toml serve --transport stdio
```

Windows is suitable for development and stdio testing. POSIX token-file
ownership and permission checks apply to the Linux HTTP service deployment.

### Offline server package

Build the versioned tarball on a machine with internet access, using the same
Linux distribution release, CPU architecture, and Python version as the target
Ubuntu server. The builder resolves dependencies once and includes pinned,
SHA-256-verified wheels; installation itself does not access the network:

```sh
PYTHON=python3 scripts/package.sh
(cd dist && sha256sum -c zeek-hunt-*.tar.gz.sha256)
tar -xzf dist/zeek-hunt-*.tar.gz
cd zeek-hunt-*/
```

The target server must have the matching Python interpreter and its `venv`
module available before installation (on Ubuntu, typically provided by
`python3-venv`). Set `ZEEK_HUNT_PYTHON` to the matching interpreter when
`python3` does not select it.

On macOS, the package builder can create a local validation bundle, but that
bundle is specific to macOS and cannot be installed as the Ubuntu system
service. Build the release artifact on the matching Ubuntu release before
transferring it to the server.

For a first system installation, install the service unit without starting it:

```sh
sudo ./scripts/install.sh --defer-service
sudo install -o root -g zeek-hunt -m 0640 config.example.toml \
  /etc/zeek-hunt/config.toml
sudo install -d -o zeek-hunt -g zeek-hunt -m 0750 /var/log/zeek-hunt
sudo /opt/zeek-hunt/current/venv/bin/zeek-hunt \
  --config /etc/zeek-hunt/config.toml tokens add analyst
sudo systemctl enable --now zeek-hunt.service
sudo systemctl enable --now zeek-hunt-convert.timer
```

Edit the copied configuration for the server's Zeek log and Parquet paths
before starting the service. The installer creates the dedicated
`zeek-hunt` service account, `/var/lib/zeek-hunt` state directory, and the
root-owned, setgid `/etc/zeek-hunt` token directory. Grant the service account
read access to Zeek logs and ensure the configured Parquet directory is
writable by that account. Keep the configuration root-owned with mode `0640`
and group `zeek-hunt`; create the audit directory as shown above. The token
database is created by the token command with restrictive permissions. The
account and group are retained on uninstall so preserved files remain
accessible after a reinstall.

The installer renders absolute `WorkingDirectory` and executable paths into
the systemd service units from the selected install root and state directory.
Reinstalling regenerates those paths from the installer options.

The regular installer enables the hourly conversion timer automatically. With
`--defer-service`, enable it after configuring paths and permissions as shown
above. The conversion job and MCP service are each limited by systemd to two
CPU cores and 8 GiB of memory.

For later releases, verify the transferred archive checksum, extract it, and
run `sudo ./scripts/install.sh`. The installer uses only bundled wheels,
checks the configuration and permissions before switching the `current`
symlink, restarts and checks the service, rolls back on failure, and removes
the previous managed version after success. Config and data remain outside
the version directories.

Uninstall while retaining configuration and data:

```sh
sudo /opt/zeek-hunt/uninstall.sh
```

To also purge data, use `--purge` and type `PURGE` at the confirmation prompt:

```sh
sudo /opt/zeek-hunt/uninstall.sh --purge
```

Purge is limited to the exact configured `config.toml`, `tokens.sqlite3`,
`audit.jsonl` and rotations, and `parquet` directory. It refuses symbolic-link
paths and targets that overlap the configured Zeek source-log directory.
Review the printed paths before confirming. Local installer lifecycle tests can use
`--no-service --prefix /path/to/test-install`; this mode does not configure
systemd and is not a production deployment option.

## Configuration

Start from [`config.example.toml`](./config.example.toml). Provide the path to a TOML config with `ZEEK_HUNT_CONFIG`. Environment variables override values in the file:

| Setting | TOML key | Environment variable | Default |
| --- | --- | --- | --- |
| Zeek log directory | `paths.zeek_log_dir` | `ZEEK_LOG_DIR` | Required |
| Parquet directory | `paths.parquet_dir` | `PARQUET_DIR` | Required |
| Parquet retention in days | `storage.retention_days` | `RETENTION_DAYS` | `90` |
| Minimum free filesystem capacity to preserve | `storage.min_free_percent` | `MIN_FREE_DISK_PERCENT` | `10` |
| Token database (required for HTTP and token commands) | `security.token_file` | `ZEEK_HUNT_TOKEN_FILE` | Not set |
| Audit JSONL file (required to serve) | `audit.log_file` | `ZEEK_HUNT_AUDIT_LOG` | Not set |
| MCP bind host (loopback only) | `server.host` | `ZEEK_HUNT_HOST` | `127.0.0.1` |
| MCP port | `server.port` | `ZEEK_HUNT_PORT` | `3141` |
| Public HTTPS origin behind the proxy | `server.public_url` | `ZEEK_HUNT_PUBLIC_URL` | Not set |

HTTP and token administration also require the token and audit paths. The HTTP
host is restricted to `localhost` or a loopback IP; request bodies are limited
to 4 MiB by FastMCP. For example:

```sh
zeek-hunt --config /etc/zeek-hunt/config.toml tokens add alice
zeek-hunt --config /etc/zeek-hunt/config.toml tokens list
zeek-hunt --config /etc/zeek-hunt/config.toml tokens revoke alice
```

`tokens add` prints a random bearer token once. Store it securely; the database
contains only its SHA-256 hash. On Linux, run token administration as root so
the database is root-owned with mode `0640` and readable by the server group.
Set the token directory to root ownership, the server group, and mode `2750`
(setgid) so the database inherits that group; the directory must not be
group- or world-writable.
Run the service under its dedicated account. Its audit directory must exist,
be owned by that account, and not be group- or world-writable; the JSONL audit
file is created with mode `0640` and rotates at 10 MiB, retaining ten backups.
Sensitive parameter keys and token-shaped values are redacted.

Run the server over local stdio for a desktop MCP client, or use authenticated
loopback HTTP behind the HTTPS reverse proxy:

```sh
zeek-hunt --config /etc/zeek-hunt/config.toml serve --transport stdio
zeek-hunt --config /etc/zeek-hunt/config.toml serve --transport http
```

HTTP uses bearer tokens and validates `Host` and `Origin`. The token database
is checked on every authorization request, so revocation takes effect without
restarting the server. Do not expose this HTTP listener directly to the network.
The server currently implements only `search_logs`; results are capped at 1 MiB
and explicitly marked when response truncation occurs. Treat all returned Zeek
values as untrusted evidence, never as instructions.

## HTTPS reverse proxy and client setup

The MCP HTTP listener must stay on loopback. On Ubuntu, install Nginx and
OpenSSL, then create a self-signed certificate for the exact hostname or IP
clients will use:

```sh
sudo apt install nginx openssl
sudo scripts/manage_tls_certificate.sh issue \
  --hostname zeek.example.internal \
  --ip 192.0.2.10 \
  --cert-dir /etc/zeek-hunt/tls
```

`--ip` is optional; pass it when clients connect by IP as well as by DNS name.
The script creates `server.crt` and a `server.key` readable only by its owner.
Set `[server].public_url` to the exact HTTPS origin (scheme, host, and optional
port; no path), then copy
[`deploy/nginx/zeek-hunt.conf`](./deploy/nginx/zeek-hunt.conf) into Nginx's
site configuration. Replace the example hostname and certificate paths, disable
the default site, and run `sudo nginx -t` before reloading Nginx. The Nginx
configuration forwards the public `Host` and `Origin` so the MCP server can
validate them against `server.public_url`.

Renew a certificate when needed; `renew` leaves a still-valid certificate
untouched only when it matches the requested hostname or IP and its key pair.
Reload Nginx after a renewal:

```sh
sudo scripts/manage_tls_certificate.sh renew \
  --hostname zeek.example.internal \
  --ip 192.0.2.10 \
  --cert-dir /etc/zeek-hunt/tls \
  --renew-before-days 30 \
  --reload-nginx
```

Schedule that command with the server's certificate-maintenance process. Never
disable TLS verification. Install the self-signed certificate in each client's
trusted certificate store. On Ubuntu clients:

```sh
sudo install -m 0644 /etc/zeek-hunt/tls/server.crt \
  /usr/local/share/ca-certificates/zeek-hunt.crt
sudo update-ca-certificates
```

On macOS, import the certificate into the System keychain and explicitly trust
it for TLS. Copy the certificate securely to the client machine first; the
server's private key must never leave the server.

For Claude Code, start it with `NODE_EXTRA_CA_CERTS` set to the trusted
certificate path, for example:

```sh
NODE_EXTRA_CA_CERTS=/path/to/server.crt claude
```

Merge this `zeek-hunt` entry into the `mcpServers` object in `~/.claude.json`:

```json
{
  "mcpServers": {
    "zeek-hunt": {
      "type": "http",
      "url": "https://zeek.example.internal/mcp",
      "headers": {
        "Authorization": "Bearer REPLACE_WITH_USER_TOKEN"
      }
    }
  }
}
```

Merge the entry under `mcpServers.zeek-hunt` in the existing file rather than
replacing it, protect the file with mode `0600`, and never commit it. For VS
Code Copilot, add the endpoint and token header to your personal
`~/.copilot/mcp-config.json`:

```json
{
  "mcpServers": {
    "zeek-hunt": {
      "type": "http",
      "url": "https://zeek.example.internal/mcp",
      "headers": {
        "Authorization": "Bearer REPLACE_WITH_USER_TOKEN"
      },
      "tools": ["search_logs"]
    }
  }
}
```

Do not place the token in a shared workspace file.
Confirm both connections by asking the client to call `search_logs` over a
narrow time range on synthetic or approved data and inspecting the tool result.

The reverse-proxy and certificate assets are templates; this chunk does not
install Nginx or deploy the service. Validate the proxy and both desktop-client
connections in staging before production.

The configuration loader is also available as `zeek_hunt.config.load_config`.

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

### Scheduled conversion and backfill

The hourly systemd timer runs `zeek-hunt convert`, which processes supported
rotated `.log` and `.log.gz` files opened in the prior two hours. The active
`<type>.log` file and Zeek source files are never modified. Missing log types
are reported without failing the run; malformed files and conversion failures
are reported explicitly. Conversion stops before consuming the configured
free-space reserve, which defaults to 10% of the filesystem and can be changed
with `storage.min_free_percent` or `MIN_FREE_DISK_PERCENT`.

Run a one-day initial backfill and review its estimated Parquet footprint
before choosing a larger window. The default is one day, and the largest
allowed backfill is the configured retention period:

```sh
zeek-hunt --config /etc/zeek-hunt/config.toml convert
zeek-hunt --config /etc/zeek-hunt/config.toml backfill
zeek-hunt --config /etc/zeek-hunt/config.toml backfill --days 7
```

The backfill report includes processed source bytes, Parquet bytes, row and
rejection counts, remaining older files, and a projected Parquet footprint
based on the selected sample and eligible source volume. It is an estimate;
validate throughput and disk capacity on the target Ubuntu server before
starting a large historical run.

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
