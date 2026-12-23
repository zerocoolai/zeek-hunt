# Spec: zeek-mcp rewrite

## 1. Goal and scope
- Rewrite lidless-labs/zeek-mcp, mostly in Python, with Parquet storage and defined threat hunts.
- Zeek only. No Suricata, TheHive, MISP or PCAP replay.
- Users: a small team on the internal network. A cloud AI model is approved.

## 2. Environment
- Ubuntu/Debian, dev and prod. Single Zeek instance, on the same server: 8 cores, 32 GB RAM, under 500 GB free.
- 20 GB of uncompressed TSV logs per day.
- Conversion and hunts are limited to 2 cores and 8 GB RAM. Monitor capture loss.

## 3. Ingestion and storage
- Convert after each hourly rotation. Read TSV and .gz, taking types from headers. Never modify Zeek logs.
- Logs: conn, dns, http, ssl, files, smb_mapping, smb_files, rdp, dhcp, ssh, kerberos, ntlm, dce_rpc, notice, software. A missing log type is reported, not an error.
- Fixed schema per log; bounded memory; zstd Parquet partitioned by type, date and hour.
- Write to a temporary file then rename; track converted files; count rejected lines.
- PARQUET_DIR is configurable. Moving it is a manual step with services stopped.
- Retention: automatically delete this project's Parquet partitions older than RETENTION_DAYS (default 90). Never delete Zeek logs.
- Stop conversion before the disk fills and warn in the report.
- Backfill 90 days. First convert one day and check that the projected size fits.

## 4. Queries (one engine)
- DuckDB answers every query. Unconverted logs are parsed with the same parser into temporary tables, then queried with the same SQL.
- Split at the last converted file so records are not missed or duplicated. Test across rotation.
- Connections still open are not yet in conn.log.
- Parameterized queries only. Limit rows, time range, concurrency and run time; flag truncation.
- A 90-day search finishes within a few minutes.

## 5. MCP tools
search_logs (any log type), summarize_logs, investigate_host, investigate_uid, run_hunt, lookup_asset, sensor_status.

## 6. Threat hunts
Thresholds are starting values in a config file. Each finding has hosts, evidence, counts, first and last seen, score, ATT&CK ID and why it was flagged.

| Hunt | ATT&CK | Logs | Logic |
|---|---|---|---|
| Beaconing | T1071 | conn | 20+ connections per pair in 24 hours, interval deviation / mean below 0.2 |
| DNS tunneling | T1071.004, T1572 | dns | 100+ unique subdomains per parent domain in 24 hours, average label over 30 |
| Exfiltration | T1048, T1041 | conn | Over 500 MB a day to one external host and over 10x received |
| SMB lateral movement | T1021.002 | conn, smb_mapping, smb_files | 5+ hosts on admin shares in 1 hour |
| RDP lateral movement | T1021.001 | conn, rdp | 3+ hosts over RDP in 1 hour |
| New external destinations | T1071 | dns, ssl, conn | Domain (IP if none) not seen in 30 days. Informational, grouped by domain |
| Long connections | T1071 | conn | External connection over 8 hours |
| Executable downloads | T1105 | files, http | Executable MIME types from external hosts. Cannot see inside encrypted traffic |
| Threat intel match | by evidence | conn, dns, ssl, http, files | See section 7 |

Internal means the standard private ranges. Each hunt has a test that should fire and one that should not.

## 7. Recorded Future
- Download the IP, domain and hash risk lists daily before the report: /v2/ip/risklist, /v2/domain/risklist, /v2/hash/risklist.
- Keep indicator, risk score, triggered rules and evidence. Use score 65+; treat 90+ as high.
- Match: IPs against conn; domains against dns queries, TLS server names and HTTP hosts; hashes against files (check which hash types Zeek records).
- Run daily on the last 24 hours. For newly listed indicators, also search the previous 30 days.
- Matches also raise the score of other hunts' findings.
- Matching is local. A blocked connection or lone DNS lookup is labeled as such, not as compromise.
- URL and vulnerability lists are not used at first.
- If a download fails, use the cached list and show its age.
- MCP results include only indicator, score and rule names, not evidence text. Confirm the license allows this, and who may read reports containing it.

## 8. Context and allowlist
- Networks file: subnet, name, purpose, trust level.
- Asset CSV: IP or hostname, role, owner, importance. No sensitive notes.
- DHCP history maps addresses to devices at the time of an event.
- One allowlist file, edited on the server only: hunt, source, destination, reason, optional expiry. It also covers expected DNS server, backup server and jump host behavior.
- Invalid entries are reported.

## 9. Daily report
- 6:00 AM server local time: HTML report, emailed as a link every day, findings marked in the subject. No daytime alerts.
- SMTP relay on port 25, no login. Server and recipients are settings. No finding details in the email.
- Mark repeat findings. List failed hunts, conversion backlog, rejected lines, low disk and certificate expiry.
- Reports go to REPORT_DIR; the link uses REPORT_BASE_URL.

## 10. Security
- **Untrusted data:** log and feed values are data, never instructions. Escape every value in HTML, use no scripts or remote content in reports, and do not make indicators clickable. Strip line breaks from email headers.
- **Accounts:** services run as a dedicated non-root user with read-only access to Zeek logs.
- **Tokens:** one per user, random, shown once; only hashes are stored, in a root-owned file readable by the service group. Provide add, list and revoke commands; revocation applies without reinstalling.
- **Audit:** log user, tool, parameters, time and result count. Never log tokens. Rotate the logs.
- **Network:** the server listens on localhost; a reverse proxy (nginx) provides HTTPS to the team. Validate Host and Origin; limit request size.
- **Certificate:** self-signed, with the server's name or IP. Provide a script to create and renew it, and client trust steps. Never disable verification.
- **Secrets:** config files have restricted permissions and stay out of the repo and tarball.
- **Reports:** readable only by the service user and a reports group. The administrator controls the file server, how it reads REPORT_DIR, and who has access.

## 11. AI clients
- Target Claude Code (server added in .claude.json, HTTP with a bearer token header) and VS Code with Copilot. Claude Code needs a paid Claude plan or API key.
- Trust the self-signed certificate in Claude Code with NODE_EXTRA_CA_CERTS. Keep .claude.json private and out of the repo. Cloud-hosted web connectors generally cannot reach an internal server.
- Test both with the self-signed certificate before release 1 is finished.

## 12. Packaging and deployment
- package.sh builds a versioned tarball and SHA-256 checksum containing code, all Python dependencies (pinned, hashed wheels), scripts, docs, LICENSE and example config.
- Dev and prod must run the same OS release and Python version. install.sh installs from the bundled wheels only; apt is used just for system prerequisites such as nginx.
- install.sh installs each version in its own folder and switches a link after a health check, so failure leaves the old version running. It then removes the previous version. Config and data are kept. Safe to rerun.
- uninstall.sh removes program and services. `--purge` also removes config and project data after confirmation.
- Promote the same tarball from dev to prod after approval.

## 13. Release checks
- Conversion keeps up with 20 GB a day with room for backlog.
- Row counts match the source minus rejects.
- All hunt and security tests pass, including hostile strings in reports.
