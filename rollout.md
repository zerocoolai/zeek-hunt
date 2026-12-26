# Rollout plan

One chunk per session, each on its own branch. Merge to main by pull request before starting the next.

## Release 1: conversion and secure queries
- [x] 1. Repo layout, config, synthetic test logs
- [x] 2. TSV parser
- [x] 3. Parquet writer for conn: safe reruns, retention
- [ ] 4. Remaining log types, including dhcp
- [ ] 5. DuckDB queries, including unconverted logs
- [ ] 6. MCP server with search_logs, hashed tokens, audit log
- [ ] 7. HTTPS proxy and certificate; test both AI clients
- [ ] 8. package.sh, install.sh, uninstall.sh
- [ ] 9. Conversion timer, resource limits, size test, backfill

## Release 2: hunts and daily report
- [ ] 10. Hunt framework, thresholds, allowlist
- [ ] 11. Networks and asset files, DHCP mapping, lookup_asset
- [ ] 12. Beaconing and DNS tunneling
- [ ] 13. Exfiltration, SMB and RDP
- [ ] 14. New destinations, long connections, downloads
- [ ] 15. Escaped HTML report and email

## Release 3: intelligence and remaining tools
- [ ] 16. Recorded Future download and match hunt
- [ ] 17. summarize and investigate tools, benchmarks

Deploy each release to dev, verify, then promote the same tarball to prod.

## Working on free plans
- Copilot writes the code; use Claude chat for design, review and debugging.
- Start: "Read CLAUDE.md, handoff.md and spec.md. Do chunk N only."
- End: update handoff.md and commit.
- Never paste real logs, tokens, internal hostnames or Recorded Future data into a personal AI account.
