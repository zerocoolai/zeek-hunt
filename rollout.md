# Rollout plan

One chunk per session, each on its own branch. Merge to main by pull request before starting the next.

## Release 1: conversion and secure queries
- [x] 1. Repo layout, config, synthetic test logs
- [x] 2. TSV parser
- [x] 3. Parquet writer for conn: safe reruns, retention
- [x] 4. Remaining log types, including dhcp
- [x] 5. DuckDB queries, including unconverted logs
- [x] 6. MCP server with search_logs, hashed tokens, audit log
- [x] 7. HTTPS proxy template, certificate issue/renew tooling, and client setup instructions
- [x] 8. Offline package, hash-verified wheels, atomic install/upgrade/rollback, and guarded uninstall/purge
- [x] 9. Hourly conversion timer, 2-core/8-GB limits, 20-GB/day synthetic capacity test, bounded backfill, and disk reserve

Validate Ubuntu permissions, conversion timer/service behavior, Nginx
configuration, and live Claude Code/VS Code Copilot connections after Chunk 9,
before release deployment.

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
