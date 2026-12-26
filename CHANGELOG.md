# Changelog

## Unreleased

- Added fixed-schema Parquet conversion for DNS, HTTP, SSL, files, SMB mapping/files, RDP, DHCP, SSH, Kerberos, NTLM, DCE/RPC, notice, and software logs.
- Added the generic `convert_log_file` API while preserving `convert_conn_file`.
- Added conversion tests for every supported log schema, gzip input, typed arrays, and strict header validation.
