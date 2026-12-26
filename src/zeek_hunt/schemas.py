"""Fixed schemas for the Zeek log types supported by the converter."""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class LogColumn:
    name: str
    zeek_type: str
    required: bool = False

    @property
    def duckdb_type(self) -> str:
        return duckdb_type_for(self.zeek_type)


def duckdb_type_for(zeek_type: str) -> str:
    collection = re.fullmatch(r"(?:set|vector)\[(.+)]", zeek_type)
    if collection is not None:
        return f"{duckdb_type_for(collection.group(1))}[]"
    try:
        return {
            "addr": "VARCHAR",
            "bool": "BOOLEAN",
            "count": "UBIGINT",
            "double": "DOUBLE",
            "enum": "VARCHAR",
            "int": "BIGINT",
            "interval": "DOUBLE",
            "port": "USMALLINT",
            "string": "VARCHAR",
            "subnet": "VARCHAR",
            "time": "TIMESTAMPTZ",
        }[zeek_type]
    except KeyError as error:
        raise ValueError(
            f"Unsupported Zeek type in fixed schema: {zeek_type}"
        ) from error


def _c(name: str, zeek_type: str, required: bool = False) -> LogColumn:
    return LogColumn(name, zeek_type, required)


_CONN_ID = (
    _c("id.orig_h", "addr", True),
    _c("id.orig_p", "port", True),
    _c("id.resp_h", "addr", True),
    _c("id.resp_p", "port", True),
)
_OPTIONAL_CONN_ID = (
    _c("id.orig_h", "addr"),
    _c("id.orig_p", "port"),
    _c("id.resp_h", "addr"),
    _c("id.resp_p", "port"),
)
_CONNECTION_PREFIX = (_c("ts", "time", True), _c("uid", "string", True), *_CONN_ID)

LOG_SCHEMAS: dict[str, tuple[LogColumn, ...]] = {
    "conn": (
        _c("ts", "time", True),
        _c("uid", "string", True),
        *_CONN_ID,
        _c("proto", "enum", True),
        _c("service", "set[string]"),
        _c("duration", "interval"),
        _c("orig_bytes", "count"),
        _c("resp_bytes", "count"),
        _c("conn_state", "string", True),
        _c("local_orig", "bool"),
        _c("local_resp", "bool"),
        _c("missed_bytes", "count"),
        _c("history", "string"),
        _c("orig_pkts", "count"),
        _c("orig_ip_bytes", "count"),
        _c("resp_pkts", "count"),
        _c("resp_ip_bytes", "count"),
        _c("tunnel_parents", "set[string]"),
    ),
    "dns": (
        *_CONNECTION_PREFIX,
        _c("proto", "enum", True),
        _c("trans_id", "count"),
        _c("rtt", "interval"),
        _c("query", "string"),
        _c("qclass", "count"),
        _c("qclass_name", "string"),
        _c("qtype", "count"),
        _c("qtype_name", "string"),
        _c("rcode", "count"),
        _c("rcode_name", "string"),
        _c("AA", "bool"),
        _c("TC", "bool"),
        _c("RD", "bool"),
        _c("RA", "bool"),
        _c("Z", "count"),
        _c("answers", "vector[string]"),
        _c("TTLs", "vector[interval]"),
        _c("rejected", "bool"),
        _c("opcode", "count"),
        _c("opcode_name", "string"),
    ),
    "http": (
        *_CONNECTION_PREFIX,
        _c("trans_depth", "count", True),
        _c("method", "string"),
        _c("host", "string"),
        _c("uri", "string"),
        _c("referrer", "string"),
        _c("version", "string"),
        _c("user_agent", "string"),
        _c("origin", "string"),
        _c("request_body_len", "count"),
        _c("response_body_len", "count"),
        _c("status_code", "count"),
        _c("status_msg", "string"),
        _c("info_code", "count"),
        _c("info_msg", "string"),
        _c("tags", "set[enum]"),
        _c("username", "string"),
        _c("password", "string"),
        _c("capture_password", "bool"),
        _c("proxied", "set[string]"),
        _c("range_request", "bool"),
    ),
    "ssl": (
        *_CONNECTION_PREFIX,
        _c("version", "string"),
        _c("cipher", "string"),
        _c("curve", "string"),
        _c("server_name", "string"),
        _c("resumed", "bool"),
        _c("last_alert", "string"),
        _c("next_protocol", "string"),
        _c("established", "bool"),
        _c("ssl_history", "string"),
    ),
    "files": (
        _c("ts", "time", True),
        _c("fuid", "string", True),
        _c("uid", "string"),
        *_OPTIONAL_CONN_ID,
        _c("source", "string"),
        _c("depth", "count"),
        _c("analyzers", "set[string]"),
        _c("mime_type", "string"),
        _c("filename", "string"),
        _c("duration", "interval"),
        _c("local_orig", "bool"),
        _c("is_orig", "bool"),
        _c("seen_bytes", "count"),
        _c("total_bytes", "count"),
        _c("missing_bytes", "count"),
        _c("overflow_bytes", "count"),
        _c("timedout", "bool"),
        _c("parent_fuid", "string"),
    ),
    "smb_mapping": (
        *_CONNECTION_PREFIX,
        _c("path", "string"),
        _c("service", "string"),
        _c("native_file_system", "string"),
        _c("share_type", "string"),
    ),
    "smb_files": (
        *_CONNECTION_PREFIX,
        _c("fuid", "string"),
        _c("action", "enum"),
        _c("path", "string"),
        _c("name", "string"),
        _c("size", "count"),
        _c("prev_name", "string"),
        _c("times.modified", "time"),
        _c("times.accessed", "time"),
        _c("times.created", "time"),
        _c("times.changed", "time"),
    ),
    "rdp": (
        *_CONNECTION_PREFIX,
        _c("cookie", "string"),
        _c("result", "string"),
        _c("security_protocol", "string"),
        _c("client_channels", "vector[string]"),
        _c("keyboard_layout", "string"),
        _c("client_build", "string"),
        _c("client_name", "string"),
        _c("client_dig_product_id", "string"),
        _c("desktop_width", "count"),
        _c("desktop_height", "count"),
        _c("requested_color_depth", "string"),
        _c("cert_type", "string"),
        _c("cert_count", "count"),
        _c("cert_permanent", "bool"),
        _c("encryption_level", "string"),
        _c("encryption_method", "string"),
    ),
    "dhcp": (
        _c("ts", "time", True),
        _c("uids", "set[string]"),
        _c("client_addr", "addr"),
        _c("server_addr", "addr"),
        _c("client_port", "port"),
        _c("server_port", "port"),
        _c("mac", "string"),
        _c("host_name", "string"),
        _c("client_fqdn", "string"),
        _c("domain", "string"),
        _c("requested_addr", "addr"),
        _c("assigned_addr", "addr"),
        _c("lease_time", "interval"),
        _c("client_message", "string"),
        _c("server_message", "string"),
        _c("msg_types", "vector[string]"),
        _c("duration", "interval"),
        _c("client_chaddr", "string"),
        # Retain fields emitted by older Zeek DHCP schemas.
        _c("uid", "string"),
        *_OPTIONAL_CONN_ID,
        _c("trans_id", "count"),
    ),
    "ssh": (
        *_CONNECTION_PREFIX,
        _c("version", "count"),
        _c("auth_success", "bool"),
        _c("auth_attempts", "count"),
        _c("direction", "enum"),
        _c("client", "string"),
        _c("server", "string"),
        _c("cipher_alg", "string"),
        _c("mac_alg", "string"),
        _c("compression_alg", "string"),
        _c("kex_alg", "string"),
        _c("host_key_alg", "string"),
        _c("host_key_fingerprint", "string"),
    ),
    "kerberos": (
        *_CONNECTION_PREFIX,
        _c("request_type", "string"),
        _c("client", "string"),
        _c("service", "string"),
        _c("success", "bool"),
        _c("error_msg", "string"),
        _c("from", "time"),
        _c("till", "time"),
        _c("cipher", "string"),
        _c("forwardable", "bool"),
        _c("renewable", "bool"),
    ),
    "ntlm": (
        *_CONNECTION_PREFIX,
        _c("username", "string"),
        _c("hostname", "string"),
        _c("domainname", "string"),
        _c("server_nb_computer_name", "string"),
        _c("server_dns_computer_name", "string"),
        _c("server_tree_name", "string"),
        _c("success", "bool"),
    ),
    "dce_rpc": (
        *_CONNECTION_PREFIX,
        _c("rtt", "interval"),
        _c("named_pipe", "string"),
        _c("endpoint", "string"),
        _c("operation", "string"),
    ),
    "notice": (
        _c("ts", "time", True),
        _c("uid", "string"),
        *_OPTIONAL_CONN_ID,
        _c("fuid", "string"),
        _c("file_mime_type", "string"),
        _c("file_desc", "string"),
        _c("proto", "enum"),
        _c("note", "enum", True),
        _c("msg", "string"),
        _c("sub", "string"),
        _c("src", "addr"),
        _c("dst", "addr"),
        _c("p", "port"),
        _c("n", "count"),
        _c("peer_descr", "string"),
        _c("actions", "set[enum]"),
        _c("email_dest", "set[string]"),
        _c("suppress_for", "interval"),
    ),
    "software": (
        _c("ts", "time", True),
        _c("host", "addr", True),
        _c("host_p", "port"),
        _c("software_type", "enum"),
        _c("name", "string"),
        _c("version.major", "count"),
        _c("version.minor", "count"),
        _c("version.minor2", "count"),
        _c("version.minor3", "count"),
        _c("version.addl", "string"),
        _c("unparsed_version", "string"),
    ),
}
