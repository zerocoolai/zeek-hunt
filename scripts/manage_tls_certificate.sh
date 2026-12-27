#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat >&2 <<'EOF'
Usage:
  manage_tls_certificate.sh issue --hostname HOST --cert-dir DIR [--ip IP] [--valid-days DAYS] [--reload-nginx]
  manage_tls_certificate.sh renew --hostname HOST --cert-dir DIR [--ip IP] [--renew-before-days DAYS] [--valid-days DAYS] [--reload-nginx]

Creates or renews a self-signed HTTPS certificate with DNS/IP subjectAltName entries.
EOF
}

if (($# < 1)); then
    usage
    exit 2
fi

action=$1
shift
if [[ "$action" != "issue" && "$action" != "renew" ]]; then
    usage
    exit 2
fi

hostname=
ip=
cert_dir=
valid_days=365
renew_before_days=30
reload_nginx=false
while (($#)); do
    case "$1" in
        --hostname|--ip|--cert-dir|--valid-days|--renew-before-days)
            if (($# < 2)); then
                usage
                exit 2
            fi
            option=$1
            value=$2
            shift 2
            case "$option" in
                --hostname) hostname=$value ;;
                --ip) ip=$value ;;
                --cert-dir) cert_dir=$value ;;
                --valid-days) valid_days=$value ;;
                --renew-before-days) renew_before_days=$value ;;
            esac
            ;;
        --reload-nginx)
            reload_nginx=true
            shift
            ;;
        *)
            printf 'Unknown option: %s\n' "$1" >&2
            usage
            exit 2
            ;;
    esac
done

if [[ -z "$hostname" || -z "$cert_dir" ]]; then
    usage
    exit 2
fi
if [[ ! "$valid_days" =~ ^[1-9][0-9]*$ || ! "$renew_before_days" =~ ^[1-9][0-9]*$ ]]; then
    printf 'Certificate lifetime values must be positive integers.\n' >&2
    exit 2
fi
if ((valid_days > 825 || renew_before_days > 825)); then
    printf 'Certificate lifetime values must not exceed 825 days.\n' >&2
    exit 2
fi
if [[ "$cert_dir" == "/" ]]; then
    printf 'Certificate directory must not be the filesystem root.\n' >&2
    exit 2
fi

host_kind=$(
    python3 - "$hostname" "$ip" <<'PY'
import ipaddress
import re
import sys

hostname, alternate_ip = sys.argv[1:]
try:
    ipaddress.ip_address(hostname)
except ValueError:
    candidate = hostname[:-1] if hostname.endswith(".") else hostname
    labels = candidate.split(".")
    if (
        not candidate
        or len(candidate) > 253
        or any(
            not label
            or len(label) > 63
            or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label)
            for label in labels
        )
    ):
        raise SystemExit("Invalid DNS hostname.")
    kind = "DNS"
else:
    kind = "IP"

if alternate_ip:
    try:
        ipaddress.ip_address(alternate_ip)
    except ValueError as error:
        raise SystemExit("The --ip value must be an IP address.") from error
print(kind)
PY
)

if ! command -v openssl >/dev/null 2>&1; then
    printf 'openssl is required to manage TLS certificates.\n' >&2
    exit 1
fi
if [[ -L "$cert_dir" ]]; then
    printf 'Certificate directory must not be a symbolic link: %s\n' "$cert_dir" >&2
    exit 1
fi
mkdir -p "$cert_dir"
chmod 0750 "$cert_dir"
cert_path="$cert_dir/server.crt"
key_path="$cert_dir/server.key"
for path in "$cert_path" "$key_path"; do
    if [[ -L "$path" || ( -e "$path" && ! -f "$path" ) ]]; then
        printf 'Certificate output must be a regular non-symlink file: %s\n' "$path" >&2
        exit 1
    fi
done

if [[ "$action" == "renew" && -f "$cert_path" && -f "$key_path" ]]; then
    if openssl x509 -in "$cert_path" -checkend "$((renew_before_days * 86400))" -noout \
        >/dev/null 2>&1 \
        && {
            if [[ "$host_kind" == "IP" ]]; then
                openssl verify -CAfile "$cert_path" -verify_ip "$hostname" "$cert_path" \
                    >/dev/null 2>&1
            else
                openssl verify -CAfile "$cert_path" -verify_hostname "$hostname" "$cert_path" \
                    >/dev/null 2>&1
            fi
        } \
        && { [[ -z "$ip" ]] || openssl verify -CAfile "$cert_path" -verify_ip "$ip" "$cert_path" \
            >/dev/null 2>&1; } \
        && cmp -s \
            <(openssl x509 -in "$cert_path" -pubkey -noout | openssl pkey -pubin -outform DER 2>/dev/null) \
            <(openssl pkey -in "$key_path" -pubout -outform DER 2>/dev/null); then
        printf 'Certificate is valid for more than %s days; no renewal needed.\n' "$renew_before_days"
        exit 0
    fi
fi

umask 077
work_dir=$(mktemp -d "$cert_dir/.zeek-hunt-tls.XXXXXXXX")
trap 'rm -rf "$work_dir"' EXIT
if [[ "$host_kind" == "IP" ]]; then
    san="IP:$hostname"
else
    san="DNS:$hostname"
fi
if [[ -n "$ip" ]]; then
    san="$san,IP:$ip"
fi

openssl req \
    -x509 \
    -newkey rsa:3072 \
    -sha256 \
    -nodes \
    -days "$valid_days" \
    -subj "/CN=$hostname" \
    -addext "subjectAltName=$san" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
    -addext "extendedKeyUsage=serverAuth" \
    -keyout "$work_dir/server.key" \
    -out "$work_dir/server.crt"
chmod 0600 "$work_dir/server.key"
chmod 0644 "$work_dir/server.crt"
mv -f "$work_dir/server.key" "$key_path"
mv -f "$work_dir/server.crt" "$cert_path"
printf 'Wrote certificate: %s\nWrote private key: %s\n' "$cert_path" "$key_path"

if [[ "$reload_nginx" == true ]]; then
    if ! command -v nginx >/dev/null 2>&1 || ! command -v systemctl >/dev/null 2>&1; then
        printf 'nginx and systemctl are required for --reload-nginx.\n' >&2
        exit 1
    fi
    nginx -t
    systemctl reload nginx
fi
