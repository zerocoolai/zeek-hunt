#!/usr/bin/env bash
set -euo pipefail
umask 022
unset PYTHONPATH PYTHONHOME

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
bundle_root=$(cd -- "$script_dir/.." && pwd -P)
install_root=${ZEEK_HUNT_INSTALL_ROOT:-/opt/zeek-hunt}
config_path=${ZEEK_HUNT_CONFIG:-/etc/zeek-hunt/config.toml}
state_dir=${ZEEK_HUNT_STATE_DIR:-/var/lib/zeek-hunt}
python=${ZEEK_HUNT_PYTHON:-python3}
no_service=false
defer_service=false

usage() {
    cat >&2 <<'EOF'
Usage: install.sh [--prefix DIR] [--config FILE] [--state-dir DIR]
                  [--no-service | --defer-service]
                  [--bundle DIR]

Install the package bundle containing this script. --no-service is intended
for local validation; --defer-service installs the systemd unit without starting it.
EOF
}

while (($#)); do
    case "$1" in
        --prefix|--config|--state-dir|--bundle)
            if (($# < 2)); then usage; exit 2; fi
            option=$1
            value=$2
            shift 2
            case "$option" in
                --prefix) install_root=$value ;;
                --config) config_path=$value ;;
                --state-dir) state_dir=$value ;;
                --bundle) bundle_root=$value ;;
            esac
            ;;
        --no-service) no_service=true; shift ;;
        --defer-service) defer_service=true; shift ;;
        -h|--help) usage; exit 0 ;;
        *) printf 'Unknown option: %s\n' "$1" >&2; usage; exit 2 ;;
    esac
done

if [[ "$no_service" == true && "$defer_service" == true ]]; then
    printf 'Choose only one of --no-service and --defer-service.\n' >&2
    exit 2
fi
if [[ "$install_root" != /* || "$install_root" == "/" \
    || "$state_dir" != /* || "$state_dir" == "/" ]]; then
    printf 'Install and state directories must be absolute non-root paths.\n' >&2
    exit 2
fi
if ! command -v "$python" >/dev/null 2>&1; then
    printf 'Python interpreter not found: %s\n' "$python" >&2
    exit 1
fi
"$python" - "$install_root" "$state_dir" <<'PY'
import sys
from pathlib import Path

install_root, state_dir = (Path(argument).resolve() for argument in sys.argv[1:])
protected = (Path.home().resolve(), Path("/home"), Path("/Users"), Path("/root"))
for label, target in (("Install root", install_root), ("State directory", state_dir)):
    if any(target == path or path.is_relative_to(target) for path in protected):
        raise SystemExit(f"{label} is a protected home/system directory: {target}")
PY
if [[ "$no_service" != true && "$EUID" -ne 0 ]]; then
    printf 'Run system installation with sudo, or use --no-service for local validation.\n' >&2
    exit 1
fi
if [[ "$no_service" != true && "$(uname -s)" != Linux ]]; then
    printf 'System service installation is supported only on Linux.\n' >&2
    exit 1
fi
if [[ -L "$bundle_root" || ! -d "$bundle_root" ]]; then
    printf 'Package bundle directory is missing or unsafe: %s\n' "$bundle_root" >&2
    exit 1
fi
if [[ -L "$install_root" ]]; then
    printf 'Install root must not be a symbolic link: %s\n' "$install_root" >&2
    exit 1
fi
if [[ ! -f "$bundle_root/manifest.json" || ! -f "$bundle_root/requirements-hashed.txt" \
    || ! -d "$bundle_root/wheels" ]]; then
    printf 'Bundle is missing its manifest, hashed requirements, or wheelhouse.\n' >&2
    exit 1
fi

manifest_info=$(
    ZEEK_HUNT_PYTHON="$python" "$python" - "$bundle_root/manifest.json" <<'PY'
import json
import os
import platform
import sys
import sysconfig
from pathlib import Path

manifest = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
expected = (
    manifest["os_id"],
    manifest["os_version"],
    manifest["machine"],
    manifest["python"],
    manifest["python_implementation"],
    manifest["python_platform"],
)
interpreter = os.environ["ZEEK_HUNT_PYTHON"]
result = __import__("subprocess").check_output(
    [
        interpreter,
        "-c",
        "import platform,sys,sysconfig; "
        "print('\\t'.join((platform.system().lower(), "
        "platform.freedesktop_os_release().get('ID','linux').lower() "
        "if platform.system() == 'Linux' else 'macos', "
        "platform.freedesktop_os_release().get('VERSION_ID',platform.release()) "
        "if platform.system() == 'Linux' else "
        "(platform.mac_ver()[0] or platform.release()), "
        "platform.machine().lower(), "
        "f'{sys.version_info.major}.{sys.version_info.minor}', "
        "platform.python_implementation(), sysconfig.get_platform())))",
    ],
    text=True,
).strip().split("\t")
actual = result[1:]
if tuple(actual) != expected:
    raise SystemExit(
        "Bundle target mismatch. "
        f"Expected {expected}; this host provides {tuple(actual)}."
    )
if not manifest["release_id"] or any(
    character not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789._+-"
    for character in manifest["release_id"]
):
    raise SystemExit("Bundle release_id contains unsafe path characters.")
print(manifest["release_id"])
PY
)
release_id=$manifest_info
versions_dir="$install_root/versions"
current_link="$install_root/current"
release_dir="$versions_dir/$release_id"
service_unit="/etc/systemd/system/zeek-hunt.service"
convert_service_unit="/etc/systemd/system/zeek-hunt-convert.service"
convert_timer_unit="/etc/systemd/system/zeek-hunt-convert.timer"
service_env="/etc/zeek-hunt/service.env"

if [[ "$no_service" != true ]]; then
    if ! command -v systemctl >/dev/null 2>&1 || ! command -v runuser >/dev/null 2>&1; then
        printf 'systemctl and runuser are required for system installation.\n' >&2
        exit 1
    fi
    for value in "$install_root" "$config_path" "$state_dir"; do
        if [[ ! "$value" =~ ^/[A-Za-z0-9_./+-]+$ ]]; then
            printf 'Systemd paths may contain only letters, digits, /, ., _, +, and -: %s\n' "$value" >&2
            exit 2
        fi
    done
    if [[ -L "$state_dir" ]]; then
        printf 'State directory must not be a symbolic link: %s\n' "$state_dir" >&2
        exit 1
    fi
fi

if [[ -e "$install_root" && ! -d "$install_root" ]]; then
    printf 'Install root is not a directory: %s\n' "$install_root" >&2
    exit 1
fi
mkdir -p "$install_root"
shopt -s dotglob nullglob
for entry in "$install_root"/*; do
    case "$(basename "$entry")" in
        versions|current|install.sh|uninstall.sh|uninstall.py) ;;
        *)
            printf 'Install root contains an unmanaged entry: %s\n' "$entry" >&2
            exit 1
            ;;
    esac
done
if [[ -L "$versions_dir" ]]; then
    printf 'Versions directory must not be a symbolic link: %s\n' "$versions_dir" >&2
    exit 1
fi
mkdir -p "$versions_dir"

old_target=
if [[ -L "$current_link" ]]; then
    old_target=$(readlink "$current_link")
    if [[ ! "$old_target" =~ ^versions/[A-Za-z0-9._+-]+$ \
        || ! -d "$install_root/$old_target" \
        || -L "$install_root/$old_target" ]]; then
        printf 'Current installation symlink is invalid: %s -> %s\n' "$current_link" "$old_target" >&2
        exit 1
    fi
    old_manifest="$install_root/$old_target/manifest.json"
    if [[ -L "$old_manifest" || ! -f "$old_manifest" ]]; then
        printf 'Current release has no safe manifest: %s\n' "$old_manifest" >&2
        exit 1
    fi
    old_release_id=$(
        "$python" -c 'import json,sys; print(json.load(open(sys.argv[1]))["release_id"])' \
            "$old_manifest"
    )
    if [[ "$old_release_id" != "${old_target#versions/}" ]]; then
        printf 'Current release manifest does not match its directory.\n' >&2
        exit 1
    fi
elif [[ -e "$current_link" ]]; then
    printf 'Current installation path is not a symlink: %s\n' "$current_link" >&2
    exit 1
fi
if [[ "$defer_service" == true && -n "$old_target" \
    && "$old_target" != "versions/$release_id" ]]; then
    printf 'Deferred service installation is only supported for a first install.\n' >&2
    exit 1
fi

service_group=zeek-hunt
if [[ -d "$release_dir" && "$old_target" != "versions/$release_id" ]]; then
    if [[ -L "$release_dir" || ! -f "$release_dir/manifest.json" ]] \
        || [[ $("$python" -c 'import json,sys; print(json.load(open(sys.argv[1]))["release_id"])' "$release_dir/manifest.json") != "$release_id" ]]; then
        printf 'Refusing to replace an unmanaged release directory: %s\n' "$release_dir" >&2
        exit 1
    fi
    rm -rf "$release_dir"
fi

created_release=false
if [[ ! -d "$release_dir" ]]; then
    mkdir -m 0755 "$release_dir"
    created_release=true
    cp "$bundle_root/manifest.json" "$release_dir/manifest.json"
    if ! "$python" -m venv "$release_dir/venv"; then
        rm -rf "$release_dir"
        exit 1
    fi
    if ! "$release_dir/venv/bin/python" -m pip install \
        --no-index \
        --find-links "$bundle_root/wheels" \
        --require-hashes \
        -r "$bundle_root/requirements-hashed.txt"; then
        rm -rf "$release_dir"
        exit 1
    fi
fi

if [[ ! -x "$release_dir/venv/bin/zeek-hunt" ]]; then
    printf 'Installed wheel bundle does not provide the zeek-hunt command.\n' >&2
    if [[ "$created_release" == true ]]; then rm -rf "$release_dir"; fi
    exit 1
fi
"$release_dir/venv/bin/python" -c \
    'import duckdb, fastmcp, zeek_hunt; print("Package health check passed.")'
if [[ -f "$config_path" ]]; then
    "$release_dir/venv/bin/python" - "$config_path" <<'PY'
import sys
from zeek_hunt.config import load_config

load_config(sys.argv[1])
PY
elif [[ "$no_service" != true && "$defer_service" != true ]]; then
    printf 'Configuration file is required before starting the service: %s\n' "$config_path" >&2
    if [[ "$created_release" == true ]]; then rm -rf "$release_dir"; fi
    exit 1
fi

if [[ "$no_service" != true ]]; then
    if ! getent group "$service_group" >/dev/null; then
        groupadd --system "$service_group"
    fi
    if ! id zeek-hunt >/dev/null 2>&1; then
        useradd --system --gid "$service_group" --home-dir "$state_dir" \
            --no-create-home --shell /usr/sbin/nologin zeek-hunt
    elif [[ "$(id -gn zeek-hunt)" != "$service_group" ]]; then
        printf 'Existing zeek-hunt account must use the zeek-hunt primary group.\n' >&2
        exit 1
    fi
    install -d -o zeek-hunt -g "$service_group" -m 0750 "$state_dir"
fi

cp "$bundle_root/scripts/uninstall.sh" "$install_root/uninstall.sh"
cp "$bundle_root/scripts/uninstall.py" "$install_root/uninstall.py"
cp "$bundle_root/scripts/install.sh" "$install_root/install.sh"
chmod 0755 "$install_root/uninstall.sh" "$install_root/uninstall.py" "$install_root/install.sh"

if [[ "$no_service" != true ]]; then
    install -d -o root -g "$service_group" -m 2750 /etc/zeek-hunt
    if [[ -e "$service_env" && -L "$service_env" ]]; then
        printf 'Service environment file must not be a symbolic link: %s\n' "$service_env" >&2
        exit 1
    fi
    service_env_tmp="$service_env.tmp.$$"
    printf 'ZEEK_HUNT_INSTALL_ROOT=%s\nZEEK_HUNT_CONFIG=%s\nZEEK_HUNT_STATE_DIR=%s\n' \
        "$install_root" "$config_path" "$state_dir" > "$service_env_tmp"
    chown root:"$service_group" "$service_env_tmp"
    chmod 0640 "$service_env_tmp"
    mv -f "$service_env_tmp" "$service_env"
    for unit_path in "$service_unit" "$convert_service_unit" "$convert_timer_unit"; do
        if [[ -L "$unit_path" ]]; then
            printf 'Systemd unit must not be a symbolic link: %s\n' "$unit_path" >&2
            exit 1
        fi
    done
    rendered_units_dir=$(mktemp -d "${TMPDIR:-/tmp}/zeek-hunt-units.XXXXXXXX")
    trap 'rm -rf "$rendered_units_dir"' EXIT
    "$python" "$bundle_root/scripts/render_systemd_units.py" \
        --template-dir "$bundle_root/deploy/systemd" \
        --output-dir "$rendered_units_dir" \
        --install-root "$install_root" \
        --state-dir "$state_dir"
    install -o root -g root -m 0644 \
        "$rendered_units_dir/zeek-hunt.service" "$service_unit"
    install -o root -g root -m 0644 \
        "$rendered_units_dir/zeek-hunt-convert.service" "$convert_service_unit"
    install -o root -g root -m 0644 \
        "$bundle_root/deploy/systemd/zeek-hunt-convert.timer" "$convert_timer_unit"
    systemctl daemon-reload
fi

if [[ "$no_service" != true && "$defer_service" != true ]]; then
    if ! runuser -u zeek-hunt -- /usr/bin/env -i PATH=/usr/bin:/bin \
        "$release_dir/venv/bin/python" - "$config_path" <<'PY'
import os
import stat
import sys
from pathlib import Path

from zeek_hunt.config import load_config
from zeek_hunt.audit import AuditLog
from zeek_hunt.tokens import TokenStore

config_path = Path(sys.argv[1])
if config_path.is_symlink() or not config_path.is_file():
    raise SystemExit("Service configuration must be a regular file.")
config_stat = config_path.stat()
if config_stat.st_uid != 0 or stat.S_IMODE(config_stat.st_mode) not in (0o600, 0o640):
    raise SystemExit("Service configuration must be root-owned with mode 0600 or 0640.")
config = load_config(config_path)
if config.token_store_path is None or config.audit_log_path is None:
    raise SystemExit("HTTP service requires token and audit paths in configuration.")
TokenStore(config.token_store_path).validate_permissions(require_root_owner=True)
audit_log = AuditLog(config.audit_log_path)
audit_log.close()
if not config.zeek_log_dir.is_dir() or not os.access(config.zeek_log_dir, os.R_OK | os.X_OK):
    raise SystemExit("Service account cannot read the configured Zeek log directory.")
PY
    then
        if [[ "$created_release" == true ]]; then rm -rf "$release_dir"; fi
        exit 1
    fi
fi

restore_current() {
    if [[ -n "$old_target" ]]; then
        "$python" - "$install_root" "$old_target" <<'PY'
import os
import sys
from pathlib import Path

root = Path(sys.argv[1])
link = root / "current"
temporary = root / f".current.rollback.{os.getpid()}"
temporary.symlink_to(sys.argv[2])
os.replace(temporary, link)
PY
    else
        rm -f "$current_link"
    fi
}

if [[ "$old_target" != "versions/$release_id" ]]; then
    "$python" - "$install_root" "$release_id" <<'PY'
import os
import sys
from pathlib import Path

root = Path(sys.argv[1])
link = root / "current"
temporary = root / f".current.{os.getpid()}"
temporary.symlink_to(Path("versions") / sys.argv[2])
os.replace(temporary, link)
PY
fi

if [[ "$no_service" != true && "$defer_service" != true ]]; then
    if ! systemctl enable zeek-hunt.service; then
        printf 'Could not enable the service; restoring the previous release.\n' >&2
        restore_current
        if [[ "$created_release" == true ]]; then rm -rf "$release_dir"; fi
        exit 1
    fi
    if ! systemctl enable zeek-hunt-convert.timer; then
        printf 'Could not enable the conversion timer; restoring the previous release.\n' >&2
        if [[ -z "$old_target" ]]; then
            systemctl disable zeek-hunt.service \
                || printf 'Could not disable the service; inspect systemd.\n' >&2
            systemctl disable zeek-hunt-convert.timer \
                || printf 'Could not disable the conversion timer; inspect systemd.\n' >&2
        fi
        restore_current
        if [[ "$created_release" == true ]]; then rm -rf "$release_dir"; fi
        exit 1
    fi
    if ! systemctl restart zeek-hunt.service; then
        printf 'New release failed to start; restoring the previous release.\n' >&2
        restore_current
        if [[ -n "$old_target" ]]; then
            systemctl restart zeek-hunt.service || printf 'Previous release could not be restarted; inspect systemd journal.\n' >&2
        else
            systemctl disable --now zeek-hunt-convert.timer || printf 'Could not stop conversion timer; inspect systemd.\n' >&2
            if ! systemctl disable --now zeek-hunt.service; then
                printf 'Could not stop the failed first installation; inspect systemd.\n' >&2
            fi
        fi
        if [[ "$created_release" == true ]]; then rm -rf "$release_dir"; fi
        exit 1
    fi
    if ! systemctl is-active --quiet zeek-hunt.service; then
        printf 'Service health check failed; inspect systemd journal.\n' >&2
        restore_current
        if [[ -n "$old_target" ]]; then
            systemctl restart zeek-hunt.service || printf 'Previous release could not be restarted; inspect systemd journal.\n' >&2
        else
            systemctl disable --now zeek-hunt-convert.timer || printf 'Could not stop conversion timer; inspect systemd.\n' >&2
            if ! systemctl disable --now zeek-hunt.service; then
                printf 'Could not stop the failed first installation; inspect systemd.\n' >&2
            fi
        fi
        if [[ "$created_release" == true ]]; then rm -rf "$release_dir"; fi
        exit 1
    fi
    if ! systemctl start zeek-hunt-convert.timer; then
        printf 'Could not start the conversion timer; restoring the previous release.\n' >&2
        restore_current
        if [[ -n "$old_target" ]]; then
            systemctl restart zeek-hunt.service || printf 'Previous release could not be restarted; inspect systemd journal.\n' >&2
        else
            systemctl disable zeek-hunt-convert.timer \
                || printf 'Could not disable conversion timer; inspect systemd.\n' >&2
            if ! systemctl disable --now zeek-hunt.service; then
                printf 'Could not stop the failed first installation; inspect systemd.\n' >&2
            fi
        fi
        if [[ "$created_release" == true ]]; then rm -rf "$release_dir"; fi
        exit 1
    fi
fi

if [[ "$defer_service" == true ]]; then
    printf 'Installed %s. Configure tokens and permissions, then start zeek-hunt.service and enable zeek-hunt-convert.timer.\n' "$release_id"
else
    printf 'Installed and health-checked %s.\n' "$release_id"
fi

if [[ -n "$old_target" && "$old_target" != "versions/$release_id" ]]; then
    old_dir="$install_root/$old_target"
    if [[ -d "$old_dir" && ! -L "$old_dir" ]]; then
        rm -rf "$old_dir"
    fi
fi
