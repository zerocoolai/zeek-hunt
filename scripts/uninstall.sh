#!/usr/bin/env bash
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
python=${ZEEK_HUNT_PYTHON:-python3}
exec "$python" "$script_dir/uninstall.py" "$@"
