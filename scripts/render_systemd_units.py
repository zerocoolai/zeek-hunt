"""Render systemd unit templates for an installation."""

from __future__ import annotations

import argparse
from pathlib import Path


UNIT_NAMES = ("zeek-hunt.service", "zeek-hunt-convert.service")


def _quoted_path(path: Path) -> str:
    value = str(path)
    if not path.is_absolute():
        raise ValueError(f"systemd paths must be absolute: {path}")
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise ValueError("systemd paths must not contain control characters.")
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")


def render_units(
    template_dir: Path,
    output_dir: Path,
    install_root: Path,
    state_dir: Path,
) -> None:
    replacements = {
        "@ZEEK_HUNT_INSTALL_ROOT@": _quoted_path(install_root),
        "@ZEEK_HUNT_STATE_DIR@": _quoted_path(state_dir),
    }
    output_dir.mkdir(parents=True, exist_ok=True)
    for unit_name in UNIT_NAMES:
        template_path = template_dir / unit_name
        template = template_path.read_text(encoding="utf-8")
        for placeholder, replacement in replacements.items():
            if template.count(placeholder) != 1:
                raise ValueError(
                    f"{template_path} must contain {placeholder} exactly once."
                )
            template = template.replace(placeholder, replacement)
        (output_dir / unit_name).write_text(template, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--template-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--install-root", type=Path, required=True)
    parser.add_argument("--state-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        render_units(
            args.template_dir,
            args.output_dir,
            args.install_root,
            args.state_dir,
        )
    except (OSError, ValueError) as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
