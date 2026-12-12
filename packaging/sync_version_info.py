"""Rewrite ``packaging/version_info.txt`` for a release version."""

from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scanner.version import VERSION, parse_version  # noqa: E402

TARGET = Path(__file__).with_name("version_info.txt")
_TUPLE_RE = re.compile(r"\b\d+,\s*\d+,\s*\d+,\s*0\b")
_SEMVER_RE = re.compile(r"\b\d+\.\d+\.\d+\b")


def render(template: str, version: str) -> str:
    major, minor, patch = parse_version(version)
    out = _TUPLE_RE.sub(f"{major}, {minor}, {patch}, 0", template)
    return _SEMVER_RE.sub(version, out)


def main(version: str | None = None) -> str:
    target_version = version or VERSION
    rendered = render(TARGET.read_text(encoding="utf-8"), target_version)
    TARGET.write_text(rendered, encoding="utf-8")
    return target_version


if __name__ == "__main__":
    print(main(sys.argv[1] if len(sys.argv) > 1 else None))
