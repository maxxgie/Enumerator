"""Fail the release build when version strings drift apart.

The single source of truth is ``scanner.version.VERSION``; this check
verifies that ``pyproject.toml``, ``gui/package.json`` and
``packaging/version_info.txt`` agree with it before anything is built.
"""

from __future__ import annotations

import json
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scanner.version import VERSION  # noqa: E402


def mismatches() -> list[str]:
    problems: list[str] = []
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    if pyproject["project"]["version"] != VERSION:
        problems.append(
            f"pyproject.toml version {pyproject['project']['version']!r} != {VERSION!r}")
    gui_pkg = json.loads((ROOT / "gui" / "package.json").read_text(encoding="utf-8"))
    if gui_pkg["version"] != VERSION:
        problems.append(f"gui/package.json version {gui_pkg['version']!r} != {VERSION!r}")
    version_info = (ROOT / "packaging" / "version_info.txt").read_text(encoding="utf-8")
    if f"'{VERSION}'" not in version_info:
        problems.append(f"packaging/version_info.txt does not contain {VERSION!r}")
    return problems


def main() -> int:
    problems = mismatches()
    if problems:
        for problem in problems:
            print(f"version mismatch: {problem}", file=sys.stderr)
        return 1
    print(f"version sync ok: {VERSION}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
