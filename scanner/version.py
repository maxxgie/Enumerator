"""Single source of truth for the Enumerator application version.

Every user-visible version string (CLI, API metadata, GUI/about payloads,
SARIF reports, HTTP user agents, installer metadata, and packaging) derives
from :data:`VERSION` here.  Release tooling bumps this one value and the
build scripts propagate it into ``pyproject.toml``, ``gui/package.json``,
the PyInstaller ``version_info.txt``, and the Inno Setup script.
"""

from __future__ import annotations

import re

PRODUCT_NAME = "Enumerator"
VERSION = "1.0.1"

# Default HTTP user agent for outbound scanner requests.
USER_AGENT = f"enumerator/{VERSION}"

_VERSION_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$")


def parse_version(version: str) -> tuple[int, int, int]:
    """Parse a ``MAJOR.MINOR.PATCH`` version (leading ``v`` allowed).

    Pre-release/build suffixes are ignored for ordering purposes, so
    ``1.2.3-beta`` parses as ``(1, 2, 3)``.  Raises :class:`ValueError`
    for anything that is not a three-part numeric version.
    """
    text = str(version).strip()
    if text.startswith(("v", "V")):
        text = text[1:]
    match = _VERSION_RE.match(text)
    if not match:
        raise ValueError(f"invalid version: {version!r} (expected MAJOR.MINOR.PATCH)")
    return tuple(int(part) for part in match.groups())  # type: ignore[return-value]


def is_valid_version(version: str) -> bool:
    try:
        parse_version(version)
        return True
    except (ValueError, TypeError):
        return False


def compare_versions(left: str, right: str) -> int:
    """Return -1/0/1 comparing two versions by numeric components."""
    a, b = parse_version(left), parse_version(right)
    return (a > b) - (a < b)


def is_newer(candidate: str, current: str) -> bool:
    """True when *candidate* is a strictly newer release than *current*."""
    return compare_versions(candidate, current) > 0


def version_tuple(version: str = VERSION) -> tuple[int, int, int, int]:
    """Four-part tuple for Windows ``VS_VERSIONINFO`` file versions."""
    major, minor, patch = parse_version(version)
    return (major, minor, patch, 0)


__all__ = [
    "PRODUCT_NAME",
    "USER_AGENT",
    "VERSION",
    "compare_versions",
    "is_newer",
    "is_valid_version",
    "parse_version",
    "version_tuple",
]
