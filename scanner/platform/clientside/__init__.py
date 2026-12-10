"""Client-side vulnerability detection module."""

from .engine import (
    BrowserVulnScanner,
    ClientSideEngine,
    ClientSidePayloads,
    SPACrawler,
    TaintTracker,
)

__all__ = [
    "BrowserVulnScanner",
    "ClientSideEngine",
    "ClientSidePayloads",
    "SPACrawler",
    "TaintTracker",
]