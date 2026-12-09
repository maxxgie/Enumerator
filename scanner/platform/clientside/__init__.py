"""Client-side vulnerability detection module."""

from .engine import (
    BrowserVulnScanner,
    TaintTracker,
    ClientSidePayloads,
    SPACrawler,
    ClientSideEngine,
)

__all__ = [
    "BrowserVulnScanner",
    "TaintTracker",
    "ClientSidePayloads",
    "SPACrawler",
    "ClientSideEngine",
]