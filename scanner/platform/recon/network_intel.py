"""Backwards-compatible network intelligence facade.

The implementation lives in ``scanner.platform.network``; this module preserves
the historical import path used by the CLI and workflow engine.
"""

from ..network import NetworkEngine, NetworkScanner

__all__ = ["NetworkEngine", "NetworkScanner"]