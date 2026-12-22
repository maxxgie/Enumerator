"""Concrete engine implementations.

Concrete engines (e.g. OWASP ZAP) live here and implement the
:class:`scanner.engine_ecosystem.contracts.Engine` contract. They are
*orchestrated* by Enumerator — they never control the workflow.

Each engine is self-contained: it discovers its external binary, manages its
own process lifecycle, speaks the engine's native protocol, and translates
results into :class:`UnifiedSecurityResult` objects for the intelligence,
findings, and reporting layers.
"""

from .asn_engine import AsnEngine, AsnEngineConfig
from .cloud_engine import CloudEngine, CloudEngineConfig
from .dnsx_engine import DnsxEngine, DnsxEngineConfig
from .httpx_engine import HttpxEngine, HttpxEngineConfig
from .katana_engine import KatanaEngine, KatanaEngineConfig
from .permutation_engine import PermutationEngine, PermutationEngineConfig
from .ports_engine import PortsEngine, PortsEngineConfig
from .subfinder_engine import SubfinderEngine, SubfinderEngineConfig
from .tls_engine import TlsEngine, TlsEngineConfig
from .zap_engine import ZapEngine, ZapEngineConfig

__all__ = [
    "AsnEngine",
    "AsnEngineConfig",
    "CloudEngine",
    "CloudEngineConfig",
    "DnsxEngine",
    "DnsxEngineConfig",
    "HttpxEngine",
    "HttpxEngineConfig",
    "KatanaEngine",
    "KatanaEngineConfig",
    "PermutationEngine",
    "PermutationEngineConfig",
    "PortsEngine",
    "PortsEngineConfig",
    "SubfinderEngine",
    "SubfinderEngineConfig",
    "TlsEngine",
    "TlsEngineConfig",
    "ZapEngine",
    "ZapEngineConfig",
]
