"""Concrete engine implementations.

Concrete engines (e.g. OWASP ZAP) live here and implement the
:class:`scanner.engine_ecosystem.contracts.Engine` contract. They are
*orchestrated* by Enumerator — they never control the workflow.

Each engine is self-contained: it discovers its external binary, manages its
own process lifecycle, speaks the engine's native protocol, and translates
results into :class:`UnifiedSecurityResult` objects for the intelligence,
findings, and reporting layers.
"""

from .amass_engine import AmassEngine
from .asn_engine import AsnEngine, AsnEngineConfig
from .assetfinder_engine import AssetfinderEngine
from .cloud_engine import CloudEngine, CloudEngineConfig
from .dnsx_engine import DnsxEngine, DnsxEngineConfig
from .ffuf_engine import FfufEngine
from .gau_engine import GauEngine
from .httpx_engine import HttpxEngine, HttpxEngineConfig
from .katana_engine import KatanaEngine, KatanaEngineConfig
from .massdns_engine import MassdnsEngine
from .nabu_engine import NaabuEngine, NaabuEngineConfig
from .nmap_engine import NmapEngine
from .nuclei_engine import NucleiEngine
from .permutation_engine import PermutationEngine, PermutationEngineConfig
from .ports_engine import PortsEngine, PortsEngineConfig
from .subfinder_engine import SubfinderEngine, SubfinderEngineConfig
from .technology_intel_engine import TechnologyIntelEngine, TechnologyIntelConfig
from .tls_engine import TlsEngine, TlsEngineConfig
from .waybackurls_engine import WaybackurlsEngine
from .zap_engine import ZapEngine, ZapEngineConfig

__all__ = [
    "AmassEngine",
    "AsnEngine",
    "AsnEngineConfig",
    "AssetfinderEngine",
    "CloudEngine",
    "CloudEngineConfig",
    "FfufEngine",
    "GauEngine",
    "MassdnsEngine",
    "NmapEngine",
    "NucleiEngine",
    "WaybackurlsEngine",
    "DnsxEngine",
    "DnsxEngineConfig",
    "HttpxEngine",
    "HttpxEngineConfig",
    "KatanaEngine",
    "KatanaEngineConfig",
    "NaabuEngine",
    "NaabuEngineConfig",
    "PermutationEngine",
    "PermutationEngineConfig",
    "PortsEngine",
    "PortsEngineConfig",
    "SubfinderEngine",
    "SubfinderEngineConfig",
    "TechnologyIntelEngine",
    "TechnologyIntelConfig",
    "TlsEngine",
    "TlsEngineConfig",
    "ZapEngine",
    "ZapEngineConfig",
]
