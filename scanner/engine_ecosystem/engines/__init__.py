"""Concrete engine implementations.

Concrete engines (e.g. OWASP ZAP) live here and implement the
:class:`scanner.engine_ecosystem.contracts.Engine` contract. They are
*orchestrated* by Enumerator — they never control the workflow.

Each engine is self-contained: it discovers its external binary, manages its
own process lifecycle, speaks the engine's native protocol, and translates
results into :class:`UnifiedSecurityResult` objects for the intelligence,
findings, and reporting layers.
"""

from .alterx_engine import AlterxEngine, AlterxEngineConfig
from .amass_engine import AmassEngine
from .asn_engine import AsnEngine, AsnEngineConfig
from .assetfinder_engine import AssetfinderEngine
from .cloud_engine import CloudEngine, CloudEngineConfig
from .cloud_fingerprint_engine import CloudFingerprintEngine, CloudFingerprintEngineConfig
from .dnsgen_engine import DnsgenEngine, DnsgenEngineConfig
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
from .puredns_engine import PurednsEngine, PurednsEngineConfig
from .subfinder_engine import SubfinderEngine, SubfinderEngineConfig
from .technology_intel_engine import TechnologyIntelEngine, TechnologyIntelConfig
from .testssl_engine import TestsslEngine, TestsslEngineConfig
from .tls_engine import TlsEngine, TlsEngineConfig
from .tlsx_engine import TlsxEngine, TlsxEngineConfig
from .waybackurls_engine import WaybackurlsEngine
from .zap_engine import ZapEngine, ZapEngineConfig

__all__ = [
    "AlterxEngine",
    "AlterxEngineConfig",
    "AmassEngine",
    "AsnEngine",
    "AsnEngineConfig",
    "AssetfinderEngine",
    "CloudEngine",
    "CloudEngineConfig",
    "CloudFingerprintEngine",
    "CloudFingerprintEngineConfig",
    "DnsgenEngine",
    "DnsgenEngineConfig",
    "DnsxEngine",
    "DnsxEngineConfig",
    "FfufEngine",
    "GauEngine",
    "HttpxEngine",
    "HttpxEngineConfig",
    "KatanaEngine",
    "KatanaEngineConfig",
    "MassdnsEngine",
    "NmapEngine",
    "NaabuEngine",
    "NaabuEngineConfig",
    "NucleiEngine",
    "PermutationEngine",
    "PermutationEngineConfig",
    "PortsEngine",
    "PortsEngineConfig",
    "PurednsEngine",
    "PurednsEngineConfig",
    "SubfinderEngine",
    "SubfinderEngineConfig",
    "TechnologyIntelEngine",
    "TechnologyIntelConfig",
    "TestsslEngine",
    "TestsslEngineConfig",
    "TlsEngine",
    "TlsEngineConfig",
    "TlsxEngine",
    "TlsxEngineConfig",
    "WaybackurlsEngine",
    "ZapEngine",
    "ZapEngineConfig",
]
