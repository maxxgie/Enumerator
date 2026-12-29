"""Built-in engine registry — single source of truth.

Centralizes every built-in engine's :class:`EngineDescriptor` plus the
concrete engine class that implements it. Both the CLI registration path
(:mod:`scanner.engine_ecosystem.cli`) and the GUI catalog endpoint
(``scanner.gui_server``) derive their engine lists from here, so adding a new
built-in engine requires touching only this file (plus its adapter).

Engines that fail :meth:`Engine.install_check` are still registered (so they
appear in listings) but report unhealthy until their external binary is
available.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import final

from .contracts import (
    EngineCapability,
    EngineDescriptor,
    EngineType,
)
from .engines import (
    AmassEngine,
    AsnEngine,
    AsnmapEngine,
    AssetfinderEngine,
    CloudEngine,
    CloudfoxEngine,
    DnsxEngine,
    FfufEngine,
    GauEngine,
    GobusterEngine,
    HttpxEngine,
    KatanaEngine,
    MassdnsEngine,
    MasscanEngine,
    NaabuEngine,
    NmapEngine,
    NucleiEngine,
    PermutationEngine,
    PortsEngine,
    RustscanEngine,
    SslyzeEngine,
    SubfinderEngine,
    TechnologyIntelEngine,
    TlsEngine,
    WaybackurlsEngine,
    ZapEngine,
    ZmapEngine,
)
from .engines.arjun_engine import ArjunEngine
from .engines.feroxbuster_engine import FeroxbusterEngine
from .engines.generic_engine import GenericEngine
from .engines.gowitness_engine import GowitnessEngine
from .engines.shuffledns_engine import ShufflednsEngine
from .engines.theharvester_engine import TheharvesterEngine
from .engines.vhostscan_engine import VhostscanEngine
from .engines.whatweb_engine import WhatwebEngine
from .catalog import ENGINE_CATALOG


@dataclass(frozen=True)
class BuiltinEngine:
    """A built-in engine: its static descriptor, concrete class, tags, priority."""

    descriptor: EngineDescriptor
    engine_cls: type
    tags: frozenset[str]
    priority: int


_ZAP_CAPS = frozenset({
    EngineCapability.TARGET_SCOPING,
    EngineCapability.ACTIVE_SCAN,
    EngineCapability.PASSIVE_SCAN,
    EngineCapability.RESULT_NORMALIZATION,
    EngineCapability.BATCH_RESULTS,
})
_SUBFINDER_CAPS = frozenset({
    EngineCapability.TARGET_SCOPING,
    EngineCapability.PASSIVE_SCAN,
    EngineCapability.RESULT_NORMALIZATION,
    EngineCapability.BATCH_RESULTS,
})
_DNSX_CAPS = frozenset({
    EngineCapability.TARGET_SCOPING,
    EngineCapability.ACTIVE_SCAN,
    EngineCapability.RESULT_NORMALIZATION,
    EngineCapability.BATCH_RESULTS,
})
_HTTPX_CAPS = frozenset({
    EngineCapability.TARGET_SCOPING,
    EngineCapability.ACTIVE_SCAN,
    EngineCapability.RESULT_NORMALIZATION,
    EngineCapability.BATCH_RESULTS,
})
_PERMUTATION_CAPS = frozenset({
    EngineCapability.TARGET_SCOPING,
    EngineCapability.ACTIVE_SCAN,
    EngineCapability.RESULT_NORMALIZATION,
})
_CLOUD_CAPS = frozenset({
    EngineCapability.TARGET_SCOPING,
    EngineCapability.PASSIVE_SCAN,
    EngineCapability.RESULT_NORMALIZATION,
})
_TLS_CAPS = frozenset({
    EngineCapability.TARGET_SCOPING,
    EngineCapability.PASSIVE_SCAN,
    EngineCapability.RESULT_NORMALIZATION,
})
_ASN_CAPS = frozenset({
    EngineCapability.TARGET_SCOPING,
    EngineCapability.PASSIVE_SCAN,
    EngineCapability.RESULT_NORMALIZATION,
})
_PORTS_CAPS = frozenset({
    EngineCapability.TARGET_SCOPING,
    EngineCapability.ACTIVE_SCAN,
    EngineCapability.RESULT_NORMALIZATION,
})
_KATANA_CAPS = frozenset({
    EngineCapability.TARGET_SCOPING,
    EngineCapability.ACTIVE_SCAN,
    EngineCapability.RESULT_NORMALIZATION,
    EngineCapability.BATCH_RESULTS,
})
_NAABU_CAPS = frozenset({
    EngineCapability.TARGET_SCOPING,
    EngineCapability.ACTIVE_SCAN,
    EngineCapability.RESULT_NORMALIZATION,
    EngineCapability.BATCH_RESULTS,
})
_INTEL_CAPS = frozenset({
    EngineCapability.TARGET_SCOPING,
    EngineCapability.PASSIVE_SCAN,
    EngineCapability.RESULT_NORMALIZATION,
    EngineCapability.BATCH_RESULTS,
})
_PASSIVE_RECON_CAPS = frozenset({
    EngineCapability.TARGET_SCOPING,
    EngineCapability.PASSIVE_SCAN,
    EngineCapability.RESULT_NORMALIZATION,
    EngineCapability.BATCH_RESULTS,
})
_ACTIVE_RECON_CAPS = frozenset({
    EngineCapability.TARGET_SCOPING,
    EngineCapability.ACTIVE_SCAN,
    EngineCapability.RESULT_NORMALIZATION,
    EngineCapability.BATCH_RESULTS,
})
_NETWORK_ACTIVE_CAPS = frozenset({
    EngineCapability.TARGET_SCOPING,
    EngineCapability.ACTIVE_SCAN,
    EngineCapability.AUTHORIZED_ONLY,
    EngineCapability.RESULT_NORMALIZATION,
    EngineCapability.BATCH_RESULTS,
})


@final
class BuiltinEngines:
    """Registry of all built-in engines (order = listing priority)."""

    ZAP = BuiltinEngine(
        descriptor=EngineDescriptor(
            engine_id="zap",
            name="OWASP ZAP",
            version="2.17.1",
            engine_type=EngineType.DAST,
            description="OWASP Zed Attack Proxy — web application security scanner",
            capabilities=_ZAP_CAPS,
            required_config_keys=frozenset(),
            optional_config_keys=frozenset({
                "zap_binary", "zap_host", "zap_port", "zap_api_key",
                "zap_start_timeout_seconds", "zap_scan_timeout_seconds",
                "zap_http_timeout_seconds", "enable_spider", "enable_ajax_spider",
                "enable_active_scan", "scan_policy_name", "max_spider_children",
                "context_name", "record_to_db",
            }),
            default_config={
                "zap_host": "127.0.0.1",
                "zap_port": 8080,
                "zap_start_timeout_seconds": 180,
                "zap_scan_timeout_seconds": 600,
                "zap_http_timeout_seconds": 10,
                "enable_spider": True,
                "enable_ajax_spider": False,
                "enable_active_scan": True,
                "scan_policy_name": "Default Policy",
                "max_spider_children": 10,
                "record_to_db": True,
            },
            external_dependencies=["zaproxy (bundled at engines/zap/ZAP_2.17.1/)"],
        ),
        engine_cls=ZapEngine,
        tags=frozenset({"dast", "web", "zap"}),
        priority=10,
    )

    SUBFINDER = BuiltinEngine(
        descriptor=EngineDescriptor(
            engine_id="subfinder",
            name="Subfinder",
            version="1.0.0",
            engine_type=EngineType.RECON,
            description="ProjectDiscovery Subfinder — passive subdomain enumeration",
            capabilities=_SUBFINDER_CAPS,
            required_config_keys=frozenset(),
            optional_config_keys=frozenset({
                "subfinder_binary", "subfinder_timeout_seconds",
                "subfinder_threads", "subfinder_silent", "subfinder_json",
                "subfinder_sources", "subfinder_exclude_sources",
                "subfinder_recursive", "record_to_db", "confidence",
            }),
            default_config={
                "subfinder_timeout_seconds": 300,
                "subfinder_threads": 10,
                "subfinder_silent": True,
                "subfinder_json": True,
                "subfinder_recursive": False,
                "record_to_db": True,
                "confidence": 0.75,
            },
            external_dependencies=[
                "subfinder (https://github.com/projectdiscovery/subfinder)"
            ],
        ),
        engine_cls=SubfinderEngine,
        tags=frozenset({"recon", "subdomain", "subfinder"}),
        priority=20,
    )

    DNSX = BuiltinEngine(
        descriptor=EngineDescriptor(
            engine_id="dnsx",
            name="dnsx",
            version="1.3.1",
            engine_type=EngineType.RECON,
            description="ProjectDiscovery dnsx — fast DNS resolver and validator",
            capabilities=_DNSX_CAPS,
            required_config_keys=frozenset(),
            optional_config_keys=frozenset({
                "dnsx_binary", "dnsx_timeout_seconds", "dnsx_retries",
                "dnsx_rate_limit", "dnsx_resolvers", "dnsx_a", "dnsx_aaaa",
                "dnsx_cname", "dnsx_mx", "dnsx_txt", "dnsx_ns", "dnsx_json",
                "dnsx_silent", "record_to_db", "confidence",
            }),
            default_config={
                "dnsx_timeout_seconds": 30,
                "dnsx_retries": 2,
                "dnsx_rate_limit": 200,
                "dnsx_a": True,
                "dnsx_aaaa": False,
                "dnsx_cname": False,
                "dnsx_mx": False,
                "dnsx_txt": False,
                "dnsx_ns": False,
                "dnsx_json": True,
                "dnsx_silent": True,
                "record_to_db": True,
                "confidence": 0.85,
            },
            external_dependencies=[
                "dnsx (https://github.com/projectdiscovery/dnsx)"
            ],
        ),
        engine_cls=DnsxEngine,
        tags=frozenset({"recon", "dns", "dnsx"}),
        priority=30,
    )

    HTTPX = BuiltinEngine(
        descriptor=EngineDescriptor(
            engine_id="httpx",
            name="httpx",
            version="1.13.1",
            engine_type=EngineType.RECON,
            description="ProjectDiscovery httpx — fast HTTP probe and service enumeration",
            capabilities=_HTTPX_CAPS,
            required_config_keys=frozenset(),
            optional_config_keys=frozenset({
                "httpx_binary", "httpx_timeout_seconds", "httpx_retries",
                "httpx_rate_limit", "httpx_threads", "httpx_resolvers",
                "httpx_status_codes", "httpx_title", "httpx_technologies",
                "httpx_tls_probe", "httpx_cdn", "httpx_include_all",
                "httpx_follow_redirects", "httpx_max_redirects",
                "httpx_json", "httpx_silent", "record_to_db", "confidence",
            }),
            default_config={
                "httpx_timeout_seconds": 30,
                "httpx_retries": 2,
                "httpx_rate_limit": 200,
                "httpx_threads": 50,
                "httpx_title": True,
                "httpx_technologies": True,
                "httpx_tls_probe": True,
                "httpx_cdn": True,
                "httpx_include_all": True,
                "httpx_follow_redirects": True,
                "httpx_max_redirects": 10,
                "httpx_json": True,
                "httpx_silent": True,
                "record_to_db": True,
                "confidence": 0.8,
            },
            external_dependencies=[
                "httpx (https://github.com/projectdiscovery/httpx)"
            ],
        ),
        engine_cls=HttpxEngine,
        tags=frozenset({"recon", "http", "httpx"}),
        priority=35,
    )

    PERMUTATION = BuiltinEngine(
        descriptor=EngineDescriptor(
            engine_id="permutation",
            name="Permutation",
            version="1.0.0",
            engine_type=EngineType.RECON,
            description="Permutation-based subdomain candidate generation",
            capabilities=_PERMUTATION_CAPS,
            required_config_keys=frozenset(),
            optional_config_keys=frozenset({
                "permutation_max_per_host", "permutation_wordlist",
                "record_to_db", "confidence",
            }),
            default_config={
                "permutation_max_per_host": 60,
                "permutation_wordlist": None,
                "record_to_db": True,
                "confidence": 0.6,
            },
            external_dependencies=[],
        ),
        engine_cls=PermutationEngine,
        tags=frozenset({"recon", "subdomain", "permutation"}),
        priority=40,
    )

    CLOUD = BuiltinEngine(
        descriptor=EngineDescriptor(
            engine_id="cloud",
            name="Cloud",
            version="1.0.0",
            engine_type=EngineType.RECON,
            description="Cloud provider / CDN classification by IP",
            capabilities=_CLOUD_CAPS,
            required_config_keys=frozenset(),
            optional_config_keys=frozenset({
                "cloud_max_candidates", "record_to_db", "confidence",
            }),
            default_config={
                "cloud_max_candidates": 200,
                "record_to_db": True,
                "confidence": 0.7,
            },
            external_dependencies=[],
        ),
        engine_cls=CloudEngine,
        tags=frozenset({"recon", "cloud", "cdn"}),
        priority=50,
    )

    TLS = BuiltinEngine(
        descriptor=EngineDescriptor(
            engine_id="tls",
            name="TLS",
            version="1.0.0",
            engine_type=EngineType.RECON,
            description="TLS SNI / certificate inspection over TCP 443",
            capabilities=_TLS_CAPS,
            required_config_keys=frozenset(),
            optional_config_keys=frozenset({
                "tls_max_candidates", "tls_timeout_seconds", "record_to_db",
                "confidence",
            }),
            default_config={
                "tls_max_candidates": 50,
                "tls_timeout_seconds": 10,
                "record_to_db": True,
                "confidence": 0.7,
            },
            external_dependencies=[],
        ),
        engine_cls=TlsEngine,
        tags=frozenset({"recon", "tls", "ssl"}),
        priority=60,
    )

    ASN = BuiltinEngine(
        descriptor=EngineDescriptor(
            engine_id="asn",
            name="ASN",
            version="1.0.0",
            engine_type=EngineType.RECON,
            description="ASN / organization / cloud classification via DNS",
            capabilities=_ASN_CAPS,
            required_config_keys=frozenset(),
            optional_config_keys=frozenset({
                "asn_resolvers", "recon_asn_limit_dns", "record_to_db",
                "confidence", "amass_binary",
            }),
            default_config={
                "asn_resolvers": None,
                "recon_asn_limit_dns": 100,
                "record_to_db": True,
                "confidence": 0.7,
                "amass_binary": None,
            },
            external_dependencies=[],
        ),
        engine_cls=AsnEngine,
        tags=frozenset({"recon", "asn", "ip"}),
        priority=70,
    )

    PORTS = BuiltinEngine(
        descriptor=EngineDescriptor(
            engine_id="ports",
            name="Ports",
            version="1.0.0",
            engine_type=EngineType.RECON,
            description="TCP port profiling against discovered hosts",
            capabilities=_PORTS_CAPS,
            required_config_keys=frozenset(),
            optional_config_keys=frozenset({
                "ports_profile", "ports_timeout_seconds", "ports_max_concurrency",
                "record_to_db", "confidence",
            }),
            default_config={
                "ports_profile": "common",
                "ports_timeout_seconds": 3,
                "ports_max_concurrency": 50,
                "record_to_db": True,
                "confidence": 0.65,
            },
            external_dependencies=[],
        ),
        engine_cls=PortsEngine,
        tags=frozenset({"recon", "ports", "network"}),
        priority=80,
    )

    MASSCAN = BuiltinEngine(
        descriptor=EngineDescriptor(
            engine_id="masscan",
            name="Masscan",
            version="1.0.0",
            engine_type=EngineType.RECON,
            description="Fast port scanning with masscan",
            capabilities=_NETWORK_ACTIVE_CAPS,
            required_config_keys=frozenset(),
            optional_config_keys=frozenset({"masscan_ports", "masscan_rate", "masscan_timeout_seconds", "record_to_db", "confidence"}),
            default_config={"masscan_ports": "1-1000", "masscan_rate": 1000, "masscan_timeout_seconds": 300.0, "record_to_db": True, "confidence": 0.8},
            external_dependencies=["masscan"],
        ),
        engine_cls=MasscanEngine,
        tags=frozenset({"recon", "ports", "network", "masscan"}),
        priority=75,
    )

    RUSTSCAN = BuiltinEngine(
        descriptor=EngineDescriptor(
            engine_id="rustscan",
            name="RustScan",
            version="1.0.0",
            engine_type=EngineType.RECON,
            description="Fast port scanning with RustScan",
            capabilities=_NETWORK_ACTIVE_CAPS,
            required_config_keys=frozenset(),
            optional_config_keys=frozenset({"rustscan_timeout_seconds", "record_to_db", "confidence"}),
            default_config={"rustscan_timeout_seconds": 300.0, "record_to_db": True, "confidence": 0.8},
            external_dependencies=["rustscan"],
        ),
        engine_cls=RustscanEngine,
        tags=frozenset({"recon", "ports", "network", "rustscan"}),
        priority=76,
    )

    ZMAP = BuiltinEngine(
        descriptor=EngineDescriptor(
            engine_id="zmap",
            name="ZMap",
            version="1.0.0",
            engine_type=EngineType.RECON,
            description="Internet-wide scanning with ZMap",
            capabilities=_NETWORK_ACTIVE_CAPS,
            required_config_keys=frozenset(),
            optional_config_keys=frozenset({"zmap_port", "zmap_timeout_seconds", "record_to_db", "confidence"}),
            default_config={"zmap_port": 80, "zmap_timeout_seconds": 300.0, "record_to_db": True, "confidence": 0.8},
            external_dependencies=["zmap"],
        ),
        engine_cls=ZmapEngine,
        tags=frozenset({"recon", "ports", "network", "zmap"}),
        priority=77,
    )

    SSLYZE = BuiltinEngine(
        descriptor=EngineDescriptor(
            engine_id="sslyze",
            name="SSLyze",
            version="1.0.0",
            engine_type=EngineType.RECON,
            description="TLS/SSL configuration analysis with SSLyze",
            capabilities=_TLS_CAPS,
            required_config_keys=frozenset(),
            optional_config_keys=frozenset({"sslyze_timeout_seconds", "record_to_db", "confidence"}),
            default_config={"sslyze_timeout_seconds": 300.0, "record_to_db": True, "confidence": 0.8},
            external_dependencies=["sslyze"],
        ),
        engine_cls=SslyzeEngine,
        tags=frozenset({"recon", "tls", "sslyze"}),
        priority=78,
    )

    GOBUSTER = BuiltinEngine(
        descriptor=EngineDescriptor(
            engine_id="gobuster",
            name="Gobuster",
            version="1.0.0",
            engine_type=EngineType.RECON,
            description="Directory/endpoint brute force with Gobuster",
            capabilities=_ACTIVE_RECON_CAPS,
            required_config_keys=frozenset(),
            optional_config_keys=frozenset({"gobuster_timeout_seconds", "record_to_db", "confidence"}),
            default_config={"gobuster_timeout_seconds": 300.0, "record_to_db": True, "confidence": 0.75},
            external_dependencies=["gobuster"],
        ),
        engine_cls=GobusterEngine,
        tags=frozenset({"recon", "content", "gobuster"}),
        priority=79,
    )

    ASNMAP = BuiltinEngine(
        descriptor=EngineDescriptor(
            engine_id="asnmap",
            name="ASNMap",
            version="1.0.0",
            engine_type=EngineType.RECON,
            description="ASN/IP range discovery with asnmap",
            capabilities=_ASN_CAPS,
            required_config_keys=frozenset(),
            optional_config_keys=frozenset({"asnmap_timeout_seconds", "record_to_db", "confidence"}),
            default_config={"asnmap_timeout_seconds": 300.0, "record_to_db": True, "confidence": 0.8},
            external_dependencies=["asnmap"],
        ),
        engine_cls=AsnmapEngine,
        tags=frozenset({"recon", "asn", "asnmap"}),
        priority=81,
    )

    CLOUDFOX = BuiltinEngine(
        descriptor=EngineDescriptor(
            engine_id="cloudfox",
            name="CloudFox",
            version="1.0.0",
            engine_type=EngineType.RECON,
            description="Cloud asset enumeration with CloudFox",
            capabilities=_CLOUD_CAPS,
            required_config_keys=frozenset(),
            optional_config_keys=frozenset({"cloudfox_timeout_seconds", "record_to_db", "confidence"}),
            default_config={"cloudfox_timeout_seconds": 300.0, "record_to_db": True, "confidence": 0.8},
            external_dependencies=["cloudfox"],
        ),
        engine_cls=CloudfoxEngine,
        tags=frozenset({"recon", "cloud", "cloudfox"}),
        priority=82,
    )

    KATANA = BuiltinEngine(
        descriptor=EngineDescriptor(
            engine_id="katana",
            name="Katana",
            version="1.9.0",
            engine_type=EngineType.CRAWL,
            description="ProjectDiscovery Katana — fast web crawler for endpoint discovery",
            capabilities=_KATANA_CAPS,
            required_config_keys=frozenset(),
            optional_config_keys=frozenset({
                "katana_binary", "katana_timeout_seconds", "katana_retries",
                "katana_depth", "katana_concurrency", "katana_rate_limit",
                "katana_json", "katana_silent", "katana_no_hr",
                "katana_forms", "katana_javascript", "katana_css",
                "katana_images", "katana_include_sitemap",
                "katana_include_robots", "katana_passive", "record_to_db",
                "confidence",
            }),
            default_config={
                "katana_timeout_seconds": 60,
                "katana_retries": 2,
                "katana_depth": 2,
                "katana_concurrency": 10,
                "katana_rate_limit": 150,
                "katana_json": True,
                "katana_silent": True,
                "katana_no_hr": True,
                "katana_forms": True,
                "katana_javascript": True,
                "katana_css": True,
                "katana_images": True,
                "katana_include_sitemap": True,
                "katana_include_robots": True,
                "katana_passive": True,
                "record_to_db": True,
                "confidence": 0.8,
            },
            external_dependencies=[
                "katana (https://github.com/projectdiscovery/katana)"
            ],
        ),
        engine_cls=KatanaEngine,
        tags=frozenset({"crawl", "url", "endpoint", "katana"}),
        priority=90,
    )

    NAABU = BuiltinEngine(
        descriptor=EngineDescriptor(
            engine_id="naabu",
            name="Naabu",
            version="1.2.3",
            engine_type=EngineType.RECON,
            description="ProjectDiscovery Naabu — fast TCP port/service discovery",
            capabilities=_NAABU_CAPS,
            required_config_keys=frozenset(),
            optional_config_keys=frozenset({
                "naabu_binary", "naabu_timeout_seconds", "naabu_top_ports",
                "naabu_ports", "naabu_rate_limit", "naabu_concurrency",
                "naabu_scan_type", "naabu_service_detection",
                "naabu_version_detection", "naabu_json", "naabu_silent",
                "naabu_stealth", "record_to_db", "confidence",
            }),
            default_config={
                "naabu_timeout_seconds": 300.0,
                "naabu_top_ports": 100,
                "naabu_rate_limit": 1000,
                "naabu_concurrency": 1000,
                "naabu_scan_type": "syn",
                "naabu_service_detection": True,
                "naabu_version_detection": False,
                "naabu_json": True,
                "naabu_silent": False,
                "naabu_stealth": False,
                "record_to_db": True,
                "confidence": 0.9,
            },
            external_dependencies=[
                "naabu (https://github.com/projectdiscovery/naabu)"
            ],
        ),
        engine_cls=NaabuEngine,
        tags=frozenset({"recon", "ports", "network", "naabu"}),
        priority=85,
    )

    TECHNOLOGY_INTEL = BuiltinEngine(
        descriptor=EngineDescriptor(
            engine_id="technology_intel",
            name="Technology Intel",
            version="1.0.0",
            engine_type=EngineType.INTELLIGENCE,
            description="Wappalyzer-style technology fingerprint detection",
            capabilities=_INTEL_CAPS,
            required_config_keys=frozenset(),
            optional_config_keys=frozenset({
                "fingerprint_db_path", "record_to_db", "confidence",
                "min_confidence",
            }),
            default_config={
                "record_to_db": True,
                "confidence": 0.8,
                "min_confidence": 50,
            },
            external_dependencies=[],
        ),
        engine_cls=TechnologyIntelEngine,
        tags=frozenset({"intel", "technology", "fingerprint"}),
        priority=95,
    )

    AMASS = BuiltinEngine(
        descriptor=EngineDescriptor(
            engine_id="amass",
            name="Amass",
            version="4.2.0",
            engine_type=EngineType.RECON,
            description="OWASP Amass — DNS enumeration and asset mapping",
            capabilities=_PASSIVE_RECON_CAPS,
            required_config_keys=frozenset(),
            optional_config_keys=frozenset({
                "amass_binary", "amass_timeout_seconds", "amass_passive",
                "amass_max_depth", "amass_wordlist", "record_to_db",
                "confidence",
            }),
            default_config={
                "amass_timeout_seconds": 600,
                "amass_passive": True,
                "amass_max_depth": 3,
                "record_to_db": True,
                "confidence": 0.75,
            },
            external_dependencies=[
                "amass (https://github.com/owasp-amass/amass)"
            ],
        ),
        engine_cls=AmassEngine,
        tags=frozenset({"recon", "subdomain", "amass"}),
        priority=22,
    )

    ASSETFINDER = BuiltinEngine(
        descriptor=EngineDescriptor(
            engine_id="assetfinder",
            name="Assetfinder",
            version="0.1.1",
            engine_type=EngineType.RECON,
            description="Assetfinder — passive related domain and subdomain discovery",
            capabilities=_PASSIVE_RECON_CAPS,
            required_config_keys=frozenset(),
            optional_config_keys=frozenset({
                "assetfinder_binary", "assetfinder_timeout_seconds",
                "assetfinder_subs_only", "record_to_db", "confidence",
            }),
            default_config={
                "assetfinder_timeout_seconds": 300,
                "assetfinder_subs_only": False,
                "record_to_db": True,
                "confidence": 0.7,
            },
            external_dependencies=[
                "assetfinder (https://github.com/tomnomnom/assetfinder)"
            ],
        ),
        engine_cls=AssetfinderEngine,
        tags=frozenset({"recon", "subdomain", "assetfinder"}),
        priority=24,
    )

    MASSDNS = BuiltinEngine(
        descriptor=EngineDescriptor(
            engine_id="massdns",
            name="massdns",
            version="1.1.0",
            engine_type=EngineType.RECON,
            description="massdns — high-performance bulk DNS resolution",
            capabilities=_ACTIVE_RECON_CAPS,
            required_config_keys=frozenset(),
            optional_config_keys=frozenset({
                "massdns_binary", "massdns_timeout_seconds",
                "massdns_resolvers", "massdns_wordlist", "record_to_db",
                "confidence",
            }),
            default_config={
                "massdns_timeout_seconds": 300,
                "massdns_resolvers": None,
                "record_to_db": True,
                "confidence": 0.8,
            },
            external_dependencies=[
                "massdns (https://github.com/blechschmidt/massdns)"
            ],
        ),
        engine_cls=MassdnsEngine,
        tags=frozenset({"recon", "dns", "massdns"}),
        priority=32,
    )

    GAU = BuiltinEngine(
        descriptor=EngineDescriptor(
            engine_id="gau",
            name="gau",
            version="2.2.4",
            engine_type=EngineType.RECON,
            description="gau — fetch known URLs from public archives",
            capabilities=_PASSIVE_RECON_CAPS,
            required_config_keys=frozenset(),
            optional_config_keys=frozenset({
                "gau_binary", "gau_timeout_seconds", "gau_threads",
                "gau_max_urls", "gau_providers", "record_to_db",
                "confidence",
            }),
            default_config={
                "gau_timeout_seconds": 300,
                "gau_threads": 5,
                "gau_max_urls": 5000,
                "gau_providers": ["wayback", "otx", "commoncrawl"],
                "record_to_db": True,
                "confidence": 0.7,
            },
            external_dependencies=["gau (https://github.com/lc/gau)"],
        ),
        engine_cls=GauEngine,
        tags=frozenset({"recon", "url", "history", "gau"}),
        priority=36,
    )

    WAYBACKURLS = BuiltinEngine(
        descriptor=EngineDescriptor(
            engine_id="waybackurls",
            name="waybackurls",
            version="0.1.0",
            engine_type=EngineType.RECON,
            description="waybackurls — Wayback Machine URL discovery",
            capabilities=_PASSIVE_RECON_CAPS,
            required_config_keys=frozenset(),
            optional_config_keys=frozenset({
                "waybackurls_binary", "waybackurls_timeout_seconds",
                "record_to_db", "confidence",
            }),
            default_config={
                "waybackurls_timeout_seconds": 300,
                "record_to_db": True,
                "confidence": 0.7,
            },
            external_dependencies=[
                "waybackurls (https://github.com/tomnomnom/waybackurls)"
            ],
        ),
        engine_cls=WaybackurlsEngine,
        tags=frozenset({"recon", "url", "history", "waybackurls"}),
        priority=38,
    )

    NMAP = BuiltinEngine(
        descriptor=EngineDescriptor(
            engine_id="nmap",
            name="Nmap",
            version="7.95",
            engine_type=EngineType.RECON,
            description="Nmap — network port scanning and service detection",
            capabilities=_NETWORK_ACTIVE_CAPS,
            required_config_keys=frozenset(),
            optional_config_keys=frozenset({
                "nmap_binary", "nmap_timeout_seconds", "nmap_top_ports",
                "nmap_ports", "nmap_service_detection", "nmap_os_detection",
                "nmap_scan_type", "nmap_timing", "nmap_version_intensity",
                "nmap_rate_limit", "nmap_min_parallelism", "nmap_host_timeout",
                "nmap_scripts", "record_to_db", "confidence",
            }),
            default_config={
                "nmap_timeout_seconds": 600,
                "nmap_top_ports": 1000,
                "nmap_service_detection": True,
                "nmap_os_detection": False,
                "nmap_scan_type": "syn",
                "nmap_timing": 4,
                "nmap_version_intensity": 0,
                "nmap_rate_limit": 0,
                "nmap_min_parallelism": 0,
                "nmap_host_timeout": 0,
                "record_to_db": True,
                "confidence": 0.9,
            },
            external_dependencies=["nmap (https://nmap.org/)"],
        ),
        engine_cls=NmapEngine,
        tags=frozenset({"recon", "ports", "network", "nmap"}),
        priority=86,
    )

    FFUF = BuiltinEngine(
        descriptor=EngineDescriptor(
            engine_id="ffuf",
            name="ffuf",
            version="2.1.0",
            engine_type=EngineType.RECON,
            description="ffuf — content and path discovery",
            capabilities=_ACTIVE_RECON_CAPS,
            required_config_keys=frozenset(),
            optional_config_keys=frozenset({
                "ffuf_binary", "ffuf_timeout_seconds", "ffuf_threads",
                "ffuf_rate_limit", "ffuf_wordlist", "record_to_db",
                "confidence",
            }),
            default_config={
                "ffuf_timeout_seconds": 300,
                "ffuf_threads": 40,
                "ffuf_rate_limit": 100,
                "ffuf_wordlist": None,
                "record_to_db": True,
                "confidence": 0.75,
            },
            external_dependencies=["ffuf (https://github.com/ffuf/ffuf)"],
        ),
        engine_cls=FfufEngine,
        tags=frozenset({"web", "fuzz", "ffuf"}),
        priority=92,
    )

    NUCLEI = BuiltinEngine(
        descriptor=EngineDescriptor(
            engine_id="nuclei",
            name="Nuclei",
            version="3.3.0",
            engine_type=EngineType.VULN_TEMPLATE,
            description="Nuclei — template-based vulnerability scanner",
            capabilities=_ACTIVE_RECON_CAPS,
            required_config_keys=frozenset(),
            optional_config_keys=frozenset({
                "nuclei_binary", "nuclei_timeout_seconds",
                "nuclei_severity", "nuclei_templates",
                "nuclei_rate_limit", "nuclei_concurrency",
                "record_to_db", "confidence",
            }),
            default_config={
                "nuclei_timeout_seconds": 900,
                "nuclei_severity": ["critical", "high", "medium"],
                "nuclei_templates": None,
                "nuclei_rate_limit": 150,
                "nuclei_concurrency": 25,
                "record_to_db": True,
                "confidence": 0.8,
            },
            external_dependencies=[
                "nuclei (https://github.com/projectdiscovery/nuclei)"
            ],
        ),
        engine_cls=NucleiEngine,
        tags=frozenset({"vuln", "template", "nuclei"}),
        priority=94,
    )

    # Ordered by priority (ascending) for stable listings.
    ALL: tuple[BuiltinEngine, ...] = (
        ZAP, SUBFINDER, AMASS, ASSETFINDER, DNSX, MASSDNS, HTTPX, GAU,
        WAYBACKURLS, PERMUTATION, CLOUD, TLS, ASN, PORTS, NAABU, NMAP,
        KATANA, FFUF, NUCLEI, TECHNOLOGY_INTEL,
        MASSCAN, RUSTSCAN, ZMAP, SSLYZE, GOBUSTER, ASNMAP, CLOUDFOX,
    )

    @classmethod
    def by_id(cls, engine_id: str) -> BuiltinEngine | None:
        for eng in cls.ALL:
            if eng.descriptor.engine_id == engine_id:
                return eng
        return None

    @classmethod
    def ids(cls) -> tuple[str, ...]:
        return tuple(eng.descriptor.engine_id for eng in cls.ALL)


# Specialized adapters for high-value engines that previously used the
# generic fallback.
_SPECIALIZED_ADAPTERS: dict[str, type] = {
    "shuffledns": ShufflednsEngine,
    "feroxbuster": FeroxbusterEngine,
    "gowitness": GowitnessEngine,
    "arjun": ArjunEngine,
    "vhostscan": VhostscanEngine,
    "whatweb": WhatwebEngine,
    "theharvester": TheharvesterEngine,
}

# Register a generic adapter for every remaining catalog engine that declares
# ``adapter=True`` so all catalog entries have an adapter.
_EXPLICIT_IDS = {eng.descriptor.engine_id for eng in BuiltinEngines.ALL}
_SPECIALIZED_BUILTINS = tuple(
    BuiltinEngine(
        descriptor=EngineDescriptor(
            engine_id=entry.engine_id,
            name=entry.name,
            version="1.0.0",
            engine_type=EngineType.RECON,
            description=entry.description,
            capabilities=frozenset(),
            required_config_keys=frozenset(),
            optional_config_keys=frozenset(),
            default_config={"record_to_db": True, "confidence": 0.75},
            external_dependencies=[],
        ),
        engine_cls=_SPECIALIZED_ADAPTERS[entry.engine_id],
        tags=frozenset({entry.kind}) if entry.kind else frozenset(),
        priority=900,
    )
    for entry in ENGINE_CATALOG
    if entry.adapter and entry.engine_id in _SPECIALIZED_ADAPTERS
    and entry.engine_id not in _EXPLICIT_IDS
)
_GENERIC_BUILTINS = tuple(
    BuiltinEngine(
        descriptor=EngineDescriptor(
            engine_id=entry.engine_id,
            name=entry.name,
            version="1.0.0",
            engine_type=EngineType.RECON,
            description=entry.description,
            capabilities=frozenset(),
            required_config_keys=frozenset(),
            optional_config_keys=frozenset(),
            default_config={"record_to_db": True, "confidence": 0.75},
            external_dependencies=[],
        ),
        engine_cls=type(
            f"GenericEngine_{entry.engine_id.replace('-', '_')}",
            (GenericEngine,),
            {
                "key": entry.engine_id,
                "binary_names": tuple(entry.binary_names) or (entry.engine_id,),
                "version_args": tuple(entry.version_args) or ("-h",),
            },
        ),
        tags=frozenset({entry.kind}) if entry.kind else frozenset(),
        priority=1000,
    )
    for entry in ENGINE_CATALOG
    if entry.adapter and entry.engine_id not in _EXPLICIT_IDS
    and entry.engine_id not in _SPECIALIZED_ADAPTERS
)
BuiltinEngines.ALL = BuiltinEngines.ALL + _SPECIALIZED_BUILTINS + _GENERIC_BUILTINS
