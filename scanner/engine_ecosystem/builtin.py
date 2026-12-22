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
    AsnEngine,
    CloudEngine,
    DnsxEngine,
    HttpxEngine,
    KatanaEngine,
    PermutationEngine,
    PortsEngine,
    SubfinderEngine,
    TlsEngine,
    ZapEngine,
)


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
                "confidence",
            }),
            default_config={
                "asn_resolvers": None,
                "recon_asn_limit_dns": 100,
                "record_to_db": True,
                "confidence": 0.7,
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

    # Ordered by priority (ascending) for stable listings.
    ALL: tuple[BuiltinEngine, ...] = (
        ZAP, SUBFINDER, DNSX, HTTPX, PERMUTATION, CLOUD, TLS, ASN, PORTS, KATANA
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
