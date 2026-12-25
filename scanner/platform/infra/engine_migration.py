"""Engine Migration and Built-in Engine Replacement Layer.

This module migrates Enumerator from weak internal engines to the external
engine ecosystem. It provides:

- Common data models for normalized results
- Engine adapter implementations for common security tools
- Engine replacement mapping (old -> new)
- Binary installation detection
- Legacy engine deprecation markers
- Settings integration helpers

The framework is engine-agnostic: adapters define what each engine does,
not the platform.
"""

from __future__ import annotations

import logging
import os
import shutil
import threading
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Callable, Dict, List, Optional, Tuple

from .engine_adapter import (
    EngineAdapter,
    EngineMetadata,
    EngineConfig,
    EngineType,
    EngineStatus,
    ExecutionStatus,
    ExecutionResult,
    NormalizedResult,
    BinaryExecutionManager,
    OutputParser,
    PassThroughParser,
    EngineRegistry,
    get_default_registry,
)

logger = logging.getLogger("enumerator.infra.engine_migration")

# ---------------------------------------------------------------------------
# Common data models
# ---------------------------------------------------------------------------

class DataType(str, Enum):
    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    HOST = "host"
    URL = "url"
    ENDPOINT = "endpoint"
    IP = "ip"
    PORT = "port"
    SERVICE = "service"
    TECHNOLOGY = "technology"
    VULNERABILITY = "vulnerability"
    CERTIFICATE = "certificate"
    ASN = "asn"
    CLOUD_ASSET = "cloud_asset"
    RAW = "raw"


@dataclass
class CommonAsset:
    """Normalized asset (domain/subdomain/host)."""

    asset_id: str = field(default_factory=lambda: f"asset-{uuid.uuid4().hex[:12]}")
    value: str = ""
    asset_type: str = DataType.SUBDOMAIN.value
    source_engine: str = ""
    confidence: float = 1.0
    discovered_at: float = field(default_factory=time.monotonic)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "asset_id": self.asset_id,
            "value": self.value,
            "asset_type": self.asset_type,
            "source_engine": self.source_engine,
            "confidence": self.confidence,
            "discovered_at": self.discovered_at,
            "metadata": dict(self.metadata),
        }


@dataclass
class CommonHost:
    """Normalized host (IP + hostname)."""

    host_id: str = field(default_factory=lambda: f"host-{uuid.uuid4().hex[:12]}")
    hostname: str = ""
    ip: str = ""
    source_engine: str = ""
    ports: List[int] = field(default_factory=list)
    services: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "host_id": self.host_id,
            "hostname": self.hostname,
            "ip": self.ip,
            "source_engine": self.source_engine,
            "ports": list(self.ports),
            "services": list(self.services),
            "metadata": dict(self.metadata),
        }


@dataclass
class CommonURL:
    """Normalized URL/endpoint."""

    url_id: str = field(default_factory=lambda: f"url-{uuid.uuid4().hex[:12]}")
    url: str = ""
    status_code: int = 0
    title: str = ""
    content_type: str = ""
    source_engine: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "url_id": self.url_id,
            "url": self.url,
            "status_code": self.status_code,
            "title": self.title,
            "content_type": self.content_type,
            "source_engine": self.source_engine,
            "metadata": dict(self.metadata),
        }


@dataclass
class CommonTechnology:
    """Normalized technology detection result."""

    tech_id: str = field(default_factory=lambda: f"tech-{uuid.uuid4().hex[:12]}")
    name: str = ""
    version: str = ""
    confidence: float = 0.0
    category: str = ""
    source_engine: str = ""
    evidence: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "tech_id": self.tech_id,
            "name": self.name,
            "version": self.version,
            "confidence": self.confidence,
            "category": self.category,
            "source_engine": self.source_engine,
            "evidence": list(self.evidence),
            "metadata": dict(self.metadata),
        }


@dataclass
class CommonVulnerability:
    """Normalized vulnerability finding."""

    vuln_id: str = field(default_factory=lambda: f"vuln-{uuid.uuid4().hex[:12]}")
    name: str = ""
    severity: str = "info"
    template_id: str = ""
    matched_at: str = ""
    source_engine: str = ""
    description: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "vuln_id": self.vuln_id,
            "name": self.name,
            "severity": self.severity,
            "template_id": self.template_id,
            "matched_at": self.matched_at,
            "source_engine": self.source_engine,
            "description": self.description,
            "metadata": dict(self.metadata),
        }


@dataclass
class CommonPort:
    """Normalized port/service result."""

    port_id: str = field(default_factory=lambda: f"port-{uuid.uuid4().hex[:12]}")
    host: str = ""
    port: int = 0
    protocol: str = "tcp"
    service: str = ""
    version: str = ""
    source_engine: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "port_id": self.port_id,
            "host": self.host,
            "port": self.port,
            "protocol": self.protocol,
            "service": self.service,
            "version": self.version,
            "source_engine": self.source_engine,
            "metadata": dict(self.metadata),
        }


@dataclass
class CommonCertificate:
    """Normalized TLS certificate result."""

    cert_id: str = field(default_factory=lambda: f"cert-{uuid.uuid4().hex[:12]}")
    host: str = ""
    subject: str = ""
    issuer: str = ""
    not_before: str = ""
    not_after: str = ""
    sans: List[str] = field(default_factory=list)
    fingerprint: str = ""
    source_engine: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "cert_id": self.cert_id,
            "host": self.host,
            "subject": self.subject,
            "issuer": self.issuer,
            "not_before": self.not_before,
            "not_after": self.not_after,
            "sans": list(self.sans),
            "fingerprint": self.fingerprint,
            "source_engine": self.source_engine,
            "metadata": dict(self.metadata),
        }


# ---------------------------------------------------------------------------
# Engine replacement mapping
# ---------------------------------------------------------------------------

@dataclass
class EngineReplacement:
    """Maps an old engine to new engine(s)."""

    old_engine: str = ""
    old_module: str = ""
    new_engines: List[str] = field(default_factory=list)
    new_capabilities: List[str] = field(default_factory=list)
    data_types_produced: List[str] = field(default_factory=list)
    gui_tabs: List[str] = field(default_factory=list)
    deprecated: bool = True
    migration_notes: str = ""


# Pre-defined replacement mappings
ENGINE_REPLACEMENTS: List[EngineReplacement] = [
    EngineReplacement(
        old_engine="technology_intel",
        old_module="tech_detect",
        new_engines=["httpx", "wappalyzer", "favicon", "headers", "javascript", "tls"],
        new_capabilities=["technology_detection", "http_probing", "tls_intelligence"],
        data_types_produced=["technology", "host", "url"],
        gui_tabs=["Technologies", "Fingerprints"],
        migration_notes="Replace internal tech detection with httpx + external fingerprints",
    ),
    EngineReplacement(
        old_engine="tls",
        old_module="certificate_inspection",
        new_engines=["tlsx", "testssl", "ct_intelligence"],
        new_capabilities=["tls_intelligence"],
        data_types_produced=["certificate"],
        gui_tabs=["TLS", "Certificates"],
        migration_notes="Replace internal TLS inspection with tlsx/testssl",
    ),
    EngineReplacement(
        old_engine="ports",
        old_module="port_scan",
        new_engines=["naabu", "nmap"],
        new_capabilities=["port_scanning", "service_detection"],
        data_types_produced=["port", "service", "host"],
        gui_tabs=["Ports", "Services", "Network Findings"],
        migration_notes="Replace internal port scan with Naabu + Nmap",
    ),
    EngineReplacement(
        old_engine="asn",
        old_module="asn_lookup",
        new_engines=["amass", "asnmap", "whois"],
        new_capabilities=["infrastructure_intelligence"],
        data_types_produced=["asn", "ip"],
        gui_tabs=["Infrastructure", "ASN"],
        migration_notes="Replace internal ASN lookup with Amass/asnmap",
    ),
    EngineReplacement(
        old_engine="cloud",
        old_module="cloud_detect",
        new_engines=["cloud_fingerprints", "dns_analysis", "cert_analysis"],
        new_capabilities=["cloud_detection"],
        data_types_produced=["cloud_asset"],
        gui_tabs=["Cloud", "Assets"],
        migration_notes="Replace internal cloud detection with fingerprint-based detection",
    ),
    EngineReplacement(
        old_engine="permutation",
        old_module="subdomain_enumeration",
        new_engines=["subfinder", "amass", "assetfinder", "alterx", "dnsgen", "massdns", "puredns", "dnsx"],
        new_capabilities=["subdomain_discovery", "dns_resolution"],
        data_types_produced=["subdomain", "domain", "host"],
        gui_tabs=["Domains", "Subdomains", "Assets"],
        migration_notes="Replace internal subdomain enumeration with professional tools",
    ),
]


def get_replacement(old_engine: str) -> Optional[EngineReplacement]:
    """Get replacement mapping for an old engine."""
    for r in ENGINE_REPLACEMENTS:
        if r.old_engine == old_engine:
            return r
    return None


def get_all_replacements() -> List[EngineReplacement]:
    return list(ENGINE_REPLACEMENTS)


# ---------------------------------------------------------------------------
# Legacy engine deprecation
# ---------------------------------------------------------------------------

_DEPRECATED_ENGINES: Dict[str, str] = {}


def deprecate_engine(old_engine: str, replacement: str, reason: str = "") -> None:
    """Mark an engine as deprecated."""
    _DEPRECATED_ENGINES[old_engine] = replacement
    logger.warning("engine deprecated: %s -> %s (%s)", old_engine, replacement, reason)


def is_deprecated(engine_id: str) -> bool:
    return engine_id in _DEPRECATED_ENGINES


def get_deprecation_target(engine_id: str) -> Optional[str]:
    return _DEPRECATED_ENGINES.get(engine_id)


def list_deprecated() -> Dict[str, str]:
    return dict(_DEPRECATED_ENGINES)


# ---------------------------------------------------------------------------
# Binary installation detection
# ---------------------------------------------------------------------------

@dataclass
class BinaryInfo:
    """Information about a binary installation."""

    name: str = ""
    path: Optional[str] = None
    version: Optional[str] = None
    installed: bool = False
    error: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "path": self.path,
            "version": self.version,
            "installed": self.installed,
            "error": self.error,
        }


# Common engine binary names
ENGINE_BINARIES: Dict[str, str] = {
    "subfinder": "subfinder",
    "amass": "amass",
    "assetfinder": "assetfinder",
    "httpx": "httpx",
    "naabu": "naabu",
    "nmap": "nmap",
    "nuclei": "nuclei",
    "katana": "katana",
    "dnsx": "dnsx",
    "tlsx": "tlsx",
    "alterx": "alterx",
    "massdns": "massdns",
    "puredns": "puredns",
    "dnsgen": "dnsgen",
    "testssl": "testssl.sh",
}


def detect_binary(name: str, binary_manager: Optional[BinaryExecutionManager] = None) -> BinaryInfo:
    """Detect if a binary is installed and get its version."""
    mgr = binary_manager or BinaryExecutionManager()
    binary_name = ENGINE_BINARIES.get(name, name)
    path = mgr.find_binary(binary_name)
    if path is None:
        return BinaryInfo(name=name, installed=False, error=f"binary not found: {binary_name}")
    version = mgr.get_version(path)
    return BinaryInfo(name=name, path=path, version=version, installed=True)


def detect_all_binaries(binary_manager: Optional[BinaryExecutionManager] = None) -> Dict[str, BinaryInfo]:
    """Detect all known engine binaries."""
    mgr = binary_manager or BinaryExecutionManager()
    results = {}
    for name in ENGINE_BINARIES:
        results[name] = detect_binary(name, mgr)
    return results


# ---------------------------------------------------------------------------
# Engine settings integration
# ---------------------------------------------------------------------------

@dataclass
class EngineSettings:
    """Settings for a single engine (for GUI integration)."""

    engine_id: str = ""
    enabled: bool = True
    binary_path: str = ""
    version: str = ""
    installed: bool = False
    timeout: float = 300.0
    concurrency: int = 1
    rate_limit: int = 0
    extra_args: List[str] = field(default_factory=list)
    env_vars: Dict[str, str] = field(default_factory=dict)
    custom: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "engine_id": self.engine_id,
            "enabled": self.enabled,
            "binary_path": self.binary_path,
            "version": self.version,
            "installed": self.installed,
            "timeout": self.timeout,
            "concurrency": self.concurrency,
            "rate_limit": self.rate_limit,
            "extra_args": list(self.extra_args),
            "env_vars": dict(self.env_vars),
            "custom": dict(self.custom),
        }

    @classmethod
    def from_binary_info(cls, engine_id: str, info: BinaryInfo, config: Optional[EngineConfig] = None) -> "EngineSettings":
        cfg = config or EngineConfig(engine_id=engine_id)
        return cls(
            engine_id=engine_id,
            enabled=cfg.enabled,
            binary_path=info.path or cfg.binary_path,
            version=info.version or "",
            installed=info.installed,
            timeout=cfg.timeout,
            concurrency=cfg.concurrency,
            rate_limit=cfg.rate_limit,
            extra_args=list(cfg.extra_args),
            env_vars=dict(cfg.env_vars),
            custom=dict(cfg.custom),
        )


# ---------------------------------------------------------------------------
# Migration manager
# ---------------------------------------------------------------------------

class MigrationManager:
    """Manages the migration from old engines to new engine ecosystem."""

    def __init__(
        self,
        registry: Optional[EngineRegistry] = None,
        binary_manager: Optional[BinaryExecutionManager] = None,
    ):
        self.registry = registry or get_default_registry()
        self.binary_manager = binary_manager or BinaryExecutionManager()
        self._migrated: Dict[str, bool] = {}
        self._lock = threading.Lock()

    def register_engine(
        self,
        adapter: EngineAdapter,
        deprecate_old: Optional[str] = None,
    ) -> None:
        """Register a new engine adapter, optionally deprecating an old one."""
        self.registry.register(adapter)
        if deprecate_old:
            deprecate_engine(deprecate_old, adapter.engine_id, "migrated to new engine")
        with self._lock:
            self._migrated[adapter.engine_id] = True

    def migrate_all(self) -> Dict[str, Any]:
        """Run full migration: detect binaries, register adapters, deprecate old engines."""
        results = {
            "binaries_detected": {},
            "engines_registered": [],
            "engines_deprecated": [],
            "errors": [],
        }

        # Detect all binaries
        binary_info = detect_all_binaries(self.binary_manager)
        results["binaries_detected"] = {
            name: info.to_dict() for name, info in binary_info.items()
        }

        # Deprecate old engines
        for replacement in ENGINE_REPLACEMENTS:
            deprecate_engine(
                replacement.old_engine,
                ",".join(replacement.new_engines),
                replacement.migration_notes,
            )
            results["engines_deprecated"].append(replacement.old_engine)

        return results

    def get_migration_status(self) -> Dict[str, Any]:
        """Get migration status summary."""
        binary_info = detect_all_binaries(self.binary_manager)
        installed = sum(1 for info in binary_info.values() if info.installed)
        total = len(binary_info)
        return {
            "total_binaries": total,
            "installed": installed,
            "not_installed": total - installed,
            "registered_engines": len(self.registry.list_engines()),
            "deprecated_engines": len(list_deprecated()),
            "binaries": {name: info.to_dict() for name, info in binary_info.items()},
        }

    def get_engine_settings(self, engine_id: str) -> Optional[EngineSettings]:
        """Get settings for a registered engine."""
        adapter = self.registry.get(engine_id)
        if adapter is None:
            return None
        info = detect_binary(engine_id, self.binary_manager)
        return EngineSettings.from_binary_info(engine_id, info, adapter.config)

    def get_all_engine_settings(self) -> List[EngineSettings]:
        """Get settings for all registered engines."""
        settings = []
        for eid in self.registry.list_engines():
            s = self.get_engine_settings(eid)
            if s is not None:
                settings.append(s)
        return settings


# ---------------------------------------------------------------------------
# GUI data routing (no new screens)
# ---------------------------------------------------------------------------

class GuiDataRouter:
    """Routes normalized engine results to existing GUI tabs.

    Does NOT create new screens. Maps results to existing tabs.
    """

    # Mapping: data_type -> existing GUI tab
    TAB_MAPPING: Dict[str, str] = {
        "subdomain": "Recon/Domains",
        "domain": "Recon/Domains",
        "host": "Recon/Hosts",
        "url": "Recon/Endpoints",
        "endpoint": "Recon/Endpoints",
        "port": "Network/Ports",
        "service": "Network/Services",
        "technology": "Technologies/Fingerprints",
        "vulnerability": "Findings/Vulnerabilities",
        "certificate": "TLS/Certificates",
        "asn": "Infrastructure/ASN",
        "cloud_asset": "Cloud/Assets",
        "ip": "Infrastructure/IPs",
    }

    @classmethod
    def get_tab(cls, data_type: str) -> str:
        """Get the existing GUI tab for a data type."""
        return cls.TAB_MAPPING.get(data_type, "Unknown")

    @classmethod
    def route_result(cls, result: NormalizedResult) -> str:
        """Route a normalized result to its GUI tab."""
        return cls.get_tab(result.data_type)

    @classmethod
    def route_results(cls, results: List[NormalizedResult]) -> Dict[str, List[NormalizedResult]]:
        """Group results by their target GUI tab."""
        grouped: Dict[str, List[NormalizedResult]] = {}
        for r in results:
            tab = cls.route_result(r)
            grouped.setdefault(tab, []).append(r)
        return grouped


# ---------------------------------------------------------------------------
# Convenience factory
# ---------------------------------------------------------------------------

def create_migration_manager(
    registry: Optional[EngineRegistry] = None,
    binary_manager: Optional[BinaryExecutionManager] = None,
) -> MigrationManager:
    return MigrationManager(registry=registry, binary_manager=binary_manager)


__all__ = [
    "DataType",
    "CommonAsset",
    "CommonHost",
    "CommonURL",
    "CommonTechnology",
    "CommonVulnerability",
    "CommonPort",
    "CommonCertificate",
    "EngineReplacement",
    "ENGINE_REPLACEMENTS",
    "get_replacement",
    "get_all_replacements",
    "deprecate_engine",
    "is_deprecated",
    "get_deprecation_target",
    "list_deprecated",
    "BinaryInfo",
    "ENGINE_BINARIES",
    "detect_binary",
    "detect_all_binaries",
    "EngineSettings",
    "MigrationManager",
    "GuiDataRouter",
    "create_migration_manager",
]
