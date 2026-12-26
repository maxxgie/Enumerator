"""Capability mapping layer for Passive Subdomain Discovery.

Translates user-facing capability settings into engine configuration.
The UI never sees CLI flags or engine names.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class CapabilitySetting:
    """A single capability setting exposed to the UI."""

    id: str
    display_name: str
    description: str
    control_type: str  # checkbox, dropdown, slider, number, text, password, multiselect, file
    default_value: Any
    validation_rules: dict[str, Any] = field(default_factory=dict)
    cli_translation: str | None = None  # internal only
    category: str = "General"


# All passive subdomain discovery settings
PASSIVE_SUBDOMAIN_SETTINGS: list[CapabilitySetting] = [
    CapabilitySetting(
        id="concurrent_requests",
        display_name="Concurrent Requests",
        description="Number of concurrent DNS resolution requests.",
        control_type="slider",
        default_value=10,
        validation_rules={"min": 1, "max": 100},
        cli_translation="subfinder_threads",
        category="Performance",
    ),
    CapabilitySetting(
        id="network_timeout",
        display_name="Network Timeout",
        description="Maximum time to wait for a single request in seconds.",
        control_type="number",
        default_value=300,
        validation_rules={"min": 30, "max": 3600},
        cli_translation="subfinder_timeout_seconds",
        category="Performance",
    ),
    CapabilitySetting(
        id="use_all_sources",
        display_name="Use All Available Sources",
        description="Query every available passive source.",
        control_type="checkbox",
        default_value=True,
        cli_translation="subfinder_all",
        category="Source Selection",
    ),
    CapabilitySetting(
        id="recursive_discovery",
        display_name="Recursive Discovery",
        description="Enable recursive subdomain enumeration from discovered hosts.",
        control_type="checkbox",
        default_value=False,
        cli_translation="subfinder_recursive",
        category="Discovery",
    ),
    CapabilitySetting(
        id="sources",
        display_name="Passive Sources",
        description="Select which passive sources to query.",
        control_type="multiselect",
        default_value=[],
        validation_rules={"options": []},
        cli_translation="subfinder_sources",
        category="Source Selection",
    ),
    CapabilitySetting(
        id="exclude_sources",
        display_name="Excluded Sources",
        description="Sources to exclude from enumeration.",
        control_type="multiselect",
        default_value=[],
        cli_translation="subfinder_exclude_sources",
        category="Source Selection",
    ),
    CapabilitySetting(
        id="record_to_db",
        display_name="Record to Database",
        description="Persist discovered subdomains to the database.",
        control_type="checkbox",
        default_value=True,
        cli_translation="record_to_db",
        category="Output",
    ),
    CapabilitySetting(
        id="confidence",
        display_name="Confidence Threshold",
        description="Minimum confidence level for discovered subdomains.",
        control_type="slider",
        default_value=0.75,
        validation_rules={"min": 0.0, "max": 1.0, "step": 0.05},
        cli_translation="confidence",
        category="Output",
    ),
    CapabilitySetting(
        id="silent_mode",
        display_name="Silent Mode",
        description="Suppress non-essential output.",
        control_type="checkbox",
        default_value=True,
        cli_translation="subfinder_silent",
        category="Output",
    ),
    CapabilitySetting(
        id="json_output",
        display_name="JSON Output",
        description="Parse results as structured JSON.",
        control_type="checkbox",
        default_value=True,
        cli_translation="subfinder_json",
        category="Output",
    ),
]


def get_capability_settings() -> list[dict[str, Any]]:
    """Return capability settings as serializable dicts (no CLI translation)."""
    result = []
    for s in PASSIVE_SUBDOMAIN_SETTINGS:
        result.append({
            "id": s.id,
            "display_name": s.display_name,
            "description": s.description,
            "control_type": s.control_type,
            "default_value": s.default_value,
            "validation_rules": s.validation_rules,
            "category": s.category,
        })
    return result


def translate_to_engine_config(settings: dict[str, Any]) -> dict[str, Any]:
    """Translate UI capability settings into engine configuration values."""
    config: dict[str, Any] = {}
    id_to_setting = {s.id: s for s in PASSIVE_SUBDOMAIN_SETTINGS}
    for key, value in settings.items():
        if key in id_to_setting:
            setting = id_to_setting[key]
            if setting.cli_translation:
                config[setting.cli_translation] = value
    return config


def get_provider_list() -> list[dict[str, Any]]:
    """Return list of passive discovery providers/sources."""
    # Common subfinder sources
    sources = [
        {"id": "alienvault", "name": "AlienVault OTX", "description": "Open Threat Exchange", "requires_api": False},
        {"id": "anubis", "name": "Anubis", "description": "Anubis subdomain database", "requires_api": False},
        {"id": "binaryedge", "name": "BinaryEdge", "description": "BinaryEdge search engine", "requires_api": True},
        {"id": "bufferover", "name": "BufferOver", "description": "BufferOver DNS data", "requires_api": False},
        {"id": "c99", "name": "C99", "description": "C99 subdomain finder", "requires_api": True},
        {"id": "certspotter", "name": "CertSpotter", "description": "Certificate transparency", "requires_api": False},
        {"id": "chaos", "name": "Chaos", "description": "ProjectDiscovery Chaos", "requires_api": True},
        {"id": "commoncrawl", "name": "CommonCrawl", "description": "Common Crawl dataset", "requires_api": False},
        {"id": "crtsh", "name": "CRT.sh", "description": "Certificate Transparency logs", "requires_api": False},
        {"id": "dnsdumpster", "name": "DNSDumpster", "description": "DNS Dumpster", "requires_api": False},
        {"id": "fullhunt", "name": "FullHunt", "description": "FullHunt reconnaissance", "requires_api": True},
        {"id": "github", "name": "GitHub", "description": "GitHub code search", "requires_api": True},
        {"id": "hackertarget", "name": "HackerTarget", "description": "HackerTarget API", "requires_api": False},
        {"id": "intelx", "name": "IntelX", "description": "Intelligence X", "requires_api": True},
        {"id": "passivetotal", "name": "PassiveTotal", "description": "RiskIQ PassiveTotal", "requires_api": True},
        {"id": "rapiddns", "name": "RapidDNS", "description": "RapidDNS database", "requires_api": False},
        {"id": "securitytrails", "name": "SecurityTrails", "description": "SecurityTrails API", "requires_api": True},
        {"id": "shodan", "name": "Shodan", "description": "Shodan search", "requires_api": True},
        {"id": "threatbook", "name": "ThreatBook", "description": "ThreatBook intelligence", "requires_api": True},
        {"id": "virustotal", "name": "VirusTotal", "description": "VirusTotal API", "requires_api": True},
        {"id": "waybackarchive", "name": "Wayback Archive", "description": "Internet Archive Wayback Machine", "requires_api": False},
        {"id": "zoomeye", "name": "ZoomEye", "description": "ZoomEye search", "requires_api": True},
    ]
    return sources
