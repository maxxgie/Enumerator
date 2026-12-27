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
    control_type: str  # checkbox, dropdown, slider, number, text, password, multiselect, file, textarea
    default_value: Any
    validation_rules: dict[str, Any] = field(default_factory=dict)
    cli_translation: str | None = None  # internal only
    category: str = "General"
    group: str = "engine"  # engine or platform
    unit: str | None = None


# All passive subdomain discovery settings
PASSIVE_SUBDOMAIN_SETTINGS: list[CapabilitySetting] = [
    # --- Target / Input ---
    CapabilitySetting(
        id="target_domain",
        display_name="Target Domain",
        description="The domain to enumerate subdomains for.",
        control_type="text",
        default_value="",
        category="Target",
        group="platform",
    ),
    CapabilitySetting(
        id="target_list_file",
        display_name="Target List File",
        description="Path to a file containing multiple target domains (one per line).",
        control_type="file",
        default_value="",
        category="Target",
        group="platform",
    ),
    # --- Discovery Options (Engine) ---
    CapabilitySetting(
        id="discovery_engine",
        display_name="Discovery Engine",
        description="Passive discovery engine: Subfinder (default) or Amass passive mode.",
        control_type="dropdown",
        default_value="subfinder",
        validation_rules={"options": ["subfinder", "amass"]},
        category="Discovery",
        group="engine",
    ),
    CapabilitySetting(
        id="use_all_sources",
        display_name="Use All Available Sources",
        description="Query every available passive source for subdomains.",
        control_type="checkbox",
        default_value=True,
        cli_translation="subfinder_all",
        category="Discovery",
        group="engine",
    ),
    CapabilitySetting(
        id="recursive_discovery",
        display_name="Recursive Discovery",
        description="Continue searching for subdomains beneath newly discovered subdomains.",
        control_type="checkbox",
        default_value=False,
        cli_translation="subfinder_recursive",
        category="Discovery",
        group="engine",
    ),
    CapabilitySetting(
        id="passive_only",
        display_name="Passive Only",
        description="Do not perform active DNS resolution; rely solely on passive sources.",
        control_type="checkbox",
        default_value=True,
        cli_translation="subfinder_no_passive",
        category="Discovery",
        group="engine",
    ),
    CapabilitySetting(
        id="collect_sources",
        display_name="Collect Source Metadata",
        description="Include the source that discovered each subdomain in results.",
        control_type="checkbox",
        default_value=False,
        cli_translation="subfinder_collect_sources",
        category="Discovery",
        group="engine",
    ),
    CapabilitySetting(
        id="show_ip_addresses",
        display_name="Show IP Addresses",
        description="Resolve and display IP addresses for discovered subdomains.",
        control_type="checkbox",
        default_value=False,
        cli_translation="subfinder_ip",
        category="Discovery",
        group="engine",
    ),
    CapabilitySetting(
        id="show_cdn",
        display_name="Show CDN Provider",
        description="Display the CDN provider for each discovered subdomain.",
        control_type="checkbox",
        default_value=False,
        cli_translation="subfinder_cdn",
        category="Discovery",
        group="engine",
    ),
    CapabilitySetting(
        id="active_only",
        display_name="Active Subdomains Only",
        description="Display only subdomains that resolve to active hosts.",
        control_type="checkbox",
        default_value=False,
        cli_translation="subfinder_active",
        category="Discovery",
        group="engine",
    ),
    CapabilitySetting(
        id="exclude_ips",
        display_name="Exclude IP Addresses",
        description="Exclude subdomains that resolve to specific IP addresses.",
        control_type="checkbox",
        default_value=False,
        cli_translation="subfinder_exclude_ips",
        category="Discovery",
        group="engine",
    ),
    # --- Source Selection ---
    CapabilitySetting(
        id="sources",
        display_name="Passive Sources",
        description="Select which passive sources to query. Leave empty to use defaults.",
        control_type="multiselect",
        default_value=[],
        validation_rules={"options": []},
        cli_translation="subfinder_sources",
        category="Source Selection",
        group="engine",
    ),
    CapabilitySetting(
        id="exclude_sources",
        display_name="Excluded Sources",
        description="Sources to exclude from enumeration.",
        control_type="multiselect",
        default_value=[],
        cli_translation="subfinder_exclude_sources",
        category="Source Selection",
        group="engine",
    ),
    # --- Performance ---
    CapabilitySetting(
        id="concurrent_requests",
        display_name="Concurrent Requests",
        description="Number of concurrent DNS resolution requests.",
        control_type="slider",
        default_value=10,
        validation_rules={"min": 1, "max": 100},
        cli_translation="subfinder_threads",
        category="Performance",
        group="engine",
        unit="threads",
    ),
    CapabilitySetting(
        id="rate_limit",
        display_name="Rate Limit",
        description="Maximum requests per second to avoid overwhelming sources.",
        control_type="number",
        default_value=0,
        validation_rules={"min": 0, "max": 10000},
        cli_translation="subfinder_rate_limit",
        category="Performance",
        group="engine",
        unit="req/s",
    ),
    CapabilitySetting(
        id="network_timeout",
        display_name="Network Timeout",
        description="Maximum time to wait for a single request in seconds.",
        control_type="number",
        default_value=30,
        validation_rules={"min": 5, "max": 300},
        cli_translation="subfinder_timeout",
        category="Performance",
        group="engine",
        unit="seconds",
    ),
    CapabilitySetting(
        id="max_enumeration_time",
        display_name="Max Enumeration Time",
        description="Maximum time in minutes to wait for the entire enumeration to complete.",
        control_type="number",
        default_value=10,
        validation_rules={"min": 1, "max": 60},
        cli_translation="subfinder_max_time",
        category="Performance",
        group="engine",
        unit="minutes",
    ),
    # --- Resolvers ---
    CapabilitySetting(
        id="custom_resolvers",
        display_name="Custom Resolvers",
        description="Comma-separated list of custom DNS resolvers to use.",
        control_type="textarea",
        default_value="",
        cli_translation="subfinder_resolvers",
        category="Resolvers",
        group="engine",
    ),
    CapabilitySetting(
        id="resolver_list_file",
        display_name="Resolver List File",
        description="Path to a file containing custom DNS resolvers (one per line).",
        control_type="file",
        default_value="",
        cli_translation="subfinder_resolver_list",
        category="Resolvers",
        group="engine",
    ),
    # --- Provider / API Keys ---
    CapabilitySetting(
        id="provider_config_file",
        display_name="Provider Config File",
        description="Path to a YAML file containing API keys for passive sources.",
        control_type="file",
        default_value="",
        cli_translation="subfinder_provider_config",
        category="Providers",
        group="engine",
    ),
    # --- Output / Format ---
    CapabilitySetting(
        id="json_output",
        display_name="JSON Output",
        description="Parse results as structured JSON.",
        control_type="checkbox",
        default_value=True,
        cli_translation="subfinder_json",
        category="Output",
        group="engine",
    ),
    CapabilitySetting(
        id="silent_mode",
        display_name="Silent Mode",
        description="Suppress non-essential output in the console.",
        control_type="checkbox",
        default_value=True,
        cli_translation="subfinder_silent",
        category="Output",
        group="engine",
    ),
    CapabilitySetting(
        id="no_color",
        display_name="No Color",
        description="Disable colored output in the console.",
        control_type="checkbox",
        default_value=False,
        cli_translation="subfinder_no_color",
        category="Output",
        group="engine",
    ),
    CapabilitySetting(
        id="verbose",
        display_name="Verbose Output",
        description="Show detailed progress and debug information.",
        control_type="checkbox",
        default_value=False,
        cli_translation="subfinder_verbose",
        category="Output",
        group="engine",
    ),
    CapabilitySetting(
        id="output_file",
        display_name="Output File",
        description="Path to save raw output results.",
        control_type="text",
        default_value="",
        cli_translation="subfinder_output",
        category="Output",
        group="engine",
    ),
    # --- Proxy ---
    CapabilitySetting(
        id="http_proxy",
        display_name="HTTP Proxy",
        description="HTTP proxy URL for requests (e.g., http://127.0.0.1:8080).",
        control_type="text",
        default_value="",
        cli_translation="subfinder_proxy",
        category="Proxy",
        group="engine",
    ),
    # --- Enumerator Platform Settings ---
    CapabilitySetting(
        id="record_to_db",
        display_name="Record to Database",
        description="Persist discovered subdomains to the Enumerator database.",
        control_type="checkbox",
        default_value=True,
        cli_translation="record_to_db",
        category="Platform",
        group="platform",
    ),
    CapabilitySetting(
        id="confidence",
        display_name="Confidence Threshold",
        description="Minimum confidence level for discovered subdomains to be recorded.",
        control_type="slider",
        default_value=0.75,
        validation_rules={"min": 0.0, "max": 1.0, "step": 0.05},
        cli_translation="confidence",
        category="Platform",
        group="platform",
    ),
    CapabilitySetting(
        id="stream_findings",
        display_name="Stream Findings Live",
        description="Display discovered subdomains in the findings grid as they are found.",
        control_type="checkbox",
        default_value=True,
        category="Platform",
        group="platform",
    ),
    CapabilitySetting(
        id="deduplicate",
        display_name="Deduplicate Results",
        description="Remove duplicate subdomains from results.",
        control_type="checkbox",
        default_value=True,
        category="Platform",
        group="platform",
    ),
    CapabilitySetting(
        id="update_attack_surface",
        display_name="Update Attack Surface",
        description="Automatically update the attack surface graph with new discoveries.",
        control_type="checkbox",
        default_value=True,
        category="Platform",
        group="platform",
    ),
    CapabilitySetting(
        id="save_raw_output",
        display_name="Save Raw Output",
        description="Save the raw engine output for later review.",
        control_type="checkbox",
        default_value=True,
        category="Platform",
        group="platform",
    ),
    CapabilitySetting(
        id="save_engine_logs",
        display_name="Save Engine Logs",
        description="Persist engine execution logs to the database.",
        control_type="checkbox",
        default_value=True,
        category="Platform",
        group="platform",
    ),
    CapabilitySetting(
        id="auto_export",
        display_name="Auto-Export After Completion",
        description="Automatically export results to the configured format when scan completes.",
        control_type="checkbox",
        default_value=False,
        category="Platform",
        group="platform",
    ),
    CapabilitySetting(
        id="export_format",
        display_name="Export Format",
        description="Format for exported results.",
        control_type="dropdown",
        default_value="json",
        validation_rules={"options": ["json", "csv", "txt", "xml"]},
        category="Platform",
        group="platform",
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
            "group": s.group,
            "unit": s.unit,
        })
    return result


# Valid source IDs reported by `subfinder -list-sources` (v2.17.0).
VALID_SUBFINDER_SOURCES: frozenset[str] = frozenset({
    "alienvault", "anubis", "bevigil", "bufferover", "builtwith", "c99",
    "censys", "certspotter", "chaos", "chinaz", "commoncrawl", "crtname",
    "crtsh", "digitalyama", "digitorus", "dnsdb", "dnsdumpster", "dnsrepo",
    "domainsproject", "driftnet", "fofa", "fullhunt", "github",
    "hackertarget", "hudsonrock", "intelx", "leakix", "merklemap",
    "netlas", "onyphe", "profundis", "pugrecon", "quake", "rapiddns",
    "reconeer", "redhuntlabs", "robtex", "rsecloud", "scanmalware",
    "securitytrails", "shodan", "shodanct", "sitedossier",
    "subdomaincenter", "submd", "thc", "threatbook", "threatcrowd",
    "urlscan", "virustotal", "waybackarchive", "whoisxmlapi", "windvane",
    "zoomeyeapi",
})

# Legacy provider IDs that map to a current Subfinder source name.
SOURCE_ID_ALIASES: dict[str, str] = {
    "zoomeye": "zoomeyeapi",
}


def _sanitize_source_ids(value: Any) -> Any:
    """Normalize provider IDs to valid Subfinder source names.

    Accepts a list/tuple of IDs or a comma-separated string. Legacy IDs are
    mapped to their current names; unknown IDs are dropped so an invalid
    selection cannot make Subfinder fail with "No sources selected".
    """
    if isinstance(value, str):
        items = [x.strip() for x in value.split(",") if x.strip()]
    elif isinstance(value, (list, tuple)):
        items = [str(x).strip() for x in value if str(x).strip()]
    else:
        return value
    cleaned: list[str] = []
    for item in items:
        mapped = SOURCE_ID_ALIASES.get(item, item)
        if mapped in VALID_SUBFINDER_SOURCES and mapped not in cleaned:
            cleaned.append(mapped)
    return cleaned


def translate_to_engine_config(settings: dict[str, Any]) -> dict[str, Any]:
    """Translate UI capability settings into engine configuration values."""
    config: dict[str, Any] = {}
    id_to_setting = {s.id: s for s in PASSIVE_SUBDOMAIN_SETTINGS}
    for key, value in settings.items():
        if key in id_to_setting:
            setting = id_to_setting[key]
            if setting.cli_translation:
                if setting.id in ("sources", "exclude_sources"):
                    value = _sanitize_source_ids(value)
                config[setting.cli_translation] = value
    return config


def get_provider_list() -> list[dict[str, Any]]:
    """Return list of passive discovery providers/sources.

    Provider IDs must match `subfinder -list-sources` names so the selected
    IDs are passed to Subfinder via `-sources`. API-key requirement flags
    follow Subfinder's `*` markers.
    """
    sources = [
        {"id": "alienvault", "name": "AlienVault OTX", "description": "Open Threat Exchange", "requires_api": True},
        {"id": "anubis", "name": "Anubis", "description": "Anubis subdomain database", "requires_api": False},
        {"id": "bufferover", "name": "BufferOver", "description": "BufferOver DNS data", "requires_api": True},
        {"id": "c99", "name": "C99", "description": "C99 subdomain finder", "requires_api": True},
        {"id": "certspotter", "name": "CertSpotter", "description": "Certificate transparency", "requires_api": True},
        {"id": "chaos", "name": "Chaos", "description": "ProjectDiscovery Chaos", "requires_api": True},
        {"id": "commoncrawl", "name": "CommonCrawl", "description": "Common Crawl dataset", "requires_api": False},
        {"id": "crtsh", "name": "CRT.sh", "description": "Certificate Transparency logs", "requires_api": False},
        {"id": "dnsdumpster", "name": "DNSDumpster", "description": "DNS Dumpster", "requires_api": True},
        {"id": "fullhunt", "name": "FullHunt", "description": "FullHunt reconnaissance", "requires_api": True},
        {"id": "github", "name": "GitHub", "description": "GitHub code search", "requires_api": True},
        {"id": "hackertarget", "name": "HackerTarget", "description": "HackerTarget API", "requires_api": False},
        {"id": "intelx", "name": "IntelX", "description": "Intelligence X", "requires_api": True},
        {"id": "rapiddns", "name": "RapidDNS", "description": "RapidDNS database", "requires_api": False},
        {"id": "securitytrails", "name": "SecurityTrails", "description": "SecurityTrails API", "requires_api": True},
        {"id": "shodan", "name": "Shodan", "description": "Shodan search", "requires_api": True},
        {"id": "threatbook", "name": "ThreatBook", "description": "ThreatBook intelligence", "requires_api": True},
        {"id": "virustotal", "name": "VirusTotal", "description": "VirusTotal API", "requires_api": True},
        {"id": "waybackarchive", "name": "Wayback Archive", "description": "Internet Archive Wayback Machine", "requires_api": False},
        {"id": "zoomeyeapi", "name": "ZoomEye", "description": "ZoomEye search", "requires_api": True},
    ]
    return sources
