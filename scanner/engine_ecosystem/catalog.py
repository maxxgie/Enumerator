"""Unified engine catalog and capability registry.

Single source of truth for every external security engine the platform
knows about: identity, vendor, category, capabilities, install source,
binary names, version flags, and engine-specific configuration defaults.

The catalog is consumed by:

* :class:`scanner.engine_ecosystem.installer.EngineInstaller` — discovery,
  install/update dispatch, and metadata;
* the GUI Engine Management screen and its ``/gui/engines`` endpoints;
* :func:`engine_values` — merges top-level run config with per-engine
  settings stored under ``engines.<engine_id>`` in config.yaml.

``adapter`` records whether a concrete Enumerator engine adapter is present
for the engine. All mandatory engines now have execution adapters and are
scheduled as nodes in the recon pipeline.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class EngineCatalogEntry:
    """Static catalog record for one engine."""

    engine_id: str
    name: str
    vendor: str
    kind: str  # recon | crawl | network | vuln | web | intel | builtin
    description: str
    capabilities: tuple[str, ...] = ()
    adapter: bool = False
    install_method: str = "manual"  # projectdiscovery | github_release | bundled | builtin | manual
    repo: str | None = None
    binary_names: tuple[str, ...] = ()
    version_args: tuple[str, ...] = ("-version",)
    default_config: dict[str, Any] = field(default_factory=dict)
    optional_config_keys: tuple[str, ...] = ()
    install_hint: str = ""
    docs_url: str = ""
    # Optional pip install spec (package name or VCS URL) for install_method="pip".
    pip_spec: str = ""
    mandatory: bool = True
    # If the latest release has no asset for this platform, fall back to this
    # pinned tag (e.g. Amass v5 stopped shipping Windows binaries).
    fallback_tag: str = ""

    def __post_init__(self) -> None:
        # A single name written as "name" (not ("name",)) is iterated
        # character by character. That never matches the real binary.
        for field_name in (
            "binary_names", "capabilities", "version_args", "optional_config_keys",
        ):
            value = getattr(self, field_name)
            if isinstance(value, str):
                object.__setattr__(self, field_name, (value,))


ENGINE_CATALOG: tuple[EngineCatalogEntry, ...] = (
    # --- Passive subdomain / DNS discovery ---------------------------------
    EngineCatalogEntry(
        engine_id="subfinder",
        name="Subfinder",
        vendor="ProjectDiscovery",
        kind="recon",
        description="Passive subdomain enumeration from public sources.",
        capabilities=("subdomain_enumeration", "passive_dns"),
        adapter=True,
        install_method="projectdiscovery",
        repo="projectdiscovery/subfinder",
        binary_names=("subfinder",),
        default_config={
            "subfinder_timeout_seconds": 300,
            "subfinder_threads": 10,
            "subfinder_silent": True,
            "subfinder_json": True,
            "subfinder_recursive": False,
            "record_to_db": True,
            "confidence": 0.75,
        },
        optional_config_keys=(
            "subfinder_binary", "subfinder_sources", "subfinder_exclude_sources",
        ),
        docs_url="https://github.com/projectdiscovery/subfinder",
    ),
    EngineCatalogEntry(
        engine_id="amass",
        name="Amass",
        vendor="OWASP",
        kind="recon",
        description="In-depth DNS enumeration and asset mapping.",
        capabilities=("subdomain_enumeration", "dns_bruteforce", "passive_dns"),
        adapter=True,
        install_method="github_release",
        repo="owasp-amass/amass",
        binary_names=("amass",),
        default_config={
            "amass_timeout_seconds": 600,
            "amass_passive": True,
            "amass_max_depth": 3,
            "amass_max_results": 20000,
            "record_to_db": True,
            "confidence": 0.75,
        },
        optional_config_keys=("amass_binary", "amass_wordlist"),
        docs_url="https://github.com/owasp-amass/amass",
        fallback_tag="v4.2.0",
    ),
    EngineCatalogEntry(
        engine_id="assetfinder",
        name="Assetfinder",
        vendor="tomnomnom",
        kind="recon",
        description="Find related domains and subdomains from public sources.",
        capabilities=("subdomain_enumeration", "passive_dns"),
        adapter=True,
        install_method="go_install",
        repo="tomnomnom/assetfinder",
        binary_names=("assetfinder",),
        default_config={
            "assetfinder_timeout_seconds": 300,
            "assetfinder_subs_only": False,
            "record_to_db": True,
            "confidence": 0.7,
        },
        optional_config_keys=("assetfinder_binary",),
        install_hint="go install github.com/tomnomnom/assetfinder@latest",
        docs_url="https://github.com/tomnomnom/assetfinder",
    ),
    EngineCatalogEntry(
        engine_id="dnsx",
        name="dnsx",
        vendor="ProjectDiscovery",
        kind="recon",
        description="Fast DNS resolver and record validator.",
        capabilities=("dns_resolution", "dns_records"),
        adapter=True,
        install_method="projectdiscovery",
        repo="projectdiscovery/dnsx",
        binary_names=("dnsx",),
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
        optional_config_keys=("dnsx_binary", "dnsx_resolvers"),
        docs_url="https://github.com/projectdiscovery/dnsx",
    ),
    EngineCatalogEntry(
        engine_id="massdns",
        name="massdns",
        vendor="blechschmidt",
        kind="recon",
        description="High-performance DNS stub resolver for bulk resolution.",
        capabilities=("dns_resolution", "dns_bruteforce"),
        adapter=True,
        # massdns is a C project: no prebuilt Windows binary is published.
        # It must be compiled (make) or placed on PATH manually.
        install_method="manual",
        repo=None,
        binary_names=("massdns",),
        version_args=("-h",),
        default_config={
            "massdns_timeout_seconds": 300,
            "massdns_resolvers": None,
            "record_to_db": True,
            "confidence": 0.8,
        },
        optional_config_keys=("massdns_binary", "massdns_wordlist"),
        install_hint="No automated installer: install via your OS package manager (apt install massdns, brew install massdns) or build from source at https://github.com/blechschmidt/massdns (make); on Windows use WSL, then place massdns(.exe) on PATH or under engines/massdns/.",
        docs_url="https://github.com/blechschmidt/massdns",
    ),
    # --- HTTP / web surface ------------------------------------------------
    EngineCatalogEntry(
        engine_id="httpx",
        name="httpx",
        vendor="ProjectDiscovery",
        kind="web",
        description="HTTP probing with status, title, TLS, favicon, header and technology capture.",
        capabilities=("http_probe", "tls", "favicon", "headers", "tech_detect"),
        adapter=True,
        install_method="projectdiscovery",
        repo="projectdiscovery/httpx",
        binary_names=("httpx",),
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
        optional_config_keys=(
            "httpx_binary", "httpx_resolvers", "httpx_status_codes",
        ),
        docs_url="https://github.com/projectdiscovery/httpx",
    ),
    EngineCatalogEntry(
        engine_id="katana",
        name="Katana",
        vendor="ProjectDiscovery",
        kind="crawl",
        description="Web crawler for endpoints, forms and JavaScript files.",
        capabilities=("crawling", "endpoint_discovery", "javascript"),
        adapter=True,
        install_method="projectdiscovery",
        repo="projectdiscovery/katana",
        binary_names=("katana",),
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
        optional_config_keys=("katana_binary",),
        docs_url="https://github.com/projectdiscovery/katana",
    ),
    EngineCatalogEntry(
        engine_id="gau",
        name="gau",
        vendor="lc",
        kind="recon",
        description="Fetch known URLs from AlienVault OTX, Wayback Machine and Common Crawl.",
        capabilities=("url_history", "passive_dns"),
        adapter=True,
        install_method="github_release",
        repo="lc/gau",
        binary_names=("gau",),
        version_args=("--version",),
        default_config={
            "gau_timeout_seconds": 300,
            "gau_threads": 5,
            "gau_max_urls": 5000,
            "gau_providers": ["wayback", "otx", "commoncrawl"],
            "record_to_db": True,
            "confidence": 0.7,
        },
        optional_config_keys=("gau_binary",),
        docs_url="https://github.com/lc/gau",
    ),
    EngineCatalogEntry(
        engine_id="waybackurls",
        name="waybackurls",
        vendor="tomnomnom",
        kind="recon",
        description="Fetch URLs from the Wayback Machine for a domain.",
        capabilities=("url_history",),
        adapter=True,
        install_method="go_install",
        repo="tomnomnom/waybackurls",
        binary_names=("waybackurls",),
        version_args=("-h",),
        default_config={
            "waybackurls_timeout_seconds": 300,
            "record_to_db": True,
            "confidence": 0.7,
        },
        optional_config_keys=("waybackurls_binary",),
        install_hint="go install github.com/tomnomnom/waybackurls@latest",
        docs_url="https://github.com/tomnomnom/waybackurls",
    ),
    # --- Ports / network ---------------------------------------------------
    EngineCatalogEntry(
        engine_id="naabu",
        name="Naabu",
        vendor="ProjectDiscovery",
        kind="network",
        description="Fast TCP port and service discovery.",
        capabilities=("port_scan", "service_detect"),
        adapter=True,
        install_method="projectdiscovery",
        repo="projectdiscovery/naabu",
        binary_names=("naabu",),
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
        optional_config_keys=("naabu_binary", "naabu_ports"),
        docs_url="https://github.com/projectdiscovery/naabu",
    ),
    EngineCatalogEntry(
        engine_id="nmap",
        name="Nmap",
        vendor="Nmap Project",
        kind="network",
        description="Network port scanning and service/version detection.",
        capabilities=("port_scan", "service_detect", "os_detect"),
        adapter=True,
        install_method="winget",
        repo="nmap/nmap",
        binary_names=("nmap",),
        version_args=("--version",),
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
        optional_config_keys=("nmap_binary", "nmap_ports", "nmap_scripts"),
        install_hint="Install Nmap from https://nmap.org/download.html and place nmap on PATH or in engines/nmap/.",
        docs_url="https://nmap.org/",
    ),
    # --- Content discovery / vulnerability scanning ------------------------
    EngineCatalogEntry(
        engine_id="ffuf",
        name="ffuf",
        vendor="ffuf",
        kind="web",
        description="Fast web fuzzer for content and parameter discovery.",
        capabilities=("content_discovery", "fuzzing"),
        adapter=True,
        install_method="github_release",
        repo="ffuf/ffuf",
        binary_names=("ffuf",),
        version_args=("-V",),
        default_config={
            "ffuf_timeout_seconds": 300,
            "ffuf_threads": 40,
            "ffuf_rate_limit": 100,
            "ffuf_wordlist": None,
            "record_to_db": True,
            "confidence": 0.75,
        },
        optional_config_keys=("ffuf_binary",),
        docs_url="https://github.com/ffuf/ffuf",
    ),
    EngineCatalogEntry(
        engine_id="nuclei",
        name="Nuclei",
        vendor="ProjectDiscovery",
        kind="vuln",
        description="Template-based vulnerability scanner.",
        capabilities=("vulnerability_scan", "template_scan"),
        adapter=True,
        install_method="github_release",
        repo="projectdiscovery/nuclei",
        binary_names=("nuclei",),
        default_config={
            "nuclei_timeout_seconds": 900,
            "nuclei_severity": ["critical", "high", "medium"],
            "nuclei_templates": None,
            "nuclei_rate_limit": 150,
            "nuclei_concurrency": 25,
            "record_to_db": True,
            "confidence": 0.8,
        },
        optional_config_keys=("nuclei_binary",),
        docs_url="https://github.com/projectdiscovery/nuclei",
    ),
    EngineCatalogEntry(
        engine_id="zap",
        name="OWASP ZAP",
        vendor="OWASP",
        kind="web",
        description="Web application security scanner and proxy.",
        capabilities=("web_scan", "vulnerability_scan", "crawling", "active_scan"),
        adapter=True,
        install_method="bundled",
        repo="zaproxy/zaproxy",
        binary_names=("zap.bat", "zap.sh"),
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
        optional_config_keys=("zap_binary", "zap_api_key", "context_name"),
        install_hint="Bundled ZAP lives at engines/zap/ZAP_2.17.1/.",
        docs_url="https://www.zaproxy.org/",
    ),
    # --- TLS intelligence (external) ---------------------------------------
    EngineCatalogEntry(
        engine_id="tlsx",
        name="tlsx",
        vendor="ProjectDiscovery",
        kind="recon",
        description="TLS certificate extraction, SAN discovery, cipher and fingerprint intelligence.",
        capabilities=("tls", "certificate_inspection"),
        adapter=True,
        install_method="projectdiscovery",
        repo="projectdiscovery/tlsx",
        binary_names=("tlsx",),
        default_config={
            "tlsx_timeout_seconds": 30.0,
            "tlsx_json": True,
            "tlsx_silent": True,
            "record_to_db": True,
            "confidence": 0.85,
        },
        optional_config_keys=("tlsx_binary",),
        docs_url="https://github.com/projectdiscovery/tlsx",
    ),
    EngineCatalogEntry(
        engine_id="testssl",
        name="testssl.sh",
        vendor="drwetter",
        kind="recon",
        description="TLS security testing: weak ciphers, protocol issues, misconfigurations.",
        capabilities=("tls", "certificate_inspection"),
        adapter=True,
        install_method="github_release",
        repo="testssl/testssl.sh",
        binary_names=("testssl.sh", "testssl"),
        version_args=("--version",),
        default_config={
            "testssl_timeout_seconds": 600.0,
            "record_to_db": True,
            "confidence": 0.85,
        },
        optional_config_keys=("testssl_script", "testssl_timeout_seconds", "testssl_color"),
        install_hint="Installs testssl.sh from GitHub releases; requires a POSIX shell.",
        docs_url="https://github.com/testssl/testssl.sh",
    ),
    # --- Subdomain expansion (external) ------------------------------------
    EngineCatalogEntry(
        engine_id="alterx",
        name="alterx",
        vendor="ProjectDiscovery",
        kind="recon",
        description="Intelligent subdomain permutation generation.",
        capabilities=("subdomain_enumeration", "dns_bruteforce"),
        adapter=True,
        install_method="projectdiscovery",
        repo="projectdiscovery/alterx",
        binary_names=("alterx",),
        default_config={
            "alterx_timeout_seconds": 300.0,
            "alterx_json": True,
            "alterx_silent": True,
            "record_to_db": True,
            "confidence": 0.75,
        },
        optional_config_keys=("alterx_binary",),
        docs_url="https://github.com/projectdiscovery/alterx",
    ),
    EngineCatalogEntry(
        engine_id="dnsgen",
        name="dnsgen",
        vendor="ProjectAnte",
        kind="recon",
        description="Domain combination generation for subdomain expansion.",
        capabilities=("subdomain_enumeration", "dns_bruteforce"),
        adapter=True,
        install_method="pip",
        pip_spec="dnsgen",
        repo="ProjectAnte/dnsgen",
        binary_names=("dnsgen",),
        version_args=("--help",),
        default_config={
            "dnsgen_timeout_seconds": 300.0,
            "record_to_db": True,
            "confidence": 0.7,
        },
        optional_config_keys=("dnsgen_binary",),
        install_hint="pip install dnsgen",
        docs_url="https://github.com/ProjectAnte/dnsgen",
    ),
    EngineCatalogEntry(
        engine_id="puredns",
        name="puredns",
        vendor="d3mondev",
        kind="recon",
        description="DNS validation and wildcard filtering.",
        capabilities=("dns_resolution", "dns_bruteforce"),
        adapter=True,
        install_method="github_release",
        repo="d3mondev/puredns",
        binary_names=("puredns",),
        version_args=("--version",),
        default_config={
            "puredns_timeout_seconds": 300.0,
            "record_to_db": True,
            "confidence": 0.85,
        },
        optional_config_keys=("puredns_binary",),
        docs_url="https://github.com/d3mondev/puredns",
    ),
    # --- Cloud intelligence (external) -------------------------------------
    EngineCatalogEntry(
        engine_id="cloud_fingerprint",
        name="Cloud Fingerprint",
        vendor="Enumerator",
        kind="recon",
        description="Cloud provider and service detection via DNS/CNAME/headers/TLS/IP.",
        capabilities=("cloud_detect",),
        adapter=True,
        install_method="builtin",
        repo=None,
        binary_names=(),
        default_config={
            "cloud_fp_timeout_seconds": 300.0,
            "record_to_db": True,
            "confidence": 0.8,
        },
        optional_config_keys=("cloud_fp_binary",),
        docs_url="",
    ),
    # --- Built-in (pure Python / internal) engines -------------------------
    EngineCatalogEntry(
        engine_id="technology_intel",
        name="Technology Intel",
        vendor="Enumerator",
        kind="intel",
        description="Wappalyzer-style technology fingerprint detection with a bundled fingerprint database.",
        capabilities=("tech_detect", "favicon", "headers", "javascript"),
        adapter=True,
        install_method="builtin",
        repo=None,
        binary_names=(),
        default_config={
            "fingerprint_db_path": None,
            "record_to_db": True,
            "confidence": 0.8,
            "min_confidence": 50,
        },
        optional_config_keys=("fingerprint_db_path",),
        docs_url="",
        mandatory=False,
    ),
    EngineCatalogEntry(
        engine_id="tls",
        name="TLS",
        vendor="Enumerator",
        kind="recon",
        description="TLS SNI and certificate inspection over TCP 443.",
        capabilities=("tls", "certificate_inspection"),
        adapter=True,
        install_method="builtin",
        binary_names=(),
        default_config={
            "tls_max_candidates": 50,
            "tls_timeout_seconds": 10,
            "record_to_db": True,
            "confidence": 0.7,
        },
        docs_url="",
        mandatory=False,
    ),
    EngineCatalogEntry(
        engine_id="ports",
        name="Ports",
        vendor="Enumerator",
        kind="network",
        description="Pure-Python TCP port profiling against discovered hosts.",
        capabilities=("port_scan",),
        adapter=True,
        install_method="builtin",
        binary_names=(),
        default_config={
            "ports_profile": "common",
            "ports_timeout_seconds": 3,
            "ports_max_concurrency": 50,
            "record_to_db": True,
            "confidence": 0.65,
        },
        docs_url="",
        mandatory=False,
    ),
    EngineCatalogEntry(
        engine_id="asn",
        name="ASN",
        vendor="Enumerator",
        kind="recon",
        description="ASN, organization and cloud classification via DNS.",
        capabilities=("asn_lookup",),
        adapter=True,
        install_method="builtin",
        binary_names=(),
        default_config={
            "asn_resolvers": None,
            "recon_asn_limit_dns": 100,
            "record_to_db": True,
            "confidence": 0.7,
            "amass_binary": None,
        },
        docs_url="",
        mandatory=False,
    ),
    EngineCatalogEntry(
        engine_id="cloud",
        name="Cloud",
        vendor="Enumerator",
        kind="recon",
        description="Cloud provider and CDN classification by IP.",
        capabilities=("cloud_detect",),
        adapter=True,
        install_method="builtin",
        binary_names=(),
        default_config={
            "cloud_max_candidates": 200,
            "record_to_db": True,
            "confidence": 0.7,
        },
        docs_url="",
        mandatory=False,
    ),
    EngineCatalogEntry(
        engine_id="permutation",
        name="Permutation",
        vendor="Enumerator",
        kind="recon",
        description="Permutation-based subdomain candidate generation.",
        capabilities=("subdomain_enumeration", "dns_bruteforce"),
        adapter=True,
        install_method="builtin",
        binary_names=(),
        default_config={
            "permutation_max_per_host": 60,
            "permutation_wordlist": None,
            "record_to_db": True,
            "confidence": 0.6,
        },
        docs_url="",
        mandatory=False,
    ),
    # --- Recon engine matrix additions -------------------------------------
    EngineCatalogEntry(
        engine_id="shuffledns",
        name="ShuffleDNS",
        vendor="ProjectDiscovery",
        kind="recon",
        description="Active subdomain bruteforce and wildcard filtering with massdns.",
        capabilities=("subdomain_enumeration", "dns_bruteforce", "active_subdomain_discovery"),
        adapter=True,
        install_method="projectdiscovery",
        repo="projectdiscovery/shuffledns",
        binary_names=("shuffledns",),
        version_args=("-version",),
        default_config={
            "shuffledns_timeout_seconds": 300,
            "shuffledns_wordlist": None,
            "shuffledns_resolvers": None,
            "record_to_db": True,
            "confidence": 0.85,
        },
        optional_config_keys=("shuffledns_binary", "shuffledns_wordlist", "shuffledns_resolvers"),
        install_hint="Install ShuffleDNS and massdns, then configure a resolver list and wordlist.",
        docs_url="https://github.com/projectdiscovery/shuffledns",
        mandatory=False,
    ),
    EngineCatalogEntry(
        engine_id="feroxbuster",
        name="Feroxbuster",
        vendor="epi052",
        kind="web",
        description="Recursive content discovery for hidden directories and files.",
        capabilities=("content_discovery", "endpoint_discovery"),
        adapter=True,
        install_method="github_release",
        repo="epi052/feroxbuster",
        binary_names=("feroxbuster",),
        version_args=("--version",),
        default_config={
            "feroxbuster_timeout_seconds": 300,
            "feroxbuster_threads": 40,
            "feroxbuster_depth": 2,
            "record_to_db": True,
            "confidence": 0.75,
        },
        optional_config_keys=("feroxbuster_binary", "feroxbuster_wordlist"),
        install_hint="Install Feroxbuster from GitHub releases.",
        docs_url="https://github.com/epi052/feroxbuster",
        mandatory=False,
    ),
    EngineCatalogEntry(
        engine_id="gowitness",
        name="Gowitness",
        vendor="sensepost",
        kind="web",
        description="Web page screenshot collection with titles and metadata.",
        capabilities=("screenshot", "http_probe"),
        adapter=True,
        install_method="github_release",
        repo="sensepost/gowitness",
        binary_names=("gowitness",),
        version_args=("version",),
        default_config={
            "gowitness_timeout_seconds": 60,
            "record_to_db": True,
            "confidence": 0.8,
        },
        optional_config_keys=("gowitness_binary", "gowitness_screenshot_dir"),
        install_hint="Install Gowitness from GitHub releases.",
        docs_url="https://github.com/sensepost/gowitness",
        mandatory=False,
    ),
    EngineCatalogEntry(
        engine_id="arjun",
        name="Arjun",
        vendor="s0md3v",
        kind="web",
        description="HTTP parameter discovery for hidden GET and POST parameters.",
        capabilities=("parameter_discovery",),
        adapter=True,
        install_method="pip",
        pip_spec="arjun",
        repo="s0md3v/Arjun",
        version_args=("-h",),
        binary_names=("arjun",),
        default_config={
            "arjun_timeout_seconds": 300,
            "arjun_threads": 10,
            "record_to_db": True,
            "confidence": 0.8,
        },
        optional_config_keys=("arjun_binary", "arjun_wordlist"),
        install_hint="pip install arjun",
        docs_url="https://github.com/s0md3v/Arjun",
        mandatory=False,
    ),
    EngineCatalogEntry(
        engine_id="linkfinder",
        name="LinkFinder",
        vendor="GerbenJavado",
        kind="web",
        description="Extract endpoints and links from JavaScript files.",
        capabilities=("javascript_discovery", "endpoint_discovery"),
        adapter=True,
        install_method="pip",
        pip_spec="git+https://github.com/GerbenJavado/LinkFinder.git",
        repo="GerbenJavado/LinkFinder",
        version_args=("-h",),
        binary_names=("linkfinder.py", "linkfinder"),
        default_config={"record_to_db": True, "confidence": 0.75},
        optional_config_keys=("linkfinder_binary",),
        install_hint="pip install git+https://github.com/GerbenJavado/LinkFinder.git",
        docs_url="https://github.com/GerbenJavado/LinkFinder",
        mandatory=False,
    ),
    EngineCatalogEntry(
        engine_id="theharvester",
        name="theHarvester",
        vendor="theHarvester",
        kind="intel",
        description="Gather publicly exposed email addresses and related OSINT.",
        capabilities=("email_intelligence", "osint"),
        adapter=True,
        install_method="pip",
        pip_spec="git+https://github.com/laramies/theHarvester.git",
        repo="laramies/theHarvester",
        binary_names=("theHarvester",),
        version_args=("-h",),
        default_config={"theharvester_timeout_seconds": 180, "record_to_db": True},
        optional_config_keys=("theharvester_binary",),
        install_hint="theHarvester requires Python 3.14+. Install it with: pip install git+https://github.com/laramies/theHarvester.git, then place theHarvester(.exe) on PATH or in engines/theharvester/.",
        docs_url="https://github.com/laramies/theHarvester",
        mandatory=False,
    ),
)

_NETWORK_EXTRA_SPECS = (
    ('masscan', 'Masscan', 'robertdavidgraham', 'network', 'Fast asynchronous TCP port scanner.', 'github_release', ('masscan'), 'robertdavidgraham/masscan', 'https://github.com/robertdavidgraham/masscan', ('port_scan',), ''),
    ('rustscan', 'RustScan', 'RustScan', 'network', 'Fast port scanner with scripting support.', 'github_release', ('rustscan'), 'RustScan/RustScan', 'https://github.com/RustScan/RustScan', ('port_scan',), ''),
    ('zmap', 'ZMap', 'ZMap Project', 'network', 'High-speed Internet-wide scanner.', 'github_release', ('zmap'), 'zmap/zmap', 'https://github.com/zmap/zmap', ('port_scan',), ''),
    ('arp-scan', 'arp-scan', 'Roy Hills', 'network', 'ARP-based LAN host discovery.', 'manual', ('arp-scan'), None, 'https://github.com/royhills/arp-scan', ('host_discovery',), ''),
    ('fping', 'fping', 'fping', 'network', 'Fast ICMP ping sweeper.', 'manual', ('fping'), None, 'https://github.com/schweikert/fping', ('host_discovery', 'latency'), ''),
    ('hping3', 'hping3', 'Salvatore Sanfilippo', 'network', 'TCP/IP packet assembler and analyzer.', 'manual', ('hping3'), None, 'http://www.hping.org', ('host_discovery', 'packet_craft'), ''),
    ('unicornscan', 'Unicornscan', 'Unicornscan', 'network', 'Asynchronous TCP/UDP port scanner.', 'manual', ('unicornscan'), None, 'http://www.unicornscan.org', ('port_scan', 'udp_scan'), ''),
    ('p0f', 'p0f', 'Michal Zalewski', 'network', 'Passive OS fingerprinting.', 'manual', ('p0f'), None, 'http://lcamtuf.coredump.cx/p0f3/', ('os_detect', 'fingerprint'), ''),
    ('xprobe2', 'XProbe2', 'Ofir Arkin', 'network', 'Active OS fingerprinting.', 'manual', ('xprobe2'), None, 'http://xprobe.sourceforge.net', ('os_detect',), ''),
    ('traceroute', 'traceroute', 'Various', 'network', 'Network path tracing.', 'manual', ('traceroute', 'tracert'), None, 'https://en.wikipedia.org/wiki/Traceroute', ('traceroute',), ''),
    ('mtr', 'mtr', 'Matt Kimball', 'network', 'Network diagnostic tool combining ping and traceroute.', 'manual', ('mtr'), None, 'https://github.com/traviscross/mtr', ('latency', 'traceroute'), ''),
    ('netcat', 'netcat', 'Various', 'network', 'TCP/UDP connection and banner tool.', 'manual', ('nc', 'netcat', 'ncat'), None, 'https://nmap.org/ncat/', ('banner_grab',), ''),
    ('openssl', 'OpenSSL', 'OpenSSL Project', 'network', 'TLS/SSL toolkit and certificate inspection.', 'manual', ('openssl'), None, 'https://www.openssl.org', ('tls', 'certificate_inspection'), ''),
    ('curl', 'curl', 'Daniel Stenberg', 'network', 'HTTP client and banner collector.', 'manual', ('curl'), None, 'https://curl.se', ('http_probe',), ''),
    ('enum4linux-ng', 'enum4linux-ng', 'cddmp', 'network', 'SMB/Windows enumeration tool.', 'pip', ('enum4linux-ng', 'enum4linux-ng.py', 'enum4linux'), 'cddmp/enum4linux-ng', 'https://github.com/cddmp/enum4linux-ng', ('smb_enum',), 'git+https://github.com/cddmp/enum4linux-ng.git'),
    ('smbclient', 'smbclient', 'Samba', 'network', 'SMB client and enumeration.', 'manual', ('smbclient'), None, 'https://www.samba.org', ('smb_enum',), ''),
    ('snmpwalk', 'snmpwalk', 'Net-SNMP', 'network', 'SNMP enumeration tool.', 'manual', ('snmpwalk'), None, 'http://www.net-snmp.org', ('snmp_enum',), ''),
    ('ldapsearch', 'ldapsearch', 'OpenLDAP', 'network', 'LDAP query and enumeration tool.', 'manual', ('ldapsearch'), None, 'https://www.openldap.org', ('ldap_enum',), ''),
    ('rpcclient', 'rpcclient', 'Samba', 'network', 'RPC client and enumeration.', 'manual', ('rpcclient'), None, 'https://www.samba.org', ('rpc_enum',), ''),
    ('rpcinfo', 'rpcinfo', 'rpcbind', 'network', 'RPC service enumeration.', 'manual', ('rpcinfo'), None, 'https://linux.die.net/man/8/rpcinfo', ('rpc_enum',), ''),
    ('mysql', 'MySQL Client', 'Oracle', 'network', 'MySQL database service client.', 'manual', ('mysql'), None, 'https://dev.mysql.com', ('db_enum',), ''),
    ('psql', 'PostgreSQL Client', 'PostgreSQL', 'network', 'PostgreSQL database service client.', 'manual', ('psql'), None, 'https://www.postgresql.org', ('db_enum',), ''),
    ('mongosh', 'mongosh', 'MongoDB', 'network', 'MongoDB shell.', 'github_release', ('mongosh', 'mongo'), 'mongodb-js/mongosh', 'https://www.mongodb.com', ('db_enum',), ''),
    ('redis-cli', 'redis-cli', 'Redis', 'network', 'Redis client.', 'manual', ('redis-cli'), None, 'https://redis.io', ('db_enum',), ''),
    ('ssh-audit', 'ssh-audit', 'jtesta', 'network', 'SSH server auditing tool.', 'pip', ('ssh-audit'), 'jtesta/ssh-audit', 'https://github.com/jtesta/ssh-audit', ('ssh_audit',), 'ssh-audit'),
    ('rdp-sec-check', 'rdp-sec-check', 'Portcullis Labs', 'network', 'RDP security checker.', 'manual', ('rdp-sec-check', 'rdp-sec-check.pl'), None, 'https://github.com/portcullislabs/rdp-sec-check', ('rdp_audit',), ''),
    ('whatweb', 'WhatWeb', 'urbanadventurer', 'network', 'Web technology fingerprinting.', 'github_release', ('whatweb'), 'urbanadventurer/WhatWeb', 'https://github.com/urbanadventurer/WhatWeb', ('tech_detect',), ''),
    ('sslyze', 'SSLyze', 'nabla-c0d3', 'network', 'TLS/SSL scanning and analysis.', 'pip', ('sslyze'), 'nabla-c0d3/sslyze', 'https://github.com/nabla-c0d3/sslyze', ('tls',), 'sslyze'),
    ('gobuster', 'Gobuster', 'OJ', 'network', 'Directory and vhost brute-forcing.', 'github_release', ('gobuster'), 'OJ/gobuster', 'https://github.com/OJ/gobuster', ('content_discovery', 'vhost'), ''),
    ('vhostscan', 'VHostScan', 'codingo', 'network', 'Virtual host scanner.', 'pip', ('VHostScan', 'vhostscan', 'vhostscan.py'), 'codingo/VHostScan', 'https://github.com/codingo/VHostScan', ('vhost',), 'git+https://github.com/codingo/VHostScan.git'),
    ('eyewitness', 'EyeWitness', 'FortyNorthSecurity', 'web', 'Web service screenshot and evidence capture.', 'github_release', ('EyeWitness', 'eyewitness'), 'FortyNorthSecurity/EyeWitness', 'https://github.com/FortyNorthSecurity/EyeWitness', ('screenshot', 'http_probe'), ''),
    ('asnmap', 'ASNMap', 'ProjectDiscovery', 'recon', 'ASN and CIDR discovery.', 'projectdiscovery', ('asnmap'), 'projectdiscovery/asnmap', 'https://github.com/projectdiscovery/asnmap', ('asn_lookup', 'cidr'), ''),
    ('cloudfox', 'CloudFox', 'BishopFox', 'recon', 'Cloud resource enumeration.', 'github_release', ('cloudfox'), 'BishopFox/cloudfox', 'https://github.com/BishopFox/cloudfox', ('cloud_detect',), ''),
    ('dig', 'dig', 'ISC', 'network', 'DNS lookup utility.', 'manual', ('dig'), None, 'https://www.isc.org/bind/', ('dns_resolution',), ''),
    ('host', 'host', 'ISC', 'network', 'DNS lookup utility.', 'manual', ('host'), None, 'https://www.isc.org/bind/', ('dns_resolution',), ''),
    ('nslookup', 'nslookup', 'Various', 'network', 'DNS lookup utility.', 'manual', ('nslookup'), None, 'https://learn.microsoft.com', ('dns_resolution',), ''),
    ('shodan', 'Shodan CLI', 'Shodan', 'intel', 'Shodan command-line client and search.', 'pip', ('shodan'), None, 'https://github.com/achillean/shodan-python', ('osint', 'historical'), 'shodan'),
    ('censys', 'Censys CLI', 'Censys', 'intel', 'Censys command-line client and search.', 'pip', ('censys'), None, 'https://github.com/censys/censys-python', ('osint', 'historical'), 'censys'),
    ('netlas', 'Netlas CLI', 'Netlas', 'intel', 'Netlas command-line client and search.', 'pip', ('netlas'), None, 'https://github.com/netlas-io/netlas-cli', ('osint', 'historical'), 'netlas'),
    ('whois', 'whois', 'Various', 'network', 'WHOIS registration lookup utility.', 'manual', ('whois'), None, 'https://en.wikipedia.org/wiki/WHOIS', ('whois',), ''),
)

_NETWORK_EXTRA_INSTALL_HINTS: dict[str, str] = {
    "arp-scan": "No automated installer: install via your OS package manager (apt install arp-scan, brew install arp-scan) or build from source at https://github.com/royhills/arp-scan, then place arp-scan on PATH or under engines/arp-scan/.",
    "fping": "No automated installer: install via your OS package manager (apt install fping, brew install fping) or build from source at https://github.com/schweikert/fping, then place fping on PATH or under engines/fping/.",
    "mtr": "No automated installer: install via your OS package manager (apt install mtr, brew install mtr) or build from source at https://github.com/traviscross/mtr, then place mtr on PATH or under engines/mtr/.",
    "unicornscan": "No automated installer: unicornscan is not packaged for Debian/Ubuntu. Install it on Kali Linux (apt install unicornscan) or build from source at https://github.com/unicornscan/unicornscan (requires libpcap-dev, flex, bison, postgresql), then place unicornscan on PATH or under engines/unicornscan/.",
    "xprobe2": "No automated installer: xprobe2 is not packaged for Debian/Ubuntu. Install it on Kali Linux (apt install xprobe) or build from source, then place xprobe2/xprobe on PATH or under engines/xprobe2/.",
}

_NETWORK_EXTRA_ENGINES = tuple(
    EngineCatalogEntry(
        engine_id=s[0],
        name=s[1],
        vendor=s[2],
        kind=s[3],
        description=s[4],
        capabilities=s[9],
        adapter=True,
        install_method=s[5],
        repo=s[7],
        binary_names=s[6],
        version_args=(
            ("--version",) if s[0] == "rustscan"
            else ("-version",) if s[0] == "nslookup"
            else ("--version",) if s[0] == "traceroute"
            else ("-V",) if s[0] == "zmap"
            else (('-version',) if s[5] in ('projectdiscovery', 'github_release') else ('-h',))
        ),
        default_config={'record_to_db': True, 'confidence': 0.8},
        optional_config_keys=(),
        install_hint=(
            _NETWORK_EXTRA_INSTALL_HINTS.get(s[0])
            or (
                f'Install {s[1]} and place it on PATH or under engines/{s[0]}/.'
                + (f' Source/docs: {s[8]}.' if s[5] == 'manual' and s[8] else '')
            )
        ),
        docs_url=s[8],
        pip_spec=s[10],
        mandatory=False,
    )
    for s in _NETWORK_EXTRA_SPECS
)

ENGINE_CATALOG = ENGINE_CATALOG + _NETWORK_EXTRA_ENGINES
CATALOG_BY_ID = {entry.engine_id: entry for entry in ENGINE_CATALOG}

CATALOG_BY_ID: dict[str, EngineCatalogEntry] = {
    entry.engine_id: entry for entry in ENGINE_CATALOG
}

# The engines the platform specification requires as first-class engines.
MANDATORY_ENGINE_IDS: tuple[str, ...] = (
    "subfinder", "amass", "assetfinder", "dnsx", "massdns", "httpx",
    "katana", "gau", "waybackurls", "naabu", "nmap", "ffuf", "nuclei",
    "zap", "technology_intel",
)


def catalog_entry(engine_id: str) -> EngineCatalogEntry | None:
    return CATALOG_BY_ID.get(engine_id)


def capability_index() -> dict[str, list[str]]:
    """Map each capability tag to the engines that declare it."""
    index: dict[str, list[str]] = {}
    for entry in ENGINE_CATALOG:
        for cap in entry.capabilities:
            index.setdefault(cap, []).append(entry.engine_id)
    return {cap: sorted(ids) for cap, ids in sorted(index.items())}


def engines_with_capability(capability: str) -> list[str]:
    return list(capability_index().get(capability, []))


def engine_values(cfg: Any, engine_id: str) -> dict[str, Any]:
    """Return engine config values merged from a run config mapping.

    Top-level keys are kept for backwards compatibility (existing engines
    read e.g. ``subfinder_threads`` from the root of the config mapping).
    Per-engine overrides saved under ``engines.<engine_id>`` in config.yaml
    take precedence, so the GUI Engine Settings screen actually drives the
    engine at run time.
    """
    values: dict[str, Any] = {}
    if isinstance(cfg, dict):
        values.update(cfg)
        engines = cfg.get("engines")
        if isinstance(engines, dict):
            specific = engines.get(engine_id)
            if isinstance(specific, dict):
                values.update(specific)
    return values


def catalog_row(engine_id: str) -> dict[str, Any] | None:
    """Public catalog fields for GUI/CLI listings."""
    entry = catalog_entry(engine_id)
    if entry is None:
        return None
    return {
        "engine_id": entry.engine_id,
        "name": entry.name,
        "vendor": entry.vendor,
        "type": entry.kind,
        "kind": entry.kind,
        "description": entry.description,
        "capabilities": list(entry.capabilities),
        "adapter": entry.adapter,
        "install_method": entry.install_method,
        "repo": entry.repo,
        "binary_names": list(entry.binary_names),
        "default_config": dict(entry.default_config),
        "optional_config_keys": list(entry.optional_config_keys),
        "config_keys": sorted(set(entry.default_config) | set(entry.optional_config_keys)),
        "install_hint": entry.install_hint,
        "docs_url": entry.docs_url,
        "mandatory": entry.mandatory,
    }
