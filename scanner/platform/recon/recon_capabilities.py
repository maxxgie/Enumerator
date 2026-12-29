"""Reconnaissance workspace capability registry and streaming runners.

Every capability follows the existing software pattern: human-readable
settings, a streaming runner that yields log and finding events, and immediate
persistence into the existing database tables (targets, recon_results,
intelligence_records, dns_records, cert_records, web_urls, technology_stacks,
web_parameters, network_services, http_observations, asset_relations).

The module also provides the data helpers used by the workspace views:
target validation, asset inventory aggregation, relationship graph lookup and
recon statistics.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import re
import socket
import ssl
import tempfile
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, AsyncIterator
from urllib.parse import parse_qs, urljoin, urlsplit, urlunsplit

import httpx

from ...core.db import Database
from ...core.hostname import valid_hostname
from ...core.scope import ProgramScope
from ...version import USER_AGENT
from . import recon_engine_bridge as rb


def _now() -> str:
    return datetime.now(UTC).isoformat()


SENSITIVE_HEADERS = {"authorization", "cookie", "set-cookie", "proxy-authorization"}
PEM_HEADERS = ("-----BEGIN", "-----END")

SECOND_LEVEL_TLDS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "com.au", "net.au",
    "org.au", "edu.au", "co.jp", "ne.jp", "or.jp", "com.br", "net.br",
    "org.br", "com.cn", "net.cn", "org.cn", "co.in", "net.in", "org.in",
    "co.nz", "co.za", "com.sg", "com.tr", "com.mx", "co.id", "com.hk",
    "com.tw", "com.ar", "com.co", "com.pe", "com.vn", "com.my", "com.ph",
    "com.ua", "com.ru",
}

DEFAULT_PORTS = (
    "21,22,23,25,53,80,110,143,443,445,465,587,993,995,1433,1521,2049,"
    "2375,3000,3306,3389,5432,5672,5900,6379,8080,8443,9000,9200,11211,27017"
)

PORT_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 143: "imap", 443: "https", 445: "smb", 465: "smtps",
    587: "smtp-submission", 993: "imaps", 995: "pop3s", 1433: "mssql",
    1521: "oracle", 2049: "nfs", 2375: "docker", 3000: "http-alt",
    3306: "mysql", 3389: "rdp", 5432: "postgres", 5672: "amqp", 5900: "vnc",
    6379: "redis", 8080: "http-proxy", 8443: "https-alt", 9000: "http-alt",
    9200: "elasticsearch", 11211: "memcached", 27017: "mongodb",
}

DEFAULT_CONTENT_PATHS = (
    "admin\nadmin/\napi\napi/\nbackup\nbackup/\nbackups/\nconfig\nconfig/\n"
    "config.json\nconfig.php\nconfig.yml\nconfig.yaml\n.env\n.env.bak\n"
    ".git/HEAD\n.git/config\n.htaccess\nrobots.txt\nsitemap.xml\n"
    "swagger.json\nopenapi.json\nserver-status\nactuator\nactuator/health\n"
    "health\nstatus\nlogin\nlogout\nregister\nsignup\ndashboard\nuploads/\n"
    "upload\nfiles/\nassets/\nstatic/\njs/\ncss/\nimages/\ndownload\n"
    "downloads/\nphpinfo.php\ninfo.php\ntest\ntest/\ntmp/\nlogs/\n"
    "server.log\nerror.log\ndb.sql\ndatabase.sql\ndump.sql\nwp-admin/\n"
    "wp-login.php\nwp-config.php\ngraphql\napi/v1\napi/v2\nv1\nv2\n"
)

AUTH_PATHS = (
    "/login\n/signin\n/sign-in\n/register\n/signup\n/sign-up\n"
    "/forgot-password\n/password-reset\n/reset-password\n/account\n"
    "/auth/login\n/oauth/authorize\n/oauth2/authorize\n"
    "/.well-known/openid-configuration\n/saml/login\n/sso"
)

API_PATHS = (
    "/api\n/api/v1\n/api/v2\n/v1\n/v2\n/graphql\n/swagger.json\n"
    "/openapi.json\n/swagger-ui.html\n/swagger/v1/swagger.json\n"
    "/v3/api-docs\n/.well-known/openapi.json\n/ws\n/socket.io/"
)

PARAM_WORDS = (
    "id\npage\nq\nsearch\nquery\nname\nuser\nusername\nemail\npassword\npass\n"
    "token\nkey\napi_key\napikey\naccess_token\nfile\nfilename\npath\nurl\nuri\n"
    "redirect\nnext\nreturn\nreturnUrl\ncallback\nref\nlang\nlocale\ntype\nformat\n"
    "sort\norder\ndir\nlimit\noffset\nstart\ncount\nfilter\nstatus\nrole\nadmin\ndebug\n"
    "test\nmode\nview\naction\ncmd\ncommand\ncode\nvalue\nitem\ndata\njson\nxml\n"
    "template\ninclude\nload\npage_id\npost_id\ncategory\ncat\ntag\nslug\nversion\n"
)

SUBDOMAIN_WORDS = (
    "www\nmail\nremote\nblog\nwebmail\nserver\nns1\nns2\nsmtp\nsecure\n"
    "vpn\nadmin\nportal\napi\napp\ndev\nstaging\nstage\ntest\nuat\nqa\nbeta\n"
    "demo\nprod\nproduction\ninternal\nintranet\nmssql\nftp\ncpanel\nwhm\n"
    "autodiscover\nautoconfig\nlocalhost\nwebdisk\nmobile\nassets\nstatic\nmedia\n"
    "cdn\nimg\nimages\nupload\nuploads\nfiles\ndocs\nhelp\nsupport\nsso\n"
    "auth\nlogin\nos\nstatus\nmonitor\ngit\ngitlab\njira\nconfluence\nwiki\n"
    "slack\nmeet\nci\njenkins\nregistry\ndocker\nk8s\nkubernetes\nbackup\n"
    "db\ndatabase\nredis\ncache\ngateway\nproxy\nedge\nservices\nws\nsocket\n"
)

CLOUD_HINTS = {
    "aws": ("amazonaws", "aws", "cloudfront", "awsglobalaccelerator"),
    "azure": ("azure", "trafficmanager", "cloudapp", "windows.net"),
    "gcp": ("google", "googleusercontent", "googleapis", "appspot"),
    "oracle": ("oracle", "oraclecloud", "oci"),
    "digitalocean": ("digitaloceanspaces", "digitalocean"),
    "cloudflare": ("cloudflare", "cf-ray"),
    "fastly": ("fastly",),
    "akamai": ("akamai", "akamaiedge"),
}

CDN_HINTS = ("cloudflare", "fastly", "akamai", "cloudfront", "azure", "google", "cdn77", "stackpath", "bunny")

STORAGE_HINTS = {
    "s3.amazonaws.com": "s3.amazonaws.com",
    "blob.core.windows.net": "blob.core.windows.net",
    "storage.googleapis.com": "storage.googleapis.com",
    "digitaloceanspaces.com": "digitaloceanspaces.com",
    "cloudfront.net": "cloudfront.net",
    "backblazeb2.com": "backblazeb2.com",
}

SECURITY_HEADERS = [
    ("strict-transport-security", "HSTS"),
    ("content-security-policy", "CSP"),
    ("x-frame-options", "Clickjacking"),
    ("x-content-type-options", "MIME sniffing"),
    ("referrer-policy", "Referrer"),
    ("permissions-policy", "Permissions"),
    ("cross-origin-opener-policy", "COOP"),
    ("cross-origin-resource-policy", "CORP"),
]

INTEL_TYPE_MAP = {
    "whois": "domain", "domain_intel": "domain", "certificate": "certificate",
    "api_endpoint": "api", "api_spec": "api", "graphql": "api",
    "websocket": "api", "openapi": "api", "swagger": "api",
    "rest_api": "api", "http_service": "service", "content": "url",
    "page": "url", "parameter": "parameter", "cloud_provider": "cloud",
    "cdn": "cloud", "storage_endpoint": "cloud", "auth_surface": "auth",
    "login_page": "auth", "registration_page": "auth",
    "password_reset": "auth", "session": "auth", "jwt": "auth",
    "oauth": "auth", "auth_header": "auth", "sso": "auth",
    "security_config": "security", "port": "service", "san_hostname": "subdomain",
    "route": "endpoint", "endpoint": "endpoint", "form": "form",
    "upload": "upload", "download": "url", "application_page": "url",
    "application_component": "endpoint", "technology": "technology",
    "domain_intelligence": "domain", "subdomain": "subdomain",
    "email": "email", "historical_url": "url", "screenshot": "screenshot",
    "tls_certificate": "certificate", "wildcard_certificate": "certificate",
    "tls_protocol": "tls", "tls_finding": "tls_finding",
    "dns_record": "dns_record", "dns_resolution": "hostname",
    "asn": "asn", "javascript": "javascript",
}


# ---------------------------------------------------------------------------
# Capability definitions
# ---------------------------------------------------------------------------

def _s(id: str, display_name: str, description: str, control_type: str,
       default_value: Any, category: str = "General", **extra: Any) -> dict:
    item = {
        "id": id, "display_name": display_name, "description": description,
        "control_type": control_type, "default_value": default_value,
        "validation_rules": {}, "category": category, "unit": None,
    }
    item.update(extra)
    return item


CAPABILITIES: list[dict[str, Any]] = [
    {
        "id": "target-management", "label": "Target Management",
        "description": "Manage domains, IPs, CIDR ranges and URLs with notes, authorization and exclusions.",
        "category": "Workspace", "kind": "targets", "settings": [],
    },
    {
        "id": "asset-inventory", "label": "Asset Inventory",
        "description": "Central deduplicated inventory of all discovered assets.",
        "category": "Workspace", "kind": "inventory", "settings": [],
    },
    {
        "id": "domain-intelligence", "label": "Domain Intelligence",
        "description": "WHOIS/RDAP registration data, dates, name servers, ASN and organization.",
        "category": "Intelligence", "kind": "scan",
        "settings": [
            _s("timeout", "Request timeout", "Timeout per RDAP/HTTP request in seconds.", "number", 10, "Performance"),
            _s("include_asn", "Include ASN lookup", "Resolve the domain and look up ASN and organization.", "checkbox", True, "Discovery"),
            _s("include_whois", "Include WHOIS fallback", "Query port 43 WHOIS when RDAP does not return registrar or date fields.", "checkbox", True, "Discovery"),
        ],
    },
    {
        "id": "certificate-intelligence", "label": "Certificate Intelligence",
        "description": "Discover TLS certificates, SAN entries, wildcards and linked hostnames.",
        "category": "Intelligence", "kind": "scan",
        "settings": [
            _s("port", "TLS port", "Port used for the TLS handshake.", "number", 443, "Discovery"),
            _s("timeout", "Request timeout", "Timeout per TLS connection in seconds.", "number", 8, "Performance"),
            _s("follow_san", "Extract SAN hostnames", "Add subject alternative names to the target inventory.", "checkbox", True, "Discovery"),
            _s("include_crtsh", "Query crt.sh certificates", "Query certificate transparency logs through crt.sh and subfinder CT sources.", "checkbox", True, "Discovery"),
            _s("max_names", "Maximum SAN names", "Upper limit of SAN hostnames to process per certificate.", "number", 200, "Performance"),
        ],
    },
    {
        "id": "dns-enumeration", "label": "DNS Enumeration",
        "description": "Query DNS records with TTL and responses.",
        "category": "DNS", "kind": "scan",
        "settings": [
            _s("record_types", "Record types", "Comma-separated DNS record types to query.", "text", "A,AAAA,MX,TXT,NS,SOA,CNAME,PTR", "Discovery"),
            _s("resolvers", "Resolvers", "Comma-separated DNS resolver IP addresses.", "text", "1.1.1.1,8.8.8.8", "Network"),
            _s("timeout", "DNS timeout", "Timeout per DNS query in seconds.", "number", 5, "Performance"),
        ],
    },
    {
        "id": "dns-resolution", "label": "DNS Resolution",
        "description": "Batch resolve hosts to IPv4 and IPv6 with response times.",
        "category": "DNS", "kind": "scan",
        "settings": [
            _s("ipv4", "Resolve IPv4 (A)", "Query A records.", "checkbox", True, "Discovery"),
            _s("ipv6", "Resolve IPv6 (AAAA)", "Query AAAA records.", "checkbox", True, "Discovery"),
            _s("resolvers", "Resolvers", "Comma-separated DNS resolver IP addresses.", "text", "1.1.1.1,8.8.8.8", "Network"),
            _s("timeout", "DNS timeout", "Timeout per DNS query in seconds.", "number", 3, "Performance"),
        ],
    },
    {
        "id": "network-discovery", "label": "Network Discovery",
        "description": "Host and port discovery with service identification and banners.",
        "category": "Network", "kind": "scan",
        "settings": [
            _s("top_ports", "Top ports (nmap)", "Number of top nmap ports to scan when nmap is selected.", "number", 1000, "Discovery"),
            _s("service_detection", "Service/version detection (nmap)", "Run nmap -sV service and version detection.", "checkbox", True, "Discovery"),
            _s("scripts", "NSE scripts (nmap)", "Optional nmap script names or categories, e.g. default,safe.", "text", "", "Discovery"),
            _s("ports", "Ports", "Comma-separated TCP ports to probe.", "textarea", DEFAULT_PORTS, "Discovery"),
            _s("timeout", "Connect timeout", "TCP connect timeout per port in seconds.", "number", 1.5, "Performance", validation_rules={"min": 0.2, "max": 30}),
            _s("concurrency", "Concurrency", "Maximum parallel port connections.", "number", 64, "Performance"),
            _s("banner_grab", "Collect banners", "Read a short service banner from open ports.", "checkbox", True, "Discovery"),
        ],
    },
    {
        "id": "service-discovery", "label": "Service Discovery",
        "description": "HTTP/HTTPS service discovery with redirects, headers, cookies and server info.",
        "category": "Web", "kind": "scan",
        "settings": [
            _s("schemes", "Schemes", "Comma-separated URL schemes to probe.", "text", "https,http", "Discovery"),
            _s("timeout", "Request timeout", "HTTP request timeout in seconds.", "number", 8, "Performance"),
            _s("follow_redirects", "Follow redirects", "Follow HTTP redirects and record the chain.", "checkbox", True, "Discovery"),
            _s("verify_tls", "Verify TLS certificates", "Validate TLS certificates during requests.", "checkbox", False, "Security"),
        ],
    },
    {
        "id": "content-discovery", "label": "Content Discovery",
        "description": "Discover directories, files, hidden paths, configuration and backup files.",
        "category": "Web", "kind": "scan",
        "settings": [
            _s("paths", "Paths wordlist", "One path per line or comma-separated.", "textarea", DEFAULT_CONTENT_PATHS, "Discovery"),
            _s("schemes", "Schemes", "Comma-separated URL schemes to probe.", "text", "https,http", "Discovery"),
            _s("interesting_status", "Interesting status codes", "Comma-separated HTTP status codes to report.", "text", "200,204,301,302,307,401,403,405,500", "Discovery"),
            _s("concurrency", "Concurrency", "Maximum parallel HTTP requests.", "number", 16, "Performance"),
            _s("timeout", "Request timeout", "HTTP request timeout in seconds.", "number", 5, "Performance"),
            _s("follow_redirects", "Follow redirects", "Follow HTTP redirects while probing.", "checkbox", False, "Discovery"),
        ],
    },
    {
        "id": "application-mapping", "label": "Application Mapping",
        "description": "Map pages, routes, endpoints, parameters, forms, uploads and downloads.",
        "category": "Web", "kind": "scan",
        "settings": [
            _s("schemes", "Schemes", "Comma-separated URL schemes to probe.", "text", "https,http", "Discovery"),
            _s("timeout", "Request timeout", "HTTP request timeout in seconds.", "number", 8, "Performance"),
            _s("max_pages", "Maximum pages", "Maximum number of pages to crawl per target.", "number", 20, "Performance"),
            _s("depth", "Crawl depth", "Maximum link depth to follow from the seed URL.", "number", 1, "Discovery"),
        ],
    },
    {
        "id": "api-discovery", "label": "API Discovery",
        "description": "Identify REST APIs, GraphQL, OpenAPI, Swagger and WebSocket endpoints.",
        "category": "Web", "kind": "scan",
        "settings": [
            _s("paths", "API paths", "One path per line or comma-separated.", "textarea", API_PATHS, "Discovery"),
            _s("schemes", "Schemes", "Comma-separated URL schemes to probe.", "text", "https,http", "Discovery"),
            _s("timeout", "Request timeout", "HTTP request timeout in seconds.", "number", 8, "Performance"),
            _s("detect_graphql", "GraphQL introspection", "Send a small introspection query to GraphQL endpoints.", "checkbox", True, "Discovery"),
        ],
    },
    {
        "id": "parameter-discovery", "label": "Parameter Discovery",
        "description": "Collect query, POST, JSON, route, header and cookie parameters with usage frequency.",
        "category": "Web", "kind": "scan",
        "settings": [
            _s("schemes", "Schemes", "Comma-separated URL schemes to probe.", "text", "https,http", "Discovery"),
            _s("include_forms", "Include form parameters", "Record parameter names from HTML forms.", "checkbox", True, "Discovery"),
            _s("include_json", "Include JSON fields", "Record JSON field names from API responses.", "checkbox", True, "Discovery"),
            _s("include_cookies", "Include cookies", "Record cookie names as parameters.", "checkbox", True, "Discovery"),
            _s("include_headers", "Include headers", "Record custom response headers as parameters.", "checkbox", True, "Discovery"),
            _s("wordlist", "Parameter wordlist", "One parameter name per line or comma-separated (used by Arjun for hidden parameter checks).", "textarea", PARAM_WORDS, "Discovery"),
            _s("timeout", "Request timeout", "HTTP request timeout in seconds.", "number", 8, "Performance"),
        ],
    },
    {
        "id": "authentication-surface", "label": "Authentication Surface",
        "description": "Map login, registration, password reset, session, JWT, OAuth and auth headers.",
        "category": "Web", "kind": "scan",
        "settings": [
            _s("paths", "Authentication paths", "One path per line or comma-separated.", "textarea", AUTH_PATHS, "Discovery"),
            _s("schemes", "Schemes", "Comma-separated URL schemes to probe.", "text", "https,http", "Discovery"),
            _s("timeout", "Request timeout", "HTTP request timeout in seconds.", "number", 8, "Performance"),
        ],
    },
    {
        "id": "security-configuration", "label": "Security Configuration",
        "description": "Collect security headers, cookie attributes, HSTS, CSP, CORS and cache headers.",
        "category": "Web", "kind": "scan",
        "settings": [
            _s("schemes", "Schemes", "Comma-separated URL schemes to probe.", "text", "https,http", "Discovery"),
            _s("timeout", "Request timeout", "HTTP request timeout in seconds.", "number", 8, "Performance"),
            _s("check_cors", "Check CORS headers", "Report CORS response headers.", "checkbox", True, "Discovery"),
            _s("include_cache", "Include cache headers", "Report cache related response headers.", "checkbox", True, "Discovery"),
        ],
    },
    {
        "id": "cloud-infrastructure", "label": "Cloud & Infrastructure",
        "description": "Identify CDN, cloud provider, storage endpoints, ASN and infrastructure metadata.",
        "category": "Intelligence", "kind": "scan",
        "settings": [
            _s("timeout", "Request timeout", "HTTP/RDAP timeout in seconds.", "number", 8, "Performance"),
        ],
    },
    {
        "id": "active-subdomain-discovery", "label": "Active Subdomain Discovery",
        "description": "Active subdomain enumeration and permutations with Amass, ShuffleDNS or built-in wordlist resolution.",
        "category": "DNS", "kind": "scan",
        "settings": [
            _s("wordlist", "Subdomain wordlist", "One subdomain prefix per line or comma-separated.", "textarea", SUBDOMAIN_WORDS, "Discovery"),
            _s("resolvers", "Resolvers", "Comma-separated DNS resolver IP addresses.", "text", "1.1.1.1,8.8.8.8", "Network"),
            _s("timeout", "DNS timeout", "Timeout per DNS query in seconds. External engines get a longer time budget.", "number", 5, "Performance"),
            _s("concurrency", "Concurrency", "Maximum parallel DNS lookups in built-in mode.", "number", 32, "Performance"),
        ],
    },
    {
        "id": "technology-detection", "label": "Technology Detection",
        "description": "Detect frameworks, servers, CMS and libraries with httpx and Wappalyzer fingerprints.",
        "category": "Web", "kind": "scan",
        "settings": [
            _s("schemes", "Schemes", "Comma-separated URL schemes to probe.", "text", "https,http", "Discovery"),
            _s("timeout", "Request timeout", "HTTP request timeout in seconds.", "number", 8, "Performance"),
            _s("technologies", "Detect technologies", "Run technology fingerprint detection.", "checkbox", True, "Discovery"),
        ],
    },
    {
        "id": "javascript-discovery", "label": "JavaScript Discovery",
        "description": "Discover JavaScript files and extract endpoints with Katana and LinkFinder.",
        "category": "Web", "kind": "scan",
        "settings": [
            _s("schemes", "Schemes", "Comma-separated URL schemes to probe.", "text", "https,http", "Discovery"),
            _s("depth", "Crawl depth", "Crawl depth for Katana JavaScript discovery.", "number", 2, "Discovery"),
            _s("timeout", "Request timeout", "HTTP request timeout in seconds.", "number", 8, "Performance"),
            _s("max_js", "Maximum JS files", "Upper limit of JavaScript files to analyze per run.", "number", 40, "Performance"),
            _s("extract_endpoints", "Extract endpoints", "Extract endpoint paths from JavaScript files.", "checkbox", True, "Discovery"),
        ],
    },
    {
        "id": "screenshot-collection", "label": "Screenshot Collection",
        "description": "Capture page screenshots and titles with Gowitness, with a built-in HTTP probe fallback.",
        "category": "Web", "kind": "scan",
        "settings": [
            _s("schemes", "Schemes", "Comma-separated URL schemes to probe.", "text", "https,http", "Discovery"),
            _s("timeout", "Page timeout", "Page load timeout in seconds.", "number", 20, "Performance"),
            _s("full_page", "Full page screenshots", "Capture the full page instead of the viewport only.", "checkbox", False, "Discovery"),
        ],
    },
    {
        "id": "tls-analysis", "label": "TLS Analysis",
        "description": "Analyze TLS certificates, protocols, cipher suites and known issues with testssl.sh or built-in TLS analysis.",
        "category": "Intelligence", "kind": "scan",
        "settings": [
            _s("port", "TLS port", "Port used for the TLS connection.", "number", 443, "Discovery"),
            _s("timeout", "Request timeout", "Timeout per TLS connection in seconds.", "number", 12, "Performance"),
            _s("include_weak", "Include protocol and cipher checks", "Report protocol version and cipher details.", "checkbox", True, "Discovery"),
        ],
    },
    {
        "id": "email-intelligence", "label": "Email Intelligence",
        "description": "Gather publicly exposed email addresses with theHarvester or built-in page and DNS collection.",
        "category": "Intelligence", "kind": "scan",
        "settings": [
            _s("sources", "Harvester sources", "Comma-separated theHarvester sources.", "text", "bing,duckduckgo", "Discovery"),
            _s("timeout", "Request timeout", "HTTP request timeout in seconds.", "number", 10, "Performance"),
            _s("max_emails", "Maximum emails", "Upper limit of email addresses to collect per domain.", "number", 100, "Performance"),
        ],
    },
    {
        "id": "historical-data", "label": "Historical Data",
        "description": "Collect historical URLs from archives with gau, waybackurls or the built-in Wayback CDX lookup.",
        "category": "Intelligence", "kind": "scan",
        "settings": [
            _s("include_subdomains", "Include subdomains", "Include historical URLs for subdomains.", "checkbox", True, "Discovery"),
            _s("max_urls", "Maximum URLs", "Upper limit of historical URLs per run.", "number", 1000, "Performance"),
            _s("timeout", "Request timeout", "Archive request timeout in seconds.", "number", 30, "Performance"),
        ],
    },
    {
        "id": "routing-traceroute", "label": "Routing / Traceroute",
        "description": "Trace network paths and record intermediate hops with traceroute/tracert.",
        "category": "Network", "kind": "scan",
        "settings": [
            _s("timeout", "Request timeout", "Traceroute timeout in seconds.", "number", 60, "Performance"),
        ],
    },
    {
        "id": "udp-port-discovery", "label": "UDP Port Discovery",
        "description": "Discover open UDP services with nmap, unicornscan, masscan or built-in UDP probes.",
        "category": "Network", "kind": "scan",
        "settings": [
            _s("ports", "UDP ports", "Comma-separated UDP ports to probe.", "text",
               "53,67,68,69,123,137,138,161,162,500,514,1900,4500,5353", "Discovery"),
            _s("timeout", "Probe timeout", "Timeout per UDP probe in seconds.", "number", 3, "Performance"),
            _s("concurrency", "Concurrency", "Maximum parallel UDP probes in built-in mode.", "number", 32, "Performance"),
        ],
    },
    {
        "id": "version-detection", "label": "Service / Version Detection",
        "description": "Identify service products and versions with nmap -sV, httpx, whatweb or header analysis.",
        "category": "Network", "kind": "scan",
        "settings": [
            _s("ports", "Ports", "Comma-separated ports for nmap version detection.", "text",
               "21,22,25,80,110,143,443,445,3306,3389,5432,8080", "Discovery"),
            _s("schemes", "Schemes", "Comma-separated URL schemes to probe with HTTP engines.", "text", "https,http", "Discovery"),
            _s("timeout", "Request timeout", "Timeout per request in seconds.", "number", 8, "Performance"),
        ],
    },
    {
        "id": "banner-grabbing", "label": "Banner Grabbing",
        "description": "Collect service banners with nmap, netcat, httpx, openssl, curl or TCP probes.",
        "category": "Network", "kind": "scan",
        "settings": [
            _s("ports", "Ports", "Comma-separated ports to grab banners from.", "textarea", DEFAULT_PORTS, "Discovery"),
            _s("schemes", "Schemes", "Comma-separated URL schemes for HTTP engines.", "text", "https,http", "Discovery"),
            _s("timeout", "Timeout", "Connect and read timeout in seconds.", "number", 3, "Performance"),
        ],
    },
    {
        "id": "protocol-detection", "label": "Protocol Detection",
        "description": "Detect service protocols with nmap, httpx, tlsx or banner analysis.",
        "category": "Network", "kind": "scan",
        "settings": [
            _s("ports", "Ports", "Comma-separated ports to inspect.", "text",
               "21,22,25,53,80,110,143,443,445,993,995,3306,5432,6379,8080", "Discovery"),
            _s("schemes", "Schemes", "Comma-separated URL schemes for HTTP and TLS engines.", "text", "https,http", "Discovery"),
            _s("timeout", "Timeout", "Timeout per probe in seconds.", "number", 5, "Performance"),
        ],
    },
    {
        "id": "os-detection", "label": "OS Detection",
        "description": "Detect operating systems with nmap -O, p0f, xprobe2 or banner heuristics.",
        "category": "Network", "kind": "scan",
        "settings": [
            _s("top_ports", "Top ports (nmap)", "Number of top ports scanned before OS detection.", "number", 100, "Discovery"),
            _s("timeout", "Timeout", "OS detection timeout in seconds.", "number", 60, "Performance"),
        ],
    },
    {
        "id": "certificate-enumeration", "label": "Certificate Enumeration",
        "description": "Enumerate TLS certificates and SANs with tlsx, openssl, sslyze or a built-in TLS handshake.",
        "category": "Network", "kind": "scan",
        "settings": [
            _s("port", "TLS port", "Port used for the TLS handshake.", "number", 443, "Discovery"),
            _s("timeout", "Timeout", "Timeout per TLS connection in seconds.", "number", 10, "Performance"),
            _s("follow_san", "Extract SAN hostnames", "Add subject alternative names to the target inventory.", "checkbox", True, "Discovery"),
        ],
    },
    {
        "id": "http-service-enumeration", "label": "HTTP Service Enumeration",
        "description": "Enumerate HTTP services, titles, headers, technologies and endpoints with httpx, nmap or katana.",
        "category": "Network", "kind": "scan",
        "settings": [
            _s("schemes", "Schemes", "Comma-separated URL schemes to probe.", "text", "https,http", "Discovery"),
            _s("timeout", "Request timeout", "HTTP request timeout in seconds.", "number", 8, "Performance"),
            _s("follow_redirects", "Follow redirects", "Follow HTTP redirects while probing.", "checkbox", True, "Discovery"),
        ],
    },
    {
        "id": "vhost-discovery", "label": "Virtual Host Discovery",
        "description": "Find name-based virtual hosts with httpx, ffuf, gobuster, vhostscan or host header comparison.",
        "category": "Network", "kind": "scan",
        "settings": [
            _s("wordlist", "Hostname wordlist", "One hostname prefix per line or comma-separated.", "textarea",
               "www,api,admin,dev,staging,test,portal,app,mail,cdn,static,mobile,vpn,internal", "Discovery"),
            _s("schemes", "Schemes", "Comma-separated URL schemes to probe.", "text", "https,http", "Discovery"),
            _s("timeout", "Request timeout", "HTTP request timeout in seconds.", "number", 6, "Performance"),
            _s("concurrency", "Concurrency", "Maximum parallel requests.", "number", 16, "Performance"),
        ],
    },
    {
        "id": "reverse-dns", "label": "Reverse DNS",
        "description": "Resolve IP addresses to hostnames with dnsx, dig, host, nslookup or built-in PTR queries.",
        "category": "Network", "kind": "scan",
        "settings": [
            _s("resolvers", "Resolvers", "Comma-separated DNS resolver IP addresses.", "text", "1.1.1.1,8.8.8.8", "Network"),
            _s("timeout", "DNS timeout", "Timeout per PTR query in seconds.", "number", 5, "Performance"),
        ],
    },
    {
        "id": "latency-analysis", "label": "Latency Analysis",
        "description": "Measure response times and packet loss with fping, nmap, hping3 or TCP connect timing.",
        "category": "Network", "kind": "scan",
        "settings": [
            _s("count", "Probe count", "Number of probes per host.", "number", 3, "Discovery"),
            _s("timeout", "Timeout", "Timeout per probe in seconds.", "number", 5, "Performance"),
        ],
    },
    {
        "id": "network-fingerprinting", "label": "Network Fingerprinting",
        "description": "Fingerprint hosts, services and technologies with nmap, p0f, xprobe2, whatweb or built-in HTTP probing.",
        "category": "Network", "kind": "scan",
        "settings": [
            _s("schemes", "Schemes", "Comma-separated URL schemes to probe.", "text", "https,http", "Discovery"),
            _s("top_ports", "Top ports (nmap)", "Number of top nmap ports for service fingerprints.", "number", 100, "Discovery"),
            _s("timeout", "Timeout", "Timeout per probe in seconds.", "number", 8, "Performance"),
        ],
    },
    {
        "id": "service-fingerprinting", "label": "Service Fingerprinting",
        "description": "Fingerprint services and versions with nmap, httpx, tlsx, whatweb or built-in probes.",
        "category": "Network", "kind": "scan",
        "settings": [
            _s("schemes", "Schemes", "Comma-separated URL schemes to probe.", "text", "https,http", "Discovery"),
            _s("port", "TLS port", "Port used for TLS fingerprinting.", "number", 443, "Discovery"),
            _s("timeout", "Timeout", "Timeout per probe in seconds.", "number", 8, "Performance"),
        ],
    },
    {
        "id": "passive-network-intelligence", "label": "Passive Network Intelligence",
        "description": "Collect passive network intelligence from Shodan, Censys, FOFA, Netlas, ZoomEye, LeakIX or built-in DNS and PTR data.",
        "category": "Network", "kind": "scan",
        "settings": [
            _s("timeout", "Timeout", "Timeout per lookup in seconds.", "number", 10, "Performance"),
        ],
    },
    {
        "id": "smb-enumeration", "label": "SMB Enumeration",
        "description": "Enumerate SMB shares, users and OS details with enum4linux-ng, smbclient or nmap.",
        "category": "Network", "kind": "scan",
        "settings": [
            _s("ports", "Ports", "Comma-separated SMB ports.", "text", "445,139", "Discovery"),
            _s("timeout", "Timeout", "Timeout per SMB probe in seconds.", "number", 15, "Performance"),
        ],
    },
    {
        "id": "snmp-enumeration", "label": "SNMP Enumeration",
        "description": "Enumerate SNMP system details and OIDs with snmpwalk or nmap.",
        "category": "Network", "kind": "scan",
        "settings": [
            _s("community", "Community string", "SNMP community string.", "text", "public", "Discovery"),
            _s("ports", "Ports", "SNMP ports to probe.", "text", "161", "Discovery"),
            _s("timeout", "Timeout", "Timeout per SNMP probe in seconds.", "number", 15, "Performance"),
        ],
    },
    {
        "id": "ldap-enumeration", "label": "LDAP Enumeration",
        "description": "Enumerate LDAP root DSE and directory entries with ldapsearch or nmap.",
        "category": "Network", "kind": "scan",
        "settings": [
            _s("base_dn", "Base DN", "Optional LDAP base distinguished name.", "text", "", "Discovery"),
            _s("ports", "Ports", "Comma-separated LDAP ports.", "text", "389,636", "Discovery"),
            _s("timeout", "Timeout", "Timeout per LDAP probe in seconds.", "number", 15, "Performance"),
        ],
    },
    {
        "id": "rpc-enumeration", "label": "RPC Enumeration",
        "description": "Enumerate RPC endpoints, programs and domain users with rpcclient, rpcinfo or nmap.",
        "category": "Network", "kind": "scan",
        "settings": [
            _s("ports", "Ports", "RPC ports to probe.", "text", "111", "Discovery"),
            _s("timeout", "Timeout", "Timeout per RPC probe in seconds.", "number", 15, "Performance"),
        ],
    },
    {
        "id": "database-enumeration", "label": "Database Enumeration",
        "description": "Identify database services and versions with nmap, mysql, psql, mongosh, redis-cli or built-in probes.",
        "category": "Network", "kind": "scan",
        "settings": [
            _s("ports", "Ports", "Comma-separated database ports.", "text",
               "3306,5432,1433,1521,27017,6379,9200,11211", "Discovery"),
            _s("timeout", "Timeout", "Timeout per database probe in seconds.", "number", 15, "Performance"),
        ],
    },
    {
        "id": "remote-access-enumeration", "label": "Remote Access Enumeration",
        "description": "Inspect SSH, RDP, VNC and WinRM services with nmap, ssh-audit, rdp-sec-check or built-in probes.",
        "category": "Network", "kind": "scan",
        "settings": [
            _s("ports", "Ports", "Comma-separated remote access ports.", "text", "22,23,3389,5900,5985,5986", "Discovery"),
            _s("timeout", "Timeout", "Timeout per remote access probe in seconds.", "number", 15, "Performance"),
        ],
    },
    {
        "id": "asset-relationships", "label": "Asset Relationships",
        "description": "Interactive relationship view between domains, subdomains, IPs, services, technologies, URLs, APIs and certificates.",
        "category": "Workspace", "kind": "relationships", "settings": [],
    },
    {
        "id": "recon-statistics", "label": "Recon Statistics",
        "description": "Live statistics for assets, DNS records, certificates, services, APIs and recon runs.",
        "category": "Workspace", "kind": "statistics", "settings": [],
    },
    {
        "id": "recon-history", "label": "Recon History",
        "description": "Complete execution history with re-run, compare, export and delete.",
        "category": "Workspace", "kind": "history", "settings": [],
    },
    {
        "id": "feed-results", "label": "Feed Results",
        "description": "Forward selected, filtered or full result sets to another recon capability.",
        "category": "Workspace", "kind": "feed", "settings": [],
    },
]

_CAP_BY_ID = {c["id"]: c for c in CAPABILITIES}


def list_capabilities() -> list[dict[str, Any]]:
    """Return capability definitions with engine options and availability."""
    out: list[dict[str, Any]] = []
    for cap in CAPABILITIES:
        item = dict(cap)
        engines = rb.capability_engine_info(cap["id"])
        engine_ids = rb.CAPABILITY_ENGINES.get(cap["id"], [])
        if engine_ids:
            settings = list(cap.get("settings") or [])
            if not any(s.get("id") == "engine" for s in settings):
                settings.insert(0, _s(
                    "engine", "Engine",
                    "Engine for this capability. Auto uses the first installed recommended engine and falls back to the built-in implementation.",
                    "select", "auto", "Engine",
                    validation_rules={"options": ["auto", *engine_ids, "builtin"]},
                ))
            item["settings"] = settings
        item["engines"] = engines
        out.append(item)
    return out


def get_capability(cap_id: str) -> dict[str, Any] | None:
    return _CAP_BY_ID.get(cap_id)


def capability_ids() -> list[str]:
    return [c["id"] for c in CAPABILITIES]


# Shared mapping from recon run kinds (engine names persisted as source kind)
# to capability ids. A run kind not present maps to itself.
RUN_KIND_TO_CAP: dict[str, str] = {"subfinder": "passive-subdomain-discovery"}
_RUN_KIND_TO_CAP = RUN_KIND_TO_CAP
RUN_KIND_TO_CAPABILITY = RUN_KIND_TO_CAP
RUN_KIND_TO_CAPABILITY_MAP = RUN_KIND_TO_CAP


def cap_for_run_kind(kind: str) -> str:
    return RUN_KIND_TO_CAP.get(str(kind or ""), str(kind or ""))


# ---------------------------------------------------------------------------
# Small parsing helpers
# ---------------------------------------------------------------------------

def _host_of(value: str) -> str:
    v = (value or "").strip()
    if not v:
        return ""
    if "://" in v:
        try:
            return (urlsplit(v).hostname or "").lower().rstrip(".")
        except Exception:
            return ""
    if "/" in v:
        v = v.split("/", 1)[0]
    if v.startswith("["):
        end = v.find("]")
        if end != -1:
            v = v[1:end]
    elif v.count(":") == 1:
        v = v.split(":", 1)[0]
    elif ":" in v:
        # IPv6 with an explicit port, e.g. ::1:8080
        head, _, tail = v.rpartition(":")
        if tail.isdigit() and head and ":" in head:
            v = head
    return v.lower().rstrip(".")


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _split_list(value: Any, default: str = "") -> list[str]:
    if isinstance(value, (list, tuple)):
        return [str(x).strip() for x in value if str(x).strip()]
    text = str(value if value is not None else default)
    return [x.strip() for x in re.split(r"[,\n\r]+", text) if x.strip()]


def _scheme_urls(target: str, schemes: list[str]) -> list[str]:
    t = (target or "").strip()
    if not t:
        return []
    if "://" in t:
        return [t.rstrip("/")]
    host = _host_of(t)
    if not host:
        return []
    return [f"{s}://{host}" for s in schemes]


def _base_domain(host: str) -> str:
    parts = [p for p in (host or "").lower().split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if ".".join(parts[-2:]) in SECOND_LEVEL_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _scope_roots(targets: list[str]) -> set[str]:
    roots: set[str] = set()
    for tgt in targets:
        host = _host_of(tgt)
        if not host:
            continue
        roots.add(host)
        if not _is_ip(host) and host.count(".") > 1:
            roots.add(_base_domain(host))
    return roots


def _in_scope(url: str, roots: set[str]) -> bool:
    host = _host_of(url)
    if not host:
        return False
    if not roots or host in roots:
        return True
    return any(host.endswith("." + root) for root in roots)


def _redact_headers(headers: Any) -> dict:
    out: dict[str, str] = {}
    for k, v in (headers or {}).items():
        lk = str(k).lower()
        if lk in SENSITIVE_HEADERS:
            out[lk] = "sha256:" + hashlib.sha256(str(v).encode("utf-8", "replace")).hexdigest()[:16]
        else:
            out[lk] = str(v)[:2000]
    return out


def _parse_set_cookie(value: str) -> list[dict]:
    out: list[dict] = []
    for line in str(value or "").splitlines():
        line = line.strip()
        if not line or "=" not in line:
            continue
        first = line.split(";", 1)[0]
        name, _, val = first.partition("=")
        attrs: dict[str, str] = {}
        for part in line.split(";")[1:]:
            p = part.strip()
            if not p:
                continue
            if "=" in p:
                k, _, v = p.partition("=")
                attrs[k.strip().lower()] = v.strip()
            else:
                attrs[p.lower()] = ""
        out.append({"name": name.strip(), "value": val.strip(), "attrs": attrs})
    return out


def _detect_technologies(headers: dict, body: str) -> list[dict]:
    out: list[dict] = []
    seen: set[str] = set()

    def add(name: str, category: str = "framework", version: str = "") -> None:
        key = name.lower()
        if not key or key in seen:
            return
        seen.add(key)
        out.append({"name": name, "category": category, "version": version})

    server = str(headers.get("server", "") or "")
    if server:
        m = re.search(r"(?i)([a-z0-9_\-]+)/([0-9][0-9a-z\.\-_]*)", server)
        if m:
            add(m.group(1), "web-server", m.group(2))
        else:
            first = server.strip().split()[0].split("/")[0]
            if first:
                add(first, "web-server")
    powered = str(headers.get("x-powered-by", "") or "")
    for item in re.split(r",", powered):
        item = item.strip()
        if not item:
            continue
        m = re.match(r"^([A-Za-z0-9_.\-]+)/?([0-9][0-9a-z\.\-_]*)?$", item)
        if m:
            add(m.group(1), "framework", m.group(2) or "")
    low = (body or "").lower()
    for name, category, marker in (
        ("WordPress", "cms", "wp-content"), ("Drupal", "cms", "drupal"),
        ("Joomla", "cms", "joomla"), ("Shopify", "cms", "shopify"),
        ("React", "framework", "react"), ("Next.js", "framework", "__next_data__"),
        ("Vue.js", "framework", "vue"), ("Angular", "framework", "ng-version"),
        ("jQuery", "library", "jquery"), ("Bootstrap", "ui", "bootstrap"),
        ("Laravel", "framework", "laravel"), ("Django", "framework", "csrfmiddlewaretoken"),
        ("GraphQL", "api", "__schema"),
    ):
        if marker in low:
            add(name, category)
    return out


def _parse_der_cert(der: bytes) -> dict:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization

    cert = x509.load_der_x509_certificate(der)
    sans: list[str] = []
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        sans = [str(x) for x in ext.get_values_for_type(x509.DNSName)]
    except Exception:
        pass
    try:
        sig_alg = cert.signature_algorithm_oid._name  # noqa: SLF001
    except Exception:
        sig_alg = cert.signature_algorithm_oid.dotted_string
    return {
        "serial": str(cert.serial_number),
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "sans": sorted(set(sans)),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "sha256": cert.fingerprint(hashes.SHA256()).hex(),
        "pem": cert.public_bytes(serialization.Encoding.PEM).decode("ascii", errors="replace"),
        "signature_algorithm": sig_alg,
    }


async def _resolve_ips(host: str, timeout: float = 5.0) -> list[str]:
    if _is_ip(host):
        return [host]
    try:
        infos = await asyncio.wait_for(
            asyncio.to_thread(socket.getaddrinfo, host, None), timeout=timeout
        )
    except Exception:
        return []
    out: list[str] = []
    for _family, _type, _proto, _canon, sockaddr in infos or []:
        ip = sockaddr[0]
        if ip not in out:
            out.append(ip)
    return out


def _dns_resolver(settings: dict, default_resolvers: str = "1.1.1.1,8.8.8.8"):
    import dns.resolver

    servers = _split_list(settings.get("resolvers"), default_resolvers) or [default_resolvers.split(",")[0]]
    q = dns.resolver.Resolver(configure=False)
    q.nameservers = servers
    timeout = float(settings.get("dns_timeout") or settings.get("timeout") or 5)
    q.timeout = timeout
    q.lifetime = timeout
    return q


def _dns_query(host: str, rtype: str, settings: dict,
               default_resolvers: str = "1.1.1.1,8.8.8.8") -> tuple[list[tuple[str, int]], str | None]:
    try:
        q = _dns_resolver(settings, default_resolvers)
        ans = q.resolve(host, rtype, raise_on_no_answer=False)
        out: list[tuple[str, int]] = []
        if ans.rrset is not None:
            ttl = int(getattr(ans.rrset, "ttl", 0) or 0)
            for r in ans:
                out.append((r.to_text(), ttl))
        return out, None
    except Exception as exc:
        return [], str(exc)


async def _peer_certificate(host: str, port: int, timeout: float) -> tuple[bytes, int]:
    def _fetch() -> tuple[bytes, int]:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                der = ss.getpeercert(binary_form=True) or b""
                chain_len = 1 if der else 0
                try:
                    chain = ss.get_verified_chain() or ss.get_unverified_chain() or []
                    chain_len = len(chain) or chain_len
                except Exception:
                    pass
                return der, chain_len

    return await asyncio.to_thread(_fetch)


# ---------------------------------------------------------------------------
# Recorder: immediate persistence with source attribution
# ---------------------------------------------------------------------------

class Recorder:
    def __init__(self, db: Database, program_id: int, cap_id: str, run_id: str, query: str):
        self.db = db
        self.program_id = program_id
        self.cap_id = cap_id
        self.run_id = run_id
        self.query = query
        self.source_id: int | None = None
        self.count = 0
        self.seq = 0
        self.errors: list[str] = []
        self.started = time.time()
        self._excluded: list[str] | None = None

    def start(self) -> int | None:
        try:
            self.source_id = self.db.create_recon_source(
                self.program_id, self.cap_id, self.query,
                status="running", run_id=self.run_id,
            )
        except Exception:
            self.source_id = None
        return self.source_id

    def finish(self, status: str = "completed") -> None:
        if self.source_id is None:
            return
        try:
            self.db.finish_recon_source(
                self.source_id, status, self.count,
                error="; ".join(self.errors[:5]),
            )
        except Exception:
            pass

    def _excluded_values(self) -> list[str]:
        if self._excluded is None:
            try:
                rows = self.db.list_targets(self.program_id, limit=2000)
            except Exception:
                rows = []
            self._excluded = [
                str(r.get("value") or "").lower().rstrip(".")
                for r in rows if (r.get("metadata") or {}).get("excluded")
            ]
        return self._excluded

    def is_excluded(self, target: str) -> bool:
        host = _host_of(target)
        raw = (target or "").strip().lower()
        for ex in self._excluded_values():
            if not ex:
                continue
            if raw == ex or host == ex or host.endswith("." + ex):
                return True
        return False

    def upsert_target(self, value: str, type_: str = "subdomain") -> int | None:
        try:
            value = (value or "").strip()
            if not value:
                return None
            if type_ in ("domain", "subdomain") and not valid_hostname(value):
                return None
            result = self.db.upsert_target(self.program_id, value, type_)
            # Relate every subdomain to its parent domain (safety net for the
            # correlation graph even when a runner forgets to do it explicitly).
            if type_ == "subdomain" and "." in value and not _is_ip(value):
                parent = _base_domain(value)
                norm = value.lower().rstrip(".")
                if parent and parent != norm:
                    try:
                        self.db.upsert_target(self.program_id, parent, "domain")
                    except Exception:
                        pass
                    self.relate("subdomain", value, "domain", parent, "child_of")
            return result
        except Exception:
            return None

    def relate(self, src_type: str, src_value: str, dst_type: str, dst_value: str, relation: str) -> None:
        try:
            if src_value and dst_value:
                self.db.relate(self.program_id, src_type, str(src_value), dst_type, str(dst_value), relation)
        except Exception:
            pass

    def intel(self, asset_value: str, kind: str, data: dict, confidence: float = 70) -> None:
        try:
            self.db.record_intel(self.program_id, str(asset_value), kind, self.cap_id, int(confidence), data or {})
        except Exception:
            pass

    def timeline(self, asset_value: str, event: str) -> None:
        try:
            self.db.add_timeline(self.program_id, str(asset_value), event, source=self.cap_id)
        except Exception:
            pass

    def finding(self, value: Any, *, kind: str = "asset", target: str = "",
                source: str = "", confidence: float = 0.7,
                details: dict | None = None, summary: str = "") -> dict:
        self.seq += 1
        self.count += 1
        payload = {
            "id": f"{self.cap_id}-{self.seq}",
            "value": str(value),
            "kind": kind,
            "type": kind,
            "target": target,
            "source": source or self.cap_id,
            "confidence": confidence,
            "time": _now(),
            "details": details or {},
            "summary": summary,
        }
        if self.source_id is not None:
            try:
                self.db.record_recon_result(self.source_id, str(value), confidence, raw=payload)
            except Exception:
                pass
        self.intel(str(value), kind, details or {}, confidence * 100)
        self.timeline(str(value), f"{self.cap_id}_discovered")
        return payload

    @staticmethod
    def log_event(line: str) -> dict:
        return {"event": "log", "line": line}


# ---------------------------------------------------------------------------
# Runners
# ---------------------------------------------------------------------------

def _whois_lookup(domain: str, timeout: float = 5.0) -> dict[str, Any]:
    """Minimal port 43 WHOIS lookup used as a fallback when RDAP is incomplete."""
    def query(server: str, q: str) -> str:
        sock = socket.create_connection((server, 43), timeout=timeout)
        try:
            sock.sendall((q + "\r\n").encode("ascii", "ignore"))
            chunks: list[bytes] = []
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
            return b"".join(chunks).decode("utf-8", "replace")
        finally:
            try:
                sock.close()
            except Exception:
                pass

    result: dict[str, Any] = {}
    try:
        first = query("whois.iana.org", domain)
        match = re.search(r"(?im)^whois:\s*(\S+)", first)
        server = match.group(1).strip() if match else "whois.verisign-grs.com"
        text = query(server, ("domain " if server != "whois.verisign-grs.com" else "=") + domain)
        nameservers: list[str] = []
        statuses: list[str] = []
        for line in text.splitlines():
            if ":" not in line:
                continue
            key, _, value = line.partition(":")
            key = key.strip().lower()
            value = value.strip()
            if not value:
                continue
            if key in ("registrar", "sponsoring registrar"):
                result.setdefault("registrar", value)
            elif key in ("creation date", "created", "registered on", "registration time"):
                result.setdefault("registration_date", value)
            elif key in ("registry expiry date", "expiry date", "expiration date", "expiration time", "paid-till"):
                result.setdefault("expiration_date", value)
            elif key in ("updated date", "last updated", "last-modified", "changed"):
                result.setdefault("last_changed", value)
            elif key in ("name server", "nserver", "nameservers"):
                ns = value.split()[0].rstrip(".")
                if ns and ns not in nameservers:
                    nameservers.append(ns)
            elif key == "domain status":
                st = value.split()[0]
                if st and st not in statuses:
                    statuses.append(st)
            elif key in ("registrant organization", "org", "organization", "registrant org"):
                result.setdefault("organization", value)
        if nameservers:
            result["nameservers"] = nameservers
        if statuses:
            result["domain_status"] = statuses
    except Exception:
        return {}
    return result


async def _run_domain_intelligence(rec: Recorder, targets: list[str], settings: dict) -> AsyncIterator[dict]:
    from .domain_intel import parse_rdap

    timeout = float(settings.get("timeout") or 10)
    include_asn = bool(settings.get("include_asn", True))
    include_whois = bool(settings.get("include_whois", True))
    async with httpx.AsyncClient(timeout=timeout, headers={"User-Agent": USER_AGENT}) as client:
        for tgt in targets:
            host = _host_of(tgt)
            if not host:
                yield rec.log_event(f"Skipping invalid target: {tgt}")
                continue
            domain = _base_domain(host)
            rec.upsert_target(domain, "domain")
            if host and host != domain and not _is_ip(host):
                rec.upsert_target(host, "subdomain")
                rec.relate("subdomain", host, "domain", domain, "child_of")
            yield rec.log_event(f"Looking up RDAP registration data for {domain}")
            rdap: dict = {}
            try:
                res = await client.get(f"https://rdap.org/domain/{domain}")
                if res.status_code == 200:
                    rdap = parse_rdap(res.json())
                else:
                    yield rec.log_event(f"RDAP returned HTTP {res.status_code} for {domain}")
            except Exception as exc:
                rec.errors.append(str(exc))
                yield rec.log_event(f"RDAP lookup failed for {domain}: {exc}")

            events = rdap.get("events") or []
            dates = {
                str(e.get("action") or "").lower(): str(e.get("date") or "")
                for e in events if isinstance(e, dict)
            }
            registered = dates.get("registration") or dates.get("registered") or ""
            expires = dates.get("expiration") or dates.get("expiry") or ""
            changed = dates.get("last changed") or dates.get("last update of rdap database") or ""
            nameservers = list(rdap.get("nameservers") or [])
            statuses = list(rdap.get("statuses") or [])
            whois_data: dict[str, Any] = {}
            if include_whois and not _is_ip(domain) and (
                not rdap.get("registrar") or not registered or not expires or not nameservers
            ):
                whois_data = await asyncio.to_thread(_whois_lookup, domain, min(timeout, 6.0))
                if whois_data:
                    yield rec.log_event(f"WHOIS returned fallback metadata for {domain}")
                    registered = registered or str(whois_data.get("registration_date") or "")
                    expires = expires or str(whois_data.get("expiration_date") or "")
                    changed = changed or str(whois_data.get("last_changed") or "")
                    if not nameservers:
                        nameservers = list(whois_data.get("nameservers") or [])
                    if not statuses:
                        statuses = list(whois_data.get("domain_status") or [])
                    if not rdap.get("registrar") and whois_data.get("registrar"):
                        rdap["registrar"] = whois_data["registrar"]
                    if not rdap.get("registrant_org") and whois_data.get("organization"):
                        rdap["registrant_org"] = whois_data["organization"]
            ips = await _resolve_ips(host, timeout=timeout)
            asn = ""
            org = str(rdap.get("registrant_org") or "")
            if include_asn and ips:
                try:
                    r2 = await client.get(f"https://ipinfo.io/{ips[0]}/json")
                    if r2.status_code == 200:
                        info = r2.json() or {}
                        raw_org = str(info.get("org") or "")
                        if raw_org:
                            m = re.match(r"^(AS\d+)\s+(.*)$", raw_org)
                            if m:
                                asn, org = m.group(1), m.group(2)
                            else:
                                org = raw_org
                except Exception:
                    pass
            if rdap:
                try:
                    rec.db.record_whois(rec.program_id, domain, rdap, source="rdap", confidence=90)
                except Exception:
                    pass
            for ns in nameservers:
                rec.upsert_target(ns, "subdomain")
                rec.relate("domain", domain, "nameserver", ns, "has_nameserver")
            for ip in ips:
                rec.upsert_target(ip, "ip")
                rec.relate("domain", domain, "ip", ip, "resolves_to")
            details = {
                "domain": domain,
                "registrar": rdap.get("registrar", ""),
                "organization": rdap.get("registrant_org", ""),
                "country": rdap.get("registrant_country", ""),
                "registration_date": registered,
                "expiration_date": expires,
                "last_changed": changed,
                "nameservers": nameservers,
                "domain_status": statuses,
                "asn": asn,
                "as_org": org,
                "ips": ips,
                "abuse_email": rdap.get("abuse_email", ""),
                "whois_fallback": bool(whois_data),
            }
            rec.timeline(domain, "whois_collected")
            yield {"event": "finding", "data": rec.finding(
                domain, kind="domain_intel", target=tgt, source="rdap",
                confidence=0.9, details=details,
                summary=f"{domain} | registrar={details['registrar'] or '-'} | expires={expires or '-'}",
            )}


async def _run_certificate_intelligence(rec: Recorder, targets: list[str], settings: dict) -> AsyncIterator[dict]:
    port = int(settings.get("port") or 443)
    timeout = float(settings.get("timeout") or 8)
    follow_san = bool(settings.get("follow_san", True))
    max_names = int(settings.get("max_names") or 200)
    include_crtsh = bool(settings.get("include_crtsh", True))
    seen_san: set[str] = set()
    engine_id, engine_bin, notes = rb.resolve_recon_engine("certificate-intelligence", settings)
    for note in notes:
        yield rec.log_event(note)
    if include_crtsh:
        ct_seen: dict[str, str] = {}
        for tgt in targets:
            host = _host_of(tgt)
            if not host or _is_ip(host):
                continue
            domain = _base_domain(host) if host.count(".") > 1 else host
            ct_names: list[tuple[str, str]] = []
            yield rec.log_event(f"Querying crt.sh certificate transparency logs for {domain}")
            try:
                async with httpx.AsyncClient(timeout=min(max(timeout, 6.0), 15.0), headers={"User-Agent": USER_AGENT}) as client:
                    res = await client.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"})
                    if res.status_code == 200:
                        entries = res.json()
                        if isinstance(entries, list):
                            for entry in entries:
                                if not isinstance(entry, dict):
                                    continue
                                blob = str(entry.get("name_value") or "") + "\n" + str(entry.get("common_name") or "")
                                for raw_name in blob.splitlines():
                                    nm = raw_name.strip().lower().rstrip(".")
                                    if nm and "*" not in nm and valid_hostname(nm):
                                        ct_names.append((nm, "crtsh"))
                    else:
                        yield rec.log_event(f"crt.sh returned HTTP {res.status_code} for {domain}")
            except Exception as exc:
                rec.errors.append(f"crt.sh {domain}: {exc}")
                yield rec.log_event(f"crt.sh query failed for {domain}: {exc}")
            if engine_id == "subfinder" and engine_bin:
                yield rec.log_event(f"Querying CT sources with subfinder for {domain}")
                hosts, note = await rb.run_subfinder(
                    engine_bin, domain, sources="crtsh",
                    timeout=min(60.0, max(20.0, timeout * 4)),
                )
                if note:
                    yield rec.log_event(note)
                for nm in hosts:
                    if nm != domain and nm.endswith("." + domain):
                        ct_names.append((nm, "subfinder_ct"))
            added = 0
            for nm, src in ct_names:
                if nm in ct_seen:
                    continue
                ct_seen[nm] = src
                added += 1
                rec.upsert_target(nm, "subdomain" if nm.count(".") > 1 else "domain")
                rec.relate("domain", domain, "subdomain", nm, "certificate_transparency")
                yield {"event": "finding", "data": rec.finding(
                    nm, kind="san_hostname", target=domain, source=src, confidence=0.8,
                    details={"host": nm, "san": nm, "related_domain": domain,
                             "source": "crt.sh" if src == "crtsh" else "subfinder_ct"},
                    summary=f"CT log hostname: {nm}",
                )}
            yield rec.log_event(f"Certificate transparency returned {added} hostname(s) for {domain}")
    for tgt in targets:
        host = _host_of(tgt)
        if not host:
            continue
        rec.upsert_target(host, "subdomain" if host.count(".") > 1 else "domain")
        if host.count(".") > 1:
            _base = _base_domain(host)
            rec.upsert_target(_base, "domain")
            rec.relate("subdomain", host, "domain", _base, "child_of")
        yield rec.log_event(f"Fetching TLS certificate from {host}:{port}")
        der = b""
        chain_len = 0
        engine_label = "tls"
        if engine_id == "openssl" and engine_bin:
            yield rec.log_event(f"Fetching TLS certificate from {host}:{port} with openssl")
            info, note = await rb.run_openssl(engine_bin, host, port, timeout=timeout)
            if note:
                yield rec.log_event(note)
            der = info.get("der") or b""
            chain_len = int(info.get("chain_length") or (1 if der else 0))
            engine_label = "openssl"
        if not der:
            try:
                der, chain_len = await _peer_certificate(host, port, timeout)
            except Exception as exc:
                rec.errors.append(f"{host}: {exc}")
                yield rec.log_event(f"TLS handshake failed for {host}:{port}: {exc}")
                continue
        try:
            if not der:
                raise RuntimeError("no certificate returned")
            cert = _parse_der_cert(der)
        except Exception as exc:
            rec.errors.append(f"{host}: {exc}")
            yield rec.log_event(f"TLS handshake failed for {host}:{port}: {exc}")
            continue
        sans = cert["sans"]
        wildcards = [s for s in sans if str(s).startswith("*.")]
        try:
            rec.db.record_cert(
                host, cert["serial"], cert["subject"], cert["issuer"], sans,
                cert["not_before"], cert["not_after"], cert["sha256"],
                source=rec.cap_id, pem=cert["pem"],
            )
        except Exception:
            pass
        rec.relate("domain", host, "certificate", cert["sha256"][:16], "has_certificate")
        days = ""
        try:
            na = datetime.fromisoformat(cert["not_after"].replace("Z", "+00:00"))
            days = str((na - datetime.now(UTC)).days)
        except Exception:
            pass
        details = {
            "host": host, "port": port, "subject": cert["subject"],
            "issuer": cert["issuer"], "sans": sans, "wildcards": wildcards,
            "not_before": cert["not_before"], "not_after": cert["not_after"],
            "days_remaining": days, "signature_algorithm": cert["signature_algorithm"],
            "serial": cert["serial"], "sha256": cert["sha256"],
            "chain_length": chain_len, "engine": engine_label,
        }
        yield {"event": "finding", "data": rec.finding(
            host, kind="certificate", target=tgt, source="tls", confidence=0.95,
            details=details,
            summary=f"Issuer: {cert['issuer']} | SANs: {len(sans)}",
        )}
        if follow_san:
            for san in sans:
                if len(seen_san) >= max_names:
                    break
                san_s = str(san).strip().lower()
                if not san_s or "*" in san_s or san_s in seen_san:
                    continue
                name = san_s.rstrip(".")
                if not valid_hostname(name):
                    continue
                seen_san.add(san_s)
                rec.upsert_target(name, "subdomain" if name.count(".") > 1 else "domain")
                rec.relate("domain", host, "subdomain", name, "certificate_san")
                yield {"event": "finding", "data": rec.finding(
                    name, kind="san_hostname", target=host, source="tls_certificate",
                    confidence=0.8,
                    details={"host": host, "san": san_s, "related_domain": _base_domain(name), "issuer": cert["issuer"]},
                    summary=f"SAN hostname from {host} certificate",
                )}
        for wc in wildcards:
            yield {"event": "finding", "data": rec.finding(
                wc, kind="wildcard_certificate", target=host, source="tls_certificate",
                confidence=0.8,
                details={"host": host, "wildcard": wc, "issuer": cert["issuer"]},
                summary=f"Wildcard certificate: {wc}",
            )}


async def _run_dns_enumeration(rec: Recorder, targets: list[str], settings: dict) -> AsyncIterator[dict]:
    rtypes = [t.upper() for t in _split_list(settings.get("record_types"), "A,AAAA,MX,TXT,NS,SOA,CNAME,PTR")]
    if not rtypes:
        rtypes = ["A"]
    engine_id, engine_bin, notes = rb.resolve_recon_engine("dns-enumeration", settings)
    for note in notes:
        yield rec.log_event(note)
    if engine_id == "dnsx" and engine_bin:
        hosts: list[str] = []
        for tgt in targets:
            host = _host_of(tgt)
            if not host:
                continue
            hosts.append(host)
            rec.upsert_target(host, "ip" if _is_ip(host) else ("subdomain" if host.count(".") > 1 else "domain"))
        if hosts:
            yield rec.log_event(f"Running dnsx for {len(hosts)} host(s) with {','.join(rtypes)}")
            rows, note = await rb.run_dnsx(
                engine_bin, hosts, rtypes,
                resolvers=str(settings.get("resolvers") or ""),
                timeout=float(settings.get("timeout") or 5),
            )
            if note:
                yield rec.log_event(note)
            batch = f"batch_{uuid.uuid4().hex}"
            count = 0
            for row in rows:
                host = str(row.get("host") or "")
                rtype = str(row.get("record_type") or "A").upper()
                value = str(row.get("value") or "")
                try:
                    ttl = int(row.get("ttl") or 0)
                except Exception:
                    ttl = 0
                if not host or not value:
                    continue
                count += 1
                try:
                    rec.db.record_dns(host, rtype, host, value, ttl, source=rec.cap_id, batch=batch)
                except Exception:
                    pass
                if rtype in ("A", "AAAA") and _is_ip(value):
                    rec.upsert_target(value, "ip")
                    rec.relate("domain", host, "ip", value, "resolves_to")
                elif rtype == "CNAME":
                    nxt = value.rstrip(".")
                    rec.upsert_target(nxt, "subdomain" if nxt.count(".") > 1 else "domain")
                    rec.relate("domain", host, "subdomain", nxt, "cname_to")
                elif rtype in ("NS", "MX"):
                    nxt = value.split()[-1].rstrip(".")
                    if valid_hostname(nxt):
                        rec.upsert_target(nxt, "subdomain" if nxt.count(".") > 1 else "domain")
                        rec.relate("domain", host, "nameserver" if rtype == "NS" else "mailserver", nxt,
                                   "uses_nameserver" if rtype == "NS" else "uses_mx")
                details = {
                    "host": host, "record_type": rtype, "name": host,
                    "value": value, "ttl": ttl, "status": "resolved", "response": value,
                    "engine": engine_id,
                }
                yield {"event": "finding", "data": rec.finding(
                    value, kind="dns_record", target=host, source=engine_id,
                    confidence=0.9, details=details,
                    summary=f"{rtype} {host} {value} (TTL {ttl}, {engine_id})",
                )}
            if count:
                yield rec.log_event(f"dnsx returned {count} DNS record(s).")
                return
            yield rec.log_event("dnsx returned no records; using built-in DNS resolver.")
    if engine_id == "nslookup" and engine_bin:
        timeout = float(settings.get("timeout") or 10)
        batch = f"batch_{uuid.uuid4().hex}"
        count = 0
        for tgt in targets:
            host = _host_of(tgt)
            if not host:
                continue
            rec.upsert_target(host, "ip" if _is_ip(host) else ("subdomain" if host.count(".") > 1 else "domain"))
            yield rec.log_event(f"Running nslookup on {host} ({','.join(rtypes)})")
            query_host = host
            if "PTR" in rtypes and _is_ip(host):
                try:
                    query_host = host
                except Exception:
                    query_host = host
            rows, note = await rb.run_nslookup(engine_bin, query_host, rtypes, timeout=timeout)
            if note:
                yield rec.log_event(note)
            for row in rows:
                rtype = str(row.get("record_type") or "A").upper()
                value = str(row.get("value") or "")
                if not value:
                    continue
                count += 1
                try:
                    rec.db.record_dns(host, rtype, host, value, 0, source=rec.cap_id, batch=batch)
                except Exception:
                    pass
                if rtype in ("A", "AAAA") and _is_ip(value):
                    rec.upsert_target(value, "ip")
                    rec.relate("domain", host, "ip", value, "resolves_to")
                elif rtype == "CNAME":
                    nxt = value.rstrip(".")
                    rec.upsert_target(nxt, "subdomain" if nxt.count(".") > 1 else "domain")
                    rec.relate("domain", host, "subdomain", nxt, "cname_to")
                elif rtype in ("NS", "MX"):
                    nxt = value.split()[-1].rstrip(".")
                    if valid_hostname(nxt):
                        rec.upsert_target(nxt, "subdomain" if nxt.count(".") > 1 else "domain")
                        rec.relate("domain", host, "nameserver" if rtype == "NS" else "mailserver", nxt,
                                   "uses_nameserver" if rtype == "NS" else "uses_mx")
                elif rtype == "PTR":
                    ptr_name = value.rstrip(".")
                    if valid_hostname(ptr_name):
                        rec.upsert_target(ptr_name, "subdomain" if ptr_name.count(".") > 1 else "domain")
                        rec.relate("ip", host, "hostname", ptr_name, "reverse_resolves_to")
                details = {
                    "host": host, "record_type": rtype, "name": host,
                    "value": value, "ttl": 0, "status": "resolved", "response": value,
                    "engine": "nslookup",
                }
                yield {"event": "finding", "data": rec.finding(
                    value, kind="dns_record", target=host, source="nslookup",
                    confidence=0.85, details=details,
                    summary=f"{rtype} {host} {value} (nslookup)",
                )}
            if not rows:
                yield rec.log_event(f"nslookup returned no records for {host}.")
        if count:
            yield rec.log_event(f"nslookup returned {count} DNS record(s).")
            return
        yield rec.log_event("nslookup returned no records; using built-in DNS resolver.")
    if engine_id in ("dig", "host") and engine_bin:
        timeout = float(settings.get("timeout") or 10)
        for tgt in targets:
            host = _host_of(tgt)
            if not host:
                continue
            rec.upsert_target(host, "ip" if _is_ip(host) else ("subdomain" if host.count(".") > 1 else "domain"))
            yield rec.log_event(f"Running {engine_id} on {host}")
            _rc, out, err = await rb.run_engine_command(engine_id, engine_bin, [host], timeout=timeout + 5.0)
            text = (out or "") + (err or "")
            ips = set()
            for m in re.finditer(r"(\d{1,3}(?:\.\d{1,3}){3})", text):
                ips.add(m.group(1))
            if not ips:
                yield rec.log_event(f"{engine_id} returned no results for {host}.")
                continue
            for ip in ips:
                rec.upsert_target(ip, "ip")
                rec.relate("domain", host, "ip", ip, "resolves_to")
                try:
                    rec.db.record_dns(host, "A", host, ip, 0, source=rec.cap_id, batch=f"batch_{uuid.uuid4().hex}")
                except Exception:
                    pass
                yield {"event": "finding", "data": rec.finding(
                    ip, kind="dns_record", target=host, source=engine_id,
                    confidence=0.85, details={"host": host, "record_type": "A", "value": ip, "engine": engine_id},
                    summary=f"A {host} {ip} ({engine_id})",
                )}
        return
    for tgt in targets:
        host = _host_of(tgt)
        if not host:
            continue
        batch = f"batch_{uuid.uuid4().hex}"
        rec.upsert_target(host, "ip" if _is_ip(host) else ("subdomain" if host.count(".") > 1 else "domain"))
        for rtype in rtypes:
            owner = host
            if rtype == "PTR":
                if not _is_ip(host):
                    continue
                try:
                    owner = ipaddress.ip_address(host).reverse_pointer
                except Exception:
                    owner = host
            records, err = await asyncio.to_thread(_dns_query, owner, rtype, settings)
            if err:
                rec.errors.append(f"{host} {rtype}: {err}")
                yield rec.log_event(f"{rtype} query failed for {host}: {err}")
                continue
            if not records:
                yield rec.log_event(f"No {rtype} records for {host}")
                continue
            for value, ttl in records:
                try:
                    rec.db.record_dns(host, rtype, owner if rtype != "PTR" else host, value, ttl, source=rec.cap_id, batch=batch)
                except Exception:
                    pass
                if rtype in ("A", "AAAA") and _is_ip(value):
                    rec.upsert_target(value, "ip")
                    rec.relate("domain", host, "ip", value, "resolves_to")
                elif rtype == "CNAME":
                    nxt = value.rstrip(".")
                    rec.upsert_target(nxt, "subdomain" if nxt.count(".") > 1 else "domain")
                    rec.relate("domain", host, "subdomain", nxt, "cname_to")
                elif rtype in ("NS", "MX"):
                    nxt = value.split()[-1].rstrip(".")
                    if valid_hostname(nxt):
                        rec.upsert_target(nxt, "subdomain" if nxt.count(".") > 1 else "domain")
                        rec.relate("domain", host, "nameserver" if rtype == "NS" else "mailserver", nxt,
                                   "uses_nameserver" if rtype == "NS" else "uses_mx")
                details = {
                    "host": host, "record_type": rtype,
                    "name": owner if rtype != "PTR" else host,
                    "value": value, "ttl": ttl, "status": "resolved", "response": value,
                }
                yield {"event": "finding", "data": rec.finding(
                    value, kind="dns_record", target=host, source=rec.cap_id,
                    confidence=0.9, details=details,
                    summary=f"{rtype} {details['name']} {value} (TTL {ttl})",
                )}


async def _run_dns_resolution(rec: Recorder, targets: list[str], settings: dict) -> AsyncIterator[dict]:
    include_v4 = bool(settings.get("ipv4", True))
    include_v6 = bool(settings.get("ipv6", True))
    types = [t for t, on in (("A", include_v4), ("AAAA", include_v6)) if on] or ["A"]
    engine_id, engine_bin, notes = rb.resolve_recon_engine("dns-resolution", settings)
    for note in notes:
        yield rec.log_event(note)
    if engine_id in ("dnsx", "puredns") and engine_bin:
        hosts: list[str] = []
        for tgt in targets:
            host = _host_of(tgt)
            if not host:
                continue
            hosts.append(host)
            rec.upsert_target(host, "ip" if _is_ip(host) else ("subdomain" if host.count(".") > 1 else "domain"))
        if hosts:
            yield rec.log_event(f"Resolving {len(hosts)} host(s) with {engine_id}")
            t0 = time.perf_counter()
            if engine_id == "dnsx":
                rows, note = await rb.run_dnsx(
                    engine_bin, hosts, types,
                    resolvers=str(settings.get("resolvers") or ""),
                    timeout=float(settings.get("timeout") or 3),
                )
            else:
                rows, note = await rb.run_puredns(
                    engine_bin, hosts,
                    str(settings.get("resolvers") or "1.1.1.1,8.8.8.8"),
                    timeout=max(30.0, len(hosts) * 2.0),
                )
            if note:
                yield rec.log_event(note)
            per_host: dict[str, list[dict]] = {}
            for row in rows:
                h = str(row.get("host") or "")
                v = str(row.get("value") or "")
                rt = str(row.get("record_type") or "A").upper()
                if not h or not v or not _is_ip(v):
                    continue
                try:
                    ttl = int(row.get("ttl") or 0)
                except Exception:
                    ttl = 0
                per_host.setdefault(h, []).append({
                    "ip": v, "family": "ipv6" if ":" in v else "ipv4",
                    "ttl": ttl, "record_type": rt,
                })
                try:
                    rec.db.record_dns(h, rt, h, v, ttl, source=rec.cap_id)
                except Exception:
                    pass
                rec.upsert_target(v, "ip")
                rec.relate("domain", h, "ip", v, "resolves_to")
            elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
            resolved = 0
            for host in hosts:
                found = per_host.get(host, [])
                status = "resolved" if found else "unresolved"
                if found:
                    resolved += 1
                details = {
                    "host": host, "ips": [f["ip"] for f in found],
                    "addresses": found, "status": status,
                    "response_time_ms": elapsed_ms if found else None,
                    "engine": engine_id,
                }
                yield {"event": "finding", "data": rec.finding(
                    host, kind="dns_resolution", target=host, source=engine_id,
                    confidence=0.9 if found else 0.2, details=details,
                    summary=f"{host} -> {', '.join(details['ips']) or 'no answer'} ({engine_id})",
                )}
            if resolved:
                yield rec.log_event(f"{engine_id} resolved {resolved}/{len(hosts)} host(s).")
                return
            yield rec.log_event(f"{engine_id} resolved no hosts; using built-in DNS resolver.")
    if engine_id in ("nslookup", "dig", "host") and engine_bin:
        timeout = float(settings.get("timeout") or 10)
        resolved = 0
        for tgt in targets:
            host = _host_of(tgt)
            if not host:
                continue
            rec.upsert_target(host, "ip" if _is_ip(host) else ("subdomain" if host.count(".") > 1 else "domain"))
            t0 = time.perf_counter()
            rows, note = await rb.run_nslookup(engine_bin, host, types, timeout=timeout)
            if note:
                yield rec.log_event(note)
            found: list[dict] = []
            for row in rows:
                value = str(row.get("value") or "")
                rtype = str(row.get("record_type") or "A").upper()
                if not value or not _is_ip(value):
                    continue
                if any(f["ip"] == value for f in found):
                    continue
                found.append({"ip": value, "family": "ipv6" if ":" in value else "ipv4",
                              "ttl": 0, "record_type": rtype})
                try:
                    rec.db.record_dns(host, rtype, host, value, 0, source=rec.cap_id)
                except Exception:
                    pass
                rec.upsert_target(value, "ip")
                rec.relate("domain", host, "ip", value, "resolves_to")
            elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
            status = "resolved" if found else "unresolved"
            if found:
                resolved += 1
            details = {
                "host": host, "ips": [f["ip"] for f in found], "addresses": found,
                "status": status, "response_time_ms": elapsed_ms if found else None,
                "engine": engine_id,
            }
            yield {"event": "finding", "data": rec.finding(
                host, kind="dns_resolution", target=tgt, source=engine_id,
                confidence=0.85 if found else 0.2, details=details,
                summary=f"{host} -> {', '.join(details['ips']) or 'no answer'} ({engine_id})",
            )}
        if resolved:
            yield rec.log_event(f"{engine_id} resolved {resolved} host(s).")
            return
        yield rec.log_event(f"{engine_id} resolved no hosts; using built-in DNS resolver.")
    for tgt in targets:
        host = _host_of(tgt)
        if not host:
            continue
        rec.upsert_target(host, "ip" if _is_ip(host) else ("subdomain" if host.count(".") > 1 else "domain"))
        t0 = time.perf_counter()
        found: list[dict] = []
        for rtype in types:
            records, _err = await asyncio.to_thread(_dns_query, host, rtype, settings)
            for value, ttl in records:
                if not _is_ip(value):
                    continue
                found.append({
                    "ip": value, "family": "ipv6" if ":" in value else "ipv4",
                    "ttl": ttl, "record_type": rtype,
                })
                try:
                    rec.db.record_dns(host, rtype, host, value, ttl, source=rec.cap_id)
                except Exception:
                    pass
                rec.upsert_target(value, "ip")
                rec.relate("domain", host, "ip", value, "resolves_to")
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
        status = "resolved" if found else "unresolved"
        details = {
            "host": host, "ips": [f["ip"] for f in found], "addresses": found,
            "status": status, "response_time_ms": elapsed_ms,
        }
        yield {"event": "finding", "data": rec.finding(
            host, kind="dns_resolution", target=tgt, source=rec.cap_id,
            confidence=0.9 if found else 0.2, details=details,
            summary=f"{host} -> {', '.join(details['ips']) or 'no answer'} ({elapsed_ms} ms)",
        )}


async def _probe_port(ip: str, port: int, timeout: float, banner_grab: bool) -> str | None:
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
    except Exception:
        return None
    banner = ""
    if banner_grab:
        try:
            data = await asyncio.wait_for(reader.read(1024), timeout=min(timeout, 0.6))
            banner = data.decode("utf-8", errors="replace").strip()[:500]
        except Exception:
            pass
    try:
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), timeout=0.2)
    except Exception:
        pass
    return banner


async def _run_network_discovery(rec: Recorder, targets: list[str], settings: dict) -> AsyncIterator[dict]:
    engine_id, engine_bin, notes = rb.resolve_recon_engine("network-discovery", settings)
    for note in notes:
        yield rec.log_event(note)
    if engine_id == "nmap" and engine_bin:
        timeout = float(settings.get("timeout") or 12)
        try:
            top_ports = int(settings.get("top_ports") or 1000)
        except (TypeError, ValueError):
            top_ports = 1000
        service_detection = bool(settings.get("service_detection", True))
        scripts = settings.get("scripts") or settings.get("nmap_scripts") or ""
        for tgt in targets:
            host = _host_of(tgt)
            if not host:
                continue
            rec.upsert_target(host, "ip" if _is_ip(host) else ("subdomain" if host.count(".") > 1 else "domain"))
        yield rec.log_event(f"Scanning {len(targets)} target(s) with nmap")
        rows, note = await rb.run_nmap(
            engine_bin, targets, timeout=timeout,
            top_ports=top_ports, service_detection=service_detection,
            scripts=scripts if isinstance(scripts, str) else ",".join(str(s) for s in scripts),
        )
        if note:
            yield rec.log_event(note)
        count = 0
        for row in rows:
            name = str(row.get("target") or "").strip().lower()
            if not name:
                continue
            ip = str(row.get("ip") or "")
            ports = [int(p) for p in (row.get("open_ports") or [])]
            services = [str(s) for s in (row.get("services") or [])]
            details_list = row.get("port_details") or []
            rec.upsert_target(name, "ip" if _is_ip(name) else ("subdomain" if name.count(".") > 1 else "domain"))
            if ip and ip != name:
                rec.upsert_target(ip, "ip")
                rec.relate("domain", name, "ip", ip, "resolves_to")
            for detail in details_list:
                try:
                    port = int(detail.get("port") or 0)
                except (TypeError, ValueError):
                    continue
                if port <= 0:
                    continue
                protocol = str(detail.get("protocol") or "tcp")
                service = str(detail.get("service") or "")
                product = str(detail.get("product") or "")
                version = str(detail.get("version") or "")
                extrainfo = str(detail.get("extrainfo") or "")
                full_version = " ".join(x for x in (product, version, extrainfo) if x).strip()
                rec.relate("ip", ip or name, "service", f"{ip or name}:{port}", "has_service")
                try:
                    rec.db.record_port_observation(
                        rec.program_id, name, ip or name, port, protocol=protocol,
                        service=service, banner=full_version, version=full_version,
                        source=rec.cap_id, raw_data=detail,
                    )
                    rec.db.record_network_service(
                        rec.program_id, name, ip or name, port, protocol=protocol,
                        service=service, version=full_version, confidence=90,
                        source=rec.cap_id,
                    )
                except Exception:
                    pass
                yield {"event": "finding", "data": rec.finding(
                    f"{ip or name}:{port}", kind="port", target=name, source="nmap",
                    confidence=0.9, details={
                        "host": name, "ip": ip, "port": port, "protocol": protocol,
                        "service": service, "version": full_version, "status": "open",
                        "engine": "nmap",
                    }, summary=f"{name} {ip or name}:{port} open ({service}) (nmap)",
                )}
            try:
                rec.db.record_ip_asset(
                    rec.program_id, ip or name, ports=ports,
                    services=services, source=rec.cap_id,
                )
            except Exception:
                pass
            count += 1
        if count:
            yield rec.log_event(f"nmap returned {count} host(s).")
        else:
            yield rec.log_event("nmap returned no results; falling back to built-in scanner.")
            # fall through to built-in
        if count:
            return
    if engine_id in ("naabu", "masscan", "rustscan", "zmap") and engine_bin:
        timeout = float(settings.get("timeout") or 12)
        try:
            top_ports = int(settings.get("top_ports") or (100 if engine_id == "naabu" else 1000))
        except (TypeError, ValueError):
            top_ports = 100
        for tgt in targets:
            host = _host_of(tgt)
            if not host:
                continue
            rec.upsert_target(host, "ip" if _is_ip(host) else ("subdomain" if host.count(".") > 1 else "domain"))
        yield rec.log_event(f"Scanning {len(targets)} target(s) with {engine_id}")
        if engine_id == "naabu":
            rows, note = await rb.run_naabu(engine_bin, targets, top_ports=top_ports, timeout=timeout)
        elif engine_id == "masscan":
            try:
                rate = int(settings.get("masscan_rate") or settings.get("rate") or 1000)
            except (TypeError, ValueError):
                rate = 1000
            ports_spec = str(settings.get("masscan_ports") or settings.get("ports") or f"1-{top_ports}")
            rows, note = await rb.run_masscan(
                engine_bin, targets, ports=ports_spec, rate=rate, timeout=max(30.0, timeout),
            )
        elif engine_id == "rustscan":
            rows, note = await rb.run_rustscan(engine_bin, targets, timeout=max(30.0, timeout))
        else:
            try:
                zmap_port = int(settings.get("zmap_port") or 80)
            except (TypeError, ValueError):
                zmap_port = 80
            rows, note = await rb.run_zmap(
                engine_bin, targets, port=zmap_port, timeout=max(30.0, timeout),
            )
        if note:
            yield rec.log_event(note)
        count = 0
        for row in rows:
            name = str(row.get("target") or "").strip().lower()
            if not name:
                continue
            ip = str(row.get("ip") or "")
            ports = [int(p) for p in (row.get("open_ports") or [])]
            services = [str(s) for s in (row.get("services") or [])]
            rec.upsert_target(name, "ip" if _is_ip(name) else ("subdomain" if name.count(".") > 1 else "domain"))
            if ip and ip != name:
                rec.upsert_target(ip, "ip")
                rec.relate("domain", name, "ip", ip, "resolves_to")
            for detail in (row.get("port_details") or []):
                try:
                    port = int(detail.get("port") or 0)
                except (TypeError, ValueError):
                    continue
                if port <= 0:
                    continue
                protocol = str(detail.get("protocol") or "tcp")
                service = str(detail.get("service") or "")
                full_version = " ".join(
                    x for x in (str(detail.get("product") or ""),
                                str(detail.get("version") or ""),
                                str(detail.get("extrainfo") or "")) if x
                ).strip()
                rec.relate("ip", ip or name, "service", f"{ip or name}:{port}", "has_service")
                try:
                    rec.db.record_port_observation(
                        rec.program_id, name, ip or name, port, protocol=protocol,
                        service=service, banner=full_version, version=full_version,
                        source=rec.cap_id, raw_data=detail,
                    )
                    rec.db.record_network_service(
                        rec.program_id, name, ip or name, port, protocol=protocol,
                        service=service, version=full_version, confidence=90, source=rec.cap_id,
                    )
                except Exception:
                    pass
                yield {"event": "finding", "data": rec.finding(
                    f"{ip or name}:{port}", kind="port", target=name, source=engine_id,
                    confidence=0.9, details={"host": name, "ip": ip, "port": port,
                                            "protocol": protocol, "service": service,
                                            "version": full_version, "status": "open",
                                            "engine": engine_id},
                    summary=f"{name} {ip or name}:{port} open ({service}) ({engine_id})",
                )}
            try:
                rec.db.record_ip_asset(rec.program_id, ip or name, ports=ports, services=services, source=rec.cap_id)
            except Exception:
                pass
            count += 1
        if count:
            yield rec.log_event(f"{engine_id} returned {count} host(s).")
            return
        yield rec.log_event(f"{engine_id} returned no results; falling back to built-in scanner.")
    ports: list[int] = []
    for item in _split_list(settings.get("ports"), DEFAULT_PORTS):
        try:
            p = int(item)
            if 0 < p < 65536 and p not in ports:
                ports.append(p)
        except ValueError:
            pass
    if not ports:
        ports = [80, 443]
    timeout = float(settings.get("timeout") or 1.5)
    concurrency = max(1, int(settings.get("concurrency") or 64))
    banner_grab = bool(settings.get("banner_grab", True))
    sem = asyncio.Semaphore(concurrency)
    for tgt in targets:
        host = _host_of(tgt)
        if not host:
            continue
        rec.upsert_target(host, "ip" if _is_ip(host) else ("subdomain" if host.count(".") > 1 else "domain"))
        ips = [host] if _is_ip(host) else await _resolve_ips(host, timeout=timeout)
        if not ips:
            yield rec.log_event(f"Could not resolve {host}")
            continue
        for ip in ips[:5]:
            rec.upsert_target(ip, "ip")
            rec.relate("domain", host, "ip", ip, "resolves_to")
            try:
                rec.db.record_network_asset(rec.program_id, host, "host", source=rec.cap_id,
                                            confidence=80, metadata={"ips": ips})
            except Exception:
                pass
            yield rec.log_event(f"Scanning {len(ports)} TCP ports on {host} ({ip})")

            async def one(port: int, ip: str = ip, host: str = host) -> tuple[int, str | None] | None:
                async with sem:
                    banner = await _probe_port(ip, port, timeout, banner_grab)
                if banner is None:
                    return None
                return port, banner

            tasks = [asyncio.create_task(one(p)) for p in ports]
            open_ports: list[int] = []
            for fut in asyncio.as_completed(tasks):
                result = await fut
                if not result:
                    continue
                port, banner = result
                banner = banner or ""
                service = PORT_SERVICES.get(port, "unknown")
                version = ""
                if banner:
                    m = re.search(r"(?i)([a-z][a-z0-9_\-\.]{1,30})[/ ]([0-9][0-9a-z\.\-_]*)", banner)
                    if m:
                        if service == "unknown":
                            service = m.group(1).lower()
                        version = m.group(2)
                open_ports.append(port)
                rec.relate("ip", ip, "service", f"{ip}:{port}", "has_service")
                try:
                    rec.db.record_port_observation(
                        rec.program_id, host, ip, port, protocol="tcp",
                        service=service, banner=banner, version=version,
                        tls_enabled=(port in (443, 8443)), source=rec.cap_id,
                    )
                    rec.db.record_network_service(
                        rec.program_id, host, ip, port, protocol="tcp",
                        service=service, version=version, confidence=70,
                        source=rec.cap_id,
                    )
                except Exception:
                    pass
                details = {
                    "host": host, "ip": ip, "port": port, "protocol": "tcp",
                    "service": service, "version": version, "banner": banner,
                    "status": "open",
                }
                yield {"event": "finding", "data": rec.finding(
                    f"{ip}:{port}", kind="port", target=host, source=rec.cap_id,
                    confidence=0.9, details=details,
                    summary=f"{host} {ip}:{port} open ({service})",
                )}
            try:
                rec.db.record_ip_asset(
                    rec.program_id, ip, ports=open_ports,
                    services=[PORT_SERVICES.get(p, "unknown") for p in open_ports],
                    source=rec.cap_id,
                )
            except Exception:
                pass


async def _run_service_discovery(rec: Recorder, targets: list[str], settings: dict) -> AsyncIterator[dict]:
    schemes = _split_list(settings.get("schemes"), "https,http") or ["https"]
    timeout = float(settings.get("timeout") or 8)
    follow = bool(settings.get("follow_redirects", True))
    verify = bool(settings.get("verify_tls", False))
    engine_id, engine_bin, notes = rb.resolve_recon_engine("service-discovery", settings)
    for note in notes:
        yield rec.log_event(note)
    if engine_id == "httpx" and engine_bin:
        yield rec.log_event(f"Probing {len(targets)} target(s) with httpx")
        rows, note = await rb.run_httpx(
            engine_bin, targets, timeout=timeout,
            follow_redirects=follow, tech=True,
        )
        if note:
            yield rec.log_event(note)
        count = 0
        for row in rows:
            url = row.get("url") or ""
            final_url = row.get("final_url") or url
            host = row.get("host") or _host_of(final_url)
            if not host:
                continue
            count += 1
            rec.upsert_target(host, "ip" if _is_ip(host) else ("subdomain" if host.count(".") > 1 else "domain"))
            headers = _redact_headers(row.get("headers") or {})
            cookies = _parse_set_cookie(str(row.get("cookies") or ""))
            techs = list(row.get("technologies") or [])
            for tech in _detect_technologies(headers, ""):
                if tech["name"] not in techs:
                    techs.append(tech["name"])
            redirects = []
            for ch in row.get("chain") or []:
                if isinstance(ch, dict):
                    redirects.append({
                        "from": str(ch.get("url") or ch.get("request_url") or ch.get("from") or ""),
                        "to": str(ch.get("location") or ch.get("redirect_location") or ch.get("to") or ""),
                        "status": ch.get("status_code") or ch.get("status"),
                    })
            try:
                rec.db.add_web_url(
                    rec.program_id, final_url, method="GET",
                    status=row.get("status") or 0,
                    content_type=row.get("content_type") or "", depth=0,
                    headers=headers, body="", source=rec.cap_id,
                )
            except Exception:
                pass
            for name in techs:
                try:
                    rec.db.record_tech_hit(rec.program_id, host, name, "", source=rec.cap_id, confidence=0.75)
                except Exception:
                    pass
                rec.relate("url", final_url, "technology", name, "uses")
            rec.relate("domain", host, "url", final_url, "has_service")
            details = {
                "url": url, "final_url": final_url, "host": host,
                "status": row.get("status"), "status_code": row.get("status"),
                "server": row.get("server") or headers.get("server", ""),
                "title": row.get("title") or "",
                "content_type": row.get("content_type") or headers.get("content-type", ""),
                "content_length": row.get("content_length") or 0,
                "redirects": redirects, "headers": headers, "cookies": cookies,
                "technologies": techs, "cdn": row.get("cdn") or "",
                "host_ip": row.get("host_ip") or "", "time_ms": row.get("time_ms") or "",
                "engine": "httpx",
            }
            yield {"event": "finding", "data": rec.finding(
                final_url, kind="service", target=host, source="httpx",
                confidence=0.9, details=details,
                summary=f"{row.get('status')} {final_url} | {details['server'] or details['content_type']} (httpx)",
            )}
        if count:
            yield rec.log_event(f"httpx returned {count} service(s).")
            return
        yield rec.log_event("httpx returned no services; using built-in HTTP client.")
    if engine_id == "curl" and engine_bin:
        yield rec.log_event(f"Probing {len(targets)} target(s) with curl")
        count = 0
        for tgt in targets:
            host = _host_of(tgt)
            if not host:
                continue
            rec.upsert_target(host, "ip" if _is_ip(host) else ("subdomain" if host.count(".") > 1 else "domain"))
            for url in _scheme_urls(tgt, schemes):
                yield rec.log_event(f"Probing service {url} with curl")
                info, note = await rb.run_curl(
                    engine_bin, url, timeout=timeout,
                    follow_redirects=follow, verify_tls=verify,
                )
                if note:
                    yield rec.log_event(note)
                if not info.get("status") and not info.get("final_url"):
                    yield rec.log_event(f"{url} unreachable with curl")
                    continue
                count += 1
                headers = _redact_headers(info.get("headers") or {})
                body = str(info.get("body") or "")
                final_url = str(info.get("final_url") or url)
                techs = [t["name"] for t in _detect_technologies(headers, body)]
                cookies = _parse_set_cookie(str(info.get("cookies") or ""))
                try:
                    rec.db.add_web_url(
                        rec.program_id, final_url, method="GET",
                        status=int(info.get("status") or 0),
                        content_type=str(info.get("content_type") or headers.get("content-type", "")),
                        depth=0, headers=headers, body=body[:50000], source=rec.cap_id,
                    )
                except Exception:
                    pass
                for name in techs:
                    try:
                        rec.db.record_tech_hit(rec.program_id, host, name, "", source=rec.cap_id, confidence=0.7)
                    except Exception:
                        pass
                    rec.relate("url", final_url, "technology", name, "uses")
                rec.relate("domain", host, "url", final_url, "has_service")
                details = {
                    "url": url, "final_url": final_url, "host": host,
                    "status": info.get("status"), "status_code": info.get("status"),
                    "server": info.get("server") or headers.get("server", ""),
                    "title": info.get("title") or "",
                    "content_type": info.get("content_type") or headers.get("content-type", ""),
                    "content_length": info.get("content_length") or 0,
                    "redirects": info.get("redirects") or [],
                    "headers": headers, "cookies": cookies, "technologies": techs,
                    "host_ip": info.get("host_ip") or "", "time_ms": info.get("time_ms") or "",
                    "engine": "curl",
                }
                yield {"event": "finding", "data": rec.finding(
                    final_url, kind="service", target=host, source="curl",
                    confidence=0.85, details=details,
                    summary=f"{details['status']} {final_url} | {details['server'] or details['content_type']} (curl)",
                )}
        if count:
            yield rec.log_event(f"curl returned {count} service(s).")
            return
        yield rec.log_event("curl returned no services; using built-in HTTP client.")
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=follow, verify=verify,
                                 headers={"User-Agent": USER_AGENT}) as client:
        for tgt in targets:
            host = _host_of(tgt)
            if not host:
                continue
            rec.upsert_target(host, "ip" if _is_ip(host) else ("subdomain" if host.count(".") > 1 else "domain"))
            for url in _scheme_urls(tgt, schemes):
                yield rec.log_event(f"Probing service {url}")
                try:
                    resp = await client.get(url)
                except Exception as exc:
                    rec.errors.append(f"{url}: {exc}")
                    yield rec.log_event(f"{url} unreachable: {exc}")
                    continue
                body = resp.text[:200000] if resp.text else ""
                headers = _redact_headers(dict(resp.headers))
                cookies = _parse_set_cookie("\n".join(resp.headers.get_list("set-cookie")))
                final_url = str(resp.url)
                redirects = []
                for h in resp.history:
                    redirects.append({"from": str(h.url), "to": h.headers.get("location", ""), "status": h.status_code})
                title = ""
                m = re.search(r"(?is)<title[^>]*>(.*?)</title>", body)
                if m:
                    title = re.sub(r"\s+", " ", m.group(1)).strip()[:200]
                content_type = headers.get("content-type", "")
                server = headers.get("server", "")
                techs = _detect_technologies(headers, body)
                try:
                    rec.db.add_web_url(
                        rec.program_id, final_url, method="GET", status=resp.status_code,
                        content_type=content_type, depth=0,
                        headers=headers,
                        response_hash=hashlib.sha256(body.encode("utf-8", "replace")).hexdigest(),
                        body=body[:50000], source=rec.cap_id,
                    )
                except Exception:
                    pass
                for tech in techs:
                    try:
                        rec.db.record_tech_hit(
                            rec.program_id, host, tech["name"],
                            tech.get("version", ""), source=rec.cap_id, confidence=0.7,
                        )
                    except Exception:
                        pass
                    rec.relate("url", final_url, "technology", tech["name"], "uses")
                rec.relate("domain", host, "url", final_url, "has_service")
                details = {
                    "url": url, "final_url": final_url, "host": host,
                    "status": resp.status_code, "status_code": resp.status_code,
                    "server": server, "title": title, "content_type": content_type,
                    "content_length": len(resp.content), "redirects": redirects,
                    "headers": headers, "cookies": cookies,
                    "technologies": [t["name"] for t in techs],
                }
                yield {"event": "finding", "data": rec.finding(
                    final_url, kind="service", target=host, source="http",
                    confidence=0.9, details=details,
                    summary=f"{resp.status_code} {final_url} | {server or content_type}",
                )}


async def _run_content_discovery(rec: Recorder, targets: list[str], settings: dict) -> AsyncIterator[dict]:
    paths = _split_list(settings.get("paths"), DEFAULT_CONTENT_PATHS)
    if not paths:
        paths = _split_list(DEFAULT_CONTENT_PATHS)
    schemes = _split_list(settings.get("schemes"), "https,http") or ["https"]
    timeout = float(settings.get("timeout") or 5)
    concurrency = max(1, int(settings.get("concurrency") or 16))
    follow = bool(settings.get("follow_redirects", False))
    interesting = {
        int(x) for x in _split_list(settings.get("interesting_status") or "200,204,301,302,307,401,403,405,500")
        if x.isdigit()
    } or {200, 204, 301, 302, 307, 401, 403, 405, 500}
    engine_id, engine_bin, notes = rb.resolve_recon_engine("content-discovery", settings)
    for note in notes:
        yield rec.log_event(note)
    if engine_id in ("feroxbuster", "ffuf") and engine_bin:
        status_codes = ",".join(str(x) for x in sorted(interesting))
        engine_count = 0
        for tgt in targets:
            host = _host_of(tgt)
            if not host:
                continue
            rec.upsert_target(host, "ip" if _is_ip(host) else ("subdomain" if host.count(".") > 1 else "domain"))
            for base in _scheme_urls(tgt, schemes):
                yield rec.log_event(f"Content discovery on {base} with {engine_id} ({len(paths)} paths)")
                if engine_id == "ffuf":
                    results, note = await rb.run_ffuf(
                        engine_bin, base, paths, status_codes,
                        timeout=timeout, threads=concurrency,
                    )
                else:
                    results, note = await rb.run_feroxbuster(
                        engine_bin, base, paths, status_codes,
                        timeout=timeout, threads=concurrency,
                    )
                if note:
                    yield rec.log_event(note)
                for item in results:
                    url = str(item.get("url") or "")
                    if not url:
                        inp = item.get("input") or {}
                        pv = inp.get("FUZZ") if isinstance(inp, dict) else ""
                        if pv:
                            url = base.rstrip("/") + "/" + str(pv).lstrip("/")
                    if not url:
                        continue
                    status_val = item.get("status")
                    length = item.get("length") or 0
                    ctype = str(item.get("content_type") or "")
                    if not ctype and (urlsplit(url).path or "").lower().endswith((".php", ".js", ".css", ".txt", ".json", ".xml")):
                        ctype = ""
                    path_val = urlsplit(url).path or "/"
                    engine_count += 1
                    try:
                        rec.db.add_web_url(
                            rec.program_id, url, method="GET",
                            status=int(status_val) if str(status_val).isdigit() else None,
                            content_type=ctype, depth=0, source=rec.cap_id,
                        )
                    except Exception:
                        pass
                    rec.relate("domain", host, "url", url, "has_content")
                    details = {
                        "url": url, "path": path_val, "status": status_val,
                        "content_length": length, "content_type": ctype,
                        "source": engine_id, "discovery_source": engine_id,
                    }
                    yield {"event": "finding", "data": rec.finding(
                        url, kind="content", target=host, source=engine_id,
                        confidence=0.75, details=details,
                        summary=f"{status_val} {url} ({length} bytes, {engine_id})",
                    )}
        if engine_count:
            yield rec.log_event(f"{engine_id} discovered {engine_count} content path(s).")
            return
        yield rec.log_event(f"{engine_id} returned no content paths; using built-in content discovery.")
    sem = asyncio.Semaphore(concurrency)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=follow, verify=False,
                                 headers={"User-Agent": USER_AGENT}) as client:
        for tgt in targets:
            host = _host_of(tgt)
            if not host:
                continue
            rec.upsert_target(host, "ip" if _is_ip(host) else ("subdomain" if host.count(".") > 1 else "domain"))
            for base in _scheme_urls(tgt, schemes):
                yield rec.log_event(f"Content discovery on {base} with {len(paths)} paths")

                async def one(path: str, base: str = base) -> tuple[Any, str, str] | None:
                    p = "/" + path.lstrip("/")
                    url = base.rstrip("/") + p
                    async with sem:
                        try:
                            resp = await client.get(url)
                        except Exception:
                            return None
                    return resp, url, p

                tasks = [asyncio.create_task(one(p)) for p in paths]
                for fut in asyncio.as_completed(tasks):
                    result = await fut
                    if not result:
                        continue
                    resp, url, p = result
                    if resp.status_code not in interesting:
                        continue
                    length = len(resp.content)
                    ctype = resp.headers.get("content-type", "")
                    try:
                        rec.db.add_web_url(
                            rec.program_id, url, method="GET", status=resp.status_code,
                            content_type=ctype, depth=1,
                            headers=_redact_headers(dict(resp.headers)),
                            body=resp.text[:2000], source=rec.cap_id,
                        )
                    except Exception:
                        pass
                    if p == "/robots.txt":
                        try:
                            for line in resp.text.splitlines():
                                low = line.lower()
                                if low.startswith(("disallow:", "allow:")):
                                    kind, _, path_val = line.partition(":")
                                    rec.db.record_robots_entry(
                                        rec.program_id, host, path_val.strip(),
                                        kind.strip().lower(), source=rec.cap_id,
                                    )
                                elif low.startswith("sitemap:"):
                                    sm = line.split(":", 1)[1].strip()
                                    if sm:
                                        rec.db.record_sitemap_url(rec.program_id, host, sm, source=rec.cap_id)
                        except Exception:
                            pass
                    if p == "/sitemap.xml":
                        try:
                            for loc in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", resp.text, flags=re.I)[:200]:
                                rec.db.record_sitemap_url(rec.program_id, host, loc, source=rec.cap_id)
                        except Exception:
                            pass
                    details = {
                        "url": url, "path": p, "status": resp.status_code,
                        "content_length": length, "content_type": ctype,
                        "source": rec.cap_id,
                    }
                    rec.relate("domain", host, "url", url, "has_content")
                    yield {"event": "finding", "data": rec.finding(
                        url, kind="content", target=host, source=rec.cap_id,
                        confidence=0.7, details=details,
                        summary=f"{resp.status_code} {url} ({length} bytes)",
                    )}


DOWNLOAD_EXT = (
    ".pdf", ".zip", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".csv", ".json", ".xml", ".tar", ".gz", ".7z", ".rar", ".exe", ".dmg",
    ".apk", ".bak", ".sql", ".txt",
)


async def _run_application_mapping(rec: Recorder, targets: list[str], settings: dict) -> AsyncIterator[dict]:
    try:
        from bs4 import BeautifulSoup  # type: ignore
    except Exception:
        BeautifulSoup = None  # type: ignore
    schemes = _split_list(settings.get("schemes"), "https,http") or ["https"]
    timeout = float(settings.get("timeout") or 8)
    max_pages = max(1, int(settings.get("max_pages") or 20))
    max_depth = max(0, int(settings.get("depth") or 1))
    engine_id, engine_bin, notes = rb.resolve_recon_engine("application-mapping", settings)
    for note in notes:
        yield rec.log_event(note)
    if engine_id == "katana" and engine_bin:
        crawl_urls: list[str] = []
        for tgt in targets:
            host = _host_of(tgt)
            if not host:
                continue
            rec.upsert_target(host, "ip" if _is_ip(host) else ("subdomain" if host.count(".") > 1 else "domain"))
            crawl_urls.extend(_scheme_urls(tgt, schemes))
        if crawl_urls:
            yield rec.log_event(f"Crawling {len(crawl_urls)} URL(s) with katana (depth {max(1, max_depth)})")
            rows, note = await rb.run_katana(
                engine_bin, crawl_urls, depth=max(1, max_depth), timeout=timeout,
                js_crawl=True, forms=True, max_timeout=120.0,
            )
            if note:
                yield rec.log_event(note)
            count = 0
            seen: set[str] = set()
            roots = _scope_roots(targets)
            for row in rows:
                endpoint = str(row.get("endpoint") or "")
                if not endpoint or endpoint in seen or not _in_scope(endpoint, roots):
                    continue
                seen.add(endpoint)
                host = _host_of(endpoint)
                if not host:
                    continue
                count += 1
                sp = urlsplit(endpoint)
                path_l = (sp.path or "").lower()
                ctype = str(row.get("content_type") or "")
                status_val = row.get("status")
                length = row.get("content_length") or 0
                method = str(row.get("method") or "GET").upper()
                try:
                    rec.db.add_web_url(
                        rec.program_id, endpoint, method=method,
                        status=int(status_val) if str(status_val).isdigit() else None,
                        content_type=ctype, depth=max_depth, source=rec.cap_id,
                    )
                except Exception:
                    pass
                for pname in parse_qs(sp.query).keys():
                    try:
                        rec.db.record_web_parameter(
                            rec.program_id, host, endpoint, method, pname,
                            location="query", source=rec.cap_id,
                        )
                    except Exception:
                        pass
                    yield {"event": "finding", "data": rec.finding(
                        pname, kind="parameter", target=host, source="katana",
                        confidence=0.6,
                        details={"name": pname, "location": "query", "url": endpoint,
                                 "method": method, "source": "katana"},
                    )}
                if path_l.endswith(DOWNLOAD_EXT):
                    kind, conf = "download", 0.7
                elif path_l.endswith(".js") or "javascript" in ctype.lower():
                    kind, conf = "endpoint", 0.75
                    rec.relate("domain", host, "javascript", endpoint, "loads")
                elif "application/json" in ctype.lower() or method != "GET":
                    kind, conf = "endpoint", 0.7
                    rec.relate("domain", host, "endpoint", endpoint, "has_endpoint")
                elif "html" in ctype.lower() or (sp.path or "/") == "/":
                    kind, conf = "page", 0.8
                    rec.relate("domain", host, "url", endpoint, "has_page")
                else:
                    kind, conf = "route", 0.7
                    rec.relate("domain", host, "route", endpoint, "links_to")
                details = {
                    "url": endpoint, "status": status_val, "content_type": ctype,
                    "content_length": length, "method": method, "depth": max_depth,
                    "discovery": "katana", "engine": "katana",
                    "tag": row.get("tag") or "",
                }
                yield {"event": "finding", "data": rec.finding(
                    endpoint, kind=kind, target=host, source="katana",
                    confidence=conf, details=details,
                    summary=f"{kind.title()} {endpoint} [{status_val}] (katana)",
                )}
            if count:
                yield rec.log_event(f"katana mapped {count} application resource(s).")
                return
            yield rec.log_event("katana returned no resources; using built-in application mapping.")
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, verify=False,
                                 headers={"User-Agent": USER_AGENT}) as client:
        for tgt in targets:
            host = _host_of(tgt)
            if not host:
                continue
            rec.upsert_target(host, "ip" if _is_ip(host) else ("subdomain" if host.count(".") > 1 else "domain"))
            queue = [(u, 0) for u in _scheme_urls(tgt, schemes)]
            visited: set[str] = set()
            pages = 0
            while queue and pages < max_pages:
                url, depth = queue.pop(0)
                if url in visited:
                    continue
                visited.add(url)
                try:
                    resp = await client.get(url)
                except Exception as exc:
                    yield rec.log_event(f"Fetch failed {url}: {exc}")
                    continue
                pages += 1
                ctype = resp.headers.get("content-type", "")
                body = resp.text[:500000] if ("html" in ctype.lower() or "text" in ctype.lower()) else ""
                try:
                    rec.db.add_web_url(
                        rec.program_id, str(resp.url), method="GET", status=resp.status_code,
                        content_type=ctype, depth=depth,
                        headers=_redact_headers(dict(resp.headers)),
                        body=resp.text[:5000], source=rec.cap_id,
                    )
                except Exception:
                    pass
                soup = None
                title = ""
                if BeautifulSoup is not None and body:
                    try:
                        soup = BeautifulSoup(body, "html.parser")
                        if soup.title and soup.title.string:
                            title = soup.title.string.strip()[:200]
                    except Exception:
                        soup = None
                rec.relate("domain", host, "url", str(resp.url), "has_page")
                yield {"event": "finding", "data": rec.finding(
                    str(resp.url), kind="page", target=host, source=rec.cap_id,
                    confidence=0.85,
                    details={"url": str(resp.url), "status": resp.status_code, "title": title,
                             "content_type": ctype, "depth": depth},
                    summary=f"Page {title or resp.url} [{resp.status_code}]",
                )}
                if soup is None:
                    continue
                parsed = urlsplit(str(resp.url))
                for name in parse_qs(parsed.query).keys():
                    try:
                        rec.db.record_web_parameter(
                            rec.program_id, host, str(resp.url), "GET", name,
                            location="query", source=rec.cap_id,
                        )
                    except Exception:
                        pass
                    yield {"event": "finding", "data": rec.finding(
                        name, kind="parameter", target=host, source=rec.cap_id,
                        confidence=0.6,
                        details={"name": name, "location": "query", "url": str(resp.url),
                                 "method": "GET", "source": rec.cap_id},
                    )}
                for a in soup.find_all("a", href=True):
                    href = str(a.get("href") or "").strip()
                    if not href or href.startswith(("mailto:", "tel:", "javascript:", "#")):
                        continue
                    link = urljoin(str(resp.url), href)
                    lp = urlsplit(link)
                    lhost = (lp.hostname or "").lower()
                    if not lhost or (lhost != host and not lhost.endswith("." + host)):
                        continue
                    clean = urlunsplit((lp.scheme, lp.netloc, lp.path or "/", lp.query, ""))
                    path_low = (lp.path or "").lower()
                    if path_low.endswith(DOWNLOAD_EXT):
                        rec.relate("url", str(resp.url), "download", clean, "links_to")
                        yield {"event": "finding", "data": rec.finding(
                            clean, kind="download", target=host, source=rec.cap_id,
                            confidence=0.7,
                            details={"url": clean, "page": str(resp.url), "path": lp.path},
                        )}
                        continue
                    for pname in parse_qs(lp.query).keys():
                        try:
                            rec.db.record_web_parameter(
                                rec.program_id, host, clean, "GET", pname,
                                location="query", source=rec.cap_id,
                            )
                        except Exception:
                            pass
                        yield {"event": "finding", "data": rec.finding(
                            pname, kind="parameter", target=host, source=rec.cap_id,
                            confidence=0.6,
                            details={"name": pname, "location": "query", "url": clean,
                                     "method": "GET", "source": rec.cap_id},
                        )}
                    rec.relate("url", str(resp.url), "route", clean, "links_to")
                    yield {"event": "finding", "data": rec.finding(
                        clean, kind="route", target=host, source=rec.cap_id,
                        confidence=0.7,
                        details={"url": clean, "page": str(resp.url)},
                    )}
                    if depth < max_depth and clean not in visited and len(queue) < max_pages * 4:
                        queue.append((clean, depth + 1))
                for tag in soup.find_all(["script", "link", "img", "iframe", "source"]):
                    src = tag.get("src") or tag.get("href")
                    if not src:
                        continue
                    ref = urljoin(str(resp.url), str(src))
                    rhost = (urlsplit(ref).hostname or "").lower()
                    if not rhost or (rhost != host and not rhost.endswith("." + host)):
                        continue
                    kind = "endpoint" if tag.name == "script" else "resource"
                    rec.relate("url", str(resp.url), kind, ref, "loads")
                    yield {"event": "finding", "data": rec.finding(
                        ref, kind=kind, target=host, source=rec.cap_id,
                        confidence=0.65,
                        details={"url": ref, "page": str(resp.url), "tag": tag.name},
                    )}
                for form in soup.find_all("form"):
                    action = urljoin(str(resp.url), str(form.get("action") or ""))
                    method = str(form.get("method") or "GET").upper()
                    fields = []
                    for inp in form.find_all(["input", "select", "textarea"]):
                        name = str(inp.get("name") or "").strip()
                        if not name:
                            continue
                        itype = str(inp.get("type") or inp.name or "text").lower()
                        fields.append({"name": name, "type": itype})
                        try:
                            rec.db.record_web_parameter(
                                rec.program_id, host, action, method, name,
                                location="form", parameter_type=itype, source=rec.cap_id,
                            )
                        except Exception:
                            pass
                        yield {"event": "finding", "data": rec.finding(
                            name, kind="parameter", target=host, source=rec.cap_id,
                            confidence=0.65,
                            details={"name": name, "location": "form", "url": action,
                                     "method": method, "parameter_type": itype,
                                     "source": rec.cap_id},
                        )}
                        if itype == "file":
                            rec.relate("url", str(resp.url), "upload", action, "has_upload")
                            yield {"event": "finding", "data": rec.finding(
                                action, kind="upload", target=host, source=rec.cap_id,
                                confidence=0.8,
                                details={"url": action, "field": name, "method": method,
                                         "page": str(resp.url)},
                            )}
                    rec.relate("url", str(resp.url), "form", action, "has_form")
                    yield {"event": "finding", "data": rec.finding(
                        action, kind="form", target=host, source=rec.cap_id,
                        confidence=0.8,
                        details={"action": action, "method": method, "fields": fields,
                                 "page": str(resp.url)},
                    )}
                    if action not in visited and depth < max_depth:
                        queue.append((action, depth + 1))
                for eps in re.findall(r"[\"'](/[a-zA-Z0-9_\-/]*(?:api|v[0-9]+|endpoint|graphql)[a-zA-Z0-9_\-/]*)[\"']", body)[:50]:
                    full = urljoin(str(resp.url), eps)
                    yield {"event": "finding", "data": rec.finding(
                        full, kind="endpoint", target=host, source=rec.cap_id,
                        confidence=0.55,
                        details={"url": full, "page": str(resp.url), "discovery": "inline_script"},
                    )}


async def _run_api_discovery(rec: Recorder, targets: list[str], settings: dict) -> AsyncIterator[dict]:
    paths = _split_list(settings.get("paths"), API_PATHS)
    if not paths:
        paths = _split_list(API_PATHS)
    schemes = _split_list(settings.get("schemes"), "https,http") or ["https"]
    timeout = float(settings.get("timeout") or 8)
    detect_graphql = bool(settings.get("detect_graphql", True))
    engine_id, engine_bin, notes = rb.resolve_recon_engine("api-discovery", settings)
    for note in notes:
        yield rec.log_event(note)
    if engine_id == "katana" and engine_bin:
        api_urls: list[str] = []
        for tgt in targets:
            host = _host_of(tgt)
            if not host:
                continue
            rec.upsert_target(host, "ip" if _is_ip(host) else ("subdomain" if host.count(".") > 1 else "domain"))
            api_urls.extend(_scheme_urls(tgt, schemes))
        if api_urls:
            yield rec.log_event(f"Crawling {len(api_urls)} target URL(s) with katana for API endpoints")
            rows, note = await rb.run_katana(
                engine_bin, api_urls, depth=2, timeout=timeout,
                js_crawl=True, forms=False, max_timeout=90.0,
            )
            if note:
                yield rec.log_event(note)
            seen_api: set[str] = set()
            api_count = 0
            roots = _scope_roots(targets)
            for row in rows:
                endpoint = str(row.get("endpoint") or "")
                if not endpoint or endpoint in seen_api or not _in_scope(endpoint, roots):
                    continue
                sp = urlsplit(endpoint)
                path_l = (sp.path or "").lower()
                full_l = endpoint.lower()
                ctype = str(row.get("content_type") or "").lower()
                api_type = ""
                kind = ""
                if "graphql" in path_l or "graphql" in full_l:
                    api_type, kind = "graphql", "graphql"
                elif "swagger" in path_l or "openapi" in path_l or "/api-docs" in path_l:
                    api_type, kind = "swagger", "swagger"
                elif "socket.io" in path_l or path_l.endswith("/ws") or "/websocket" in path_l:
                    api_type, kind = "websocket", "websocket"
                elif ("/api/" in path_l or path_l.startswith("/api") or path_l.startswith("/v1")
                      or path_l.startswith("/v2") or "json" in ctype or "rest" in path_l):
                    api_type, kind = "rest_api", "rest_api"
                if not api_type:
                    continue
                seen_api.add(endpoint)
                api_count += 1
                host = _host_of(endpoint) or _host_of(api_urls[0])
                method = str(row.get("method") or "GET").upper()
                status_val = row.get("status")
                params = [{"name": k, "in": "query"} for k in parse_qs(sp.query).keys()]
                auth = "required" if status_val in (401, 403) else "unknown"
                details = {
                    "endpoint": endpoint, "url": endpoint, "method": method,
                    "parameters": params, "authentication": auth,
                    "response_types": [ctype.split(";")[0] if ctype else "unknown"],
                    "api_type": api_type, "status": status_val,
                    "discovery": "katana", "engine": "katana",
                }
                try:
                    rec.db.add_web_url(
                        rec.program_id, endpoint, method=method,
                        status=int(status_val) if str(status_val).isdigit() else None,
                        content_type=ctype, depth=2, source=rec.cap_id,
                    )
                except Exception:
                    pass
                rec.relate("domain", host, "api_endpoint", endpoint, "has_api")
                yield {"event": "finding", "data": rec.finding(
                    endpoint, kind=kind, target=host, source="katana",
                    confidence=0.75, details=details,
                    summary=f"{method} {endpoint} ({api_type}, katana)",
                )}
            if api_count:
                yield rec.log_event(f"katana discovered {api_count} API endpoint(s).")
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, verify=False,
                                 headers={"User-Agent": USER_AGENT}) as client:
        for tgt in targets:
            host = _host_of(tgt)
            if not host:
                continue
            rec.upsert_target(host, "ip" if _is_ip(host) else ("subdomain" if host.count(".") > 1 else "domain"))
            for base in _scheme_urls(tgt, schemes):
                yield rec.log_event(f"Probing API endpoints on {base}")
                for path in paths:
                    p = "/" + path.lstrip("/")
                    url = base.rstrip("/") + p
                    try:
                        resp = await client.get(url)
                    except Exception:
                        continue
                    if resp.status_code in (404, 410) or resp.status_code >= 500:
                        continue
                    rec.relate("domain", host, "url", url, "has_api")
                    ctype = resp.headers.get("content-type", "").lower()
                    body = resp.text[:200000]
                    spec = None
                    if "json" in ctype or body.lstrip().startswith("{"):
                        try:
                            spec = resp.json()
                        except Exception:
                            spec = None
                    if isinstance(spec, dict) and ("openapi" in spec or "swagger" in spec or
                                                   (isinstance(spec.get("paths"), dict) and "info" in spec)):
                        version = spec.get("openapi") or spec.get("swagger") or ""
                        info = spec.get("info") or {}
                        schemes_security = ((spec.get("components") or {}).get("securitySchemes")
                                            or spec.get("securityDefinitions") or {})
                        yield {"event": "finding", "data": rec.finding(
                            url, kind="openapi", target=host, source=rec.cap_id,
                            confidence=0.9,
                            details={"url": url, "spec_version": version,
                                     "title": info.get("title", ""), "status": resp.status_code,
                                     "auth_schemes": sorted(schemes_security.keys()) if isinstance(schemes_security, dict) else [],
                                     "method": "GET", "parameters": []},
                            summary=f"OpenAPI {version} spec: {url}",
                        )}
                        for ep_path, methods in (spec.get("paths") or {}).items():
                            if not isinstance(methods, dict):
                                continue
                            for method, op in methods.items():
                                if str(method).lower() not in ("get", "post", "put", "patch", "delete", "head", "options"):
                                    continue
                                op = op if isinstance(op, dict) else {}
                                params = []
                                for prm in (op.get("parameters") or []):
                                    if isinstance(prm, dict):
                                        params.append({"name": prm.get("name", ""), "in": prm.get("in", ""),
                                                       "required": bool(prm.get("required"))})
                                responses = sorted(str(k) for k in (op.get("responses") or {}).keys()) if isinstance(op.get("responses"), dict) else []
                                auth = bool(op.get("security") is not None or spec.get("security"))
                                endpoint = base.rstrip("/") + str(ep_path)
                                rec.relate("api_spec", url, "api_endpoint", endpoint, "defines")
                                rec.relate("domain", host, "api_endpoint", endpoint, "has_api")
                                details = {"endpoint": endpoint, "method": str(method).upper(),
                                           "parameters": params,
                                           "authentication": "required" if auth else "unknown",
                                           "response_types": responses, "api_type": "openapi",
                                           "spec_url": url}
                                yield {"event": "finding", "data": rec.finding(
                                    endpoint, kind="api_endpoint", target=host, source=rec.cap_id,
                                    confidence=0.9, details=details,
                                    summary=f"{str(method).upper()} {endpoint}",
                                )}
                        continue
                    lower_path = p.lower()
                    if "graphql" in lower_path or (isinstance(spec, dict) and ("errors" in spec or "data" in spec) and "graphql" in body.lower()):
                        types_count = 0
                        if detect_graphql:
                            try:
                                r2 = await client.post(url, json={"query": "{__schema{queryType{name} mutationType{name} types{name}}"})
                                if r2.status_code == 200:
                                    gd = r2.json() or {}
                                    sch = ((gd.get("data") or {}).get("__schema") or {})
                                    types_count = len(sch.get("types") or [])
                            except Exception:
                                pass
                        details = {"endpoint": url, "method": "POST",
                                   "parameters": [{"name": "query", "in": "body"},
                                                  {"name": "variables", "in": "body"}],
                                   "authentication": "required" if resp.status_code in (401, 403) else "unknown",
                                   "response_types": ["json"], "api_type": "graphql",
                                   "schema_types": types_count}
                        rec.relate("domain", host, "api_endpoint", url, "has_api")
                        yield {"event": "finding", "data": rec.finding(
                            url, kind="graphql", target=host, source=rec.cap_id,
                            confidence=0.85, details=details,
                            summary=f"GraphQL endpoint: {url}",
                        )}
                        continue
                    if "ws" in lower_path or "socket.io" in lower_path or "ws://" in body.lower() or "wss://" in body.lower():
                        details = {"endpoint": url, "method": "GET",
                                   "parameters": [], "authentication": "unknown",
                                   "response_types": ["websocket"], "api_type": "websocket"}
                        rec.relate("domain", host, "api_endpoint", url, "has_api")
                        yield {"event": "finding", "data": rec.finding(
                            url, kind="websocket", target=host, source=rec.cap_id,
                            confidence=0.8, details=details,
                            summary=f"WebSocket endpoint: {url}",
                        )}
                        continue
                    if "swagger" in lower_path or "redoc" in lower_path or "swagger-ui" in body.lower() or "redoc" in body.lower():
                        details = {"endpoint": url, "method": "GET",
                                   "parameters": [], "authentication": "unknown",
                                   "response_types": ["html"], "api_type": "swagger",
                                   "status": resp.status_code}
                        rec.relate("domain", host, "api_endpoint", url, "has_api")
                        yield {"event": "finding", "data": rec.finding(
                            url, kind="swagger", target=host, source=rec.cap_id,
                            confidence=0.85, details=details,
                            summary=f"Swagger UI: {url}",
                        )}
                        continue
                    if spec is not None and resp.status_code < 400:
                        details = {"endpoint": url, "method": "GET",
                                   "parameters": [], "authentication": "required" if resp.status_code in (401, 403) else "unknown",
                                   "response_types": ["json"], "api_type": "rest_api",
                                   "status": resp.status_code}
                        rec.relate("domain", host, "api_endpoint", url, "has_api")
                        yield {"event": "finding", "data": rec.finding(
                            url, kind="rest_api", target=host, source=rec.cap_id,
                            confidence=0.7, details=details,
                            summary=f"REST API: {url} [{resp.status_code}]",
                        )}


async def _run_parameter_discovery(rec: Recorder, targets: list[str], settings: dict) -> AsyncIterator[dict]:
    try:
        from bs4 import BeautifulSoup  # type: ignore
    except Exception:
        BeautifulSoup = None  # type: ignore
    include_forms = bool(settings.get("include_forms", True))
    include_json = bool(settings.get("include_json", True))
    include_cookies = bool(settings.get("include_cookies", True))
    include_headers = bool(settings.get("include_headers", True))
    timeout = float(settings.get("timeout") or 8)
    schemes = _split_list(settings.get("schemes"), "https,http") or ["https"]

    urls: list[str] = []
    for tgt in targets:
        host = _host_of(tgt)
        if not host:
            continue
        rec.upsert_target(host, "ip" if _is_ip(host) else ("subdomain" if host.count(".") > 1 else "domain"))
        if "://" in tgt:
            urls.append(tgt.strip())
        else:
            urls.extend(_scheme_urls(tgt, schemes))
    try:
        for row in rec.db.list_web_urls(rec.program_id, limit=300):
            if row.get("url"):
                urls.append(row["url"])
    except Exception:
        pass
    urls = list(dict.fromkeys(urls))[:300]
    freq: dict[tuple[str, str], int] = {}

    def record(host: str, url: str, method: str, name: str, location: str,
               ptype: str = "other", sample: str = "") -> int:
        key = (name.lower(), location)
        freq[key] = freq.get(key, 0) + 1
        try:
            rec.db.record_web_parameter(
                rec.program_id, host, url, method, name,
                location=location, parameter_type=ptype, sample=sample, source=rec.cap_id,
            )
        except Exception:
            pass
        rec.relate("domain", host, "url", url, "has_url")
        rec.relate("url", url, "parameter", name, "has_parameter")
        return freq[key]

    engine_id, engine_bin, notes = rb.resolve_recon_engine("parameter-discovery", settings)
    for note in notes:
        yield rec.log_event(note)
    if engine_id == "arjun" and engine_bin:
        arjun_urls = [u for u in urls if "://" in u][:10]
        if arjun_urls:
            yield rec.log_event(f"Running arjun on {len(arjun_urls)} URL(s) for hidden GET/POST parameters")
            rows, note = await rb.run_arjun(
                engine_bin, arjun_urls,
                timeout=min(120.0, max(45.0, timeout * 8)),
                threads=max(1, int(settings.get("concurrency") or 10)),
                words=_split_list(settings.get("wordlist"), PARAM_WORDS)[:150],
            )
            if note:
                yield rec.log_event(note)
            arjun_count = 0
            for row in rows:
                url = str(row.get("url") or "")
                host = _host_of(url)
                name = str(row.get("name") or "")
                method = str(row.get("method") or "GET").upper()
                if not url or not host or not name:
                    continue
                arjun_count += 1
                location = "query" if method == "GET" else "body"
                f = record(host, url, method, name, location, "hidden")
                yield {"event": "finding", "data": rec.finding(
                    name, kind="parameter", target=host, source="arjun",
                    confidence=0.8,
                    details={"name": name, "location": location, "url": url,
                             "method": method, "frequency": f,
                             "parameter_type": "hidden", "source": "arjun"},
                    summary=f"{method} parameter '{name}' discovered by arjun on {url}",
                )}
            yield rec.log_event(f"arjun discovered {arjun_count} hidden parameter(s).")
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, verify=False,
                                 headers={"User-Agent": USER_AGENT}) as client:
        for url in urls:
            host = _host_of(url)
            sp = urlsplit(url)
            for name in parse_qs(sp.query).keys():
                f = record(host, url, "GET", name, "query", "string")
                yield {"event": "finding", "data": rec.finding(
                    name, kind="parameter", target=host, source=rec.cap_id,
                    confidence=0.7,
                    details={"name": name, "location": "query", "url": url, "method": "GET",
                             "frequency": f, "parameter_type": "string", "source": rec.cap_id},
                )}
            try:
                resp = await client.get(url)
            except Exception:
                continue
            ctype = resp.headers.get("content-type", "").lower()
            body = resp.text[:200000]
            if include_cookies:
                for ck in _parse_set_cookie("\n".join(resp.headers.get_list("set-cookie"))):
                    f = record(host, url, "GET", ck["name"], "cookie", "cookie")
                    yield {"event": "finding", "data": rec.finding(
                        ck["name"], kind="parameter", target=host, source=rec.cap_id,
                        confidence=0.55,
                        details={"name": ck["name"], "location": "cookie", "url": url,
                                 "method": "GET", "frequency": f, "parameter_type": "cookie",
                                 "source": rec.cap_id},
                    )}
            if include_headers:
                for hname in resp.headers.keys():
                    low = hname.lower()
                    if low.startswith(("x-", "authorization")) and not low.startswith(
                        ("x-content-type", "x-frame", "x-xss")
                    ):
                        f = record(host, url, "GET", hname, "header", "header")
                        yield {"event": "finding", "data": rec.finding(
                            hname, kind="parameter", target=host, source=rec.cap_id,
                            confidence=0.5,
                            details={"name": hname, "location": "header", "url": url,
                                     "method": "GET", "frequency": f, "parameter_type": "header",
                                     "source": rec.cap_id},
                        )}
            if include_forms and "html" in ctype and BeautifulSoup is not None:
                try:
                    soup = BeautifulSoup(body, "html.parser")
                except Exception:
                    soup = None
                if soup is not None:
                    for form in soup.find_all("form"):
                        method = str(form.get("method") or "GET").upper()
                        action = urljoin(url, str(form.get("action") or ""))
                        for inp in form.find_all(["input", "select", "textarea"]):
                            nm = str(inp.get("name") or "").strip()
                            if not nm:
                                continue
                            itype = str(inp.get("type") or inp.name or "text").lower()
                            f = record(host, action, method, nm, "form", itype)
                            yield {"event": "finding", "data": rec.finding(
                                nm, kind="parameter", target=host, source=rec.cap_id,
                                confidence=0.6,
                                details={"name": nm, "location": "form", "url": action,
                                         "method": method, "frequency": f,
                                         "parameter_type": itype, "source": rec.cap_id},
                            )}
            if include_json and ("json" in ctype or body.lstrip().startswith(("{", "["))):
                try:
                    data = resp.json()
                except Exception:
                    data = None

                def walk(obj: Any, prefix: str = "", depth: int = 0) -> list[str]:
                    names: list[str] = []
                    if depth > 3:
                        return names
                    if isinstance(obj, dict):
                        for k, v in obj.items():
                            names.append(prefix + str(k))
                            if isinstance(v, (dict, list)):
                                names.extend(walk(v, prefix + str(k) + ".", depth + 1))
                    elif isinstance(obj, list) and obj and isinstance(obj[0], (dict, list)):
                        names.extend(walk(obj[0], prefix, depth + 1))
                    return names

                for field_name in walk(data)[:100]:
                    f = record(host, url, "GET", field_name, "json", "json")
                    yield {"event": "finding", "data": rec.finding(
                        field_name, kind="parameter", target=host, source=rec.cap_id,
                        confidence=0.6,
                        details={"name": field_name, "location": "json", "url": url,
                                 "method": "GET", "frequency": f, "parameter_type": "json",
                                 "source": rec.cap_id},
                    )}


async def _run_authentication_surface(rec: Recorder, targets: list[str], settings: dict) -> AsyncIterator[dict]:
    try:
        from bs4 import BeautifulSoup  # type: ignore
    except Exception:
        BeautifulSoup = None  # type: ignore
    paths = _split_list(settings.get("paths"), AUTH_PATHS)
    if not paths:
        paths = _split_list(AUTH_PATHS)
    schemes = _split_list(settings.get("schemes"), "https,http") or ["https"]
    timeout = float(settings.get("timeout") or 8)
    jwt_re = re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, verify=False,
                                 headers={"User-Agent": USER_AGENT}) as client:
        for tgt in targets:
            host = _host_of(tgt)
            if not host:
                continue
            rec.upsert_target(host, "ip" if _is_ip(host) else ("subdomain" if host.count(".") > 1 else "domain"))
            for base in _scheme_urls(tgt, schemes):
                for path in paths:
                    p = "/" + path.lstrip("/")
                    url = base.rstrip("/") + p
                    try:
                        resp = await client.get(url)
                    except Exception:
                        continue
                    if resp.status_code in (404, 410):
                        continue
                    final = str(resp.url)
                    ctype = resp.headers.get("content-type", "").lower()
                    body = resp.text[:200000] if any(t in ctype for t in ("html", "text", "json")) else ""
                    low = (body + " " + final).lower()
                    path_l = p.lower()
                    base_details = {"url": final, "requested_url": url, "status": resp.status_code}
                    soup = None
                    has_password = False
                    input_names: list[str] = []
                    if "html" in ctype and BeautifulSoup is not None:
                        try:
                            soup = BeautifulSoup(body, "html.parser")
                        except Exception:
                            soup = None
                    if soup is not None:
                        for inp in soup.find_all("input"):
                            nm = str(inp.get("name") or "").strip()
                            if nm:
                                input_names.append(nm)
                            if str(inp.get("type") or "").lower() == "password":
                                has_password = True
                    try:
                        rec.db.add_web_url(
                            rec.program_id, final, status=resp.status_code,
                            content_type=ctype, source=rec.cap_id,
                        )
                    except Exception:
                        pass
                    rec.relate("domain", host, "url", final, "has_auth_surface")
                    if has_password and ("login" in path_l or "signin" in path_l or "sign-in" in path_l
                                         or "login" in low[:4000] or "sign in" in low[:4000]):
                        yield {"event": "finding", "data": rec.finding(
                            final, kind="login_page", target=host, source=rec.cap_id,
                            confidence=0.85,
                            details={**base_details, "mechanism": "form_login", "inputs": input_names},
                            summary=f"Login page: {final}",
                        )}
                    if ("register" in path_l or "signup" in path_l or "sign-up" in path_l
                            or "sign up" in low[:4000] or "create account" in low[:4000]
                            or "registration" in low[:4000]):
                        yield {"event": "finding", "data": rec.finding(
                            final, kind="registration_page", target=host, source=rec.cap_id,
                            confidence=0.8,
                            details={**base_details, "mechanism": "form_registration", "inputs": input_names},
                            summary=f"Registration page: {final}",
                        )}
                    if "forgot" in path_l or "reset" in path_l or "recover" in path_l or "forgot password" in low[:4000]:
                        yield {"event": "finding", "data": rec.finding(
                            final, kind="password_reset", target=host, source=rec.cap_id,
                            confidence=0.8,
                            details={**base_details, "mechanism": "password_reset"},
                            summary=f"Password reset page: {final}",
                        )}
                    cookies = _parse_set_cookie("\n".join(resp.headers.get_list("set-cookie")))
                    if cookies:
                        yield {"event": "finding", "data": rec.finding(
                            final, kind="session", target=host, source=rec.cap_id,
                            confidence=0.75,
                            details={**base_details, "mechanism": "session",
                                     "cookies": [{"name": c["name"], "attrs": c["attrs"]} for c in cookies]},
                            summary=f"Session cookies set by {final}",
                        )}
                    jwt_hit = None
                    for c in cookies:
                        if jwt_re.search(c["value"]):
                            jwt_hit = c["name"]
                            break
                    if not jwt_hit:
                        m = jwt_re.search(body) or jwt_re.search(resp.headers.get("authorization", ""))
                        if m:
                            jwt_hit = m.group(0)[:24] + "..."
                    if jwt_hit:
                        yield {"event": "finding", "data": rec.finding(
                            final, kind="jwt", target=host, source=rec.cap_id,
                            confidence=0.8,
                            details={**base_details, "mechanism": "jwt", "token_hint": jwt_hit},
                            summary=f"JWT observed at {final}",
                        )}
                    if resp.headers.get("www-authenticate"):
                        yield {"event": "finding", "data": rec.finding(
                            final, kind="auth_header", target=host, source=rec.cap_id,
                            confidence=0.8,
                            details={**base_details, "header": "WWW-Authenticate",
                                     "value": resp.headers.get("www-authenticate")},
                            summary=f"Auth header at {final}",
                        )}
                    if "openid-configuration" in path_l:
                        try:
                            oc = resp.json()
                            yield {"event": "finding", "data": rec.finding(
                                final, kind="oauth", target=host, source=rec.cap_id,
                                confidence=0.9,
                                details={**base_details, "issuer": oc.get("issuer", ""),
                                         "authorization_endpoint": oc.get("authorization_endpoint", ""),
                                         "token_endpoint": oc.get("token_endpoint", ""),
                                         "mechanism": "openid_connect"},
                                summary=f"OpenID Connect configuration: {final}",
                            )}
                        except Exception:
                            pass
                    elif "oauth" in low[:8000] or "authorization_endpoint" in body:
                        yield {"event": "finding", "data": rec.finding(
                            final, kind="oauth", target=host, source=rec.cap_id,
                            confidence=0.7,
                            details={**base_details, "mechanism": "oauth"},
                            summary=f"OAuth reference at {final}",
                        )}
                    if "saml" in low[:8000] or "/sso" in path_l:
                        yield {"event": "finding", "data": rec.finding(
                            final, kind="sso", target=host, source=rec.cap_id,
                            confidence=0.7,
                            details={**base_details, "mechanism": "sso"},
                            summary=f"SSO/SAML entry point: {final}",
                        )}


async def _run_security_configuration(rec: Recorder, targets: list[str], settings: dict) -> AsyncIterator[dict]:
    timeout = float(settings.get("timeout") or 8)
    check_cache = bool(settings.get("include_cache", True))
    check_cors = bool(settings.get("check_cors", True))
    schemes = _split_list(settings.get("schemes"), "https,http") or ["https"]
    urls: list[str] = []
    for tgt in targets:
        host = _host_of(tgt)
        if not host:
            continue
        rec.upsert_target(host, "ip" if _is_ip(host) else ("subdomain" if host.count(".") > 1 else "domain"))
        urls.extend(_scheme_urls(tgt, schemes))
    urls = list(dict.fromkeys(urls))[:100]
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, verify=False,
                                 headers={"User-Agent": USER_AGENT}) as client:
        for url in urls:
            host = _host_of(url)
            try:
                resp = await client.get(url)
            except Exception as exc:
                rec.errors.append(f"{url}: {exc}")
                yield rec.log_event(f"Security config fetch failed {url}: {exc}")
                continue
            headers = {k.lower(): v for k, v in resp.headers.items()}
            final = str(resp.url)
            url_id = None
            try:
                url_id = rec.db.add_web_url(
                    rec.program_id, final, status=resp.status_code,
                    content_type=headers.get("content-type", ""),
                    headers=_redact_headers(dict(resp.headers)),
                    body=resp.text[:2000], source=rec.cap_id,
                )
            except Exception:
                url_id = None
            rec.relate("domain", host, "url", final, "has_security_config")
            observations: list[dict] = []
            for hname, label in SECURITY_HEADERS:
                value = headers.get(hname, "")
                present = bool(value)
                status = "ok" if present else "missing"
                if hname == "content-security-policy" and present and (
                    "unsafe-inline" in value.lower() or "unsafe-eval" in value.lower()
                ):
                    status = "warn"
                if hname == "strict-transport-security" and present and "max-age=0" in value.replace(" ", ""):
                    status = "warn"
                observations.append({"category": "security_header", "key": hname, "label": label,
                                     "value": value, "present": present, "status": status})
            if check_cors:
                for hname in ("access-control-allow-origin", "access-control-allow-credentials",
                              "access-control-allow-methods", "access-control-allow-headers"):
                    value = headers.get(hname, "")
                    if value:
                        status = "warn" if (hname == "access-control-allow-origin" and value == "*") else "info"
                        observations.append({"category": "cors", "key": hname, "value": value,
                                             "present": True, "status": status})
            if check_cache:
                for hname in ("cache-control", "pragma", "expires", "etag", "vary"):
                    value = headers.get(hname, "")
                    observations.append({"category": "cache", "key": hname, "value": value,
                                         "present": bool(value),
                                         "status": "info" if value else "missing"})
            cookies = _parse_set_cookie("\n".join(resp.headers.get_list("set-cookie")))
            for ck in cookies:
                attrs = ck["attrs"]
                observations.append({
                    "category": "cookie", "key": ck["name"],
                    "value": {"secure": "secure" in attrs, "httponly": "httponly" in attrs,
                              "samesite": attrs.get("samesite", ""),
                              "path": attrs.get("path", ""), "domain": attrs.get("domain", "")},
                    "present": True,
                    "status": "ok" if ("secure" in attrs and "httponly" in attrs) else "warn",
                })
            for obs in observations:
                if url_id is not None:
                    try:
                        str_value = obs["value"] if isinstance(obs["value"], str) else json.dumps(obs["value"], default=str)
                        rec.db.record_http_observation(
                            rec.program_id, url_id, obs["category"], obs["key"],
                            str_value, obs["status"],
                            rule_id=f"security-config-{obs['key']}",
                            evidence={"url": final, "value": obs["value"]},
                        )
                    except Exception:
                        pass
                details = {"url": final, "host": host, **obs}
                yield {"event": "finding", "data": rec.finding(
                    obs["key"], kind="security_config", target=host, source=rec.cap_id,
                    confidence=0.9, details=details,
                    summary=f"{obs['key']}: {obs['status']}",
                )}


async def _run_cloud_infrastructure(rec: Recorder, targets: list[str], settings: dict) -> AsyncIterator[dict]:
    timeout = float(settings.get("timeout") or 8)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, verify=False,
                                 headers={"User-Agent": USER_AGENT}) as client:
        for tgt in targets:
            host = _host_of(tgt)
            if not host:
                continue
            rec.upsert_target(host, "ip" if _is_ip(host) else ("subdomain" if host.count(".") > 1 else "domain"))
            cnames: list[str] = []
            current = host
            for _ in range(5):
                recs, _err = await asyncio.to_thread(_dns_query, current, "CNAME", settings)
                if not recs:
                    break
                nxt = recs[0][0].rstrip(".")
                if nxt and nxt not in cnames:
                    cnames.append(nxt)
                    current = nxt
                else:
                    break
            ips = await _resolve_ips(host, timeout=timeout)
            headers: dict[str, str] = {}
            title = ""
            for scheme in ("https", "http"):
                try:
                    resp = await client.get(f"{scheme}://{host}/")
                    headers = {k.lower(): v for k, v in resp.headers.items()}
                    m = re.search(r"(?is)<title[^>]*>(.*?)</title>", resp.text[:100000] or "")
                    if m:
                        title = re.sub(r"\s+", " ", m.group(1)).strip()[:200]
                    break
                except Exception:
                    continue
            blob = " ".join([host] + cnames + [str(v) for v in headers.values()]).lower()
            provider = ""
            cdn = ""
            for name, hints in CLOUD_HINTS.items():
                if any(h in blob for h in hints):
                    provider = name
                    break
            for h in CDN_HINTS:
                if h in blob:
                    cdn = h
                    break
            if headers.get("cf-ray") or "cloudflare" in headers.get("server", ""):
                provider = provider or "cloudflare"
                cdn = cdn or "cloudflare"
            if headers.get("x-amz-cf-id") or "cloudfront" in blob:
                provider = provider or "aws"
                cdn = cdn or "cloudfront"
            if any(k.startswith("x-goog") for k in headers.keys()) or "google" in blob:
                provider = provider or "gcp"
            if "azure" in blob or "windows.net" in blob:
                provider = provider or "azure"
            if "fastly" in blob:
                cdn = cdn or "fastly"
            storage = ""
            for endpoint, hint in STORAGE_HINTS.items():
                if hint in blob:
                    storage = endpoint
                    break
            asn = ""
            org = ""
            if ips:
                try:
                    r2 = await client.get(f"https://rdap.org/ip/{ips[0]}")
                    if r2.status_code == 200:
                        data = r2.json() or {}
                        org = str(data.get("name") or "")
                        handle = str(data.get("handle") or "")
                        if handle.upper().startswith("AS"):
                            asn = handle.upper()
                        for ent in data.get("entities") or []:
                            vc = ent.get("vcardArray")
                            if isinstance(vc, list) and len(vc) > 1:
                                for item in vc[1]:
                                    if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                                        org = org or str(item[3])
                            h = str(ent.get("handle") or "")
                            if h.upper().startswith("AS"):
                                asn = asn or h.upper()
                except Exception:
                    pass
            if provider or cdn or storage or ips:
                try:
                    rec.db.record_network_asset(
                        rec.program_id, host, "domain", asn=asn, org=org,
                        cloud=provider, cdn=cdn, source=rec.cap_id, confidence=75,
                        metadata={"cnames": cnames, "ips": ips,
                                  "headers": _redact_headers(headers),
                                  "title": title, "storage": storage},
                    )
                except Exception:
                    pass
            for ip in ips:
                rec.upsert_target(ip, "ip")
                rec.relate("domain", host, "ip", ip, "resolves_to")
            if provider:
                rec.relate("domain", host, "cloud_provider", provider, "hosted_on")
                yield {"event": "finding", "data": rec.finding(
                    host, kind="cloud_provider", target=host, source=rec.cap_id,
                    confidence=0.75,
                    details={"host": host, "provider": provider, "cnames": cnames,
                             "ips": ips, "evidence": "cname/header hints"},
                    summary=f"{host} -> cloud provider {provider}",
                )}
            if cdn:
                yield {"event": "finding", "data": rec.finding(
                    host, kind="cdn", target=host, source=rec.cap_id,
                    confidence=0.75,
                    details={"host": host, "cdn": cdn, "cnames": cnames, "ips": ips},
                    summary=f"{host} -> CDN {cdn}",
                )}
            if storage:
                rec.relate("domain", host, "storage_endpoint", storage, "has_storage")
                yield {"event": "finding", "data": rec.finding(
                    host, kind="storage_endpoint", target=host, source=rec.cap_id,
                    confidence=0.8,
                    details={"host": host, "storage_endpoint": storage, "cnames": cnames},
                    summary=f"{host} -> storage endpoint {storage}",
                )}
            if asn:
                yield {"event": "finding", "data": rec.finding(
                    host, kind="asn", target=host, source=rec.cap_id,
                    confidence=0.8,
                    details={"host": host, "asn": asn, "org": org, "ips": ips},
                    summary=f"{host} -> {asn} {org}".strip(),
                )}
            if not (provider or cdn or storage or asn):
                yield rec.log_event(f"No cloud/CDN indicators found for {host}")


async def _run_active_subdomain_discovery(rec: Recorder, targets: list[str], settings: dict) -> AsyncIterator[dict]:
    words = _split_list(settings.get("wordlist"), SUBDOMAIN_WORDS)
    if not words:
        words = _split_list(SUBDOMAIN_WORDS)
    words = [str(w).strip().strip(".") for w in words if str(w).strip()][:500]
    resolvers = str(settings.get("resolvers") or "1.1.1.1,8.8.8.8")
    timeout = float(settings.get("timeout") or 5)
    concurrency = max(1, int(settings.get("concurrency") or 32))
    engine_id, engine_bin, notes = rb.resolve_recon_engine("active-subdomain-discovery", settings)
    for note in notes:
        yield rec.log_event(note)
    for tgt in targets:
        host = _host_of(tgt)
        if not host or _is_ip(host):
            continue
        base = _base_domain(host) if host.count(".") > 1 else host
        rec.upsert_target(base, "domain")
        found: dict[str, str] = {}
        if engine_id == "shuffledns" and engine_bin:
            yield rec.log_event(f"Running shuffledns on {base} with {len(words)} word(s)")
            hosts, note = await rb.run_shuffledns(engine_bin, base, words, resolvers)
            if note:
                yield rec.log_event(note)
            for name in hosts:
                found[name] = "shuffledns"
        elif engine_id == "amass" and engine_bin:
            yield rec.log_event(f"Running amass active enumeration on {base}")
            hosts, note = await rb.run_amass(
                engine_bin, base, active=True,
                timeout_seconds=max(45.0, timeout * 12),
            )
            if note:
                yield rec.log_event(note)
            for name in hosts:
                found[name] = "amass"
        if not found:
            if engine_id:
                yield rec.log_event("External engine returned no hostnames; using built-in wordlist resolution.")
            yield rec.log_event(f"Resolving {len(words)} subdomain candidate(s) for {base}")
            sem = asyncio.Semaphore(concurrency)

            async def one(word: str, base: str = base) -> tuple[str, bool]:
                cand = f"{word}.{base}"
                async with sem:
                    recs, _err = await asyncio.to_thread(_dns_query, cand, "A", settings)
                return cand, bool(recs)

            tasks = [asyncio.create_task(one(w)) for w in words]
            for fut in asyncio.as_completed(tasks):
                cand, ok = await fut
                if ok:
                    found[cand] = "builtin"
        for name, src in sorted(found.items()):
            if name == base or not valid_hostname(name):
                continue
            rec.upsert_target(name, "subdomain")
            rec.relate("domain", base, "subdomain", name, "has_subdomain")
            yield {"event": "finding", "data": rec.finding(
                name, kind="subdomain", target=base, source=src,
                confidence=0.85 if src != "builtin" else 0.75,
                details={"host": name, "domain": base, "engine": src},
                summary=f"Subdomain {name} discovered by {src}",
            )}
        if not found:
            yield rec.log_event(f"No subdomains found for {base}.")


async def _run_technology_detection(rec: Recorder, targets: list[str], settings: dict) -> AsyncIterator[dict]:
    schemes = _split_list(settings.get("schemes"), "https,http") or ["https"]
    timeout = float(settings.get("timeout") or 8)
    detect_tech = bool(settings.get("technologies", True))
    engine_id, engine_bin, notes = rb.resolve_recon_engine("technology-detection", settings)
    for note in notes:
        yield rec.log_event(note)
    url_targets: list[str] = []
    for tgt in targets:
        host = _host_of(tgt)
        if not host:
            continue
        rec.upsert_target(host, "ip" if _is_ip(host) else ("subdomain" if host.count(".") > 1 else "domain"))
        if "://" in tgt:
            url_targets.append(tgt.strip())
        else:
            url_targets.extend(_scheme_urls(tgt, schemes))
    if engine_id == "httpx" and engine_bin:
        yield rec.log_event(f"Detecting technologies with httpx on {len(url_targets)} URL(s)")
        rows, note = await rb.run_httpx(engine_bin, url_targets, timeout=timeout, tech=detect_tech)
        if note:
            yield rec.log_event(note)
        count = 0
        for row in rows:
            url = str(row.get("final_url") or row.get("url") or "")
            host = str(row.get("host") or _host_of(url) or "")
            if not url or not host:
                continue
            headers = _redact_headers(row.get("headers") or {})
            techs = list(row.get("technologies") or [])
            for tech in _detect_technologies(headers, ""):
                if tech["name"] not in techs:
                    techs.append(tech["name"])
            for name in techs:
                count += 1
                try:
                    rec.db.record_tech_hit(rec.program_id, host, name, "", source="httpx", confidence=0.8)
                except Exception:
                    pass
                rec.relate("domain", host, "url", url, "has_url")
                rec.relate("url", url, "technology", name, "uses")
                rec.relate("domain", host, "technology", name, "uses")
                yield {"event": "finding", "data": rec.finding(
                    name, kind="technology", target=host, source="httpx",
                    confidence=0.8,
                    details={"technology": name, "host": host, "url": url,
                             "engine": "httpx", "wappalyzer": True},
                    summary=f"Technology {name} on {url} (httpx/Wappalyzer)",
                )}
        if count:
            yield rec.log_event(f"httpx detected {count} technology hit(s).")
            return
        yield rec.log_event("httpx detected no technologies; using built-in fingerprint detection.")
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, verify=False,
                                 headers={"User-Agent": USER_AGENT}) as client:
        for url in url_targets:
            try:
                resp = await client.get(url)
            except Exception:
                continue
            host = _host_of(str(resp.url))
            if not host:
                continue
            headers = _redact_headers(dict(resp.headers))
            body = resp.text[:200000] if resp.text else ""
            techs = _detect_technologies(headers, body)
            try:
                rec.db.add_web_url(
                    rec.program_id, str(resp.url), method="GET", status=resp.status_code,
                    content_type=headers.get("content-type", ""), depth=0,
                    headers=headers, body=body[:5000], source=rec.cap_id,
                )
            except Exception:
                pass
            for tech in techs:
                name = tech["name"]
                try:
                    rec.db.record_tech_hit(
                        rec.program_id, host, name, tech.get("version", ""),
                        source=rec.cap_id, confidence=0.7,
                    )
                except Exception:
                    pass
                rec.relate("domain", host, "url", str(resp.url), "has_url")
                rec.relate("url", str(resp.url), "technology", name, "uses")
                rec.relate("domain", host, "technology", name, "uses")
                yield {"event": "finding", "data": rec.finding(
                    name, kind="technology", target=host, source=rec.cap_id,
                    confidence=0.7,
                    details={"technology": name, "version": tech.get("version", ""),
                             "host": host, "url": str(resp.url), "engine": "builtin"},
                    summary=f"Technology {name} on {resp.url}",
                )}


async def _run_javascript_discovery(rec: Recorder, targets: list[str], settings: dict) -> AsyncIterator[dict]:
    schemes = _split_list(settings.get("schemes"), "https,http") or ["https"]
    depth = max(1, int(settings.get("depth") or 2))
    timeout = float(settings.get("timeout") or 8)
    max_js = max(1, int(settings.get("max_js") or 40))
    extract_endpoints = bool(settings.get("extract_endpoints", True))
    engine_id, engine_bin, notes = rb.resolve_recon_engine("javascript-discovery", settings)
    for note in notes:
        yield rec.log_event(note)
    target_urls: list[str] = []
    for tgt in targets:
        host = _host_of(tgt)
        if not host:
            continue
        rec.upsert_target(host, "ip" if _is_ip(host) else ("subdomain" if host.count(".") > 1 else "domain"))
        if "://" in tgt:
            target_urls.append(tgt.strip())
        else:
            target_urls.extend(_scheme_urls(tgt, schemes))
    js_urls: list[tuple[str, str]] = []
    seen_js: set[str] = set()
    katana_endpoints: list[str] = []
    roots = _scope_roots(targets)
    if engine_id == "katana" and engine_bin:
        yield rec.log_event(f"Crawling {len(target_urls)} URL(s) with katana for JavaScript files")
        rows, note = await rb.run_katana(
            engine_bin, target_urls, depth=depth, timeout=timeout,
            js_crawl=True, forms=False, max_timeout=90.0,
        )
        if note:
            yield rec.log_event(note)
        for row in rows:
            ep = str(row.get("endpoint") or "")
            if not ep or not _in_scope(ep, roots):
                continue
            path_l = (urlsplit(ep).path or "").lower()
            ctype = str(row.get("content_type") or "").lower()
            if path_l.endswith(".js") or "javascript" in ctype:
                if ep not in seen_js:
                    seen_js.add(ep)
                    js_urls.append((ep, "katana"))
            elif ep not in target_urls and (urlsplit(ep).path or "").count("/") >= 2:
                katana_endpoints.append(ep)
        yield rec.log_event(f"katana returned {len(js_urls)} JavaScript file(s)")
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, verify=False,
                                 headers={"User-Agent": USER_AGENT}) as client:
        for page in target_urls[:20]:
            try:
                resp = await client.get(page)
            except Exception:
                continue
            body = resp.text[:300000] if resp.text else ""
            for src in re.findall(r"(?is)<script[^>]+src=[\"']([^\"']+)[\"']", body):
                full = urljoin(str(resp.url), src.strip())
                if full and _host_of(full) and full not in seen_js and _in_scope(full, roots):
                    seen_js.add(full)
                    js_urls.append((full, "page"))
        linkfinder_bin = engine_bin if engine_id == "linkfinder" else rb.engine_path("linkfinder")
        for js_url, src in js_urls[:max_js]:
            host = _host_of(js_url)
            try:
                rec.db.add_web_url(
                    rec.program_id, js_url, method="GET",
                    content_type="application/javascript", depth=0, source=rec.cap_id,
                )
            except Exception:
                pass
            rec.relate("domain", host, "javascript", js_url, "loads")
            yield {"event": "finding", "data": rec.finding(
                js_url, kind="javascript", target=host, source=src,
                confidence=0.8,
                details={"url": js_url, "host": host, "discovery": src, "engine": engine_id or "builtin"},
                summary=f"JavaScript file: {js_url}",
            )}
            if not extract_endpoints:
                continue
            endpoints: list[str] = []
            extractor = "javascript_regex"
            if linkfinder_bin:
                eps, note = await rb.run_linkfinder(linkfinder_bin, js_url, timeout=30.0)
                if note:
                    yield rec.log_event(note)
                if eps:
                    endpoints.extend(eps)
                    extractor = "linkfinder"
            if not endpoints:
                try:
                    js_resp = await client.get(js_url)
                    js_body = (js_resp.text or "")[:400000]
                except Exception:
                    js_body = ""
                for match in re.findall(
                    r"[\"']((?:/|https?://)[A-Za-z0-9_\-./?&=#%:]{2,200})[\"']",
                    js_body,
                )[:300]:
                    endpoints.append(match)
            seen_ep: set[str] = set()
            for ep in endpoints[:200]:
                ep_s = str(ep).strip()
                if not ep_s or ep_s.startswith(("data:", "javascript:", "mailto:", "#")):
                    continue
                full = urljoin(js_url, ep_s)
                if not full.startswith(("http://", "https://")) or full == js_url or full in seen_ep:
                    continue
                if not _in_scope(full, roots):
                    continue
                seen_ep.add(full)
                ep_host = _host_of(full) or host
                rec.relate("javascript", js_url, "endpoint", full, "contains_endpoint")
                yield {"event": "finding", "data": rec.finding(
                    full, kind="endpoint", target=ep_host, source=extractor,
                    confidence=0.65,
                    details={"endpoint": full, "url": full, "source_file": js_url,
                             "discovery": extractor,
                             "engine": "linkfinder" if extractor == "linkfinder" else "builtin"},
                    summary=f"Endpoint from {js_url}: {full}",
                )}
        if extract_endpoints and katana_endpoints:
            seen_ep2: set[str] = set()
            for ep in katana_endpoints:
                if ep in seen_ep2 or ep in seen_js or ep in target_urls:
                    continue
                seen_ep2.add(ep)
                host = _host_of(ep)
                if not host:
                    continue
                try:
                    rec.db.add_web_url(rec.program_id, ep, method="GET", source=rec.cap_id)
                except Exception:
                    pass
                rec.relate("domain", host, "url", ep, "has_page")
                yield {"event": "finding", "data": rec.finding(
                    ep, kind="endpoint", target=host, source="katana",
                    confidence=0.65,
                    details={"endpoint": ep, "url": ep, "discovery": "katana_js_crawl", "engine": "katana"},
                    summary=f"Crawled endpoint: {ep}",
                )}
    if not js_urls:
        yield rec.log_event("No JavaScript files were discovered.")


async def _run_screenshot_collection(rec: Recorder, targets: list[str], settings: dict) -> AsyncIterator[dict]:
    schemes = _split_list(settings.get("schemes"), "https,http") or ["https"]
    timeout = float(settings.get("timeout") or 20)
    full_page = bool(settings.get("full_page", False))
    engine_id, engine_bin, notes = rb.resolve_recon_engine("screenshot-collection", settings)
    for note in notes:
        yield rec.log_event(note)
    urls: list[str] = []
    for tgt in targets:
        host = _host_of(tgt)
        if not host:
            continue
        rec.upsert_target(host, "ip" if _is_ip(host) else ("subdomain" if host.count(".") > 1 else "domain"))
        if "://" in tgt:
            urls.append(tgt.strip())
        else:
            urls.extend(_scheme_urls(tgt, schemes))
    if engine_id == "gowitness" and engine_bin:
        out_dir = Path(__file__).resolve().parents[3] / "reports" / "recon_screenshots" / rec.run_id
        yield rec.log_event(f"Capturing screenshots with gowitness for {len(urls)} URL(s)")
        rows, note = await rb.run_gowitness(
            engine_bin, urls, out_dir,
            timeout=min(timeout, 60.0), full_page=full_page,
        )
        if note:
            yield rec.log_event(note)
        count = 0
        for row in rows:
            url = str(row.get("url") or "")
            host = _host_of(url)
            if not url or not host:
                continue
            count += 1
            filename = str(row.get("filename") or "")
            if filename:
                cand = Path(filename)
                if not cand.is_absolute() and (out_dir / filename).exists():
                    filename = str(out_dir / filename)
            details = {
                "url": url, "screenshot": filename, "title": row.get("title") or "",
                "status": row.get("status"), "engine": "gowitness",
            }
            if filename:
                rec.relate("domain", host, "screenshot", filename, "has_screenshot")
            rec.relate("domain", host, "url", url, "has_page")
            yield {"event": "finding", "data": rec.finding(
                url, kind="screenshot", target=host, source="gowitness",
                confidence=0.85, details=details,
                summary=f"Screenshot captured: {url}",
            )}
        if count:
            yield rec.log_event(f"gowitness captured {count} screenshot(s).")
            return
        yield rec.log_event("gowitness captured no screenshots; using built-in HTTP probe.")
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, verify=False,
                                 headers={"User-Agent": USER_AGENT}) as client:
        for url in urls:
            try:
                resp = await client.get(url)
            except Exception as exc:
                rec.errors.append(f"{url}: {exc}")
                continue
            host = _host_of(str(resp.url))
            if not host:
                continue
            title = ""
            match = re.search(r"(?is)<title[^>]*>(.*?)</title>", resp.text[:200000] if resp.text else "")
            if match:
                title = re.sub(r"\s+", " ", match.group(1)).strip()[:200]
            details = {
                "url": url, "final_url": str(resp.url), "status": resp.status_code,
                "title": title, "screenshot": "", "engine": "builtin",
                "note": "Screenshot image requires gowitness",
            }
            rec.relate("domain", host, "url", str(resp.url), "has_page")
            yield {"event": "finding", "data": rec.finding(
                str(resp.url), kind="screenshot", target=host, source=rec.cap_id,
                confidence=0.4, details=details,
                summary=f"{resp.status_code} {title or url} (no screenshot engine)",
            )}


def _native_tls_probe(host: str, port: int, timeout: float) -> tuple[bytes, dict[str, Any]]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection((host, port), timeout=timeout)
    try:
        with ctx.wrap_socket(raw, server_hostname=host) as ssock:
            ssock.settimeout(timeout)
            der = ssock.getpeercert(binary_form=True) or b""
            cipher = ssock.cipher() or ("", "", 0)
            return der, {
                "version": ssock.version() or "",
                "cipher": cipher[0] if len(cipher) > 0 else "",
                "protocol": cipher[1] if len(cipher) > 1 else "",
                "bits": cipher[2] if len(cipher) > 2 else 0,
                "alpn": ssock.selected_alpn_protocol() or "",
            }
    finally:
        try:
            raw.close()
        except Exception:
            pass


async def _run_tls_analysis(rec: Recorder, targets: list[str], settings: dict) -> AsyncIterator[dict]:
    port = int(settings.get("port") or 443)
    timeout = float(settings.get("timeout") or 12)
    include_weak = bool(settings.get("include_weak", True))
    engine_id, engine_bin, notes = rb.resolve_recon_engine("tls-analysis", settings)
    for note in notes:
        yield rec.log_event(note)
    for tgt in targets:
        host = _host_of(tgt)
        if not host:
            continue
        rec.upsert_target(host, "ip" if _is_ip(host) else ("subdomain" if host.count(".") > 1 else "domain"))
        engine_count = 0
        if engine_id == "testssl" and engine_bin:
            rec.relate("domain", host, "certificate", host, "has_certificate")
            out_file = Path(tempfile.gettempdir()) / f"testssl-{rec.run_id}-{uuid.uuid4().hex[:6]}.json"
            yield rec.log_event(f"Running testssl.sh on {host}:{port}")
            rows, note = await rb.run_testssl(
                engine_bin, f"{host}:{port}", out_file,
                timeout=min(150.0, max(45.0, timeout * 6)), fast=True,
            )
            if note:
                yield rec.log_event(note)
            try:
                if out_file.exists():
                    out_file.unlink()
            except Exception:
                pass
            for row in rows:
                text = str(row.get("finding") or row.get("id") or "")
                if not text:
                    continue
                engine_count += 1
                sev = str(row.get("severity") or "INFO")
                details = {
                    "host": host, "port": port, "test_id": row.get("id") or "",
                    "severity": sev, "finding": text,
                    "cve": row.get("cve") or "", "engine": "testssl",
                }
                yield {"event": "finding", "data": rec.finding(
                    text, kind="tls_finding", target=host, source="testssl",
                    confidence=0.85, details=details,
                    summary=f"[{sev}] {text}",
                )}
        elif engine_id == "tlsx" and engine_bin:
            yield rec.log_event(f"Running tlsx on {host}:{port}")
            rc, out, err = await rb.run_engine_command(
                "tlsx", engine_bin, ["-u", f"{host}:{port}", "-j", "-silent"],
                timeout=timeout + 15.0,
            )
            for obj in rb._json_lines(out):
                engine_count += 1
                rec.relate("domain", host, "certificate", host, "has_certificate")
                details = {"host": host, "port": port, "engine": "tlsx", **obj}
                yield {"event": "finding", "data": rec.finding(
                    host, kind="tls_certificate", target=host, source="tlsx",
                    confidence=0.85, details=details,
                    summary=f"TLS certificate on {host}:{port} (tlsx)",
                )}
        elif engine_id == "openssl" and engine_bin:
            yield rec.log_event(f"Running openssl on {host}:{port}")
            info, note = await rb.run_openssl(engine_bin, host, port, timeout=timeout)
            if note:
                yield rec.log_event(note)
            der = info.get("der") or b""
            if der:
                try:
                    cert = _parse_der_cert(der)
                except Exception as exc:
                    rec.errors.append(f"openssl certificate {host}:{port}: {exc}")
                    cert = {}
                if cert:
                    engine_count += 1
                    try:
                        rec.db.record_cert(
                            host, cert["serial"], cert["subject"], cert["issuer"], cert["sans"],
                            cert["not_before"], cert["not_after"], cert["sha256"],
                            source=rec.cap_id, pem=cert["pem"],
                        )
                    except Exception:
                        pass
                    rec.relate("domain", host, "certificate", cert["sha256"][:16], "has_certificate")
                    details = {
                        "host": host, "port": port,
                        **{k: cert.get(k) for k in (
                            "subject", "issuer", "sans", "not_before", "not_after",
                            "signature_algorithm", "serial", "sha256",
                        )},
                        "wildcards": [s for s in cert.get("sans", []) if str(s).startswith("*.")],
                        "protocol": info.get("protocol", ""),
                        "cipher": info.get("cipher", ""),
                        "chain_length": info.get("chain_length", 0),
                        "verify": info.get("verify", ""),
                        "engine": "openssl",
                    }
                    yield {"event": "finding", "data": rec.finding(
                        host, kind="tls_certificate", target=host, source="openssl",
                        confidence=0.9, details=details,
                        summary=f"TLS {info.get('protocol', '')} | {cert.get('issuer', '')} (openssl)",
                    )}
                    if info.get("protocol") or info.get("cipher"):
                        yield {"event": "finding", "data": rec.finding(
                            f"{info.get('protocol', '')}:{info.get('cipher', '')}",
                            kind="tls_protocol", target=host, source="openssl",
                            confidence=0.85,
                            details={"host": host, "port": port,
                                     "protocol": info.get("protocol", ""),
                                     "cipher": info.get("cipher", ""),
                                     "engine": "openssl"},
                            summary=f"{host}:{port} uses {info.get('protocol', '')} with {info.get('cipher', '')} (openssl)",
                        )}
        if not engine_count:
            if engine_id:
                yield rec.log_event("External TLS engine produced no results; using built-in TLS analysis.")
            try:
                der, tlsinfo = await asyncio.to_thread(_native_tls_probe, host, port, timeout)
            except Exception as exc:
                rec.errors.append(f"TLS {host}:{port}: {exc}")
                yield rec.log_event(f"TLS connection failed for {host}:{port}: {exc}")
                continue
            cert = _parse_der_cert(der) if der else {}
            if cert:
                try:
                    rec.db.record_cert(
                        host, cert["serial"], cert["subject"], cert["issuer"], cert["sans"],
                        cert["not_before"], cert["not_after"], cert["sha256"],
                        source=rec.cap_id, pem=cert["pem"],
                    )
                except Exception:
                    pass
                rec.relate("domain", host, "certificate", cert["sha256"][:16], "has_certificate")
                days = ""
                try:
                    na = datetime.fromisoformat(cert["not_after"].replace("Z", "+00:00"))
                    days = str((na - datetime.now(UTC)).days)
                except Exception:
                    pass
                details = {
                    "host": host, "port": port,
                    **{k: cert.get(k) for k in (
                        "subject", "issuer", "sans", "wildcards", "not_before",
                        "not_after", "signature_algorithm", "serial", "sha256",
                    )},
                    "days_remaining": days, "engine": "builtin", **tlsinfo,
                }
                yield {"event": "finding", "data": rec.finding(
                    host, kind="tls_certificate", target=host, source=rec.cap_id,
                    confidence=0.9, details=details,
                    summary=f"TLS {tlsinfo.get('version', '')} | {cert.get('issuer', '')} | expires in {days or '?'} days",
                )}
            if include_weak:
                details = {
                    "host": host, "port": port,
                    "protocol": tlsinfo.get("version", ""),
                    "cipher": tlsinfo.get("cipher", ""),
                    "cipher_bits": tlsinfo.get("bits", 0),
                    "key_exchange": tlsinfo.get("protocol", ""),
                    "alpn": tlsinfo.get("alpn", ""), "engine": "builtin",
                }
                yield {"event": "finding", "data": rec.finding(
                    f"{tlsinfo.get('version', '')}:{tlsinfo.get('cipher', '')}",
                    kind="tls_protocol", target=host, source=rec.cap_id,
                    confidence=0.85, details=details,
                    summary=f"{host}:{port} uses {tlsinfo.get('version', '')} with {tlsinfo.get('cipher', '')}",
                )}


async def _run_email_intelligence(rec: Recorder, targets: list[str], settings: dict) -> AsyncIterator[dict]:
    timeout = float(settings.get("timeout") or 10)
    max_emails = max(1, int(settings.get("max_emails") or 100))
    sources = str(settings.get("sources") or "bing,duckduckgo")
    email_re = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
    bad_ext = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".css", ".js")
    engine_id, engine_bin, notes = rb.resolve_recon_engine("email-intelligence", settings)
    for note in notes:
        yield rec.log_event(note)
    for tgt in targets:
        host = _host_of(tgt)
        if not host:
            continue
        domain = _base_domain(host) if not _is_ip(host) and host.count(".") > 1 else host
        rec.upsert_target(domain, "domain")
        emails: list[str] = []
        if engine_id == "theharvester" and engine_bin:
            yield rec.log_event(f"Running theHarvester for {domain}")
            found, note = await rb.run_theharvester(
                engine_bin, domain, sources=sources, limit=max_emails,
                timeout=min(150.0, max(45.0, timeout * 8)),
            )
            if note:
                yield rec.log_event(note)
            emails.extend(found)
        if not emails:
            if engine_id:
                yield rec.log_event("theHarvester returned no emails; using built-in email discovery.")
            urls = [
                f"https://{domain}/", f"http://{domain}/",
                f"https://{domain}/contact", f"https://{domain}/about",
                f"https://{domain}/contact-us",
            ]
            async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, verify=False,
                                         headers={"User-Agent": USER_AGENT}) as client:
                for url in urls:
                    try:
                        resp = await client.get(url)
                    except Exception:
                        continue
                    body = resp.text[:300000] if resp.text else ""
                    for href in re.findall(r"(?i)mailto:([^\"'>?\s]+)", body):
                        emails.append(href)
                    for match in email_re.findall(body):
                        emails.append(match)
            try:
                records, _err = await asyncio.to_thread(_dns_query, domain, "TXT", settings)
                for value, _ttl in records:
                    for match in email_re.findall(str(value)):
                        emails.append(match)
            except Exception:
                pass
        cleaned: list[str] = []
        seen: set[str] = set()
        for raw_email in emails:
            email = str(raw_email).strip().strip(".,;:<>").lower()
            if not email or email in seen or "." not in email.split("@")[-1]:
                continue
            if email.endswith(bad_ext) or email.startswith(("example@", "user@")):
                continue
            seen.add(email)
            cleaned.append(email)
            if len(cleaned) >= max_emails:
                break
        src = engine_id or "builtin"
        for email in cleaned:
            rec.relate("domain", domain, "email", email, "has_email")
            yield {"event": "finding", "data": rec.finding(
                email, kind="email", target=domain, source=src,
                confidence=0.75 if src != "builtin" else 0.65,
                details={"email": email, "domain": domain, "source": src},
                summary=f"Email: {email}",
            )}
        if not cleaned:
            yield rec.log_event(f"No public email addresses found for {domain}.")


async def _run_historical_data(rec: Recorder, targets: list[str], settings: dict) -> AsyncIterator[dict]:
    timeout = float(settings.get("timeout") or 30)
    include_subs = bool(settings.get("include_subdomains", True))
    max_urls = max(1, int(settings.get("max_urls") or 1000))
    engine_id, engine_bin, notes = rb.resolve_recon_engine("historical-data", settings)
    for note in notes:
        yield rec.log_event(note)
    per_target = max(1, max_urls // max(1, len(targets)))
    for tgt in targets:
        host = _host_of(tgt)
        if not host:
            continue
        domain = _base_domain(host) if not _is_ip(host) and host.count(".") > 1 else host
        rec.upsert_target(domain, "domain")
        urls: list[str] = []
        if engine_id == "gau" and engine_bin:
            yield rec.log_event(f"Fetching historical URLs with gau for {domain}")
            found, note = await rb.run_gau(
                engine_bin, domain if include_subs else host,
                timeout=min(90.0, max(15.0, timeout)),
            )
            if note:
                yield rec.log_event(note)
            urls.extend(found)
        elif engine_id == "waybackurls" and engine_bin:
            yield rec.log_event(f"Fetching historical URLs with waybackurls for {domain}")
            found, note = await rb.run_waybackurls(
                engine_bin, domain if include_subs else host,
                timeout=min(90.0, max(15.0, timeout)),
            )
            if note:
                yield rec.log_event(note)
            urls.extend(found)
        if not urls:
            if engine_id:
                yield rec.log_event("Engine returned no URLs; using built-in Wayback CDX lookup.")
            yield rec.log_event(f"Querying Wayback CDX for {domain}")
            try:
                async with httpx.AsyncClient(timeout=min(max(timeout, 8.0), 60.0),
                                             follow_redirects=True,
                                             headers={"User-Agent": USER_AGENT}) as client:
                    res = await client.get(
                        "https://web.archive.org/cdx/search/cdx",
                        params={
                            "url": f"{'*.' if include_subs else ''}{domain}/*",
                            "output": "json", "fl": "original",
                            "collapse": "urlkey", "limit": str(per_target),
                        },
                    )
                    if res.status_code == 200:
                        data = res.json()
                        if isinstance(data, list):
                            for row in data:
                                if isinstance(row, list) and row and str(row[0]).startswith(("http://", "https://")):
                                    urls.append(str(row[0]))
                                elif isinstance(row, str) and row.startswith(("http://", "https://")):
                                    urls.append(row)
                    else:
                        yield rec.log_event(f"Wayback CDX returned HTTP {res.status_code}")
            except Exception as exc:
                rec.errors.append(f"wayback cdx {domain}: {exc}")
                yield rec.log_event(f"Wayback CDX query failed for {domain}: {exc}")
        seen_urls: set[str] = set()
        count = 0
        src = engine_id or "wayback_cdx"
        for url in urls:
            if count >= per_target:
                break
            url = str(url).strip()
            if not url.startswith(("http://", "https://")) or url in seen_urls:
                continue
            seen_urls.add(url)
            count += 1
            url_host = _host_of(url)
            if include_subs and url_host and url_host != domain and url_host.endswith("." + domain):
                rec.upsert_target(url_host, "subdomain" if url_host.count(".") > 1 else "domain")
                rec.relate("domain", domain, "subdomain", url_host, "historical_subdomain")
            try:
                rec.db.add_web_url(rec.program_id, url, method="GET", depth=0, source=rec.cap_id)
            except Exception:
                pass
            if url_host:
                rec.relate("domain", url_host, "url", url, "has_historical_url")
            yield {"event": "finding", "data": rec.finding(
                url, kind="historical_url", target=url_host or domain, source=src,
                confidence=0.7,
                details={"url": url, "host": url_host, "domain": domain,
                         "source": src, "historical": True},
                summary=f"Historical URL ({src}): {url}",
            )}
        yield rec.log_event(f"Collected {count} historical URL(s) for {domain}.")


async def _run_routing_traceroute(rec: Recorder, targets: list[str], settings: dict) -> AsyncIterator[dict]:
    engine_id, engine_bin, notes = rb.resolve_recon_engine("routing-traceroute", settings)
    for note in notes:
        yield rec.log_event(note)
    timeout = float(settings.get("timeout") or 60)
    for tgt in targets:
        host = _host_of(tgt)
        if not host:
            continue
        rec.upsert_target(host, "ip" if _is_ip(host) else ("subdomain" if host.count(".") > 1 else "domain"))
    if engine_id == "traceroute" and engine_bin:
        for tgt in targets:
            host = _host_of(tgt)
            if not host:
                continue
            yield rec.log_event(f"Tracing route to {host}")
            rows, note = await rb.run_traceroute(engine_bin, host, timeout=timeout)
            if note:
                yield rec.log_event(note)
            count = 0
            for row in rows:
                hop = int(row.get("hop") or 0)
                ip = str(row.get("ip") or "")
                rtt = int(row.get("rtt_ms") or 0)
                if ip:
                    rec.upsert_target(ip, "ip")
                rec.intel(host, "route_hop", {"hop": hop, "ip": ip, "rtt_ms": rtt}, 70)
                yield {"event": "finding", "data": rec.finding(
                    f"hop {hop}: {ip}", kind="route_hop", target=host, source="traceroute",
                    confidence=0.8, details={"host": host, "hop": hop, "ip": ip,
                                            "rtt_ms": rtt, "engine": "traceroute"},
                    summary=f"{host} hop {hop} {ip} {rtt}ms (traceroute)",
                )}
                count += 1
            if count:
                yield rec.log_event(f"traceroute returned {count} hop(s) for {host}.")
            else:
                yield rec.log_event(f"traceroute returned no hops for {host}.")
        return
    yield rec.log_event("No traceroute binary installed; using built-in (unavailable).")


RUNNERS = {
    "domain-intelligence": _run_domain_intelligence,
    "certificate-intelligence": _run_certificate_intelligence,
    "dns-enumeration": _run_dns_enumeration,
    "dns-resolution": _run_dns_resolution,
    "network-discovery": _run_network_discovery,
    "service-discovery": _run_service_discovery,
    "content-discovery": _run_content_discovery,
    "application-mapping": _run_application_mapping,
    "api-discovery": _run_api_discovery,
    "parameter-discovery": _run_parameter_discovery,
    "authentication-surface": _run_authentication_surface,
    "security-configuration": _run_security_configuration,
    "cloud-infrastructure": _run_cloud_infrastructure,
    "active-subdomain-discovery": _run_active_subdomain_discovery,
    "technology-detection": _run_technology_detection,
    "javascript-discovery": _run_javascript_discovery,
    "screenshot-collection": _run_screenshot_collection,
    "tls-analysis": _run_tls_analysis,
    "email-intelligence": _run_email_intelligence,
    "historical-data": _run_historical_data,
    "routing-traceroute": _run_routing_traceroute,
}

from .recon_network_runners import NETWORK_RUNNERS as _NETWORK_RUNNERS  # noqa: E402
RUNNERS.update(_NETWORK_RUNNERS)


async def stream_capability(cap_id: str, targets: list[str], settings: dict,
                            db: Database, program_id: int, run_id: str) -> AsyncIterator[dict]:
    """Run one capability as an async stream of log/finding/completed events."""
    defn = get_capability(cap_id)
    if defn is None or defn.get("kind") != "scan":
        yield {"event": "error", "error": f"Unknown or non-streaming capability: {cap_id}"}
        return
    runner = RUNNERS.get(cap_id)
    if runner is None:
        yield {"event": "error", "error": f"No runner registered for capability: {cap_id}"}
        return
    clean_targets = [str(t).strip() for t in (targets or []) if str(t).strip()]
    if not clean_targets:
        yield {"event": "error", "error": "At least one target is required."}
        return
    query = ", ".join(clean_targets)[:500]
    rec = Recorder(db, program_id, cap_id, run_id, query)
    rec.start()
    yield {"event": "run", "data": {"run_id": run_id, "source_id": rec.source_id,
                                    "capability": cap_id, "targets": clean_targets}}
    filtered: list[str] = []
    skipped: list[str] = []
    for t in clean_targets:
        if rec.is_excluded(t):
            skipped.append(t)
        else:
            filtered.append(t)
    if skipped:
        yield rec.log_event(f"Skipped excluded target(s): {', '.join(skipped)}")
    if not filtered:
        rec.errors.append("All targets are excluded")
        rec.finish("failed")
        yield {"event": "error", "error": "All targets are excluded by the exclusion list."}
        return
    yield rec.log_event(f"Starting {defn['label']} for {len(filtered)} target(s).")
    try:
        async for ev in runner(rec, filtered, settings or {}):
            yield ev
    except asyncio.CancelledError:
        rec.finish("cancelled")
        raise
    except Exception as exc:
        rec.errors.append(str(exc))
        rec.finish("failed")
        yield {"event": "error", "error": str(exc)}
        return
    rec.finish("completed")
    elapsed = round(time.time() - rec.started, 2)
    yield {"event": "completed", "data": {
        "status": "completed", "count": rec.count, "run_id": run_id,
        "source_id": rec.source_id, "elapsed_seconds": elapsed,
        "errors": rec.errors[:10],
    }}


# ---------------------------------------------------------------------------
# Target helpers
# ---------------------------------------------------------------------------

def detect_target_type(value: str) -> tuple[str, bool]:
    v = (value or "").strip()
    if not v:
        return "", False
    try:
        ipaddress.ip_address(v)
        return "ip", True
    except ValueError:
        pass
    if "/" in v:
        try:
            ipaddress.ip_network(v, strict=False)
            return "cidr", True
        except ValueError:
            pass
    if "://" in v:
        try:
            host = (urlsplit(v).hostname or "").lower()
            return "url", bool(host)
        except Exception:
            return "url", False
    low = v.lower()
    if low.startswith("asn:") or low.startswith("as") and low[2:].isdigit():
        return "asn", True
    if low.startswith("org:") or low.startswith("organization:"):
        return "org", True
    if "github.com/" in low or low.startswith("github:"):
        return "github_org", True
    if low.startswith("cloud:") or low.startswith("aws:") or low.startswith("azure:") or low.startswith("gcp:"):
        return "cloud_account", True
    if v.startswith("*."):
        return "wildcard", valid_hostname(v)
    host = v.split("/")[0].split(":")[0].lower()
    if valid_hostname(host):
        return ("subdomain" if host.count(".") > 1 else "domain"), True
    return "", False


def validate_scope(db: Database, program_id: int, value: str) -> bool:
    try:
        rules = db.list_scope_rules(program_id)
    except Exception:
        rules = []
    if not rules:
        return True
    try:
        scope = ProgramScope.from_rules(rules)
        host = _host_of(value) or value
        return bool(scope.is_in_scope(host))
    except Exception:
        return True


# ---------------------------------------------------------------------------
# Inventory, relationships and statistics
# ---------------------------------------------------------------------------

def _add_asset(items: dict[tuple[str, str], dict], value: Any, atype: str,
               source: str, first_seen: str = "", last_seen: str = "",
               metadata: dict | None = None) -> None:
    val = str(value or "").strip()
    if not val:
        return
    key = (atype, val.lower())
    item = items.get(key)
    if item is None:
        item = {
            "value": val, "type": atype, "sources": [],
            "first_seen": first_seen or "", "last_seen": last_seen or "",
            "metadata": {},
        }
        items[key] = item
    if source and source not in item["sources"]:
        item["sources"].append(source)
    if first_seen and (not item["first_seen"] or first_seen < item["first_seen"]):
        item["first_seen"] = first_seen
    if last_seen and (not item["last_seen"] or last_seen > item["last_seen"]):
        item["last_seen"] = last_seen
    if metadata:
        for k, v in metadata.items():
            if v in (None, "", [], {}):
                continue
            cur = item["metadata"].get(k)
            if isinstance(cur, list):
                if isinstance(v, list):
                    for x in v:
                        if x not in cur:
                            cur.append(x)
                elif v not in cur:
                    cur.append(v)
            elif isinstance(v, dict) and isinstance(cur, dict):
                cur.update(v)
            elif cur in (None, "", [], {}):
                item["metadata"][k] = v


def _chunks(values: list[str], size: int = 800):
    for i in range(0, len(values), size):
        yield values[i:i + size]


def build_inventory(db: Database, program_id: int, q: str = "",
                    type_filter: str = "", limit: int = 2000) -> dict:
    from sqlalchemy import select

    from ...core.db_models import (
        CertRecord, DnsRecord, IntelligenceRecord, IpAsset, NetworkAsset,
        NetworkService, Target, TechnologyStack, WebParameter, WebUrl,
    )

    items: dict[tuple[str, str], dict] = {}
    targets_vals: list[str] = []
    with db.session() as s:
        targets = s.execute(select(Target).where(Target.program_id == program_id)).scalars().all()
        for t in targets:
            if t.value:
                targets_vals.append(t.value)
            try:
                meta = json.loads(t.details or "{}")
            except Exception:
                meta = {}
            _add_asset(items, t.value, t.type or "subdomain", "targets", t.first_seen, t.last_seen, {
                "status": t.status, "criticality": t.criticality, "owner": t.owner,
                "notes": meta.get("notes", ""), "authorization_notes": meta.get("authorization_notes", ""),
                "excluded": bool(meta.get("excluded")),
            })
        for chunk in _chunks(targets_vals):
            dns_rows = s.execute(select(DnsRecord).where(DnsRecord.asset_value.in_(chunk))).scalars().all()
            for d in dns_rows:
                if d.record_type in ("A", "AAAA") and _is_ip(d.value):
                    _add_asset(items, d.value, "ip", "dns", d.observed_at, d.observed_at,
                               {"record_type": d.record_type, "host": d.asset_value, "ttl": d.ttl})
                elif d.record_type in ("CNAME", "NS", "MX") and d.value:
                    target_val = d.value.split()[-1].rstrip(".")
                    _add_asset(items, target_val, "hostname", "dns", d.observed_at, d.observed_at,
                               {"record_type": d.record_type, "host": d.asset_value, "ttl": d.ttl})
                if d.record_type not in ("A", "AAAA", "CNAME", "NS", "MX") and d.value:
                    _add_asset(items, f"{d.record_type} {d.name} {d.value}", "dns_record",
                               "dns", d.observed_at, d.observed_at,
                               {"record_type": d.record_type, "host": d.asset_value,
                                "name": d.name, "value": d.value, "ttl": d.ttl})
            cert_rows = s.execute(select(CertRecord).where(CertRecord.asset_value.in_(chunk))).scalars().all()
            for c in cert_rows:
                try:
                    sans = json.loads(c.sans or "[]")
                except Exception:
                    sans = []
                _add_asset(items, c.subject or c.asset_value, "certificate", "certificates",
                           c.observed_at, c.observed_at,
                           {"host": c.asset_value, "issuer": c.issuer, "sans": sans,
                            "not_after": c.not_after, "serial": c.serial,
                            "sha256": (c.sha256 or "")[:16]})
        techs = s.execute(select(TechnologyStack).where(TechnologyStack.program_id == program_id)).scalars().all()
        for tech in techs:
            _add_asset(items, tech.name, "technology", "technologies", tech.first_seen, tech.last_seen, {
                "category": tech.category, "version": tech.version or "",
                "hosts": [tech.asset_value],
            })
        web_urls = s.execute(select(WebUrl).where(WebUrl.program_id == program_id).limit(2000)).scalars().all()
        for u in web_urls:
            _add_asset(items, u.url, "url", "web", u.created_at, u.created_at,
                       {"status": u.status, "source": u.source, "content_type": getattr(u, "content_type", "")})
        params = s.execute(select(WebParameter).where(WebParameter.program_id == program_id).limit(2000)).scalars().all()
        for p in params:
            _add_asset(items, p.name, "parameter", "parameters", p.first_seen, p.last_seen, {
                "locations": [p.location], "urls": [p.url], "methods": [p.method],
            })
        services = s.execute(select(NetworkService).where(NetworkService.program_id == program_id).limit(2000)).scalars().all()
        for svc in services:
            _add_asset(items, f"{svc.ip}:{svc.port}/{svc.service or 'unknown'}", "service", "services",
                       svc.first_seen, svc.last_seen,
                       {"host": svc.asset_value, "port": svc.port, "protocol": svc.protocol,
                        "service": svc.service, "version": svc.version or "", "category": svc.category})
            _add_asset(items, svc.asset_value, "hostname", "services", svc.first_seen, svc.last_seen, {})
        net_assets = s.execute(select(NetworkAsset).where(NetworkAsset.program_id == program_id)).scalars().all()
        for na in net_assets:
            atype = "ip" if (na.asset_type or "").lower() == "ip" else "hostname"
            _add_asset(items, na.asset_value, atype, "network", na.first_seen, na.last_seen, {
                "asn": na.asn, "org": na.org, "cloud": na.cloud, "cdn": na.cdn,
            })
        ip_assets = s.execute(select(IpAsset).where(IpAsset.program_id == program_id)).scalars().all()
        for ipa in ip_assets:
            try:
                ports = json.loads(ipa.ports or "[]")
                svcs = json.loads(ipa.services or "[]")
            except Exception:
                ports, svcs = [], []
            _add_asset(items, ipa.ip, "ip", "ips", ipa.observed_at, ipa.observed_at, {
                "asn": ipa.asn, "org": ipa.org, "ports": ports, "services": svcs,
            })
        intel_rows = s.execute(select(IntelligenceRecord).where(IntelligenceRecord.program_id == program_id)).scalars().all()
        for rec in intel_rows:
            kind = rec.kind or ""
            atype = INTEL_TYPE_MAP.get(kind)
            if not atype:
                continue
            try:
                data = json.loads(rec.data or "{}")
            except Exception:
                data = {}
            if not isinstance(data, dict):
                data = {}
            meta: dict[str, Any] = {
                "intel_kind": kind,
                "confidence": rec.confidence,
                "source": rec.source or kind,
            }
            for key, val in data.items():
                if val in (None, "", [], {}):
                    continue
                if isinstance(val, str) and len(val) > 4000:
                    continue
                meta[key] = val
            val = str(rec.asset_value or "").strip()
            src = f"intel:{rec.source or kind}"
            if kind == "dns_record":
                rtype = str(data.get("record_type") or "DNS").upper()
                host = str(data.get("host") or data.get("name") or "")
                rval = str(data.get("value") or rec.asset_value or "")
                val = f"{rtype} {host} {rval}".strip()
                atype = "dns_record"
                meta.update({"record_type": rtype, "host": host, "value": rval})
            elif kind == "asn":
                val = str(data.get("asn") or rec.asset_value or "")
                atype = "asn"
                if data.get("host"):
                    meta["hosts"] = [str(data.get("host"))]
            elif kind == "dns_resolution":
                host = str(data.get("host") or rec.asset_value or "")
                val = host or val
                existing_type = next((t for t in ("subdomain", "domain", "hostname", "ip")
                                      if (t, val.lower()) in items), None)
                atype = existing_type or "hostname"
            elif kind in ("cloud_provider", "cdn", "storage_endpoint"):
                val = str(data.get("host") or rec.asset_value or "")
                atype = "cloud"
                if data.get("provider") and not meta.get("cloud"):
                    meta["cloud"] = data.get("provider")
            _add_asset(items, val, atype, src, rec.fetched_at, rec.fetched_at, meta)

    all_items = list(items.values())
    by_type: dict[str, int] = {}
    by_source: dict[str, int] = {}
    latest = ""
    live_assets = 0
    waiting_validation = 0
    for item in all_items:
        by_type[item["type"]] = by_type.get(item["type"], 0) + 1
        for src in item["sources"]:
            by_source[src] = by_source.get(src, 0) + 1
        if item.get("last_seen") and item["last_seen"] > latest:
            latest = item["last_seen"]
        md = item.get("metadata") or {}
        st = md.get("status_code") if md.get("status_code") not in (None, "") else md.get("status")
        alive = False
        if isinstance(st, bool):
            alive = st
        elif isinstance(st, (int, float)):
            alive = 100 <= int(st) < 400
        elif isinstance(st, str) and st.isdigit():
            alive = 100 <= int(st) < 400
        elif isinstance(st, str) and st.lower() in ("resolved", "alive", "open", "up"):
            alive = True
        if not alive and item["type"] in ("service", "url", "api", "endpoint", "form", "upload"):
            alive = not (isinstance(st, (int, float)) and int(st) >= 400)
        if alive:
            live_assets += 1
        sev = str(md.get("severity") or md.get("risk_level") or "").lower()
        if item["type"] in ("tls_finding", "security") or sev in ("critical", "high", "medium", "low"):
            waiting_validation += 1
    q_low = (q or "").strip().lower()
    t_low = (type_filter or "").strip().lower()
    filtered = []
    for item in all_items:
        if t_low and t_low != "all" and item["type"].lower() != t_low:
            continue
        if q_low:
            blob = " ".join([
                item["value"], item["type"], " ".join(item["sources"]),
                json.dumps(item.get("metadata") or {}, default=str),
            ]).lower()
            if q_low not in blob:
                continue
        filtered.append(item)
    filtered.sort(key=lambda i: (i["type"], i["value"].lower()))
    return {
        "items": filtered[:max(1, int(limit))],
        "total": len(filtered),
        "all_total": len(all_items),
        "stats": {"total": len(all_items), "by_type": by_type, "by_source": by_source,
                  "live_assets": live_assets, "vulnerabilities_waiting": waiting_validation,
                  "last_update": latest},
    }


def asset_metadata(db: Database, program_id: int, value: str) -> dict:
    from sqlalchemy import select

    from ...core.db_models import (
        CertRecord, DnsRecord, EmailInfrastructure, IntelligenceRecord,
        IpAsset, NetworkAsset, NetworkService, Target, TechnologyStack,
        WebParameter, WebUrl,
    )

    v = (value or "").strip().lower()
    out: dict[str, Any] = {"value": value}
    if not v:
        return out
    try:
        with db.session() as s:
            t = s.execute(select(Target).where(
                Target.program_id == program_id, Target.value == v)).scalar_one_or_none()
            if t is not None:
                try:
                    meta = json.loads(t.details or "{}")
                except Exception:
                    meta = {}
                out["target"] = {"type": t.type, "status": t.status,
                                 "criticality": t.criticality, "owner": t.owner,
                                 "notes": meta.get("notes", ""),
                                 "authorization_notes": meta.get("authorization_notes", ""),
                                 "excluded": bool(meta.get("excluded"))}
            techs = s.execute(select(TechnologyStack).where(
                TechnologyStack.program_id == program_id,
                TechnologyStack.asset_value == v)).scalars().all()
            if techs:
                out["technologies"] = [{"name": x.name, "version": x.version, "category": x.category} for x in techs]
            dns_rows = s.execute(select(DnsRecord).where(DnsRecord.asset_value == v).limit(100)).scalars().all()
            if dns_rows:
                out["dns"] = [{"record_type": x.record_type, "name": x.name, "value": x.value, "ttl": x.ttl} for x in dns_rows]
            certs = s.execute(select(CertRecord).where(CertRecord.asset_value == v).limit(50)).scalars().all()
            if certs:
                out["certificates"] = [{"subject": x.subject, "issuer": x.issuer, "not_after": x.not_after} for x in certs]
            params = s.execute(select(WebParameter).where(
                WebParameter.program_id == program_id,
                WebParameter.asset_value == v).limit(50)).scalars().all()
            if params:
                out["parameters"] = [{"name": x.name, "location": x.location, "url": x.url} for x in params]
            services = s.execute(select(NetworkService).where(
                NetworkService.program_id == program_id,
                NetworkService.asset_value == v).limit(50)).scalars().all()
            if services:
                out["services"] = [{"ip": x.ip, "port": x.port, "protocol": x.protocol,
                                    "service": x.service, "version": x.version,
                                    "category": x.category, "risk_level": x.risk_level} for x in services]
            intel_rows = s.execute(select(IntelligenceRecord).where(
                IntelligenceRecord.program_id == program_id,
                IntelligenceRecord.asset_value == v).limit(100)).scalars().all()
            if intel_rows:
                items = []
                for rec in intel_rows:
                    try:
                        data = json.loads(rec.data or "{}")
                    except Exception:
                        data = {}
                    if not isinstance(data, dict):
                        data = {}
                    items.append({"kind": rec.kind, "source": rec.source,
                                  "confidence": rec.confidence, "fetched_at": rec.fetched_at,
                                  "data": data})
                out["intel"] = items
            ipa = s.execute(select(IpAsset).where(
                IpAsset.program_id == program_id, IpAsset.ip == v)).scalars().all()
            if ipa:
                out["ip_assets"] = [{"ip": x.ip, "asn": x.asn, "org": x.org,
                                     "ports": x.ports, "services": x.services,
                                     "observed_at": x.observed_at} for x in ipa]
            na_rows = s.execute(select(NetworkAsset).where(
                NetworkAsset.program_id == program_id,
                NetworkAsset.asset_value == v)).scalars().all()
            if na_rows:
                out["network_assets"] = [{"asset_value": x.asset_value, "asset_type": x.asset_type,
                                          "asn": x.asn, "org": x.org, "cloud": x.cloud,
                                          "cdn": x.cdn, "metadata": x.asset_metadata} for x in na_rows]
            if len(v) >= 3:
                urls = s.execute(select(WebUrl).where(
                    WebUrl.program_id == program_id,
                    WebUrl.url.like(f"%{v}%")).limit(50)).scalars().all()
                if urls:
                    out["urls"] = [{"url": x.url, "method": x.method, "status": x.status,
                                    "content_type": x.content_type, "source": x.source} for x in urls]
                email_rows = s.execute(select(EmailInfrastructure).where(
                    EmailInfrastructure.program_id == program_id,
                    EmailInfrastructure.domain == v)).scalars().all()
                if email_rows:
                    out["email_infrastructure"] = [{
                        "domain": x.domain, "mx": x.mx, "spf": x.spf,
                        "dmarc": x.dmarc, "dkim": x.dkim, "provider": x.provider,
                    } for x in email_rows]
    except Exception:
        pass
    try:
        timeline = db.list_timeline(program_id, v, 50)
        if timeline:
            out["timeline"] = timeline
    except Exception:
        pass
    return out


def build_relationships(db: Database, program_id: int, asset: str = "", limit: int = 2000) -> dict:
    try:
        rels = db.list_relations(program_id, limit=limit)
    except Exception:
        rels = []
    # Fallback: when no explicit asset_relations were persisted, derive a
    # basic relationship graph from discovered targets so the Correlation tab
    # is not empty after a scan.
    if not rels:
        try:
            targets = db.list_targets(program_id, limit=limit)
        except Exception:
            targets = []
        synth: list[dict] = []
        seen_pairs: set[tuple[str, str, str]] = set()
        for t in (targets or []):
            val = str(t.get("value") or "").strip().lower().rstrip(".")
            if not val or "." not in val:
                continue
            typ = str(t.get("type") or "asset")
            # subdomain/domain -> parent domain
            parts = val.split(".")
            if len(parts) >= 2:
                parent = ".".join(parts[1:])
                if parent and parent != val:
                    key = (val, parent, "child_of")
                    if key not in seen_pairs:
                        seen_pairs.add(key)
                        synth.append({
                            "src_value": val, "dst_value": parent,
                            "src_type": typ, "dst_type": "domain",
                            "relation": "child_of", "confidence": 60,
                        })
            # ip targets are already atoms; nothing to link here.
        rels = synth
    edges: list[dict] = []
    nodes: dict[str, dict] = {}
    asset_low = (asset or "").strip().lower()
    for r in rels:
        src = str(r.get("src_value") or "").strip()
        dst = str(r.get("dst_value") or "").strip()
        if not src or not dst:
            continue
        if asset_low and asset_low not in (src.lower(), dst.lower()):
            continue
        src_type = str(r.get("src_type") or "asset")
        dst_type = str(r.get("dst_type") or "asset")
        src_id = f"{src_type}:{src.lower()}"
        dst_id = f"{dst_type}:{dst.lower()}"
        for node_id, val, typ in ((src_id, src, src_type), (dst_id, dst, dst_type)):
            if node_id not in nodes:
                nodes[node_id] = {"id": node_id, "value": val, "type": typ, "label": val[:48]}
        edges.append({
            "id": r.get("id"), "source": src, "target": dst,
            "src_id": src_id, "dst_id": dst_id,
            "src_type": src_type, "dst_type": dst_type,
            "relation": str(r.get("relation") or "related"),
            "confidence": r.get("confidence", 50),
        })
    related: list[dict] = []
    if asset_low:
        for e in edges:
            if e["source"].lower() == asset_low:
                related.append({"value": e["target"], "type": e["dst_type"],
                                "relation": e["relation"], "direction": "out"})
            elif e["target"].lower() == asset_low:
                related.append({"value": e["source"], "type": e["src_type"],
                                "relation": e["relation"], "direction": "in"})
    return {
        "nodes": list(nodes.values())[:500],
        "edges": edges[:1000],
        "related": related,
        "asset": asset_low,
        "metadata": asset_metadata(db, program_id, asset) if asset_low else {},
    }


def build_stats(db: Database, program_id: int) -> dict:
    from sqlalchemy import func, select

    from ...core.db_models import (
        AssetRelation, NetworkService, PortObservation, ReconSource,
        Target, WebParameter, WebUrl,
    )

    inv = build_inventory(db, program_id, limit=1)
    by_type = inv["stats"]["by_type"]
    stats: dict[str, Any] = {
        "assets": inv["stats"]["total"],
        "domains": by_type.get("domain", 0),
        "subdomains": by_type.get("subdomain", 0),
        "hostnames": by_type.get("hostname", 0),
        "ips": by_type.get("ip", 0),
        "urls": by_type.get("url", 0),
        "services": by_type.get("service", 0),
        "technologies": by_type.get("technology", 0),
        "certificates": by_type.get("certificate", 0),
        "parameters": by_type.get("parameter", 0),
        "apis": by_type.get("api", 0),
        "endpoints": by_type.get("endpoint", 0),
        "auth_surfaces": by_type.get("auth", 0),
        "cloud": by_type.get("cloud", 0),
        "emails": by_type.get("email", 0),
        "screenshots": by_type.get("screenshot", 0),
        "live_assets": inv["stats"].get("live_assets", 0),
        "vulnerabilities_waiting": inv["stats"].get("vulnerabilities_waiting", 0),
        "last_update": inv["stats"].get("last_update", ""),
        "dns_records": 0,
        "port_observations": 0,
        "relationships": 0,
        "targets": 0,
        "recon_runs": 0,
        "active_scans": 0,
        "completed_runs": 0,
        "failed_runs": 0,
        "errors": 0,
        "warnings": 0,
    }
    try:
        with db.session() as s:
            stats["targets"] = int(s.scalar(select(func.count()).select_from(Target).where(Target.program_id == program_id)) or 0)
            stats["urls"] = max(stats["urls"], int(s.scalar(select(func.count()).select_from(WebUrl).where(WebUrl.program_id == program_id)) or 0))
            stats["parameters"] = max(stats["parameters"], int(s.scalar(select(func.count()).select_from(WebParameter).where(WebParameter.program_id == program_id)) or 0))
            stats["port_observations"] = int(s.scalar(select(func.count()).select_from(PortObservation).where(PortObservation.program_id == program_id)) or 0)
            stats["services"] = max(stats["services"], int(s.scalar(select(func.count()).select_from(NetworkService).where(NetworkService.program_id == program_id)) or 0))
            stats["relationships"] = int(s.scalar(select(func.count()).select_from(AssetRelation).where(AssetRelation.program_id == program_id)) or 0)
            runs = s.execute(select(ReconSource).where(ReconSource.program_id == program_id)).scalars().all()
            stats["recon_runs"] = len(runs)
            for r in runs:
                if r.status == "completed":
                    stats["completed_runs"] += 1
                elif r.status == "running":
                    stats["active_scans"] += 1
                elif r.status == "failed":
                    stats["failed_runs"] += 1
                if r.error:
                    stats["errors"] += 1
                if r.status == "cancelled":
                    stats["warnings"] += 1
            vals = [t.value for t in s.execute(select(Target).where(Target.program_id == program_id)).scalars().all()]
            if vals:
                from ...core.db_models import DnsRecord
                total = 0
                for chunk in _chunks(vals):
                    total += int(s.scalar(select(func.count()).select_from(DnsRecord).where(DnsRecord.asset_value.in_(chunk))) or 0)
                stats["dns_records"] = total
    except Exception:
        pass
    return stats
