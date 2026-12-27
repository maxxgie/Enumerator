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
import time
import uuid
from datetime import UTC, datetime
from typing import Any, AsyncIterator
from urllib.parse import parse_qs, urljoin, urlsplit, urlunsplit

import httpx

from ...core.db import Database
from ...core.hostname import valid_hostname
from ...core.scope import ProgramScope
from ...version import USER_AGENT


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
    "domain_intelligence": "domain",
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
    return CAPABILITIES


def get_capability(cap_id: str) -> dict[str, Any] | None:
    return _CAP_BY_ID.get(cap_id)


def capability_ids() -> list[str]:
    return [c["id"] for c in CAPABILITIES]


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
    if v.count(":") == 1:
        v = v.split(":", 1)[0]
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
            return self.db.upsert_target(self.program_id, value, type_)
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

async def _run_domain_intelligence(rec: Recorder, targets: list[str], settings: dict) -> AsyncIterator[dict]:
    from .domain_intel import parse_rdap

    timeout = float(settings.get("timeout") or 10)
    include_asn = bool(settings.get("include_asn", True))
    async with httpx.AsyncClient(timeout=timeout, headers={"User-Agent": USER_AGENT}) as client:
        for tgt in targets:
            host = _host_of(tgt)
            if not host:
                yield rec.log_event(f"Skipping invalid target: {tgt}")
                continue
            domain = _base_domain(host)
            rec.upsert_target(domain, "domain")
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
            nameservers = rdap.get("nameservers") or []
            statuses = rdap.get("statuses") or []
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
    seen_san: set[str] = set()
    for tgt in targets:
        host = _host_of(tgt)
        if not host:
            continue
        rec.upsert_target(host, "subdomain" if host.count(".") > 1 else "domain")
        yield rec.log_event(f"Fetching TLS certificate from {host}:{port}")
        try:
            der, chain_len = await _peer_certificate(host, port, timeout)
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
            "chain_length": chain_len,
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
        return freq[key]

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
}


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
            atype = INTEL_TYPE_MAP.get(rec.kind or "")
            if not atype:
                continue
            try:
                data = json.loads(rec.data or "{}")
            except Exception:
                data = {}
            meta = {"intel_kind": rec.kind, "confidence": rec.confidence}
            for key in ("url", "endpoint", "status", "method", "location", "record_type",
                        "provider", "cdn", "issuer", "registrar", "service", "port"):
                if isinstance(data, dict) and data.get(key) not in (None, ""):
                    meta[key] = data.get(key)
            _add_asset(items, rec.asset_value, atype, f"intel:{rec.source or rec.kind}",
                       rec.fetched_at, rec.fetched_at, meta)

    all_items = list(items.values())
    by_type: dict[str, int] = {}
    by_source: dict[str, int] = {}
    for item in all_items:
        by_type[item["type"]] = by_type.get(item["type"], 0) + 1
        for src in item["sources"]:
            by_source[src] = by_source.get(src, 0) + 1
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
        "stats": {"total": len(all_items), "by_type": by_type, "by_source": by_source},
    }


def asset_metadata(db: Database, program_id: int, value: str) -> dict:
    from sqlalchemy import select

    from ...core.db_models import (
        CertRecord, DnsRecord, Target, TechnologyStack, WebParameter,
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
            dns_rows = s.execute(select(DnsRecord).where(DnsRecord.asset_value == v).limit(50)).scalars().all()
            if dns_rows:
                out["dns"] = [{"record_type": x.record_type, "name": x.name, "value": x.value, "ttl": x.ttl} for x in dns_rows]
            certs = s.execute(select(CertRecord).where(CertRecord.asset_value == v).limit(20)).scalars().all()
            if certs:
                out["certificates"] = [{"subject": x.subject, "issuer": x.issuer, "not_after": x.not_after} for x in certs]
            params = s.execute(select(WebParameter).where(
                WebParameter.program_id == program_id,
                WebParameter.asset_value == v).limit(50)).scalars().all()
            if params:
                out["parameters"] = [{"name": x.name, "location": x.location, "url": x.url} for x in params]
    except Exception:
        pass
    return out


def build_relationships(db: Database, program_id: int, asset: str = "", limit: int = 2000) -> dict:
    try:
        rels = db.list_relations(program_id, limit=limit)
    except Exception:
        rels = []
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
        "auth_surfaces": by_type.get("auth", 0),
        "cloud": by_type.get("cloud", 0),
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
