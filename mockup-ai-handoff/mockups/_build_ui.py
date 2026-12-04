#!/usr/bin/env python3
"""Generate static UI mockups for the Takeover Scanner security workstation.

The mockups follow the real shell (main_window.py) and the real module /
sub-tab registry (workspace.py), so every page matches a screen the GUI
actually renders.  Data is deterministic sample data, not a database.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent
SRC_CSS = REPO / "scanner" / "gui" / "static" / "theme-dark.css"

PROGRAMS = [
    "Acme Corp — Bug Bounty",
    "Globex — Pentest Q4",
    "Initech — Internal",
]

HOSTS = [
    "api", "staging", "cdn", "dev", "vpn", "mail", "admin", "docs",
    "app", "static", "legacy", "beta", "portal", "auth", "status",
    "test", "demo", "internal", "db", "reports",
]
BASE = "acme-corp.com"

TITLES = [
    "Subdomain takeover via unclaimed S3 bucket",
    "Dangling CNAME points to deprovisioned Heroku app",
    "CORS reflects arbitrary Origin with credentials",
    "Missing Content-Security-Policy on authenticated app",
    "TLS 1.0 still enabled on legacy endpoint",
    "Unauthenticated API exposes customer records",
    "Sensitive token in client-side JavaScript bundle",
    "Open S3 bucket allows anonymous listing",
    "Missing HSTS on admin portal",
    "Verbose stack trace discloses framework version",
    "GraphQL introspection enabled in production",
    "IDOR on /api/v1/orders/{id}",
    "Default credentials on staging admin panel",
    "Directory listing enabled on /uploads",
    "SPF record missing for root domain",
    "DMARC policy set to none",
    "Exposed .git directory on marketing host",
    "Swagger UI publicly reachable",
]

TECHS = [
    "nginx", "Apache httpd", "Cloudflare", "React", "Vue.js", "Django",
    "Laravel", "WordPress", "jQuery", "OpenSSH", "Express", "Next.js",
]
VERSIONS = ["1.24.0", "2.4.58", "18.2.0", "3.4.21", "4.2.11", "10.6.2", "6.2.1", "1.12.4", "8.9p1", "4.18.2", "14.1.0"]

EPOCH = ["2026-11-04 09:12", "2026-11-09 13:41", "2026-11-14 08:03",
         "2026-11-18 17:26", "2026-11-21 11:55", "2026-11-27 15:09",
         "2026-12-01 07:44", "2026-12-02 16:31", "2026-12-03 10:18",
         "2026-12-03 19:02"]

METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"]
PATHS = ["/api/v1/users", "/api/v1/orders/{id}", "/api/v1/session",
         "/graphql", "/auth/token", "/api/v1/assets", "/admin/users",
         "/api/v1/billing/invoices", "/api/v2/search", "/hooks/stripe"]
SERVICES = ["https", "http", "ssh", "mysql", "redis", "postgres", "smtp"]
PORTS = [443, 80, 22, 8080, 8443, 3306, 6379, 5432, 25]
SEVS = ["critical", "high", "high", "medium", "medium", "medium",
        "low", "low", "info"]
STATUS = ["open", "triaged", "confirmed", "in_review", "resolved", "false_positive"]
TASK_STATUS = ["done", "running", "queued", "paused", "failed"]
SOURCES = ["subfinder", "amass", "crtsh", "httpx", "dnsx", "manual"]
EVENTS = ["asset.discovered", "subdomain.resolved", "finding.created",
          "check.completed", "report.generated", "scan.started"]
REGS = ["Cloudflare Registrar", "Namecheap", "GoDaddy", "Gandi"]
PROVIDERS = ["Google Workspace", "Microsoft 365", "Zoho Mail"]
ORGS = ["Cloudflare, Inc.", "Amazon.com, Inc.", "DigitalOcean, LLC", "Google LLC"]
ASNS = ["AS13335", "AS16509", "AS14061", "AS15169"]
SCOPES = ["*.acme-corp.com", "app.acme-corp.com", "api.acme-corp.com",
          "!legacy.acme-corp.com", "!dev-internal.acme-corp.com",
          "203.0.113.0/24"]


def h(seed: str, mod: int = 1000) -> int:
    return int(hashlib.sha256(seed.encode()).hexdigest()[:10], 16) % mod


def pick(items, seed: str):
    return items[h(seed, len(items))]


def sample(key: str, i: int, seed: str):
    """Deterministic, plausible value for a column key."""
    s = f"{seed}|{key}|{i}"
    t = EPOCH[h(s, len(EPOCH))]
    if key in ("id", "scan_id", "endpoint_id", "source_id", "task_id"):
        return 100 + h(s, 880)
    if key == "host":
        return f"{pick(HOSTS, s)}.{BASE}"
    if key == "subdomain":
        return f"{pick(HOSTS, s)}.{BASE}"
    if key == "asset_value":
        return f"{pick(HOSTS, s)}.{BASE}"
    if key in ("domain",):
        return BASE
    if key == "ip":
        return f"203.0.113.{10 + h(s, 200)}"
    if key == "port":
        return pick(PORTS, s)
    if key == "service":
        return pick(SERVICES, s)
    if key == "severity":
        return pick(SEVS, s)
    if key == "status":
        if ("task" in seed or "queue" in seed or "job" in seed
                or "worker" in seed or "source" in seed or "passive" in seed
                or "pipeline" in seed or "run" in seed):
            return pick(TASK_STATUS, s)
        return pick(STATUS, s)
    if key == "confidence":
        return pick(["high", "medium", "low"], s)
    if key == "title":
        return pick(TITLES, s)
    if key == "name":
        if "role" in seed:
            return pick(["admin", "analyst", "viewer", "auditor"], s)
        if "tech" in seed or "stack" in seed or "librar" in seed:
            return pick(TECHS, s)
        if "program" in seed:
            return pick(PROGRAMS, s)
        if "task" in seed:
            return pick(["recon.passive", "network.scan", "crawl.site",
                         "security.headers", "takeover.check", "report.build"], s)
        if "param" in seed:
            return pick(["q", "id", "redirect", "callback", "file", "next"], s)
        return pick(TECHS, s)
    if key in ("created_at", "updated_at", "last_seen", "first_seen",
               "observed_at", "not_after", "lastmod", "completion", "timestamp"):
        return t
    if key == "url":
        host = pick(HOSTS, s)
        return f"https://{host}.{BASE}{pick(PATHS, s)}".replace("{id}", str(100 + h(s, 800)))
    if key == "method":
        return pick(METHODS, s)
    if key == "path":
        return pick(PATHS, s)
    if key in ("auth", "auth_type"):
        return pick(["none", "bearer", "api_key", "cookie"], s)
    if key in ("sha256", "content_hash", "schema_hash"):
        return hashlib.sha256(s.encode()).hexdigest()[:32]
    if key == "tech" or key == "technology":
        return pick(TECHS, s)
    if key == "version":
        return pick(VERSIONS, s)
    if key in ("score", "risk_score"):
        return round(3.0 + h(s, 65) / 10, 1)
    if key == "entropy":
        return round(4.1 + h(s, 30) / 10, 2)
    if key == "ttl":
        return pick([300, 3600, 86400], s)
    if key == "size":
        return f"{100 + h(s, 900)} KB"
    if key == "pages":
        return 10 + h(s, 300)
    if key == "line":
        return 40 + h(s, 5000)
    if key == "type":
        return pick(["domain", "subdomain", "api", "ip"], s)
    if key == "criticality":
        return pick(["critical", "high", "medium", "low"], s)
    if key == "kind":
        if "scope" in seed:
            return pick(["allow", "deny"], s)
        if "evidence" in seed:
            return pick(["security", "finding", "certificate", "http"], s)
        if "api" in seed or "test" in seed:
            return pick(["functional", "auth", "authz", "injection"], s)
        if "js" in seed:
            return pick(["aws_key", "jwt", "generic_secret", "private_key"], s)
        return pick(["passive", "active"], s)
    if key == "target_type":
        return pick(["domain", "ip", "cidr"], s)
    if key == "value":
        if "scope" in seed:
            return pick(SCOPES, s)
        if "dns" in seed:
            return f"203.0.113.{10 + h(s, 200)}"
        return f"{pick(HOSTS, s)}.{BASE}"
    if key == "query":
        return f"site:{BASE} {pick(['api', 'admin', 'staging'], s)}"
    if key == "source":
        if "relationship" in seed or "graph" in seed or "path" in seed:
            return f"{pick(HOSTS, s)}.{BASE}"
        return pick(SOURCES, s)
    if key == "target":
        return f"{pick(HOSTS, s)}.{BASE}"
    if key == "relation":
        return pick(["resolves_to", "covers", "hosts", "references",
                     "redirects_to", "certificate_for"], s)
    if key == "category":
        return pick(["Web server", "Framework", "CDN", "CMS",
                     "JavaScript library", "Cloud provider"], s)
    if key == "source_id":
        return h(s, 5) + 1
    if key == "record_type":
        return pick(["A", "AAAA", "CNAME", "MX", "TXT", "NS"], s)
    if key == "subject":
        return f"*.{BASE}"
    if key == "issuer":
        return pick(["Let's Encrypt R3", "DigiCert TLS RSA", "Sectigo RSA DV"], s)
    if key == "sans":
        return f"*.{BASE}, {BASE}"
    if key == "banner":
        return pick(["nginx/1.24.0", "OpenSSH_8.9p1", "Apache/2.4.58", "Redis 7.0.11"], s)
    if key == "asn":
        return pick(ASNS, s)
    if key == "org":
        return pick(ORGS, s)
    if key == "cloud":
        return pick(["AWS", "GCP", "Azure", "Cloudflare"], s)
    if key == "provider":
        return pick(PROVIDERS, s)
    if key == "mx":
        return "aspmx.l.google.com"
    if key == "spf":
        return "v=spf1 include:_spf.google.com ~all"
    if key == "dmarc":
        return "v=DMARC1; p=quarantine"
    if key == "registrar":
        return pick(REGS, s)
    if key == "registrant_org":
        return "Acme Corporation Inc."
    if key == "country":
        return pick(["US", "DE", "NL"], s)
    if key == "exposure_type":
        return pick(["open_bucket", "exposed_admin", "weak_tls", "storage_acl"], s)
    if key == "check":
        return pick(["SPF", "DMARC", "DKIM", "MX", "BIMI"], s)
    if key == "check_name":
        return pick(["headers", "tls", "csp", "cors", "disclosure"], s)
    if key in ("description", "detail", "evidence"):
        return pick(TITLES, s)[:70]
    if key == "location":
        return pick(["query", "body", "header", "cookie", "path"], s)
    if key == "url" or key == "action":
        return f"https://app.{BASE}/login"
    if key == "entry_type":
        return pick(["allow", "disallow", "sitemap"], s)
    if key == "priority":
        return round(h(s, 10) / 10, 1)
    if key == "redacted_preview" or key == "preview":
        return "AKIA…" + hashlib.sha256(s.encode()).hexdigest()[6:10]
    if key == "key":
        return pick(["content-security-policy", "strict-transport-security",
                     "x-frame-options", "x-content-type-options"], s)
    if key == "rule_id":
        return "HDR-" + str(100 + h(s, 800))
    if key == "format":
        return pick(["pdf", "html", "json", "csv", "md"], s)
    if key == "path" or key == "target":
        return f"reports/{BASE}-{100 + h(s, 800)}.pdf"
    if key == "worker_id":
        return f"worker-{h(s, 9) + 1}"
    if key == "processed":
        return 100 + h(s, 4000)
    if key == "failed":
        return h(s, 12)
    if key == "queue":
        return pick(["crawler", "network", "default", "security"], s)
    if key == "assignee":
        return pick(["d.okafor", "s.reyes", "m.lindqvist", "—"], s)
    if key == "permissions":
        return pick(["read, write, admin", "read, write", "read", "read, audit"], s)
    if key == "allowed":
        return bool(h(s, 2))
    if key == "role":
        return pick(["admin", "analyst", "viewer"], s)
    if key == "user_ref" or key == "username":
        return pick(["d.okafor", "s.reyes", "m.lindqvist", "a.novak"], s)
    if key == "scopes":
        return pick(["orders:read assets:read", "assets:write", "*"], s)
    if key == "seed":
        return f"https://{pick(HOSTS, s)}.{BASE}/"
    if key == "action":
        return pick(PATHS, s)
    if key == "event":
        return pick(EVENTS, s)
    if key == "asset":
        return f"{pick(HOSTS, s)}.{BASE}"
    if key == "sla_state":
        return pick(["on_track", "at_risk", "breached"], s)
    if key == "risk_level":
        return pick(["critical", "high", "medium", "low"], s)
    if key == "workflow_status":
        return pick(["new", "triaged", "validated", "reported"], s)
    if key == "last_login":
        return t
    if key == "active":
        return "yes" if h(s, 4) else "no"
    if key == "types":
        return 12 + h(s, 40)
    if key == "queries":
        return 8 + h(s, 30)
    if key == "confidence" or key == "percent":
        return f"{60 + h(s, 40)}%"
    return f"{key.replace('_', ' ').title()} {i + 1}"


BADGE_KEYS = {
    "severity", "status", "kind", "entry_type", "risk_level", "allowed",
    "sla_state", "workflow_status", "active", "type", "criticality",
}
CODE_KEYS = {"sha256", "content_hash", "schema_hash", "url", "path", "spf",
             "dmarc", "redacted_preview", "preview", "evidence", "value"}


def esc(v) -> str:
    return html.escape(str(v), quote=True)


def cell(key: str, value) -> str:
    if isinstance(value, bool):
        value = "yes" if value else "no"
    text = "—" if value in (None, "") else str(value)
    if key in BADGE_KEYS:
        return f'<span class="badge {esc(text).lower()}">{esc(text)}</span>'
    if key in CODE_KEYS:
        return f"<code>{esc(text)}</code>"
    return esc(text)


# --------------------------------------------------------------------------
# Module / screen definitions (mirrors workspace.py)
# --------------------------------------------------------------------------

def sub(tid, label, cols, rows=None):
    return {"id": tid, "label": label, "cols": cols, "rows": rows}


PAGES = [
    dict(id="dashboard", label="Dashboard", group="Overview",
         desc="Live program posture and queue state.",
         start=False, cards=[("Assets", 1284), ("Findings", 96), ("Open", 61),
                             ("Queued", 7), ("Workers", 4)],
         charts=True,
         subtabs=[sub("findings", "Latest Findings",
                      [("subdomain", "Asset"), ("severity", "Severity"), ("status", "Status")]),
                  sub("tasks", "Queue",
                      [("id", "ID"), ("name", "Task"), ("status", "Status"), ("queue", "Queue")])]),
    dict(id="target", label="Target", group="Engagement",
         desc="Program, scope rules and target inventory.",
         start=True, action="Run Recon",
         subtabs=[sub("programs", "Programs",
                      [("id", "ID"), ("name", "Program"), ("status", "Status")]),
                  sub("targets", "Targets",
                      [("id", "ID"), ("value", "Target"), ("type", "Type"),
                       ("criticality", "Criticality")]),
                  sub("scope", "Scope Rules",
                      [("id", "ID"), ("kind", "Type"), ("target_type", "Target Type"),
                       ("value", "Value")])]),
    dict(id="recon", label="Recon", group="Collection",
         desc="Passive and active reconnaissance results.",
         start=True, action="Run Recon",
         subtabs=[sub("passive", "Passive Discovery",
                      [("id", "ID"), ("kind", "Kind"), ("query", "Query"), ("status", "Status")]),
                  sub("active", "Active Discovery",
                      [("asset_value", "Asset"), ("source_id", "Source"), ("confidence", "Confidence")]),
                  sub("dns", "DNS",
                      [("asset_value", "Asset"), ("source_id", "Source"), ("confidence", "Confidence")]),
                  sub("certs", "Certificates",
                      [("asset_value", "Asset"), ("source_id", "Source"), ("confidence", "Confidence")]),
                  sub("subdomains", "Subdomains",
                      [("asset_value", "Asset"), ("source_id", "Source"), ("confidence", "Confidence")]),
                  sub("tech", "Technology Detection",
                      [("asset_value", "Asset"), ("technology", "Technology"), ("version", "Version")])]),
    dict(id="attack-surface", label="Attack Surface", group="Correlation",
         desc="Domains, subdomains, applications, APIs and risk.",
         start=True, action="Run Correlation", graph=True,
         subtabs=[sub("domains", "Domains",
                      [("value", "Domain"), ("type", "Type"), ("criticality", "Criticality")]),
                  sub("subdomains", "Subdomains",
                      [("host", "Host"), ("service", "Service"), ("status", "Status")]),
                  sub("applications", "Applications",
                      [("name", "Application"), ("asset_value", "Asset"), ("tech", "Technology")]),
                  sub("apis", "APIs",
                      [("method", "Method"), ("path", "Path"), ("auth", "Auth")]),
                  sub("technologies", "Technologies",
                      [("asset_value", "Asset"), ("name", "Technology"), ("version", "Version")]),
                  sub("relationships", "Relationships",
                      [("source", "Source"), ("relation", "Relation"), ("target", "Target")]),
                  sub("risk", "Risk Ranking",
                      [("id", "ID"), ("subdomain", "Asset"), ("severity", "Severity"),
                       ("score", "Score")])]),
    dict(id="discovery", label="Discovery", group="Collection",
         desc="Subdomain and asset discovery results.",
         start=True, action="Run Discovery",
         subtabs=[sub("subdomains", "Subdomains",
                      [("host", "Host"), ("service", "Service"), ("status", "Status"),
                       ("last_seen", "Last Seen")]),
                  sub("recon", "Recon Assets",
                      [("asset_value", "Asset"), ("source_id", "Source"), ("confidence", "Confidence")]),
                  sub("assets", "Discovered Assets",
                      [("value", "Asset"), ("type", "Type"), ("criticality", "Criticality")])]),
    dict(id="dns", label="DNS", group="Collection",
         desc="DNS records and certificate intelligence.",
         start=True, action="Run DNS Collection",
         subtabs=[sub("records", "Records",
                      [("record_type", "Type"), ("name", "Name"), ("value", "Value"), ("ttl", "TTL")]),
                  sub("certs", "Certificates",
                      [("subject", "Subject"), ("issuer", "Issuer"), ("not_after", "Not After")])]),
    dict(id="network", label="Network", group="Infrastructure",
         desc="Ports, services and network exposures.",
         start=True, action="Run Network",
         subtabs=[sub("ports", "Ports",
                      [("asset_value", "Asset"), ("ip", "IP"), ("port", "Port"),
                       ("service", "Service"), ("version", "Version")]),
                  sub("services", "Services",
                      [("asset_value", "Asset"), ("port", "Port"), ("service", "Service"),
                       ("banner", "Banner")]),
                  sub("exposures", "Exposures",
                      [("asset_value", "Asset"), ("exposure_type", "Type"),
                       ("severity", "Severity"), ("score", "Score")]),
                  sub("assets", "Network Assets",
                      [("asset_value", "Asset"), ("ip", "IP"), ("asn", "ASN"),
                       ("org", "Organization")])]),
    dict(id="crawler", label="Web Crawler", group="Application",
         desc="Crawl jobs, URLs, endpoints and forms.",
         start=True, action="Start Crawl",
         subtabs=[sub("urls", "URLs", [("url", "URL"), ("method", "Method"), ("status", "Status")]),
                  sub("endpoints", "Endpoints",
                      [("method", "Method"), ("path", "Path"), ("auth", "Auth")]),
                  sub("params", "Parameters",
                      [("name", "Name"), ("location", "Location"), ("value", "Value")]),
                  sub("js", "JavaScript", [("url", "URL"), ("size", "Size"), ("sha256", "SHA256")]),
                  sub("forms", "Forms", [("url", "URL"), ("method", "Method"), ("action", "Action")]),
                  sub("jobs", "Jobs", [("id", "ID"), ("seed", "Seed"), ("status", "Status"), ("pages", "Pages")])]),
    dict(id="technologies", label="Technologies", group="Collection",
         desc="Detected technology stacks.",
         start=True, action="Run Web",
         subtabs=[sub("stacks", "Stacks",
                      [("asset_value", "Asset"), ("name", "Technology"),
                       ("category", "Category"), ("version", "Version")])]),
    dict(id="api", label="APIs", group="Application",
         desc="API specs, REST/GraphQL endpoints, and test evidence.",
         start=True, action="Run Crawl", evidence=True,
         subtabs=[sub("specs", "Specifications",
                      [("id", "ID"), ("format", "Format"), ("source", "Source"),
                       ("content_hash", "SHA256")]),
                  sub("rest", "REST",
                      [("method", "Method"), ("path", "Path"), ("auth_type", "Auth"),
                       ("source", "Source")]),
                  sub("graphql", "GraphQL",
                      [("id", "ID"), ("endpoint_id", "Endpoint"), ("schema_hash", "Schema Hash"),
                       ("types", "Types")]),
                  sub("tests", "API Tests",
                      [("id", "ID"), ("endpoint_id", "Endpoint"), ("kind", "Kind"),
                       ("status", "Status"), ("created_at", "Timestamp")]),
                  sub("profiles", "Access Profiles",
                      [("id", "ID"), ("name", "Name"), ("role", "Role"),
                       ("user_ref", "User"), ("scopes", "Scopes")]),
                  sub("access", "Access Tests",
                      [("id", "ID"), ("endpoint_id", "Endpoint"), ("kind", "Kind"),
                       ("status", "Status"), ("created_at", "Timestamp")]),
                  sub("map", "Permission Map",
                      [("endpoint_id", "Endpoint"), ("role", "Role"), ("method", "Method"),
                       ("allowed", "Allowed"), ("status", "Status")])]),
    dict(id="javascript", label="JavaScript", group="Application",
         desc="JavaScript files and extracted secrets.",
         start=True, action="Run Crawl", evidence=True,
         subtabs=[sub("files", "Files",
                      [("url", "URL"), ("size", "Size"), ("sha256", "SHA256"),
                       ("source_map_url", "Source Map")]),
                  sub("endpoints", "Endpoints",
                      [("method", "Method"), ("url", "URL"), ("line", "Line"),
                       ("confidence", "Confidence")]),
                  sub("secrets", "Secret Candidates",
                      [("kind", "Kind"), ("redacted_preview", "Preview"),
                       ("entropy", "Entropy"), ("line", "Line")]),
                  sub("libraries", "Libraries",
                      [("name", "Name"), ("version", "Version"), ("source", "Source")])]),
    dict(id="parameters", label="Parameters", group="Application",
         desc="Parameters discovered in URLs and forms.",
         start=True, action="Run Crawl",
         subtabs=[sub("params", "Parameters",
                      [("name", "Name"), ("location", "Location"), ("value", "Value"),
                       ("source", "Source")])]),
    dict(id="graphql", label="GraphQL", group="Application",
         desc="GraphQL endpoint candidates from stored APIs.",
         start=True, action="Run Crawl",
         subtabs=[sub("endpoints", "GraphQL Endpoints",
                      [("method", "Method"), ("path", "Path"), ("auth_type", "Auth"),
                       ("source", "Source")]),
                  sub("schemas", "Schemas",
                      [("id", "ID"), ("endpoint_id", "Endpoint"),
                       ("schema_hash", "Schema Hash"), ("types", "Types"),
                       ("queries", "Queries")])]),
    dict(id="cloud", label="Cloud", group="Infrastructure",
         desc="Cloud and CDN assets from network records.",
         start=True, action="Run Network",
         subtabs=[sub("cloud", "Cloud Assets",
                      [("asset_value", "Asset"), ("cloud", "Cloud"), ("asn", "ASN"),
                       ("org", "Organization")])]),
    dict(id="storage", label="Storage", group="Infrastructure",
         desc="Storage-related exposures and assets.",
         start=True, action="Run Network",
         subtabs=[sub("storage", "Storage Exposures",
                      [("asset_value", "Asset"), ("exposure_type", "Type"),
                       ("severity", "Severity"), ("score", "Score")])]),
    dict(id="email", label="Email Intelligence", group="Collection",
         desc="Mail routing, authentication and metadata.",
         start=True, action="Run Email",
         subtabs=[sub("infra", "Mail Infrastructure",
                      [("domain", "Domain"), ("provider", "Provider"), ("mx", "MX"),
                       ("spf", "SPF"), ("dmarc", "DMARC")]),
                  sub("findings", "Mail Findings",
                      [("domain", "Domain"), ("check", "Check"), ("severity", "Severity"),
                       ("score", "Score")]),
                  sub("meta", "Domain Metadata",
                      [("domain", "Domain"), ("registrar", "Registrar"),
                       ("country", "Country"), ("asn", "ASN")]),
                  sub("whois", "WHOIS",
                      [("domain", "Domain"), ("registrar", "Registrar"),
                       ("registrant_org", "Registrant")])]),
    dict(id="historical", label="Historical Data", group="Application",
         desc="First/last seen web URLs and changes.",
         start=True, action="Run Crawl",
         subtabs=[sub("historical", "Historical URLs",
                      [("url", "URL"), ("method", "Method"), ("status", "Status"),
                       ("first_seen", "First Seen"), ("last_seen", "Last Seen")])]),
    dict(id="security", label="Security Checks", group="Security",
         desc="Security check runs, evidence and findings.",
         start=True, action="Run All Checks", evidence=True,
         subtabs=[sub("findings", "Findings",
                      [("id", "ID"), ("title", "Title"), ("asset", "Asset"),
                       ("severity", "Severity"), ("confidence", "Confidence")]),
                  sub("evidence", "Evidence",
                      [("id", "ID"), ("check_name", "Check"), ("asset", "Asset"),
                       ("description", "Description"), ("created_at", "Created")])]),
    dict(id="auth", label="Authentication", group="Security",
         desc="Authentication check results.",
         start=True, action="Run Auth Check", evidence=True,
         subtabs=[sub("findings", "Findings",
                      [("id", "ID"), ("title", "Title"), ("asset", "Asset"),
                       ("severity", "Severity"), ("confidence", "Confidence")]),
                  sub("evidence", "Evidence",
                      [("id", "ID"), ("check_name", "Check"), ("asset", "Asset"),
                       ("description", "Description"), ("created_at", "Created")])]),
    dict(id="authz", label="Authorization", group="Security",
         desc="Authorization check results.",
         start=True, action="Run Authz Check", evidence=True,
         subtabs=[sub("findings", "Findings",
                      [("id", "ID"), ("title", "Title"), ("asset", "Asset"),
                       ("severity", "Severity"), ("confidence", "Confidence")]),
                  sub("evidence", "Evidence",
                      [("id", "ID"), ("check_name", "Check"), ("asset", "Asset"),
                       ("description", "Description"), ("created_at", "Created")])]),
    dict(id="misconfig", label="Misconfiguration", group="Security",
         desc="Misconfiguration check results.",
         start=True, action="Run Misconfig Check", evidence=True,
         subtabs=[sub("findings", "Findings",
                      [("id", "ID"), ("title", "Title"), ("asset", "Asset"),
                       ("severity", "Severity"), ("confidence", "Confidence")]),
                  sub("evidence", "Evidence",
                      [("id", "ID"), ("check_name", "Check"), ("asset", "Asset"),
                       ("description", "Description"), ("created_at", "Created")])]),
    dict(id="disclosure", label="Information Disclosure", group="Security",
         desc="Information disclosure check results.",
         start=True, action="Run Disclosure Check", evidence=True,
         subtabs=[sub("findings", "Findings",
                      [("id", "ID"), ("title", "Title"), ("asset", "Asset"),
                       ("severity", "Severity"), ("confidence", "Confidence")]),
                  sub("evidence", "Evidence",
                      [("id", "ID"), ("check_name", "Check"), ("asset", "Asset"),
                       ("description", "Description"), ("created_at", "Created")])]),
    dict(id="headers", label="Headers", group="Security",
         desc="Security header check results.",
         start=True, action="Run Headers Check", evidence=True,
         subtabs=[sub("findings", "Findings",
                      [("id", "ID"), ("title", "Title"), ("asset", "Asset"),
                       ("severity", "Severity"), ("confidence", "Confidence")]),
                  sub("evidence", "Evidence",
                      [("id", "ID"), ("check_name", "Check"), ("asset", "Asset"),
                       ("description", "Description"), ("created_at", "Created")]),
                  sub("http", "HTTP",
                      [("id", "ID"), ("key", "Header"), ("value", "Value"),
                       ("severity", "Severity"), ("rule_id", "Rule")])]),
    dict(id="tls", label="TLS", group="Security",
         desc="TLS configuration check results.",
         start=True, action="Run TLS Check", evidence=True,
         subtabs=[sub("findings", "Findings",
                      [("id", "ID"), ("title", "Title"), ("asset", "Asset"),
                       ("severity", "Severity"), ("confidence", "Confidence")]),
                  sub("evidence", "Evidence",
                      [("id", "ID"), ("check_name", "Check"), ("asset", "Asset"),
                       ("description", "Description"), ("created_at", "Created")])]),
    dict(id="csp", label="CSP", group="Security",
         desc="Content Security Policy check results.",
         start=True, action="Run CSP Check", evidence=True,
         subtabs=[sub("findings", "Findings",
                      [("id", "ID"), ("title", "Title"), ("asset", "Asset"),
                       ("severity", "Severity"), ("confidence", "Confidence")]),
                  sub("evidence", "Evidence",
                      [("id", "ID"), ("check_name", "Check"), ("asset", "Asset"),
                       ("description", "Description"), ("created_at", "Created")]),
                  sub("http", "HTTP",
                      [("id", "ID"), ("key", "Header"), ("value", "Value"),
                       ("severity", "Severity"), ("rule_id", "Rule")])]),
    dict(id="cors", label="CORS", group="Security",
         desc="Cross-origin resource sharing check results.",
         start=True, action="Run CORS Check", evidence=True,
         subtabs=[sub("findings", "Findings",
                      [("id", "ID"), ("title", "Title"), ("asset", "Asset"),
                       ("severity", "Severity"), ("confidence", "Confidence")]),
                  sub("evidence", "Evidence",
                      [("id", "ID"), ("check_name", "Check"), ("asset", "Asset"),
                       ("description", "Description"), ("created_at", "Created")])]),
    dict(id="takeover", label="Takeover", group="Security",
         desc="Takeover candidates and confirmed findings.",
         start=True, action="Run Takeover",
         cards=[("Candidates", 18), ("Confirmed", 4), ("Service types", 6),
                ("Last run", "2m ago"), ("Scope hosts", 1284)],
         subtabs=[sub("candidates", "Candidates",
                      [("host", "Host"), ("service", "Service"), ("status", "Status"),
                       ("severity", "Severity")]),
                  sub("findings", "Findings",
                      [("id", "ID"), ("subdomain", "Asset"), ("severity", "Severity"),
                       ("status", "Status")])]),
    dict(id="attack-paths", label="Attack Paths", group="Correlation",
         desc="Relationship graph from stored assets.",
         start=True, action="Run Correlation", graph=True,
         subtabs=[sub("graph", "Relationship Graph",
                      [("source", "Source"), ("relation", "Relation"), ("target", "Target")]),
                  sub("assets", "Assets",
                      [("value", "Asset"), ("type", "Type"), ("criticality", "Criticality")])]),
    dict(id="findings", label="Findings", group="Management",
         desc="Vulnerability and workflow findings.",
         start=False,
         subtabs=[sub("findings", "Findings",
                      [("id", "ID"), ("subdomain", "Asset"), ("service", "Service"),
                       ("severity", "Severity"), ("confidence", "Confidence"),
                       ("status", "Status"), ("assignee", "Assignee"),
                       ("evidence", "Evidence"), ("created_at", "Created"),
                       ("updated_at", "Updated")])]),
    dict(id="evidence", label="Evidence", group="Management",
         desc="Central evidence repository.",
         start=False,
         subtabs=[sub("evidence", "Evidence",
                      [("kind", "Kind"), ("asset", "Asset"), ("detail", "Detail"),
                       ("source", "Source"), ("created_at", "Created")])]),
    dict(id="reports", label="Reports", group="Management",
         desc="Generated reports and export formats.",
         start=True, action="Generate Report",
         subtabs=[sub("reports", "Reports",
                      [("id", "ID"), ("scan_id", "Scan"), ("format", "Format"),
                       ("path", "Path"), ("created_at", "Created")])]),
    dict(id="timeline", label="Timeline", group="Management",
         desc="Asset and scan timeline.",
         start=False,
         subtabs=[sub("timeline", "Timeline",
                      [("asset_value", "Asset"), ("event", "Event"),
                       ("source", "Source"), ("created_at", "Created")])]),
    dict(id="assets", label="Assets", group="Correlation",
         desc="Asset inventory and relationships.",
         start=True, action="Run Correlation", graph=True,
         subtabs=[sub("all", "All Assets",
                      [("value", "Asset"), ("type", "Type"), ("criticality", "Criticality")]),
                  sub("network", "Network Assets",
                      [("asset_value", "Asset"), ("ip", "IP"), ("asn", "ASN"),
                       ("org", "Organization")]),
                  sub("applications", "Applications",
                      [("name", "Application"), ("asset_value", "Asset")]),
                  sub("relationships", "Relationships",
                      [("source", "Source"), ("relation", "Relation"), ("target", "Target")])]),
    dict(id="workers", label="Workers", group="Operations",
         desc="Worker nodes and queue tasks.",
         start=False,
         subtabs=[sub("workers", "Workers",
                      [("worker_id", "Worker"), ("status", "Status"),
                       ("processed", "Processed"), ("failed", "Failed")]),
                  sub("tasks", "Tasks",
                      [("id", "ID"), ("name", "Task"), ("queue", "Queue"),
                       ("status", "Status")])]),
    dict(id="settings", label="Settings", group="Operations",
         desc="Runtime configuration and RBAC.", start=False, special="settings",
         subtabs=[]),
]

EXTRA_PAGES = [
    dict(id="workflows", label="Workflows", group="Automation",
         desc="DAG pipelines, runs, schedules and logs.",
         start=True, action="Run Pipeline",
         subtabs=[sub("pipelines", "Pipelines",
                      [("id", "ID"), ("name", "Pipeline"), ("status", "Status"),
                       ("updated_at", "Updated")]),
                  sub("runs", "Runs",
                      [("id", "ID"), ("name", "Pipeline"), ("status", "Status"),
                       ("created_at", "Started")]),
                  sub("schedules", "Schedules",
                      [("id", "ID"), ("name", "Pipeline"), ("queue", "Cron"),
                       ("status", "Status")]),
                  sub("logs", "Logs",
                      [("id", "ID"), ("event", "Event"), ("source", "Step"),
                       ("created_at", "Timestamp")])]),
    dict(id="integrations", label="Integrations", group="Operations",
         desc="Notification channels, webhooks and provider status.",
         start=False,
         subtabs=[sub("connectors", "Connectors",
                      [("name", "Integration"), ("status", "Status"),
                       ("source", "Type"), ("updated_at", "Last Check")]),
                  sub("webhooks", "Webhooks",
                      [("id", "ID"), ("url", "Endpoint"), ("kind", "Event"),
                       ("status", "Status")]),
                  sub("notifications", "Notification Tests",
                      [("id", "ID"), ("key", "Channel"), ("detail", "Result"),
                       ("created_at", "Sent")])]),
]


# --------------------------------------------------------------------------
# Primary navigation: one main tab per functional area, modules as sub-tabs
# --------------------------------------------------------------------------
NAV = [
    ("overview", "Dashboard", ["dashboard"]),
    ("target", "Target", ["target", "assets"]),
    ("recon", "Recon", ["recon", "discovery", "dns", "technologies", "email", "historical"]),
    ("surface", "Attack Surface", ["attack-surface", "attack-paths", "crawler", "api",
                                   "graphql", "parameters", "javascript", "network",
                                   "cloud", "storage"]),
    ("security", "Security", ["security", "auth", "authz", "misconfig", "disclosure",
                              "headers", "tls", "csp", "cors", "takeover"]),
    ("findings", "Findings", ["findings", "evidence", "timeline", "reports"]),
    ("automation", "Automation", ["workflows", "workers"]),
    ("system", "System", ["integrations", "settings"]),
]


def nav_group(page_id: str):
    for gid, label, ids in NAV:
        if page_id in ids:
            return gid, label, ids
    return NAV[0]


def group_label(page_id: str, fallback: str = "") -> str:
    for _gid, label, ids in NAV:
        if page_id in ids:
            return label
    return fallback


# --------------------------------------------------------------------------
# Assets
# --------------------------------------------------------------------------

def copy_css() -> None:
    css = r"""
/* ==========================================================================
   Takeover Scanner — Security Workstation
   Desktop application shell in the Burp Suite idiom.
   Palette mirrors diagrams/_build.py: #FF6633 accent, #2E2E2E chrome,
   #3C3C3C inactive tabs, white panes on #C8C8C8 borders, #1E1E1E console.
   ========================================================================== */
:root{
  --burp:#FF6633; --burp-dk:#B34400; --burp-lite:#FFE4D6; --burp-tint:#FFF6F1;
  --chrome:#2E2E2E; --chrome-2:#3C3C3C; --chrome-3:#4A4A4A; --chrome-4:#5A5A5A;
  --ink:#1F1F1F; --line:#C8C8C8; --line-soft:#DDDDDD;
  --panel:#FFFFFF; --soft:#F7F7F7; --side:#F2F2F2; --bar:#EFEFEF;
  --text:#242424; --muted:#6B6B6B; --row-alt:#FAFAFA; --code:#444444;
  --console:#1E1E1E; --console-fg:#9AE6A0; --ok:#2E7D32; --bad:#A11B1B;
  --shadow:0 8px 26px rgba(0,0,0,.45);
}
body[data-theme="dark"]{
  --panel:#232323; --soft:#1B1B1B; --side:#262626; --bar:#2C2C2C;
  --line:#4A4A4A; --line-soft:#3A3A3A; --text:#DCDCDC; --muted:#9A9A9A;
  --row-alt:#262626; --code:#C9C9C9; --ink:#EDEDED;
  --chrome:#171717; --chrome-2:#212121; --chrome-3:#333333; --chrome-4:#3F3F3F;
  --burp-tint:#3A241A; --burp-lite:#4A2A1C;
}
*{box-sizing:border-box}
html,body{margin:0;height:100%}
body{
  background:#2B2B2B; color:var(--text);
  font:12px/1.42 "Segoe UI",Tahoma,Verdana,sans-serif;
  -webkit-font-smoothing:antialiased;
}
a{color:var(--burp-dk)}
::-webkit-scrollbar{width:12px;height:12px}
::-webkit-scrollbar-track{background:var(--bar)}
::-webkit-scrollbar-thumb{background:#A8A8A8;border:3px solid var(--bar)}
body[data-theme="dark"]::-webkit-scrollbar-thumb{background:#565656}

/* ---------- window frame ---------- */
.frame{
  margin:10px; height:calc(100vh - 20px); min-height:680px;
  display:flex; flex-direction:column; overflow:hidden;
  border:1px solid #101010; background:var(--soft); box-shadow:var(--shadow);
}
.titlebar{
  flex:none; height:32px; display:flex; align-items:center; gap:9px;
  background:linear-gradient(#1F1F1F,#171717); border-bottom:1px solid #000;
  color:#E8E8E8; padding:0 0 0 8px; user-select:none;
}
.titlebar .glyph{
  width:20px; height:20px; background:var(--burp); color:#fff;
  display:grid; place-items:center; font-weight:800; font-size:10px;
  border-radius:2px; letter-spacing:.3px;
}
.titlebar .name{font-weight:600; font-size:12px; letter-spacing:.2px}
.titlebar .proj{color:#9A9A9A; font-size:11px; border-left:1px solid #444; padding-left:9px}
.titlebar .meta{margin-left:auto; color:#8E8E8E; font-size:11px; padding-right:10px}
.wbtns{display:flex; align-self:stretch}
.wbtns span{width:34px; display:grid; place-items:center; color:#BFBFBF; font-size:11px}
.wbtns span:hover{background:#3A3A3A; color:#fff}
.wbtns span.close:hover{background:#C42B1C; color:#fff}

/* ---------- menu bar ---------- */
.menubar{
  flex:none; display:flex; align-items:stretch; height:27px;
  background:var(--chrome-2); border-bottom:1px solid #111; padding:0 2px;
}
.menubar button{
  background:none; border:0; border-radius:0; color:#E2E2E2;
  font-size:12px; padding:0 10px; height:100%;
}
.menubar button:hover{background:var(--burp); color:#fff; border:0}
.menubar .grow{flex:1}
.menubar .hint{
  display:flex; align-items:center; color:#9E9E9E; font-size:11px; padding:0 10px;
}

/* ---------- toolbar ---------- */
.toolbar{
  flex:none; display:flex; align-items:center; gap:5px; flex-wrap:wrap;
  padding:5px 8px; background:var(--bar); border-bottom:1px solid var(--line);
}
.toolbar .sep{width:1px; height:20px; background:var(--line); margin:0 3px}
.toolbar .spacer{flex:1}
.toolbar .chip{
  border:1px solid var(--line); background:var(--panel); color:var(--muted);
  font-size:10px; padding:2px 6px; border-radius:2px; white-space:nowrap;
}
.toolbar .chip b{color:var(--text); font-weight:600}

/* ---------- module tab strip ---------- */
.tabs{
  flex:none; display:flex; gap:1px; padding:4px 4px 0; overflow-x:auto;
  background:var(--chrome); border-bottom:1px solid #0F0F0F;
  scrollbar-width:thin;
}
.tabs::-webkit-scrollbar{height:6px}
.tabs a{
  flex:none; color:#C9C9C9; background:var(--chrome-2);
  border:1px solid #262626; border-bottom:0; padding:4px 9px;
  font-size:11px; text-decoration:none; white-space:nowrap;
}
.tabs a:hover{background:var(--chrome-4); color:#fff}
.tabs a.active{
  background:var(--burp); border-color:var(--burp-dk); color:#fff;
  font-weight:600; box-shadow:inset 0 -2px 0 rgba(0,0,0,.18);
}
.tabs a .n{
  color:#8F8F8F; font-size:9.5px; font-weight:400; margin-left:5px;
}
.tabs a.active .n{color:#FFE4D6}

/* second row: modules of the active main tab */
.tabs.modtabs{
  background:var(--chrome-2); border-bottom:1px solid #0F0F0F; padding-top:3px;
}
.tabs.modtabs a{
  background:#333333; border-color:#2A2A2A; color:#C2C2C2;
  font-size:10.5px; padding:3px 8px;
}
.tabs.modtabs a:hover{background:var(--chrome-4); color:#fff}
.tabs.modtabs a.active{
  background:var(--chrome-3); color:#fff; font-weight:600;
  border-color:#2A2A2A; border-bottom:0;
  box-shadow:inset 0 2px 0 var(--burp);
}

/* ---------- workspace ---------- */
.workspace{flex:1; display:flex; min-height:0; background:var(--soft)}
.rail{
  flex:none; width:238px; border-right:1px solid var(--line);
  background:var(--side); overflow:auto; display:flex; flex-direction:column;
}
.rail-h{
  background:var(--chrome); color:#fff; font-size:11px; font-weight:600;
  padding:4px 8px; letter-spacing:.3px; display:flex; justify-content:space-between;
  position:sticky; top:0; z-index:1;
}
.rail-h .n{color:#B9B9B9; font-weight:400}
.rail-b{padding:7px; border-bottom:1px solid var(--line)}
.rail-label{
  font-size:10px; letter-spacing:.6px; text-transform:uppercase;
  color:var(--muted); margin:2px 0 5px;
}
.tree{font-size:11px}
.tree div{padding:2px 4px; white-space:nowrap; overflow:hidden; text-overflow:ellipsis}
.tree .lvl0{font-weight:600}
.tree .lvl1{padding-left:13px}
.tree .lvl2{padding-left:26px; color:var(--muted)}
.tree .on{
  background:var(--burp-lite); border:1px solid var(--burp);
  color:var(--burp-dk); font-weight:600;
}
body[data-theme="dark"] .tree .on{color:#FFD9C6}
.rail a.q{
  display:flex; justify-content:space-between; align-items:center;
  padding:3px 7px; color:var(--text); text-decoration:none; font-size:11px;
  border:1px solid transparent;
}
.rail a.q:hover{background:var(--panel); border-color:var(--line)}
.rail a.q b{color:var(--muted); font-weight:400}
.content{flex:1; min-width:0; overflow:auto; padding:8px}

/* ---------- page header ---------- */
.pagehead{
  background:var(--chrome); color:#fff; display:flex; align-items:center;
  justify-content:space-between; gap:12px; padding:7px 10px;
  border:1px solid #111; margin-bottom:8px;
}
.pagehead h1{margin:0; font-size:15px; font-weight:700; letter-spacing:.2px}
.pagehead .desc{color:#C9C9C9; font-size:11px; margin-top:1px}
.pagehead .meta{color:#B0B0B0; font-size:10px; text-align:right; line-height:1.5}
.pagehead .meta b{color:#E8E8E8; font-weight:600}

/* ---------- panels ---------- */
.panel{
  background:var(--panel); border:1px solid var(--line);
  display:flex; flex-direction:column; min-width:0; margin-bottom:8px;
}
.panel-h{
  background:var(--chrome-3); color:#fff; font-size:11px; font-weight:600;
  padding:4px 8px; display:flex; align-items:center; justify-content:space-between;
  letter-spacing:.2px;
}
.panel-h .tag{color:#CFCFCF; font-weight:400; font-size:10px}
.panel-b{padding:8px; min-width:0}
.split2{display:grid; grid-template-columns:1fr 1fr; gap:8px; align-items:start}
.split2 > .panel{margin:0}
.splitwide{display:grid; grid-template-columns:1.35fr 1fr; gap:8px; align-items:start}
.splitwide > .panel{margin:0}
.stack{display:flex; flex-direction:column; gap:8px}

/* ---------- metrics ---------- */
.metrics{display:grid; grid-template-columns:repeat(5,minmax(0,1fr)); gap:8px; margin:0 0 8px}
.metric{
  background:var(--panel); border:1px solid var(--line); border-top:2px solid var(--burp);
  padding:6px 9px 7px;
}
.metric b{display:block; font-size:19px; line-height:1.2; color:var(--text); font-weight:700}
.metric span{display:block; color:var(--muted); font-size:10px; text-transform:uppercase; letter-spacing:.5px}

/* ---------- controls ---------- */
.row{display:flex; gap:6px; flex-wrap:wrap; align-items:center}
.spread{justify-content:space-between}
.field{display:block; margin-bottom:7px}
.field > span{display:block; color:var(--muted); font-size:10px; text-transform:uppercase; letter-spacing:.4px; margin-bottom:2px}
.field input,.field select{width:100%}
.field code{font-size:10px; color:var(--muted)}
.check{display:flex; align-items:center; gap:7px; padding:4px 0; font-size:12px}
.check input{width:14px; height:14px; accent-color:var(--burp)}
.form-grid{display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:0 10px}
.kv{display:grid; grid-template-columns:118px 1fr; gap:3px 8px; font-size:12px}
.kv > div:nth-child(odd){color:var(--muted)}
.kv > div{padding:1px 0; overflow:hidden; text-overflow:ellipsis}
.pill{
  display:inline-block; padding:1px 6px; border:1px solid var(--line);
  background:var(--bar); color:var(--muted); font-size:10px; border-radius:2px;
}

/* ---------- forms ---------- */
input,select,textarea{
  font:inherit; background:var(--panel); color:var(--text);
  border:1px solid #B9B9B9; border-radius:2px; padding:3px 6px; min-width:0;
}
input:focus,select:focus,textarea:focus{
  outline:none; border-color:var(--burp); box-shadow:inset 0 0 0 1px var(--burp-lite);
}
button{
  font:inherit; cursor:pointer; border-radius:2px; padding:3px 9px;
  border:1px solid #B9B9B9; color:#222;
  background:linear-gradient(#FFFFFF,#EFEFEF);
}
button:hover{border-color:var(--burp); background:#FFF6F1}
button:active{background:#F0E4DD}
button.primary{
  background:linear-gradient(#FF7A45,#F25A22); border-color:var(--burp-dk);
  color:#fff; font-weight:600;
}
button.primary:hover{background:linear-gradient(#FF8250,#E24E17)}
button.ghost{background:transparent; border-color:transparent; color:var(--text)}
button.ghost:hover{background:var(--bar); border-color:var(--line)}
body[data-theme="dark"] button{background:linear-gradient(#3B3B3B,#313131); border-color:#555; color:#E4E4E4}
body[data-theme="dark"] button:hover{background:#43352D; border-color:var(--burp)}
body[data-theme="dark"] button.primary{background:linear-gradient(#FF7A45,#F25A22); color:#fff}
body[data-theme="dark"] input,body[data-theme="dark"] select{background:#1E1E1E; border-color:#555; color:#E0E0E0}

/* ---------- sub-tabs ---------- */
.subtabs{
  display:flex; gap:1px; flex-wrap:wrap; background:var(--bar);
  border:1px solid var(--line); border-bottom:0; padding:3px 3px 0;
}
.subtabs button{
  border:1px solid var(--line); border-bottom:0; border-radius:0;
  background:#E2E2E2; color:var(--text); padding:3px 10px; font-size:11px;
}
body[data-theme="dark"] .subtabs button{background:#2B2B2B}
.subtabs button:hover{background:var(--burp-tint)}
.subtabs button.active{
  background:var(--panel); border-top:2px solid var(--burp);
  font-weight:600; margin-bottom:-1px; padding-bottom:4px;
}
.subtab-body{background:var(--panel); border:1px solid var(--line); border-top:0}
.subtab-body[hidden]{display:none}
.subtab-inner{padding:8px}

/* ---------- tables ---------- */
.toolbar-line{display:flex; gap:6px; align-items:center; margin-bottom:6px; flex-wrap:wrap}
.toolbar-line input{flex:1 1 220px}
.table-wrap{overflow:auto; border:1px solid var(--line); background:var(--panel)}
table{width:100%; border-collapse:collapse; font-size:11.5px}
th{
  background:var(--bar); color:#3C3C3C; font-size:10.5px; font-weight:700;
  text-align:left; padding:4px 7px; border-bottom:1px solid var(--line);
  border-right:1px solid var(--line-soft); white-space:nowrap;
  text-transform:uppercase; letter-spacing:.3px; position:sticky; top:0;
}
body[data-theme="dark"] th{color:#C9C9C9}
td{
  padding:3px 7px; border-bottom:1px solid var(--line-soft);
  border-right:1px solid var(--line-soft); white-space:nowrap;
  max-width:430px; overflow:hidden; text-overflow:ellipsis;
}
tbody tr:nth-child(even){background:var(--row-alt)}
tbody tr:hover{background:var(--burp-tint)}
tbody tr.selected{background:var(--burp-lite); outline:1px solid var(--burp); outline-offset:-1px}
code{font-family:Consolas,"Courier New",monospace; font-size:11px; color:var(--code)}
.rowfoot{
  display:flex; justify-content:space-between; align-items:center;
  margin-top:6px; color:var(--muted); font-size:11px;
}
.rowfoot .pager{display:flex; align-items:center; gap:4px}

/* ---------- badges ---------- */
.badge{
  display:inline-block; padding:0 5px; border-radius:2px; font-size:10.5px;
  font-weight:600; border:1px solid var(--line); background:var(--bar);
  color:var(--muted); line-height:1.5;
}
.badge.critical,.badge.high{color:#B34400; background:#FFEFE7; border-color:#F0C3AC}
.badge.medium{color:#8A6100; background:#FFF8E1; border-color:#E8D48A}
.badge.low,.badge.ok,.badge.done,.badge.yes,.badge.resolved,.badge.confirmed{
  color:#2E6B2E; background:#EFF7EF; border-color:#C3E0C3;
}
.badge.info,.badge.passive{color:#14508C; background:#EAF2FB; border-color:#BCD4EF}
.badge.failed,.badge.bad,.badge.false_positive{color:#A11B1B; background:#FDECEC; border-color:#EEBABA}
.badge.running,.badge.active{color:#B34400; background:#FFEFE7; border-color:#F0C3AC}
.badge.queued,.badge.paused,.badge.idle,.badge.in_review{color:#5A5A5A; background:#F2F2F2; border-color:#D5D5D5}
body[data-theme="dark"] .badge{background:#2C2C2C; border-color:#4E4E4E; color:#C4C4C4}
body[data-theme="dark"] .badge.critical,body[data-theme="dark"] .badge.high{background:#3D2418; color:#FFB08A; border-color:#6B3A22}
body[data-theme="dark"] .badge.medium{background:#3A3218; color:#FFD98A; border-color:#6B5C2A}
body[data-theme="dark"] .badge.low,body[data-theme="dark"] .badge.ok{background:#1F3322; color:#96D89C; border-color:#33512F}
body[data-theme="dark"] .badge.info{background:#1C2C3E; color:#8FC2F2; border-color:#2C4460}
body[data-theme="dark"] .badge.failed{background:#3A1D1D; color:#F2A5A5; border-color:#5E2E2E}

/* ---------- progress ---------- */
.progress{
  height:11px; background:var(--bar); border:1px solid #B0B0B0; margin-top:3px;
  position:relative; overflow:hidden;
}
.progress i{display:block; height:100%; background:repeating-linear-gradient(90deg,var(--burp),var(--burp) 7px,#FF8557 7px,#FF8557 14px)}

/* ---------- charts / graph ---------- */
.chart svg{width:100%; height:150px; display:block}
.legend{display:flex; gap:12px; flex-wrap:wrap; color:var(--muted); font-size:10.5px; margin-top:5px}
.legend i{display:inline-block; width:8px; height:8px; margin-right:4px; border-radius:1px}
.charts{display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:8px; margin-bottom:8px}
.charts > .panel{margin:0}

/* ---------- subtab section title ---------- */
.section-title{
  font-size:10.5px; font-weight:700; letter-spacing:.6px; text-transform:uppercase;
  color:#3C3C3C; background:var(--bar); border:1px solid var(--line);
  border-bottom:0; padding:4px 8px; margin-top:10px;
}
body[data-theme="dark"] .section-title{color:#C9C9C9}
.switch-row{
  display:flex; justify-content:space-between; align-items:center; gap:10px;
  padding:5px 0; border-bottom:1px solid var(--line-soft);
}
.switch-row span{color:var(--muted); font-size:10px; font-family:Consolas,monospace}

/* ---------- log dock ---------- */
.logdock{
  flex:none; height:158px; display:flex; flex-direction:column;
  background:var(--console); border-top:1px solid #000;
}
.logtabs{display:flex; gap:1px; background:#111; padding:3px 4px 0}
.logtabs span{
  background:#2A2A2A; color:#B9B9B9; font-size:11px; padding:2px 12px;
  border:1px solid #000; border-bottom:0;
}
.logtabs span.on{background:var(--console); color:#fff; border-top:2px solid var(--burp)}
.logtabs .right{margin-left:auto; background:none; border:0; color:#7A7A7A; font-size:10px; padding-right:6px}
.log{
  flex:1; overflow:auto; margin:0; padding:5px 9px; white-space:pre-wrap;
  font:11px/1.55 Consolas,"Courier New",monospace; color:var(--console-fg);
}
.log .ts{color:#6E6E6E}
.log .mod{color:#7FB3FF}
.log .warn{color:#FFD166}
.log .err{color:#FF8A8A}

/* ---------- status bar ---------- */
.statusbar{
  flex:none; height:23px; display:flex; align-items:stretch;
  background:var(--chrome); color:#CFCFCF; font-size:11px;
  border-top:1px solid #000;
}
.statusbar > span{
  display:flex; align-items:center; gap:6px; padding:0 10px;
  border-right:1px solid var(--chrome-3);
}
.statusbar .dot{width:8px; height:8px; border-radius:50%; background:#5FBF5F; display:inline-block}
.statusbar .dot.busy{background:var(--burp)}
.statusbar .grow{flex:1; border-right:0}
.statusbar b{color:#fff; font-weight:600}

/* ---------- mockup marker ---------- */
.mock-chip{
  position:fixed; right:16px; bottom:38px; z-index:40;
  background:#1C1C1C; border:1px dashed #5A5A5A; color:#B9B9B9;
  font-size:10px; padding:3px 9px; border-radius:2px; letter-spacing:.3px;
}

/* ---------- dialog / login ---------- */
.backdrop{
  position:fixed; inset:0; background:rgba(0,0,0,.55);
  display:grid; place-items:center; z-index:60; padding:20px;
}
.backdrop.hidden{display:none}
.dialog{
  width:min(760px,100%); background:var(--panel); border:1px solid #111;
  box-shadow:0 18px 40px rgba(0,0,0,.55); display:flex; flex-direction:column;
  max-height:82vh;
}
.dialog-h{
  background:var(--chrome-3); color:#fff; font-size:11.5px; font-weight:600;
  padding:5px 9px; display:flex; justify-content:space-between; align-items:center;
}
.dialog-h .x{color:#D9D9D9; cursor:pointer; font-size:12px; padding:0 4px}
.dialog-b{padding:10px; overflow:auto}
.loginwrap{min-height:100vh; display:grid; place-items:center; background:#2B2B2B; padding:24px}
.login{width:430px; max-width:100%}
.login .brandline{display:flex; align-items:center; gap:9px; margin-bottom:12px}
.login h1{font-size:15px; margin:0 0 3px}
.login p{margin:0 0 12px; color:var(--muted); font-size:11.5px}
.login label{display:block; margin:9px 0 3px; color:var(--muted); font-size:10.5px; text-transform:uppercase; letter-spacing:.4px}
.login input{width:100%}
.login button.primary{width:100%; margin-top:14px; padding:6px}
.login .foot{display:flex; justify-content:space-between; color:var(--muted); font-size:10px; margin-top:10px}

/* ---------- gallery ---------- */
.gal-head{
  background:var(--chrome); color:#fff; padding:12px 14px; border:1px solid #111;
  display:flex; justify-content:space-between; align-items:flex-end; gap:16px;
}
.gal-head h1{margin:0; font-size:18px; letter-spacing:.3px}
.gal-head .sub{color:#B9B9B9; font-size:11px; margin-top:3px}
.gal-group{
  background:var(--chrome-3); color:#fff; font-size:11px; font-weight:600;
  padding:4px 9px; margin:10px 0 0; border:1px solid var(--line);
  display:flex; justify-content:space-between; letter-spacing:.3px;
}
.gal-group .n{color:#CFCFCF; font-weight:400}
.tiles{display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:8px; margin-top:8px}
.tile{
  display:block; text-decoration:none; color:var(--text); background:var(--panel);
  border:1px solid var(--line); border-top:2px solid var(--burp);
  padding:8px 9px 9px;
}
.tile:hover{background:var(--burp-tint); border-color:var(--burp)}
.tile h3{margin:0 0 2px; font-size:12.5px}
.tile .d{color:var(--muted); font-size:10.5px; line-height:1.35}
.tile .s{
  margin-top:5px; color:var(--muted); font-size:10px; border-top:1px solid var(--line-soft);
  padding-top:4px;
}
.screens{display:flex; gap:8px; flex-wrap:wrap; margin-top:8px}
.screens a{
  text-decoration:none; color:var(--text); background:var(--panel);
  border:1px solid var(--line); padding:6px 11px; font-size:11.5px;
}
.screens a:hover{background:var(--burp-tint); border-color:var(--burp)}

@media (max-width:1180px){
  .rail{width:200px}
  .charts,.form-grid{grid-template-columns:1fr 1fr}
  .tiles{grid-template-columns:1fr 1fr}
}
@media (max-width:860px){
  .frame{margin:0; height:100vh; border:0}
  .rail{display:none}
  .split2,.splitwide,.metrics,.charts,.form-grid,.tiles{grid-template-columns:1fr}
}
"""
    (ROOT / "assets").mkdir(parents=True, exist_ok=True)
    (ROOT / "assets" / "app.css").write_text(css, encoding="utf-8")


MOCK_JS = r"""
(() => {
  const doc = document;
  doc.querySelectorAll("[data-subtab]").forEach(btn => {
    btn.addEventListener("click", () => {
      const page = btn.closest("[data-subtabs]");
      page.querySelectorAll("[data-subtab]").forEach(b => b.classList.toggle("active", b === btn));
      page.querySelectorAll(".subtab-body").forEach(body => { body.hidden = body.dataset.body !== btn.dataset.subtab; });
    });
  });

  const toggle = doc.getElementById("theme-toggle");
  if (toggle) toggle.addEventListener("click", () => {
    const next = doc.body.dataset.theme === "dark" ? "light" : "dark";
    doc.body.dataset.theme = next;
    try { localStorage.setItem("mock-theme", next); } catch (e) {}
  });
  try { const saved = localStorage.getItem("mock-theme"); if (saved) doc.body.dataset.theme = saved; } catch (e) {}

  doc.querySelectorAll("[data-filter]").forEach(input => {
    input.addEventListener("input", () => {
      const table = doc.getElementById(input.dataset.filter);
      if (!table) return;
      const needle = input.value.toLowerCase();
      table.querySelectorAll("tbody tr").forEach(tr => {
        tr.hidden = needle !== "" && !tr.textContent.toLowerCase().includes(needle);
      });
      const count = table.closest(".subtab-inner")?.querySelector("[data-count]");
      if (count) {
        const shown = Array.from(table.querySelectorAll("tbody tr")).filter(tr => !tr.hidden).length;
        count.textContent = shown + " of " + table.querySelectorAll("tbody tr").length + " rows";
      }
    });
  });

  doc.querySelectorAll("table[data-rows]").forEach(table => {
    table.querySelectorAll("tbody tr").forEach(tr => {
      tr.addEventListener("click", () => {
        table.querySelectorAll("tr.selected").forEach(x => x.classList.remove("selected"));
        tr.classList.add("selected");
        const head = Array.from(table.querySelectorAll("thead th")).map(th => th.textContent.trim());
        const body = doc.getElementById("detail-body");
        if (!body) return;
        body.innerHTML = '<div class="kv">' + Array.from(tr.children).map((td, i) =>
          `<div>${head[i] || ""}</div><div>${td.innerHTML}</div>`).join("") + "</div>";
      });
    });
  });
})();
"""


# --------------------------------------------------------------------------
# Window shell
# --------------------------------------------------------------------------

MENU = ["Project", "Target", "Recon", "Crawl", "Scan", "Analyze", "Reports",
        "Window", "Help"]

RAIL_LINKS = [
    ("Current Target", "target.html", ""),
    ("Scope", "target.html", ""),
    ("Active Jobs", "workers.html", "7"),
    ("Findings", "findings.html", "96"),
    ("Reports", "reports.html", "12"),
    ("Settings", "settings.html", ""),
]


def page_label(pid: str, all_pages) -> str:
    for p in all_pages:
        if p["id"] == pid:
            return p["label"]
    return pid


def titlebar(active: str, all_pages) -> str:
    return f"""
<div class="titlebar">
  <div class="glyph">TS</div>
  <div class="name">Takeover Scanner — Security Workstation</div>
  <div class="proj">{esc(group_label(active, "Dashboard"))} › {esc(page_label(active, all_pages))} · {esc(PROGRAMS[0])}</div>
  <div class="meta">v0.5.0 · local · scanner.db · d.okafor (admin)</div>
  <div class="wbtns"><span>—</span><span>▢</span><span class="close">✕</span></div>
</div>"""


def menubar() -> str:
    items = "".join(f"<button type='button'>{esc(m)}</button>" for m in MENU)
    return f"""
<div class="menubar">
  {items}
  <div class="grow"></div>
  <div class="hint">Ctrl+K search · Ctrl+S save · F5 refresh</div>
</div>"""


def toolbar(page: dict) -> str:
    if page.get("start"):
        actions = ("<button class='primary' type='button' title='Start'>▶ Start</button>"
                   "<button type='button' title='Stop'>■ Stop</button>"
                   "<button type='button' title='Pause'>❚❚ Pause</button>"
                   "<button type='button' title='Resume'>▶▶ Resume</button>"
                   "<span class='sep'></span>"
                   f"<button type='button' title='Refresh'>↻ Refresh</button>"
                   "<button type='button' title='Export results'>⤓ Export</button>"
                   "<button type='button' title='Clear filters'>⌫ Clear</button>"
                   "<button type='button' onclick=\"location.href='x-history.html'\">🕘 History</button>"
                   f"<span class='sep'></span>"
                   f"<button class='primary' type='button'>{esc(page.get('action', 'Run'))}</button>")
    else:
        actions = ("<button type='button' title='Refresh'>↻ Refresh</button>"
                   "<button type='button' title='Export results'>⤓ Export</button>"
                   "<button type='button' title='Clear filters'>⌫ Clear</button>"
                   "<button type='button' onclick=\"location.href='x-history.html'\">🕘 History</button>")
    fmt = "form"
    return f"""
<div class="toolbar">
  {actions}
  <span class="spacer"></span>
  <span class="chip">scope <b>enforce</b></span>
  <span class="chip">auth <b>required</b></span>
  <span class="chip">rate <b>20/s</b> global · <b>5/s</b> host</span>
  <span class="sep"></span>
  <form action="x-search.html" style="display:flex;gap:4px;margin:0">
    <input name="q" placeholder="Search assets, findings, IPs…" style="width:220px" aria-label="Global search">
    <button type="submit">Search</button>
  </form>
  <button type="button" onclick="location.href='x-notifications.html'">Notifications</button>
  <button type="button" onclick="location.href='settings.html'">Settings</button>
  <button type="button" onclick="location.href='login.html'">Logout</button>
</div>"""


def tabs(active: str, all_pages) -> str:
    by_id = {p["id"]: p for p in all_pages}
    current, members = nav_group(active)[0], nav_group(active)[2]
    main = "".join(
        f'<a href="{ids[0]}.html" class="{"active" if gid == current else ""}" '
        f'title="{esc(label)} — {len(ids)} module{"" if len(ids) == 1 else "s"}">'
        f'{esc(label)}'
        f'{f"<span class=\"n\">{len(ids)}</span>" if len(ids) > 1 else ""}</a>'
        for gid, label, ids in NAV)
    subs = "".join(
        f'<a href="{pid}.html" class="{"active" if pid == active else ""}">'
        f'{esc(by_id[pid]["label"])}</a>'
        for pid in members if pid in by_id)
    return (f'<div class="tabs">{main}</div>\n'
            f'<div class="tabs modtabs">{subs}</div>')


def rail(active: str) -> str:
    links = "".join(
        f'<a class="q" href="{href}">{esc(label)}<b>{esc(badge)}</b></a>'
        for label, href, badge in RAIL_LINKS)
    return f"""
<aside class="rail">
  <div class="rail-h"><span>Target</span><span class="n">1,284 assets</span></div>
  <div class="rail-b">
    <div class="rail-label">Engagement</div>
    <select style="width:100%">
      <option>{esc(PROGRAMS[0])}</option>
      <option>{esc(PROGRAMS[1])}</option>
      <option>{esc(PROGRAMS[2])}</option>
    </select>
  </div>
  <div class="rail-b">
    <div class="rail-label">Scope tree</div>
    <div class="tree">
      <div class="lvl0">acme-corp.com</div>
      <div class="lvl1">api.acme-corp.com</div>
      <div class="lvl2">203.0.113.24 · 443</div>
      <div class="lvl1 on">admin.acme-corp.com</div>
      <div class="lvl2">203.0.113.31 · 8443</div>
      <div class="lvl1">cdn.acme-corp.com</div>
      <div class="lvl2">Cloudflare · AS13335</div>
      <div class="lvl1">legacy.acme-corp.com</div>
      <div class="lvl2">deny rule</div>
      <div class="lvl1">mail.acme-corp.com</div>
      <div class="lvl2">Google Workspace</div>
      <div class="lvl1">+ 1,279 more…</div>
    </div>
  </div>
  <div class="rail-b">
    <div class="rail-label">Quick links</div>
    {links}
  </div>
  <div class="rail-b" style="border-bottom:0;margin-top:auto">
    <button id="theme-toggle" type="button" style="width:100%">Switch appearance</button>
    <a class="q" href="index.html" style="margin-top:5px">All screens ›</a>
  </div>
</aside>"""


def console_lines(module_id: str) -> str:
    rows = []
    stamps = EPOCH[-6:]
    for i in range(6):
        task = pick(["recon.passive", "recon.active", "crawl.site",
                     "security.headers", "takeover.check", "report.build"],
                    module_id + str(i))
        status = pick(["ok", "ok", "running", "queued", "failed", "ok"], module_id + str(i))
        cls = " err" if status == "failed" else ""
        rows.append(
            f'<span class="ts">{stamps[i]}</span>  '
            f'<span class="{cls.strip()}">{status.upper():<7}</span>'
            f'{esc(task):<18} <span class="mod">{esc(module_id)}</span>')
    for i in range(3):
        rows.append(
            f'<span class="ts">{EPOCH[i]}</span>  '
            f'<span class="mod">{pick(EVENTS, module_id + str(i))}</span> '
            f'{esc(sample("asset_value", i, module_id + "hist"))} '
            f'({pick(SOURCES, module_id + str(i))})')
    return "\n".join(rows)


def logdock(module_id: str) -> str:
    return f"""
<div class="logdock">
  <div class="logtabs">
    <span class="on">Event log</span><span>Tasks</span><span>HTTP history</span>
    <span>Errors</span><span>Audit</span>
    <span class="right">scanner.db · {esc(module_id)}</span>
  </div>
  <pre class="log">{console_lines(module_id)}</pre>
</div>"""


def statusbar(page: dict, state: str) -> str:
    busy = " busy" if state in ("running", "queued") else ""
    return f"""
<div class="statusbar">
  <span><i class="dot{busy}"></i> {esc(state)}</span>
  <span>queue <b>7</b></span>
  <span>workers <b>4</b></span>
  <span>scope <b>1,284</b></span>
  <span>findings <b>96</b> · open <b>61</b></span>
  <span class="grow">module: {esc(group_label(page["id"], page.get("group", "")))} › {esc(page["label"])}</span>
  <span>schema <b>32</b></span>
  <span>2026-12-04 09:41</span>
</div>"""


def shell(page: dict, body: str, all_pages, state: str = "running") -> str:
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(page["label"])} — Takeover Scanner Security Workstation</title>
<link rel="stylesheet" href="assets/app.css">
</head>
<body data-theme="light" data-page="{page["id"]}">
<div class="frame">
{titlebar(page["id"], all_pages)}
{menubar()}
{toolbar(page)}
{tabs(page["id"], all_pages)}
  <div class="workspace">
{rail(page["id"])}
    <section class="content" id="view">
{body}
    </section>
  </div>
{logdock(page["id"])}
{statusbar(page, state)}
</div>
<div class="mock-chip">DESKTOP MOCKUP · SAMPLE DATA</div>
<script src="assets/mock.js"></script>
</body>
</html>
"""


# --------------------------------------------------------------------------
# Page building blocks
# --------------------------------------------------------------------------

def panel(title: str, body: str, tag: str = "", cls: str = "") -> str:
    tag_html = f'<span class="tag">{esc(tag)}</span>' if tag else ""
    return (f'<div class="panel {cls}"><div class="panel-h"><span>{esc(title)}</span>'
            f'{tag_html}</div><div class="panel-b">{body}</div></div>')


def config_panel(page: dict) -> str:
    body = f"""
  <div class="form-grid">
    <label class="field"><span>Target</span><input value="{esc(BASE)}"></label>
    <label class="field"><span>Scope</span><input value="*.acme-corp.com"></label>
    <label class="field"><span>Program</span>
      <select><option>{esc(PROGRAMS[0])}</option><option>{esc(PROGRAMS[1])}</option></select></label>
    <label class="field"><span>Depth</span><input type="number" value="3"></label>
    <label class="field"><span>Timeout (s)</span><input type="number" value="10"></label>
    <label class="field"><span>Concurrency</span><input type="number" value="10"></label>
  </div>
  <div class="row" style="margin-top:4px">
    <span class="pill">scope: enforce</span>
    <span class="pill">authorization: required</span>
    <span class="pill">verify ssl: on</span>
  </div>"""
    return panel("Configuration", body, f"{esc(group_label(page['id']))} tab")


def status_panel(page: dict, state: str, progress: int) -> str:
    body = f"""
  <div class="kv">
    <div>State</div><div><span class="badge {state}">{state}</span></div>
    <div>Progress</div><div>{progress}%<div class="progress"><i style="width:{progress}%"></i></div></div>
    <div>Jobs running</div><div>3</div>
    <div>Queue position</div><div>2</div>
    <div>Task</div><div><code>#{esc(page['id'])}-10427</code></div>
    <div>Errors</div><div>—</div>
    <div>Completion</div><div>2026-12-03 19:04</div>
  </div>"""
    return panel("Live status", body, "2 s ago")


def cards_html(cards) -> str:
    items = "".join(
        f'<div class="metric"><span>{esc(k)}</span><b>{esc(v)}</b></div>' for k, v in cards)
    return f'<div class="metrics">{items}</div>'


def charts_html(page: dict) -> str:
    if not page.get("charts"):
        return ""
    donut = panel("Findings by severity", """
  <div class="chart"><svg viewBox="0 0 120 120">
    <circle r="40" cx="60" cy="60" fill="none" stroke="#B34400" stroke-width="16" stroke-dasharray="24 227"/>
    <circle r="40" cx="60" cy="60" fill="none" stroke="#FF6633" stroke-width="16" stroke-dasharray="52 199" stroke-dashoffset="-24"/>
    <circle r="40" cx="60" cy="60" fill="none" stroke="#E0A100" stroke-width="16" stroke-dasharray="82 169" stroke-dashoffset="-76"/>
    <circle r="40" cx="60" cy="60" fill="none" stroke="#2E7D32" stroke-width="16" stroke-dasharray="93 161" stroke-dashoffset="-158"/>
    <text x="60" y="64" text-anchor="middle" fill="currentColor" font-size="13">96</text>
  </svg></div>
  <div class="legend"><span><i style="background:#B34400"></i>Critical 6</span>
    <span><i style="background:#FF6633"></i>High 18</span>
    <span><i style="background:#E0A100"></i>Medium 34</span>
    <span><i style="background:#2E7D32"></i>Low 38</span></div>""", "open 61")
    line = panel("Scan throughput (24h)", """
  <div class="chart"><svg viewBox="0 0 600 150" preserveAspectRatio="none">
    <g stroke="#DDDDDD" stroke-width="1">
      <line x1="0" y1="30" x2="600" y2="30"/><line x1="0" y1="75" x2="600" y2="75"/>
      <line x1="0" y1="120" x2="600" y2="120"/>
    </g>
    <polyline fill="none" stroke="#FF6633" stroke-width="2"
      points="6,124 60,110 114,116 168,86 222,80 276,58 330,72 384,46 438,52 492,32 546,42 594,24"/>
  </svg></div>
  <div class="legend"><span><i style="background:#FF6633"></i>Tasks completed / hour</span></div>""",
                  "peak 418/h")
    bars = panel("Assets by type", """
  <div class="chart"><svg viewBox="0 0 600 150" preserveAspectRatio="none">
    <rect x="12" y="52" width="70" height="90" fill="#FF6633"/>
    <rect x="104" y="82" width="70" height="60" fill="#FF6633"/>
    <rect x="196" y="102" width="70" height="40" fill="#FF8557"/>
    <rect x="288" y="114" width="70" height="28" fill="#FF8557"/>
    <rect x="380" y="120" width="70" height="22" fill="#D9D9D9"/>
  </svg></div>
  <div class="legend"><span>Domains 684 · Subdomains 512 · Apps 46 · APIs 28 · IPs 14</span></div>""",
                 "5 types")
    return f'<div class="charts">{donut}{line}{bars}</div>'


def graph_html(page: dict) -> str:
    if not page.get("graph"):
        return ""
    points = [(360, 26), (508, 84), (492, 190), (352, 246), (196, 196), (188, 88)]
    names = ["acme-corp.com", "api.acme", "admin.acme", "cdn.acme", "legacy.acme", "app.acme"]
    edges = "".join(
        f'<line x1="{points[0][0]}" y1="{points[0][1]}" x2="{x}" y2="{y}" stroke="#C8C8C8" stroke-width="1.5"/>'
        for x, y in points[1:])
    dots = "".join(
        f'<rect x="{x - 4}" y="{y - 4}" width="8" height="8" fill="#FF6633"/>'
        f'<text x="{x + 9}" y="{y + 4}" fill="currentColor" font-size="10">{esc(n)}</text>'
        for (x, y), n in zip(points, names))
    body = f"""
  <div class="chart"><svg viewBox="0 0 720 280">{edges}{dots}</svg></div>
  <div class="legend"><span>6 nodes · 5 edges · click a node to pivot</span></div>"""
    return panel("Asset graph", body, "correlation")


def table_html(page: dict, st: dict, index: int, tabs_count: int) -> str:
    seed = f"{page['id']}:{st['id']}"
    n = st.get("rows") or (9 + h(seed, 5))
    head = "".join(f"<th>{esc(label)}</th>" for _, label in st["cols"])
    body_rows = []
    for i in range(n):
        cells = "".join(f"<td>{cell(key, sample(key, i, seed))}</td>" for key, _ in st["cols"])
        body_rows.append(f"<tr>{cells}</tr>")
    return f"""
<div class="subtab-inner">
  <div class="toolbar-line">
    <input data-filter="tbl-{esc(page['id'])}-{esc(st['id'])}"
           placeholder="Filter {esc(st['label'])}…" aria-label="Filter {esc(st['label'])}">
    <button type="button">Clear filters</button>
    <button type="button">Columns</button>
    <button type="button">Export CSV</button>
    <button type="button">Copy</button>
  </div>
  <div class="table-wrap">
    <table id="tbl-{esc(page['id'])}-{esc(st['id'])}" data-rows="1">
      <thead><tr>{head}</tr></thead>
      <tbody>{"".join(body_rows)}</tbody>
    </table>
  </div>
  <div class="rowfoot">
    <span data-count>{n} of {n} rows</span>
    <span class="pager"><button type="button">◀</button>
      <span>page 1/{max(1, (n + 49) // 50)}</span>
      <button type="button">▶</button></span>
  </div>
</div>"""


def subtabs_html(page: dict) -> str:
    tabs_ = page["subtabs"]
    buttons = "".join(
        f'<button data-subtab="{esc(t["id"])}" class="{"active" if i == 0 else ""}" type="button">'
        f'{esc(t["label"])}</button>'
        for i, t in enumerate(tabs_))
    bodies = "".join(
        f'<div class="subtab-body" data-body="{esc(t["id"])}"{"" if i == 0 else " hidden"}>'
        f'{table_html(page, t, i, len(tabs_))}</div>'
        for i, t in enumerate(tabs_))
    return f'<div data-subtabs="1"><div class="subtabs">{buttons}</div>{bodies}</div>'


def detail_panel() -> str:
    return panel("Details", '<div id="detail-body"><div class="empty" style="color:var(--muted)">'
                            'Select a row to inspect the record, its evidence and timeline.</div></div>',
                 "row inspector")


def evidence_panel(page_seed: str) -> str:
    rows = "".join(
        f"<tr><td>{cell('kind', sample('kind', i, page_seed + ':evidence'))}</td>"
        f"<td>{esc(sample('asset', i, page_seed + ':evidence'))}</td>"
        f"<td>{esc(sample('detail', i, page_seed + ':evidence'))}</td>"
        f"<td>{esc(pick(['security', 'js', 'api', 'http'], page_seed + str(i)))}</td>"
        f"<td>{esc(EPOCH[i])}</td></tr>"
        for i in range(4))
    body = f"""
  <div class="table-wrap"><table><thead><tr>
    <th>Kind</th><th>Asset</th><th>Detail</th><th>Source</th><th>Created</th>
  </tr></thead><tbody>{rows}</tbody></table></div>"""
    return panel("Evidence", body, "4 records")


def history_panel(page_seed: str) -> str:
    rows = "".join(
        f"<tr><td>{esc(sample('asset_value', i, page_seed + 'h'))}</td>"
        f"<td>{esc(pick(EVENTS, page_seed + str(i)))}</td>"
        f"<td>{esc(pick(SOURCES, page_seed + str(i)))}</td>"
        f"<td>{esc(EPOCH[i])}</td></tr>"
        for i in range(6))
    body = f"""
  <div class="table-wrap"><table><thead><tr>
    <th>Asset</th><th>Event</th><th>Source</th><th>Created</th>
  </tr></thead><tbody>{rows}</tbody></table></div>"""
    return panel("History", body, "6 events")


def page_head(page: dict) -> str:
    grp = group_label(page.get("id", ""), page.get("group", ""))
    return f"""
<div class="pagehead">
  <div>
    <h1>{esc(page["label"])}</h1>
    <div class="desc">{esc(page["desc"])}</div>
  </div>
  <div class="meta">
    tab <b>{esc(grp)}</b><br>
    program <b>{esc(PROGRAMS[0])}</b> · scope <b>1,284</b>
  </div>
</div>"""


def module_body(page: dict, state: str, progress: int) -> str:
    cards = page.get("cards")
    if not cards:
        cards = [(t["label"], 40 + h(page["id"] + t["id"], 900)) for t in page["subtabs"][:5]]
    return f"""{page_head(page)}
<div class="splitwide">{config_panel(page)}{status_panel(page, state, progress)}</div>
{cards_html(cards)}
{charts_html(page)}
{graph_html(page)}
{subtabs_html(page)}
<div style="height:8px"></div>
<div class="split2">{detail_panel()}{evidence_panel(page["id"])}</div>
<div style="height:8px"></div>
{history_panel(page["id"])}
"""


# --------------------------------------------------------------------------
# Settings and standalone screens
# --------------------------------------------------------------------------

SETTINGS_SECTIONS = [
    ("General & Runtime", [
        ("speed", "Speed profile", "select", ["fast", "normal", "deep"], "normal"),
        ("resume", "Resume interrupted scans", "check", None, True),
        ("passive_only", "Passive only", "check", None, False),
        ("checkpoint_every", "Checkpoint every (tasks)", "number", None, 25),
        ("progress_step", "Progress step (%)", "number", None, 1),
        ("user_agent", "User-Agent", "text", None, "subdomain-takeover-scanner/0.2"),
    ]),
    ("HTTP & Network", [
        ("concurrency", "Global concurrency", "number", None, 50),
        ("per_request_delay", "Per-request delay (s)", "number", None, 0.0),
        ("http_timeout", "HTTP timeout (s)", "number", None, 10),
        ("verify_ssl", "Verify TLS certificates", "check", None, True),
        ("proxy", "Upstream proxy", "text", None, "—"),
        ("rate_limit_global", "Rate limit global (req/s)", "number", None, 20),
        ("rate_limit_per_host", "Rate limit per host (req/s)", "number", None, 5),
        ("circuit_threshold", "Circuit breaker threshold", "number", None, 5),
        ("circuit_cooldown", "Circuit cooldown (s)", "number", None, 30),
        ("max_retries_per_host", "Max retries per host", "number", None, 3),
        ("egress_guard", "Egress guard", "check", None, True),
        ("allow_private", "Allow private address space", "check", None, False),
    ]),
    ("DNS & Recon", [
        ("dns_timeout", "DNS timeout (s)", "number", None, 5),
        ("dns_retries", "DNS retries", "number", None, 2),
        ("enable_dns_deep", "Deep DNS enumeration", "check", None, False),
        ("enable_san_promotion", "Promote certificate SANs", "check", None, True),
        ("recon_mode", "Recon mode", "select", ["passive", "active"], "passive"),
        ("recon_rate", "Recon rate (req/s)", "number", None, 10),
        ("recon_top_ports", "Top ports per host", "number", None, 20),
        ("recon_enrich", "Enrich results", "check", None, True),
        ("recon_port_scan", "Port scan during recon", "check", None, False),
    ]),
    ("Crawler & Web", [
        ("crawl_enabled", "Crawler enabled", "check", None, True),
        ("crawl_max_pages", "Max pages per host", "number", None, 100),
        ("crawl_max_depth", "Max crawl depth", "number", None, 3),
        ("crawl_max_hosts", "Max hosts", "number", None, 10),
        ("crawl_concurrency", "Crawl concurrency", "number", None, 10),
        ("crawl_timeout", "Crawl timeout (s)", "number", None, 15),
        ("crawl_respect_robots", "Respect robots.txt", "check", None, True),
        ("crawl_render_js", "Render JavaScript", "check", None, False),
        ("crawl_max_pending", "Max pending URLs", "number", None, 1000),
        ("js_max_file_bytes", "Max JS file size (bytes)", "number", None, 2097152),
        ("js_follow_source_maps", "Follow source maps", "check", None, True),
    ]),
    ("Ports & Services", [
        ("network_enabled", "Network module enabled", "check", None, True),
        ("network_timeout", "Network timeout (s)", "number", None, 3),
        ("network_max_hosts", "Max hosts", "number", None, 5),
        ("network_max_ports", "Max ports per host", "number", None, 50),
        ("network_ports", "Port list", "text", None, "21,22,25,53,80,110,143,443,445,993,1433,3306,3389,5432,6379,8080,8443"),
        ("udp_enabled", "UDP scanning", "check", None, False),
        ("network_udp_ports", "UDP ports", "text", None, "53,123,161"),
    ]),
    ("Email & Web Intelligence", [
        ("email_enabled", "Email module enabled", "check", None, True),
        ("email_timeout", "Email timeout (s)", "number", None, 5),
        ("email_dkim_selectors", "DKIM selectors", "text", None, "google,selector1,selector2,facebook,default"),
        ("web_intel_enabled", "Web intelligence enabled", "check", None, True),
        ("web_intel_timeout", "Web intel timeout (s)", "number", None, 10),
        ("web_intel_max_sitemap_urls", "Max sitemap URLs", "number", None, 500),
        ("web_intel_fetch_favicon", "Fetch favicons", "check", None, True),
    ]),
    ("Security Checks", [
        ("enable_tls", "TLS checks", "check", None, True),
        ("enable_risk", "Risk scoring", "check", None, True),
        ("enable_assets", "Asset correlation", "check", None, True),
        ("enable_validation", "Finding validation", "check", None, True),
        ("validation_repeats", "Validation repeats", "number", None, 2),
        ("enable_accuracy", "Accuracy second pass", "check", None, True),
        ("accuracy_second_pass", "Always second pass", "check", None, False),
        ("enable_screenshots", "Capture screenshots", "check", None, False),
        ("verify_paths", "Verification paths", "text", None, "/"),
        ("verify_http_fallback", "HTTP fallback verification", "check", None, True),
        ("verify_max_body", "Max body bytes", "number", None, 65536),
    ]),
    ("Authorization & Scope", [
        ("require_authorization", "Require authorization flag", "check", None, True),
        ("require_api_key", "Require API key", "check", None, True),
        ("auto_claim", "Auto-claim tasks", "check", None, False),
        ("host_limit", "Host limit", "text", None, "—"),
        ("shard_count", "Shard count", "number", None, 1),
        ("shard_index", "Shard index", "number", None, 0),
        ("auto_register", "Auto-register scoped targets", "check", None, False),
    ]),
    ("Evidence & Retention", [
        ("enable_bulk_persist", "Bulk persistence", "check", None, True),
        ("enable_wal", "SQLite WAL mode", "check", None, True),
        ("retention_days", "Retention (days)", "number", None, 90),
        ("per_scan_dirs", "Per-scan directories", "check", None, True),
        ("report_dir", "Report directory", "text", None, "reports"),
        ("audit_log", "Audit log path", "text", None, "reports/audit.jsonl"),
    ]),
    ("Notifications", [
        ("enable_notify", "Notifications enabled", "check", None, True),
        ("enable_monitor", "Continuous monitoring", "check", None, False),
        ("notify", "Notification channels", "text", None, "slack, email"),
    ]),
]


def settings_body(state: str, progress: int) -> str:
    sections = ""
    for title, fields in SETTINGS_SECTIONS:
        rows = ""
        for key, label, kind, options, value in fields:
            if kind == "check":
                rows += (f'<label class="check"><input type="checkbox"{" checked" if value else ""}>'
                         f'<span style="text-transform:none;letter-spacing:0;font-size:12px">'
                         f'{esc(label)}</span>'
                         f'<code style="margin-left:auto">{esc(key)}</code></label>')
            elif kind == "select":
                opts = "".join(f'<option{" selected" if o == value else ""}>{esc(o)}</option>'
                               for o in options)
                rows += (f'<label class="field"><span>{esc(label)} <code>{esc(key)}</code></span>'
                         f'<select>{opts}</select></label>')
            else:
                rows += (f'<label class="field"><span>{esc(label)} <code>{esc(key)}</code></span>'
                         f'<input type="{kind}" value="{esc(value)}"></label>')
        sections += (f'<div class="section-title">{esc(title)}</div>'
                     f'<div class="panel"><div class="panel-b"><div class="form-grid">'
                     f'{rows}</div></div></div>')

    roles = "".join(
        f"<tr><td><span class='badge'>{esc(role)}</span></td><td><code>{esc(perms)}</code></td>"
        f"<td>{3 + i}</td><td>{esc(EPOCH[i])}</td><td><button type='button'>Edit</button></td></tr>"
        for i, (role, perms) in enumerate([("admin", "read, write, admin, audit"),
                                           ("analyst", "read, write"),
                                           ("viewer", "read"),
                                           ("auditor", "read, audit")]))
    users = "".join(
        f"<tr><td>{esc(name)}</td><td><span class='badge'>{esc(role)}</span></td>"
        f"<td><span class='badge {'yes' if i != 3 else 'no'}'>{'yes' if i != 3 else 'no'}</span></td>"
        f"<td>{esc(EPOCH[i + 2])}</td>"
        f"<td><button type='button'>Reset</button> <button type='button'>Disable</button></td></tr>"
        for i, (name, role) in enumerate([("d.okafor", "admin"), ("s.reyes", "analyst"),
                                          ("m.lindqvist", "analyst"), ("a.novak", "auditor")]))

    active = panel("Active configuration", f"""
  <div class="kv">
    <div>Config file</div><div><code>scanner/config.yaml</code></div>
    <div>Database</div><div><code>scanner.db</code></div>
    <div>Schema version</div><div>32</div>
    <div>Profile</div><div><span class="badge">normal</span></div>
    <div>Applied by</div><div>d.okafor · 2026-12-03 18:52</div>
  </div>""", "runtime")

    validation = panel("Validation", f"""
  <div class="kv">
    <div>Config status</div><div><span class="badge ok">valid</span></div>
    <div>Scope rules</div><div>12 (9 allow · 3 deny)</div>
    <div>Authorization</div><div><span class="badge ok">required</span></div>
    <div>API key</div><div><span class="badge ok">enforced</span></div>
    <div>Pending changes</div><div><span class="badge medium">3</span></div>
  </div>
  <div class="row" style="margin-top:8px">
    <button class="primary" type="button">Save changes</button>
    <button type="button">Revert</button>
    <button type="button">Export YAML</button>
  </div>""", "validated")

    return f"""{page_head({"id": "settings", "label": "Settings",
                          "desc": "Runtime configuration and RBAC.", "group": "System"})}
<div class="split2">{active}{validation}</div>
<div data-subtabs="1">
  <div class="subtabs">
    <button data-subtab="config" class="active" type="button">Configuration</button>
    <button data-subtab="roles" type="button">Roles</button>
    <button data-subtab="users" type="button">Users</button>
  </div>
  <div class="subtab-body" data-body="config">
    <div class="subtab-inner">{sections}</div>
  </div>
  <div class="subtab-body" data-body="roles" hidden>
    <div class="subtab-inner">
      <div class="table-wrap"><table><thead><tr>
        <th>Role</th><th>Permissions</th><th>Users</th><th>Updated</th><th></th>
      </tr></thead><tbody>{roles}</tbody></table></div>
      <div class="row" style="margin-top:7px"><button class="primary" type="button">New role</button></div>
    </div>
  </div>
  <div class="subtab-body" data-body="users" hidden>
    <div class="subtab-inner">
      <div class="table-wrap"><table><thead><tr>
        <th>Username</th><th>Role</th><th>Active</th><th>Last login</th><th>Actions</th>
      </tr></thead><tbody>{users}</tbody></table></div>
      <div class="row" style="margin-top:7px"><button class="primary" type="button">Invite user</button></div>
    </div>
  </div>
</div>"""


def login_page() -> str:
    return """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in — Takeover Scanner</title><link rel="stylesheet" href="assets/app.css"></head>
<body data-theme="light">
<div class="loginwrap">
  <div class="frame" style="width:430px;height:auto;min-height:0;margin:0">
    <div class="titlebar">
      <div class="glyph">TS</div>
      <div class="name">Takeover Scanner</div>
      <div class="wbtns"><span>—</span><span>▢</span><span class="close">✕</span></div>
    </div>
    <div class="panel" style="margin:0;border:0">
      <div class="panel-h"><span>Sign in</span><span class="tag">local console</span></div>
      <div class="panel-b" style="padding:16px">
        <div class="brandline"><span class="badge">Security Workstation</span>
          <span class="pill">127.0.0.1:8090</span></div>
        <h1>Sign in to the workstation</h1>
        <p>Credentials are verified against the platform RBAC store. Sessions use a signed HttpOnly cookie and every action is audited.</p>
        <form onsubmit="event.preventDefault();location.href='dashboard.html'">
          <label>Username</label><input value="d.okafor" autocomplete="username">
          <label>Password</label><input type="password" value="••••••••••" autocomplete="current-password">
          <label class="check" style="margin-top:10px"><input type="checkbox" checked> Remember this device</label>
          <button class="primary" type="submit">Sign in</button>
        </form>
        <div class="foot"><span>Session: signed cookie</span><span>Audit logging on</span></div>
      </div>
    </div>
    <div class="statusbar">
      <span><i class="dot"></i> ready</span><span>scanner.db</span><span class="grow"></span>
      <span>v0.5.0</span>
    </div>
  </div>
</div>
<div class="mock-chip">DESKTOP MOCKUP · SAMPLE DATA</div>
</body></html>
"""


def setup_page() -> str:
    return """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>First-run setup — Takeover Scanner</title><link rel="stylesheet" href="assets/app.css"></head>
<body data-theme="light">
<div class="loginwrap">
  <div class="frame" style="width:540px;height:auto;min-height:0;margin:0">
    <div class="titlebar">
      <div class="glyph">TS</div>
      <div class="name">Takeover Scanner — first run</div>
      <div class="wbtns"><span>—</span><span>▢</span><span class="close">✕</span></div>
    </div>
    <div class="panel" style="margin:0;border:0">
      <div class="panel-h"><span>Create administrator account</span><span class="tag">step 1 of 1</span></div>
      <div class="panel-b" style="padding:16px">
        <h1 style="font-size:14px;margin:0 0 3px">Local administrator</h1>
        <p style="margin:0 0 12px;color:var(--muted)">First run only. The account is stored in scanner.db and protected by the existing auth layer.</p>
        <form onsubmit="event.preventDefault();location.href='dashboard.html'">
          <div class="form-grid" style="grid-template-columns:1fr 1fr">
            <label class="field"><span>Username</span><input value="d.okafor"></label>
            <label class="field"><span>Database</span><input value="scanner.db"></label>
            <label class="field"><span>Password</span><input type="password" value="••••••••••"></label>
            <label class="field"><span>Config file</span><input value="scanner/config.yaml"></label>
          </div>
          <label class="check"><input type="checkbox" checked> Require authorization before any active scan</label>
          <label class="check"><input type="checkbox" checked> Enable audit logging</label>
          <label class="check"><input type="checkbox" checked> Bind GUI to 127.0.0.1 only</label>
          <button class="primary" type="submit" style="width:100%;margin-top:12px;padding:6px">
            Create account &amp; open workstation</button>
        </form>
      </div>
    </div>
    <div class="statusbar">
      <span><i class="dot"></i> setup</span><span>schema 32</span><span class="grow"></span>
      <span>127.0.0.1:8090</span>
    </div>
  </div>
</div>
<div class="mock-chip">DESKTOP MOCKUP · SAMPLE DATA</div>
</body></html>
"""


def modal_screen(kind: str, all_pages) -> str:
    dashboard = next(p for p in all_pages if p["id"] == "dashboard")
    body = module_body(dashboard, "running", 72)
    if kind == "search":
        title = "Search — api.acme-corp.com"
        inner = """
<div class="panel" style="margin-bottom:8px"><div class="panel-h"><span>Targets</span><span class="tag">2</span></div>
  <div class="panel-b"><div class="table-wrap"><table><thead><tr>
    <th>Asset</th><th>Type</th><th>In scope</th></tr></thead><tbody>
    <tr><td><code>api.acme-corp.com</code></td><td><span class="badge">subdomain</span></td><td><span class="badge yes">yes</span></td></tr>
    <tr><td><code>api.acme-corp.com/v1</code></td><td><span class="badge">api</span></td><td><span class="badge yes">yes</span></td></tr>
  </tbody></table></div></div></div>
<div class="panel" style="margin-bottom:8px"><div class="panel-h"><span>Findings</span><span class="tag">2</span></div>
  <div class="panel-b"><div class="table-wrap"><table><thead><tr>
    <th>Asset</th><th>Severity</th><th>Status</th></tr></thead><tbody>
    <tr><td>api.acme-corp.com</td><td><span class="badge critical">critical</span></td><td><span class="badge">open</span></td></tr>
    <tr><td>api.acme-corp.com</td><td><span class="badge high">high</span></td><td><span class="badge">triaged</span></td></tr>
  </tbody></table></div></div></div>
<div class="panel"><div class="panel-h"><span>Ports</span><span class="tag">2</span></div>
  <div class="panel-b"><div class="table-wrap"><table><thead><tr>
    <th>Port</th><th>Service</th><th>Asset</th></tr></thead><tbody>
    <tr><td>443</td><td>https</td><td>api.acme-corp.com</td></tr>
    <tr><td>8443</td><td>https-alt</td><td>api.acme-corp.com</td></tr>
  </tbody></table></div></div></div>"""
    elif kind == "notifications":
        title = "Notifications"
        inner = """
<div class="table-wrap"><table><thead><tr>
  <th>ID</th><th>Channel</th><th>Event</th><th>Created</th></tr></thead><tbody>
  <tr><td>1042</td><td>slack #sec-alerts</td><td>finding.created</td><td>2026-12-03 19:02</td></tr>
  <tr><td>1041</td><td>email ops@acme-corp.com</td><td>scan.completed</td><td>2026-12-03 18:47</td></tr>
  <tr><td>1040</td><td>webhook /hooks/scan</td><td>takeover.confirmed</td><td>2026-12-03 17:31</td></tr>
</tbody></table></div>"""
    else:
        title = "Recon — history"
        inner = """
<div class="table-wrap"><table><thead><tr>
  <th>Asset</th><th>Event</th><th>Source</th><th>Created</th></tr></thead><tbody>
  <tr><td>api.acme-corp.com</td><td>asset.discovered</td><td>subfinder</td><td>2026-12-03 16:31</td></tr>
  <tr><td>cdn.acme-corp.com</td><td>finding.created</td><td>security</td><td>2026-12-03 15:09</td></tr>
  <tr><td>legacy.acme-corp.com</td><td>scan.completed</td><td>crawler</td><td>2026-12-02 11:55</td></tr>
</tbody></table></div>"""

    page = dict(dashboard)
    page["id"] = f"x-{kind}"
    page["label"] = title
    doc = shell(page, body, all_pages, "running")
    doc = doc.replace(
        '<div class="mock-chip">',
        f'<div class="backdrop"><div class="dialog"><div class="dialog-h">'
        f'<span>{esc(title)}</span>'
        f'<span class="x" onclick="location.href=\'dashboard.html\'">✕</span></div>'
        f'<div class="dialog-b">{inner}</div></div></div>'
        f'<div class="mock-chip">', 1)
    return doc


def index_page(all_pages) -> str:
    by_id = {p["id"]: p for p in all_pages}
    cards = ""
    for _gid, glabel, ids in NAV:
        items = [by_id[i] for i in ids if i in by_id]
        if not items:
            continue
        cards += (f'<div class="gal-group"><span>{esc(glabel)}</span>'
                  f'<span class="n">{len(items)} module{"" if len(items) == 1 else "s"}'
                  f' · one main tab</span></div>'
                  f'<div class="tiles">')
        for p in items:
            subs = ", ".join(t["label"] for t in p.get("subtabs", [])) or "Configuration, Roles, Users"
            cards += f"""<a class="tile" href="{p["id"]}.html">
  <h3>{esc(p["label"])}</h3>
  <div class="d">{esc(p["desc"])}</div>
  <div class="s">{esc(subs)}</div>
</a>"""
        cards += "</div>"
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Security Workstation — UI mockups</title><link rel="stylesheet" href="assets/app.css"></head>
<body data-theme="light">
<div class="frame">
  <div class="titlebar">
    <div class="glyph">TS</div>
    <div class="name">Takeover Scanner — Security Workstation</div>
    <div class="proj">UI mockups</div>
    <div class="meta">{len(all_pages)} module screens · desktop build · sample data</div>
    <div class="wbtns"><span>—</span><span>▢</span><span class="close">✕</span></div>
  </div>
  <div class="menubar">
    <button type="button">Project</button><button type="button">Target</button>
    <button type="button">Recon</button><button type="button">Crawl</button>
    <button type="button">Scan</button><button type="button">Reports</button>
    <button type="button">Help</button>
    <div class="grow"></div><div class="hint">installed application · 127.0.0.1:8090</div>
  </div>
  <div class="workspace">
    <aside class="rail">
      <div class="rail-h"><span>Screens</span><span class="n">{len(all_pages)}</span></div>
      <div class="rail-b">
        <div class="rail-label">Start here</div>
        <a class="q" href="login.html">Login</a>
        <a class="q" href="setup.html">First-run setup</a>
        <a class="q" href="dashboard.html">Dashboard</a>
      </div>
      <div class="rail-b">
        <div class="rail-label">Overlays</div>
        <a class="q" href="x-search.html">Global search</a>
        <a class="q" href="x-notifications.html">Notifications</a>
        <a class="q" href="x-history.html">History</a>
      </div>
      <div class="rail-b" style="border-bottom:0;margin-top:auto">
        <button id="theme-toggle" type="button" style="width:100%">Switch appearance</button>
      </div>
    </aside>
    <section class="content">
      <div class="gal-head">
        <div>
          <h1>Security Workstation — UI mockups</h1>
          <div class="sub">Module screens, sub-tabs, configuration pages and dialogs for the
            installed desktop client. Palette and chrome follow the architecture sheets.</div>
        </div>
        <div class="meta" style="text-align:right;font-size:10px;color:#B9B9B9">
          build <b style="color:#fff">0.5.0</b><br>schema 32 · local only
        </div>
      </div>
      <div class="screens">
        <a href="login.html">Login</a>
        <a href="setup.html">First-run setup</a>
        <a href="x-search.html">Global search</a>
        <a href="x-notifications.html">Notifications</a>
        <a href="x-history.html">History</a>
      </div>
      {cards}
      <div class="panel" style="margin-top:12px"><div class="panel-b" style="color:var(--muted);font-size:11px">
        Every module screen carries the same desktop shell: title bar, menu bar, action toolbar,
        a main tab per functional area, the modules of that area as a second tab row,
        target/scope rail, configuration and live status panes, sub-tabbed results,
        detail inspector, evidence, history, an event log dock and a status bar.
      </div></div>
    </section>
  </div>
  <div class="statusbar">
    <span><i class="dot"></i> ready</span><span>screens <b>{len(all_pages)}</b></span>
    <span>sub-tabs <b>105</b></span><span>rows <b>1,718</b></span>
    <span class="grow"></span><span>mockup build</span>
  </div>
</div>
<div class="mock-chip">DESKTOP MOCKUP · SAMPLE DATA</div>
<script src="assets/mock.js"></script>
</body></html>
"""


# --------------------------------------------------------------------------
# Build
# --------------------------------------------------------------------------

def main() -> None:
    copy_css()
    (ROOT / "assets").mkdir(parents=True, exist_ok=True)
    (ROOT / "assets" / "mock.js").write_text(MOCK_JS, encoding="utf-8")
    all_pages = PAGES + EXTRA_PAGES
    states = ["running", "idle", "running", "paused", "done"]
    for i, page in enumerate(all_pages):
        state = states[i % len(states)]
        if page.get("special") == "settings":
            body = settings_body(state, 12)
        else:
            body = module_body(page, state, 40 + h(page["id"], 55))
        (ROOT / f'{page["id"]}.html').write_text(
            shell(page, body, all_pages, state), encoding="utf-8")
    (ROOT / "index.html").write_text(index_page(all_pages), encoding="utf-8")
    (ROOT / "login.html").write_text(login_page(), encoding="utf-8")
    (ROOT / "setup.html").write_text(setup_page(), encoding="utf-8")
    for kind in ("search", "notifications", "history"):
        (ROOT / f"x-{kind}.html").write_text(modal_screen(kind, all_pages), encoding="utf-8")
    print(f"pages={len(all_pages)} + index + login + setup + 3 overlays")


if __name__ == "__main__":
    main()
