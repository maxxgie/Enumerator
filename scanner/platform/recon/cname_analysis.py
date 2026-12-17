"""CNAME chain analysis and loop detection."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Any


@dataclass
class CnameChainResult:
    """Result of CNAME chain analysis."""
    domain: str
    chain: list[str]
    final_target: str | None
    has_loop: bool
    loop_details: str | None
    chain_length: int
    max_depth_exceeded: bool
    dangling: bool
    cname_count: int
    a_records: list[str]
    aaaa_records: list[str]
    ttl_min: int
    ttl_max: int


@dataclass
class CnameLoop:
    """A detected CNAME loop."""
    loop_domains: list[str]
    entry_point: str
    loop_length: int
    severity: str  # critical, high, medium


MAX_CNAME_DEPTH = 16  # RFC 1034 suggests limit, practical limit


def extract_cname_chains(dns_records: list[dict[str, Any]]) -> dict[str, CnameChainResult]:
    """Extract CNAME chains from DNS records."""
    # Build CNAME map
    cname_map: dict[str, str] = {}
    a_records: dict[str, list[str]] = defaultdict(list)
    aaaa_records: dict[str, list[str]] = defaultdict(list)
    ttls: dict[str, list[int]] = defaultdict(list)

    for record in dns_records:
        rtype = str(record.get("record_type") or record.get("type") or "").upper()
        name = str(record.get("name") or record.get("asset_value") or "").rstrip(".")
        value = str(record.get("value") or "").rstrip(".")
        ttl = record.get("ttl")

        if rtype == "CNAME":
            cname_map[name] = value
        elif rtype == "A":
            a_records[name].append(value)
        elif rtype == "AAAA":
            aaaa_records[name].append(value)

        if ttl is not None:
            try:
                ttls[name].append(int(ttl))
            except (ValueError, TypeError):
                pass

    # Analyze each domain
    results = {}
    for domain in set(list(cname_map.keys()) + list(a_records.keys()) + list(aaaa_records.keys())):
        results[domain] = analyze_cname_chain(domain, cname_map, a_records, aaaa_records, ttls)

    return results


def analyze_cname_chain(
    domain: str,
    cname_map: dict[str, str],
    a_records: dict[str, list[str]],
    aaaa_records: dict[str, list[str]],
    ttls: dict[str, list[int]],
) -> CnameChainResult:
    """Analyze a single CNAME chain for loops and issues."""
    chain = [domain]
    visited = {domain}
    current = domain
    has_loop = False
    loop_details = None
    max_depth_exceeded = False
    dangling = False

    # Follow CNAME chain
    for _depth in range(MAX_CNAME_DEPTH + 1):
        if current not in cname_map:
            # No more CNAME - check for A/AAAA
            break

        next_target = cname_map[current]
        chain.append(next_target)

        if next_target in visited:
            # Loop detected!
            has_loop = True
            loop_start = chain.index(next_target)
            loop_domains = chain[loop_start:]
            loop_details = f"CNAME loop: {' -> '.join(loop_domains)} -> {next_target}"
            break

        visited.add(next_target)
        current = next_target

    else:
        # Exceeded max depth
        max_depth_exceeded = True
        loop_details = f"CNAME chain exceeds maximum depth ({MAX_CNAME_DEPTH})"

    # Check final target for A/AAAA records
    final_target = chain[-1]
    final_a = a_records.get(final_target, [])
    final_aaaa = aaaa_records.get(final_target, [])

    if not final_a and not final_aaaa:
        dangling = True
        if not loop_details:
            loop_details = f"Dangling CNAME chain: final target {final_target} has no A/AAAA records"

    # Calculate TTL stats
    all_ttls = []
    for d in chain:
        all_ttls.extend(ttls.get(d, []))

    ttl_min = min(all_ttls) if all_ttls else 0
    ttl_max = max(all_ttls) if all_ttls else 0

    return CnameChainResult(
        domain=domain,
        chain=chain,
        final_target=final_target if (final_a or final_aaaa) else None,
        has_loop=has_loop,
        loop_details=loop_details,
        chain_length=len(chain),
        max_depth_exceeded=max_depth_exceeded,
        dangling=dangling,
        cname_count=len(chain) - 1,
        a_records=final_a,
        aaaa_records=final_aaaa,
        ttl_min=ttl_min,
        ttl_max=ttl_max,
    )


def find_all_loops(cname_map: dict[str, str]) -> list[CnameLoop]:
    """Find all CNAME loops in the map."""
    loops = []
    visited = set()
    processed = set()

    for domain in cname_map:
        if domain in processed:
            continue

        path: list[str] = []
        current = domain
        path_set = set()

        while current in cname_map:
            if current in path_set:
                # Found a loop
                loop_start = path.index(current)
                loop_domains = [*path[loop_start:], current]

                # Check if this loop was already found
                loop_key = tuple(sorted(loop_domains[:-1]))
                if loop_key not in visited:
                    visited.add(loop_key)
                    loops.append(CnameLoop(
                        loop_domains=loop_domains,
                        entry_point=domain,
                        loop_length=len(loop_domains) - 1,
                        severity="critical" if len(loop_domains) > 2 else "high",
                    ))
                break

            if current in processed:
                # Already analyzed this path
                break

            path.append(current)
            path_set.add(current)
            current = cname_map[current]

        # Mark all in path as processed
        for d in path:
            processed.add(d)

    return loops


def detect_cname_hijacking_risks(
    cname_map: dict[str, str],
    external_domains: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Detect CNAMEs pointing to external/uncontrolled domains (takeover risk)."""
    if external_domains is None:
        external_domains = []

    risks = []

    for source, target in cname_map.items():
        target_root = get_root_domain(target)

        # Check if target is external
        is_external = True
        for ext in external_domains:
            if target.endswith(ext) or target == ext:
                is_external = True
                break
        else:
            # Not explicitly listed as external, check if it's a known service
            is_external = is_known_external_service(target)

        if is_external:
            risks.append({
                "source": source,
                "target": target,
                "target_root": target_root,
                "risk": "external_cname",
                "description": f"CNAME points to external domain {target} - potential takeover risk if unclaimed",
            })

    return risks


def get_root_domain(domain: str) -> str:
    """Extract root domain (e.g., example.com from sub.example.com)."""
    parts = domain.rstrip(".").split(".")
    if len(parts) >= 2:
        # Handle common TLDs
        tld = parts[-1]
        if tld in ("com", "net", "org", "io", "co", "uk", "de", "fr", "jp", "cn", "ru", "br", "au", "ca"):
            if len(parts) >= 3 and parts[-2] in ("co", "com", "net", "org", "gov", "edu", "ac"):
                return ".".join(parts[-3:])
            return ".".join(parts[-2:])
        return ".".join(parts[-2:])
    return domain


KNOWN_EXTERNAL_SERVICES = [
    # Cloud platforms
    "amazonaws.com", "cloudfront.net", "azure.com", "azurewebsites.net",
    "googleusercontent.com", "googleapis.com", "appspot.com", "firebaseapp.com",
    "herokuapp.com", "heroku.com", "cloudflare.net", "fastly.net", "akamai.net",
    "akamaiedge.net", "edgecastcdn.net", "cloudflare.net",

    # CDN/Hosting
    "netlify.app", "vercel.app", "now.sh", "surge.sh", "github.io", "gitlab.io",
    "bitbucket.io", "pages.dev", "web.app",

    # Email
    "google.com", "googlemail.com", "outlook.com", "protection.outlook.com",
    "mailgun.org", "sendgrid.net", "mandrillapp.com", "postmarkapp.com",
    "amazonses.com", "mailchimp.com", "zoho.com", "protonmail.ch",

    # SaaS
    "shopify.com", "bigcommerce.com", "squarespace.com", "wix.com", "weebly.com",
    "wordpress.com", "wpengine.com", "pantheon.io", "acquia.com",

    # Analytics/Tracking
    "google-analytics.com", "googletagmanager.com", "facebook.net", "doubleclick.net",

    # Security
    "cloudflare.com", "incapsula.com", "sucuri.net", "akamai.com",
]


def is_known_external_service(domain: str) -> bool:
    """Check if domain is a known external service."""
    domain_lower = domain.lower().rstrip(".")
    for service in KNOWN_EXTERNAL_SERVICES:
        if domain_lower == service or domain_lower.endswith("." + service):
            return True
    return False


def analyze_cname_security(dns_records: list[dict[str, Any]]) -> dict[str, Any]:
    """Comprehensive CNAME security analysis."""
    cname_map = {}
    for record in dns_records:
        rtype = str(record.get("record_type") or record.get("type") or "").upper()
        name = str(record.get("name") or record.get("asset_value") or "").rstrip(".")
        value = str(record.get("value") or "").rstrip(".")

        if rtype == "CNAME":
            cname_map[name] = value

    # Find loops
    loops = find_all_loops(cname_map)

    # Analyze chains
    chains = extract_cname_chains(dns_records)

    # Detect hijacking risks
    external_risks = detect_cname_hijacking_risks(cname_map)

    # Statistics
    total_chains = len(chains)
    chains_with_loops = sum(1 for c in chains.values() if c.has_loop)
    chains_dangling = sum(1 for c in chains.values() if c.dangling)
    chains_deep = sum(1 for c in chains.values() if c.max_depth_exceeded or c.chain_length > 8)
    max_chain_length = max((c.chain_length for c in chains.values()), default=0)

    return {
        "loops": [
            {
                "loop": loop.loop_domains,
                "entry_point": loop.entry_point,
                "length": loop.loop_length,
                "severity": loop.severity,
            }
            for loop in loops
        ],
        "chains": {
            domain: {
                "chain": result.chain,
                "final_target": result.final_target,
                "has_loop": result.has_loop,
                "dangling": result.dangling,
                "length": result.chain_length,
                "cname_count": result.cname_count,
                "a_records": result.a_records,
                "aaaa_records": result.aaaa_records,
            }
            for domain, result in chains.items()
        },
        "external_risks": external_risks,
        "statistics": {
            "total_chains": total_chains,
            "loops_detected": chains_with_loops,
            "dangling_chains": chains_dangling,
            "deep_chains": chains_deep,
            "max_chain_length": max_chain_length,
            "external_cname_risks": len(external_risks),
        },
    }


def validate_cname_target_exists(target: str, resolver_results: dict[str, list[str]]) -> bool:
    """Validate that a CNAME target actually resolves (has A/AAAA)."""
    return bool(target in resolver_results and (resolver_results[target] or resolver_results.get(target + "_aaaa", [])))