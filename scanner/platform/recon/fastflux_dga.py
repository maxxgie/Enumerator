"""Fast Flux and DGA (Domain Generation Algorithm) detection."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from collections import Counter
import re
import math
import hashlib
from datetime import datetime, UTC


@dataclass
class FastFluxIndicator:
    """Indicator of Fast Flux behavior."""
    domain: str
    ip_count: int
    unique_asns: int
    unique_countries: int
    ttl_min: int
    ttl_max: int
    ttl_avg: float
    flux_score: float
    evidence: list[str]


@dataclass
class DgaIndicator:
    """Indicator of DGA-generated domain."""
    domain: str
    entropy: float
    length: int
    consonant_vowel_ratio: float
    dictionary_match: float
    ngram_score: float
    dga_score: float
    likely_dga: bool
    dga_family: str | None


# Known DGA families and their characteristics
DGA_FAMILIES: dict[str, dict[str, Any]] = {
    "conficker": {
        "pattern": r"^[a-z]{8,12}\.(com|net|org|info|biz)$",
        "tld": ["com", "net", "org", "info", "biz"],
        "length_range": (8, 12),
        "entropy_range": (3.5, 4.5),
    },
    "zeus": {
        "pattern": r"^[a-z]{10,20}\.(ru|com|net|org)$",
        "tld": ["ru", "com", "net", "org"],
        "length_range": (10, 20),
        "entropy_range": (3.0, 4.5),
    },
    "cryptolocker": {
        "pattern": r"^[a-z]{15,25}\.(com|net|biz|co\.uk)$",
        "tld": ["com", "net", "biz", "co.uk"],
        "length_range": (15, 25),
        "entropy_range": (3.5, 4.8),
    },
    "pushdo": {
        "pattern": r"^[a-z]{12,18}\.(com|net|org|info)$",
        "tld": ["com", "net", "org", "info"],
        "length_range": (12, 18),
        "entropy_range": (3.2, 4.2),
    },
    "ramnit": {
        "pattern": r"^[a-z]{8,15}\.(com|net|org)$",
        "tld": ["com", "net", "org"],
        "length_range": (8, 15),
        "entropy_range": (3.0, 4.0),
    },
    "necurs": {
        "pattern": r"^[a-z]{16,24}\.(com|net|biz|info)$",
        "tld": ["com", "net", "biz", "info"],
        "length_range": (16, 24),
        "entropy_range": (3.8, 4.8),
    },
    "matsnu": {
        "pattern": r"^[a-z]{10,20}\.(com|net|org|ru)$",
        "tld": ["com", "net", "org", "ru"],
        "length_range": (10, 20),
        "entropy_range": (3.0, 4.5),
    },
    "banjori": {
        "pattern": r"^[a-z]{12,20}\.(com|net|org)$",
        "tld": ["com", "net", "org"],
        "length_range": (12, 20),
        "entropy_range": (3.2, 4.2),
    },
    "tempedreve": {
        "pattern": r"^[a-z]{8,14}\.(com|net|org|info)$",
        "tld": ["com", "net", "org", "info"],
        "length_range": (8, 14),
        "entropy_range": (3.0, 4.0),
    },
    "suppobox": {
        "pattern": r"^[a-z]{10,18}\.(com|net|org|info)$",
        "tld": ["com", "net", "org", "info"],
        "length_range": (10, 18),
        "entropy_range": (3.2, 4.2),
    },
}


# Common English words for dictionary matching
COMMON_WORDS = {
    "the", "and", "for", "are", "but", "not", "you", "all", "can", "had", "her", "was", "one",
    "our", "out", "day", "get", "has", "him", "his", "how", "its", "may", "new", "now", "old",
    "see", "two", "who", "boy", "did", "man", "put", "say", "she", "too", "use", "cat", "dog",
    "run", "eat", "play", "work", "home", "school", "book", "read", "write", "name", "time",
    "year", "good", "bad", "big", "small", "long", "short", "high", "low", "fast", "slow",
    "com", "net", "org", "info", "biz", "co", "uk", "us", "de", "fr", "jp", "cn", "ru", "br",
}


def calculate_entropy(text: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not text:
        return 0.0

    freq = Counter(text.lower())
    length = len(text)
    entropy = 0.0

    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)

    return entropy


def consonant_vowel_ratio(text: str) -> float:
    """Calculate consonant to vowel ratio."""
    text = text.lower()
    vowels = sum(1 for c in text if c in "aeiou")
    consonants = sum(1 for c in text if c.isalpha() and c not in "aeiou")

    if vowels == 0:
        return float(consonants) if consonants > 0 else 0.0
    return consonants / vowels


def dictionary_match_score(text: str) -> float:
    """Score how much of the domain matches dictionary words."""
    text = text.lower()
    # Remove TLD
    parts = text.split(".")
    if len(parts) > 1:
        text = ".".join(parts[:-1])

    words_found = 0
    total_chars = 0

    # Check for common words as substrings
    for word in COMMON_WORDS:
        if len(word) >= 3 and word in text:
            words_found += 1
            total_chars += len(word)

    if len(text) == 0:
        return 0.0

    return min(total_chars / len(text), 1.0)


def ngram_score(text: str, n: int = 3) -> float:
    """Calculate n-gram anomaly score (higher = more random)."""
    text = text.lower().replace(".", "")
    if len(text) < n:
        return 0.0

    ngrams = [text[i:i+n] for i in range(len(text) - n + 1)]
    freq = Counter(ngrams)

    # High frequency of unique ngrams = more random
    unique_ratio = len(freq) / len(ngrams)
    return unique_ratio


def detect_fast_flux(dns_history: list[dict[str, Any]]) -> list[FastFluxIndicator]:
    """Detect Fast Flux from DNS history."""
    # Group by domain
    by_domain: dict[str, list[dict]] = {}
    for record in dns_history:
        domain = record.get("name", "").rstrip(".")
        by_domain.setdefault(domain, []).append(record)

    indicators = []

    for domain, records in by_domain.items():
        # Only analyze A/AAAA records
        a_records = [r for r in records if r.get("type") in ("A", "AAAA")]
        if len(a_records) < 3:
            continue  # Need multiple IPs

        ips = [r.get("value") for r in a_records if r.get("value")]
        unique_ips = set(ips)

        if len(unique_ips) < 3:
            continue

        # Extract TTLs
        ttls = [r.get("ttl", 0) for r in a_records if r.get("ttl")]
        ttl_min = min(ttls) if ttls else 0
        ttl_max = max(ttls) if ttls else 0
        ttl_avg = sum(ttls) / len(ttls) if ttls else 0

        # In a real implementation, we'd look up ASN/country for each IP
        # For now, simulate based on IP diversity
        unique_asns = min(len(unique_ips), 5)  # Placeholder
        unique_countries = min(len(unique_ips), 3)  # Placeholder

        # Calculate flux score
        flux_score = 0.0
        evidence = []

        # Many IPs
        if len(unique_ips) > 10:
            flux_score += 30
            evidence.append(f"High IP count: {len(unique_ips)} unique IPs")
        elif len(unique_ips) > 5:
            flux_score += 15
            evidence.append(f"Elevated IP count: {len(unique_ips)} unique IPs")

        # Low TTL
        if ttl_avg < 300:  # Less than 5 minutes
            flux_score += 25
            evidence.append(f"Very low average TTL: {ttl_avg:.0f}s")
        elif ttl_avg < 600:  # Less than 10 minutes
            flux_score += 15
            evidence.append(f"Low average TTL: {ttl_avg:.0f}s")

        # TTL variance
        if ttl_max - ttl_min > 300:
            flux_score += 10
            evidence.append(f"High TTL variance: {ttl_min}s - {ttl_max}s")

        # Multiple ASNs
        if unique_asns > 3:
            flux_score += 20
            evidence.append(f"Multiple ASNs: {unique_asns}")

        # Multiple countries
        if unique_countries > 2:
            flux_score += 15
            evidence.append(f"Multiple countries: {unique_countries}")

        indicators.append(FastFluxIndicator(
            domain=domain,
            ip_count=len(unique_ips),
            unique_asns=unique_asns,
            unique_countries=unique_countries,
            ttl_min=ttl_min,
            ttl_max=ttl_max,
            ttl_avg=ttl_avg,
            flux_score=min(flux_score, 100.0),
            evidence=evidence,
        ))

    return indicators


def detect_dga(domains: list[str]) -> list[DgaIndicator]:
    """Detect DGA-generated domains."""
    indicators = []

    for domain in domains:
        # Extract domain without TLD for analysis
        parts = domain.rstrip(".").split(".")
        if len(parts) < 2:
            continue

        # Analyze the full domain and the SLD separately
        sld = parts[-2]  # Second-level domain
        tld = parts[-1]

        entropy = calculate_entropy(sld)
        length = len(sld)
        cv_ratio = consonant_vowel_ratio(sld)
        dict_score = dictionary_match_score(sld)
        ngram_s = ngram_score(sld)

        # Calculate DGA score (0-100)
        dga_score = 0.0

        # High entropy
        if entropy > 4.0:
            dga_score += 30
        elif entropy > 3.5:
            dga_score += 20
        elif entropy > 3.0:
            dga_score += 10

        # Long random-looking domain
        if length > 20:
            dga_score += 20
        elif length > 15:
            dga_score += 15
        elif length > 12:
            dga_score += 10

        # High consonant/vowel ratio
        if cv_ratio > 5:
            dga_score += 15
        elif cv_ratio > 3:
            dga_score += 10

        # Low dictionary match
        if dict_score < 0.1:
            dga_score += 15
        elif dict_score < 0.2:
            dga_score += 10

        # High n-gram uniqueness
        if ngram_s > 0.9:
            dga_score += 10
        elif ngram_s > 0.7:
            dga_score += 5

        # Check against known DGA families
        dga_family = None
        for family_name, family_data in DGA_FAMILIES.items():
            if re.match(family_data["pattern"], domain, re.IGNORECASE):
                if family_data["length_range"][0] <= length <= family_data["length_range"][1]:
                    if family_data["entropy_range"][0] <= entropy <= family_data["entropy_range"][1]:
                        dga_family = family_name
                        dga_score += 20
                        break

        likely_dga = dga_score > 50

        indicators.append(DgaIndicator(
            domain=domain,
            entropy=entropy,
            length=length,
            consonant_vowel_ratio=cv_ratio,
            dictionary_match=dict_score,
            ngram_score=ngram_s,
            dga_score=min(dga_score, 100.0),
            likely_dga=likely_dga,
            dga_family=dga_family,
        ))

    return indicators


def detect_fast_flux_from_dnsdb(domain: str, dns_records: list[dict]) -> FastFluxIndicator | None:
    """Detect fast flux from a single DNS query result set."""
    a_records = [r for r in dns_records if r.get("type") in ("A", "AAAA")]
    if len(a_records) < 3:
        return None

    ips = [r.get("value") for r in a_records if r.get("value")]
    unique_ips = set(ips)

    if len(unique_ips) < 3:
        return None

    ttls = [r.get("ttl", 0) for r in a_records if r.get("ttl")]
    ttl_min = min(ttls) if ttls else 0
    ttl_max = max(ttls) if ttls else 0
    ttl_avg = sum(ttls) / len(ttls) if ttls else 0

    flux_score = 0.0
    evidence = []

    if len(unique_ips) > 10:
        flux_score += 30
        evidence.append(f"High IP count: {len(unique_ips)} unique IPs")
    elif len(unique_ips) > 5:
        flux_score += 15
        evidence.append(f"Elevated IP count: {len(unique_ips)} unique IPs")

    if ttl_avg < 300:
        flux_score += 25
        evidence.append(f"Very low average TTL: {ttl_avg:.0f}s")
    elif ttl_avg < 600:
        flux_score += 15
        evidence.append(f"Low average TTL: {ttl_avg:.0f}s")

    if ttl_max - ttl_min > 300:
        flux_score += 10
        evidence.append(f"High TTL variance: {ttl_min}s - {ttl_max}s")

    return FastFluxIndicator(
        domain=domain,
        ip_count=len(unique_ips),
        unique_asns=min(len(unique_ips), 5),
        unique_countries=min(len(unique_ips), 3),
        ttl_min=ttl_min,
        ttl_max=ttl_max,
        ttl_avg=ttl_avg,
        flux_score=min(flux_score, 100.0),
        evidence=evidence,
    )


def generate_dga_domains(seed: str, count: int = 10, family: str = "generic") -> list[str]:
    """Generate sample DGA domains for testing (defensive use only)."""
    # This is for testing/analysis purposes only
    domains = []
    for i in range(count):
        h = hashlib.md5(f"{seed}{i}".encode()).hexdigest()
        if family == "conficker":
            domains.append(f"{h[:10]}.com")
        elif family == "zeus":
            domains.append(f"{h[:15]}.ru")
        else:
            domains.append(f"{h[:12]}.com")
    return domains


# Known legitimate high-entropy domains (CDNs, etc.) to reduce false positives
LEGITIMATE_HIGH_ENTROPY_PATTERNS = [
    r".*\.cloudfront\.net$",
    r".*\.amazonaws\.com$",
    r".*\.azure\.com$",
    r".*\.googleusercontent\.com$",
    r".*\.akamai\.net$",
    r".*\.cloudflare\.net$",
    r".*\.fastly\.net$",
    r".*\.cdn\.cloud$",
    r"[a-z0-9]{32}\..*",  # SHA256-like
]


def is_legitimate_high_entropy(domain: str) -> bool:
    """Check if domain is a known legitimate high-entropy domain."""
    for pattern in LEGITIMATE_HIGH_ENTROPY_PATTERNS:
        if re.match(pattern, domain, re.IGNORECASE):
            return True
    return False