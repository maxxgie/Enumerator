"""WAF/Evasion Testing Framework."""

from __future__ import annotations

from typing import Any

import json
import random
import re
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from urllib.parse import quote

from ..core.db import Database


def _now() -> str:
    return datetime.now(UTC).isoformat()


class WAFType(Enum):
    """Known WAF types."""
    UNKNOWN = "unknown"
    CLOUDFLARE = "cloudflare"
    AWS_WAF = "aws_waf"
    AKAMAI = "akamai"
    IMPERVA = "imperva"
    F5_BIGIP = "f5_bigip"
    BARRACUDA = "barracuda"
    FORTINET = "fortinet"
    SUCURI = "sucuri"
    MODSECURITY = "modsecurity"
    WORDFENCE = "wordfence"
    SITEGUARD = "siteguard"
    REBLAZE = "rebla"


class MutationType(Enum):
    """Types of payload mutations."""
    ENCODING = "encoding"
    CASE_VARIATION = "case_variation"
    COMMENT_INJECTION = "comment_injection"
    WHITESPACE = "whitespace"
    UNICODE = "unicode"
    DOUBLE_ENCODING = "double_encoding"
    FRAGMENTATION = "fragmentation"
    HTTP_PARAMETER_POLLUTION = "http_parameter_pollution"
    HEADER_MANIPULATION = "header_manipulation"
    CHUNKED_ENCODING = "chunked_encoding"


@dataclass
class EvasionProfile:
    """Configuration for evasion testing."""
    name: str
    description: str
    target_wafs: list[WAFType] = field(default_factory=list)
    mutations: list[MutationType] = field(default_factory=list)
    custom_mutators: list[str] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    max_attempts: int = 50
    delay_ms: int = 100
    success_criteria: dict = field(default_factory=dict)


@dataclass
class MutationResult:
    """Result of a payload mutation."""
    original: str
    mutated: str
    mutation_type: MutationType
    description: str
    metadata: dict = field(default_factory=dict)


@dataclass
class WAFDetectionResult:
    """Result of WAF detection."""
    detected: bool
    waf_type: WAFType = WAFType.UNKNOWN
    confidence: float = 0.0
    evidence: list[str] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    response_codes: list[int] = field(default_factory=list)
    block_page_signatures: list[str] = field(default_factory=list)


class PayloadMutator:
    """Mutate payloads to bypass WAFs."""

    def __init__(self):
        self.mutators = {
            MutationType.ENCODING: self._encoding_mutations,
            MutationType.CASE_VARIATION: self._case_mutations,
            MutationType.COMMENT_INJECTION: self._comment_mutations,
            MutationType.WHITESPACE: self._whitespace_mutations,
            MutationType.UNICODE: self._unicode_mutations,
            MutationType.DOUBLE_ENCODING: self._double_encoding_mutations,
            MutationType.FRAGMENTATION: self._fragmentation_mutations,
            MutationType.HTTP_PARAMETER_POLLUTION: self._hpp_mutations,
            MutationType.HEADER_MANIPULATION: self._header_mutations,
            MutationType.CHUNKED_ENCODING: self._chunked_mutations,
        }

    def mutate(self, payload: str, mutation_types: list[MutationType] | None = None,
               max_per_type: int = 3) -> list[MutationResult]:
        """Apply mutations to a payload."""
        if mutation_types is None:
            mutation_types = list(self.mutators.keys())

        results = []
        for mtype in mutation_types:
            if mtype not in self.mutators:
                continue
            mutations = self.mutators[mtype](payload)
            results.extend(mutations[:max_per_type])
        return results

    def mutate_iterative(self, payload: str, mutation_types: list[MutationType] | None = None,
                         depth: int = 2) -> list[MutationResult]:
        """Apply mutations iteratively (mutations of mutations)."""
        if mutation_types is None:
            mutation_types = list(self.mutators.keys())

        current = [MutationResult(payload, payload, MutationType.ENCODING, "original")]
        all_results = []

        for _ in range(depth):
            next_generation = []
            for mr in current:
                mutations = self.mutate(mr.mutated, mutation_types, max_per_type=2)
                next_generation.extend(mutations)
                all_results.extend(mutations)
            current = next_generation
            if not current:
                break

        return all_results

    def _encoding_mutations(self, payload: str) -> list[MutationResult]:
        """URL encoding mutations."""
        results = []
        # Full URL encode
        results.append(MutationResult(
            payload, quote(payload, safe=""), MutationType.ENCODING, "full_url_encode"))
        # Partial encode (special chars only)
        special = "<>'\"()[]{};:|&$"
        partial = "".join(quote(c, safe="") if c in special else c for c in payload)
        if partial != payload:
            results.append(MutationResult(
                payload, partial, MutationType.ENCODING, "partial_url_encode"))
        # Double encode
        double = quote(quote(payload, safe=""), safe="")
        results.append(MutationResult(
            payload, double, MutationType.DOUBLE_ENCODING, "double_url_encode"))
        # Unicode encode
        unicode_encoded = "".join(f"\\u{ord(c):04x}" if ord(c) > 127 else c for c in payload)
        if unicode_encoded != payload:
            results.append(MutationResult(
                payload, unicode_encoded, MutationType.UNICODE, "unicode_escape"))
        return results

    def _case_mutations(self, payload: str) -> list[MutationResult]:
        """Case variation mutations."""
        results = []
        # Random case
        random_case = "".join(c.upper() if random.random() > 0.5 else c.lower() for c in payload)
        if random_case != payload:
            results.append(MutationResult(
                payload, random_case, MutationType.CASE_VARIATION, "random_case"))
        # Uppercase
        if payload.lower() != payload:
            results.append(MutationResult(
                payload, payload.upper(), MutationType.CASE_VARIATION, "uppercase"))
        # Lowercase
        if payload.upper() != payload:
            results.append(MutationResult(
                payload, payload.lower(), MutationType.CASE_VARIATION, "lowercase"))
        # Alternating case
        alt_case = "".join(c.upper() if i % 2 == 0 else c.lower() for i, c in enumerate(payload))
        if alt_case != payload:
            results.append(MutationResult(
                payload, alt_case, MutationType.CASE_VARIATION, "alternating_case"))
        return results

    def _comment_mutations(self, payload: str) -> list[MutationResult]:
        """Comment injection mutations (SQL, JS, etc.)."""
        results = []
        sql_comments = ["--", "#", "/*", "*/", ";--", ";#"]
        js_comments = ["//", "/*", "*/"]

        for comment in sql_comments:
            # Inject in middle
            mid = len(payload) // 2
            mutated = payload[:mid] + comment + payload[mid:]
            results.append(MutationResult(
                payload, mutated, MutationType.COMMENT_INJECTION, f"sql_comment_{comment}"))

        for comment in js_comments:
            mid = len(payload) // 2
            mutated = payload[:mid] + comment + payload[mid:]
            results.append(MutationResult(
                payload, mutated, MutationType.COMMENT_INJECTION, f"js_comment_{comment}"))

        return results

    def _whitespace_mutations(self, payload: str) -> list[MutationResult]:
        """Whitespace manipulation."""
        results = []
        # Replace spaces with tabs
        results.append(MutationResult(
            payload, payload.replace(" ", "\t"), MutationType.WHITESPACE, "space_to_tab"))
        # Replace spaces with newlines
        results.append(MutationResult(
            payload, payload.replace(" ", "\n"), MutationType.WHITESPACE, "space_to_newline"))
        # Multiple spaces
        results.append(MutationResult(
            payload, re.sub(r"\s+", "    ", payload), MutationType.WHITESPACE, "multiple_spaces"))
        # No whitespace
        results.append(MutationResult(
            payload, re.sub(r"\s+", "", payload), MutationType.WHITESPACE, "no_whitespace"))
        # Unicode whitespace
        results.append(MutationResult(
            payload, payload.replace(" ", "\u00A0"), MutationType.WHITESPACE, "unicode_space"))
        return results

    def _unicode_mutations(self, payload: str) -> list[MutationResult]:
        """Unicode normalization bypasses."""
        results = []
        # Fullwidth characters
        fullwidth = "".join(
            chr(ord(c) + 0xFEE0) if 0x21 <= ord(c) <= 0x7E else c for c in payload)
        if fullwidth != payload:
            results.append(MutationResult(
                payload, fullwidth, MutationType.UNICODE, "fullwidth_chars"))

        # Homoglyphs
        homoglyphs = {"a": "а", "e": "е", "o": "о", "p": "р", "c": "с", "x": "х"}  # noqa: RUF001 — intentional Cyrillic homoglyphs
        homo = "".join(homoglyphs.get(c.lower(), c) for c in payload)
        if homo != payload:
            results.append(MutationResult(
                payload, homo, MutationType.UNICODE, "cyrillic_homoglyphs"))

        # Overlong UTF-8 (simulated)
        overlong = "".join(f"%c0%80{c}" if c.isascii() and c.isprintable() else c for c in payload)
        results.append(MutationResult(
            payload, overlong, MutationType.UNICODE, "overlong_utf8"))

        return results

    def _double_encoding_mutations(self, payload: str) -> list[MutationResult]:
        """Double encoding mutations."""
        results = []
        # Double URL encode
        double = quote(quote(payload, safe=""), safe="")
        results.append(MutationResult(
            payload, double, MutationType.DOUBLE_ENCODING, "double_url_encode"))

        # Mixed encoding
        mixed = quote(payload, safe="")
        mixed = quote(mixed, safe="%")
        results.append(MutationResult(
            payload, mixed, MutationType.DOUBLE_ENCODING, "mixed_double_encode"))

        return results

    def _fragmentation_mutations(self, payload: str) -> list[MutationResult]:
        """Payload fragmentation."""
        results = []
        # Split into chunks
        chunk_size = max(1, len(payload) // 3)
        chunks = [payload[i:i+chunk_size] for i in range(0, len(payload), chunk_size)]
        if len(chunks) > 1:
            results.append(MutationResult(
                payload, "".join(chunks), MutationType.FRAGMENTATION, "chunked"))

        # Interleave with harmless content
        harmless = "abc"
        interleaved = harmless.join(chunks)
        results.append(MutationResult(
            payload, interleaved, MutationType.FRAGMENTATION, "interleaved"))

        return results

    def _hpp_mutations(self, payload: str) -> list[MutationResult]:
        """HTTP Parameter Pollution."""
        results = []
        # Duplicate parameter
        results.append(MutationResult(
            payload, f"{payload}&{payload}", MutationType.HTTP_PARAMETER_POLLUTION, "duplicate_param"))
        # Array notation
        results.append(MutationResult(
            payload, f"{payload}[]={payload}", MutationType.HTTP_PARAMETER_POLLUTION, "array_notation"))
        # JSON pollution
        results.append(MutationResult(
            payload, json.dumps({payload: payload}), MutationType.HTTP_PARAMETER_POLLUTION, "json_pollution"))
        return results

    def _header_mutations(self, payload: str) -> list[MutationResult]:
        """Header-based mutations (for header injection)."""
        results = []
        # X-Forwarded-For injection
        results.append(MutationResult(
            payload, f"X-Forwarded-For: {payload}", MutationType.HEADER_MANIPULATION, "x_forwarded_for"))
        # X-Original-URL
        results.append(MutationResult(
            payload, f"X-Original-URL: /?{payload}", MutationType.HEADER_MANIPULATION, "x_original_url"))
        # X-Rewrite-URL
        results.append(MutationResult(
            payload, f"X-Rewrite-URL: /?{payload}", MutationType.HEADER_MANIPULATION, "x_rewrite_url"))
        return results

    def _chunked_mutations(self, payload: str) -> list[MutationResult]:
        """Chunked transfer encoding."""
        results = []
        # Simple chunked
        chunked = f"{len(payload):x}\r\n{payload}\r\n0\r\n\r\n"
        results.append(MutationResult(
            payload, chunked, MutationType.CHUNKED_ENCODING, "chunked_encoding"))
        return results


class WAFDetector:
    """Detect WAF presence and type."""

    WAF_SIGNATURES: dict[WAFType, dict[str, Any]] = {
        WAFType.CLOUDFLARE: {
            "headers": ["cf-ray", "cf-cache-status", "__cfduid", "cf-request-id"],
            "cookies": ["__cfduid", "__cf_bm", "cf_clearance"],
            "block_pages": ["cloudflare", "ray id", "attention required"],
            "server": "cloudflare",
        },
        WAFType.AWS_WAF: {
            "headers": ["x-amzn-waf", "x-amz-cf-id"],
            "block_pages": ["aws waf", "request blocked", "generated by cloudfront"],
            "server": "awselb",
        },
        WAFType.AKAMAI: {
            "headers": ["akamai-origin-hop", "x-akamai-transformed"],
            "cookies": ["akamai"],
            "block_pages": ["akamai", "reference #", "access denied"],
            "server": "akamai",
        },
        WAFType.IMPERVA: {
            "headers": ["x-iinfo", "x-cdn"],
            "cookies": ["incap_ses", "visid_incap", "nlbi_"],
            "block_pages": ["incapsula", "imperva", "request blocked"],
            "server": "imperva",
        },
        WAFType.F5_BIGIP: {
            "headers": ["x-f5", "x-f5-", "bigip"],
            "cookies": ["bigipserver", "ts", "f5_"],
            "block_pages": ["f5 networks", "big-ip", "the requested url was rejected"],
            "server": "bigip",
        },
        WAFType.BARRACUDA: {
            "headers": ["barracuda", "x-barracuda"],
            "cookies": ["barracuda"],
            "block_pages": ["barracuda", "web application firewall", "access denied"],
            "server": "barracuda",
        },
        WAFType.FORTINET: {
            "headers": ["fortiwaf", "x-fortiwaf"],
            "cookies": ["fwt_", "fortiwafsid"],
            "block_pages": ["fortinet", "fortiwaf", "web application firewall"],
            "server": "fortiwaf",
        },
        WAFType.SUCURI: {
            "headers": ["x-sucuri", "x-sucuri-id"],
            "cookies": ["sucuri_cloudproxy"],
            "block_pages": ["sucuri", "access denied", "firewall"],
            "server": "sucuri",
        },
        WAFType.MODSECURITY: {
            "headers": ["mod_security", "modsecurity"],
            "block_pages": ["mod_security", "modsecurity", "403 forbidden", "not acceptable"],
            "server": "mod_security",
        },
        WAFType.WORDFENCE: {
            "headers": ["x-wordfence"],
            "cookies": ["wordfence"],
            "block_pages": ["wordfence", "generated by wordfence"],
        },
        WAFType.SITEGUARD: {
            "headers": ["x-siteguard"],
            "cookies": ["siteguard"],
            "block_pages": ["siteguard", "jp-secure"],
        },
        WAFType.REBLAZE: {
            "headers": ["x-reblaze"],
            "cookies": ["reblaze"],
            "block_pages": ["reblaze", "access denied by reblaze"],
        },
    }

    def __init__(self):
        self.detection_history: list[WAFDetectionResult] = []

    def detect(self, response_headers: dict[str, str],
               response_body: str = "",
               status_code: int = 200,
               response_cookies: dict[str, str] | None = None) -> WAFDetectionResult:
        """Detect WAF from response."""
        headers_lower = {k.lower(): v.lower() for k, v in response_headers.items()}
        cookies_lower = {k.lower(): v.lower() for k, v in (response_cookies or {}).items()}
        body_lower = response_body.lower()

        scores: dict[WAFType, float] = {waf: 0.0 for waf in WAFType}
        evidence: dict[WAFType, list[str]] = {waf: [] for waf in WAFType}

        for waf_type, sigs in self.WAF_SIGNATURES.items():
            # Check headers
            for h in sigs.get("headers", []):
                if h.lower() in headers_lower:
                    scores[waf_type] += 2.0
                    evidence[waf_type].append(f"header: {h}={headers_lower[h.lower()]}")

            # Check cookies
            for c in sigs.get("cookies", []):
                for cookie_name in cookies_lower:
                    if c.lower() in cookie_name:
                        scores[waf_type] += 2.0
                        evidence[waf_type].append(f"cookie: {cookie_name}")

            # Check server header
            server = headers_lower.get("server", "")
            if sigs.get("server", "").lower() in server:
                scores[waf_type] += 3.0
                evidence[waf_type].append(f"server: {server}")

            # Check block page signatures
            for bsig in sigs.get("block_pages", []):
                if bsig.lower() in body_lower:
                    scores[waf_type] += 5.0
                    evidence[waf_type].append(f"block_page: {bsig}")

        # Find best match
        best_waf = max(scores, key=lambda w: scores[w])
        best_score = scores[best_waf]

        result = WAFDetectionResult(
            detected=best_score > 0,
            waf_type=best_waf if best_score > 0 else WAFType.UNKNOWN,
            confidence=min(best_score / 10.0, 1.0),
            evidence=evidence[best_waf],
            headers=response_headers,
            response_codes=[status_code],
            block_page_signatures=[e for e in evidence[best_waf] if e.startswith("block_page")],
        )

        self.detection_history.append(result)
        return result

    def active_probe(self, target_url: str, test_payloads: list[str] | None = None) -> WAFDetectionResult:
        """Actively probe for WAF by sending test payloads."""
        if test_payloads is None:
            test_payloads = [
                "<script>alert(1)</script>",
                "' OR 1=1--",
                "../../etc/passwd",
                "${7*7}",
                "|id",
                "`id`",
            ]

        import httpx

        # Baseline request
        try:
            with httpx.Client(timeout=10.0) as client:
                baseline = client.get(target_url)
                baseline_headers = dict(baseline.headers)
                baseline_status = baseline.status_code
        except Exception:
            baseline_headers = {}
            baseline_status = 0

        # Test with payloads
        blocked_count = 0
        waf_evidence = []

        for payload in test_payloads:
            try:
                with httpx.Client(timeout=10.0) as client:
                    test_resp = client.get(target_url, params={"test": payload})
                    if test_resp.status_code in (403, 406, 429, 500, 501, 502, 503):
                        blocked_count += 1
                        waf_evidence.append(f"blocked: {payload[:30]} -> {test_resp.status_code}")
                    elif test_resp.status_code != baseline_status:
                        waf_evidence.append(f"status_change: {payload[:30]} -> {test_resp.status_code}")
            except Exception:
                pass

        # Combine with passive detection
        passive = self.detect(baseline_headers, "", baseline_status)

        if blocked_count > len(test_payloads) * 0.3:
            passive.detected = True
            passive.confidence = max(passive.confidence, 0.7)
            passive.evidence.extend(waf_evidence)

        return passive


# Built-in evasion profiles
BUILTIN_EVASION_PROFILES = {
    "generic": EvasionProfile(
        name="generic",
        description="Generic evasion techniques for unknown WAFs",
        target_wafs=[WAFType.UNKNOWN],
        mutations=list(MutationType),
        max_attempts=100,
        delay_ms=200,
    ),
    "cloudflare": EvasionProfile(
        name="cloudflare",
        description="Evasion techniques for Cloudflare WAF",
        target_wafs=[WAFType.CLOUDFLARE],
        mutations=[
            MutationType.ENCODING,
            MutationType.CASE_VARIATION,
            MutationType.WHITESPACE,
            MutationType.UNICODE,
            MutationType.FRAGMENTATION,
            MutationType.HTTP_PARAMETER_POLLUTION,
        ],
        headers={"User-Agent": "Mozilla/5.0 (compatible; Cloudflare)"},
        max_attempts=50,
        delay_ms=500,
    ),
    "modsecurity": EvasionProfile(
        name="modsecurity",
        description="Evasion techniques for ModSecurity",
        target_wafs=[WAFType.MODSECURITY],
        mutations=[
            MutationType.ENCODING,
            MutationType.COMMENT_INJECTION,
            MutationType.WHITESPACE,
            MutationType.DOUBLE_ENCODING,
            MutationType.UNICODE,
            MutationType.CHUNKED_ENCODING,
        ],
        max_attempts=80,
        delay_ms=100,
    ),
    "aws_waf": EvasionProfile(
        name="aws_waf",
        description="Evasion techniques for AWS WAF",
        target_wafs=[WAFType.AWS_WAF],
        mutations=[
            MutationType.ENCODING,
            MutationType.CASE_VARIATION,
            MutationType.WHITESPACE,
            MutationType.FRAGMENTATION,
            MutationType.HTTP_PARAMETER_POLLUTION,
            MutationType.HEADER_MANIPULATION,
        ],
        headers={"User-Agent": "aws-cli/2.0"},
        max_attempts=60,
        delay_ms=300,
    ),
    "akamai": EvasionProfile(
        name="akamai",
        description="Evasion techniques for Akamai WAF",
        target_wafs=[WAFType.AKAMAI],
        mutations=[
            MutationType.ENCODING,
            MutationType.CASE_VARIATION,
            MutationType.UNICODE,
            MutationType.FRAGMENTATION,
            MutationType.HEADER_MANIPULATION,
        ],
        max_attempts=40,
        delay_ms=500,
    ),
    "imperva": EvasionProfile(
        name="imperva",
        description="Evasion techniques for Imperva/Incapsula",
        target_wafs=[WAFType.IMPERVA],
        mutations=[
            MutationType.ENCODING,
            MutationType.CASE_VARIATION,
            MutationType.WHITESPACE,
            MutationType.DOUBLE_ENCODING,
            MutationType.UNICODE,
            MutationType.FRAGMENTATION,
        ],
        max_attempts=50,
        delay_ms=400,
    ),
}


class EvasionEngine:
    """Main engine for WAF evasion testing."""

    def __init__(self, db: Database | None = None):
        self.db = db
        self.mutator = PayloadMutator()
        self.detector = WAFDetector()
        self.profiles = BUILTIN_EVASION_PROFILES.copy()

    def register_profile(self, profile: EvasionProfile):
        """Register a custom evasion profile."""
        self.profiles[profile.name] = profile

    def get_profile(self, name: str) -> EvasionProfile | None:
        """Get an evasion profile by name."""
        return self.profiles.get(name)

    def list_profiles(self) -> list[str]:
        """List available profile names."""
        return list(self.profiles.keys())

    def detect_waf(self, target_url: str, active: bool = True) -> WAFDetectionResult:
        """Detect WAF on target."""
        import httpx

        with httpx.Client(timeout=15.0, follow_redirects=True) as client:
            resp = client.get(target_url)

        result = self.detector.detect(
            dict(resp.headers),
            resp.text,
            resp.status_code,
            dict(resp.cookies),
        )

        if active and not result.detected:
            result = self.detector.active_probe(target_url)

        return result

    def test_payload(self, target_url: str, parameter: str, payload: str,
                     method: str = "GET", profile: EvasionProfile | None = None,
                     headers: dict | None = None, cookies: dict | None = None) -> dict:
        """Test a single payload against target."""
        import httpx

        test_headers = headers or {}
        if profile and profile.headers:
            test_headers.update(profile.headers)

        test_cookies = cookies or {}
        if profile and profile.cookies:
            test_cookies.update(profile.cookies)

        with httpx.Client(timeout=15.0, follow_redirects=True) as client:
            if method == "GET":
                resp = client.get(target_url, params={parameter: payload},
                                  headers=test_headers, cookies=test_cookies)
            elif method == "POST":
                resp = client.post(target_url, data={parameter: payload},
                                   headers=test_headers, cookies=test_cookies)
            else:
                raise ValueError(f"Unsupported method: {method}")

        return {
            "payload": payload,
            "status_code": resp.status_code,
            "response_length": len(resp.content),
            "blocked": resp.status_code in (403, 406, 429, 500, 501, 502, 503),
            "waf_detected": self.detector.detect(dict(resp.headers), resp.text, resp.status_code).detected,
            "headers": dict(resp.headers),
        }

    def run_evasion(self, target_url: str, parameter: str, base_payload: str,
                    profile_name: str = "generic",
                    method: str = "GET",
                    headers: dict | None = None,
                    cookies: dict | None = None) -> dict:
        """Run evasion testing with a profile."""
        profile = self.get_profile(profile_name)
        if not profile:
            raise ValueError(f"Unknown profile: {profile_name}")

        # Detect WAF first
        waf_result = self.detect_waf(target_url)

        # Generate mutations
        mutations = self.mutator.mutate(base_payload, profile.mutations)
        mutations = mutations[:profile.max_attempts]

        results = []
        for mr in mutations:
            if profile.delay_ms > 0:
                time.sleep(profile.delay_ms / 1000.0)

            result = self.test_payload(
                target_url, parameter, mr.mutated, method, profile, headers, cookies
            )
            result["mutation"] = mr
            results.append(result)

            # Check success criteria
            if self._check_success(result, profile.success_criteria):
                result["success"] = True
                break
        else:
            results[-1]["success"] = False if results else False

        return {
            "waf_detection": waf_result,
            "profile": profile.name,
            "base_payload": base_payload,
            "total_mutations": len(mutations),
            "tested": len(results),
            "results": results,
            "bypassed": any(r.get("success") for r in results),
        }

    def _check_success(self, result: dict, criteria: dict) -> bool:
        """Check if a result meets success criteria."""
        if not criteria:
            # Default: not blocked and not WAF detected
            return not result["blocked"] and not result["waf_detected"]

        # Custom criteria
        if "status_codes" in criteria:
            if result["status_code"] not in criteria["status_codes"]:
                return False
        if "min_response_length" in criteria:
            if result["response_length"] < criteria["min_response_length"]:
                return False
        if "max_response_length" in criteria:
            if result["response_length"] > criteria["max_response_length"]:
                return False
        if "contains" in criteria:
            if criteria["contains"] not in str(result.get("response_body", "")):
                return False

        return True