"""Mass Assignment and Rate Limit Bypass detection."""

from __future__ import annotations

import random
import string
from dataclasses import dataclass
from enum import StrEnum
from typing import Any


class MassAssignmentVector(StrEnum):
    """Types of mass assignment vectors."""
    ADDITIONAL_FIELDS = "additional_fields"
    NESTED_OBJECTS = "nested_objects"
    ARRAY_INJECTION = "array_injection"
    TYPE_CONFUSION = "type_confusion"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    HIDDEN_FIELDS = "hidden_fields"


class RateLimitBypassVector(StrEnum):
    """Types of rate limit bypass vectors."""
    HEADER_MANIPULATION = "header_manipulation"
    IP_ROTATION = "ip_rotation"
    PARAMETER_POLLUTION = "parameter_pollution"
    HTTP_METHOD_OVERRIDE = "http_method_override"
    ENDPOINT_VARIATION = "endpoint_variation"
    AUTH_BYPASS = "auth_bypass"
    CAPTCHA_BYPASS = "captcha_bypass"
    DISTRIBUTED = "distributed"


@dataclass
class MassAssignmentPayload:
    """A mass assignment test payload."""
    name: str
    vector: MassAssignmentVector
    payload: dict[str, Any]
    description: str
    target_fields: list[str]
    severity: str = "high"


@dataclass
class RateLimitBypassPayload:
    """A rate limit bypass test payload."""
    name: str
    vector: RateLimitBypassVector
    headers: dict[str, str]
    params: dict[str, Any]
    description: str


@dataclass
class MassAssignmentResult:
    """Result of mass assignment test."""
    vulnerable: bool
    vector: MassAssignmentVector | None
    field: str | None
    payload_used: dict | None
    evidence: str | None
    confidence: int
    privilege_escalation: bool = False


@dataclass
class RateLimitBypassResult:
    """Result of rate limit bypass test."""
    bypassed: bool
    vector: RateLimitBypassVector | None
    technique: str | None
    requests_made: int
    requests_allowed: int
    evidence: str | None
    confidence: int


# Common sensitive fields that shouldn't be mass assignable
SENSITIVE_FIELDS = [
    "isAdmin", "is_admin", "admin", "role", "roles", "permissions",
    "userType", "user_type", "accountType", "account_type",
    "plan", "subscription", "tier", "level",
    "balance", "credit", "credits", "wallet", "points",
    "email", "username", "password", "passwd", "pass",
    "apiKey", "api_key", "secret", "token", "accessToken", "access_token",
    "createdAt", "created_at", "updatedAt", "updated_at",
    "deletedAt", "deleted_at", "isDeleted", "is_deleted",
    "verified", "isVerified", "is_verified", "confirmed",
    "active", "enabled", "status", "state",
    "id", "uuid", "guid", "userId", "user_id",
    "ownerId", "owner_id", "organizationId", "org_id",
    "price", "cost", "amount", "total", "quantity",
    "discount", "coupon", "promoCode", "promo_code",
    "referralCode", "referral_code", "affiliate",
]

# Fields that indicate privilege escalation
PRIVILEGE_FIELDS = [
    "isAdmin", "is_admin", "admin", "role", "roles", "permissions",
    "userType", "user_type", "accountType", "account_type",
    "plan", "subscription", "tier", "level", "isSuperAdmin", "is_super_admin",
]


def generate_mass_assignment_payloads() -> list[MassAssignmentPayload]:
    """Generate mass assignment test payloads."""
    payloads = []

    # Basic additional fields
    for field in SENSITIVE_FIELDS[:10]:
        payloads.append(MassAssignmentPayload(
            name=f"mass_assign_{field}",
            vector=MassAssignmentVector.ADDITIONAL_FIELDS,
            payload={field: True if field.startswith("is") else "test"},
            description=f"Attempt to set sensitive field: {field}",
            target_fields=[field],
        ))

    # Privilege escalation fields
    for field in PRIVILEGE_FIELDS:
        payloads.append(MassAssignmentPayload(
            name=f"privilege_escalation_{field}",
            vector=MassAssignmentVector.PRIVILEGE_ESCALATION,
            payload={field: True if field.startswith("is") else "admin"},
            description=f"Attempt privilege escalation via {field}",
            target_fields=[field],
            severity="critical",
        ))

    # Nested object injection
    nested_payloads: list[dict[str, Any]] = [
        {"user": {"isAdmin": True}},
        {"profile": {"role": "admin"}},
        {"account": {"type": "premium"}},
        {"settings": {"permissions": ["admin"]}},
        {"metadata": {"isAdmin": True}},
        {"data": {"userType": "admin"}},
    ]
    for np in nested_payloads:
        field = next(iter(np.keys()))
        payloads.append(MassAssignmentPayload(
            name=f"nested_{field}",
            vector=MassAssignmentVector.NESTED_OBJECTS,
            payload=np,
            description=f"Nested object injection via {field}",
            target_fields=[field],
        ))

    # Array injection
    array_payloads = [
        {"roles": ["user", "admin"]},
        {"permissions": ["read", "write", "admin"]},
        {"groups": ["users", "administrators"]},
        {"tags": ["user", "admin"]},
    ]
    for ap in array_payloads:
        field = next(iter(ap.keys()))
        payloads.append(MassAssignmentPayload(
            name=f"array_injection_{field}",
            vector=MassAssignmentVector.ARRAY_INJECTION,
            payload=ap,
            description=f"Array injection via {field}",
            target_fields=[field],
        ))

    # Type confusion
    type_payloads = [
        {"userId": "123"},  # String instead of integer
        {"balance": "999999"},  # String instead of number
        {"isAdmin": "true"},  # String instead of boolean
        {"roles": "admin"},  # String instead of array
        {"metadata": "{\"isAdmin\":true}"},  # JSON string instead of object
    ]
    for tp in type_payloads:
        field = next(iter(tp.keys()))
        payloads.append(MassAssignmentPayload(
            name=f"type_confusion_{field}",
            vector=MassAssignmentVector.TYPE_CONFUSION,
            payload=tp,
            description=f"Type confusion via {field}",
            target_fields=[field],
        ))

    # Hidden fields (from Swagger/OpenAPI)
    hidden_fields = [
        "internalId", "internal_id", "systemId", "system_id",
        "hash", "salt", "secretKey", "secret_key",
        "privateKey", "private_key", "publicKey", "public_key",
    ]
    for field in hidden_fields:
        payloads.append(MassAssignmentPayload(
            name=f"hidden_field_{field}",
            vector=MassAssignmentVector.HIDDEN_FIELDS,
            payload={field: "test"},
            description=f"Attempt to set hidden field: {field}",
            target_fields=[field],
        ))

    return payloads


def generate_rate_limit_bypass_payloads() -> list[RateLimitBypassPayload]:
    """Generate rate limit bypass test payloads."""
    payloads = []

    # Header manipulation
    header_payloads = [
        {"X-Forwarded-For": "127.0.0.1"},
        {"X-Forwarded-For": "10.0.0.1"},
        {"X-Real-IP": "127.0.0.1"},
        {"X-Originating-IP": "127.0.0.1"},
        {"X-Remote-IP": "127.0.0.1"},
        {"X-Client-IP": "127.0.0.1"},
        {"CF-Connecting-IP": "127.0.0.1"},
        {"True-Client-IP": "127.0.0.1"},
        {"X-Forwarded-For": "127.0.0.1, 10.0.0.1, 192.168.1.1"},
        {"X-Forwarded-For": "".join(random.choices(string.digits + ".", k=15))},
    ]
    for hp in header_payloads:
        payloads.append(RateLimitBypassPayload(
            name=f"header_{next(iter(hp.keys()))}",
            vector=RateLimitBypassVector.HEADER_MANIPULATION,
            headers=hp,
            params={},
            description=f"Rate limit bypass via {next(iter(hp.keys()))} header",
        ))

    # Parameter pollution. Dict literals collapse duplicate keys (last value
    # wins), so each entry keeps the effective second value.
    param_payloads = [
        {"api_key": "test2"},
        {"user_id": "2"},
        {"email": "c@d.com"},
        {"_method": "PUT"},
        {"action": "register"},
    ]
    for pp in param_payloads:
        payloads.append(RateLimitBypassPayload(
            name=f"param_pollution_{next(iter(pp.keys()))}",
            vector=RateLimitBypassVector.PARAMETER_POLLUTION,
            headers={},
            params=pp,
            description=f"Parameter pollution via {next(iter(pp.keys()))}",
        ))

    # HTTP method override
    method_payloads = [
        {"X-HTTP-Method-Override": "PUT"},
        {"X-HTTP-Method-Override": "DELETE"},
        {"X-HTTP-Method-Override": "PATCH"},
        {"X-Method-Override": "PUT"},
        {"_method": "PUT"},
        {"_method": "DELETE"},
    ]
    for mp in method_payloads:
        payloads.append(RateLimitBypassPayload(
            name=f"method_override_{next(iter(mp.values())).lower()}",
            vector=RateLimitBypassVector.HTTP_METHOD_OVERRIDE,
            headers=mp,
            params={},
            description=f"HTTP method override to {next(iter(mp.values()))}",
        ))

    # Endpoint variation
    endpoint_variations = [
        "/api/v1/login",
        "/api/v2/login",
        "/api/login",
        "/v1/auth/login",
        "/auth/login",
        "/login",
        "/signin",
        "/api/user/login",
        "/api/account/login",
    ]
    for ep in endpoint_variations:
        payloads.append(RateLimitBypassPayload(
            name=f"endpoint_{ep.replace('/', '_').strip('_')}",
            vector=RateLimitBypassVector.ENDPOINT_VARIATION,
            headers={},
            params={},
            description=f"Rate limit bypass via endpoint variation: {ep}",
        ))

    return payloads


def detect_mass_assignment_in_response(
    original_response: dict,
    test_response: dict,
    payload: dict
) -> tuple[bool, list[str]]:
    """Detect if mass assignment occurred by comparing responses."""
    evidence = []
    vulnerable = False

    # Check if payload fields appear in response
    for key in payload:
        if key in str(test_response):
            evidence.append(f"Field '{key}' reflected in response")
            vulnerable = True

    # Check for privilege escalation indicators
    for key in payload:
        if key in PRIVILEGE_FIELDS:
            if str(payload[key]).lower() in ("true", "admin", "administrator", "superadmin"):
                evidence.append(f"Privilege escalation field '{key}' accepted")
                vulnerable = True

    # Compare response structure
    if isinstance(original_response, dict) and isinstance(test_response, dict):
        orig_keys = set(original_response.keys())
        test_keys = set(test_response.keys())
        new_keys = test_keys - orig_keys
        if new_keys:
            evidence.append(f"New fields in response: {new_keys}")
            vulnerable = True

    return vulnerable, evidence


def test_rate_limit_bypass(
    client,
    url: str,
    method: str = "POST",
    headers: dict | None = None,
    data: dict | None = None,
    max_requests: int = 20,
    rate_limit_threshold: int = 5,
) -> RateLimitBypassResult:
    """Test rate limit bypass techniques."""
    headers = headers or {}
    data = data or {}

    bypassed = False
    successful_requests = 0
    blocked_requests = 0
    evidence_parts = []

    for i in range(max_requests):
        test_headers = headers.copy()
        test_data = data.copy()

        # Add some randomization to avoid caching
        test_headers["X-Request-ID"] = f"test-{i}-{random.randint(1000, 9999)}"
        if isinstance(test_data, dict):
            test_data["_nonce"] = random.randint(10000, 99999)

        try:
            if method == "GET":
                r = client.get(url, headers=test_headers, params=test_data)
            else:
                r = client.post(url, headers=test_headers, json=test_data)

            if r.status_code == 429:
                blocked_requests += 1
            elif r.status_code < 400:
                successful_requests += 1
            else:
                # Other error, might not be rate limit
                pass

        except Exception:
            pass

    # If we made more successful requests than threshold, bypass may work
    if successful_requests > rate_limit_threshold:
        bypassed = True
        evidence_parts.append(f"Made {successful_requests} successful requests (threshold: {rate_limit_threshold})")

    # Check if rate limit headers present
    # This would need actual response headers from last request

    return RateLimitBypassResult(
        bypassed=bypassed,
        vector=None,
        technique="basic_test",
        requests_made=max_requests,
        requests_allowed=successful_requests,
        evidence="; ".join(evidence_parts) if evidence_parts else None,
        confidence=70 if bypassed else 30,
    )


# Common rate limit headers to check
RATE_LIMIT_HEADERS = [
    "X-RateLimit-Limit",
    "X-RateLimit-Remaining",
    "X-RateLimit-Reset",
    "Retry-After",
    "RateLimit-Limit",
    "RateLimit-Remaining",
    "RateLimit-Reset",
    "X-Rate-Limit-Limit",
    "X-Rate-Limit-Remaining",
    "X-Rate-Limit-Reset",
]


def parse_rate_limit_headers(headers: dict) -> dict[str, Any]:
    """Parse rate limit headers from response."""
    result = {}
    for header in RATE_LIMIT_HEADERS:
        if header in headers:
            try:
                result[header] = int(headers[header])
            except ValueError:
                result[header] = headers[header]
    return result


def generate_api_test_cases() -> list[dict]:
    """Generate test cases for API security testing."""
    return [
        {
            "name": "mass_assignment_user_create",
            "method": "POST",
            "endpoint": "/api/users",
            "payload": {"username": "test", "email": "test@test.com", "isAdmin": True},
            "expected_vuln": "mass_assignment",
        },
        {
            "name": "mass_assignment_profile_update",
            "method": "PUT",
            "endpoint": "/api/profile",
            "payload": {"name": "Test", "role": "admin"},
            "expected_vuln": "mass_assignment",
        },
        {
            "name": "rate_limit_login",
            "method": "POST",
            "endpoint": "/api/auth/login",
            "payload": {"username": "test", "password": "test"},
            "expected_vuln": "rate_limit",
        },
        {
            "name": "rate_limit_password_reset",
            "method": "POST",
            "endpoint": "/api/auth/password/reset",
            "payload": {"email": "test@test.com"},
            "expected_vuln": "rate_limit",
        },
        {
            "name": "rate_limit_registration",
            "method": "POST",
            "endpoint": "/api/auth/register",
            "payload": {"username": "test", "email": "test@test.com", "password": "test"},
            "expected_vuln": "rate_limit",
        },
    ]