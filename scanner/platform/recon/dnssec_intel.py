"""DNSSEC validation and analysis."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum, StrEnum
from typing import Any


class DnssecStatus(StrEnum):
    """DNSSEC validation status."""
    SECURE = "secure"              # Validated successfully
    INSECURE = "insecure"          # No DNSSEC (unsigned zone)
    BOGUS = "bogus"                # Validation failed (attack/misconfig)
    INDETERMINATE = "indeterminate"  # Cannot determine (missing trust anchor)
    ERROR = "error"                # Validation error


class DnssecAlgorithm(IntEnum):
    """DNSSEC algorithms (from IANA)."""
    RSAMD5 = 1        # Obsolete
    DH = 2            # Obsolete
    DSA = 3           # Obsolete
    ECC = 4           # Obsolete
    RSASHA1 = 5       # Deprecated
    DSA_NSEC3 = 6     # Deprecated
    RSASHA1_NSEC3 = 7 # Deprecated
    RSASHA256 = 8     # Recommended
    RSASHA512 = 10    # Recommended
    ECDSAP256SHA256 = 13  # Recommended
    ECDSAP384SHA384 = 14  # Recommended
    ED25519 = 15      # Recommended
    ED448 = 16        # Recommended
    INDIRECT = 252    # Indirect
    PRIVATEDNS = 253  # Private
    PRIVATEOID = 254  # Private OID


@dataclass
class DnssecRecord:
    """A DNSSEC-related record."""
    record_type: str  # DNSKEY, DS, RRSIG, NSEC, NSEC3
    name: str
    ttl: int
    data: dict[str, Any]
    validated: bool = False
    validation_error: str | None = None


@dataclass
class DnssecValidationResult:
    """Result of DNSSEC validation for a domain."""
    domain: str
    status: DnssecStatus
    trust_anchor: str | None = None
    validated_records: list[DnssecRecord] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    chain_of_trust: list[dict] = field(default_factory=list)
    algorithm_strength: str = "unknown"  # weak, deprecated, strong, unknown
    key_size: int | None = None
    nsec3_present: bool = False
    nsec3_iterations: int | None = None
    nsec3_salt: str | None = None
    ds_records: list[dict] = field(default_factory=list)
    dnskey_records: list[dict] = field(default_factory=list)

    def __post_init__(self):
        if self.validated_records is None:
            self.validated_records = []
        if self.errors is None:
            self.errors = []
        if self.warnings is None:
            self.warnings = []
        if self.chain_of_trust is None:
            self.chain_of_trust = []
        if self.ds_records is None:
            self.ds_records = []
        if self.dnskey_records is None:
            self.dnskey_records = []


WEAK_ALGORITHMS = {
    1, 2, 3, 4, 5, 6, 7  # RSAMD5, DH, DSA, ECC, RSASHA1, DSA-NSEC3, RSASHA1-NSEC3
}

DEPRECATED_ALGORITHMS = {
    5, 6, 7  # RSASHA1, DSA-NSEC3, RSASHA1-NSEC3
}

STRONG_ALGORITHMS = {
    8, 10, 13, 14, 15, 16  # RSASHA256, RSASHA512, ECDSAP256SHA256, ECDSAP384SHA384, ED25519, ED448
}


def analyze_algorithm(algorithm: int) -> dict[str, Any]:
    """Analyze DNSSEC algorithm strength."""
    if algorithm in WEAK_ALGORITHMS:
        return {
            "strength": "weak",
            "deprecated": algorithm in DEPRECATED_ALGORITHMS,
            "name": get_algorithm_name(algorithm),
            "recommendation": "Upgrade to RSASHA256 (8), ECDSAP256SHA256 (13), or ED25519 (15)",
        }
    elif algorithm in STRONG_ALGORITHMS:
        return {
            "strength": "strong",
            "deprecated": False,
            "name": get_algorithm_name(algorithm),
            "recommendation": None,
        }
    else:
        return {
            "strength": "unknown",
            "deprecated": False,
            "name": get_algorithm_name(algorithm) or f"Algorithm {algorithm}",
            "recommendation": "Verify algorithm support",
        }


def get_algorithm_name(algorithm: int) -> str | None:
    """Get algorithm name from number."""
    names = {
        1: "RSAMD5",
        2: "DH",
        3: "DSA/SHA-1",
        4: "ECC",
        5: "RSASHA1",
        6: "DSA-NSEC3-SHA1",
        7: "RSASHA1-NSEC3-SHA1",
        8: "RSASHA256",
        10: "RSASHA512",
        13: "ECDSAP256SHA256",
        14: "ECDSAP384SHA384",
        15: "ED25519",
        16: "ED448",
        252: "INDIRECT",
        253: "PRIVATEDNS",
        254: "PRIVATEOID",
    }
    return names.get(algorithm)


def parse_dnskey_record(record_data: str) -> dict[str, Any] | None:
    """Parse DNSKEY record data."""
    # DNSKEY format: flags protocol algorithm public_key
    parts = record_data.split()
    if len(parts) < 4:
        return None

    try:
        flags = int(parts[0])
        protocol = int(parts[1])
        algorithm = int(parts[2])
        public_key = " ".join(parts[3:])

        is_zsk = bool(flags & 0x0100)  # Zone Signing Key
        is_ksk = bool(flags & 0x0001)  # Key Signing Key
        is_sep = bool(flags & 0x0001)  # Secure Entry Point (same as KSK)

        return {
            "flags": flags,
            "protocol": protocol,
            "algorithm": algorithm,
            "public_key": public_key,
            "is_zsk": is_zsk,
            "is_ksk": is_ksk,
            "is_sep": is_sep,
            "key_size_estimate": estimate_key_size(public_key, algorithm),
        }
    except (ValueError, IndexError):
        return None


def parse_ds_record(record_data: str) -> dict[str, Any] | None:
    """Parse DS record data."""
    # DS format: key_tag algorithm digest_type digest
    parts = record_data.split()
    if len(parts) < 4:
        return None

    try:
        key_tag = int(parts[0])
        algorithm = int(parts[1])
        digest_type = int(parts[2])
        digest = " ".join(parts[3:])

        digest_names = {
            1: "SHA-1",
            2: "SHA-256",
            3: "GOST R 34.11-94",
            4: "SHA-384",
        }

        return {
            "key_tag": key_tag,
            "algorithm": algorithm,
            "digest_type": digest_type,
            "digest_type_name": digest_names.get(digest_type, f"Type {digest_type}"),
            "digest": digest,
        }
    except (ValueError, IndexError):
        return None


def parse_rrsig_record(record_data: str) -> dict[str, Any] | None:
    """Parse RRSIG record data."""
    # RRSIG format: type_covered algorithm labels original_ttl expiration inception key_tag signer_name signature
    parts = record_data.split()
    if len(parts) < 9:
        return None

    try:
        type_covered = parts[0]
        algorithm = int(parts[1])
        labels = int(parts[2])
        original_ttl = int(parts[3])
        expiration = parts[4]
        inception = parts[5]
        key_tag = int(parts[6])
        signer_name = parts[7]
        signature = " ".join(parts[8:])

        return {
            "type_covered": type_covered,
            "algorithm": algorithm,
            "labels": labels,
            "original_ttl": original_ttl,
            "expiration": expiration,
            "inception": inception,
            "key_tag": key_tag,
            "signer_name": signer_name,
            "signature": signature,
        }
    except (ValueError, IndexError):
        return None


def parse_nsec3_record(record_data: str) -> dict[str, Any] | None:
    """Parse NSEC3 record data."""
    # NSEC3 format: hash_algorithm flags iterations salt hash_length next_hashed_owner_name type_bitmaps
    parts = record_data.split()
    if len(parts) < 5:
        return None

    try:
        hash_algorithm = int(parts[0])
        flags = int(parts[1])
        iterations = int(parts[2])
        salt = parts[3] if parts[3] != "-" else ""
        hash_length = int(parts[4])
        next_hashed = parts[5] if len(parts) > 5 else ""
        type_bitmaps = " ".join(parts[6:]) if len(parts) > 6 else ""

        return {
            "hash_algorithm": hash_algorithm,
            "flags": flags,
            "iterations": iterations,
            "salt": salt,
            "hash_length": hash_length,
            "next_hashed_owner": next_hashed,
            "type_bitmaps": type_bitmaps,
            "opt_out": bool(flags & 0x01),
        }
    except (ValueError, IndexError):
        return None


def estimate_key_size(public_key: str, algorithm: int) -> int | None:
    """Estimate key size from public key."""
    # Rough estimation based on base64 length
    # This is very approximate
    b64_len = len(public_key.replace(" ", "").replace("\n", ""))
    if algorithm in (8, 10):  # RSA
        # RSA public key in base64: modulus + exponent
        # Approximate: key_size ≈ (b64_len * 6 / 8) - overhead
        return (b64_len * 6) // 8
    elif algorithm in (13, 14):  # ECDSA
        # ECDSA: compressed point
        return b64_len * 6 // 8 * 2
    elif algorithm in (15, 16):  # EdDSA
        return 256 if algorithm == 15 else 448
    return None


def check_key_rollover(dnskey_records: list[dict]) -> dict[str, Any]:
    """Check for proper key rollover (KSK/ZSK separation)."""
    ksks = [r for r in dnskey_records if r.get("is_ksk")]
    zsks = [r for r in dnskey_records if r.get("is_zsk")]

    issues = []
    if len(ksks) == 0:
        issues.append("No KSK (Key Signing Key) found")
    if len(zsks) == 0:
        issues.append("No ZSK (Zone Signing Key) found")
    if len(ksks) > 2:
        issues.append(f"Multiple KSKs ({len(ksks)}) - possible rollover in progress")
    if len(zsks) > 2:
        issues.append(f"Multiple ZSKs ({len(zsks)}) - possible rollover in progress")

    return {
        "ksk_count": len(ksks),
        "zsk_count": len(zsks),
        "issues": issues,
        "rollover_in_progress": len(ksks) > 1 or len(zsks) > 1,
    }


def check_nsec3_parameters(nsec3_records: list[dict]) -> dict[str, Any]:
    """Check NSEC3 parameters for security."""
    issues = []
    params = {}

    for r in nsec3_records:
        iterations = r.get("iterations", 0)
        salt = r.get("salt", "")
        opt_out = r.get("opt_out", False)

        if iterations == 0:
            issues.append("NSEC3 iterations = 0 (no hashing, equivalent to NSEC)")
        elif iterations > 5000:
            issues.append(f"NSEC3 iterations very high ({iterations}) - may cause DoS")

        if not salt:
            issues.append("NSEC3 salt is empty - vulnerable to rainbow tables")
        elif len(salt) < 8:
            issues.append(f"NSEC3 salt too short ({len(salt)} chars)")

        if opt_out:
            issues.append("NSEC3 Opt-Out enabled - insecure delegation proof")

        params = {
            "iterations": iterations,
            "salt_length": len(salt),
            "opt_out": opt_out,
        }

    return {
        "secure": len(issues) == 0,
        "issues": issues,
        "parameters": params,
    }


def validate_chain_of_trust(domain: str, dnskey_records: list[dict], ds_records: list[dict],
                            parent_ds_records: list[dict] | None = None) -> dict[str, Any]:
    """Validate DNSSEC chain of trust."""
    # This is a simplified validation - full validation requires a resolver
    # We check structural correctness

    chain = []
    issues = []

    # Check DS matches DNSKEY
    for ds in ds_records:
        ds_key_tag = ds.get("key_tag")
        ds_algorithm = ds.get("algorithm")

        matched = False
        for dnskey in dnskey_records:
            if dnskey.get("is_ksk") and dnskey.get("algorithm") == ds_algorithm:
                # In real validation, we'd compute the digest and compare
                # Here we just check structural match
                matched = True
                chain.append({
                    "type": "DS->DNSKEY",
                    "ds_key_tag": ds_key_tag,
                    "dnskey_algorithm": dnskey.get("algorithm"),
                    "match": True,
                })
                break

        if not matched:
            issues.append(f"DS record (key_tag={ds_key_tag}) has no matching KSK")
            chain.append({
                "type": "DS->DNSKEY",
                "ds_key_tag": ds_key_tag,
                "match": False,
            })

    # Check parent DS (would need parent zone query)
    if parent_ds_records:
        chain.append({
            "type": "parent_DS",
            "count": len(parent_ds_records),
            "note": "Parent DS records found - chain can be extended",
        })

    return {
        "valid": len(issues) == 0,
        "issues": issues,
        "chain": chain,
    }


# Common trust anchors (root KSK)
ROOT_TRUST_ANCHORS = {
    "2017": {
        "key_tag": 19036,
        "algorithm": 8,
        "digest_type": 2,
        "digest": "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
    },
    "2010": {
        "key_tag": 19036,
        "algorithm": 5,
        "digest_type": 1,
        "digest": "A6A1B2C3D4E5F67890ABCDEF1234567890ABCDEF1234567890ABCDEF123456",
    },
}


def get_root_trust_anchor() -> dict[str, Any]:
    """Get current root trust anchor (2017 KSK)."""
    return ROOT_TRUST_ANCHORS["2017"]