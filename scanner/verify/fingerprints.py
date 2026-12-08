"""Fingerprint database loading, multi-signal + chain-aware matching, classification."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

import yaml


@dataclass
class Fingerprint:
    service: str
    cname_pattern: str
    fingerprint: str
    http_status: int | None
    confidence: str
    body_hash: str | None = None
    header_contains: str | None = None
    redirect_chain: str | None = None
    verify_paths: list[str] | None = None
    version: str = "1.0"

    def cname_matches(self, target: str) -> bool:
        if not target:
            return False
        target = target.lower()
        pat = self.cname_pattern.lower()
        if pat.startswith("*."):
            return target == pat[2:] or target.endswith((pat[1:], pat))
        return pat in target or target == pat

    def validate(self) -> list[str]:
        """Return a list of validation problems (empty means the signature is valid)."""
        problems: list[str] = []
        if not self.service:
            problems.append("service is required")
        if not self.cname_pattern:
            problems.append("cname_pattern is required")
        if not self.fingerprint:
            problems.append("fingerprint body marker is required")
        if self.confidence not in ("high", "medium", "low"):
            problems.append(f"confidence must be high/medium/low, got {self.confidence!r}")
        if self.http_status is not None and not (100 <= self.http_status <= 599):
            problems.append(f"http_status out of range: {self.http_status}")
        return problems


class FingerprintDB:
    def __init__(self, fingerprints: list[Fingerprint]):
        self.fingerprints = fingerprints

    @classmethod
    def from_config(cls, cfg: dict) -> FingerprintDB:
        fps = []
        for raw in cfg.get("fingerprints", []) or []:
            fps.append(
                Fingerprint(
                    service=raw["service"],
                    cname_pattern=raw["cname_pattern"],
                    fingerprint=raw["fingerprint"],
                    http_status=raw.get("http_status"),
                    confidence=raw.get("confidence", "low"),
                    body_hash=raw.get("body_hash"),
                    header_contains=raw.get("header_contains"),
                    redirect_chain=raw.get("redirect_chain"),
                    verify_paths=raw.get("verify_paths"),
                )
            )
        return cls(fps)

    @classmethod
    def from_yaml(cls, path: str | Path) -> FingerprintDB:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        return cls.from_config(data)

    def merge(self, other: FingerprintDB) -> FingerprintDB:
        """Return a new DB with ``other``'s fingerprints overriding by service."""
        merged: dict[str, Fingerprint] = {fp.service: fp for fp in self.fingerprints}
        for fp in other.fingerprints:
            merged[fp.service] = fp
        return FingerprintDB(list(merged.values()))

    def reload(self, path: str | Path) -> FingerprintDB:
        """Replace this DB's contents in place from a YAML file and return self."""
        fresh = FingerprintDB.from_yaml(path)
        self.fingerprints = fresh.fingerprints
        return self

    def match_cname(self, target: str | None) -> Fingerprint | None:
        if not target:
            return None
        for fp in self.fingerprints:
            if fp.cname_matches(target):
                return fp
        return None

    def match_chain(self, chain: list[str]) -> Fingerprint | None:
        """Match fingerprint against any hop in the CNAME chain."""
        for hop in chain:
            fp = self.match_cname(hop)
            if fp:
                return fp
        return None

    def verify_signature(self, fp: Fingerprint, body: str, status: int,
                         headers: dict | None = None, redirect_chain: str | None = None) -> bool:
        body_hit = fp.fingerprint.lower() in body.lower()
        status_hit = fp.http_status is None or status == fp.http_status
        hash_hit = True
        if fp.body_hash:
            digest = hashlib.sha256(body.encode("utf-8", "ignore")).hexdigest()
            hash_hit = digest == fp.body_hash
        header_hit = True
        if fp.header_contains and headers:
            header_hit = fp.header_contains.lower() in str(headers).lower()
        redirect_hit = True
        if fp.redirect_chain:
            redirect_hit = fp.redirect_chain.lower() in (redirect_chain or "").lower()
        return body_hit and status_hit and hash_hit and header_hit and redirect_hit

    def classify(self, fp: Fingerprint, body: str, status: int,
                 headers: dict | None = None, redirect_chain: str | None = None,
                 wildcard: bool = False) -> str:
        if self.verify_signature(fp, body, status, headers, redirect_chain):
            if fp.confidence == "high" and not wildcard:
                return "vulnerable"
            return "needs_manual_verification"
        return "not_vulnerable"

    def add(self, fp: Fingerprint) -> None:
        self.fingerprints.append(fp)

    def to_template(self) -> list[dict]:
        return [
            {"service": f.service, "cname_pattern": f.cname_pattern,
             "fingerprint": f.fingerprint, "http_status": f.http_status,
             "confidence": f.confidence}
            for f in self.fingerprints
        ]

    def test_signature(self, service: str, body: str, status: int) -> bool:
        for fp in self.fingerprints:
            if fp.service.lower() == service.lower():
                return self.verify_signature(fp, body, status)
        return False

    def validate_all(self) -> dict[str, list[str]]:
        """Validate every signature; return {service: problems} for invalid ones."""
        out: dict[str, list[str]] = {}
        for fp in self.fingerprints:
            problems = fp.validate()
            if problems:
                out[fp.service] = problems
        return out

    def version(self) -> str:
        versions = {fp.version for fp in self.fingerprints}
        return max(versions) if versions else "0.0"

    @staticmethod
    def build(service: str, cname_pattern: str, fingerprint: str,
              http_status: int | None = None, confidence: str = "low",
              version: str = "1.0", **extra) -> Fingerprint:
        """Custom fingerprint builder with validation."""
        fp = Fingerprint(service=service, cname_pattern=cname_pattern,
                         fingerprint=fingerprint, http_status=http_status,
                         confidence=confidence, version=version, **extra)
        problems = fp.validate()
        if problems:
            raise ValueError(f"invalid fingerprint: {'; '.join(problems)}")
        return fp


@dataclass
class NSDelegationFingerprint:
    """Fingerprint for NS delegation takeover detection."""
    nameserver: str
    pattern: str  # Regex pattern to match in NS response
    description: str
    confidence: str = "high"
    provider: str | None = None
    check_type: str = "ns_delegation"

    def matches(self, ns_response: str) -> bool:
        """Check if the NS response matches the takeover pattern."""
        import re
        return bool(re.search(self.pattern, ns_response, re.IGNORECASE))

    def validate(self) -> list[str]:
        """Return a list of validation problems."""
        problems: list[str] = []
        if not self.nameserver:
            problems.append("nameserver is required")
        if not self.pattern:
            problems.append("pattern is required")
        if self.confidence not in ("high", "medium", "low"):
            problems.append(f"confidence must be high/medium/low, got {self.confidence!r}")
        return problems


# Predefined NS delegation fingerprints for common providers
NS_DELEGATION_FINGERPRINTS = [
    NSDelegationFingerprint(
        nameserver="awsdns-*.amazon.com",
        pattern=r"no such delegation|delegation not found|not a valid delegation",
        description="AWS Route53 delegation not found",
        provider="aws",
        confidence="high"
    ),
    NSDelegationFingerprint(
        nameserver="ns-*.awsdns-*.com",
        pattern=r"no such delegation|delegation not found|not a valid delegation",
        description="AWS Route53 delegation not found",
        provider="aws",
        confidence="high"
    ),
    NSDelegationFingerprint(
        nameserver="*.cloudflare.com",
        pattern=r"not configured|no records found|does not exist",
        description="Cloudflare zone not configured",
        provider="cloudflare",
        confidence="high"
    ),
    NSDelegationFingerprint(
        nameserver="ns*.google.com",
        pattern=r"not found|does not exist|no such domain",
        description="Google Cloud DNS zone not found",
        provider="gcp",
        confidence="high"
    ),
    NSDelegationFingerprint(
        nameserver="*.azure-dns.com",
        pattern=r"not found|does not exist|no such domain",
        description="Azure DNS zone not found",
        provider="azure",
        confidence="high"
    ),
    NSDelegationFingerprint(
        nameserver="*.dnsmadeeasy.com",
        pattern=r"not found|does not exist|no such domain",
        description="DNS Made Easy zone not found",
        provider="dnsmadeeasy",
        confidence="medium"
    ),
    NSDelegationFingerprint(
        nameserver="*.dyn.com",
        pattern=r"not found|does not exist|no such domain",
        description="Dyn DNS zone not found",
        provider="dyn",
        confidence="medium"
    ),
    NSDelegationFingerprint(
        nameserver="*.ultradns.com",
        pattern=r"not found|does not exist|no such domain",
        description="UltraDNS zone not found",
        provider="ultradns",
        confidence="medium"
    ),
    NSDelegationFingerprint(
        nameserver="*.nsone.net",
        pattern=r"not found|does not exist|no such domain",
        description="NS1 zone not found",
        provider="ns1",
        confidence="medium"
    ),
]


@dataclass
class StorageTakeoverFingerprint:
    """Fingerprint for cloud storage bucket/blob takeover detection."""
    provider: str  # aws, gcp, azure
    asset_type: str  # s3_bucket, gcs_bucket, azure_blob_container
    cname_pattern: str
    fingerprint: str
    http_status: int | None = None
    confidence: str = "high"
    verify_paths: list[str] | None = None

    def validate(self) -> list[str]:
        problems: list[str] = []
        if not self.provider:
            problems.append("provider is required")
        if not self.asset_type:
            problems.append("asset_type is required")
        if not self.cname_pattern:
            problems.append("cname_pattern is required")
        if not self.fingerprint:
            problems.append("fingerprint body marker is required")
        if self.confidence not in ("high", "medium", "low"):
            problems.append(f"confidence must be high/medium/low, got {self.confidence!r}")
        if self.http_status is not None and not (100 <= self.http_status <= 599):
            problems.append(f"http_status out of range: {self.http_status}")
        return problems


# Predefined storage takeover fingerprints for common providers
STORAGE_TAKEOVER_FINGERPRINTS = [
    StorageTakeoverFingerprint(
        provider="aws",
        asset_type="s3_bucket",
        cname_pattern="s3.amazonaws.com",
        fingerprint="NoSuchBucket",
        http_status=404,
        confidence="high",
        verify_paths=["/", "/?list-type=2"],
    ),
    StorageTakeoverFingerprint(
        provider="aws",
        asset_type="s3_bucket",
        cname_pattern="s3-website",
        fingerprint="NoSuchBucket",
        http_status=404,
        confidence="high",
        verify_paths=["/", "/?list-type=2"],
    ),
    StorageTakeoverFingerprint(
        provider="aws",
        asset_type="s3_bucket",
        cname_pattern="s3.",
        fingerprint="NoSuchBucket",
        http_status=404,
        confidence="high",
        verify_paths=["/", "/?list-type=2"],
    ),
    StorageTakeoverFingerprint(
        provider="gcp",
        asset_type="gcs_bucket",
        cname_pattern="storage.googleapis.com",
        fingerprint="NoSuchBucket",
        http_status=404,
        confidence="high",
        verify_paths=["/"],
    ),
    StorageTakeoverFingerprint(
        provider="gcp",
        asset_type="gcs_bucket",
        cname_pattern="c.storage.googleapis.com",
        fingerprint="NoSuchBucket",
        http_status=404,
        confidence="high",
        verify_paths=["/"],
    ),
    StorageTakeoverFingerprint(
        provider="azure",
        asset_type="azure_blob_container",
        cname_pattern="blob.core.windows.net",
        fingerprint="ContainerNotFound",
        http_status=404,
        confidence="high",
        verify_paths=["/", "?restype=container&comp=list"],
    ),
    StorageTakeoverFingerprint(
        provider="azure",
        asset_type="azure_blob_container",
        cname_pattern="file.core.windows.net",
        fingerprint="ShareNotFound",
        http_status=404,
        confidence="high",
        verify_paths=["/", "?restype=share&comp=list"],
    ),
    StorageTakeoverFingerprint(
        provider="azure",
        asset_type="azure_storage_account",
        cname_pattern="blob.core.windows.net",
        fingerprint="The specified account does not exist",
        http_status=404,
        confidence="high",
        verify_paths=["/", "?restype=service&comp=properties"],
    ),
]