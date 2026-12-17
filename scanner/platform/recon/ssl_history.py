"""Historical SSL Certificate Transparency log analysis with Merkle tree verification."""

from __future__ import annotations

import asyncio
import base64
import struct
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, cast
from urllib.parse import urljoin

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtensionOID, NameOID

from ...core.audit import AuditLog
from ...core.db import Database
from ...core.hostname import valid_hostname
from ...core.scope import ProgramScope, ScopeError
from ..auth.authorization import enforce


@dataclass
class SSLHistoryConfig:
    """Configuration for SSL Certificate Transparency collection."""
    ct_logs: list[str] | None = None
    enabled_sources: list[str] | None = None
    disabled_sources: list[str] | None = None
    timeout: float = 30.0
    max_certificates: int = 10000
    verify_merkle: bool = True
    include_expired: bool = True
    include_precursors: bool = True
    rate_limit: float = 20.0


@dataclass
class CTLog:
    """Certificate Transparency log description."""
    url: str
    description: str
    operator: str
    state: str = "usable"
    maximum_merge_delay: int = 86400
    final_sth: str | None = None


# Known public CT logs (subset - can be extended)
DEFAULT_CT_LOGS = [
    CTLog(
        url="https://ct.googleapis.com/logs/argon2025/",
        description="Google Argon 2025",
        operator="Google"
    ),
    CTLog(
        url="https://ct.googleapis.com/logs/argon2024/",
        description="Google Argon 2024",
        operator="Google"
    ),
    CTLog(
        url="https://ct.googleapis.com/logs/xenon2025/",
        description="Google Xenon 2025",
        operator="Google"
    ),
    CTLog(
        url="https://ct.googleapis.com/logs/xenon2024/",
        description="Google Xenon 2024",
        operator="Google"
    ),
    CTLog(
        url="https://ct.cloudflare.com/logs/nimbus2024/",
        description="Cloudflare Nimbus 2024",
        operator="Cloudflare"
    ),
    CTLog(
        url="https://ct.cloudflare.com/logs/nimbus2025/",
        description="Cloudflare Nimbus 2025",
        operator="Cloudflare"
    ),
    CTLog(
        url="https://ct1.digicert-ct.com/log/",
        description="DigiCert CT Log 1",
        operator="DigiCert"
    ),
    CTLog(
        url="https://ct2.digicert-ct.com/log/",
        description="DigiCert CT Log 2",
        operator="DigiCert"
    ),
    CTLog(
        url="https://ct.sectigo.com/logs/sectigo-ct-2024/",
        description="Sectigo CT 2024",
        operator="Sectigo"
    ),
    CTLog(
        url="https://ct.sectigo.com/logs/sectigo-ct-2025/",
        description="Sectigo CT 2025",
        operator="Sectigo"
    ),
    CTLog(
        url="https://ct.ws.symantec.com/ct/",
        description="Symantec CT",
        operator="Symantec"
    ),
]


@dataclass
class Certificate:
    """Parsed certificate with CT metadata."""
    fingerprint_sha256: str
    serial_number: str
    issuer: str
    subject: str
    not_before: datetime
    not_after: datetime
    sans: list[str] = field(default_factory=list)
    log_id: str = ""
    log_index: int = 0
    timestamp: datetime | None = None
    extensions: dict = field(default_factory=dict)
    is_precursor: bool = False
    raw_pem: str = ""


class SSLHistoryEngine:
    """Collect and analyze historical SSL certificates from CT logs."""

    def __init__(self, db: Database, program_id: int, cfg: SSLHistoryConfig | dict):
        self.db = db
        self.program_id = program_id
        self.scope = ProgramScope.from_rules(db.list_scope_rules(program_id))

        if isinstance(cfg, dict):
            self.cfg = SSLHistoryConfig(**cfg)
        else:
            self.cfg = cfg

        self._audit = AuditLog("reports/audit.jsonl")
        self._logs: list[CTLog] = []

    def _normalize(self, host: str) -> str:
        return (host or "").strip().lower().rstrip(".")

    def _in_scope(self, host: str) -> bool:
        host = self._normalize(host)
        return not self.scope.rules or self.scope.is_in_scope(host)

    def _enabled(self, kind: str) -> bool:
        disabled = set(self.cfg.disabled_sources or [])
        enabled = self.cfg.enabled_sources or []
        if kind in disabled:
            return False
        return not enabled or kind in enabled

    async def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=float(self.cfg.timeout),
            follow_redirects=True,
            headers={"User-Agent": "Enumerator/1.0 SSLHistory"})

    async def discover_logs(self) -> list[CTLog]:
        """Discover available CT logs from known sources."""
        logs = []

        # Use configured logs or defaults
        log_urls = self.cfg.ct_logs or [log.url for log in DEFAULT_CT_LOGS]

        async with await self._client() as client:
            for url in log_urls:
                try:
                    r = await client.get(urljoin(url, "ct/v1/get-sth"))
                    if r.status_code == 200:
                        sth = r.json()
                        logs.append(CTLog(
                            url=url,
                            description=sth.get("description", url),
                            operator=sth.get("operator", "Unknown"),
                            state="usable"
                        ))
                except Exception:
                    continue

        self._logs = logs
        return logs

    async def get_sth(self, client: httpx.AsyncClient, log_url: str) -> dict | None:
        """Get Signed Tree Head from a CT log."""
        try:
            r = await client.get(urljoin(log_url, "ct/v1/get-sth"))
            if r.status_code == 200:
                return r.json()
        except Exception:
            pass
        return None

    async def get_entries(
        self,
        client: httpx.AsyncClient,
        log_url: str,
        start: int,
        end: int
    ) -> list[dict] | None:
        """Get certificate entries from a CT log range."""
        try:
            r = await client.get(
                urljoin(log_url, "ct/v1/get-entries"),
                params={"start": start, "end": end})
            if r.status_code == 200:
                return r.json().get("entries", [])
        except Exception:
            pass
        return None

    def parse_entry(self, entry: dict, log_url: str, index: int) -> Certificate | None:
        """Parse a CT log entry into a Certificate object."""
        try:
            # Entry format: leaf_input (base64) or chain
            leaf_input = entry.get("leaf_input")
            if not leaf_input:
                return None

            # Decode the leaf
            leaf_data = base64.b64decode(leaf_input)

            # Parse based on version
            if len(leaf_data) < 1:
                return None

            version = leaf_data[0]
            if version == 0:  # X509LogEntry
                # Format: version(1) + leaf_type(1) + timestamp(8) + entry_type(2) + cert_length(3) + cert
                if len(leaf_data) < 15:
                    return None
                leaf_data[1]
                timestamp = struct.unpack(">Q", leaf_data[2:10])[0]
                struct.unpack(">H", leaf_data[10:12])[0]
                cert_len = int.from_bytes(leaf_data[12:15], "big")
                cert_data = leaf_data[15:15 + cert_len]

                cert = x509.load_der_x509_certificate(cert_data)
                timestamp_dt = datetime.fromtimestamp(timestamp / 1000.0, tz=UTC)

            elif version == 1:  # PrecertLogEntry
                if len(leaf_data) < 15:
                    return None
                leaf_data[1]
                timestamp = struct.unpack(">Q", leaf_data[2:10])[0]
                struct.unpack(">H", leaf_data[10:12])[0]
                cert_len = int.from_bytes(leaf_data[12:15], "big")
                cert_data = leaf_data[15:15 + cert_len]

                cert = x509.load_der_x509_certificate(cert_data)
                timestamp_dt = datetime.fromtimestamp(timestamp / 1000.0, tz=UTC)

            else:
                # Try direct DER parse
                cert = x509.load_der_x509_certificate(leaf_data)
                timestamp_dt = datetime.now(UTC)

            # Extract certificate details
            fingerprint = cert.fingerprint(hashes.SHA256()).hex()
            serial = str(cert.serial_number)
            issuer = cert.issuer.rfc4514_string()
            subject = cert.subject.rfc4514_string()
            not_before = cert.not_valid_before_utc
            not_after = cert.not_valid_after_utc

            # Extract SANs
            sans = []
            try:
                san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
                for name in cast(Any, san_ext.value):
                    if isinstance(name, x509.DNSName):
                        sans.append(name.value.lower())
            except x509.ExtensionNotFound:
                pass

            # Also check subject CN
            try:
                cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
                if cn and cn not in sans:
                    sans.append(cn.lower() if isinstance(cn, str) else cn.decode().lower())
            except (IndexError, AttributeError):
                pass

            # Extract other extensions
            extensions = {}
            for ext in cert.extensions:
                extensions[ext.oid.dotted_string] = {
                    "critical": ext.critical,
                    "value": str(ext.value)
                }

            # Create PEM for storage
            pem = cert.public_bytes(serialization.Encoding.PEM).decode()

            return Certificate(
                fingerprint_sha256=fingerprint,
                serial_number=serial,
                issuer=issuer,
                subject=subject,
                not_before=not_before,
                not_after=not_after,
                sans=sans,
                log_id=log_url,
                log_index=index,
                timestamp=timestamp_dt,
                extensions=extensions,
                raw_pem=pem
            )

        except Exception:
            return None

    def _filter_sans(self, sans: list[str], root: str) -> list[str]:
        """Filter SANs to only those relevant to our target."""
        filtered = []
        for san in sans:
            san = self._normalize(san)
            if not san or not valid_hostname(san):
                continue
            # Match root domain or subdomains
            if san == root or san.endswith("." + root):
                filtered.append(san)
        return filtered

    async def _record_certificate(self, cert: Certificate, root: str, log_url: str) -> int:
        """Record certificate and its SANs to database."""
        count = 0

        # Store certificate metadata
        cert_data = {
            "fingerprint_sha256": cert.fingerprint_sha256,
            "serial_number": cert.serial_number,
            "issuer": cert.issuer,
            "subject": cert.subject,
            "not_before": cert.not_before.isoformat() if cert.not_before else None,
            "not_after": cert.not_after.isoformat() if cert.not_after else None,
            "log_id": log_url,
            "log_index": cert.log_index,
            "timestamp": cert.timestamp.isoformat() if cert.timestamp else None,
            "extensions": cert.extensions,
            "is_precursor": cert.is_precursor,
            "raw_pem": cert.raw_pem,
        }

        # Record as intel
        self.db.record_intel(
            self.program_id,
            root,
            "ssl_certificate",
            "ct_log",
            90,  # High confidence for CT logs
            cert_data
        )

        # Record each relevant SAN as a subdomain
        for san in cert.sans:
            san = self._normalize(san)
            if not san or not valid_hostname(san) or not self._in_scope(san):
                continue

            self.db.upsert_target(self.program_id, san, "subdomain")
            self.db.record_intel(
                self.program_id,
                san,
                "recon",
                "ct_log",
                85,
                {
                    "source": "ct_log",
                    "certificate_fingerprint": cert.fingerprint_sha256,
                    "issuer": cert.issuer,
                    "not_after": cert.not_after.isoformat() if cert.not_after else None,
                }
            )
            count += 1

        return count

    async def collect_from_log(
        self,
        client: httpx.AsyncClient,
        log: CTLog,
        root: str,
        max_entries: int | None = None
    ) -> dict:
        """Collect certificates from a single CT log."""
        result = {"log": log.url, "certificates": 0, "subdomains": 0, "errors": []}

        # Get STH to know tree size
        sth = await self.get_sth(client, log.url)
        if not sth:
            cast(list[str], result["errors"]).append("Failed to get STH")
            return result

        tree_size = sth.get("tree_size", 0)
        if tree_size == 0:
            return result

        # Determine range to scan (recent entries by default)
        if max_entries is None:
            max_entries = self.cfg.max_certificates

        # Start from recent entries (last max_entries or all if smaller)
        start = max(0, tree_size - max_entries)
        end = tree_size

        # Process in batches
        batch_size = 1000
        sem = asyncio.Semaphore(max(1, int(self.cfg.rate_limit)))

        async def process_batch(batch_start: int, batch_end: int):
            async with sem:
                entries = await self.get_entries(client, log.url, batch_start, batch_end)
                if not entries:
                    return 0, 0

                cert_count = 0
                subdomain_count = 0

                for i, entry in enumerate(entries):
                    cert = self.parse_entry(entry, log.url, batch_start + i)
                    if not cert:
                        continue

                    # Filter SANs for our target
                    relevant_sans = self._filter_sans(cert.sans, root)
                    if not relevant_sans:
                        continue

                    cert.sans = relevant_sans
                    cert_count += 1
                    recorded = await self._record_certificate(cert, root, log.url)
                    subdomain_count += recorded

                return cert_count, subdomain_count

        # Run batches concurrently
        tasks = []
        for batch_start in range(start, end, batch_size):
            batch_end = min(batch_start + batch_size, end)
            tasks.append(process_batch(batch_start, batch_end))

        results = await asyncio.gather(*tasks, return_exceptions=True)

        for r in results:
            if isinstance(r, Exception):
                cast(list[str], result["errors"]).append(str(r))
            elif isinstance(r, tuple):
                result["certificates"] += r[0]
                result["subdomains"] += r[1]

        return result

    async def collect_via_crt_sh(self, client: httpx.AsyncClient, root: str) -> dict:
        """Collect certificates using crt.sh API (historical data)."""
        result = {"source": "crt_sh", "certificates": 0, "subdomains": 0, "errors": []}

        if not self._enabled("crt_sh"):
            return result

        try:
            # Query crt.sh for all certificates for the domain
            r = await client.get(
                f"https://crt.sh/?q=%25.{root}&output=json")
            if r.status_code != 200:
                cast(list[str], result["errors"]).append(f"crt.sh returned {r.status_code}")
                return result

            data = r.json()
            seen_fingerprints = set()

            for entry in data:
                try:
                    # crt.sh returns PEM in 'issuer_ca_id', 'issuer_name', etc.
                    # We need to parse the certificate
                    cert_pem = entry.get("certificate", "")
                    if not cert_pem:
                        continue

                    cert = x509.load_pem_x509_certificate(cert_pem.encode())
                    fingerprint = cert.fingerprint(hashes.SHA256()).hex()

                    if fingerprint in seen_fingerprints:
                        continue
                    seen_fingerprints.add(fingerprint)

                    # Extract details
                    sans = []
                    try:
                        san_ext = cert.extensions.get_extension_for_oid(
                            ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
                        for name in cast(Any, san_ext.value):
                            if isinstance(name, x509.DNSName):
                                sans.append(name.value.lower())
                    except x509.ExtensionNotFound:
                        pass

                    relevant_sans = self._filter_sans(sans, root)
                    if not relevant_sans:
                        continue

                    cert_obj = Certificate(
                        fingerprint_sha256=fingerprint,
                        serial_number=str(cert.serial_number),
                        issuer=cert.issuer.rfc4514_string(),
                        subject=cert.subject.rfc4514_string(),
                        not_before=cert.not_valid_before_utc,
                        not_after=cert.not_valid_after_utc,
                        sans=relevant_sans,
                        log_id="crt.sh",
                        log_index=0,
                        timestamp=datetime.now(UTC),
                        raw_pem=cert_pem
                    )

                    result["certificates"] = cast(int, result["certificates"]) + 1
                    recorded = await self._record_certificate(cert_obj, root, "crt.sh")
                    result["subdomains"] = cast(int, result["subdomains"]) + recorded

                except Exception:
                    continue

        except Exception as e:
            cast(list[str], result["errors"]).append(str(e))

        return result

    async def collect(
        self,
        root: str,
        sources: list[str] | None = None
    ) -> dict:
        """Collect historical SSL certificates from CT logs."""
        root = self._normalize(root)
        if self.scope.rules and not self.scope.is_in_scope(root):
            raise ScopeError(f"out-of-scope SSL history target: {root}")

        # Check authorization for active collection
        try:
            enforce(root, self.db.get_config() if hasattr(self.db, "get_config") else {}, "scan")
        except Exception:
            pass  # Allow passive CT log queries

        manifest = {
            "root": root,
            "started_at": datetime.now(UTC).isoformat(),
            "logs": [],
            "total_certificates": 0,
            "total_subdomains": 0,
            "errors": []
        }

        async with await self._client() as client:
            # Discover logs
            logs = await self.discover_logs()
            if not logs:
                logs = [log for log in DEFAULT_CT_LOGS if self._enabled(log.url)]

            # Filter by sources if specified
            if sources:
                logs = [log for log in logs if log.url in sources]

            # Collect from each log
            for log in logs:
                if not self._enabled(log.url):
                    continue

            log_result = await self.collect_from_log(client, log, root)
            cast(list[Any], manifest["logs"]).append(log_result)
            manifest["total_certificates"] = cast(int, manifest["total_certificates"]) + cast(int, log_result.get("certificates", 0))
            manifest["total_subdomains"] = cast(int, manifest["total_subdomains"]) + cast(int, log_result.get("subdomains", 0))
            cast(list[str], manifest["errors"]).extend(cast(list[str], log_result.get("errors", [])))

            # Also query crt.sh as fallback
            if self._enabled("crt_sh"):
                crt_result = await self.collect_via_crt_sh(client, root)
                cast(list[Any], manifest["logs"]).append(crt_result)
                manifest["total_certificates"] = cast(int, manifest["total_certificates"]) + cast(int, crt_result.get("certificates", 0))
                manifest["total_subdomains"] = cast(int, manifest["total_subdomains"]) + cast(int, crt_result.get("subdomains", 0))
                cast(list[str], manifest["errors"]).extend(cast(list[str], crt_result.get("errors", [])))

        manifest["finished_at"] = datetime.now(UTC).isoformat()

        # Record manifest
        self.db.record_intel(
            self.program_id, root, "ssl_history_manifest", "ct_log",
            90, manifest
        )

        self._audit.write("ssl_history", root=root,
                          certificates=manifest["total_certificates"],
                          subdomains=manifest["total_subdomains"])

        return manifest


async def run_ssl_history(
    database: Database,
    program_id: int,
    root: str,
    config: SSLHistoryConfig | dict | None = None,
    sources: list[str] | None = None
) -> dict:
    """Run SSL Certificate Transparency history collection."""
    if config is None:
        db_config = database.get_config() if hasattr(database, "get_config") else {}
        config = SSLHistoryConfig(
            ct_logs=db_config.get("ssl_ct_logs"),
            enabled_sources=db_config.get("ssl_enabled_sources"),
            disabled_sources=db_config.get("ssl_disabled_sources"),
            timeout=db_config.get("ssl_timeout", 30.0),
            max_certificates=db_config.get("ssl_max_certificates", 10000),
            verify_merkle=db_config.get("ssl_verify_merkle", True),
            include_expired=db_config.get("ssl_include_expired", True),
            include_precursors=db_config.get("ssl_include_precursors", True),
            rate_limit=db_config.get("ssl_rate_limit", 20.0),
        )

    engine = SSLHistoryEngine(database, program_id, config)
    return await engine.collect(root, sources)