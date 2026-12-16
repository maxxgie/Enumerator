"""TLS/SSL certificate analysis for candidate subdomains."""

from __future__ import annotations

import socket
import ssl
from datetime import UTC, datetime

from cryptography import x509


def _parse_cert(der: bytes) -> dict:
    cert = x509.load_der_x509_certificate(der)
    not_after = cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after.replace(tzinfo=UTC)
    not_before = cert.not_valid_before_utc if hasattr(cert, "not_valid_before_utc") else cert.not_valid_before.replace(tzinfo=UTC)
    now = datetime.now(UTC)
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        sans = san.get_values_for_type(x509.DNSName)
    except Exception:
        sans = []
    issuer = cert.issuer.rfc4514_string()
    return {
        "issuer": issuer,
        "subject": cert.subject.rfc4514_string(),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "expired": now > not_after,
        "self_signed": cert.subject == cert.issuer,
        "san": sans,
    }


def cert_hosts(host: str, timeout: float = 10.0) -> list[str]:
    """Return DNS names from the peer certificate (SANs + CN), best-effort."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    names: set[str] = set()
    try:
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                der = ssock.getpeercert(binary_form=True)
                if der is None:
                    return []
                info = _parse_cert(der)
                names.update(info.get("san", []))
                cn = info.get("subject", "")
                for part in cn.split(","):
                    part = part.strip()
                    if part.startswith("CN="):
                        names.add(part[3:].strip())
    except Exception:
        return []
    return sorted(n for n in names if n)


def analyze(host: str, timeout: float = 10.0) -> dict:
    """Connect via TLS and return certificate analysis."""
    result: dict = {"host": host, "ok": False}
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                der = ssock.getpeercert(binary_form=True)
                if der is None:
                    result["ok"] = True
                    result["weak_tls"] = ssock.version() in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1")
                    result["tls_version"] = ssock.version()
                    return result
                info = _parse_cert(der)
                result.update(info)
                result["ok"] = True
                result["weak_tls"] = ssock.version() in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1")
                result["tls_version"] = ssock.version()
                # mismatch: host not in SAN and not a wildcard match
                result["mismatch"] = not any(
                    host == s or (s.startswith("*.") and host.endswith(s[1:])) for s in info["san"]
                ) if info["san"] else False
    except Exception as exc:
        result["error"] = str(exc)
    return result