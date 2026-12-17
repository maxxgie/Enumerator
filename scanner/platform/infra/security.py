"""Security hardening — SSRF egress guard, scope enforcement, hash-chained
audit, and mTLS helpers."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import socket
import ssl
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

BLOCKED_V4 = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("224.0.0.0/4"),
]
BLOCKED_V6 = [
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]


class EgressGuard:
    """Resolve a host and refuse private/loopback/link-local destinations."""

    def __init__(self, enabled: bool = True, allow_private: bool = False):
        self.enabled = enabled
        self.allow_private = allow_private

    def _is_blocked(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return True
        if addr.is_loopback or addr.is_link_local or addr.is_reserved:
            return True
        nets = BLOCKED_V6 if addr.version == 6 else BLOCKED_V4
        return any(addr in net for net in nets)

    def check(self, host: str) -> dict:
        if not self.enabled:
            return {"ok": True, "host": host, "ips": [], "blocked": False}
        try:
            infos = socket.getaddrinfo(host, None)
        except Exception as exc:
            return {"ok": False, "host": host, "ips": [],
                    "blocked": False, "error": str(exc)}
        ips = sorted({i[4][0] for i in infos})
        if self.allow_private:
            return {"ok": True, "host": host, "ips": ips, "blocked": False}
        blocked = [ip for ip in ips if self._is_blocked(cast(str, ip))]
        return {"ok": not blocked, "host": host, "ips": ips,
                "blocked": bool(blocked), "blocked_ips": blocked}


class ScopeGuard:
    """Defense-in-depth scope check usable at DNS/HTTP layers."""

    def __init__(self, allowed_roots: list[str]):
        self.roots = [r.lower().strip().rstrip(".") for r in allowed_roots]

    def allows(self, host: str) -> bool:
        h = host.lower().strip().rstrip(".")
        return any(h == r or h.endswith("." + r) for r in self.roots)


class HashChainAudit:
    """Append-only audit with SHA-256 chaining; detects tampering."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._prev = self._last_hash()

    def _last_hash(self) -> str:
        if not self.path.exists():
            return "GENESIS"
        last = "GENESIS"
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    last = json.loads(line).get("hash", last)
        return last

    def write(self, event: str, **fields) -> str:
        record = {"ts": datetime.now(UTC).isoformat(),
                  "event": event, "prev": self._prev, **fields}
        body = json.dumps(record, sort_keys=True, ensure_ascii=False)
        digest = hashlib.sha256((self._prev + body).encode("utf-8")).hexdigest()
        record["hash"] = digest
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        self._prev = digest
        return digest

    def verify_chain(self) -> dict:
        prev = "GENESIS"
        count = 0
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                body = {k: v for k, v in rec.items() if k != "hash"}
                expect = hashlib.sha256(
                    (prev + json.dumps(body, sort_keys=True,
                                       ensure_ascii=False)).encode("utf-8")
                ).hexdigest()
                if rec.get("prev") != prev or rec.get("hash") != expect:
                    return {"ok": False, "broken_at": count}
                prev = rec["hash"]
                count += 1
        return {"ok": True, "records": count}


def mtls_context(certfile: str, keyfile: str,
                 cafile: str | None = None) -> ssl.SSLContext:
    """Build an mTLS client context for outbound connections."""
    ctx = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
    ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)
    return ctx