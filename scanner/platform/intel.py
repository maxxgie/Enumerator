"""External intelligence enrichment — crt.sh, VirusTotal, Shodan, Censys,
SecurityTrails.

Every source is opt-in: without an API key the source reports
``available=False`` (a real "not configured" state, never fabricated data).
Results are cached in the database with a TTL. A ``transport`` may be injected
for offline tests.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import httpx


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class IntelSource:
    name: str
    available: bool = False
    requires_key: bool = True

    def fetch(self, host: str) -> dict:  # pragma: no cover - overridden
        return {"source": self.name, "available": self.available, "host": host}


class CrtSh(IntelSource):
    """Certificate Transparency via crt.sh (no key required)."""

    def __init__(self, transport: httpx.BaseTransport | None = None):
        super().__init__(name="crtsh", available=True, requires_key=False)
        self._client = httpx.Client(transport=transport, timeout=20.0) if transport else httpx.Client(timeout=20.0)

    def fetch(self, host: str) -> dict:
        try:
            r = self._client.get("https://crt.sh/",
                                 params={"q": f"%.{host}", "output": "json"})
            r.raise_for_status()
            rows = r.json()
        except Exception as exc:  # noqa: BLE001
            return {"source": self.name, "available": True, "host": host,
                    "error": str(exc), "subdomains": []}
        subs: set[str] = set()
        for row in rows:
            raw = row.get("name_value") or ""
            for name in raw.split("\n"):
                name = name.strip().lower()
                if not name or "*" in name or "@" in name:
                    continue
                if " " in name or "\t" in name:
                    continue
                subs.add(name)
        ordered = sorted(subs)
        return {"source": self.name, "available": True, "host": host,
                "subdomains": ordered, "count": len(ordered)}

    def close(self) -> None:
        self._client.close()


class VirusTotal(IntelSource):
    def __init__(self, api_key: str | None = None,
                 transport: httpx.BaseTransport | None = None):
        super().__init__(name="virustotal", available=bool(api_key))
        self.key = api_key
        self._client = httpx.Client(transport=transport, timeout=20.0) if transport else httpx.Client(timeout=20.0)

    def fetch(self, host: str) -> dict:
        if not self.available:
            return {"source": self.name, "available": False, "host": host}
        try:
            r = self._client.get(f"https://www.virustotal.com/api/v3/domains/{host}",
                                 headers={"x-apikey": self.key or ""})
            r.raise_for_status()
            data = r.json().get("data", {})
            stats = data.get("attributes", {}).get("last_analysis_stats", {})
            return {"source": self.name, "available": True, "host": host,
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless": stats.get("harmless", 0)}
        except Exception as exc:  # noqa: BLE001
            return {"source": self.name, "available": True, "host": host,
                    "error": str(exc)}

    def close(self) -> None:
        self._client.close()


class Shodan(IntelSource):
    def __init__(self, api_key: str | None = None,
                 transport: httpx.BaseTransport | None = None):
        super().__init__(name="shodan", available=bool(api_key))
        self.key = api_key
        self._client = httpx.Client(transport=transport, timeout=20.0) if transport else httpx.Client(timeout=20.0)

    def fetch(self, host: str) -> dict:
        if not self.available:
            return {"source": self.name, "available": False, "host": host}
        try:
            r = self._client.get(f"https://api.shodan.io/dns/domain/{host}",
                                 params={"key": self.key})
            r.raise_for_status()
            data = r.json()
            subs = [s.get("subdomain") for s in data.get("subdomains", [])]
            return {"source": self.name, "available": True, "host": host,
                    "subdomains": [f"{s}.{host}" for s in subs if s],
                    "open_ports": sorted({p for e in data.get("data", [])
                                          for p in e.get("ports", [])})}
        except Exception as exc:  # noqa: BLE001
            return {"source": self.name, "available": True, "host": host,
                    "error": str(exc)}

    def close(self) -> None:
        self._client.close()


class Censys(IntelSource):
    def __init__(self, api_id: str | None = None, secret: str | None = None,
                 transport: httpx.BaseTransport | None = None):
        super().__init__(name="censys", available=bool(api_id and secret))
        self.api_id = api_id
        self.secret = secret
        self._client = httpx.Client(transport=transport, timeout=20.0) if transport else httpx.Client(timeout=20.0)

    def fetch(self, host: str) -> dict:
        if not self.available:
            return {"source": self.name, "available": False, "host": host}
        try:
            r = self._client.get(
                f"https://search.censys.io/api/v2/hosts/{host}/search",
                auth=(self.api_id or "", self.secret or ""))
            r.raise_for_status()
            hits = r.json().get("result", {}).get("hits", [])
            return {"source": self.name, "available": True, "host": host,
                    "services": [h.get("service_name") for h in hits]}
        except Exception as exc:  # noqa: BLE001
            return {"source": self.name, "available": True, "host": host,
                    "error": str(exc)}

    def close(self) -> None:
        self._client.close()


class SecurityTrails(IntelSource):
    def __init__(self, api_key: str | None = None,
                 transport: httpx.BaseTransport | None = None):
        super().__init__(name="securitytrails", available=bool(api_key))
        self.key = api_key
        self._client = httpx.Client(transport=transport, timeout=20.0) if transport else httpx.Client(timeout=20.0)

    def fetch(self, host: str) -> dict:
        if not self.available:
            return {"source": self.name, "available": False, "host": host}
        try:
            r = self._client.get(f"https://api.securitytrails.com/v1/domain/{host}/subdomains",
                                 params={"children_only": "false"},
                                 headers={"APIKEY": self.key or ""})
            r.raise_for_status()
            subs = r.json().get("subdomains", [])
            return {"source": self.name, "available": True, "host": host,
                    "subdomains": [f"{s}.{host}" for s in subs]}
        except Exception as exc:  # noqa: BLE001
            return {"source": self.name, "available": True, "host": host,
                    "error": str(exc)}

    def close(self) -> None:
        self._client.close()


class Intel:
    """Aggregates opt-in sources with database-backed TTL caching."""

    def __init__(self, db=None, cfg: dict | None = None,
                 transport: httpx.BaseTransport | None = None,
                 ttl_seconds: int = 86400):
        self.db = db
        self.cfg = cfg or {}
        self.ttl = ttl_seconds
        self.sources: dict[str, IntelSource] = {
            "crtsh": CrtSh(transport),
            "virustotal": VirusTotal(self.cfg.get("virustotal_key"), transport),
            "shodan": Shodan(self.cfg.get("shodan_key"), transport),
            "censys": Censys(self.cfg.get("censys_id"), self.cfg.get("censys_secret"), transport),
            "securitytrails": SecurityTrails(self.cfg.get("securitytrails_key"), transport),
        }

    def enabled_sources(self) -> list[str]:
        return [name for name, s in self.sources.items() if s.available]

    def _cached(self, host: str, source: str) -> dict | None:
        if self.db is None:
            return None
        row = self.db.get_intel(host, source)
        if not row:
            return None
        fetched = datetime.fromisoformat(row["fetched_at"])
        if (datetime.now(timezone.utc) - fetched).total_seconds() > self.ttl:
            return None
        return row["data"]

    def fetch(self, host: str, source: str) -> dict:
        src = self.sources.get(source)
        if src is None:
            return {"source": source, "available": False, "host": host,
                    "error": "unknown source"}
        cached = self._cached(host, source)
        if cached is not None:
            return {**cached, "cached": True}
        data = src.fetch(host)
        if self.db is not None and data.get("available") and "error" not in data:
            self.db.cache_intel(host, source, data)
        return data

    def enumerate(self, host: str, sources: list[str] | None = None) -> dict:
        chosen = sources or self.enabled_sources()
        return {name: self.fetch(host, name) for name in chosen}

    def enrich(self, finding: dict) -> dict:
        host = finding.get("subdomain") or finding.get("final_target") or ""
        intel = self.enumerate(host)
        subs: set[str] = set()
        for res in intel.values():
            subs.update(res.get("subdomains", []))
        return {"host": host, "intel": intel,
                "related_subdomains": sorted(subs)}

    def close(self) -> None:
        for s in self.sources.values():
            try:
                s.close()  # type: ignore[attr-defined]
            except Exception:  # noqa: BLE001
                pass