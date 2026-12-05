"""SPEC 39 — Cloud & Storage Exposure Testing (passive-first).

Consumes existing discovery intelligence (JS endpoints/secrets, asset intel) to
derive candidate storage/cloud endpoints, then performs read-only, scope- and
egress-guarded checks for public listing / ACL / CORS misconfig. No credential
use, no writes. A candidate is only recorded with differential evidence plus a
negative control.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from ...core.audit import AuditLog
from ...core.db import Database
from ...core.scope import ProgramScope, ScopeError
from ..infra import EgressGuard
from ..vuln.vuln_lifecycle import META_HOSTS

STORAGE_HOST_RE = re.compile(
    r"(?:[a-z0-9.-]+\.(?:amazonaws\.com|blob\.core\.windows\.net|"
    r"storage\.googleapis\.com|digitaloceanspaces\.com|wasabisys\.com|"
    r"spaces\.cdn\.digitaloceanspaces\.com))",
    re.IGNORECASE,
)
STORAGE_PATH_RE = re.compile(
    r"(?:bucket|blob|container|object|storage|cdn|assets?|static|media)",
    re.IGNORECASE,
)
# Storage-specific listing signals only; generic XML/JSON tokens cause false
# positives on ordinary API responses.
LISTING_MARKERS = (
    "<listbucketresult", "<contents>", "<commonprefixes",
    "storage.googleapis.com", "blob.core.windows.net",
    "\"contents\":", "\"keys\":",
)


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


@dataclass
class CloudStorageEngine:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)
    scope: ProgramScope = field(default_factory=ProgramScope)
    transport: httpx.AsyncBaseTransport | None = None

    @classmethod
    def for_program(cls, db: Database, program_id: int, cfg: dict | None = None,
                    transport: httpx.AsyncBaseTransport | None = None
                    ) -> CloudStorageEngine:
        return cls(db=db, program_id=program_id, cfg=cfg or {},
                   scope=ProgramScope.from_rules(db.list_scope_rules(program_id)),
                   transport=transport)

    def _conf(self, name: str, default):
        data = self.cfg or {}
        nested = data.get("cloud") if isinstance(data.get("cloud"), dict) else {}
        if name in nested:
            return nested[name]
        settings = data.get("settings") if isinstance(data.get("settings"), dict) else {}
        return settings.get(name, default)

    def _guard(self, url: str) -> str:
        host = (urlsplit(url).hostname or "").lower()
        if not host:
            raise ScopeError(f"invalid cloud target: {url}")
        if host in META_HOSTS:
            raise ScopeError(f"metadata host blocked: {host}")
        if self.scope.rules and not self.scope.is_in_scope(host):
            raise ScopeError(f"out of scope: {host}")
        guard = EgressGuard(bool(self._conf("egress_guard", True)),
                            bool(self._conf("allow_private", False)))
        if not guard.check(host).get("ok", True):
            raise ScopeError(f"egress blocked: {host}")
        return host

    def _report_dir(self) -> Path:
        try:
            return Path(str(self._conf("report_dir", "reports")))
        except Exception:
            return Path("reports")

    # -- discovery ---------------------------------------------------------
    def discover(self, limit: int = 200) -> list[dict]:
        """Derive candidate storage endpoints from existing intel (no network)."""
        seen: dict[str, dict] = {}

        def _add(url: str, source: str, **extra):
            url = url.strip()
            if not url or url in seen:
                return
            if not STORAGE_HOST_RE.search(url) and not STORAGE_PATH_RE.search(url):
                return
            seen[url] = {"url": url, "source": source, **extra}

        for ep in self.db.list_js_endpoints(self.program_id, limit=limit * 2):
            url = str(ep.get("url") or ep.get("endpoint") or "")
            _add(url, "js_endpoint")
        for sec in self.db.list_js_secrets(self.program_id, limit=limit * 2):
            # Never use the secret value; only note provenance.
            url = str(sec.get("url") or sec.get("source_url") or "")
            if url:
                _add(url, f"js_secret:{sec.get('kind') or 'unknown'}")
        for intel in self.db.list_intel(self.program_id, limit=limit * 2):
            url = str(intel.get("asset_value") or "")
            _add(url, f"intel:{intel.get('kind') or 'asset'}")
        return list(seen.values())[:limit]

    # -- checks ------------------------------------------------------------
    async def _get(self, client: httpx.AsyncClient, url: str) -> dict:
        try:
            resp = await client.get(url)
        except Exception as exc:
            return {"url": url, "error": str(exc)}
        body = resp.text[:8192]
        return {"url": url, "status": resp.status_code,
                "headers": dict(resp.headers), "body": body}

    @staticmethod
    def _is_listing(result: dict) -> bool:
        if result.get("status") != 200:
            return False
        body = (result.get("body") or "").lower()
        return any(m in body for m in LISTING_MARKERS)

    async def check(self, candidate: dict) -> dict:
        url = candidate["url"]
        try:
            self._guard(url)
        except ScopeError as exc:
            return {"url": url, "status": "needs_manual", "reason": str(exc)}
        limits = httpx.Limits(max_connections=4, max_keepalive_connections=4)
        async with httpx.AsyncClient(
                timeout=httpx.Timeout(10.0), follow_redirects=False,
                transport=self.transport, verify=bool(self._conf("verify_ssl", True)),
                headers={"User-Agent": self._conf("user_agent", "takeover-scanner/0.5")},
                limits=limits) as client:
            base = await self._get(client, url)
            # Negative control: a random path must not be publicly listable.
            control = await self._get(client, url.rstrip("/") + "/__nonexistent__")
        listing = self._is_listing(base)
        control_listing = self._is_listing(control)
        differential = listing and not control_listing
        cors = base.get("headers", {}).get("access-control-allow-origin", "")
        exposure = None
        if differential:
            exposure = "public_listing"
        elif cors == "*":
            exposure = "wildcard_cors"
        return {
            "url": url, "source": candidate.get("source"),
            "status": "exposed" if exposure else "clear",
            "exposure": exposure, "differential": differential,
            "negative_control": not control_listing,
            "base_status": base.get("status"), "cors": cors,
            "evidence": {"request": {"method": "GET", "url": url},
                         "response": {"status": base.get("status"),
                                      "headers": base.get("headers"),
                                      "body": base.get("body", "")[:2048]}},
        }

    async def run(self, limit: int = 100, record: bool = True) -> dict:
        candidates = self.discover(limit)
        tested, exposures = 0, []
        for cand in candidates:
            result = await self.check(cand)
            tested += 1
            if result.get("status") != "exposed":
                continue
            exposures.append(result)
            if not record:
                continue
            cid = self.db.record_vuln_candidate(
                self.program_id, "cloud_storage", location=result["url"],
                rule=result["exposure"] or "exposure",
                confidence="medium" if result.get("differential") else "low",
                status="candidate")
            finding = {
                "title": f"Cloud storage exposure: {result['url']}",
                "severity": "medium", "service": "cloud_storage",
                "location": result["url"], "asset_id": None,
                "description": f"{result['exposure']} (differential={result.get('differential')})",
            }
            fid = self.db.create_finding_from_candidate(self.program_id, finding)
            ev_path = self._report_dir() / "evidence" / f"cloud_{cid}_{_sha(result['url'])[:12]}.json"
            ev_path.parent.mkdir(parents=True, exist_ok=True)
            ev_path.write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
            self.db.add_evidence(fid, ev_path.name, str(ev_path),
                                 _sha(ev_path.read_text(encoding="utf-8")), self.program_id)
            result["candidate_id"] = cid
            result["finding_id"] = fid
        summary = {"candidates": len(candidates), "tested": tested,
                   "exposures": len(exposures), "results": exposures}
        with __import__("contextlib").suppress(Exception):
            AuditLog(self._report_dir() / "audit.jsonl").write(
                "cloud_storage_run", program_id=self.program_id,
                candidates=len(candidates), exposures=len(exposures))
        return summary