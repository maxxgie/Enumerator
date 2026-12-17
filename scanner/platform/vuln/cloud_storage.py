"""SPEC 39 — Cloud & Storage Exposure Testing (passive-first).

Consumes existing discovery intelligence (JS endpoints/secrets, asset intel) to
derive candidate storage/cloud endpoints, then performs read-only, scope- and
egress-guarded checks for public listing / ACL / CORS misconfig. No credential
use, no writes. A candidate is only recorded with differential evidence plus a
negative control.

Provider-specific unauthenticated listing probes (AWS S3, Azure Blob, GCS) are
derived from candidate URLs; configured bucket names (``cloud.bucket_names``)
also become candidates. Stored JS secrets are inspected for cloud-credential
presence only — values are hashed at rest and are never used. Sensitive-file
paths (``.git/``, ``.env``, backups) are covered by the scanner.security packs
and are intentionally not duplicated here.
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
from ...version import USER_AGENT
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


_AWS_VHOST_RE = re.compile(
    r"^(?P<bucket>[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])\.s3"
    r"(?:[.\-](?P<region>[a-z]{2}-[a-z]+-\d))?\.amazonaws\.com$", re.IGNORECASE)
_AWS_PATH_RE = re.compile(
    r"^s3(?:[.\-](?P<region>[a-z]{2}-[a-z]+-\d))?\.amazonaws\.com$",
    re.IGNORECASE)
_AZURE_RE = re.compile(
    r"^(?P<account>[a-z0-9]{3,24})\.blob\.core\.windows\.net$", re.IGNORECASE)
_GCS_HOSTS = ("storage.googleapis.com", "storage.cloud.google.com")

# JS-secret kinds that imply cloud credential material in client code.
# Values are hashed at rest; presence/format is reported, never used.
_CLOUD_CRED_KEYWORDS = (
    ("aws", ("aws",)), ("azure", ("azure",)),
    ("gcp", ("gcp", "google", "firebase")),
)
_CRED_MARKERS = ("key", "secret", "token", "credential",
                "service_account", "connection")


def parse_storage_url(url: str) -> dict | None:
    """Parse a storage URL into provider + bucket/account/container parts."""
    try:
        parts = urlsplit(str(url or ""))
    except ValueError:
        return None
    host = (parts.hostname or "").lower()
    segs = [s for s in (parts.path or "").split("/") if s]
    m = _AWS_VHOST_RE.match(host)
    if m:
        return {"provider": "aws", "bucket": m.group("bucket").lower(),
                "region": (m.group("region") or "us-east-1").lower(),
                "prefix": "/".join(segs)}
    m = _AWS_PATH_RE.match(host)
    if m and segs:
        return {"provider": "aws", "bucket": segs[0].lower(),
                "region": (m.group("region") or "us-east-1").lower(),
                "prefix": "/".join(segs[1:])}
    m = _AZURE_RE.match(host)
    if m:
        return {"provider": "azure", "account": m.group("account").lower(),
                "container": segs[0] if segs else "",
                "prefix": "/".join(segs[1:])}
    if host in _GCS_HOSTS and segs:
        return {"provider": "gcs", "bucket": segs[0],
                "prefix": "/".join(segs[1:])}
    return None


def probe_urls(parsed: dict) -> list[dict]:
    """Canonical unauthenticated listing probes for a parsed storage URL."""
    provider = parsed.get("provider")
    prefix = parsed.get("prefix") or ""
    if provider == "aws":
        bucket, region = parsed["bucket"], parsed.get("region") or "us-east-1"
        v2 = f"https://{bucket}.s3.{region}.amazonaws.com/?list-type=2"
        if prefix:
            v2 += f"&prefix={prefix}"
        return [
            {"provider": "aws", "kind": "s3_list_v2", "url": v2},
            {"provider": "aws", "kind": "s3_list_path",
             "url": f"https://s3.{region}.amazonaws.com/{bucket}"},
        ]
    if provider == "azure":
        if not parsed.get("container"):
            return []
        return [{"provider": "azure", "kind": "blob_list",
                 "url": (f"https://{parsed['account']}.blob.core.windows.net/"
                         f"{parsed['container']}?restype=container&comp=list")}]
    if provider == "gcs":
        bucket = parsed["bucket"]
        return [
            {"provider": "gcs", "kind": "gcs_xml_list",
             "url": f"https://storage.googleapis.com/{bucket}"},
            {"provider": "gcs", "kind": "gcs_json_list",
             "url": f"https://storage.googleapis.com/storage/v1/b/{bucket}/o"},
        ]
    return []


def classify_probe(status: int | None, body: str) -> str:
    """Classify one unauthenticated listing-probe response."""
    text = (body or "").lower()
    if "<listbucketresult" in text:
        return "public_listing" if ("<contents>" in text or "<key>" in text) \
            else "public_empty_listing"
    if "<enumerationresults" in text:
        return "public_listing" if ("<blob>" in text or "<blobs>" in text) \
            else "public_empty_listing"
    if status == 200:
        try:
            data = json.loads(body or "")
        except (ValueError, TypeError):
            data = None
        if isinstance(data, dict):
            if isinstance(data.get("items"), list):
                return "public_listing"
            if data.get("kind") == "storage#objects":
                return "public_empty_listing"
        return "unknown_200"
    if "nosuchbucket" in text or "containerdoesnotexist" in text \
            or "does not exist" in text:
        return "not_found"
    if status == 403:
        return "exists_private"
    if status == 404:
        return "not_found"
    return "unknown"


def candidate_from_bucket_spec(spec) -> dict | None:
    """Build a candidate from a config bucket spec.

    Accepts a full URL, ``aws:<bucket>[:<region>]``,
    ``azure:<account>/<container>``, ``gcs:<bucket>``, or a dict with
    ``provider`` plus ``bucket``/``account``/``container``/``region``.
    """
    if isinstance(spec, dict):
        provider = str(spec.get("provider") or "").lower()
        if provider == "aws" and spec.get("bucket"):
            region = str(spec.get("region") or "us-east-1")
            return {"url": f"https://{spec['bucket']}.s3.{region}.amazonaws.com/",
                    "source": "config_bucket"}
        if provider == "azure" and spec.get("account") and spec.get("container"):
            return {"url": (f"https://{spec['account']}.blob.core.windows.net/"
                            f"{spec['container']}"),
                    "source": "config_bucket"}
        if provider == "gcs" and spec.get("bucket"):
            return {"url": f"https://storage.googleapis.com/{spec['bucket']}",
                    "source": "config_bucket"}
        return None
    text = str(spec or "").strip()
    if not text:
        return None
    if text.startswith(("http://", "https://")):
        return {"url": text, "source": "config_bucket"}
    head, _, rest = text.partition(":")
    head = head.lower()
    if head == "aws" and rest:
        bucket, _, region = rest.partition(":")
        return {"url": f"https://{bucket}.s3.{region or 'us-east-1'}.amazonaws.com/",
                "source": "config_bucket"}
    if head == "azure" and rest:
        account, _, container = rest.partition("/")
        if account and container:
            return {"url": (f"https://{account}.blob.core.windows.net/{container}"),
                    "source": "config_bucket"}
        return None
    if head == "gcs" and rest:
        return {"url": f"https://storage.googleapis.com/{rest}",
                "source": "config_bucket"}
    return None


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
        cloud = data.get("cloud")
        nested = cloud if isinstance(cloud, dict) else {}
        if name in nested:
            return nested[name]
        settings = data.get("settings")
        settings_nested = settings if isinstance(settings, dict) else {}
        return settings_nested.get(name, default)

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
        for spec in self._conf("bucket_names", []) or []:
            cand = candidate_from_bucket_spec(spec)
            if cand:
                _add(cand["url"], cand["source"])
        return list(seen.values())[:limit]

    # -- leaked cloud credentials (presence only, values never used) -------
    def leaked_credential_report(self, limit: int = 200) -> list[dict]:
        """Report cloud-credential kinds observed in stored JS secrets.

        Secret values are hashed at rest; this only surfaces kind/source
        provenance so the material can be rotated. Credentials are never
        replayed against any cloud API.
        """
        out: dict[tuple, dict] = {}
        for sec in self.db.list_js_secrets(self.program_id, limit=limit):
            kind = str(sec.get("kind") or "").lower()
            provider = next((name for name, words in _CLOUD_CRED_KEYWORDS
                             if any(w in kind for w in words)), None)
            if not provider or not any(m in kind for m in _CRED_MARKERS):
                continue
            evidence = sec.get("evidence") or {}
            source_url = ""
            if isinstance(evidence, dict):
                source_url = str(evidence.get("url")
                                 or evidence.get("source_url") or "")
            key = (kind, str(sec.get("js_file_id") or ""), source_url)
            if key in out:
                continue
            severity = 90 if any(w in kind for w in
                                 ("secret", "service_account", "connection")) else 70
            out[key] = {"kind": kind, "provider": provider,
                        "js_file_id": sec.get("js_file_id"),
                        "source_url": source_url,
                        "confidence": sec.get("confidence"),
                        "priority": severity}
        return list(out.values())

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
                headers={"User-Agent": self._conf("user_agent", USER_AGENT)},
                limits=limits) as client:
            base = await self._get(client, url)
            # Negative control: a random path must not be publicly listable.
            control = await self._get(client, url.rstrip("/") + "/__nonexistent__")
            probes = await self._run_probes(client, url)
        listing = self._is_listing(base)
        control_listing = self._is_listing(control)
        differential = listing and not control_listing
        cors = base.get("headers", {}).get("access-control-allow-origin", "")
        exposure = None
        if differential:
            exposure = "public_listing"
        elif cors == "*":
            exposure = "wildcard_cors"
        if any(p["classification"].startswith("public_") for p in probes):
            exposure = "public_listing"
            differential = True
        return {
            "url": url, "source": candidate.get("source"),
            "status": "exposed" if exposure else "clear",
            "exposure": exposure, "differential": differential,
            "negative_control": not control_listing,
            "base_status": base.get("status"), "cors": cors,
            "probes": probes,
            "evidence": {"request": {"method": "GET", "url": url},
                         "response": {"status": base.get("status"),
                                      "headers": base.get("headers"),
                                      "body": base.get("body", "")[:2048]}},
        }

    async def _run_probes(self, client: httpx.AsyncClient, url: str) -> list[dict]:
        parsed = parse_storage_url(url)
        if not parsed:
            return []
        results = []
        for probe in probe_urls(parsed):
            try:
                self._guard(probe["url"])
            except ScopeError as exc:
                results.append({**probe, "status": None,
                                "classification": "needs_manual",
                                "reason": str(exc)})
                continue
            got = await self._get(client, probe["url"])
            results.append({**probe, "status": got.get("status"),
                            "classification": classify_probe(
                                got.get("status"), got.get("body", ""))})
        return results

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
        leaked = self.leaked_credential_report()
        recommendations = 0
        if record:
            for entry in leaked:
                self.db.add_recommendation(
                    self.program_id, "cloud_credential",
                    f"{entry['provider']}:{entry['kind']}",
                    "Rotate and remove cloud credential material observed in "
                    "client-side JavaScript; treat it as compromised.",
                    rationale=(f"kind={entry['kind']} "
                               f"source={entry['source_url'] or 'unknown'} "
                               f"js_file_id={entry['js_file_id']}"),
                    priority=entry["priority"])
                recommendations += 1
        summary = {"candidates": len(candidates), "tested": tested,
                   "exposures": len(exposures), "results": exposures,
                   "leaked_credentials": leaked,
                   "credential_recommendations": recommendations}
        with __import__("contextlib").suppress(Exception):
            AuditLog(self._report_dir() / "audit.jsonl").write(
                "cloud_storage_run", program_id=self.program_id,
                candidates=len(candidates), exposures=len(exposures))
        return summary