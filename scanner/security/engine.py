"""Security Checks V2 engine.

Independent, database-backed security modules. Each module can run alone or as
part of a set, reuses recon assets, and emits standardized evidence, findings,
recommendations, and check results.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, cast

from ..core.db import Database


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _is_cert_error(exc: BaseException) -> bool:
    """True when ``exc`` is a TLS certificate verification failure."""
    import ssl

    if isinstance(exc, ssl.SSLCertVerificationError):
        return True
    text = str(exc).lower()
    return ("certificate verify failed" in text
            or "certificate_verify_failed" in text
            or "hostname mismatch" in text)


@dataclass
class SecurityContext:
    db: Database
    program_id: int
    root: str
    asset: str
    run_id: int
    scan_id: int
    transport: object | None = None
    timeout: float = 15.0
    verify_ssl: bool = True
    _response_cache: dict = field(default_factory=dict)
    identities: list = field(default_factory=list)
    identity_pool: Any | None = None
    primary_identity: Any | None = None
    explicit_checks: list = field(default_factory=list)

    async def client_for(self, identity, timeout: float | None = None,
                         extra_headers: dict | None = None,
                         follow_redirects: bool = True):
        """Create a client carrying ``identity`` (None = anonymous)."""
        if self.identity_pool is not None:
            return await self.identity_pool.client_for(
                identity, timeout=timeout or self.timeout,
                transport=self.transport, extra_headers=extra_headers,
                follow_redirects=follow_redirects, verify=self.verify_ssl)
        import httpx

        headers = dict(extra_headers or {})
        cookies = {}
        if identity is not None:
            if hasattr(identity, "auth_headers"):
                headers.update(identity.auth_headers(extra_headers))
            cookies = dict(getattr(identity, "cookies", {}) or {})
        return httpx.AsyncClient(timeout=timeout or self.timeout,
                                 follow_redirects=follow_redirects,
                                 headers=headers, cookies=cookies,
                                 verify=self.verify_ssl,
                                 transport=cast(Any, self.transport))

    def identity_by_name(self, name: str):
        for ident in self.identities:
            if getattr(ident, "name", None) == name:
                return ident
        return None

    def _existing_finding_titles(self, asset: str) -> set[str]:
        """Titles already reported for this asset/program (for dedup)."""
        titles: set[str] = set()
        for f in self.db.list_security_findings(
                program_id=self.program_id, asset=asset, limit=5000):
            t = (f.get("title") or "").strip().lower()
            if t:
                titles.add(t)
        return titles

    async def cached_get(self, client, url: str, identity_name: str = "anon"):
        """Fetch ``url`` once per scan, reusing stored crawl bodies.

        Returns an httpx.Response-like object with ``status_code``, ``text``,
        ``headers`` and ``content``. Never re-fetches a URL already persisted
        in ``web_urls``/``crawl_urls`` with a body, and never re-fetches within
        the same scan.
        """
        key = (identity_name, url)
        if key in self._response_cache:
            return self._response_cache[key]
        # Reuse any previously persisted body for this exact URL (anon only;
        # authenticated responses must never come from the crawl cache).
        if identity_name == "anon":
            for row in self.db.list_web_urls(self.program_id, limit=5000):
                if row.get("url") == url and row.get("body"):
                    resp = _CachedResponse(
                        int(row.get("status") or 200), row.get("body") or "",
                        row.get("headers") or {})
                    self._response_cache[key] = resp
                    return resp
            for row in self.db.list_crawl_urls(self.program_id, limit=5000):
                if row.get("url") == url and row.get("body"):
                    resp = _CachedResponse(
                        int(row.get("status") or 200), row.get("body") or "",
                        row.get("response_headers") or {})
                    self._response_cache[key] = resp
                    return resp
        import httpx
        try:
            r = await client.get(url)
        except httpx.RequestError as exc:
            resp = _CachedResponse(0, str(exc), {})
            self._response_cache[key] = resp
            return resp
        try:
            if identity_name == "anon":
                self.db.add_web_url(
                    self.program_id, url, "GET", r.status_code,
                    r.headers.get("content-type", ""), 0, [], [],
                    dict(r.headers), r.text or "", body=r.text or "")
        except Exception:
            pass
        resp = _CachedResponse(r.status_code, r.text or "", dict(r.headers))
        self._response_cache[key] = resp
        return resp


class _CachedResponse:
    def __init__(self, status_code: int, text: str, headers: dict):
        self.status_code = status_code
        self.text = text
        self.headers = headers
        self.content = text.encode("utf-8", "ignore")


@dataclass
class ModuleOutput:
    status: str = "unknown"
    score: int = 0
    details: dict = field(default_factory=dict)
    evidence: list[dict] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)
    recommendations: list[dict] = field(default_factory=list)


@dataclass
class SecurityModule:
    name: str
    description: str
    version: str
    dependencies: list[str]
    required_input: list[str]
    risk_category: str
    asset_types: list[str]
    runner: object


class SecurityEngine:
    def __init__(self, db: Database, program_id: int, root: str,
                 identity_pool=None):
        self.db = db
        self.program_id = program_id
        self.root = root
        self.identity_pool = identity_pool
        self._identities: list = []
        self._primary_identity = None
        self.modules = {m.name: m for m in self._default_modules()}
        self._register_defaults()

    def _resolve_identities(self, auth_profile_id=None, identity_names=None):
        if auth_profile_id is None and not identity_names:
            return [], self.identity_pool, None
        if self.identity_pool is None:
            from ..platform.auth.identity import IdentityPool

            self.identity_pool = IdentityPool(self.db, self.program_id)
        pool = self.identity_pool
        identities = pool.list_identities()
        if identity_names:
            wanted = set(identity_names)
            identities = [i for i in identities if i.name in wanted]
        if auth_profile_id is not None:
            auth_profile_id = int(auth_profile_id)
            matched = [i for i in identities
                       if i.profile_id == auth_profile_id
                       or i.legacy_id == auth_profile_id]
            if matched:
                identities = matched
            # auth_profile_id selects the primary; keep other identities
            # available for cross-identity checks (idor/csrf).
        primary = identities[0] if identities else None
        if auth_profile_id is not None and primary is not None:
            for ident in identities:
                if ident.profile_id == auth_profile_id or ident.legacy_id == auth_profile_id:
                    primary = ident
                    break
        return identities, pool, primary

    def _default_modules(self) -> list[SecurityModule]:
        from .modules import MODULES
        from .packs import MODULES as PACK_MODULES
        return list(MODULES) + list(PACK_MODULES)

    def _register_defaults(self) -> None:
        for m in self.modules.values():
            self.db.register_security_check(
                m.name, m.description, m.version, m.dependencies,
                m.required_input, m.risk_category, m.asset_types)
            for rule in getattr(m.runner, "rules", []):
                self.db.add_security_rule(m.name, rule["id"], rule["title"],
                                          rule.get("description", ""),
                                          rule.get("severity", "informational"),
                                          rule.get("remediation", ""),
                                          rule.get("cwe", ""),
                                          rule.get("cvss", ""),
                                          rule.get("references"))

    def list_modules(self) -> list[dict]:
        return self.db.list_security_checks()

    def status(self, check_name: str | None = None) -> list[dict]:
        return self.db.list_security_runs(self.program_id, self.root, check_name)

    def _assets(self) -> list[str]:
        rows = [t for t in self.db.list_targets(self.program_id)
                if t["type"] == "subdomain"]
        return [t["value"] for t in rows]

    async def run(self, check_names: list[str], assets: list[str] | None = None,
                  transport=None, force: bool = False,
                  auth_profile_id: int | None = None,
                  identity_names: list[str] | None = None,
                  explicit_checks: list[str] | None = None) -> list[dict]:
        self.db.ensure_program_active(self.program_id)
        explicit = list(explicit_checks or [])
        self._identities, self.identity_pool, self._primary_identity = \
            self._resolve_identities(auth_profile_id, identity_names)
        if self._primary_identity is not None and self.identity_pool is not None:
            try:
                await self.identity_pool.ensure_session(self._primary_identity)
            except Exception:
                pass
        names = check_names or list(self.modules)
        selected_assets = assets or self._assets()
        if not selected_assets:
            raise ValueError("no recon assets; run recon first")
        domain_id = self.db.upsert_domain(self.root)
        scan_id = self.db.record_scan(domain_id, {"total": len(selected_assets)},
                                      _now(), program_id=self.program_id)
        results = []
        for name in names:
            module = self.modules.get(name)
            if module is None:
                results.append({"check": name, "status": "failed",
                                "error": "unknown module"})
                continue
            for asset in selected_assets:
                existing = self.db.list_security_runs(
                    self.program_id, self.root, name)
                if (not force and existing
                        and any(r["asset"] == asset and r["status"] == "completed"
                                for r in existing)):
                    results.append({"check": name, "asset": asset,
                                    "status": "skipped"})
                    continue
                results.append(await self._run_one(module, asset, scan_id,
                                                   transport,
                                                   explicit_checks=explicit))
        return results

    async def _invoke(self, module: SecurityModule, ctx: SecurityContext,
                      asset: str, transport):
        """Run one module runner with a fresh client from ``ctx``."""
        if module.name == "misconfig-lifecycle":
            return await self._run_misconfig_lifecycle(ctx, asset, transport)
        client = await ctx.client_for(ctx.primary_identity)
        try:
            return await module.runner.run(ctx, client)  # type: ignore[attr-defined]
        finally:
            await client.aclose()

    async def _run_one(self, module: SecurityModule, asset: str, scan_id: int,
                       transport, explicit_checks: list[str] | None = None) -> dict:
        run_id = self.db.create_security_run(module.name, self.program_id,
                                             self.root, asset)
        ctx = SecurityContext(self.db, self.program_id, self.root, asset,
                              run_id, scan_id, transport,
                              identities=list(self._identities),
                              identity_pool=self.identity_pool,
                              primary_identity=self._primary_identity,
                              explicit_checks=list(explicit_checks or []))
        try:
            out = await self._invoke(module, ctx, asset, transport)
        except Exception as exc:
            # Hosts whose certificate does not cover the scanned name
            # (e.g. a www alias on a platform cert) fail TLS verification
            # before any check logic runs. Retry once with verification
            # disabled for this asset — TLS findings remain the tls
            # check's job — instead of marking the whole run failed.
            if not (ctx.verify_ssl and _is_cert_error(exc)):
                raise
            ctx.verify_ssl = False
            out = await self._invoke(module, ctx, asset, transport)
        try:
            evidence_ids = []
            for ev in out.evidence:
                evidence_ids.append(self.db.add_security_evidence(
                    run_id, module.name, asset, ev.get("url", ""),
                    ev.get("source", "security"), ev.get("description", ""),
                    ev.get("raw_data", ""), ev.get("parsed_data"),
                    ev.get("severity", "informational"),
                    int(ev.get("confidence", 50)),
                    program_id=self.program_id))
            finding_ids = []
            existing_titles = ctx._existing_finding_titles(asset)
            for f in out.findings:
                title_key = (f.get("title") or "").strip().lower()
                if title_key and title_key in existing_titles:
                    continue  # cross-module dedup: same finding already reported
                ev_idx = f.get("evidence_index", 0) or 0
                if not isinstance(ev_idx, int) or not 0 <= ev_idx < len(evidence_ids):
                    ev_idx = 0
                ev_id = evidence_ids[ev_idx] if evidence_ids else None
                endpoint = f.get("endpoint") or f.get("target") or f.get("url") or f"https://{asset}/"
                vuln_class = (f.get("class") or f.get("vuln_class")
                              or f.get("category") or module.name)
                payload = {
                    "subdomain": asset, "status": "vulnerable",
                    "title": f.get("title", ""),
                    "class": vuln_class, "vuln_class": vuln_class,
                    "service": f.get("service") or f.get("matched_service"),
                    "matched_service": f.get("matched_service") or f.get("service"),
                    "target": endpoint, "final_target": endpoint,
                    "endpoint": endpoint,
                    "severity": f.get("severity"),
                    "confidence": f.get("confidence", 50),
                    "cwe": f.get("cwe", ""), "cvss": f.get("cvss", ""),
                    "evidence": f.get("description", ""),
                    "description": f.get("description", ""),
                    "risk": {"severity": f.get("severity", "informational")},
                }
                existing_id = self.db.record_finding(scan_id, payload,
                                                     self.program_id)
                finding_ids.append(self.db.add_security_finding(
                    run_id, f.get("title") or vuln_class, asset, f.get("description", ""),
                    f.get("severity", "informational"),
                    int(f.get("confidence", 50)), endpoint,
                    ev_id, f.get("cwe", ""), f.get("cvss", ""),
                    f.get("remediation", ""), f.get("references"),
                    existing_id))
            for rec in out.recommendations:
                self.db.add_security_recommendation(
                    module.name, asset, rec["title"], rec.get("body", ""),
                    rec.get("priority", "medium"))
            self.db.add_check_result(run_id, module.name, asset, out.status,
                                     out.score, out.details)
            result = {"check": module.name, "asset": asset, "status": "completed",
                      "score": out.score, "evidence": len(evidence_ids),
                      "findings": len(finding_ids),
                      "details": out.details}
            self.db.update_security_run(run_id, "completed", 100, result)
            return result
        except Exception as exc:
            self.db.update_security_run(run_id, "failed", 0,
                                        {"error": str(exc)}, str(exc))
            return {"check": module.name, "asset": asset, "status": "failed",
                    "error": str(exc)}

    async def _run_misconfig_lifecycle(self, ctx: SecurityContext, asset: str,
                                       transport) -> ModuleOutput:
        """Run the Spec 40 misconfig lifecycle integration."""
        import httpx

        from .modules import MisconfigLifecycle

        base_url = f"https://{asset}"
        if transport is not None:
            async with httpx.AsyncClient(timeout=ctx.timeout,
                                         follow_redirects=True,
                                         verify=ctx.verify_ssl,
                                         transport=transport) as client:
                runner = MisconfigLifecycle(self.db, self.program_id, asset, client, base_url)
                return await runner.run()
        else:
            async with httpx.AsyncClient(timeout=ctx.timeout,
                                         follow_redirects=True,
                                         verify=ctx.verify_ssl) as client:
                runner = MisconfigLifecycle(self.db, self.program_id, asset, client, base_url)
                return await runner.run()


def run_security_checks(db: Database, program_id: int, root: str,
                        checks: list[str] | None = None,
                        assets: list[str] | None = None,
                        transport=None, force: bool = False,
                        auth_profile_id: int | None = None,
                        identity_names: list[str] | None = None,
                        explicit_checks: list[str] | None = None) -> list[dict]:
    engine = SecurityEngine(db, program_id, root)
    if explicit_checks is None:
        explicit_checks = list(checks) if checks else []
    return asyncio.run(engine.run(checks or list(engine.modules), assets,
                                  transport, force,
                                  auth_profile_id=auth_profile_id,
                                  identity_names=identity_names,
                                  explicit_checks=explicit_checks))