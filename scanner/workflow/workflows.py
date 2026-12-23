"""Concrete workflow modules.

Each runner persists to the shared Database/IntelStore and reuses existing
records whenever possible. Runners are intentionally small adapters over the
platform engines so the legacy full scan remains available.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import cast

from ..core.db import Database
from ..core.hostname import valid_hostname
from ..core.scope import ProgramScope
from ..platform.intel import IntelStore
from ..platform.intel.intelligence_engine import IntelligenceEngine
from ..verify.fingerprints import FingerprintDB
from .engine import ModuleSpec, WorkflowContext


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _targets(db: Database, program_id: int) -> list[dict]:
    return [t for t in db.list_targets(program_id) if t["type"] == "subdomain"]


def _targets_in_scope(db: Database, program_id: int, scope) -> list[dict]:
    """Return only in-scope subdomain targets."""
    if scope is None:
        return _targets(db, program_id)
    targets = _targets(db, program_id)
    return [t for t in targets if scope.is_in_scope(t["value"])]


async def recon(ctx: WorkflowContext) -> dict:
    db, pid = ctx.db, ctx.program_id
    print(
        f"DEBUG recon root={ctx.root!r} gui_root={ctx.cfg_dict.get('gui_root')!r}",
        flush=True,
    )
    root = str(ctx.cfg_dict.get("gui_root") or ctx.root).strip().lower().rstrip(".")
    existing = _targets(db, pid)
    if existing and not ctx.force:
        return {"skipped": True, "targets": len(existing), "reason": "targets exist"}
    from ..engine_ecosystem.recon_pipeline import ReconPipeline
    if ctx.scope is None:
        raise ValueError("scope is required for reconnaissance")
    pipeline = ReconPipeline(db, pid, ctx.cfg_dict)
    result = await pipeline.run([root], ctx.cfg_dict.get("recon_mode", "passive"))
    
    # Ingest recon results into intelligence engine
    from ..platform.intel.intelligence_engine import IntelligenceEngine
    intel = IntelligenceEngine(db, pid)
    targets = _targets(db, pid)
    for t in targets:
        intel.normalizer.normalize_dns_discovery(
            t["value"], [{"subdomain": t["value"], "confidence": 80}],
            source="recon")
    
    return result.to_dict(root)


async def crawl(ctx: WorkflowContext) -> dict:
    db, pid = ctx.db, ctx.program_id
    if db.list_crawl_jobs(pid) and not ctx.force:
        return {"skipped": True, "jobs": len(db.list_crawl_jobs(pid)),
                "reason": "crawl jobs exist"}
    from urllib.parse import urlparse

    from ..platform.crawl import CrawlEngine
    from ..platform.crawl.canonical import canonicalize
    from ..platform.crawl.engine import derive_entry_candidates
    if ctx.scope is None:
        raise ValueError("scope is required for crawling")
    engine = CrawlEngine(db=db, program_id=pid, scope=cast(ProgramScope, ctx.scope),
                         cfg=ctx.cfg_dict)
    cfg = ctx.cfg_dict if isinstance(ctx.cfg_dict, dict) else {}
    targets = _targets_in_scope(db, pid, ctx.scope)
    configured_entries = [str(p) for p in (cfg.get("crawl_app_entries") or [])]

    def _cfg_seeds(target) -> list[str]:
        seed = f"https://{target['value']}/"
        return [seed if p.startswith(("http://", "https://"))
                else seed.rstrip("/") + "/" + p.lstrip("/")
                for p in configured_entries]

    pages = js = jobs = 0
    job_ids: list[int] = []
    derived_all: list[str] = []

    async def _run_pass(target, identity_name, extra_seeds,
                        force_robots: bool = False) -> None:
        nonlocal pages, js, jobs
        seed = f"https://{target['value']}/"
        kwargs: dict = {"identity_name": identity_name,
                        "extra_seeds": extra_seeds or None}
        if force_robots:
            kwargs["allow_robots_blocked_seeds"] = True
        res = await engine.crawl(seed, **kwargs)
        pages += res.get("pages", 0)
        js += res.get("js_files", 0)
        jobs += 1
        if res.get("job_id"):
            job_ids.append(res["job_id"])

    identity_name = cfg.get("crawl_identity") or None
    if identity_name:
        auth_discovery = "configured"
        for target in targets:
            await _run_pass(target, identity_name, _cfg_seeds(target))
    else:
        auto_identity = bool(cfg.get("crawl_auto_identity", True))
        auth_discovery = "failed" if auto_identity else "disabled"
        # Pass 1 (anonymous): discover pages; recorded bodies are then
        # mined for app-entry links the crawler itself may have skipped
        # (robots.txt, depth, page budget) — e.g. a docs page linking to
        # the application launch path that robots disallows.
        for target in targets:
            await _run_pass(target, None, _cfg_seeds(target))
        if auto_identity:
            limit = int(cfg.get("crawl_entry_limit", 12) or 12)
            all_rows = db.list_crawl_urls(pid, limit=10000)
            crawled_canon = {canonicalize(r["url"]) for r in all_rows if r.get("url")}
            derived_by_host: dict[str, list[str]] = {}
            for target in targets:
                host = target["value"]
                rows = [r for r in all_rows
                        if (urlparse(r["url"]).hostname or "") == host]
                derived = derive_entry_candidates(rows, host=host, limit=limit)
                derived_by_host[host] = derived
                derived_all.extend(derived)
            # Disposable account: probe derived entry candidates first,
            # then conventional paths (best-effort, never fatal).
            try:
                from ..platform.auth.identity import IdentityPool

                pool = IdentityPool(db, pid)
                for target in targets:
                    ident = await pool.ensure_disposable_identity(
                        f"https://{target['value']}/", scope=ctx.scope,
                        transport=getattr(engine, "transport", None),
                        entry_candidates=derived_by_host.get(target["value"], []))
                    if ident is not None:
                        identity_name = ident.name
                        auth_discovery = "disposable"
                        break
            except Exception:
                auth_discovery = "failed"
            # Pass 2: authenticated (when an identity was obtained) and/or
            # seeded with linked-but-uncrawled entries. Entry seeds may
            # bypass robots.txt politeness (scope still enforced, bypass
            # audit-logged by the engine); disable with
            # crawl_entry_override_robots=false.
            override_robots = bool(cfg.get("crawl_entry_override_robots", True))
            for target in targets:
                host = target["value"]
                fresh = [u for u in derived_by_host.get(host, [])
                         if canonicalize(u) not in crawled_canon]
                if identity_name is None and not fresh:
                    continue
                seeds = list(dict.fromkeys(_cfg_seeds(target) + fresh))
                await _run_pass(target, identity_name, seeds,
                                force_robots=override_robots)

    # Ingest the actual crawled rows (pages/forms) into the intelligence
    # layer. (Previously integer stats were passed where row lists were
    # expected, crashing with "'int' object is not iterable".)
    from ..platform.intel.intelligence_engine import IntelligenceEngine
    intel = IntelligenceEngine(db, pid)
    all_urls = db.list_crawl_urls(pid, limit=10000)
    for target in targets:
        host = target["value"]
        page_rows = [{"url": u["url"], "status": u.get("status"),
                      "method": u.get("method", "GET")}
                     for u in all_urls
                     if (urlparse(u["url"]).hostname or "") == host]
        form_rows = []
        for job_id in job_ids:
            if any(u.get("job_id") == job_id for u in page_rows):
                form_rows += db.list_crawl_forms(pid, job_id, limit=10000)
        intel.normalizer.normalize_crawl_result(
            host, {"pages": page_rows, "forms": form_rows}, source="crawler")

    return {"pages": pages, "js_files": js, "jobs": jobs,
            "identity": identity_name, "auth_discovery": auth_discovery,
            "entry_seeds": derived_all,
            "urls": len(db.list_crawl_urls(pid))}


async def network(ctx: WorkflowContext) -> dict:
    db, pid = ctx.db, ctx.program_id
    if db.list_network_assets(pid) and not ctx.force:
        return {"skipped": True, "assets": len(db.list_network_assets(pid)),
                "reason": "network assets exist"}
    from ..platform.recon import NetworkEngine
    engine = NetworkEngine.for_program(db, pid, ctx.cfg_dict)
    targets = _targets_in_scope(db, pid, ctx.scope)
    from ..core.scope import ScopeError
    collected = 0
    scope_skipped = 0
    for target in targets:
        try:
            await engine.collect(target["value"])
        except ScopeError:
            scope_skipped += 1
            continue
        collected += 1

    # Ingest network data into intelligence engine (rows, not counts)
    from ..platform.intel.intelligence_engine import IntelligenceEngine
    intel = IntelligenceEngine(db, pid)
    for target in targets:
        intel.normalizer.normalize_network_scan(target["value"], {
            "services": db.list_network_services(pid, target["value"]),
            "ports": db.list_port_observations(pid, target["value"]),
        }, source="network")

    return {"assets": len(db.list_network_assets(pid)),
            "ports": len(db.list_port_observations(pid)),
            "collected": collected, "scope_skipped": scope_skipped}


async def email(ctx: WorkflowContext) -> dict:
    db, pid, root = ctx.db, ctx.program_id, ctx.root
    if db.list_email_infrastructure(pid) and not ctx.force:
        return {"skipped": True,
                "domains": len(db.list_email_infrastructure(pid)),
                "reason": "email infrastructure exists"}
    from ..platform.recon import EmailIntelligenceEngine
    cfg = dict(ctx.cfg_dict)
    _dns_timeout = cfg.get("email_dns_timeout", cfg.get("dns_timeout", 3.0))
    cfg.setdefault("dns_timeout",
                   float(_dns_timeout) if _dns_timeout is not None else 3.0)
    engine = EmailIntelligenceEngine.for_program(db, pid, cfg)

    root = root.lower().rstrip(".")
    all_candidates = {root}
    for target in db.list_targets(pid):
        if target.get("type") in ("domain", "subdomain"):
            all_candidates.add(target["value"].lower().rstrip("."))
    # Drop crawled asset filenames / URLs that were ingested as "subdomains".
    all_candidates = {c for c in all_candidates if valid_hostname(c)}
    all_candidates.add(root)

    # Filter by scope if available
    if ctx.scope is not None:
        all_candidates = {c for c in all_candidates if ctx.scope.is_in_scope(c)}

    if cfg.get("email_collect_subdomains", False):
        candidates = set(all_candidates)
        mode = "subdomains"
    else:
        # Apex domains only: a candidate that is not a subdomain of another.
        # Mail routing (MX/SPF/DMARC) is an org-level property, so collecting
        # it once per apex avoids ~N redundant, slow lookups per subdomain.
        candidates = {
            c for c in all_candidates
            if not any(other != c and c.endswith("." + other)
                       for other in all_candidates)
        }
        candidates.add(root)
        mode = "apex"

    max_domains = int(cfg.get("email_max_domains", 50))
    ordered = sorted(candidates)[:max_domains]
    concurrency = max(1, int(cfg.get("email_concurrency", 8)))
    sem = asyncio.Semaphore(concurrency)

    async def one(domain: str) -> dict:
        async with sem:
            try:
                return await engine.collect(domain)
            except Exception as exc:  # isolate per-domain failures
                return {"domain": domain, "error": str(exc)}

    results = await asyncio.gather(*(one(d) for d in ordered))
    collected = sum(1 for r in results if "error" not in r)
    failed = [r["domain"] for r in results if "error" in r]
    return {"domains": len(db.list_email_infrastructure(pid)),
            "findings": len(db.list_mail_security_findings(pid)),
            "collected": collected, "candidates": len(ordered),
            "failed": failed, "mode": mode}


async def web(ctx: WorkflowContext) -> dict:
    db, pid = ctx.db, ctx.program_id
    if db.list_robots_entries(pid) and not ctx.force:
        return {"skipped": True, "robots": len(db.list_robots_entries(pid)),
                "reason": "web content facts exist"}
    from ..platform.recon import WebContentIntelligenceEngine
    engine = WebContentIntelligenceEngine.for_program(db, pid, ctx.cfg_dict)
    targets = _targets_in_scope(db, pid, ctx.scope)
    collected = 0
    for target in targets:
        await engine.collect(target["value"])
        collected += 1
    return {"robots": len(db.list_robots_entries(pid)),
            "sitemap": len(db.list_sitemap_urls(pid)),
            "parameters": len(db.list_web_parameters(pid)),
            "technologies": len(db.list_technology_stacks(pid)),
            "collected": collected}


async def intelligence(ctx: WorkflowContext) -> dict:
    db, pid = ctx.db, ctx.program_id
    engine = IntelligenceEngine(db, pid)

    # Ingest stored recon/crawl data into the intelligence layer using the
    # real rows (empty placeholder dicts previously produced empty-value
    # assets and masked the underlying extra_data/MetaData crash).
    targets = _targets_in_scope(db, pid, ctx.scope)
    for t in targets:
        engine.normalizer.normalize_dns_discovery(
            t["value"], [{"subdomain": t["value"], "confidence": 80}],
            source="recon")
    try:
        tech_rows = db.list_technology_stacks(pid)
    except Exception:
        tech_rows = []
    for row in tech_rows or []:
        host = (row.get("asset_value") or row.get("host") or row.get("asset")
                or (targets[0]["value"] if targets else ""))
        if host:
            engine.normalizer.normalize_technology(host, {
                "name": row.get("name") or row.get("technology") or "",
                "category": row.get("category", ""),
                "confidence": row.get("confidence", 50),
            }, source="tech_detector")
    from urllib.parse import urlparse

    pages_by_host: dict[str, list[dict]] = {}
    for u in db.list_crawl_urls(pid, limit=10000):
        host = urlparse(u.get("url", "")).hostname or ""
        if host:
            pages_by_host.setdefault(host, []).append(
                {"url": u["url"], "status": u.get("status"),
                 "method": u.get("method", "GET")})
    for host, page_rows in pages_by_host.items():
        engine.normalizer.normalize_crawl_result(
            host, {"pages": page_rows}, source="crawler")

    # Phase 5: correlate the shared knowledge model through the
    # platform intelligence layer (relationships, hypotheses).
    correlation = {}
    try:
        from ..platform.contracts.intelligence import IntelligenceCorrelator

        correlation = IntelligenceCorrelator(db).correlate_snapshot(pid)
    except Exception:
        correlation = {}

    # Score all assets
    scores = engine.scorer.score_all_assets()
    
    # Create snapshot
    snapshot_id = engine.change_detector.create_snapshot(
        name=f"intelligence-run-{_now()}",
        description="Intelligence workflow run"
    )
    
    return {
        "scored": len(scores),
        "correlated_assets": correlation.get("assets", 0),
        "correlation_relationships": correlation.get("relationships", 0),
        "correlation_hypotheses": correlation.get("hypotheses", 0),
        "graph": engine.graph.export("json"),
        "changes": engine.change_detector.get_changes(snapshot_id),
        "summary": engine.get_intelligence_summary()
    }


def _record_from_target(db: Database, target: dict) -> dict:
    value = target["value"]
    rows = db.list_dns(value)
    chain, a, aaaa = [], [], []
    for r in rows:
        if r["record_type"] == "CNAME":
            chain.append(r["value"])
        elif r["record_type"] == "A":
            a.append(r["value"])
        elif r["record_type"] == "AAAA":
            aaaa.append(r["value"])
    meta = target.get("metadata") or {}
    return {"host": value, "cname_chain": chain,
            "final_target": chain[-1] if chain else None,
            "a_records": a, "aaaa_records": aaaa,
            "wildcard": bool(meta.get("wildcard"))}


async def takeover(ctx: WorkflowContext) -> dict:
    db, pid, root = ctx.db, ctx.program_id, ctx.root
    db.ensure_program_active(pid)
    targets = _targets(db, pid)
    if not targets:
        raise ValueError("no recon targets; run recon first")
    from ..risk import risk as risk_mod
    from ..verify.proof import ProofEngine
    from ..verify.verifier import Verifier
    records = [_record_from_target(db, t) for t in targets]
    domain_id = db.upsert_domain(root)
    scan_id = db.record_scan(domain_id, {"total": len(records)}, _now(),
                             program_id=pid)
    verifier = Verifier(ctx.cfg_dict, cast(FingerprintDB, ctx.fpdb), ctx.audit, ctx.metrics)
    results = await verifier.run(records)
    proof = ProofEngine()
    for r in results:
        p = proof.evaluate(r, r.get("validation"))
        r["proof"] = {"level": p.level, "score": p.score, "reasons": p.reasons}
    risk_mod.enrich(results)
    store = IntelStore.for_program(db, pid)
    store.ingest_scan(root, results, source="takeover")
    confirmed = 0
    for r in results:
        if r["status"] in ("vulnerable", "needs_manual_verification"):
            db.record_finding(scan_id, r, pid)
        if r["status"] == "vulnerable":
            confirmed += 1
    return {"scan_id": scan_id, "checked": len(results), "confirmed": confirmed,
            "findings": len(db.list_findings())}


SECURITY_CHECKS = ["headers", "tls", "cors", "csp", "info"]


async def security_legacy(ctx: WorkflowContext) -> dict:
    db, pid = ctx.db, ctx.program_id
    db.ensure_program_active(pid)
    checks = ctx.checks or SECURITY_CHECKS
    if db.list_intel(pid, kind="security") and not ctx.force:
        return {"skipped": True, "reason": "security records exist"}
    import httpx

    from ..verify import tls
    targets = _targets(db, pid)
    domain_id = db.upsert_domain(ctx.root)
    scan_id = db.record_scan(domain_id, {"total": len(targets)}, _now(),
                             program_id=pid)
    found = 0
    async with httpx.AsyncClient(timeout=15.0, follow_redirects=True) as client:
        for t in targets:
            host = t["value"]
            try:
                r = await client.get(f"https://{host}/")
            except Exception as exc:
                db.record_intel(pid, host, "security", "security", 20,
                                {"check": "http", "error": str(exc)})
                continue
            headers = {k.lower(): v for k, v in r.headers.items()}
            if "headers" in checks:
                missing = [h for h in ("strict-transport-security", "x-frame-options",
                                       "x-content-type-options")
                           if h not in headers]
                if missing:
                    found += 1
                    db.record_intel(pid, host, "security", "security", 60,
                                    {"check": "headers", "missing": missing})
            if "cors" in checks and headers.get("access-control-allow-origin") == "*":
                found += 1
                db.record_intel(pid, host, "security", "security", 70,
                                {"check": "cors", "wildcard": True})
            if "csp" in checks:
                csp = headers.get("content-security-policy", "")
                if not csp or "unsafe-inline" in csp:
                    found += 1
                    db.record_intel(pid, host, "security", "security", 50,
                                    {"check": "csp", "value": csp})
            if "info" in checks and headers.get("server"):
                found += 1
                db.record_intel(pid, host, "security", "security", 30,
                                {"check": "info", "server": headers["server"]})
            if "tls" in checks:
                cert = await __import__("asyncio").to_thread(tls.analyze, host, 10.0)
                if cert.get("ok"):
                    db.record_intel(pid, host, "security", "security", 40,
                                    {"check": "tls", "cert": cert})
    return {"scan_id": scan_id, "checks": checks, "findings": found}


async def mobile(ctx: WorkflowContext) -> dict:
    """Analyze configured APKs into shared knowledge, endpoints and findings.

    Config keys: ``mobile_apk_paths`` (list, or newline string from the GUI),
    ``mobile_apk``/``apk_path`` (single), ``mobile_verify_hosts`` (bool —
    assetlinks/AASA checks, needs network), ``mobile_pull_packages`` (list of
    package names to pull via ADB first), ``mobile_adb_serial``,
    ``mobile_pull_dir``.
    """
    db, pid = ctx.db, ctx.program_id
    cfg = ctx.cfg_dict if isinstance(ctx.cfg_dict, dict) else {}

    def _as_list(value) -> list:
        if isinstance(value, str):
            return [line.strip() for line in value.splitlines() if line.strip()]
        return list(value or [])

    paths = _as_list(cfg.get("mobile_apk_paths"))
    single = cfg.get("mobile_apk") or cfg.get("apk_path")
    if single:
        paths.insert(0, str(single))
    pulled: list[str] = []
    pull_errors: list[str] = []
    pull_packages = _as_list(cfg.get("mobile_pull_packages"))
    if pull_packages:
        import tempfile

        from ..platform.mobile import pull_apk

        out_dir = str(cfg.get("mobile_pull_dir") or tempfile.mkdtemp(prefix="enumerator-pull-"))
        for pkg in pull_packages:
            result = pull_apk(
                pkg, out_dir, serial=str(cfg.get("mobile_adb_serial") or "")
            )
            if result.get("error"):
                pull_errors.append(f"{pkg}: {result['error']}")
            pulled.extend(result.get("pulled") or [])
        paths.extend(pulled)
    if not paths:
        reason = "no mobile_apk_paths configured"
        if pull_packages:
            reason = "ADB pull produced no APKs"
        return {
            "skipped": True,
            "reason": reason,
            "pull_errors": pull_errors,
        }
    from ..platform.mobile import MobileEngine

    verify_hosts = bool(cfg.get("mobile_verify_hosts"))
    engine = MobileEngine.for_program(db, pid)
    results = []
    for apk_path in paths:
        try:
            results.append(
                engine.analyze_apk(str(apk_path), verify_hosts=verify_hosts)
            )
        except Exception as exc:
            results.append({"path": str(apk_path), "error": str(exc)})
    analyzed = [r for r in results if "package_name" in r]
    return {
        "analyzed": len(analyzed),
        "packages": [r["package_name"] for r in analyzed],
        "endpoints": sum(r["counts"]["endpoints"] for r in analyzed),
        "hosts": sum(r["counts"]["hosts"] for r in analyzed),
        "observations": sum(len(r["observations"]) for r in analyzed),
        "promoted": sum(len(r["promoted"]) for r in analyzed),
        "pulled": pulled,
        "pull_errors": pull_errors,
        "verify_hosts": verify_hosts,
        "results": [
            {"package_name": r.get("package_name"), "path": r.get("path"),
             "error": r.get("error"), "counts": r.get("counts")} for r in results],
    }


async def reporting(ctx: WorkflowContext) -> dict:
    db, _pid, root = ctx.db, ctx.program_id, ctx.root
    from ..reporting.report import Report
    findings = db.list_findings(limit=1000, program_id=_pid)
    results = [{
        "subdomain": f.get("subdomain") or f.get("target") or root,
        "service": f.get("service"),
        # Report templates / save() key on matched_service (takeover shape);
        # hunt security findings carry class/title instead.
        "matched_service": (f.get("matched_service") or f.get("service")
                            or f.get("class") or f.get("title")),
        "title": f.get("title"), "class": f.get("class"),
        "vuln_class": f.get("class"),
        "status": f.get("status") or "vulnerable",
        "final_target": f.get("target") or f.get("final_target"),
        "confidence": f.get("confidence"), "http_status": f.get("http_status"),
        "evidence": f.get("evidence") or "",
        "risk": {"severity": f.get("severity", "informational")},
        "proof": {"level": "confirmed" if f.get("status") == "vulnerable" else "probable",
                  "score": 0},
        "validation": {},
    } for f in findings]
    out = ctx.output_dir or "reports"
    saved = Report(out).save([root], results, 0.0)
    from ..reporting import web
    dash = web.save(db, str(__import__("pathlib").Path(out) / "dashboard.html"))
    return {"reports": saved, "dashboard": dash, "findings": len(findings)}


async def parameters(ctx: WorkflowContext) -> dict:
    db, pid = ctx.db, ctx.program_id
    from ..platform.intel import ParameterIntelligenceEngine
    engine = ParameterIntelligenceEngine.for_program(db, pid, ctx.cfg_dict)
    stats = engine.run()
    return {"collected": stats.get("collected", 0),
            "total": stats.get("total", 0),
            "by_risk": stats.get("by_risk", {}),
            "findings_created": stats.get("findings_created", 0)}


async def security(ctx: WorkflowContext) -> dict:
    from ..security.engine import SecurityEngine
    db, pid = ctx.db, ctx.program_id
    if db.list_security_runs(pid, ctx.root) and not ctx.force:
        return {"skipped": True, "reason": "security runs exist"}
    checks = ctx.checks or None
    engine = SecurityEngine(db, pid, ctx.root)
    results = await engine.run(checks or list(engine.modules), None, None, ctx.force,
                               explicit_checks=list(ctx.checks or []))
    return {"runs": len(results), "checks": checks or "all",
            "findings": len(db.list_security_findings()),
            "evidence": len(db.list_security_evidence())}


async def api_discover(ctx: WorkflowContext) -> dict:
    """Discover API endpoints from already-collected crawl/JS data (offline)."""
    db, pid = ctx.db, ctx.program_id
    from ..platform.vuln import ApiTestingEngine
    engine = ApiTestingEngine.for_program(db, pid, ctx.cfg_dict)
    out = engine.discover()
    
    # Ingest API endpoints into intelligence engine
    from ..platform.intel.intelligence_engine import IntelligenceEngine
    intel = IntelligenceEngine(db, pid)
    # The discover method returns a dict with counts, we need to fetch actual endpoints
    if isinstance(out, dict) and "endpoints" in out:
        endpoints = engine.db.list_api_endpoints(pid, limit=5000)
        for ep in endpoints:
            intel.normalizer.normalize_api_endpoint(ep.get("host", ""), ep, source="api_discovery")
    
    if isinstance(out, dict):
        return out
    return {"discovered": len(out or [])}


async def access_map(ctx: WorkflowContext) -> dict:
    """Run real cross-identity access tests when ≥2 identities exist,
    then rebuild the role/endpoint permission matrix from results."""
    from ..platform.vuln import AccessTestingEngine
    engine = AccessTestingEngine.for_program(ctx.db, ctx.program_id,
                                             ctx.cfg_dict)
    results: dict = {}
    try:
        from ..platform.auth.identity import IdentityPool

        names = [i.name for i in IdentityPool(ctx.db, ctx.program_id).list_identities()]
    except Exception:
        names = []
    if len(names) >= 2:
        for kind in ("idor", "bola", "vertical"):
            out = await engine.run_tests(kind, authorized=True,
                                         profile_names=names, limit=50)
            results[kind] = {"candidate": out.get("candidate", 0),
                             "negative": out.get("negative", 0),
                             "skipped": out.get("skipped", 0)}
        promoted = engine.promote_candidates(limit=100)
        results["promoted"] = len(promoted.get("promoted") or [])
    rebuilt = engine.rebuild_permission_map()
    return {"tests": results, "profiles": names, **rebuilt}


async def http_analyze(ctx: WorkflowContext) -> dict:
    """Analyze HTTP observations for the latest crawl job (offline)."""
    db, pid = ctx.db, ctx.program_id
    jobs = db.list_crawl_jobs(pid)
    if not jobs:
        return {"skipped": True, "reason": "no crawl jobs"}
    from ..platform.recon import HttpAnalysisEngine
    engine = HttpAnalysisEngine.for_program(db, pid, ctx.cfg_dict)
    result = engine.run(int(jobs[0]["id"]))
    
    # Ingest HTTP observations into intelligence engine
    from ..platform.intel.intelligence_engine import IntelligenceEngine
    intel = IntelligenceEngine(db, pid)
    for target in _targets_in_scope(db, pid, ctx.scope):
        intel.normalizer.normalize_http_response(target["value"], result, source="http")
    
    return result


async def js_analyze(ctx: WorkflowContext) -> dict:
    """Analyze collected JavaScript for the latest crawl job (offline)."""
    db, pid = ctx.db, ctx.program_id
    jobs = db.list_crawl_jobs(pid)
    if not jobs:
        return {"skipped": True, "reason": "no crawl jobs"}
    from ..platform.intel import JsAnalyzer
    engine = JsAnalyzer.for_program(db, pid, ctx.cfg_dict)
    result = engine.run(int(jobs[0]["id"]))
    
    # Ingest JS analysis into intelligence engine
    from ..platform.intel.intelligence_engine import IntelligenceEngine
    intel = IntelligenceEngine(db, pid)
    for target in _targets_in_scope(db, pid, ctx.scope):
        intel.normalizer.normalize_js_analysis(target["value"], result, source="js_analyzer")
    
    return result


async def auth_analyze(ctx: WorkflowContext) -> dict:
    """Analyze every captured authentication flow (offline, batch-safe)."""
    db, pid = ctx.db, ctx.program_id
    flows = db.list_auth_flows(pid)
    if not flows:
        return {"skipped": True, "reason": "no auth flows"}
    from ..platform.vuln import AuthSecurityEngine
    engine = AuthSecurityEngine.for_program(db, pid, ctx.cfg_dict)
    analyzed = 0
    candidates = 0
    for flow in flows:
        out = engine.analyze_flow(int(flow["id"]))
        analyzed += 1
        candidates += int(out.get("candidate", 0))
    return {"analyzed": analyzed, "candidates": candidates}


async def validate(ctx: WorkflowContext) -> dict:
    """Aggregate validation state for stored candidates (offline)."""
    from ..platform.vuln import ValidationEngine
    engine = ValidationEngine.for_program(ctx.db, ctx.program_id, ctx.cfg_dict,
                                          scope=getattr(ctx, "scope", None))
    out = engine.validate_run()
    return {"count": out.get("count", 0)}


async def active_confirm(ctx: WorkflowContext) -> dict:
    """Actively confirm injection candidates.

    Sends real payloads to discovered parameters and confirms each hit with a
    differential baseline, a negative control and (when configured) an
    out-of-band marker callback. Scope is enforced inside the engine
    (``_guard_url`` / ``Scope.is_in_scope``) and the payload level defaults to
    ``safe``. Confirmed candidates are persisted with evidence and payloads,
    then immediately re-validated through ``ValidationEngine`` (replaying the
    stored request shape) so reproduced candidates are promoted to findings
    in the same run instead of sitting unpromoted until a manual CLI call.
    Disable the promotion leg with ``active_confirm_validate=false``.
    """
    import asyncio as _asyncio

    from ..platform.vuln import VulnResearchEngine
    db, pid = ctx.db, ctx.program_id
    settings = ctx.cfg_dict.get("settings", {}) if isinstance(ctx.cfg_dict, dict) else {}
    limit = int(settings.get("active_limit", 100))
    engine = VulnResearchEngine.for_program(db, pid, ctx.cfg_dict,
                                            scope=getattr(ctx, "scope", None))
    out = await _asyncio.to_thread(engine.audit_discovered, limit=limit)
    candidates = db.list_vuln_candidates(pid, None, None, 1000)
    confirmed = sum(1 for c in candidates
                    if str(c.get("status", "")).lower() in ("confirmed", "vulnerable"))
    promoted = 0
    validated = 0
    if settings.get("active_confirm_validate", True) \
            and settings.get("enable_validation", True):
        from ..platform.vuln import ValidationEngine
        validator = ValidationEngine.for_program(db, pid, ctx.cfg_dict,
                                                 scope=getattr(ctx, "scope", None))
        seen_ids: set[int] = set()
        for result in out.get("results") or []:
            for cand in result.get("candidates") or []:
                cid = cand.get("candidate_id")
                if not cid or int(cid) in seen_ids:
                    continue
                seen_ids.add(int(cid))
                try:
                    vout = await _asyncio.to_thread(
                        validator.validate_candidate, int(cid))
                except Exception:
                    continue
                validated += 1
                if vout.get("finding_id"):
                    promoted += 1
    findings = db.list_findings(limit=1000, program_id=pid)
    return {"discovered": out.get("discovered", 0),
            "skipped": out.get("skipped", 0),
            "candidates": len(candidates), "confirmed": confirmed,
            "validated": validated, "promoted": promoted,
            "findings": len(findings)}


async def research(ctx: WorkflowContext) -> dict:
    """Build endpoint profiles, hypotheses, plans and recommendations.

    Offline reasoning over stored crawl/API/parameter data: classifies
    endpoints, generates security hypotheses, persistence-checks them
    as planned steps against the existing engines, and records
    prioritised recommendations. Sends no requests.
    """
    from ..platform.vuln import ResearchAssistant
    engine = ResearchAssistant.for_program(ctx.db, ctx.program_id,
                                           ctx.cfg_dict)
    out = engine.build_all()
    return {"profiles_built": out.get("profiles_built", 0),
            "hypotheses": out.get("hypotheses", 0),
            "recommendations": out.get("recommendations", 0),
            "auth_gaps": out.get("auth_gaps", []),
            "by_risk": out.get("by_risk", {})}


async def adaptive_reasoning(ctx: WorkflowContext) -> dict:
    """Run one adaptive-reasoning cycle over stored research data.

    Stages findings, transitions hypotheses, closes resolved
    recommendations, records idempotent learning and ranks next
    actions (all persisted only when ``adaptive_record`` is set in
    config; otherwise a dry-run computation). Sends no requests.
    """
    from ..platform.vuln import AdaptiveReasoningEngine
    engine = AdaptiveReasoningEngine.for_program(ctx.db, ctx.program_id,
                                                 ctx.cfg_dict)
    out = engine.run_cycle(
        record=bool(ctx.cfg_dict.get("adaptive_record")),
        limit=int(ctx.cfg_dict.get("adaptive_limit") or 20),
        finding_limit=int(ctx.cfg_dict.get("adaptive_findings") or 100))
    return {"staged": len(out["stages"]),
            "transitions": len(out["transitions"]),
            "closed_recommendations": len(out["closed_recommendations"]),
            "ranked": out["ranked"][:5],
            "next_actions": out["next_actions"][:5],
            "recorded": bool(ctx.cfg_dict.get("adaptive_record"))}


async def deep_assessment(ctx: WorkflowContext) -> dict:
    """Trust-boundary and application-flow reasoning over stored profiles.

    Classifies every understood parameter by where it crosses a trust
    boundary (client-unverified channels, opaque client state,
    canonicalisation hazards, client-settable workflow state), infers
    candidate multi-step flows from shared identifiers, and persists
    the resulting hypotheses plus boundary decisions for the planner.
    Offline only: sends no requests; validation stays with the existing
    engines behind their authorization gates.
    """
    from ..platform.vuln import DeepAssessmentEngine
    engine = DeepAssessmentEngine.for_program(ctx.db, ctx.program_id,
                                               ctx.cfg_dict)
    out = engine.run(
        record=True, limit=(int(ctx.cfg_dict["deep_limit"])
                            if ctx.cfg_dict.get("deep_limit") else None))
    return {"profiles": out.get("profiles", 0),
            "profiles_total": out.get("profiles_total", 0),
            "profiles_truncated": out.get("profiles_truncated", False),
            "boundaries": out.get("boundaries", 0),
            "by_sink": out.get("by_sink", {}),
            "hypotheses": out.get("hypotheses", 0),
            "flow_hypotheses": out.get("flow_hypotheses", 0),
            "flows": out.get("flows", 0),
            "decisions_recorded": out.get("decisions_recorded", 0),
            "annotated_profiles": out.get("annotated_profiles", 0),
            "requeued": out.get("requeued", 0),
            "top_boundaries": out.get("top_boundaries", [])}


async def source_assessment(ctx: WorkflowContext) -> dict:
    """Static source-code analysis correlated to stored profiles.

    Ingests the local tree named by ``source_path`` in the run config,
    finds user-input-to-sink flows (SQL, command, file, redirect, XSS,
    SSRF, deserialisation), correlates code routes with observed
    endpoint profiles, and persists correlated sinks as planner
    hypotheses plus a decision-ledger entry per sink. Skipped (not
    failed) when no ``source_path`` is configured, so the ``full``
    preset is safe on black-box-only runs. Offline; sends no requests.
    """
    path = ctx.cfg_dict.get("source_path")
    if not path:
        return {"skipped": True,
                "reason": "source_path not set in config"}
    from ..platform.source_assessment import SourceAssessmentEngine
    engine = SourceAssessmentEngine.for_program(ctx.db, ctx.program_id,
                                                ctx.cfg_dict)
    try:
        out = engine.analyse(path, record=True)
    except ValueError as exc:
        return {"skipped": True, "reason": str(exc)}
    return {"files_scanned": out.get("files_scanned", 0),
            "files_by_language": out.get("files_by_language", {}),
            "routes_found": out.get("routes_found", 0),
            "sinks_found": out.get("sinks_found", 0),
            "sinks_tainted": out.get("sinks_tainted", 0),
            "correlated_sinks": out.get("correlated_sinks", 0),
            "by_category": out.get("by_category", {}),
            "by_sink_kind": out.get("by_sink_kind", {}),
            "hypotheses_recorded": out.get("hypotheses_recorded", 0),
            "decisions_recorded": out.get("decisions_recorded", 0),
            "semgrep_ran": (out.get("semgrep") or {}).get("ran", False),
            "top_sinks": out.get("top_sinks", [])}


async def role_matrix(ctx: WorkflowContext) -> dict:
    """Authenticated role-matrix differential tests.

    Builds endpoint specs from stored profiles and saved AuthProfile
    identities. Sends no requests unless the run config sets
    ``authorized``; otherwise returns the plan (endpoints x identities).
    """
    from ..platform.vuln import RoleMatrixEngine
    engine = RoleMatrixEngine.for_program(ctx.db, ctx.program_id,
                                          ctx.cfg_dict)
    specs = engine.specs_from_profiles()
    plan = engine.plan(specs)
    if not ctx.cfg_dict.get("authorized"):
        return {"skipped": True, "reason": "not authorized",
                "plan": plan}
    scan_id = ctx.cfg_dict.get("scan_id")
    if scan_id:
        engine.scan_id = int(scan_id)
    out = engine.run_matrix(specs)
    return {"tested": out["tested"], "issues": len(out["issues"]),
            "by_kind": out["by_kind"], "plan": plan}


async def planner_execute(ctx: WorkflowContext) -> dict:
    """Execute TestPlanner steps through the existing engines.

    Skipped unless the run config sets ``planner_execute``. Steps marked
    ``authorized_required`` additionally need ``authorized`` in config;
    executor-level state-changing gates still apply. Manual and
    security-module steps are reported, not run.
    """
    from ..platform.vuln import PlannerExecutor

    if not ctx.cfg_dict.get("planner_execute"):
        return {"skipped": True,
                "reason": "planner_execute not set in config"}
    executor = PlannerExecutor.for_program(ctx.db, ctx.program_id,
                                           ctx.cfg_dict)
    limit = int(ctx.cfg_dict.get("planner_limit") or 20)
    plans = executor.plans_for_program(limit=limit)
    results = await executor.execute_plans(
        plans, authorized=bool(ctx.cfg_dict.get("authorized")),
        max_steps=ctx.cfg_dict.get("planner_max_steps"))
    return {"plans": len(results),
            "executed": sum(r["executed"] for r in results),
            "blocked": sum(r["blocked"] for r in results),
            "skipped": sum(r["skipped"] for r in results),
            "errors": sum(r["errors"] for r in results),
            "results": results}


async def contract_plan(ctx: WorkflowContext) -> dict:
    """Contract-driven workflow plan over current knowledge (Phase 7).

    Orders every stage through the module-contract planner and marks
    each stage ready or blocked by the knowledge kinds it requires,
    so workflows adapt to what earlier modules actually discovered
    instead of following a fixed pipeline. Sends no requests.
    """
    from ..platform.contracts.knowledge import KnowledgeService
    from ..platform.contracts.planner import plan_modules, plan_stages
    from ..platform.contracts.registry import ModuleRegistry, ensure_builtins

    registry = ensure_builtins(ctx.db, ModuleRegistry())
    snapshot = KnowledgeService(ctx.db).snapshot(ctx.program_id)
    known = {kind for kind, section in snapshot["kinds"].items()
             if section["count"] > 0}
    order = plan_stages(registry)
    ready: list[str] = []
    gaps: dict[str, list[str]] = {}
    for name in order:
        contract = registry.get(name)
        required = {spec.kind for spec in contract.inputs if spec.required} \
            if contract else set()
        missing = sorted(required - known)
        if missing:
            gaps[name] = missing
        else:
            ready.append(name)
    return {"known_kinds": sorted(known),
            "order": order,
            "ready": ready,
            "gaps": gaps,
            "module_plan": plan_modules(registry,
                                         capabilities=known or None)}


async def browser_crawl(ctx: WorkflowContext) -> dict:
    """Browser-driven crawl with HAR capture feeding API testing.

    Navigates ``seed_urls`` from the run config in a real browser and
    ingests every same-host request as an endpoint. Skipped unless
    authorized (sends real browser traffic).
    """
    from ..platform.ops.browser_crawl import BrowserCrawlEngine

    seeds = list(ctx.cfg_dict.get("seed_urls") or [])
    if not seeds:
        return {"skipped": True, "reason": "no seed_urls configured"}
    if not ctx.cfg_dict.get("authorized"):
        return {"skipped": True, "reason": "not authorized",
                "seeds": len(seeds)}
    engine = BrowserCrawlEngine.for_program(ctx.db, ctx.program_id,
                                            ctx.cfg_dict)
    return engine.crawl(seeds, max_pages=int(
        ctx.cfg_dict.get("browser_max_pages") or 25))


async def api_drift(ctx: WorkflowContext) -> dict:
    """Declared OpenAPI spec vs observed endpoint/parameter drift (offline)."""
    from ..platform.vuln.api_drift import ApiDriftEngine

    out = ApiDriftEngine.for_program(ctx.db, ctx.program_id).report(
        record=bool(ctx.cfg_dict.get("api_drift_record")))
    return {"counts": out["counts"], "declared": out["declared"],
            "observed": out["observed"]}


async def passive(ctx: WorkflowContext) -> dict:
    """Collect archived URLs (Wayback/urlscan/Common Crawl) for configured
    roots and persist them as observed endpoints. Contacts archive services
    only; never the target."""
    from ..platform.intel.passive_sources import PassiveSourceEngine

    roots = list(ctx.cfg_dict.get("passive_roots") or [])
    if not roots and getattr(ctx, "root", None):
        roots = [ctx.root]
    if not roots:
        return {"skipped": True, "reason": "no passive_roots configured"}
    engine = PassiveSourceEngine.for_program(ctx.db, ctx.program_id,
                                             ctx.cfg_dict)
    sources = tuple(ctx.cfg_dict.get("passive_sources")
                    or ("wayback", "urlscan", "commoncrawl"))
    results = {}
    for root in roots:
        results[str(root)] = await engine.collect_async(str(root),
                                                        sources=sources)
    return {"roots": results,
            "stored": sum(r.get("stored", 0) for r in results.values())}


async def cloud_storage(ctx: WorkflowContext) -> dict:
    """Probe discovered/configured storage for unauthenticated public
    listing (AWS/Azure/GCS) and report cloud-credential presence in JS.
    Read-only GET probes, scope/egress guarded; skipped unless
    ``cloud_storage_enabled`` is set in config."""
    from ..platform.vuln.cloud_storage import CloudStorageEngine

    if not ctx.cfg_dict.get("cloud_storage_enabled"):
        return {"skipped": True,
                "reason": "cloud_storage_enabled not set in config"}
    engine = CloudStorageEngine.for_program(ctx.db, ctx.program_id,
                                            ctx.cfg_dict)
    out = await engine.run(record=True)
    return {"candidates": out["candidates"], "tested": out["tested"],
            "exposures": out["exposures"],
            "leaked_credentials": len(out["leaked_credentials"])}


async def monitoring(ctx: WorkflowContext) -> dict:
    """Run-over-run finding delta over stored scans; refresh hypotheses for
    endpoints with new/changed findings and record regressions. DB-only."""
    from ..platform.monitoring.bridge import MonitoringBridge

    bridge = MonitoringBridge.for_program(ctx.db, ctx.program_id, ctx.cfg_dict)
    out = bridge.apply(record=True)
    if not out.get("available"):
        return {"skipped": True, "reason": out.get("reason")}
    return {"scan_id": out["scan_id"],
            "previous_scan_id": out["previous_scan_id"],
            "summary": out["summary"], "regressions": out["regressions"],
            "recommendations": out["recommendations"],
            "refreshed": out["refreshed"]}


async def distributed(ctx: WorkflowContext) -> dict:
    """Reclaim expired task leases and report queue/worker health.
    DB-only maintenance; task execution runs via DistributedRunner
    (Postgres required) — see the `research distributed` CLI."""
    lease = int(ctx.cfg_dict.get("distributed_lease_seconds") or 300)
    queue = ctx.cfg_dict.get("distributed_queue") or None
    reclaimed = 0
    if ctx.cfg_dict.get("distributed_reclaim", True):
        reclaimed = ctx.db.reclaim_stale_tasks(lease, queue)
    return {"postgres": ctx.db.is_postgres(),
            "lease_seconds": lease,
            "reclaimed": reclaimed,
            "task_stats": ctx.db.task_stats(),
            "workers": ctx.db.list_workers()}


async def archival(ctx: WorkflowContext) -> dict:
    """Crawl-data archival maintenance: strip heavy payloads from aged
    crawl rows and purge very old ones. Dry-run unless
    ``archival_execute`` is set in config."""
    from ..platform.ops.archival import CrawlArchival

    engine = CrawlArchival(ctx.db)
    out = engine.run(
        strip_days=int(ctx.cfg_dict.get("archival_strip_days") or 30),
        purge_days=int(ctx.cfg_dict.get("archival_purge_days") or 180),
        execute=bool(ctx.cfg_dict.get("archival_execute")))
    return out


async def diff_report(ctx: WorkflowContext) -> dict:
    """Render the run-over-run finding diff (new/resolved/changed/
    regressions) for the latest scans. DB-only, read-only."""
    from ..platform.vuln import DiffReportEngine

    engine = DiffReportEngine.for_program(ctx.db, ctx.program_id,
                                          ctx.cfg_dict)
    report = engine.report()
    if not report.get("available"):
        return {"skipped": True, "reason": report.get("reason")}
    return {"scan_id": report["scan_id"],
            "previous_scan_id": report["previous_scan_id"],
            "summary": report["summary"],
            "new": len(report["new"]),
            "resolved": len(report["resolved"]),
            "changed": len(report["changed"]),
            "regressions": len(report["regressions"]),
            "unchanged_count": report["unchanged_count"],
            "markdown": report["markdown"]}


async def sla(ctx: WorkflowContext) -> dict:
    """SLA aging: severity-policy due dates (opt-in), state refresh,
    and breach recommendations. DB-only."""
    from ..platform.vuln import SlaAgingEngine

    engine = SlaAgingEngine.for_program(ctx.db, ctx.program_id,
                                        ctx.cfg_dict)
    out = engine.apply(
        record=bool(ctx.cfg_dict.get("sla_record", True)),
        assign_due=bool(ctx.cfg_dict.get("sla_assign_due_dates")))
    report = out["report"]
    return {"assigned_due": len(out["assigned_due"]),
            "sla_state_changes": out["sla_state_changes"],
            "recommendations": out["recommendations"],
            "totals": report["totals"],
            "breached": len(report["breached"]),
            "escalate_candidates": len(report["escalate_candidates"])}


async def revalidate(ctx: WorkflowContext) -> dict:
    """Batch re-validation of stored findings with verdict-drift
    detection; writes learning outcomes and drift recommendations.
    DB-only, no target contact."""
    from ..platform.vuln import CalibrationEngine

    engine = CalibrationEngine.for_program(ctx.db, ctx.program_id,
                                           ctx.cfg_dict)
    out = engine.revalidate_program(
        limit=int(ctx.cfg_dict.get("revalidate_limit") or 500), record=True)
    return {"checked": out["checked"], "verdicts": out["verdicts"],
            "changed": len(out["changed"])}


MODULES = [
    ModuleSpec("recon", "Collect DNS, certificates, assets, infrastructure and technology.",
               [], recon),
    ModuleSpec("crawl", "Build an application map from recon assets.", ["recon"], crawl),
    ModuleSpec("api", "Discover API endpoints from crawl and JavaScript evidence.",
               ["crawl"], api_discover),
    ModuleSpec("access", "Rebuild the role/endpoint permission matrix.",
               ["api"], access_map),
    ModuleSpec("http", "Analyze HTTP observations for the latest crawl job.",
               ["crawl"], http_analyze),
    ModuleSpec("js", "Analyze collected JavaScript for the latest crawl job.",
               ["crawl"], js_analyze),
    ModuleSpec("network", "Collect port, service, and network exposure facts.",
               ["recon"], network),
    ModuleSpec("email", "Collect mail routing, email authentication, and domain metadata.",
               ["recon"], email),
    ModuleSpec("web", "Collect robots, sitemap, favicon, technology, and parameters.",
               ["recon"], web),
    ModuleSpec("intelligence", "Correlate assets and rank risk.", ["recon"], intelligence),
    ModuleSpec("contract_plan", "Contract-planner ordering: which stages "
               "are ready given current knowledge, and what inputs are "
               "missing.", ["recon"], contract_plan),
    ModuleSpec("takeover", "Verify takeover candidates from stored recon data.",
               ["recon"], takeover),
    ModuleSpec("security", "Run selectable security checks against stored assets.",
               ["recon"], security),
    ModuleSpec("parameters", "Classify and prioritise parameters from stored data.",
               ["recon"], parameters),
    ModuleSpec("research", "Profile applications, generate hypotheses and "
               "research recommendations from stored data.",
               ["parameters"], research),
    ModuleSpec("adaptive", "Adaptive reasoning cycle: stage findings, "
               "transition hypotheses, close stale recommendations and "
               "rank next actions from correlated evidence and history.",
               ["research"], adaptive_reasoning),
    ModuleSpec("deep_assessment", "Trust-boundary and application-flow "
               "reasoning: client-unverified control values, opaque "
               "client state, canonicalisation hazards and inferred "
               "workflow-skip candidates.",
               ["research"], deep_assessment),
    ModuleSpec("source_assessment", "Static source-code analysis: "
               "user-input taint flow to SQL/command/file/redirect/XSS/"
               "SSRF sinks, correlated to observed endpoints as planner "
               "hypotheses (requires source_path config).",
               ["research"], source_assessment),
    ModuleSpec("role_matrix", "Run authenticated role-matrix differential "
               "tests across saved identities.",
               ["research", "deep_assessment"], role_matrix),
    ModuleSpec("execute_plans", "Execute planner steps through existing "
               "engines under authorization gates.",
               ["research", "deep_assessment"], planner_execute),
    ModuleSpec("browser", "Browser-driven crawl with HAR capture feeding "
               "API testing.", ["crawl"], browser_crawl),
    ModuleSpec("api_drift", "OpenAPI contract drift: declared vs observed "
               "endpoints and parameters.", ["api"], api_drift),
    ModuleSpec("passive", "Collect archived URLs from Wayback, urlscan and "
               "Common Crawl into observed endpoints.", ["recon"], passive),
    ModuleSpec("cloud", "Probe AWS/Azure/GCS storage for unauthenticated "
               "public listing and report leaked cloud credentials.",
               ["js"], cloud_storage),
    ModuleSpec("monitoring", "Run-over-run finding delta; refresh "
               "hypotheses for changed endpoints and record regressions.",
               ["validate"], monitoring),
    ModuleSpec("revalidate", "Batch re-validate findings, detect verdict "
               "drift and record calibration outcomes.",
               ["monitoring"], revalidate),
    ModuleSpec("distributed", "Reclaim expired distributed-task leases "
               "and report queue/worker health.",
               ["monitoring"], distributed),
    ModuleSpec("archival", "Strip/purge aged crawl payloads "
               "(dry-run unless archival_execute is configured).",
               ["distributed"], archival),
    ModuleSpec("diff_report", "Run-over-run finding diff report "
               "(new/resolved/changed/regressions).",
               ["monitoring"], diff_report),
    ModuleSpec("sla", "Severity-policy SLA aging, due dates and "
               "breach recommendations.",
               ["diff_report"], sla),
    ModuleSpec("auth", "Analyze captured authentication flows for weaknesses.",
               ["crawl"], auth_analyze),
    ModuleSpec("validate", "Aggregate validation state for stored candidates.",
               ["crawl"], validate),
    ModuleSpec("active_confirm", "Actively confirm injection candidates with payloads, differential and OOB markers.",
               ["crawl", "parameters"], active_confirm),
    ModuleSpec("report", "Render reports from the database.", ["recon"], reporting),
    ModuleSpec("mobile", "Analyze APKs: manifest, components, permissions, "
               "certificates, SDKs, endpoints and mobile security findings.",
               [], mobile),
]