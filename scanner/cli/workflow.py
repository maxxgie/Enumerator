"""Workflow actions used by the interactive console.

The methods deliberately call the same engines and helpers as the existing CLI.
They do not replace or modify scanning logic.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from ..core.audit import AuditLog
from ..core.config import backup_config, load_config
from ..core.db import Database
from ..core.metrics import Metrics
from ..core.scope import Scope
from ..reporting import web
from ..reporting.report import Report
from . import display
from .engagement import Engagement


class InteractiveWorkflow:
    def __init__(self, database: Database, engagement: Engagement):
        self.db = database
        self.engagement = engagement
        self.cfg = load_config(engagement.config_path)

    @property
    def cfg_dict(self) -> dict:
        return self.cfg.model_dump()

    def _root(self) -> str:
        return self.engagement.roots[0]

    def _guard_scope(self) -> Scope:
        scope = Scope.from_config(self.cfg_dict)
        scope.enforce(self._root())
        return scope

    def recon(self, mode: str = "passive") -> dict:
        from ..platform.recon_intel import ReconEngine
        self._guard_scope()
        engine = ReconEngine.for_program(self.db, self.engagement.program_id,
                                         self.cfg_dict)
        out = asyncio.run(engine.run(self._root(), mode=mode))
        display.success(
            f"recon {mode}: {out.get('assets', 0)} asset(s), "
            f"{out.get('results', 0)} result(s)")
        return out

    def recon_sources(self) -> list[dict]:
        return self.db.list_recon_sources(self.engagement.program_id)

    def recon_source(self, kind: str) -> dict:
        from ..platform.recon_intel import ReconEngine
        self._guard_scope()
        engine = ReconEngine.for_program(
            self.db, self.engagement.program_id,
            {**self.cfg_dict, "recon_enabled_sources": [kind],
             "recon_disabled_sources": []})
        out = asyncio.run(engine.run(self._root(), mode="passive"))
        display.success(f"recon source {kind}: {out.get('assets', 0)} asset(s)")
        return out

    def crawl(self, max_pages: int = 50) -> dict:
        from ..platform.crawler import CrawlerEngine
        self._guard_scope()
        engine = CrawlerEngine.for_program(
            self.db, self.engagement.program_id, self.cfg_dict)
        out = asyncio.run(engine.crawl(self._root(), max_pages=max_pages))
        display.success(
            f"crawl: {out.get('pages', 0)} page(s), "
            f"{out.get('params', 0)} parameter(s)")
        return out

    def crawl_resume(self) -> dict:
        from ..platform.crawler import CrawlerEngine
        self._guard_scope()
        jobs = self.db.list_crawl_jobs(self.engagement.program_id)
        if not jobs:
            display.error("no crawl jobs to resume")
            return {}
        engine = CrawlerEngine.for_program(
            self.db, self.engagement.program_id, self.cfg_dict)
        out = asyncio.run(engine.resume(int(jobs[0]["id"])))
        display.success(f"crawl resumed: {out.get('pages', 0)} page(s)")
        return out

    def crawl_endpoints(self) -> dict:
        rows = self.db.list_endpoints(self.engagement.program_id)
        display.success(f"crawler endpoints: {len(rows)}")
        return {"endpoints": rows}

    def crawl_js(self) -> dict:
        rows = self.db.list_js_files(self.engagement.program_id)
        display.success(f"crawler JavaScript files: {len(rows)}")
        return {"javascript": rows}

    def crawl_tech(self) -> dict:
        rows = self.db.list_tech_hits(self.engagement.program_id)
        display.success(f"crawler technologies: {len(rows)}")
        return {"technologies": rows}

    def crawl_stats(self) -> dict:
        rows = self.db.crawler_stats(self.engagement.program_id)
        display.success(f"crawler stats: {rows}")
        return rows

    def api_discover(self) -> dict:
        from ..platform.web_intel import APIDiscovery
        out = APIDiscovery(self.db, self.engagement.program_id).discover()
        display.success(f"API discovery: {out.get('endpoints', 0)} endpoint(s)")
        return out

    def web_full(self) -> dict:
        return {"crawl": self.crawl(), "web": self.web(),
                "api": self.api_discover()}

    def asset_enrich(self) -> dict:
        from ..platform.asset_intel import AssetIntelligenceEngine
        self._guard_scope()
        engine = AssetIntelligenceEngine.for_program(
            self.db, self.engagement.program_id, self.cfg_dict)
        out = asyncio.run(engine.enrich(self._root()))
        display.success(
            f"asset enrichment: {out.get('assets', 0)} asset(s), "
            f"{out.get('relations', 0)} relation(s)")
        return out

    def dns(self) -> dict:
        from ..platform.dns_intel import DNSEngine
        self._guard_scope()
        engine = DNSEngine(self.db, self.engagement.program_id)
        out = asyncio.run(engine.collect(self._root()))
        display.success(f"DNS intelligence collected for {self._root()}")
        return out

    def web(self) -> dict:
        from ..platform.web_content_intel import WebContentIntelligenceEngine
        self._guard_scope()
        engine = WebContentIntelligenceEngine.for_program(
            self.db, self.engagement.program_id, self.cfg_dict)
        out = asyncio.run(engine.collect(self._root()))
        display.success(f"web intelligence collected for {self._root()}")
        return out

    def email(self) -> dict:
        from ..platform.email_intel import EmailIntelligenceEngine
        self._guard_scope()
        engine = EmailIntelligenceEngine.for_program(
            self.db, self.engagement.program_id, self.cfg_dict)
        out = asyncio.run(engine.collect(self._root()))
        display.success(f"email intelligence collected for {self._root()}")
        return out

    def network(self) -> dict:
        from ..platform.network.scanner import NetworkScanner
        self._guard_scope()
        auth = self.cfg_dict.get("authorization") or {}
        if "ports" not in (auth.get("actions") or []):
            raise PermissionError("authorization does not cover port scanning")
        engine = NetworkScanner.for_program(
            self.db, self.engagement.program_id, self.cfg_dict)
        out = asyncio.run(engine.collect(self._root()))
        display.success(f"network intelligence collected for {self._root()}")
        return out

    def takeover(self) -> list[dict]:
        from ..discovery.resolver import Resolver  # noqa: F401
        from ..verify.fingerprints import FingerprintDB
        self._guard_scope()
        cfg = self.cfg_dict
        out_dir = Path(self.engagement.report_dir) / "takeover"
        out_dir.mkdir(parents=True, exist_ok=True)
        report = Report(str(out_dir))
        audit = AuditLog(cfg["settings"].get("audit_log", "reports/audit.jsonl"))
        metrics = Metrics()
        scope = Scope.from_config(cfg)
        fpdb = FingerprintDB.from_config(cfg)
        from ..main import scan_root
        results = asyncio.run(scan_root(
            self._root(), cfg, scope, fpdb, audit, report, metrics,
            cfg["settings"].get("resume", True), None, out_dir))
        display.success(f"takeover workflow: {len(results)} result(s)")
        return results

    def score(self) -> dict:
        from ..platform.intelligence import IntelStore
        store = IntelStore.for_program(self.db, self.engagement.program_id,
                                       self.cfg_dict)
        scores = []
        for target in self.db.list_targets(self.engagement.program_id)[:20]:
            scores.append(store.score(target["value"]))
        display.success(f"scored {len(scores)} asset(s)")
        return {"scores": scores}

    def dashboard(self) -> str:
        path = str(Path(self.engagement.report_dir) / "dashboard.html")
        out = web.save(self.db, path)
        display.success(f"dashboard written to {out}")
        return out

    def report(self, fmt: str = "json") -> str:
        from ..platform.intelligence import IntelStore, save_report
        report = IntelStore.for_program(
            self.db, self.engagement.program_id, self.cfg_dict).report()
        suffix = {"json": "json", "md": "md", "html": "html",
                  "pdf": "pdf", "sarif": "sarif"}.get(fmt, "json")
        path = Path(self.engagement.report_dir) / f"assessment.{suffix}"
        if fmt == "sarif":
            findings = []
            for score in report.get("scores", []):
                findings.append({
                    "ruleId": "asset-criticality",
                    "level": "warning",
                    "message": {"text": (
                        f"{score['asset_value']} criticality "
                        f"{score['total']}")},
                    "properties": {"reasons": score.get("reasons", [])},
                })
            path.write_text(json.dumps({
                "version": "2.1.0",
                "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                "runs": [{
                    "tool": {"driver": {
                        "name": "target-intelligence-platform",
                        "version": "1.0",
                        "rules": [{"id": "asset-criticality"}],
                    }},
                    "results": findings,
                }],
            }, indent=2), encoding="utf-8")
            out = str(path)
        else:
            out = save_report(report, str(path), fmt)
        display.success(f"{fmt} report written to {out}")
        return out

    def compare(self) -> dict:
        reports = sorted(Path(self.engagement.report_dir).glob("assessment.*"))
        return {"reports": [str(p) for p in reports]}

    def executive(self) -> str:
        report = Report(self.engagement.report_dir)
        path = report.save_executive(
            self.engagement.roots, [], 0.0)
        display.success(f"executive report written to {path}")
        return path

    def config_backup(self) -> str:
        dest = backup_config(self.engagement.config_path)
        display.success(f"config backed up to {dest}")
        return dest

    def db_status(self) -> dict:
        integ = self.db.integrity_check()
        display.kv({
            "database": self.engagement.db_path,
            "schema": f"v{self.db.schema_version()}",
            "integrity": "ok" if integ["ok"] else "fail",
            "detail": integ["detail"],
        })
        return integ

    def db_backup(self) -> str:
        dest = str(Path(self.engagement.report_dir) / "scanner-backup.db")
        out = self.db.backup(dest)
        display.success(f"database backed up to {out}")
        return out

    def db_vacuum(self) -> None:
        self.db.vacuum()
        display.success("database vacuum complete")

    def jobs(self) -> list[dict]:
        rows = self.db.list_jobs(limit=50)
        display.table("Jobs", ["id", "name", "status", "created_at"],
                      [[r.get("id"), r.get("name"), r.get("status"),
                        r.get("created_at")] for r in rows])
        return rows

    def run_worker(self, max_jobs: int = 1) -> int:
        from ..platform.worker import Worker
        from ..main import scan_root
        from ..verify.fingerprints import FingerprintDB

        cfg = self.cfg_dict
        scope = Scope.from_config(cfg)
        fpdb = FingerprintDB.from_config(cfg)
        audit = AuditLog(cfg["settings"].get("audit_log", "reports/audit.jsonl"))
        report = Report(cfg["settings"].get("report_dir", "reports"))
        metrics = Metrics()

        async def runner(root: str):
            return await scan_root(root, cfg, scope, fpdb, audit, report,
                                   metrics, cfg["settings"].get("resume", True),
                                   None)

        worker = Worker(self.db, runner)
        processed = worker.run_until_empty(max_jobs=max_jobs)
        display.success(f"worker processed {processed} job(s)")
        return processed

    def health(self) -> dict:
        from ..core.resources import ResourceMonitor
        sample = ResourceMonitor().sample()
        integ = self.db.integrity_check()
        display.kv({
            "cpu": f"{sample['cpu_percent']}% of {sample['cpu_cores']} cores",
            "memory_mb": sample["memory_current_mb"],
            "database": "ok" if integ["ok"] else "fail",
            "schema": f"v{self.db.schema_version()}",
        })
        return {"resources": sample, "integrity": integ}

    def full_assessment(self) -> dict:
        display.section("Full Assessment")
        steps = [
            ("scope validation", lambda: self._guard_scope()),
            ("passive reconnaissance", lambda: self.recon("passive")),
            ("DNS intelligence", self.dns),
            ("asset enrichment", self.asset_enrich),
            ("web intelligence", self.web),
            ("email intelligence", self.email),
        ]
        auth = self.cfg_dict.get("authorization") or {}
        if self.cfg.settings.recon_port_scan and "ports" in (auth.get("actions") or []):
            steps.append(("network intelligence", self.network))
        steps.extend([
            ("takeover detection", self.takeover),
            ("risk scoring", self.score),
            ("dashboard", self.dashboard),
        ])
        results = {}
        for label, action in steps:
            display.info(f"phase: {label}")
            try:
                results[label] = action()
            except Exception as exc:  # noqa: BLE001
                display.error(f"{label} failed: {exc}")
        display.success("full assessment complete")
        return results