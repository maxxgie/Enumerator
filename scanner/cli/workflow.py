"""Workflow actions used by the interactive console.

The methods deliberately call the same engines and helpers as the existing CLI.
They do not replace or modify scanning logic.
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from pathlib import Path

from ..core.audit import AuditLog
from ..core.config import backup_config, load_config
from ..core.db import Database
from ..core.metrics import Metrics
from ..core.scope import Scope
from ..reporting import web
from ..reporting.report import Report
from . import display
from .catalog import PRESETS, expand, preset, workflow_cards
from .engagement import Engagement
from .runstore import RunStore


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

    def _roots(self) -> list[str]:
        return list(self.engagement.roots) or [self._root()]

    def _guard_scope(self) -> Scope:
        scope = Scope.from_config(self.cfg_dict)
        for root in self._roots():
            scope.enforce(root)
        return scope

    def _activity_call(self, module: str, fn, *, total: int | None = None):
        """Run ``fn`` under an animated activity display.

        Real counts from the returned result are folded into the live stats;
        nothing is fabricated.
        """
        with display.activity(module, total=total) as act:
            try:
                result = fn()
            except Exception as exc:
                act.fail(str(exc))
                raise
            if isinstance(result, dict):
                act.apply_result(result)
            return result

    def recon(self, mode: str = "passive") -> dict:
        from ..platform.recon_intel import ReconEngine
        self._guard_scope()
        engine = ReconEngine.for_program(self.db, self.engagement.program_id,
                                         self.cfg_dict)
        roots = self._roots()
        per_root = self._activity_call(
            "recon",
            lambda: [asyncio.run(engine.run(r, mode=mode)) for r in roots])
        assets = sum(o.get("assets", 0) for o in per_root)
        results = sum(o.get("results", 0) for o in per_root)
        out = {"assets": assets, "results": results, "roots": roots,
               "per_root": per_root}
        display.success(
            f"recon {mode}: {assets} asset(s), {results} result(s) "
            f"across {len(roots)} root(s)")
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
        out = self._activity_call(
            "recon", lambda: asyncio.run(engine.run(self._root(), mode="passive")))
        display.success(f"recon source {kind}: {out.get('assets', 0)} asset(s)")
        return out

    def crawl(self, max_pages: int = 50) -> dict:
        from ..platform.crawler import CrawlerEngine
        self._guard_scope()
        engine = CrawlerEngine.for_program(
            self.db, self.engagement.program_id, self.cfg_dict)
        out = self._activity_call(
            "crawl", lambda: asyncio.run(engine.crawl(self._root(), max_pages=max_pages)))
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
        out = self._activity_call(
            "crawl", lambda: asyncio.run(engine.resume(int(jobs[0]["id"]))))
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
        out = self._activity_call(
            "intelligence", lambda: asyncio.run(engine.enrich(self._root())))
        display.success(
            f"asset enrichment: {out.get('assets', 0)} asset(s), "
            f"{out.get('relations', 0)} relation(s)")
        return out

    def dns(self) -> dict:
        from ..platform.dns_intel import DNSEngine
        self._guard_scope()
        engine = DNSEngine(self.db, self.engagement.program_id)
        out = self._activity_call(
            "dns", lambda: asyncio.run(engine.collect(self._root())))
        display.success(f"DNS intelligence collected for {self._root()}")
        return out

    def web(self) -> dict:
        from ..platform.web_content_intel import WebContentIntelligenceEngine
        self._guard_scope()
        engine = WebContentIntelligenceEngine.for_program(
            self.db, self.engagement.program_id, self.cfg_dict)
        out = self._activity_call(
            "web", lambda: asyncio.run(engine.collect(self._root())))
        display.success(f"web intelligence collected for {self._root()}")
        return out

    def email(self) -> dict:
        from ..platform.email_intel import EmailIntelligenceEngine
        self._guard_scope()
        engine = EmailIntelligenceEngine.for_program(
            self.db, self.engagement.program_id, self.cfg_dict)
        out = self._activity_call(
            "email", lambda: asyncio.run(engine.collect(self._root())))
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
        out = self._activity_call(
            "network", lambda: asyncio.run(engine.collect(self._root())))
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
        roots = self._roots()

        def _run():
            results: list[dict] = []
            for r in roots:
                results.extend(asyncio.run(scan_root(
                    r, cfg, scope, fpdb, audit, report, metrics,
                    cfg["settings"].get("resume", True), None, out_dir)))
            return results

        results = self._activity_call("takeover", _run)
        display.success(
            f"takeover workflow: {len(results)} result(s) across "
            f"{len(roots)} root(s)")
        return results

    def score(self) -> dict:
        from ..platform.intelligence import IntelStore
        store = IntelStore.for_program(self.db, self.engagement.program_id,
                                       self.cfg_dict)
        targets = self.db.list_targets(self.engagement.program_id)[:20]
        scores = []
        with display.activity("intelligence", total=len(targets)) as act:
            for target in targets:
                scores.append(store.score(target["value"]))
                act.bump(items=1, discoveries=len(scores))
        display.success(f"scored {len(scores)} asset(s)")
        return {"scores": scores}

    def dashboard(self) -> str:
        path = str(Path(self.engagement.report_dir) / "dashboard.html")
        out = self._activity_call("report", lambda: web.save(self.db, path))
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
            out = self._activity_call(
                "report", lambda: save_report(report, str(path), fmt))
        display.success(f"{fmt} report written to {out}")
        return out

    def compare(self) -> dict:
        reports = sorted(Path(self.engagement.report_dir).glob("assessment.*"))
        return {"reports": [str(p) for p in reports]}

    def executive(self) -> str:
        report = Report(self.engagement.report_dir)
        path = self._activity_call(
            "report",
            lambda: report.save_executive(self.engagement.roots, [], 0.0))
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
        from ..main import scan_root
        from ..platform.worker import Worker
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
        processed = 0
        with display.activity("worker", total=max_jobs) as act:
            while processed < max_jobs:
                if not worker.run_once():
                    break
                processed += 1
                act.bump(items=1, errors=worker.failed)
                act.note(f"processed {worker.processed}  failed {worker.failed}")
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
            except Exception as exc:
                display.error(f"{label} failed: {exc}")
        display.success("full assessment complete")
        return results

    # -- Operator workflow (catalog + run_modules + history/resume) ---------

    def catalog(self) -> dict:
        """Return available workflow modules and presets for selection."""
        cards = workflow_cards()
        display.table(
            "Workflow modules",
            ["module", "dependencies", "description"],
            [[c.name, ", ".join(c.dependencies) or "-", c.description]
             for c in cards])
        display.table(
            "Presets",
            ["preset", "modules", "description"],
            [[p.name, ", ".join(p.modules), p.description] for p in PRESETS])
        return {"modules": [c.name for c in cards],
                "presets": {p.name: p.modules for p in PRESETS}}

    def module_status(self) -> list[dict]:
        rows = self.db.workflow_list(self.engagement.program_id, self._root())
        display.table(
            "Module state",
            ["module", "status", "updated_at"],
            [[r["module"], r["status"], r.get("updated_at")] for r in rows])
        return rows

    def run_modules(self, selected: list[str], *, force: bool = False,
                    checks: list[str] | None = None,
                    label: str = "") -> dict:
        """Run selected workflow modules through the real engine with progress.

        Persists a run record for history/resume and renders live progress.
        Reuses :func:`scanner.workflow.run_modules`; no scanning logic is
        duplicated here.
        """
        from ..verify.fingerprints import FingerprintDB
        from ..workflow import run_modules as engine_run_modules

        self._guard_scope()
        modules = expand(selected, self.db)
        cfg = self.cfg_dict
        scope = Scope.from_config(cfg)
        fpdb = FingerprintDB.from_config(cfg)
        audit = AuditLog(cfg["settings"].get("audit_log", "reports/audit.jsonl"))
        out_dir = str(Path(self.engagement.report_dir) / "runs" /
                       datetime.now(UTC).strftime("%Y%m%d_%H%M%S"))
        store = RunStore(self.db)
        run_id = store.start(self.engagement.program_id, self._root(),
                             modules, label=label)

        display.section(f"Run {run_id}: {', '.join(modules)}")
        results: list[dict] = []
        with display.activity("generic", total=len(modules)) as act:
            for row in engine_run_modules(
                    self.db, self.engagement.program_id, self._root(),
                    modules, cfg, scope, audit, Metrics(), fpdb,
                    output_dir=out_dir, force=force, checks=checks):
                results.append(row)
                store.append(run_id, row)
                mark = {"completed": "completed", "skipped": "skipped",
                        "failed": "failed", "blocked": "blocked"}.get(
                            row["status"], row["status"])
                act.set_module(row["module"])
                act.set_task(row["module"])
                act.bump(items=1)
                if isinstance(row.get("result"), dict):
                    act.apply_result(row["result"])
                if row["status"] in ("failed", "blocked"):
                    act.bump(errors=1)
                if not act.animated:
                    display.console.print(
                        f"  [bold]{row['module']}[/bold]: {mark} "
                        f"{row.get('error') or ''}")
            if any(r["status"] in ("failed", "blocked") for r in results):
                act.fail("one or more modules failed")
            else:
                act.complete()

        failed = [r for r in results if r["status"] in ("failed", "blocked")]
        store.finish(run_id, "failed" if failed else "completed")
        if failed:
            display.warn(f"run {run_id} finished with {len(failed)} issue(s)")
        else:
            display.success(f"run {run_id} complete -> {out_dir}")
        return {"run_id": run_id, "results": results, "output_dir": out_dir}

    def run_preset(self, name: str, *, force: bool = False) -> dict:
        p = preset(name)
        if not p:
            raise ValueError(f"unknown preset: {name}")
        return self.run_modules(p.modules, force=force, label=f"preset:{name}")

    def run_history(self, limit: int = 20) -> list[dict]:
        rows = RunStore(self.db).list(program_id=self.engagement.program_id,
                                      limit=limit)
        display.table(
            "Run history",
            ["run", "status", "modules", "started_at"],
            [[r["id"], r["status"], ", ".join(r.get("modules", [])),
              r.get("started_at")] for r in rows])
        return rows

    def show_run(self, run_id: str) -> dict | None:
        record = RunStore(self.db).get(run_id)
        if not record:
            display.error(f"run {run_id} not found")
            return None
        display.kv({
            "run": record["id"], "status": record["status"],
            "root": record.get("root"), "started_at": record.get("started_at"),
            "modules": ", ".join(record.get("modules", [])),
        })
        display.table(
            "Results",
            ["module", "status", "error"],
            [[r["module"], r["status"], r.get("error") or ""]
             for r in record.get("results", [])])
        return record

    def resume_run(self, run_id: str, *, force: bool = False) -> dict:
        store = RunStore(self.db)
        pending = store.pending(run_id)
        if not pending:
            display.info(f"run {run_id} has nothing pending")
            return {"run_id": run_id, "results": []}
        display.info(f"resuming {run_id}: {', '.join(pending)}")
        return self.run_modules(pending, force=force, label=f"resume:{run_id}")