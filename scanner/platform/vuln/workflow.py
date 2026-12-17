"""SPEC 34 — Security Testing Workflow Integration.

Orchestrates the end-to-end pipeline as a single background job:
recon -> detection -> validation -> reporting. Each stage reuses the existing
engines; the workflow only sequences them and records a consolidated result.
Stages are individually guarded and a failing stage is captured rather than
aborting the run, so partial progress is always reported.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime

from ...core.audit import AuditLog
from ...core.db import Database
from ...core.scope import ProgramScope, Scope, resolve_scope

STAGES = ("recon", "detect", "validate", "report")


def _now() -> str:
    return datetime.now(UTC).isoformat()


@dataclass
class WorkflowEngine:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)
    scope: ProgramScope | Scope = field(default_factory=ProgramScope)

    @classmethod
    def for_program(cls, db: Database, program_id: int,
                    cfg: dict | None = None,
                    scope: ProgramScope | Scope | None = None) -> WorkflowEngine:
        cfg = cfg or {}
        return cls(db=db, program_id=program_id, cfg=cfg,
                   scope=resolve_scope(db.list_scope_rules(program_id),
                                       cfg, scope))

    def _conf(self, name: str, default):
        data = self.cfg or {}
        workflow_cfg = data.get("workflow")
        nested = workflow_cfg if isinstance(workflow_cfg, dict) else {}
        if name in nested:
            return nested[name]
        settings_cfg = data.get("settings")
        settings = settings_cfg if isinstance(settings_cfg, dict) else {}
        return settings.get(name, default)

    def _audit(self) -> AuditLog:
        return AuditLog(self._conf("audit_log", "reports/audit.jsonl"))

    async def run(self, stages: tuple[str, ...] = STAGES,
                  authorized: bool = False) -> dict:
        results: dict[str, dict] = {}
        for stage in stages:
            if stage not in STAGES:
                results[stage] = {"status": "skipped", "reason": "unknown stage"}
                continue
            try:
                results[stage] = await self._stage(stage, authorized)
            except Exception as exc:
                results[stage] = {"status": "error", "error": str(exc)}
        status = ("complete" if all(r.get("status") in ("ok", "complete")
                                    for r in results.values())
                  else "partial")
        summary = {"program_id": self.program_id, "status": status,
                   "stages": results, "finished_at": _now()}
        with __import__("contextlib").suppress(Exception):
            self._audit().write("workflow_finished",
                                program_id=self.program_id, status=status)
        return summary

    async def _stage(self, stage: str, authorized: bool) -> dict:
        if stage == "recon":
            from ..recon import ReconEngine
            recon_engine = ReconEngine.for_program(self.db, self.program_id,
                                                   self.cfg)
            program = self.db.get_program(self.program_id) or {}
            root = str(program.get("name") or self.program_id)
            out = await recon_engine.run(root, mode="passive")
            assets = out.get("assets", 0)
            asset_count = assets if isinstance(assets, int) else len(assets or [])
            return {"status": "ok", "assets": asset_count}
        if stage == "detect":
            from ..vuln import VulnResearchEngine
            vuln_engine = VulnResearchEngine.for_program(self.db, self.program_id,
                                                         self.cfg, scope=self.scope)
            out = vuln_engine.audit_discovered(limit=100)
            findings = sum(len(item.get("candidates") or [])
                           for item in out.get("results") or []
                           if isinstance(item, dict))
            return {"status": "ok", "findings": findings,
                    "discovered": out.get("discovered", 0),
                    "skipped": out.get("skipped", 0)}
        if stage == "validate":
            from ..vuln import ValidationEngine
            validation_engine = ValidationEngine.for_program(self.db, self.program_id,
                                                             self.cfg, scope=self.scope)
            out = validation_engine.validate_run()
            return {"status": "ok", "validations": out.get("count", 0)}
        if stage == "report":
            import json as _json
            from pathlib import Path as _Path
            report_dir = _Path(str(self._conf("report_dir", "reports")))
            report_dir.mkdir(parents=True, exist_ok=True)
            db_findings = self.db.list_findings(200, 0, None, None, None,
                                                self.program_id)
            path = report_dir / f"workflow_{self.program_id}.json"
            path.write_text(_json.dumps(
                {"program_id": self.program_id, "findings": db_findings,
                 "count": len(db_findings), "generated_at": _now()},
                indent=2, default=str), encoding="utf-8")
            return {"status": "ok", "report": str(path),
                    "findings": len(db_findings)}
        return {"status": "skipped", "reason": "unknown stage"}


__all__ = ["STAGES", "WorkflowEngine"]