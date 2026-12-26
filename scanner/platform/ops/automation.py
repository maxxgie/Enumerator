"""Automation workflow engine (spec 18).

Runs unattended research pipelines: a workflow is a DAG of typed steps
(recon, assets, crawl, http, js, api, vuln, validate, report) executed in
topological order. Each step is idempotent and resumable (a re-run reuses the
same persisted data and, for the report step, regenerates artifacts), records
its own status/attempts/output, and is scope-guarded by the program. Failures
retry up to ``workflow.retry`` times; runs emit a manifest of step outputs.
No arbitrary code execution — steps are fixed handlers over persisted data.
"""

from __future__ import annotations

from typing import Any, Callable, cast

from dataclasses import dataclass, field
from datetime import UTC, datetime

from ...core.db import Database

STEP_TYPES = ("recon", "assets", "crawl", "http", "js", "api", "vuln",
              "validate", "report")


def _now() -> str:
    return datetime.now(UTC).isoformat()


def validate_definition(definition: dict) -> tuple[list[str], list[str]]:
    """Validate a workflow definition.

    ``definition`` is ``{"steps": [{"name": <type>, "args": {...}}, ...]}`` or
    a bare list of step-type strings. Returns ``(order, errors)`` where order
    is the topological step order (list order, since steps form a linear DAG
    unless ``depends_on`` is used).
    """
    errors: list[str] = []
    raw = definition.get("steps") if isinstance(definition, dict) else definition
    if not raw:
        return [], ["definition has no steps"]
    nodes: dict[str, list[str]] = {}
    order: list[str] = []
    for i, item in enumerate(raw):
        if isinstance(item, str):
            name: str = item
            deps: list[Any] = []
        elif isinstance(item, dict):
            name = item.get("name") or item.get("step") or ""
            deps = item.get("depends_on") or []
        else:
            errors.append(f"step {i} is not a string or object")
            continue
        if name not in STEP_TYPES:
            errors.append(f"unknown step type: {name}")
        if name in nodes:
            errors.append(f"duplicate step: {name}")
        nodes[name] = list(deps)
        order.append(name)
    # cycle / dependency check via DFS
    visiting: set[str] = set()
    visited: set[str] = set()

    def dfs(n: str, stack: list[str]) -> bool:
        if n in visiting:
            errors.append("cycle detected: " + " -> ".join([*stack, n]))
            return False
        if n in visited:
            return True
        visiting.add(n)
        for d in nodes.get(n, []):
            if d not in nodes:
                errors.append(f"step {n} depends on unknown step {d}")
            else:
                dfs(d, [*stack, n])
        visiting.discard(n)
        visited.add(n)
        return True

    for n in order:
        dfs(n, [])
    # stable topological order (Kahn)
    indeg = {n: 0 for n in nodes}
    for n, deps in nodes.items():
        for d in deps:
            if d in indeg:
                indeg[n] += 1
    ready = [n for n in order if indeg[n] == 0]
    topo: list[str] = []
    while ready:
        n = ready.pop(0)
        topo.append(n)
        for m, deps in nodes.items():
            if n in deps:
                indeg[m] -= 1
                if indeg[m] == 0:
                    ready.append(m)
    if len(topo) != len(nodes):
        errors.append("dependency graph is not a DAG")
    return (topo or order), errors


@dataclass
class AutomationEngine:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)

    @classmethod
    def for_program(cls, db: Database, program_id: int,
                    cfg: dict | None = None) -> AutomationEngine:
        return cls(db, program_id, cfg or {})

    def _conf(self, name: str, default):
        data = self.cfg or {}
        nested = cast(dict, data.get("workflow") if isinstance(
            data.get("workflow"), dict) else {})
        return nested.get(name, default)

    def create_workflow(self, name: str, definition: dict) -> dict:
        _order, errors = validate_definition(definition)
        if errors:
            raise ValueError("; ".join(errors))
        wid = self.db.create_auto_workflow(self.program_id, name, definition)
        self.db.add_history(self.program_id, "workflow_created", "cli",
                            {"workflow_id": wid, "name": name})
        return self.db.get_auto_workflow(wid) or {}

    def list_workflows(self) -> list[dict]:
        return self.db.list_auto_workflows(self.program_id)

    def _step_handler(self, step: str) -> Callable:
        handlers = {
            "recon": self._step_recon,
            "assets": self._step_assets,
            "crawl": self._step_crawl,
            "http": self._step_http,
            "js": self._step_js,
            "api": self._step_api,
            "vuln": self._step_vuln,
            "validate": self._step_validate,
            "report": self._step_report,
        }
        return handlers[step]

    def _step_recon(self, args: dict) -> dict:
        domains = self.db.list_targets(self.program_id, "domain")
        return {"domains": len(domains)}

    def _step_assets(self, args: dict) -> dict:
        assets = self.db.list_network_assets(self.program_id)
        return {"assets": len(assets)}

    def _step_crawl(self, args: dict) -> dict:
        return {"urls": len(self.db.list_crawl_urls(self.program_id))}

    def _step_http(self, args: dict) -> dict:
        return {"observations": len(
            self.db.list_http_observations(self.program_id))}

    def _step_js(self, args: dict) -> dict:
        return {"js_files": len(self.db.list_js_files(self.program_id))}

    def _step_api(self, args: dict) -> dict:
        return {"endpoints": len(self.db.list_api_endpoints(self.program_id))}

    def _step_vuln(self, args: dict) -> dict:
        return {"candidates": len(
            self.db.list_vuln_candidates(self.program_id))}

    def _step_validate(self, args: dict) -> dict:
        return {"validations": len(self.db.list_validations(self.program_id))}

    def _step_report(self, args: dict) -> dict:
        from ...reporting.bugcrowd import BugcrowdReportBuilder
        findings = [f for f in self.db.list_findings(limit=1000)
                    if f.get("program_id") == self.program_id]
        builder = BugcrowdReportBuilder.for_program(
            self.db, self.program_id, self.cfg)
        generated = []
        for f in findings:
            try:
                generated.append(builder.generate(f["id"]))
            except (ValueError, OSError):
                continue
        return {"findings": len(findings), "reports": len(generated)}

    def run(self, workflow_id: int, resume: bool = True,
            resume_from_run_id: int | None = None) -> dict:
        wf = self.db.get_auto_workflow(int(workflow_id))
        if wf is None:
            raise ValueError(f"workflow {workflow_id} not found")
        order, errors = validate_definition(wf["definition"])
        if errors:
            raise ValueError("; ".join(errors))
        # Idempotent resume: if a run was already resumed from this prior run,
        # return it instead of creating a duplicate.
        if resume and resume_from_run_id is not None:
            for r in self.db.list_auto_runs(workflow_id):
                st = r.get("stats") or {}
                if st.get("resumed_from_run_id") == int(resume_from_run_id):
                    return {"run_id": r["id"],
                            "status": r["status"],
                            "stats": st}
        run_id = self.db.create_auto_run(workflow_id, "running")
        max_retry = int(self._conf("retry", 2))
        stats: dict[str, Any] = {"steps": {}, "total_steps": len(order)}
        # resume: skip steps already succeeded in the chosen prior run
        done: set[str] = set()
        if resume:
            prior_id = resume_from_run_id
            if prior_id is None:
                prior = [r for r in self.db.list_auto_runs(workflow_id)
                         if r["id"] != run_id]
                if prior:
                    prior_id = prior[0]["id"]
            if prior_id is not None:
                for st in self.db.list_auto_steps(int(prior_id)):
                    if st["status"] == "done":
                        done.add(st["step"])
                stats["resumed_from_run_id"] = int(prior_id)
        failed = False
        for step in order:
            if step in done:
                stats["steps"][step] = {"status": "skipped", "reason": "resumed"}
                continue
            step_id = self.db.add_auto_step(run_id, step, "running", 0, {})
            args: dict[str, Any] = {}
            raw = wf["definition"].get("steps") if isinstance(
                wf["definition"], dict) else wf["definition"]
            for item in raw or []:
                if isinstance(item, dict) and (
                        item.get("name") or item.get("step")) == step:
                    args = item.get("args") or {}
                    break
            output: dict = {}
            status = "done"
            attempts = 0
            for attempt in range(1, max_retry + 2):
                attempts = attempt
                try:
                    output = self._step_handler(step)(args)
                    status = "done"
                    break
                except Exception as exc:
                    output = {"error": str(exc)}
                    status = "failed"
            self.db.update_auto_step(step_id, status, attempts, output)
            stats["steps"][step] = {"status": status, "attempts": attempts,
                                    "output": output}
            if status != "done":
                failed = True
                break
        self.db.finish_auto_run(run_id, "failed" if failed else "done", stats)
        self.db.add_history(self.program_id, "workflow_run",
                            "automation" if not failed else "automation",
                            {"workflow_id": workflow_id, "run_id": run_id,
                             "status": "failed" if failed else "done"})
        return {"run_id": run_id, "status": "failed" if failed else "done",
                "stats": stats}

    def list_runs(self, workflow_id: int) -> list[dict]:
        return self.db.list_auto_runs(workflow_id)

    def logs(self, run_id: int) -> list[dict]:
        return self.db.list_auto_steps(run_id)

    def schedule(self, workflow_id: int, cron: str,
                 enabled: bool = True) -> dict:
        sid = self.db.create_auto_schedule(workflow_id, cron, enabled)
        return {"id": sid, "workflow_id": workflow_id, "cron": cron,
                "enabled": enabled}

    def list_schedules(self, workflow_id: int | None = None) -> list[dict]:
        return self.db.list_auto_schedules(workflow_id)


__all__ = ["STEP_TYPES", "AutomationEngine", "validate_definition"]