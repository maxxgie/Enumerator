"""Local FastAPI application for the operations GUI.

The GUI is intentionally self-hosted: HTML, CSS, JavaScript, charts and fonts
are served from the package with no CDN or external runtime dependency.
"""

from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from ..core.audit import AuditLog
from ..core.config import Config
from ..core.db import Database
from ..core.metrics import Metrics
from ..platform.authorization import AuthorizationError, enforce
from ..platform.auth import Auth
from ..platform.queue import ScanQueue, apply_speed
from ..platform.tasks import TaskQueue, TaskWorker
from ..reporting.report import Report
from ..verify.fingerprints import FingerprintDB
from ..core.scope import ProgramScope, Scope, ScopeError
from . import assets, main_window, service, workspace
from . import (page_apis, page_assets, page_attack_surface, page_crawler,
               page_dashboard, page_dns, page_email, page_findings,
               page_integrations, page_javascript, page_network, page_recon,
               page_reports, page_risk, page_scans, page_settings,
               page_technologies, page_timeline, page_users, page_workflows,
               page_workers)

PAGES = {
    "dashboard": page_dashboard,
    "assets": page_assets,
    "attack-surface": page_attack_surface,
    "recon": page_recon,
    "crawler": page_crawler,
    "dns": page_dns,
    "network": page_network,
    "email": page_email,
    "technologies": page_technologies,
    "apis": page_apis,
    "javascript": page_javascript,
    "findings": page_findings,
    "workflows": page_workflows,
    "scans": page_scans,
    "workers": page_workers,
    "reports": page_reports,
    "risk": page_risk,
    "timeline": page_timeline,
    "integrations": page_integrations,
    "users": page_users,
    "settings": page_settings,
}

PAGE_PERMS = {
    "dashboard": "scan:read",
    "assets": "scan:read",
    "attack-surface": "scan:read",
    "recon": "scan:read",
    "crawler": "scan:read",
    "dns": "scan:read",
    "network": "scan:read",
    "email": "scan:read",
    "technologies": "scan:read",
    "apis": "scan:read",
    "javascript": "scan:read",
    "findings": "scan:read",
    "workflows": "scan:read",
    "scans": "scan:read",
    "workers": "scan:read",
    "reports": "report:read",
    "risk": "scan:read",
    "timeline": "scan:read",
    "integrations": "scan:read",
    "users": "admin",
    "settings": "admin",
}


def _cfg_dict(cfg: Config) -> dict:
    data = cfg.model_dump()
    data["settings"] = apply_speed(data["settings"], data["settings"].get("speed", "normal"))
    data.setdefault("recon_mode", "passive")
    return data


def _jsonable(value: Any) -> Any:
    return json.loads(json.dumps(value, default=str))


def _login_page(setup: bool) -> str:
    if setup:
        body = """<h1>Create administrator</h1>
<p class="muted">No users exist yet. Create the first administrator account.</p>
<div class="form-grid">
  <div><label>Username</label><input id="username" autocomplete="username"></div>
  <div><label>Email</label><input id="email" type="email"></div>
  <div style="grid-column:1/-1"><label>Password</label><input id="password" type="password" autocomplete="new-password"></div>
</div><button class="primary" id="submit">Create &amp; Continue</button>"""
    else:
        body = """<h1>Operations Console</h1>
<p class="muted">Sign in with your platform account.</p>
<div class="form-grid">
  <div><label>Username</label><input id="username" autocomplete="username"></div>
  <div><label>Password</label><input id="password" type="password" autocomplete="current-password"></div>
  <div><label>TOTP (if enabled)</label><input id="totp" inputmode="numeric"></div>
</div><button class="primary" id="submit">Sign In</button>"""
    return f"""<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Takeover Scanner — Sign In</title>
<link id="theme-style" rel="stylesheet" href="/gui/static/styles.css"></head>
<body data-theme="dark"><div class="login-wrap"><div class="panel login">{body}
<div id="error" class="empty"></div></div></div>
<script src="/gui/static/login.js"></script></body></html>"""


def create_gui_app(db: Database, auth: Auth, audit: AuditLog | None = None,
                   cfg: Config | None = None, host: str = "127.0.0.1",
                   port: int = 8090) -> FastAPI:
    app = FastAPI(title="Takeover Scanner GUI", version="1.0")
    app.mount("/gui/static", StaticFiles(directory=str(assets.STATIC_DIR)), name="gui-static")

    @app.middleware("http")
    async def _headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = "default-src 'self'"
        response.headers["Cache-Control"] = "no-store"
        return response

    def current_user(request: Request) -> dict | None:
        token = request.cookies.get("gui_token")
        if not token or not auth.session_valid(token):
            return None
        payload = auth.decode_token(token) or {}
        return {"username": payload.get("sub", ""), "role": payload.get("role", "viewer")}

    def require(user: dict | None, permission: str) -> dict:
        if not user:
            raise HTTPException(status_code=401, detail="unauthorized")
        if permission != "*" and not auth.has_permission(user["role"], permission):
            raise HTTPException(status_code=403, detail="forbidden")
        return user

    def program_scope(pid: int | None) -> ProgramScope | None:
        rules = db.list_scope_rules(int(pid)) if pid else []
        return ProgramScope.from_rules(rules) if rules else None

    def enforce_program_scope(pid: int | None, root: str) -> None:
        scope = program_scope(pid)
        if scope is None:
            return
        try:
            scope.enforce(root)
        except ScopeError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @app.get("/gui", response_class=HTMLResponse)
    def gui_root(request: Request):
        user = current_user(request)
        if not user:
            return RedirectResponse("/gui/login", status_code=303)
        pid = service.resolve_program(db, None)
        scope_rules = db.list_scope_rules(int(pid)) if pid else []
        return HTMLResponse(main_window.render(user, db.list_programs(), pid, scope_rules))

    @app.get("/gui/login", response_class=HTMLResponse)
    def gui_login():
        return HTMLResponse(_login_page(not db.list_users()))

    @app.post("/gui/api/setup")
    async def gui_setup(request: Request):
        if db.list_users():
            raise HTTPException(status_code=400, detail="users already exist")
        body = await request.json()
        username = str(body.get("username", "")).strip()
        password = str(body.get("password", ""))
        email = str(body.get("email", ""))
        if not username or not password:
            raise HTTPException(status_code=400, detail="username and password required")
        try:
            auth.create_user(username, email, password, "admin")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        token = auth.login(username, password, ip=request.client.host if request.client else "",
                           user_agent=request.headers.get("user-agent", ""))
        if not token:
            raise HTTPException(status_code=400, detail="login failed after setup")
        if audit:
            audit.write("gui_setup", username=username)
        resp = JSONResponse({"ok": True, "username": username, "role": "admin"})
        resp.set_cookie("gui_token", token, httponly=True, samesite="strict", path="/")
        return resp

    @app.post("/gui/api/login")
    async def gui_login_post(request: Request):
        body = await request.json()
        username = str(body.get("username", ""))
        password = str(body.get("password", ""))
        token = auth.login(username, password, totp_code=body.get("totp"),
                           ip=request.client.host if request.client else "",
                           user_agent=request.headers.get("user-agent", ""))
        if not token:
            if audit:
                audit.write("gui_login_failed", username=username)
            raise HTTPException(status_code=401, detail="invalid credentials")
        payload = auth.decode_token(token) or {}
        if audit:
            audit.write("gui_login", username=username)
        resp = JSONResponse({"ok": True, "username": payload.get("sub"),
                             "role": payload.get("role")})
        resp.set_cookie("gui_token", token, httponly=True, samesite="strict", path="/")
        return resp

    @app.post("/gui/api/logout")
    async def gui_logout(request: Request):
        token = request.cookies.get("gui_token")
        if token:
            auth.revoke_session(token)
        resp = JSONResponse({"ok": True})
        resp.delete_cookie("gui_token", path="/")
        return resp

    @app.get("/gui/api/page/{page}")
    def gui_page(page: str, request: Request, program_id: int | None = Query(None)):
        user = require(current_user(request), PAGE_PERMS.get(page, "scan:read"))
        module = PAGES.get(page)
        if module is None:
            raise HTTPException(status_code=404, detail="unknown page")
        pid = service.resolve_program(db, program_id)
        return module.load(db, pid, cfg, auth)

    @app.get("/gui/api/workspace/{module}")
    def gui_workspace(module: str, request: Request,
                      program_id: int | None = Query(None),
                      scope: str | None = Query(None)):
        permission = "admin" if module == "settings" else "scan:read"
        require(current_user(request), permission)
        if module not in workspace.MODULE_BY_ID:
            raise HTTPException(status_code=404, detail="unknown workspace")
        pid = service.resolve_program(db, program_id)
        return workspace.load(db, pid, cfg, module, scope)

    @app.post("/gui/api/workspace/{module}/action")
    async def gui_workspace_action(module: str, request: Request):
        permission = "admin" if module == "settings" else "scan:run"
        user = require(current_user(request), permission)
        if module not in workspace.MODULE_BY_ID:
            raise HTTPException(status_code=404, detail="unknown workspace")
        body = await request.json()
        action = str(body.get("action", "")).strip().lower()
        spec = workspace.MODULE_BY_ID[module]
        if action in ("stop", "pause", "resume"):
            task_id = body.get("task_id")
            if not task_id:
                active = workspace.load(db, service.resolve_program(db, None),
                                        cfg, module, body.get("scope"))
                task_id = active.get("status", {}).get("task_id")
            if not task_id:
                raise HTTPException(status_code=400, detail="no active task")
            status = {"stop": "cancelled", "pause": "paused",
                      "resume": "queued"}[action]
            if not TaskQueue(db).set_status(int(task_id), status):
                raise HTTPException(status_code=404, detail="task not found")
            if audit:
                audit.write("gui_task_control", module=module, action=action,
                            task_id=task_id, actor=user["username"])
            return {"task_id": int(task_id), "status": status}
        if action == "start":
            start = spec.get("start")
            if not start:
                raise HTTPException(status_code=400, detail="module has no start action")
            root = str(body.get("root", "")).strip().lower().rstrip(".")
            if not root:
                pid = service.resolve_program(db, body.get("program_id"))
                rows = db.list_targets(int(pid), "domain", limit=1) if pid else []
                root = rows[0]["value"] if rows else ""
            if not root:
                raise HTTPException(status_code=400, detail="target required")
            data = _cfg_dict(cfg)
            try:
                enforce(root, data, "scan",
                        authorized_flag=bool(body.get("authorize", True)))
            except AuthorizationError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            pid = body.get("program_id") or db.create_program(root, actor=user["username"])
            db.upsert_target(int(pid), root, "domain")
            enforce_program_scope(int(pid), root)
            payload = {"program_id": int(pid), "root": root, "module": module}
            tid = _spawn(f"gui.module.{module}", payload,
                         _module_handler(module))
            if audit:
                audit.write("gui_module_start", module=module, root=root,
                            program_id=pid, actor=user["username"])
            return {"task_id": tid, "program_id": int(pid), "root": root}
        pid = service.resolve_program(db, body.get("program_id"))
        return workspace.load(db, pid, cfg, module, body.get("scope"))

    @app.get("/gui/api/module/{module}/status")
    def gui_module_status(module: str, request: Request,
                          program_id: int | None = Query(None),
                          scope: str | None = Query(None)):
        require(current_user(request), "scan:read")
        if module not in workspace.MODULE_BY_ID:
            raise HTTPException(status_code=404, detail="unknown module")
        pid = service.resolve_program(db, program_id)
        return workspace.load(db, pid, cfg, module, scope)["status"]

    @app.get("/gui/api/module/{module}/results")
    def gui_module_results(module: str, request: Request,
                           program_id: int | None = Query(None),
                           scope: str | None = Query(None)):
        require(current_user(request), "scan:read")
        if module not in workspace.MODULE_BY_ID:
            raise HTTPException(status_code=404, detail="unknown module")
        pid = service.resolve_program(db, program_id)
        return workspace.load(db, pid, cfg, module, scope)["subtabs"]

    @app.get("/gui/api/module/{module}/evidence")
    def gui_module_evidence(module: str, request: Request,
                            program_id: int | None = Query(None),
                            scope: str | None = Query(None)):
        require(current_user(request), "scan:read")
        if module not in workspace.MODULE_BY_ID:
            raise HTTPException(status_code=404, detail="unknown module")
        pid = service.resolve_program(db, program_id)
        return {"evidence": workspace.load(db, pid, cfg, module, scope)["evidence"]}

    @app.get("/gui/api/search")
    def gui_search(request: Request, q: str = Query(""), program_id: int | None = Query(None)):
        require(current_user(request), "scan:read")
        pid = service.resolve_program(db, program_id)
        return service.search(db, pid, q)

    @app.get("/gui/api/findings/{finding_id}")
    def gui_finding(finding_id: int, request: Request):
        require(current_user(request), "scan:read")
        row = service.finding_detail(db, finding_id)
        if not row:
            raise HTTPException(status_code=404, detail="finding not found")
        return row

    @app.post("/gui/api/findings/{finding_id}")
    async def gui_update_finding(finding_id: int, request: Request):
        user = require(current_user(request), "scan:run")
        body = await request.json()
        row = db.update_finding(finding_id, body, actor=user["username"])
        if not row:
            raise HTTPException(status_code=404, detail="finding not found")
        if audit:
            audit.write("gui_finding_update", finding_id=finding_id, actor=user["username"])
        return row

    @app.post("/gui/api/findings/{finding_id}/comments")
    async def gui_finding_comment(finding_id: int, request: Request):
        user = require(current_user(request), "scan:run")
        body = await request.json()
        text = str(body.get("body", "")).strip()
        if not text:
            raise HTTPException(status_code=400, detail="comment body required")
        cid = db.add_finding_comment(finding_id, user["username"], text,
                                     bool(body.get("internal", True)))
        return {"id": cid}

    @app.post("/gui/api/targets")
    async def gui_target(request: Request):
        user = require(current_user(request), "scan:run")
        body = await request.json()
        value = str(body.get("value", "")).strip()
        if not value:
            raise HTTPException(status_code=400, detail="target value required")
        pid = body.get("program_id") or service.resolve_program(db, None)
        if not pid:
            pid = db.create_program(value, actor=user["username"])
        tid = db.upsert_target(int(pid), value, str(body.get("type", "subdomain")),
                               str(body.get("owner", "")), int(body.get("criticality", 0)),
                               body.get("metadata") or {})
        if audit:
            audit.write("gui_target_add", program_id=pid, value=value, actor=user["username"])
        return {"id": tid, "program_id": pid}

    @app.post("/gui/api/scope")
    async def gui_scope(request: Request):
        user = require(current_user(request), "scan:run")
        body = await request.json()
        raw = body.get("values")
        if raw is None:
            raw = body.get("value", "")
        values = raw if isinstance(raw, list) else [raw]
        kind = str(body.get("kind", "allow")).strip().lower() or "allow"
        target_type = str(body.get("target_type", "domain")).strip().lower() or "domain"
        cleaned: list[str] = []
        for item in values:
            value = str(item or "").strip().lower().rstrip(".")
            if value and value not in cleaned:
                cleaned.append(value)
        if not cleaned:
            raise HTTPException(status_code=400, detail="scope value required")
        if kind not in ("allow", "deny"):
            raise HTTPException(status_code=400, detail="kind must be allow or deny")
        if target_type not in ("domain", "subdomain", "ip", "cidr", "api"):
            raise HTTPException(status_code=400, detail="unsupported scope type")
        pid = body.get("program_id") or service.resolve_program(db, None)
        if not pid:
            pid = db.create_program(cleaned[0], actor=user["username"])
        existing = {(r.get("kind"), r.get("target_type"), r.get("value"))
                    for r in db.list_scope_rules(int(pid))}
        added = []
        for value in cleaned:
            key = (kind, target_type, value)
            if key in existing:
                continue
            added.append(db.add_scope_rule(int(pid), kind, target_type, value,
                                           source="gui"))
            existing.add(key)
        if audit:
            audit.write("gui_scope_add", program_id=pid, kind=kind,
                        target_type=target_type, values=cleaned,
                        actor=user["username"])
        return {"program_id": int(pid), "added": added,
                "scope_rules": db.list_scope_rules(int(pid))}

    def _spawn(task_name: str, payload: dict, handler) -> int:
        tid = TaskQueue(db).enqueue(task_name, payload, "gui")
        def _run():
            q = TaskQueue(db)
            worker = TaskWorker(q, f"gui-{task_name}-{tid}", {task_name: handler})
            worker.run_once("gui")
        threading.Thread(target=_run, name=f"gui-{task_name}-{tid}", daemon=True).start()
        return tid

    def _assessment_handler():
        def handler(payload: dict) -> dict:
            pid = int(payload["program_id"])
            root = str(payload["root"])
            modules = list(payload.get("modules") or ["recon", "takeover", "report"])
            data = _cfg_dict(cfg)
            scope = Scope.from_config(data)
            fpdb = FingerprintDB.from_config(data)
            audit_log = AuditLog(data["settings"].get("audit_log", "reports/audit.jsonl"))
            output = str(Path(data["settings"].get("report_dir", "reports")) / "gui" /
                         datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S"))
            from ..workflow.engine import run_modules
            results = run_modules(db, pid, root, modules, data, scope, audit_log,
                                  Metrics(), fpdb, output_dir=output, force=True)
            return {"program_id": pid, "root": root, "modules": _jsonable(results)}
        return handler

    def _workflow_handler():
        def handler(payload: dict) -> dict:
            pid = int(payload["program_id"])
            root = str(payload["root"])
            modules = list(payload.get("modules") or [])
            data = _cfg_dict(cfg)
            scope = Scope.from_config(data)
            fpdb = FingerprintDB.from_config(data)
            audit_log = AuditLog(data["settings"].get("audit_log", "reports/audit.jsonl"))
            from ..workflow.engine import run_modules, module_names
            results = run_modules(db, pid, root, modules or module_names(), data,
                                  scope, audit_log, Metrics(), fpdb, force=True)
            return {"program_id": pid, "root": root, "modules": _jsonable(results)}
        return handler

    def _module_handler(module_id: str):
        spec = workspace.MODULE_BY_ID[module_id]

        def handler(payload: dict) -> dict:
            pid = int(payload["program_id"])
            root = str(payload["root"])
            data = _cfg_dict(cfg)
            scope = Scope.from_config(data)
            start = spec.get("start") or {}
            if start.get("kind") == "workflow":
                fpdb = FingerprintDB.from_config(data)
                audit_log = AuditLog(data["settings"].get("audit_log", "reports/audit.jsonl"))
                from ..workflow.engine import run_modules
                results = run_modules(db, pid, root,
                                      list(start.get("modules") or []), data,
                                      scope, audit_log, Metrics(), fpdb,
                                      force=True, checks=list(start.get("checks") or []))
                return {"program_id": pid, "root": root,
                        "modules": _jsonable(results)}
            if start.get("kind") == "crawler":
                from ..platform.crawler import enqueue_crawl
                from ..platform.crawler.queue import CrawlerTaskWorker
                queued = enqueue_crawl(db, pid, root, data, queue="crawler")
                CrawlerTaskWorker(db, f"gui-crawler-{queued['task_id']}",
                                  data).run_once("crawler")
                return {"program_id": pid, "root": root,
                        "job_id": queued["job_id"]}
            if start.get("kind") == "report":
                findings = db.list_findings(limit=5000)
                if pid:
                    findings = [f for f in findings
                                if f.get("program_id") in (None, pid)]
                results = [{
                    "subdomain": f.get("subdomain"), "status": f.get("status"),
                    "matched_service": f.get("service"),
                    "final_target": f.get("target"),
                    "confidence": f.get("confidence"),
                    "http_status": f.get("http_status"),
                    "risk": {"severity": f.get("severity", "informational")},
                    "proof": {"level": "confirmed" if f.get("status") == "vulnerable"
                              else "probable", "score": 0},
                    "validation": {},
                } for f in findings]
                saved = Report(data["settings"].get("report_dir", "reports")).save(
                    [root] if root else ["report"], results, 0.0)
                return {"program_id": pid, "root": root, "report": saved}
            return {"program_id": pid, "root": root}

        return handler

    @app.post("/gui/api/assess")
    async def gui_assess(request: Request):
        user = require(current_user(request), "scan:run")
        body = await request.json()
        root = str(body.get("root", "")).strip().lower().rstrip(".")
        if not root:
            raise HTTPException(status_code=400, detail="root required")
        data = _cfg_dict(cfg)
        try:
            enforce(root, data, "scan", authorized_flag=bool(body.get("authorize")))
        except AuthorizationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        pid = body.get("program_id") or db.create_program(root, actor=user["username"])
        db.upsert_target(int(pid), root, "domain")
        enforce_program_scope(int(pid), root)
        modules = list(body.get("modules") or ["recon", "takeover", "report"])
        tid = _spawn("gui.assess", {"program_id": int(pid), "root": root,
                                    "modules": modules}, _assessment_handler())
        if audit:
            audit.write("gui_assess", program_id=pid, root=root, actor=user["username"])
        return {"task_id": tid, "program_id": int(pid), "root": root}

    @app.post("/gui/api/workflows/run")
    async def gui_workflow(request: Request):
        user = require(current_user(request), "scan:run")
        body = await request.json()
        root = str(body.get("root", "")).strip().lower().rstrip(".")
        pid = body.get("program_id") or service.resolve_program(db, None)
        if not root and pid:
            rows = db.list_targets(int(pid), "domain", limit=1)
            root = rows[0]["value"] if rows else ""
        if not root:
            raise HTTPException(status_code=400, detail="root required")
        if not pid:
            pid = db.create_program(root, actor=user["username"])
        db.upsert_target(int(pid), root, "domain")
        enforce_program_scope(int(pid), root)
        data = _cfg_dict(cfg)
        try:
            enforce(root, data, "scan", authorized_flag=bool(body.get("authorize", True)))
        except AuthorizationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        modules = list(body.get("modules") or [])
        tid = _spawn("gui.workflow", {"program_id": int(pid), "root": root,
                                      "modules": modules}, _workflow_handler())
        return {"task_id": tid, "program_id": int(pid), "root": root}

    @app.post("/gui/api/reports/generate")
    async def gui_report(request: Request):
        user = require(current_user(request), "scan:run")
        body = await request.json()
        pid = body.get("program_id") or service.resolve_program(db, None)
        findings = db.list_findings(limit=5000)
        if pid:
            findings = [f for f in findings if f.get("program_id") in (None, pid)]
        roots = [t["value"] for t in (db.list_targets(int(pid), "domain", limit=5)
                                     if pid else [])] or ["report"]
        results = [{
            "subdomain": f.get("subdomain"), "status": f.get("status"),
            "matched_service": f.get("service"), "final_target": f.get("target"),
            "confidence": f.get("confidence"), "http_status": f.get("http_status"),
            "risk": {"severity": f.get("severity", "informational")},
            "proof": {"level": "confirmed" if f.get("status") == "vulnerable" else "probable",
                      "score": 0}, "validation": {},
        } for f in findings]
        saved = Report(cfg.settings.report_dir if cfg else "reports").save(roots, results, 0.0)
        scans = db.list_scans(limit=1)
        if scans:
            db.record_report(int(scans[0]["id"]), saved.get("html", ""), "html")
        if audit:
            audit.write("gui_report", program_id=pid, actor=user["username"])
        return {"id": scans[0]["id"] if scans else None, "path": saved.get("html"),
                "summary": saved.get("summary")}

    @app.post("/gui/api/crawler/run")
    async def gui_crawler(request: Request):
        user = require(current_user(request), "scan:run")
        body = await request.json()
        seed = str(body.get("seed", "")).strip()
        if not seed:
            raise HTTPException(status_code=400, detail="seed required")
        pid = body.get("program_id") or service.resolve_program(db, None)
        if not pid:
            pid = db.create_program(seed, actor=user["username"])
        from ..platform.crawler import enqueue_crawl
        from ..platform.crawler.queue import CrawlerTaskWorker
        queued = enqueue_crawl(db, int(pid), seed, cfg.model_dump() if cfg else None,
                               queue="crawler")
        def _run():
            CrawlerTaskWorker(db, f"gui-crawler-{queued['task_id']}",
                              cfg.model_dump() if cfg else None).run_once("crawler")
        threading.Thread(target=_run, name=f"gui-crawler-{queued['task_id']}",
                         daemon=True).start()
        if audit:
            audit.write("gui_crawl", program_id=pid, seed=seed, actor=user["username"])
        return {"job_id": queued["job_id"], "task_id": queued["task_id"]}

    @app.post("/gui/api/users")
    async def gui_user(request: Request):
        user = require(current_user(request), "admin")
        body = await request.json()
        try:
            uid = auth.create_user(str(body.get("username", "")), str(body.get("email", "")),
                                   str(body.get("password", "")),
                                   str(body.get("role", "viewer")))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if audit:
            audit.write("gui_user_create", username=body.get("username"), actor=user["username"])
        return {"id": uid}

    @app.post("/gui/api/roles")
    async def gui_role(request: Request):
        user = require(current_user(request), "admin")
        body = await request.json()
        name = str(body.get("name", "")).strip()
        perms = list(body.get("permissions") or [])
        if not name:
            raise HTTPException(status_code=400, detail="role name required")
        rid = auth.create_role(name, perms)
        return {"id": rid}

    @app.get("/gui/api/notifications")
    def gui_notifications(request: Request):
        require(current_user(request), "scan:read")
        return {"notifications": db.list_notifications(limit=100)}

    @app.get("/gui/api/health")
    def gui_health():
        return {"ok": True, "schema": db.schema_version(),
                "health": db.health_check(), "time": time.time()}

    return app


def serve(app: FastAPI, host: str = "127.0.0.1", port: int = 8090) -> None:
    import uvicorn
    uvicorn.run(app, host=host, port=port)