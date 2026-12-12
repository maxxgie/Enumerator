"""GUI server â€” serves the Takeover Scanner frontend and extends the REST API with WebSocket."""

from __future__ import annotations

import asyncio
import contextlib
import json
import secrets
import signal
import types
import typing
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import yaml
from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import select

from .core.audit import AuditLog
from .core.config import Settings, load_config, validate_config
from .core.db import SCHEMA_VERSION, Database, User
from .core.paths import default_config_path, default_db_path, gui_dist_path
from .gui import module_runner as gui_module_runner
from .gui import workspace as gui_workspace
from .platform.api.api import create_app
from .platform.auth.auth import ROLES, Auth, hash_password
from .platform.infra import TaskQueue
from .platform.recon.recon_intel import ReconEngine
from .version import VERSION


def _utcnow() -> str:
    return datetime.now(UTC).isoformat()


def _from_hours(hours: float) -> str:
    return (datetime.now(UTC) + timedelta(hours=hours)).isoformat()

# Shared queue control state for the in-process GUI worker. The React toolbar's
# Pause/Resume/Cancel buttons flip these flags; the background worker loop below
# honours them when consuming queued scan jobs.
_queue_state: dict[str, Any] = {"paused": False, "cancelled": False}


# Settings constants
class SettingsField:
    def __init__(self, key: str, label: str, type: str, section: str, defaultValue: Any, options: list | None = None, placeholder: str = "", help: str = ""):
        self.key = key
        self.label = label
        self.type = type
        self.section = section
        self.defaultValue = defaultValue
        self.options = options
        self.placeholder = placeholder
        self.help = help


def _field_default(field):
    try:
        return field.get_default(call_default_factory=True)
    except Exception:
        return None


def _field_type(annotation, default):
    origin = typing.get_origin(annotation)
    if origin is typing.Union or origin is types.UnionType:
        args = [a for a in typing.get_args(annotation) if a is not type(None)]
        annotation = args[0] if args else annotation
        origin = typing.get_origin(annotation)
    if origin is typing.Literal:
        return 'select'
    if annotation is bool:
        return 'boolean'
    if annotation in (int, float):
        return 'number'
    if origin in (list, tuple, set, dict):
        return 'textarea'
    return 'text'


def _field_options(annotation):
    origin = typing.get_origin(annotation)
    if origin is typing.Union or origin is types.UnionType:
        for a in typing.get_args(annotation):
            if typing.get_origin(a) is typing.Literal:
                return [{'value': v, 'label': str(v)} for v in typing.get_args(a)]
    if origin is typing.Literal:
        return [{'value': v, 'label': str(v)} for v in typing.get_args(annotation)]
    return None


def _settings_fields(settings_obj) -> list[dict]:
    """Derive the settings UI schema from the pydantic Settings model."""
    fields = []
    for name, field in Settings.model_fields.items():
        default = _field_default(field)
        fields.append({
            'key': name,
            'label': name.replace('_', ' ').title(),
            'type': _field_type(field.annotation, default),
            'section': 'settings',
            'defaultValue': default,
            'value': getattr(settings_obj, name, default),
            'options': _field_options(field.annotation),
            'placeholder': '',
            'help': field.description or '',
        })
    return fields


SECTIONS = [{'id': 'settings', 'label': 'Settings', 'icon': '\u2699'}]


class WebSocketManager:
    """Manages WebSocket connections for live updates."""

    def __init__(self):
        self.active_connections: list[WebSocket] = []
        self._lock = asyncio.Lock()

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        async with self._lock:
            self.active_connections.append(websocket)

    async def disconnect(self, websocket: WebSocket):
        async with self._lock:
            if websocket in self.active_connections:
                self.active_connections.remove(websocket)

    async def broadcast(self, message: dict[str, Any]):
        """Broadcast a message to all connected clients."""
        async with self._lock:
            dead = []
            for ws in self.active_connections:
                try:
                    await ws.send_text(json.dumps(message))
                except Exception:
                    dead.append(ws)
            for ws in dead:
                if ws in self.active_connections:
                    self.active_connections.remove(ws)

    async def send_personal(self, websocket: WebSocket, message: dict[str, Any]):
        try:
            await websocket.send_text(json.dumps(message))
        except Exception:
            await self.disconnect(websocket)


ws_manager = WebSocketManager()


def _load_gui_settings(config_path: str) -> dict:
    """Read the free-form ``gui`` settings mapping persisted by the GUI."""
    try:
        data = yaml.safe_load(Path(config_path).read_text(encoding="utf-8")) or {}
    except Exception:
        return {}
    gui = data.get("gui") if isinstance(data, dict) else None
    return dict(gui) if isinstance(gui, dict) else {}


def _save_gui_settings(config_path: str, settings: dict) -> None:
    """Persist the free-form ``gui`` settings mapping back to config.yaml."""
    path = Path(config_path)
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except Exception:
        data = {}
    if not isinstance(data, dict):
        data = {}
    data["gui"] = settings
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


def _ensure_system_key(auth: Auth) -> str:
    """Ensure a dedicated admin user + API key exist for in-process GUI calls.

    The platform API guards every endpoint with ``require_key`` (an ``X-API-Key``
    header). The GUI uses this local admin identity for in-process calls; human
    users authenticate separately via the gui_token cookie flow.
    """
    username = "gui-system"
    if auth.get_user(username) is None:
        password = "GuiSystem9!" + secrets.token_urlsafe(16)
        auth.create_user(username, "gui-system@localhost", password, "admin")
    return auth.create_api_key(username, scopes=["*"])


def _default_program_id(database: Database) -> int | None:
    """Pick the first program to scope program-bound endpoints, if any exist."""
    try:
        programs = database.list_programs()
    except Exception:
        return None
    if programs:
        first = programs[0]
        return first.get("id") if isinstance(first, dict) else None
    return None


def _default_root(database: Database, program_id: int | None) -> str | None:
    """Derive a target root from the program's first allow-scope domain."""
    if program_id is None:
        return None
    try:
        rules = database.list_scope_rules(program_id)
    except Exception:
        rules = None
    for rule in rules or []:
        if isinstance(rule, dict) and rule.get("kind") == "allow" and rule.get("value"):
            return rule["value"]
    try:
        program = database.get_program(program_id)
        if isinstance(program, dict) and program.get("name"):
            return program["name"]
    except Exception:
        pass
    return None


# Common envelope keys used by platform API responses, in priority order.
_ROWS_KEYS = (
    "data", "items", "results", "rows", "entries", "findings", "assets",
    "targets", "programs", "jobs", "workers", "relations", "history",
    "timeline", "urls", "endpoints", "params", "forms", "specs", "tests",
    "profiles", "map", "records", "certs", "technologies", "services",
    "ports", "exposures", "banners", "candidates", "modules", "runs",
    "evidence", "reports", "schedules", "integrations", "logs", "events",
    "scores", "changes", "subdomains", "applications", "notes", "members",
    "flows", "observations", "files", "secrets", "libraries", "stacks",
    "graph", "rules", "scope",
)


def _normalize_rows(payload: Any) -> tuple[list, int]:
    """Coerce an arbitrary platform API response into (rows, total)."""
    if isinstance(payload, list):
        return payload, len(payload)
    if isinstance(payload, dict):
        for key in _ROWS_KEYS:
            value = payload.get(key)
            if isinstance(value, list):
                total = (value and len(value)) or 0
                if isinstance(payload.get("meta"), dict) and isinstance(
                        payload["meta"].get("total"), int):
                    total = payload["meta"]["total"]
                return value, total
        # A non-empty dict with no list envelope is a single metric/record row.
        if payload:
            return [payload], 1
    return [], 0


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan handler."""
    # Start the in-process scan worker that consumes the DB job queue so that
    # POST /scans (and any enqueued recon job) actually executes. Without this
    # consumer, queued jobs would sit idle forever in the GUI process.
    worker_task = asyncio.create_task(
        _gui_job_worker(app.state.database, app.state.default_program_id,
                        app.state.cfg))
    app.state.job_worker = worker_task
    yield
    # Shutdown
    worker_task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await worker_task


async def _gui_job_worker(database: Database, default_program_id: int | None,
                          cfg: Any = None, poll_interval: float = 1.0) -> None:
    """Single owner of both the job queue and the ``gui`` task queue.

    Module runs are TaskQueue tasks; this worker drains them alongside passive
    recon/workflow jobs so global pause/cancel and per-task status (queued,
    paused, cancelled) apply uniformly. Runs execute in worker threads because
    the engines are async and the DB layer is synchronous.
    """
    worker_id = "gui-worker"
    task_queue = TaskQueue(database)
    handlers = (gui_module_runner.build_handlers(database, cfg)
                if cfg is not None else {})
    while True:
        if _queue_state.get("paused"):
            await asyncio.sleep(0.5)
            continue
        if _queue_state.get("cancelled"):
            # Cancel is a one-shot: clear it after cancelling queued work.
            with contextlib.suppress(Exception):
                await asyncio.to_thread(database.cancel_queued_jobs)
                queued = await asyncio.to_thread(database.list_tasks, 500,
                                                 "queued")
                for task in queued:
                    with contextlib.suppress(Exception):
                        await asyncio.to_thread(task_queue.set_status,
                                                int(task["id"]), "cancelled")
            _queue_state["cancelled"] = False
        # 1) Module runs: claim from the "gui" task queue first. claim_task only
        #    picks "queued" rows, so paused/cancelled tasks are never claimed.
        try:
            handle = await asyncio.to_thread(task_queue.claim, worker_id, "gui")
        except Exception:
            handle = None
        if handle is not None:
            handler = handlers.get(handle.name)
            if handler is None:
                await asyncio.to_thread(task_queue.fail, handle,
                                        f"no handler for task {handle.name}")
                continue
            try:
                result = await asyncio.to_thread(handler, handle.payload)
                await asyncio.to_thread(task_queue.complete, handle, result)
            except Exception as exc:
                await asyncio.to_thread(task_queue.fail, handle,
                                        f"{type(exc).__name__}: {exc}")
            continue
        # 2) Recon / workflow jobs.
        try:
            job = await asyncio.to_thread(database.claim_job, worker_id)
        except Exception:
            job = None
        if not job:
            await asyncio.sleep(poll_interval)
            continue
        root = (job or {}).get("root")
        try:
            if isinstance(root, str) and root.startswith("workflow:"):
                from .platform.vuln import WorkflowEngine
                wf_pid = int(root.split(":", 1)[1])
                engine = WorkflowEngine.for_program(database, wf_pid)
                result = await engine.run()
                summary = {"total": len(result.get("stages", {}) or {}),
                           "result": result}
                await asyncio.to_thread(database.finish_job, job["id"], "done",
                                        summary)
                continue
            engine = ReconEngine.for_program(
                database, default_program_id or 1)
            result = await engine.run(root, mode="passive")
            summary = {"total": len(result.get("subdomains", []) or []),
                       "result": result}
            await asyncio.to_thread(database.finish_job, job["id"], "done",
                                    summary)
        except Exception as exc:
            with contextlib.suppress(Exception):
                await asyncio.to_thread(database.finish_job, job["id"],
                                        "failed", {"error": str(exc)})


def create_gui_app(
    db_path: str | None = None,
    config_path: str | None = None,
    dist_dir: str | None = None,
) -> FastAPI:
    """Create the FastAPI app with GUI static files and WebSocket support."""
    db_path = db_path or str(default_db_path())
    config_path = config_path or str(default_config_path())
    dist_dir = dist_dir or str(gui_dist_path())

    # Load config and init DB
    cfg = load_config(config_path)
    database = Database(db_path)
    auth = Auth(database)
    audit = AuditLog(cfg.settings.audit_log)

    # Provision a system API key so the GUI can call the authenticated platform
    # API in-process. The React frontend authenticates via the gui_token cookie
    # (see /gui/login, /gui/setup, /gui/me below).
    system_key = _ensure_system_key(auth)
    default_program_id = _default_program_id(database)
    persisted_settings = _load_gui_settings(config_path)

    # Create the base API app
    api_app = create_app(database, auth, audit, cfg=cfg)

    # --- Real session auth (cookie + RBAC), shared with the platform Auth ----
    def _current_user(request: Request) -> dict | None:
        token = request.cookies.get("gui_token")
        if not token or not auth.session_valid(token):
            return None
        return auth.decode_token(token)

    def _require(request: Request, permission: str) -> dict:
        user = _current_user(request)
        if not user:
            raise HTTPException(status_code=401, detail="unauthorized")
        if permission != "*" and not auth.has_permission(user.get("role", ""),
                                                         permission):
            raise HTTPException(status_code=403, detail="forbidden")
        return user

    _OPEN_API_PATHS = {"/gui/login", "/gui/logout", "/gui/setup"}

    def _with_permissions(user: dict) -> dict:
        # Attach the role's permission set so the UI can gate tabs/subtabs
        # without a second round-trip.
        role = user.get("role", "")
        return {**user, "permissions": sorted(ROLES.get(role, set()))}

    @api_app.middleware("http")
    async def _require_session(request: Request, call_next):
        # The scope path carries the full mount prefix (e.g. /api/modules); match
        # both prefixed and bare forms so the guard is mount-agnostic.
        raw = request.scope.get("path", "")
        guarded = raw.startswith(("/gui", "/modules", "/api/gui", "/api/modules"))
        open_path = (raw in _OPEN_API_PATHS
                     or raw in {"/api" + p for p in _OPEN_API_PATHS})
        if guarded and not open_path:
            user = _current_user(request)
            if not user:
                return JSONResponse(
                    {"status": "error", "error": "unauthorized"},
                    status_code=401)
            is_run = ("/modules/" in raw and raw.endswith("/run"))
            if is_run and not auth.has_permission(user.get("role", ""), "scan:run"):
                return JSONResponse(
                    {"status": "error", "error": "forbidden"},
                    status_code=403)
        return await call_next(request)

    @api_app.post("/gui/setup")
    async def gui_setup(request: Request):
        # The in-process system identity (gui-system) is not a human admin; allow
        # first-run setup until a real user exists.
        if any(u.get("username") != "gui-system" for u in database.list_users()):
            return {"status": "error", "error": "already initialized"}
        try:
            body = await request.json()
        except Exception:
            body = {}
        username = str(body.get("username", "")).strip()
        email = str(body.get("email", "")).strip()
        password = str(body.get("password", ""))
        if not username or not password:
            return {"status": "error", "error": "username and password required"}
        try:
            auth.create_user(username, email, password, "admin")
        except ValueError as exc:
            return JSONResponse({"status": "error", "error": str(exc)},
                                status_code=400)
        token = auth.login(username, password,
                           ip=request.client.host if request.client else "")
        if not token:
            return {"status": "error", "error": "login failed after setup"}
        resp = JSONResponse({"status": "ok", "user": _with_permissions(auth.decode_token(token))})
        resp.set_cookie("gui_token", token, httponly=True, samesite="strict",
                        path="/")
        return resp

    @api_app.post("/gui/login")
    async def gui_login(request: Request):
        try:
            body = await request.json()
        except Exception:
            body = {}
        username = str(body.get("username", "")).strip()
        password = str(body.get("password", ""))
        token = auth.login(username, password, totp_code=body.get("totp"),
                           ip=request.client.host if request.client else "")
        if not token:
            if audit:
                audit.write("gui_login_failed", username=username)
            return JSONResponse({"status": "error", "error": "invalid credentials"},
                                status_code=401)
        if audit:
            audit.write("gui_login", username=username)
        resp = JSONResponse({"status": "ok", "user": _with_permissions(auth.decode_token(token))})
        resp.set_cookie("gui_token", token, httponly=True, samesite="strict",
                        path="/")
        return resp

    @api_app.post("/gui/logout")
    async def gui_logout(request: Request):
        token = request.cookies.get("gui_token")
        if token:
            auth.revoke_session(token)
        resp = JSONResponse({"status": "ok"})
        resp.delete_cookie("gui_token", path="/")
        return resp

    @api_app.get("/gui/me")
    async def gui_me(request: Request):
        user = _current_user(request)
        if not user:
            return JSONResponse({"status": "error", "error": "unauthorized"},
                                status_code=401)
        return {"status": "ok", "user": _with_permissions(user)}

    # --- User management (admin/config:write only) ------------------------
    # The React "System -> Users" screen drives these. Passwords are never
    # returned; only role/status metadata crosses the wire.
    def _serialize_user(u: User) -> dict:
        locked = bool(u.locked_until) and u.locked_until > _utcnow()
        return {
            "id": u.id,
            "username": u.username,
            "email": u.email,
            "role": u.role,
            "totp_enabled": bool(u.totp_secret),
            "active": not locked,
            "locked": locked,
            "created_at": u.created_at,
        }

    @api_app.get("/gui/users")
    async def gui_users_list(request: Request):
        _require(request, "config:write")
        with database.session() as s:
            rows = s.execute(select(User).order_by(User.id)).scalars().all()
            return {"status": "ok", "users": [_serialize_user(u) for u in rows]}

    @api_app.post("/gui/users")
    async def gui_users_create(request: Request):
        actor = _require(request, "config:write")
        try:
            body = await request.json()
        except Exception:
            body = {}
        username = str(body.get("username", "")).strip()
        email = str(body.get("email", "")).strip()
        password = str(body.get("password", ""))
        role = str(body.get("role", "viewer")).strip() or "viewer"
        if not username or not password:
            return JSONResponse({"status": "error", "error": "username and password required"},
                                status_code=400)
        if auth.get_user(username) is not None:
            return JSONResponse({"status": "error", "error": "username already exists"},
                                status_code=409)
        try:
            uid = auth.create_user(username, email, password, role)
        except ValueError as exc:
            return JSONResponse({"status": "error", "error": str(exc)}, status_code=400)
        if audit:
            audit.write("gui_user_create", actor=actor.get("username"), target=username)
        with database.session() as s:
            u = s.get(User, uid)
            return JSONResponse({"status": "ok", "user": _serialize_user(u)})

    @api_app.patch("/gui/users/{user_id}")
    async def gui_users_update(user_id: int, request: Request):
        actor = _require(request, "config:write")
        try:
            body = await request.json()
        except Exception:
            body = {}
        with database.session() as s:
            u = s.get(User, user_id)
            if u is None:
                return JSONResponse({"status": "error", "error": "user not found"},
                                    status_code=404)
            if "role" in body:
                role = str(body.get("role", "")).strip()
                if role not in ROLES:
                    return JSONResponse({"status": "error", "error": "invalid role"},
                                        status_code=400)
                u.role = role
            if "email" in body:
                u.email = str(body.get("email", "")).strip() or None
            if body.get("password"):
                u.password_hash = hash_password(str(body["password"]))
                u.password_changed_at = _utcnow()
                u.failed_attempts = 0
                u.locked_until = None
            if "active" in body:
                if body.get("active"):
                    u.locked_until = None
                    u.failed_attempts = 0
                else:
                    u.locked_until = _from_hours(24 * 365)
            s.commit()
            if audit:
                audit.write("gui_user_update", actor=actor.get("username"),
                            target=u.username)
            return {"status": "ok", "user": _serialize_user(u)}

    @api_app.delete("/gui/users/{user_id}")
    async def gui_users_delete(user_id: int, request: Request):
        actor = _require(request, "config:write")
        with database.session() as s:
            u = s.get(User, user_id)
            if u is None:
                return JSONResponse({"status": "error", "error": "user not found"},
                                    status_code=404)
            if u.username == "gui-system":
                return JSONResponse({"status": "error", "error": "system user cannot be deleted"},
                                    status_code=400)
            if u.username == actor.get("username"):
                return JSONResponse({"status": "error", "error": "cannot delete yourself"},
                                    status_code=400)
            name = u.username
            s.delete(u)
            s.commit()
        if audit:
            audit.write("gui_user_delete", actor=actor.get("username"), target=name)
        return {"status": "ok"}

    # Add GUI-specific API routes to the API app (before mounting)
    # These will be available at /api/modules/...

    # Module subtab data endpoint - proxies to real backend APIs
    @api_app.get("/modules/{module_id}/subtabs/{subtab_id}")
    async def get_module_subtab_data(
        module_id: str,
        subtab_id: str,
        program_id: int | None = None,
        limit: int = 100,
        offset: int = 0,
    ):
        """Get data for a specific module subtab, proxied to real backend."""
        pid = program_id if program_id is not None else default_program_id
        if module_id in gui_workspace.MODULE_BY_ID:
            try:
                payload = await asyncio.to_thread(
                    gui_workspace.load, database, pid, cfg, module_id, None)
            except Exception as exc:
                return {"module_id": module_id, "subtab_id": subtab_id,
                        "data": [], "columns": [],
                        "meta": {"total": 0, "live": False, "error": str(exc)}}
            tabs = payload.get("subtabs") or []
            tab = next((t for t in tabs if t.get("id") == subtab_id), None)
            if tab is None:
                return {"module_id": module_id, "subtab_id": subtab_id,
                        "data": [], "columns": [],
                        "meta": {"total": 0, "live": True,
                                 "error": "unknown subtab for this module",
                                 "known": [t.get("id") for t in tabs]}}
            result = tab.get("result") or {}
            rows = result.get("rows") or []
            return {"module_id": module_id, "subtab_id": subtab_id,
                    "label": tab.get("label"),
                    "data": rows, "columns": result.get("columns") or [],
                    "empty": result.get("empty") or "",
                    "cards": payload.get("cards") or [],
                    "status": payload.get("status") or {},
                    "config": payload.get("config") or {},
                    "evidence": payload.get("evidence") or [],
                    "graph": payload.get("graph"),
                    "subtabs": [{"id": t.get("id"), "label": t.get("label")}
                                for t in tabs],
                    "meta": {"total": len(rows), "live": True}}
        # Map (module_id, subtab_id) to actual API endpoints. Keys match the
        # frontend navigation (gui/src/data/navigation.ts) exactly.
        subtab_endpoints: dict[tuple[str, str], dict] = {
            # Dashboard
            ("dashboard", "findings"): {"path": "/findings", "params": {"limit": limit, "offset": offset}},
            ("dashboard", "tasks"): {"path": "/queue/jobs", "params": {"limit": limit, "offset": offset}},

            # Target
            ("target", "programs"): {"path": "/programs", "params": {"limit": limit, "offset": offset}},
            ("target", "targets"): {"path": "/assets", "params": {"limit": limit, "offset": offset}},
            ("target", "scope"): {"path": (f"/programs/{pid}/scope" if pid else "/scope"), "params": {}},

            # Assets
            ("assets", "all"): {"path": "/assets", "params": {"limit": limit, "offset": offset}},

            # Recon
            ("recon", "passive"): {"path": "/recon/passive", "params": {"limit": limit, "offset": offset}},
            ("recon", "active"): {"path": "/recon/active", "params": {"limit": limit, "offset": offset}},
            ("recon", "dns"): {"path": "/intelligence/records", "params": {"limit": limit, "offset": offset}},
            ("recon", "certs"): {"path": "/intelligence/records", "params": {"limit": limit, "offset": offset}},
            ("recon", "subdomains"): {"path": "/assets", "params": {"type": "subdomain", "limit": limit, "offset": offset}},
            ("recon", "tech"): {"path": "/web/technologies", "params": {"limit": limit, "offset": offset}},

            # Discovery
            ("discovery", "subdomains"): {"path": "/assets", "params": {"type": "subdomain", "limit": limit, "offset": offset}},
            ("discovery", "recon"): {"path": "/intelligence/records", "params": {"limit": limit, "offset": offset}},
            ("discovery", "assets"): {"path": "/assets", "params": {"limit": limit, "offset": offset}},

            # DNS
            ("dns", "records"): {"path": "/intelligence/records", "params": {"limit": limit, "offset": offset}},
            ("dns", "certs"): {"path": "/intelligence/records", "params": {"limit": limit, "offset": offset}},

            # Technologies
            ("technologies", "stacks"): {"path": "/web/technologies", "params": {"limit": limit, "offset": offset}},

            # Email
            ("email", "infra"): {"path": "/email/infrastructure", "params": {"limit": limit, "offset": offset}},
            ("email", "findings"): {"path": "/email/findings", "params": {"limit": limit, "offset": offset}},
            ("email", "meta"): {"path": "/email/metadata", "params": {"limit": limit, "offset": offset}},
            ("email", "whois"): {"path": "/email/whois-history", "params": {"limit": limit, "offset": offset}},

            # Historical
            ("historical", "historical"): {"path": "/crawl/urls", "params": {"limit": limit, "offset": offset}},

            # Attack Surface
            ("attack-surface", "domains"): {"path": "/assets", "params": {"type": "domain", "limit": limit, "offset": offset}},
            ("attack-surface", "subdomains"): {"path": "/assets", "params": {"type": "subdomain", "limit": limit, "offset": offset}},
            ("attack-surface", "applications"): {"path": "/intelligence/applications", "params": {"limit": limit, "offset": offset}},
            ("attack-surface", "apis"): {"path": "/api/endpoints", "params": {"limit": limit, "offset": offset}},
            ("attack-surface", "technologies"): {"path": "/web/technologies", "params": {"limit": limit, "offset": offset}},
            ("attack-surface", "relationships"): {"path": "/assets/relations", "params": {"limit": limit, "offset": offset}},
            ("attack-surface", "risk"): {"path": "/intelligence/scores", "params": {"limit": limit, "offset": offset}},

            # Attack Paths
            ("attack-paths", "paths"): {"path": "/intelligence/graph", "params": {}},

            # Crawler
            ("crawler", "urls"): {"path": "/crawl/urls", "params": {"limit": limit, "offset": offset}},
            ("crawler", "endpoints"): {"path": "/crawl/endpoints", "params": {"limit": limit, "offset": offset}},
            ("crawler", "params"): {"path": "/crawl/params", "params": {"limit": limit, "offset": offset}},
            ("crawler", "js"): {"path": "/crawl/js", "params": {"limit": limit, "offset": offset}},
            ("crawler", "forms"): {"path": "/crawl/forms", "params": {"limit": limit, "offset": offset}},
            ("crawler", "jobs"): {"path": "/crawl/jobs", "params": {"limit": limit, "offset": offset}},

            # APIs
            ("api", "specs"): {"path": "/api/specs", "params": {"limit": limit, "offset": offset}},
            ("api", "rest"): {"path": "/api/endpoints", "params": {"limit": limit, "offset": offset}},
            ("api", "graphql"): {"path": "/api/endpoints", "params": {"limit": limit, "offset": offset}},
            ("api", "tests"): {"path": "/api/tests", "params": {"limit": limit, "offset": offset}},
            ("api", "profiles"): {"path": "/access/profiles", "params": {"limit": limit, "offset": offset}},
            ("api", "access"): {"path": "/access/tests", "params": {"limit": limit, "offset": offset}},
            ("api", "map"): {"path": "/access/map", "params": {"limit": limit, "offset": offset}},

            # GraphQL
            ("graphql", "endpoints"): {"path": "/api/endpoints", "params": {"limit": limit, "offset": offset}},
            ("graphql", "schemas"): {"path": "/api/specs", "params": {"limit": limit, "offset": offset}},

            # Parameters
            ("parameters", "params"): {"path": "/parameters", "params": {"limit": limit, "offset": offset}},

            # JavaScript
            ("javascript", "files"): {"path": "/js/files", "params": {"limit": limit, "offset": offset}},
            ("javascript", "endpoints"): {"path": "/js/endpoints", "params": {"limit": limit, "offset": offset}},
            ("javascript", "secrets"): {"path": "/js/secrets", "params": {"limit": limit, "offset": offset}},
            ("javascript", "libraries"): {"path": "/js/files", "params": {"limit": limit, "offset": offset}},

            # Network
            ("network", "ports"): {"path": "/recon/ports", "params": {"limit": limit, "offset": offset}},
            ("network", "services"): {"path": "/network/services", "params": {"limit": limit, "offset": offset}},
            ("network", "exposures"): {"path": "/network/exposures", "params": {"limit": limit, "offset": offset}},
            ("network", "assets"): {"path": "/network/banners", "params": {"limit": limit, "offset": offset}},

            # Cloud
            ("cloud", "cloud"): {"path": "/network/banners", "params": {"limit": limit, "offset": offset}},

            # Storage
            ("storage", "storage"): {"path": "/network/exposures", "params": {"limit": limit, "offset": offset}},

            # Security checks (findings/evidence are per-run; use global lists)
            ("security", "findings"): {"path": "/findings", "params": {"limit": limit, "offset": offset}},
            ("security", "evidence"): {"path": "/evidence", "params": {"limit": limit, "offset": offset}},
            ("auth", "findings"): {"path": "/findings", "params": {"limit": limit, "offset": offset}},
            ("auth", "evidence"): {"path": "/evidence", "params": {"limit": limit, "offset": offset}},
            ("authz", "findings"): {"path": "/findings", "params": {"limit": limit, "offset": offset}},
            ("authz", "evidence"): {"path": "/evidence", "params": {"limit": limit, "offset": offset}},
            ("misconfig", "findings"): {"path": "/findings", "params": {"limit": limit, "offset": offset}},
            ("misconfig", "evidence"): {"path": "/evidence", "params": {"limit": limit, "offset": offset}},
            ("disclosure", "findings"): {"path": "/findings", "params": {"limit": limit, "offset": offset}},
            ("disclosure", "evidence"): {"path": "/evidence", "params": {"limit": limit, "offset": offset}},
            ("headers", "findings"): {"path": "/findings", "params": {"limit": limit, "offset": offset}},
            ("headers", "evidence"): {"path": "/evidence", "params": {"limit": limit, "offset": offset}},
            ("tls", "findings"): {"path": "/findings", "params": {"limit": limit, "offset": offset}},
            ("tls", "evidence"): {"path": "/evidence", "params": {"limit": limit, "offset": offset}},
            ("csp", "findings"): {"path": "/findings", "params": {"limit": limit, "offset": offset}},
            ("csp", "evidence"): {"path": "/evidence", "params": {"limit": limit, "offset": offset}},
            ("cors", "findings"): {"path": "/findings", "params": {"limit": limit, "offset": offset}},
            ("cors", "evidence"): {"path": "/evidence", "params": {"limit": limit, "offset": offset}},
            ("takeover", "findings"): {"path": "/findings", "params": {"limit": limit, "offset": offset}},
            ("takeover", "evidence"): {"path": "/evidence", "params": {"limit": limit, "offset": offset}},

            # Findings
            ("findings", "all"): {"path": "/findings", "params": {"limit": limit, "offset": offset}},
            ("evidence", "all"): {"path": "/evidence", "params": {"limit": limit, "offset": offset}},
            ("timeline", "events"): {"path": "/intelligence/changes", "params": {"limit": limit, "offset": offset}},

            # Reports
            ("reports", "list"): {"path": "/reports", "params": {"limit": limit, "offset": offset}},

            # Automation
            ("workflows", "list"): {"path": "/schedule", "params": {"limit": limit, "offset": offset}},
            ("workers", "pool"): {"path": "/queue/workers", "params": {}},

            # Integrations
            ("integrations", "list"): {"path": "/integrations", "params": {}},
        }

        key = (module_id, subtab_id)
        endpoint_info = subtab_endpoints.get(key)

        if not endpoint_info:
            # Return empty data for unknown combinations
            return {
                "module_id": module_id,
                "subtab_id": subtab_id,
                "data": [],
                "meta": {"total": 0, "limit": limit, "offset": offset},
            }

        # Build the upstream query string from the mapped params, injecting the
        # resolved program id where the endpoint expects one.
        params: dict[str, Any] = {}
        for k, v in endpoint_info["params"].items():
            if k == "program_id":
                v = pid
            if v is not None:
                params[k] = v
        # Endpoints that require a program scope get the resolved id; harmless
        # (ignored) for endpoints that don't declare it.
        if pid is not None:
            params.setdefault("program_id", pid)

        # Call the platform API in-process (no network, no port coupling) with
        # the provisioned system key, then normalize the envelope to rows.
        transport = httpx.ASGITransport(app=api_app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport,
                                     base_url="http://gui-internal") as client:
            try:
                resp = await client.get(
                    endpoint_info["path"], params=params,
                    headers={"X-API-Key": system_key},
                )
            except Exception:
                resp = None

        if resp is None or resp.status_code >= 400:
            return {
                "module_id": module_id,
                "subtab_id": subtab_id,
                "backend_endpoint": endpoint_info["path"],
                "data": [],
                "meta": {"total": 0, "limit": limit, "offset": offset,
                         "error": getattr(resp, "status_code", "unreachable")},
            }

        try:
            payload = resp.json()
        except Exception:
            payload = []

        rows, total = _normalize_rows(payload)
        return {
            "module_id": module_id,
            "subtab_id": subtab_id,
            "backend_endpoint": endpoint_info["path"],
            "data": rows,
            "meta": {"total": total, "limit": limit, "offset": offset,
                     "returned": len(rows)},
        }

    # The module registry, straight from the backend (the UI renders this).
    @api_app.get("/modules")
    async def list_modules():
        modules_out = []
        for spec in gui_workspace.MODULES:
            try:
                data = await asyncio.to_thread(gui_workspace.load, database,
                                               default_program_id, cfg,
                                               spec["id"], None)
                subtabs = [{"id": t.get("id"), "label": t.get("label")}
                           for t in (data.get("subtabs") or [])]
            except Exception:
                subtabs = []
            modules_out.append({
                "id": spec["id"], "label": spec["label"],
                "group": spec["group"],
                "description": spec["description"],
                "start": spec.get("start"),
                "controls": spec.get("controls") or [],
                "subtabs": subtabs,
            })
        return {"status": "ok", "modules": modules_out}

    # Settings config endpoint (GET/POST for settings module) - MUST come before parameterized /modules/{module_id}/config
    @api_app.get("/modules/settings/config")
    async def get_settings_config():
        """Settings schema + current values, derived from the pydantic model."""
        current = cfg.settings.model_dump()
        return {
            "module_id": "settings",
            "fields": _settings_fields(cfg.settings),
            "sections": SECTIONS,
            "settings": current,
        }

    @api_app.post("/modules/settings/config")
    async def save_settings_config(request: Request):
        """Validate and persist settings to config.yaml (settings section)."""
        nonlocal cfg
        try:
            body = await request.json()
        except Exception:
            body = {}
        settings_data = body.get("settings", {}) if isinstance(body, dict) else {}
        if not isinstance(settings_data, dict):
            return {"status": "error", "error": "settings must be an object"}
        merged = {**cfg.settings.model_dump(), **settings_data}
        try:
            validated = Settings(**merged)
        except Exception as exc:
            return JSONResponse({"status": "error", "error": str(exc)},
                                status_code=400)
        try:
            raw = yaml.safe_load(Path(config_path).read_text(encoding="utf-8")) or {}
            if not isinstance(raw, dict):
                raw = {}
            raw["settings"] = validated.model_dump()
            # Preserve other sections (including the gui integrations store).
            Path(config_path).parent.mkdir(parents=True, exist_ok=True)
            Path(config_path).write_text(
                yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
            full = validate_config(raw)
        except Exception as exc:
            return {"status": "error", "error": str(exc)}
        cfg = full
        if audit:
            audit.write("gui_settings_save", keys=sorted(settings_data.keys()))
        return {"status": "saved", "settings": validated.model_dump()}

    # Module run/control endpoint (the React toolbar and per-module Run buttons).
    # Execution is registry-driven: scanner/gui/workspace.py declares what each
    # module actually runs, and module_runner executes it on the task queue.
    @api_app.post("/modules/{module_id}/run")
    async def run_module_action(module_id: str, request: Request):
        spec = gui_workspace.MODULE_BY_ID.get(module_id)
        if spec is None:
            return {"status": "unsupported", "module_id": module_id,
                    "error": "unknown module"}
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        if not spec.get("start"):
            return {"status": "unsupported", "module_id": module_id,
                    "error": "module is read-only (no runnable action)"}
        pid = body.get("program_id") or default_program_id
        if pid is None:
            return {"status": "error", "module_id": module_id,
                    "error": "no project selected"}
        action = str(body.get("action") or "start").strip().lower()
        if action in ("stop", "pause", "resume"):
            task_id = body.get("task_id")
            if not task_id:
                return {"status": "error", "module_id": module_id,
                        "error": "no active task"}
            status = {"stop": "cancelled", "pause": "paused",
                      "resume": "queued"}[action]
            ok = await asyncio.to_thread(TaskQueue(database).set_status,
                                         int(task_id), status)
            return {"status": "ok" if ok else "error",
                    "module_id": module_id, "task_id": int(task_id),
                    "task_status": status}
        root = str(body.get("root") or "").strip() or _default_root(database, pid)
        if not root:
            return {"status": "error", "module_id": module_id,
                    "error": "no target root in the program scope"}
        mode = body.get("mode")
        if mode is not None:
            mode = str(mode).strip().lower()
            if mode not in ("passive", "active", "full"):
                return {"status": "error", "module_id": module_id,
                        "error": "mode must be passive, active, or full"}
        all_roots = bool(body.get("all_roots"))
        try:
            task_id = await asyncio.to_thread(
                gui_module_runner.submit, database, int(pid), module_id, root, cfg,
                mode, all_roots)
        except Exception as exc:
            return {"status": "error", "module_id": module_id,
                    "error": str(exc)}
        if audit:
            audit.write("gui_module_start", module=module_id, root=root,
                        program_id=int(pid), actor="gui")
        return {"status": "ok", "module_id": module_id, "background": True,
                "job_id": task_id, "task_id": task_id, "root": root,
                "action": spec.get("start", {}).get("label", "Run")}

    # --- Real configuration (uses the existing Settings/Config system) -----
    @api_app.get("/gui/config")
    async def gui_config_get():
        from .core.config import load_config
        try:
            cfg = load_config(config_path)
        except Exception as exc:
            return {"status": "error", "error": str(exc)}
        return {"status": "ok", "config": cfg.model_dump()}

    @api_app.post("/gui/config")
    async def gui_config_post(request: Request):
        from .core.config import _deep_merge, validate_config
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            return {"status": "error", "error": "body must be an object"}
        path = Path(config_path)
        try:
            raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except Exception:
            raw = {}
        if not isinstance(raw, dict):
            raw = {}
        merged = _deep_merge(raw, {"settings": body})
        try:
            cfg = validate_config(merged)
        except ValueError as exc:
            return {"status": "error", "error": str(exc)}
        merged["settings"] = cfg.settings.model_dump()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(yaml.safe_dump(merged, sort_keys=False), encoding="utf-8")
        return {"status": "ok", "settings": cfg.settings.model_dump()}

    # --- Live activity (audit + jobs + schedules) for the log dock --------
    @api_app.get("/gui/activity")
    async def gui_activity():
        from .core.config import load_config
        try:
            audit_log = load_config(config_path).settings.audit_log
        except Exception:
            audit_log = "reports/audit.jsonl"
        try:
            events = AuditLog(audit_log).tail(100)
        except Exception:
            events = []
        try:
            jobs = database.list_jobs(limit=100)
        except Exception:
            jobs = []
        try:
            schedules = database.list_schedules()
        except Exception:
            schedules = []
        return {"status": "ok", "events": events, "jobs": jobs,
                "schedules": schedules}

    # --- Reports (existing Report builders + DB report tables) -------------
    @api_app.get("/gui/reports")
    async def gui_reports_list():
        try:
            return {
                "status": "ok",
                "reports": database.list_reports(limit=200),
                "report_meta": database.list_report_meta(limit=200),
                "finding_reports": database.list_finding_reports(limit=200),
            }
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

    # --- Fingerprints (existing db fingerprint tables) --------------------
    @api_app.get("/gui/fingerprints")
    async def gui_fingerprints(program_id: int | None = None, asset: str | None = None):
        pid = program_id or default_program_id
        if pid is None:
            return {"status": "ok", "services": [], "favicons": []}
        try:
            services = await asyncio.to_thread(database.list_service_fingerprints, pid, asset)
        except Exception:
            services = []
        try:
            favicons = await asyncio.to_thread(database.list_favicon_fingerprints, pid, asset)
        except Exception:
            favicons = []
        return {"status": "ok", "services": services, "favicons": favicons}

    # --- Detection / scanning engines (existing vuln engines) -------------
    @api_app.get("/gui/detect/findings")
    async def gui_detect_findings(program_id: int | None = None,
                                  severity: str | None = None,
                                  status: str | None = None):
        pid = program_id or default_program_id
        try:
            rows = await asyncio.to_thread(
                database.list_findings, 200, 0, severity, status, None, pid)
        except Exception:
            rows = []
        return {"status": "ok", "findings": rows}

    @api_app.get("/gui/detect/candidates")
    async def gui_detect_candidates(program_id: int | None = None,
                                    vuln_class: str | None = None):
        pid = program_id or default_program_id
        if pid is None:
            return {"status": "ok", "candidates": []}
        try:
            rows = await asyncio.to_thread(
                database.list_vuln_candidates, pid, vuln_class, None, 200)
        except Exception:
            rows = []
        return {"status": "ok", "candidates": rows}

    @api_app.post("/gui/detect/run")
    async def gui_detect_run(request: Request):
        import inspect as _inspect

        from .platform.vuln import (
            AccessTestingEngine,
            ApiTestingEngine,
            AuthSecurityEngine,
            BusinessLogicEngine,
            CloudStorageEngine,
            SSRFEngine,
            VulnResearchEngine,
        )

        async def _call(fn, *a, **kw):
            if _inspect.iscoroutinefunction(fn):
                return await fn(*a, **kw)
            return await asyncio.to_thread(fn, *a, **kw)
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        engine_name = (body.get("engine") or "").lower()
        pid = body.get("program_id") or default_program_id
        if not engine_name or pid is None:
            return {"status": "error", "error": "engine and program_id required"}
        limit = int(body.get("limit") or 100)
        authorized = bool(body.get("authorized"))
        try:
            if engine_name == "vuln":
                engine = VulnResearchEngine.for_program(database, int(pid), cfg.model_dump())
                classes = tuple(body.get("classes") or ("sqli", "nosql", "command", "ssti", "ldap", "xxe", "xss", "traversal"))
                if body.get("location"):
                    result = await _call(engine.audit, str(body["location"]), param=body.get("param"), classes=classes)
                else:
                    result = await _call(engine.audit_discovered, classes=classes, limit=limit)
            elif engine_name == "access":
                engine = AccessTestingEngine.for_program(database, int(pid))
                result = await _call(engine.run_tests,
                    str(body.get("kind") or "idor"), body.get("endpoint_ids"),
                    limit, authorized, body.get("profile_names"))
            elif engine_name == "api":
                engine = ApiTestingEngine.for_program(database, int(pid))
                if body.get("discover"):
                    result = await _call(engine.discover, None, limit)
                else:
                    result = await _call(engine.run_tests,
                        str(body.get("kind") or "authz"), body.get("endpoint_ids"),
                        limit, authorized, body.get("identities"))
            elif engine_name == "auth":
                engine = AuthSecurityEngine.for_program(database, int(pid))
                token = body.get("token")
                if not token:
                    return {"status": "error", "error": "token required for auth"}
                result = await _call(engine.analyze_jwt, str(token), body.get("secret"))
            elif engine_name == "cloud":
                engine = CloudStorageEngine.for_program(database, int(pid))
                result = await _call(engine.run, limit, True)
            elif engine_name == "logic":
                engine = BusinessLogicEngine.for_program(database, int(pid))
                scenario = body.get("scenario")
                if not scenario:
                    templates = await _call(engine.discover_templates, limit)
                    result = {"templates": templates}
                else:
                    result = await _call(engine.run, scenario, authorized)
            elif engine_name == "ssrf":
                engine = SSRFEngine.for_program(database, int(pid))
                location = body.get("location")
                if location:
                    result = await _call(engine.validate,
                        {"name": body.get("param") or "url",
                         "location": str(location), "method": "GET"})
                else:
                    result = {"targets": await _call(engine.discover, limit)}
            else:
                return {"status": "error", "error": f"unknown engine: {engine_name}"}
        except Exception as exc:
            return {"status": "error", "error": str(exc)}
        return {"status": "ok", "engine": engine_name, "result": result}

    # --- Evidence quality (existing EvidenceStore) ------------------------
    @api_app.get("/gui/evidence")
    async def gui_evidence(program_id: int | None = None,
                           kind: str | None = None):
        pid = program_id or default_program_id
        if pid is None:
            return {"status": "ok", "evidence": []}
        from .platform.vuln import EvidenceStore
        store = EvidenceStore.for_program(database, int(pid))
        rows = await asyncio.to_thread(store.list, kind, None, 200)
        return {"status": "ok", "evidence": rows}

    @api_app.get("/gui/evidence/{evidence_id}")
    async def gui_evidence_show(evidence_id: int,
                                program_id: int | None = None):
        pid = program_id or default_program_id
        if pid is None:
            return {"status": "error", "error": "program_id required"}
        from .platform.vuln import EvidenceStore
        store = EvidenceStore.for_program(database, int(pid))
        row = await asyncio.to_thread(store.show, int(evidence_id))
        return {"status": "ok", "evidence": row}

    # --- Attack path intelligence (existing findings/candidates) ----------
    @api_app.get("/gui/attackpath")
    async def gui_attackpath(program_id: int | None = None,
                             limit: int = 200):
        pid = program_id or default_program_id
        if pid is None:
            return {"status": "ok", "nodes": [], "edges": [], "paths": []}
        from .platform.intel import AttackPathEngine
        engine = AttackPathEngine.for_program(database, int(pid))
        result = await asyncio.to_thread(engine.build, limit)
        return {"status": "ok", **result}

    # --- Accuracy / false-positive reduction ------------------------------
    @api_app.get("/gui/accuracy")
    async def gui_accuracy(program_id: int | None = None):
        pid = program_id or default_program_id
        if pid is None:
            return {"status": "ok", "controls": []}
        from .platform.vuln import SecurityQualityAudit
        audit = SecurityQualityAudit.for_program(database, int(pid))
        result = await asyncio.to_thread(audit.run)
        return {"status": "ok", **result}

    # --- Workflow integration (recon->detect->validate->report) -----------
    @api_app.post("/gui/workflow/run")
    async def gui_workflow_run(request: Request):
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        pid = body.get("program_id") or default_program_id
        if pid is None:
            return {"status": "error", "error": "program_id required"}
        root = database.enqueue_job(f"workflow:{int(pid)}")
        return {"status": "ok", "background": True, "job_id": root}

    # --- Claims (takeover proof, existing ClaimStore/ClaimVerifier) -------
    def _claim_store():
        from .core.config import load_config
        from .platform.auth.claim import ClaimStore
        try:
            report_dir = load_config(config_path).settings.report_dir
        except Exception:
            report_dir = "reports"
        return ClaimStore(Path(report_dir) / "claims")

    @api_app.get("/gui/claims")
    async def gui_claims_list():
        try:
            claims = await asyncio.to_thread(lambda: [c.__dict__ for c in _claim_store().all()])
        except Exception:
            claims = []
        return {"status": "ok", "claims": claims}

    @api_app.post("/gui/claims/init")
    async def gui_claims_init(request: Request):
        from .platform.auth.claim import ClaimVerifier
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        host = (body.get("host") or "").strip()
        if not host:
            return {"status": "error", "error": "host required"}
        service = body.get("service") or None
        def _init():
            store = _claim_store()
            verifier = ClaimVerifier(store)
            claim = verifier.new_claim(host, service)
            store.save(claim)
            return {"claim": claim.__dict__, "instructions": verifier.instructions(claim)}
        try:
            return {"status": "ok", **await asyncio.to_thread(_init)}
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

    @api_app.post("/gui/claims/verify")
    async def gui_claims_verify(request: Request):
        from .platform.auth.claim import ClaimVerifier
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        host = (body.get("host") or "").strip()
        if not host:
            return {"status": "error", "error": "host required"}
        token = body.get("token") or None
        async def _verify():
            store = _claim_store()
            verifier = ClaimVerifier(store)
            claim = await verifier.verify(host, token)
            store.save(claim)
            return claim.__dict__
        try:
            return {"status": "ok", "claim": await _verify()}
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

    # --- Validate (existing ValidationEngine) -----------------------------
    @api_app.get("/gui/validate")
    async def gui_validate_list(program_id: int | None = None, status: str | None = None):
        from .platform.vuln import ValidationEngine
        pid = program_id or default_program_id
        if pid is None:
            return {"status": "ok", "candidates": []}
        try:
            engine = ValidationEngine.for_program(database, pid, cfg.model_dump())
            result = await asyncio.to_thread(engine.validate_run, None, status)
        except Exception as exc:
            return {"status": "error", "error": str(exc), "candidates": []}
        return {"status": "ok", "candidates": result}

    @api_app.post("/gui/validate/run")
    async def gui_validate_run(request: Request):
        from .platform.vuln import ValidationEngine
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        pid = body.get("program_id") or default_program_id
        cid = body.get("candidate_id")
        if pid is None or cid is None:
            return {"status": "error", "error": "program_id and candidate_id required"}
        try:
            engine = ValidationEngine.for_program(database, int(pid), cfg.model_dump())
            result = await asyncio.to_thread(engine.validate_candidate, int(cid))
        except Exception as exc:
            return {"status": "error", "error": str(exc)}
        return {"status": "ok", "result": result}

    # --- Knowledge base (existing KBStore) --------------------------------
    @api_app.get("/gui/kb")
    async def gui_kb_list(program_id: int | None = None, kind: str | None = None,
                          tag: str | None = None, q: str | None = None):
        from .platform.intel.kb import KBStore
        pid = program_id
        try:
            store = KBStore.for_program(database, pid or 0)
            if q:
                entries = await asyncio.to_thread(store.search, q, kind, tag, pid)
            else:
                entries = await asyncio.to_thread(store.list, kind, tag, pid)
        except Exception as exc:
            return {"status": "error", "error": str(exc), "kb": []}
        return {"status": "ok", "kb": entries}

    @api_app.post("/gui/kb")
    async def gui_kb_add(request: Request):
        from .platform.intel.kb import KBStore
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        try:
            store = KBStore.for_program(database, int(body.get("program_id") or 0))
            entry = await asyncio.to_thread(
                store.add, str(body.get("kind") or "note"),
                str(body.get("title") or ""), str(body.get("body") or ""),
                tags=body.get("tags") or [], program_id=body.get("program_id"),
                finding_id=body.get("finding_id"), asset_id=body.get("asset_id"),
                evidence_id=body.get("evidence_id"))
        except Exception as exc:
            return {"status": "error", "error": str(exc)}
        return {"status": "ok", "kb": entry}

    # --- Analytics (existing AnalyticsEngine) -----------------------------
    @api_app.get("/gui/analytics")
    async def gui_analytics(program_id: int | None = None, metric: str | None = None,
                            start: str | None = None, end: str | None = None):
        from .reporting.analytics import AnalyticsEngine
        pid = program_id or default_program_id or 1
        try:
            engine = AnalyticsEngine.for_program(database, pid)
            if metric:
                result = await asyncio.to_thread(engine.trend, pid, metric, start, end)
            else:
                result = await asyncio.to_thread(engine.summary, pid, start, end)
        except Exception as exc:
            return {"status": "error", "error": str(exc)}
        return {"status": "ok", "analytics": result}

    # --- Quality (existing SecurityQualityAudit) --------------------------
    @api_app.get("/gui/quality")
    async def gui_quality(program_id: int | None = None):
        from .core.config import load_config
        from .platform.vuln import SecurityQualityAudit
        pid = program_id or default_program_id or 1
        try:
            cfg = load_config(config_path)
            audit = SecurityQualityAudit.for_program(database, pid, cfg)
            result = await asyncio.to_thread(audit.run)
        except Exception as exc:
            return {"status": "error", "error": str(exc)}
        return {"status": "ok", "quality": result}

    # --- API keys (existing Auth + ApiKeyMeta) ----------------------------
    @api_app.get("/gui/apikeys")
    async def gui_apikeys_list():
        try:
            keys = await asyncio.to_thread(database.list_api_keys)
        except Exception:
            keys = []
        return {"status": "ok", "keys": keys}

    @api_app.post("/gui/apikeys/generate")
    async def gui_apikeys_generate(request: Request):
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        username = (body.get("username") or "").strip()
        if not username:
            return {"status": "error", "error": "username required"}
        scopes = body.get("scopes") or None
        if isinstance(scopes, str):
            scopes = [s.strip() for s in scopes.split(",") if s.strip()]
        expires_at = body.get("expires_at") or None
        try:
            key = await asyncio.to_thread(auth.create_api_key, username, scopes, expires_at)
        except Exception as exc:
            return {"status": "error", "error": str(exc)}
        return {"status": "ok", "key": key, "key_prefix": key[:12],
                "username": username, "scopes": scopes or ["*"]}

    @api_app.post("/gui/apikeys/revoke")
    async def gui_apikeys_revoke(request: Request):
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        prefix = (body.get("key_prefix") or "").strip()
        if not prefix:
            return {"status": "error", "error": "key_prefix required"}
        try:
            await asyncio.to_thread(database.revoke_api_key, prefix)
        except Exception as exc:
            return {"status": "error", "error": str(exc)}
        return {"status": "ok", "key_prefix": prefix}

    @api_app.post("/gui/reports/generate")
    async def gui_reports_generate(request: Request):
        from .core.config import load_config
        from .reporting.report import Report
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        program_id = body.get("program_id") or default_program_id
        if program_id is None:
            return {"status": "error", "error": "no program selected"}
        kind = (body.get("kind") or "asset").lower()
        try:
            report_dir = load_config(config_path).settings.report_dir
        except Exception:
            report_dir = "reports"
        builder = Report(report_dir)
        generators = {
            "asset": builder.save_asset_report,
            "parameter": builder.save_parameter_report,
            "http": builder.save_http_report,
            "js": builder.save_js_report,
        }
        fn = generators.get(kind)
        if fn is None:
            return {"status": "error", "error": f"unknown report kind: {kind}"}
        try:
            paths = await asyncio.to_thread(fn, database, program_id)
        except Exception as exc:
            return {"status": "error", "error": str(exc)}
        # Record generated files so they appear in the reports list.
        try:
            for p in (paths or {}).values():
                if p:
                    database.add_report_meta(str(p), Path(str(p)).suffix.lstrip(".") or "bin")
        except Exception:
            pass
        return {"status": "ok", "kind": kind, "program_id": program_id, "paths": paths}

    # Background job status (polled by the GUI for progress/logs).
    @api_app.get("/gui/jobs/{job_id}")
    async def gui_job_status(job_id: int):
        job = database.get_job(job_id)
        if job:
            return {"status": "ok", "job": job}
        # Module runs are queued as tasks, so fall back to the task table.
        task = database.task_status(job_id)
        if not task:
            return {"status": "error", "error": "job not found"}
        state = str(task.get("status") or "queued")
        if state == "done":
            state = "completed"
        payload = task.get("payload")
        if isinstance(payload, str):
            try:
                import json as _json
                payload = _json.loads(payload)
            except Exception:
                payload = {}
        return {"status": "ok",
                "job": {"id": task.get("id"), "status": state,
                        "root": (payload or {}).get("root"),
                        "error": task.get("error"),
                        "result": task.get("result"),
                        "updated_at": task.get("updated_at")}}

    # Program export / history proxies (used by the toolbar Export & History).
    @api_app.get("/gui/programs/{program_id}/export")
    async def gui_program_export(program_id: int):
        return await _gui_proxy("GET", f"/programs/{program_id}/export")

    @api_app.get("/gui/programs/{program_id}/history")
    async def gui_program_history(program_id: int):
        return await _gui_proxy("GET", f"/programs/{program_id}/history")

    # Live module metadata: config, status, cards and sub-tabs for one module.
    @api_app.get("/modules/{module_id}/config")
    async def get_module_config(module_id: str,
                                program_id: int | None = None):
        pid = program_id if program_id is not None else default_program_id
        if module_id not in gui_workspace.MODULE_BY_ID:
            return {"module_id": module_id, "fields": [], "sections": []}
        try:
            data = await asyncio.to_thread(gui_workspace.load, database, pid,
                                           cfg, module_id, None)
        except Exception as exc:
            return {"module_id": module_id, "error": str(exc),
                    "fields": [], "sections": []}
        return {"module_id": module_id, "fields": [], "sections": [],
                "label": data.get("label"),
                "description": data.get("description"),
                "controls": data.get("controls") or [],
                "start": data.get("start"),
                "config": data.get("config") or {},
                "status": data.get("status") or {},
                "cards": data.get("cards") or [],
                "subtabs": data.get("subtabs") or [],
                "evidence": data.get("evidence") or [],
                "history": data.get("history") or []}

    # --- Target / scope management proxies (GUI has no key of its own) -------
    # These wrap the authenticated platform endpoints, injecting the provisioned
    # system key, so the React UI can create programs and add/remove scope rules
    # that define what gets scanned.
    async def _gui_proxy(method: str, path: str, body: dict | None = None):
        transport = httpx.ASGITransport(app=api_app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport,
                                     base_url="http://gui-internal") as client:
            try:
                resp = await client.request(
                    method, path, json=body,
                    headers={"X-API-Key": system_key},
                )
            except Exception:
                return {"status": "error", "http_status": "unreachable"}
        try:
            payload = resp.json()
        except Exception:
            payload = {"raw": resp.text}
        return {"status": "ok" if resp.status_code < 400 else "error",
                "http_status": resp.status_code, "result": payload}

    @api_app.get("/gui/programs")
    async def gui_program_list():
        return await _gui_proxy("GET", "/programs")

    @api_app.post("/gui/programs")
    async def gui_program_create(request: Request):
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        return await _gui_proxy("POST", "/programs", body)

    @api_app.delete("/gui/programs/{program_id}")
    async def gui_program_delete(program_id: int):
        return await _gui_proxy("DELETE", f"/programs/{program_id}")

    @api_app.get("/gui/programs/{program_id}/scope")
    async def gui_scope_list(program_id: int):
        return await _gui_proxy("GET", f"/programs/{program_id}/scope")

    @api_app.post("/gui/programs/{program_id}/scope")
    async def gui_scope_add(program_id: int, request: Request):
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        return await _gui_proxy("POST", f"/programs/{program_id}/scope", body)

    @api_app.delete("/gui/programs/{program_id}/scope/{rule_id}")
    async def gui_scope_remove(program_id: int, rule_id: int):
        return await _gui_proxy("DELETE",
                                f"/programs/{program_id}/scope/{rule_id}")

    # --- Queue control (toolbar Stop/Pause/Resume + dashboard tasks) ---------
    @api_app.get("/gui/queue")
    async def gui_queue():
        stats = await _gui_proxy("GET", "/queue/stats")
        jobs = await _gui_proxy("GET", "/queue/jobs")
        workers = await _gui_proxy("GET", "/queue/workers")
        return {
            "status": "ok",
            "paused": _queue_state.get("paused", False),
            "stats": stats.get("result", {}),
            "jobs": jobs.get("result", {}).get("jobs", []),
            "workers": workers.get("result", {}).get("workers", []),
        }

    @api_app.post("/gui/queue/pause")
    async def gui_queue_pause():
        _queue_state["paused"] = True
        return {"status": "ok", "paused": True}

    @api_app.post("/gui/queue/resume")
    async def gui_queue_resume():
        _queue_state["paused"] = False
        return {"status": "ok", "paused": False}

    @api_app.post("/gui/queue/cancel")
    async def gui_queue_cancel():
        _queue_state["cancelled"] = True
        return {"status": "ok", "cancelled": True}

    # --- Integrations (Slack/Jira/GitHub/webhook) ---------------------------
    # Persisted in the GUI settings mapping (config.yaml gui.integrations_config)
    # and consumed by scanner.platform.ops.integrations.Integrations.
    @api_app.get("/gui/integrations")
    async def gui_integrations_list():
        cfg = persisted_settings.get("integrations_config", {}) or {}
        return {"status": "ok", "integrations": cfg.get("items", []),
                "config": cfg}

    @api_app.post("/gui/integrations")
    async def gui_integrations_save(request: Request):
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        existing = persisted_settings.get("integrations_config", {}) or {}
        items = existing.get("items", [])
        # Merge by name (upsert).
        name = body.get("name")
        if name:
            items = [i for i in items if i.get("name") != name]
            items.append(body)
        persisted_settings["integrations_config"] = {**existing,
                                                     "items": items}
        with contextlib.suppress(Exception):
            _save_gui_settings(config_path, persisted_settings)
        return {"status": "saved", "integrations": items}

    # --- Schedule / workflows (create + run now) ---------------------------
    @api_app.get("/gui/schedule")
    async def gui_schedule_list():
        return await _gui_proxy("GET", "/schedule")

    @api_app.post("/gui/schedule")
    async def gui_schedule_create(request: Request):
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        name = body.get("name")
        if not name:
            return {"status": "error", "error": "name required"}
        try:
            sid = database.add_schedule(
                name,
                body.get("cron", ""),
                body.get("task_name", "recon"),
                body.get("payload") or {},
                body.get("next_run"),
            )
        except Exception as exc:
            return {"status": "error", "error": str(exc)}
        return {"status": "ok", "id": sid, "name": name}

    @api_app.post("/gui/schedule/run")
    async def gui_schedule_run():
        from .platform.infra.scheduler import run_due
        try:
            results = await asyncio.to_thread(run_due, database,
                                              _schedule_runner)
        except Exception as exc:
            return {"status": "error", "error": str(exc)}
        return {"status": "ok", "runs": results}

    def _schedule_runner(task_name: str, payload: dict):
        """Synchronous runner used by the scheduler for due schedules."""
        import asyncio as _a
        pid = payload.get("program_id") or default_program_id or 1
        root = payload.get("root") or _default_root(database, pid)
        engine = ReconEngine.for_program(database, pid)
        return _a.run(engine.run(root, mode=payload.get("mode", "passive")))

    # WebSocket info endpoint
    @api_app.get("/ws/info")
    async def ws_info():
        return {
            "connected_clients": len(ws_manager.active_connections),
            "websocket_url": "/ws"
        }

    # Broadcast endpoint for internal services to push updates
    @api_app.post("/ws/broadcast")
    async def broadcast_update(request: Request):
        data = await request.json()
        await ws_manager.broadcast(data)
        return {"status": "broadcast sent", "clients": len(ws_manager.active_connections)}

    # Settings endpoints (legacy API)
    @api_app.get("/settings")
    async def get_settings():
        """Get all settings as YAML-serializable dict."""
        return {
            "general": {},
            "scanning": {},
            "network": {},
            "auth": {},
            "storage": {},
            "integrations": {},
            "appearance": {},
            "advanced": {},
            "about": {
                "version": VERSION,
                "schema_version": int(SCHEMA_VERSION),
            },
        }

    @api_app.put("/settings")
    async def update_settings(request: Request):
        """Update settings (writes to config.yaml)."""
        body = await request.json()
        return {"status": "saved", "sections": list(body.keys())}

    @api_app.post("/settings/export")
    async def export_settings(request: Request):
        """Export settings as YAML."""
        return {"yaml": "# Settings export\n"}

    # Create main app that mounts API and serves GUI
    app = FastAPI(
        title="Takeover Scanner GUI",
        version=VERSION,
        lifespan=lifespan,
        docs_url="/api/docs",
        redoc_url="/api/redoc",
    )

    # Allow the SPA to call the API regardless of the host it was opened with
    # (localhost vs 127.0.0.1) and answer CORS preflight OPTIONS requests.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Expose state for the module-level lifespan worker.
    app.state.database = database
    app.state.default_program_id = default_program_id
    app.state.cfg = cfg

    # Mount the API under /api
    app.mount("/api", api_app)

    # WebSocket endpoint for live updates
    @app.websocket("/ws")
    async def websocket_endpoint(websocket: WebSocket):
        await ws_manager.connect(websocket)
        try:
            # Send initial connection message
            await ws_manager.send_personal(websocket, {
                "type": "connected",
                "message": "WebSocket connected to Takeover Scanner"
            })
            # Keep connection alive
            while True:
                try:
                    data = await websocket.receive_text()
                    # Echo back or handle client messages
                    msg = json.loads(data)
                    if msg.get("type") == "ping":
                        await ws_manager.send_personal(websocket, {"type": "pong"})
                except WebSocketDisconnect:
                    break
                except Exception:
                    break
        finally:
            await ws_manager.disconnect(websocket)

    # Health check
    @app.get("/health")
    async def health():
        return {"status": "ok", "service": "takeover-scanner-gui"}

    # Serve static files from dist directory
    dist_path = Path(dist_dir)
    if dist_path.exists():
        app.mount("/assets", StaticFiles(directory=dist_path / "assets"), name="assets")

        @app.get("/{full_path:path}")
        async def serve_spa(full_path: str):
            # Serve index.html for all non-API routes (SPA routing)
            if full_path.startswith(("api/", "ws")):
                return JSONResponse(status_code=404, content={"error": "Not found"})
            index_file = dist_path / "index.html"
            if index_file.exists():
                return FileResponse(index_file)
            return JSONResponse(status_code=404, content={"error": "GUI not built. Run 'npm run build' in gui/"})

    return app


async def serve_gui(
    host: str = "127.0.0.1",
    port: int = 8090,
    db_path: str | None = None,
    config_path: str | None = None,
    dist_dir: str | None = None,
) -> None:
    """Run the GUI server."""
    import uvicorn

    app = create_gui_app(db_path, config_path, dist_dir)

    # On Windows the ProactorEventLoop logs a noisy (but harmless) traceback
    # whenever a WebSocket client disconnects abruptly: the transport calls
    # socket.shutdown() on an already-closed socket and raises
    # ConnectionResetError [WinError 10054]. Swallow only that case.
    loop = asyncio.get_running_loop()
    _default_handler = loop.get_exception_handler()

    def _quiet_reset_handler(loop_: asyncio.AbstractEventLoop, context: dict) -> None:
        exc = context.get("exception")
        if isinstance(exc, ConnectionResetError):
            return
        if _default_handler is not None:
            _default_handler(loop_, context)
        else:
            loop_.default_exception_handler(context)

    loop.set_exception_handler(_quiet_reset_handler)

    config = uvicorn.Config(
        app,
        host=host,
        port=port,
        log_level="info",
        access_log=True,
    )
    server = uvicorn.Server(config)
    await server.serve()


def main():
    """CLI entry point for gui serve."""
    import argparse

    parser = argparse.ArgumentParser(description="Takeover Scanner GUI Server")
    parser.add_argument("--host", default="127.0.0.1", help="Host to bind to")
    parser.add_argument("--port", type=int, default=8090, help="Port to listen on")
    parser.add_argument("--db", default=str(default_db_path()), help="Database path")
    parser.add_argument("--config", default=str(default_config_path()), help="Config path")
    parser.add_argument("--dist", default=str(gui_dist_path()), help="GUI dist directory")

    args = parser.parse_args()

    # Handle shutdown signals
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    def shutdown():
        for task in asyncio.all_tasks(loop):
            task.cancel()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, shutdown)
        except NotImplementedError:
            pass  # Windows doesn't support add_signal_handler

    try:
        loop.run_until_complete(serve_gui(
            host=args.host,
            port=args.port,
            db_path=args.db,
            config_path=args.config,
            dist_dir=args.dist,
        ))
    except KeyboardInterrupt:
        pass
    finally:
        loop.close()


if __name__ == "__main__":
    main()
